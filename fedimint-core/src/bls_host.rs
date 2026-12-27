//! The BLS12-381 and secp256k1 operations that cost real time.
//!
//! They are slowest in a wasm interpreter. On WASI the embedder does them if it
//! offers to, see `set_host`; otherwise, and on every other target, they run
//! here.
use bitcoin::secp256k1;
use bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar, pairing};
use group::{Curve, Group};
#[cfg(target_os = "wasi")]
use host::call;
use rand_chacha::ChaChaRng;
use rand_chacha::rand_core::SeedableRng;

#[cfg(target_os = "wasi")]
mod host;

/// Lets the embedder do the operations of this file.
#[cfg(target_os = "wasi")]
pub fn set_host(run: host::Run) {
    let _ = host::RUN.set(run);
}

pub fn g1_decode(bytes: &[u8; 48]) -> Option<G1Affine> {
    #[cfg(target_os = "wasi")]
    if let Some((ok, out)) = call(0, &[bytes]) {
        return ok.then(|| host::g1(&out));
    }
    G1Affine::from_compressed(bytes).into()
}

pub fn g2_decode(bytes: &[u8; 96]) -> Option<G2Affine> {
    #[cfg(target_os = "wasi")]
    if let Some((ok, out)) = call(1, &[bytes]) {
        return ok.then(|| host::g2(&out));
    }
    G2Affine::from_compressed(bytes).into()
}

pub fn g1_mul(p: &G1Affine, s: &Scalar) -> G1Affine {
    #[cfg(target_os = "wasi")]
    if let Some((_, out)) = call(2, &[&p.to_uncompressed(), &s.to_bytes()]) {
        return host::g1(&out);
    }
    (p * s).to_affine()
}

/// `G1Projective::random` with a ChaCha20 generator started from `seed`.
pub fn g1_from_seed(seed: [u8; 32]) -> G1Affine {
    #[cfg(target_os = "wasi")]
    if let Some((_, out)) = call(3, &[&seed]) {
        return host::g1(&out);
    }
    G1Projective::random(&mut ChaChaRng::from_seed(seed)).to_affine()
}

pub fn g2_from_seed(seed: [u8; 32]) -> G2Affine {
    #[cfg(target_os = "wasi")]
    if let Some((_, out)) = call(4, &[&seed]) {
        return host::g2(&out);
    }
    G2Projective::random(&mut ChaChaRng::from_seed(seed)).to_affine()
}

/// e(a, b) == e(c, d)
pub fn pairing_eq(a: &G1Affine, b: &G2Affine, c: &G1Affine, d: &G2Affine) -> bool {
    #[cfg(target_os = "wasi")]
    if let Some((eq, _)) = call::<0>(
        5,
        &[
            &a.to_uncompressed(),
            &b.to_uncompressed(),
            &c.to_uncompressed(),
            &d.to_uncompressed(),
        ],
    ) {
        return eq;
    }
    pairing(a, b) == pairing(c, d)
}

/// Lets the embedder check e(a, b) == e(c, d) for all of these on several
/// threads. It keeps the answers for `pairing_eq`, which has to be called all
/// the same.
pub fn pairings_ahead(questions: impl Iterator<Item = (G1Affine, G2Affine, G1Affine, G2Affine)>) {
    #[cfg(target_os = "wasi")]
    if let Some(run) = host::RUN.get() {
        let questions: Vec<u8> = questions
            .flat_map(|(a, b, c, d)| {
                let (a, b) = (a.to_uncompressed(), b.to_uncompressed());
                [&a[..], &b, &c.to_uncompressed(), &d.to_uncompressed()].concat()
            })
            .collect();
        run(20, &questions);
    }
    #[cfg(not(target_os = "wasi"))]
    drop(questions);
}

/// The keypair of a secret key. The public half is a multiplication.
pub fn keypair(secret: &[u8; 32]) -> Result<secp256k1::Keypair, secp256k1::Error> {
    #[cfg(target_os = "wasi")]
    if let Some((ok, xy)) = call::<64>(7, &[secret]) {
        if !ok {
            return Err(secp256k1::Error::InvalidSecretKey);
        }
        return Ok(keypair_from_parts(secret, &xy));
    }
    secp256k1::Keypair::from_seckey_slice(secp256k1::global::SECP256K1, secret)
}

/// Checks a guardian's or a user's signature.
pub fn verify_schnorr(
    signature: &secp256k1::schnorr::Signature,
    message: &secp256k1::Message,
    key: &secp256k1::XOnlyPublicKey,
) -> Result<(), secp256k1::Error> {
    #[cfg(target_os = "wasi")]
    if let Some((ok, _)) = call::<0>(8, &[signature.as_ref(), message.as_ref(), &key.serialize()]) {
        return if ok {
            Ok(())
        } else {
            Err(secp256k1::Error::IncorrectSignature)
        };
    }
    secp256k1::global::SECP256K1.verify_schnorr(signature, message, key)
}

/// Reads a compressed public key. That takes a square root.
pub fn public_key(bytes: &[u8; 33]) -> Result<secp256k1::PublicKey, secp256k1::Error> {
    #[cfg(target_os = "wasi")]
    if let Some((ok, xy)) = call::<64>(9, &[bytes]) {
        if !ok {
            return Err(secp256k1::Error::InvalidPublicKey);
        }
        let mut full = [4; 65];
        full[1..].copy_from_slice(&xy);
        return secp256k1::PublicKey::from_slice(&full);
    }
    secp256k1::PublicKey::from_slice(bytes)
}

/// The BIP39 seed of these words without a passphrase, if the embedder makes
/// it. It takes 2048 rounds of HMAC-SHA512.
#[cfg(target_os = "wasi")]
pub fn bip39_seed(words: &str) -> Option<[u8; 64]> {
    match call(10, &[words.as_bytes()]) {
        Some((true, seed)) => Some(seed),
        _ => None,
    }
}

/// Looks through a range for the one in 65536 that passes a filter.
///
/// This happens on a thread of the embedder, while the wasm goes on. The outer
/// `None` means that nobody offered to do this, the inner one that nothing in
/// the range passes.
#[cfg(target_os = "wasi")]
pub async fn search(op: Search, input: &[u8]) -> Option<Option<Vec<u8>>> {
    loop {
        let out = host::RUN.get()?(op as u32, input)?;
        match out.split_first()? {
            (0, _) => crate::task::sleep(std::time::Duration::from_millis(10)).await,
            (1, found) => return Some(Some(found.to_vec())),
            _ => return Some(None),
        }
    }
}

/// The embedder reads this too, on its own target.
#[derive(Clone, Copy, Debug)]
pub enum Search {
    /// First tweak [16], filter [32], count (u64): a tweak for an ecash note.
    MintTweak = 16,
    /// Module secret, guardians' keys, first index, count: a deposit address.
    WalletIndex = 17,
}

/// libsecp256k1 keeps a keypair as the secret key, then x and y little-endian.
#[cfg_attr(not(target_os = "wasi"), allow(dead_code))]
fn keypair_from_parts(secret: &[u8; 32], xy: &[u8; 64]) -> secp256k1::Keypair {
    let mut raw = [0; 96];
    raw[..32].copy_from_slice(secret);
    raw[32..].copy_from_slice(xy);
    raw[32..64].reverse();
    raw[64..].reverse();
    // `Keypair` is a wrapper of exactly these 96 bytes.
    unsafe { std::mem::transmute(raw) }
}

#[cfg(test)]
#[test]
fn keypair_layout() {
    for i in 1..200u8 {
        let secret = std::array::from_fn(|byte| i.wrapping_mul(31).wrapping_add(byte as u8));
        let k =
            secp256k1::Keypair::from_seckey_slice(secp256k1::global::SECP256K1, &secret).unwrap();
        let xy = k.public_key().serialize_uncompressed()[1..]
            .try_into()
            .unwrap();
        // `==` compares only the public keys.
        assert!(keypair_from_parts(&secret, &xy).eq_fast_unstable(&k));
        assert_eq!(keypair_from_parts(&secret, &xy).secret_bytes(), secret);
    }
}
