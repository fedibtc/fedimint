//! The compact P2P frame of guardians that negotiate
//! [`FEDIMINT_P2P_ALPN_COMPACT`](crate::net::p2p_connector::FEDIMINT_P2P_ALPN_COMPACT).
//!
//! An AlephBFT unit is most of P2P traffic: every guardian sends one to every
//! peer each round. In the consensus encoding of `P2PMessage::Aleph` it takes
//! 127 bytes when it carries no data, and 32 of them are integers far wider
//! than their values: the creator's index and the session index as u64s, and
//! the parents mask as a u32 bit count and a vector length. A compact frame
//! writes those narrowly and drops the lengths it can derive, which saves 20
//! bytes of every such unit.
//!
//! The format is lossless: a frame expands back to the exact consensus
//! encoding it was made from, so the unit hash and signature are those of the
//! unit as created, and peers on either protocol agree on them. A message that
//! is not a unit in the expected layout, or whose fields do not fit, goes out
//! unchanged behind a one byte tag instead.
//!
//! A frame starts with its kind:
//!
//! - [`PLAIN`]: the consensus encoding follows.
//! - [`NEW_UNIT`]: round (u16 LE), creator (u8), parents mask bit count (u8),
//!   the mask bytes, combined hash (32 bytes), session index (as the consensus
//!   encoding writes a u64), signature (64 bytes), and the SCALE-encoded unit
//!   data to the end.

use anyhow::{Context as _, bail, ensure};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::registry::ModuleDecoderRegistry;

/// A frame holding a message's consensus encoding as is.
pub const PLAIN: u8 = 0;

/// A frame holding a compacted `NewUnit` AlephBFT message.
pub const NEW_UNIT: u8 = 1;

/// The SCALE tags of `NetworkData::Units(UnitMessage::NewUnit(..))`.
const NEW_UNIT_TAGS: [u8; 2] = [0, 0];

const HASH_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;
const SESSION_LEN: usize = 8;

/// The variant of `P2PMessage::Aleph` in its consensus encoding.
const ALEPH_VARIANT: u64 = 0;

/// Frame a message given its consensus encoding.
pub fn encode(message: Vec<u8>) -> Vec<u8> {
    if let Some(frame) = compact_new_unit(&message)
        && expand_new_unit(&frame[1..]).is_ok_and(|expanded| expanded == message)
    {
        return frame;
    }

    let mut frame = Vec::with_capacity(1 + message.len());
    frame.push(PLAIN);
    frame.extend(message);
    frame
}

/// The consensus encoding of the message in `frame`.
pub fn decode(frame: &[u8]) -> anyhow::Result<Vec<u8>> {
    match frame.split_first() {
        Some((&PLAIN, message)) => Ok(message.to_vec()),
        Some((&NEW_UNIT, unit)) => expand_new_unit(unit),
        Some((kind, _)) => bail!("Unknown P2P frame kind {kind}"),
        None => bail!("Empty P2P frame"),
    }
}

/// The compact frame of `message`, if it is the consensus encoding of a
/// `P2PMessage::Aleph` holding a `NewUnit` whose fields fit. The caller checks
/// that it expands back to `message`.
fn compact_new_unit(message: &[u8]) -> Option<Vec<u8>> {
    let mut reader = message;
    let registry = ModuleDecoderRegistry::default();
    if u64::consensus_decode_partial(&mut reader, &registry).ok()? != ALEPH_VARIANT {
        return None;
    }
    // The variant body, then the vector inside it; `expand_new_unit` derives
    // both lengths from the unit.
    u64::consensus_decode_partial(&mut reader, &registry).ok()?;
    let scale = Vec::<u8>::consensus_decode_partial(&mut reader, &registry).ok()?;
    if !reader.is_empty() {
        return None;
    }

    let rest = scale.strip_prefix(&NEW_UNIT_TAGS)?;
    let (round, rest) = rest.split_at_checked(2)?;
    let (creator, rest) = rest.split_at_checked(8)?;
    let creator = u8::try_from(u64::from_le_bytes(creator.try_into().ok()?)).ok()?;
    let (bit_count, rest) = rest.split_at_checked(4)?;
    let bit_count = u8::try_from(u32::from_le_bytes(bit_count.try_into().ok()?)).ok()?;
    let mask_len = usize::from(bit_count).div_ceil(8);
    // SCALE writes a vector length below 64 as a single byte, shifted left by
    // two.
    let (&mask_len_byte, rest) = rest.split_first()?;
    if usize::from(mask_len_byte) != mask_len << 2 {
        return None;
    }
    let (mask, rest) = rest.split_at_checked(mask_len)?;
    let (hash, rest) = rest.split_at_checked(HASH_LEN)?;
    let (data, tail) =
        rest.split_at_checked(rest.len().checked_sub(SESSION_LEN + SIGNATURE_LEN)?)?;
    let (session, signature) = tail.split_at(SESSION_LEN);
    let session = u64::from_le_bytes(session.try_into().ok()?);

    let mut frame = vec![NEW_UNIT];
    frame.extend(round);
    frame.push(creator);
    frame.push(bit_count);
    frame.extend(mask);
    frame.extend(hash);
    session.consensus_encode(&mut frame).ok()?;
    frame.extend(signature);
    frame.extend(data);
    Some(frame)
}

/// The consensus encoding of the `P2PMessage::Aleph` in a compact unit frame,
/// given the frame without its kind.
fn expand_new_unit(unit: &[u8]) -> anyhow::Result<Vec<u8>> {
    let (round, rest) = unit.split_at_checked(2).context("Truncated round")?;
    let (&creator, rest) = rest.split_first().context("Truncated creator")?;
    let (&bit_count, rest) = rest.split_first().context("Truncated mask")?;
    let mask_len = usize::from(bit_count).div_ceil(8);
    let (mask, rest) = rest.split_at_checked(mask_len).context("Truncated mask")?;
    let (hash, mut rest) = rest.split_at_checked(HASH_LEN).context("Truncated hash")?;
    let session = u64::consensus_decode_partial(&mut rest, &ModuleDecoderRegistry::default())?;
    let (signature, data) = rest
        .split_at_checked(SIGNATURE_LEN)
        .context("Truncated signature")?;
    ensure!(!data.is_empty(), "Missing unit data");

    let mut scale = Vec::with_capacity(unit.len() + 32);
    scale.extend(NEW_UNIT_TAGS);
    scale.extend(round);
    scale.extend(u64::from(creator).to_le_bytes());
    scale.extend(u32::from(bit_count).to_le_bytes());
    scale.push(u8::try_from(mask_len << 2).expect("at most 32 mask bytes"));
    scale.extend(mask);
    scale.extend(hash);
    scale.extend(data);
    scale.extend(session.to_le_bytes());
    scale.extend(signature);

    let mut message = Vec::with_capacity(scale.len() + 8);
    ALEPH_VARIANT.consensus_encode(&mut message)?;
    let body = scale.consensus_encode_to_vec();
    body.consensus_encode(&mut message)?;
    Ok(message)
}

#[cfg(test)]
mod tests {
    use fedimint_core::config::P2PMessage;
    use fedimint_core::encoding::Encodable as _;
    use rand::{Rng as _, SeedableRng as _};

    use super::{NEW_UNIT, PLAIN, decode, encode};

    /// The SCALE encoding of a `NewUnit` network message, written out field
    /// by field as AlephBFT lays it out.
    fn new_unit(creator: u64, mask_bits: u32, data: &[u8], session: u64) -> Vec<u8> {
        let mask_len = mask_bits.div_ceil(8) as usize;
        let mut scale = vec![0, 0];
        scale.extend(7u16.to_le_bytes());
        scale.extend(creator.to_le_bytes());
        scale.extend(mask_bits.to_le_bytes());
        scale.push(u8::try_from(mask_len << 2).unwrap());
        scale.extend((0..mask_len).map(|i| 0xa0 | i as u8));
        scale.extend([0x11; 32]);
        scale.extend(data);
        scale.extend(session.to_le_bytes());
        scale.extend([0x22; 64]);
        scale
    }

    fn aleph(scale: Vec<u8>) -> Vec<u8> {
        P2PMessage::Aleph(scale).consensus_encode_to_vec()
    }

    #[test]
    fn a_unit_without_data_shrinks_by_twenty_bytes() {
        // Ten guardians, no data (`None`), session 300: the session takes the
        // three byte form of the varint.
        let message = aleph(new_unit(9, 10, &[0], 300));
        assert_eq!(message.len(), 127);

        let frame = encode(message.clone());

        assert_eq!(frame[0], NEW_UNIT);
        assert_eq!(frame.len(), 107);
        assert_eq!(decode(&frame).unwrap(), message);
    }

    #[test]
    fn a_unit_with_data_keeps_the_data_and_the_session() {
        let batch = [&[1u8, 0, 5][..], &[0xcc; 5]].concat();
        for session in [0, 252, 253, 65_536, u64::MAX] {
            let message = aleph(new_unit(0, 4, &batch, session));

            let frame = encode(message.clone());

            assert_eq!(frame[0], NEW_UNIT, "session {session}");
            assert_eq!(decode(&frame).unwrap(), message, "session {session}");
        }
    }

    #[test]
    fn fields_that_do_not_fit_go_out_plain() {
        for message in [
            // A creator index above a byte.
            aleph(new_unit(256, 10, &[0], 1)),
            // A mask of more bits than a byte counts.
            aleph(new_unit(1, 256, &[0], 1)),
            // Another AlephBFT message.
            aleph(vec![0, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            P2PMessage::SessionIndex(5).consensus_encode_to_vec(),
        ] {
            let frame = encode(message.clone());

            assert_eq!(frame[0], PLAIN);
            assert_eq!(frame[1..], message);
            assert_eq!(decode(&frame).unwrap(), message);
        }
    }

    #[test]
    fn every_message_survives_the_round_trip() {
        // Whatever a guardian sends, the peer reads back the same bytes: a
        // message that only looks like a unit must not come back altered.
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let unit = aleph(new_unit(3, 10, &[0], 1234));
        for _ in 0..20_000 {
            let mut message = unit.clone();
            for _ in 0..rng.gen_range(1..4) {
                let at = rng.gen_range(0..message.len());
                message[at] = rng.r#gen();
            }
            message.truncate(rng.gen_range(message.len() - 4..=message.len()));

            assert_eq!(decode(&encode(message.clone())).unwrap(), message);
        }
    }

    #[test]
    fn malformed_frames_are_rejected() {
        assert!(decode(&[]).is_err());
        assert!(decode(&[2, 0]).is_err());
        let frame = encode(aleph(new_unit(9, 10, &[0], 300)));
        // Without its one byte of unit data.
        assert!(decode(&frame[..frame.len() - 1]).is_err());
        // Cut inside the hash.
        assert!(decode(&frame[..20]).is_err());
    }
}
