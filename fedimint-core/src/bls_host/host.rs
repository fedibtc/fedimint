use std::sync::OnceLock;

/// Does operation `op` on the input. `None` if the input is not valid, or a
/// check fails.
pub type Run = fn(op: u32, input: &[u8]) -> Option<Vec<u8>>;
pub(super) static RUN: OnceLock<Run> = OnceLock::new();

/// `None` if nobody offered to do this. Otherwise whether it succeeded.
pub fn call<const N: usize>(op: u32, parts: &[&[u8]]) -> Option<(bool, [u8; N])> {
    let out = RUN.get()?(op, &parts.concat());
    let ok = out.is_some();
    let out = out.unwrap_or_else(|| vec![0; N]);
    Some((
        ok,
        out.try_into().expect("the embedder returns the right size"),
    ))
}

// The embedder checked the point, or made it itself.
pub fn g1(b: &[u8; 96]) -> super::G1Affine {
    super::G1Affine::from_uncompressed_unchecked(b).expect("the embedder returns a point")
}

pub fn g2(b: &[u8; 192]) -> super::G2Affine {
    super::G2Affine::from_uncompressed_unchecked(b).expect("the embedder returns a point")
}
