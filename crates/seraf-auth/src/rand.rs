//! Operating-system randomness.

use zeroize::Zeroizing;

/// The operating system's random number generator failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the operating system random number generator failed")]
pub struct RandomError;

/// Fills a fresh zeroizing array with random bytes.
pub(crate) fn bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, RandomError> {
    let mut out = Zeroizing::new([0_u8; N]);
    getrandom::fill(&mut *out).map_err(|_| RandomError)?;
    Ok(out)
}
