//! The operating system's random source, and the one-shot source that
//! hands 32 chosen bytes to ML-DSA signing.

use core::fmt;

use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroize;

use crate::IdentityError;

/// Fills `dest` from the operating system's random source (S17).
///
/// An error from the source fails the operation that asked; nothing falls
/// back to another source.
pub fn fill_random(dest: &mut [u8]) -> Result<(), IdentityError> {
    getrandom::fill(dest).map_err(|_| IdentityError::RandomSource)
}

/// Returns 32 bytes from the operating system's random source.
pub(crate) fn random_32() -> Result<[u8; 32], IdentityError> {
    let mut bytes = [0_u8; 32];
    fill_random(&mut bytes)?;
    Ok(bytes)
}

/// A source that yields one block of 32 bytes, once, and fails every other
/// request.
///
/// ML-DSA signing asks its source for exactly the 32 bytes `rnd` of FIPS
/// 204 (ML-DSA.Sign, line 5) and for nothing else. Handing it a source
/// that can give nothing more makes the bytes that went into a signature
/// the ones the caller chose: fresh bytes from the operating system for a
/// hedged signature, 32 zero bytes for the deterministic variant that the
/// test vectors use.
pub(crate) struct OneShot {
    bytes: [u8; 32],
    used: bool,
}

impl OneShot {
    pub(crate) const fn new(bytes: [u8; 32]) -> Self {
        Self { bytes, used: false }
    }
}

impl Drop for OneShot {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// The error of a request that [`OneShot`] cannot serve.
#[derive(Debug)]
pub(crate) struct Exhausted;

impl fmt::Display for Exhausted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("one-shot random source exhausted")
    }
}

impl core::error::Error for Exhausted {}

impl TryRng for OneShot {
    type Error = Exhausted;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(Exhausted)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(Exhausted)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        if self.used || dst.len() != self.bytes.len() {
            return Err(Exhausted);
        }
        dst.copy_from_slice(&self.bytes);
        self.bytes.zeroize();
        self.used = true;
        Ok(())
    }
}

impl TryCryptoRng for OneShot {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_shot_yields_its_bytes_once() {
        let mut source = OneShot::new([7; 32]);
        let mut out = [0_u8; 32];
        source.try_fill_bytes(&mut out).unwrap();
        assert_eq!(out, [7; 32]);
        assert!(source.try_fill_bytes(&mut out).is_err());
    }

    #[test]
    fn one_shot_refuses_any_other_request() {
        let mut source = OneShot::new([7; 32]);
        assert!(source.try_fill_bytes(&mut [0_u8; 31]).is_err());
        assert!(source.try_fill_bytes(&mut [0_u8; 33]).is_err());
        assert!(source.try_next_u32().is_err());
        assert!(source.try_next_u64().is_err());
        // A refused request does not use up the bytes.
        let mut out = [0_u8; 32];
        source.try_fill_bytes(&mut out).unwrap();
        assert_eq!(out, [7; 32]);
    }

    #[test]
    fn the_operating_system_source_fills() {
        let a = random_32().unwrap();
        let b = random_32().unwrap();
        assert_ne!(a, b);
    }
}
