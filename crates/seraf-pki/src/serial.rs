//! Certificate serial numbers: 16 random bytes, the first in `0x40..=0x7f`.

use std::fmt;

use crate::error::PkiError;

/// A certificate serial number. Always 16 bytes, always positive.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Serial([u8; 16]);

impl Serial {
    /// Draws a new serial from the system random number generator.
    ///
    /// # Errors
    ///
    /// [`PkiError::Random`] if no random bytes are available.
    pub fn generate() -> Result<Self, PkiError> {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| PkiError::Random)?;
        Ok(Self::from_random(bytes))
    }

    /// Builds a serial from random bytes, forcing the first byte into `0x40..=0x7f`
    /// (126 random bits, never zero, never negative, never shortened).
    #[must_use]
    pub const fn from_random(mut bytes: [u8; 16]) -> Self {
        bytes[0] = 0x40 | (bytes[0] & 0x3f);
        Self(bytes)
    }

    /// Reads a serial back from the 16 stored bytes; `None` unless it has the shape
    /// [`Self::from_random`] produces.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; 16] = bytes.try_into().ok()?;
        matches!(arr[0], 0x40..=0x7f).then_some(Self(arr))
    }

    /// The 16 serial bytes, as stored in the certificate.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Serial({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_byte_is_forced_into_range() {
        for first in 0..=255_u8 {
            let mut bytes = [0xff_u8; 16];
            bytes[0] = first;
            let s = Serial::from_random(bytes);
            assert!((0x40..=0x7f).contains(&s.as_bytes()[0]));
            assert_eq!(&s.as_bytes()[1..], &[0xff; 15]);
        }
    }

    #[test]
    fn from_bytes_is_strict() {
        assert!(Serial::from_bytes(&[0x40; 16]).is_some());
        assert!(Serial::from_bytes(&[0x7f; 16]).is_some());
        assert!(Serial::from_bytes(&[0x3f; 16]).is_none());
        assert!(Serial::from_bytes(&[0x80; 16]).is_none());
        assert!(Serial::from_bytes(&[0x40; 15]).is_none());
        assert!(Serial::from_bytes(&[0x40; 20]).is_none());
    }

    #[test]
    fn displays_as_hex() {
        assert_eq!(
            Serial::from_random([0x12; 16]).to_string(),
            "52121212121212121212121212121212"
        );
    }
}
