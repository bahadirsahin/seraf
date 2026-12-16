//! Temporary passwords: 24 Crockford base32 characters (120 bits).

use std::fmt;

use zeroize::Zeroizing;

use crate::consts::TEMP_PASSWORD_CHARS;
use crate::crockford;
use crate::rand::{self, RandomError};

/// A freshly generated temporary password. Printed once; never cloned or logged.
pub struct TempPassword(Zeroizing<String>);

impl TempPassword {
    /// Generates a new password from the OS random number generator.
    pub fn generate() -> Result<Self, RandomError> {
        let raw = rand::bytes::<15>()?;
        Ok(Self(Zeroizing::new(crockford::encode(&*raw))))
    }

    /// The 24 characters without separators; this is what gets hashed.
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TempPassword {
    /// Six groups of four, separated by `-`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_assert_eq!(self.0.len(), TEMP_PASSWORD_CHARS);
        f.write_str(&crockford::group(&self.0))
    }
}

impl fmt::Debug for TempPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TempPassword(..)")
    }
}
