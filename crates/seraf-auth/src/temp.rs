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

    /// Six groups of four separated by `-`, in zeroizing memory and built without a plain
    /// temporary copy. This is the form to print.
    #[must_use]
    pub fn grouped(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(TEMP_PASSWORD_CHARS + 5));
        // Writing to a String cannot fail.
        let _ = write_grouped(&mut *out, &self.0);
        out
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
        write_grouped(f, &self.0)
    }
}

/// Writes `s` in fours separated by `-`, character by character.
fn write_grouped(out: &mut impl fmt::Write, s: &str) -> fmt::Result {
    for (i, c) in s.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.write_char('-')?;
        }
        out.write_char(c)?;
    }
    Ok(())
}

impl fmt::Debug for TempPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TempPassword(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouped_is_six_groups_of_four_and_matches_display() {
        let temp = TempPassword::generate().unwrap();
        let grouped = temp.grouped();
        assert_eq!(grouped.as_str(), temp.to_string());
        let groups: Vec<&str> = grouped.split('-').collect();
        assert_eq!(groups.len(), 6);
        assert!(groups.iter().all(|g| g.len() == 4));
        assert_eq!(groups.concat(), temp.canonical());
        assert_eq!(grouped.as_str(), crockford::group(temp.canonical()));
    }
}
