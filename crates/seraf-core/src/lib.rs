//! Shared types for Seraf: variable names, scopes and errors.
//!
//! This crate is used by both the server (`serafd`) and the CLI (`seraf`),
//! so the rules defined here are enforced identically on both sides.

use std::fmt;
use std::str::FromStr;

/// Maximum length of a variable name, in bytes.
pub const MAX_NAME_LEN: usize = 128;

// Names are length-prefixed with a single byte in the store's encrypted-value format.
const _: () = assert!(MAX_NAME_LEN <= 255);

/// A validated variable name, such as `CRED_1` or `DB_PASSWORD`.
///
/// Names follow environment-variable rules so they can be exported as-is by
/// `seraf run`: ASCII letters, digits and `_`, not starting with a digit.
/// The convention is `UPPER_SNAKE_CASE`, but lowercase is allowed. Names are
/// case-sensitive.
///
/// ```
/// use seraf_core::VariableName;
///
/// let name: VariableName = "CRED_1".parse()?;
/// assert_eq!(name.as_str(), "CRED_1");
/// assert!("1_CRED".parse::<VariableName>().is_err());
/// # Ok::<(), seraf_core::NameError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VariableName(String);

impl VariableName {
    /// Validates `name` and wraps it.
    ///
    /// # Errors
    ///
    /// Returns a [`NameError`] if the name is empty, longer than
    /// [`MAX_NAME_LEN`], starts with something other than an ASCII letter or
    /// `_`, or contains a character other than ASCII letters, digits and `_`.
    pub fn new(name: impl Into<String>) -> Result<Self, NameError> {
        let name = name.into();
        validate(&name)?;
        Ok(Self(name))
    }

    /// Returns the name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate(name: &str) -> Result<(), NameError> {
    if name.is_empty() {
        return Err(NameError::Empty);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(NameError::TooLong { len: name.len() });
    }
    for (index, ch) in name.chars().enumerate() {
        let allowed = if index == 0 {
            ch.is_ascii_alphabetic() || ch == '_'
        } else {
            ch.is_ascii_alphanumeric() || ch == '_'
        };
        if !allowed {
            return Err(NameError::InvalidChar { ch, index });
        }
    }
    Ok(())
}

impl fmt::Display for VariableName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for VariableName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for VariableName {
    type Err = NameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for VariableName {
    type Error = NameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Why a string is not a valid [`VariableName`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameError {
    /// The name is empty.
    Empty,
    /// The name is longer than [`MAX_NAME_LEN`] bytes.
    TooLong {
        /// Actual length in bytes.
        len: usize,
    },
    /// The name contains a character that is not allowed at that position.
    InvalidChar {
        /// The offending character.
        ch: char,
        /// Position of the character (0-based, in characters).
        index: usize,
    },
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("variable name must not be empty"),
            Self::TooLong { len } => write!(
                f,
                "variable name is {len} bytes long; the maximum is {MAX_NAME_LEN}"
            ),
            Self::InvalidChar { ch, index: 0 } => write!(
                f,
                "variable name must start with a letter or '_', not {ch:?}"
            ),
            Self::InvalidChar { ch, index } => write!(
                f,
                "variable name contains {ch:?} at position {index}; only letters, digits and '_' are allowed"
            ),
        }
    }
}

impl std::error::Error for NameError {}

/// Where a variable is defined, from least to most specific.
///
/// When the same name exists in several scopes, the most specific one wins:
/// [`Scope::Deployment`] > [`Scope::Repository`] > [`Scope::Workspace`].
/// The derived ordering follows this precedence, so `max()` picks the winner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// Visible to every repository and environment.
    Workspace,
    /// Visible to one repository, in all of its environments.
    Repository,
    /// Visible to one repository in one deployment environment.
    Deployment,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_names() {
        for name in ["CRED_1", "DB_PASSWORD", "_PRIVATE", "a", "log_level", "X9"] {
            assert!(VariableName::new(name).is_ok(), "{name} should be valid");
        }
    }

    #[test]
    fn accepts_maximum_length() {
        let name = "A".repeat(MAX_NAME_LEN);
        assert!(VariableName::new(name).is_ok());
    }

    #[test]
    fn rejects_empty() {
        assert_eq!(VariableName::new(""), Err(NameError::Empty));
    }

    #[test]
    fn rejects_too_long() {
        let name = "A".repeat(MAX_NAME_LEN + 1);
        assert_eq!(
            VariableName::new(name),
            Err(NameError::TooLong {
                len: MAX_NAME_LEN + 1
            })
        );
    }

    #[test]
    fn rejects_leading_digit() {
        assert_eq!(
            VariableName::new("1CRED"),
            Err(NameError::InvalidChar { ch: '1', index: 0 })
        );
    }

    #[test]
    fn rejects_invalid_characters() {
        for (name, ch, index) in [
            ("DB-PASSWORD", '-', 2),
            ("DB PASSWORD", ' ', 2),
            ("API.TOKEN", '.', 3),
            ("ŞİFRE", 'Ş', 0),
            ("CRED$", '$', 4),
        ] {
            assert_eq!(
                VariableName::new(name),
                Err(NameError::InvalidChar { ch, index }),
                "{name}"
            );
        }
    }

    #[test]
    fn parses_and_displays_unchanged() {
        let name: VariableName = "CRED_1".parse().unwrap();
        assert_eq!(name.to_string(), "CRED_1");
        assert_eq!(name.as_ref(), "CRED_1");
    }

    #[test]
    fn names_are_case_sensitive() {
        let upper = VariableName::new("TOKEN").unwrap();
        let lower = VariableName::new("token").unwrap();
        assert_ne!(upper, lower);
    }

    #[test]
    fn error_messages_are_readable() {
        assert_eq!(
            NameError::InvalidChar { ch: '1', index: 0 }.to_string(),
            "variable name must start with a letter or '_', not '1'"
        );
        assert_eq!(
            NameError::InvalidChar { ch: '-', index: 2 }.to_string(),
            "variable name contains '-' at position 2; only letters, digits and '_' are allowed"
        );
    }

    #[test]
    fn most_specific_scope_wins() {
        let scopes = [Scope::Repository, Scope::Deployment, Scope::Workspace];
        assert_eq!(scopes.into_iter().max(), Some(Scope::Deployment));
        assert!(Scope::Repository > Scope::Workspace);
    }
}
