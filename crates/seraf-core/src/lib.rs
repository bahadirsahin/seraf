//! Shared types for Seraf: variable names, scopes and errors.
//!
//! This crate is used by both the server (`serafd`) and the CLI (`seraf`),
//! so the rules defined here are enforced identically on both sides.

use std::fmt;
use std::str::FromStr;

use zeroize::Zeroizing;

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

/// Maximum length of a repository slug, in bytes.
pub const MAX_SLUG_LEN: usize = 128;

/// Maximum length of an environment name, in bytes.
pub const MAX_ENVIRONMENT_LEN: usize = 64;

/// Maximum length of a variable value, in bytes.
pub const MAX_VALUE_LEN: usize = 65_536;

/// Why a string is not a valid [`RepositorySlug`] or [`EnvironmentName`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentifierError {
    /// The identifier is empty.
    Empty,
    /// The identifier is longer than the maximum.
    TooLong {
        /// Actual length in bytes.
        len: usize,
        /// Maximum length in bytes.
        max: usize,
    },
    /// The identifier contains a character that is not allowed at that position.
    InvalidChar {
        /// The offending character.
        ch: char,
        /// Position of the character (0-based, in characters).
        index: usize,
    },
}

impl fmt::Display for IdentifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("identifier must not be empty"),
            Self::TooLong { len, max } => {
                write!(f, "identifier is {len} bytes long; the maximum is {max}")
            }
            Self::InvalidChar { ch, index: 0 } => {
                write!(
                    f,
                    "identifier must start with a letter or digit, not {ch:?}"
                )
            }
            Self::InvalidChar { ch, index } => write!(
                f,
                "identifier contains {ch:?} at position {index}; only letters, digits, '.', '_' and '-' are allowed"
            ),
        }
    }
}

impl std::error::Error for IdentifierError {}

/// Letters, digits, `.`, `_` and `-`; the first character is a letter or digit.
fn validate_identifier(s: &str, max: usize) -> Result<(), IdentifierError> {
    if s.is_empty() {
        return Err(IdentifierError::Empty);
    }
    if s.len() > max {
        return Err(IdentifierError::TooLong { len: s.len(), max });
    }
    for (index, ch) in s.chars().enumerate() {
        let allowed = if index == 0 {
            ch.is_ascii_alphanumeric()
        } else {
            ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-')
        };
        if !allowed {
            return Err(IdentifierError::InvalidChar { ch, index });
        }
    }
    Ok(())
}

macro_rules! identifier {
    ($(#[$meta:meta])* $name:ident, $max:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// Validates `value` and wraps it.
            ///
            /// # Errors
            ///
            /// Returns an [`IdentifierError`] if the value is empty, too long,
            /// starts with something other than an ASCII letter or digit, or
            /// contains a character other than ASCII letters, digits, `.`, `_`
            /// and `-`.
            pub fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
                let value = value.into();
                validate_identifier(&value, $max)?;
                Ok(Self(value))
            }

            /// Returns the value as a string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = IdentifierError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdentifierError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }
    };
}

identifier! {
    /// A validated repository slug, such as `web-app`.
    ///
    /// 1 to [`MAX_SLUG_LEN`] bytes of ASCII letters, digits, `.`, `_` and `-`,
    /// starting with a letter or digit. Case-sensitive.
    ///
    /// ```
    /// use seraf_core::RepositorySlug;
    ///
    /// assert!("web-app".parse::<RepositorySlug>().is_ok());
    /// assert!("-web".parse::<RepositorySlug>().is_err());
    /// ```
    RepositorySlug, MAX_SLUG_LEN
}

identifier! {
    /// A validated deployment environment name, such as `production`.
    ///
    /// Same character rules as [`RepositorySlug`], at most
    /// [`MAX_ENVIRONMENT_LEN`] bytes.
    EnvironmentName, MAX_ENVIRONMENT_LEN
}

/// Why a string is not a valid [`SecretValue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueError {
    /// The value is longer than [`MAX_VALUE_LEN`] bytes.
    TooLong {
        /// Actual length in bytes.
        len: usize,
    },
    /// The value contains a NUL character.
    ContainsNul,
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { len } => write!(
                f,
                "value is {len} bytes long; the maximum is {MAX_VALUE_LEN}"
            ),
            Self::ContainsNul => f.write_str("value must not contain NUL characters"),
        }
    }
}

impl std::error::Error for ValueError {}

/// A variable value: UTF-8, no NUL characters, at most [`MAX_VALUE_LEN`]
/// bytes (empty is allowed). Zeroized on drop.
///
/// There is no `Clone` or `Display`, and `Debug` is redacted, so a value does
/// not end up in logs by accident.
///
/// ```
/// use seraf_core::SecretValue;
///
/// let v = SecretValue::new("hunter2".to_owned())?;
/// assert_eq!(v.expose_secret(), "hunter2");
/// assert_eq!(format!("{v:?}"), "SecretValue([REDACTED])");
/// # Ok::<(), seraf_core::ValueError>(())
/// ```
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    /// Validates `value` and wraps it.
    ///
    /// The string is wrapped before it is checked, so it is zeroized on the
    /// error path too.
    ///
    /// # Errors
    ///
    /// [`ValueError::TooLong`] or [`ValueError::ContainsNul`].
    pub fn new(value: String) -> Result<Self, ValueError> {
        let value = Zeroizing::new(value);
        if value.len() > MAX_VALUE_LEN {
            return Err(ValueError::TooLong { len: value.len() });
        }
        if value.contains('\0') {
            return Err(ValueError::ContainsNul);
        }
        Ok(Self(value))
    }

    /// The value. Handle with care.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the value is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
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

    #[test]
    fn identifiers_accept_valid_values() {
        for s in ["web-app", "a", "my.repo_2", "9lives", "A-b.c_d"] {
            assert!(RepositorySlug::new(s).is_ok(), "{s}");
            assert!(EnvironmentName::new(s).is_ok(), "{s}");
        }
    }

    #[test]
    fn identifiers_enforce_their_limits() {
        assert!(RepositorySlug::new("a".repeat(MAX_SLUG_LEN)).is_ok());
        assert_eq!(
            RepositorySlug::new("a".repeat(MAX_SLUG_LEN + 1)),
            Err(IdentifierError::TooLong {
                len: MAX_SLUG_LEN + 1,
                max: MAX_SLUG_LEN
            })
        );
        assert!(EnvironmentName::new("a".repeat(MAX_ENVIRONMENT_LEN)).is_ok());
        assert_eq!(
            EnvironmentName::new("a".repeat(MAX_ENVIRONMENT_LEN + 1)),
            Err(IdentifierError::TooLong {
                len: MAX_ENVIRONMENT_LEN + 1,
                max: MAX_ENVIRONMENT_LEN
            })
        );
        assert_eq!(RepositorySlug::new(""), Err(IdentifierError::Empty));
    }

    #[test]
    fn identifiers_reject_bad_characters() {
        for (s, ch, index) in [
            ("-web", '-', 0),
            (".web", '.', 0),
            ("_web", '_', 0),
            ("we b", ' ', 2),
            ("a/b", '/', 1),
            ("ş", 'ş', 0),
            ("ab\0", '\0', 2),
        ] {
            assert_eq!(
                EnvironmentName::new(s),
                Err(IdentifierError::InvalidChar { ch, index }),
                "{s:?}"
            );
        }
    }

    #[test]
    fn identifiers_are_case_sensitive_and_display_unchanged() {
        let a: RepositorySlug = "Web".parse().unwrap();
        let b: RepositorySlug = "web".parse().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.to_string(), "Web");
        assert_eq!(a.as_ref(), "Web");
    }

    #[test]
    fn identifier_error_messages_are_readable() {
        assert_eq!(
            IdentifierError::InvalidChar { ch: '-', index: 0 }.to_string(),
            "identifier must start with a letter or digit, not '-'"
        );
        assert_eq!(
            IdentifierError::Empty.to_string(),
            "identifier must not be empty"
        );
    }

    #[test]
    fn secret_value_accepts_empty_unicode_and_the_maximum() {
        assert!(SecretValue::new(String::new()).unwrap().is_empty());
        let v = SecretValue::new("s3cr3t-ş".to_owned()).unwrap();
        assert_eq!(v.expose_secret(), "s3cr3t-ş");
        assert_eq!(v.len(), 9);
        assert!(SecretValue::new("a".repeat(MAX_VALUE_LEN)).is_ok());
    }

    #[test]
    fn secret_value_rejects_too_long_and_nul() {
        assert_eq!(
            SecretValue::new("a".repeat(MAX_VALUE_LEN + 1)).unwrap_err(),
            ValueError::TooLong {
                len: MAX_VALUE_LEN + 1
            }
        );
        assert_eq!(
            SecretValue::new("a\0b".to_owned()).unwrap_err(),
            ValueError::ContainsNul
        );
    }

    #[test]
    fn secret_value_debug_is_redacted() {
        let v = SecretValue::new("hunter2".to_owned()).unwrap();
        let shown = format!("{v:?}");
        assert_eq!(shown, "SecretValue([REDACTED])");
        assert!(!shown.contains("hunter2"));
    }
}
