//! Shared types for Seraf: variable names, scopes, identities and errors.
//!
//! This crate is used by both the server (`serafd`) and the CLI (`seraf`),
//! so the rules defined here are enforced identically on both sides.

use std::fmt;
use std::str::FromStr;

use zeroize::Zeroizing;

mod marks;
mod note;
mod value_format;

pub use marks::is_hidden_mark;
pub use note::{MAX_NOTE_CHARS, Note, NoteError, StoredNote, escape_for_terminal};

pub use value_format::{
    Checked, FileName, FileNameError, FormatChangeError, MAX_FILE_BYTES, MAX_FILE_NAME_LEN,
    Normalized, UnknownFormat, ValueFormat, ValueRuleError, Warning, Warnings, check_new_value,
    count_lines, has_line_break, inspect_kept,
};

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
/// [`Scope::Environment`] > [`Scope::Repository`] > [`Scope::Global`].
/// The derived ordering follows this precedence, so `max()` picks the winner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// Visible to every repository and environment.
    Global,
    /// Visible to one repository, in all of its environments.
    Repository,
    /// Visible to one repository in one environment.
    Environment,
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
    /// A validated environment name, such as `production`.
    ///
    /// Same character rules as [`RepositorySlug`], at most
    /// [`MAX_ENVIRONMENT_LEN`] bytes.
    EnvironmentName, MAX_ENVIRONMENT_LEN
}

/// Longest OIDC issuer name, preset name or trigger.
pub const MAX_OIDC_NAME_LEN: usize = 64;

identifier! {
    /// The name an operator gives an OIDC issuer, such as `github`.
    ///
    /// Same character rules as [`RepositorySlug`], at most [`MAX_OIDC_NAME_LEN`] bytes.
    OidcIssuerName, MAX_OIDC_NAME_LEN
}

identifier! {
    /// The name of a built-in issuer preset, such as `github-actions`.
    ///
    /// Same character rules as [`RepositorySlug`], at most [`MAX_OIDC_NAME_LEN`] bytes.
    OidcPresetName, MAX_OIDC_NAME_LEN
}

identifier! {
    /// The name of an event that started a job, such as `push` or `workflow_dispatch`.
    ///
    /// Same character rules as [`RepositorySlug`], at most [`MAX_OIDC_NAME_LEN`] bytes.
    OidcTrigger, MAX_OIDC_NAME_LEN
}

/// Why an identity value was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    /// Not a lowercase UUID version 4.
    InvalidId,
    /// Not `runner`, `personal` or `job`.
    InvalidKind,
    /// Not 1 to 64 characters of `[A-Za-z0-9][A-Za-z0-9._-]*`.
    InvalidName,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidId => "the identity id is not a lowercase UUID v4",
            Self::InvalidKind => "the identity kind is not known",
            Self::InvalidName => "the identity name is not valid",
        })
    }
}

impl std::error::Error for IdentityError {}

/// The operating system could not provide random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomUnavailable;

impl fmt::Display for RandomUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the operating system could not provide random bytes")
    }
}

impl std::error::Error for RandomUnavailable {}

/// A random identity id, shown as a lowercase UUID version 4.
///
/// ```
/// use seraf_core::IdentityId;
///
/// let id: IdentityId = "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d".parse()?;
/// assert_eq!(id.to_string(), "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d");
/// assert!("0B9E5C6A-3F0E-4D8E-9A51-7A3C2F1E4B6D".parse::<IdentityId>().is_err());
/// # Ok::<(), seraf_core::IdentityError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentityId([u8; 16]);

impl IdentityId {
    /// Draws a new id from the system random number generator.
    ///
    /// # Errors
    ///
    /// [`RandomUnavailable`] if no random bytes are available.
    pub fn generate() -> Result<Self, RandomUnavailable> {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| RandomUnavailable)?;
        Ok(Self::from_random(bytes))
    }

    /// Builds an id from random bytes by setting the UUID version (4) and variant bits.
    #[must_use]
    pub const fn from_random(mut bytes: [u8; 16]) -> Self {
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    /// Reads a stored id back.
    ///
    /// # Errors
    ///
    /// [`IdentityError::InvalidId`] unless the bytes carry the UUID v4 bits.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, IdentityError> {
        if bytes[6] >> 4 == 4 && bytes[8] >> 6 == 0b10 {
            Ok(Self(bytes))
        } else {
            Err(IdentityError::InvalidId)
        }
    }

    /// The 16 id bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl fmt::Display for IdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for IdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityId({self})")
    }
}

impl FromStr for IdentityId {
    type Err = IdentityError;

    /// Strict: 36 characters, lowercase hex, hyphens at 8, 13, 18 and 23, version 4,
    /// variant 10xx. Nothing before or after.
    fn from_str(s: &str) -> Result<Self, IdentityError> {
        let b = s.as_bytes();
        if b.len() != 36 {
            return Err(IdentityError::InvalidId);
        }
        let mut nibbles = Vec::with_capacity(32);
        for (i, &c) in b.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != b'-' {
                    return Err(IdentityError::InvalidId);
                }
            } else {
                nibbles.push(match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => c - b'a' + 10,
                    _ => return Err(IdentityError::InvalidId),
                });
            }
        }
        let mut out = [0_u8; 16];
        for (slot, pair) in out.iter_mut().zip(nibbles.as_chunks::<2>().0) {
            *slot = (pair[0] << 4) | pair[1];
        }
        Self::from_bytes(out)
    }
}

/// What kind of party an identity is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdentityKind {
    /// A CI runner.
    Runner,
    /// A person using the CLI.
    Personal,
    /// A CI job that proves itself with a signed identity token, not a certificate.
    Job,
}

impl IdentityKind {
    /// The name used in the identity URI.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Runner => "runner",
            Self::Personal => "personal",
            Self::Job => "job",
        }
    }

    /// Whether identities of this kind hold a client certificate. A job never does.
    #[must_use]
    pub const fn has_certificate(self) -> bool {
        match self {
            Self::Runner | Self::Personal => true,
            Self::Job => false,
        }
    }

    /// The code stored in the database and bound into MACs: 1, 2 or 3.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Runner => 1,
            Self::Personal => 2,
            Self::Job => 3,
        }
    }

    /// Reads a stored code back.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Runner),
            2 => Some(Self::Personal),
            3 => Some(Self::Job),
            _ => None,
        }
    }
}

impl fmt::Display for IdentityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IdentityKind {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, IdentityError> {
        match s {
            "runner" => Ok(Self::Runner),
            "personal" => Ok(Self::Personal),
            "job" => Ok(Self::Job),
            _ => Err(IdentityError::InvalidKind),
        }
    }
}

/// A display name: 1 to 64 characters of `[A-Za-z0-9][A-Za-z0-9._-]*`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentityName(String);

impl IdentityName {
    /// Longest name.
    pub const MAX_LEN: usize = 64;

    /// Validates a name.
    ///
    /// # Errors
    ///
    /// [`IdentityError::InvalidName`] if the name breaks the rules above.
    pub fn new(name: &str) -> Result<Self, IdentityError> {
        let mut chars = name.bytes();
        let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
        let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
        if first_ok && rest_ok && name.len() <= Self::MAX_LEN {
            Ok(Self(name.to_owned()))
        } else {
            Err(IdentityError::InvalidName)
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IdentityName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a request asks for: a repository and, optionally, an environment.
///
/// The context is the caller's claim (ADR 0017, ADR 0019): it only chooses among what
/// the caller's access rules allow.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Context {
    /// The repository; required.
    pub repository: RepositorySlug,
    /// The environment, if any.
    pub environment: Option<EnvironmentName>,
}

impl fmt::Display for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.environment {
            Some(env) => write!(f, "repository `{}`, environment `{env}`", self.repository),
            None => write!(f, "repository `{}` (no environment)", self.repository),
        }
    }
}

/// `YYYY-MM-DD HH:MM` in UTC. No time crate: the civil date comes from the day count.
#[must_use]
pub fn format_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        rest / 3600,
        rest % 3600 / 60
    )
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ID: &str = "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d";

    #[test]
    fn identity_id_round_trip_and_version_bits() {
        let id: IdentityId = ID.parse().unwrap();
        assert_eq!(id.to_string(), ID);
        let random = IdentityId::from_random([0xff; 16]);
        let text = random.to_string();
        assert_eq!(&text[14..15], "4");
        assert!(matches!(&text[19..20], "8" | "9" | "a" | "b"));
        assert_eq!(text.parse::<IdentityId>().unwrap(), random);
        assert_eq!(IdentityId::from_bytes(id.to_bytes()), Ok(id));
        assert!(IdentityId::from_bytes([0; 16]).is_err());
        let fresh = IdentityId::generate().unwrap();
        assert_eq!(fresh.to_string().parse::<IdentityId>().unwrap(), fresh);
    }

    #[test]
    fn identity_id_parsing_is_strict() {
        for bad in [
            "",
            &ID.to_uppercase(),
            "0b9e5c6a-3f0e-1d8e-9a51-7a3c2f1e4b6d",
            "0b9e5c6a-3f0e-4d8e-7a51-7a3c2f1e4b6d",
            "0b9e5c6a3f0e4d8e9a517a3c2f1e4b6d",
            &format!("{ID}0"),
            &format!("{ID}/"),
            &format!(" {ID}"),
            "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6%",
            "0b9e5c6a_3f0e-4d8e-9a51-7a3c2f1e4b6d",
        ] {
            assert!(bad.parse::<IdentityId>().is_err(), "{bad}");
        }
    }

    #[test]
    fn identity_kinds() {
        assert_eq!("runner".parse(), Ok(IdentityKind::Runner));
        assert_eq!("personal".parse(), Ok(IdentityKind::Personal));
        assert!("Runner".parse::<IdentityKind>().is_err());
        assert_eq!(IdentityKind::Runner.code(), 1);
        assert_eq!(IdentityKind::Personal.code(), 2);
        assert_eq!(IdentityKind::from_code(2), Some(IdentityKind::Personal));
        assert_eq!(IdentityKind::from_code(3), Some(IdentityKind::Job));
        assert_eq!(IdentityKind::from_code(0), None);
        assert_eq!(IdentityKind::from_code(4), None);
        assert_eq!("job".parse(), Ok(IdentityKind::Job));
        assert_eq!(IdentityKind::Job.code(), 3);
        assert_eq!(IdentityKind::Job.as_str(), "job");
        assert_eq!(IdentityKind::Personal.to_string(), "personal");
        assert!(IdentityKind::Runner.has_certificate());
        assert!(IdentityKind::Personal.has_certificate());
        assert!(!IdentityKind::Job.has_certificate());
    }

    #[test]
    fn oidc_names() {
        assert!(OidcIssuerName::new("github").is_ok());
        assert!(OidcPresetName::new("github-actions").is_ok());
        assert!(OidcTrigger::new("workflow_dispatch").is_ok());
        for bad in ["", "-a", "a b", "a/b", "\u{e9}", &"x".repeat(65)] {
            assert!(OidcIssuerName::new(bad).is_err(), "{bad}");
            assert!(OidcPresetName::new(bad).is_err(), "{bad}");
            assert!(OidcTrigger::new(bad).is_err(), "{bad}");
        }
        assert!(OidcTrigger::new("x".repeat(64)).is_ok());
    }

    #[test]
    fn identity_names() {
        for ok in ["a", "runner-01", "A.b_c-d", &"x".repeat(64)] {
            assert!(IdentityName::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-a",
            ".a",
            "_a",
            "a b",
            "a/b",
            "\u{e9}",
            &"x".repeat(65),
            "a\n",
        ] {
            assert!(IdentityName::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn contexts_are_described_in_words() {
        let repo = RepositorySlug::new("web").unwrap();
        let both = Context {
            repository: repo.clone(),
            environment: Some(EnvironmentName::new("prod").unwrap()),
        };
        assert_eq!(both.to_string(), "repository `web`, environment `prod`");
        let only = Context {
            repository: repo,
            environment: None,
        };
        assert_eq!(only.to_string(), "repository `web` (no environment)");
    }

    #[test]
    fn times_are_formatted_in_utc() {
        assert_eq!(format_utc(0), "1970-01-01 00:00");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00");
        assert_eq!(
            format_utc(951_782_400 + 86_400 + 3600 * 23 + 60 * 59 + 59),
            "2000-03-01 23:59"
        );
        assert_eq!(format_utc(1_797_424_496), "2026-12-16 12:34");
        assert_eq!(format_utc(-1), "1969-12-31 23:59");
        assert_eq!(format_utc(1_798_761_599), "2026-12-31 23:59");
    }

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
        let scopes = [Scope::Repository, Scope::Environment, Scope::Global];
        assert_eq!(scopes.into_iter().max(), Some(Scope::Environment));
        assert!(Scope::Repository > Scope::Global);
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
