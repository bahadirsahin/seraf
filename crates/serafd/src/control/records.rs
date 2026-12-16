//! The structured bodies of the answers (control protocol version 4).
//!
//! Lists start with a count (u32 big-endian) and are refused if the body cannot hold
//! that many entries. Names are `lp8` (a one-byte length), times are `i64` Unix seconds,
//! and an absent time is written as zero with its flag clear. A decoder refuses unknown
//! flag bits, a time that is set without its flag, trailing bytes and anything that is
//! not valid UTF-8, so every body has exactly one encoding.
//!
//! | Body | Layout |
//! |---|---|
//! | identity list | count, then per identity: `lp8(name)`, kind, status, flags (1 verified, 2 expires, 4 enrolled, 8 seen, 16 certificate), then four `i64`: expiry, enrolment, last use, certificate end |
//! | rule list | count, then per rule: `lp8(identity)`, rule, verified |
//! | environment list | count, then per environment: `lp8(repository)`, `lp8(environment)`, verified |
//! | status | access state, generation (u64), CA state, `lp8(pin or reason)`, `not_after`, listening, reason |
//! | CA | `lp8(pin)`, `not_after` |
//! | token | `lp8(token text)`, `expires_at`, `lp8(pin)`, `lp8(first server name)` |
//! | rule change | change (0 added, 1 updated, 2 unchanged), warned (0 or 1) |
//! | generation | u64 |

use std::fmt;

use seraf_core::{EnvironmentName, IdentityKind, IdentityName, RepositorySlug};
use seraf_store::{IdentityStatus, Rule, RuleChange};
use zeroize::Zeroizing;

use super::protocol::{Cursor, ProtocolError, put_lp8, put_rule};

/// A body that does not parse, whatever the cursor called the problem.
fn bad<T>(result: Result<T, ProtocolError>) -> Result<T, ProtocolError> {
    result.map_err(|_| ProtocolError::BadBody)
}

fn put_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn get_i64(cursor: &mut Cursor<'_>) -> Result<i64, ProtocolError> {
    Ok(i64::from_be_bytes(cursor.array()?))
}

fn put_count(out: &mut Vec<u8>, count: usize) -> Result<(), ProtocolError> {
    let count = u32::try_from(count).map_err(|_| ProtocolError::BadBody)?;
    out.extend_from_slice(&count.to_be_bytes());
    Ok(())
}

/// Reads the count of a list and checks that the body can hold that many entries of at
/// least `min_entry` bytes, before anything is reserved.
fn get_count(body: &[u8], min_entry: usize) -> Result<(usize, Cursor<'_>), ProtocolError> {
    let (count, rest) = body
        .split_first_chunk::<4>()
        .ok_or(ProtocolError::BadBody)?;
    let count = usize::try_from(u32::from_be_bytes(*count)).map_err(|_| ProtocolError::BadBody)?;
    if count > rest.len() / min_entry {
        return Err(ProtocolError::BadBody);
    }
    Ok((count, Cursor { rest }))
}

fn get_bool(cursor: &mut Cursor<'_>) -> Result<bool, ProtocolError> {
    match bad(cursor.u8())? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ProtocolError::BadBody),
    }
}

fn get_text(cursor: &mut Cursor<'_>) -> Result<String, ProtocolError> {
    let bytes = bad(cursor.lp8())?;
    String::from_utf8(bytes.to_vec()).map_err(|_| ProtocolError::BadBody)
}

/// Cuts `text` to at most `max` bytes on a character boundary.
fn truncated(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

// ---------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------

/// One line of `identity ls`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityEntry {
    /// Its name.
    pub name: IdentityName,
    /// Runner or personal.
    pub kind: IdentityKind,
    /// Pending, active or revoked.
    pub status: IdentityStatus,
    /// Whether its row passed the integrity check.
    pub verified: bool,
    /// When it expires (personal identities).
    pub expires_at: Option<i64>,
    /// When it enrolled.
    pub enrolled_at: Option<i64>,
    /// When it was last used.
    pub last_seen_at: Option<i64>,
    /// When its current certificate expires.
    pub certificate_not_after: Option<i64>,
}

const IDENTITY_VERIFIED: u8 = 1;
const IDENTITY_EXPIRES: u8 = 2;
const IDENTITY_ENROLLED: u8 = 4;
const IDENTITY_SEEN: u8 = 8;
const IDENTITY_CERTIFICATE: u8 = 16;
const IDENTITY_FLAGS_MASK: u8 = 31;
/// The smallest entry: a one-character name, three bytes and four times.
const MIN_IDENTITY_ENTRY: usize = 2 + 3 + 32;

const fn status_code(status: IdentityStatus) -> u8 {
    match status {
        IdentityStatus::Pending => 1,
        IdentityStatus::Active => 2,
        IdentityStatus::Revoked => 3,
    }
}

const fn status_from_code(code: u8) -> Option<IdentityStatus> {
    match code {
        1 => Some(IdentityStatus::Pending),
        2 => Some(IdentityStatus::Active),
        3 => Some(IdentityStatus::Revoked),
        _ => None,
    }
}

/// Encodes the identity list.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] if there are more entries than a count can hold.
pub fn encode_identities(entries: &[IdentityEntry]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::with_capacity(4 + entries.len() * 48);
    put_count(&mut out, entries.len())?;
    for e in entries {
        put_lp8(&mut out, e.name.as_str().as_bytes())?;
        out.push(e.kind.code());
        out.push(status_code(e.status));
        let times = [
            (IDENTITY_EXPIRES, e.expires_at),
            (IDENTITY_ENROLLED, e.enrolled_at),
            (IDENTITY_SEEN, e.last_seen_at),
            (IDENTITY_CERTIFICATE, e.certificate_not_after),
        ];
        let mut flags = if e.verified { IDENTITY_VERIFIED } else { 0 };
        for (flag, time) in times {
            if time.is_some() {
                flags |= flag;
            }
        }
        out.push(flags);
        for (_, time) in times {
            put_i64(&mut out, time.unwrap_or(0));
        }
    }
    Ok(out)
}

/// Decodes the identity list.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] for anything malformed, including trailing bytes.
pub fn decode_identities(body: &[u8]) -> Result<Vec<IdentityEntry>, ProtocolError> {
    let (count, mut cursor) = get_count(body, MIN_IDENTITY_ENTRY)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let name = bad(cursor.identity())?;
        let kind = IdentityKind::from_code(bad(cursor.u8())?).ok_or(ProtocolError::BadBody)?;
        let status = status_from_code(bad(cursor.u8())?).ok_or(ProtocolError::BadBody)?;
        let flags = bad(cursor.u8())?;
        if flags & !IDENTITY_FLAGS_MASK != 0 {
            return Err(ProtocolError::BadBody);
        }
        let mut time = |flag: u8| -> Result<Option<i64>, ProtocolError> {
            let value = get_i64(&mut cursor)?;
            match (flags & flag != 0, value) {
                (true, v) => Ok(Some(v)),
                (false, 0) => Ok(None),
                (false, _) => Err(ProtocolError::BadBody),
            }
        };
        let expires_at = time(IDENTITY_EXPIRES)?;
        let enrolled_at = time(IDENTITY_ENROLLED)?;
        let last_seen_at = time(IDENTITY_SEEN)?;
        let certificate_not_after = time(IDENTITY_CERTIFICATE)?;
        out.push(IdentityEntry {
            name,
            kind,
            status,
            verified: flags & IDENTITY_VERIFIED != 0,
            expires_at,
            enrolled_at,
            last_seen_at,
            certificate_not_after,
        });
    }
    bad(cursor.finish())?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// One line of `rule ls`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleEntry {
    /// The identity the rule belongs to.
    pub identity: IdentityName,
    /// The rule.
    pub rule: Rule,
    /// Whether its row passed the integrity check.
    pub verified: bool,
}

/// An identity, a rule of at least four bytes and the flag.
const MIN_RULE_ENTRY: usize = 2 + 4 + 1;

/// Encodes the rule list.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] if there are more entries than a count can hold.
pub fn encode_rules(entries: &[RuleEntry]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::with_capacity(4 + entries.len() * 32);
    put_count(&mut out, entries.len())?;
    for e in entries {
        put_lp8(&mut out, e.identity.as_str().as_bytes())?;
        put_rule(&mut out, &e.rule)?;
        out.push(u8::from(e.verified));
    }
    Ok(out)
}

/// Decodes the rule list.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] for anything malformed, including trailing bytes.
pub fn decode_rules(body: &[u8]) -> Result<Vec<RuleEntry>, ProtocolError> {
    let (count, mut cursor) = get_count(body, MIN_RULE_ENTRY)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(RuleEntry {
            identity: bad(cursor.identity())?,
            rule: bad(cursor.rule())?,
            verified: get_bool(&mut cursor)?,
        });
    }
    bad(cursor.finish())?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Protected environments
// ---------------------------------------------------------------------------

/// One line of `env ls`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvEntry {
    /// The repository.
    pub repository: RepositorySlug,
    /// The environment.
    pub environment: EnvironmentName,
    /// Whether its row passed the integrity check.
    pub verified: bool,
}

const MIN_ENV_ENTRY: usize = 2 + 2 + 1;

/// Encodes the list of protected environments.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] if there are more entries than a count can hold.
pub fn encode_envs(entries: &[EnvEntry]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::with_capacity(4 + entries.len() * 24);
    put_count(&mut out, entries.len())?;
    for e in entries {
        put_lp8(&mut out, e.repository.as_str().as_bytes())?;
        put_lp8(&mut out, e.environment.as_str().as_bytes())?;
        out.push(u8::from(e.verified));
    }
    Ok(out)
}

/// Decodes the list of protected environments.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] for anything malformed, including trailing bytes.
pub fn decode_envs(body: &[u8]) -> Result<Vec<EnvEntry>, ProtocolError> {
    let (count, mut cursor) = get_count(body, MIN_ENV_ENTRY)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(EnvEntry {
            repository: bad(cursor.repository())?,
            environment: bad(cursor.environment())?,
            verified: get_bool(&mut cursor)?,
        });
    }
    bad(cursor.finish())?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// The state of the access data, as `status` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessWire {
    /// The store is sealed or not initialized.
    Sealed,
    /// Verified, and nothing stored yet.
    Empty,
    /// Verified at this generation.
    Verified(u64),
    /// The check failed; the generation in the database, 0 if there is none.
    Failed(u64),
}

/// The CA, as `status` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaWire {
    /// Not checked: the store is sealed.
    Unknown,
    /// The store has no CA.
    Missing,
    /// The CA works.
    Ready {
        /// Its pin, `sha256:` and 64 hex characters.
        pin: String,
        /// When it expires, Unix seconds.
        not_after: i64,
    },
    /// The CA cannot be used; the text says why and what to do.
    Damaged(String),
}

/// Why the runner API is not listening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerReason {
    /// The store is sealed.
    Sealed,
    /// There is no CA.
    NoCa,
    /// The access data failed its check.
    AccessFailed,
    /// The CA cannot be used.
    CaDamaged,
    /// This version of serafd does not start the runner API.
    NotStarted,
    /// The port could not be bound.
    BindFailed,
}

impl ListenerReason {
    const fn code(self) -> u8 {
        match self {
            Self::Sealed => 1,
            Self::NoCa => 2,
            Self::AccessFailed => 3,
            Self::CaDamaged => 4,
            Self::NotStarted => 5,
            Self::BindFailed => 6,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Sealed),
            2 => Some(Self::NoCa),
            3 => Some(Self::AccessFailed),
            4 => Some(Self::CaDamaged),
            5 => Some(Self::NotStarted),
            6 => Some(Self::BindFailed),
            _ => None,
        }
    }

    /// What `status` prints, with the next step where there is one.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Sealed => "the store is sealed: run `serafd unseal`",
            Self::NoCa => "no CA yet: run `serafd ca init`",
            Self::AccessFailed => {
                "access data failed its integrity check: run `serafd access verify`"
            }
            Self::CaDamaged => "the CA cannot be used: see `serafd ca show`",
            Self::NotStarted => "this serafd does not run the runner API yet",
            Self::BindFailed => {
                "cannot listen on the configured address: free the port or choose another address with `serafd serve --listen`, then check the serafd log"
            }
        }
    }
}

/// Whether the runner API is listening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listener {
    /// It accepts connections.
    Listening,
    /// It does not.
    Closed(ListenerReason),
}

/// What `status` reports besides the seal state and the recovery key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusInfo {
    /// The access data.
    pub access: AccessWire,
    /// The CA.
    pub ca: CaWire,
    /// The runner API.
    pub listener: Listener,
}

/// The longest pin or reason text in a status body.
const MAX_STATUS_TEXT: usize = 255;

impl StatusInfo {
    /// Whether the access data failed its check: `status` then exits 1.
    #[must_use]
    pub const fn access_failed(&self) -> bool {
        matches!(self.access, AccessWire::Failed(_))
    }

    /// Encodes the status record.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (access, generation) = match self.access {
            AccessWire::Sealed => (0, 0),
            AccessWire::Empty => (1, 0),
            AccessWire::Verified(g) => (2, g),
            AccessWire::Failed(g) => (3, g),
        };
        let (ca, text, not_after) = match &self.ca {
            CaWire::Unknown => (0, "", 0),
            CaWire::Missing => (1, "", 0),
            CaWire::Ready { pin, not_after } => (2, pin.as_str(), *not_after),
            CaWire::Damaged(why) => (3, why.as_str(), 0),
        };
        let (listening, reason) = match self.listener {
            Listener::Listening => (1, 0),
            Listener::Closed(reason) => (0, reason.code()),
        };
        let text = truncated(text, MAX_STATUS_TEXT);
        let mut out = vec![access];
        out.extend_from_slice(&generation.to_be_bytes());
        out.push(ca);
        out.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(text.as_bytes());
        put_i64(&mut out, not_after);
        out.push(listening);
        out.push(reason);
        out
    }

    /// Decodes the status record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for anything malformed, including trailing bytes and a
    /// field that does not belong to its state (a generation while sealed, a pin while
    /// the CA is missing, a reason while listening).
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut cursor = Cursor { rest: body };
        let access = bad(cursor.u8())?;
        let generation = u64::from_be_bytes(bad(cursor.array())?);
        let access = match (access, generation) {
            (0, 0) => AccessWire::Sealed,
            (1, 0) => AccessWire::Empty,
            (2, g) => AccessWire::Verified(g),
            (3, g) => AccessWire::Failed(g),
            _ => return Err(ProtocolError::BadBody),
        };
        let ca = bad(cursor.u8())?;
        let text = get_text(&mut cursor)?;
        let not_after = get_i64(&mut cursor)?;
        let ca = match (ca, text.is_empty(), not_after) {
            (0, true, 0) => CaWire::Unknown,
            (1, true, 0) => CaWire::Missing,
            (2, false, not_after) => CaWire::Ready {
                pin: text,
                not_after,
            },
            (3, false, 0) => CaWire::Damaged(text),
            _ => return Err(ProtocolError::BadBody),
        };
        let listening = bad(cursor.u8())?;
        let reason = bad(cursor.u8())?;
        let listener = match (listening, reason) {
            (1, 0) => Listener::Listening,
            (0, code) => {
                Listener::Closed(ListenerReason::from_code(code).ok_or(ProtocolError::BadBody)?)
            }
            _ => return Err(ProtocolError::BadBody),
        };
        bad(cursor.finish())?;
        Ok(Self {
            access,
            ca,
            listener,
        })
    }

    /// The lines `status` prints below the seal state. `now` is Unix seconds.
    #[must_use]
    pub fn lines(&self, now: i64) -> Vec<String> {
        let access = match self.access {
            AccessWire::Sealed => "access: sealed".to_owned(),
            AccessWire::Empty => "access: empty (nothing stored yet)".to_owned(),
            AccessWire::Verified(g) => format!("access: verified, generation {g}"),
            AccessWire::Failed(g) => format!(
                "access: failed its integrity check (generation {g} in the database): \
                 run `serafd access verify`"
            ),
        };
        let ca = match &self.ca {
            CaWire::Unknown => "ca: not checked: run `serafd unseal`".to_owned(),
            CaWire::Missing => "ca: none: run `serafd ca init`".to_owned(),
            CaWire::Ready { pin, not_after } => ca_line(pin, *not_after, now),
            CaWire::Damaged(why) => format!("ca: unavailable: {why}"),
        };
        let listener = match self.listener {
            Listener::Listening => "runner API: listening".to_owned(),
            Listener::Closed(reason) => format!("runner API: closed: {}", reason.describe()),
        };
        vec![access, ca, listener]
    }
}

/// `status` warns when less than this much of the CA's validity is left (ADR 0018).
const EXPIRY_WARNING_SECS: i64 = 365 * 86_400;

/// The line `status` prints for a working CA; warns when less than a year is left.
#[must_use]
pub fn ca_line(pin: &str, not_after: i64, now: i64) -> String {
    let mut line = format!(
        "ca: {pin}, expires {} UTC",
        seraf_core::format_utc(not_after)
    );
    if not_after.saturating_sub(now) < EXPIRY_WARNING_SECS {
        line.push_str(
            " (warning: less than a year left: plan a new CA and re-enrollment before then)",
        );
    }
    line
}

// ---------------------------------------------------------------------------
// The CA, the token, a rule change and a generation
// ---------------------------------------------------------------------------

/// The answer to `ca init` and `ca show`: what an enrolling machine pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaInfo {
    /// The pin, `sha256:` and 64 hex characters.
    pub pin: String,
    /// When the CA's certificate expires, Unix seconds.
    pub not_after: i64,
}

impl CaInfo {
    /// Encodes the record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadLength`] for a pin over 255 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(self.pin.len() + 9);
        put_lp8(&mut out, self.pin.as_bytes())?;
        put_i64(&mut out, self.not_after);
        Ok(out)
    }

    /// Decodes the record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for anything malformed.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut cursor = Cursor { rest: body };
        let pin = get_text(&mut cursor)?;
        let not_after = get_i64(&mut cursor)?;
        bad(cursor.finish())?;
        if pin.is_empty() {
            return Err(ProtocolError::BadBody);
        }
        Ok(Self { pin, not_after })
    }
}

/// The answer to `token create`. The token is in zeroizing memory and `Debug` hides it.
pub struct TokenReply {
    /// The token's written form.
    pub token: Zeroizing<String>,
    /// When it stops working, Unix seconds.
    pub expires_at: i64,
    /// The CA's pin.
    pub pin: String,
    /// The first `--server-name` of `serafd serve`; empty if there is none.
    pub server_name: String,
}

impl fmt::Debug for TokenReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenReply")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("pin", &self.pin)
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl PartialEq for TokenReply {
    fn eq(&self, other: &Self) -> bool {
        self.token.as_str() == other.token.as_str()
            && self.expires_at == other.expires_at
            && self.pin == other.pin
            && self.server_name == other.server_name
    }
}

impl TokenReply {
    /// Encodes the reply into a zeroizing buffer of exact size.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadLength`] for a field over 255 bytes.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        let size = 4 + self.token.len() + self.pin.len() + self.server_name.len() + 8;
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        put_lp8(&mut out, self.token.as_bytes())?;
        put_i64(&mut out, self.expires_at);
        put_lp8(&mut out, self.pin.as_bytes())?;
        put_lp8(&mut out, self.server_name.as_bytes())?;
        Ok(out)
    }

    /// Decodes the reply; the token goes straight into a zeroizing string.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for anything malformed.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut cursor = Cursor { rest: body };
        let token = bad(cursor.lp8())?;
        let token = Zeroizing::new(
            std::str::from_utf8(token)
                .map_err(|_| ProtocolError::BadBody)?
                .to_owned(),
        );
        let expires_at = get_i64(&mut cursor)?;
        let pin = get_text(&mut cursor)?;
        let server_name = get_text(&mut cursor)?;
        bad(cursor.finish())?;
        if token.is_empty() || pin.is_empty() {
            return Err(ProtocolError::BadBody);
        }
        Ok(Self {
            token,
            expires_at,
            pin,
            server_name,
        })
    }
}

/// The answer to `rule add`: what changed, and whether to warn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleReply {
    /// What the add did.
    pub change: RuleChange,
    /// A personal identity got an exact rule to a protected environment without
    /// `--allow-protected`: the rule can never match.
    pub warned: bool,
}

impl RuleReply {
    /// Encodes the record.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let change = match self.change {
            RuleChange::Added => 0,
            RuleChange::Updated => 1,
            RuleChange::Unchanged => 2,
        };
        vec![change, u8::from(self.warned)]
    }

    /// Decodes the record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for anything malformed.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let [change, warned] = body else {
            return Err(ProtocolError::BadBody);
        };
        let change = match change {
            0 => RuleChange::Added,
            1 => RuleChange::Updated,
            2 => RuleChange::Unchanged,
            _ => return Err(ProtocolError::BadBody),
        };
        let warned = match warned {
            0 => false,
            1 => true,
            _ => return Err(ProtocolError::BadBody),
        };
        Ok(Self { change, warned })
    }
}

/// Encodes the generation `access accept` and `access reset` answer with.
#[must_use]
pub fn encode_generation(generation: u64) -> Vec<u8> {
    generation.to_be_bytes().to_vec()
}

/// Decodes a generation.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] unless the body is exactly 8 bytes.
pub fn decode_generation(body: &[u8]) -> Result<u64, ProtocolError> {
    <[u8; 8]>::try_from(body)
        .map(u64::from_be_bytes)
        .map_err(|_| ProtocolError::BadBody)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::too_many_lines)]
mod tests {
    use proptest::prelude::*;
    use seraf_store::Pattern;

    use super::*;

    fn identity(s: &str) -> IdentityName {
        IdentityName::new(s).unwrap()
    }

    fn slug(s: &str) -> RepositorySlug {
        RepositorySlug::new(s).unwrap()
    }

    fn env(s: &str) -> EnvironmentName {
        EnvironmentName::new(s).unwrap()
    }

    fn identity_entry(name: &str, times: [Option<i64>; 4]) -> IdentityEntry {
        IdentityEntry {
            name: identity(name),
            kind: IdentityKind::Runner,
            status: IdentityStatus::Active,
            verified: true,
            expires_at: times[0],
            enrolled_at: times[1],
            last_seen_at: times[2],
            certificate_not_after: times[3],
        }
    }

    #[test]
    fn identity_lists_roundtrip_and_are_canonical() {
        let entries = vec![
            identity_entry("build-1", [None; 4]),
            IdentityEntry {
                kind: IdentityKind::Personal,
                status: IdentityStatus::Revoked,
                verified: false,
                ..identity_entry("ayse", [Some(1), Some(0), Some(-5), Some(i64::MAX)])
            },
        ];
        let body = encode_identities(&entries).unwrap();
        assert_eq!(decode_identities(&body).unwrap(), entries);
        assert_eq!(decode_identities(&[0, 0, 0, 0]).unwrap(), vec![]);
        // A set time without its flag, unknown flag bits and trailing bytes are refused.
        let mut bad_time = encode_identities(&entries[..1]).unwrap();
        let last = bad_time.len() - 1;
        bad_time[last] = 1;
        assert!(decode_identities(&bad_time).is_err());
        let mut bad_flag = encode_identities(&entries[..1]).unwrap();
        bad_flag[4 + 1 + 7 + 2] |= 32;
        assert!(decode_identities(&bad_flag).is_err());
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(decode_identities(&trailing).is_err());
        // A count the body cannot hold is refused before anything is reserved.
        assert!(decode_identities(&[0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(decode_identities(&[0, 0, 0]).is_err());
    }

    #[test]
    fn rule_and_environment_lists_roundtrip() {
        let rules = vec![
            RuleEntry {
                identity: identity("build-1"),
                rule: Rule::Global,
                verified: true,
            },
            RuleEntry {
                identity: identity("build-1"),
                rule: Rule::Repository(Pattern::Any),
                verified: true,
            },
            RuleEntry {
                identity: identity("ayse"),
                rule: Rule::Environment {
                    repository: Pattern::Exact(slug("web")),
                    environment: Pattern::Any,
                    allow_protected: true,
                },
                verified: false,
            },
        ];
        let body = encode_rules(&rules).unwrap();
        assert_eq!(decode_rules(&body).unwrap(), rules);
        let envs = vec![EnvEntry {
            repository: slug("web"),
            environment: env("production"),
            verified: true,
        }];
        let body = encode_envs(&envs).unwrap();
        assert_eq!(decode_envs(&body).unwrap(), envs);
        assert!(decode_envs(&body[..body.len() - 1]).is_err());
        assert!(decode_rules(&[0, 0, 0, 1]).is_err());
    }

    fn infos() -> Vec<StatusInfo> {
        let mut out = Vec::new();
        for access in [
            AccessWire::Sealed,
            AccessWire::Empty,
            AccessWire::Verified(7),
            AccessWire::Failed(0),
            AccessWire::Failed(u64::MAX),
        ] {
            for ca in [
                CaWire::Unknown,
                CaWire::Missing,
                CaWire::Ready {
                    pin: format!("sha256:{}", "ab".repeat(32)),
                    not_after: 4_102_444_800,
                },
                CaWire::Damaged("the stored CA is damaged: restore a backup".into()),
            ] {
                for listener in [
                    Listener::Listening,
                    Listener::Closed(ListenerReason::Sealed),
                    Listener::Closed(ListenerReason::NoCa),
                    Listener::Closed(ListenerReason::AccessFailed),
                    Listener::Closed(ListenerReason::CaDamaged),
                    Listener::Closed(ListenerReason::NotStarted),
                    Listener::Closed(ListenerReason::BindFailed),
                ] {
                    out.push(StatusInfo {
                        access,
                        ca: ca.clone(),
                        listener,
                    });
                }
            }
        }
        out
    }

    #[test]
    fn every_status_record_roundtrips() {
        for info in infos() {
            let body = info.encode();
            assert_eq!(StatusInfo::decode(&body).unwrap(), info);
        }
    }

    #[test]
    fn a_status_field_that_does_not_fit_its_state_is_refused() {
        let base = StatusInfo {
            access: AccessWire::Sealed,
            ca: CaWire::Missing,
            listener: Listener::Listening,
        };
        let body = base.encode();
        // A generation while sealed.
        let mut sealed_generation = body.clone();
        sealed_generation[8] = 1;
        assert!(StatusInfo::decode(&sealed_generation).is_err());
        // An unknown access state, an unknown CA state, a reason while listening.
        for (at, value) in [(0, 9), (9, 9), (body.len() - 1, 1)] {
            let mut broken = body.clone();
            broken[at] = value;
            assert!(StatusInfo::decode(&broken).is_err(), "byte {at}");
        }
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(StatusInfo::decode(&trailing).is_err());
        assert!(StatusInfo::decode(&[]).is_err());
        assert!(
            StatusInfo::decode(&body[..body.len() - 1]).is_err(),
            "truncated"
        );
    }

    #[test]
    fn only_a_failed_check_is_a_failure() {
        for info in infos() {
            assert_eq!(
                info.access_failed(),
                matches!(info.access, AccessWire::Failed(_))
            );
        }
    }

    #[test]
    fn status_lines_name_the_next_step() {
        let lines = StatusInfo {
            access: AccessWire::Failed(4),
            ca: CaWire::Missing,
            listener: Listener::Closed(ListenerReason::AccessFailed),
        }
        .lines(0);
        assert!(lines[0].contains("`serafd access verify`"), "{lines:?}");
        assert!(lines[1].contains("`serafd ca init`"), "{lines:?}");
        assert!(lines[2].contains("`serafd access verify`"), "{lines:?}");
        let ready = StatusInfo {
            access: AccessWire::Verified(2),
            ca: CaWire::Ready {
                pin: "sha256:00".into(),
                not_after: 400 * 86_400,
            },
            listener: Listener::Listening,
        }
        .lines(0);
        assert_eq!(ready[0], "access: verified, generation 2");
        assert!(ready[1].starts_with("ca: sha256:00, expires "), "{ready:?}");
        assert!(!ready[1].contains("warning"));
        assert_eq!(ready[2], "runner API: listening");
        // Less than a year left warns.
        assert!(ca_line("p", 364 * 86_400, 0).contains("warning: less than a year left"));
    }

    #[test]
    fn a_long_status_text_is_cut_on_a_character_boundary() {
        let why = "ş".repeat(300);
        let info = StatusInfo {
            access: AccessWire::Sealed,
            ca: CaWire::Damaged(why),
            listener: Listener::Closed(ListenerReason::CaDamaged),
        };
        let CaWire::Damaged(text) = StatusInfo::decode(&info.encode()).unwrap().ca else {
            panic!("not damaged")
        };
        assert!(text.len() <= MAX_STATUS_TEXT);
        assert!(text.chars().all(|c| c == 'ş'));
    }

    #[test]
    fn ca_token_rule_and_generation_records_roundtrip() {
        let ca = CaInfo {
            pin: format!("sha256:{}", "cd".repeat(32)),
            not_after: 4_102_444_800,
        };
        assert_eq!(CaInfo::decode(&ca.encode().unwrap()).unwrap(), ca);
        assert!(
            CaInfo::decode(&[0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err(),
            "empty pin"
        );

        let reply = TokenReply {
            token: Zeroizing::new("seraf_enr_stand-in".into()),
            expires_at: 1_800_000_000,
            pin: ca.pin.clone(),
            server_name: "seraf.example.org".into(),
        };
        let body = reply.encode().unwrap();
        assert_eq!(TokenReply::decode(&body).unwrap(), reply);
        let none = TokenReply {
            server_name: String::new(),
            ..reply
        };
        assert_eq!(TokenReply::decode(&none.encode().unwrap()).unwrap(), none);
        assert!(TokenReply::decode(&body[..body.len() - 1]).is_err());
        let shown = format!("{none:?}");
        assert!(!shown.contains("stand-in"), "{shown}");

        for change in [
            RuleChange::Added,
            RuleChange::Updated,
            RuleChange::Unchanged,
        ] {
            for warned in [false, true] {
                let reply = RuleReply { change, warned };
                assert_eq!(RuleReply::decode(&reply.encode()).unwrap(), reply);
            }
        }
        assert!(RuleReply::decode(&[3, 0]).is_err());
        assert!(RuleReply::decode(&[0, 2]).is_err());
        assert!(RuleReply::decode(&[0]).is_err());

        assert_eq!(
            decode_generation(&encode_generation(u64::MAX)).unwrap(),
            u64::MAX
        );
        assert!(decode_generation(&[0; 7]).is_err());
    }

    fn arb_identity_name() -> impl Strategy<Value = IdentityName> {
        "[A-Za-z0-9][A-Za-z0-9._-]{0,63}".prop_map(|s| IdentityName::new(&s).unwrap())
    }

    fn arb_slug() -> impl Strategy<Value = RepositorySlug> {
        "[A-Za-z0-9][A-Za-z0-9._-]{0,127}".prop_map(|s| RepositorySlug::new(s).unwrap())
    }

    fn arb_env() -> impl Strategy<Value = EnvironmentName> {
        "[A-Za-z0-9][A-Za-z0-9._-]{0,63}".prop_map(|s| EnvironmentName::new(s).unwrap())
    }

    fn arb_rule() -> impl Strategy<Value = Rule> {
        let repo = prop_oneof![Just(Pattern::Any), arb_slug().prop_map(Pattern::Exact)];
        let env_p = prop_oneof![Just(Pattern::Any), arb_env().prop_map(Pattern::Exact)];
        prop_oneof![
            Just(Rule::Global),
            repo.clone().prop_map(Rule::Repository),
            (repo, env_p, any::<bool>()).prop_map(|(repository, environment, allow_protected)| {
                Rule::Environment {
                    repository,
                    environment,
                    allow_protected,
                }
            }),
        ]
    }

    fn arb_time() -> impl Strategy<Value = Option<i64>> {
        // Zero is a time like any other once its flag is set.
        proptest::option::of(any::<i64>())
    }

    proptest! {
        #[test]
        fn identity_lists_roundtrip(
            raw in proptest::collection::vec(
                (arb_identity_name(), any::<bool>(), 1_u8..=3, any::<bool>(),
                 [arb_time(), arb_time(), arb_time(), arb_time()]),
                0..16,
            )
        ) {
            let entries: Vec<IdentityEntry> = raw
                .into_iter()
                .map(|(name, personal, status, verified, times)| IdentityEntry {
                    name,
                    kind: if personal { IdentityKind::Personal } else { IdentityKind::Runner },
                    status: status_from_code(status).unwrap(),
                    verified,
                    expires_at: times[0],
                    enrolled_at: times[1],
                    last_seen_at: times[2],
                    certificate_not_after: times[3],
                })
                .collect();
            let body = encode_identities(&entries).unwrap();
            prop_assert_eq!(decode_identities(&body).unwrap(), entries);
        }

        #[test]
        fn rule_lists_roundtrip(
            raw in proptest::collection::vec((arb_identity_name(), arb_rule(), any::<bool>()), 0..16)
        ) {
            let entries: Vec<RuleEntry> = raw
                .into_iter()
                .map(|(identity, rule, verified)| RuleEntry { identity, rule, verified })
                .collect();
            let body = encode_rules(&entries).unwrap();
            prop_assert_eq!(decode_rules(&body).unwrap(), entries);
        }

        #[test]
        fn environment_lists_roundtrip(
            raw in proptest::collection::vec((arb_slug(), arb_env(), any::<bool>()), 0..16)
        ) {
            let entries: Vec<EnvEntry> = raw
                .into_iter()
                .map(|(repository, environment, verified)| EnvEntry { repository, environment, verified })
                .collect();
            let body = encode_envs(&entries).unwrap();
            prop_assert_eq!(decode_envs(&body).unwrap(), entries);
        }

        #[test]
        fn token_replies_roundtrip(
            token in "[a-z0-9_]{1,80}",
            expires_at in any::<i64>(),
            server_name in "[a-z0-9.-]{0,60}",
        ) {
            let reply = TokenReply {
                token: Zeroizing::new(token),
                expires_at,
                pin: format!("sha256:{}", "00".repeat(32)),
                server_name,
            };
            let body = reply.encode().unwrap();
            prop_assert!(TokenReply::decode(&body).unwrap() == reply);
        }

        #[test]
        fn decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = decode_identities(&bytes);
            let _ = decode_rules(&bytes);
            let _ = decode_envs(&bytes);
            let _ = StatusInfo::decode(&bytes);
            let _ = CaInfo::decode(&bytes);
            let _ = TokenReply::decode(&bytes);
            let _ = RuleReply::decode(&bytes);
            let _ = decode_generation(&bytes);
        }

        #[test]
        fn a_decoded_body_encodes_to_the_same_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            if let Ok(entries) = decode_identities(&bytes) {
                prop_assert_eq!(encode_identities(&entries).unwrap(), bytes.clone());
            }
            if let Ok(entries) = decode_rules(&bytes) {
                prop_assert_eq!(encode_rules(&entries).unwrap(), bytes.clone());
            }
            if let Ok(info) = StatusInfo::decode(&bytes) {
                prop_assert_eq!(info.encode(), bytes);
            }
        }
    }
}
