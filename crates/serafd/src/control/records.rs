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
//! | status | access state, generation (u64), last change (`i64`, zero without one), CA state, `lp8(pin or reason)`, `not_after`, listening, reason |
//! | CA | `lp8(pin)`, `not_after` |
//!
//! The status body ends with the list of every CA (see [`crate::control::cas`]) and then the
//! variable counts (ADR 0024): a flag (0 unknown, 1 known) and, with it, three `u32`: the
//! variables expiring within 30 days, the expired ones and the disabled ones. After them comes
//! the clock warning: a flag (0 none, 1 present) and, with it, a `u16` length and that many
//! bytes of UTF-8 (1 to 256).
//! | token | `lp8(token text)`, `expires_at`, `lp8(pin)`, `lp8(first server name)` |
//! | rule change | change (0 added, 1 updated, 2 unchanged), warned (0 or 1) |
//! | generation | u64 |
//! | rekey plan | `master_key_id`, values, notes, credentials, `ca_keys` (u32 each), generation (u64), `unused_tokens` (u32), `users_signed_out` (u32), `database_bytes` (u64), free flag (0 or 1), `free_bytes` (u64, zero without the flag), then three text lists: token identities, signed-out users, blockers |
//! | rekey outcome | previous and new `master_key_id` (u32), previous-key flag (0 or 1), previous recovery id (4 bytes, zero without the flag), new recovery id (4 bytes), `passphrase_kept` (0 or 1), values, notes, credentials, `ca_keys` (u32 each), generation (u64), `users_signed_out` (u32), `recovery_codes_deleted` (u32), then two text lists: deleted-token identities, signed-out users |
//! | backup summary | `lp16(path)`, schema version (u32), `master_key_id` (u32), recovery flag (0 or 1) and id (4 bytes), `passphrase_set_at` (`i64`), generation flag, generation (u64), verified flag, `access_changed_at` flag and value (`i64`), `newest_audit_at` flag and value (`i64`), five counts (u64: repositories, environments, variables, identities, audit entries), bytes (u64); a value is zero when its flag is clear |
//!
//! A text list is a u32 count, then per text a u16 length and the UTF-8 bytes.

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use seraf_core::{EnvironmentName, IdentityKind, IdentityName, RepositorySlug};
use seraf_store::{
    BackupSummary, IdentityStatus, RekeyOutcome, RekeyPlan, Rule, RuleChange, StoreCounts,
};
use zeroize::Zeroizing;

use super::cas::{CaListEntry, get_cas, put_cas};
use super::protocol::{Cursor, ProtocolError, put_lp8, put_rule};

/// A body that does not parse, whatever the cursor called the problem.
pub(super) fn bad<T>(result: Result<T, ProtocolError>) -> Result<T, ProtocolError> {
    result.map_err(|_| ProtocolError::BadBody)
}

pub(super) fn put_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(super) fn get_i64(cursor: &mut Cursor<'_>) -> Result<i64, ProtocolError> {
    Ok(i64::from_be_bytes(cursor.array()?))
}

pub(super) fn put_count(out: &mut Vec<u8>, count: usize) -> Result<(), ProtocolError> {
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

pub(super) fn get_bool(cursor: &mut Cursor<'_>) -> Result<bool, ProtocolError> {
    match bad(cursor.u8())? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ProtocolError::BadBody),
    }
}

pub(super) fn get_text(cursor: &mut Cursor<'_>) -> Result<String, ProtocolError> {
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
    Verified {
        /// The generation.
        generation: u64,
        /// When the access data last changed, Unix seconds; `None` if unknown.
        changed_at: Option<i64>,
    },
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
    /// It is about to open: just after an unseal, or while it opens again with a changed CA.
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
            Self::NotStarted => {
                "it is starting or restarting: run `serafd status` again in a few seconds; if it stays closed, check the serafd log"
            }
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

/// How many variables are expiring soon, expired or disabled (ADR 0024).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VarCounts {
    /// Enabled variables that expire within [`crate::cli::DEFAULT_WITHIN_DAYS`] days.
    pub expiring: u32,
    /// Variables whose expiry has passed.
    pub expired: u32,
    /// Variables that are switched off.
    pub disabled: u32,
}

impl VarCounts {
    /// `variables: 3 expiring within 30 days, 1 expired, 1 disabled`.
    #[must_use]
    pub fn line(self) -> String {
        format!(
            "variables: {} expiring within {} days, {} expired, {} disabled",
            self.expiring,
            crate::cli::DEFAULT_WITHIN_DAYS,
            self.expired,
            self.disabled
        )
    }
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
    /// Every stored CA with its state, read without decrypting anything (ADR 0023). Empty
    /// while sealed.
    pub cas: Vec<CaListEntry>,
    /// The variables that are expiring, expired or disabled; `None` while the store is
    /// sealed or the access data failed its check, when the lifecycle is not known.
    pub variables: Option<VarCounts>,
    /// The scheduler's note that the wall clock jumped, shown until the next unseal.
    pub clock_warning: Option<String>,
}

/// The longest clock warning in a status body, in bytes.
pub const MAX_CLOCK_WARNING: usize = 256;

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
        let (access, generation, changed_at) = match self.access {
            AccessWire::Sealed => (0, 0, 0),
            AccessWire::Empty => (1, 0, 0),
            AccessWire::Verified {
                generation,
                changed_at,
            } => (2, generation, changed_at.unwrap_or(0)),
            AccessWire::Failed(g) => (3, g, 0),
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
        put_i64(&mut out, changed_at);
        out.push(ca);
        out.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(text.as_bytes());
        put_i64(&mut out, not_after);
        out.push(listening);
        out.push(reason);
        let mark = out.len();
        if put_cas(&mut out, &self.cas).is_err() {
            out.truncate(mark);
            out.extend_from_slice(&0_u32.to_be_bytes());
        }
        match self.variables {
            None => out.push(0),
            Some(v) => {
                out.push(1);
                for n in [v.expiring, v.expired, v.disabled] {
                    out.extend_from_slice(&n.to_be_bytes());
                }
            }
        }
        // An empty text is no warning: the decoder refuses a flag with no text.
        match self.clock_warning.as_deref().filter(|t| !t.is_empty()) {
            None => out.push(0),
            Some(text) => {
                let text = truncated(text, MAX_CLOCK_WARNING);
                out.push(1);
                out.extend_from_slice(&u16::try_from(text.len()).unwrap_or(0).to_be_bytes());
                out.extend_from_slice(text.as_bytes());
            }
        }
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
        let changed_at = get_i64(&mut cursor)?;
        let access = match (access, generation, changed_at) {
            (0, 0, 0) => AccessWire::Sealed,
            (1, 0, 0) => AccessWire::Empty,
            (2, generation, changed_at) => AccessWire::Verified {
                generation,
                changed_at: (changed_at != 0).then_some(changed_at),
            },
            (3, g, 0) => AccessWire::Failed(g),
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
        let cas = get_cas(&mut cursor)?;
        let variables = match bad(cursor.u8())? {
            0 => None,
            1 => {
                let mut count = || bad(cursor.array()).map(u32::from_be_bytes);
                Some(VarCounts {
                    expiring: count()?,
                    expired: count()?,
                    disabled: count()?,
                })
            }
            _ => return Err(ProtocolError::BadBody),
        };
        let clock_warning = match bad(cursor.u8())? {
            0 => None,
            1 => {
                let len = usize::from(u16::from_be_bytes(bad(cursor.array())?));
                if len == 0 || len > MAX_CLOCK_WARNING || len > cursor.rest.len() {
                    return Err(ProtocolError::BadBody);
                }
                let (bytes, rest) = cursor.rest.split_at(len);
                cursor.rest = rest;
                Some(String::from_utf8(bytes.to_vec()).map_err(|_| ProtocolError::BadBody)?)
            }
            _ => return Err(ProtocolError::BadBody),
        };
        bad(cursor.finish())?;
        Ok(Self {
            access,
            ca,
            listener,
            cas,
            variables,
            clock_warning,
        })
    }

    /// The lines `status` prints below the seal state. `now` is Unix seconds.
    #[must_use]
    pub fn lines(&self, now: i64) -> Vec<String> {
        let access = match self.access {
            AccessWire::Sealed => "access: sealed".to_owned(),
            AccessWire::Empty => "access: empty (nothing stored yet)".to_owned(),
            AccessWire::Verified {
                generation,
                changed_at: Some(at),
            } => format!(
                "access: verified, generation {generation}, last change {} UTC",
                seraf_core::format_utc(at)
            ),
            AccessWire::Verified {
                generation,
                changed_at: None,
            } => format!("access: verified, generation {generation}"),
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
        let mut lines = vec![access];
        // One line per CA, active first (ADR 0023, section 5). If the CA cannot be used, its
        // line says why, and the others follow.
        let mut listed: Vec<&CaListEntry> = self.cas.iter().collect();
        listed.sort_by_key(|c| (ca_order(c.state), c.ca_id));
        if matches!(self.ca, CaWire::Ready { .. }) && !listed.is_empty() {
            lines.extend(listed.iter().map(|c| c.line(now)));
        } else {
            lines.push(ca);
            lines.extend(
                listed
                    .iter()
                    .filter(|c| c.state != seraf_store::CaState::Active)
                    .map(|c| c.line(now)),
            );
        }
        lines.push(listener);
        lines.extend(self.variables.map(VarCounts::line));
        lines.extend(self.clock_warning.iter().map(|w| format!("clock: {w}")));
        lines
    }
}

const fn ca_order(state: seraf_store::CaState) -> u8 {
    match state {
        seraf_store::CaState::Active => 0,
        seraf_store::CaState::Next => 1,
        seraf_store::CaState::Retired => 2,
    }
}

/// `status` warns when less than this much of the CA's validity is left (ADR 0018).
pub(super) const EXPIRY_WARNING_SECS: i64 = 365 * 86_400;

/// The line `status` prints for a working CA; warns when less than a year is left.
#[must_use]
pub fn ca_line(pin: &str, not_after: i64, now: i64) -> String {
    let mut line = format!(
        "ca: {pin}, expires {} UTC",
        seraf_core::format_utc(not_after)
    );
    if not_after.saturating_sub(now) < EXPIRY_WARNING_SECS {
        line.push_str(
            " (warning: less than a year left: run `serafd ca rotate`, at least 60 days before it expires)",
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

/// What every page of `access verify --all` ends with, so that the listing can see whether the
/// data changed while it was read. The command takes it off again.
pub const PAGE_TOKEN: &str = "page-token: ";

/// The start of the message of a page that is not the last: the position of the next one
/// follows.
pub const PAGE_NEXT: &str = "page:";

/// The most bytes of names one page of an `access reset` answer carries.
pub const MAX_RESET_NAMES: usize = super::protocol::MAX_BODY / 2;

/// Encodes the answer body of `access reset` and of a page of its names: the generation (8
/// bytes), where the next page starts (4 bytes, all ones when this is the last), then the
/// lines of the page.
#[must_use]
pub fn encode_reset_body(generation: u64, names: &str, next: Option<u32>) -> Vec<u8> {
    let mut body = encode_generation(generation);
    body.extend_from_slice(&next.unwrap_or(u32::MAX).to_be_bytes());
    body.extend_from_slice(names.as_bytes());
    body
}

/// Decodes the answer body of `access reset`: the generation, the start of the next page, if
/// there is one, and the lines.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] if the body is shorter than 12 bytes, or the text is not UTF-8.
pub fn decode_reset_body(body: &[u8]) -> Result<(u64, Option<u32>, &str), ProtocolError> {
    let (head, names) = body.split_at_checked(12).ok_or(ProtocolError::BadBody)?;
    let (generation, next) = head.split_at(8);
    let generation = decode_generation(generation)?;
    let next = u32::from_be_bytes(next.try_into().map_err(|_| ProtocolError::BadBody)?);
    let names = std::str::from_utf8(names).map_err(|_| ProtocolError::BadBody)?;
    Ok((generation, (next != u32::MAX).then_some(next), names))
}

// ---------------------------------------------------------------------------
// Rekey (ADR 0022)
// ---------------------------------------------------------------------------

/// Most names of one list that an answer carries. The counts are always complete.
pub(super) const MAX_LISTED: usize = 200;
/// Most blockers an answer carries.
const MAX_BLOCKERS: usize = 50;
/// Longest text of a list, in bytes (a blocker's text is a few hundred).
const MAX_TEXT: usize = 2000;

pub(super) fn put_texts(
    out: &mut Vec<u8>,
    texts: &[String],
    max: usize,
) -> Result<(), ProtocolError> {
    let texts = &texts[..texts.len().min(max)];
    put_count(out, texts.len())?;
    for text in texts {
        let text = truncated(text, MAX_TEXT);
        let len = u16::try_from(text.len()).map_err(|_| ProtocolError::BadBody)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(text.as_bytes());
    }
    Ok(())
}

/// Reads a list written by [`put_texts`] with the same `max`. More texts, or a longer one, than
/// that writes are refused: every body has exactly one encoding.
pub(super) fn get_texts(cursor: &mut Cursor<'_>, max: usize) -> Result<Vec<String>, ProtocolError> {
    let count = usize::try_from(u32::from_be_bytes(bad(cursor.array())?))
        .map_err(|_| ProtocolError::BadBody)?;
    // Every text takes at least its two length bytes.
    if count > max || count > cursor.rest.len() / 2 {
        return Err(ProtocolError::BadBody);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = usize::from(u16::from_be_bytes(bad(cursor.array())?));
        if len > MAX_TEXT || len > cursor.rest.len() {
            return Err(ProtocolError::BadBody);
        }
        let (bytes, rest) = cursor.rest.split_at(len);
        cursor.rest = rest;
        out.push(String::from_utf8(bytes.to_vec()).map_err(|_| ProtocolError::BadBody)?);
    }
    Ok(out)
}

pub(super) fn get_u32(cursor: &mut Cursor<'_>) -> Result<u32, ProtocolError> {
    Ok(u32::from_be_bytes(bad(cursor.array())?))
}

pub(super) fn get_u64(cursor: &mut Cursor<'_>) -> Result<u64, ProtocolError> {
    Ok(u64::from_be_bytes(bad(cursor.array())?))
}

pub(super) fn finished(cursor: &Cursor<'_>) -> Result<(), ProtocolError> {
    if cursor.rest.is_empty() {
        Ok(())
    } else {
        Err(ProtocolError::BadBody)
    }
}

/// What a rekey would do and what stops it, as the `REKEY_PLAN` answer carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyPlanRecord {
    /// The current master key id; the new one is this plus 1.
    pub master_key_id: u32,
    /// Value versions that will be re-encrypted.
    pub values: u32,
    /// Notes of variables that will be re-encrypted.
    pub notes: u32,
    /// Encrypted credential blobs of UI users.
    pub credentials: u32,
    /// CA keys that will be re-sealed.
    pub ca_keys: u32,
    /// The access generation now.
    pub generation: u64,
    /// Enrollment tokens that were never used and will be deleted.
    pub unused_tokens: u32,
    /// The identities those tokens belong to (at most 200 are listed).
    pub token_identities: Vec<String>,
    /// How many UI users will be signed out.
    pub users_signed_out_count: u32,
    /// The UI users who will be signed out (at most 200 are listed).
    pub users_signed_out: Vec<String>,
    /// The database file's size in bytes.
    pub database_bytes: u64,
    /// Free bytes on the database's volume, if known.
    pub free_bytes: Option<u64>,
    /// What stops the rekey, each with its next step. Empty when it can go ahead.
    pub blockers: Vec<String>,
}

impl RekeyPlanRecord {
    /// The record for a plan of the store.
    #[must_use]
    pub fn from_plan(plan: &RekeyPlan) -> Self {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        Self {
            master_key_id: plan.master_key_id,
            values: plan.values,
            notes: plan.notes,
            credentials: plan.credentials,
            ca_keys: plan.ca_keys,
            generation: plan.generation,
            unused_tokens: plan.unused_tokens,
            token_identities: plan
                .token_identities
                .iter()
                .map(ToString::to_string)
                .collect(),
            users_signed_out_count: count(plan.users_signed_out.len()),
            users_signed_out: plan.users_signed_out.clone(),
            database_bytes: plan.database_bytes,
            free_bytes: plan.free_bytes,
            blockers: plan.blockers.iter().map(ToString::to_string).collect(),
        }
    }

    /// Encodes the record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] if a count does not fit.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(96);
        for n in [
            self.master_key_id,
            self.values,
            self.notes,
            self.credentials,
            self.ca_keys,
        ] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.unused_tokens.to_be_bytes());
        out.extend_from_slice(&self.users_signed_out_count.to_be_bytes());
        out.extend_from_slice(&self.database_bytes.to_be_bytes());
        out.push(u8::from(self.free_bytes.is_some()));
        out.extend_from_slice(&self.free_bytes.unwrap_or(0).to_be_bytes());
        put_texts(&mut out, &self.token_identities, MAX_LISTED)?;
        put_texts(&mut out, &self.users_signed_out, MAX_LISTED)?;
        put_texts(&mut out, &self.blockers, MAX_BLOCKERS)?;
        Ok(out)
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for a body that is not exactly one record.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut c = Cursor { rest: body };
        let master_key_id = get_u32(&mut c)?;
        let values = get_u32(&mut c)?;
        let notes = get_u32(&mut c)?;
        let credentials = get_u32(&mut c)?;
        let ca_keys = get_u32(&mut c)?;
        let generation = get_u64(&mut c)?;
        let unused_tokens = get_u32(&mut c)?;
        let users_signed_out_count = get_u32(&mut c)?;
        let database_bytes = get_u64(&mut c)?;
        let has_free = get_bool(&mut c)?;
        let free = get_u64(&mut c)?;
        if !has_free && free != 0 {
            return Err(ProtocolError::BadBody);
        }
        let token_identities = get_texts(&mut c, MAX_LISTED)?;
        let users_signed_out = get_texts(&mut c, MAX_LISTED)?;
        let blockers = get_texts(&mut c, MAX_BLOCKERS)?;
        finished(&c)?;
        Ok(Self {
            master_key_id,
            values,
            notes,
            credentials,
            ca_keys,
            generation,
            unused_tokens,
            token_identities,
            users_signed_out_count,
            users_signed_out,
            database_bytes,
            free_bytes: has_free.then_some(free),
            blockers,
        })
    }
}

/// What a finished rekey did, as the `REKEY` answer carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyOutcomeRecord {
    /// The master key id before.
    pub previous_master_key_id: u32,
    /// The master key id now.
    pub master_key_id: u32,
    /// The replaced recovery key's id, if there was a readable one.
    pub previous_recovery_key: Option<[u8; 4]>,
    /// The new recovery key's id.
    pub recovery_key: [u8; 4],
    /// Whether the new passphrase equals the current one.
    pub passphrase_kept: bool,
    /// Value versions re-encrypted.
    pub values: u32,
    /// Notes re-encrypted.
    pub notes: u32,
    /// Credential blobs re-encrypted.
    pub credentials: u32,
    /// CA keys re-sealed.
    pub ca_keys: u32,
    /// The access generation now.
    pub generation: u64,
    /// The identities whose unused tokens were deleted (at most 200 are listed).
    pub tokens_deleted: Vec<String>,
    /// How many UI users were signed out.
    pub users_signed_out_count: u32,
    /// The UI users who were signed out (at most 200 are listed).
    pub users_signed_out: Vec<String>,
    /// Recovery-code hashes deleted.
    pub recovery_codes_deleted: u32,
}

impl RekeyOutcomeRecord {
    /// The record for the store's outcome.
    #[must_use]
    pub fn from_outcome(outcome: &RekeyOutcome) -> Self {
        Self {
            previous_master_key_id: outcome.previous_master_key_id,
            master_key_id: outcome.master_key_id,
            previous_recovery_key: outcome
                .previous_recovery_key
                .map(seraf_store::RecoveryKeyId::to_bytes),
            recovery_key: outcome.recovery_key.to_bytes(),
            passphrase_kept: outcome.passphrase_kept,
            values: outcome.values,
            notes: outcome.notes,
            credentials: outcome.credentials,
            ca_keys: outcome.ca_keys,
            generation: outcome.generation,
            tokens_deleted: outcome
                .tokens_deleted
                .iter()
                .map(ToString::to_string)
                .collect(),
            users_signed_out_count: u32::try_from(outcome.users_signed_out.len())
                .unwrap_or(u32::MAX),
            users_signed_out: outcome.users_signed_out.clone(),
            recovery_codes_deleted: outcome.recovery_codes_deleted,
        }
    }

    /// Encodes the record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] if a count does not fit.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(80);
        out.extend_from_slice(&self.previous_master_key_id.to_be_bytes());
        out.extend_from_slice(&self.master_key_id.to_be_bytes());
        out.push(u8::from(self.previous_recovery_key.is_some()));
        out.extend_from_slice(&self.previous_recovery_key.unwrap_or([0; 4]));
        out.extend_from_slice(&self.recovery_key);
        out.push(u8::from(self.passphrase_kept));
        for n in [self.values, self.notes, self.credentials, self.ca_keys] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.users_signed_out_count.to_be_bytes());
        out.extend_from_slice(&self.recovery_codes_deleted.to_be_bytes());
        put_texts(&mut out, &self.tokens_deleted, MAX_LISTED)?;
        put_texts(&mut out, &self.users_signed_out, MAX_LISTED)?;
        Ok(out)
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for a body that is not exactly one record.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut c = Cursor { rest: body };
        let previous_master_key_id = get_u32(&mut c)?;
        let master_key_id = get_u32(&mut c)?;
        let has_previous = get_bool(&mut c)?;
        let previous: [u8; 4] = bad(c.array())?;
        if !has_previous && previous != [0; 4] {
            return Err(ProtocolError::BadBody);
        }
        let recovery_key: [u8; 4] = bad(c.array())?;
        let passphrase_kept = get_bool(&mut c)?;
        let values = get_u32(&mut c)?;
        let notes = get_u32(&mut c)?;
        let credentials = get_u32(&mut c)?;
        let ca_keys = get_u32(&mut c)?;
        let generation = get_u64(&mut c)?;
        let users_signed_out_count = get_u32(&mut c)?;
        let recovery_codes_deleted = get_u32(&mut c)?;
        let tokens_deleted = get_texts(&mut c, MAX_LISTED)?;
        let users_signed_out = get_texts(&mut c, MAX_LISTED)?;
        finished(&c)?;
        Ok(Self {
            previous_master_key_id,
            master_key_id,
            previous_recovery_key: has_previous.then_some(previous),
            recovery_key,
            passphrase_kept,
            values,
            notes,
            credentials,
            ca_keys,
            generation,
            tokens_deleted,
            users_signed_out_count,
            users_signed_out,
            recovery_codes_deleted,
        })
    }
}

// ---------------------------------------------------------------------------
// Backup (ADR 0022)
// ---------------------------------------------------------------------------

/// A flag and a value that is zero without the flag.
fn put_optional(out: &mut Vec<u8>, value: Option<i64>) {
    out.push(u8::from(value.is_some()));
    put_i64(out, value.unwrap_or(0));
}

fn get_optional(cursor: &mut Cursor<'_>) -> Result<Option<i64>, ProtocolError> {
    let present = get_bool(cursor)?;
    let value = get_i64(cursor)?;
    match (present, value) {
        (true, value) => Ok(Some(value)),
        (false, 0) => Ok(None),
        (false, _) => Err(ProtocolError::BadBody),
    }
}

/// What a backup contains, as the `BACKUP` answer carries it. Holds no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSummaryRecord {
    /// The file: the staging file for the client to stream, or the final file.
    pub path: PathBuf,
    /// The schema version of the copy.
    pub schema_version: u32,
    /// The master key id of the copy.
    pub master_key_id: u32,
    /// The id of the recovery key the copy opens with, if it has one.
    pub recovery_key: Option<[u8; 4]>,
    /// When the passphrase was last set, Unix seconds.
    pub passphrase_set_at: i64,
    /// The access generation of the copy; `None` if there is none yet.
    pub generation: Option<u64>,
    /// Whether the generation was verified with the access key (the store was unsealed).
    pub generation_verified: bool,
    /// When the access data last changed, Unix seconds.
    pub access_changed_at: Option<i64>,
    /// When the newest audit entry was written, Unix seconds.
    pub newest_audit_at: Option<i64>,
    /// Row counts.
    pub counts: StoreCounts,
    /// Size of the file in bytes.
    pub bytes: u64,
}

impl BackupSummaryRecord {
    /// The record for a backup the store made at `path`.
    #[must_use]
    pub fn from_summary(path: PathBuf, summary: &BackupSummary) -> Self {
        Self {
            path,
            schema_version: u32::try_from(summary.schema_version).unwrap_or(u32::MAX),
            master_key_id: summary.master_key_id,
            recovery_key: summary
                .recovery_key
                .map(seraf_store::RecoveryKeyId::to_bytes),
            passphrase_set_at: summary.passphrase_set_at,
            generation: summary.generation,
            generation_verified: summary.generation_verified == Some(true),
            access_changed_at: summary.access_changed_at,
            newest_audit_at: summary.newest_audit_at,
            counts: summary.counts,
            bytes: summary.bytes,
        }
    }

    /// Encodes the record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] if the path is too long.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let path = self.path.as_os_str().as_bytes();
        let len = u16::try_from(path.len()).map_err(|_| ProtocolError::BadBody)?;
        let mut out = Vec::with_capacity(path.len() + 128);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        out.extend_from_slice(&self.master_key_id.to_be_bytes());
        out.push(u8::from(self.recovery_key.is_some()));
        out.extend_from_slice(&self.recovery_key.unwrap_or([0; 4]));
        put_i64(&mut out, self.passphrase_set_at);
        out.push(u8::from(self.generation.is_some()));
        out.extend_from_slice(&self.generation.unwrap_or(0).to_be_bytes());
        out.push(u8::from(self.generation_verified));
        put_optional(&mut out, self.access_changed_at);
        put_optional(&mut out, self.newest_audit_at);
        for n in [
            self.counts.repositories,
            self.counts.environments,
            self.counts.variables,
            self.counts.identities,
            self.counts.audit_entries,
            self.bytes,
        ] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        Ok(out)
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for a body that is not exactly one record.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut c = Cursor { rest: body };
        let len = usize::from(u16::from_be_bytes(bad(c.array())?));
        if len > c.rest.len() {
            return Err(ProtocolError::BadBody);
        }
        let (path, rest) = c.rest.split_at(len);
        c.rest = rest;
        let path = PathBuf::from(OsStr::from_bytes(path));
        let schema_version = get_u32(&mut c)?;
        let master_key_id = get_u32(&mut c)?;
        let has_recovery = get_bool(&mut c)?;
        let recovery: [u8; 4] = bad(c.array())?;
        if !has_recovery && recovery != [0; 4] {
            return Err(ProtocolError::BadBody);
        }
        let passphrase_set_at = get_i64(&mut c)?;
        let has_generation = get_bool(&mut c)?;
        let generation = get_u64(&mut c)?;
        if !has_generation && generation != 0 {
            return Err(ProtocolError::BadBody);
        }
        let generation_verified = get_bool(&mut c)?;
        let access_changed_at = get_optional(&mut c)?;
        let newest_audit_at = get_optional(&mut c)?;
        let counts = StoreCounts {
            repositories: get_u64(&mut c)?,
            environments: get_u64(&mut c)?,
            variables: get_u64(&mut c)?,
            identities: get_u64(&mut c)?,
            audit_entries: get_u64(&mut c)?,
        };
        let bytes = get_u64(&mut c)?;
        finished(&c)?;
        Ok(Self {
            path,
            schema_version,
            master_key_id,
            recovery_key: has_recovery.then_some(recovery),
            passphrase_set_at,
            generation: has_generation.then_some(generation),
            generation_verified,
            access_changed_at,
            newest_audit_at,
            counts,
            bytes,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::too_many_lines)]
mod tests {
    use proptest::prelude::*;
    use seraf_store::Pattern;

    use super::*;

    /// Lists with more texts, or longer ones, than an encoder writes: `n` texts of `len` bytes.
    fn texts(n: usize, len: usize) -> Vec<u8> {
        let mut out = u32::try_from(n).unwrap().to_be_bytes().to_vec();
        for _ in 0..n {
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            out.resize(out.len() + len, b'a');
        }
        out
    }

    #[test]
    fn a_list_over_its_limit_is_refused_so_that_every_body_has_one_encoding() {
        // The three lists of a rekey plan, after 53 bytes of numbers.
        let plan = |a: (usize, usize), b: (usize, usize), c: (usize, usize)| {
            let mut body = vec![0_u8; 53];
            for (n, len) in [a, b, c] {
                body.extend_from_slice(&texts(n, len));
            }
            body
        };
        let none = (0, 0);
        for body in [
            plan((MAX_LISTED, 1), none, none),
            plan(none, (MAX_LISTED, 1), none),
            plan(none, none, (MAX_BLOCKERS, 1)),
            plan(none, none, (1, MAX_TEXT)),
        ] {
            let record = RekeyPlanRecord::decode(&body).unwrap();
            assert!(record.encode().unwrap() == body);
        }
        for (i, body) in [
            plan((MAX_LISTED + 1, 0), none, none),
            plan(none, (MAX_LISTED + 1, 0), none),
            plan(none, none, (MAX_BLOCKERS + 1, 0)),
            plan(none, none, (1, MAX_TEXT + 1)),
        ]
        .iter()
        .enumerate()
        {
            assert!(RekeyPlanRecord::decode(body).is_err(), "case {i}");
        }
        // The two lists of a finished rekey, after 50 bytes of numbers.
        for (a, b, fits) in [
            (MAX_LISTED, MAX_LISTED, true),
            (MAX_LISTED + 1, 0, false),
            (0, MAX_LISTED + 1, false),
        ] {
            let mut body = vec![0_u8; 50];
            body.extend_from_slice(&texts(a, 1));
            body.extend_from_slice(&texts(b, 1));
            let decoded = RekeyOutcomeRecord::decode(&body);
            assert_eq!(decoded.is_ok(), fits, "{a} and {b}");
            if let Ok(record) = decoded {
                assert!(record.encode().unwrap() == body);
            }
        }
    }

    #[test]
    fn the_reset_body_carries_the_generation_the_next_page_and_the_lines() {
        let body = encode_reset_body(7, "  a\n  b\n", Some(2));
        assert_eq!(
            decode_reset_body(&body).unwrap(),
            (7, Some(2), "  a\n  b\n")
        );
        let last = encode_reset_body(u64::MAX, "", None);
        assert_eq!(decode_reset_body(&last).unwrap(), (u64::MAX, None, ""));
        // A next page that starts at u32::MAX is the end.
        assert_eq!(
            decode_reset_body(&encode_reset_body(1, "x", Some(u32::MAX)))
                .unwrap()
                .1,
            None
        );
        // Too short, or text that is not UTF-8.
        for len in 0..12 {
            assert!(decode_reset_body(&body[..len]).is_err());
        }
        let mut bad = encode_reset_body(1, "", None);
        bad.push(0xff);
        assert!(decode_reset_body(&bad).is_err());
    }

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
            AccessWire::Verified {
                generation: 7,
                changed_at: Some(1_800_000_000),
            },
            AccessWire::Verified {
                generation: 7,
                changed_at: None,
            },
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
                        cas: Vec::new(),
                        variables: None,
                        clock_warning: None,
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
            cas: Vec::new(),
            variables: None,
            clock_warning: None,
        };
        let body = base.encode();
        // A generation while sealed.
        let mut sealed_generation = body.clone();
        sealed_generation[8] = 1;
        assert!(StatusInfo::decode(&sealed_generation).is_err());
        // A change time while sealed.
        let mut sealed_change = body.clone();
        sealed_change[16] = 1;
        assert!(StatusInfo::decode(&sealed_change).is_err());
        // An unknown access state, an unknown CA state, a reason while listening.
        // The CA list (a u32 count), the variables flag and the clock-warning flag end the
        // body, so the reason is the seventh byte from the end.
        for (at, value) in [(0, 9), (17, 9), (body.len() - 7, 1)] {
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
    fn the_variable_counts_roundtrip_and_print_the_status_line() {
        let base = StatusInfo {
            access: AccessWire::Empty,
            ca: CaWire::Missing,
            listener: Listener::Listening,
            cas: Vec::new(),
            variables: None,
            clock_warning: None,
        };
        for counts in [
            VarCounts::default(),
            VarCounts {
                expiring: 3,
                expired: 1,
                disabled: 1,
            },
            VarCounts {
                expiring: u32::MAX,
                expired: u32::MAX,
                disabled: u32::MAX,
            },
        ] {
            let info = StatusInfo {
                variables: Some(counts),
                clock_warning: None,
                ..base.clone()
            };
            assert_eq!(StatusInfo::decode(&info.encode()).unwrap(), info);
        }
        // The last line, as the design words it; nothing for an unknown lifecycle.
        let info = StatusInfo {
            variables: Some(VarCounts {
                expiring: 3,
                expired: 1,
                disabled: 1,
            }),
            ..base.clone()
        };
        assert_eq!(
            info.lines(0).last().unwrap(),
            "variables: 3 expiring within 30 days, 1 expired, 1 disabled"
        );
        assert!(base.lines(0).iter().all(|l| !l.starts_with("variables:")));
        // The flag is 0 or 1, the counts are all or nothing, and nothing follows them.
        let known = info.encode();
        let mut broken = known.clone();
        let flag = broken.len() - 14;
        broken[flag] = 2;
        assert!(StatusInfo::decode(&broken).is_err());
        assert!(StatusInfo::decode(&known[..known.len() - 1]).is_err());
        let mut trailing = known.clone();
        trailing.push(0);
        assert!(StatusInfo::decode(&trailing).is_err());
        let mut unknown_with_counts = base.encode();
        unknown_with_counts.extend_from_slice(&[0; 12]);
        assert!(StatusInfo::decode(&unknown_with_counts).is_err());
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
    fn the_clock_warning_roundtrips_and_malformed_ones_are_refused() {
        let base = StatusInfo {
            access: AccessWire::Empty,
            ca: CaWire::Missing,
            listener: Listener::Listening,
            cas: Vec::new(),
            variables: None,
            clock_warning: None,
        };
        let text = "the system clock jumped forward by 3600 s: check time synchronisation";
        let info = StatusInfo {
            clock_warning: Some(text.to_owned()),
            ..base.clone()
        };
        assert_eq!(StatusInfo::decode(&info.encode()).unwrap(), info);
        assert!(
            info.lines(0)
                .last()
                .unwrap()
                .starts_with("clock: the system clock")
        );
        assert!(base.lines(0).iter().all(|l| !l.starts_with("clock:")));
        // A long one is cut to the cap on a character boundary, never refused on the way out.
        let long = StatusInfo {
            clock_warning: Some("ş".repeat(300)),
            ..base.clone()
        };
        let back = StatusInfo::decode(&long.encode())
            .unwrap()
            .clock_warning
            .unwrap();
        assert!(back.len() <= MAX_CLOCK_WARNING && back.chars().all(|c| c == 'ş'));
        // An empty text goes out as no warning, not as a body the decoder refuses.
        let empty = StatusInfo {
            clock_warning: Some(String::new()),
            ..base.clone()
        };
        assert_eq!(StatusInfo::decode(&empty.encode()).unwrap(), base);
        // Malformed: an unknown flag, an empty text, a text over the cap, a short text, bad
        // UTF-8 and trailing bytes.
        let none = base.encode();
        let flag = none.len() - 1;
        let with = |tail: &[u8]| {
            let mut body = none[..flag].to_vec();
            body.extend_from_slice(tail);
            body
        };
        for tail in [
            &[2][..],
            &[1, 0, 0],
            &[1, 1, 0],
            &[1, 0, 5, b'a'],
            &[1, 0, 2, 0xff, 0xfe],
            &[0, 0],
        ] {
            assert!(StatusInfo::decode(&with(tail)).is_err(), "{tail:?}");
        }
        let mut over = vec![1];
        over.extend_from_slice(&257_u16.to_be_bytes());
        over.extend_from_slice(&[b'a'; 257]);
        assert!(StatusInfo::decode(&with(&over)).is_err());
        let mut at_cap = vec![1];
        at_cap.extend_from_slice(&256_u16.to_be_bytes());
        at_cap.extend_from_slice(&[b'a'; 256]);
        assert!(StatusInfo::decode(&with(&at_cap)).is_ok());
    }

    #[test]
    fn status_lines_name_the_next_step() {
        let lines = StatusInfo {
            access: AccessWire::Failed(4),
            ca: CaWire::Missing,
            listener: Listener::Closed(ListenerReason::AccessFailed),
            cas: Vec::new(),
            variables: None,
            clock_warning: None,
        }
        .lines(0);
        assert!(lines[0].contains("`serafd access verify`"), "{lines:?}");
        assert!(lines[1].contains("`serafd ca init`"), "{lines:?}");
        assert!(lines[2].contains("`serafd access verify`"), "{lines:?}");
        let ready = StatusInfo {
            access: AccessWire::Verified {
                generation: 2,
                changed_at: None,
            },
            ca: CaWire::Ready {
                pin: "sha256:00".into(),
                not_after: 400 * 86_400,
            },
            listener: Listener::Listening,
            cas: Vec::new(),
            variables: None,
            clock_warning: None,
        }
        .lines(0);
        assert_eq!(ready[0], "access: verified, generation 2");
        let timed = StatusInfo {
            access: AccessWire::Verified {
                generation: 2,
                changed_at: Some(1_800_000_000),
            },
            ca: CaWire::Missing,
            listener: Listener::Listening,
            cas: Vec::new(),
            variables: None,
            clock_warning: None,
        }
        .lines(0);
        assert_eq!(
            timed[0],
            format!(
                "access: verified, generation 2, last change {} UTC",
                seraf_core::format_utc(1_800_000_000)
            )
        );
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
            cas: Vec::new(),
            variables: None,
            clock_warning: None,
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

    fn plan_record() -> RekeyPlanRecord {
        RekeyPlanRecord {
            master_key_id: 3,
            values: 12,
            notes: 3,
            credentials: 4,
            ca_keys: 1,
            generation: 42,
            unused_tokens: 2,
            token_identities: vec!["ci-7".into(), "ci-8".into()],
            users_signed_out_count: 2,
            users_signed_out: vec!["ayse".into(), "mehmet".into()],
            database_bytes: 1 << 20,
            free_bytes: Some(1 << 30),
            blockers: vec!["the store is damaged: run `serafd status`".into()],
        }
    }

    fn outcome_record() -> RekeyOutcomeRecord {
        RekeyOutcomeRecord {
            previous_master_key_id: 3,
            master_key_id: 4,
            previous_recovery_key: Some([1, 2, 3, 4]),
            recovery_key: [5, 6, 7, 8],
            passphrase_kept: true,
            values: 12,
            notes: 3,
            credentials: 4,
            ca_keys: 1,
            generation: 43,
            tokens_deleted: vec!["ci-7".into()],
            users_signed_out_count: 1,
            users_signed_out: vec!["ayse".into()],
            recovery_codes_deleted: 10,
        }
    }

    #[test]
    fn rekey_records_roundtrip_and_refuse_damage() {
        let plan = plan_record();
        let body = plan.encode().unwrap();
        assert_eq!(RekeyPlanRecord::decode(&body).unwrap(), plan);
        let empty = RekeyPlanRecord {
            token_identities: vec![],
            users_signed_out: vec![],
            blockers: vec![],
            free_bytes: None,
            ..plan
        };
        assert_eq!(
            RekeyPlanRecord::decode(&empty.encode().unwrap()).unwrap(),
            empty
        );
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(RekeyPlanRecord::decode(&trailing).is_err());
        assert!(RekeyPlanRecord::decode(&body[..body.len() - 1]).is_err());
        assert!(RekeyPlanRecord::decode(b"").is_err());
        // A free size without its flag.
        let mut no_flag = empty.encode().unwrap();
        no_flag[16 + 8 + 4 + 4 + 8 + 8] = 1;
        assert!(RekeyPlanRecord::decode(&no_flag).is_err());

        let outcome = outcome_record();
        let body = outcome.encode().unwrap();
        assert_eq!(RekeyOutcomeRecord::decode(&body).unwrap(), outcome);
        let first = RekeyOutcomeRecord {
            previous_recovery_key: None,
            passphrase_kept: false,
            ..outcome
        };
        assert_eq!(
            RekeyOutcomeRecord::decode(&first.encode().unwrap()).unwrap(),
            first
        );
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(RekeyOutcomeRecord::decode(&trailing).is_err());
        assert!(RekeyOutcomeRecord::decode(&body[..body.len() - 1]).is_err());
        // An id without its flag, and a flag that is not 0 or 1.
        let mut no_flag = first.encode().unwrap();
        no_flag[9] = 1;
        assert!(RekeyOutcomeRecord::decode(&no_flag).is_err());
        let mut bad_flag = body;
        bad_flag[8] = 2;
        assert!(RekeyOutcomeRecord::decode(&bad_flag).is_err());
    }

    /// The client must be able to read every answer the server can write, however much there is to
    /// say: more and longer texts than fit, also with characters of several bytes at the cut.
    #[test]
    fn an_answer_cut_to_its_limits_can_always_be_read() {
        for text in [
            "a".repeat(MAX_TEXT + 1),
            "€".repeat(MAX_TEXT),
            String::new(),
        ] {
            let many = vec![text; MAX_LISTED + 1];
            let plan = RekeyPlanRecord {
                token_identities: many.clone(),
                users_signed_out: many.clone(),
                blockers: many.clone(),
                ..plan_record()
            };
            let body = plan.encode().unwrap();
            let read = RekeyPlanRecord::decode(&body).unwrap();
            assert_eq!(read.token_identities.len(), MAX_LISTED);
            assert_eq!(read.blockers.len(), MAX_BLOCKERS);
            assert!(read.encode().unwrap() == body);

            let outcome = RekeyOutcomeRecord {
                tokens_deleted: many.clone(),
                users_signed_out: many,
                ..outcome_record()
            };
            let body = outcome.encode().unwrap();
            let read = RekeyOutcomeRecord::decode(&body).unwrap();
            assert_eq!(read.tokens_deleted.len(), MAX_LISTED);
            assert!(read.encode().unwrap() == body);
        }
    }

    #[test]
    fn the_rekey_lists_are_capped_and_a_huge_count_is_refused() {
        let many: Vec<String> = (0..MAX_LISTED + 50).map(|i| format!("u{i}")).collect();
        let record = RekeyPlanRecord {
            users_signed_out_count: u32::try_from(many.len()).unwrap(),
            users_signed_out: many,
            ..plan_record()
        };
        let decoded = RekeyPlanRecord::decode(&record.encode().unwrap()).unwrap();
        assert_eq!(decoded.users_signed_out.len(), MAX_LISTED);
        assert_eq!(decoded.users_signed_out_count, 250);
        let mut body = plan_record().encode().unwrap();
        let at = 20 + 8 + 4 + 4 + 8 + 1 + 8;
        body[at..at + 4].copy_from_slice(&[0xff; 4]);
        assert!(RekeyPlanRecord::decode(&body).is_err());
    }

    fn backup_record() -> BackupSummaryRecord {
        BackupSummaryRecord {
            path: PathBuf::from("/data/.seraf-backup-0123456789abcdef.tmp"),
            schema_version: 4,
            master_key_id: 2,
            recovery_key: Some([1, 2, 3, 4]),
            passphrase_set_at: 1_800_000_000,
            generation: Some(9),
            generation_verified: true,
            access_changed_at: Some(1_800_000_100),
            newest_audit_at: Some(1_800_000_200),
            counts: StoreCounts {
                repositories: 1,
                environments: 2,
                variables: 3,
                identities: 4,
                audit_entries: 5,
            },
            bytes: 123_456,
        }
    }

    #[test]
    fn a_backup_summary_roundtrips_and_refuses_what_does_not_fit() {
        let record = backup_record();
        let body = record.encode().unwrap();
        assert_eq!(BackupSummaryRecord::decode(&body).unwrap(), record);
        let bare = BackupSummaryRecord {
            recovery_key: None,
            generation: None,
            generation_verified: false,
            access_changed_at: None,
            newest_audit_at: None,
            ..record
        };
        assert_eq!(
            BackupSummaryRecord::decode(&bare.encode().unwrap()).unwrap(),
            bare
        );
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(BackupSummaryRecord::decode(&trailing).is_err());
        assert!(BackupSummaryRecord::decode(&body[..body.len() - 1]).is_err());
        assert!(BackupSummaryRecord::decode(b"").is_err());
        // A path that claims more than the body holds.
        assert!(BackupSummaryRecord::decode(&[0xff, 0xff, 1]).is_err());
        // A value without its flag.
        let path_len = backup_record().path.as_os_str().len();
        let mut stray = bare.encode().unwrap();
        stray[2 + path_len + 8 + 1 + 3] = 1; // the recovery id, flag clear
        assert!(BackupSummaryRecord::decode(&stray).is_err());
        let mut bad_flag = body;
        bad_flag[2 + path_len + 8] = 2;
        assert!(BackupSummaryRecord::decode(&bad_flag).is_err());
        let long = BackupSummaryRecord {
            path: PathBuf::from("/".repeat(70_000)),
            ..backup_record()
        };
        assert!(long.encode().is_err());
    }
}
