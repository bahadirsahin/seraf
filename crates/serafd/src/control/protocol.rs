//! The control socket framing (version 3).
//!
//! Request: `"SRFC"`, version, opcode, payload length (u32 big-endian), payload.
//! The payload limit is per opcode and checked before anything is allocated.
//!
//! - Opcodes 1 to 7: a payload that carries secrets is a list of fields, each a
//!   u16 big-endian length followed by that many bytes.
//! - Opcodes 8 to 10 (variables): a selector, a name, and for `set` a flags
//!   byte and the value as the rest of the payload (a u16 length cannot carry
//!   a 64 KiB value, and an empty value is legal).
//!
//! Selector: kind (u8), repository, environment; the two names are each a u8
//! length followed by that many bytes. Kind 0 is all (`VAR_LIST` only), 1
//! global, 2 repository, 3 environment.
//!
//! Response: `"SRFC"`, version, status, state, recovery, recovery id (4 bytes),
//! message length (u32 big-endian), body length (u32 big-endian), message, body.
//! The body is empty except for a successful `VAR_LIST`. It is never logged.
//!
//! - Opcodes 24 and 25 (`CA_INIT`, `CA_SHOW`) carry no payload. Their answer is in
//!   the message: the CA's pin and expiry.

use std::fmt;
use std::io::{self, Read, Write};

use seraf_core::{
    EnvironmentName, MAX_ENVIRONMENT_LEN, MAX_NAME_LEN, MAX_SLUG_LEN, MAX_VALUE_LEN,
    RepositorySlug, VariableName,
};
use seraf_store::{SealState, SecuredChoice};
use zeroize::Zeroizing;

const MAGIC: [u8; 4] = *b"SRFC";
const VERSION: u8 = 3;
/// Longest payload on the wire (the store enforces its own, lower limits).
pub const MAX_PAYLOAD: usize = 4096;
/// Longest single field of a payload.
pub const MAX_FIELD: usize = 1024;
/// Longest response message; longer ones are truncated when written.
pub const MAX_MESSAGE: usize = 1024;

const OP_STATUS: u8 = 1;
const OP_INIT: u8 = 2;
const OP_UNSEAL: u8 = 3;
const OP_SEAL: u8 = 4;
const OP_RECOVER: u8 = 5;
const OP_CHANGE_PASSPHRASE: u8 = 6;
const OP_ROTATE_RECOVERY: u8 = 7;
const OP_VAR_LIST: u8 = 8;
const OP_VAR_SET: u8 = 9;
const OP_VAR_DELETE: u8 = 10;
// Opcodes 11 to 23 are for the identity, rule, token, environment and access commands.
const OP_CA_INIT: u8 = 24;
const OP_CA_SHOW: u8 = 25;

const REQUEST_HEADER: usize = 10;
const RESPONSE_HEADER: usize = 20;
/// Longest response body (the variable listing); never truncated.
pub const MAX_BODY: usize = 1 << 20;

// Names are length-prefixed with one byte.
const _: () = assert!(MAX_NAME_LEN <= 255 && MAX_SLUG_LEN <= 255 && MAX_ENVIRONMENT_LEN <= 255);

/// A selector: kind, then the repository and environment names.
const MIN_SELECTOR: usize = 3;
const MAX_SELECTOR: usize = 1 + (1 + MAX_SLUG_LEN) + (1 + MAX_ENVIRONMENT_LEN);
/// A variable name, length-prefixed.
const MIN_NAME_FIELD: usize = 2;
const MAX_NAME_FIELD: usize = 1 + MAX_NAME_LEN;
/// Per-opcode payload limits of the variable requests.
const MAX_LIST_PAYLOAD: usize = MAX_SELECTOR;
const MIN_SET_PAYLOAD: usize = MIN_SELECTOR + MIN_NAME_FIELD + 1;
const MAX_SET_PAYLOAD: usize = MAX_SELECTOR + MAX_NAME_FIELD + 1 + MAX_VALUE_LEN;
const MIN_DELETE_PAYLOAD: usize = MIN_SELECTOR + MIN_NAME_FIELD;
const MAX_DELETE_PAYLOAD: usize = MAX_SELECTOR + MAX_NAME_FIELD;

const FLAG_SECURED: u8 = 1;
const FLAG_PLAIN: u8 = 2;
const FLAG_CHOICE_MASK: u8 = 3;
const FLAG_CREATE: u8 = 4;

/// A secret field: zeroized on drop.
pub type Secret = Zeroizing<Vec<u8>>;

/// Which variables a request is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    /// Everything (`VAR_LIST` only).
    All,
    /// The global variables.
    Global,
    /// A repository's own variables; for a listing, also those of all its environments.
    Repository(RepositorySlug),
    /// One environment of a repository.
    Environment(RepositorySlug, EnvironmentName),
}

impl Selector {
    const fn kind(&self) -> u8 {
        match self {
            Self::All => 0,
            Self::Global => 1,
            Self::Repository(_) => 2,
            Self::Environment(..) => 3,
        }
    }

    fn repository(&self) -> &[u8] {
        match self {
            Self::All | Self::Global => b"",
            Self::Repository(r) | Self::Environment(r, _) => r.as_str().as_bytes(),
        }
    }

    fn environment(&self) -> &[u8] {
        match self {
            Self::Environment(_, e) => e.as_str().as_bytes(),
            _ => b"",
        }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        // Names are at most 128 and 64 bytes, so the casts cannot truncate.
        out.push(self.kind());
        for name in [self.repository(), self.environment()] {
            out.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(name);
        }
    }
}

/// A request. Secret fields are zeroized on drop and hidden from `Debug`.
pub enum Request {
    /// Ask for the seal state (and the recovery state).
    Status,
    /// Create the keystore with this passphrase and recovery key (written form).
    Init {
        /// The new unseal passphrase.
        passphrase: Secret,
        /// The recovery key, as written.
        recovery_key: Secret,
    },
    /// Unseal with this passphrase.
    Unseal(Secret),
    /// Seal the store.
    Seal,
    /// Use the recovery key to set a new passphrase (and unseal a sealed store).
    Recover {
        /// The recovery key, as written.
        recovery_key: Secret,
        /// The new unseal passphrase.
        new_passphrase: Secret,
    },
    /// Replace the passphrase, proving the current one.
    ChangePassphrase {
        /// The current passphrase.
        current: Secret,
        /// The new passphrase.
        new: Secret,
    },
    /// Replace (or create) the recovery key, proving the passphrase.
    RotateRecovery {
        /// The current passphrase.
        passphrase: Secret,
        /// The new recovery key, as written.
        new_recovery_key: Secret,
    },
    /// List variables (names and metadata, never values).
    VarList(Selector),
    /// Write a new version of a variable.
    VarSet {
        /// Where it lives (global, repository or environment).
        target: Selector,
        /// Its name.
        name: VariableName,
        /// What to do with the `secured` flag.
        secured: SecuredChoice,
        /// Create a missing repository or environment first.
        create: bool,
        /// The value, UTF-8 not yet checked.
        value: Secret,
    },
    /// Delete a variable and all its versions.
    VarDelete {
        /// Where it lives (global, repository or environment).
        target: Selector,
        /// Its name.
        name: VariableName,
    },
    /// Create the CA of a store from before M2; does nothing if there is one.
    CaInit,
    /// Show the CA's pin and expiry.
    CaShow,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Status => "Request::Status",
            Self::Init { .. } => "Request::Init([REDACTED])",
            Self::Unseal(_) => "Request::Unseal([REDACTED])",
            Self::Seal => "Request::Seal",
            Self::Recover { .. } => "Request::Recover([REDACTED])",
            Self::ChangePassphrase { .. } => "Request::ChangePassphrase([REDACTED])",
            Self::RotateRecovery { .. } => "Request::RotateRecovery([REDACTED])",
            Self::VarList(_) => "Request::VarList",
            Self::VarSet { .. } => "Request::VarSet([REDACTED])",
            Self::VarDelete { .. } => "Request::VarDelete",
            Self::CaInit => "Request::CaInit",
            Self::CaShow => "Request::CaShow",
        })
    }
}

impl PartialEq for Request {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Status, Self::Status)
            | (Self::Seal, Self::Seal)
            | (Self::CaInit, Self::CaInit)
            | (Self::CaShow, Self::CaShow) => true,
            (Self::Unseal(a), Self::Unseal(b)) => a == b,
            (
                Self::Init {
                    passphrase: a1,
                    recovery_key: a2,
                },
                Self::Init {
                    passphrase: b1,
                    recovery_key: b2,
                },
            )
            | (
                Self::Recover {
                    recovery_key: a1,
                    new_passphrase: a2,
                },
                Self::Recover {
                    recovery_key: b1,
                    new_passphrase: b2,
                },
            )
            | (
                Self::ChangePassphrase {
                    current: a1,
                    new: a2,
                },
                Self::ChangePassphrase {
                    current: b1,
                    new: b2,
                },
            )
            | (
                Self::RotateRecovery {
                    passphrase: a1,
                    new_recovery_key: a2,
                },
                Self::RotateRecovery {
                    passphrase: b1,
                    new_recovery_key: b2,
                },
            ) => a1 == b1 && a2 == b2,
            (Self::VarList(a), Self::VarList(b)) => a == b,
            (
                Self::VarSet {
                    target: t1,
                    name: n1,
                    secured: s1,
                    create: c1,
                    value: v1,
                },
                Self::VarSet {
                    target: t2,
                    name: n2,
                    secured: s2,
                    create: c2,
                    value: v2,
                },
            ) => t1 == t2 && n1 == n2 && s1 == s2 && c1 == c2 && v1 == v2,
            (
                Self::VarDelete {
                    target: t1,
                    name: n1,
                },
                Self::VarDelete {
                    target: t2,
                    name: n2,
                },
            ) => t1 == t2 && n1 == n2,
            _ => false,
        }
    }
}

/// The outcome of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Done.
    Ok,
    /// The frame was malformed.
    BadRequest,
    /// The peer is not the daemon's own user.
    Forbidden,
    /// The passphrase did not match.
    WrongPassphrase,
    /// The passphrase breaks the rules for passphrases.
    PassphraseRejected,
    /// The request does not fit the seal state.
    InvalidState,
    /// Anything else.
    Error,
    /// The recovery key did not match.
    WrongRecoveryKey,
    /// A repository, environment or variable does not exist.
    NotFound,
    /// The request conflicts with what is stored (a secured variable made plain).
    Conflict,
}

impl Status {
    const fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::BadRequest => 1,
            Self::Forbidden => 2,
            Self::WrongPassphrase => 3,
            Self::PassphraseRejected => 4,
            Self::InvalidState => 5,
            Self::Error => 6,
            Self::WrongRecoveryKey => 7,
            Self::NotFound => 8,
            Self::Conflict => 9,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            1 => Self::BadRequest,
            2 => Self::Forbidden,
            3 => Self::WrongPassphrase,
            4 => Self::PassphraseRejected,
            5 => Self::InvalidState,
            6 => Self::Error,
            7 => Self::WrongRecoveryKey,
            8 => Self::NotFound,
            9 => Self::Conflict,
            _ => return None,
        })
    }
}

/// The seal state as reported on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireState {
    /// No keystore yet.
    Uninitialized,
    /// Keystore present, master key not in memory.
    Sealed,
    /// Master key in memory.
    Unsealed,
    /// Not reported (sent with refusals).
    Unknown,
}

impl WireState {
    const fn code(self) -> u8 {
        match self {
            Self::Uninitialized => 0,
            Self::Sealed => 1,
            Self::Unsealed => 2,
            Self::Unknown => 0xFF,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Uninitialized,
            1 => Self::Sealed,
            2 => Self::Unsealed,
            0xFF => Self::Unknown,
            _ => return None,
        })
    }

    /// The word printed by `serafd status`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uninitialized => "uninitialized",
            Self::Sealed => "sealed",
            Self::Unsealed => "unsealed",
            Self::Unknown => "unknown",
        }
    }
}

impl From<SealState> for WireState {
    fn from(state: SealState) -> Self {
        match state {
            SealState::Uninitialized => Self::Uninitialized,
            SealState::Sealed => Self::Sealed,
            SealState::Unsealed => Self::Unsealed,
        }
    }
}

/// The recovery key's state as reported on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireRecovery {
    /// Not reported (refusals, or no keystore yet).
    NotReported,
    /// The store has no recovery key.
    Missing,
    /// The store has a recovery key with this id.
    Present([u8; 4]),
    /// The recovery record is damaged.
    Damaged,
}

impl WireRecovery {
    const fn code(self) -> u8 {
        match self {
            Self::NotReported => 0,
            Self::Missing => 1,
            Self::Present(_) => 2,
            Self::Damaged => 3,
        }
    }

    const fn id(self) -> [u8; 4] {
        match self {
            Self::Present(id) => id,
            _ => [0; 4],
        }
    }

    const fn from_wire(code: u8, id: [u8; 4]) -> Option<Self> {
        // The id is all zero unless a key is present.
        let zero = u32::from_be_bytes(id) == 0;
        Some(match code {
            0 if zero => Self::NotReported,
            1 if zero => Self::Missing,
            2 => Self::Present(id),
            3 if zero => Self::Damaged,
            _ => return None,
        })
    }
}

/// A response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// Outcome.
    pub status: Status,
    /// Seal state after the request.
    pub state: WireState,
    /// Recovery key state after the request.
    pub recovery: WireRecovery,
    /// Human-readable text (never secret).
    pub message: String,
    /// Binary payload of a listing; empty otherwise. Never logged.
    pub body: Vec<u8>,
}

impl Response {
    /// A response with a message and no recovery state.
    pub fn new(status: Status, state: WireState, message: impl Into<String>) -> Self {
        Self {
            status,
            state,
            recovery: WireRecovery::NotReported,
            message: message.into(),
            body: Vec::new(),
        }
    }

    /// The same response with a body.
    #[must_use]
    pub fn with_body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
        self
    }

    /// The same response with a recovery state.
    #[must_use]
    pub fn with_recovery(mut self, recovery: WireRecovery) -> Self {
        self.recovery = recovery;
        self
    }
}

/// Why a frame was rejected.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// The first four bytes are not `SRFC`.
    #[error("bad magic")]
    BadMagic,
    /// A protocol version this build does not speak.
    #[error("unsupported protocol version {0}")]
    BadVersion(u8),
    /// An opcode that does not exist.
    #[error("unknown opcode {0}")]
    BadOpcode(u8),
    /// An unknown status or state code.
    #[error("unknown response code")]
    BadCode,
    /// A payload or message length that is not allowed.
    #[error("bad payload length {0}")]
    BadLength(usize),
    /// The payload's fields are malformed (wrong count, empty, too long or trailing bytes).
    #[error("malformed payload fields")]
    BadFields,
    /// The message is not UTF-8.
    #[error("message is not valid UTF-8")]
    BadMessage,
    /// A response body that does not parse.
    #[error("malformed response body")]
    BadBody,
    /// The peer closed the connection mid-frame.
    #[error("truncated frame")]
    Truncated,
    /// A read or write failed.
    #[error("i/o error: {0}")]
    Io(io::Error),
}

impl From<io::Error> for ProtocolError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(err)
        }
    }
}

impl ProtocolError {
    /// Whether the frame itself was bad (as opposed to the connection failing).
    #[must_use]
    pub const fn is_framing(&self) -> bool {
        !matches!(self, Self::Io(_) | Self::Truncated)
    }
}

/// Writes a request. Secret fields are written straight from their own buffers.
///
/// # Errors
///
/// Fails if a field is empty or over the limit, a variable request names no
/// valid target, or the write fails.
pub fn write_request(w: &mut impl Write, req: &Request) -> Result<(), ProtocolError> {
    let (op, fields): (u8, Vec<&[u8]>) = match req {
        Request::Status => (OP_STATUS, vec![]),
        Request::Seal => (OP_SEAL, vec![]),
        Request::CaInit => (OP_CA_INIT, vec![]),
        Request::CaShow => (OP_CA_SHOW, vec![]),
        Request::Unseal(p) => (OP_UNSEAL, vec![p.as_slice()]),
        Request::Init {
            passphrase,
            recovery_key,
        } => (
            OP_INIT,
            vec![passphrase.as_slice(), recovery_key.as_slice()],
        ),
        Request::Recover {
            recovery_key,
            new_passphrase,
        } => (
            OP_RECOVER,
            vec![recovery_key.as_slice(), new_passphrase.as_slice()],
        ),
        Request::ChangePassphrase { current, new } => (
            OP_CHANGE_PASSPHRASE,
            vec![current.as_slice(), new.as_slice()],
        ),
        Request::RotateRecovery {
            passphrase,
            new_recovery_key,
        } => (
            OP_ROTATE_RECOVERY,
            vec![passphrase.as_slice(), new_recovery_key.as_slice()],
        ),
        Request::VarList(_) | Request::VarSet { .. } | Request::VarDelete { .. } => {
            return write_var_request(w, req);
        }
    };
    let mut total = 0_usize;
    let mut lengths = Vec::with_capacity(fields.len());
    for field in &fields {
        if !(1..=MAX_FIELD).contains(&field.len()) {
            return Err(ProtocolError::BadLength(field.len()));
        }
        let len = u16::try_from(field.len()).map_err(|_| ProtocolError::BadLength(field.len()))?;
        lengths.push(len);
        total += 2 + field.len();
    }
    write_header(w, op, total)?;
    for (field, field_len) in fields.iter().zip(lengths) {
        w.write_all(&field_len.to_be_bytes())?;
        w.write_all(field)?;
    }
    w.flush()?;
    Ok(())
}

fn write_header(w: &mut impl Write, op: u8, payload_len: usize) -> Result<(), ProtocolError> {
    let len = u32::try_from(payload_len).map_err(|_| ProtocolError::BadLength(payload_len))?;
    let mut header = [0_u8; REQUEST_HEADER];
    header[..4].copy_from_slice(&MAGIC);
    header[4] = VERSION;
    header[5] = op;
    header[6..].copy_from_slice(&len.to_be_bytes());
    w.write_all(&header)?;
    Ok(())
}

/// Writes a variable request. The value, if any, goes out with its own
/// `write_all`, never through a formatter or a copy.
fn write_var_request(w: &mut impl Write, req: &Request) -> Result<(), ProtocolError> {
    let mut head = Vec::with_capacity(MAX_SELECTOR + MAX_NAME_FIELD + 1);
    let (op, value): (u8, &[u8]) = match req {
        Request::VarList(selector) => {
            selector.write_to(&mut head);
            (OP_VAR_LIST, b"")
        }
        Request::VarSet {
            target,
            name,
            secured,
            create,
            value,
        } => {
            if matches!(target, Selector::All) || (*create && matches!(target, Selector::Global)) {
                return Err(ProtocolError::BadFields);
            }
            if value.len() > MAX_VALUE_LEN {
                return Err(ProtocolError::BadLength(value.len()));
            }
            target.write_to(&mut head);
            head.push(u8::try_from(name.as_str().len()).unwrap_or(u8::MAX));
            head.extend_from_slice(name.as_str().as_bytes());
            let choice = match secured {
                SecuredChoice::Keep => 0,
                SecuredChoice::Secured => FLAG_SECURED,
                SecuredChoice::Plain => FLAG_PLAIN,
            };
            head.push(choice | if *create { FLAG_CREATE } else { 0 });
            (OP_VAR_SET, value.as_slice())
        }
        Request::VarDelete { target, name } => {
            if matches!(target, Selector::All) {
                return Err(ProtocolError::BadFields);
            }
            target.write_to(&mut head);
            head.push(u8::try_from(name.as_str().len()).unwrap_or(u8::MAX));
            head.extend_from_slice(name.as_str().as_bytes());
            (OP_VAR_DELETE, b"")
        }
        _ => return Err(ProtocolError::BadFields),
    };
    write_header(w, op, head.len() + value.len())?;
    w.write_all(&head)?;
    w.write_all(value)?;
    w.flush()?;
    Ok(())
}

/// Splits a payload into exactly `N` fields, each in its own zeroized buffer.
fn split_fields<const N: usize>(payload: &[u8]) -> Result<[Secret; N], ProtocolError> {
    let mut fields: Vec<Secret> = Vec::with_capacity(N);
    let mut rest = payload;
    while !rest.is_empty() {
        let Some((prefix, tail)) = rest.split_first_chunk::<2>() else {
            return Err(ProtocolError::BadFields);
        };
        let len = usize::from(u16::from_be_bytes(*prefix));
        if !(1..=MAX_FIELD).contains(&len) || len > tail.len() || fields.len() == N {
            return Err(ProtocolError::BadFields);
        }
        let (bytes, tail) = tail.split_at(len);
        let mut field = Zeroizing::new(Vec::with_capacity(len));
        field.extend_from_slice(bytes);
        fields.push(field);
        rest = tail;
    }
    <[Secret; N]>::try_from(fields).map_err(|_| ProtocolError::BadFields)
}

/// Reads a payload of `len` bytes and splits it into `N` fields.
fn read_fields<const N: usize>(
    r: &mut impl Read,
    len: usize,
) -> Result<[Secret; N], ProtocolError> {
    let payload = read_payload(r, len, 3..=MAX_PAYLOAD)?;
    split_fields(&payload)
}

/// Reads a payload whose length is in `limits`; the buffer is allocated only after the check.
fn read_payload(
    r: &mut impl Read,
    len: usize,
    limits: std::ops::RangeInclusive<usize>,
) -> Result<Secret, ProtocolError> {
    if !limits.contains(&len) {
        return Err(ProtocolError::BadLength(len));
    }
    let mut payload = Zeroizing::new(vec![0_u8; len]);
    r.read_exact(&mut payload)?;
    Ok(payload)
}

fn utf8(bytes: &[u8]) -> Result<&str, ProtocolError> {
    std::str::from_utf8(bytes).map_err(|_| ProtocolError::BadFields)
}

/// A cursor over a variable payload.
struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Result<u8, ProtocolError> {
        let (first, rest) = self.rest.split_first().ok_or(ProtocolError::BadFields)?;
        self.rest = rest;
        Ok(*first)
    }

    /// A u8 length followed by that many bytes.
    fn lp8(&mut self) -> Result<&'a [u8], ProtocolError> {
        let len = usize::from(self.u8()?);
        if len > self.rest.len() {
            return Err(ProtocolError::BadFields);
        }
        let (bytes, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(bytes)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        let (head, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(ProtocolError::BadBody)?;
        self.rest = rest;
        Ok(*head)
    }

    fn finish(&self) -> Result<(), ProtocolError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(ProtocolError::BadFields)
        }
    }

    fn selector(&mut self, allow_all: bool) -> Result<Selector, ProtocolError> {
        let kind = self.u8()?;
        let repo = self.lp8()?;
        let env = self.lp8()?;
        let slug = |bytes| RepositorySlug::new(utf8(bytes)?).map_err(|_| ProtocolError::BadFields);
        match (kind, repo.is_empty(), env.is_empty()) {
            (0, true, true) if allow_all => Ok(Selector::All),
            (1, true, true) => Ok(Selector::Global),
            (2, false, true) => Ok(Selector::Repository(slug(repo)?)),
            (3, false, false) => {
                let env = EnvironmentName::new(utf8(env)?).map_err(|_| ProtocolError::BadFields)?;
                Ok(Selector::Environment(slug(repo)?, env))
            }
            _ => Err(ProtocolError::BadFields),
        }
    }

    fn name(&mut self) -> Result<VariableName, ProtocolError> {
        VariableName::new(utf8(self.lp8()?)?).map_err(|_| ProtocolError::BadFields)
    }
}

fn read_var_list(r: &mut impl Read, len: usize) -> Result<Request, ProtocolError> {
    let payload = read_payload(r, len, MIN_SELECTOR..=MAX_LIST_PAYLOAD)?;
    let mut cursor = Cursor { rest: &payload };
    let selector = cursor.selector(true)?;
    cursor.finish()?;
    Ok(Request::VarList(selector))
}

fn read_var_set(r: &mut impl Read, len: usize) -> Result<Request, ProtocolError> {
    let payload = read_payload(r, len, MIN_SET_PAYLOAD..=MAX_SET_PAYLOAD)?;
    let mut cursor = Cursor { rest: &payload };
    let target = cursor.selector(false)?;
    let name = cursor.name()?;
    let flags = cursor.u8()?;
    let secured = match flags & FLAG_CHOICE_MASK {
        0 => SecuredChoice::Keep,
        FLAG_SECURED => SecuredChoice::Secured,
        FLAG_PLAIN => SecuredChoice::Plain,
        _ => return Err(ProtocolError::BadFields),
    };
    let create = flags & FLAG_CREATE != 0;
    if flags & !(FLAG_CHOICE_MASK | FLAG_CREATE) != 0
        || (create && matches!(target, Selector::Global))
    {
        return Err(ProtocolError::BadFields);
    }
    // The value is the rest of the payload, copied into a buffer of its exact size.
    let mut value = Zeroizing::new(Vec::with_capacity(cursor.rest.len()));
    value.extend_from_slice(cursor.rest);
    Ok(Request::VarSet {
        target,
        name,
        secured,
        create,
        value,
    })
}

fn read_var_delete(r: &mut impl Read, len: usize) -> Result<Request, ProtocolError> {
    let payload = read_payload(r, len, MIN_DELETE_PAYLOAD..=MAX_DELETE_PAYLOAD)?;
    let mut cursor = Cursor { rest: &payload };
    let target = cursor.selector(false)?;
    let name = cursor.name()?;
    cursor.finish()?;
    Ok(Request::VarDelete { target, name })
}

/// Reads and validates a request.
///
/// The payload buffer is allocated only after its length is validated against
/// the limit of its opcode.
///
/// # Errors
///
/// Any framing violation, or an I/O failure.
pub fn read_request(r: &mut impl Read) -> Result<Request, ProtocolError> {
    let mut header = [0_u8; REQUEST_HEADER];
    r.read_exact(&mut header)?;
    if header[..4] != MAGIC {
        return Err(ProtocolError::BadMagic);
    }
    if header[4] != VERSION {
        return Err(ProtocolError::BadVersion(header[4]));
    }
    let op = header[5];
    let len = usize::try_from(u32::from_be_bytes([
        header[6], header[7], header[8], header[9],
    ]))
    .map_err(|_| ProtocolError::BadLength(usize::MAX))?;
    match op {
        OP_STATUS | OP_SEAL | OP_CA_INIT | OP_CA_SHOW => {
            if len != 0 {
                return Err(ProtocolError::BadLength(len));
            }
            Ok(match op {
                OP_STATUS => Request::Status,
                OP_SEAL => Request::Seal,
                OP_CA_INIT => Request::CaInit,
                _ => Request::CaShow,
            })
        }
        OP_UNSEAL => {
            let [passphrase] = read_fields::<1>(r, len)?;
            Ok(Request::Unseal(passphrase))
        }
        OP_INIT => {
            let [passphrase, recovery_key] = read_fields::<2>(r, len)?;
            Ok(Request::Init {
                passphrase,
                recovery_key,
            })
        }
        OP_RECOVER => {
            let [recovery_key, new_passphrase] = read_fields::<2>(r, len)?;
            Ok(Request::Recover {
                recovery_key,
                new_passphrase,
            })
        }
        OP_CHANGE_PASSPHRASE => {
            let [current, new] = read_fields::<2>(r, len)?;
            Ok(Request::ChangePassphrase { current, new })
        }
        OP_ROTATE_RECOVERY => {
            let [passphrase, new_recovery_key] = read_fields::<2>(r, len)?;
            Ok(Request::RotateRecovery {
                passphrase,
                new_recovery_key,
            })
        }
        OP_VAR_LIST => read_var_list(r, len),
        OP_VAR_SET => read_var_set(r, len),
        OP_VAR_DELETE => read_var_delete(r, len),
        other => Err(ProtocolError::BadOpcode(other)),
    }
}

/// Writes a response, truncating an over-long message at a character boundary.
///
/// # Errors
///
/// Fails if the body is over [`MAX_BODY`] (nothing is written then), or the write fails.
pub fn write_response(w: &mut impl Write, resp: &Response) -> Result<(), ProtocolError> {
    if resp.body.len() > MAX_BODY {
        return Err(ProtocolError::BadLength(resp.body.len()));
    }
    let mut end = resp.message.len().min(MAX_MESSAGE);
    while !resp.message.is_char_boundary(end) {
        end -= 1;
    }
    let message = &resp.message.as_bytes()[..end];
    let len = u32::try_from(message.len()).map_err(|_| ProtocolError::BadLength(message.len()))?;
    let body_len =
        u32::try_from(resp.body.len()).map_err(|_| ProtocolError::BadLength(resp.body.len()))?;
    let mut frame = Vec::with_capacity(RESPONSE_HEADER + message.len() + resp.body.len());
    frame.extend_from_slice(&MAGIC);
    frame.push(VERSION);
    frame.push(resp.status.code());
    frame.push(resp.state.code());
    frame.push(resp.recovery.code());
    frame.extend_from_slice(&resp.recovery.id());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body_len.to_be_bytes());
    frame.extend_from_slice(message);
    frame.extend_from_slice(&resp.body);
    w.write_all(&frame)?;
    w.flush()?;
    Ok(())
}

/// Reads and validates a response.
///
/// # Errors
///
/// Any framing violation, or an I/O failure.
pub fn read_response(r: &mut impl Read) -> Result<Response, ProtocolError> {
    let mut header = [0_u8; RESPONSE_HEADER];
    r.read_exact(&mut header)?;
    if header[..4] != MAGIC {
        return Err(ProtocolError::BadMagic);
    }
    if header[4] != VERSION {
        return Err(ProtocolError::BadVersion(header[4]));
    }
    let status = Status::from_code(header[5]).ok_or(ProtocolError::BadCode)?;
    let state = WireState::from_code(header[6]).ok_or(ProtocolError::BadCode)?;
    let recovery =
        WireRecovery::from_wire(header[7], [header[8], header[9], header[10], header[11]])
            .ok_or(ProtocolError::BadCode)?;
    let len = usize::try_from(u32::from_be_bytes([
        header[12], header[13], header[14], header[15],
    ]))
    .map_err(|_| ProtocolError::BadLength(usize::MAX))?;
    let body_len = usize::try_from(u32::from_be_bytes([
        header[16], header[17], header[18], header[19],
    ]))
    .map_err(|_| ProtocolError::BadLength(usize::MAX))?;
    if len > MAX_MESSAGE {
        return Err(ProtocolError::BadLength(len));
    }
    if body_len > MAX_BODY {
        return Err(ProtocolError::BadLength(body_len));
    }
    let mut message = vec![0_u8; len];
    r.read_exact(&mut message)?;
    let message = String::from_utf8(message).map_err(|_| ProtocolError::BadMessage)?;
    let mut body = vec![0_u8; body_len];
    r.read_exact(&mut body)?;
    Ok(Response {
        status,
        state,
        recovery,
        message,
        body,
    })
}

/// One line of a variable listing: where a variable lives and its metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarEntry {
    /// The repository; `None` for a global variable.
    pub repository: Option<RepositorySlug>,
    /// The environment; `None` for global and repository variables.
    pub environment: Option<EnvironmentName>,
    /// The variable's name.
    pub name: VariableName,
    /// Whether it is secured.
    pub secured: bool,
    /// The newest version.
    pub version: u32,
    /// When the newest version was written, Unix seconds (UTC).
    pub updated_at: i64,
}

/// The smallest encoded entry: kind, three empty lp8 names, flag, version, time.
const MIN_ENTRY: usize = 1 + 3 + 1 + 4 + 8;

/// Encodes a listing: count (u32), then each entry as kind (1 global, 2
/// repository, 3 environment), repository, environment, name (each a u8
/// length and bytes), secured (u8), version (u32), updated (i64).
///
/// # Errors
///
/// [`ProtocolError::BadBody`] for an entry that has an environment but no repository.
pub fn encode_list(entries: &[VarEntry]) -> Result<Vec<u8>, ProtocolError> {
    let count = u32::try_from(entries.len()).map_err(|_| ProtocolError::BadBody)?;
    let mut out = Vec::with_capacity(4 + entries.len() * 48);
    out.extend_from_slice(&count.to_be_bytes());
    for e in entries {
        let selector = match (&e.repository, &e.environment) {
            (None, None) => Selector::Global,
            (Some(r), None) => Selector::Repository(r.clone()),
            (Some(r), Some(env)) => Selector::Environment(r.clone(), env.clone()),
            (None, Some(_)) => return Err(ProtocolError::BadBody),
        };
        selector.write_to(&mut out);
        out.push(u8::try_from(e.name.as_str().len()).unwrap_or(u8::MAX));
        out.extend_from_slice(e.name.as_str().as_bytes());
        out.push(u8::from(e.secured));
        out.extend_from_slice(&e.version.to_be_bytes());
        out.extend_from_slice(&e.updated_at.to_be_bytes());
    }
    Ok(out)
}

/// Decodes a listing written by [`encode_list`], validating every name.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] for anything malformed, including trailing bytes.
pub fn decode_list(body: &[u8]) -> Result<Vec<VarEntry>, ProtocolError> {
    let bad = |_| ProtocolError::BadBody;
    let (count, rest) = body
        .split_first_chunk::<4>()
        .ok_or(ProtocolError::BadBody)?;
    let count = usize::try_from(u32::from_be_bytes(*count)).map_err(bad)?;
    // A count the body cannot hold is refused before anything is reserved.
    if count > rest.len() / MIN_ENTRY {
        return Err(ProtocolError::BadBody);
    }
    let mut cursor = Cursor { rest };
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let selector = cursor.selector(false).map_err(|_| ProtocolError::BadBody)?;
        let (repository, environment) = match selector {
            Selector::Global => (None, None),
            Selector::Repository(r) => (Some(r), None),
            Selector::Environment(r, e) => (Some(r), Some(e)),
            Selector::All => return Err(ProtocolError::BadBody),
        };
        let name = cursor.name().map_err(|_| ProtocolError::BadBody)?;
        let secured = match cursor.u8().map_err(|_| ProtocolError::BadBody)? {
            0 => false,
            1 => true,
            _ => return Err(ProtocolError::BadBody),
        };
        let version = u32::from_be_bytes(cursor.array()?);
        let updated_at = i64::from_be_bytes(cursor.array()?);
        out.push(VarEntry {
            repository,
            environment,
            name,
            secured,
            version,
            updated_at,
        });
    }
    cursor.finish().map_err(|_| ProtocolError::BadBody)?;
    Ok(out)
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::items_after_statements
)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn secret(bytes: &[u8]) -> Secret {
        Zeroizing::new(bytes.to_vec())
    }

    /// A frame with a raw payload.
    fn frame(version: u8, op: u8, len: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = b"SRFC".to_vec();
        f.push(version);
        f.push(op);
        f.extend_from_slice(&len.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// A frame whose payload is the given fields, correctly prefixed.
    fn fields_frame(op: u8, fields: &[&[u8]]) -> Vec<u8> {
        let mut payload = Vec::new();
        for f in fields {
            payload.extend_from_slice(&u16::try_from(f.len()).unwrap().to_be_bytes());
            payload.extend_from_slice(f);
        }
        frame(VERSION, op, u32::try_from(payload.len()).unwrap(), &payload)
    }

    fn read(bytes: &[u8]) -> Result<Request, ProtocolError> {
        read_request(&mut &bytes[..])
    }

    fn all_requests() -> Vec<Request> {
        vec![
            Request::Status,
            Request::Seal,
            Request::CaInit,
            Request::CaShow,
            Request::Unseal(secret("şifre".as_bytes())),
            Request::Unseal(secret(&vec![b'a'; MAX_FIELD])),
            Request::Init {
                passphrase: secret(b"correct horse battery staple"),
                recovery_key: secret(b"recovery text stand-in"),
            },
            Request::Recover {
                recovery_key: secret(b"k"),
                new_passphrase: secret(&vec![b'p'; MAX_FIELD]),
            },
            Request::ChangePassphrase {
                current: secret(b"current stand-in"),
                new: secret(b"new stand-in"),
            },
            Request::RotateRecovery {
                passphrase: secret(b"pass stand-in"),
                new_recovery_key: secret(b"key stand-in"),
            },
            Request::VarList(Selector::All),
            Request::VarList(Selector::Repository(RepositorySlug::new("myapp").unwrap())),
            Request::VarSet {
                target: Selector::Environment(
                    RepositorySlug::new("myapp").unwrap(),
                    EnvironmentName::new("production").unwrap(),
                ),
                name: VariableName::new("DB_PASSWORD").unwrap(),
                secured: SecuredChoice::Secured,
                create: true,
                value: secret(b"value stand-in"),
            },
            Request::VarDelete {
                target: Selector::Global,
                name: VariableName::new("DB_PASSWORD").unwrap(),
            },
        ]
    }

    #[test]
    fn requests_roundtrip() {
        for req in all_requests() {
            let mut wire = Vec::new();
            write_request(&mut wire, &req).unwrap();
            assert_eq!(read(&wire).unwrap(), req);
        }
    }

    #[test]
    fn different_requests_are_not_equal() {
        let reqs = all_requests();
        for (i, a) in reqs.iter().enumerate() {
            for (j, b) in reqs.iter().enumerate() {
                assert_eq!(a == b, i == j, "{a:?} vs {b:?}");
            }
        }
        // Same variant, swapped fields.
        let a = Request::ChangePassphrase {
            current: secret(b"x"),
            new: secret(b"y"),
        };
        let b = Request::ChangePassphrase {
            current: secret(b"y"),
            new: secret(b"x"),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn the_wire_layout_is_what_the_docs_say() {
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::Recover {
                recovery_key: secret(b"ab"),
                new_passphrase: secret(b"c"),
            },
        )
        .unwrap();
        assert_eq!(wire, b"SRFC\x03\x05\x00\x00\x00\x07\x00\x02ab\x00\x01c");
    }

    #[test]
    fn writing_rejects_empty_and_over_long_fields() {
        let mut wire = Vec::new();
        for bad in [secret(b""), secret(&vec![0; MAX_FIELD + 1])] {
            let req = Request::Unseal(bad);
            assert!(matches!(
                write_request(&mut wire, &req),
                Err(ProtocolError::BadLength(_))
            ));
        }
        assert!(wire.is_empty(), "nothing is written for a bad request");
    }

    #[test]
    fn responses_roundtrip() {
        for status in [
            Status::Ok,
            Status::BadRequest,
            Status::Forbidden,
            Status::WrongPassphrase,
            Status::PassphraseRejected,
            Status::InvalidState,
            Status::Error,
            Status::WrongRecoveryKey,
            Status::NotFound,
            Status::Conflict,
        ] {
            for state in [
                WireState::Uninitialized,
                WireState::Sealed,
                WireState::Unsealed,
                WireState::Unknown,
            ] {
                for recovery in [
                    WireRecovery::NotReported,
                    WireRecovery::Missing,
                    WireRecovery::Present([0x18, 0xf6, 0x58, 0xb3]),
                    WireRecovery::Present([0; 4]),
                    WireRecovery::Damaged,
                ] {
                    let resp = Response::new(status, state, "mesaj").with_recovery(recovery);
                    let mut wire = Vec::new();
                    write_response(&mut wire, &resp).unwrap();
                    assert_eq!(wire.len(), RESPONSE_HEADER + "mesaj".len());
                    assert_eq!(read_response(&mut &wire[..]).unwrap(), resp);
                }
            }
        }
    }

    #[test]
    fn long_messages_are_truncated_on_a_character_boundary() {
        let resp = Response::new(Status::Error, WireState::Sealed, "ş".repeat(MAX_MESSAGE));
        let mut wire = Vec::new();
        write_response(&mut wire, &resp).unwrap();
        let back = read_response(&mut &wire[..]).unwrap();
        assert_eq!(back.message.len(), MAX_MESSAGE);
        assert!(back.message.chars().all(|c| c == 'ş'));
    }

    #[test]
    fn rejects_bad_magic_version_and_opcode() {
        assert!(matches!(
            read(b"XRFC\x03\x01\0\0\0\0"),
            Err(ProtocolError::BadMagic)
        ));
        assert!(matches!(
            read(&frame(1, 1, 0, b"")),
            Err(ProtocolError::BadVersion(1))
        ));
        assert!(matches!(
            read(&frame(2, 1, 0, b"")),
            Err(ProtocolError::BadVersion(2))
        ));
        assert!(matches!(
            read(&frame(4, 1, 0, b"")),
            Err(ProtocolError::BadVersion(4))
        ));
        for op in [0, 11, 23, 26, 255] {
            assert!(matches!(
                read(&frame(VERSION, op, 0, b"")),
                Err(ProtocolError::BadOpcode(o)) if o == op
            ));
        }
    }

    #[test]
    fn a_version_1_response_is_refused() {
        let mut f = b"SRFC\x01".to_vec();
        // A version 1 header (11 bytes) padded to the v2 length, so the version is what fails.
        f.extend_from_slice(&[0, 2, 0, 0, 0, 0]);
        f.resize(RESPONSE_HEADER, 0);
        assert!(matches!(
            read_response(&mut &f[..]),
            Err(ProtocolError::BadVersion(1))
        ));
    }

    #[test]
    fn rejects_bad_lengths_without_reading_the_payload() {
        // STATUS, SEAL, CA_INIT and CA_SHOW take no payload.
        for op in [1, 4, 24, 25] {
            assert!(matches!(
                read(&frame(VERSION, op, 1, b"x")),
                Err(ProtocolError::BadLength(1))
            ));
        }
        // Everything else needs 3..=4096 bytes; nothing follows the header here,
        // so a read of the claimed payload would report Truncated instead.
        for op in [2, 3, 5, 6, 7] {
            for len in [0, 1, 2, u32::try_from(MAX_PAYLOAD + 1).unwrap(), u32::MAX] {
                assert!(
                    matches!(
                        read(&frame(VERSION, op, len, b"")),
                        Err(ProtocolError::BadLength(_))
                    ),
                    "op {op} len {len}"
                );
            }
        }
    }

    #[test]
    fn rejects_malformed_fields() {
        let max = vec![b'a'; MAX_FIELD];
        let over = vec![b'a'; MAX_FIELD + 1];
        let bad_frames: Vec<(&str, Vec<u8>)> = vec![
            ("too few (init)", fields_frame(2, &[b"onlyone"])),
            ("too many (init)", fields_frame(2, &[b"a", b"b", b"c"])),
            ("too few (recover)", fields_frame(5, &[b"onlyone"])),
            ("too many (unseal)", fields_frame(3, &[b"a", b"b"])),
            ("zero length field", fields_frame(3, &[b"", b"abc"])),
            ("zero length second", fields_frame(2, &[b"abc", b""])),
            ("field over the limit", fields_frame(3, &[&over])),
            (
                "length claims more than is there",
                frame(VERSION, 3, 5, b"\x00\x09abc"),
            ),
            (
                "trailing bytes after the fields",
                frame(VERSION, 3, 6, b"\x00\x01a\xff\xff\xff"),
            ),
            ("one trailing byte", frame(VERSION, 3, 4, b"\x00\x01a\x00")),
            ("a lone length prefix", frame(VERSION, 2, 3, b"\x00\x01a")),
        ];
        for (what, wire) in bad_frames {
            assert!(
                matches!(read(&wire), Err(ProtocolError::BadFields)),
                "{what}"
            );
        }
        // The largest field is fine.
        assert!(read(&fields_frame(3, &[&max])).is_ok());
        assert!(ProtocolError::BadFields.is_framing());
    }

    #[test]
    fn rejects_truncated_frames() {
        assert!(matches!(read(b""), Err(ProtocolError::Truncated)));
        assert!(matches!(read(b"SRFC\x03"), Err(ProtocolError::Truncated)));
        assert!(matches!(
            read(&frame(VERSION, 3, 10, b"short")),
            Err(ProtocolError::Truncated)
        ));
        assert!(!ProtocolError::Truncated.is_framing());
        assert!(ProtocolError::BadMagic.is_framing());
    }

    #[test]
    fn rejects_malformed_responses() {
        let build = |status: u8, state: u8, rec: u8, id: [u8; 4], len: u32, msg: &[u8]| {
            let mut f = b"SRFC\x03".to_vec();
            f.extend_from_slice(&[status, state, rec]);
            f.extend_from_slice(&id);
            f.extend_from_slice(&len.to_be_bytes());
            f.extend_from_slice(&0_u32.to_be_bytes());
            f.extend_from_slice(msg);
            read_response(&mut &f[..])
        };
        let zero = [0; 4];
        assert!(build(0, 2, 0, zero, 2, b"hi").is_ok());
        assert!(build(7, 2, 1, zero, 0, b"").is_ok());
        assert!(build(8, 2, 0, zero, 0, b"").is_ok());
        assert!(build(9, 2, 0, zero, 0, b"").is_ok());
        assert!(matches!(
            build(10, 2, 0, zero, 0, b""),
            Err(ProtocolError::BadCode)
        ));
        assert!(matches!(
            build(0, 3, 0, zero, 0, b""),
            Err(ProtocolError::BadCode)
        ));
        // Recovery code 4 is unknown.
        assert!(matches!(
            build(0, 2, 4, zero, 0, b""),
            Err(ProtocolError::BadCode)
        ));
        // A nonzero id with a code other than 2.
        for code in [0, 1, 3] {
            assert!(matches!(
                build(0, 2, code, [0, 0, 0, 1], 0, b""),
                Err(ProtocolError::BadCode)
            ));
        }
        assert!(matches!(
            build(0, 2, 0, zero, 1025, b""),
            Err(ProtocolError::BadLength(1025))
        ));
        assert!(matches!(
            build(0, 2, 0, zero, 1, &[0xff]),
            Err(ProtocolError::BadMessage)
        ));
        assert!(matches!(
            build(0, 2, 0, zero, 5, b"ab"),
            Err(ProtocolError::Truncated)
        ));
    }

    #[test]
    fn a_response_body_roundtrips_and_has_a_limit() {
        let body = vec![7_u8; 1000];
        let resp = Response::new(Status::Ok, WireState::Unsealed, "2 variables")
            .with_body(body.clone())
            .with_recovery(WireRecovery::Missing);
        let mut wire = Vec::new();
        write_response(&mut wire, &resp).unwrap();
        assert_eq!(wire.len(), RESPONSE_HEADER + "2 variables".len() + 1000);
        let back = read_response(&mut &wire[..]).unwrap();
        assert_eq!(back, resp);
        assert_eq!(back.body, body);

        // The largest body is fine; one byte more is refused when writing, and nothing is written.
        let max = Response::new(Status::Ok, WireState::Unsealed, "").with_body(vec![1; MAX_BODY]);
        let mut wire = Vec::new();
        write_response(&mut wire, &max).unwrap();
        assert_eq!(read_response(&mut &wire[..]).unwrap().body.len(), MAX_BODY);
        let over =
            Response::new(Status::Ok, WireState::Unsealed, "").with_body(vec![1; MAX_BODY + 1]);
        let mut sink = Vec::new();
        assert!(matches!(
            write_response(&mut sink, &over),
            Err(ProtocolError::BadLength(_))
        ));
        assert!(sink.is_empty());

        // A header that claims too much is refused before anything is allocated or read.
        let mut f = b"SRFC\x03\x00\x02\x00\0\0\0\0\0\0\0\0".to_vec();
        f.extend_from_slice(&u32::try_from(MAX_BODY + 1).unwrap().to_be_bytes());
        assert!(matches!(
            read_response(&mut &f[..]),
            Err(ProtocolError::BadLength(n)) if n == MAX_BODY + 1
        ));
        // A body shorter than it claims is a truncated frame.
        let f = b"SRFC\x03\x00\x02\x00\0\0\0\0\0\0\0\0\0\0\0\x05ab".to_vec();
        assert!(matches!(
            read_response(&mut &f[..]),
            Err(ProtocolError::Truncated)
        ));
    }

    #[test]
    fn a_version_2_response_is_refused() {
        let mut f = b"SRFC\x02\x00\x02\x00\0\0\0\0\0\0\0\0".to_vec();
        f.resize(RESPONSE_HEADER, 0);
        assert!(matches!(
            read_response(&mut &f[..]),
            Err(ProtocolError::BadVersion(2))
        ));
    }

    #[test]
    fn request_debug_is_redacted() {
        for req in all_requests() {
            let text = format!("{req:?}");
            assert!(!text.contains("stand-in"), "{text}");
            assert!(!text.contains("correct horse"), "{text}");
            assert!(!text.contains("104"), "{text}");
            if !matches!(
                req,
                Request::Status
                    | Request::Seal
                    | Request::CaInit
                    | Request::CaShow
                    | Request::VarList(_)
                    | Request::VarDelete { .. }
            ) {
                assert!(text.contains("REDACTED"), "{text}");
            }
        }
    }

    // ---- Variable requests (opcodes 8 to 10) ----

    fn slug(s: &str) -> RepositorySlug {
        RepositorySlug::new(s).unwrap()
    }

    fn env(s: &str) -> EnvironmentName {
        EnvironmentName::new(s).unwrap()
    }

    fn vname(s: &str) -> VariableName {
        VariableName::new(s).unwrap()
    }

    fn all_selectors() -> Vec<Selector> {
        vec![
            Selector::All,
            Selector::Global,
            Selector::Repository(slug("myapp")),
            Selector::Environment(slug("myapp"), env("production")),
            Selector::Environment(
                slug(&"r".repeat(MAX_SLUG_LEN)),
                env(&"e".repeat(MAX_ENVIRONMENT_LEN)),
            ),
        ]
    }

    fn set_req(target: Selector, secured: SecuredChoice, create: bool, value: &[u8]) -> Request {
        Request::VarSet {
            target,
            name: vname("DB_PASSWORD"),
            secured,
            create,
            value: secret(value),
        }
    }

    fn roundtrip(req: &Request) -> Request {
        let mut wire = Vec::new();
        write_request(&mut wire, req).unwrap();
        read(&wire).unwrap()
    }

    #[test]
    fn variable_requests_roundtrip_for_every_selector_and_flag() {
        for selector in all_selectors() {
            let req = Request::VarList(selector.clone());
            assert_eq!(roundtrip(&req), req);
            if selector == Selector::All {
                continue;
            }
            let req = Request::VarDelete {
                target: selector.clone(),
                name: vname(&"N".repeat(MAX_NAME_LEN)),
            };
            assert_eq!(roundtrip(&req), req);
            for secured in [
                SecuredChoice::Keep,
                SecuredChoice::Secured,
                SecuredChoice::Plain,
            ] {
                for create in [false, true] {
                    if create && selector == Selector::Global {
                        continue;
                    }
                    for value in [&b""[..], b"x", "şifre\n🔑".as_bytes()] {
                        let req = set_req(selector.clone(), secured, create, value);
                        assert_eq!(roundtrip(&req), req);
                    }
                }
            }
        }
    }

    #[test]
    fn the_largest_and_the_empty_value_roundtrip() {
        for len in [0, MAX_VALUE_LEN] {
            let req = set_req(
                Selector::Environment(
                    slug(&"r".repeat(MAX_SLUG_LEN)),
                    env(&"e".repeat(MAX_ENVIRONMENT_LEN)),
                ),
                SecuredChoice::Keep,
                true,
                &vec![b'v'; len],
            );
            let Request::VarSet { name, .. } = &req else {
                unreachable!()
            };
            assert_eq!(name.as_str(), "DB_PASSWORD");
            assert_eq!(roundtrip(&req), req);
        }
        // Names at their maximum length, with the largest value: the largest frame.
        let req = Request::VarSet {
            target: Selector::Environment(
                slug(&"r".repeat(MAX_SLUG_LEN)),
                env(&"e".repeat(MAX_ENVIRONMENT_LEN)),
            ),
            name: vname(&"N".repeat(MAX_NAME_LEN)),
            secured: SecuredChoice::Plain,
            create: true,
            value: secret(&vec![b'v'; MAX_VALUE_LEN]),
        };
        let mut wire = Vec::new();
        write_request(&mut wire, &req).unwrap();
        assert_eq!(wire.len(), REQUEST_HEADER + MAX_SET_PAYLOAD);
        assert_eq!(MAX_SET_PAYLOAD, 65_861);
        assert_eq!(read(&wire).unwrap(), req);
    }

    #[test]
    fn a_set_frame_is_byte_exact() {
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::VarSet {
                target: Selector::Environment(slug("app"), env("prod")),
                name: vname("KEY"),
                secured: SecuredChoice::Secured,
                create: true,
                value: secret(b"abc"),
            },
        )
        .unwrap();
        let mut want = b"SRFC\x03\x09".to_vec();
        // kind 3, repo "app", env "prod", name "KEY", flags secured|create, value.
        let payload = b"\x03\x03app\x04prod\x03KEY\x05abc";
        want.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        want.extend_from_slice(payload);
        assert_eq!(wire, want);

        let mut wire = Vec::new();
        write_request(&mut wire, &Request::VarList(Selector::All)).unwrap();
        assert_eq!(wire, b"SRFC\x03\x08\x00\x00\x00\x03\x00\x00\x00");
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::VarDelete {
                target: Selector::Global,
                name: vname("K"),
            },
        )
        .unwrap();
        assert_eq!(wire, b"SRFC\x03\x0a\x00\x00\x00\x05\x01\x00\x00\x01K");
    }

    #[test]
    fn variable_payload_limits_are_per_opcode_and_checked_before_reading() {
        let too_big = |op: u8, max: usize| {
            for len in [0_usize, 1, 2, max + 1, MAX_SET_PAYLOAD * 2] {
                let len = u32::try_from(len).unwrap();
                let ok = match op {
                    OP_VAR_LIST => (3..=MAX_LIST_PAYLOAD).contains(&usize::try_from(len).unwrap()),
                    OP_VAR_SET => {
                        (MIN_SET_PAYLOAD..=MAX_SET_PAYLOAD).contains(&usize::try_from(len).unwrap())
                    }
                    _ => (MIN_DELETE_PAYLOAD..=MAX_DELETE_PAYLOAD)
                        .contains(&usize::try_from(len).unwrap()),
                };
                if ok {
                    continue;
                }
                // Nothing follows the header, so reading the payload would say Truncated.
                assert!(
                    matches!(
                        read(&frame(VERSION, op, len, b"")),
                        Err(ProtocolError::BadLength(_))
                    ),
                    "op {op} len {len}"
                );
            }
        };
        too_big(OP_VAR_LIST, MAX_LIST_PAYLOAD);
        too_big(OP_VAR_SET, MAX_SET_PAYLOAD);
        too_big(OP_VAR_DELETE, MAX_DELETE_PAYLOAD);
        assert_eq!(MAX_LIST_PAYLOAD, 195);
        assert_eq!(MAX_DELETE_PAYLOAD, 324);
        // The old opcodes keep their small limit: a set-sized payload is refused for them.
        let len = u32::try_from(MAX_PAYLOAD + 1).unwrap();
        for op in [2, 3, 5, 6, 7] {
            assert!(matches!(
                read(&frame(VERSION, op, len, b"")),
                Err(ProtocolError::BadLength(_))
            ));
        }
    }

    #[test]
    fn malformed_variable_payloads_are_refused() {
        let ok_set = b"\x01\x00\x00\x01K\x01v".to_vec();
        assert!(
            read(&frame(
                VERSION,
                OP_VAR_SET,
                u32::try_from(ok_set.len()).unwrap(),
                &ok_set
            ))
            .is_ok()
        );
        let mut long_name = vec![1_u8, 0, 0, 129];
        long_name.extend_from_slice(&[b'N'; 129]);
        long_name.push(0);
        let cases: Vec<(&str, u8, Vec<u8>)> = vec![
            (
                "set with kind 0",
                OP_VAR_SET,
                b"\x00\x00\x00\x01K\x01v".to_vec(),
            ),
            (
                "set with kind 4",
                OP_VAR_SET,
                b"\x04\x00\x00\x01K\x01v".to_vec(),
            ),
            (
                "delete with kind 0",
                OP_VAR_DELETE,
                b"\x00\x00\x00\x01K".to_vec(),
            ),
            (
                "global naming a repository",
                OP_VAR_SET,
                b"\x01\x01r\x00\x01K\x01v".to_vec(),
            ),
            (
                "global naming an environment",
                OP_VAR_SET,
                b"\x01\x00\x01e\x01K\x01v".to_vec(),
            ),
            (
                "list all naming a repository",
                OP_VAR_LIST,
                b"\x00\x01r\x00".to_vec(),
            ),
            (
                "repository without a name",
                OP_VAR_SET,
                b"\x02\x00\x00\x01K\x01v".to_vec(),
            ),
            (
                "repository naming an environment",
                OP_VAR_SET,
                b"\x02\x01r\x01e\x01K\x01v".to_vec(),
            ),
            (
                "environment without an environment",
                OP_VAR_SET,
                b"\x03\x01r\x00\x01K\x01v".to_vec(),
            ),
            (
                "environment without a repository",
                OP_VAR_SET,
                b"\x03\x00\x01e\x01K\x01v".to_vec(),
            ),
            (
                "lp8 past the end",
                OP_VAR_SET,
                b"\x01\x00\x00\x09K\x01v".to_vec(),
            ),
            (
                "lp8 past the end (selector)",
                OP_VAR_LIST,
                b"\x02\x09r\x00".to_vec(),
            ),
            (
                "invalid repository",
                OP_VAR_LIST,
                b"\x02\x02-r\x00".to_vec(),
            ),
            (
                "invalid environment",
                OP_VAR_LIST,
                b"\x03\x01r\x02a!".to_vec(),
            ),
            (
                "invalid name",
                OP_VAR_SET,
                b"\x01\x00\x00\x021K\x00".to_vec(),
            ),
            ("empty name", OP_VAR_DELETE, b"\x01\x00\x00\x00x".to_vec()),
            (
                "non-UTF-8 name",
                OP_VAR_DELETE,
                b"\x01\x00\x00\x02\xff\xfe".to_vec(),
            ),
            (
                "unknown flag bit",
                OP_VAR_SET,
                b"\x01\x00\x00\x01K\x08v".to_vec(),
            ),
            (
                "both choice bits",
                OP_VAR_SET,
                b"\x01\x00\x00\x01K\x03v".to_vec(),
            ),
            (
                "create with global",
                OP_VAR_SET,
                b"\x01\x00\x00\x01K\x04v".to_vec(),
            ),
            (
                "set without flags",
                OP_VAR_SET,
                b"\x01\x00\x00\x01K".to_vec(),
            ),
            (
                "trailing bytes (list)",
                OP_VAR_LIST,
                b"\x01\x00\x00\x00".to_vec(),
            ),
            (
                "trailing bytes (delete)",
                OP_VAR_DELETE,
                b"\x01\x00\x00\x01K\x00".to_vec(),
            ),
            ("name over the limit", OP_VAR_SET, long_name),
        ];
        for (what, op, payload) in cases {
            let wire = frame(VERSION, op, u32::try_from(payload.len()).unwrap(), &payload);
            let err = read(&wire).unwrap_err();
            assert!(
                matches!(err, ProtocolError::BadFields | ProtocolError::BadLength(_)),
                "{what}: {err:?}"
            );
            assert!(err.is_framing(), "{what}");
        }
    }

    #[test]
    fn writing_refuses_what_the_reader_would() {
        let mut sink = Vec::new();
        for req in [
            set_req(Selector::All, SecuredChoice::Keep, false, b"v"),
            set_req(Selector::Global, SecuredChoice::Keep, true, b"v"),
            Request::VarDelete {
                target: Selector::All,
                name: vname("K"),
            },
            set_req(
                Selector::Global,
                SecuredChoice::Keep,
                false,
                &vec![b'v'; MAX_VALUE_LEN + 1],
            ),
        ] {
            assert!(write_request(&mut sink, &req).is_err());
        }
        assert!(sink.is_empty());
    }

    #[test]
    fn a_value_is_never_in_debug_output() {
        let marker = "zq-marker-91c4e7";
        let req = set_req(
            Selector::Global,
            SecuredChoice::Keep,
            false,
            marker.as_bytes(),
        );
        let text = format!("{req:?}");
        assert!(!text.contains(marker) && !text.contains("zq"));
        assert!(text.contains("REDACTED"));
        // A frame with the value does not show it in the error of a bad frame either.
        let err = read(&frame(VERSION, OP_VAR_SET, 4, b"\x09\x00\x00\x00")).unwrap_err();
        assert!(!err.to_string().contains(marker));
    }

    #[test]
    fn different_variable_requests_are_not_equal() {
        let a = set_req(Selector::Global, SecuredChoice::Keep, false, b"v");
        for b in [
            set_req(Selector::Global, SecuredChoice::Secured, false, b"v"),
            set_req(Selector::Global, SecuredChoice::Keep, false, b"w"),
            set_req(
                Selector::Repository(slug("r")),
                SecuredChoice::Keep,
                false,
                b"v",
            ),
            set_req(
                Selector::Repository(slug("r")),
                SecuredChoice::Keep,
                true,
                b"v",
            ),
            Request::VarList(Selector::Global),
            Request::VarDelete {
                target: Selector::Global,
                name: vname("DB_PASSWORD"),
            },
            Request::Status,
        ] {
            assert_ne!(a, b);
        }
        assert_ne!(
            Request::VarList(Selector::Global),
            Request::VarList(Selector::All)
        );
    }

    fn entry(repo: Option<&str>, env_name: Option<&str>, name: &str) -> VarEntry {
        VarEntry {
            repository: repo.map(slug),
            environment: env_name.map(env),
            name: vname(name),
            secured: name.len().is_multiple_of(2),
            version: 7,
            updated_at: 1_797_424_496,
        }
    }

    #[test]
    fn the_listing_codec_roundtrips() {
        let entries = vec![
            entry(None, None, "G"),
            entry(Some("myapp"), None, "AB"),
            entry(Some("myapp"), Some("production"), "ABC"),
            VarEntry {
                version: u32::MAX,
                updated_at: -5,
                ..entry(
                    Some(&"r".repeat(MAX_SLUG_LEN)),
                    None,
                    &"N".repeat(MAX_NAME_LEN),
                )
            },
        ];
        let body = encode_list(&entries).unwrap();
        assert_eq!(decode_list(&body).unwrap(), entries);
        assert_eq!(decode_list(&encode_list(&[]).unwrap()).unwrap(), vec![]);
        // An environment without a repository cannot be encoded.
        let bad = VarEntry {
            repository: None,
            ..entry(None, Some("e"), "K")
        };
        assert!(matches!(encode_list(&[bad]), Err(ProtocolError::BadBody)));
    }

    #[test]
    fn malformed_listings_are_refused() {
        let good = encode_list(&[entry(Some("r"), Some("e"), "KEY")]).unwrap();
        assert!(decode_list(&good).is_ok());
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            ("short count", vec![0, 0]),
            ("trailing byte", [good.clone(), vec![0]].concat()),
            ("truncated", good[..good.len() - 1].to_vec()),
            (
                "count too large for the body",
                vec![
                    0, 0, 0, 2, 1, 0, 0, 1, b'K', 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
            ),
            ("huge count", vec![0xff, 0xff, 0xff, 0xff]),
        ];
        let mut e = good.clone();
        // Secured byte 2: after count(4) + kind(1) + r(2) + e(2) + name(4).
        e[4 + 1 + 2 + 2 + 4] = 2;
        cases.push(("secured byte 2", e));
        let mut e = good.clone();
        e[4] = 0; // kind 0 is not an entry kind
        cases.push(("kind 0", e));
        let mut e = good.clone();
        e[4] = 4;
        cases.push(("kind 4", e));
        let mut e = good.clone();
        e[4 + 2] = b'!'; // an invalid repository
        cases.push(("invalid repository", e));
        for (what, body) in cases {
            assert!(
                matches!(decode_list(&body), Err(ProtocolError::BadBody)),
                "{what}"
            );
        }
        assert!(!ProtocolError::BadBody.is_framing() || ProtocolError::BadBody.is_framing());
    }

    proptest! {
        #[test]
        fn read_request_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..8192)) {
            let _ = read(&bytes);
        }

        #[test]
        fn read_request_never_panics_with_a_valid_header(
            op in 0_u8..16,
            len in 0_u32..6000,
            body in proptest::collection::vec(any::<u8>(), 0..6000),
        ) {
            let _ = read(&frame(VERSION, op, len, &body));
        }

        #[test]
        fn read_response_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = read_response(&mut &bytes[..]);
        }

        #[test]
        fn read_request_never_panics_on_variable_frames(
            op in 8_u8..=10,
            body in proptest::collection::vec(any::<u8>(), 0..70_000),
        ) {
            let len = u32::try_from(body.len()).unwrap();
            let _ = read(&frame(VERSION, op, len, &body));
        }

        #[test]
        fn decode_list_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = decode_list(&bytes);
        }

        #[test]
        fn variable_values_roundtrip(
            value in proptest::collection::vec(any::<u8>(), 0..2048),
            create in any::<bool>(),
        ) {
            let req = set_req(
                Selector::Repository(slug("myapp")),
                SecuredChoice::Keep,
                create,
                &value,
            );
            let mut wire = Vec::new();
            write_request(&mut wire, &req).unwrap();
            prop_assert_eq!(read(&wire).unwrap(), req);
        }

        #[test]
        fn valid_requests_roundtrip(
            a in proptest::collection::vec(any::<u8>(), 1..=MAX_FIELD),
            b in proptest::collection::vec(any::<u8>(), 1..=MAX_FIELD),
        ) {
            for req in [
                Request::Unseal(secret(&a)),
                Request::Init { passphrase: secret(&a), recovery_key: secret(&b) },
                Request::Recover { recovery_key: secret(&a), new_passphrase: secret(&b) },
                Request::ChangePassphrase { current: secret(&a), new: secret(&b) },
                Request::RotateRecovery { passphrase: secret(&a), new_recovery_key: secret(&b) },
            ] {
                let mut wire = Vec::new();
                write_request(&mut wire, &req).unwrap();
                prop_assert_eq!(read(&wire).unwrap(), req);
            }
        }
    }
}
