//! The control socket framing.
//!
//! Request: `"SRFC"`, version, opcode, payload length (u32 big-endian), payload.
//! A payload that carries secrets is a list of fields, each a u16 big-endian
//! length followed by that many bytes.
//! Response: `"SRFC"`, version, status, state, recovery, recovery id (4 bytes),
//! message length (u32 big-endian), message.

use std::fmt;
use std::io::{self, Read, Write};

use seraf_store::SealState;
use zeroize::Zeroizing;

const MAGIC: [u8; 4] = *b"SRFC";
const VERSION: u8 = 2;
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

const REQUEST_HEADER: usize = 10;
const RESPONSE_HEADER: usize = 16;

/// A secret field: zeroized on drop.
pub type Secret = Zeroizing<Vec<u8>>;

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
        })
    }
}

impl PartialEq for Request {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Status, Self::Status) | (Self::Seal, Self::Seal) => true,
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
}

impl Response {
    /// A response with a message and no recovery state.
    pub fn new(status: Status, state: WireState, message: impl Into<String>) -> Self {
        Self {
            status,
            state,
            recovery: WireRecovery::NotReported,
            message: message.into(),
        }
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
/// Fails if a field is empty or over the limit, or the write fails.
pub fn write_request(w: &mut impl Write, req: &Request) -> Result<(), ProtocolError> {
    let (op, fields): (u8, Vec<&[u8]>) = match req {
        Request::Status => (OP_STATUS, vec![]),
        Request::Seal => (OP_SEAL, vec![]),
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
    let len = u32::try_from(total).map_err(|_| ProtocolError::BadLength(total))?;
    let mut header = [0_u8; REQUEST_HEADER];
    header[..4].copy_from_slice(&MAGIC);
    header[4] = VERSION;
    header[5] = op;
    header[6..].copy_from_slice(&len.to_be_bytes());
    w.write_all(&header)?;
    for (field, field_len) in fields.iter().zip(lengths) {
        w.write_all(&field_len.to_be_bytes())?;
        w.write_all(field)?;
    }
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
    if !(3..=MAX_PAYLOAD).contains(&len) {
        return Err(ProtocolError::BadLength(len));
    }
    let mut payload = Zeroizing::new(vec![0_u8; len]);
    r.read_exact(&mut payload)?;
    split_fields(&payload)
}

/// Reads and validates a request.
///
/// The payload buffer is allocated only after its length is validated.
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
        OP_STATUS | OP_SEAL => {
            if len != 0 {
                return Err(ProtocolError::BadLength(len));
            }
            Ok(if op == OP_STATUS {
                Request::Status
            } else {
                Request::Seal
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
        other => Err(ProtocolError::BadOpcode(other)),
    }
}

/// Writes a response, truncating an over-long message at a character boundary.
///
/// # Errors
///
/// Fails if the write fails.
pub fn write_response(w: &mut impl Write, resp: &Response) -> Result<(), ProtocolError> {
    let mut end = resp.message.len().min(MAX_MESSAGE);
    while !resp.message.is_char_boundary(end) {
        end -= 1;
    }
    let message = &resp.message.as_bytes()[..end];
    let len = u32::try_from(message.len()).map_err(|_| ProtocolError::BadLength(message.len()))?;
    let mut frame = Vec::with_capacity(RESPONSE_HEADER + message.len());
    frame.extend_from_slice(&MAGIC);
    frame.push(VERSION);
    frame.push(resp.status.code());
    frame.push(resp.state.code());
    frame.push(resp.recovery.code());
    frame.extend_from_slice(&resp.recovery.id());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(message);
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
    if len > MAX_MESSAGE {
        return Err(ProtocolError::BadLength(len));
    }
    let mut message = vec![0_u8; len];
    r.read_exact(&mut message)?;
    let message = String::from_utf8(message).map_err(|_| ProtocolError::BadMessage)?;
    Ok(Response {
        status,
        state,
        recovery,
        message,
    })
}

#[cfg(test)]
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
        assert_eq!(wire, b"SRFC\x02\x05\x00\x00\x00\x07\x00\x02ab\x00\x01c");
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
            read(b"XRFC\x02\x01\0\0\0\0"),
            Err(ProtocolError::BadMagic)
        ));
        assert!(matches!(
            read(&frame(1, 1, 0, b"")),
            Err(ProtocolError::BadVersion(1))
        ));
        assert!(matches!(
            read(&frame(3, 1, 0, b"")),
            Err(ProtocolError::BadVersion(3))
        ));
        for op in [0, 8, 255] {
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
        // STATUS and SEAL take no payload.
        for op in [1, 4] {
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
        assert!(matches!(read(b"SRFC\x02"), Err(ProtocolError::Truncated)));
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
            let mut f = b"SRFC\x02".to_vec();
            f.extend_from_slice(&[status, state, rec]);
            f.extend_from_slice(&id);
            f.extend_from_slice(&len.to_be_bytes());
            f.extend_from_slice(msg);
            read_response(&mut &f[..])
        };
        let zero = [0; 4];
        assert!(build(0, 2, 0, zero, 2, b"hi").is_ok());
        assert!(build(7, 2, 1, zero, 0, b"").is_ok());
        assert!(matches!(
            build(8, 2, 0, zero, 0, b""),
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
    fn request_debug_is_redacted() {
        for req in all_requests() {
            let text = format!("{req:?}");
            assert!(!text.contains("stand-in"), "{text}");
            assert!(!text.contains("correct horse"), "{text}");
            assert!(!text.contains("104"), "{text}");
            if !matches!(req, Request::Status | Request::Seal) {
                assert!(text.contains("REDACTED"), "{text}");
            }
        }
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
