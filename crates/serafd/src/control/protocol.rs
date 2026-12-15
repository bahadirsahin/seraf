//! The control socket framing.
//!
//! Request: `"SRFC"`, version, opcode, payload length (u32 big-endian), payload.
//! Response: `"SRFC"`, version, status, state, message length (u32 big-endian), message.

use std::fmt;
use std::io::{self, Read, Write};

use seraf_store::SealState;
use zeroize::Zeroizing;

const MAGIC: [u8; 4] = *b"SRFC";
const VERSION: u8 = 1;
/// Longest passphrase payload on the wire (the store enforces its own, lower limit).
pub const MAX_PAYLOAD: usize = 4096;
/// Longest response message; longer ones are truncated when written.
pub const MAX_MESSAGE: usize = 1024;

const OP_STATUS: u8 = 1;
const OP_INIT: u8 = 2;
const OP_UNSEAL: u8 = 3;
const OP_SEAL: u8 = 4;

/// A request. Passphrase payloads are zeroized on drop and hidden from `Debug`.
pub enum Request {
    /// Ask for the seal state.
    Status,
    /// Create the keystore with this passphrase.
    Init(Zeroizing<Vec<u8>>),
    /// Unseal with this passphrase.
    Unseal(Zeroizing<Vec<u8>>),
    /// Seal the store.
    Seal,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Status => "Request::Status",
            Self::Init(_) => "Request::Init([REDACTED])",
            Self::Unseal(_) => "Request::Unseal([REDACTED])",
            Self::Seal => "Request::Seal",
        })
    }
}

impl PartialEq for Request {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Status, Self::Status) | (Self::Seal, Self::Seal) => true,
            (Self::Init(a), Self::Init(b)) | (Self::Unseal(a), Self::Unseal(b)) => a == b,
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

/// A response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// Outcome.
    pub status: Status,
    /// Seal state after the request.
    pub state: WireState,
    /// Human-readable text (never secret).
    pub message: String,
}

impl Response {
    /// A response with a message.
    pub fn new(status: Status, state: WireState, message: impl Into<String>) -> Self {
        Self {
            status,
            state,
            message: message.into(),
        }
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

/// Writes a request. The passphrase is written straight from its own buffer.
///
/// # Errors
///
/// Fails if the payload is over the limit or the write fails.
pub fn write_request(w: &mut impl Write, req: &Request) -> Result<(), ProtocolError> {
    let (op, payload): (u8, &[u8]) = match req {
        Request::Status => (OP_STATUS, &[]),
        Request::Init(p) => (OP_INIT, p),
        Request::Unseal(p) => (OP_UNSEAL, p),
        Request::Seal => (OP_SEAL, &[]),
    };
    if payload.len() > MAX_PAYLOAD {
        return Err(ProtocolError::BadLength(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| ProtocolError::BadLength(payload.len()))?;
    let mut header = [0_u8; 10];
    header[..4].copy_from_slice(&MAGIC);
    header[4] = VERSION;
    header[5] = op;
    header[6..].copy_from_slice(&len.to_be_bytes());
    w.write_all(&header)?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}

/// Reads and validates a request.
///
/// The payload buffer is allocated only after its length is validated.
///
/// # Errors
///
/// Any framing violation, or an I/O failure.
pub fn read_request(r: &mut impl Read) -> Result<Request, ProtocolError> {
    let mut header = [0_u8; 10];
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
        OP_INIT | OP_UNSEAL => {
            if !(1..=MAX_PAYLOAD).contains(&len) {
                return Err(ProtocolError::BadLength(len));
            }
            let mut payload = Zeroizing::new(vec![0_u8; len]);
            r.read_exact(&mut payload)?;
            Ok(if op == OP_INIT {
                Request::Init(payload)
            } else {
                Request::Unseal(payload)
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
    let mut frame = Vec::with_capacity(11 + message.len());
    frame.extend_from_slice(&MAGIC);
    frame.push(VERSION);
    frame.push(resp.status.code());
    frame.push(resp.state.code());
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
    let mut header = [0_u8; 11];
    r.read_exact(&mut header)?;
    if header[..4] != MAGIC {
        return Err(ProtocolError::BadMagic);
    }
    if header[4] != VERSION {
        return Err(ProtocolError::BadVersion(header[4]));
    }
    let status = Status::from_code(header[5]).ok_or(ProtocolError::BadCode)?;
    let state = WireState::from_code(header[6]).ok_or(ProtocolError::BadCode)?;
    let len = usize::try_from(u32::from_be_bytes([
        header[7], header[8], header[9], header[10],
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
        message,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn secret(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(bytes.to_vec())
    }

    fn frame(version: u8, op: u8, len: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = b"SRFC".to_vec();
        f.push(version);
        f.push(op);
        f.extend_from_slice(&len.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn read(bytes: &[u8]) -> Result<Request, ProtocolError> {
        read_request(&mut &bytes[..])
    }

    #[test]
    fn requests_roundtrip() {
        for req in [
            Request::Status,
            Request::Seal,
            Request::Init(secret(b"correct horse battery staple")),
            Request::Unseal(secret("şifre".as_bytes())),
            Request::Unseal(secret(&vec![b'a'; MAX_PAYLOAD])),
        ] {
            let mut wire = Vec::new();
            write_request(&mut wire, &req).unwrap();
            assert_eq!(read(&wire).unwrap(), req);
        }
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
        ] {
            for state in [
                WireState::Uninitialized,
                WireState::Sealed,
                WireState::Unsealed,
                WireState::Unknown,
            ] {
                let resp = Response::new(status, state, "mesaj");
                let mut wire = Vec::new();
                write_response(&mut wire, &resp).unwrap();
                assert_eq!(read_response(&mut &wire[..]).unwrap(), resp);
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
            read(b"XRFC\x01\x01\0\0\0\0"),
            Err(ProtocolError::BadMagic)
        ));
        assert!(matches!(
            read(&frame(2, 1, 0, b"")),
            Err(ProtocolError::BadVersion(2))
        ));
        assert!(matches!(
            read(&frame(1, 0, 0, b"")),
            Err(ProtocolError::BadOpcode(0))
        ));
        assert!(matches!(
            read(&frame(1, 5, 0, b"")),
            Err(ProtocolError::BadOpcode(5))
        ));
    }

    #[test]
    fn rejects_bad_lengths_without_reading_the_payload() {
        // STATUS and SEAL take no payload.
        assert!(matches!(
            read(&frame(1, 1, 1, b"x")),
            Err(ProtocolError::BadLength(1))
        ));
        assert!(matches!(
            read(&frame(1, 4, 1, b"x")),
            Err(ProtocolError::BadLength(1))
        ));
        // INIT and UNSEAL need 1..=4096 bytes; nothing follows the header here,
        // so a read of the claimed payload would report Truncated instead.
        for op in [2, 3] {
            assert!(matches!(
                read(&frame(1, op, 0, b"")),
                Err(ProtocolError::BadLength(0))
            ));
            let over = u32::try_from(MAX_PAYLOAD + 1).unwrap();
            assert!(matches!(
                read(&frame(1, op, over, b"")),
                Err(ProtocolError::BadLength(_))
            ));
            assert!(matches!(
                read(&frame(1, op, u32::MAX, b"")),
                Err(ProtocolError::BadLength(_))
            ));
        }
    }

    #[test]
    fn rejects_truncated_frames() {
        assert!(matches!(read(b""), Err(ProtocolError::Truncated)));
        assert!(matches!(read(b"SRFC\x01"), Err(ProtocolError::Truncated)));
        assert!(matches!(
            read(&frame(1, 2, 10, b"short")),
            Err(ProtocolError::Truncated)
        ));
        assert!(!ProtocolError::Truncated.is_framing());
        assert!(ProtocolError::BadMagic.is_framing());
    }

    #[test]
    fn rejects_malformed_responses() {
        let ok = |status: u8, state: u8, len: u32, msg: &[u8]| {
            let mut f = b"SRFC\x01".to_vec();
            f.push(status);
            f.push(state);
            f.extend_from_slice(&len.to_be_bytes());
            f.extend_from_slice(msg);
            read_response(&mut &f[..])
        };
        assert!(ok(0, 2, 2, b"hi").is_ok());
        assert!(matches!(ok(7, 2, 0, b""), Err(ProtocolError::BadCode)));
        assert!(matches!(ok(0, 3, 0, b""), Err(ProtocolError::BadCode)));
        assert!(matches!(
            ok(0, 2, 1025, b""),
            Err(ProtocolError::BadLength(1025))
        ));
        assert!(matches!(
            ok(0, 2, 1, &[0xff]),
            Err(ProtocolError::BadMessage)
        ));
        assert!(matches!(ok(0, 2, 5, b"ab"), Err(ProtocolError::Truncated)));
    }

    #[test]
    fn request_debug_is_redacted() {
        let text = format!("{:?}", Request::Init(secret(b"hunter2 hunter2 hunter2")));
        assert!(!text.contains("hunter"));
        assert!(!text.contains("104"));
        let text = format!("{:?}", Request::Unseal(secret(b"hunter2")));
        assert!(text.contains("REDACTED"));
        assert!(!text.contains("hunter"));
    }

    proptest! {
        #[test]
        fn read_request_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..8192)) {
            let _ = read(&bytes);
        }

        #[test]
        fn read_request_never_panics_with_a_valid_header(
            op in 0_u8..8,
            len in 0_u32..6000,
            body in proptest::collection::vec(any::<u8>(), 0..6000),
        ) {
            let _ = read(&frame(1, op, len, &body));
        }

        #[test]
        fn read_response_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = read_response(&mut &bytes[..]);
        }

        #[test]
        fn valid_passphrase_requests_roundtrip(pw in proptest::collection::vec(any::<u8>(), 1..=MAX_PAYLOAD)) {
            let req = Request::Unseal(secret(&pw));
            let mut wire = Vec::new();
            write_request(&mut wire, &req).unwrap();
            prop_assert_eq!(read(&wire).unwrap(), req);
        }
    }
}
