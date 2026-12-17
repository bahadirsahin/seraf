//! The client side of the control socket.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use super::peer::{is_authorized, own_euid, peer_cred};
use super::protocol::{ProtocolError, Request, Response, read_response, write_request};

/// Socket timeouts for one call.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    /// How long a write may block.
    pub write: Duration,
    /// How long to wait for the answer.
    pub read: Duration,
}

impl Timeouts {
    /// For every interactive command (`init`, `unseal`, `passphrase change`, `recovery`
    /// commands): Argon2 can take seconds on a small machine.
    pub const INTERACTIVE: Self = Self {
        write: Duration::from_secs(10),
        read: Duration::from_secs(300),
    };
    /// For the container health check, which must beat Docker's own timeout.
    pub const HEALTH: Self = Self {
        write: Duration::from_secs(3),
        read: Duration::from_secs(3),
    };
}

/// Why a call failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Nothing listens on the socket.
    #[error(
        "serafd is not running (no answer on {0}): start it with `serafd serve`, or pass the right `--socket`"
    )]
    NotRunning(String),
    /// The socket's owner is not our user, so nothing is sent to it.
    #[error(
        "the control socket is served by another user; refusing to talk to it: run the command as the user that runs serafd, or pass the right `--socket`"
    )]
    ServerUidMismatch,
    /// The request was refused before anything was sent: an entry is empty or too long.
    #[error(
        "the request was not sent because an entry is empty or too long: nothing was changed; check what you typed and run the command again"
    )]
    NotSent(ProtocolError),
    /// The answer was malformed.
    #[error("bad answer from serafd: {0}")]
    Protocol(#[from] ProtocolError),
    /// The daemon accepted the connection but did not answer in time.
    #[error(
        "serafd did not answer in time (busy?): wait a moment and try again; see the serafd log if it keeps happening"
    )]
    TimedOut,
    /// Any other I/O failure.
    #[error("i/o error: {0}: check the `--socket` path and its permissions, then try again")]
    Io(io::Error),
}

/// Sends one request with the interactive timeouts.
///
/// # Errors
///
/// See [`ClientError`].
pub fn call(socket: &Path, req: &Request) -> Result<Response, ClientError> {
    call_with(socket, req, Timeouts::INTERACTIVE)
}

/// Sends one request. The server's uid is checked before anything is sent.
///
/// # Errors
///
/// See [`ClientError`].
pub fn call_with(
    socket: &Path,
    req: &Request,
    timeouts: Timeouts,
) -> Result<Response, ClientError> {
    let mut stream = UnixStream::connect(socket).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            ClientError::NotRunning(socket.display().to_string())
        }
        _ => ClientError::Io(e),
    })?;
    let server = peer_cred(&stream).map_err(ClientError::Io)?;
    if !is_authorized(&server, own_euid()) {
        return Err(ClientError::ServerUidMismatch);
    }
    stream
        .set_write_timeout(Some(timeouts.write))
        .and_then(|()| stream.set_read_timeout(Some(timeouts.read)))
        .map_err(ClientError::Io)?;
    write_request(&mut stream, req).map_err(|e| {
        if e.is_framing() {
            ClientError::NotSent(e)
        } else {
            map_timeout(e)
        }
    })?;
    read_response(&mut stream).map_err(map_timeout)
}

/// A read or write that hit the socket timeout means a busy daemon, not a bad frame.
fn map_timeout(err: ProtocolError) -> ClientError {
    match err {
        ProtocolError::Io(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            ClientError::TimedOut
        }
        other => ClientError::Protocol(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeouts_become_a_clear_error() {
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
            let err = map_timeout(ProtocolError::Io(kind.into()));
            assert!(matches!(err, ClientError::TimedOut));
            assert!(
                err.to_string()
                    .starts_with("serafd did not answer in time (busy?): ")
            );
        }
        let err = map_timeout(ProtocolError::Io(io::ErrorKind::BrokenPipe.into()));
        assert!(matches!(err, ClientError::Protocol(_)));
        assert!(matches!(
            map_timeout(ProtocolError::Truncated),
            ClientError::Protocol(_)
        ));
    }
}
