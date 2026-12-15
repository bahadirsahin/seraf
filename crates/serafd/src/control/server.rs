//! The daemon side of the control socket.

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use seraf_store::{KdfParams, Passphrase, SealState, Store, StoreError};
use tracing::{debug, error, info, warn};

use super::peer::{PeerCred, is_authorized, own_euid, peer_cred};
use super::protocol::{Request, Response, Status, WireState, read_request, write_response};

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Why the server cannot start or keep serving.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The socket directory is a symlink, not ours, or open to group or others.
    #[error("the socket directory {0} must be a real directory owned by this user with mode 0700")]
    InsecureSocketDir(PathBuf),
    /// Another daemon answers on the socket.
    #[error("another serafd is already listening on {0}")]
    SocketInUse(PathBuf),
    /// Something that is not a socket sits at the socket path; it is never deleted.
    #[error("{0} exists and is not a socket")]
    SocketPathOccupied(PathBuf),
    /// The store failed.
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    /// Any other I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
}

/// Serves control requests, one connection at a time.
pub struct ControlServer {
    listener: UnixListener,
    store: Arc<Store>,
    kdf: KdfParams,
    own_euid: u32,
    socket: PathBuf,
}

impl ControlServer {
    /// Prepares the socket directory, replaces a stale socket and binds (mode 0600).
    ///
    /// `kdf` is used by `init`; production passes `KdfParams::RECOMMENDED`.
    ///
    /// # Errors
    ///
    /// [`ServeError::InsecureSocketDir`], [`ServeError::SocketInUse`],
    /// [`ServeError::SocketPathOccupied`] or [`ServeError::Io`].
    pub fn bind(socket: &Path, store: Arc<Store>, kdf: KdfParams) -> Result<Self, ServeError> {
        let euid = own_euid();
        prepare_socket_dir(socket, euid)?;
        clear_stale_socket(socket)?;
        let listener = UnixListener::bind(socket)?;
        fs::set_permissions(socket, Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            store,
            kdf,
            own_euid: euid,
            socket: socket.to_owned(),
        })
    }

    /// The socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    /// Serves forever, one connection at a time.
    ///
    /// # Errors
    ///
    /// Never returns an error today: accept failures are logged and retried.
    pub fn serve(&self) -> Result<(), ServeError> {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => self.handle(stream),
                Err(e) => {
                    error!("accept failed: {e}");
                    thread::sleep(ACCEPT_RETRY_DELAY);
                }
            }
        }
    }

    /// Accepts and handles exactly one connection (for tests).
    ///
    /// # Errors
    ///
    /// Fails if accepting fails. A failed connection is only logged.
    pub fn serve_one(&self) -> Result<(), ServeError> {
        let (stream, _) = self.listener.accept()?;
        self.handle(stream);
        Ok(())
    }

    fn handle(&self, mut stream: UnixStream) {
        if let Err(e) = stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(IO_TIMEOUT)))
        {
            warn!("cannot set socket timeouts: {e}");
            return;
        }
        let peer = match peer_cred(&stream) {
            Ok(p) => p,
            Err(e) => {
                warn!("cannot read peer credentials: {e}");
                return;
            }
        };
        if !is_authorized(&peer, self.own_euid) {
            warn!(
                uid = peer.uid,
                pid = ?peer.pid,
                "refused a connection from another user"
            );
            let refusal = Response::new(Status::Forbidden, WireState::Unknown, "forbidden");
            let _ = write_response(&mut stream, &refusal);
            return;
        }
        let response = match read_request(&mut stream) {
            Ok(req) => {
                let response = dispatch(&self.store, self.kdf, req);
                log_outcome(&response, peer);
                response
            }
            Err(e) if e.is_framing() => {
                warn!(uid = peer.uid, pid = ?peer.pid, "bad request: {e}");
                Response::new(Status::BadRequest, WireState::Unknown, e.to_string())
            }
            Err(e) => {
                debug!("connection failed before a request arrived: {e}");
                return;
            }
        };
        if let Err(e) = write_response(&mut stream, &response) {
            debug!("cannot send the response: {e}");
        }
    }
}

fn log_outcome(response: &Response, peer: PeerCred) {
    match response.status {
        Status::WrongPassphrase | Status::PassphraseRejected => warn!(
            uid = peer.uid,
            pid = ?peer.pid,
            status = ?response.status,
            "passphrase attempt failed"
        ),
        Status::Ok => info!(state = response.state.as_str(), "{}", response.message),
        _ => warn!(
            uid = peer.uid,
            pid = ?peer.pid,
            status = ?response.status,
            "request failed: {}",
            response.message
        ),
    }
}

/// Applies a request to the store. Needs no socket, so tests call it directly.
pub(crate) fn dispatch(store: &Store, kdf: KdfParams, req: Request) -> Response {
    let respond = |result: Result<&str, StoreError>| match result {
        Ok(message) => Response::new(Status::Ok, store.state().into(), message),
        Err(err) => error_response(&err, store.state()),
    };
    match req {
        Request::Status => Response::new(Status::Ok, store.state().into(), "ok"),
        Request::Init(raw) => respond(
            Passphrase::from_bytes(&raw)
                .map_err(StoreError::from)
                .and_then(|p| store.initialize(&p, kdf))
                .map(|()| "initialized and unsealed"),
        ),
        Request::Unseal(raw) => respond(
            Passphrase::from_bytes(&raw)
                .map_err(StoreError::from)
                .and_then(|p| store.unseal(&p))
                .map(|()| "unsealed"),
        ),
        Request::Seal => {
            store.seal();
            respond(Ok("sealed"))
        }
    }
}

fn error_response(err: &StoreError, state: SealState) -> Response {
    let state = WireState::from(state);
    match err {
        StoreError::WrongPassphrase => {
            Response::new(Status::WrongPassphrase, state, err.to_string())
        }
        StoreError::Passphrase(_) => {
            Response::new(Status::PassphraseRejected, state, err.to_string())
        }
        StoreError::AlreadyInitialized | StoreError::NotInitialized => {
            Response::new(Status::InvalidState, state, err.to_string())
        }
        StoreError::AlreadyUnsealed => Response::new(Status::Ok, state, "already unsealed"),
        _ => Response::new(Status::Error, state, err.to_string()),
    }
}

/// Creates the socket directory (0700) if missing and checks it is safe.
fn prepare_socket_dir(socket: &Path, euid: u32) -> Result<(), ServeError> {
    let dir = match socket.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != euid || meta.mode() & 0o077 != 0 {
        return Err(ServeError::InsecureSocketDir(dir.to_owned()));
    }
    Ok(())
}

/// Removes a leftover socket from a crashed daemon; refuses live sockets and other files.
fn clear_stale_socket(socket: &Path) -> Result<(), ServeError> {
    let meta = match fs::symlink_metadata(socket) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !meta.file_type().is_socket() {
        return Err(ServeError::SocketPathOccupied(socket.to_owned()));
    }
    if UnixStream::connect(socket).is_ok() {
        return Err(ServeError::SocketInUse(socket.to_owned()));
    }
    fs::remove_file(socket)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    const PW: &[u8] = b"a long enough test passphrase";

    fn init_req(pw: &[u8]) -> Request {
        Request::Init(Zeroizing::new(pw.to_vec()))
    }

    fn unseal_req(pw: &[u8]) -> Request {
        Request::Unseal(Zeroizing::new(pw.to_vec()))
    }

    fn store() -> Store {
        Store::open_in_memory().unwrap()
    }

    #[test]
    fn dispatch_walks_the_whole_lifecycle() {
        let s = store();
        let kdf = KdfParams::insecure_for_tests();
        let r = dispatch(&s, kdf, Request::Status);
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Uninitialized));

        let r = dispatch(&s, kdf, init_req(PW));
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Unsealed));

        let r = dispatch(&s, kdf, Request::Seal);
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Sealed));

        let r = dispatch(&s, kdf, unseal_req(b"not the passphrase!!"));
        assert_eq!(
            (r.status, r.state),
            (Status::WrongPassphrase, WireState::Sealed)
        );

        let r = dispatch(&s, kdf, unseal_req(PW));
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Unsealed));

        let r = dispatch(&s, kdf, unseal_req(b"anything at all"));
        assert_eq!(r.status, Status::Ok);
        assert_eq!(r.message, "already unsealed");
    }

    #[test]
    fn dispatch_maps_state_and_passphrase_errors() {
        let s = store();
        let kdf = KdfParams::insecure_for_tests();
        assert_eq!(
            dispatch(&s, kdf, unseal_req(PW)).status,
            Status::InvalidState
        );
        assert_eq!(
            dispatch(&s, kdf, init_req(b"short")).status,
            Status::PassphraseRejected
        );
        assert_eq!(
            dispatch(&s, kdf, init_req(b"bad \x07 control characters")).status,
            Status::PassphraseRejected
        );
        assert_eq!(
            dispatch(&s, kdf, init_req(&[0xff, 0xfe, 0xfd])).status,
            Status::PassphraseRejected
        );
        assert_eq!(dispatch(&s, kdf, init_req(PW)).status, Status::Ok);
        assert_eq!(dispatch(&s, kdf, init_req(PW)).status, Status::InvalidState);
    }

    #[test]
    fn dispatch_never_echoes_the_passphrase() {
        let s = store();
        let kdf = KdfParams::insecure_for_tests();
        for req in [
            init_req(b"hunter2 is far too short"),
            unseal_req(b"hunter2 xx"),
        ] {
            let r = dispatch(&s, kdf, req);
            assert!(!r.message.contains("hunter2"), "{}", r.message);
        }
    }

    #[test]
    fn sealing_an_uninitialized_store_is_harmless() {
        let s = store();
        let r = dispatch(&s, KdfParams::insecure_for_tests(), Request::Seal);
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Uninitialized));
    }
}
