//! `serafd serve`: open the store, listen on the control socket, run the runner API
//! beside it, shut down on SIGTERM.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::thread;

use nix::sys::signal::{SigSet, Signal};
use rustls_pki_types::ServerName;
use seraf_store::{KdfParams, RecoveryStatus, SealState, Store};
use tracing::{error, info, warn};

use crate::api::{self, ApiConfig};
use crate::cli::ServeArgs;
use crate::control::{ControlServer, ServeError};

/// Runs the server until a signal arrives.
///
/// The signals are blocked on this thread before any other thread exists, so
/// every thread inherits the mask and only the signal thread (in `sigwait`)
/// ever sees them. There is no signal handler. The control socket is served by the
/// main thread without an async runtime; the runner API has its own thread and runtime
/// (see [`crate::api`]).
///
/// # Errors
///
/// Anything that stops the daemon from starting; see [`ServeError`].
pub fn serve(args: &ServeArgs) -> Result<(), ServeError> {
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGTERM);
    signals.add(Signal::SIGINT);
    signals.thread_block().map_err(io::Error::from)?;

    init_tracing(args);
    let store = Arc::new(Store::open(&args.db)?);
    let server = ControlServer::bind(&args.socket, Arc::clone(&store), KdfParams::RECOMMENDED)?;
    let server = if let Some(first) = args.server_name.first() {
        server.with_server_name(first.as_str())
    } else {
        warn!(
            "no --server-name given: the runner API's certificate names only localhost; add --server-name with the DNS name or IP address runners use"
        );
        server
    };
    let names = args
        .server_name
        .iter()
        .map(|n| {
            ServerName::try_from(n.as_str())
                .map(|name| name.to_owned())
                .map_err(|_| io::Error::other(format!("`{n}` is not a DNS name or an IP address")))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let runner_api = api::start(Arc::clone(&store), ApiConfig::new(args.listen, names))?;
    let server = server.with_runner_api(runner_api.control());
    spawn_signal_thread(signals, Arc::clone(&store), args.socket.clone())?;

    info!(
        version = env!("CARGO_PKG_VERSION"),
        state = %store.state(),
        db = %args.db.display(),
        socket = %args.socket.display(),
        listen = %args.listen,
        "serafd started"
    );
    if store.state() == SealState::Uninitialized {
        info!("not initialized: run `docker exec -it serafd /serafd init`");
    }
    warn_about_recovery_key(&store);
    // The runner API opens after the first unseal; nothing to poke before then.
    let result = server.serve();
    drop(runner_api);
    result
}

/// Tells the operator at start if the store cannot be recovered from a lost passphrase.
fn warn_about_recovery_key(store: &Store) {
    if store.state() == SealState::Uninitialized {
        return;
    }
    match store.recovery_status() {
        Ok(RecoveryStatus::Present(id)) => info!(recovery_key = %id, "recovery key present"),
        Ok(RecoveryStatus::Missing) => {
            warn!("no recovery key: run `docker exec -it serafd /serafd recovery rotate`");
        }
        Err(e) => warn!("the recovery key record is damaged: {e}"),
    }
}

fn init_tracing(args: &ServeArgs) {
    // Ignore the error: a subscriber may already be installed (in tests).
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::from(args.log_level))
        .with_ansi(false)
        .with_writer(io::stderr)
        .try_init();
}

fn spawn_signal_thread(
    signals: SigSet,
    store: Arc<Store>,
    socket: std::path::PathBuf,
) -> io::Result<()> {
    thread::Builder::new()
        .name("signals".into())
        .spawn(move || match signals.wait() {
            Ok(signal) => {
                info!("received {signal}, shutting down");
                shutdown(&store, &socket);
                std::process::exit(0);
            }
            Err(e) => {
                error!("cannot wait for signals: {e}");
                shutdown(&store, &socket);
                std::process::exit(1);
            }
        })
        .map(|_| ())
}

/// Seals the store (dropping and zeroizing the master key) and removes the socket file.
pub fn shutdown(store: &Store, socket: &Path) {
    store.seal();
    match std::fs::remove_file(socket) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => warn!("cannot remove {}: {e}", socket.display()),
    }
}
