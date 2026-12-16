//! `serafd serve`: open the store, listen on the control socket, shut down on SIGTERM.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::thread;

use nix::sys::signal::{SigSet, Signal};
use seraf_store::{KdfParams, RecoveryStatus, SealState, Store};
use tracing::{error, info, warn};

use crate::cli::ServeArgs;
use crate::control::{ControlServer, ServeError};

/// Runs the server until a signal arrives.
///
/// The signals are blocked on this thread before any other thread exists, so
/// every thread inherits the mask and only the signal thread (in `sigwait`)
/// ever sees them. There is no async runtime and no signal handler.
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
    spawn_signal_thread(signals, Arc::clone(&store), args.socket.clone())?;

    info!(
        version = env!("CARGO_PKG_VERSION"),
        state = %store.state(),
        db = %args.db.display(),
        socket = %args.socket.display(),
        "serafd started"
    );
    if store.state() == SealState::Uninitialized {
        info!("not initialized: run `docker exec -it serafd /serafd init`");
    }
    warn_about_recovery_key(&store);
    server.serve()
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
