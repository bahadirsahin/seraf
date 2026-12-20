//! `serafd serve`: open the store, listen on the control socket, run the runner API
//! beside it, shut down on SIGTERM.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{SigSet, Signal};
use rustls_pki_types::ServerName;
use seraf_store::{ExitGuard, KdfParams, RecoveryStatus, SealState, Store};
use tracing::{debug, error, info, warn};

use crate::api::issuers::IssuerHub;
use crate::api::{self, ApiConfig};
use crate::cli::ServeArgs;
use crate::control::{ControlServer, ServeError};
use crate::logtext::LogWriter;
use crate::notify::{self, NotifyHandle};
use crate::webhook::{Service as WebhookService, WebhookSink};

/// What a build without the `ui` feature says to `serve --ui` (exit code 2).
pub const UI_NOT_COMPILED_IN: &str = "this serafd was built without the admin UI. Use an image \
or build that has the `ui` feature (the release image, or \
`cargo build --features ui`), then start `serve --ui` again";

/// Whether this build can serve the admin UI.
pub const UI_COMPILED_IN: bool = cfg!(feature = "ui");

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
    let data_dir = data_dir(&args.db)?;
    let store = Arc::new(Store::open(&args.db)?);
    // The database is open, so this process holds its lock and no other serafd, backup or
    // restore can be in flight: whatever they left behind is stale, and a half-written
    // restore target is a full copy of a database.
    seraf_store::clean_stale_backups(&data_dir);
    seraf_store::clean_stale_restores(&data_dir);
    let webhook =
        Arc::new(WebhookService::new().map_err(|e| {
            ServeError::Io(io::Error::other(format!("webhook TLS setup failed: {e}")))
        })?);
    let server = ControlServer::bind(&args.socket, Arc::clone(&store), KdfParams::RECOMMENDED)?
        .with_data_dir(&data_dir)
        .with_webhook(Arc::clone(&webhook));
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
                .map_err(|_| {
                    ServeError::ServerName(format!(
                        "`{n}` is not a DNS name or an IP address: fix the --server-name value and start again"
                    ))
                })
        })
        .collect::<Result<Vec<_>, ServeError>>()?;
    // The UI's accounts, namespace and directory checks and its socket come before the API
    // starts; a failure here leaves nothing running.
    let ui = match ui_prepare(args, &store, &webhook) {
        Ok(ui) => ui,
        Err(e) => {
            remove_socket(&args.socket);
            return Err(e);
        }
    };
    let mut api_config = ApiConfig::new(args.listen, names);
    api_config.enroll_per_minute = args.enroll_limit;
    api_config.enroll_per_source = args.enroll_limit_per_source;
    info!(
        "enrollment limits: {} a minute in total, {} a minute from one source",
        args.enroll_limit, args.enroll_limit_per_source
    );
    // One key cache for the process, built where the runner API is built. It starts nothing
    // until an issuer that fetches its keys is configured (after the unseal), so a server
    // without an issuer makes no connection and runs no timer for it.
    let issuers = IssuerHub::new(Arc::clone(&store)).map_err(|e| {
        ServeError::Io(io::Error::other(format!(
            "TLS setup for the issuers' keys failed: {e}"
        )))
    })?;
    api_config.issuers = Some(Arc::clone(&issuers));
    let runner_api = api::start(Arc::clone(&store), api_config)?;
    let server = server.with_runner_api(runner_api.control());
    let (server, ui_stop) = ui_start(server, ui)?;
    // The scheduler idles while the store is sealed, so it can run from the start. It is
    // stopped before the seal on every way out.
    let notifier = Arc::new(notify::start_with(
        Arc::clone(&store),
        notify::SystemClock::new(),
        WebhookSink::new(webhook),
        notify::Schedule::default(),
    )?);
    spawn_signal_thread(
        signals,
        Arc::clone(&store),
        args.socket.clone(),
        ui_stop,
        Arc::clone(&notifier),
        Arc::clone(&issuers),
    )?;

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
    // The runner API stops first (its drop forgets the issuers' keys without waiting for the
    // network), then the scheduler.
    drop(runner_api);
    notifier.stop();
    result
}

/// The real, absolute directory of the database file, where `backup` stages its files. It is
/// resolved once, so that a symlinked `--db` path does not make every backup refuse the
/// directory (a backup directory must have no symlink in its path).
fn data_dir(db: &Path) -> Result<std::path::PathBuf, ServeError> {
    let db = std::path::absolute(db)?;
    let dir = db
        .parent()
        .map_or_else(|| std::path::PathBuf::from("/"), Path::to_path_buf);
    Ok(std::fs::canonicalize(dir)?)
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
        Err(e) => warn!(
            "the recovery key record is damaged: {e}: restore the database from a backup, then run `serafd recovery rotate`"
        ),
    }
}

fn init_tracing(args: &ServeArgs) {
    // Ignore the error: a subscriber may already be installed (in tests).
    //
    // `fmt()` reports a failed write to the log with `eprintln!`, which panics when stderr is
    // broken too (a closed pipe). A log that cannot be written must never end the daemon or a
    // thread of it, so those reports are off: a line that cannot be written is dropped.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::from(args.log_level))
        .with_ansi(false)
        .log_internal_errors(false)
        .with_writer(|| LogWriter(io::stderr()))
        .try_init();
}

fn spawn_signal_thread(
    signals: SigSet,
    store: Arc<Store>,
    socket: std::path::PathBuf,
    ui: UiStop,
    notifier: Arc<NotifyHandle>,
    issuers: Arc<IssuerHub>,
) -> io::Result<()> {
    thread::Builder::new()
        .name("signals".into())
        .spawn(move || match signals.wait() {
            Ok(signal) => {
                info!("received {signal}, shutting down");
                // Kept until the process ends: it holds the database connection, so nothing
                // can write after the last seal.
                let _exit_guard = stop_all(&store, &socket, ui, &notifier, Some(&issuers));
                std::process::exit(0);
            }
            Err(e) => {
                error!("cannot wait for signals: {e}: shutting down; start serafd again");
                let _exit_guard = stop_all(&store, &socket, ui, &notifier, Some(&issuers));
                std::process::exit(1);
            }
        })
        .map(|_| ())
}

/// Seals the store (dropping and zeroizing the master key) and removes the socket file.
pub fn shutdown(store: &Store, socket: &Path) {
    store.seal();
    remove_socket(socket);
}

fn remove_socket(socket: &Path) {
    match std::fs::remove_file(socket) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => warn!(
            "cannot remove {}: {e}: remove it by hand before the next start",
            socket.display()
        ),
    }
}

/// How long a stop waits for the notification scheduler, counted from the start of the stop.
/// A webhook delivery that is still running then is left behind: its notice stays pending and
/// is sent again after the next unseal. With the UI's own wait of three seconds at most, the
/// whole stop stays well under the ten seconds of `docker stop`.
const NOTIFIER_WAIT: Duration = Duration::from_secs(3);

/// The whole shutdown, in this order:
/// 0. forget the keys of the job-token issuers for good, without waiting for the network (a
///    fetch or a name lookup that hangs must not delay the stop; the cache ends its own runtime
///    in the background); ask the notification scheduler to stop, without waiting, and tell the store that the
///    process is stopping, so that a running backup is cancelled and the seal does not wait
///    for it;
/// 1. wait for the scheduler until one deadline ([`NOTIFIER_WAIT`] from the start), so that
///    this wait and the cancelling of a backup overlap. A delivery that is still sending then
///    holds no store lock; it is left to end alone and finds the store sealed;
/// 2. seal the store (which writes the queued withheld-name audit entries);
/// 3. end the UI's sessions (after the seal, never before);
/// 4. remove the UI socket;
/// 5. stop the UI, waiting a few seconds at most;
/// 6. remove the control socket;
/// 7. seal once more, for the last time: a command that ran during the steps above, such as a
///    backup, may have written to the database's log, and the process ends without closing
///    the database. The returned guard keeps the database connection, so that no thread can
///    write after this seal; the caller keeps it until the process exits.
///
/// Nothing after step 7 may need the database. The control server never returns from
/// `serve`, so the main thread does not end the process before the signal thread does.
pub(crate) fn stop_all<'a>(
    store: &'a Store,
    socket: &Path,
    ui: UiStop,
    notifier: &NotifyHandle,
    issuers: Option<&IssuerHub>,
) -> ExitGuard<'a> {
    let deadline = Instant::now() + NOTIFIER_WAIT;
    if let Some(issuers) = issuers {
        issuers.stop();
    }
    notifier.request_stop();
    store.begin_stop();
    if !notifier.wait_until(deadline) {
        debug!("the notification scheduler is still delivering: the seal does not wait for it");
    }
    seal_around(store, socket, || ui_stop(ui))
}

/// Steps 2 to 7 of [`stop_all`]; `stop_ui` is steps 3 to 5.
fn seal_around<'a>(store: &'a Store, socket: &Path, stop_ui: impl FnOnce()) -> ExitGuard<'a> {
    store.seal();
    stop_ui();
    remove_socket(socket);
    store.seal_for_exit()
}

// ---- the admin UI ----------------------------------------------------------------------

/// The accounts, and with `--ui` a bound UI socket, before the thread starts. The accounts
/// exist whenever the feature is compiled in, so that `serafd user add` works before the UI
/// is opened.
#[cfg(feature = "ui")]
struct UiParts {
    accounts: crate::ui::Accounts,
    bound: Option<UiBound>,
}

/// The UI socket, bound and not yet served.
#[cfg(feature = "ui")]
struct UiBound {
    listener: std::os::unix::net::UnixListener,
    limits: seraf_web::ServeLimits,
    socket: std::path::PathBuf,
}

/// What `stop_all` has to stop.
#[cfg(feature = "ui")]
pub(crate) struct UiRunning {
    socket: std::path::PathBuf,
    hook: crate::control::server::SealHook,
    handle: crate::ui::UiHandle,
}

/// Without the `ui` feature there is nothing to hold: the types cannot be built.
#[cfg(not(feature = "ui"))]
type UiParts = std::convert::Infallible;
#[cfg(not(feature = "ui"))]
pub(crate) type UiRunning = std::convert::Infallible;

type UiPrepared = Option<UiParts>;
pub(crate) type UiStop = Option<UiRunning>;

#[cfg(not(feature = "ui"))]
fn ui_prepare(
    args: &ServeArgs,
    _store: &Arc<Store>,
    _webhook: &Arc<WebhookService>,
) -> Result<UiPrepared, ServeError> {
    if args.ui {
        return Err(ServeError::UiSocket(UI_NOT_COMPILED_IN.to_owned()));
    }
    Ok(None)
}

#[cfg(not(feature = "ui"))]
#[allow(clippy::unnecessary_wraps)]
fn ui_start(server: ControlServer, ui: UiPrepared) -> Result<(ControlServer, UiStop), ServeError> {
    match ui {
        None => Ok((server, None)),
        Some(never) => match never {},
    }
}

#[cfg(not(feature = "ui"))]
fn ui_stop(ui: UiStop) {
    if let Some(never) = ui {
        match never {}
    }
}

/// The kernel's overflow uid: what an unmapped peer shows through `SO_PEERCRED`.
#[cfg(feature = "ui")]
const OVERFLOW_UID: u32 = 65534;

/// Builds the accounts and, with `--ui`, checks the namespace and the directory and binds.
#[cfg(feature = "ui")]
fn ui_prepare(
    args: &ServeArgs,
    store: &Arc<Store>,
    // The UI's settings page takes the service through its config (built in `crate::ui`).
    webhook: &Arc<WebhookService>,
) -> Result<UiPrepared, ServeError> {
    use crate::control::own_euid;
    use crate::ui::{self, UiConfig, socket};

    if !args.ui {
        let accounts = ui::build_accounts(store, &UiConfig::new(&[]))?;
        return Ok(Some(UiParts {
            accounts,
            bound: None,
        }));
    }
    if args.ui_allow_uid.contains(&OVERFLOW_UID) {
        return Err(ServeError::UiSocket(format!(
            "--ui-allow-uid {OVERFLOW_UID} would allow every peer whose uid is not mapped into \
             this namespace: allow the tunnel account's own uid instead"
        )));
    }
    let mut cfg = UiConfig::new(&args.ui_allow_uid);
    // The `seraf enroll` line on the token page names the same server as `token create`.
    cfg.server_name = args.server_name.first().map(|n| n.as_str().to_owned());
    // "Send test" on the Settings page uses the daemon's own delivery service.
    cfg.webhook = Some(Arc::clone(webhook));
    let accounts = ui::build_accounts(store, &cfg)?;
    if socket::userns_remapped() {
        if !args.ui_allow_uid.is_empty() {
            return Err(ServeError::UiSocket(
                "--ui-allow-uid cannot work here: this process runs in a remapped user \
                 namespace, where every peer shows the same overflow uid. Drop the flag; the \
                 socket's permissions are then the only gate"
                    .to_owned(),
            ));
        }
        warn!(
            "this process runs in a remapped user namespace: every UI peer shows the overflow \
             uid, so sessions are not bound to a tunnel account and rate limits are global"
        );
    }
    socket::check_dir(&args.ui_socket, own_euid())?;
    let listener = socket::bind(&args.ui_socket)?;
    Ok(Some(UiParts {
        accounts,
        bound: Some(UiBound {
            listener,
            limits: cfg.limits,
            socket: args.ui_socket.clone(),
        }),
    }))
}

/// Starts the UI thread and hooks the seal into the control server.
#[cfg(feature = "ui")]
fn ui_start(server: ControlServer, ui: UiPrepared) -> Result<(ControlServer, UiStop), ServeError> {
    let Some(parts) = ui else {
        return Ok((server, None));
    };
    let server = server.with_accounts(parts.accounts.admin.clone());
    let Some(bound) = parts.bound else {
        // The accounts without the UI: only `serafd user` uses them, and no session exists.
        return Ok((server, None));
    };
    let hook = parts.accounts.seal_hook();
    let handle = crate::ui::start(bound.listener, parts.accounts.state, bound.limits)?;
    info!(socket = %bound.socket.display(), "admin UI listening");
    let server = server.with_seal_hook(Arc::clone(&hook));
    Ok((
        server,
        Some(UiRunning {
            socket: bound.socket,
            hook,
            handle,
        }),
    ))
}

#[cfg(feature = "ui")]
fn ui_stop(ui: UiStop) {
    let Some(ui) = ui else { return };
    (ui.hook)();
    remove_socket(&ui.socket);
    if !ui.handle.stop(crate::ui::STOP_WAIT) {
        warn!("the admin UI did not stop in time; exiting anyway");
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use seraf_store::{KdfParams, Passphrase, RecoveryKey};

    use super::*;

    fn private_dir() -> tempfile::TempDir {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = tempfile::tempdir_in(base).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    // ADR 0029: a log that is left is played into whatever file is at the path at the next
    // start. The process ends without closing the database, so the last step must empty it.
    #[test]
    fn a_backup_during_the_stop_leaves_no_log() {
        let dir = private_dir();
        let db = dir.path().join("seraf.db");
        let socket = dir.path().join("control.sock");
        std::fs::write(&socket, b"").unwrap();
        let store = Store::open(&db).unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(b"a throwaway test passphrase").unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let log = dir.path().join("seraf.db-wal");
        let log_len = || std::fs::metadata(&log).unwrap().len();
        let backups = private_dir();

        let guard = seal_around(&store, &socket, || {
            assert_eq!(log_len(), 0, "the first seal empties the log");
            store.backup_into(backups.path(), false).unwrap();
            assert!(log_len() > 0, "the backup writes to the log");
        });

        assert_eq!(log_len(), 0);
        assert!(!socket.exists());
        drop(guard);
    }
}
