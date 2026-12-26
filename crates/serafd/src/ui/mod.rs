//! The admin UI inside serafd (ADR 0020, amendment 2026-12-17).
//!
//! `serve --ui` opens a Unix socket and serves `seraf-web` on it. The UI has its own thread
//! and runtime, so a 64 MiB password hash cannot starve a runner call, and it shares the one
//! `Arc<Store>`: SQLite's exclusive lock allows no second connection. It listens from the
//! start, also while the store is sealed or not set up, and then shows the page that says
//! what to run.
//!
//! Sessions live in memory only and end whenever the store is sealed: the control server
//! calls [`Accounts::seal_hook`] after every request that leaves an open store closed, and
//! [`crate::serve`] calls it on shutdown, always after the seal.

mod runners;
mod settings;
pub mod socket;
mod vars;

use std::io;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use seraf_auth::clock::{Clock, SystemClock};
use seraf_auth::session::MemorySessionStore;
use seraf_auth::{AuthConfig, Authenticator};
use seraf_store::{Acting, AuditDetail, AuditDetailError, AuthStore, Store};
use seraf_web::{AppState, ServeLimits};
use tokio::runtime::Builder;
use tokio::sync::oneshot;
use tracing::{error, info};

use crate::control::server::SealHook;
use crate::control::{ServeError, UserAdmin};

pub use runners::StoreRunners;

/// The store's [`Acting`] for a UI write: the actor, plus `uid=` and `session=` in the audit
/// row's detail when the request has a session. Both are public ids (the tunnel peer's uid
/// and the short session id), never the cookie or a token. Without a session (a caller
/// outside the UI) the row carries the actor only.
///
/// # Errors
///
/// [`AuditDetailError`] if the detail is not well formed; it is for well-formed ids never.
pub(crate) fn acting(who: &seraf_web::UiActor) -> Result<Acting<'_>, AuditDetailError> {
    let Some(session) = who.session.as_deref() else {
        return Ok(Acting::from(&who.actor));
    };
    let uid = who
        .peer_uid
        .map_or_else(|| "none".to_owned(), |u| u.to_string());
    let detail = AuditDetail::new([("uid", uid.as_str()), ("session", session)])?;
    Ok(Acting::with_detail(&who.actor, detail))
}
pub use settings::StoreSettings;
pub use vars::StoreVariables;

/// How long open requests get to finish when the UI is stopped.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
/// How long [`UiHandle::stop`] waits for the thread, inside `docker stop`'s 10 s.
pub const STOP_WAIT: Duration = Duration::from_secs(3);

/// What `serve --ui` needs. Tests replace the clock and the password parameters.
pub struct UiConfig {
    /// Sign-in settings (the Argon2id parameters and the TOTP issuer).
    pub auth: AuthConfig,
    /// The time source of sessions and sign-in limits. Separate from the runner API's clock.
    pub clock: Arc<dyn Clock>,
    /// The listener's limits, including the uid allowlist.
    pub limits: ServeLimits,
    /// The first `--server-name` of `serve`, for the `seraf enroll` line on the token page.
    /// Empty: the page says `<server>`, as `serafd token create` does.
    pub server_name: Option<String>,
    /// The delivery service, for "Send test" on the Settings page. `None`: the page works,
    /// and the test says that this daemon does not deliver.
    pub webhook: Option<Arc<crate::webhook::Service>>,
}

impl UiConfig {
    /// The production settings, with `allowed_uids` as given (empty: no allowlist).
    #[must_use]
    pub fn new(allowed_uids: &[u32]) -> Self {
        Self {
            auth: AuthConfig::default(),
            clock: Arc::new(SystemClock),
            limits: ServeLimits {
                shutdown_grace: SHUTDOWN_GRACE,
                allowed_uids: (!allowed_uids.is_empty()).then(|| allowed_uids.to_vec()),
                ..ServeLimits::default()
            },
            server_name: None,
            webhook: None,
        }
    }
}

/// The sign-in side of the UI, built once the store is open. It exists whether or not the
/// socket is bound.
pub struct Accounts {
    /// What the router needs.
    pub state: AppState,
    /// Sign-in, sessions and account changes.
    pub auth: Arc<Authenticator>,
    /// The same authenticator and user store for the control socket's `user` requests: a
    /// change made there ends the sessions kept here.
    pub admin: UserAdmin,
}

impl Accounts {
    /// Ends every session. Run it after the store was sealed, never before: in the other
    /// order a sign-in could land in between.
    #[must_use]
    pub fn seal_hook(&self) -> SealHook {
        let auth = Arc::clone(&self.auth);
        Arc::new(move || match auth.on_sealed() {
            Ok(0) => {}
            Ok(n) => info!(ended = n, "the store was sealed: admin UI sessions ended"),
            Err(e) => error!("cannot end the admin UI sessions after a seal: {e}"),
        })
    }
}

/// Builds the accounts over the shared store: `AuthStore` as user store and audit, in-memory
/// sessions, one clock, and the variable and runner adapters.
///
/// # Errors
///
/// An I/O error if the authenticator cannot be made (its dummy hash needs memory).
pub fn build_accounts(store: &Arc<Store>, cfg: &UiConfig) -> Result<Accounts, ServeError> {
    let accounts = Arc::new(AuthStore::new(Arc::clone(store)));
    let auth = Arc::new(
        Authenticator::new_sharing(
            cfg.auth.clone(),
            accounts.clone(),
            Arc::new(MemorySessionStore::new()),
            accounts.clone(),
            Arc::clone(&cfg.clock),
            // A password check and a key derivation of the store never run at once.
            store.turn(),
        )
        .map_err(|e| ServeError::Io(io::Error::other(format!("cannot set up sign-in: {e}"))))?,
    );
    let state = AppState {
        auth: Arc::clone(&auth),
        vars: Arc::new(StoreVariables::new(Arc::clone(store))),
        runners: Arc::new(
            StoreRunners::new(Arc::clone(store)).with_server_name(cfg.server_name.clone()),
        ),
        settings: Arc::new(StoreSettings::new(Arc::clone(store), cfg.webhook.clone())),
        audit: accounts.clone(),
        audit_reader: accounts.clone(),
        clock: Arc::clone(&cfg.clock),
    };
    let admin = UserAdmin::new(Arc::clone(&auth), accounts);
    Ok(Accounts { state, auth, admin })
}

/// The running UI: its thread and the way to stop it.
pub struct UiHandle {
    stop: Option<oneshot::Sender<()>>,
    done: mpsc::Receiver<()>,
}

impl UiHandle {
    /// Stops accepting, gives open requests the configured grace, and waits at most `wait`
    /// for the thread. Returns whether it finished in time.
    #[must_use]
    pub fn stop(mut self, wait: Duration) -> bool {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        // The thread drops its sender when it ends, which also wakes this.
        matches!(
            self.done.recv_timeout(wait),
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected)
        )
    }
}

/// Starts the UI thread on `listener` (non-blocking). It has its own runtime with one worker
/// and at most eight blocking threads, like the runner API's.
///
/// If the accept loop gives up (300 failures in a row), the thread logs an error that says
/// to restart the container; the runner API keeps running.
///
/// # Errors
///
/// An I/O error if the runtime or the thread cannot be created.
pub fn start(listener: UnixListener, state: AppState, limits: ServeLimits) -> io::Result<UiHandle> {
    let runtime = Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(8)
        .thread_name("ui-worker")
        .enable_all()
        .build()?;
    let (stop, stopped) = oneshot::channel::<()>();
    let (done_tx, done) = mpsc::channel::<()>();
    thread::Builder::new().name("ui".into()).spawn(move || {
        runtime.block_on(async move {
            let listener = match tokio::net::UnixListener::from_std(listener) {
                Ok(l) => l,
                Err(e) => {
                    error!("the admin UI cannot use its socket: {e}");
                    return;
                }
            };
            // A dropped sender stops it too.
            let shutdown = async move {
                let _ = stopped.await;
            };
            if let Err(e) = seraf_web::serve_with(listener, state, shutdown, limits).await {
                error!("the admin UI stopped: {e}; restart the container to get it back");
            }
        });
        let _ = done_tx.send(());
    })?;
    Ok(UiHandle {
        stop: Some(stop),
        done,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use seraf_auth::password::PasswordParams;

    use super::*;

    #[test]
    fn a_password_check_takes_the_stores_turn() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let mut cfg = UiConfig::new(&[]);
        cfg.auth.password_params = PasswordParams::insecure_for_tests();
        let accounts = build_accounts(&store, &cfg).unwrap();
        let turn = store.turn();
        let deriving = turn.store();
        let (done, checked) = mpsc::channel();
        let check = thread::spawn(move || {
            accounts.auth.hasher().verify_dummy("guess").unwrap();
            done.send(()).unwrap();
        });
        assert!(checked.recv_timeout(Duration::from_millis(200)).is_err());
        drop(deriving);
        checked.recv_timeout(Duration::from_secs(60)).unwrap();
        check.join().unwrap();
    }
}
