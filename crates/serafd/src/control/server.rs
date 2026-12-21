//! The daemon side of the control socket.

use std::fmt::Write as _;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use seraf_store::{
    AccessError, KdfParams, Passphrase, PassphraseError, RecoveryKey, RecoveryKeyError,
    RecoveryOutcome, RecoveryStatus, RoleMergeReport, SealState, Store, StoreError,
};
use tracing::{debug, error, info, warn};

use super::peer::{PeerCred, is_authorized, own_euid, peer_cred};
use super::protocol::{
    Request, Response, Status, WireRecovery, WireState, read_request, write_response,
};
use super::records::{BackupSummaryRecord, RekeyOutcomeRecord, RekeyPlanRecord};
use super::users::{self, UserAdmin};
use super::{access, ca_replace, ca_rollover, vars, webhook};
use crate::api::{ApiControl, ListenerStatus};
use crate::ca::{self, CaError, CaSummary};
use crate::webhook::Service as WebhookService;

/// The whole time a connection has to deliver its request, counted from accept.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Why the server cannot start or keep serving.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The socket directory is a symlink, not ours, or open to group or others.
    #[error(
        "the socket directory {0} must be a real directory owned by this user with mode 0700: fix it with chown and chmod 700, or pass another --socket"
    )]
    InsecureSocketDir(PathBuf),
    /// Another daemon answers on the socket.
    #[error(
        "another serafd is already listening on {0}: use that one, stop it first, or pass another --socket"
    )]
    SocketInUse(PathBuf),
    /// Something that is not a socket sits at the socket path; it is never deleted.
    #[error("{0} exists and is not a socket: move it away, or pass another --socket")]
    SocketPathOccupied(PathBuf),
    /// A `--server-name` is neither a DNS name nor an IP address.
    #[error("{0}")]
    ServerName(String),
    /// The admin UI socket cannot be set up. The text says what to do on the host.
    #[error("admin UI socket: {0}")]
    UiSocket(String),
    /// The store failed.
    #[error("{0}")]
    Store(#[from] StoreError),
    /// Any other I/O failure.
    #[error(
        "i/o error: {0}: check the paths of --db and --socket, their permissions and the free space, then start again"
    )]
    Io(#[from] io::Error),
}

/// Serves control requests, one connection at a time.
pub struct ControlServer {
    listener: UnixListener,
    store: Arc<Store>,
    kdf: KdfParams,
    own_euid: u32,
    socket: PathBuf,
    io_timeout: Duration,
    /// The first `--server-name` of `serve`, for the example line of `token create`.
    server_name: Option<String>,
    /// The runner API: told after every request, and asked by `status`.
    api: Option<ApiControl>,
    /// Called after a request left an unsealed store sealed (ends the UI's sessions).
    on_seal: Option<SealHook>,
    /// The operator accounts, for the `user` requests; none in a build without the UI.
    accounts: Option<UserAdmin>,
    /// The directory of the database, where `backup` puts its staging files.
    data_dir: Option<PathBuf>,
    /// Sends the `webhook test` message; none in a daemon that does not deliver webhooks.
    webhook: Option<Arc<WebhookService>>,
}

/// What runs after the store was sealed by a request.
pub type SealHook = Arc<dyn Fn() + Send + Sync>;

/// A socket whose reads and writes all share one deadline.
///
/// A per-call socket timeout only limits each `read`, so a peer sending one
/// byte every few seconds could hold the single server thread for hours.
struct DeadlineStream<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl<'a> DeadlineStream<'a> {
    fn new(stream: &'a UnixStream, timeout: Duration) -> Self {
        Self {
            stream,
            deadline: Instant::now() + timeout,
        }
    }

    /// The time left, or a `TimedOut` error once the deadline has passed.
    fn remaining(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(left)
        }
    }
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        match (&*self.stream).read(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::ErrorKind::TimedOut.into()),
            other => other,
        }
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        match (&*self.stream).write(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::ErrorKind::TimedOut.into()),
            other => other,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.stream).flush()
    }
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
            io_timeout: IO_TIMEOUT,
            server_name: None,
            api: None,
            on_seal: None,
            webhook: None,
            accounts: None,
            data_dir: None,
        })
    }

    /// Connects the control server to the runner API: the API is told after every
    /// request, so it opens and closes with the store, and `status` reports its state.
    #[must_use]
    pub fn with_runner_api(mut self, api: ApiControl) -> Self {
        self.api = Some(api);
        self
    }

    /// Sets a function to run after any request that leaves a previously unsealed store
    /// sealed or otherwise not open. It runs before the runner API is told and before the
    /// response is written, so a session of the admin UI cannot outlive the seal.
    #[must_use]
    pub fn with_seal_hook(mut self, hook: SealHook) -> Self {
        self.on_seal = Some(hook);
        self
    }

    /// Gives the `user` requests the operator accounts to work on. The admin UI shares the
    /// same authenticator, so a change made here ends the user's sessions there.
    #[must_use]
    pub fn with_accounts(mut self, accounts: UserAdmin) -> Self {
        self.accounts = Some(accounts);
        self
    }

    /// Gives `webhook test` the service that signs and sends the message.
    #[must_use]
    pub fn with_webhook(mut self, service: Arc<WebhookService>) -> Self {
        self.webhook = Some(service);
        self
    }

    /// Sets the directory of the database: `backup` without `--dir` writes its staging file
    /// there, for the client to stream and delete.
    #[must_use]
    pub fn with_data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(dir.into());
        self
    }

    /// Sets the name `token create` puts in its `seraf enroll` example: the first
    /// `--server-name` of `serve`.
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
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
                Ok((stream, _)) => self.handle(&stream),
                Err(e) => {
                    error!(
                        "accept failed: {e}: check the open-file limit of the container; serafd keeps serving"
                    );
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
        self.handle(&stream);
        Ok(())
    }

    fn handle(&self, stream: &UnixStream) {
        let peer = match peer_cred(stream) {
            Ok(p) => p,
            Err(e) => {
                warn!(
                    "cannot read peer credentials: {e}: the client was dropped, run its command again"
                );
                return;
            }
        };
        // One deadline for the whole request, however slowly the peer sends.
        let mut io = DeadlineStream::new(stream, self.io_timeout);
        if !is_authorized(&peer, self.own_euid) {
            warn!(
                uid = peer.uid,
                pid = ?peer.pid,
                "refused a connection from another user: run the command as the user that runs serafd"
            );
            let refusal = Response::new(
                Status::Forbidden,
                WireState::Unknown,
                "forbidden: only the user that runs serafd may use this socket; run the command as that user",
            );
            let _ = write_response(&mut io, &refusal);
            return;
        }
        let mut staged_backup = false;
        let response = match read_request(&mut io) {
            Ok(req) => {
                staged_backup = matches!(req, Request::Backup { staging: true, .. });
                // These requests can change the master key: the runner API then starts a
                // new cycle, with a new server key.
                let key_change = matches!(
                    req,
                    Request::Init { .. }
                        | Request::Unseal(_)
                        | Request::Seal
                        | Request::Recover { .. }
                );
                // A replace, a rotate and an activation change the CAs: the cycle restarts
                // with the new set (an activation also with a server certificate from the
                // new active CA), and every connection under the old one ends (ADR 0023).
                let changes_cas = matches!(
                    req,
                    Request::CaReplace { .. }
                        | Request::CaRotate { .. }
                        | Request::CaActivate { .. }
                );
                let was_open = self.store.state() == SealState::Unsealed;
                let response = if let Request::Webhook(webhook_req) = req {
                    // Needs the delivery service, which `dispatch_with` does not carry.
                    let tester = self.webhook.as_ref().map(|service| webhook::Tester {
                        service,
                        store: &self.store,
                    });
                    webhook::handle(&self.store, tester, webhook_req)
                        .with_recovery(recovery_state(&self.store))
                } else {
                    dispatch_with(
                        &self.store,
                        self.kdf,
                        self.server_name.as_deref(),
                        self.api.as_ref().map(|api| api.status.as_ref()),
                        self.accounts.as_ref(),
                        self.data_dir.as_deref(),
                        req,
                    )
                };
                // Basing this on the state, not on the request, covers every way to seal.
                if was_open
                    && self.store.state() != SealState::Unsealed
                    && let Some(hook) = &self.on_seal
                {
                    hook();
                }
                if let Some(api) = &self.api {
                    api.notifier
                        .poke(key_change || (changes_cas && response.status == Status::Ok));
                }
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
        // The request may have taken seconds to process (the KDF), so the
        // response gets its own deadline.
        let mut io = DeadlineStream::new(stream, self.io_timeout);
        if let Err(e) = write_response(&mut io, &response) {
            debug!("cannot send the response: {e}");
            // The client never learned the staging file's name, so nobody will delete it.
            if staged_backup
                && response.status == Status::Ok
                && let Ok(record) = BackupSummaryRecord::decode(&response.body)
            {
                let _ = fs::remove_file(&record.path);
            }
        }
    }
}

fn log_outcome(response: &Response, peer: PeerCred) {
    match response.status {
        Status::WrongPassphrase | Status::PassphraseRejected => warn!(
            uid = peer.uid,
            pid = ?peer.pid,
            status = ?response.status,
            "passphrase attempt failed: the client asks again; after too many attempts run the command again"
        ),
        Status::WrongRecoveryKey => warn!(
            uid = peer.uid,
            pid = ?peer.pid,
            "recovery key attempt failed: the client asks again; after too many attempts run the command again"
        ),
        Status::Ok => {
            // The answer of an unseal can have a line per fact (ADR 0025): one log line each.
            let mut lines = response.message.lines();
            info!(
                state = response.state.as_str(),
                "{}",
                lines.next().unwrap_or("")
            );
            for line in lines {
                info!("{line}");
            }
        }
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
///
/// The response always carries the store's recovery state after the request.
#[cfg(test)]
pub(crate) fn dispatch(store: &Store, kdf: KdfParams, req: Request) -> Response {
    dispatch_with(store, kdf, None, None, None, None, req)
}

/// [`dispatch`] with the daemon's first `--server-name`, which `token create` reports,
/// the state of the runner API, which `status` reports, the operator accounts, which the
/// `user` requests work on, and the database's directory, where `backup` stages its file.
pub(crate) fn dispatch_with(
    store: &Store,
    kdf: KdfParams,
    server_name: Option<&str>,
    api: Option<&ListenerStatus>,
    accounts: Option<&UserAdmin>,
    data_dir: Option<&Path>,
    req: Request,
) -> Response {
    let response = match req {
        Request::VarList(_)
        | Request::VarSet { .. }
        | Request::VarDelete { .. }
        | Request::VarNote { .. }
        | Request::VarExpire { .. }
        | Request::VarEnable { .. } => vars::handle(store, req),
        req if access::handles(&req) => access::handle_with(store, server_name, api, req),
        req if users::handles(&req) => users::handle(accounts, store, req),
        // Normally answered by the server, which has the delivery service; here none exists.
        Request::Webhook(req) => webhook::handle(store, None, req),
        Request::RekeyPlan => rekey_plan_reply(store),
        Request::Rekey {
            passphrase,
            new_passphrase,
            new_recovery_key,
        } => rekey_reply(store, kdf, &passphrase, &new_passphrase, &new_recovery_key),
        Request::Backup { dir, staging } => backup_reply(store, data_dir, dir.as_deref(), staging),
        Request::CaPlan(action) => ca_rollover::plan(store, action),
        Request::CaReplace { planned_ids } => ca_replace::replace(store, &planned_ids),
        Request::CaRotate { planned_ids } => ca_rollover::rotate(store, &planned_ids),
        Request::CaActivate { planned_ids } => ca_rollover::activate(store, &planned_ids),
        Request::CaInit => ca_reply(store, ca_init(store)),
        Request::CaShow => ca_reply(store, ca_show(store)),
        req => match apply(store, kdf, req) {
            Ok(message) => Response::new(Status::Ok, store.state().into(), message),
            Err(Failure::Store(err)) => error_response(&err, store.state()),
            Err(Failure::Ca(err)) => ca_error_response(&err, store.state()),
        },
    };
    let recovery = recovery_state(store);
    response.with_recovery(recovery)
}

fn recovery_state(store: &Store) -> WireRecovery {
    if store.state() == SealState::Uninitialized {
        return WireRecovery::NotReported;
    }
    match store.recovery_status() {
        Ok(RecoveryStatus::Missing) => WireRecovery::Missing,
        Ok(RecoveryStatus::Present(id)) => WireRecovery::Present(id.to_bytes()),
        Err(_) => WireRecovery::Damaged,
    }
}

/// Why a request failed.
enum Failure {
    Store(StoreError),
    Ca(CaError),
}

impl From<StoreError> for Failure {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<PassphraseError> for Failure {
    fn from(err: PassphraseError) -> Self {
        Self::Store(err.into())
    }
}

impl From<RecoveryKeyError> for Failure {
    fn from(err: RecoveryKeyError) -> Self {
        Self::Store(err.into())
    }
}

impl From<CaError> for Failure {
    fn from(err: CaError) -> Self {
        Self::Ca(err)
    }
}

impl From<AccessError> for Failure {
    fn from(err: AccessError) -> Self {
        Self::Ca(err.into())
    }
}

/// What `ca init` and `ca show` found: the text for the log and the CA's pin and expiry
/// for the body.
type CaOutcome = (String, Option<CaSummary>);

/// `ca init`: creates the CA of a store from before M2; does nothing if there is one.
fn ca_init(store: &Store) -> Result<CaOutcome, Failure> {
    let found = ca::load_active(store);
    ca::remember(store, &found);
    if let Some(loaded) = found? {
        let summary = ca::summarize(&loaded.ca);
        return Ok((
            format!(
                "a CA already exists (pin {}): nothing to do; show it with `serafd ca show`",
                summary.pin
            ),
            Some(summary),
        ));
    }
    let (record, key, summary) = ca::generate(ca::next_id(store)?, ca::now())?;
    let put = store.put_ca(&record, &key);
    ca::refresh(store);
    match put {
        Ok(()) => Ok((format!("CA created\n{}", summary.describe()), Some(summary))),
        // Another request created it in the meantime.
        Err(AccessError::CaExists) => Ok((
            "a CA already exists: nothing to do; show it with `serafd ca show`".into(),
            None,
        )),
        Err(e) => Err(e.into()),
    }
}

/// `ca show`: the CA's pin and expiry.
fn ca_show(store: &Store) -> Result<CaOutcome, Failure> {
    let found = ca::load_active(store);
    ca::remember(store, &found);
    let loaded = found?.ok_or(CaError::Missing)?;
    let summary = ca::summarize(&loaded.ca);
    // Then one line per CA (ADR 0023): in phase 1 both pins are there, the active one for
    // `token create` and the next one for the activation.
    let mut message = summary.describe();
    for line in ca::lines(store, ca::now_secs()) {
        message.push('\n');
        message.push_str(&line);
    }
    Ok((message, Some(summary)))
}

fn ca_reply(store: &Store, outcome: Result<CaOutcome, Failure>) -> Response {
    match outcome {
        Ok((message, summary)) => {
            let response = Response::new(Status::Ok, store.state().into(), message);
            match summary {
                Some(summary) => response.with_body(access::ca_body(&summary)),
                None => response,
            }
        }
        Err(Failure::Store(err)) => error_response(&err, store.state()),
        Err(Failure::Ca(err)) => ca_error_response(&err, store.state()),
    }
}

/// `rekey` plan: what a rekey would do and what stops it. Reads only; changes nothing.
fn rekey_plan_reply(store: &Store) -> Response {
    let plan = match store.rekey_plan() {
        Ok(plan) => plan,
        Err(err) => return error_response(&err, store.state()),
    };
    let message = if plan.can_proceed() {
        "a rekey can go ahead".to_owned()
    } else {
        "a rekey cannot go ahead yet: see the reasons and fix them first".to_owned()
    };
    match RekeyPlanRecord::from_plan(&plan).encode() {
        Ok(body) => Response::new(Status::Ok, store.state().into(), message).with_body(body),
        Err(_) => Response::new(
            Status::Error,
            store.state().into(),
            "the plan is too large to send: run `serafd status`, then try again",
        ),
    }
}

/// `rekey`: replaces the master key (ADR 0022). Passphrases are validated before the recovery
/// key. The runner API is not cycled: the server key and the CA key in memory stay valid.
fn rekey_reply(
    store: &Store,
    kdf: KdfParams,
    current: &[u8],
    new: &[u8],
    recovery: &[u8],
) -> Response {
    let outcome = Passphrase::from_bytes(current)
        .and_then(|current| Ok((current, Passphrase::from_bytes(new)?)))
        .map_err(StoreError::from)
        .and_then(|(current, new)| {
            let recovery = RecoveryKey::parse(recovery)?;
            store.rekey(&current, &new, &recovery, kdf)
        });
    match outcome {
        Ok(done) => {
            // The CA keys were re-sealed: check the CA again so `status` reports it.
            ca::refresh(store);
            let message = format!(
                "master key replaced (key id {} to {}; generation {}; new recovery key {}{})",
                done.previous_master_key_id,
                done.master_key_id,
                done.generation,
                done.recovery_key,
                if done.passphrase_kept {
                    "; passphrase kept"
                } else {
                    "; new passphrase set"
                }
            );
            let response = Response::new(Status::Ok, store.state().into(), message);
            match RekeyOutcomeRecord::from_outcome(&done).encode() {
                Ok(body) => response.with_body(body),
                // The rekey is done: never turn that into an error.
                Err(_) => response,
            }
        }
        Err(err) => error_response(&err, store.state()),
    }
}

/// `backup` (ADR 0022): a consistent copy of the database, in any seal state but
/// uninitialized. Writes nothing the daemon's own user could not already read.
fn backup_reply(
    store: &Store,
    data_dir: Option<&Path>,
    dir: Option<&Path>,
    staging: bool,
) -> Response {
    let state = WireState::from(store.state());
    let target = match (dir, staging, data_dir) {
        (Some(dir), false, _) => dir,
        (None, true, Some(data_dir)) => data_dir,
        (None, true, None) => {
            return Response::new(
                Status::Error,
                state,
                "this daemon does not know its data directory: start it with `serafd serve`, or pass --dir to write the backup into a directory",
            );
        }
        _ => {
            return Response::new(
                Status::BadRequest,
                state,
                "bad backup request: use the `serafd` command of the same version as the daemon, then try again",
            );
        }
    };
    match store.backup_into(target, staging) {
        Ok((path, summary)) => {
            let message = format!("backup written to {}", path.display());
            let record = BackupSummaryRecord::from_summary(path, &summary);
            if let Ok(body) = record.encode() {
                Response::new(Status::Ok, state, message).with_body(body)
            } else {
                // The copy exists; only its summary cannot be sent. Never leave a staging
                // file behind for that.
                if staging {
                    let _ = std::fs::remove_file(&record.path);
                }
                Response::new(
                    Status::Error,
                    state,
                    "the backup's path is too long to report: use a shorter --dir, then try again",
                )
            }
        }
        Err(err) => error_response(&err, store.state()),
    }
}

/// The most names a note lists; the rest are counted.
const NOTE_NAMES: usize = 5;

/// `a, b and 3 more`.
fn names_list<S: AsRef<str>>(names: &[S]) -> String {
    let shown: Vec<&str> = names.iter().take(NOTE_NAMES).map(AsRef::as_ref).collect();
    let mut out = shown.join(", ");
    if names.len() > NOTE_NAMES {
        let _ = write!(out, " and {} more", names.len() - NOTE_NAMES);
    }
    out
}

/// What an unseal says about the conversion of the operator roles (ADR 0025): empty when it
/// had nothing to do. One line per fact, each with the command that acts on it.
pub(crate) fn role_merge_note(report: &RoleMergeReport) -> String {
    let mut out = String::new();
    if !report.converted.is_empty() {
        let n = report.converted.len();
        let _ = write!(
            out,
            "\n{n} operator account{} became `user` (read-only).",
            if n == 1 { "" } else { "s" }
        );
        let editors = report.former_editors();
        if !editors.is_empty() {
            let _ = write!(
                out,
                "\nFormer editors, who can no longer change variables: {}. \
                 To promote one: serafd user set-role NAME admin",
                names_list(&editors)
            );
        }
    }
    if !report.failed.is_empty() {
        let _ = write!(
            out,
            "\nNot converted, so they cannot sign in until reset: {}. \
             Run: serafd user reset NAME",
            names_list(&report.failed)
        );
    }
    if report.transaction_failed {
        out.push_str(
            "\nThe conversion of the operator roles failed and was rolled back, so accounts \
             that were editors or viewers cannot sign in yet. Free disk space if it is full, \
             then seal and unseal again.",
        );
    } else if !report.admin_left {
        out.push_str(
            "\nWarning: no enabled admin is left, so nobody can change variables in the UI. \
             Promote an account with: serafd user set-role NAME admin",
        );
    }
    out
}

/// `base` with the note of the role conversion, if the unseal did one.
fn with_role_merge_note(base: &str, store: &Store) -> String {
    let mut message = base.to_owned();
    if let Some(report) = store.take_role_merge_report() {
        message.push_str(&role_merge_note(&report));
    }
    message
}

/// `base` with a line that says the runner API stays closed, if the unseal found a saved
/// refusal of the access data (ADR 0029). It comes second, before the other notes.
fn with_access_note(base: &str, store: &Store) -> String {
    let mut message = base.to_owned();
    if let seraf_store::AccessStatus::Failed(report) = store.access_status()
        && report.refusal.is_some()
    {
        message.push_str(
            "\nwarning: the runner API stays closed: this server noticed earlier that its access data was not the data it verified last. Run `serafd access verify` and do what it says.",
        );
    }
    message
}

/// Adds the clock warning to an unseal answer if the wall clock is behind the audit log.
fn with_clock_note(mut message: String, store: &Store) -> String {
    if let Some(warning) = store.check_clock_at_unseal(ca::now_secs()) {
        message.push_str("\nwarning: ");
        message.push_str(&warning);
    }
    message
}

/// Passphrases are validated before recovery keys.
#[allow(clippy::too_many_lines)] // one arm per request
fn apply(store: &Store, kdf: KdfParams, req: Request) -> Result<String, Failure> {
    match req {
        Request::Init {
            passphrase,
            recovery_key,
        } => {
            let passphrase = Passphrase::from_bytes(&passphrase)?;
            let recovery = RecoveryKey::parse(&recovery_key)?;
            // The CA is made before anything is stored, and stored in the same
            // transaction as the keystore: a failure leaves no keystore behind.
            if store.state() != SealState::Uninitialized {
                return Err(StoreError::AlreadyInitialized.into());
            }
            let (record, key, summary) = ca::generate(ca::FIRST_CA_ID, ca::now())?;
            store.initialize_with_ca(&passphrase, &recovery, kdf, Some((&record, &key)))?;
            ca::refresh(store);
            Ok(format!(
                "initialized and unsealed (recovery key {}; CA pin {})",
                recovery.id(),
                summary.pin
            ))
        }
        Request::Unseal(raw) => {
            store.unseal(&Passphrase::from_bytes(&raw)?)?;
            ca::check_after_unseal(store);
            Ok(with_clock_note(
                with_role_merge_note(&with_access_note("unsealed", store), store),
                store,
            ))
        }
        Request::Seal => {
            store.seal();
            Ok("sealed".into())
        }
        Request::Recover {
            recovery_key,
            new_passphrase,
        } => {
            let new_passphrase = Passphrase::from_bytes(&new_passphrase)?;
            let recovery = RecoveryKey::parse(&recovery_key)?;
            Ok(match store.recover(&recovery, &new_passphrase, kdf)? {
                RecoveryOutcome::Unsealed => {
                    ca::check_after_unseal(store);
                    with_clock_note(
                        with_role_merge_note(
                            &with_access_note(
                                "unsealed with the recovery key; the passphrase was replaced",
                                store,
                            ),
                            store,
                        ),
                        store,
                    )
                }
                RecoveryOutcome::PassphraseReplaced => "the passphrase was replaced".into(),
            })
        }
        Request::ChangePassphrase { current, new } => {
            let current = Passphrase::from_bytes(&current)?;
            let new = Passphrase::from_bytes(&new)?;
            store.change_passphrase(&current, &new, kdf)?;
            Ok("passphrase changed".into())
        }
        Request::RotateRecovery {
            passphrase,
            new_recovery_key,
        } => {
            let passphrase = Passphrase::from_bytes(&passphrase)?;
            let recovery = RecoveryKey::parse(&new_recovery_key)?;
            let rotation = store.rotate_recovery_key(&passphrase, &recovery)?;
            Ok(match rotation.previous {
                Some(old) => format!("recovery key {old} replaced by {}", rotation.current),
                None => format!("recovery key {} created", rotation.current),
            })
        }
        // Routed to `vars::handle`, `access::handle`, `users::handle`, `rekey_*` and the `ca_*`
        // functions by `dispatch`.
        Request::RekeyPlan
        | Request::Rekey { .. }
        | Request::Backup { .. }
        | Request::CaPlan(_)
        | Request::CaReplace { .. }
        | Request::CaRotate { .. }
        | Request::CaActivate { .. }
        | Request::VarList(_)
        | Request::VarSet { .. }
        | Request::VarDelete { .. }
        | Request::VarNote { .. }
        | Request::VarExpire { .. }
        | Request::VarEnable { .. }
        | Request::Webhook(_)
        | Request::Status
        | Request::CaInit
        | Request::CaShow
        | Request::IdentityAdd { .. }
        | Request::IdentityList
        | Request::IdentityRevoke(_)
        | Request::IdentityDelete(_)
        | Request::RuleAdd { .. }
        | Request::RuleDelete { .. }
        | Request::RuleList(_)
        | Request::TokenCreate { .. }
        | Request::EnvProtect { .. }
        | Request::EnvList
        | Request::AccessVerify { .. }
        | Request::AccessAccept { .. }
        | Request::AccessReset { .. }
        | Request::AccessResetNames { .. }
        | Request::AccessRemovePlan(_)
        | Request::AccessRemove { .. }
        | Request::UserAdd { .. }
        | Request::UserList
        | Request::UserReset { .. }
        | Request::UserSetRole { .. }
        | Request::UserDisable { .. }
        | Request::UserRemove(_) => Err(StoreError::Integrity.into()),
    }
}

fn ca_error_response(err: &CaError, seal: SealState) -> Response {
    let state = WireState::from(seal);
    match err {
        CaError::Access(AccessError::Sealed | AccessError::Store(StoreError::NotInitialized)) => {
            Response::new(Status::InvalidState, state, err.to_string())
        }
        CaError::Access(AccessError::AccessIntegrity) => {
            Response::new(Status::AccessFailed, state, err.to_string())
        }
        CaError::Missing => Response::new(Status::NotFound, state, err.to_string()),
        _ => Response::new(Status::Error, state, err.to_string()),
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
        StoreError::WrongRecoveryKey => {
            Response::new(Status::WrongRecoveryKey, state, err.to_string())
        }
        StoreError::RecoveryKey(_) => Response::new(
            Status::BadRequest,
            state,
            "malformed recovery key: check it against the sheet you saved and try again",
        ),
        // The blocker's text names the next step.
        StoreError::RekeyRefused(blocker) => {
            Response::new(Status::Error, state, blocker.to_string())
        }
        StoreError::AlreadyInitialized
        | StoreError::NotInitialized
        | StoreError::NoRecoveryKey
        | StoreError::Sealed => Response::new(Status::InvalidState, state, err.to_string()),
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
pub(crate) fn clear_stale_socket(socket: &Path) -> Result<(), ServeError> {
    let meta = match fs::symlink_metadata(socket) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !meta.file_type().is_socket() {
        return Err(ServeError::SocketPathOccupied(socket.to_owned()));
    }
    match UnixStream::connect(socket) {
        Ok(_) => return Err(ServeError::SocketInUse(socket.to_owned())),
        // Nobody listens: a leftover from a crashed daemon.
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
        // Anything else (permissions, a full backlog, ...) proves nothing.
        Err(e) => return Err(e.into()),
    }
    match fs::remove_file(socket) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use seraf_store::FormerRole;
    use zeroize::Zeroizing;

    use super::*;
    use crate::control::client::call;

    const PW: &[u8] = b"a long enough test passphrase";
    const PW2: &[u8] = b"another long enough passphrase";

    fn secret(b: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b.to_vec())
    }

    fn key_text(key: &RecoveryKey) -> Zeroizing<Vec<u8>> {
        secret(key.to_text().expose_secret().as_bytes())
    }

    fn init_req(pw: &[u8], key: &RecoveryKey) -> Request {
        Request::Init {
            passphrase: secret(pw),
            recovery_key: key_text(key),
        }
    }

    fn unseal_req(pw: &[u8]) -> Request {
        Request::Unseal(secret(pw))
    }

    fn recover_req(key: &RecoveryKey, new_pw: &[u8]) -> Request {
        Request::Recover {
            recovery_key: key_text(key),
            new_passphrase: secret(new_pw),
        }
    }

    fn rotate_req(pw: &[u8], key: &RecoveryKey) -> Request {
        Request::RotateRecovery {
            passphrase: secret(pw),
            new_recovery_key: key_text(key),
        }
    }

    fn store() -> Store {
        Store::open_in_memory().unwrap()
    }

    fn kdf() -> KdfParams {
        KdfParams::insecure_for_tests()
    }

    fn id_of(key: &RecoveryKey) -> WireRecovery {
        WireRecovery::Present(key.id().to_bytes())
    }

    #[test]
    fn a_backup_request_that_cannot_work_is_refused_with_its_step() {
        let s = store();
        // A staging backup needs the daemon's data directory.
        let r = dispatch_with(
            &s,
            kdf(),
            None,
            None,
            None,
            None,
            Request::Backup {
                dir: None,
                staging: true,
            },
        );
        assert_eq!(r.status, Status::Error);
        assert!(r.message.contains("--dir"));
        // A directory together with staging, or neither, is not a request the client makes.
        for req in [
            Request::Backup {
                dir: Some(PathBuf::from("/backup")),
                staging: true,
            },
            Request::Backup {
                dir: None,
                staging: false,
            },
        ] {
            let r = dispatch_with(&s, kdf(), None, None, None, Some(Path::new("/data")), req);
            assert_eq!(r.status, Status::BadRequest);
            assert!(r.message.contains("try again"));
        }
        // An uninitialized store has nothing to back up.
        let r = dispatch_with(
            &s,
            kdf(),
            None,
            None,
            None,
            None,
            Request::Backup {
                dir: Some(PathBuf::from("/backup")),
                staging: false,
            },
        );
        assert_ne!(r.status, Status::Ok);
    }

    #[test]
    fn a_backup_while_the_server_stops_says_so_in_the_reply() {
        let s = store();
        s.begin_stop();
        for (dir, staging, data_dir) in [
            (Some(PathBuf::from("/backup")), false, None),
            (None, true, Some(Path::new("/data"))),
        ] {
            let r = dispatch_with(
                &s,
                kdf(),
                None,
                None,
                None,
                data_dir,
                Request::Backup { dir, staging },
            );
            assert_eq!(r.status, Status::Error);
            assert_eq!(
                r.message,
                "the server is stopping, so this backup was cancelled and no backup file was made: start serafd again, then run the backup again"
            );
        }
    }

    #[test]
    fn dispatch_walks_the_whole_lifecycle() {
        let s = store();
        let kdf = kdf();
        let key = RecoveryKey::generate().unwrap();
        let r = dispatch(&s, kdf, Request::Status);
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Uninitialized));
        assert_eq!(r.recovery, WireRecovery::NotReported);

        let r = dispatch(&s, kdf, init_req(PW, &key));
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Unsealed));
        assert_eq!(r.recovery, id_of(&key));
        assert!(
            r.message.starts_with(&format!(
                "initialized and unsealed (recovery key {}; CA pin sha256:",
                key.id()
            )),
            "unexpected response message"
        );
        // Status now shows the recovery key.
        assert_eq!(dispatch(&s, kdf, Request::Status).recovery, id_of(&key));

        let r = dispatch(&s, kdf, Request::Seal);
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Sealed));
        assert_eq!(r.recovery, id_of(&key));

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
        let kdf = kdf();
        let key = RecoveryKey::generate().unwrap();
        assert_eq!(
            dispatch(&s, kdf, unseal_req(PW)).status,
            Status::InvalidState
        );
        assert_eq!(
            dispatch(&s, kdf, init_req(b"short", &key)).status,
            Status::PassphraseRejected
        );
        assert_eq!(
            dispatch(&s, kdf, init_req(b"bad \x07 control characters", &key)).status,
            Status::PassphraseRejected
        );
        assert_eq!(
            dispatch(&s, kdf, init_req(&[0xff, 0xfe, 0xfd], &key)).status,
            Status::PassphraseRejected
        );
        assert_eq!(dispatch(&s, kdf, init_req(PW, &key)).status, Status::Ok);
        assert_eq!(
            dispatch(&s, kdf, init_req(PW, &key)).status,
            Status::InvalidState
        );
    }

    #[test]
    fn a_malformed_recovery_key_is_a_bad_request() {
        let s = store();
        let kdf = kdf();
        let bad = Request::Init {
            passphrase: secret(PW),
            recovery_key: secret(b"ABCD-EFGH"),
        };
        let r = dispatch(&s, kdf, bad);
        assert_eq!(r.status, Status::BadRequest);
        assert_eq!(
            r.message,
            "malformed recovery key: check it against the sheet you saved and try again"
        );
        assert_eq!(s.state(), SealState::Uninitialized);
        // The passphrase is checked first.
        let both_bad = Request::Init {
            passphrase: secret(&[0xff]),
            recovery_key: secret(b"nope"),
        };
        assert_eq!(
            dispatch(&s, kdf, both_bad).status,
            Status::PassphraseRejected
        );
    }

    #[test]
    fn recovery_unseals_a_sealed_store_and_replaces_the_passphrase() {
        let s = store();
        let kdf = kdf();
        let key = RecoveryKey::generate().unwrap();
        dispatch(&s, kdf, init_req(PW, &key));
        dispatch(&s, kdf, Request::Seal);

        // A wrong key changes nothing.
        let other = RecoveryKey::generate().unwrap();
        let r = dispatch(&s, kdf, recover_req(&other, PW2));
        assert_eq!(
            (r.status, r.state),
            (Status::WrongRecoveryKey, WireState::Sealed)
        );
        assert_eq!(s.state(), SealState::Sealed);
        assert_eq!(r.recovery, id_of(&key));
        // A malformed key text is a bad request.
        let r = dispatch(
            &s,
            kdf,
            Request::Recover {
                recovery_key: secret(b"garbage"),
                new_passphrase: secret(PW2),
            },
        );
        assert_eq!(r.status, Status::BadRequest);
        // A too-short new passphrase is rejected.
        let r = dispatch(&s, kdf, recover_req(&key, b"short"));
        assert_eq!(r.status, Status::PassphraseRejected);
        assert_eq!(s.state(), SealState::Sealed);

        let r = dispatch(&s, kdf, recover_req(&key, PW2));
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Unsealed));
        assert_eq!(
            r.message,
            "unsealed with the recovery key; the passphrase was replaced"
        );
        dispatch(&s, kdf, Request::Seal);
        assert_eq!(
            dispatch(&s, kdf, unseal_req(PW)).status,
            Status::WrongPassphrase
        );
        assert_eq!(dispatch(&s, kdf, unseal_req(PW2)).status, Status::Ok);
        // While unsealed, the same request only replaces the passphrase.
        let r = dispatch(&s, kdf, recover_req(&key, PW));
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Unsealed));
        assert_eq!(r.message, "the passphrase was replaced");
    }

    #[test]
    fn rotation_needs_an_unsealed_store_and_the_passphrase() {
        let s = store();
        let kdf = kdf();
        let key = RecoveryKey::generate().unwrap();
        let new_key = RecoveryKey::generate().unwrap();
        // Uninitialized.
        assert_eq!(
            dispatch(&s, kdf, rotate_req(PW, &new_key)).status,
            Status::InvalidState
        );
        dispatch(&s, kdf, init_req(PW, &key));
        dispatch(&s, kdf, Request::Seal);
        assert_eq!(
            dispatch(&s, kdf, rotate_req(PW, &new_key)).status,
            Status::InvalidState
        );
        dispatch(&s, kdf, unseal_req(PW));
        let r = dispatch(&s, kdf, rotate_req(b"not the passphrase!!", &new_key));
        assert_eq!(r.status, Status::WrongPassphrase);
        assert_eq!(r.recovery, id_of(&key));

        let r = dispatch(&s, kdf, rotate_req(PW, &new_key));
        assert_eq!(r.status, Status::Ok);
        assert_eq!(
            r.message,
            format!("recovery key {} replaced by {}", key.id(), new_key.id())
        );
        assert_eq!(r.recovery, id_of(&new_key));
        // The old key no longer works.
        dispatch(&s, kdf, Request::Seal);
        assert_eq!(
            dispatch(&s, kdf, recover_req(&key, PW2)).status,
            Status::WrongRecoveryKey
        );
        assert_eq!(
            dispatch(&s, kdf, recover_req(&new_key, PW2)).status,
            Status::Ok
        );
    }

    /// An initialized file store, reopened sealed after `tamper` edited its database.
    fn tampered_store(key: &RecoveryKey, tamper: &str) -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        {
            let s = Store::open(&path).unwrap();
            dispatch(&s, kdf(), init_req(PW, key));
        }
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(tamper, [])
            .unwrap();
        (dir, Store::open(&path).unwrap())
    }

    #[test]
    fn a_store_without_a_recovery_key_reports_it_and_rotation_creates_one() {
        let key = RecoveryKey::generate().unwrap();
        let (_dir, s) = tampered_store(&key, "DELETE FROM recovery_key");
        let kdf = kdf();
        let r = dispatch(&s, kdf, Request::Status);
        assert_eq!(r.recovery, WireRecovery::Missing);
        assert_eq!(
            dispatch(&s, kdf, recover_req(&key, PW2)).status,
            Status::InvalidState
        );
        assert_eq!(dispatch(&s, kdf, unseal_req(PW)).status, Status::Ok);
        let r = dispatch(&s, kdf, rotate_req(PW, &key));
        assert_eq!(r.message, format!("recovery key {} created", key.id()));
        assert_eq!(r.recovery, id_of(&key));
    }

    #[test]
    fn a_damaged_recovery_record_is_reported_as_damaged() {
        let key = RecoveryKey::generate().unwrap();
        let (_dir, s) = tampered_store(&key, "UPDATE recovery_key SET master_key_id = 2");
        let r = dispatch(&s, kdf(), Request::Status);
        assert_eq!((r.status, r.recovery), (Status::Ok, WireRecovery::Damaged));
        let r = dispatch(&s, kdf(), recover_req(&key, PW2));
        assert_eq!(r.status, Status::Error);
        assert_eq!(s.state(), SealState::Sealed);
    }

    #[test]
    fn changing_the_passphrase_works() {
        let s = store();
        let kdf = kdf();
        let key = RecoveryKey::generate().unwrap();
        dispatch(&s, kdf, init_req(PW, &key));
        let change = |cur: &[u8], new: &[u8]| {
            dispatch(
                &s,
                kdf,
                Request::ChangePassphrase {
                    current: secret(cur),
                    new: secret(new),
                },
            )
        };
        assert_eq!(
            change(b"not the passphrase!!", PW2).status,
            Status::WrongPassphrase
        );
        assert_eq!(change(PW, b"short").status, Status::PassphraseRejected);
        let r = change(PW, PW2);
        assert_eq!(
            (r.status, r.message.as_str()),
            (Status::Ok, "passphrase changed")
        );
        assert_eq!(r.recovery, id_of(&key));
        dispatch(&s, kdf, Request::Seal);
        assert_eq!(
            dispatch(&s, kdf, unseal_req(PW)).status,
            Status::WrongPassphrase
        );
        assert_eq!(dispatch(&s, kdf, unseal_req(PW2)).status, Status::Ok);
        // Uninitialized stores cannot change anything.
        let fresh = store();
        assert_eq!(
            dispatch(
                &fresh,
                kdf,
                Request::ChangePassphrase {
                    current: secret(PW),
                    new: secret(PW2)
                }
            )
            .status,
            Status::InvalidState
        );
    }

    #[test]
    fn no_message_ever_contains_a_secret() {
        let s = store();
        let kdf = kdf();
        let key = RecoveryKey::generate().unwrap();
        let other = RecoveryKey::generate().unwrap();
        let text = key.to_text().expose_secret().to_owned();
        let other_text = other.to_text().expose_secret().to_owned();
        let bare = |t: &str| t.replace('-', "");
        let mut responses = vec![
            dispatch(&s, kdf, init_req(b"hunter2 is far too short", &key)),
            dispatch(&s, kdf, unseal_req(b"hunter2 xx")),
            dispatch(&s, kdf, init_req(PW, &key)),
            dispatch(&s, kdf, Request::Seal),
            dispatch(&s, kdf, recover_req(&other, PW2)),
            dispatch(&s, kdf, recover_req(&key, b"hunter2")),
            dispatch(
                &s,
                kdf,
                Request::Recover {
                    recovery_key: secret(&text.as_bytes()[..20]),
                    new_passphrase: secret(PW2),
                },
            ),
            dispatch(&s, kdf, recover_req(&key, PW2)),
            dispatch(&s, kdf, rotate_req(b"hunter2 is wrong", &other)),
            dispatch(&s, kdf, rotate_req(PW2, &other)),
            dispatch(
                &s,
                kdf,
                Request::ChangePassphrase {
                    current: secret(b"hunter2 current"),
                    new: secret(b"hunter2 new"),
                },
            ),
        ];
        responses.push(dispatch(&s, kdf, Request::Status));
        for r in responses {
            for forbidden in [
                "hunter2",
                std::str::from_utf8(PW).unwrap(),
                std::str::from_utf8(PW2).unwrap(),
                text.as_str(),
                other_text.as_str(),
                bare(&text).as_str(),
                bare(&other_text).as_str(),
            ] {
                assert!(
                    !r.message.contains(forbidden),
                    "unexpected response message"
                );
            }
        }
    }

    #[test]
    fn sealing_an_uninitialized_store_is_harmless() {
        let s = store();
        let r = dispatch(&s, KdfParams::insecure_for_tests(), Request::Seal);
        assert_eq!((r.status, r.state), (Status::Ok, WireState::Uninitialized));
    }

    #[test]
    fn a_trickling_client_is_cut_off_at_the_deadline() {
        // Unix socket paths are short; keep the directory under /tmp.
        let dir = tempfile::Builder::new()
            .prefix("sd")
            .tempdir_in("/tmp")
            .unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("c.sock");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let mut server =
            ControlServer::bind(&socket, store, KdfParams::insecure_for_tests()).unwrap();
        server.io_timeout = Duration::from_millis(300);
        // Connected before the server accepts and before the second client exists, so the slow
        // client is always the first in the queue, however busy the machine is.
        let mut slow_stream = UnixStream::connect(&socket).unwrap();
        let handle = thread::spawn(move || {
            let started = Instant::now();
            server.serve_one().unwrap();
            let first = started.elapsed();
            server.serve_one().unwrap();
            first
        });
        // One byte every 200 ms: no single wait reaches the timeout, but a full header would take
        // almost two seconds. Returns how many bytes went out before the server hung up.
        let header = b"SRFC\x02\x01\x00\x00\x00\x00";
        let slow = thread::spawn(move || {
            for (sent, b) in header.iter().enumerate() {
                if slow_stream.write_all(&[*b]).is_err() {
                    return sent;
                }
                thread::sleep(Duration::from_millis(200));
            }
            header.len()
        });
        // Queued behind the slow client until the deadline cuts it off.
        let resp = call(&socket, &Request::Status).unwrap();
        assert_eq!(resp.status, Status::Ok);
        let first = handle.join().unwrap();
        assert!(first >= Duration::from_millis(250), "{first:?}");
        // Cut off, not finished: counted in bytes, so a slow machine does not matter.
        let sent = slow.join().unwrap();
        assert!(sent < header.len(), "{sent} bytes were accepted");
    }

    fn rekey_req(pw: &[u8], new_pw: &[u8], key: &RecoveryKey) -> Request {
        Request::Rekey {
            passphrase: secret(pw),
            new_passphrase: secret(new_pw),
            new_recovery_key: key_text(key),
        }
    }

    #[test]
    fn rekey_replaces_the_master_key_and_the_old_credentials_stop_working() {
        let s = store();
        let kdf = kdf();
        let key = RecoveryKey::generate().unwrap();
        assert_eq!(dispatch(&s, kdf, init_req(PW, &key)).status, Status::Ok);
        let plan = dispatch(&s, kdf, Request::RekeyPlan);
        assert_eq!(plan.status, Status::Ok);
        let record = RekeyPlanRecord::decode(&plan.body).unwrap();
        assert_eq!(record.blockers.len(), 0);
        assert_eq!(record.ca_keys, 1);

        let new_key = RecoveryKey::generate().unwrap();
        let r = dispatch(&s, kdf, rekey_req(PW, PW2, &new_key));
        assert_eq!(r.status, Status::Ok);
        assert_eq!(r.recovery, id_of(&new_key));
        let done = RekeyOutcomeRecord::decode(&r.body).unwrap();
        assert_eq!((done.previous_master_key_id, done.master_key_id), (1, 2));
        assert_eq!(done.recovery_key, new_key.id().to_bytes());
        assert!(!done.passphrase_kept);
        assert!(!r.message.contains("passphrase kept"));
        let shown = String::from_utf8_lossy(PW2).into_owned();
        assert!(!r.message.contains(&shown));

        // Sealed again, only the new passphrase opens it.
        dispatch(&s, kdf, Request::Seal);
        assert_eq!(
            dispatch(&s, kdf, unseal_req(PW)).status,
            Status::WrongPassphrase
        );
        assert_eq!(dispatch(&s, kdf, unseal_req(PW2)).status, Status::Ok);
        // The old recovery key no longer works.
        assert_eq!(
            dispatch(&s, kdf, recover_req(&key, b"yet another long passphrase")).status,
            Status::WrongRecoveryKey
        );
    }

    #[test]
    fn rekey_keeping_the_passphrase_says_so() {
        let s = store();
        let kdf = kdf();
        let key = RecoveryKey::generate().unwrap();
        dispatch(&s, kdf, init_req(PW, &key));
        let new_key = RecoveryKey::generate().unwrap();
        let r = dispatch(&s, kdf, rekey_req(PW, PW, &new_key));
        assert_eq!(r.status, Status::Ok);
        assert!(r.message.contains("passphrase kept"));
        assert!(RekeyOutcomeRecord::decode(&r.body).unwrap().passphrase_kept);
    }

    #[test]
    fn rekey_refusals_change_nothing_and_name_the_next_step() {
        let s = store();
        let kdf = kdf();
        let key = RecoveryKey::generate().unwrap();
        let new_key = RecoveryKey::generate().unwrap();
        // Not initialized.
        let r = dispatch(&s, kdf, rekey_req(PW, PW2, &new_key));
        assert_eq!(r.status, Status::InvalidState);
        assert!(r.message.contains("serafd init"));
        let r = dispatch(&s, kdf, Request::RekeyPlan);
        assert_eq!(r.status, Status::InvalidState);
        dispatch(&s, kdf, init_req(PW, &key));
        // A wrong passphrase.
        let r = dispatch(&s, kdf, rekey_req(b"not the passphrase!!", PW2, &new_key));
        assert_eq!(r.status, Status::WrongPassphrase);
        assert_eq!(r.recovery, id_of(&key));
        // A new passphrase that is too short, and a malformed recovery key.
        let r = dispatch(&s, kdf, rekey_req(PW, b"short", &new_key));
        assert_eq!(r.status, Status::PassphraseRejected);
        let r = dispatch(
            &s,
            kdf,
            Request::Rekey {
                passphrase: secret(PW),
                new_passphrase: secret(PW2),
                new_recovery_key: secret(b"not a key"),
            },
        );
        assert_eq!(r.status, Status::BadRequest);
        // The recovery key that is installed already.
        let r = dispatch(&s, kdf, rekey_req(PW, PW2, &key));
        assert_eq!(r.status, Status::Error);
        assert!(r.message.contains("generate a new recovery key"));
        // Sealed.
        dispatch(&s, kdf, Request::Seal);
        let r = dispatch(&s, kdf, rekey_req(PW, PW2, &new_key));
        assert_eq!(r.status, Status::InvalidState);
        assert!(r.message.contains("serafd unseal"));
        // Nothing changed through all of that.
        assert_eq!(dispatch(&s, kdf, unseal_req(PW)).status, Status::Ok);
        assert_eq!(dispatch(&s, kdf, Request::Status).recovery, id_of(&key));
    }

    #[test]
    fn a_rekey_blocker_becomes_a_response_with_its_own_text() {
        let blocker = seraf_store::RekeyBlocker::AccessNotVerified;
        let r = error_response(
            &StoreError::RekeyRefused(blocker.clone()),
            SealState::Unsealed,
        );
        assert_eq!(r.status, Status::Error);
        assert_eq!(r.message, blocker.to_string());
        assert!(r.message.contains("`serafd access verify`"));
    }

    fn report(
        converted: &[(&str, FormerRole)],
        failed: &[&str],
        admin_left: bool,
    ) -> RoleMergeReport {
        RoleMergeReport {
            converted: converted
                .iter()
                .map(|(n, r)| ((*n).to_owned(), *r))
                .collect(),
            failed: failed.iter().map(|n| (*n).to_owned()).collect(),
            transaction_failed: false,
            admin_left,
        }
    }

    #[test]
    fn the_note_names_former_editors_failures_and_a_missing_admin() {
        // Everything fine: how many, and who lost the right to change variables.
        let note = role_merge_note(&report(
            &[
                ("bob", FormerRole::Editor),
                ("cy", FormerRole::Viewer),
                ("di", FormerRole::Editor),
            ],
            &[],
            true,
        ));
        assert!(
            note.contains("3 operator accounts became `user` (read-only)."),
            "{note}"
        );
        assert!(
            note.contains("Former editors, who can no longer change variables: bob, di."),
            "{note}"
        );
        assert!(note.contains("serafd user set-role NAME admin"), "{note}");
        assert!(!note.contains("cy,") && !note.contains(": cy"), "{note}");
        assert!(
            !note.contains("Not converted") && !note.contains("Warning"),
            "{note}"
        );

        // Only viewers: no list of editors.
        let note = role_merge_note(&report(&[("cy", FormerRole::Viewer)], &[], true));
        assert!(note.contains("1 operator account became `user`"), "{note}");
        assert!(!note.contains("Former editors"), "{note}");

        // Failures name the repair; no enabled admin is a warning with the command.
        let note = role_merge_note(&report(
            &[("cy", FormerRole::Viewer)],
            &["x", "\"a\\nb\""],
            false,
        ));
        assert!(
            note.contains("Not converted, so they cannot sign in until reset: x, \"a\\nb\"."),
            "{note}"
        );
        assert!(note.contains("Run: serafd user reset NAME"), "{note}");
        assert!(note.contains("Warning: no enabled admin is left"), "{note}");
        assert!(note.contains("serafd user set-role NAME admin"), "{note}");

        // A failed transaction says what to do and does not claim a missing admin.
        let note = role_merge_note(&RoleMergeReport {
            transaction_failed: true,
            ..RoleMergeReport::default()
        });
        assert!(
            note.contains("rolled back") && note.contains("seal and unseal again"),
            "{note}"
        );
        assert!(!note.contains("Warning"), "{note}");
    }

    #[test]
    fn long_lists_are_cut_so_the_answer_fits() {
        let names: Vec<String> = (0..40)
            .map(|i| format!("a-user-name-{i:02}-xxxxxxxx"))
            .collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let converted: Vec<(&str, FormerRole)> =
            refs.iter().map(|n| (*n, FormerRole::Editor)).collect();
        let note = role_merge_note(&report(&converted, &refs, false));
        assert!(note.contains("and 35 more"), "{note}");
        assert!(
            note.len() < crate::control::protocol::MAX_MESSAGE - 20,
            "{}",
            note.len()
        );
    }

    #[test]
    fn unseal_and_recover_answers_carry_the_note_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let key = RecoveryKey::generate().unwrap();
        {
            let s = Store::open(&path).unwrap();
            s.initialize(&Passphrase::from_bytes(PW).unwrap(), &key, kdf())
                .unwrap();
        }
        // A former viewer whose blobs do not open (garbage), and one account that is fine
        // as it is: the answer reports the failure and the missing admin.
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute(
                "INSERT INTO operator_users (id, username, role, state, disabled, auth_epoch, \
                 created_at, password_blob, totp_blob) \
                 VALUES (1, 'cy', 'user', 'active', 0, 0, 1, x'00', x'00')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operator_role_merge (user_id, old_role) VALUES (1, 'viewer')",
                [],
            )
            .unwrap();
        }
        let s = Store::open(&path).unwrap();
        let r = dispatch(&s, kdf(), unseal_req(PW));
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert!(r.message.starts_with("unsealed\n"), "{}", r.message);
        assert!(
            r.message
                .contains("Not converted, so they cannot sign in until reset: cy."),
            "{}",
            r.message
        );
        assert!(
            r.message.contains("serafd user reset NAME"),
            "{}",
            r.message
        );
        assert!(
            r.message.contains("Warning: no enabled admin is left"),
            "{}",
            r.message
        );
        // Said once: the next unseal and a plain status do not repeat it.
        dispatch(&s, kdf(), Request::Seal);
        let r = dispatch(&s, kdf(), unseal_req(PW));
        assert_eq!(r.message, "unsealed");

        // The same through recover, when it unseals.
        {
            let conn_path = path.clone();
            drop(s);
            let conn = rusqlite::Connection::open(&conn_path).unwrap();
            conn.execute(
                "INSERT INTO operator_role_merge (user_id, old_role) VALUES (1, 'editor')",
                [],
            )
            .unwrap();
        }
        let s = Store::open(&path).unwrap();
        let r = dispatch(&s, kdf(), recover_req(&key, b"a replacement passphrase"));
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert!(
            r.message
                .starts_with("unsealed with the recovery key; the passphrase was replaced\n"),
            "{}",
            r.message
        );
        assert!(r.message.contains("Not converted"), "{}", r.message);
    }
}
