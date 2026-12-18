//! The admin UI inside serafd (build with `--features ui`): the real binary with `serve --ui`,
//! and the pieces in process (seal ends sessions, the uid allowlist, the seal hook).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use seraf_auth::audit::Actor;
use seraf_auth::clock::ManualClock;
use seraf_auth::consts::TEMP_DEFAULT;
use seraf_auth::password::PasswordParams;
use seraf_auth::service::{AuthConfig, Freshness, LoginForm, RequestContext};
use seraf_auth::{AuthError, Role, Username};
use seraf_store::{KdfParams, Passphrase, RecoveryKey, Store};
use serafd::control::{ControlServer, Request, Status, call};
use serafd::ui::{self, UiConfig, socket};
use tempfile::TempDir;
use zeroize::Zeroizing;

const BIN: &str = env!("CARGO_BIN_EXE_serafd");
const LISTEN: &str = "127.0.0.1:0";
const PW: &[u8] = b"a long enough test passphrase";

/// A short directory: `sun_path` is limited to 104 bytes on macOS.
fn short_dir() -> TempDir {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// A UI socket directory as the host makes it (mode 2710, ours).
fn ui_dir(parent: &Path) -> PathBuf {
    let d = parent.join("ui");
    fs::create_dir(&d).unwrap();
    // /tmp may belong to a group we are not in (macOS), which makes the kernel drop setgid.
    nix::unistd::chown(&d, None, Some(nix::unistd::getegid())).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o2710)).unwrap();
    assert!(
        fs::metadata(&d).unwrap().mode() & 0o2000 != 0,
        "this file system does not keep the setgid bit on directories"
    );
    d
}

fn initialized_db(path: &Path) {
    let store = Store::open(path).unwrap();
    store
        .initialize(
            &Passphrase::from_bytes(PW).unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
}

/// Waits until a connection to the socket succeeds. The file appears at `bind`, before the
/// daemon listens, so its existence alone is not enough.
fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::os::unix::net::UnixStream::connect(path).is_err() {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        sleep(Duration::from_millis(20));
    }
}

fn wait_exit(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "serafd did not exit");
        sleep(Duration::from_millis(20));
    }
}

/// Waits until the UI's accept loop runs. The socket file appears at `bind`, before its
/// `chmod` to 0660 (owner-only until then, under serafd's umask 077); the accept loop starts
/// only after the `chmod`. A connection ends in an orderly close only once it has been
/// accepted, with an answer or, for a peer the allowlist refuses, without a byte.
fn wait_until_serving(socket: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(mut s) = UnixStream::connect(socket) {
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let _ = s.write_all(
                b"GET /static/seraf.css HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            // A refused peer's unread request can turn the close into a reset (Linux).
            match s.read_to_end(&mut Vec::new()) {
                Ok(_) => return,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return,
                Err(_) => {}
            }
        }
        assert!(
            Instant::now() < deadline,
            "{} never answered",
            socket.display()
        );
        sleep(Duration::from_millis(20));
    }
}

/// One HTTP request over the UI socket. Empty if the server closed without a byte.
fn http(socket: &Path, path: &str) -> String {
    let mut s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    // The server may close first: a failed write is the same as no answer.
    let _ = s.write_all(req.as_bytes());
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

struct Daemon {
    child: Child,
    control: PathBuf,
    ui: PathBuf,
    _dir: TempDir,
}

impl Daemon {
    fn start(initialized: bool, extra: &[&str]) -> Self {
        let dir = short_dir();
        let db = dir.path().join("seraf.db");
        if initialized {
            initialized_db(&db);
        }
        let control = dir.path().join("c.sock");
        let ui = ui_dir(dir.path()).join("ui.sock");
        let child = Command::new(BIN)
            .args(["serve", "--db"])
            .arg(&db)
            .arg("--socket")
            .arg(&control)
            .args(["--listen", LISTEN, "--ui", "--ui-socket"])
            .arg(&ui)
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let d = Self {
            child,
            control,
            ui,
            _dir: dir,
        };
        wait_for(&d.ui);
        wait_for(&d.control);
        wait_until_serving(&d.ui);
        d
    }

    fn sigterm(&mut self) -> std::process::ExitStatus {
        kill(
            Pid::from_raw(self.child.id().try_into().unwrap()),
            Signal::SIGTERM,
        )
        .unwrap();
        wait_exit(&mut self.child)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_new_store_shows_not_set_up_with_the_right_command() {
    let d = Daemon::start(false, &[]);
    let r = http(&d.ui, "/");
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    assert!(r.contains("Seraf is not set up."), "{r}");
    assert!(r.contains("docker exec -it serafd /serafd init"), "{r}");
    assert!(!r.contains("docker exec -it seraf serafd"), "{r}");
}

#[test]
fn sealed_then_unsealed_shows_the_sign_in_page() {
    let d = Daemon::start(true, &[]);
    let r = http(&d.ui, "/login");
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    assert!(r.contains("Seraf is sealed."), "{r}");
    assert!(r.contains("docker exec -it serafd /serafd unseal"), "{r}");
    // Static files are served either way.
    assert!(http(&d.ui, "/static/seraf.css").starts_with("HTTP/1.1 200"));

    let unseal = call(&d.control, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(unseal.status, Status::Ok);
    let r = http(&d.ui, "/login");
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("Sign in"), "{r}");

    // Sealing again closes it.
    let seal = call(&d.control, &Request::Seal).unwrap();
    assert_eq!(seal.status, Status::Ok);
    assert!(http(&d.ui, "/login").starts_with("HTTP/1.1 503"));
}

#[test]
fn the_socket_is_0660_and_sigterm_removes_both_sockets() {
    let mut d = Daemon::start(true, &[]);
    assert_eq!(fs::metadata(&d.ui).unwrap().mode() & 0o7777, 0o660);
    assert!(d.control.exists());
    let status = d.sigterm();
    assert_eq!(status.code(), Some(0));
    assert!(!d.ui.exists(), "the UI socket is removed");
    assert!(!d.control.exists(), "the control socket is removed");
}

#[test]
fn a_missing_directory_exits_1_with_the_host_command_and_leaves_no_socket() {
    let dir = short_dir();
    let control = dir.path().join("c.sock");
    let out = Command::new(BIN)
        .args(["serve", "--db"])
        .arg(dir.path().join("seraf.db"))
        .arg("--socket")
        .arg(&control)
        .args(["--listen", LISTEN, "--ui", "--ui-socket"])
        .arg(dir.path().join("nope").join("ui.sock"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("install -d -m 2710"), "{err}");
    assert!(
        !dir.path().join("nope").exists(),
        "serafd must not create it"
    );
    assert!(!control.exists(), "the control socket is cleaned up");
}

#[test]
fn a_directory_with_the_wrong_mode_exits_1() {
    for mode in [0o0710, 0o2770, 0o2711] {
        let dir = short_dir();
        let ui = ui_dir(dir.path());
        fs::set_permissions(&ui, fs::Permissions::from_mode(mode)).unwrap();
        let out = Command::new(BIN)
            .args(["serve", "--db"])
            .arg(dir.path().join("seraf.db"))
            .arg("--socket")
            .arg(dir.path().join("c.sock"))
            .args(["--listen", LISTEN, "--ui", "--ui-socket"])
            .arg(ui.join("ui.sock"))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{mode:o}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("chmod 2710"),
            "{mode:o}"
        );
    }
}

#[test]
fn allowing_the_overflow_uid_is_refused() {
    let dir = short_dir();
    let ui = ui_dir(dir.path());
    let out = Command::new(BIN)
        .args(["serve", "--db"])
        .arg(dir.path().join("seraf.db"))
        .arg("--socket")
        .arg(dir.path().join("c.sock"))
        .args([
            "--listen",
            LISTEN,
            "--ui",
            "--ui-allow-uid",
            "65534",
            "--ui-socket",
        ])
        .arg(ui.join("ui.sock"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("tunnel account's own uid"));
    assert!(!ui.join("ui.sock").exists());
}

#[test]
fn ui_options_without_ui_are_usage_errors() {
    for extra in [
        &["--ui-allow-uid", "1000"][..],
        &["--ui-socket", "/tmp/x.sock"],
    ] {
        let out = Command::new(BIN)
            .args(["serve", "--listen", LISTEN])
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{extra:?}");
    }
}

#[test]
fn the_uid_allowlist_closes_other_peers_before_any_byte() {
    let own = nix::unistd::geteuid().as_raw();
    // Not our uid: the connection is closed without a response.
    let d = Daemon::start(true, &["--ui-allow-uid", &own.wrapping_add(1).to_string()]);
    assert_eq!(http(&d.ui, "/login"), "");
    drop(d);
    // Our uid among others: served.
    let ours = own.to_string();
    let d = Daemon::start(true, &["--ui-allow-uid", "1", "--ui-allow-uid", &ours]);
    assert!(http(&d.ui, "/login").starts_with("HTTP/1.1 503"));
}

// ---- in process ------------------------------------------------------------------------

fn weak_config(clock: &Arc<ManualClock>, allowed: &[u32]) -> UiConfig {
    let mut cfg = UiConfig::new(allowed);
    cfg.auth = AuthConfig {
        password_params: PasswordParams::insecure_for_tests(),
        issuer: "Seraf".to_owned(),
    };
    cfg.clock = clock.clone();
    cfg
}

fn unsealed_store() -> Arc<Store> {
    let store = Arc::new(Store::open_in_memory().unwrap());
    store
        .initialize(
            &Passphrase::from_bytes(PW).unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    store
}

fn ctx() -> RequestContext {
    RequestContext {
        peer_uid: Some(1000),
        user_agent: None,
        presented_tokens: vec![],
    }
}

/// A control server on a thread (it serves until the test process ends).
fn serve_control(server: ControlServer) {
    thread::spawn(move || {
        let _ = server.serve();
    });
}

#[test]
fn sealing_ends_every_session_and_unsealing_does_not_bring_them_back() {
    let dir = short_dir();
    let store = unsealed_store();
    let clock = Arc::new(ManualClock::new(1_800_000_000));
    let accounts = ui::build_accounts(&store, &weak_config(&clock, &[])).unwrap();
    let control = dir.path().join("c.sock");
    serve_control(
        ControlServer::bind(
            &control,
            Arc::clone(&store),
            KdfParams::insecure_for_tests(),
        )
        .unwrap()
        .with_seal_hook(accounts.seal_hook()),
    );

    // `user add`, then the first sign-in with the temporary password: a setup session.
    let name = Username::parse("alice").unwrap();
    let (_, temp) = accounts
        .auth
        .add_user(&name, Role::Admin, TEMP_DEFAULT)
        .unwrap();
    let issued = accounts
        .auth
        .login(
            &ctx(),
            &LoginForm {
                username: "alice".to_owned(),
                password: Zeroizing::new(temp.to_string()),
                code: String::new(),
            },
        )
        .unwrap();
    let token = issued.token.as_str().to_owned();
    let check = || {
        accounts
            .auth
            .authenticate(&ctx(), &[&token], Freshness::Refresh)
    };
    assert!(check().is_ok());

    let seal = call(&control, &Request::Seal).unwrap();
    assert_eq!(seal.status, Status::Ok);
    assert!(
        matches!(check(), Err(AuthError::SessionInvalid(_))),
        "the session ended with the seal"
    );
    let unseal = call(&control, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(unseal.status, Status::Ok);
    assert!(
        matches!(check(), Err(AuthError::SessionInvalid(_))),
        "unsealing does not bring it back"
    );
}

#[test]
fn the_seal_hook_runs_once_per_seal_and_only_when_an_open_store_closes() {
    let dir = short_dir();
    let store = unsealed_store();
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let control = dir.path().join("c.sock");
    serve_control(
        ControlServer::bind(&control, store, KdfParams::insecure_for_tests())
            .unwrap()
            .with_seal_hook(Arc::new(move || {
                c.fetch_add(1, Ordering::SeqCst);
            })),
    );
    let n = || count.load(Ordering::SeqCst);
    call(&control, &Request::Status).unwrap();
    assert_eq!(n(), 0, "a read does not seal");
    call(&control, &Request::Seal).unwrap();
    assert_eq!(n(), 1);
    call(&control, &Request::Seal).unwrap();
    assert_eq!(n(), 1, "sealing a sealed store is not a new seal");
    let wrong = call(
        &control,
        &Request::Unseal(Zeroizing::new(b"wrong wrong wrong wrong".to_vec())),
    )
    .unwrap();
    assert_ne!(wrong.status, Status::Ok);
    assert_eq!(n(), 1, "a refused unseal is not a seal");
    call(&control, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(n(), 1);
    call(&control, &Request::Seal).unwrap();
    assert_eq!(n(), 2);
}

#[test]
fn the_ui_serves_over_its_socket_and_the_allowlist_decides_who_gets_a_byte() {
    let dir = short_dir();
    let own = nix::unistd::geteuid().as_raw();
    let store = unsealed_store();
    let clock = Arc::new(ManualClock::new(1_800_000_000));

    for (allowed, served) in [
        (vec![], true),
        (vec![own], true),
        (vec![own.wrapping_add(1)], false),
        (vec![own.wrapping_add(1), own.wrapping_add(2)], false),
    ] {
        let cfg = weak_config(&clock, &allowed);
        let accounts = ui::build_accounts(&store, &cfg).unwrap();
        let sock = dir
            .path()
            .join(format!("u{}.sock", allowed.len() + usize::from(served)));
        let listener = socket::bind(&sock).unwrap();
        let handle = ui::start(listener, accounts.state, cfg.limits).unwrap();
        let r = http(&sock, "/login");
        assert_eq!(r.starts_with("HTTP/1.1 200"), served, "{allowed:?}: {r}");
        assert!(
            served || r.is_empty(),
            "{allowed:?}: closed before any byte"
        );
        assert!(handle.stop(ui::STOP_WAIT), "the UI stops in time");
        // Once stopped, nobody is accepted.
        assert!(UnixStream::connect(&sock).is_err() || http(&sock, "/login").is_empty());
    }
}

#[test]
fn the_variable_adapter_audits_the_signed_in_user_not_the_container() {
    use seraf_core::{RepositorySlug, SecretValue, VariableName};
    use seraf_web::{LifecycleEdit, SecuredChoice, TargetRef, UiActor, VariableStore};

    let store = unsealed_store();
    let vars = ui::StoreVariables::new(Arc::clone(&store));
    let who = UiActor {
        actor: Actor::User(Username::parse("alice").unwrap()),
        peer_uid: Some(1000),
        session: Some("ab12cd34".to_owned()),
    };
    let repo = RepositorySlug::new("web").unwrap();
    let key = VariableName::new("TOKEN").unwrap();
    vars.set(
        &who,
        &TargetRef::Repository(repo.clone()),
        &key,
        Some(&SecretValue::new("s3cret-value".to_owned()).unwrap()),
        SecuredChoice::Secured,
        &LifecycleEdit::default(),
    )
    .unwrap();
    // The secured value never comes back, and the target list shows the new repository.
    let rows = vars.list(&TargetRef::Repository(repo)).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].secured && rows[0].plain_value.is_none());
    assert_eq!(vars.targets().unwrap()[0].slug.as_str(), "web");
    let events = store.audit_events(10).unwrap();
    // The row says who, and from where: the peer's uid and the short session id.
    assert!(events.iter().any(|e| e.action == "variable.set"
        && e.actor == "user:alice"
        && e.detail.ends_with(" uid=1000 session=ab12cd34")));
    assert!(
        events
            .iter()
            .any(|e| e.action == "repository.create" && e.actor == "user:alice")
    );
    assert!(events.iter().all(|e| !e.detail.contains("s3cret-value")));

    // Sealed: everything says so.
    store.seal();
    assert!(matches!(
        vars.targets(),
        Err(seraf_web::VarStoreError::Sealed)
    ));
    assert_eq!(vars.status(), seraf_web::StoreStatus::Sealed);
}

#[test]
fn the_variable_adapter_changes_the_lifecycle_as_the_signed_in_user() {
    use seraf_core::{RepositorySlug, SecretValue, VariableName};
    use seraf_web::{
        ExpiryChoice, LifecycleEdit, SecuredChoice, TargetRef, UiActor, VarStoreError,
        VariableStore, WithheldNow,
    };

    let store = unsealed_store();
    let vars = ui::StoreVariables::new(Arc::clone(&store));
    let who = UiActor {
        actor: Actor::User(Username::parse("alice").unwrap()),
        peer_uid: Some(1000),
        session: Some("ab12cd34".to_owned()),
    };
    let t = TargetRef::Repository(RepositorySlug::new("web").unwrap());
    let key = VariableName::new("TOKEN").unwrap();
    let value = SecretValue::new("s3cret-value".to_owned()).unwrap();
    let set =
        |edit: LifecycleEdit| vars.set(&who, &t, &key, Some(&value), SecuredChoice::Secured, &edit);

    // A new variable with an expiry: enabled, 30 days out, with the default reminders.
    let r = set(LifecycleEdit {
        expiry: ExpiryChoice::Days(30),
        ..LifecycleEdit::default()
    })
    .unwrap();
    assert_eq!(r.withheld, None);
    let row = vars.list(&t).unwrap().remove(0);
    assert!(row.lifecycle.enabled && row.lifecycle.expires_at.is_some());
    assert_eq!(row.lifecycle.reminders, [30, 7, 1]);
    assert_eq!(vars.overview().unwrap().len(), 1);

    // A past expiry is refused with the store's message and changes nothing.
    let err = set(LifecycleEdit {
        expiry: ExpiryChoice::At(1_000_000_000),
        ..LifecycleEdit::default()
    })
    .unwrap_err();
    assert!(
        matches!(&err, VarStoreError::Refused(m) if m.starts_with("The expiry must be in the future.")),
        "{err}"
    );

    // Disable and enable: no new version, an audit row each, as the user, with the detail.
    let off = LifecycleEdit {
        enabled: Some(false),
        ..LifecycleEdit::default()
    };
    let version = vars.list(&t).unwrap()[0].version;
    let r = vars.set_lifecycle(&who, &t, &key, &off).unwrap();
    assert_eq!(r.withheld, Some(WithheldNow::Disabled));
    assert_eq!(vars.list(&t).unwrap()[0].version, version);
    let on = LifecycleEdit {
        enabled: Some(true),
        ..LifecycleEdit::default()
    };
    assert_eq!(
        vars.set_lifecycle(&who, &t, &key, &on).unwrap().withheld,
        None
    );
    let events = store.audit_events(50).unwrap();
    for action in ["variable.disable", "variable.enable", "variable.expiry"] {
        assert!(
            events.iter().any(|e| e.action == action
                && e.actor == "user:alice"
                && e.detail.ends_with(" uid=1000 session=ab12cd34")),
            "{action}"
        );
    }

    // The history is the audit rows about this variable, never a read of it.
    let history = vars.history(&t, &key, 50).unwrap();
    let actions: Vec<&str> = history.iter().map(|h| h.action.as_str()).collect();
    assert!(actions.contains(&"variable.set") && actions.contains(&"variable.disable"));
    assert!(history.iter().all(|h| !h.detail.contains("s3cret-value")));

    // An unknown variable is not found, and the expiry of the variable is kept.
    let other = VariableName::new("OTHER").unwrap();
    assert!(matches!(
        vars.set_lifecycle(&who, &t, &other, &off),
        Err(VarStoreError::NotFound)
    ));
    // Deleting removes the lifecycle with the variable.
    assert!(vars.delete(&who, &t, &key).unwrap());
    assert_eq!(vars.overview().unwrap().len(), 0);
}

#[test]
fn the_runner_adapter_lists_identities_with_their_rules() {
    use seraf_core::{EnvironmentName, IdentityKind, IdentityName, RepositorySlug};
    use seraf_store::{Pattern, Rule};
    use seraf_web::{RunnerKind, RunnerScope, RunnerStatus, RunnerStore, RunnerStoreError};

    const NOW: i64 = 1_800_000_000;

    let store = unsealed_store();
    let runners = ui::StoreRunners::new(Arc::clone(&store));
    assert_eq!(runners.list().unwrap(), []);

    let ci = IdentityName::new("ci-runner-01").unwrap();
    let alice = IdentityName::new("alice-laptop").unwrap();
    let new = IdentityName::new("ci-runner-02").unwrap();
    store.create_identity(&ci, IdentityKind::Runner).unwrap();
    store
        .create_identity(&alice, IdentityKind::Personal)
        .unwrap();
    store.create_identity(&new, IdentityKind::Runner).unwrap();
    store.add_rule(&ci, &Rule::Global).unwrap();
    store
        .add_rule(
            &alice,
            &Rule::Environment {
                repository: Pattern::Exact(RepositorySlug::new("web-frontend").unwrap()),
                environment: Pattern::Exact(EnvironmentName::new("dev").unwrap()),
                allow_protected: true,
            },
        )
        .unwrap();
    store
        .add_rule(&alice, &Rule::Repository(Pattern::Any))
        .unwrap();

    // `ci-runner-01` enrolls: its current certificate's serial is listed, in full hex.
    store
        .put_ca(
            &seraf_store::CaRecord {
                ca_id: 1,
                state: seraf_store::CaState::Active,
                cert_der: vec![0x30, 0x03, 1],
                created_at: NOW,
            },
            &seraf_store::CaKey::new(vec![0xa1; 64]),
        )
        .unwrap();
    store
        .put_enrollment_token(&ci, [7; 10], &[9; 32], IdentityKind::Runner, NOW, NOW + 900)
        .unwrap();
    store
        .complete_enrollment(
            [7; 10],
            &seraf_store::NewCertificate {
                serial: [0xab; 16],
                ca_id: 1,
                issued_at: NOW,
                not_after: NOW + 86_400,
            },
            NOW,
            "127.0.0.1:1".parse().unwrap(),
        )
        .unwrap();

    let rows = runners.list().unwrap();
    let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["alice-laptop", "ci-runner-01", "ci-runner-02"]);
    assert_eq!(rows[0].kind, RunnerKind::Personal);
    assert_eq!(rows[0].scopes.len(), 2);
    assert!(rows[0].scopes.contains(&RunnerScope::Environment(
        "web-frontend".to_owned(),
        "dev".to_owned(),
        true
    )));
    assert!(
        rows[0]
            .scopes
            .contains(&RunnerScope::Repository("*".to_owned()))
    );
    assert_eq!(rows[1].scopes, [RunnerScope::Global]);
    assert_eq!(rows[2].status, RunnerStatus::Pending);
    assert_eq!(rows[2].scopes, []);
    assert!(rows.iter().all(|r| r.verified));
    assert_eq!(rows[1].serial.as_deref(), Some("ab".repeat(16).as_str()));
    assert!(rows[0].serial.is_none() && rows[2].serial.is_none());
    assert!(rows[2].certificate_not_after.is_none() && rows[2].last_seen_at.is_none());

    store.seal();
    assert_eq!(runners.list().unwrap_err(), RunnerStoreError::Sealed);
}

#[test]
#[allow(clippy::too_many_lines)]
fn the_runner_adapter_makes_tokens_and_revokes_like_the_cli() {
    use seraf_core::IdentityName;
    use seraf_web::{RunnerKind, RunnerStatus, RunnerStore, RunnerStoreError, TokenFor};

    let store = unsealed_store();
    let runners =
        ui::StoreRunners::new(Arc::clone(&store)).with_server_name(Some("seraf.test".to_owned()));
    let name = IdentityName::new("ci-runner-09").unwrap();
    let actor = seraf_web::UiActor {
        actor: seraf_auth::audit::Actor::User(seraf_auth::Username::parse("alice").unwrap()),
        peer_uid: Some(501),
        session: Some("ab12cd34".to_owned()),
    };

    // A bad lifetime and an unknown identity make nothing.
    let new = TokenFor::New(name.clone(), RunnerKind::Runner);
    assert_eq!(
        runners.issue_token(&actor, &new, 30).unwrap_err(),
        RunnerStoreError::BadTtl
    );
    assert_eq!(runners.list().unwrap(), []);

    // No CA yet: nothing is made, the new identity included, and an existing name does not
    // get a "not found" first.
    assert_eq!(
        runners.issue_token(&actor, &new, 900).unwrap_err(),
        RunnerStoreError::NoCa
    );
    assert_eq!(
        runners
            .issue_token(&actor, &TokenFor::Existing(name.clone()), 900)
            .unwrap_err(),
        RunnerStoreError::NoCa
    );
    assert_eq!(runners.list().unwrap(), []);
    let (record, key, _) =
        serafd::ca::generate(serafd::ca::next_id(&store).unwrap(), serafd::ca::now()).unwrap();
    store.put_ca(&record, &key).unwrap();
    serafd::ca::refresh(&store);

    // With a CA, an unknown identity is NotFound and nothing is made.
    assert_eq!(
        runners
            .issue_token(&actor, &TokenFor::Existing(name.clone()), 900)
            .unwrap_err(),
        RunnerStoreError::NotFound
    );
    assert_eq!(runners.list().unwrap(), []);

    // A new identity and its token, in one call: the store writes exactly one row for each
    // step, both with the user as the actor.
    let last_id = store.audit_events(1).unwrap().first().map_or(0, |e| e.id);
    let issued = runners.issue_token(&actor, &new, 900).unwrap();
    let mut fresh: Vec<_> = store
        .audit_events(500)
        .unwrap()
        .into_iter()
        .filter(|e| e.id > last_id)
        .collect();
    fresh.sort_by_key(|e| e.id);
    assert!(
        fresh
            .iter()
            .all(|e| e.detail.ends_with(" uid=501 session=ab12cd34")),
        "{fresh:?}"
    );
    let fresh: Vec<(&str, &str)> = fresh
        .iter()
        .map(|e| (e.actor.as_str(), e.action.as_str()))
        .collect();
    assert_eq!(
        fresh,
        [
            ("user:alice", "identity.create"),
            ("user:alice", "token.create")
        ]
    );
    assert!(issued.created && issued.name == "ci-runner-09");
    assert!(issued.token.starts_with("seraf_enr_"), "{issued:?}");
    assert!(issued.pin.starts_with("sha256:"));
    assert_eq!(issued.server_name, "seraf.test");
    assert!(!format!("{issued:?}").contains(issued.token.as_str()));
    let rows = runners.list().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, RunnerStatus::Pending);
    assert_eq!(rows[0].kind, RunnerKind::Runner);
    // The same name again is a conflict; an existing identity gets a replacement token.
    assert_eq!(
        runners.issue_token(&actor, &new, 900).unwrap_err(),
        RunnerStoreError::Exists
    );
    let again = runners
        .issue_token(&actor, &TokenFor::Existing(name.clone()), 3600)
        .unwrap();
    assert!(!again.created && again.token.as_str() != issued.token.as_str());

    // The store's entries carry no token; the id is there.
    for e in store.audit_events(50).unwrap() {
        assert!(!e.detail.contains(issued.token.as_str()), "{e:?}");
        assert!(!e.detail.contains(again.token.as_str()), "{e:?}");
    }
    assert!(
        store
            .audit_events(50)
            .unwrap()
            .iter()
            .any(|e| e.action == "token.create" && e.detail.contains(&again.token_id))
    );

    // Revoke keeps the identity (and its rules); an unknown name is NotFound.
    let last_id = store.audit_events(1).unwrap().first().map_or(0, |e| e.id);
    runners.revoke(&actor, &name).unwrap();
    let mut fresh: Vec<_> = store
        .audit_events(500)
        .unwrap()
        .into_iter()
        .filter(|e| e.id > last_id)
        .collect();
    fresh.sort_by_key(|e| e.id);
    assert_eq!(fresh.len(), 1, "{fresh:?}");
    assert_eq!(
        (fresh[0].actor.as_str(), fresh[0].action.as_str()),
        ("user:alice", "identity.revoke")
    );
    assert_eq!(runners.list().unwrap()[0].status, RunnerStatus::Revoked);
    assert_eq!(
        runners
            .revoke(&actor, &IdentityName::new("nobody").unwrap())
            .unwrap_err(),
        RunnerStoreError::NotFound
    );

    store.seal();
    assert_eq!(
        runners.issue_token(&actor, &new, 900).unwrap_err(),
        RunnerStoreError::Sealed
    );
    assert_eq!(
        runners.revoke(&actor, &name).unwrap_err(),
        RunnerStoreError::Sealed
    );
}

/// While the access data fails its integrity check the adapter fails closed: nothing is
/// reported as enabled, a lifecycle change is refused, and the value alone can still be saved.
#[test]
fn the_variable_adapter_fails_closed_while_the_access_check_fails() {
    use seraf_core::{IdentityKind, IdentityName, SecretValue, VariableName};
    use seraf_web::{
        ExpiryChoice, LifecycleEdit, SecuredChoice, TargetRef, UiActor, VarStoreError,
        VariableStore, WithheldNow,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    {
        let store = Store::open(&path).unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(PW).unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        store
            .create_identity(&IdentityName::new("ci-1").unwrap(), IdentityKind::Runner)
            .unwrap();
        let vars = ui::StoreVariables::new(Arc::new(store));
        let actor = Actor::User(Username::parse("alice").unwrap());
        let who = UiActor::bare(actor);
        let key = VariableName::new("TOKEN").unwrap();
        let value = SecretValue::new("s3cret-value".to_owned()).unwrap();
        vars.set(
            &who,
            &TargetRef::Global,
            &key,
            Some(&value),
            SecuredChoice::Plain,
            &LifecycleEdit {
                enabled: Some(false),
                expiry: ExpiryChoice::Days(30),
                ..LifecycleEdit::default()
            },
        )
        .unwrap();
        assert!(vars.access_verified());
    }
    // A hand edit of the access data.
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE identities SET kind = 3 - kind", [])
        .unwrap();
    let store = Store::open(&path).unwrap();
    store.unseal(&Passphrase::from_bytes(PW).unwrap()).unwrap();
    let vars = ui::StoreVariables::new(Arc::new(store));
    let actor = Actor::User(Username::parse("alice").unwrap());
    let who = UiActor::bare(actor);
    let key = VariableName::new("TOKEN").unwrap();

    assert!(!vars.access_verified());
    // Unknown, not "enabled, no expiry".
    let rows = vars.list(&TargetRef::Global).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].lifecycle.known);
    assert_eq!(
        rows[0].lifecycle.withheld(0),
        Some(WithheldNow::Unknown),
        "withheld, not served"
    );
    let overview = vars.overview().unwrap();
    assert!(overview.iter().all(|o| !o.lifecycle.known));
    // A lifecycle change is refused; so is enabling.
    assert_eq!(
        vars.set_lifecycle(
            &who,
            &TargetRef::Global,
            &key,
            &LifecycleEdit {
                enabled: Some(true),
                ..LifecycleEdit::default()
            }
        ),
        Err(VarStoreError::AccessCheck)
    );
    // The value alone can still be saved, and the result does not say "served".
    let value = SecretValue::new("new-value".to_owned()).unwrap();
    let r = vars
        .set(
            &who,
            &TargetRef::Global,
            &key,
            Some(&value),
            SecuredChoice::Plain,
            &LifecycleEdit::default(),
        )
        .unwrap();
    assert_eq!(r.withheld, Some(WithheldNow::Unknown));
}

/// The history is read by subject: other variables' rows never crowd it out, the audited reads
/// of a secured value are left out, and it is newest first and bounded by the limit.
#[test]
fn the_variable_history_is_queried_by_subject_and_not_crowded_out() {
    use seraf_core::{RepositorySlug, SecretValue, VariableName};
    use seraf_web::{
        ExpiryChoice, LifecycleEdit, SecuredChoice, TargetRef, UiActor, VariableStore,
    };

    let store = unsealed_store();
    let vars = ui::StoreVariables::new(Arc::clone(&store));
    let who = UiActor::bare(Actor::User(Username::parse("alice").unwrap()));
    let a = VariableName::new("A").unwrap();
    let b = VariableName::new("B").unwrap();
    let value = SecretValue::new("v".to_owned()).unwrap();
    let t = TargetRef::Repository(RepositorySlug::new("web").unwrap());
    let put = |name: &VariableName, edit: LifecycleEdit| {
        vars.set(&who, &t, name, Some(&value), SecuredChoice::Secured, &edit)
            .unwrap();
    };
    put(
        &a,
        LifecycleEdit {
            expiry: ExpiryChoice::Days(30),
            ..LifecycleEdit::default()
        },
    );
    // Many rows about another variable come after: a scan of the newest rows would lose A.
    for _ in 0..80 {
        put(&b, LifecycleEdit::default());
    }
    let h = vars.history(&t, &a, 50).unwrap();
    assert!(h.iter().any(|e| e.action == "variable.set"), "{h:?}");
    assert!(h.iter().any(|e| e.action == "variable.expiry"), "{h:?}");
    assert!(h.windows(2).all(|w| w[0].at >= w[1].at), "newest first");
    // Bounded by the limit, and B's history is B's own.
    assert_eq!(vars.history(&t, &b, 5).unwrap().len(), 5);
    assert!(
        vars.history(&t, &b, 500)
            .unwrap()
            .iter()
            .all(|e| e.action != "variable.read")
    );
    // Works while sealed (the audit log needs no key).
    store.seal();
    assert!(vars.history(&t, &a, 50).unwrap().len() >= 2);
}
