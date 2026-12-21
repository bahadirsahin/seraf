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

mod common;
use common::{Served, Watched};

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

/// Sets the read timeout of a test connection. `false` if the server has closed it already:
/// macOS refuses the option on such a socket (EINVAL).
fn set_timeout(s: &UnixStream) -> bool {
    match s.set_read_timeout(Some(Duration::from_secs(10))) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => false,
        Err(e) => panic!("the read timeout: {e}"),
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
            if !set_timeout(&s) {
                return;
            }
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
    request(UnixStream::connect(socket).unwrap(), path)
}

fn request(mut s: UnixStream, path: &str) -> String {
    if !set_timeout(&s) {
        return String::new();
    }
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    // The server may close first: a failed write is the same as no answer.
    let _ = s.write_all(req.as_bytes());
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

struct Daemon {
    child: Served,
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
            .spawn_watched();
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
        // Once stopped, nobody is accepted. One connection: the listener may close between two.
        assert!(UnixStream::connect(&sock).map_or(true, |s| request(s, "/login").is_empty()));
    }
}

#[test]
fn the_variable_adapter_audits_the_signed_in_user_not_the_container() {
    use seraf_core::{RepositorySlug, SecretValue, VariableName};
    use seraf_web::{LifecycleEdit, SecuredChoice, TargetRef, UiActor, ValueEdit, VariableStore};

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
        ValueEdit::text(&SecretValue::new("s3cret-value".to_owned()).unwrap()),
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
        ExpiryChoice, LifecycleEdit, SecuredChoice, TargetRef, UiActor, ValueEdit, VarStoreError,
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
    let set = |edit: LifecycleEdit| {
        vars.set(
            &who,
            &t,
            &key,
            ValueEdit::text(&value),
            SecuredChoice::Secured,
            &edit,
        )
    };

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
#[allow(clippy::too_many_lines)]
fn the_settings_adapter_creates_rotates_and_attributes_without_leaking() {
    use seraf_web::{SettingsError, SettingsStore, UiActor, UrlProblem};

    const URL: &str = "https://hooks.example.com/seraf/sekret-path-token-77";
    let store = unsealed_store();
    let settings = ui::StoreSettings::new(Arc::clone(&store), None);
    let actor = UiActor {
        actor: Actor::User(Username::parse("alice").unwrap()),
        peer_uid: Some(501),
        session: Some("ab12cd34".to_owned()),
    };
    assert!(settings.view().unwrap().webhook.is_none());

    // A rule that is broken is refused before anything is written, whatever the form says.
    for (url, problem) in [
        ("http://hooks.example.com/x", UrlProblem::NotHttps),
        ("ftp://hooks.example.com/x", UrlProblem::NotHttps),
        ("https://user:pw@hooks.example.com/x", UrlProblem::UserInfo),
        ("https://hooks.example.com/x#frag", UrlProblem::Fragment),
        ("https://2130706433/x", UrlProblem::Host),
        ("https://hooks.example.com:0/x", UrlProblem::Port),
        ("https://hooks.example.com/a b", UrlProblem::Form),
    ] {
        assert_eq!(
            settings.save(&actor, Some(url), true).unwrap_err(),
            SettingsError::Url(problem),
            "{url}"
        );
    }
    // A blocked address is named by its host only, never the path.
    let SettingsError::Url(UrlProblem::Blocked(host)) = settings
        .save(&actor, Some("https://10.0.0.5/sekret-path-token-77"), true)
        .unwrap_err()
    else {
        panic!("a private literal must be blocked");
    };
    assert_eq!(host, "10.0.0.5");
    for url in [
        "https://127.0.0.1/x",
        "https://169.254.169.254/latest",
        "https://10.0.0.5/x",
        "https://[::1]/x",
    ] {
        assert!(
            matches!(
                settings.save(&actor, Some(url), true),
                Err(SettingsError::Url(UrlProblem::Blocked(_)))
            ),
            "{url}"
        );
    }
    assert!(
        settings.view().unwrap().webhook.is_none(),
        "nothing was written"
    );

    // The first save creates the secret and returns it; it is on no other path.
    let saved = settings.save(&actor, Some(URL), true).unwrap();
    let secret = saved.secret.expect("the first save makes the secret");
    assert!(secret.secret.starts_with("whsec_"));
    assert!(!saved.internal_cleared);
    let view = settings.view().unwrap();
    let hook = view.webhook.unwrap();
    assert_eq!(
        hook.url_display,
        "https://hooks.example.com/*** (the path and query are hidden)"
    );
    assert!(!format!("{hook:?}").contains("sekret-path-token-77"));
    assert!(hook.enabled && !hook.allow_internal);
    assert_eq!(hook.key_id, secret.key_id);
    assert!(format!("{hook:?}").find("sekret-path-token-77").is_none());
    assert!(format!("{secret:?}").find(secret.secret.as_str()).is_none());

    // An empty field switches it off, makes no secret and writes no `webhook.set`.
    let again = settings.save(&actor, None, false).unwrap();
    assert!(again.secret.is_none());
    assert!(!settings.view().unwrap().webhook.unwrap().enabled);

    // A rotation makes another secret and another key id.
    let rotated = settings.rotate(&actor).unwrap();
    assert_ne!(rotated.secret.as_str(), secret.secret.as_str());
    assert_ne!(rotated.key_id, secret.key_id);
    assert_eq!(
        settings.view().unwrap().webhook.unwrap().key_id,
        rotated.key_id
    );

    // Every write is by the user, with the tunnel uid and the session; never a secret, a path
    // or a query.
    let events = store.audit_events(50).unwrap();
    let mine: Vec<_> = events
        .iter()
        .filter(|e| e.action.starts_with("webhook."))
        .collect();
    let actions: Vec<_> = mine.iter().map(|e| e.action.as_str()).collect();
    for a in ["webhook.set", "webhook.disable", "webhook.rotate"] {
        assert!(actions.contains(&a), "{a} in {actions:?}");
    }
    for e in &mine {
        assert_eq!(e.actor, "user:alice", "{}", e.action);
        assert!(
            e.detail.ends_with(" uid=501 session=ab12cd34"),
            "{}",
            e.detail
        );
        assert!(!e.detail.contains("whsec_") && !e.detail.contains("sekret-path-token-77"));
        assert!(
            !e.detail.contains(&secret.secret[6..]) && !e.detail.contains(&rotated.secret[6..])
        );
    }
    assert!(
        mine.iter()
            .any(|e| e.detail.contains("url=https://hooks.example.com"))
    );

    // Without a delivery service the test cannot be sent; with no webhook it says so.
    assert_eq!(
        settings.test(&actor).unwrap_err(),
        SettingsError::Unavailable
    );
    store.seal();
    assert_eq!(settings.view().unwrap_err(), SettingsError::Sealed);
    assert_eq!(settings.rotate(&actor).unwrap_err(), SettingsError::Sealed);
}

#[test]
fn the_settings_adapter_keeps_internal_targets_off_unless_the_container_set_them() {
    use seraf_web::{SettingsStore, UiActor};

    let store = unsealed_store();
    let settings = ui::StoreSettings::new(Arc::clone(&store), None);
    let actor = UiActor::bare(Actor::User(Username::parse("alice").unwrap()));
    // The container sets an internal, plain-http receiver.
    let internal = "http://10.1.2.3:8080/hook";
    store
        .webhook_set_as(&Actor::Container, internal, true)
        .unwrap();
    assert!(settings.view().unwrap().webhook.unwrap().allow_internal);

    // Saving the same URL (to switch it off) leaves the flag, and does not re-judge the URL.
    settings.save(&actor, None, false).unwrap();
    let hook = settings.view().unwrap().webhook.unwrap();
    assert!(hook.allow_internal && !hook.enabled);
    assert_eq!(
        hook.url_display,
        "http://10.1.2.3:8080/*** (the path and query are hidden)"
    );
    // An empty field wrote no `webhook.set`: only the container's one is in the audit log.
    let sets = store
        .audit_events(50)
        .unwrap()
        .iter()
        .filter(|e| e.action == "webhook.set")
        .count();
    assert_eq!(sets, 1);

    // A new URL clears it, and says so; the secret is kept (no new one).
    let new = "https://hooks.example.org/other";
    let saved = settings.save(&actor, Some(new), true).unwrap();
    assert!(saved.internal_cleared && saved.secret.is_none());
    let hook = settings.view().unwrap().webhook.unwrap();
    assert!(!hook.allow_internal && hook.enabled);
    assert_eq!(
        hook.url_display,
        "https://hooks.example.org/*** (the path and query are hidden)"
    );
    // And the UI cannot go back to the internal URL: plain http is refused for it.
    assert!(settings.save(&actor, Some(internal), true).is_err());
    assert!(
        settings
            .view()
            .unwrap()
            .webhook
            .unwrap()
            .url_display
            .starts_with("https://hooks.example.org")
    );
    // With no saved URL an empty field is an error, and nothing is written.
    let empty = ui::StoreSettings::new(unsealed_store(), None);
    assert_eq!(
        empty.save(&actor, None, true).unwrap_err(),
        seraf_web::SettingsError::Url(seraf_web::UrlProblem::Missing)
    );
}

#[test]
fn the_settings_adapter_sends_a_test_through_the_service_and_shows_what_it_said() {
    use seraf_web::{SettingsStore, TestResult, UiActor};

    let store = unsealed_store();
    let service = Arc::new(serafd::webhook::Service::new().unwrap());
    let settings = ui::StoreSettings::new(Arc::clone(&store), Some(service));
    let actor = UiActor {
        actor: Actor::User(Username::parse("alice").unwrap()),
        peer_uid: Some(501),
        session: Some("ab12cd34".to_owned()),
    };
    assert_eq!(
        settings.test(&actor).unwrap_err(),
        seraf_web::SettingsError::NotConfigured
    );
    // A loopback literal is never an allowed target: the test is refused before any network
    // use, and the answer says so without the URL's path.
    store
        .webhook_set_as(
            &Actor::Container,
            "http://127.0.0.1:9/sekret-path-token-77",
            true,
        )
        .unwrap();
    let TestResult::Failed {
        reason,
        http_status,
    } = settings.test(&actor).unwrap()
    else {
        panic!("the test must fail");
    };
    assert_eq!(reason.as_deref(), Some("blocked_address"));
    assert_eq!(http_status, None);
    // The next one, at once, is held back.
    assert!(matches!(
        settings.test(&actor).unwrap(),
        TestResult::TooSoon { .. }
    ));
    // The history shows the failed test, as a row and as the last delivery.
    let view = settings.view().unwrap();
    let last = view.last.unwrap();
    assert_eq!(last.event, "webhook.test");
    assert!(!last.delivered);
    assert_eq!(view.recent.len(), 1);
    let events = store.audit_events(50).unwrap();
    assert!(events.iter().any(|e| e.action == "webhook.test"
        && e.actor == "user:alice"
        && e.detail.ends_with(" uid=501 session=ab12cd34")));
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
        ExpiryChoice, LifecycleEdit, SecuredChoice, TargetRef, UiActor, ValueEdit, VarStoreError,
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
            ValueEdit::text(&value),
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
            ValueEdit::text(&value),
            SecuredChoice::Plain,
            &LifecycleEdit::default(),
        )
        .unwrap();
    assert_eq!(r.withheld, Some(WithheldNow::Unknown));
}

/// A damaged value marks its own row: the list opens, nothing of it comes out, and it can be
/// replaced and deleted. A secured flag that was changed still fails the list.
#[test]
fn the_variable_adapter_marks_a_damaged_value_and_still_refuses_a_changed_flag() {
    use seraf_core::{SecretValue, VariableName};
    use seraf_web::{
        LifecycleEdit, SecuredChoice, TargetRef, UiActor, ValueEdit, VarStoreError, VariableStore,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let open = || {
        let store = Store::open(&path).unwrap();
        store.unseal(&Passphrase::from_bytes(PW).unwrap()).unwrap();
        ui::StoreVariables::new(Arc::new(store))
    };
    let sql = |q: &str| {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(q, []).unwrap();
    };
    let who = UiActor::bare(Actor::User(Username::parse("alice").unwrap()));
    let key = |n: &str| VariableName::new(n).unwrap();
    let set = |vars: &ui::StoreVariables, n: &str, v: &str, choice| {
        let value = SecretValue::new(v.to_owned()).unwrap();
        vars.set(
            &who,
            &TargetRef::Global,
            &key(n),
            ValueEdit::text(&value),
            choice,
            &LifecycleEdit::default(),
        )
    };
    {
        let store = Store::open(&path).unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(PW).unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let vars = ui::StoreVariables::new(Arc::new(store));
        for n in ["BAD", "CUT", "GOOD"] {
            set(&vars, n, "canary-value", SecuredChoice::Plain).unwrap();
        }
        set(&vars, "SECRET", "canary-secret", SecuredChoice::Secured).unwrap();
    }
    let of = |n: &str| format!("variable_id = (SELECT id FROM variables WHERE name = '{n}')");
    sql(&format!(
        "UPDATE variable_versions SET value_blob = zeroblob(120) WHERE {}",
        of("BAD")
    ));
    for n in ["CUT", "SECRET"] {
        sql(&format!(
            "UPDATE variable_versions SET value_blob = x'01' WHERE {}",
            of(n)
        ));
    }
    let vars = open();
    let rows = vars.list(&TargetRef::Global).unwrap();
    let seen: Vec<_> = rows
        .iter()
        .map(|r| (r.name.as_str(), r.damaged, r.plain_value.is_some()))
        .collect();
    assert_eq!(
        seen,
        [
            ("BAD", true, false),
            ("CUT", true, false),
            ("GOOD", false, true),
            // Never read, but too short to be a value.
            ("SECRET", true, false),
        ]
    );
    assert_eq!(vars.overview().unwrap().len(), 4);
    let old = vars.plain_value_at(&TargetRef::Global, &key("BAD"), 1);
    assert!(matches!(old, Ok(None)));
    // Securing needs every version, deleting none. `set` writes without a look at the variable;
    // what the pages do is in `a_cleared_flag_never_lets_the_ui_write_a_plain_value`.
    let r = set(&vars, "BAD", "fresh", SecuredChoice::Secured);
    assert!(matches!(r, Err(VarStoreError::VersionDamaged)), "{r:?}");
    set(&vars, "BAD", "fresh", SecuredChoice::Plain).unwrap();
    assert!(vars.delete(&who, &TargetRef::Global, &key("CUT")).unwrap());
    set(&vars, "SECRET", "canary-secret", SecuredChoice::Secured).unwrap();
    let rows = vars.list(&TargetRef::Global).unwrap();
    assert!(rows.len() == 3 && rows.iter().all(|r| !r.damaged));
    drop(vars);

    // Damage inside a secured value does not show, because it is never read.
    sql(&format!(
        "UPDATE variable_versions SET value_blob = zeroblob(120) WHERE version = 2 AND {}",
        of("SECRET")
    ));
    let rows = open().list(&TargetRef::Global).unwrap();
    assert!(rows.iter().all(|r| !r.damaged));
    set(&open(), "SECRET", "canary-secret", SecuredChoice::Secured).unwrap();

    sql("UPDATE variables SET secured = 0 WHERE name = 'SECRET'");
    let r = open().list(&TargetRef::Global);
    assert!(matches!(r, Err(VarStoreError::Unavailable)));
}

/// The history is read by subject: other variables' rows never crowd it out, the audited reads
/// of a secured value are left out, and it is newest first and bounded by the limit.
#[test]
fn the_variable_history_is_queried_by_subject_and_not_crowded_out() {
    use seraf_core::{RepositorySlug, SecretValue, VariableName};
    use seraf_web::{
        ExpiryChoice, LifecycleEdit, SecuredChoice, TargetRef, UiActor, ValueEdit, VariableStore,
    };

    let store = unsealed_store();
    let vars = ui::StoreVariables::new(Arc::clone(&store));
    let who = UiActor::bare(Actor::User(Username::parse("alice").unwrap()));
    let a = VariableName::new("A").unwrap();
    let b = VariableName::new("B").unwrap();
    let value = SecretValue::new("v".to_owned()).unwrap();
    let t = TargetRef::Repository(RepositorySlug::new("web").unwrap());
    let put = |name: &VariableName, edit: LifecycleEdit| {
        vars.set(
            &who,
            &t,
            name,
            ValueEdit::text(&value),
            SecuredChoice::Secured,
            &edit,
        )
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

#[test]
fn the_settings_adapter_displays_the_origin_and_hides_the_rest() {
    use seraf_web::SettingsStore;

    const HIDDEN: &str = "/*** (the path and query are hidden)";
    let store = unsealed_store();
    let settings = ui::StoreSettings::new(Arc::clone(&store), None);
    for (stored, shown) in [
        (
            "https://u:pw@hooks.example.com/x?t=sekret",
            format!("https://hooks.example.com{HIDDEN}"),
        ),
        (
            "https://hooks.example.com?token=sekret",
            format!("https://hooks.example.com{HIDDEN}"),
        ),
        (
            "https://[2001:db8::1]:8443/sekret",
            format!("https://[2001:db8::1]:8443{HIDDEN}"),
        ),
        (
            "https://hooks.example.com/",
            "https://hooks.example.com".to_owned(),
        ),
        ("nonsense", format!("(invalid URL){HIDDEN}")),
    ] {
        store
            .webhook_set_as(&Actor::Container, stored, false)
            .unwrap();
        let shown_now = settings.view().unwrap().webhook.unwrap().url_display;
        assert_eq!(shown_now, shown, "{stored}");
        assert!(!shown_now.contains("sekret") && !shown_now.contains("pw"));
    }
}

// ---- the edit form, over the socket and the real store ----

/// A signed-in admin's browser on the UI socket.
struct Browser {
    socket: PathBuf,
    cookie: String,
}

impl Browser {
    /// The whole first sign-in of a new admin, then requests over `socket`.
    fn sign_in(auth: &seraf_auth::Authenticator, now: i64, socket: &Path) -> Self {
        let ctx = RequestContext {
            peer_uid: Some(nix::unistd::geteuid().as_raw()),
            ..ctx()
        };
        let name = Username::parse("alice").unwrap();
        let (_, temp) = auth.add_user(&name, Role::Admin, TEMP_DEFAULT).unwrap();
        let authed = |token: &str| {
            auth.authenticate(&ctx, &[token], Freshness::Refresh)
                .unwrap()
        };
        let form = LoginForm {
            username: "alice".to_owned(),
            password: Zeroizing::new(temp.to_string()),
            code: String::new(),
        };
        let issued = auth.login(&ctx, &form).unwrap();
        let password = "correct horse battery staple";
        let issued = auth
            .setup_password(&ctx, &authed(issued.token.as_str()), password, password)
            .unwrap();
        let a = authed(issued.token.as_str());
        let code = seraf_auth::totp::current_code(a.session.pending_totp.as_deref().unwrap(), now);
        let (issued, _) = auth.confirm_totp(&ctx, &a, &code).unwrap();
        let issued = auth
            .confirm_codes_saved(&ctx, &authed(issued.token.as_str()))
            .unwrap();
        Self {
            socket: socket.to_owned(),
            cookie: issued.token.as_str().to_owned(),
        }
    }

    fn send(&self, request: &str, headers: &str, body: &str) -> String {
        let mut s = UnixStream::connect(&self.socket).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let req = format!(
            "{request} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Cookie: seraf_session={}\r\n{headers}\r\n{body}",
            self.cookie
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    fn get(&self, path: &str) -> String {
        let r = self.send(&format!("GET {path}"), "", "");
        assert!(r.starts_with("HTTP/1.1 200"), "{path}: {r}");
        r
    }

    /// Opens the edit form of the global variable `key`: what saving it as shown would send.
    fn edit_form(&self, key: &str) -> EditForm {
        let page = self.get(&format!("/variables/edit?scope=global&name={key}"));
        let marker = "\"X-CSRF-Token\":\"";
        let csrf = &page[page.find(marker).unwrap() + marker.len()..];
        let csrf = csrf[..csrf.find('"').unwrap()].to_owned();
        let attr = |tag: &str, name: &str| {
            let at = tag.find(&format!(" {name}=\""))? + name.len() + 3;
            let raw = &tag[at..at + tag[at..].find('"')?];
            // As a browser does: entities decoded, and no line breaks in an `<input>`.
            Some(raw.replace("&#38;", "&").replace(['\r', '\n'], ""))
        };
        let form = &page[page.find("action=\"/variables/set\"").unwrap()..];
        let form = &form[..form.find("</form>").unwrap()];
        let mut fields = Vec::new();
        for tag in form.split("<input").skip(1) {
            let tag = &tag[..tag.find('>').unwrap()];
            // A control without a name (the file pickers) sends nothing.
            let (Some(kind), Some(name)) = (attr(tag, "type"), attr(tag, "name")) else {
                continue;
            };
            let sent = !matches!(kind.as_str(), "checkbox" | "radio") || tag.contains(" checked");
            if sent && !tag.contains(" disabled") {
                fields.push((name, attr(tag, "value").unwrap()));
            }
        }
        // A textarea sends its text with CRLF line breaks, as a browser does; the first line
        // break after the tag is not part of it.
        for area in form.split("<textarea").skip(1) {
            let tag = &area[..area.find('>').unwrap()];
            if tag.contains(" disabled") {
                continue;
            }
            let text = &area[area.find('>').unwrap() + 1..];
            let text = text[..text.find("</textarea>").unwrap()]
                .strip_prefix('\n')
                .unwrap_or("");
            let text = text
                .replace("&#38;", "&")
                .replace("&#60;", "<")
                .replace("&#62;", ">")
                .replace("&#34;", "\"")
                .replace("&#39;", "'")
                .replace('\n', "\r\n");
            fields.push((attr(tag, "name").unwrap(), text));
        }
        EditForm { csrf, fields }
    }

    /// Posts the form and returns the whole answer.
    fn post(&self, form: &EditForm) -> String {
        let body = form
            .fields
            .iter()
            .map(|(k, v)| {
                v.bytes().fold(format!("{k}="), |mut out, b| {
                    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("%{b:02X}"));
                    out
                })
            })
            .collect::<Vec<_>>()
            .join("&");
        let headers = format!(
            "Origin: http://localhost\r\nHX-Request: true\r\nX-CSRF-Token: {}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            form.csrf,
            body.len()
        );
        self.send("POST /variables/set", &headers, &body)
    }

    /// Saves the form and requires the "saved" redirect.
    fn save(&self, form: &EditForm) {
        let r = self.post(form);
        assert!(r.contains("done=saved"), "{r}");
    }
}

struct EditForm {
    csrf: String,
    fields: Vec<(String, String)>,
}

impl EditForm {
    /// Types into a field, or picks another radio button.
    fn put(mut self, name: &str, value: &str) -> Self {
        self.fields.retain(|(k, _)| k != name);
        self.fields.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Unticks a box.
    fn untick(mut self, name: &str) -> Self {
        self.fields.retain(|(k, _)| k != name);
        self
    }
}

/// A save that leaves the value alone is a change of the lifetime only: no new version, no
/// `variable.set` row, no "Value changed" in the History (docs/operations.md, section 11).
/// The form of a plain variable carries its value, so "left alone" is also "sent as shown".
#[test]
#[allow(clippy::too_many_lines)]
fn saving_the_edit_form_adds_a_version_only_for_a_new_value_or_flag() {
    use seraf_core::{SecretValue, VariableName};
    use seraf_store::{SecuredChoice, Target, TargetName};

    let dir = short_dir();
    let store = unsealed_store();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let now = i64::try_from(now.as_secs()).unwrap();
    let clock = Arc::new(ManualClock::new(now));
    let cfg = weak_config(&clock, &[]);
    let accounts = ui::build_accounts(&store, &cfg).unwrap();
    let sock = dir.path().join("e.sock");
    let listener = socket::bind(&sock).unwrap();
    let browser = Browser::sign_in(&accounts.auth, now, &sock);
    let handle = ui::start(listener, accounts.state, cfg.limits).unwrap();

    let version = |key: &str| {
        let key = VariableName::new(key).unwrap();
        let v = store.get_variable(&Target::Global, &key, None).unwrap();
        let v = v.unwrap();
        (v.version, v.secured, v.value.expose_secret().to_owned())
    };
    // The actions recorded by one save, oldest first; each carries who and from where.
    let saved = |form: &EditForm| {
        let count = || store.audit_events(1000).unwrap().len();
        let before = count();
        browser.save(form);
        let new = count() - before;
        let mut rows = store.audit_events(1000).unwrap();
        rows.sort_by_key(|e| std::cmp::Reverse(e.id));
        rows.truncate(new);
        rows.reverse();
        // A new expiry also records the reminders already past, as the system.
        rows.retain(|e| (e.actor.as_str(), e.action.as_str()) != ("system", "variable.reminder"));
        for e in &rows {
            assert_eq!(e.actor, "user:alice", "{e:?}");
            assert!(e.detail.contains(" uid=") && e.detail.contains(" session="));
        }
        rows.into_iter().map(|e| e.action).collect::<Vec<_>>()
    };
    let changes = |key: &str| {
        browser
            .get(&format!("/variables/view?scope=global&name={key}"))
            .matches("Value changed")
            .count()
    };

    for (key, secured) in [("PLAIN", false), ("SEALED", true)] {
        store
            .put_variable_as(
                &Actor::Container,
                &TargetName::Global,
                &VariableName::new(key).unwrap(),
                Some(&SecretValue::new("first & only".to_owned()).unwrap()),
                if secured {
                    SecuredChoice::Secured
                } else {
                    SecuredChoice::Plain
                },
            )
            .unwrap();
        let first = (1, secured, "first & only".to_owned());

        // Nothing changed: nothing written.
        assert!(saved(&browser.edit_form(key)).is_empty(), "{key}");
        // The expiry only, the reminders only, the switch only (off and on).
        let form = browser.edit_form(key).put("expiry", "30");
        assert_eq!(saved(&form), ["variable.expiry"], "{key}");
        let form = browser.edit_form(key).put("remind_14", "on");
        assert_eq!(saved(&form), ["variable.expiry"], "{key}");
        let form = browser.edit_form(key).untick("enabled");
        assert_eq!(saved(&form), ["variable.disable"], "{key}");
        let form = browser.edit_form(key).put("enabled", "on");
        assert_eq!(saved(&form), ["variable.enable"], "{key}");
        // The value field emptied by hand means the same as left alone.
        let form = browser.edit_form(key).put("value", "").put("expiry", "90");
        assert_eq!(saved(&form), ["variable.expiry"], "{key}");
        assert_eq!(version(key), first);
        assert_eq!(changes(key), 1, "{key}: the first value only");

        // A form that went stale is refused, and undoes nothing that changed since it was
        // loaded.
        let stale = browser.edit_form(key).put("remind_3", "on");
        assert_eq!(
            saved(&browser.edit_form(key).untick("enabled")),
            ["variable.disable"]
        );
        let r = browser.post(&stale);
        assert!(
            r.contains("was changed after you opened this form"),
            "{key}: {r}"
        );
        let lifecycle = store
            .variable_lifecycle(&TargetName::Global, &VariableName::new(key).unwrap())
            .unwrap();
        assert!(!lifecycle.enabled, "{key}: still disabled");
        assert!(!lifecycle.reminders.contains(3), "{key}");
        assert_eq!(version(key), first);

        // A new value is a new version, alone and with an expiry.
        let form = browser.edit_form(key).put("value", "second");
        assert_eq!(saved(&form), ["variable.set"], "{key}");
        let form = browser
            .edit_form(key)
            .put("value", "third")
            .put("expiry", "365");
        let mut actions = saved(&form);
        actions.sort();
        assert_eq!(actions, ["variable.expiry", "variable.set"], "{key}");
        assert_eq!(version(key), (3, secured, "third".to_owned()));
        assert_eq!(changes(key), 3, "{key}");
    }

    // Plain to secured is a new version too, with the value as shown or the field empty.
    let form = browser.edit_form("PLAIN").put("secured", "on");
    assert_eq!(saved(&form), ["variable.set"]);
    assert_eq!(version("PLAIN"), (4, true, "third".to_owned()));
    store
        .put_variable_as(
            &Actor::Container,
            &TargetName::Global,
            &VariableName::new("OTHER").unwrap(),
            Some(&SecretValue::new("kept\nas is\n".to_owned()).unwrap()),
            SecuredChoice::Plain,
        )
        .unwrap();
    // A value with line breaks, which the field cannot show, is left as it is.
    let form = browser.edit_form("OTHER").put("expiry", "30");
    assert_eq!(saved(&form), ["variable.expiry"]);
    assert_eq!(version("OTHER"), (1, false, "kept\nas is\n".to_owned()));
    let form = browser
        .edit_form("OTHER")
        .put("value", "")
        .put("secured", "on");
    assert_eq!(saved(&form), ["variable.set"]);
    assert_eq!(version("OTHER"), (2, true, "kept\nas is\n".to_owned()));
    // Any value typed for a secured variable is a new version, also the one it has already:
    // otherwise a missing version would confirm a guess of the secret.
    for (key, value, next) in [("SEALED", "third", 4), ("PLAIN", "third", 5)] {
        let form = browser.edit_form(key);
        assert!(!form.fields.iter().any(|(_, v)| v == value), "{key}");
        assert_eq!(saved(&form.put("value", value)), ["variable.set"], "{key}");
        assert_eq!(version(key), (next, true, value.to_owned()));
    }

    // A form opened before another save: what its admin did not touch keeps the newer value,
    // and a value they typed is refused instead of replacing one they have not seen.
    for (key, secured) in [("STALE", false), ("STALE_SEALED", true)] {
        let put = |value: &str| {
            store
                .put_variable_as(
                    &Actor::Container,
                    &TargetName::Global,
                    &VariableName::new(key).unwrap(),
                    Some(&SecretValue::new(value.to_owned()).unwrap()),
                    if secured {
                        SecuredChoice::Secured
                    } else {
                        SecuredChoice::Plain
                    },
                )
                .unwrap();
        };
        put("opened-at");
        let untouched = browser.edit_form(key).put("expiry", "30");
        let typed = browser.edit_form(key).put("value", "typed-marker");
        put("newer");
        assert_eq!(saved(&untouched), ["variable.expiry"], "{key}");
        let r = browser.post(&typed);
        assert!(!r.contains("done=saved"), "{key}: {r}");
        assert!(
            r.contains("was changed after you opened this form"),
            "{key}: {r}"
        );
        assert!(!r.contains("typed-marker"), "{key}");
        assert!(!secured || !r.contains("newer\""), "{key}");
        assert_eq!(version(key), (2, secured, "newer".to_owned()));
    }
    assert!(handle.stop(ui::STOP_WAIT));
}

// ---- Multiline and File values, over the socket and the real store ----

/// The UI on a socket over a fresh store, and a signed-in browser.
fn format_rig() -> (TempDir, Arc<Store>, Browser, ui::UiHandle) {
    let dir = short_dir();
    let store = unsealed_store();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let now = i64::try_from(now.as_secs()).unwrap();
    let clock = Arc::new(ManualClock::new(now));
    let cfg = weak_config(&clock, &[]);
    let accounts = ui::build_accounts(&store, &cfg).unwrap();
    let sock = dir.path().join("f.sock");
    let listener = socket::bind(&sock).unwrap();
    let browser = Browser::sign_in(&accounts.auth, now, &sock);
    let handle = ui::start(listener, accounts.state, cfg.limits).unwrap();
    (dir, store, browser, handle)
}

/// Standard base64 of `bytes`: the form's script writes this into `file_b64`.
fn b64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(ABC[((n >> (18 - 6 * i)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

/// The audit details of one variable's `variable.set` rows, oldest first.
fn set_details(store: &Store, key: &str) -> Vec<String> {
    let mut rows = store.audit_events(1000).unwrap();
    rows.sort_by_key(|e| e.id);
    rows.into_iter()
        .filter(|e| e.action == "variable.set" && e.detail.contains(key))
        .map(|e| e.detail)
        .collect()
}

/// A Multiline value goes through the form into the real store: CRLF becomes LF, saving it as
/// shown adds no version, a switch to Text is refused while it has a line break and works when
/// it has none, a warning comes back in the redirect and the audit entry, and a retyped
/// secured value is a new version.
#[test]
#[allow(clippy::too_many_lines)]
fn a_multiline_value_goes_through_the_form_into_the_real_store() {
    use seraf_core::VariableName;
    use seraf_store::Target;

    let (_dir, store, browser, handle) = format_rig();
    let stored = |key: &str| {
        let v = store
            .get_variable(&Target::Global, &VariableName::new(key).unwrap(), None)
            .unwrap()
            .unwrap();
        (v.version, v.format, v.value.expose_secret().to_owned())
    };

    // New: CRLF in, LF stored, the audit entry says what was done and never the value.
    let form = browser
        .edit_form("HOSTS")
        .untick("secured")
        .put("format", "multiline")
        .put("value", "# hosts\r\nbuild-01\r\nbuild-02\r\n");
    browser.save(&form);
    assert_eq!(
        stored("HOSTS"),
        (
            1,
            seraf_core::ValueFormat::Multiline,
            "# hosts\nbuild-01\nbuild-02\n".to_owned()
        )
    );
    let details = set_details(&store, "HOSTS");
    assert_eq!(details.len(), 1, "{details:?}");
    assert!(
        details[0].contains("format=multiline") && details[0].contains("normalized=crlf"),
        "{details:?}"
    );
    assert!(!details[0].contains("build-01"));

    // Saved as shown, the textarea sends CRLF: no new version.
    let form = browser.edit_form("HOSTS").put("expiry", "30");
    assert!(
        form.fields
            .iter()
            .any(|(k, v)| k == "value" && v.contains("\r\n"))
    );
    browser.save(&form);
    assert_eq!(stored("HOSTS").0, 1, "as shown is no new value");

    // A form that went stale does not switch the format back.
    let form = browser.edit_form("HOSTS").put("format_was", "multiline");
    assert_eq!(
        form.fields
            .iter()
            .filter(|(k, _)| k == "format_was")
            .count(),
        1
    );
    browser.save(&form.put("format", "multiline").put("value", ""));
    assert_eq!(stored("HOSTS").1, seraf_core::ValueFormat::Multiline);

    // To Text with line breaks: refused with the approved text, nothing written.
    let r = browser.post(&browser.edit_form("HOSTS").put("format", "text"));
    assert!(
        r.contains("A Text value cannot contain a line break. Choose Multiline text for values with line breaks."),
        "{r}"
    );
    assert!(
        r.contains("aria-invalid=\"true\"") && !r.contains("build-01\r"),
        "{r}"
    );
    assert_eq!(stored("HOSTS").0, 1);

    // One line, then to Text and back, without a new value: the same bytes, a new version.
    let form = browser
        .edit_form("HOSTS")
        .put("format", "multiline")
        .put("value", "one-line");
    browser.save(&form);
    assert_eq!(
        stored("HOSTS"),
        (2, seraf_core::ValueFormat::Multiline, "one-line".to_owned())
    );
    browser.save(
        &browser
            .edit_form("HOSTS")
            .put("format", "text")
            .put("value", ""),
    );
    assert_eq!(
        stored("HOSTS"),
        (3, seraf_core::ValueFormat::Text, "one-line".to_owned())
    );
    let details = set_details(&store, "HOSTS");
    assert!(
        details
            .last()
            .unwrap()
            .contains("format=text from=multiline value=kept"),
        "{details:?}"
    );
    browser.save(
        &browser
            .edit_form("HOSTS")
            .put("format", "multiline")
            .put("value", ""),
    );
    assert_eq!(stored("HOSTS").1, seraf_core::ValueFormat::Multiline);
    assert_eq!(stored("HOSTS").0, 4);

    // A private key warns in the redirect and the audit entry; the key is built at run time.
    let key = format!(
        "{}\nZml4dHVyZQ==\n{}\n",
        ["-----BEGIN ", "PRIVATE KEY-----"].concat(),
        ["-----END ", "PRIVATE KEY-----"].concat()
    );
    let form = browser
        .edit_form("SIGNING")
        .put("format", "multiline")
        .put("secured", "on")
        .put("value", &key);
    let r = browser.post(&form);
    assert!(
        r.contains("done=saved") && r.contains("&warn=private-key"),
        "{r}"
    );
    let details = set_details(&store, "SIGNING");
    assert!(details[0].contains("warnings=private-key"), "{details:?}");
    // The page shows the text, and an unknown code is ignored.
    let page =
        browser.get("/variables?scope=global&done=saved&name=SIGNING&warn=private-key,nonsense");
    assert!(
        page.contains("Looks like a private key: kept with its final newline."),
        "{page}"
    );
    assert!(!page.contains("nonsense"));

    // The same text typed again for a secured variable is a new version.
    assert_eq!(stored("SIGNING").0, 1);
    let form = browser.edit_form("SIGNING").put("value", &key);
    browser.save(&form);
    assert_eq!(stored("SIGNING").0, 2);
    // Nothing of a secured value is in its page, and the stored counts are.
    let page = browser.get("/variables/edit?scope=global&name=SIGNING");
    assert!(!page.contains("Zml4dHVyZQ=="), "{page}");
    assert!(page.contains("3 lines \u{b7} "), "{page}");
    assert!(handle.stop(ui::STOP_WAIT));
}

/// A File goes through the form as base64 and its name: stored with its name and size, never in
/// a page, saved as shown without a new version, refused to or from another format without a
/// new value, and an empty one is refused.
#[test]
#[allow(clippy::too_many_lines)]
fn a_file_goes_through_the_form_into_the_real_store() {
    use seraf_core::{ValueFormat, VariableName};
    use seraf_store::Target;

    let (_dir, store, browser, handle) = format_rig();
    let stored = |key: &str| {
        let v = store
            .get_variable(&Target::Global, &VariableName::new(key).unwrap(), None)
            .unwrap()
            .unwrap();
        (
            v.version,
            v.format,
            v.file_name.map(|n| n.to_string()),
            v.value.expose_secret().to_owned(),
        )
    };
    let bytes: Vec<u8> = (0..2700_u32)
        .map(|i| u8::try_from((i * 37 + 11) % 256).unwrap())
        .collect();
    let content = b64(&bytes);
    let new_file = |key: &str| {
        browser
            .edit_form(key)
            .put("format", "file")
            .put("secured", "on")
            .put("file_b64", &content)
            .put("file_name", "C:\\keys\\release.jks")
    };
    browser.save(&new_file("KEYSTORE"));
    assert_eq!(
        stored("KEYSTORE"),
        (
            1,
            ValueFormat::File,
            Some("release.jks".to_owned()),
            content.clone()
        )
    );
    let details = set_details(&store, "KEYSTORE");
    assert!(
        details[0].contains("format=file")
            && details[0].contains("file_name=\"release.jks\"")
            && details[0].contains("bytes=2700"),
        "{details:?}"
    );
    assert!(!details[0].contains(&content[..40]));

    // The page shows the file's name and size, and neither the content nor the name's path.
    let page = browser.get("/variables/view?scope=global&name=KEYSTORE");
    assert!(
        page.contains("The content of a file is never shown."),
        "{page}"
    );
    assert!(page.contains("<dt>File name</dt>") && page.contains("release.jks"));
    assert!(page.contains("2.7 KiB \u{b7} binary"), "{page}");
    assert!(page.contains("<code>seraf get KEYSTORE --to-file release.jks</code>"));
    assert!(!page.contains(&content[..40]) && !page.contains("C:\\"));
    let page = browser.get("/variables?scope=global");
    assert!(
        page.contains("release.jks \u{b7} 2.7 KiB") && page.contains("file .jks"),
        "{page}"
    );
    let page = browser.get("/variables/edit?scope=global&name=KEYSTORE");
    assert!(
        !page.contains(&content[..40]),
        "the file is not in its form"
    );
    assert!(
        page.contains("release.jks \u{b7} 2.7 KiB \u{b7} binary"),
        "{page}"
    );

    // Saved as shown: the lifetime only, no new version.
    let form = browser.edit_form("KEYSTORE").put("expiry", "30");
    assert!(
        form.fields
            .iter()
            .any(|(k, v)| k == "format" && v == "file")
    );
    browser.save(&form);
    assert_eq!(stored("KEYSTORE").0, 1);
    // A new file with another name is a new version.
    let form = browser
        .edit_form("KEYSTORE")
        .put("file_b64", &b64(b"another file"))
        .put("file_name", "other.p12");
    browser.save(&form);
    assert_eq!(stored("KEYSTORE").0, 2);
    assert_eq!(stored("KEYSTORE").2.as_deref(), Some("other.p12"));

    // To and from File need a new value.
    let r = browser.post(&browser.edit_form("KEYSTORE").put("format", "multiline"));
    assert!(
        r.contains("Enter a value. Changing the format from File needs a new value."),
        "{r}"
    );
    browser.save(
        &browser
            .edit_form("NOTES")
            .put("format", "text")
            .put("value", "a note"),
    );
    let r = browser.post(&browser.edit_form("NOTES").put("format", "file"));
    assert!(
        r.contains("Choose a file. Changing the format to File needs a new value."),
        "{r}"
    );
    assert!(r.contains("No file chosen. Choose the file again."), "{r}");
    assert_eq!(stored("NOTES").0, 1);

    // Empty, too large and badly named files are refused with the approved texts; the form is
    // shown again without the file.
    let r = browser.post(
        &browser
            .edit_form("EMPTY")
            .put("format", "file")
            .put("file_name", "empty.bin"),
    );
    assert!(
        r.contains("The file is empty. Choose a file that has content."),
        "{r}"
    );
    let big = b64(&vec![7_u8; 49_153]);
    let r = browser.post(
        &browser
            .edit_form("BIG")
            .put("format", "file")
            .put("file_b64", &big)
            .put("file_name", "big.bin"),
    );
    assert!(
        r.contains(
            "The file must be 48 KiB or smaller, which is 64 KiB as base64. big.bin is 48.1 KiB."
        ),
        "{r}"
    );
    assert!(!r.contains(&big[..40]));
    let r = browser.post(
        &browser
            .edit_form("BAD")
            .put("format", "file")
            .put("file_b64", "Zm9v")
            .put("file_name", ".."),
    );
    assert!(r.contains("aria-invalid=\"true\""), "{r}");
    assert!(
        store
            .get_variable(&Target::Global, &VariableName::new("BAD").unwrap(), None)
            .unwrap()
            .is_none()
    );
    // An unknown format is refused on the first radio button.
    let r = browser.post(
        &browser
            .edit_form("ODD")
            .put("format", "binary")
            .put("value", "x"),
    );
    assert!(r.contains("href=\"#f-text\""), "{r}");
    assert!(handle.stop(ui::STOP_WAIT));
}

/// The saves of the pages on a secured variable whose flag was cleared in the file: nothing is
/// written, whatever else was damaged.
#[test]
fn a_cleared_flag_never_lets_the_ui_write_a_plain_value() {
    use seraf_core::{SecretValue, ValueFormat, VariableName};
    use seraf_web::{
        LifecycleEdit, SaveWhen, SecuredChoice, TargetRef, UiActor, ValueEdit, VarStoreError,
        VariableStore,
    };
    // What is damaged, and what the list shows: None for an error, else the marks
    // "damaged" and "no intact version".
    let cases = [
        ("value_blob = zeroblob(120)", "", Some((true, true))),
        ("value_blob = x'01'", "", Some((true, true))),
        // The content of a file is not read for the list.
        ("format = 3", "", Some((false, false))),
        ("format = 3, value_blob = x'01'", "", Some((true, true))),
        ("value_blob = zeroblob(120)", "version = 1 AND", None),
        ("format = 3", "version = 2 AND", Some((false, false))),
    ];
    let who = UiActor::bare(Actor::User(Username::parse("alice").unwrap()));
    let key = VariableName::new("K").unwrap();
    let value = SecretValue::new("canary".to_owned()).unwrap();
    let (at, edit) = (TargetRef::Global, LifecycleEdit::default());
    for (damage, which, shown) in cases {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = Store::open(&path).unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(PW).unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let vars = ui::StoreVariables::new(Arc::new(store));
        for _ in 0..2 {
            let new = ValueEdit::text(&value);
            vars.set(&who, &at, &key, new, SecuredChoice::Secured, &edit)
                .unwrap();
        }
        drop(vars);
        let of = "variable_id = (SELECT id FROM variables WHERE name = 'K')";
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(&format!(
                "UPDATE variable_versions SET {damage} WHERE {which} {of};
                 UPDATE variables SET secured = 0 WHERE name = 'K';"
            ))
            .unwrap();
        let store = Store::open(&path).unwrap();
        store.unseal(&Passphrase::from_bytes(PW).unwrap()).unwrap();
        let vars = ui::StoreVariables::new(Arc::new(store));

        let row = vars.list(&at).ok().map(|rows| {
            assert!(rows[0].plain_value.is_none(), "{damage} {which}");
            (rows[0].damaged, rows[0].no_intact_version)
        });
        assert_eq!(row, shown, "{damage} {which}");
        let seen = || vars.look(&at, &key).unwrap().unwrap();
        for choice in [SecuredChoice::Plain, SecuredChoice::Secured] {
            for new in [
                ValueEdit::text(&value),
                ValueEdit::Keep,
                ValueEdit::Switch(ValueFormat::Multiline),
            ] {
                let when = SaveWhen::Same(seen());
                let r = vars.save(&who, &at, &key, (new, choice), &edit, when);
                let wanted = match (&r, choice, which) {
                    (Err(VarStoreError::NoIntactVersion), SecuredChoice::Plain, "") => true,
                    (Err(_), _, w) => choice == SecuredChoice::Secured || !w.is_empty(),
                    (Ok(_), ..) => false,
                };
                assert!(wanted, "{damage} {which} {choice:?}");
            }
        }
        assert_eq!(seen().version, 2, "{damage} {which}");
    }
}

// ---- the note of a variable (ADR 0028), over the socket and the real store ----

/// A note goes through the form into the real store: stored without a value version, shown
/// escaped, changed and cleared, refused with the approved texts, never in an audit row, and a
/// form opened at an older note saves nothing.
#[test]
#[allow(clippy::too_many_lines)]
fn a_note_goes_through_the_form_into_the_real_store() {
    use seraf_core::VariableName;
    use seraf_store::{NoteState, Target, TargetName};

    const MARKER: &str = "marker-note-text-4417";
    let (_dir, store, browser, handle) = format_rig();
    let key = VariableName::new("NOTED").unwrap();
    let note = || {
        store
            .variable_note(&TargetName::Global, &key)
            .unwrap()
            .unwrap()
    };
    let text = |n: &seraf_store::VariableNote| match &n.state {
        NoteState::Text(t) => Some(t.as_str().to_owned()),
        _ => None,
    };
    let info = || {
        store
            .list_variables_tolerant(&Target::Global)
            .unwrap()
            .into_iter()
            .find(|v| v.name == key)
            .unwrap()
    };
    let count = |action: &str| {
        store
            .audit_events(1000)
            .unwrap()
            .iter()
            .filter(|e| e.action == action)
            .count()
    };

    // Added with the variable: CRLF in, LF stored.
    let form = browser
        .edit_form("NOTED")
        .untick("secured")
        .put("value", "v1")
        .put(
            "note",
            &format!("{MARKER} <script>alert(1)</script>\r\n\"two\" 'x'"),
        );
    browser.save(&form);
    let stored = note();
    assert_eq!(stored.revision, 1);
    assert_eq!(
        text(&stored).unwrap(),
        format!("{MARKER} <script>alert(1)</script>\n\"two\" 'x'")
    );
    // Shown escaped in the form and on the page of the variable.
    for page in [
        browser.get("/variables/edit?scope=global&name=NOTED"),
        browser.get("/variables/view?scope=global&name=NOTED"),
    ] {
        assert!(
            page.contains("&#60;script&#62;alert(1)&#60;/script&#62;"),
            "{page}"
        );
        assert!(!page.contains("<script>alert"));
    }
    assert!(
        browser
            .get("/variables/view?scope=global&name=NOTED")
            .contains("dir=\"auto\"")
    );
    assert!(
        browser
            .get("/variables/edit?scope=global&name=NOTED")
            .contains("name=\"note_was\" value=\"1\"")
    );
    let (version, updated, sets) = (
        info().current_version,
        info().updated_at,
        count("variable.set"),
    );
    assert_eq!(version, 1);

    // A note alone: no version, no `variable.set` row, `updated_at` as it was.
    browser.save(&browser.edit_form("NOTED").put("note", "changed"));
    assert_eq!(text(&note()).as_deref(), Some("changed"));
    assert_eq!(note().revision, 2);
    assert_eq!(
        (
            info().current_version,
            info().updated_at,
            count("variable.set")
        ),
        (version, updated, sets)
    );
    // The same text again writes nothing.
    let notes = count("variable.note");
    browser.save(&browser.edit_form("NOTED").put("note", "changed"));
    assert_eq!(count("variable.note"), notes);
    assert_eq!(note().revision, 2);

    // Refused: too long, hidden. The typed note stays in the field; nothing is written.
    let long = format!("{MARKER} {}", "y".repeat(500));
    let r = browser.post(&browser.edit_form("NOTED").put("note", &long));
    assert!(
        r.contains("The note must be 500 characters or shorter. It has 522."),
        "{r}"
    );
    assert_eq!(r.matches(MARKER).count(), 1);
    let r = browser.post(
        &browser
            .edit_form("NOTED")
            .put("note", &format!("a\r\nb\u{200B}{MARKER}")),
    );
    assert!(
        r.contains(
            "The note contains a hidden character (U+200B, line 2). Type that line again and save."
        ),
        "{r}"
    );
    assert_eq!(r.matches(MARKER).count(), 1);
    assert_eq!(text(&note()).as_deref(), Some("changed"));

    // A form opened before another change is refused, and shows both notes.
    let old = browser.edit_form("NOTED");
    browser.save(&browser.edit_form("NOTED").put("note", "newest"));
    let r = browser.post(&old.put("note", "mine"));
    assert!(
        r.contains("The note of this variable was changed after you opened this form, and nothing was saved."),
        "{r}"
    );
    assert!(r.contains("The note you entered:") && r.contains("mine"));
    assert_eq!(text(&note()).as_deref(), Some("newest"));

    // The delete page names the revision of the note it was opened at.
    let page = browser.get("/variables/delete?scope=global&name=NOTED");
    assert!(page.contains("name=\"note_was\" value=\"3\""), "{page}");

    // Cleared by emptying the field.
    browser.save(&browser.edit_form("NOTED").put("note", "  \r\n"));
    assert_eq!(note().state, NoteState::None);
    assert_eq!(note().revision, 4);
    assert!(
        browser
            .get("/variables/view?scope=global&name=NOTED")
            .contains("No note")
    );

    // The history names each event, the audit page too, and the text is nowhere.
    let view = browser.get("/variables/view?scope=global&name=NOTED");
    for t in ["Note added", "Note changed", "Note removed"] {
        assert!(view.contains(t), "{t}");
    }
    assert!(!view.contains(MARKER));
    assert!(!browser.get("/audit").contains(MARKER));
    assert!(!browser.get("/variables?scope=global").contains(MARKER));
    for e in store.audit_events(1000).unwrap() {
        assert!(!e.detail.contains(MARKER), "{e:?}");
    }
    assert!(handle.stop(ui::STOP_WAIT));
}

/// The adapter reads a damaged note as a state, lets the note be replaced or removed, names the
/// revision in what it saw, refuses a stale one, and changes the note alone while the access
/// data fails its check.
#[test]
#[allow(clippy::too_many_lines)]
fn the_variable_adapter_reads_and_changes_a_note_even_when_it_is_damaged() {
    use seraf_core::{IdentityKind, IdentityName, Note, SecretValue, VariableName};
    use seraf_web::{
        LifecycleEdit, NoteEdit, NoteState, SaveWhen, SecuredChoice, TargetRef, UiActor, ValueEdit,
        VarStoreError, VariableStore,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let open = || {
        let store = Store::open(&path).unwrap();
        store.unseal(&Passphrase::from_bytes(PW).unwrap()).unwrap();
        ui::StoreVariables::new(Arc::new(store))
    };
    let sql = |q: &str| {
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(q, [])
            .unwrap();
    };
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
    }
    let who = UiActor::bare(Actor::User(Username::parse("alice").unwrap()));
    let key = VariableName::new("K").unwrap();
    let note = |t: &str| NoteEdit::Set(Note::new(t).unwrap().unwrap());
    let edit = |n: NoteEdit| LifecycleEdit {
        note: n,
        ..LifecycleEdit::default()
    };
    let vars = open();
    let value = SecretValue::new("the-value".to_owned()).unwrap();
    vars.set(
        &who,
        &TargetRef::Global,
        &key,
        ValueEdit::text(&value),
        SecuredChoice::Plain,
        &edit(note("first")),
    )
    .unwrap();
    let read = |v: &ui::StoreVariables| v.note(&TargetRef::Global, &key).unwrap().unwrap();
    assert_eq!(read(&vars).revision, 1);
    assert!(matches!(read(&vars).state, NoteState::Text(t) if t.as_str() == "first"));
    // What a form saw names the revision, and a note that moved on makes the save stale.
    let seen = vars.look(&TargetRef::Global, &key).unwrap().unwrap();
    assert_eq!(seen.note_revision, 1);
    vars.set_lifecycle(&who, &TargetRef::Global, &key, &edit(note("second")))
        .unwrap();
    let r = vars.set_lifecycle_seen(
        &who,
        &TargetRef::Global,
        &key,
        &edit(note("x")),
        Some(seen.clone()),
    );
    assert!(matches!(r, Err(VarStoreError::Changed)), "{r:?}");
    let r = vars.save(
        &who,
        &TargetRef::Global,
        &key,
        (ValueEdit::Keep, SecuredChoice::Plain),
        &edit(note("x")),
        SaveWhen::Same(seen),
    );
    assert!(matches!(r, Err(VarStoreError::Changed)), "{r:?}");
    assert!(matches!(read(&vars).state, NoteState::Text(t) if t.as_str() == "second"));
    // A note that does not authenticate is a state, not an error.
    drop(vars);
    sql("UPDATE variable_notes SET note_blob = zeroblob(120)");
    let vars = open();
    assert!(matches!(read(&vars).state, NoteState::Damaged));
    // A note-only save while the access data fails its check replaces it; a lifetime change
    // is still refused.
    drop(vars);
    sql("UPDATE identities SET kind = 3 - kind");
    let vars = open();
    assert!(!vars.access_verified());
    let seen = vars.look(&TargetRef::Global, &key).unwrap().unwrap();
    assert!(seen.lifetime.is_none());
    vars.set_lifecycle_seen(
        &who,
        &TargetRef::Global,
        &key,
        &edit(note("fresh")),
        Some(seen),
    )
    .unwrap();
    assert!(matches!(read(&vars).state, NoteState::Text(t) if t.as_str() == "fresh"));
    let off = LifecycleEdit {
        enabled: Some(false),
        ..LifecycleEdit::default()
    };
    let r = vars.set_lifecycle(&who, &TargetRef::Global, &key, &off);
    assert!(matches!(r, Err(VarStoreError::AccessCheck)), "{r:?}");
    // Removed, and a variable that is gone has no note.
    vars.set_lifecycle(&who, &TargetRef::Global, &key, &edit(NoteEdit::Clear))
        .unwrap();
    assert!(matches!(read(&vars).state, NoteState::None));
    let gone = VariableName::new("GONE").unwrap();
    assert!(vars.note(&TargetRef::Global, &gone).unwrap().is_none());
}
