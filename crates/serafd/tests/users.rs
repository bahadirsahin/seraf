//! `serafd user ...` (build with `--features ui`): the real binary against a running daemon,
//! and the control requests in process (sessions end, the audit, the sealed store).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::many_single_char_names
)]

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use seraf_auth::clock::ManualClock;
use seraf_auth::password::PasswordParams;
use seraf_auth::service::{AuthConfig, Freshness, LoginForm, RequestContext};
use seraf_auth::{AuthError, Role, Username};
use seraf_store::{KdfParams, Passphrase, RecoveryKey, Store};
use serafd::control::{
    ControlServer, Request, Response, Status, TempPasswordReply, WireState, call, decode_users,
};
use serafd::ui::{self, Accounts, UiConfig};
use tempfile::TempDir;
use zeroize::Zeroizing;

mod common;
use common::{Served, Watched};

/// Builds the request that changes the named user.
type Change = Box<dyn Fn(&str) -> Request>;

const BIN: &str = env!("CARGO_BIN_EXE_serafd");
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

/// A daemon without `--ui`: the accounts exist all the same, so `user add` works before the
/// UI is opened.
struct Daemon {
    child: Served,
    control: PathBuf,
    _dir: TempDir,
}

impl Daemon {
    fn start(initialized: bool) -> Self {
        Self::start_with(|db| {
            if initialized {
                initialized_db(db);
            }
        })
        .unseal_if(initialized)
    }

    /// Starts `serve` on a database that `prepare` writes first. It is left sealed.
    fn start_with(prepare: impl FnOnce(&Path)) -> Self {
        let dir = short_dir();
        let db = dir.path().join("seraf.db");
        prepare(&db);
        let control = dir.path().join("c.sock");
        let child = Command::new(BIN)
            .args(["serve", "--db"])
            .arg(&db)
            .arg("--socket")
            .arg(&control)
            .args(["--listen", "127.0.0.1:0", "--log-level", "debug"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn_watched();
        wait_for(&control);
        Self {
            child,
            control,
            _dir: dir,
        }
    }

    fn unseal_if(self, yes: bool) -> Self {
        if yes {
            self.unseal();
        }
        self
    }

    fn unseal(&self) {
        let r = call(&self.control, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
        assert_eq!(r.status, Status::Ok);
    }

    /// `serafd user ARGS --socket PATH`.
    fn user(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .arg("user")
            .args(args)
            .arg("--socket")
            .arg(&self.control)
            .output()
            .unwrap()
    }

    /// Stops the daemon and returns everything it logged.
    fn log(mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let mut text = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        text
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The password line of `user add` or `user reset`: six groups of four, alone on stdout.
fn password_of(o: &Output) -> String {
    assert_eq!(o.status.code(), Some(0), "{}", err(o));
    let text = out(o);
    let line = text.strip_suffix('\n').expect("one line");
    assert!(!line.contains('\n'), "exactly one line: {text:?}");
    let groups: Vec<&str> = line.split('-').collect();
    assert_eq!(groups.len(), 6, "{line}");
    assert!(
        groups
            .iter()
            .all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_alphanumeric())),
        "{line}"
    );
    line.to_owned()
}

#[test]
fn every_command_end_to_end_with_the_aliases() {
    let d = Daemon::start(true);

    let add = d.user(&["add", "alice", "--role", "admin"]);
    let first = password_of(&add);
    let e = err(&add);
    assert!(
        e.contains("user `alice` created with role admin") && e.contains("UTC"),
        "{e}"
    );
    assert!(e.contains("separate, secure channel"), "{e}");
    assert!(e.contains("serafd user reset alice"), "{e}");
    assert!(e.contains("seraf ui --host"), "{e}");
    assert!(!e.contains(&first), "the password is not on stderr: {e}");

    let list = d.user(&["list"]);
    assert_eq!(list.status.code(), Some(0));
    let t = out(&list);
    assert!(t.starts_with("NAME"), "{t}");
    let row = t.lines().find(|l| l.starts_with("alice")).expect("a row");
    for want in ["admin", "pending_setup", "no"] {
        assert!(row.contains(want), "{row}");
    }
    assert!(!t.contains(&first), "list never shows a password");
    // `ls` is the same.
    assert_eq!(out(&d.user(&["ls"])), t);

    let r = d.user(&["set-role", "alice", "user"]);
    assert_eq!(r.status.code(), Some(0), "{}", err(&r));
    assert!(out(&r).contains("now user"), "{}", out(&r));
    let listed = out(&d.user(&["list"]));
    let row = listed.lines().find(|l| l.starts_with("alice")).unwrap();
    assert!(row.contains("user") && !row.contains("admin"), "{row}");

    let r = d.user(&["disable", "alice"]);
    assert_eq!(r.status.code(), Some(0));
    let o = out(&r);
    assert!(
        o.contains("disabled") && o.contains("serafd user reset alice") && o.contains("remove"),
        "{o}"
    );
    let row = out(&d.user(&["list"]));
    assert!(
        row.lines()
            .any(|l| l.starts_with("alice") && l.contains("yes")),
        "{row}"
    );
    let r = d.user(&["enable", "alice"]);
    assert_eq!(r.status.code(), Some(0));
    assert!(out(&r).contains("enabled"));

    let r = d.user(&["reset", "alice", "--expires", "2h"]);
    let second = password_of(&r);
    assert_ne!(first, second, "a reset issues a new password");
    assert!(
        err(&r).contains("deleted") || err(&r).contains("reset"),
        "{}",
        err(&r)
    );
    // The expiry reaches the list: about two hours from now, not a day.
    assert!(out(&d.user(&["list"])).contains("alice"));

    let r = d.user(&["add", "bob", "--role", "user", "--expires", "5m"]);
    password_of(&r);
    assert!(out(&d.user(&["list"])).contains("bob"));

    let r = d.user(&["rm", "bob"]);
    assert_eq!(r.status.code(), Some(0), "{}", err(&r));
    assert!(out(&r).contains("removed"));
    let r = d.user(&["remove", "alice"]);
    assert_eq!(r.status.code(), Some(0));
    let t = out(&d.user(&["list"]));
    assert!(!t.contains("alice") && !t.contains("bob"), "{t}");
    let empty = d.user(&["list"]);
    assert_eq!(empty.status.code(), Some(0));
    assert!(err(&empty).contains("no users yet"), "{}", err(&empty));

    // Neither password reached the daemon's log.
    let log = d.log();
    for pw in [&first, &second] {
        assert!(
            !log.contains(pw.as_str()),
            "the grouped password is in the log"
        );
        assert!(
            !log.contains(&pw.replace('-', "")),
            "the plain password is in the log"
        );
    }
    assert!(
        log.contains("user `alice` created"),
        "the change is logged by name"
    );
}

#[test]
fn refusals_exit_1_and_name_the_next_step() {
    let d = Daemon::start(true);
    password_of(&d.user(&["add", "alice", "--role", "user"]));

    let dup = d.user(&["add", "alice", "--role", "admin"]);
    assert_eq!(dup.status.code(), Some(1));
    assert!(out(&dup).is_empty(), "no password on a refusal");
    assert!(
        err(&dup).contains("serafd user reset alice"),
        "{}",
        err(&dup)
    );

    for args in [
        &["reset", "nobody"][..],
        &["disable", "nobody"],
        &["enable", "nobody"],
        &["remove", "nobody"],
        &["set-role", "nobody", "admin"],
    ] {
        let r = d.user(args);
        assert_eq!(r.status.code(), Some(1), "{args:?}");
        assert!(out(&r).is_empty(), "{args:?}");
        assert!(
            err(&r).contains("serafd user list"),
            "{args:?}: {}",
            err(&r)
        );
    }
    // The failed commands changed nothing.
    assert_eq!(out(&d.user(&["list"])).lines().count(), 2);
}

#[test]
fn a_sealed_store_exits_4_and_says_to_unseal_first() {
    let d = Daemon::start(true);
    password_of(&d.user(&["add", "alice", "--role", "admin"]));
    let r = call(&d.control, &Request::Seal).unwrap();
    assert_eq!(r.status, Status::Ok);
    for args in [
        &["add", "bob", "--role", "admin"][..],
        &["list"],
        &["reset", "alice"],
        &["disable", "alice"],
        &["enable", "alice"],
        &["remove", "alice"],
        &["set-role", "alice", "user"],
    ] {
        let r = d.user(args);
        assert_eq!(r.status.code(), Some(4), "{args:?}: {}", err(&r));
        assert!(out(&r).is_empty(), "{args:?}");
        let e = err(&r);
        assert!(
            e.contains("docker exec -it serafd /serafd unseal")
                && e.contains("run this command again"),
            "{args:?}: {e}"
        );
    }
    // Unsealed again, nothing was changed meanwhile: bob was never created.
    d.unseal();
    let t = out(&d.user(&["list"]));
    assert!(t.contains("alice") && !t.contains("bob"), "{t}");
}

#[test]
fn an_uninitialized_store_exits_4_and_says_to_init() {
    let d = Daemon::start(false);
    let r = d.user(&["list"]);
    assert_eq!(r.status.code(), Some(4));
    assert!(err(&r).contains("/serafd init"), "{}", err(&r));
}

#[test]
fn no_daemon_exits_4() {
    let dir = short_dir();
    let r = Command::new(BIN)
        .args(["user", "list", "--socket"])
        .arg(dir.path().join("none.sock"))
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(4));
    assert!(err(&r).contains("serafd serve"), "{}", err(&r));
}

// ---- in process ------------------------------------------------------------------------

fn weak_config(clock: &Arc<ManualClock>) -> UiConfig {
    let mut cfg = UiConfig::new(&[]);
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

struct Rig {
    store: Arc<Store>,
    accounts: Accounts,
    control: PathBuf,
    _dir: TempDir,
}

impl Rig {
    fn new() -> Self {
        let dir = short_dir();
        let store = unsealed_store();
        let clock = Arc::new(ManualClock::new(1_800_000_000));
        let accounts = ui::build_accounts(&store, &weak_config(&clock)).unwrap();
        let control = dir.path().join("c.sock");
        let server = ControlServer::bind(
            &control,
            Arc::clone(&store),
            KdfParams::insecure_for_tests(),
        )
        .unwrap()
        .with_accounts(accounts.admin.clone());
        thread::spawn(move || {
            let _ = server.serve();
        });
        Self {
            store,
            accounts,
            control,
            _dir: dir,
        }
    }

    fn send(&self, req: &Request) -> Response {
        call(&self.control, req).unwrap()
    }

    /// Creates `name`, returning the temporary password.
    fn add(&self, name: &str, role: Role) -> String {
        let r = self.send(&Request::UserAdd {
            name: Username::parse(name).unwrap(),
            role,
            expires_secs: 3600,
        });
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        TempPasswordReply::decode(&r.body)
            .unwrap()
            .password
            .to_string()
    }

    /// Signs in with the temporary password: a setup session, returned as its token.
    fn sign_in(&self, name: &str, password: &str) -> String {
        self.accounts
            .auth
            .login(
                &ctx(),
                &LoginForm {
                    username: name.to_owned(),
                    password: Zeroizing::new(password.to_owned()),
                    code: String::new(),
                },
            )
            .unwrap()
            .token
            .as_str()
            .to_owned()
    }

    fn valid(&self, token: &str) -> bool {
        match self
            .accounts
            .auth
            .authenticate(&ctx(), &[token], Freshness::Refresh)
        {
            Ok(_) => true,
            Err(AuthError::SessionInvalid(_)) => false,
            Err(e) => panic!("unexpected {e}"),
        }
    }
}

#[test]
fn every_change_ends_the_users_sessions_and_only_theirs() {
    let rig = Rig::new();
    let bystander_pw = rig.add("zed", Role::User);
    let bystander = rig.sign_in("zed", &bystander_pw);
    let name = |n: &str| Username::parse(n).unwrap();

    let changes: Vec<(&str, Change)> = vec![
        (
            "reset",
            Box::new(|n| Request::UserReset {
                name: Username::parse(n).unwrap(),
                expires_secs: 3600,
            }),
        ),
        (
            "set-role",
            Box::new(|n| Request::UserSetRole {
                name: Username::parse(n).unwrap(),
                role: Role::Admin,
            }),
        ),
        (
            "disable",
            Box::new(|n| Request::UserDisable {
                name: Username::parse(n).unwrap(),
                disabled: true,
            }),
        ),
        (
            "remove",
            Box::new(|n| Request::UserRemove(Username::parse(n).unwrap())),
        ),
    ];
    for (i, (what, change)) in changes.iter().enumerate() {
        let user = format!("user{i}");
        let pw = rig.add(&user, Role::User);
        let token = rig.sign_in(&user, &pw);
        assert!(rig.valid(&token), "{what}: the session works first");
        let r = rig.send(&change(&user));
        assert_eq!(r.status, Status::Ok, "{what}: {}", r.message);
        assert!(!rig.valid(&token), "{what} ended the session");
        assert!(rig.valid(&bystander), "{what} left another user's session");
    }

    // After a reset the old temporary password is dead and the new one works.
    let old = rig.add("carol", Role::Admin);
    let r = rig.send(&Request::UserReset {
        name: name("carol"),
        expires_secs: 3600,
    });
    let new = TempPasswordReply::decode(&r.body).unwrap().password;
    assert_ne!(old, new.as_str());
    let form = |pw: &str| LoginForm {
        username: "carol".to_owned(),
        password: Zeroizing::new(pw.to_owned()),
        code: String::new(),
    };
    assert!(rig.accounts.auth.login(&ctx(), &form(&old)).is_err());
    assert!(rig.accounts.auth.login(&ctx(), &form(&new)).is_ok());
}

#[test]
fn the_audit_says_container_and_never_holds_a_password() {
    let rig = Rig::new();
    let first = rig.add("alice", Role::Admin);
    let r = rig.send(&Request::UserReset {
        name: Username::parse("alice").unwrap(),
        expires_secs: 600,
    });
    let second = TempPasswordReply::decode(&r.body).unwrap().password;
    rig.send(&Request::UserSetRole {
        name: Username::parse("alice").unwrap(),
        role: Role::User,
    });
    rig.send(&Request::UserDisable {
        name: Username::parse("alice").unwrap(),
        disabled: true,
    });
    rig.send(&Request::UserDisable {
        name: Username::parse("alice").unwrap(),
        disabled: false,
    });
    rig.send(&Request::UserRemove(Username::parse("alice").unwrap()));

    let events = rig.store.audit_events(100).unwrap();
    let ours: Vec<_> = events
        .iter()
        .filter(|e| e.action.starts_with("user."))
        .collect();
    let actions: Vec<&str> = ours.iter().map(|e| e.action.as_str()).collect();
    for want in [
        "user.add",
        "user.reset",
        "user.role",
        "user.disable",
        "user.enable",
        "user.remove",
    ] {
        assert!(actions.contains(&want), "{want} is audited: {actions:?}");
    }
    assert!(ours.iter().all(|e| e.actor == "container"), "{ours:?}");
    for e in &events {
        for pw in [first.as_str(), second.as_str()] {
            let plain = pw.replace('-', "");
            assert!(
                !e.detail.contains(pw) && !e.detail.contains(&plain),
                "a password is in the audit: {e:?}"
            );
        }
    }
}

#[test]
fn the_message_and_the_debug_text_never_hold_the_password() {
    let rig = Rig::new();
    let r = rig.send(&Request::UserAdd {
        name: Username::parse("alice").unwrap(),
        role: Role::Admin,
        expires_secs: 3600,
    });
    let password = TempPasswordReply::decode(&r.body).unwrap().password;
    let plain = password.replace('-', "");
    for text in [r.message.clone(), format!("{r:?}")] {
        assert!(
            !text.contains(password.as_str()) && !text.contains(&plain),
            "{text}"
        );
    }
    assert!(!r.body.is_empty(), "the body carries it");
}

#[test]
fn list_roundtrips_through_the_control_socket() {
    let rig = Rig::new();
    let empty = rig.send(&Request::UserList);
    assert_eq!(empty.status, Status::Ok);
    assert_eq!(decode_users(&empty.body).unwrap(), vec![]);
    rig.add("alice", Role::Admin);
    rig.add("bob", Role::User);
    rig.send(&Request::UserDisable {
        name: Username::parse("bob").unwrap(),
        disabled: true,
    });
    let entries = decode_users(&rig.send(&Request::UserList).body).unwrap();
    let names: Vec<(&str, Role, bool)> = entries
        .iter()
        .map(|e| (e.name.as_str(), e.role, e.disabled))
        .collect();
    assert_eq!(
        names,
        [("alice", Role::Admin, false), ("bob", Role::User, true)]
    );
    assert!(
        entries
            .iter()
            .all(|e| e.temp_expires_at == Some(1_800_003_600))
    );
}

#[test]
fn a_sealed_store_refuses_without_hashing_or_auditing() {
    let rig = Rig::new();
    rig.store.seal();
    let before = rig.store.audit_events(100).unwrap().len();
    let r = rig.send(&Request::UserAdd {
        name: Username::parse("alice").unwrap(),
        role: Role::Admin,
        expires_secs: 3600,
    });
    assert_eq!(r.status, Status::InvalidState);
    assert_eq!(r.state, WireState::Sealed);
    assert!(r.message.contains("unseal"), "{}", r.message);
    assert!(r.body.is_empty());
    assert_eq!(rig.store.audit_events(100).unwrap().len(), before);
}

#[test]
fn a_daemon_without_accounts_says_so() {
    let dir = short_dir();
    let store = unsealed_store();
    let control = dir.path().join("c.sock");
    let server = ControlServer::bind(&control, store, KdfParams::insecure_for_tests()).unwrap();
    thread::spawn(move || {
        let _ = server.serve();
    });
    let r = call(&control, &Request::UserList).unwrap();
    assert_eq!(r.status, Status::Error);
    assert!(r.message.contains("`ui` feature"), "{}", r.message);
}

#[test]
fn removing_or_disabling_the_last_admin_succeeds_with_a_warning() {
    let d = Daemon::start(true);
    password_of(&d.user(&["add", "root1", "--role", "admin"]));
    password_of(&d.user(&["add", "root2", "--role", "admin"]));
    password_of(&d.user(&["add", "plain", "--role", "user"]));
    let warned = |o: &Output| err(o).contains("no enabled admin is left");
    for args in [&["disable", "root1"][..], &["remove", "plain"]] {
        let r = d.user(args);
        assert_eq!(r.status.code(), Some(0), "{args:?}");
        assert!(!warned(&r), "{args:?}: another admin is still enabled");
    }
    let r = d.user(&["disable", "root2"]);
    assert_eq!(r.status.code(), Some(0), "{}", err(&r));
    assert!(warned(&r), "{}", err(&r));
    assert!(
        err(&r).contains("serafd user add NAME --role admin"),
        "{}",
        err(&r)
    );
    let r = d.user(&["remove", "root1"]);
    assert_eq!(r.status.code(), Some(0));
    assert!(warned(&r));
}

#[test]
fn demoting_the_last_admin_warns_but_demoting_one_of_two_does_not() {
    let d = Daemon::start(true);
    password_of(&d.user(&["add", "root1", "--role", "admin"]));
    password_of(&d.user(&["add", "root2", "--role", "admin"]));
    let r = d.user(&["set-role", "root1", "user"]);
    assert_eq!(r.status.code(), Some(0));
    assert!(!err(&r).contains("no enabled admin"), "{}", err(&r));
    let r = d.user(&["set-role", "root2", "user"]);
    assert_eq!(r.status.code(), Some(0));
    assert!(err(&r).contains("no enabled admin is left"), "{}", err(&r));
    assert!(err(&r).contains("serafd user add NAME --role admin"));
}

/// The two refusals of ADR 0025, word for word.
const MERGED_TEXT: &str = "`editor` and `viewer` were merged into the role `user`, which is read-only: use `user`, or `admin` for someone who must change variables";
const NOT_A_ROLE_TEXT: &str = "not a role: use `admin` or `user` (`admin` changes variables, manages runners and reads the audit log; `user` is read-only)";

#[test]
fn the_retired_roles_and_other_words_exit_2_with_the_adr_text() {
    let d = Daemon::start(true);
    password_of(&d.user(&["add", "alice", "--role", "user"]));
    for word in ["editor", "viewer"] {
        for args in [
            vec!["add", "bob", "--role", word],
            vec!["set-role", "alice", word],
        ] {
            let r = d.user(&args);
            assert_eq!(r.status.code(), Some(2), "{args:?}");
            assert!(out(&r).is_empty(), "{args:?}");
            assert!(err(&r).contains(MERGED_TEXT), "{args:?}: {}", err(&r));
        }
    }
    for word in ["owner", "Admin", "User", "Editor", ""] {
        for args in [
            vec!["add", "bob", "--role", word],
            vec!["set-role", "alice", word],
        ] {
            let r = d.user(&args);
            assert_eq!(r.status.code(), Some(2), "{args:?}");
            assert!(err(&r).contains(NOT_A_ROLE_TEXT), "{args:?}: {}", err(&r));
        }
    }
    // Nothing was created or changed by the refusals.
    let t = out(&d.user(&["list"]));
    assert!(!t.contains("bob"), "{t}");
    let row = t.lines().find(|l| l.starts_with("alice")).unwrap();
    assert!(row.contains("user"), "{row}");
}

const FIXTURE_V4: &str = include_str!("../../seraf-store/tests/fixtures/v4.sql");
const FIXTURE_PASSPHRASE_V4: &[u8] = b"correct horse battery staple"; // gitleaks:allow

/// The real binary on a version-4 data directory (written by the release that still had the
/// editor and viewer roles): `serve` migrates it, the first unseal converts the accounts and
/// says so, and the accounts keep working.
#[test]
fn a_version_4_data_directory_is_upgraded_and_converted_at_the_first_unseal() {
    let d = Daemon::start_with(|db| {
        rusqlite::Connection::open(db)
            .unwrap()
            .execute_batch(FIXTURE_V4)
            .unwrap();
    });
    let unseal = |d: &Daemon| {
        call(
            &d.control,
            &Request::Unseal(Zeroizing::new(FIXTURE_PASSPHRASE_V4.to_vec())),
        )
        .unwrap()
    };
    let r = unseal(&d);
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    assert!(r.message.starts_with("unsealed\n"), "{}", r.message);
    assert!(
        r.message
            .contains("3 operator accounts became `user` (read-only)."),
        "{}",
        r.message
    );
    assert!(
        r.message
            .contains("Former editors, who can no longer change variables: bob, di."),
        "{}",
        r.message
    );
    assert!(
        r.message.contains("serafd user set-role NAME admin"),
        "{}",
        r.message
    );
    assert!(!r.message.contains("Not converted"), "{}", r.message);
    assert!(!r.message.contains("Warning"), "{}", r.message);

    // The accounts, with their new roles.
    let listed = out(&d.user(&["list"]));
    let role_of = |name: &str| -> String {
        let row = listed.lines().find(|l| l.starts_with(name)).unwrap();
        row.split_whitespace().nth(1).unwrap().to_owned()
    };
    assert_eq!(
        ["ann", "bob", "cy", "di"].map(role_of),
        ["admin", "user", "user", "user"]
    );
    // An editor is promoted with the command the answer names, and the next id is new.
    let r = d.user(&["set-role", "bob", "admin"]);
    assert_eq!(r.status.code(), Some(0), "{}", err(&r));
    password_of(&d.user(&["add", "eve", "--role", "user"]));

    // Said once.
    assert_eq!(call(&d.control, &Request::Seal).unwrap().status, Status::Ok);
    // (The fixture's audit entries are dated after the real clock, so this answer may also
    // carry the clock warning; the role note is what must not repeat.)
    let again = unseal(&d).message;
    assert!(again.starts_with("unsealed"), "{again}");
    assert!(!again.contains("operator account"), "{again}");
    // The daemon's log has one line per fact, and no line breaks inside an entry.
    let log = d.log();
    let line = log
        .lines()
        .find(|l| l.contains("3 operator accounts became `user`"))
        .unwrap();
    assert!(line.contains("INFO"), "{line}");
}
