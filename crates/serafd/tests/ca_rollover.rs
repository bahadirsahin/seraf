//! `serafd ca rotate` and `ca activate` against a running control server and against the
//! real binary (ADR 0023, section 1): the plan, the confirmation, the request and every
//! refusal. The confirmation is given by the test, as a terminal would give it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use seraf_core::{IdentityKind, IdentityName};
use seraf_store::{CaState, KdfParams, NewCertificate, Passphrase, RecoveryKey, Store};
use serafd::ca;
use serafd::commands::{EXIT_ERROR, EXIT_OK, ca_activate_with, ca_rotate_with};
use serafd::control::cas::CaPlanRecord;
use serafd::control::protocol::CaAction;
use serafd::control::{ControlServer, Request, Response, Status, call};
use tempfile::TempDir;
use zeroize::Zeroizing;

mod common;
use common::Watched;

const PW: &[u8] = b"a long enough test passphrase";
const BIN: &str = env!("CARGO_BIN_EXE_serafd");

struct Rig {
    store: Arc<Store>,
    socket: PathBuf,
    _dir: TempDir,
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("s")
            .tempdir_in("/tmp")
            .unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = Arc::new(Store::open(&dir.path().join("seraf.db")).unwrap());
        let socket = dir.path().join("c.sock");
        let server =
            ControlServer::bind(&socket, Arc::clone(&store), KdfParams::insecure_for_tests())
                .unwrap();
        thread::spawn(move || {
            let _ = server.serve();
        });
        Self {
            store,
            socket,
            _dir: dir,
        }
    }

    fn send(&self, req: &Request) -> Response {
        call(&self.socket, req).unwrap()
    }

    fn init(&self) {
        let key = RecoveryKey::generate().unwrap();
        let r = self.send(&Request::Init {
            passphrase: Zeroizing::new(PW.to_vec()),
            recovery_key: Zeroizing::new(key.to_text().expose_secret().as_bytes().to_vec()),
        });
        assert_eq!(r.status, Status::Ok, "{}", r.message);
    }

    fn states(&self) -> Vec<(u32, CaState)> {
        self.store
            .ca_records()
            .unwrap()
            .iter()
            .map(|c| (c.ca_id, c.state))
            .collect()
    }

    fn pin_of(&self, id: u32) -> String {
        let record = self
            .store
            .ca_records()
            .unwrap()
            .into_iter()
            .find(|c| c.ca_id == id)
            .unwrap();
        ca::certificate_pin(&record.cert_der).unwrap().0.to_string()
    }

    /// A runner with a certificate issued by CA 1 now: it blocks an activation.
    fn runner(&self, who: &str) {
        let name = IdentityName::new(who).unwrap();
        self.store
            .create_identity(&name, IdentityKind::Runner)
            .unwrap();
        let now = ca::now_secs();
        self.store
            .put_enrollment_token(
                &name,
                [7; 10],
                &[9; 32],
                IdentityKind::Runner,
                now,
                now + 900,
            )
            .unwrap();
        self.store
            .complete_enrollment(
                [7; 10],
                &NewCertificate {
                    serial: [7; 16],
                    ca_id: 1,
                    issued_at: now,
                    not_after: now + 30 * 86_400,
                },
                now,
                "127.0.0.1:4000".parse().unwrap(),
            )
            .unwrap();
    }
}

#[test]
fn a_confirmed_rotate_and_a_confirmed_activation_change_the_cas_and_the_pin() {
    let rig = Rig::new();
    rig.init();
    let pin_a = rig.pin_of(1);

    let asked = AtomicBool::new(false);
    let code = ca_rotate_with(&rig.socket, || {
        asked.store(true, Ordering::SeqCst);
        Ok(())
    });
    assert_eq!(code, EXIT_OK);
    assert!(asked.load(Ordering::SeqCst), "the plan was not confirmed");
    assert_eq!(rig.states(), [(1, CaState::Active), (2, CaState::Next)]);
    // `ca show` lists both pins in phase 1.
    let shown = rig.send(&Request::CaShow);
    assert!(shown.message.contains(&pin_a) && shown.message.contains(&rig.pin_of(2)));

    // The activation is ready at once (no runner), and `--yes` is a confirmation that is
    // always given.
    let code = ca_activate_with(&rig.socket, || Ok(()));
    assert_eq!(code, EXIT_OK);
    assert_eq!(rig.states(), [(1, CaState::Retired), (2, CaState::Active)]);
    let shown = rig.send(&Request::CaShow);
    assert!(
        shown
            .message
            .starts_with(&format!("pin: {}", rig.pin_of(2)))
    );
}

#[test]
fn declining_or_having_no_terminal_changes_nothing() {
    let rig = Rig::new();
    rig.init();
    let code = ca_rotate_with(&rig.socket, || Err(EXIT_ERROR));
    assert_eq!(code, EXIT_ERROR);
    assert_eq!(rig.states(), [(1, CaState::Active)]);
    let code = ca_rotate_with(&rig.socket, || Ok(()));
    assert_eq!(code, EXIT_OK);
    let code = ca_activate_with(&rig.socket, || Err(EXIT_ERROR));
    assert_eq!(code, EXIT_ERROR);
    assert_eq!(rig.states(), [(1, CaState::Active), (2, CaState::Next)]);
}

#[test]
fn an_activation_that_is_not_ready_is_refused_before_anything_is_asked() {
    let rig = Rig::new();
    rig.init();
    rig.runner("ci-1");
    assert_eq!(ca_rotate_with(&rig.socket, || Ok(())), EXIT_OK);
    let plan = rig.send(&Request::CaPlan(CaAction::Activate));
    let plan = CaPlanRecord::decode(&plan.body).unwrap();
    assert!(!plan.ready);
    assert_eq!(plan.blocking[0].identity, "ci-1");
    // Not asked, not sent: the plan lists the identity, the refusal names the next step.
    let code = ca_activate_with(&rig.socket, || panic!("asked to confirm while not ready"));
    assert_eq!(code, EXIT_ERROR);
    assert_eq!(rig.states(), [(1, CaState::Active), (2, CaState::Next)]);
    // The daemon refuses it too, if a client skips the plan.
    let r = rig.send(&Request::CaActivate {
        planned_ids: vec![1, 2],
    });
    assert_eq!(r.status, Status::Conflict);
    assert!(
        r.message.contains("`serafd identity revoke NAME`"),
        "{}",
        r.message
    );
    // Once the identity is revoked the activation goes ahead.
    rig.store
        .revoke_identity(&IdentityName::new("ci-1").unwrap())
        .unwrap();
    assert_eq!(ca_activate_with(&rig.socket, || Ok(())), EXIT_OK);
    assert_eq!(rig.states(), [(1, CaState::Retired), (2, CaState::Active)]);
}

#[test]
fn refusals_come_before_any_question() {
    let rig = Rig::new();
    rig.init();
    // No next CA: nothing to activate.
    assert_eq!(
        ca_activate_with(&rig.socket, || panic!("asked to confirm")),
        EXIT_ERROR
    );
    assert_eq!(ca_rotate_with(&rig.socket, || Ok(())), EXIT_OK);
    // A rollover is in progress: nothing to rotate.
    assert_eq!(
        ca_rotate_with(&rig.socket, || panic!("asked to confirm")),
        EXIT_ERROR
    );
    // Sealed, and uninitialized.
    assert_eq!(rig.send(&Request::Seal).status, Status::Ok);
    for code in [
        ca_rotate_with(&rig.socket, || panic!("asked to confirm while sealed")),
        ca_activate_with(&rig.socket, || panic!("asked to confirm while sealed")),
    ] {
        assert_eq!(code, EXIT_ERROR);
    }
    let fresh = Rig::new();
    assert_eq!(
        ca_rotate_with(&fresh.socket, || panic!("asked to confirm")),
        EXIT_ERROR
    );
}

#[test]
fn a_plan_that_changed_is_refused_with_the_next_step() {
    let rig = Rig::new();
    rig.init();
    // Another operator rotated between the plan and the confirmation.
    let code = ca_rotate_with(&rig.socket, || {
        let r = rig.send(&Request::CaRotate {
            planned_ids: vec![1],
        });
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        Ok(())
    });
    assert_eq!(code, EXIT_ERROR);
    assert_eq!(rig.states(), [(1, CaState::Active), (2, CaState::Next)]);
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(path).is_err() {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_real_binary_rotates_shows_and_activates() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("seraf.db");
    let socket = dir.path().join("c.sock");
    let (db_s, socket_s) = (db.to_str().unwrap(), socket.to_str().unwrap());
    {
        let store = Store::open(&db).unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(PW).unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
    }
    let mut daemon = Command::new(BIN)
        .args([
            "serve",
            "--db",
            db_s,
            "--socket",
            socket_s,
            "--listen",
            "127.0.0.1:0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn_watched();
    wait_for(&socket);
    let cmd = |args: &[&str]| -> (Option<i32>, String, String) {
        let mut full = args.to_vec();
        full.extend(["--socket", socket_s]);
        // No terminal input: a command that asked on /dev/tty would fail or hang, so every
        // call here either needs no question or carries `--yes`.
        let out = Command::new(BIN)
            .args(&full)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).trim().to_owned(),
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        )
    };

    // Sealed: refused before any question, with the next step.
    let (code, stdout, stderr) = cmd(&["ca", "rotate", "--yes"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("`serafd unseal`"), "{stderr}");
    assert!(stderr.contains("`serafd ca rotate` again"), "{stderr}");

    let unseal = call(&socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(unseal.status, Status::Ok);
    let (code, _, stderr) = cmd(&["ca", "init"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (_, shown, _) = cmd(&["ca", "show"]);
    let pin_a = shown
        .lines()
        .find_map(|l| l.strip_prefix("pin: "))
        .unwrap()
        .to_owned();

    // Activate with no next CA.
    let (code, _, stderr) = cmd(&["ca", "activate", "--yes"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("`serafd ca rotate`"), "{stderr}");

    // Rotate: the plan, the outcome with the next pin, and no key.
    let (code, stdout, stderr) = cmd(&["ca", "rotate", "--yes"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("CA rotate plan"), "{stdout}");
    assert!(
        stdout.contains("CA rotated: ca 2 is the next CA"),
        "{stdout}"
    );
    assert!(stdout.contains("runners pick up the next CA at their next renewal"));
    assert!(!stdout.contains("PRIVATE KEY") && !stdout.contains("BEGIN"));
    let pin_b = stdout
        .lines()
        .find_map(|l| l.strip_prefix("next CA pin: "))
        .unwrap()
        .to_owned();
    assert_ne!(pin_a, pin_b);

    // `ca show` lists both pins in phase 1, and `status` has one line for each CA.
    let (code, shown, _) = cmd(&["ca", "show"]);
    assert_eq!(code, Some(0));
    assert!(shown.contains(&pin_a) && shown.contains(&pin_b), "{shown}");
    let (_, status, _) = cmd(&["status"]);
    assert_eq!(
        status.lines().filter(|l| l.starts_with("ca: ")).count(),
        2,
        "{status}"
    );
    assert!(status.contains("ca: active   ca 1"), "{status}");
    assert!(status.contains("ca: next     ca 2"), "{status}");
    assert!(status.contains("ready to activate"), "{status}");

    // A second rotate is refused.
    let (code, _, stderr) = cmd(&["ca", "rotate", "--yes"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("`serafd ca activate`"), "{stderr}");

    // Activate: the new enrollment pin is printed.
    let (code, stdout, stderr) = cmd(&["ca", "activate", "--yes"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains(&format!("the new enrollment pin is {pin_b}")),
        "{stdout}"
    );
    let (_, shown, _) = cmd(&["ca", "show"]);
    assert!(shown.starts_with(&format!("pin: {pin_b}")), "{shown}");
    // The runner API closes and opens again with the new CA, shortly after the answer.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (_, status, _) = cmd(&["status"]);
        assert!(status.contains("ca: active   ca 2"), "{status}");
        assert!(status.contains("ca: retired  ca 1"), "{status}");
        if status.contains("runner API: listening") {
            break;
        }
        assert!(Instant::now() < deadline, "never listened again: {status}");
        sleep(Duration::from_millis(50));
    }

    kill(
        Pid::from_raw(i32::try_from(daemon.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = daemon.try_wait().unwrap() {
            assert_eq!(status.code(), Some(0));
            break;
        }
        assert!(Instant::now() < deadline, "serafd did not exit");
        sleep(Duration::from_millis(20));
    }
}
