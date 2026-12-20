//! The saved refusal of the access data (ADR 0029) with the real binary: the daemon is
//! stopped and started again, and every start must still refuse the older copy that its
//! predecessor noticed, until an operator accepts the data.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use seraf_core::{IdentityKind, IdentityName};
use seraf_store::{
    AccessStatus, CaKey, CaRecord, CaState, KdfParams, NewCertificate, Passphrase, RecoveryKey,
    Store,
};
use serafd::control::{Request, Response, Status, call};
use zeroize::Zeroizing;

mod common;
use common::{Served, Watched};

const BIN: &str = env!("CARGO_BIN_EXE_serafd");
const LISTEN: &str = "127.0.0.1:0";
const PW: &[u8] = b"a long enough test passphrase";
const T0: i64 = 1_800_000_000;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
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

fn iname(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

fn pass() -> Passphrase {
    Passphrase::from_bytes(PW).unwrap()
}

fn refusal_file(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push("-access-refused");
    PathBuf::from(name)
}

/// The tables of the access data, in the order they can be replaced.
const TABLES: [&str; 8] = [
    "enrollment_tokens",
    "certificates",
    "access_rules",
    "protected_environments",
    "identities",
    "variable_lifecycle",
    "certificate_authorities",
    "access_integrity",
];

/// A database whose running store noticed an older copy: it was initialized with a CA and a
/// runner, copied, the runner was revoked, and then the older copy of the access data was
/// put back behind the store's back. Returns the generation verified last and the older one.
fn database_with_a_saved_refusal(db: &Path) -> (u64, u64) {
    let store = Store::open(db).unwrap();
    store
        .initialize(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    store
        .put_ca(
            &CaRecord {
                ca_id: 1,
                state: CaState::Active,
                cert_der: vec![0x30, 0x03, 1],
                created_at: T0,
            },
            &CaKey::new(vec![0xa1; 64]),
        )
        .unwrap();
    store
        .create_identity(&iname("r1"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &iname("r1"),
            [1; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store
        .complete_enrollment(
            [1; 10],
            &NewCertificate {
                serial: [1; 16],
                ca_id: 1,
                issued_at: T0,
                not_after: T0 + 86_400,
            },
            T0,
            "127.0.0.1:4000".parse().unwrap(),
        )
        .unwrap();
    let AccessStatus::Verified { generation: old } = store.access_status() else {
        panic!("not verified");
    };
    drop(store);
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    drop(conn);
    let older = db.with_file_name("older.db");
    fs::copy(db, &older).unwrap();

    let store = Store::open(db).unwrap();
    store.unseal(&pass()).unwrap();
    store.revoke_identity(&iname("r1")).unwrap();
    let AccessStatus::Verified {
        generation: verified,
    } = store.access_status()
    else {
        panic!("not verified");
    };
    let mut sql = format!(
        "PRAGMA foreign_keys = OFF; ATTACH '{}' AS older; ",
        older.display()
    );
    for table in TABLES {
        let _ = write!(
            sql,
            "DELETE FROM main.{table}; INSERT INTO main.{table} SELECT * FROM older.{table}; "
        );
    }
    sql.push_str("PRAGMA foreign_keys = ON; DETACH older;");
    store.execute_batch_for_tests(&sql).unwrap();
    // The running store notices, and saves what it found.
    assert!(!store.verify_access().unwrap().is_ok());
    drop(store);
    fs::remove_file(&older).unwrap();
    assert!(refusal_file(db).exists());
    (verified, old)
}

struct Daemon {
    child: Served,
    socket: PathBuf,
}

impl Daemon {
    fn start(db: &Path, socket: &Path) -> Self {
        let child = Command::new(BIN)
            .args([
                "serve",
                "--db",
                db.to_str().unwrap(),
                "--socket",
                socket.to_str().unwrap(),
                "--listen",
                LISTEN,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn_watched();
        wait_for(socket);
        Self {
            child,
            socket: socket.to_path_buf(),
        }
    }

    fn unseal(&self) -> Response {
        call(&self.socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap()
    }

    fn cmd(&self, args: &[&str]) -> Output {
        let mut full = args.to_vec();
        full.extend(["--socket", self.socket.to_str().unwrap()]);
        Command::new(BIN).args(&full).output().unwrap()
    }

    /// Stops it with SIGTERM, which seals, and returns what it logged.
    fn stop(mut self) -> String {
        kill(
            Pid::from_raw(i32::try_from(self.child.id()).unwrap()),
            Signal::SIGTERM,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "serafd did not exit");
            sleep(Duration::from_millis(20));
        }
        let mut log = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut log)
            .unwrap();
        log
    }
}

const WARNING: &str = "warning: the runner API stays closed: this server noticed earlier that its access data was not the data it verified last. Run `serafd access verify` and do what it says.";

#[test]
#[allow(clippy::too_many_lines)] // one scenario over three starts of the daemon
fn a_restart_keeps_the_refusal_until_an_operator_accepts_the_data() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("seraf.db");
    let socket = dir.path().join("c.sock");
    let (verified, old) = database_with_a_saved_refusal(&db);
    assert!(verified > old);

    // Start, unseal: the answer is a success with the warning on its second line.
    let daemon = Daemon::start(&db, &socket);
    let answer = daemon.unseal();
    assert_eq!(answer.status, Status::Ok, "{}", answer.message);
    let lines: Vec<&str> = answer.message.lines().collect();
    assert_eq!(lines, ["unsealed", WARNING]);
    // Status and verify exit 1, as for any refused access data.
    let status = daemon.cmd(&["status"]);
    assert_eq!(status.status.code(), Some(1), "{}", text(&status.stderr));
    let verify = daemon.cmd(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(1));
    let shown = text(&verify.stdout);
    assert!(
        shown.contains(&format!("generation in the database: {old}")),
        "{shown}"
    );
    let saved_line = shown
        .lines()
        .find(|l| l.starts_with("saved finding: noticed on "))
        .unwrap_or_else(|| panic!("no saved finding line:\n{shown}"));
    assert!(
        saved_line.ends_with(&format!(" UTC; generation {verified} was verified last")),
        "{saved_line}"
    );
    assert!(
        shown.contains(&format!(
            "next step: this is not the data this server verified last (generation {verified}), so it may be an older copy that someone put back. The list of differences was lost at the last seal or restart"
        )),
        "{shown}"
    );
    let log = daemon.stop();
    assert!(
        log.contains(&format!(
            "this server noticed that it was not the data it verified last (generation {verified}): the runner API refuses every call; run serafd access verify"
        )),
        "{log}"
    );
    assert!(!log.contains("access data verified"), "{log}");
    // The file survived the stop (a seal), and holds no secret.
    let file = fs::read_to_string(refusal_file(&db)).unwrap();
    assert!(file.starts_with("seraf-access-refused 1\n"));
    assert!(!file.contains("r1"));

    // A second start refuses the same data.
    let daemon = Daemon::start(&db, &socket);
    let answer = daemon.unseal();
    assert_eq!(answer.status, Status::Ok);
    assert_eq!(answer.message.lines().nth(1), Some(WARNING));
    let verify = daemon.cmd(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(1));
    let shown = text(&verify.stdout);
    let fingerprint = shown
        .lines()
        .find_map(|l| l.strip_prefix("fingerprint: "))
        .unwrap()
        .to_owned();

    // The operator accepts what the data is: one command ends it, and the file goes.
    let accept = daemon.cmd(&[
        "access",
        "accept",
        "--generation",
        &old.to_string(),
        "--fingerprint",
        &fingerprint,
    ]);
    assert_eq!(accept.status.code(), Some(0), "{}", text(&accept.stderr));
    assert!(!refusal_file(&db).exists());
    assert_eq!(daemon.cmd(&["status"]).status.code(), Some(0));
    assert_eq!(daemon.cmd(&["access", "verify"]).status.code(), Some(0));
    daemon.stop();

    // And a third start is clean.
    let daemon = Daemon::start(&db, &socket);
    let answer = daemon.unseal();
    assert_eq!(answer.status, Status::Ok);
    assert_eq!(answer.message.lines().collect::<Vec<_>>(), ["unsealed"]);
    assert_eq!(daemon.cmd(&["status"]).status.code(), Some(0));
    daemon.stop();
}

#[test]
fn a_file_that_cannot_be_used_is_told_with_its_reason_and_reset_deletes_it() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("seraf.db");
    let socket = dir.path().join("c.sock");
    let _ = database_with_a_saved_refusal(&db);
    // A cut-off file, as a full disk leaves it.
    fs::write(refusal_file(&db), b"").unwrap();

    let daemon = Daemon::start(&db, &socket);
    let answer = daemon.unseal();
    assert_eq!(answer.status, Status::Ok);
    assert_eq!(answer.message.lines().nth(1), Some(WARNING));
    let verify = daemon.cmd(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(1));
    let shown = text(&verify.stdout);
    // The file is named by the path the operator gave, which is where a restart looks.
    let file = refusal_file(&db);
    assert!(
        shown.contains(&format!(
            "saved finding: {} exists but cannot be used (it is damaged or was cut off)",
            file.display()
        )),
        "{shown}"
    );
    assert!(
        shown.contains("there is nothing to compare the data with"),
        "{shown}"
    );
    let reset = daemon.cmd(&["access", "reset", "--yes"]);
    assert_eq!(reset.status.code(), Some(0), "{}", text(&reset.stderr));
    let message = text(&reset.stdout);
    assert!(
        message.contains("failed their integrity check, or may be older copies, and were deleted"),
        "{message}"
    );
    assert!(!file.exists());
    daemon.stop();
}
