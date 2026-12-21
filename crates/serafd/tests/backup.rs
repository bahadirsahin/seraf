//! `serafd backup` and `serafd restore` with the real binary: a daemon with values is backed up
//! through the real client, stopped, restored into a new directory, started again, unsealed, its
//! access data reviewed and accepted, and its values read.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::assert_is_empty,
    clippy::case_sensitive_file_extension_comparisons
)]

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use seraf_core::VariableName;
use seraf_store::{KdfParams, Passphrase, RecoveryKey, Store, Target};
use serafd::control::{Request, Status, call};
use tempfile::TempDir;
use zeroize::Zeroizing;

mod common;
use common::{Served, Watched};

const BIN: &str = env!("CARGO_BIN_EXE_serafd");
const LISTEN: &str = "127.0.0.1:0";
const PW: &[u8] = b"a long enough test passphrase";
/// A value that must never appear in a backup file or in any output.
const MARKER: &str = "zq-backup-marker-5d1e8a07-must-never-appear";

/// A private directory with a short real path (socket paths are short, and a backup directory
/// must have no symlink in its path, which `/tmp` is on macOS).
fn short_dir() -> TempDir {
    let base = fs::canonicalize("/tmp").unwrap();
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in(base)
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// Waits until a connection to the socket succeeds. The file appears at `bind`, before the
/// daemon listens, so its existence alone is not enough.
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

/// A database holding a keystore, sealed (weak KDF parameters).
fn initialized_db(path: &Path) -> RecoveryKey {
    let store = Store::open(path).unwrap();
    let key = RecoveryKey::generate().unwrap();
    store
        .initialize(
            &Passphrase::from_bytes(PW).unwrap(),
            &key,
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    key
}

struct Daemon {
    child: Served,
    socket: PathBuf,
}

impl Daemon {
    fn start(dir: &Path) -> Self {
        let socket = dir.join("c.sock");
        let child = Command::new(BIN)
            .args([
                "serve",
                "--db",
                dir.join("seraf.db").to_str().unwrap(),
                "--socket",
                socket.to_str().unwrap(),
                "--listen",
                LISTEN,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn_watched();
        wait_for(&socket);
        Self { child, socket }
    }

    fn socket(&self) -> &str {
        self.socket.to_str().unwrap()
    }

    fn unseal(&self) {
        let r = call(&self.socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
        assert_eq!(r.status, Status::Ok);
    }

    fn seal(&self) {
        assert_eq!(
            call(&self.socket, &Request::Seal).unwrap().status,
            Status::Ok
        );
    }

    /// Runs a client command against this daemon.
    fn run(&self, args: &[&str]) -> Output {
        let mut full = args.to_vec();
        full.extend(["--socket", self.socket()]);
        Command::new(BIN).args(full).output().unwrap()
    }

    fn set_global(&self, name: &str, value: &str) {
        let mut child = Command::new(BIN)
            .args(["var", "set", "--global", "--stdin", name])
            .args(["--socket", self.socket()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(value.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", text(&out.stderr));
    }

    fn stop(mut self) {
        kill(
            Pid::from_raw(i32::try_from(self.child.id()).unwrap()),
            Signal::SIGTERM,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert_eq!(status.code(), Some(0));
                return;
            }
            assert!(Instant::now() < deadline, "serafd did not exit");
            sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `serafd backup > file` through the real binary.
fn backup_to_file(daemon: &Daemon, file: &Path) -> Output {
    let out = File::create(file).unwrap();
    Command::new(BIN)
        .args(["backup", "--socket", daemon.socket()])
        .stdout(out)
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

/// `serafd restore --db DB < file` through the real binary.
fn restore_from(file: &Path, db: &Path) -> Output {
    Command::new(BIN)
        .args(["restore", "--db", db.to_str().unwrap()])
        .stdin(File::open(file).unwrap())
        .output()
        .unwrap()
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        // The write-ahead log of a running or just stopped daemon is not a leftover.
        .filter(|n| !n.ends_with("-wal") && !n.ends_with("-shm"))
        .collect();
    names.sort();
    names
}

fn value_of(db: &Path, name: &str) -> String {
    let store = Store::open(db).unwrap();
    store.unseal(&Passphrase::from_bytes(PW).unwrap()).unwrap();
    store
        .get_variable(&Target::Global, &VariableName::new(name).unwrap(), None)
        .unwrap()
        .unwrap()
        .value
        .expose_secret()
        .to_owned()
}

#[test]
#[allow(clippy::too_many_lines)] // one scenario from backup to a restored, serving daemon
fn a_backup_restores_into_a_new_directory_and_serves_again() {
    let live = short_dir();
    let live_db = live.path().join("seraf.db");
    let key = initialized_db(&live_db);
    // Leftovers of earlier backups and restores are removed when the daemon starts.
    fs::write(
        live.path().join(".seraf-backup-00000000deadbeef.tmp"),
        b"old",
    )
    .unwrap();
    fs::write(
        live.path().join(".seraf-restore-00000000deadbeef.tmp"),
        b"old",
    )
    .unwrap();
    let daemon = Daemon::start(live.path());
    assert_eq!(
        names_in(live.path()),
        ["c.sock", "seraf.db"],
        "stale staging files were not removed at start"
    );

    daemon.unseal();
    daemon.set_global("API_TOKEN", MARKER);
    daemon.set_global("OTHER", "second value");
    // Access data, so that the generation is real and a restore asks for its review.
    let added = daemon.run(&["identity", "add", "ci-1"]);
    assert_eq!(added.status.code(), Some(0), "{}", text(&added.stderr));
    let verify = daemon.run(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(0));

    // The backup goes to standard output, the summary to standard error.
    let backups = short_dir();
    let backup_file = backups.path().join("seraf-backup.db");
    let out = backup_to_file(&daemon, &backup_file);
    let summary = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{summary}");
    assert!(out.stdout.is_empty(), "the file holds the backup");
    assert!(
        summary.contains("access data: verified, generation "),
        "{summary}"
    );
    assert!(summary.contains("last change "), "{summary}");
    assert!(
        summary.contains(&format!("recovery key {}", key.id())),
        "{summary}"
    );
    assert!(summary.contains("2 variables"), "{summary}");
    assert!(!summary.contains(MARKER), "{summary}");
    let bytes = fs::read(&backup_file).unwrap();
    assert!(bytes.starts_with(b"SQLite format 3\0"));
    assert!(
        !bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
        "a value is in the backup in the clear"
    );
    assert!(
        summary.contains(&format!("{} bytes", bytes.len())),
        "{summary}"
    );
    // The staging file is gone, and the daemon still serves.
    assert_eq!(names_in(live.path()), ["c.sock", "seraf.db"]);
    assert_eq!(daemon.run(&["status"]).status.code(), Some(0));

    // A sealed store can be backed up too; the generation is then "as stored".
    daemon.seal();
    let sealed_file = backups.path().join("sealed.db");
    let out = backup_to_file(&daemon, &sealed_file);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("as stored, not verified"));
    assert!(fs::metadata(&sealed_file).unwrap().len() > 0);
    daemon.unseal();
    daemon.stop();

    // Restore into a new directory.
    let restored = short_dir();
    let restored_db = restored.path().join("seraf.db");
    let out = restore_from(&backup_file, &restored_db);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(stdout.contains("next steps:"), "{stdout}");
    assert!(
        stdout.contains("if something was revoked or removed after the backup, first block the runners' access to the port"),
        "{stdout}"
    );
    assert!(
        stdout
            .contains("then revoke and remove again what was revoked or removed after the backup"),
        "{stdout}"
    );
    assert!(
        stdout.contains("serafd access accept --generation "),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("recovery key {}", key.id())),
        "{stdout}"
    );
    assert_eq!(names_in(restored.path()), ["seraf.db"]);
    assert_eq!(
        fs::metadata(&restored_db).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // A second restore into the same directory is refused and changes nothing.
    let before = fs::read(&restored_db).unwrap();
    let out = restore_from(&backup_file, &restored_db);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("empty volume"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(fs::read(&restored_db).unwrap(), before);
    assert_eq!(names_in(restored.path()), ["seraf.db"]);

    // Serve on the restored database: it unseals with the old passphrase, and the access data
    // must be reviewed before it is trusted again.
    let daemon = Daemon::start(restored.path());
    daemon.unseal();
    let status = daemon.run(&["status"]);
    assert_eq!(status.status.code(), Some(1), "{}", text(&status.stdout));
    assert!(text(&status.stdout).contains("access: failed"));
    let verify = daemon.run(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(1));
    let report = text(&verify.stdout);
    let generation = report
        .lines()
        .find_map(|l| l.strip_prefix("generation in the database: "))
        .unwrap()
        .to_owned();
    let fingerprint = report
        .lines()
        .find_map(|l| l.strip_prefix("fingerprint: "))
        .unwrap()
        .to_owned();
    assert!(report.contains("restored from a backup"), "{report}");
    let accept = daemon.run(&[
        "access",
        "accept",
        "--generation",
        &generation,
        "--fingerprint",
        &fingerprint,
    ]);
    assert_eq!(accept.status.code(), Some(0), "{}", text(&accept.stderr));
    assert_eq!(daemon.run(&["access", "verify"]).status.code(), Some(0));
    let status = daemon.run(&["status"]);
    assert_eq!(status.status.code(), Some(0));
    assert!(text(&status.stdout).contains("access: verified, generation "));
    daemon.stop();

    // Every value reads back.
    assert_eq!(value_of(&restored_db, "API_TOKEN"), MARKER);
    assert_eq!(value_of(&restored_db, "OTHER"), "second value");
}

#[test]
fn backup_into_a_directory_writes_the_final_file_and_refuses_an_unsafe_one() {
    let live = short_dir();
    initialized_db(&live.path().join("seraf.db"));
    let daemon = Daemon::start(live.path());
    daemon.unseal();
    daemon.set_global("G", "v");

    let dir = short_dir();
    let target = dir.path().to_str().unwrap();
    let out = daemon.run(&["backup", "--dir", target]);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(out.stdout.is_empty());
    assert!(stderr.contains("backup written to "), "{stderr}");
    let names = names_in(dir.path());
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(
        names[0].starts_with("seraf-") && names[0].contains("-g") && names[0].ends_with(".db"),
        "{names:?}"
    );
    let file = dir.path().join(&names[0]);
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // The file restores.
    let restored = short_dir();
    let out = restore_from(&file, &restored.path().join("seraf.db"));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    // A second backup in the same directory never replaces the first.
    let out = daemon.run(&["backup", "--dir", target]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(names_in(dir.path()).len(), 2);

    // Missing, open to others, a symlink, and not absolute: each refused, each with its step.
    let missing = dir.path().join("nope");
    let out = daemon.run(&["backup", "--dir", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("does not exist"),
        "{}",
        text(&out.stderr)
    );
    let open = short_dir();
    fs::set_permissions(open.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let out = daemon.run(&["backup", "--dir", open.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("not a private directory"));
    assert!(names_in(open.path()).is_empty());
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path(), &link).unwrap();
    let out = daemon.run(&["backup", "--dir", link.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("not a private directory"));
    let out = daemon.run(&["backup", "--dir", "relative/dir"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("absolute path"));
    assert!(out.stdout.is_empty());
    daemon.stop();
}

#[test]
fn backup_needs_an_initialized_store_and_a_running_daemon() {
    // Not running: 4, nothing on standard output, and the step.
    let dir = short_dir();
    let socket = dir.path().join("none.sock");
    for extra in [&[][..], &["--dir", "/backup"]] {
        let mut args = vec!["backup", "--socket", socket.to_str().unwrap()];
        args.extend_from_slice(extra);
        let out = Command::new(BIN).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(4), "{extra:?}");
        assert!(out.stdout.is_empty());
        assert!(text(&out.stderr).contains("not running"));
    }

    // Uninitialized: 1, and the step. No file is left behind.
    let live = short_dir();
    let daemon = Daemon::start(live.path());
    let file = dir.path().join("empty.db");
    let out = backup_to_file(&daemon, &file);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("serafd init"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(fs::metadata(&file).unwrap().len(), 0);
    assert_eq!(names_in(live.path()), ["c.sock", "seraf.db"]);
    daemon.stop();
}

#[test]
fn restore_refuses_bad_input_and_leaves_nothing_behind() {
    let work = short_dir();
    let garbage = work.path().join("garbage");
    fs::write(&garbage, b"this is not a database at all").unwrap();
    let empty = work.path().join("empty");
    fs::write(&empty, b"").unwrap();
    for input in [&garbage, &empty] {
        let target = short_dir();
        let out = restore_from(input, &target.path().join("seraf.db"));
        assert_eq!(out.status.code(), Some(1), "{input:?}");
        assert!(out.stdout.is_empty());
        let stderr = text(&out.stderr);
        assert!(stderr.starts_with("serafd: "), "{stderr}");
        assert!(stderr.contains("not usable"), "{stderr}");
        assert!(names_in(target.path()).is_empty(), "{input:?}");
    }

    // A directory that does not exist, and a database that is already in use.
    let out = restore_from(&garbage, Path::new("/nonexistent-serafd-dir/seraf.db"));
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("--db"), "{}", text(&out.stderr));
    let used = short_dir();
    initialized_db(&used.path().join("seraf.db"));
    let out = restore_from(&garbage, &used.path().join("seraf.db"));
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("empty volume"),
        "{}",
        text(&out.stderr)
    );

    // Options that belong to other commands are usage errors.
    for args in [
        &["restore", "--socket", "/x"][..],
        &["restore", "--dir", "/x"],
    ] {
        let out = Command::new(BIN).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}
