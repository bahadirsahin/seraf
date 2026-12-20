//! `serafd var note show|set|clear` (ADR 0028), with the real binary against a running daemon:
//! every approved text and exit code, unicode as entered, the limits, damaged and hostile stored
//! notes, and that a note is never printed, logged or audited by anything else.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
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
use rusqlite::Connection;
use seraf_core::{RepositorySlug, VariableName};
use seraf_store::{KdfParams, NoteState, Passphrase, RecoveryKey, Store, TargetName};
use serafd::control::{Request, Status, call};
use tempfile::TempDir;
use zeroize::Zeroizing;

mod common;
use common::{Served, Watched};

const BIN: &str = env!("CARGO_BIN_EXE_serafd");
const PW: &[u8] = b"a long enough test passphrase";
/// A note no output other than `note show`, no log and no audit entry may contain.
const MARKER: &str = "zq-note-marker-5e17b3a9-must-only-be-shown";

const REPO: [&str; 2] = ["--repo", "web-app"];
const ENV: [&str; 4] = ["--repo", "web-app", "--env", "production"];
const GLOBAL: [&str; 1] = ["--global"];

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim_end().to_owned()
}

fn short_dir() -> TempDir {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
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

/// What a command printed: the exit code, standard output and standard error.
type Ran = (Option<i32>, String, String);

struct Daemon {
    child: Served,
    dir: TempDir,
    socket: PathBuf,
    log: PathBuf,
    /// Everything the client commands printed, except while `record` is off.
    printed: String,
    record: bool,
}

impl Daemon {
    fn start() -> Self {
        let dir = short_dir();
        let store = Store::open(&dir.path().join("seraf.db")).unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(PW).unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        drop(store);
        Self::resume(dir)
    }

    /// A daemon on a directory that already holds a store.
    fn resume(dir: TempDir) -> Self {
        let db = dir.path().join("seraf.db");
        let socket = dir.path().join("c.sock");
        let log = dir.path().join("daemon.log");
        let child = Command::new(BIN)
            .args([
                "serve",
                "--db",
                db.to_str().unwrap(),
                "--socket",
                socket.to_str().unwrap(),
                "--listen",
                "127.0.0.1:0",
                "--log-level",
                "debug",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(
                File::options()
                    .create(true)
                    .append(true)
                    .open(&log)
                    .unwrap(),
            )
            .spawn_watched();
        wait_for(&socket);
        let r = call(&socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
        assert_eq!(r.status, Status::Ok);
        Self {
            child,
            dir,
            socket,
            log,
            printed: String::new(),
            record: true,
        }
    }

    fn socket_s(&self) -> &str {
        self.socket.to_str().unwrap()
    }

    /// Runs `serafd var ...` with `input` on a pipe.
    fn var(&mut self, args: &[&str], input: &[u8]) -> Ran {
        let mut child = Command::new(BIN)
            .arg("var")
            .args(args)
            .args(["--socket", self.socket_s()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // A command that refuses before it reads may have exited already.
        if let Err(e) = stdin.write_all(input) {
            assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
        }
        drop(stdin);
        self.finish(&child.wait_with_output().unwrap())
    }

    /// `serafd var note <what> <scope> NAME`, with `input` on standard input.
    fn note(&mut self, what: &str, scope: &[&str], name: &str, input: &[u8]) -> Ran {
        let mut args = vec!["note", what];
        args.extend_from_slice(scope);
        args.push(name);
        self.var(&args, input)
    }

    /// `note show`, whose output is not counted among what must hold no note.
    fn show(&mut self, scope: &[&str], name: &str) -> Ran {
        self.record = false;
        let ran = self.note("show", scope, name, b"");
        self.record = true;
        ran
    }

    /// An endless standard input (`/dev/zero`); fails if the command has not exited by itself.
    fn set_endless(&mut self, scope: &[&str], name: &str) -> Ran {
        let mut child = Command::new(BIN)
            .args(["var", "note", "set"])
            .args(scope)
            .arg(name)
            .args(["--socket", self.socket_s()])
            .stdin(File::open("/dev/zero").unwrap())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the command kept reading an endless input");
            }
            sleep(Duration::from_millis(20));
        }
        self.finish(&child.wait_with_output().unwrap())
    }

    fn finish(&mut self, out: &Output) -> Ran {
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        if self.record {
            for line in [&stdout, "\n", &stderr, "\n"] {
                self.printed.push_str(line);
            }
        }
        (out.status.code(), stdout, stderr)
    }

    /// A variable with a value, in `scope`.
    fn variable(&mut self, scope: &[&str], name: &str) {
        let mut args = vec!["set"];
        args.extend_from_slice(scope);
        if scope != GLOBAL {
            args.push("--create");
        }
        args.extend(["--stdin", name]);
        let (code, _, err) = self.var(&args, b"made-up value");
        assert_eq!(code, Some(0), "{err}");
    }

    /// Stops the daemon cleanly; returns what it logged and what the clients printed.
    fn stop(mut self) -> (String, String, TempDir) {
        kill(
            Pid::from_raw(i32::try_from(self.child.id()).unwrap()),
            Signal::SIGTERM,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert_eq!(status.code(), Some(0));
                break;
            }
            assert!(Instant::now() < deadline, "serafd did not exit");
            sleep(Duration::from_millis(20));
        }
        let log = fs::read_to_string(&self.log).unwrap();
        let printed = std::mem::take(&mut self.printed);
        let dir = std::mem::replace(&mut self.dir, short_dir());
        (log, printed, dir)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn open_store(dir: &Path) -> Store {
    let store = Store::open(&dir.join("seraf.db")).unwrap();
    store.unseal(&Passphrase::from_bytes(PW).unwrap()).unwrap();
    store
}

fn repo_target() -> TargetName {
    TargetName::Repository(RepositorySlug::new("web-app").unwrap())
}

fn var_name(name: &str) -> VariableName {
    VariableName::new(name).unwrap()
}

/// Ok: (exit code, stdout, stderr) as the approved texts say.
fn ok_stdout(ran: &Ran, expected: &str) {
    assert_eq!(ran.0, Some(0), "{ran:?}");
    assert_eq!(ran.1, expected);
}

fn refused(ran: &Ran, code: i32, expected_stderr: &str) {
    assert_eq!(ran.0, Some(code), "{ran:?}");
    assert_eq!(ran.1, "", "{ran:?}");
    assert_eq!(ran.2, expected_stderr);
}

#[test]
fn every_message_and_exit_code_of_the_three_commands() {
    let mut d = Daemon::start();
    d.variable(&REPO, "KEY");
    d.variable(&GLOBAL, "GKEY");
    d.variable(&ENV, "EKEY");

    // No note yet: `show` says so on standard error and exits 0, `clear` changes nothing.
    let ran = d.show(&REPO, "KEY");
    assert_eq!(ran.0, Some(0));
    assert_eq!(ran.1, "");
    assert_eq!(
        ran.2,
        "KEY in repository web-app has no note: set one with `serafd var note set`"
    );
    let ran = d.note("clear", &REPO, "KEY", b"");
    ok_stdout(
        &ran,
        "KEY in repository web-app has no note: nothing changed",
    );
    assert_eq!(ran.2, "");

    // Set, the same text again (also written with other line ends and blank space), change, clear.
    let ran = d.note("set", &REPO, "KEY", b"Ask Dana\n");
    ok_stdout(&ran, "note of KEY in repository web-app added");
    assert_eq!(ran.2, "");
    for same in [
        &b"Ask Dana"[..],
        b"  Ask Dana\r\n\r\n",
        b"\xef\xbb\xbfAsk Dana\n",
    ] {
        let ran = d.note("set", &REPO, "KEY", same);
        ok_stdout(
            &ran,
            "KEY in repository web-app already has this note: nothing changed",
        );
    }
    let ran = d.show(&REPO, "KEY");
    ok_stdout(&ran, "Ask Dana");
    assert_eq!(ran.2, "");
    let ran = d.note("set", &REPO, "KEY", b"Ask Dana\r\nor Sam\r\n");
    ok_stdout(&ran, "note of KEY in repository web-app changed");
    ok_stdout(&d.show(&REPO, "KEY"), "Ask Dana\nor Sam");
    let ran = d.note("clear", &REPO, "KEY", b"");
    ok_stdout(&ran, "note of KEY in repository web-app removed");
    let ran = d.show(&REPO, "KEY");
    assert_eq!((ran.0, ran.1.as_str()), (Some(0), ""));
    assert!(ran.2.contains("has no note"), "{ran:?}");
    // Clearing again changes nothing.
    ok_stdout(
        &d.note("clear", &REPO, "KEY", b""),
        "KEY in repository web-app has no note: nothing changed",
    );

    // The other scopes are named as the other commands name them.
    ok_stdout(
        &d.note("set", &GLOBAL, "GKEY", b"global note"),
        "note of GKEY in global added",
    );
    ok_stdout(
        &d.note("set", &ENV, "EKEY", b"env note"),
        "note of EKEY in environment web-app/production added",
    );
    ok_stdout(&d.show(&GLOBAL, "GKEY"), "global note");
    ok_stdout(&d.show(&ENV, "EKEY"), "env note");
    // Another variable of the same name elsewhere is not touched.
    let ran = d.show(&REPO, "GKEY");
    assert_eq!(ran.0, Some(1));

    // Empty input never clears: nothing at all, blanks only, a byte order mark only.
    ok_stdout(
        &d.note("set", &REPO, "KEY", b"kept"),
        "note of KEY in repository web-app added",
    );
    for empty in [&b""[..], b" \t\r\n\n ", b"\xef\xbb\xbf"] {
        refused(
            &d.note("set", &REPO, "KEY", empty),
            1,
            "serafd: the note is empty, so nothing was changed: to remove a note, run `serafd var note clear`",
        );
    }
    ok_stdout(&d.show(&REPO, "KEY"), "kept");

    // A hidden character, with its code point and line; the note is not changed.
    refused(
        &d.note("set", &REPO, "KEY", "first\nnext\u{200B}line".as_bytes()),
        1,
        "serafd: the note contains a hidden character (U+200B, line 2): type that line again, then run the command again",
    );
    refused(
        &d.note("set", &REPO, "KEY", "\n\nx\u{202E}".as_bytes()),
        1,
        "serafd: the note contains a hidden character (U+202E, line 3): type that line again, then run the command again",
    );
    // Input that is not text.
    refused(
        &d.note("set", &REPO, "KEY", b"ok \xff\xfe"),
        1,
        "serafd: the note is not UTF-8 text: check the file and try again",
    );
    // Too long, and input that never ends.
    refused(
        &d.note("set", &REPO, "KEY", "x".repeat(501).as_bytes()),
        1,
        "serafd: the note is too long: use at most 500 characters",
    );
    let ran = d.set_endless(&REPO, "KEY");
    assert_eq!(ran.0, Some(1));
    assert_eq!(
        ran.2,
        "serafd: the note is too long: use at most 500 characters"
    );
    ok_stdout(&d.show(&REPO, "KEY"), "kept");

    // A note on the command line: refused without being repeated, nothing changed.
    let ran = d.var(
        &[
            "note",
            "set",
            "--repo",
            "web-app",
            "KEY",
            "hunter2-typed-here",
        ],
        b"from stdin",
    );
    refused(
        &ran,
        2,
        "serafd: the note is never taken from the command line; nothing was changed. If it held a secret, it is now in your shell history and the process list: rotate it. Run the command again and type the note when asked, or pipe it in.",
    );
    ok_stdout(&d.show(&REPO, "KEY"), "kept");
    // `show` and `clear` take no words either, and do not repeat them.
    for what in ["show", "clear"] {
        let ran = d.var(
            &[
                "note",
                what,
                "--repo",
                "web-app",
                "KEY",
                "hunter2-typed-here",
            ],
            b"",
        );
        assert_eq!(ran.0, Some(2), "{what}");
        assert!(!ran.2.contains("hunter2"), "{what}: {}", ran.2);
    }

    // A variable or a repository that is not there is reported before anything is read.
    refused(
        &d.note("set", &REPO, "NOPE", b"text"),
        1,
        "serafd: NOPE does not exist in repository web-app: see `serafd var ls`",
    );
    for what in ["show", "clear"] {
        let ran = d.note(what, &REPO, "NOPE", b"");
        assert_eq!(
            (ran.0, ran.2.as_str()),
            (
                Some(1),
                "serafd: NOPE does not exist in repository web-app: see `serafd var ls`"
            ),
            "{what}"
        );
    }
    let ran = d.note("set", &["--repo", "nope"], "KEY", b"text");
    assert_eq!(ran.0, Some(1));
    assert!(
        ran.2
            .starts_with("serafd: repository 'nope' does not exist"),
        "{ran:?}"
    );
    // A name that is not a name is a usage error that does not repeat it.
    let ran = d.note("show", &REPO, "1 bad", b"");
    assert_eq!(ran.0, Some(2));
    assert!(!ran.2.contains("1 bad"));

    // A sealed store is 4, like the other `var` commands; so is a daemon that is not running.
    let r = call(&d.socket, &Request::Seal).unwrap();
    assert_eq!(r.status, Status::Ok);
    assert_eq!(d.note("show", &REPO, "KEY", b"").0, Some(4));
    assert_eq!(d.note("set", &REPO, "KEY", b"text").0, Some(4));
    assert_eq!(d.note("clear", &REPO, "KEY", b"").0, Some(4));
    let down = Command::new(BIN)
        .args([
            "var",
            "note",
            "show",
            "--global",
            "K",
            "--socket",
            "/nonexistent/c.sock",
        ])
        .output()
        .unwrap();
    assert_eq!(down.status.code(), Some(4));
}

#[test]
fn letters_and_emoji_are_stored_as_entered_and_counted_in_code_points() {
    let mut d = Daemon::start();
    d.variable(&REPO, "KEY");
    let composed = "\u{15F}";
    let decomposed = "s\u{327}";
    let emoji = "\u{1F468}\u{200D}\u{1F4BB} \u{26A0}\u{FE0F} 1\u{FE0F}\u{20E3} \u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F} \u{1F44D}\u{1F3FD}";
    let mut seen = Vec::new();
    for (input, stored) in [
        (composed, composed),
        (decomposed, decomposed),
        (emoji, emoji),
        ("\u{FEFF}a\r\nb\rc\n", "a\nb\nc"),
        ("Merhaba şğüıöç İSTANBUL", "Merhaba şğüıöç İSTANBUL"),
    ] {
        let ran = d.note("set", &REPO, "KEY", input.as_bytes());
        assert_eq!(ran.0, Some(0), "{input:?}: {ran:?}");
        ok_stdout(&d.show(&REPO, "KEY"), stored);
        seen.push(stored);
    }
    // Composed and decomposed are different notes: setting one over the other changes it.
    ok_stdout(
        &d.note("set", &REPO, "KEY", composed.as_bytes()),
        "note of KEY in repository web-app changed",
    );
    ok_stdout(
        &d.note("set", &REPO, "KEY", decomposed.as_bytes()),
        "note of KEY in repository web-app changed",
    );

    // The limit is 500 code points of the stored text, whatever their size in bytes.
    let counts: [(&str, usize, usize); 4] = [
        (composed, 500, 501),
        (decomposed, 250, 251),
        ("\u{1F600}", 500, 501),
        ("\u{26A0}\u{FE0F}", 250, 251),
    ];
    for (unit, fits, over) in counts {
        let ok = unit.repeat(fits);
        let ran = d.note("set", &REPO, "KEY", ok.as_bytes());
        assert_eq!(ran.0, Some(0), "{unit:?} x {fits}: {ran:?}");
        ok_stdout(&d.show(&REPO, "KEY"), &ok);
        refused(
            &d.note("set", &REPO, "KEY", unit.repeat(over).as_bytes()),
            1,
            "serafd: the note is too long: use at most 500 characters",
        );
        ok_stdout(&d.show(&REPO, "KEY"), &ok);
    }
    // Blank space and line ends at the ends do not count; inside they do.
    let padded = format!(" \r\n\t{}\n\n ", "a".repeat(500));
    assert_eq!(d.note("set", &REPO, "KEY", padded.as_bytes()).0, Some(0));
    let inner = format!("{} {}", "a".repeat(250), "b".repeat(250));
    refused(
        &d.note("set", &REPO, "KEY", inner.as_bytes()),
        1,
        "serafd: the note is too long: use at most 500 characters",
    );

    // Joiners and variation selectors outside an emoji, and a tag character, are refused.
    for (input, what, line) in [
        ("a\u{200D}b", "U+200D", 1),
        ("x\n\u{200D}\u{1F4BB}", "U+200D", 2),
        ("\u{1F468}\u{200D}", "U+200D", 1),
        ("a\u{FE0F}", "U+FE0F", 1),
        ("\u{26A0}\u{FE0E}", "U+FE0E", 1),
        ("\u{E0041}", "U+E0041", 1),
        ("a\u{200C}b", "U+200C", 1),
        ("tab\there is fine\n\u{7}", "U+0007", 2),
    ] {
        refused(
            &d.note("set", &REPO, "KEY", input.as_bytes()),
            1,
            &format!(
                "serafd: the note contains a hidden character ({what}, line {line}): type that line again, then run the command again"
            ),
        );
    }

    // What the store holds is what was typed, not a normalized form.
    ok_stdout(
        &d.note("set", &REPO, "KEY", decomposed.as_bytes()),
        "note of KEY in repository web-app changed",
    );
    let (_, _, dir) = d.stop();
    let store = open_store(dir.path());
    let found = store
        .variable_note(&repo_target(), &var_name("KEY"))
        .unwrap()
        .unwrap();
    let NoteState::Text(stored) = found.state else {
        panic!("no note");
    };
    assert_eq!(stored.as_str().as_bytes(), decomposed.as_bytes());
    assert_eq!(stored.chars(), 2);
}

#[test]
fn a_stored_note_with_refused_characters_is_escaped_for_the_terminal() {
    let mut d = Daemon::start();
    d.variable(&REPO, "KEY");
    let (_, _, dir) = d.stop();
    // A note the rules would refuse, as another version or a hand edit could have written it.
    let hostile = "a\u{1b}[31mred\u{1b}[0m\u{202E}rtl \u{200B}zw\r\u{85}\u{7}tab\there\nline2 \u{1F468}\u{200D}\u{1F4BB} \u{200D}";
    open_store(dir.path())
        .set_unchecked_note_for_tests(&repo_target(), &var_name("KEY"), hostile)
        .unwrap();
    let mut d = Daemon::resume(dir);
    let ran = d.show(&REPO, "KEY");
    assert_eq!(ran.0, Some(0));
    assert_eq!(
        ran.1,
        "a\\u{001B}[31mred\\u{001B}[0m\\u{202E}rtl \\u{200B}zw\\u{000D}\\u{0085}\\u{0007}tab\there\nline2 \u{1F468}\u{200D}\u{1F4BB} \\u{200D}"
    );
    assert!(
        ran.1
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\t'))
    );
    // The raw bytes of standard output hold no escape character either.
    let out = Command::new(BIN)
        .args([
            "var",
            "note",
            "show",
            "--repo",
            "web-app",
            "KEY",
            "--socket",
            d.socket_s(),
        ])
        .output()
        .unwrap();
    assert!(!out.stdout.contains(&0x1b) && !out.stdout.contains(&0x07));
    // The same text typed in again is refused, with its line.
    refused(
        &d.note("set", &REPO, "KEY", hostile.as_bytes()),
        1,
        "serafd: the note contains a hidden character (U+001B, line 1): type that line again, then run the command again",
    );
}

#[test]
fn a_damaged_note_is_reported_by_show_and_replaced_or_removed_by_the_others() {
    let mut d = Daemon::start();
    d.variable(&REPO, "KEY");
    d.variable(&REPO, "OTHER");
    d.note("set", &REPO, "KEY", b"the note");
    d.note("set", &REPO, "OTHER", b"fine");
    let (_, _, dir) = d.stop();
    let damage = |dir: &Path| {
        let conn = Connection::open(dir.join("seraf.db")).unwrap();
        let changed = conn
            .execute(
                "UPDATE variable_notes SET note_blob = x'00010203' WHERE variable_id = \
                 (SELECT id FROM variables WHERE name = 'KEY')",
                [],
            )
            .unwrap();
        assert_eq!(changed, 1);
    };
    damage(dir.path());
    let damaged = "serafd: the note of KEY in repository web-app is damaged or was changed outside serafd, so it is not shown: replace it with `serafd var note set`, or remove it with `serafd var note clear`";

    // `show` reports it and exits 1; the other note and the value are fine.
    let mut d = Daemon::resume(dir);
    refused(&d.show(&REPO, "KEY"), 1, damaged);
    ok_stdout(&d.show(&REPO, "OTHER"), "fine");
    // `set` replaces it, with the same message as for any change.
    ok_stdout(
        &d.note("set", &REPO, "KEY", b"a new note"),
        "note of KEY in repository web-app changed",
    );
    ok_stdout(&d.show(&REPO, "KEY"), "a new note");
    let (_, _, dir) = d.stop();
    damage(dir.path());
    // `clear` removes it.
    let mut d = Daemon::resume(dir);
    refused(&d.show(&REPO, "KEY"), 1, damaged);
    ok_stdout(
        &d.note("clear", &REPO, "KEY", b""),
        "note of KEY in repository web-app removed",
    );
    let ran = d.show(&REPO, "KEY");
    assert_eq!(ran.0, Some(0));
    assert!(ran.2.contains("has no note"));
    // The audit says the old note was damaged, and nothing else of it.
    let (_, _, dir) = d.stop();
    let rows: Vec<String> = open_store(dir.path())
        .audit_events(100)
        .unwrap()
        .into_iter()
        .filter(|e| e.action == "variable.note")
        .map(|e| e.detail)
        .collect();
    assert_eq!(
        rows.iter().filter(|r| r.contains("was=damaged")).count(),
        2,
        "{rows:?}"
    );
}

#[test]
fn a_note_is_never_printed_logged_or_audited_by_anything_else() {
    let mut d = Daemon::start();
    d.variable(&REPO, "KEY");
    d.variable(&GLOBAL, "GKEY");
    let note = format!("{MARKER} where to ask");
    let ran = d.note("set", &REPO, "KEY", note.as_bytes());
    assert_eq!(ran.0, Some(0));
    d.note("set", &GLOBAL, "GKEY", note.as_bytes());
    ok_stdout(&d.show(&REPO, "KEY"), &note);
    assert!(!d.printed.contains(MARKER), "a set printed the note");

    // `var set` leaves the note alone, in the variable and in what it prints.
    let ran = d.var(
        &["set", "--repo", "web-app", "--stdin", "KEY"],
        b"a second value",
    );
    assert_eq!(ran.0, Some(0), "{ran:?}");
    ok_stdout(&d.show(&REPO, "KEY"), &note);
    // Every other command that lists or changes variables, and the status commands.
    for args in [
        &["ls"][..],
        &["ls", "--global"],
        &["ls", "--repo", "web-app"],
        &["ls", "--expiring"],
        &["expire", "--repo", "web-app", "--in", "30", "KEY"],
        &["disable", "--repo", "web-app", "KEY"],
        &["enable", "--repo", "web-app", "KEY"],
        &["set", "--global", "--stdin", "GKEY"],
        &["note", "show", "--repo", "web-app", "NOPE"],
        &["note", "set", "--repo", "web-app", "KEY", "x"],
    ] {
        let ran = d.var(args, b"another value");
        assert!(
            !ran.1.contains(MARKER) && !ran.2.contains(MARKER),
            "{args:?}"
        );
    }
    for args in [&["status"][..], &["access", "verify"], &["env", "ls"]] {
        let out = Command::new(BIN)
            .args(args)
            .args(["--socket", d.socket_s()])
            .output()
            .unwrap();
        assert!(!text(&out.stdout).contains(MARKER) && !text(&out.stderr).contains(MARKER));
    }
    ok_stdout(&d.show(&GLOBAL, "GKEY"), &note);
    // Changing and clearing leaves the audit without it too.
    d.note("set", &REPO, "KEY", format!("{MARKER} changed").as_bytes());
    d.note("clear", &REPO, "KEY", b"");

    let (log, printed, dir) = d.stop();
    assert!(!log.contains(MARKER), "the note reached the daemon's log");
    assert!(
        !printed.contains(MARKER),
        "the note was printed by another command"
    );
    let store = open_store(dir.path());
    let events = store.audit_events(500).unwrap();
    assert!(events.len() > 4);
    let notes: Vec<&str> = events
        .iter()
        .filter(|e| e.action == "variable.note")
        .map(|e| e.detail.as_str())
        .collect();
    assert!(notes.iter().any(|d| d.ends_with("note=added")), "{notes:?}");
    assert!(
        notes.iter().any(|d| d.ends_with("note=changed")),
        "{notes:?}"
    );
    assert!(
        notes.iter().any(|d| d.ends_with("note=removed")),
        "{notes:?}"
    );
    for e in &events {
        let row = format!("{} {} {} {:?}", e.actor, e.action, e.detail, e.outcome);
        assert!(
            !row.contains(MARKER) && !row.contains("where to ask"),
            "{row}"
        );
    }
    // `var set` made no note audit entry of its own, and the note of GKEY is still there.
    let found = store
        .variable_note(&TargetName::Global, &var_name("GKEY"))
        .unwrap()
        .unwrap();
    assert!(matches!(found.state, NoteState::Text(_)));
    assert_eq!(notes.len(), 4, "{notes:?}");
}
