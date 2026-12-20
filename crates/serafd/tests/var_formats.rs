//! `serafd var set` and `var ls` with the formats of ADR 0026 (Text, Multiline, File), with the
//! real binary against a running daemon: what each input becomes, the checks and their texts,
//! the warnings, the limits, what is stored (read back byte for byte), the listing, the audit
//! entries, and that no value, file content or size of a secured Text value is ever printed
//! or logged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty
)]

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use seraf_core::{ValueFormat, VariableName};
use seraf_store::{
    KdfParams, Passphrase, RecoveryKey, RecoveryStatus, SecuredChoice, Store, Target,
};
use serafd::control::{Request, Selector, Status, call};
use tempfile::TempDir;
use zeroize::Zeroizing;

mod common;
use common::{Served, Watched};

const BIN: &str = env!("CARGO_BIN_EXE_serafd");
const LISTEN: &str = "127.0.0.1:0";
const PW: &[u8] = b"a long enough test passphrase";
/// A value no output and no log may contain.
const MARKER: &str = "zq-formats-marker-7c41e9d2-must-never-appear";
const MAX_FILE: usize = 49_152;
const MAX_TEXT: usize = 65_536;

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

/// A fake private key of this many body lines, built at run time so that no secret scanner
/// sees a key header in the source.
fn fake_key(final_newline: bool) -> String {
    let label = ["OPENSSH", "PRIVATE", "KEY"].join(" ");
    let mut key = format!(
        "-----BEGIN {label}-----\nAAAAAAAAAAAAAAAAAAAAAAAA\nBBBBBBBBBBBBBBBBBBBBBBBB\n-----END {label}-----"
    );
    if final_newline {
        key.push('\n');
    }
    key
}

/// Every byte value, repeated: a binary file with NUL, 0xff and invalid UTF-8 in it.
fn binary(len: usize) -> Vec<u8> {
    (0..=255_u8).cycle().take(len).collect()
}

struct Daemon {
    child: Served,
    dir: TempDir,
    socket: PathBuf,
    log: PathBuf,
    /// The id of the store's recovery key, which the daemon logs at the start.
    recovery_id: String,
    /// Everything the client commands printed.
    printed: String,
}

impl Daemon {
    fn start() -> Self {
        let dir = short_dir();
        let db = dir.path().join("seraf.db");
        let recovery_id = {
            let store = Store::open(&db).unwrap();
            store
                .initialize(
                    &Passphrase::from_bytes(PW).unwrap(),
                    &RecoveryKey::generate().unwrap(),
                    KdfParams::insecure_for_tests(),
                )
                .unwrap();
            let RecoveryStatus::Present(id) = store.recovery_status().unwrap() else {
                panic!("the new store has no recovery key");
            };
            id.to_string()
        };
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
                LISTEN,
                "--log-level",
                "debug",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(File::create(&log).unwrap())
            .spawn_watched();
        wait_for(&socket);
        let daemon = Self {
            child,
            dir,
            socket,
            log,
            recovery_id,
            printed: String::new(),
        };
        let r = call(
            &daemon.socket,
            &Request::Unseal(Zeroizing::new(PW.to_vec())),
        )
        .unwrap();
        assert_eq!(r.status, Status::Ok);
        daemon
    }

    fn socket_s(&self) -> &str {
        self.socket.to_str().unwrap()
    }

    /// Runs `serafd var ...` with `input` on a pipe. Returns the exit code, stdout and stderr.
    fn var(&mut self, args: &[&str], input: &[u8]) -> (Option<i32>, String, String) {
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

    /// Like [`Daemon::var`] with `input` in a regular file on standard input.
    fn var_from_file(&mut self, args: &[&str], input: &[u8]) -> (Option<i32>, String, String) {
        let path = self.dir.path().join("stdin.bin");
        fs::write(&path, input).unwrap();
        let out = Command::new(BIN)
            .arg("var")
            .args(args)
            .args(["--socket", self.socket_s()])
            .stdin(File::open(&path).unwrap())
            .output()
            .unwrap();
        self.finish(&out)
    }

    /// Like [`Daemon::var`] with an endless standard input (`/dev/zero`). The command is killed
    /// and the test fails if it has not exited after 20 seconds.
    fn var_endless(&mut self, args: &[&str]) -> (Option<i32>, String, String) {
        let mut child = Command::new(BIN)
            .arg("var")
            .args(args)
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

    /// Like [`Daemon::var`] with a regular file on standard input, read from `offset`.
    fn var_from_offset(
        &mut self,
        args: &[&str],
        input: &[u8],
        offset: u64,
    ) -> (Option<i32>, String, String) {
        use std::io::{Seek, SeekFrom};
        let path = self.dir.path().join("stdin-offset.bin");
        fs::write(&path, input).unwrap();
        let mut file = File::open(&path).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let out = Command::new(BIN)
            .arg("var")
            .args(args)
            .args(["--socket", self.socket_s()])
            .stdin(file)
            .output()
            .unwrap();
        self.finish(&out)
    }

    /// A command without input.
    fn plain(&mut self, args: &[&str]) -> (Option<i32>, String, String) {
        let out = Command::new(BIN)
            .arg("var")
            .args(args)
            .args(["--socket", self.socket_s()])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        self.finish(&out)
    }

    fn finish(&mut self, out: &Output) -> (Option<i32>, String, String) {
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        self.printed.push_str(&stdout);
        self.printed.push('\n');
        self.printed.push_str(&stderr);
        self.printed.push('\n');
        (out.status.code(), stdout, stderr)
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
        // `Drop` runs on `self`; hand the directory out by replacing it.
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

/// What the store holds for a global variable, after the daemon has stopped.
struct Stored {
    store: Store,
}

impl Stored {
    fn open(dir: &Path) -> Self {
        let store = Store::open(&dir.join("seraf.db")).unwrap();
        store.unseal(&Passphrase::from_bytes(PW).unwrap()).unwrap();
        Self { store }
    }

    fn get(&self, name: &str) -> seraf_store::Variable {
        self.store
            .get_variable(&Target::Global, &VariableName::new(name).unwrap(), None)
            .unwrap()
            .unwrap()
    }

    /// The decoded bytes of a File value, or the text of the others.
    fn bytes(&self, name: &str) -> Vec<u8> {
        let v = self.get(name);
        if v.format == ValueFormat::File {
            Base64::decode_vec(v.value.expose_secret()).unwrap()
        } else {
            v.value.expose_secret().as_bytes().to_vec()
        }
    }

    fn audit(&self, name: &str) -> Vec<String> {
        self.store
            .audit_events(500)
            .unwrap()
            .into_iter()
            .filter(|e| {
                e.action == "variable.set" && e.detail.contains(&format!(" {name} version "))
            })
            .map(|e| e.detail)
            .collect()
    }
}

#[test]
fn each_input_becomes_the_format_the_adr_says_and_is_stored_byte_for_byte() {
    let mut d = Daemon::start();

    // A one-line value without a final line break is Text; secured by default.
    let (code, stdout, stderr) = d.var(&["set", "--global", "--stdin", "ONE"], b"token-123");
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, "ONE set in global: version 1 (secured, new)");
    assert!(
        !stderr.contains("warning") && !stderr.contains("note:"),
        "{stderr}"
    );

    // The same with a final line break (`echo`): today's bytes are kept, so it is Multiline,
    // with the note that was always there.
    let (code, stdout, stderr) = d.var(&["set", "--global", "--stdin", "ECHOED"], b"token-123\n");
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "ECHOED set in global: version 1 (secured, new, multiline)"
    );
    assert!(stderr.contains("ends with a newline"), "{stderr}");

    // `--format text` refuses a line break, naming `--format multiline`; nothing is stored.
    let (code, stdout, stderr) = d.var(
        &["set", "--global", "--stdin", "--format", "text", "REFUSED"],
        b"token-123\n",
    );
    assert_eq!((code, stdout.as_str()), (Some(1), ""));
    assert!(stderr.contains("--format multiline"), "{stderr}");
    assert!(stderr.contains("printf"), "{stderr}");

    // Multiline: Windows line endings and a byte order mark are normalized by the daemon.
    let (code, stdout, stderr) = d.var(
        &[
            "set",
            "--global",
            "--stdin",
            "--format",
            "multiline",
            "CRLF",
        ],
        "\u{feff}line 1\r\nline 2\r\n".as_bytes(),
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "CRLF set in global: version 1 (secured, new, multiline)"
    );
    // Normalization is announced on standard error only, never on standard output.
    assert_eq!(
        stderr,
        "Setting CRLF in global: new, secured\n\
         note: Windows line endings were changed to LF. To keep the bytes exactly, use --format file (at most 48 KiB).\n\
         note: a byte order mark at the start was removed. To keep the bytes exactly, use --format file (at most 48 KiB)."
    );

    // A key with its final line break: the first warning, exit 0.
    let key = fake_key(true);
    let (code, _, stderr) = d.var(&["set", "--global", "--stdin", "KEY_NL"], key.as_bytes());
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.contains("warning: Looks like a private key: kept with its final newline."),
        "{stderr}"
    );
    assert!(!stderr.contains("without a final newline"));
    // Without the final line break: the second warning.
    let key_no_nl = fake_key(false);
    let (code, _, stderr) = d.var(
        &[
            "set",
            "--global",
            "--stdin",
            "--format",
            "multiline",
            "KEY_NO_NL",
        ],
        key_no_nl.as_bytes(),
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.contains(
            "warning: Looks like a private key without a final newline. Some tools, such as OpenSSH, refuse it."
        ),
        "{stderr}"
    );
    // A PEM block that does not parse: the third warning.
    let label = ["TEST", "BLOCK"].join(" ");
    let broken = format!("-----BEGIN {label}-----\nAAAA\n");
    let (code, _, stderr) = d.var(&["set", "--global", "--stdin", "BROKEN"], broken.as_bytes());
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.contains(
            "warning: Looks like a PEM block, but it does not parse. It is saved as typed."
        ),
        "{stderr}"
    );

    // A binary file: every byte value, at the limit, with a name given as a path.
    let all = binary(MAX_FILE);
    let (code, stdout, stderr) = d.var(
        &[
            "set",
            "--global",
            "--stdin",
            "--format",
            "file",
            "--file-name",
            "/home/me/keys/release.jks",
            "KEYSTORE",
        ],
        &all,
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "KEYSTORE set in global: version 1 (secured, new, file)"
    );
    // A file from a regular file on standard input (`< release.jks`), without a name.
    let small = vec![0_u8, 1, 2, 0xff, 0xfe];
    let (code, _, stderr) = d.var_from_file(
        &["set", "--global", "--stdin", "--format", "file", "NONAME"],
        &small,
    );
    assert_eq!(code, Some(0), "{stderr}");
    // A text file as a file: the content is not reinterpreted.
    let (code, _, stderr) = d.var(
        &["set", "--global", "--stdin", "--format", "file", "AS_FILE"],
        b"plain text\r\nwith CRLF\r\n",
    );
    assert_eq!(code, Some(0), "{stderr}");

    // The boundaries: 49,152 was stored; 49,153 is refused for a pipe and for a regular file,
    // and nothing is stored. Only one byte past the limit is read, so the size is not known and
    // the text says only that the file is larger.
    let over_file = binary(MAX_FILE + 1);
    let want = "The file must be 48 KiB or smaller, which is 64 KiB as base64. release.jks is larger than that.";
    for from_file in [false, true] {
        let args = [
            "set",
            "--global",
            "--stdin",
            "--format",
            "file",
            "--file-name",
            "release.jks",
            "TOO_BIG",
        ];
        let (code, stdout, stderr) = if from_file {
            d.var_from_file(&args, &over_file)
        } else {
            d.var(&args, &over_file)
        };
        assert_eq!((code, stdout.as_str()), (Some(1), ""));
        assert!(stderr.ends_with(want), "{stderr}");
    }
    let (_, _, stderr) = d.var(
        &["set", "--global", "--stdin", "--format", "file", "TOO_BIG"],
        &over_file,
    );
    assert!(
        stderr.ends_with("The file is larger than that."),
        "{stderr}"
    );
    assert!(!stderr.contains("KiB."), "no size is made up: {stderr}");
    // Text: 65,536 bytes are stored, 65,537 are refused.
    let (code, _, stderr) = d.var(
        &[
            "set",
            "--global",
            "--stdin",
            "--format",
            "multiline",
            "AT_MAX",
        ],
        "x".repeat(MAX_TEXT).as_bytes(),
    );
    assert_eq!(code, Some(0), "{stderr}");
    let (code, stdout, stderr) = d.var(
        &[
            "set",
            "--global",
            "--stdin",
            "--format",
            "multiline",
            "OVER_MAX",
        ],
        "x".repeat(MAX_TEXT + 1).as_bytes(),
    );
    assert_eq!((code, stdout.as_str()), (Some(1), ""));
    assert!(
        stderr.ends_with("The value must be 64 KiB or smaller. It is larger than that."),
        "{stderr}"
    );
    // The same at the boundary for text without a format, from a file.
    let (code, _, stderr) = d.var_from_file(
        &["set", "--global", "--stdin", "OVER_MAX"],
        "x".repeat(MAX_TEXT + 1).as_bytes(),
    );
    assert_eq!(code, Some(1));
    assert!(stderr.contains("64 KiB or smaller"), "{stderr}");
    // An endless input (/dev/zero) is not read to its end: the command refuses it and exits;
    // the helper kills it and fails after 20 seconds.
    let (code, _, stderr) = d.var_endless(&["set", "--global", "--stdin", "OVER_MAX"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("It is larger than that."), "{stderr}");

    // Input that is not text: refused, with the advice to add `--format file`.
    for (what, input) in [
        ("a NUL byte", &b"abc\0def"[..]),
        ("bytes that are not UTF-8", &[0xff, 0xfe, b'a'][..]),
    ] {
        for format in [None, Some("multiline"), Some("text")] {
            let mut args = vec!["set", "--global", "--stdin"];
            if let Some(f) = format {
                args.extend(["--format", f]);
            }
            args.push("BINARY");
            let (code, stdout, stderr) = d.var(&args, input);
            assert_eq!((code, stdout.as_str()), (Some(1), ""), "{what} {format:?}");
            assert!(
                stderr.contains("--format file"),
                "{what} {format:?}: {stderr}"
            );
        }
    }
    // An empty file, and an empty value.
    let (code, _, stderr) = d.var(
        &["set", "--global", "--stdin", "--format", "file", "EMPTY"],
        b"",
    );
    assert_eq!(code, Some(1));
    assert!(
        stderr.ends_with("The file is empty. Choose a file that has content."),
        "{stderr}"
    );
    let (code, _, stderr) = d.var(&["set", "--global", "--stdin", "EMPTY"], b"");
    assert_eq!(code, Some(1));
    assert!(stderr.contains("--allow-empty"), "{stderr}");

    // The expiry, the state and the plain flag keep working with every format.
    let (code, stdout, stderr) = d.var(
        &[
            "set",
            "--global",
            "--stdin",
            "--format",
            "file",
            "--file-name",
            "cert.p12",
            "--expires",
            "90d",
            "--plain",
            "CERT",
        ],
        &small,
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("(plain, new, file)"), "{stdout}");
    assert!(stdout.contains("expires "), "{stdout}");
    let (code, stdout, stderr) = d.var(
        &[
            "set",
            "--global",
            "--stdin",
            "--format",
            "multiline",
            "--disabled",
            "OFF",
        ],
        b"a\nb\n",
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("OFF is disabled"), "{stdout}");

    // Setting a new value in another format changes the format of an existing variable.
    let steps: [(&[&str], &[u8], &str); 4] = [
        (&["--format", "text"], b"one", "version 1 (secured, new)"),
        (
            &["--format", "multiline"],
            b"a\nb",
            "version 2 (secured, multiline)",
        ),
        (
            &["--format", "file", "--file-name", "x.bin"],
            &[0, 1, 2],
            "version 3 (secured, file)",
        ),
        (&[], b"back to text", "version 4 (secured)"),
    ];
    for (flags, input, tail) in steps {
        let mut args = vec!["set", "--global", "--stdin"];
        args.extend_from_slice(flags);
        args.push("SWITCHING");
        let (code, stdout, stderr) = d.var(&args, input);
        assert_eq!(code, Some(0), "{stderr}");
        assert!(stdout.ends_with(tail), "{stdout}");
    }

    // The listing: FORMAT for all, name and size for a File only.
    let (code, stdout, _) = d.plain(&["ls", "--global"]);
    assert_eq!(code, Some(0));
    let header = stdout.lines().next().unwrap();
    let words: Vec<&str> = header.split_whitespace().collect();
    assert_eq!(words[3..5], ["NAME", "FORMAT"], "{header}");
    assert_eq!(
        words[words.len() - 3..],
        ["SIZE", "FILE", "NAME"],
        "{header}"
    );
    let row = |name: &str| -> Vec<&str> {
        stdout
            .lines()
            .find(|l| l.split_whitespace().nth(3) == Some(name))
            .unwrap_or_else(|| panic!("no row for {name}: {stdout}"))
            .split_whitespace()
            .collect()
    };
    assert_eq!(row("ONE")[4..6], ["text", "yes"]);
    assert_eq!(row("ECHOED")[4..6], ["multiline", "yes"]);
    assert_eq!(row("KEYSTORE")[4..6], ["file", "yes"]);
    assert_eq!(row("CERT")[4..6], ["file", "no"]);
    assert_eq!(row("SWITCHING")[4..6], ["text", "yes"]);
    let keystore = row("KEYSTORE");
    assert_eq!(
        keystore[keystore.len() - 3..],
        ["48.0", "KiB", "release.jks"]
    );
    let noname = row("NONAME");
    assert_eq!(noname[noname.len() - 3..], ["0.1", "KiB", "-"]);
    // A Text or Multiline variable shows no size and no name, secured or not.
    for name in ["ONE", "ECHOED", "CRLF", "AT_MAX", "SWITCHING"] {
        let r = row(name);
        assert_eq!(r[r.len() - 2..], ["-", "-"], "{name}");
    }
    assert!(row("CERT").contains(&"expires"), "{stdout}");

    let (log, printed, dir) = d.stop();

    // What was stored, byte for byte.
    let stored = Stored::open(dir.path());
    assert!(stored.bytes("ONE") == b"token-123");
    assert!(stored.bytes("ECHOED") == b"token-123\n");
    assert_eq!(stored.get("ECHOED").format, ValueFormat::Multiline);
    // CRLF became LF and the byte order mark is gone.
    assert!(stored.bytes("CRLF") == b"line 1\nline 2\n");
    assert!(stored.bytes("KEY_NL") == key.as_bytes());
    assert!(stored.bytes("KEY_NO_NL") == key_no_nl.as_bytes());
    assert!(stored.bytes("BROKEN") == broken.as_bytes());
    assert!(stored.bytes("KEYSTORE") == all, "the keystore differs");
    let ks = stored.get("KEYSTORE");
    assert_eq!(ks.format, ValueFormat::File);
    assert_eq!(
        ks.file_name.as_ref().map(ToString::to_string).as_deref(),
        Some("release.jks")
    );
    assert!(ks.secured);
    assert!(stored.bytes("NONAME") == small);
    assert!(stored.get("NONAME").file_name.is_none());
    // A text file given as a file is kept exactly, CRLF included.
    assert!(stored.bytes("AS_FILE") == b"plain text\r\nwith CRLF\r\n");
    assert!(stored.bytes("AT_MAX") == "x".repeat(MAX_TEXT).as_bytes());
    assert!(
        stored
            .store
            .get_variable(
                &Target::Global,
                &VariableName::new("TOO_BIG").unwrap(),
                None
            )
            .unwrap()
            .is_none()
    );
    assert!(
        stored
            .store
            .get_variable(
                &Target::Global,
                &VariableName::new("OVER_MAX").unwrap(),
                None
            )
            .unwrap()
            .is_none()
    );
    assert!(
        stored
            .store
            .get_variable(
                &Target::Global,
                &VariableName::new("REFUSED").unwrap(),
                None
            )
            .unwrap()
            .is_none()
    );
    // The last format of the switching variable, and its versions.
    let sw = stored.get("SWITCHING");
    assert_eq!((sw.version, sw.format), (4, ValueFormat::Text));
    // Plain stays plain, in every format, when asked.
    assert!(!stored.get("CERT").secured);
    assert!(stored.get("OFF").secured);

    // The audit entries name the format and never the content.
    let audit = |name: &str| stored.audit(name).join(" | ");
    assert!(audit("ONE").contains("format=text"), "{}", audit("ONE"));
    assert!(audit("CRLF").contains("format=multiline"));
    assert!(
        audit("CRLF").contains("normalized=bom,crlf"),
        "{}",
        audit("CRLF")
    );
    assert!(
        audit("KEY_NL").contains("warnings=private-key"),
        "{}",
        audit("KEY_NL")
    );
    assert!(
        audit("KEY_NO_NL").contains("warnings=no-final-newline"),
        "{}",
        audit("KEY_NO_NL")
    );
    assert!(
        audit("BROKEN").contains("warnings=pem-invalid"),
        "{}",
        audit("BROKEN")
    );
    let ks_audit = audit("KEYSTORE");
    assert!(ks_audit.contains("format=file"), "{ks_audit}");
    assert!(ks_audit.contains("file_name=\"release.jks\""), "{ks_audit}");
    assert!(
        ks_audit.contains(&format!("bytes={MAX_FILE}")),
        "{ks_audit}"
    );
    // A name that looks like other fields stays inside its quotes.
    let events = stored.store.audit_events(500).unwrap();

    // No output, no log and no audit entry has a value, a file's content or its base64: these
    // are the values this test really stored (a token, a key body, a binary file).
    let all_b64 = Base64::encode_string(&all);
    for e in &events {
        for content in [
            "token-123",
            "AAAAAAAAAAAAAAAAAAAAAAAA",
            "line 1",
            &all_b64[..64],
        ] {
            assert!(!e.detail.contains(content), "content in the audit: {e:?}");
        }
    }
    for (what, haystack) in [("clients", &printed), ("daemon log", &log)] {
        assert!(!haystack.contains(MARKER), "{what}");
        assert!(!haystack.contains("token-123"), "{what}");
        assert!(!haystack.contains(&all_b64[..64]), "{what}");
        assert!(!haystack.contains("AAAAAAAAAAAAAAAAAAAAAAAA"), "{what}");
        assert!(!haystack.contains("line 1"), "{what}");
    }
}

/// Whether `n` appears as a whole number in `haystack`: not inside a longer run of digits, such
/// as the fraction of a log timestamp.
fn has_number(haystack: &str, n: &str) -> bool {
    haystack
        .split(|c: char| !c.is_ascii_digit())
        .any(|run| run == n)
}

/// A secured Text value's size and line count never appear: not in the answer to a set, not
/// in a listing, not in the daemon's log.
#[test]
fn no_size_of_a_secured_text_value_is_shown_sent_or_logged() {
    let mut d = Daemon::start();
    // A value of an unusual length, so that its size is recognisable in any output.
    let value = format!("{MARKER}-{}", "q".repeat(100));
    let size = value.len().to_string();
    let (code, stdout, stderr) = d.var(
        &["set", "--global", "--stdin", "SECRET_TEXT"],
        value.as_bytes(),
    );
    assert_eq!(code, Some(0), "{stderr}");
    let (code, listing, _) = d.plain(&["ls"]);
    assert_eq!(code, Some(0));
    for shown in [&stdout, &stderr, &listing] {
        assert!(!shown.contains(MARKER));
        assert!(!has_number(shown, &size), "the size is shown: {shown}");
        assert!(!shown.contains("byte") && !shown.contains("KiB") && !shown.contains("line"));
    }
    // The control protocol's answers carry no size either: the listing entry has none.
    let r = call(&d.socket, &Request::VarList(Selector::All)).unwrap();
    let listing = serafd::control::protocol::decode_list(&r.body).unwrap();
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].file_size, None);
    assert!(!has_number(&r.message, &size));
    // The log names the recovery key by its random id, whose hex digits can hold the size by
    // chance: only that id is taken out before the search.
    let id = d.recovery_id.clone();
    let (log, printed, _dir) = d.stop();
    assert!(!log.contains(MARKER), "{log}");
    let logged_id = format!("recovery_key={id}");
    assert_eq!(log.matches(&logged_id).count(), 1, "{log}");
    let log = log.replace(&logged_id, "");
    assert!(!has_number(&log, &size), "{log}");
    assert!(!printed.contains(MARKER));
}

#[test]
fn usage_errors_exit_2_say_what_to_do_and_never_need_a_daemon() {
    let run = |args: &[&str]| {
        let out = Command::new(BIN)
            .arg("var")
            .args(args)
            .args(["--socket", "/nonexistent/c.sock"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    // Multiline and file need --stdin, and the way out is named.
    for format in ["multiline", "file"] {
        let (code, stdout, stderr) = run(&["set", "--global", "--format", format, "K"]);
        assert_eq!((code, stdout.as_str()), (Some(2), ""), "{format}");
        assert!(
            stderr.contains(&format!("--format {format} needs --stdin"))
                && stderr.contains("< FILE"),
            "{stderr}"
        );
    }
    // A file name goes with the File format only.
    for args in [
        &["set", "--global", "--file-name", "a.jks", "K"][..],
        &["set", "--global", "--stdin", "--file-name", "a.jks", "K"],
        &[
            "set",
            "--global",
            "--stdin",
            "--format",
            "text",
            "--file-name",
            "a.jks",
            "K",
        ],
        &[
            "set",
            "--global",
            "--stdin",
            "--format",
            "multiline",
            "--file-name",
            "a.jks",
            "K",
        ],
    ] {
        let (code, _, stderr) = run(args);
        assert_eq!(code, Some(2), "{args:?}");
        assert!(
            stderr.ends_with(
                "A file name only goes with the File format. Remove the file name, or choose File."
            ),
            "{stderr}"
        );
    }
    // The file name rules, with the approved texts, before the daemon is asked.
    let long = "n".repeat(129);
    let base = [
        "set",
        "--global",
        "--stdin",
        "--format",
        "file",
        "--file-name",
    ];
    for (name, want) in [
        (
            "   ",
            "The file name is empty. Give a file name of 1 to 128 bytes, or leave it out.",
        ),
        (
            "dir/",
            "The file name is empty. Give a file name of 1 to 128 bytes, or leave it out.",
        ),
        (
            "a\tb",
            "The file name contains a hidden character. Rename the file and try again.",
        ),
        (
            "a\u{200b}b",
            "The file name contains a hidden character. Rename the file and try again.",
        ),
        (
            "..",
            "The file name cannot be \".\" or \"..\". Give the name of the file, such as release.jks.",
        ),
        (
            &long,
            "The file name is 129 bytes long. Give a file name of at most 128 bytes.",
        ),
    ] {
        let mut args = base.to_vec();
        args.extend([name, "K"]);
        let (code, _, stderr) = run(&args);
        assert_eq!(code, Some(2), "{name:?}");
        assert!(stderr.ends_with(want), "{name:?}: {stderr}");
    }
    // An unknown format.
    let (code, _, stderr) = run(&["set", "--global", "--stdin", "--format", "binary", "K"]);
    assert_eq!(code, Some(2));
    assert!(
        stderr.contains("unknown value format: choose text, multiline or file"),
        "{stderr}"
    );
    // The help names the new options.
    let out = Command::new(BIN)
        .args(["var", "set", "--help"])
        .output()
        .unwrap();
    let help = text(&out.stdout);
    assert!(
        help.contains("--format <FORMAT>") && help.contains("--file-name <NAME>"),
        "{help}"
    );
}

/// The daemon enforces the rules itself: a request that no client of this repository would
/// send gets the same texts.
#[test]
fn a_hand_made_request_gets_the_same_checks_from_the_daemon() {
    let d = Daemon::start();
    let set = |format, file_name: Option<&str>, value: &[u8]| {
        call(
            &d.socket,
            &Request::VarSet {
                target: Selector::Global,
                name: VariableName::new("HAND").unwrap(),
                secured: SecuredChoice::Keep,
                create: false,
                lifecycle: seraf_store::LifecycleChange::default(),
                format,
                file_name: file_name.map(str::to_owned),
                value: Zeroizing::new(value.to_vec()),
            },
        )
        .unwrap()
    };
    let good = Base64::encode_string(&[0_u8, 1, 2]);
    // Invalid base64, and text where a file was said.
    for bad in ["not base64!", "AAA", "AAEC\n", "plain text"] {
        let r = set(ValueFormat::File, None, bad.as_bytes());
        assert_eq!(r.status, Status::BadRequest, "{bad}");
        assert_eq!(
            r.message,
            "The file could not be read. Choose the file again."
        );
    }
    let r = set(ValueFormat::File, Some("a\tb"), good.as_bytes());
    assert_eq!(
        r.message,
        "The file name contains a hidden character. Rename the file and try again."
    );
    let r = set(ValueFormat::Text, Some("a.jks"), b"v");
    assert_eq!(
        r.message,
        "A file name only goes with the File format. Remove the file name, or choose File."
    );
    let r = set(ValueFormat::Text, None, b"a\nb");
    assert_eq!(
        r.message,
        "A Text value cannot contain a line break. Choose Multiline text for values with line breaks."
    );
    let r = set(ValueFormat::Multiline, None, b"a\0b");
    assert_eq!(
        r.message,
        "A value cannot contain a NUL character. Remove it, or choose File for binary content."
    );
    // Nothing was stored, and a good one is.
    let r = call(&d.socket, &Request::VarList(Selector::All)).unwrap();
    assert!(
        serafd::control::protocol::decode_list(&r.body)
            .unwrap()
            .entries
            .is_empty()
    );
    let r = set(ValueFormat::File, Some("x.p12"), good.as_bytes());
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    // A version 8 client is refused with the existing message.
    let mut raw = std::os::unix::net::UnixStream::connect(&d.socket).unwrap();
    raw.write_all(b"SRFC\x08\x01\0\0\0\0").unwrap();
    let resp = serafd::control::protocol::read_response(&mut raw).unwrap();
    assert_eq!(resp.status, Status::BadRequest);
    assert!(resp.message.contains("version 8"), "{}", resp.message);
    assert!(
        resp.message
            .contains("use the `serafd` command of the same version as the daemon"),
        "{}",
        resp.message
    );
}

/// A big regular file on standard input, read from an offset near its end, is not refused for
/// the size of the file: only what is left to read counts.
#[test]
fn standard_input_at_an_offset_near_the_end_of_a_large_file_is_read() {
    let mut d = Daemon::start();
    let mut big = vec![b'a'; 3 * MAX_TEXT];
    let tail = b"the-last-ten-bytes";
    big.extend_from_slice(tail);
    let offset = (big.len() - tail.len()) as u64;
    let (code, stdout, stderr) =
        d.var_from_offset(&["set", "--global", "--stdin", "TAIL"], &big, offset);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, "TAIL set in global: version 1 (secured, new)");
    // The same file from its start is refused, with no size made up.
    let (code, _, stderr) = d.var_from_offset(&["set", "--global", "--stdin", "HEAD"], &big, 0);
    assert_eq!(code, Some(1));
    assert!(stderr.ends_with("It is larger than that."), "{stderr}");
    let (_, _, dir) = d.stop();
    assert!(Stored::open(dir.path()).bytes("TAIL") == tail);
}

/// Replacing a value says, on standard error, what the new one loses: its format, or its file
/// name. Standard output stays the daemon's one line.
#[test]
fn replacing_a_value_says_when_the_format_or_the_file_name_is_lost() {
    let mut d = Daemon::start();
    let file = |d: &mut Daemon, extra: &[&str]| {
        let mut args = vec!["set", "--global", "--stdin", "--format", "file"];
        args.extend_from_slice(extra);
        args.push("KEEP");
        d.var(&args, &[1_u8, 2, 3])
    };
    // New: no earlier version, nothing to say.
    let (code, _, stderr) = file(&mut d, &["--file-name", "it's a $(x).p12"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("note:"), "{stderr}");
    // The same format without a name: the name is lost, and the command to keep it is quoted
    // for a shell. The format was asked for, so it is not mentioned.
    let (code, stdout, stderr) = file(&mut d, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, "KEEP set in global: version 2 (secured, file)");
    assert!(
        stderr.ends_with(
            "note: the file name 'it'\\''s a $(x).p12' was removed. To keep it, set the value again with: --stdin --format file --file-name 'it'\\''s a $(x).p12'"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("the format changed"), "{stderr}");
    // No format given: the format falls back to Text, and that is said (the file name is
    // not: the new value is not a file).
    let (code, stdout, stderr) = d.var(&["set", "--global", "--stdin", "KEEP"], b"plain");
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, "KEEP set in global: version 3 (secured)");
    assert!(
        stderr.ends_with(
            "note: the format changed from file to text. To keep it, set the value again with: --stdin --format file"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("file name"), "{stderr}");
    // Asked for: no note about the format.
    let (code, _, stderr) = d.var(
        &[
            "set",
            "--global",
            "--stdin",
            "--format",
            "multiline",
            "KEEP",
        ],
        b"a\nb",
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("note:"), "{stderr}");
    // The same format and a name that starts with a dash: the command that keeps it works.
    let (code, _, stderr) = file(&mut d, &["--file-name=-x"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("note:"), "{stderr}");
    let (code, _, stderr) = file(&mut d, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.ends_with(
            "note: the file name '-x' was removed. To keep it, set the value again with: --stdin --format file --file-name=-x"
        ),
        "{stderr}"
    );
    // A named file that changes format: the advice keeps the name too.
    let (code, _, stderr) = file(&mut d, &["--file-name", "my file.p12"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (code, _, stderr) = d.var(&["set", "--global", "--stdin", "KEEP"], b"plain");
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.ends_with(
            "note: the format changed from file to text. To keep it, set the value again with: --stdin --format file --file-name 'my file.p12'"
        ),
        "{stderr}"
    );
    // Following the advice, as a shell reads it, brings the format and the name back.
    let (_, options) = stderr.rsplit_once(" with: ").unwrap();
    let words = std::process::Command::new("sh")
        .args(["-c", &format!("printf '%s\\0' {options}")])
        .output()
        .unwrap();
    let words = String::from_utf8(words.stdout).unwrap();
    let mut args = vec!["set", "--global"];
    args.extend(words.split_terminator('\0'));
    args.push("KEEP");
    let (code, stdout, stderr) = d.var(&args, &[1_u8, 2, 3]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.ends_with("(secured, file)"), "{stdout}");
    let (_, listing, _) = d.var(&["ls"], b"");
    assert!(listing.contains("my file.p12"), "{listing}");
    // From Text to Multiline the cause is the line break, so no option is suggested.
    let (code, _, stderr) = d.var(&["set", "--global", "--stdin", "ONE"], b"a");
    assert_eq!(code, Some(0), "{stderr}");
    let (code, _, stderr) = d.var(&["set", "--global", "--stdin", "ONE"], b"b\n");
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.ends_with("because the value has a line break. To keep text, set the value again without the line break."),
        "{stderr}"
    );
}

/// A value with a carriage return that is not part of a CRLF is stored as it is, and said so
/// when no format was asked for.
#[test]
fn a_lone_carriage_return_is_said_when_no_format_was_asked_for() {
    let mut d = Daemon::start();
    let note = "note: the value contains a carriage return that is not part of a Windows line ending. It was kept. If you did not intend it, check how the value was made.";
    let (code, _, stderr) = d.var(&["set", "--global", "--stdin", "CR"], b"a\rb");
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.lines().any(|l| l == note), "{stderr}");
    // A CRLF is normalized, and says that and not this.
    let (code, _, stderr) = d.var(&["set", "--global", "--stdin", "CRLF"], b"a\r\nb\r\n");
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("carriage return"), "{stderr}");
    assert!(
        stderr.contains("Windows line endings were changed"),
        "{stderr}"
    );
    // A format that was asked for is not questioned.
    let (code, _, stderr) = d.var(
        &["set", "--global", "--stdin", "--format", "multiline", "CR2"],
        b"a\rb",
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("carriage return"), "{stderr}");
    // A Windows file with a final newline: the advice removes both characters.
    let (code, _, stderr) = d.var(&["set", "--global", "--stdin", "WIN"], b"token\r\n");
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.contains("tr -d '\\r\\n' < file"), "{stderr}");
}

/// When the value could not be saved, no note says that something was stored or kept.
#[test]
fn a_failed_set_prints_no_note_about_what_was_stored() {
    use std::io::{BufRead, BufReader, Read};
    let d = Daemon::start();
    let mut child = Command::new(BIN)
        .args(["var", "set", "--global", "--stdin", "GONE"])
        .args(["--socket", d.socket_s()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    // The plan line comes after the daemon was asked and before the value is read.
    let mut plan = String::new();
    stderr.read_line(&mut plan).unwrap();
    assert!(plan.contains("GONE"), "{plan}");
    let _stopped = d.stop();
    // Both notes about the input apply to this value.
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"a\rb\n").unwrap();
    drop(stdin);
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    assert_ne!(child.wait().unwrap().code(), Some(0), "{rest}");
    assert!(!rest.is_empty());
    assert!(!rest.contains("note:"), "{rest}");
}
