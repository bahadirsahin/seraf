//! Test: released `seraf` and `serafd` programs against the current ones.
//!
//! Only the runner API between the two programs matters (`seraf-proto`: API revision 1, with
//! `MIN_CLIENT_API_REVISION` and `MIN_SERVER_API_REVISION` both 1, checked from the header
//! `seraf-api-revision` in `serafd/src/api/layer.rs`). The `serafd` command and its server are
//! always the same version, so a "server of version V" is the `serafd` program of V, run with
//! its own `serve`, `init`, `unseal`, `var`, `identity`, `rule` and `token` commands.
//!
//! Every test uses real processes only (no in-process server), so both sides are treated the
//! same. The programs come from the folder named by `SERAF_VERSIONS_DIR`:
//! `current/{seraf,serafd}`, `0.4.1/{seraf,serafd}` and `0.5.0/{seraf,serafd}`. Released
//! `serafd` programs exist only for Linux; `scripts/version-tests.sh` builds, downloads and
//! checks them (against `versions.txt`) and runs these tests.
//!
//! The tests are `#[ignore]`d, so `cargo nextest run` does not need the programs. Run with
//! `--ignored`, a missing variable or program is a failure, never a skip.
//!
//! `init` and `unseal` need a terminal; they run under the `script` program, as in `tty.rs`.
//!
//! Assertions never print a token, a key, a passphrase or a value: they compare with `==` and
//! use fixed messages. The only program text that is printed is the standard error of `seraf`
//! (by design, ADR 0019, it holds no value or token) and the log of `serafd serve`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::manual_assert_eq,
    clippy::similar_names
)]

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// The same helper as the `serafd` tests: no server outlives the test process.
#[path = "../../serafd/tests/common/mod.rs"]
mod common;
use common::{Served, Watched};

const PASSPHRASE: &str = "a long enough test passphrase for the version tests";
const REPO: &str = "web";
const TEXT_VALUE: &[u8] = b"plain-text-value-0001";
const MULTI_VALUE: &[u8] =
    b"-----BEGIN TEST DATA-----\nline two\n  indented line\n\nlast line\n-----END TEST DATA-----\n";
/// Not text: NUL, high bytes, CR LF and a marker.
const FILE_VALUE: &[u8] = b"version-file-marker\0\xff\x80\r\n\x01 end";
const NOTE_VALUE: &[u8] = b"note-marker-for-operators-only";
const NOTE_TEXT: &[u8] = b"operators-note-marker-8472 do not show to runners";
/// How long a wait for a state change may last. It matters only when something is wrong.
const PATIENCE: u64 = 90;
/// How long the variable that expires during the test lives.
const SOON_LIFE: u64 = 20;
const PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// An assertion that names the pair. The message is fixed: no value is ever printed.
macro_rules! chk {
    ($ok:expr, $who:expr, $($fmt:tt)+) => {
        assert!($ok, "{}: {}", $who, format!($($fmt)+))
    };
}

/// Which build of the two programs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Build {
    Current,
    V041,
    V050,
}

impl Build {
    fn dir(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::V041 => "0.4.1",
            Self::V050 => "0.5.0",
        }
    }

    /// What `--version` prints after the program name.
    fn version(self) -> &'static str {
        match self {
            Self::Current => env!("CARGO_PKG_VERSION"),
            other => other.dir(),
        }
    }

    fn program(self, name: &str) -> PathBuf {
        let dir = std::env::var_os("SERAF_VERSIONS_DIR")
            .expect("SERAF_VERSIONS_DIR is not set: run scripts/version-tests.sh");
        let path = PathBuf::from(dir).join(self.dir()).join(name);
        assert!(path.is_file(), "missing program: {}", path.display());
        path
    }

    fn seraf(self) -> PathBuf {
        self.program("seraf")
    }

    fn serafd(self) -> PathBuf {
        self.program("serafd")
    }

    /// Both programs report the version this build stands for, so a wrong folder cannot pass.
    fn check_versions(self) {
        for name in ["seraf", "serafd"] {
            let out = run(&self.program(name), &["--version"], &[], b"");
            let want = format!("{name} {}", self.version());
            assert!(
                out.out().trim() == want,
                "{name} in `{}` is not version {}",
                self.dir(),
                self.version()
            );
        }
    }

    /// `serve --enroll-limit` and `--enroll-limit-per-source` came with 0.5.0. Version 0.4.1 has
    /// fixed limits: 10 a minute in all and 3 a minute from one address, burst 3.
    fn has_enroll_limit_options(self) -> bool {
        self != Self::V041
    }

    /// `var note` (ADR 0028) came with 0.5.0.
    fn has_notes(self) -> bool {
        self != Self::V041
    }
}

// ---------------------------------------------------------------------------------------------
// Processes

/// What a program did.
struct Out {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn snip(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).chars().take(400).collect()
}

impl Out {
    fn err(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    fn out(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Success, or a failure that shows the exit code and the standard error of a `seraf`
    /// command.
    fn ok(&self, what: &str) -> &Self {
        let err = snip(&self.stderr);
        assert!(
            self.code == 0,
            "{what}: exit code {}; stderr: {err}",
            self.code
        );
        self
    }

    /// Success, with no program text in the failure message (for `serafd` commands, whose
    /// output can hold a token or a key).
    fn ok_quiet(&self, what: &str) -> &Self {
        assert!(self.code == 0, "{what}: exit code {}", self.code);
        self
    }

    /// The exit code, and a standard error that is not empty.
    fn fails(&self, code: i32, what: &str) -> &Self {
        let err = snip(&self.stderr);
        assert!(
            self.code == code,
            "{what}: expected exit code {code}, got {}; stderr: {err}",
            self.code
        );
        assert!(
            !self.stderr.is_empty(),
            "{what}: the failure has no message"
        );
        self
    }

    /// The standard error mentions `word` (any case).
    fn says(&self, word: &str, what: &str) -> &Self {
        let err = snip(&self.stderr);
        let found = self.err().to_lowercase().contains(&word.to_lowercase());
        assert!(
            found,
            "{what}: the message does not say `{word}`; stderr: {err}"
        );
        self
    }
}

fn run(bin: &Path, args: &[&str], envs: &[(&str, &str)], stdin: &[u8]) -> Out {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .env("PATH", PATH)
        .env("HOME", std::env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let data = stdin.to_vec();
    // A thread, so that a program that does not read cannot block the test.
    let writer = std::thread::spawn(move || {
        let _ = input.write_all(&data);
    });
    let output = child.wait_with_output().unwrap();
    let _ = writer.join();
    Out {
        code: output.status.code().unwrap_or(-1),
        stdout: output.stdout,
        stderr: output.stderr,
    }
}

/// A program under a pseudo-terminal, driven by waiting for a prompt and typing a line.
struct Dialog {
    child: Child,
    stdin: std::process::ChildStdin,
    rx: mpsc::Receiver<u8>,
    shown: Vec<u8>,
    pos: usize,
}

impl Drop for Dialog {
    /// A failed `expect` leaves no `serafd init` or `unseal` behind.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Dialog {
    /// `script -qec 'CMD ARGS' /dev/null` (the Linux form; the released `serafd` runs only there).
    fn start(bin: &Path, args: &[&str]) -> Self {
        let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let line = std::iter::once(bin.to_str().unwrap())
            .chain(args.iter().copied())
            .map(quote)
            .collect::<Vec<_>>()
            .join(" ");
        let mut child = Command::new("script")
            .args(["-qec", &line, "/dev/null"])
            .env_clear()
            .env("PATH", PATH)
            .env("HOME", std::env::temp_dir())
            .env("TERM", "dumb")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the `script` program (util-linux or bsdutils) is needed for init and unseal");
        let stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel::<u8>();
        std::thread::spawn(move || {
            let mut byte = [0_u8; 1];
            while stdout.read(&mut byte).is_ok_and(|n| n == 1) && tx.send(byte[0]).is_ok() {}
        });
        Self {
            child,
            stdin,
            rx,
            shown: Vec::new(),
            pos: 0,
        }
    }

    fn drain(&mut self, wait: Duration) {
        if let Ok(b) = self.rx.recv_timeout(wait) {
            self.shown.push(b);
        }
        while let Ok(b) = self.rx.try_recv() {
            self.shown.push(b);
        }
    }

    /// Waits until the terminal has shown `text` (after what was already matched).
    /// A failure does not print the terminal: it can hold a recovery key.
    fn expect(&mut self, text: &str) {
        let end = Instant::now() + Duration::from_secs(120);
        loop {
            let hay = &self.shown[self.pos..];
            if let Some(at) = hay.windows(text.len()).position(|w| w == text.as_bytes()) {
                self.pos += at + text.len();
                return;
            }
            assert!(Instant::now() < end, "the terminal never showed `{text}`");
            self.drain(Duration::from_millis(50));
        }
    }

    fn send(&mut self, line: &str) {
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    /// The recovery key on the sheet: the only line of 14 hyphen-separated groups.
    fn recovery_key(&self) -> String {
        let text = String::from_utf8_lossy(&self.shown).into_owned();
        let is_key = |l: &&str| {
            l.split('-').count() == 14 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        };
        let line = text.lines().map(str::trim).find(is_key);
        line.expect("the recovery key sheet has the key").to_owned()
    }

    /// Whether the program ended with success.
    fn finish(mut self) -> bool {
        let end = Instant::now() + Duration::from_secs(120);
        loop {
            self.drain(Duration::from_millis(50));
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.success();
            }
            assert!(Instant::now() < end, "the terminal program did not finish");
        }
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn eventually(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// An RFC 3339 UTC time `secs` from now, as `var set --expires` takes it.
fn utc_in(secs: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + secs;
    let days = i64::try_from(now / 86_400).unwrap();
    let rem = now % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (h, m, s) = (rem / 3600, rem % 3600 / 60, rem % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

// ---------------------------------------------------------------------------------------------
// The server: a real `serafd serve` with its own data folder and control socket

struct Server {
    build: Build,
    dir: tempfile::TempDir,
    port: u16,
    child: Option<Served>,
    pin: String,
}

impl Drop for Server {
    /// Also when a test panics: no `serafd serve` is left running.
    fn drop(&mut self) {
        self.stop();
    }
}

impl Server {
    fn socket(&self) -> PathBuf {
        self.dir.path().join("run/control.sock")
    }

    fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// Starts `serve` (sealed, or uninitialized the first time) and waits until it answers.
    /// An `Err` holds the server's log: the port may have been taken meanwhile.
    fn spawn(&mut self) -> Result<(), String> {
        let listen = self.addr();
        let db = self.dir.path().join("data/seraf.db");
        let socket = self.socket();
        let mut args = vec!["serve", "--db", db.to_str().unwrap()];
        args.extend(["--socket", socket.to_str().unwrap(), "--listen", &listen]);
        args.extend(["--server-name", "127.0.0.1"]);
        if self.build.has_enroll_limit_options() {
            // Several runners enroll from one address within a minute.
            args.extend(["--enroll-limit", "600", "--enroll-limit-per-source", "60"]);
        }
        let log_path = self.dir.path().join("serve.log");
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .unwrap();
        let child = Command::new(self.build.serafd())
            .args(&args)
            .env_clear()
            .env("PATH", PATH)
            .env("HOME", self.dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn_watched();
        self.child = Some(child);
        let end = Instant::now() + Duration::from_secs(PATIENCE);
        loop {
            if self.admin(&["health"], b"").code == 0 {
                return Ok(());
            }
            let exited = self.child.as_mut().unwrap().try_wait().unwrap();
            if exited.is_some() || Instant::now() > end {
                // The log of `serve` never holds a secret or a value (`--log-level` says so).
                let text = fs::read_to_string(&log_path).unwrap_or_default();
                let skip = text.len().saturating_sub(2000);
                let tail = String::from_utf8_lossy(&text.as_bytes()[skip..]).into_owned();
                return Err(format!("serafd serve did not come up; its log: {tail}"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
        let end = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > end {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// A `serafd` client command; `--socket` goes last (clap takes options after arguments).
    fn admin(&self, args: &[&str], stdin: &[u8]) -> Out {
        let socket = self.socket();
        let mut all: Vec<&str> = args.to_vec();
        all.extend(["--socket", socket.to_str().unwrap()]);
        run(
            &self.build.serafd(),
            &all,
            &[("HOME", self.dir.path().to_str().unwrap())],
            stdin,
        )
    }

    /// An initialized and unsealed server with its own data folder.
    fn new(build: Build) -> Self {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["data", "run"] {
            let p = dir.path().join(sub);
            fs::create_dir(&p).unwrap();
            fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        }
        let mut server = Self {
            build,
            dir,
            port: 0,
            child: None,
            pin: String::new(),
        };
        // A port that was free a moment ago may be taken: try another one.
        let mut last = String::new();
        for _ in 0..5 {
            server.port = free_port();
            match server.spawn() {
                Ok(()) => break,
                Err(log) => {
                    server.stop();
                    last = log;
                }
            }
        }
        assert!(server.child.is_some(), "{last}");
        let socket = server.socket();
        let mut init = Dialog::start(
            &build.serafd(),
            &["init", "--socket", socket.to_str().unwrap()],
        );
        init.expect("New unseal passphrase: ");
        init.send(PASSPHRASE);
        init.expect("Repeat passphrase: ");
        init.send(PASSPHRASE);
        init.expect("Press Enter when you have saved it.");
        let key = init.recovery_key();
        init.send("");
        init.expect("Type the recovery key to confirm");
        init.send(&key);
        assert!(init.finish(), "serafd init succeeds");
        server.wait_listening();
        let shown = server.admin(&["ca", "show"], b"");
        shown.ok_quiet("ca show");
        let text = shown.out();
        let pin = text.split_whitespace().find(|w| w.starts_with("sha256:"));
        pin.expect("`ca show` prints the pin as sha256:HEX")
            .clone_into(&mut server.pin);
        server
    }

    /// The runner API listens only while the store is unsealed.
    fn wait_listening(&self) {
        let addr = self.addr();
        eventually("the runner API listens", PATIENCE, || {
            TcpStream::connect(&addr).is_ok()
        });
    }

    /// Stops the server and starts it again: sealed.
    fn restart_sealed(&mut self) {
        self.stop();
        self.spawn().unwrap_or_else(|log| panic!("{log}"));
    }

    fn unseal(&self) {
        let socket = self.socket();
        let mut d = Dialog::start(
            &self.build.serafd(),
            &["unseal", "--socket", socket.to_str().unwrap()],
        );
        d.expect("Unseal passphrase: ");
        d.send(PASSPHRASE);
        assert!(d.finish(), "serafd unseal succeeds");
        self.wait_listening();
    }

    fn set_var(&self, name: &str, extra: &[&str], value: &[u8]) {
        let mut args = vec!["var", "set", "--repo", REPO, "--create", "--stdin"];
        // Plain text unless the caller says otherwise.
        if !extra.contains(&"--secured") {
            args.push("--plain");
        }
        if !extra.contains(&"--format") {
            args.extend(["--format", "text"]);
        }
        args.extend(extra);
        args.push(name);
        self.admin(&args, value).ok_quiet("var set");
    }

    /// A pending runner identity that may read the repository, and its one-time token.
    fn token_for(&self, who: &str) -> String {
        self.admin(&["identity", "add", who], b"")
            .ok_quiet("identity add");
        self.admin(&["rule", "add", who, "--repo", REPO, "--any-env"], b"")
            .ok_quiet("rule add");
        let out = self.admin(&["token", "create", "--quiet", who], b"");
        out.ok_quiet("token create");
        out.out().trim().to_owned()
    }
}

// ---------------------------------------------------------------------------------------------
// The runner: a configuration folder and the CLI that uses it

struct Runner {
    dir: tempfile::TempDir,
}

impl Runner {
    fn config(&self) -> PathBuf {
        self.dir.path().join("config")
    }

    /// `seraf --config-dir D --repo web --no-env ARGS`, by the program of `cli`.
    fn seraf(&self, cli: Build, args: &[&str], envs: &[(&str, &str)]) -> Out {
        let config = self.config();
        let mut all = vec![
            "--config-dir",
            config.to_str().unwrap(),
            "--repo",
            REPO,
            "--no-env",
        ];
        all.extend(args);
        run(&cli.seraf(), &all, envs, b"")
    }

    fn get(&self, cli: Build, name: &str) -> Out {
        self.seraf(cli, &["get", name], &[])
    }

    /// Enrolls a new machine with `cli`.
    fn enroll(cli: Build, server: &Server, token: &str) -> (Self, Out) {
        let runner = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        let out = enroll_into(cli, server, &runner.config(), token);
        (runner, out)
    }

    /// The names `seraf ls --json` shows, with their formats.
    fn listed(&self, cli: Build) -> Vec<(String, String)> {
        let out = self.seraf(cli, &["ls", "--json"], &[]);
        out.ok("ls --json");
        assert!(!contains(&out.stdout, NOTE_TEXT), "no note in ls");
        let value: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("ls --json is JSON");
        let field = |o: &serde_json::Value, k: &str| o[k].as_str().unwrap().to_owned();
        let mut names: Vec<_> = value
            .as_array()
            .expect("ls --json is an array")
            .iter()
            .map(|o| (field(o, "name"), field(o, "format")))
            .collect();
        names.sort();
        names
    }
}

/// `seraf enroll` with the token on standard input. A server that limits enrollments (0.4.1 has
/// fixed limits: burst 3) is waited for.
fn enroll_into(cli: Build, server: &Server, config: &Path, token: &str) -> Out {
    let addr = server.addr();
    let config = config.to_str().unwrap();
    let args = [
        "--config-dir",
        config,
        "enroll",
        "--server",
        &addr,
        "--ca-pin",
        &server.pin,
        "--token-stdin",
    ];
    let mut tries = 0;
    loop {
        let out = run(&cli.seraf(), &args, &[], format!("{token}\n").as_bytes());
        tries += 1;
        if out.code == 4 && out.err().contains("enrollment attempts") && tries < 5 {
            std::thread::sleep(Duration::from_secs(21));
            continue;
        }
        return out;
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn base64(bytes: &[u8]) -> String {
    use base64ct::{Base64, Encoding};
    Base64::encode_string(bytes)
}

/// The values of every read command, with `cli` on the machine of `runner`.
#[rustfmt::skip]
fn check_reads(runner: &Runner, cli: Build, who: &str) {
    let get = |name: &str| {
        let out = runner.get(cli, name);
        out.ok(who);
        out.stdout
    };
    chk!(get("TEXT_VAR") == TEXT_VALUE, who, "the text value is exact");
    chk!(get("MULTI_VAR") == MULTI_VALUE, who, "the multiline value is exact");
    chk!(get("FILE_VAR") == FILE_VALUE, who, "the file value is the original bytes");
    chk!(get("NOTE_VAR") == NOTE_VALUE, who, "the variable has its own value, not the note");
    // --base64: the stored text of a file value.
    let out = runner.seraf(cli, &["get", "FILE_VAR", "--base64"], &[]);
    out.ok(who);
    chk!(out.stdout == base64(FILE_VALUE).as_bytes(), who, "--base64 is the stored text");
    // --to-file: mode 0600, exact bytes, nothing on standard output.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("out.p12");
    let out = runner.seraf(
        cli,
        &["get", "FILE_VAR", "--to-file", path.to_str().unwrap()],
        &[],
    );
    out.ok(who);
    chk!(out.stdout.is_empty(), who, "--to-file writes nothing to stdout");
    chk!(fs::read(&path).unwrap() == FILE_VALUE, who, "--to-file bytes");
    let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&path).unwrap().permissions());
    chk!(mode & 0o777 == 0o600, who, "--to-file mode is 0600");
}

/// `seraf run` with and without `--only`, the file value's `NAME_FILE`, an exit code.
#[rustfmt::skip]
fn check_run(runner: &Runner, cli: Build, who: &str) {
    let out_dir = tempfile::tempdir().unwrap();
    let envs = [("OUT", out_dir.path().to_str().unwrap())];
    let script = r#"
printf %s "$TEXT_VAR" > "$OUT/text"
printf %s "$MULTI_VAR" > "$OUT/multi"
cp "$FILE_VAR_FILE" "$OUT/file"
stat -c %a "$FILE_VAR_FILE" > "$OUT/mode"
printf %s "$FILE_VAR_FILE" > "$OUT/path"
if [ "${FILE_VAR+set}" = set ]; then echo set > "$OUT/filevar"; fi
"#;
    let only = [
        "run",
        "--only",
        "TEXT_VAR,MULTI_VAR,FILE_VAR",
        "--",
        "sh",
        "-c",
        script,
    ];
    runner.seraf(cli, &only, &envs).ok(who);
    let read = |n: &str| fs::read(out_dir.path().join(n)).unwrap();
    chk!(read("text") == TEXT_VALUE, who, "run sets the text value");
    chk!(read("multi") == MULTI_VALUE, who, "run sets the multiline value");
    chk!(read("file") == FILE_VALUE, who, "run writes the file value");
    chk!(read("mode") == b"600\n", who, "the run file has mode 0600");
    let path = String::from_utf8(read("path")).unwrap();
    let ext = Path::new(&path).extension();
    chk!(ext.is_some_and(|e| e.eq_ignore_ascii_case("p12")), who, "the file keeps its extension");
    chk!(!Path::new(&path).exists(), who, "the run file is removed afterwards");
    chk!(!out_dir.path().join("filevar").exists(), who, "NAME is not set for a file value");
    // Without --only: everything the machine can read, and no note.
    let all = ["run", "--", "sh", "-c", "env > \"$OUT/env\""];
    runner.seraf(cli, &all, &envs).ok(who);
    chk!(contains(&read("env"), b"TEXT_VAR=plain-text-value-0001"), who, "run without --only");
    chk!(!contains(&read("env"), NOTE_TEXT), who, "the note never reaches the command");
    // The command's own exit code, and a name that does not exist (nothing is started).
    let seven = runner.seraf(cli, &["run", "--", "sh", "-c", "exit 7"], &[]);
    chk!(seven.code == 7, who, "run returns the command's exit code");
    let missing = runner.seraf(cli, &["run", "--only", "NO_SUCH_VAR", "--", "true"], &[]);
    missing.fails(2, who).says("not found", who);
}

/// `seraf export` and `seraf status`.
#[rustfmt::skip]
fn check_export_and_status(runner: &Runner, cli: Build, server: Build, who: &str) {
    let out = runner.seraf(
        cli,
        &[
            "export",
            "--only",
            "TEXT_VAR,MULTI_VAR",
            "--include-secured",
        ],
        &[],
    );
    out.ok(who);
    chk!(contains(&out.stdout, b"export TEXT_VAR='plain-text-value-0001'"), who, "export text");
    let mut multi = b"export MULTI_VAR='".to_vec();
    multi.extend_from_slice(MULTI_VALUE);
    multi.push(b'\'');
    chk!(contains(&out.stdout, &multi), who, "export has the multiline value");
    // JSON; secured and file values are left out unless asked for.
    let out = runner.seraf(cli, &["export", "--format", "json"], &[]);
    out.ok(who);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    chk!(json["TEXT_VAR"] == "plain-text-value-0001", who, "json has the plain value");
    chk!(json.get("MULTI_VAR").is_none(), who, "a secured value needs --include-secured");
    chk!(json.get("FILE_VAR").is_none(), who, "export leaves file values out");
    chk!(json.get("NOTE_VAR").is_some(), who, "a variable with a note is exported");
    let out = runner.seraf(
        cli,
        &["export", "--format", "json", "--include-secured"],
        &[],
    );
    out.ok(who);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let multi = std::str::from_utf8(MULTI_VALUE).unwrap();
    chk!(json["MULTI_VAR"] == multi, who, "json multiline value");
    chk!(json.get("FILE_VAR").is_none(), who, "file values stay out with --include-secured");
    chk!(!contains(&out.stdout, NOTE_TEXT), who, "no note in the export");

    let out = runner.seraf(cli, &["status"], &[]);
    out.ok(who);
    let text = out.out();
    chk!(text.contains(server.version()), who, "status shows the server version");
    chk!(text.contains(cli.version()), who, "status shows the CLI version");
    chk!(!contains(&out.stdout, NOTE_TEXT), who, "no note in the status");
}

// ---------------------------------------------------------------------------------------------
// The scenario of one pair

#[rustfmt::skip]
fn scenario(cli: Build, server_build: Build) {
    assert!(
        !nix::unistd::geteuid().is_root(),
        "run the tests as an ordinary user: as root, enroll needs --owner and a root-only folder"
    );
    // The CLI that shares a configuration folder with `cli`: the current one for a released CLI
    // (a runner whose CLI is upgraded), the released one for the current CLI (rolled back).
    let other = if cli == Build::Current {
        server_build
    } else {
        Build::Current
    };
    for build in [cli, server_build, other] {
        build.check_versions();
    }
    let who = &format!("cli {} / server {}", cli.dir(), server_build.dir());
    let mut server = Server::new(server_build);

    // --- variables of the server -----------------------------------------------------------
    let multi = ["--secured", "--format", "multiline"];
    server.set_var("TEXT_VAR", &[], TEXT_VALUE);
    server.set_var("MULTI_VAR", &multi, MULTI_VALUE);
    server.set_var(
        "FILE_VAR",
        &[
            "--secured",
            "--format",
            "file",
            "--file-name",
            "keystore.p12",
        ],
        FILE_VALUE,
    );
    server.set_var("NOTE_VAR", &[], NOTE_VALUE);
    if server_build.has_notes() {
        let note = server.admin(
            &["var", "note", "set", "--repo", REPO, "NOTE_VAR"],
            NOTE_TEXT,
        );
        note.ok_quiet("var note set");
    }
    server.set_var("OFF_VAR", &["--disabled"], b"off-value");
    // Far from expiring, whatever the speed of the machine: it must stay readable.
    server.set_var("LATER_VAR", &["--expires", "365d"], b"later");
    let names = [
        "FILE_VAR:file",
        "LATER_VAR:text",
        "MULTI_VAR:multiline",
        "NOTE_VAR:text",
        "TEXT_VAR:text",
    ];
    let expected: Vec<(String, String)> = names
        .iter()
        .map(|n| {
            n.split_once(':')
                .map(|(a, b)| (a.to_owned(), b.to_owned()))
                .unwrap()
        })
        .collect();

    // --- enrollment -------------------------------------------------------------------------
    let token_a = server.token_for("runner-a");
    // A token with a changed character is found on the machine, before it is sent or spent.
    let mut mistyped = token_a.clone().into_bytes();
    let last = mistyped.len() - 1;
    mistyped[last] = if mistyped[last] == b'A' { b'B' } else { b'A' };
    let bad_dir = tempfile::tempdir().unwrap();
    let mistyped = String::from_utf8(mistyped).unwrap();
    let out = enroll_into(cli, &server, &bad_dir.path().join("config"), &mistyped);
    chk!(out.code != 0 && !out.stderr.is_empty(), who, "a mistyped token is refused");
    chk!(!contains(&out.stderr, token_a.as_bytes()), who, "the message does not repeat the token");

    let (a, out) = Runner::enroll(cli, &server, &token_a);
    out.ok(who);
    for name in ["ca.pem", "client.toml", "credentials.pem"] {
        chk!(a.config().join(name).is_file(), who, "enroll writes {name}");
    }
    // The token is used: a second enrollment with it is refused (exit 3, readable message).
    let (_spent, out) = Runner::enroll(cli, &server, &token_a);
    out.fails(3, who).says("token", who);
    chk!(!contains(&out.stderr, token_a.as_bytes()), who, "no token in the message");

    // --- reads ------------------------------------------------------------------------------
    chk!(a.listed(cli) == expected, who, "ls shows the readable variables and their formats");
    // A disabled variable is "not found" for a runner, and so is a name that does not exist.
    a.get(cli, "OFF_VAR").fails(2, who).says("not found", who);
    let out = a.get(cli, "NO_SUCH_VAR");
    out.fails(2, who).says("not found", who);
    chk!(out.stdout.is_empty(), who, "a failed get prints no value");
    // A repository the runner has no rule for: refused as a whole.
    let config = a.config();
    let args = [
        "--config-dir",
        config.to_str().unwrap(),
        "--repo",
        "other-repo",
        "--no-env",
        "get",
        "TEXT_VAR",
    ];
    let out = run(&cli.seraf(), &args, &[], b"");
    out.fails(3, who).says("no access", who);
    chk!(out.stdout.is_empty(), who, "a refused get prints no value");
    check_reads(&a, cli, who);
    check_run(&a, cli, who);
    check_export_and_status(&a, cli, server_build, who);

    // --- renewal ----------------------------------------------------------------------------
    let before = fs::read(a.config().join("credentials.pem")).unwrap();
    a.seraf(cli, &["renew", "--force"], &[]).ok(who);
    chk!(fs::read(a.config().join("credentials.pem")).unwrap() != before, who, "renew --force");
    check_reads(&a, cli, who);

    // --- a configuration folder used by the other CLI version -----------------------------
    // Upgrade or rollback of the CLI on a runner. The files are the same; so is the server.
    check_reads(&a, other, who);
    a.seraf(other, &["renew", "--force"], &[]).ok(who);
    check_reads(&a, cli, who);
    check_run(&a, other, who);
    let token_b = server.token_for("runner-b");
    let (b, out) = Runner::enroll(other, &server, &token_b);
    out.ok(who);
    check_reads(&b, other, who);
    check_reads(&b, cli, who);
    check_export_and_status(&b, cli, server_build, who);
    chk!(b.listed(cli) == expected, who, "ls with the other CLI's enrollment");

    // --- restart: sealed, then unsealed -----------------------------------------------------
    server.restart_sealed();
    // The runner API listens only while unsealed: the runner gets "unavailable" (exit 4) and a
    // message, without a value.
    let out = a.get(cli, "TEXT_VAR");
    out.fails(4, who);
    chk!(out.stdout.is_empty(), who, "a sealed server gives no value");
    server.unseal();
    eventually("a runner reads again after the unseal", PATIENCE, || {
        a.get(cli, "TEXT_VAR").code == 0
    });
    check_reads(&a, cli, who);
    check_reads(&b, other, who);

    // --- what the operator switches off or lets expire ---------------------------------------
    let switch = |verb: &str| {
        server
            .admin(&["var", verb, "--repo", REPO, "OFF_VAR"], b"")
            .ok_quiet(verb);
    };
    for reader in [cli, other] {
        a.get(reader, "OFF_VAR").fails(2, who);
    }
    switch("enable");
    eventually("an enabled variable is readable", PATIENCE, || {
        a.get(cli, "OFF_VAR").code == 0
    });
    chk!(a.get(other, "OFF_VAR").stdout == b"off-value", who, "enabled for both CLIs");
    switch("disable");
    eventually("a disabled variable is gone", PATIENCE, || {
        a.get(cli, "OFF_VAR").code == 2
    });
    a.get(other, "OFF_VAR").fails(2, who).says("not found", who);
    // A variable with a short life: not found afterwards, the same for both CLIs, gone from `ls`.
    // That it existed is checked on the server's side, which lists it as expired.
    let soon = utc_in(SOON_LIFE);
    server.set_var("SOON_VAR", &["--expires", &soon], b"soon");
    eventually("an expired variable is gone", PATIENCE + SOON_LIFE, || {
        a.get(cli, "SOON_VAR").code == 2
    });
    let expired = server.admin(&["var", "ls", "--expired"], b"");
    chk!(contains(&expired.stdout, b"SOON_VAR"), who, "the server lists the variable as expired");
    for reader in [cli, other] {
        a.get(reader, "SOON_VAR")
            .fails(2, who)
            .says("not found", who);
        chk!(a.listed(reader) == expected, who, "ls shows no expired or disabled variable");
    }

    // --- revoke -------------------------------------------------------------------------------
    server
        .admin(&["identity", "revoke", "runner-a"], b"")
        .ok_quiet("identity revoke");
    eventually("a revoked identity is refused", PATIENCE, || {
        a.get(cli, "TEXT_VAR").code == 3
    });
    a.get(cli, "TEXT_VAR").fails(3, who).says("revoked", who);
    a.get(other, "TEXT_VAR").fails(3, who);
    // Another identity is not affected.
    b.get(cli, "TEXT_VAR").ok(who);
}

// ---------------------------------------------------------------------------------------------
// One test per pair, so that a failure names it

macro_rules! pairs {
    ($($name:ident: $cli:ident, $server:ident;)*) => {$(
        #[test]
        #[ignore = "needs released programs: run scripts/version-tests.sh (Linux only)"]
        fn $name() {
            scenario(Build::$cli, Build::$server);
        }
    )*
    const PAIRS: &[(Build, Build)] = &[$((Build::$cli, Build::$server)),*];
    };
}

pairs! {
    cli_0_4_1_against_current_server: V041, Current;
    cli_0_5_0_against_current_server: V050, Current;
    current_cli_against_server_0_4_1: Current, V041;
    current_cli_against_server_0_5_0: Current, V050;
    // The control: the scenario itself is right when both sides are the current build.
    current_cli_against_current_server: Current, Current;
}

/// Not ignored: the data file that the script and these tests share is well formed.
#[test]
fn the_versions_file_is_well_formed() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/versions.txt");
    let text = fs::read_to_string(path).unwrap();
    let mut seen = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let f: Vec<&str> = line.split_whitespace().collect();
        assert!(f.len() == 4, "four columns: version program arch sha256");
        assert!(["seraf", "serafd"].contains(&f[1]), "a known program");
        assert!(
            ["aarch64", "x86_64"].contains(&f[2]),
            "a known architecture"
        );
        let lower_hex = f[3]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        assert!(f[3].len() == 64 && lower_hex, "a lower-case SHA-256");
        assert!(!seen.contains(&(f[0], f[1], f[2])), "no entry twice");
        seen.push((f[0], f[1], f[2]));
    }
    // Both directions are tested for every release in the file, and nothing else is.
    let listed: BTreeSet<&str> = seen.iter().map(|s| s.0).collect();
    let as_cli = PAIRS.iter().filter(|p| p.1 == Build::Current);
    let as_server = PAIRS.iter().filter(|p| p.0 == Build::Current);
    let released = |b: &Build| *b != Build::Current;
    let clis: BTreeSet<&str> = as_cli
        .map(|p| p.0)
        .filter(released)
        .map(Build::dir)
        .collect();
    let servers: BTreeSet<&str> = as_server
        .map(|p| p.1)
        .filter(released)
        .map(Build::dir)
        .collect();
    assert!(
        !listed.is_empty() && listed == clis && listed == servers,
        "a pair of tests for each release"
    );
    for version in &listed {
        for program in ["seraf", "serafd"] {
            for arch in ["aarch64", "x86_64"] {
                let listed = seen.contains(&(*version, program, arch));
                assert!(
                    listed,
                    "versions.txt lists every program and architecture the tests use"
                );
            }
        }
    }
}
