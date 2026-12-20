//! `cargo xtask fuzz-ci` (`src/fuzz_ci.rs`) and the cases of the selftest of `scripts/fuzz-ci.sh`.
//!
//! Every case runs the Rust command in a sandbox and compares what it did (exit code, stdout,
//! stderr, calls to fakes, files under `tmp/`) with `xtask/tests/expected/fuzz-ci/GROUP.txt`. Those
//! files were written from the bash script `scripts/fuzz-ci.sh` (under bash 5 and bash 3.2, which
//! agreed with the Rust command on every case) before the script was deleted, except for the one
//! text design 7.4 changes: the usage line names `cargo xtask fuzz-ci`. To change what the command
//! does, change the case and the saved text together, in one reviewed diff.
//!
//! A case with `unrecorded` is not saved: its text or code depends on the machine (the files of the
//! real repository, or what `tar` says about a broken archive); only its own checks run.
//!
//! Real git calls are not logged, and neither are real `tar`, `sed` ... : only the fakes
//! (`mktemp`, `curl`, `rustup`, `cargo`) are, so every check in the code has a case that makes it fail.

#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use xtask::scratch::Scratch;

use crate::parity::{self, Case, Observed};
use crate::sandbox::Sandbox;
use crate::{XTASK, repo_root};

const NIGHTLY: &str = "nightly-2026-12-16";
const MANIFEST_BODY: &str = "date = \"2026-12-16\"\n[pkg.rust]\nversion = \"1.100.0-nightly\"\n";
const RUSTC_VV: &str = "rustc 1.100.0-nightly (abc 2026-12-15)\nbinary: rustc\ncommit-hash: abc\nhost: x86_64-unknown-linux-gnu\nrelease: 1.100.0-nightly\n";

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .fold(String::new(), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        })
}

/// Whichever of the two checksum tools this machine has (the script takes `sha256sum` first).
fn sha_tool() -> &'static str {
    let path = std::env::var_os("PATH").unwrap_or_default();
    if std::env::split_paths(&path).any(|d| d.join("sha256sum").is_file()) {
        "sha256sum"
    } else {
        "shasum"
    }
}

fn tools() -> Vec<&'static str> {
    vec![
        "bash",
        "dirname",
        "awk",
        "sort",
        "grep",
        "sed",
        "tr",
        "uniq",
        "comm",
        "wc",
        "cut",
        "tar",
        "gzip", // GNU tar runs it for a .tgz
        "cat",
        "cp",
        "mkdir",
        "chmod",
        sha_tool(),
    ]
}

// ---- fakes and files in the sandbox ----------------------------------------------------------------

fn put(s: &Sandbox, rel: &str, content: &str) {
    let path = s.work().join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn put_exec(s: &Sandbox, rel: &str, content: &str) {
    put(s, rel, content);
    fs::set_permissions(s.work().join(rel), fs::Permissions::from_mode(0o755)).unwrap();
}

/// A file the fakes read (the sandbox's `fakes/` folder is not compared as files).
fn fake_data(s: &Sandbox, name: &str, content: &[u8]) {
    fs::write(s.root().join("fakes").join(name), content).unwrap();
}

fn fake_script(s: &Sandbox, name: &str, body: &str) {
    let path = s.root().join("bin").join(name);
    let _ = fs::remove_file(&path);
    fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

const CODE: &str = r#"code() { if [ -f "$SANDBOX_FAKES/$1" ]; then cat "$SANDBOX_FAKES/$1"; else echo "$2"; fi; }
"#;

/// The four programs the install commands start. They log their calls (arguments in brackets), and a
/// folder name is made the same on every run, so that the two sides can be compared.
fn install_fakes(s: &Sandbox) {
    fake_script(
        s,
        "mktemp",
        &format!(
            r#"printf 'mktemp [%s] [%s]\n' "$1" "$2" >> "$SANDBOX_CALLS"
{CODE}c=$(code mktemp.code 0)
[ "$c" = 0 ] || exit "$c"
[ "$1" = -d ] || exit 64
d="${{2%XXXXXX}}AAAAAA"
mkdir -m 700 "$d" || exit 1
printf '%s\n' "$d"
"#
        ),
    );
    fake_script(
        s,
        "curl",
        &format!(
            r#"{{ printf 'curl'; for a in "$@"; do printf ' [%s]' "$a"; done; printf '\n'; }} >> "$SANDBOX_CALLS"
{CODE}out=; prev=
for a in "$@"; do [ "$prev" = -o ] && out=$a; prev=$a; done
c=$(code curl.code 0)
[ "$c" = 0 ] || exit "$c"
cp "$SANDBOX_FAKES/curl.body" "$out"
"#
        ),
    );
    fake_script(
        s,
        "rustup",
        &format!(
            r#"{{ printf 'rustup'; for a in "$@"; do printf ' [%s]' "$a"; done; printf ' toolchain=%s in %s\n' "${{RUSTUP_TOOLCHAIN:-}}" "$PWD"; }} >> "$SANDBOX_CALLS"
{CODE}case "$1" in
  toolchain) exit "$(code rustup.install.code 0)" ;;
esac
exit 99
"#
        ),
    );
    // The repository's own toolchain, asked for the host triple. A `rustup run` has no fake branch,
    // so it would fail the step, and it would show in the log.
    fake_script(
        s,
        "rustc",
        &format!(
            r#"{{ printf 'rustc'; for a in "$@"; do printf ' [%s]' "$a"; done; printf ' toolchain=%s in %s\n' "${{RUSTUP_TOOLCHAIN:-}}" "$PWD"; }} >> "$SANDBOX_CALLS"
{CODE}cat "$SANDBOX_FAKES/rustc.out"
exit "$(code rustc.code 0)"
"#
        ),
    );
    fake_script(
        s,
        "cargo",
        &format!(
            r#"{{ printf 'cargo'; for a in "$@"; do printf ' [%s]' "$a"; done; printf ' in %s\n' "$PWD"; }} >> "$SANDBOX_CALLS"
{CODE}case "$1" in
  install) exit "$(code cargo.install.code 0)" ;;
  fuzz) cat "$SANDBOX_FAKES/cargo.fuzz.out" 2>/dev/null; exit "$(code cargo.fuzz.code 0)" ;;
  build) mkdir -p target/xtask/debug; cp "$SANDBOX_FAKES/xtask" target/xtask/debug/xtask; chmod 755 target/xtask/debug/xtask; exit 0 ;;
esac
exit 99
"#
        ),
    );
}

// ---- cases -----------------------------------------------------------------------------------------

type Step = Box<dyn Fn(&Sandbox)>;
type Check = Box<dyn Fn(&Observed)>;

struct Fc {
    name: String,
    /// `NAME=value`, in the order they are given to `env`.
    env: Vec<String>,
    /// The arguments after `fuzz-ci`.
    args: Vec<String>,
    /// Files of the real repository to copy into the sandbox's checkout.
    files: Vec<&'static str>,
    setup: Vec<Step>,
    check: Vec<Check>,
    record: bool,
    /// What a real tool says on stderr is not part of the case (it is not compared or saved).
    loose_stderr: bool,
}

impl Fc {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            env: Vec::new(),
            args: Vec::new(),
            files: Vec::new(),
            setup: Vec::new(),
            check: Vec::new(),
            record: true,
            loose_stderr: false,
        }
    }
    fn env(mut self, assignment: &str) -> Self {
        self.env.push(assignment.to_owned());
        self
    }
    /// Remove an assignment made earlier (a default of the group).
    fn without(mut self, name: &str) -> Self {
        let prefix = format!("{name}=");
        self.env.retain(|e| !e.starts_with(&prefix));
        self
    }
    fn args(mut self, args: &[&str]) -> Self {
        self.args.extend(args.iter().map(|a| (*a).to_owned()));
        self
    }
    fn files(mut self, files: &[&'static str]) -> Self {
        self.files.extend(files);
        self
    }
    fn setup(mut self, f: impl Fn(&Sandbox) + 'static) -> Self {
        self.setup.push(Box::new(f));
        self
    }
    fn check(mut self, f: impl Fn(&Observed) + 'static) -> Self {
        self.check.push(Box::new(f));
        self
    }
    fn unrecorded(mut self) -> Self {
        self.record = false;
        self
    }
    fn loose_stderr(mut self) -> Self {
        self.loose_stderr = true;
        self
    }
    fn exits(self, code: i32) -> Self {
        let name = self.name.clone();
        self.check(move |o| assert_eq!(o.code, code, "{name}: exit code"))
    }
}

fn argv(case: &Fc) -> Vec<String> {
    let mut argv = vec!["env".to_owned()];
    argv.extend(case.env.iter().cloned());
    argv.push(XTASK.to_owned());
    argv.push("fuzz-ci".to_owned());
    argv.extend(case.args.iter().cloned());
    argv
}

fn observe(case: &Fc) -> Observed {
    let tools = tools();
    let setup = |s: &Sandbox| {
        for step in &case.setup {
            step(s);
        }
    };
    let pc = Case {
        tools: &tools,
        files: &case.files,
        setup: &setup,
        stdin: "",
        a: &[],
        b: &[],
    };
    let argv = argv(case);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut observed = parity::observe_side(&pc, &argv);
    if case.loose_stderr {
        observed.stderr.clear();
    }
    observed
}

/// Text for a log or an expected file: printable ASCII and newlines as they are, the rest escaped.
fn show(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '\n' | ' '..='~' => out.push(c),
            '\t' => out.push_str("\\t"),
            c => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
        }
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push_str("\n\\ no newline at end\n");
    }
    out
}

/// What a case did, as saved: the exit code, both streams, the calls to fakes, and the files under
/// `tmp/` (where the cases put every file that the code writes). Not the modes: they depend on `umask`.
fn render(name: &str, o: &Observed) -> String {
    let mut text = format!("=== {name} ===\nexit: {}\n", o.code);
    let _ = write!(text, "--- stdout\n{}", show(&o.stdout));
    let _ = write!(text, "--- stderr\n{}", show(&o.stderr));
    text.push_str("--- calls\n");
    for call in &o.calls {
        let _ = writeln!(text, "{call}");
    }
    text.push_str("--- files\n");
    for (path, (_, content)) in &o.files {
        if !path.starts_with("tmp/") {
            continue;
        }
        match content {
            None => {
                let _ = writeln!(text, "{path}/");
            }
            Some(bytes) if std::str::from_utf8(bytes).is_ok() => {
                let _ = write!(text, "{path}:\n{}", show(bytes));
            }
            Some(_) => {
                let _ = writeln!(text, "{path}: (binary)");
            }
        }
    }
    text
}

fn expected_path(group: &str) -> PathBuf {
    repo_root().join(format!("xtask/tests/expected/fuzz-ci/{group}.txt"))
}

/// The saved sections by case name.
fn sections(text: &str) -> BTreeMap<String, String> {
    let mut sections = BTreeMap::new();
    for part in text.split("=== ").skip(1) {
        let (name, _) = part.split_once(" ===\n").expect("a section header");
        sections.insert(name.to_owned(), format!("=== {part}"));
    }
    sections
}

/// Run every case of a group: its own checks, and the saved result.
fn check_group(group: &str, cases: &[Fc]) {
    let mut problems = Vec::new();
    let saved = fs::read_to_string(expected_path(group)).unwrap_or_default();
    let saved = sections(&saved);
    let mut seen = std::collections::BTreeSet::new();
    for case in cases {
        assert!(
            seen.insert(case.name.clone()),
            "case named twice: {}",
            case.name
        );
        let rust = observe(case);
        for check in &case.check {
            check(&rust);
        }
        if !case.record {
            continue;
        }
        let got = render(&case.name, &rust);
        if saved.get(&case.name).map(String::as_str) != Some(got.as_str()) {
            problems.push(format!(
                "{}: the saved result differs:\n--- got\n{got}\n--- saved\n{}",
                case.name,
                saved.get(&case.name).map_or("(none)", String::as_str)
            ));
        }
    }
    let recorded: Vec<&str> = cases
        .iter()
        .filter(|c| c.record)
        .map(|c| c.name.as_str())
        .collect();
    for name in saved.keys() {
        if !recorded.contains(&name.as_str()) {
            problems.push(format!("{name}: saved, but no such case"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n\n"));
}

// ---- checks that every case of a kind has ----------------------------------------------------------

fn out_text(o: &Observed) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn never_in_output(o: &Observed, hostile: &str) {
    assert!(
        !out_text(o).contains(hostile),
        "{hostile} was printed: {}",
        out_text(o)
    );
    for (path, (_, content)) in &o.files {
        if path.starts_with("tmp/gh-") {
            let text = String::from_utf8_lossy(content.as_deref().unwrap_or_default()).into_owned();
            assert!(!text.contains(hostile), "{hostile} in {path}");
        }
    }
}

fn no_calls(o: &Observed) {
    assert_eq!(o.calls, Vec::<String>::new());
}

fn no_toolchain_call(o: &Observed) {
    for call in &o.calls {
        assert!(
            !call.starts_with("rustup") && !call.starts_with("cargo"),
            "the toolchain was started too early: {call}"
        );
    }
}

fn errors_only_on_stdout(o: &Observed) {
    assert_eq!(String::from_utf8_lossy(&o.stderr), "", "nothing on stderr");
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        assert!(
            !line.contains("::error::") || line.starts_with("::error::"),
            "{line}"
        );
    }
}

// ---- seconds ---------------------------------------------------------------------------------------

fn seconds_case(name: &str, input: &str) -> Fc {
    Fc::new(name)
        .env(&format!("FUZZ_SECONDS_INPUT={input}"))
        .args(&["seconds"])
}

#[test]
fn seconds() {
    let mut cases = vec![
        seconds_case("seconds default", "").exits(0),
        Fc::new("seconds unset").args(&["seconds"]).exits(0),
        Fc::new("seconds extra arguments are ignored")
            .env("FUZZ_SECONDS_INPUT=45")
            .args(&["seconds", "extra"])
            .exits(0),
        seconds_case("seconds into the step output", "45")
            .env("GITHUB_OUTPUT={root}/tmp/gh-output")
            .setup(|s| fs::write(s.root().join("tmp/gh-output"), "old=1\n").unwrap())
            .exits(0),
    ];
    for v in ["10", "300", "3600", "1234"] {
        cases.push(seconds_case(&format!("seconds {v}"), v).exits(0));
    }
    let bad = [
        "0",
        "9",
        "3601",
        "99999",
        "007",
        "05",
        "0100",
        "08",
        "-5",
        "1e3",
        "abc",
        "30 ",
        " 30",
        "3.5",
        "0x20",
        "30\nX",
        "30x",
        "300; id",
        "$(id)",
        "+30",
        "30\n",
        "\u{663}\u{660}",
        "00",
        "10000",
        "-",
        " ",
    ];
    for v in bad {
        cases.push(
            seconds_case(
                &format!("seconds bad [{}]", show(v.as_bytes()).trim_end()),
                v,
            )
            .exits(1)
            .check(errors_only_on_stdout),
        );
    }
    // The input is the one value a person can set; it never reaches a message.
    for hostile in [
        "::error::pwn",
        "::warning::pwn",
        "pwn\n::error::x",
        "##[error]pwn",
    ] {
        cases.push(
            seconds_case(
                &format!(
                    "seconds not echoed [{}]",
                    show(hostile.as_bytes()).trim_end()
                ),
                hostile,
            )
            .exits(1)
            .check(|o| never_in_output(o, "pwn")),
        );
    }
    check_group("seconds", &cases);
}

// ---- usage -----------------------------------------------------------------------------------------

#[test]
fn usage() {
    let mut cases = vec![
        Fc::new("usage no command")
            .exits(2)
            .check(errors_only_on_stdout),
    ];
    for command in [
        "frobnicate",
        "Seconds",
        "--help",
        "-h",
        "",
        "seconds2",
        "run2",
        "install",
    ] {
        cases.push(
            Fc::new(format!("usage unknown [{command}]"))
                .args(&[command])
                .exits(2)
                .check(errors_only_on_stdout),
        );
    }
    // What a person types is not printed back.
    cases.push(
        Fc::new("usage hostile command")
            .args(&["::error::pwn"])
            .exits(2)
            .check(|o| never_in_output(o, "pwn")),
    );
    check_group("usage", &cases);
}

// ---- matrix ----------------------------------------------------------------------------------------

const BINS: &str = "[package]\nname = \"x\"\n[[bin]]\nname = \"aa\"\npath = \"a.rs\"\n[[bin]]\nname = \"bb_c\"\npath = \"b.rs\"\n[profile.release]\nname = \"not_a_bin\"\n";

fn workflow(matrix_lines: &str) -> String {
    format!("jobs:\n  f:\n    strategy:\n      matrix:\n{matrix_lines}\n")
}

fn matrix_case(name: &str, workflow_text: &str, manifest: &str) -> Fc {
    let (wf, manifest) = (workflow_text.to_owned(), manifest.to_owned());
    Fc::new(name)
        .env("FUZZ_WORKFLOW={work}/wf.yml")
        .env("FUZZ_CARGO_TOML={work}/Cargo.toml")
        .args(&["matrix"])
        .setup(move |s| {
            put(s, "wf.yml", &wf);
            put(s, "Cargo.toml", &manifest);
        })
}

#[test]
fn matrix() {
    let t = |list: &str| workflow(&format!("        target: [{list}]"));
    let cases = vec![
        matrix_case("matrix equal", &t("aa, bb_c"), BINS).exits(0),
        matrix_case("matrix order does not matter", &t("bb_c, aa"), BINS).exits(0),
        matrix_case("matrix extra in workflow", &t("aa, bb_c, extra"), BINS).exits(1),
        matrix_case("matrix missing in workflow", &t("aa"), BINS).exits(1),
        matrix_case("matrix duplicate", &t("aa, aa, bb_c"), BINS).exits(1),
        matrix_case(
            "matrix exclude",
            &workflow("        target: [aa, bb_c]\n        exclude:\n          - target: aa"),
            BINS,
        )
        .exits(1),
        matrix_case(
            "matrix include",
            &workflow("        target: [aa, bb_c]\n        include:\n          - target: zz"),
            BINS,
        )
        .exits(1),
        matrix_case(
            "matrix exclude with no indent",
            &workflow("        target: [aa, bb_c]\nexclude:"),
            BINS,
        )
        .exits(1),
        matrix_case(
            "matrix comment is not an include",
            &workflow("        target: [aa, bb_c]\n        # include: only a comment"),
            BINS,
        )
        .exits(0),
        matrix_case(
            "matrix include with a space before the colon is not one",
            &workflow("        target: [aa, bb_c]\n        include : x"),
            BINS,
        )
        .exits(0),
        // FINDING 2 (design section 11): the message about the matrix line is lost inside $( ), so
        // the check ends with 1 and prints nothing. Kept as it was; see `finding_2_...` below.
        matrix_case("matrix no line", &workflow("        other: 1"), BINS)
            .exits(1)
            .check(|o| assert!(o.stdout.is_empty() && o.stderr.is_empty())),
        matrix_case(
            "matrix two lines",
            &workflow("        target: [aa]\n        target: [bb_c]"),
            BINS,
        )
        .exits(1)
        .check(|o| assert!(o.stdout.is_empty() && o.stderr.is_empty())),
        matrix_case("matrix no space after the colon", &workflow("        target:[aa, bb_c]"), BINS)
            .exits(1),
        matrix_case("matrix capital letter in the list", &workflow("        target: [Aa, bb_c]"), BINS)
            .exits(1),
        matrix_case("matrix no indent", &workflow("target: [aa, bb_c]"), BINS).exits(1),
        matrix_case("matrix no bins", &t("aa, bb_c"), "").exits(1),
        matrix_case("matrix bins only in other tables", &t("aa"), "[package]\nname = \"aa\"\n[profile.release]\nname = \"aa\"\n")
            .exits(1),
        // Forms of the same list
        matrix_case("matrix tab indent and trailing blanks", &workflow("\t\ttarget: [aa, bb_c] \t "), BINS).exits(0),
        matrix_case("matrix blanks inside the list", &t(" aa ,bb_c  "), BINS).exits(0),
        matrix_case("matrix crlf in the workflow", &t("aa, bb_c").replace('\n', "\r\n"), BINS).exits(0),
        matrix_case("matrix empty name in the list", &t("aa, bb_c, "), BINS).exits(1),
        matrix_case("matrix empty names twice", &t("aa,,, bb_c"), BINS).exits(1),
        matrix_case("matrix name without spaces around the equals", &t("aa, bb_c"), "[[bin]]\nname=\"aa\"\n[[bin]]\nname = \"bb_c\"   \n").exits(0),
        matrix_case("matrix table header with a suffix still starts a bin", &t("aa"), "[[bin]]x\nname = \"aa\"\n").exits(0),
        matrix_case("matrix name after another table is not a bin", &t("aa"), "[[bin]]\nname = \"aa\"\n[features]\nname = \"zz\"\n").exits(0),
        matrix_case("matrix a trailing comment stays in the name", &t("aa"), "[[bin]]\nname = \"aa\" # c\n").exits(1),
        matrix_case("matrix crlf in the manifest", &t("aa"), "[[bin]]\r\nname = \"aa\"\r\n").exits(1),
        matrix_case("matrix duplicate bin in the manifest", &t("aa"), "[[bin]]\nname = \"aa\"\n[[bin]]\nname = \"aa\"\n").exits(1),
        matrix_case("matrix odd names are made safe in the message", &t("aa"), "[[bin]]\nname = \"aa\"\n[[bin]]\nname = \"A-b2::error::pwn\"\n[[bin]]\nname = \"\u{e9}\"\n")
            .exits(1),
        matrix_case("matrix no final newline", t("aa").trim_end(), "[[bin]]\nname = \"aa\"").exits(0),
        matrix_case("matrix nine targets", &t("a_a, b_b, c_c, d_d, e_e, f_f, g_g, h_h, i_i"), "[[bin]]\nname = \"a_a\"\n[[bin]]\nname = \"b_b\"\n[[bin]]\nname = \"c_c\"\n[[bin]]\nname = \"d_d\"\n[[bin]]\nname = \"e_e\"\n[[bin]]\nname = \"f_f\"\n[[bin]]\nname = \"g_g\"\n[[bin]]\nname = \"h_h\"\n[[bin]]\nname = \"i_i\"\n").exits(0),
        // The real files agree. Not saved: they change when a target is added.
        Fc::new("matrix real files")
            .files(&[".github/workflows/fuzz.yml", "fuzz/Cargo.toml"])
            .args(&["matrix"])
            .unrecorded()
            .check(|o| {
                assert_eq!(o.code, 0, "{}", out_text(o));
                let text = String::from_utf8_lossy(&o.stdout).into_owned();
                assert!(text.starts_with("the matrix lists the ") && text.ends_with(" targets of fuzz/Cargo.toml\n"), "{text}");
            }),
    ];
    check_group("matrix", &cases);
}

// ---- toolchain -------------------------------------------------------------------------------------

fn toolchain_text(channel: &str) -> String {
    format!("[toolchain]\nchannel = \"{channel}\"\nprofile = \"minimal\"\n")
}

fn toolchain_case(name: &str, file: &str, date: &str) -> Fc {
    let file = file.to_owned();
    Fc::new(name)
        .env("FUZZ_TOOLCHAIN_FILE={work}/tc.toml")
        .env(&format!("FUZZ_NIGHTLY_DATE={date}"))
        .args(&["toolchain"])
        .setup(move |s| put(s, "tc.toml", &file))
}

#[test]
fn toolchain() {
    let ok = toolchain_text(NIGHTLY);
    let mut cases = vec![
        toolchain_case("toolchain equal", &ok, "2026-12-16").exits(0),
        toolchain_case("toolchain into the step output", &ok, "2026-12-16")
            .env("GITHUB_OUTPUT={root}/tmp/gh-output")
            .exits(0),
        toolchain_case("toolchain date differs", &ok, "2026-12-17").exits(1),
        toolchain_case("toolchain bad pinned date", &ok, "latest").exits(1),
        toolchain_case("toolchain no pinned date", &ok, "").exits(1),
        toolchain_case("toolchain pinned date with a day too few", &ok, "2026-12-1").exits(1),
        toolchain_case(
            "toolchain no channel line",
            "[toolchain]\nprofile = \"minimal\"\n",
            "2026-12-16",
        )
        .exits(1),
        toolchain_case("toolchain empty file", "", "2026-12-16").exits(1),
        toolchain_case(
            "toolchain two channel lines",
            &format!("{ok}channel = \"{NIGHTLY}\"\n"),
            "2026-12-16",
        )
        .exits(1),
        toolchain_case(
            "toolchain blanks around the equals and after the quote",
            &format!("channel   =   \"{NIGHTLY}\"  \t\n"),
            "2026-12-16",
        )
        .exits(0),
        toolchain_case(
            "toolchain no spaces around the equals",
            &format!("channel=\"{NIGHTLY}\"\n"),
            "2026-12-16",
        )
        .exits(0),
        toolchain_case("toolchain crlf", &ok.replace('\n', "\r\n"), "2026-12-16").exits(0),
        toolchain_case(
            "toolchain comment after the channel",
            &format!("channel = \"{NIGHTLY}\" # now\n"),
            "2026-12-16",
        )
        .exits(1),
        toolchain_case(
            "toolchain no final newline",
            &format!("channel = \"{NIGHTLY}\""),
            "2026-12-16",
        )
        .exits(0),
        // Whatever a person writes into a file is not printed back.
        toolchain_case(
            "toolchain hostile channel",
            &toolchain_text("::error::pwn"),
            "2026-12-16",
        )
        .exits(1)
        .check(|o| never_in_output(o, "pwn")),
        toolchain_case("toolchain hostile pinned date", &ok, "::error::pwn")
            .exits(1)
            .check(|o| never_in_output(o, "pwn")),
        // The real files agree. Not saved: the date moves.
        Fc::new("toolchain real files")
            .files(&["fuzz/rust-toolchain.toml"])
            .args(&["toolchain"])
            .unrecorded()
            .env(&format!("FUZZ_NIGHTLY_DATE={}", pinned_date()))
            .check(|o| {
                assert_eq!(o.code, 0, "{}", out_text(o));
                assert!(String::from_utf8_lossy(&o.stdout).starts_with("toolchain=nightly-"));
            }),
    ];
    for channel in [
        "nightly",
        "stable",
        "nightly-2026-12-1",
        "nightly-2026-12-16x",
        "1.85",
        "",
        "Nightly-2026-12-16",
    ] {
        cases.push(
            toolchain_case(
                &format!("toolchain bad channel [{channel}]"),
                &toolchain_text(channel),
                "2026-12-16",
            )
            .exits(1),
        );
    }
    check_group("toolchain", &cases);
}

/// `FUZZ_NIGHTLY_DATE` of the real workflow.
fn pinned_date() -> String {
    let text = fs::read_to_string(repo_root().join(".github/workflows/fuzz.yml")).unwrap();
    text.lines()
        .find_map(|l| l.strip_prefix("  FUZZ_NIGHTLY_DATE: \"")?.strip_suffix('"'))
        .expect("FUZZ_NIGHTLY_DATE in fuzz.yml")
        .to_owned()
}

// ---- install-nightly -------------------------------------------------------------------------------

fn nightly_pin() -> String {
    sha256_hex(MANIFEST_BODY.as_bytes())
}

/// Where rustup leaves the update hash of the default case (`HOME` of the sandbox).
fn hash_path(s: &Sandbox) -> PathBuf {
    s.root().join(format!(
        "home/.rustup/update-hashes/{NIGHTLY}-x86_64-unknown-linux-gnu"
    ))
}

/// A run of `install-nightly` that works, step by step; each case changes one thing.
fn nightly_case(name: &str) -> Fc {
    Fc::new(name)
        .env("FUZZ_TOOLCHAIN_FILE={work}/tc.toml")
        .env("FUZZ_NIGHTLY_DATE=2026-12-16")
        .env(&format!("FUZZ_NIGHTLY_MANIFEST_SHA256={}", nightly_pin()))
        .env("RUNNER_TEMP={root}/tmp/rt")
        .args(&["install-nightly"])
        .setup(|s| {
            put(s, "tc.toml", &toolchain_text(NIGHTLY));
            put(
                s,
                "rust-toolchain.toml",
                "[toolchain]\nchannel = \"1.100.1\"\n",
            );
            fs::create_dir(s.root().join("tmp/rt")).unwrap();
            install_fakes(s);
            fake_data(s, "curl.body", MANIFEST_BODY.as_bytes());
            fake_data(s, "rustc.out", RUSTC_VV.as_bytes());
            fs::create_dir_all(hash_path(s).parent().unwrap()).unwrap();
            fs::write(hash_path(s), format!("{}\n", &nightly_pin()[..20])).unwrap();
        })
}

/// The manifest the fake downloads is `body`, and the pin is that of `body`.
fn manifest_body(case: Fc, body: &'static str) -> Fc {
    case.env(&format!(
        "FUZZ_NIGHTLY_MANIFEST_SHA256={}",
        sha256_hex(body.as_bytes())
    ))
    .setup(move |s| {
        fake_data(s, "curl.body", body.as_bytes());
        fs::write(hash_path(s), &sha256_hex(body.as_bytes())[..20]).unwrap();
    })
}

/// What rustup left in the update hash file.
fn update_hash(case: Fc, content: impl Fn(&str) -> String + 'static) -> Fc {
    case.setup(move |s| fs::write(hash_path(s), content(&nightly_pin())).unwrap())
}

fn rustc_says(case: Fc, output: &'static str) -> Fc {
    case.setup(move |s| fake_data(s, "rustc.out", output.as_bytes()))
}

fn fake_code(case: Fc, file: &'static str, code: &'static str) -> Fc {
    case.setup(move |s| fake_data(s, file, code.as_bytes()))
}

#[test]
fn install_nightly() {
    let cases = vec![
        nightly_case("nightly works").exits(0),
        // The home of rustup comes from RUSTUP_HOME, or else from HOME.
        nightly_case("nightly works with RUSTUP_HOME")
            .env("RUSTUP_HOME={root}/rh")
            .setup(|s| {
                let from = hash_path(s);
                let to = s.root().join(format!(
                    "rh/update-hashes/{NIGHTLY}-x86_64-unknown-linux-gnu"
                ));
                fs::create_dir_all(to.parent().unwrap()).unwrap();
                fs::rename(from, to).unwrap();
            })
            .exits(0),
        nightly_case("nightly hash only under HOME is not found with RUSTUP_HOME")
            .env("RUSTUP_HOME={root}/rh")
            .exits(1),
        update_hash(
            nightly_case("nightly update hash with a final newline and blanks"),
            |p| format!(" {}\t\r\n\x0b", &p[..20]),
        )
        .exits(0),
        // No call of rustup or cargo before the checks of what is installed.
        nightly_case("nightly bad channel in the toolchain file")
            .setup(|s| put(s, "tc.toml", &toolchain_text("nightly")))
            .exits(1)
            .check(no_calls),
        nightly_case("nightly pinned date differs")
            .env("FUZZ_NIGHTLY_DATE=2026-12-17")
            .exits(1)
            .check(no_calls),
        nightly_case("nightly runner temp unset")
            .without("RUNNER_TEMP")
            .exits(1)
            .check(no_calls),
        nightly_case("nightly runner temp empty")
            .env("RUNNER_TEMP=")
            .exits(1)
            .check(no_calls),
        nightly_case("nightly runner temp is not a folder")
            .env("RUNNER_TEMP={root}/tmp/none")
            .exits(1)
            .check(no_calls),
        fake_code(nightly_case("nightly download fails"), "curl.code", "22")
            .exits(1)
            .check(no_toolchain_call),
        nightly_case("nightly pin is empty")
            .env("FUZZ_NIGHTLY_MANIFEST_SHA256=")
            .exits(1)
            .check(no_toolchain_call),
        nightly_case("nightly pin has upper case")
            .env(&format!(
                "FUZZ_NIGHTLY_MANIFEST_SHA256={}",
                nightly_pin().to_uppercase()
            ))
            .exits(1)
            .check(no_toolchain_call),
        nightly_case("nightly pin is one digit short")
            .env(&format!(
                "FUZZ_NIGHTLY_MANIFEST_SHA256={}",
                &nightly_pin()[..63]
            ))
            .exits(1)
            .check(no_toolchain_call),
        nightly_case("nightly pin is one digit too long")
            .env(&format!("FUZZ_NIGHTLY_MANIFEST_SHA256={}0", nightly_pin()))
            .exits(1)
            .check(no_toolchain_call),
        nightly_case("nightly hostile pin")
            .env("FUZZ_NIGHTLY_MANIFEST_SHA256=::error::pwn")
            .exits(1)
            .check(no_toolchain_call)
            .check(|o| never_in_output(o, "pwn")),
        nightly_case("nightly manifest does not match the pin")
            .env(&format!("FUZZ_NIGHTLY_MANIFEST_SHA256={}", "0".repeat(64)))
            .exits(1)
            .check(no_toolchain_call),
        manifest_body(
            nightly_case("nightly manifest lacks the date line"),
            "[pkg.rust]\nversion = \"1\"\n",
        )
        .exits(1)
        .check(no_toolchain_call),
        manifest_body(
            nightly_case("nightly manifest has another date"),
            "date = \"2026-12-15\"\n",
        )
        .exits(1)
        .check(no_toolchain_call),
        manifest_body(
            nightly_case("nightly manifest date line only inside other lines"),
            "xdate = \"2026-12-16\"\ndate = \"2026-12-16\" \n",
        )
        .exits(1)
        .check(no_toolchain_call),
        manifest_body(
            nightly_case("nightly manifest date line is the last, without a newline"),
            "[a]\ndate = \"2026-12-16\"",
        )
        .exits(0),
        fake_code(nightly_case("nightly mktemp fails"), "mktemp.code", "1")
            .exits(1)
            .check(no_toolchain_call),
        // After the checks of the manifest: what rustup does.
        fake_code(
            nightly_case("nightly rustup install fails"),
            "rustup.install.code",
            "1",
        )
        .exits(1),
        fake_code(
            nightly_case("nightly rustup install fails with another code"),
            "rustup.install.code",
            "3",
        )
        .exits(3),
        fake_code(nightly_case("nightly rustc -vV fails"), "rustc.code", "2").exits(2),
        rustc_says(
            nightly_case("nightly no host line"),
            "rustc 1.100.0-nightly\nrelease: 1\n",
        )
        .exits(1),
        rustc_says(nightly_case("nightly empty host"), "host: \n").exits(1),
        rustc_says(
            nightly_case("nightly host with a capital letter"),
            "host: X86_64-unknown-linux-gnu\n",
        )
        .exits(1),
        rustc_says(
            nightly_case("nightly host with a space"),
            "host: x86_64 linux\n",
        )
        .exits(1),
        rustc_says(nightly_case("nightly two host lines"), "host: a\nhost: b\n").exits(1),
        rustc_says(
            nightly_case("nightly host line must start the line"),
            " host: x86_64-unknown-linux-gnu\n",
        )
        .exits(1),
        rustc_says(nightly_case("nightly hostile host"), "host: ::error::pwn\n")
            .exits(1)
            .check(|o| never_in_output(o, "pwn")),
        rustc_says(
            nightly_case("nightly another host"),
            "host: aarch64-apple-darwin\n",
        )
        .setup(|s| {
            let to = s.root().join(format!(
                "home/.rustup/update-hashes/{NIGHTLY}-aarch64-apple-darwin"
            ));
            fs::rename(hash_path(s), to).unwrap();
        })
        .exits(0),
        // The update hash.
        nightly_case("nightly update hash is missing")
            .setup(|s| fs::remove_file(hash_path(s)).unwrap())
            .exits(1),
        nightly_case("nightly update hash file is a folder")
            .setup(|s| {
                fs::remove_file(hash_path(s)).unwrap();
                fs::create_dir(hash_path(s)).unwrap();
            })
            .exits(1),
        update_hash(
            nightly_case("nightly update hash differs by one digit"),
            |p| {
                format!(
                    "{}{}",
                    &p[..19],
                    if p.as_bytes()[19] == b'0' { '1' } else { '0' }
                )
            },
        )
        .exits(1),
        update_hash(nightly_case("nightly update hash file is empty"), |_| {
            String::new()
        })
        .exits(1),
        update_hash(
            nightly_case("nightly update hash holds only white space"),
            |_| " \n\t".to_owned(),
        )
        .exits(1),
        update_hash(
            nightly_case("nightly update hash is one digit short"),
            |p| p[..19].to_owned(),
        )
        .exits(1),
        update_hash(nightly_case("nightly update hash is the whole hash"), |p| {
            p.to_owned()
        })
        .exits(1),
        update_hash(
            nightly_case("nightly update hash with white space inside is read without it"),
            |p| format!("{} {}", &p[..10], &p[10..20]),
        )
        .exits(0),
    ];
    check_group("install-nightly", &cases);
}

/// The names of the programs the fakes saw, in order (`rustup toolchain install` as
/// two words).
fn call_names(o: &Observed) -> Vec<String> {
    o.calls
        .iter()
        .map(|c| {
            let words: Vec<&str> = c.split(' ').collect();
            match words[0] {
                "rustup" => format!("rustup {}", words[1].trim_matches(['[', ']'])),
                other => other.to_owned(),
            }
        })
        .collect()
}

/// Nothing of the toolchain runs before the manifest has the pinned hash: the only programs started
/// are `mktemp` and `curl`, whatever is wrong with the manifest. This is what "a fake rustup/cargo
/// log shows the order" means for the code; the same is shown for the workflow in `fuzz_workflow`.
#[test]
fn nothing_of_the_toolchain_runs_before_the_manifest_hash_is_checked() {
    for case in [
        nightly_case("wrong pin").env(&format!("FUZZ_NIGHTLY_MANIFEST_SHA256={}", "0".repeat(64))),
        nightly_case("pin is not a hash").env("FUZZ_NIGHTLY_MANIFEST_SHA256=abc"),
        manifest_body(nightly_case("no date line"), "[pkg]\n"),
    ] {
        let o = observe(&case);
        assert_eq!(o.code, 1, "{}", case.name);
        assert_eq!(call_names(&o), ["mktemp", "curl"], "{}", case.name);
    }
}

/// What OUR program starts, seen through fakes (it proves nothing about what rustup itself runs; the
/// test with the real rustup below does). Before the update hash is compared it starts `mktemp`,
/// `curl`, the repository's `rustc -vV` (named by `RUSTUP_TOOLCHAIN` of the repository's own
/// `rust-toolchain.toml`, run in the repository root) and one `rustup toolchain install` that names
/// no toolchain on its command line (the toolchain is in `RUSTUP_TOOLCHAIN`). No `rustup run`,
/// `default`, `override` or `component`. After the comparison, whatever it says, nothing more runs.
#[test]
fn our_program_starts_no_toolchain_program_but_the_repository_one_before_the_hash_check() {
    let install = "rustup [toolchain] [install] [--profile] [minimal] [--no-self-update] toolchain=nightly-2026-12-16 in <SANDBOX>/tmp/rt/fuzz-nightly.AAAAAA";
    for case in [
        nightly_case("works"),
        update_hash(nightly_case("hash differs"), |_| "0".repeat(20)),
        update_hash(nightly_case("hash is not there"), |_| String::new()).setup(|s| {
            fs::remove_file(hash_path(s)).unwrap();
        }),
        // A toolchain somebody exported does not reach either program.
        nightly_case("exported toolchain").env("RUSTUP_TOOLCHAIN=nightly-2026-12-16"),
    ] {
        let o = observe(&case);
        assert_eq!(
            call_names(&o),
            ["mktemp", "curl", "rustc", "rustup toolchain"],
            "{}: {:?}",
            case.name,
            o.calls
        );
        assert_eq!(
            o.calls[2], "rustc [-vV] toolchain=1.100.1 in <SANDBOX>/work",
            "{}",
            case.name
        );
        assert_eq!(o.calls[3], install, "{}", case.name);
    }
    // A repository toolchain that cannot be read, or a rustc that fails or names no host, stops
    // before anything is installed.
    for (case, calls) in [
        (fake_code(nightly_case("rustc fails"), "rustc.code", "2"), 3),
        (rustc_says(nightly_case("no host"), "release: 1\n"), 3),
        (
            nightly_case("no repository toolchain file")
                .setup(|s| fs::remove_file(s.work().join("rust-toolchain.toml")).unwrap()),
            2,
        ),
    ] {
        let o = observe(&case);
        assert_ne!(o.code, 0, "{}", case.name);
        assert_eq!(o.calls.len(), calls, "{}: {:?}", case.name, o.calls);
    }
}

// ---- the real rustup, with a dist server made of local files ------------------------------------------

/// A dist server in a folder: the manifest of 2026-12-16 for the host, and three components. Each
/// of their programs appends its name to the file `marker` (the path is written into the script);
/// the `rustc` also writes `write` into `hash_file`. `tag` makes two servers differ. Returns the
/// SHA-256 of the manifest.
fn make_dist(
    srv: &Path,
    host: &str,
    tag: &str,
    marker: &Path,
    hash_file: &Path,
    write: &str,
) -> String {
    let scratch = Scratch::create(Path::new(XTASK)).unwrap();
    let dist = srv.join("dist/2026-12-16");
    fs::create_dir_all(&dist).unwrap();
    let mut manifest = format!(
        "manifest-version = \"2\"\ndate = \"2026-12-16\"\n[profiles]\nminimal = [\"rustc\", \"cargo\", \"rust-std\"]\n[renames]\n[pkg.rust]\nversion = \"1.100.0-nightly ({tag})\"\n[pkg.rust.target.{host}]\navailable = true\nurl = \"x\"\nhash = \"x\"\n"
    );
    for c in ["rustc", "cargo", "rust-std"] {
        let _ = write!(
            manifest,
            "[[pkg.rust.target.{host}.components]]\npkg = \"{c}\"\ntarget = \"{host}\"\n"
        );
    }
    for c in ["rustc", "cargo", "rust-std"] {
        let name = format!("{c}-nightly-{host}");
        let root = scratch.path().join(&name);
        fs::create_dir_all(root.join(c).join("bin")).unwrap();
        fs::write(root.join("rust-installer-version"), "3\n").unwrap();
        fs::write(root.join("components"), format!("{c}\n")).unwrap();
        fs::write(root.join(c).join("manifest.in"), format!("file:bin/{c}\n")).unwrap();
        let mut program = format!("#!/bin/sh\necho {c} >> '{}'\n", marker.display());
        if c == "rustc" {
            let _ = writeln!(program, "printf %s '{write}' > '{}'", hash_file.display());
        }
        let bin = root.join(c).join("bin").join(c);
        fs::write(&bin, program).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let tarball = dist.join(format!("{name}.tar.gz"));
        scratch
            .cmd("tar")
            .arg("-czf")
            .arg(&tarball)
            .arg("-C")
            .arg(scratch.path())
            .arg(&name)
            .run()
            .unwrap();
        let _ = write!(
            manifest,
            "[pkg.{c}]\nversion = \"1\"\n[pkg.{c}.target.{host}]\navailable = true\nurl = \"https://static.rust-lang.org/dist/2026-12-16/{name}.tar.gz\"\nhash = \"{}\"\n",
            sha256_hex(&fs::read(&tarball).unwrap())
        );
    }
    let hash = sha256_hex(manifest.as_bytes());
    fs::write(dist.join("channel-rust-nightly.toml"), &manifest).unwrap();
    fs::write(
        dist.join("channel-rust-nightly.toml.sha256"),
        format!("{hash}  channel-rust-nightly.toml\n"),
    )
    .unwrap();
    hash
}

/// Our install step, run by the REAL rustup against a dist server of local files, with throwaway
/// `RUSTUP_HOME` and `CARGO_HOME`. A marker file shows whether the new `rustc` ran.
/// - A good server: the recorded hash is the pin, and the new rustc did not run.
/// - A second server whose manifest differs, and whose rustc would write the pin into the hash file
///   if it ran: our comparison fails, and the new rustc did not run.
/// - A `rust-toolchain.toml` in the folder it runs in names another channel and a component the
///   server does not have: it neither wins nor adds anything.
///
/// It must FAIL when a later rustup runs the new rustc, so no case is skipped for that. It is skipped,
/// with a message, only when there is no rustup and the variable `CI` is not set. Only the form used
/// here is tested; how rustup behaves with other arguments is not this repository's promise. At the
/// end the installed `rustc` and `cargo` are started directly: the marker must then appear, which
/// shows the markers work whatever rustup does.
#[test]
fn the_real_rustup_installs_without_running_the_new_rustc() {
    use xtask::fuzz_ci::{check_update_hash, rustup_install};
    if xtask::run::on_path("rustup").is_none() {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI is set, but there is no rustup"
        );
        eprintln!("skipped: no rustup on PATH (and CI is not set)");
        return;
    }
    let host = xtask::run::Cmd::new("rustc")
        .arg("-vV")
        .capture()
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("host: ").map(str::to_owned))
        .expect("a host line");
    let channel = NIGHTLY;
    for (other, tag) in [(false, "good"), (true, "other")] {
        let scratch = Scratch::create(Path::new(XTASK)).unwrap();
        let root = scratch.path();
        let rustup_home = root.join("rustup-home");
        let hash_file = rustup_home
            .join("update-hashes")
            .join(format!("{channel}-{host}"));
        let marker = root.join("marker");
        let make = |dir: &str, tag: &str, write: &str| {
            make_dist(&root.join(dir), &host, tag, &marker, &hash_file, write)
        };
        let pin = make("good-server", "good", "not-a-hash");
        let server = if other {
            make("other-server", tag, &pin[..20]);
            root.join("other-server")
        } else {
            root.join("good-server")
        };
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        fs::write(
            work.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"stable\"\ncomponents = [\"rustfmt\"]\n",
        )
        .unwrap();
        fs::create_dir_all(rustup_home.join("update-hashes")).unwrap();
        rustup_install(channel, &work)
            .env("RUSTUP_HOME", &rustup_home)
            .env("CARGO_HOME", root.join("cargo-home"))
            .env("RUSTUP_DIST_SERVER", format!("file://{}", server.display()))
            .run()
            .unwrap_or_else(|_| panic!("rustup could not install from the local server ({tag})"));
        assert!(
            !marker.exists(),
            "{tag}: a program of the new toolchain ran during the install (rustup changed?)"
        );
        let verdict = check_update_hash(&hash_file, &pin);
        assert_eq!(verdict.is_ok(), !other, "{tag}: {verdict:?}");
        // Only the pinned toolchain was installed, with no extra component from the toolchain file.
        let installed: Vec<_> = fs::read_dir(rustup_home.join("toolchains"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(installed, [format!("{channel}-{host}")], "{tag}");
        // Positive control, without rustup: started directly, the installed programs do write.
        let bin = rustup_home
            .join("toolchains")
            .join(format!("{channel}-{host}"))
            .join("bin");
        for program in ["rustc", "cargo"] {
            let status = std::process::Command::new(bin.join(program))
                .status()
                .unwrap();
            assert!(status.success(), "{tag}: {program}");
        }
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            "rustc\ncargo\n",
            "{tag}"
        );
    }
}

// ---- install-cargo-fuzz ----------------------------------------------------------------------------

/// A `.crate` file (a gzipped tar) with the given files, made once with the real `tar`.
fn make_crate(files: &[(&str, &str)]) -> Vec<u8> {
    let scratch = Scratch::create(Path::new(XTASK)).unwrap();
    let staging = scratch.path().join("staging");
    for (path, content) in files {
        let file = staging.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, content).unwrap();
    }
    let archive = scratch.path().join("x.crate");
    let mut tar = scratch
        .cmd("tar")
        .arg("-czf")
        .arg(&archive)
        .current_dir(&staging);
    let mut names: Vec<_> = files
        .iter()
        .filter_map(|(p, _)| p.split('/').next())
        .collect();
    names.sort_unstable();
    names.dedup();
    tar = tar.args(names);
    tar.run().unwrap();
    fs::read(&archive).unwrap()
}

fn good_crate() -> Vec<u8> {
    make_crate(&[
        ("cargo-fuzz-0.13.2/Cargo.toml", "[package]\n"),
        ("cargo-fuzz-0.13.2/Cargo.lock", "# lock\n"),
        ("cargo-fuzz-0.13.2/src/main.rs", "fn main() {}\n"),
    ])
}

fn fuzz_case(name: &str, krate: &[u8]) -> Fc {
    let pin = sha256_hex(krate);
    let krate = krate.to_vec();
    Fc::new(name)
        .env("FUZZ_CARGO_FUZZ_VERSION=0.13.2")
        .env(&format!("FUZZ_CARGO_FUZZ_SHA256={pin}"))
        .env("RUNNER_TEMP={root}/tmp/rt")
        .args(&["install-cargo-fuzz"])
        .setup(move |s| {
            fs::create_dir(s.root().join("tmp/rt")).unwrap();
            install_fakes(s);
            fake_data(s, "curl.body", &krate);
            fake_data(s, "cargo.fuzz.out", b"cargo-fuzz 0.13.2\n");
        })
}

#[test]
fn install_cargo_fuzz() {
    let good = good_crate();
    let outside = make_crate(&[
        ("cargo-fuzz-0.13.2/Cargo.toml", "x"),
        ("cargo-fuzz-0.13.2/Cargo.lock", "x"),
        ("other/file", "x"),
    ]);
    let no_lock = make_crate(&[("cargo-fuzz-0.13.2/Cargo.toml", "x")]);
    let other_folder = make_crate(&[
        ("cargo-fuzz-0.13.20/Cargo.toml", "x"),
        ("cargo-fuzz-0.13.20/Cargo.lock", "x"),
    ]);
    let dot_is_any_char = make_crate(&[
        ("cargo-fuzz-0x13y2/Cargo.toml", "x"),
        ("cargo-fuzz-0x13y2/Cargo.lock", "x"),
    ]);
    let garbage = b"this is not a tar file".to_vec();
    let mut cases = vec![
        fuzz_case("cargo-fuzz works", &good).exits(0),
        fuzz_case("cargo-fuzz runner temp unset", &good)
            .without("RUNNER_TEMP")
            .exits(1)
            .check(no_calls),
        fuzz_case("cargo-fuzz runner temp is not a folder", &good)
            .env("RUNNER_TEMP={root}/tmp/none")
            .exits(1)
            .check(no_calls),
        fuzz_case("cargo-fuzz version unset", &good)
            .without("FUZZ_CARGO_FUZZ_VERSION")
            .exits(1)
            .check(no_calls),
        fuzz_case("cargo-fuzz download fails", &good)
            .setup(|s| fake_data(s, "curl.code", b"22"))
            .exits(1)
            .check(no_toolchain_call),
        fuzz_case("cargo-fuzz pin is empty", &good)
            .env("FUZZ_CARGO_FUZZ_SHA256=")
            .exits(1)
            .check(no_toolchain_call),
        fuzz_case("cargo-fuzz pin is not hex", &good)
            .env("FUZZ_CARGO_FUZZ_SHA256=::error::pwn")
            .exits(1)
            .check(no_toolchain_call)
            .check(|o| never_in_output(o, "pwn")),
        fuzz_case("cargo-fuzz crate does not match the pin", &good)
            .env(&format!("FUZZ_CARGO_FUZZ_SHA256={}", "0".repeat(64)))
            .exits(1)
            .check(no_toolchain_call),
        pinned_crate(
            fuzz_case("cargo-fuzz crate holds files outside its folder", &outside),
            &outside,
        )
        .exits(1)
        .check(no_toolchain_call),
        pinned_crate(
            fuzz_case(
                "cargo-fuzz crate folder is of another version",
                &other_folder,
            ),
            &other_folder,
        )
        .exits(1)
        .check(no_toolchain_call),
        pinned_crate(
            fuzz_case(
                "cargo-fuzz folder name differs only in the dots (the pattern is not escaped)",
                &dot_is_any_char,
            ),
            &dot_is_any_char,
        )
        .exits(0),
        pinned_crate(
            fuzz_case("cargo-fuzz crate ships no lock file", &no_lock),
            &no_lock,
        )
        .exits(1)
        .check(no_toolchain_call),
        pinned_crate(
            fuzz_case("cargo-fuzz archive cannot be read", &garbage),
            &garbage,
        )
        .exits_not_zero()
        .loose_stderr()
        .unrecorded()
        .check(no_toolchain_call),
        fuzz_case("cargo-fuzz mktemp fails", &good)
            .setup(|s| fake_data(s, "mktemp.code", b"1"))
            .exits(1)
            .check(no_toolchain_call),
        fuzz_case("cargo-fuzz install fails", &good)
            .setup(|s| fake_data(s, "cargo.install.code", b"101"))
            .exits(101),
        fuzz_case("cargo-fuzz reports another version", &good)
            .setup(|s| fake_data(s, "cargo.fuzz.out", b"cargo-fuzz 0.13.1\n"))
            .exits(1),
        fuzz_case("cargo-fuzz reports nothing", &good)
            .setup(|s| fake_data(s, "cargo.fuzz.out", b""))
            .exits(1),
        // What it printed counts, also when it exits with an error.
        fuzz_case(
            "cargo-fuzz --version fails after printing the version",
            &good,
        )
        .setup(|s| fake_data(s, "cargo.fuzz.code", b"1"))
        .exits(0),
        fuzz_case("cargo-fuzz --version fails without output", &good)
            .setup(|s| {
                fake_data(s, "cargo.fuzz.code", b"1");
                fake_data(s, "cargo.fuzz.out", b"");
            })
            .exits(1),
        // Finding 14 (design section 11), kept: a longer version contains the wanted one.
        fuzz_case(
            "cargo-fuzz reports a longer version that contains it",
            &good,
        )
        .setup(|s| fake_data(s, "cargo.fuzz.out", b"cargo-fuzz 0.13.20\n"))
        .exits(0),
    ];
    for version in [
        "",
        "0.13",
        "v0.13.2",
        "0.13.2-rc.1",
        "0.13.2 ",
        "1.2.x",
        "0.13.2\nx",
        "01.2.3.4",
        "::error::pwn",
    ] {
        cases.push(
            fuzz_case(
                &format!(
                    "cargo-fuzz bad version [{}]",
                    show(version.as_bytes()).trim_end()
                ),
                &good,
            )
            .env(&format!("FUZZ_CARGO_FUZZ_VERSION={version}"))
            .exits(1)
            .check(no_calls)
            .check(|o| never_in_output(o, "pwn")),
        );
    }
    check_group("install-cargo-fuzz", &cases);
}

fn pinned_crate(case: Fc, krate: &[u8]) -> Fc {
    case.env(&format!("FUZZ_CARGO_FUZZ_SHA256={}", sha256_hex(krate)))
}

impl Fc {
    fn exits_not_zero(self) -> Self {
        self.check(|o| assert_ne!(o.code, 0))
    }
}

// ---- run -------------------------------------------------------------------------------------------

/// The fake `fuzz/run.sh` of the selftest of the bash script: `$1` target, `$2` seconds, `$3` out
/// folder; what it does comes from `FAKE_*`.
const FAKE_RUN_SH: &str = r#"#!/usr/bin/env bash
mkdir -p "$3"
echo "SECRETBYTES-IN-LOG" >"$3/run.log"
echo "SECRETBYTES-ON-STDERR" >&2
if [[ -n ${FAKE_NORESULT:-} ]]; then
  printf 'target: %s\nruns: 10\n' "$1"
else
  printf 'target: %s\nresult: %s\nruns: 10\nseed: 5\ncommit: abc\n' "$1" "${FAKE_RESULT:-clean}"
fi
printf 'slow_inputs: %s\n' "${FAKE_SLOW:-0}"
if [[ -n ${FAKE_JUNK:-} ]]; then
  printf '::error::injected\nthread panicked: SECRETBYTES-IN-STDOUT\nresult: bad`tick\n'
fi
echo "seconds_seen: $2" >"$3/seconds"
exit "${FAKE_STATUS:-0}"
"#;

/// The same, with the whole output chosen by the case (`FAKE_OUT`, `printf %b` escapes).
const FAKE_RUN_OUT: &str = r#"#!/usr/bin/env bash
mkdir -p "$3"
echo "SECRETBYTES-ON-STDERR" >&2
printf '%b' "${FAKE_OUT:-}"
exit "${FAKE_STATUS:-0}"
"#;

fn run_case(name: &str, target: &str) -> Fc {
    Fc::new(name)
        .env("FUZZ_RUN_SH={work}/fake-run.sh")
        .env("RUNNER_TEMP={root}/tmp/rt")
        .env("GITHUB_STEP_SUMMARY={root}/tmp/gh-summary")
        .env("FUZZ_SECONDS_INPUT=")
        .args(&["run", target])
        .setup(|s| {
            put_exec(s, "fake-run.sh", FAKE_RUN_SH);
            fs::create_dir(s.root().join("tmp/rt")).unwrap();
        })
        .check(|o| never_in_output(o, "SECRETBYTES"))
        .check(|o| {
            assert_eq!(
                String::from_utf8_lossy(&o.stderr),
                "",
                "run.sh's stderr must not be passed on"
            );
        })
}

/// A run where the whole output of run.sh is given.
fn out_case(name: &str, output: &str, status: i32) -> Fc {
    run_case(name, "api_enroll")
        .env(&format!("FAKE_OUT={output}"))
        .env(&format!("FAKE_STATUS={status}"))
        .setup(|s| put_exec(s, "fake-run.sh", FAKE_RUN_OUT))
}

#[test]
fn run() {
    let mut cases = vec![
        run_case("run clean", "api_enroll").env("FAKE_STATUS=0").exits(0),
        run_case("run clean without the summary file", "api_enroll").without("GITHUB_STEP_SUMMARY").exits(0),
        run_case("run clean without result line", "api_enroll").env("FAKE_STATUS=0").env("FAKE_NORESULT=1").exits(2),
        run_case("run clean with another result", "api_enroll").env("FAKE_STATUS=0").env("FAKE_RESULT=crash").exits(2),
        run_case("run no slow warning", "api_enroll").env("FAKE_SLOW=0").exits(0).check(|o| assert!(!out_text(o).contains("slow inputs"))),
        run_case("run slow warning", "api_enroll").env("FAKE_SLOW=3").exits(0).check(|o| assert!(out_text(o).contains("::warning::target api_enroll: slow inputs found (3), repeat locally (fuzz/README.md)"))),
        run_case("run slow warning on a finding", "api_enroll").env("FAKE_SLOW=2").env("FAKE_STATUS=1").env("FAKE_RESULT=crash").exits(1),
        run_case("run finding", "api_enroll").env("FAKE_STATUS=1").env("FAKE_RESULT=crash").exits(1),
        run_case("run finding with a clean result line", "api_enroll").env("FAKE_STATUS=1").exits(1),
        run_case("run could not run", "pki_der").env("FAKE_STATUS=2").exits(2),
        run_case("run odd status", "pki_der").env("FAKE_STATUS=139").exits(2),
        run_case("run status 3 with a clean result line", "pki_der").env("FAKE_STATUS=3").exits(2),
        run_case("run junk is filtered", "pki_der").env("FAKE_STATUS=1").env("FAKE_JUNK=1").exits(1),
        run_case("run seconds are passed", "pki_der").env("FUZZ_SECONDS_INPUT=45").exits(0),
        run_case("run bad seconds", "pki_der").env("FUZZ_SECONDS_INPUT=5").exits(1),
        run_case("run hostile seconds", "pki_der").env("FUZZ_SECONDS_INPUT=::error::pwn").exits(1).check(|o| never_in_output(o, "pwn")),
        run_case("run bad target", "../x").exits(1),
        run_case("run target with a capital letter", "Api").exits(1),
        run_case("run target with a digit", "api2").exits(1),
        run_case("run target with a newline", "api\nx").exits(1),
        run_case("run hostile target", "::error::pwn").exits(1).check(|o| never_in_output(o, "pwn")),
        run_case("run empty target", "").exits(1),
        Fc::new("run no target argument").args(&["run"]).env("RUNNER_TEMP={root}/tmp/rt").exits(1),
        run_case("run no RUNNER_TEMP", "pki_der").without("RUNNER_TEMP").exits(1),
        run_case("run RUNNER_TEMP is not a folder", "pki_der").env("RUNNER_TEMP={root}/tmp/none").exits(1),
        run_case("run target is checked before RUNNER_TEMP", "x-y").without("RUNNER_TEMP").exits(1),
        run_case("run RUNNER_TEMP is checked before the seconds", "pki_der").without("RUNNER_TEMP").env("FUZZ_SECONDS_INPUT=5").exits(1),
        run_case("run extra arguments are ignored", "pki_der").args(&["more"]).exits(0),
        // run.sh itself cannot be started
        run_case("run run.sh is missing", "pki_der").env("FUZZ_RUN_SH={work}/none.sh").exits(2),
        run_case("run run.sh is not executable", "pki_der").setup(|s| fs::set_permissions(s.work().join("fake-run.sh"), fs::Permissions::from_mode(0o644)).unwrap()).exits(2),
        // What of run.sh's output is shown
        out_case("run no output at all", "", 2).exits(2),
        out_case("run all fields shown", "target: x\\nresult: clean\\nruns: 10\\nseed: 5\\ncommit: abc\\nslow_inputs: 0\\nfinding_sha256: ab12\\nfinding_size: 99\\n", 0).exits(0),
        out_case("run result clean twice", "result: clean\\nresult: clean\\n", 0).exits(0),
        out_case("run clean with a blank after it", "result: clean \\n", 0).exits(2),
        out_case("run clean with a carriage return", "result: clean\\r\\n", 0).exits(2),
        out_case("run clean only inside another line", "xresult: clean\\nresult: clean x\\n", 0).exits(2),
        out_case("run a value of 200 characters", &format!("result: clean\\nseed: {}\\n", "1".repeat(200)), 0).exits(0),
        out_case("run a value of 201 characters", &format!("result: clean\\nseed: {}\\n", "1".repeat(201)), 0).exits(0),
        out_case("run characters outside the list", "result: clean\\nseed: a`b\\ncommit: <x>\\nruns: 1;2\\nseed: a|b\\nseed: a\\\\b\\nseed: \\0303\\0251\\n", 0).exits(0),
        out_case("run invalid utf-8", "result: clean\\nseed: \\0377\\n", 0).exits(0),
        out_case("run keys that are not on the list", "result: clean\\nTarget: x\\nfoo: bar\\nresult:clean\\n  result: x\\n", 0).exits(0),
        out_case("run blank lines in between", "result: clean\\n\\n\\nseed: 1\\n\\n\\n", 0).exits(0),
        out_case("run no final newline", "result: clean", 0).exits(0),
        out_case("run slow inputs with zeros", "result: clean\\nslow_inputs: 0007\\n", 0).exits(0),
        out_case("run slow inputs only zero", "result: clean\\nslow_inputs: 000\\n", 0).exits(0),
        out_case("run slow inputs first line counts", "result: clean\\nslow_inputs: 0\\nslow_inputs: 5\\n", 0).exits(0),
        out_case("run slow inputs too many digits", "result: clean\\nslow_inputs: 1234567890\\n", 0).exits(0),
        out_case("run slow inputs with a blank after", "result: clean\\nslow_inputs: 5 \\n", 0).exits(0),
        out_case("run slow inputs as the first line", "slow_inputs: 4\\nresult: clean\\n", 0).exits(0),
        out_case("run slow inputs as the last line", "result: clean\\nslow_inputs: 4", 0).exits(0),
        out_case("run slow inputs in the middle of a line", "result: clean\\nxslow_inputs: 4\\n", 0).exits(0),
    ];
    cases.push(
        run_case(
            "run passes the target, the seconds and the out folder",
            "pki_der",
        )
        .env("FUZZ_SECONDS_INPUT=45")
        .check(|o| {
            let seconds = &o.files["tmp/rt/fuzz-pki_der/seconds"];
            assert_eq!(seconds.1.as_deref(), Some(&b"seconds_seen: 45\n"[..]));
        }),
    );
    cases.push(
        run_case("run uses 300 seconds by default", "api_enroll").check(|o| {
            let seconds = &o.files["tmp/rt/fuzz-api_enroll/seconds"];
            assert_eq!(seconds.1.as_deref(), Some(&b"seconds_seen: 300\n"[..]));
        }),
    );
    for target in ["access_rows", "restore_input", "store_blob"] {
        for (input, want) in [("", "1800"), ("600", "600")] {
            cases.push(
                run_case(&format!("run {target} with the input '{input}'"), target)
                    .env(&format!("FUZZ_SECONDS_INPUT={input}"))
                    .unrecorded()
                    .check(move |o| {
                        let seconds = &o.files[&format!("tmp/rt/fuzz-{target}/seconds")];
                        let want = format!("seconds_seen: {want}\n");
                        assert_eq!(seconds.1.as_deref(), Some(want.as_bytes()));
                    }),
            );
        }
    }
    check_group("run", &cases);
}

// ---- the findings, one test each (the cases above hold the texts) ----------------------------------

/// Finding 2 of design section 11: `cmd_matrix` of the bash script printed the message "fuzz.yml must
/// have exactly one matrix line of the form 'target: [a, b, c]'" inside `$( )`, where it was
/// captured and lost, so the check ends with 1 and prints nothing. The port keeps that.
///
/// The fix is one line in `cmd_matrix` of `src/fuzz_ci.rs`: `Fail::silent(1)` becomes
/// `fail(1, "fuzz.yml must have exactly one matrix line of the form 'target: [a, b, c]'")`. Then this
/// test changes to expect that line on stdout.
#[test]
fn finding_2_the_matrix_line_message_is_lost() {
    for (name, lines) in [
        ("none", "        other: 1"),
        ("two", "        target: [aa]\n        target: [bb_c]"),
    ] {
        let case = matrix_case(&format!("finding 2 {name}"), &workflow(lines), BINS);
        let observed = observe(&case);
        assert_eq!(observed.code, 1, "{name}");
        assert_eq!(String::from_utf8_lossy(&observed.stdout), "", "{name}");
        assert_eq!(String::from_utf8_lossy(&observed.stderr), "", "{name}");
    }
}

/// The real workflow and the real manifest: the pieces the check reads agree today.
#[test]
fn the_workflow_keeps_no_cache_and_uploads_nothing() {
    let text = fs::read_to_string(repo_root().join(".github/workflows/fuzz.yml")).unwrap();
    let uses = regex::Regex::new(
        r"(?m)^[[:space:]]*(-[[:space:]]*)?uses: *actions/(cache|upload-artifact)",
    )
    .unwrap();
    assert!(
        !uses.is_match(&text),
        "fuzz.yml uses a cache or upload action"
    );
    // A change to the program that makes the checks must start the check (the paths filter).
    assert!(
        text.contains("      - \"xtask/**\"\n"),
        "paths filter lacks xtask/**"
    );
    assert!(
        !text.contains("scripts/fuzz-ci"),
        "fuzz.yml names a deleted script"
    );
}

/// The steps of one job of fuzz.yml as (name, `run` text), in order. `run` is empty for a step that
/// only uses an action. A small line reader is enough: the file has one fixed layout.
fn workflow_steps(text: &str, job: &str) -> Vec<(String, String)> {
    let mut steps: Vec<(String, String)> = Vec::new();
    let mut inside = false;
    let mut block = false;
    for line in text.lines() {
        if !line.starts_with("          ") {
            block = false;
        }
        if line.starts_with("  ") && !line.starts_with("   ") && line.ends_with(':') {
            inside = line.trim() == format!("{job}:");
            continue;
        }
        if !inside {
            continue;
        }
        let item = line.strip_prefix("      - ");
        if let Some(rest) = item {
            steps.push((String::new(), String::new()));
            if let Some(name) = rest.strip_prefix("name: ") {
                steps.last_mut().unwrap().0 = name.to_owned();
            }
        } else if let Some(name) = line.strip_prefix("        name: ") {
            steps.last_mut().unwrap().0 = name.to_owned();
        } else if let Some(run) = line.strip_prefix("        run: ") {
            steps.last_mut().unwrap().1 = run.to_owned();
        } else if let Some(more) = line.strip_prefix("          ").filter(|_| {
            steps
                .last()
                .is_some_and(|(_, r)| r.starts_with('|') || block)
        }) {
            // The lines of a `run: |` block.
            block = true;
            let run = &mut steps.last_mut().unwrap().1;
            if run == "|" {
                run.clear();
            } else {
                run.push('\n');
            }
            run.push_str(more);
        }
    }
    steps
}

const RUSTUP_STEP: &str = "Check the toolchain install with this runner's rustup";
const RUSTUP_STEP_RUN: &str = "cargo test --manifest-path xtask/Cargo.toml --locked --test it the_real_rustup_installs_without_running_the_new_rustc | tee \"$RUNNER_TEMP/real-rustup.log\"\ngrep -q '^test result: ok. 1 passed' \"$RUNNER_TEMP/real-rustup.log\"";

const BUILD_STEP: &str =
    "cargo build --quiet --locked --manifest-path xtask/Cargo.toml --target-dir target/xtask";

/// The hash checks come before any step that runs the nightly. The program that makes the
/// checks is built first, from the repository root, by the repository's own toolchain, in a step
/// before the nightly is installed; then the built program runs. Shown twice: on the text of the
/// workflow (the order of the steps) and by running its steps with a fake `cargo`, `rustup` and
/// `curl` that log every call (the order of the log).
#[test]
fn fuzz_yml_builds_the_program_before_any_nightly_step_and_runs_the_built_one() {
    let text = fs::read_to_string(repo_root().join(".github/workflows/fuzz.yml")).unwrap();
    for job in ["check", "fuzz"] {
        let steps = workflow_steps(&text, job);
        let runs: Vec<&(String, String)> = steps.iter().filter(|(_, r)| !r.is_empty()).collect();
        assert_eq!(
            runs[0].1, BUILD_STEP,
            "{job}: the first step that runs anything"
        );
        for (name, run) in &runs[1..] {
            assert!(
                run.starts_with("target/xtask/debug/xtask fuzz-ci ")
                    || name == "Compile check"
                    || name == RUSTUP_STEP,
                "{job}: step {name:?} runs {run:?}, not the built program"
            );
        }
    }

    // The step that runs the real-rustup test: the whole text, the test it names exists, and the step
    // fails when that test did not run (a name that matches nothing passes `cargo test`).
    let steps = workflow_steps(&text, "check");
    let (_, run) = steps
        .iter()
        .find(|(n, _)| n == RUSTUP_STEP)
        .expect("the step");
    assert_eq!(run, RUSTUP_STEP_RUN);
    let name = run
        .split(" --test it ")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .expect("a test name");
    let source = fs::read_to_string(repo_root().join("xtask/tests/it/fuzz_ci.rs")).unwrap();
    assert!(source.contains(&format!("fn {name}(")), "no test {name}");

    // The same steps of the job `fuzz`, run in a sandbox, up to the install of the nightly.
    let steps = workflow_steps(&text, "fuzz");
    let last = steps
        .iter()
        .position(|(n, _)| n == "Install the pinned nightly toolchain")
        .expect("the install step");
    let sandbox = Sandbox::new(&tools());
    install_fakes(&sandbox);
    fake_data(&sandbox, "xtask", &fs::read(XTASK).unwrap());
    fake_data(&sandbox, "curl.body", MANIFEST_BODY.as_bytes());
    fake_data(&sandbox, "rustc.out", RUSTC_VV.as_bytes());
    fs::create_dir_all(hash_path(&sandbox).parent().unwrap()).unwrap();
    fs::write(hash_path(&sandbox), &nightly_pin()[..20]).unwrap();
    put(
        &sandbox,
        "fuzz/rust-toolchain.toml",
        &toolchain_text(NIGHTLY),
    );
    put(
        &sandbox,
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.100.1\"\n",
    );
    let temp = sandbox.root().join("tmp/rt");
    fs::create_dir_all(&temp).unwrap();
    let env = [
        "FUZZ_NIGHTLY_DATE=2026-12-16".to_owned(),
        format!("FUZZ_NIGHTLY_MANIFEST_SHA256={}", nightly_pin()),
        format!("RUNNER_TEMP={}", temp.display()),
    ];
    for (name, run) in steps[..=last].iter().filter(|(_, r)| !r.is_empty()) {
        let mut argv = vec!["env"];
        argv.extend(env.iter().map(String::as_str));
        argv.extend(["sh", "-c", run.as_str()]);
        let out = sandbox.exec(&argv);
        assert_eq!(out.code, 0, "{name}: {}{}", out.stdout, out.stderr);
    }
    let calls = sandbox.calls();
    let names: Vec<String> = calls
        .iter()
        .map(|c| c.split(' ').take(2).collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        names,
        [
            "cargo [build]",
            "mktemp [-d]",
            "curl [--proto]",
            "rustc [-vV]",
            "rustup [toolchain]"
        ],
        "{calls:?}"
    );
    assert!(
        calls[0].ends_with(&format!(" in {}", sandbox.work().display())),
        "the build runs in the repository root: {}",
        calls[0]
    );
}

/// Everything a person can type reaches no message, in any command (the cases above hold some; this
/// one runs the same hostile text through every input that is read from the environment).
#[test]
fn hostile_text_is_never_printed() {
    let hostile = "::error::pwn";
    for (command, variable) in [
        ("seconds", "FUZZ_SECONDS_INPUT"),
        ("toolchain", "FUZZ_NIGHTLY_DATE"),
        ("install-nightly", "FUZZ_NIGHTLY_DATE"),
        ("install-nightly", "FUZZ_NIGHTLY_MANIFEST_SHA256"),
        ("install-nightly", "RUNNER_TEMP"),
        ("install-cargo-fuzz", "FUZZ_CARGO_FUZZ_VERSION"),
        ("install-cargo-fuzz", "FUZZ_CARGO_FUZZ_SHA256"),
        ("install-cargo-fuzz", "RUNNER_TEMP"),
        ("run", "FUZZ_SECONDS_INPUT"),
        ("run", "RUNNER_TEMP"),
    ] {
        let mut case = nightly_case(&format!("{command} {variable}"))
            .env("FUZZ_CARGO_FUZZ_VERSION=0.13.2")
            .env(&format!("FUZZ_CARGO_FUZZ_SHA256={}", "0".repeat(64)))
            .env("FUZZ_RUN_SH={work}/fake-run.sh")
            .env("FUZZ_SECONDS_INPUT=")
            .env(&format!("{variable}={hostile}"))
            .setup(|s| put_exec(s, "fake-run.sh", FAKE_RUN_SH));
        case.args = vec![command.to_owned()];
        if command == "run" {
            case.args.push("api_enroll".to_owned());
        }
        let observed = observe(&case);
        never_in_output(&observed, "pwn");
        assert_ne!(
            observed.code,
            0,
            "{command} {variable}: {}",
            out_text(&observed)
        );
    }
}

// ---- the toolchain a child gets --------------------------------------------------------------------

/// A stand-in for rustup's `cargo`: `RUSTUP_TOOLCHAIN` wins, otherwise the nearest
/// `rust-toolchain.toml` above the current folder. It writes the toolchain it picked to the file `$1`.
const FAKE_PROXY: &str = r#"if [ -n "${RUSTUP_TOOLCHAIN:-}" ]; then
  picked=$RUSTUP_TOOLCHAIN
else
  d=$PWD
  picked=none
  while :; do
    if [ -f "$d/rust-toolchain.toml" ]; then
      picked=$(sed -n 's/^channel *= *"\(.*\)".*/\1/p' "$d/rust-toolchain.toml")
      break
    fi
    [ "$d" = / ] && break
    d=$(dirname "$d")
  done
fi
printf '%s\n' "$picked" > "$1"
"#;

/// `cargo xtask ...` starts the program inside rustup's proxy, which exports `RUSTUP_TOOLCHAIN` of
/// the repository's `rust-toolchain.toml`. The fuzz run starts `fuzz/run.sh`, whose cargo calls must
/// pick the nightly of `fuzz/rust-toolchain.toml`: the exported variables must not reach it.
#[test]
fn a_child_in_fuzz_picks_the_toolchain_of_fuzz_rust_toolchain_toml() {
    let sandbox = Sandbox::new(&["sh", "sed", "dirname", "mkdir"]);
    put(
        &sandbox,
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.100.1\"\n",
    );
    put(
        &sandbox,
        "fuzz/rust-toolchain.toml",
        &toolchain_text(NIGHTLY),
    );
    // The fake run.sh asks the proxy from inside fuzz/, as the real one runs `cargo fuzz` there.
    put_exec(
        &sandbox,
        "fuzz/run.sh",
        "#!/bin/sh\nmkdir -p \"$3\"\necho 'result: clean'\ncd \"$(dirname \"$0\")\" && cargo \"$3/picked\"\n",
    );
    fake_script(&sandbox, "cargo", FAKE_PROXY);
    let rt = sandbox.root().join("tmp/rt");
    fs::create_dir(&rt).unwrap();
    let rt_assignment = format!("RUNNER_TEMP={}", rt.display());
    let run = |extra: &[&str]| -> String {
        let mut argv = vec!["env", "FUZZ_SECONDS_INPUT=", rt_assignment.as_str()];
        argv.extend(extra);
        argv.extend([XTASK, "fuzz-ci", "run", "api_enroll"]);
        let out = sandbox.exec(&argv);
        assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
        fs::read_to_string(rt.join("fuzz-api_enroll/picked")).unwrap()
    };
    let proxy_env = [
        "RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu",
        "RUSTUP_TOOLCHAIN_SOURCE=toolchain-file",
    ];
    // Without the variables the stand-in picks the nightly of fuzz/ (the control)...
    assert_eq!(run(&[]).trim(), NIGHTLY);
    // ...and with them, as cargo sets them, it still does: they were taken away from the child.
    assert_eq!(run(&proxy_env).trim(), NIGHTLY);
    // Control of the control: the stand-in does honour the variable, so this test could have failed.
    let direct = sandbox.exec(&[
        "env",
        proxy_env[0],
        "cargo",
        &format!("{}/direct", rt.display()),
    ]);
    assert_eq!(direct.code, 0, "{}", direct.stderr);
    assert_eq!(
        fs::read_to_string(rt.join("direct")).unwrap().trim(),
        "1.100.1-x86_64-unknown-linux-gnu"
    );
    // A toolchain somebody chose on purpose is kept.
    assert_eq!(
        run(&[
            "RUSTUP_TOOLCHAIN=stable",
            "RUSTUP_TOOLCHAIN_SOURCE=environment"
        ])
        .trim(),
        "stable"
    );
}
