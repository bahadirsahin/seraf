//! What the tests of a ported command share: running one case in a sandbox, and the files that hold
//! what the old bash script did.
//!
//! Each case runs `cargo xtask COMMAND` in a sandbox (`parity.rs`) and compares everything it did
//! (exit code, both streams, files, calls to fakes, repositories) with `xtask/tests/expected/
//! <command>/<case>.txt`. Those files are the output of the bash scripts that the commands replaced,
//! made by running the same cases against them (bash 3.2 and bash 5 gave the same), except for the
//! texts that name a deleted file, which the port says differently (design 7.4, number 1). A change
//! of behaviour on purpose is made by running the tests with `XTASK_BLESS=1`, which rewrites the
//! files, and reading the diff.

use std::fs;
use std::path::PathBuf;

use crate::parity::{Case, Observed, observe_side};
use crate::sandbox::Sandbox;
use crate::{XTASK, repo_root};

/// A ported command.
pub struct Script {
    /// `docs-check`, `clippy-linux`, `ui`.
    pub command: &'static str,
}

/// One case.
pub struct Spec<'a> {
    pub name: &'a str,
    /// The tools of the sandbox's `PATH`; `bash` is always added.
    pub tools: &'a [&'a str],
    pub setup: &'a dyn Fn(&Sandbox),
    /// The arguments after the command.
    pub args: &'a [&'a str],
    /// `NAME=value` for the environment of the program.
    pub env: &'a [&'a str],
}

fn expected_path(script: &Script, name: &str) -> PathBuf {
    repo_root()
        .join("xtask/tests/expected")
        .join(script.command)
        .join(format!("{name}.txt"))
}

/// Run the case, and check what the command did.
///
/// # Panics
/// A difference.
pub fn check(script: &Script, spec: &Spec) {
    let tools: Vec<&str> = spec.tools.to_vec();
    let command: Vec<&str> = std::iter::once("env")
        .chain(spec.env.iter().copied())
        .chain([XTASK, script.command])
        .chain(spec.args.iter().copied())
        .collect();
    let case = Case {
        tools: &tools,
        files: &[],
        setup: spec.setup,
        stdin: "",
        a: &command,
        b: &command,
    };
    check_text(
        script,
        spec.name,
        &render_for(script, &observe_side(&case, &command)),
    );
}

/// Run a case that is not one command line with `env` (it has files, or the arguments go through a
/// shell): check what the command did, which `case.b` says, and give it back.
///
/// # Panics
/// A difference.
pub fn check_case(script: &Script, name: &str, case: &Case) -> Observed {
    let b = observe_side(case, case.b);
    check_observed(script, name, &b);
    b
}

/// Check what a command did, when the test observed it itself.
///
/// # Panics
/// A difference.
pub fn check_observed(script: &Script, name: &str, o: &Observed) {
    check_text(script, name, &render_for(script, o));
}

/// `render`, and for `release-*` also without the pseudo-refs (`HEAD`, `AUTO_MERGE`) in the log of
/// ref updates: which of them a version of git writes is its own business. (The files of the other
/// commands keep what they have.) `release-tag` signs with a key that every test run makes anew, so for
/// it the object ids and the key are written as placeholders (`hide_key`).
fn render_for(script: &Script, o: &Observed) -> String {
    let text = render(o);
    if !script.command.starts_with("release-") {
        return text;
    }
    let mut out = String::new();
    let mut in_log = false;
    for line in text.split_inclusive('\n') {
        if line.starts_with("file ") || line.starts_with("dir ") {
            in_log = line.ends_with(" ref-updates.log\n");
        } else if in_log && line.starts_with("  | ") {
            let mut parts = line[4..].split(' ');
            if !parts.nth(1).is_some_and(|r| r.starts_with("refs/")) {
                continue;
            }
        }
        out.push_str(line);
    }
    // Only `release-tag` signs anything.
    if script.command == "release-tag" {
        hide_key(&out)
    } else {
        out
    }
}

/// The text of a run with what depends on the signing key written as placeholders: the key's
/// fingerprint (`SHA256:<KEY>`), its public key (`<PUBLIC-KEY>`, which is in `.github/allowed_signers`
/// and so in the commit), and every object id (`<ID-1>`, `<ID-2>`, ... in the order they first
/// appear: the same id always gets the same placeholder). The ids of commits depend on that file, and
/// those of tags on the signature, and the key is made anew in every test run. The all-zero id stays.
fn hide_key(text: &str) -> String {
    let id = regex::Regex::new(r"(?-u:\b)[0-9a-f]{40}(?-u:\b)").unwrap();
    let fingerprint = regex::Regex::new(r"SHA256:[A-Za-z0-9+/]{43}").unwrap();
    let public = regex::Regex::new(r"AAAAC3NzaC1lZDI1NTE5AAAA[A-Za-z0-9+/]*").unwrap();
    let mut order: Vec<String> = Vec::new();
    for found in id.find_iter(text) {
        let found = found.as_str();
        if !found.bytes().all(|b| b == b'0') && !order.iter().any(|seen| seen == found) {
            order.push(found.to_owned());
        }
    }
    let mut out = text.to_owned();
    for (n, found) in order.iter().enumerate() {
        out = out.replace(found, &format!("<ID-{}>", n + 1));
    }
    let out = fingerprint.replace_all(&out, "SHA256:<KEY>");
    public.replace_all(&out, "<PUBLIC-KEY>").into_owned()
}

fn check_text(script: &Script, name: &str, text: &str) {
    let text = text.to_owned();
    let expected = expected_path(script, name);
    if std::env::var_os("XTASK_BLESS").is_some() {
        fs::create_dir_all(expected.parent().unwrap()).unwrap();
        fs::write(&expected, &text).unwrap();
    }
    let kept = fs::read_to_string(&expected)
        .unwrap_or_else(|e| panic!("{name}: {}: {e}", expected.display()));
    assert_eq!(
        kept,
        text,
        "{name}: {} differs from what the command did",
        expected.display()
    );
}

/// What a program did, as text: one line per fact, so that a difference is easy to read in a diff.
///
/// The content of an executable file is left out (a fake that the test made, or a tool that the
/// command copied: the size says enough).
#[must_use]
pub fn render(o: &Observed) -> String {
    use std::fmt::Write as _;
    let mut out = format!("exit: {}\n", o.code);
    let mut block = |label: &str, bytes: &[u8]| {
        for line in String::from_utf8_lossy(bytes).split_inclusive('\n') {
            writeln!(
                out,
                "{label}| {}",
                line.trim_end_matches('\n').escape_debug()
            )
            .unwrap();
        }
    };
    block("stdout", &o.stdout);
    // GNU cp and the cp of macOS word the same failure differently.
    let stderr = String::from_utf8_lossy(&o.stderr)
        .replace("cp: cannot stat '': No such file", "cp: : No such file");
    block("stderr", stderr.as_bytes());
    for call in &o.calls {
        writeln!(out, "call| {}", call.escape_debug()).unwrap();
    }
    for (path, (mode, content)) in &o.files {
        match content {
            None => writeln!(out, "dir {mode:o} {path}").unwrap(),
            Some(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) if text.len() < 4096 && mode & 0o111 == 0 => {
                    writeln!(out, "file {mode:o} {path}").unwrap();
                    for line in text.lines() {
                        writeln!(out, "  | {}", line.escape_debug()).unwrap();
                    }
                }
                _ => writeln!(out, "file {mode:o} {path} ({} bytes)", bytes.len()).unwrap(),
            },
        }
    }
    for ((repo, probe), text) in &o.repos {
        // The local configuration has `core.ignorecase` and `precomposeunicode` on a Mac only.
        if probe == "config" {
            continue;
        }
        writeln!(out, "repo {repo} {probe}:").unwrap();
        for line in text.lines() {
            writeln!(out, "  | {}", line.escape_debug()).unwrap();
        }
    }
    out
}

/// A `/bin/sh` fake that logs its call (a work folder that a command made for itself, `tmp.XXXX` from
/// `mktemp` or `seraf-xtask-...` from xtask, is written `<TMP>`, so that the two look alike; the sandbox is `<SANDBOX>`, as in the other logs) and then runs `body`.
///
/// `norm A` leaves the text of `A` in `$N`; `$@` is as the fake was called. Everything here is plain
/// `sh`; tools used by `body` must be in the sandbox's `PATH`.
pub fn logging_fake(sandbox: &Sandbox, name: &str, body: &str) {
    let script = format!(
        r#"#!/bin/sh
nl='
'
ROOT="$(cd "$SANDBOX_FAKES/.." && pwd)"
norm() {{
  N="$1"
  while :; do
    case "$N" in *"$nl"*) N="${{N%%"$nl"*}}\\n${{N#*"$nl"}}" ;; *) break ;; esac
  done
  while :; do
    case "$N" in *"$ROOT"*) N="${{N%%"$ROOT"*}}<SANDBOX>${{N#*"$ROOT"}}" ;; *) break ;; esac
  done
  N="$(printf '%s' "$N" | /usr/bin/sed -e 's#[^ ]*/tmp/seraf-xtask-[0-9-]*#<TMP>#' -e 's#[^ ]*/tmp\.[A-Za-z0-9]*#<TMP>#')"
}}
line="{name} $#"
for a in "$@"; do norm "$a"; line="$line [$N]"; done
printf '%s\n' "$line" >> "$SANDBOX_CALLS"
{body}
"#
    );
    sandbox.install_script(name, &script);
}

/// Write an executable file.
pub fn write_exec(path: &std::path::Path, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let _ = fs::remove_file(path);
    crate::sandbox::write_program(path, content.as_ref());
}
