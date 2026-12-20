//! `cargo xtask fuzz-ci COMMAND`: the steps of `.github/workflows/fuzz.yml` that are easier to test
//! as code than inside YAML.
//!
//! ```text
//! fuzz-ci seconds                 check the seconds-per-target input (env FUZZ_SECONDS_INPUT)
//! fuzz-ci matrix                  the workflow's target list equals the [[bin]] list of fuzz/Cargo.toml
//! fuzz-ci toolchain               fuzz/rust-toolchain.toml and the date pinned in the workflow agree
//! fuzz-ci install-nightly         download, check and install the pinned nightly toolchain
//! fuzz-ci install-cargo-fuzz      download, check and install the pinned cargo-fuzz
//! fuzz-ci run TARGET              run one target with fuzz/run.sh and turn its exit status into a verdict
//! ```
//!
//! Rules this code keeps (the workflow is public, and so are its logs):
//! - Nothing from `OUT_DIR` or fuzz/corpus is printed, uploaded or cached (there is no cache at all).
//!   Only lines of run.sh's own summary that match a fixed pattern are shown, and what run.sh writes
//!   to stderr is thrown away.
//! - Values that came from a person (the seconds input) are never echoed into a message. Every
//!   message is fixed text, or has only values in it that were checked against a strict pattern.
//! - Every download is checked against a SHA-256 that is pinned in the workflow.
//! - Errors are `::error::` lines on standard output, as GitHub's log reads them there.
//!
//! The paths are relative to the current folder, which is the repository root (`cargo xtask` works
//! only from there, and so does a step of a workflow). `FUZZ_WORKFLOW`, `FUZZ_CARGO_TOML`,
//! `FUZZ_TOOLCHAIN_FILE` and `FUZZ_RUN_SH` replace single files; they exist for the tests, and the
//! workflow sets none.
//!
//! Ported from the bash script `scripts/fuzz-ci.sh` (deleted with this port). Where the bash text could
//! not stay as it was, the code says so.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::fail::{self, Fail, write_all};
use crate::run::Cmd;

const DEFAULT_SECONDS: u32 = 300;
/// Targets that open a database or derive keys, so they make far fewer runs per second than the others.
const SLOW_TARGETS: [&str; 3] = ["access_rows", "restore_input", "store_blob"];
const SLOW_DEFAULT_SECONDS: u32 = 1800;
const MIN_SECONDS: u32 = 10;
const MAX_SECONDS: u32 = 3600;

/// The only text that names the old script, in the old usage line, changed to name the new command
/// (design 7.4, difference 1).
const USAGE: &str = "usage: cargo xtask fuzz-ci seconds|matrix|toolchain|install-nightly|install-cargo-fuzz|run TARGET";

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|e| unreachable!("bad pattern {pattern}: {e}"))
}

/// An environment variable as `${NAME:-}` reads it: unset and empty are the same.
fn var(name: &str) -> String {
    env::var_os(name).map_or_default(|v| v.to_string_lossy().into_owned())
}

/// The first argument as text, empty if there is none (`${1:-}`).
fn first_arg(args: &[OsString]) -> String {
    args.first()
        .map_or_default(|a| a.to_string_lossy().into_owned())
}

/// A file named by an environment variable, or else `default` in the current folder.
fn path_or(name: &str, default: &str) -> Result<PathBuf, Fail> {
    match var(name) {
        path if !path.is_empty() => Ok(PathBuf::from(path)),
        _ => Ok(env::current_dir()?.join(default)),
    }
}

fn out(text: &str) -> Result<(), Fail> {
    write_all(&mut io::stdout().lock(), text)
}

/// `::error::MESSAGE` on standard output, then the exit code `code`. Never put a person's input in
/// `message`.
fn fail(code: u8, message: &str) -> Fail {
    match out(&format!("::error::{message}\n")) {
        Ok(()) => Fail::silent(code),
        Err(broken_pipe) => broken_pipe,
    }
}

/// Append a line to the file the variable `name` names, if it is set (`GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`).
fn append_to(name: &str, text: &str) -> Result<(), Fail> {
    let path = var(name);
    if path.is_empty() {
        return Ok(());
    }
    let mut file = OpenOptions::new().append(true).create(true).open(path)?;
    file.write_all(text.as_bytes())?;
    Ok(())
}

/// A step output, when running in Actions, and a line on standard output.
fn emit(key: &str, value: &str) -> Result<(), Fail> {
    append_to("GITHUB_OUTPUT", &format!("{key}={value}\n"))?;
    out(&format!("{key}={value}\n"))
}

fn summary(text: &str) -> Result<(), Fail> {
    append_to("GITHUB_STEP_SUMMARY", &format!("{text}\n"))
}

fn need_runner_temp() -> Result<OsString, Fail> {
    match env::var_os("RUNNER_TEMP") {
        Some(dir) if !dir.is_empty() && Path::new(&dir).is_dir() => Ok(dir),
        _ => Err(fail(1, "RUNNER_TEMP is not set to an existing directory")),
    }
}

/// The lines of a file as grep, sed and awk see them: cut at newlines, nothing after the last one.
fn file_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    text.strip_suffix('\n')
        .unwrap_or(text)
        .split('\n')
        .collect()
}

/// The lines of a shell variable that is fed to a command with `<<<"$var"` (a newline is added, so
/// an empty variable is one empty line).
fn herestring_lines(text: &str) -> Vec<&str> {
    text.split('\n').collect()
}

/// Lines as `$(... | sort)` leaves them: joined, without the trailing newlines.
fn joined(names: &[String]) -> String {
    names.join("\n").trim_end_matches('\n').to_owned()
}

fn read_text(path: &Path) -> Result<String, Fail> {
    match fs::read(path) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(e) => Err(Fail::new(
            1,
            format!(
                "xtask: cannot read '{}': {e}",
                fail::clean(&path.to_string_lossy())
            ),
        )),
    }
}

// ---- seconds -------------------------------------------------------------------------------------

/// How long a target runs when the seconds input is empty, as it is every night.
fn default_seconds(target: &str) -> u32 {
    if SLOW_TARGETS.contains(&target) {
        SLOW_DEFAULT_SECONDS
    } else {
        DEFAULT_SECONDS
    }
}

/// Empty means the default; otherwise a whole number without leading zeros, from 10 to 3600.
fn seconds_from(value: &str, default: u32) -> Option<u32> {
    if value.is_empty() {
        return Some(default);
    }
    if !re("^[1-9][0-9]{0,3}$").is_match(value) {
        return None;
    }
    value
        .parse()
        .ok()
        .filter(|n| (MIN_SECONDS..=MAX_SECONDS).contains(n))
}

fn parse_seconds(default: u32) -> Result<u32, Fail> {
    seconds_from(&var("FUZZ_SECONDS_INPUT"), default).ok_or_else(|| {
        fail(
            1,
            &format!(
                "the seconds input must be a whole number from {MIN_SECONDS} to {MAX_SECONDS}"
            ),
        )
    })
}

/// Only checks the input, before any target starts. The number it prints for an empty input is the
/// usual default; nothing reads it, and `run` picks the one for its target.
fn cmd_seconds() -> Result<(), Fail> {
    emit("seconds", &parse_seconds(DEFAULT_SECONDS)?.to_string())
}

// ---- matrix --------------------------------------------------------------------------------------

/// Names of the `[[bin]]` targets of a Cargo.toml, sorted, one per line (`manifest_targets` in the
/// bash script, an awk program). A name is what stands between `name = "` and the closing quote.
fn manifest_targets(text: &str) -> String {
    let (bin, table, name, strip) = (
        re(r"^\[\[bin\]\]"),
        re(r"^\["),
        re(r#"^name *= *""#),
        re(r#"^name *= *"|"[ \t]*$"#),
    );
    let mut in_bin = false;
    let mut names = Vec::new();
    for line in file_lines(text) {
        if bin.is_match(line) {
            in_bin = true;
            continue;
        }
        if table.is_match(line) {
            in_bin = false;
        }
        if in_bin && name.is_match(line) {
            names.push(strip.replace_all(line, "").into_owned());
        }
    }
    names.sort();
    joined(&names)
}

/// Names in the workflow's matrix, sorted, one per line: exactly one line `target: [a, b, c]`, else
/// `None`.
fn workflow_targets(text: &str) -> Option<String> {
    let pattern = re(r"^[[:space:]]+target: \[([a-z_, ]+)\][[:space:]]*$");
    let mut found = file_lines(text)
        .into_iter()
        .filter_map(|line| pattern.captures(line));
    let (Some(only), None) = (found.next(), found.next()) else {
        return None;
    };
    let mut names: Vec<String> = only[1].split(',').map(|n| n.replace(' ', "")).collect();
    names.sort();
    Some(joined(&names))
}

/// Anything that is not a lower-case letter, an underscore or a newline becomes `?`, byte by byte:
/// names of the manifest end up in a message and may be anything.
fn safe_names(name: &str) -> String {
    name.bytes()
        .map(|b| {
            if b.is_ascii_lowercase() || b == b'_' {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect()
}

/// `names` as the messages list them: each name followed by a space; `none` if there are none.
fn name_list(names: &[&str]) -> String {
    if names.is_empty() {
        "none".to_owned()
    } else {
        spaced(names)
    }
}

fn spaced(names: &[&str]) -> String {
    let mut text = String::new();
    for name in names {
        text.push_str(&safe_names(name));
        text.push(' ');
    }
    text
}

/// `comm -23` and `comm -13` of two sorted lists: what only the first has, what only the second has.
fn comm<'a>(first: &[&'a str], second: &[&'a str]) -> (Vec<&'a str>, Vec<&'a str>) {
    let (mut i, mut j) = (0, 0);
    let (mut only_first, mut only_second) = (Vec::new(), Vec::new());
    while i < first.len() && j < second.len() {
        match first[i].cmp(second[j]) {
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => {
                only_first.push(first[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                only_second.push(second[j]);
                j += 1;
            }
        }
    }
    only_first.extend_from_slice(&first[i..]);
    only_second.extend_from_slice(&second[j..]);
    (only_first, only_second)
}

/// `uniq -d` of sorted lines: each line that stands twice or more, once.
fn repeated<'a>(sorted: &[&'a str]) -> Vec<&'a str> {
    let mut repeated: Vec<&str> = Vec::new();
    for pair in sorted.windows(2) {
        if pair[0] == pair[1] && repeated.last() != Some(&pair[0]) {
            repeated.push(pair[0]);
        }
    }
    repeated
}

fn cmd_matrix() -> Result<(), Fail> {
    let workflow = read_text(&path_or("FUZZ_WORKFLOW", ".github/workflows/fuzz.yml")?)?;
    // A matrix "exclude:" or "include:" would change what runs without changing the target list.
    let changes_matrix = re(r"^[[:space:]]*(exclude|include):");
    if file_lines(&workflow)
        .iter()
        .any(|l| changes_matrix.is_match(l))
    {
        return Err(fail(
            1,
            "fuzz.yml must not use matrix exclude or include: every target in the list runs",
        ));
    }
    // FINDING 2 (design section 11), kept as it was: the bash script printed its message
    // "fuzz.yml must have exactly one matrix line of the form 'target: [a, b, c]'" inside `$(...)`,
    // where it was captured and lost, so it ends with exit code 1 and no output. The fix is one line:
    // `fail(1, "<that message>")` in place of `Fail::silent(1)`; the test `matrix_no_line` then changes.
    let Some(listed) = workflow_targets(&workflow) else {
        return Err(Fail::silent(1));
    };
    let bins = manifest_targets(&read_text(&path_or("FUZZ_CARGO_TOML", "fuzz/Cargo.toml")?)?);
    if bins.is_empty() {
        return Err(fail(1, "no [[bin]] targets found in fuzz/Cargo.toml"));
    }
    let (listed_lines, bin_lines) = (herestring_lines(&listed), herestring_lines(&bins));
    let twice = repeated(&listed_lines);
    if !twice.is_empty() {
        return Err(fail(
            1,
            &format!("fuzz.yml lists a target twice: {}", spaced(&twice)),
        ));
    }
    if listed != bins {
        let (only_workflow, only_cargo) = comm(&listed_lines, &bin_lines);
        return Err(fail(
            1,
            &format!(
                "the target list of fuzz.yml and the [[bin]] list of fuzz/Cargo.toml differ. Only in fuzz.yml: {}. Only in fuzz/Cargo.toml: {}. Change fuzz.yml (matrix) to match.",
                name_list(&only_workflow),
                name_list(&only_cargo)
            ),
        ));
    }
    out(&format!(
        "the matrix lists the {} targets of fuzz/Cargo.toml\n",
        bin_lines.len()
    ))
}

// ---- toolchain -----------------------------------------------------------------------------------

/// The channel named by a `rust-toolchain.toml` and the date pinned in the workflow, if they are one
/// dated nightly each and agree. The error is the message.
fn nightly_from(toolchain_toml: &str, pinned_date: &str) -> Result<(String, String), String> {
    let channel_line = re(r#"^channel *= *"(.*)"[[:space:]]*$"#);
    let channel: Vec<&str> = file_lines(toolchain_toml)
        .into_iter()
        .filter_map(|l| channel_line.captures(l))
        .map(|c| c.get(1).map_or("", |m| m.as_str()))
        .collect();
    let channel = channel.join("\n");
    let channel = channel.trim_end_matches('\n');
    if !re("^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$").is_match(channel) {
        return Err(
            "fuzz/rust-toolchain.toml must name one dated nightly, like nightly-2026-12-16"
                .to_owned(),
        );
    }
    if !re("^[0-9]{4}-[0-9]{2}-[0-9]{2}$").is_match(pinned_date) {
        return Err(
            "FUZZ_NIGHTLY_DATE in .github/workflows/fuzz.yml must be a date like 2026-12-16"
                .to_owned(),
        );
    }
    if channel != format!("nightly-{pinned_date}") {
        let toolchain_date = channel.strip_prefix("nightly-").unwrap_or(channel);
        return Err(format!(
            "the nightly date differs: fuzz/rust-toolchain.toml says {toolchain_date} and .github/workflows/fuzz.yml pins {pinned_date}. Change both together, and FUZZ_NIGHTLY_MANIFEST_SHA256 with them."
        ));
    }
    Ok((channel.to_owned(), pinned_date.to_owned()))
}

/// The pinned channel and its date.
fn parse_toolchain() -> Result<(String, String), Fail> {
    let file = path_or("FUZZ_TOOLCHAIN_FILE", "fuzz/rust-toolchain.toml")?;
    nightly_from(&read_text(&file)?, &var("FUZZ_NIGHTLY_DATE")).map_err(|m| fail(1, &m))
}

fn cmd_toolchain() -> Result<(), Fail> {
    emit("toolchain", &parse_toolchain()?.0)
}

// ---- downloads and their checks ------------------------------------------------------------------

/// The SHA-256 of `file` is `expected` (64 lower-case hex digits). The error is the message.
///
/// # Errors
/// The pin is not 64 lower-case hex digits, or the file has another hash.
pub fn verify_sha256(file: &Path, expected: &str, what: &str) -> Result<(), String> {
    if !re("^[0-9a-f]{64}$").is_match(expected) {
        return Err(format!(
            "the pinned SHA-256 for {what} in fuzz.yml must be 64 lower-case hex digits"
        ));
    }
    let data = fs::read(file).map_err(|e| format!("cannot read the file to check: {e}"))?;
    let mut actual = String::new();
    for byte in Sha256::digest(&data) {
        write!(actual, "{byte:02x}").map_err(|e| e.to_string())?;
    }
    if actual != expected {
        return Err(format!(
            "{what} does not match the SHA-256 pinned in .github/workflows/fuzz.yml"
        ));
    }
    Ok(())
}

/// rustup writes the SHA-256 of the manifest it installed from, cut to 20 hex digits, to
/// `$RUSTUP_HOME/update-hashes/CHANNEL-HOST`. `Ok` if `file` holds the first 20 digits of `expected`
/// (white space ignored). The error is the message.
///
/// # Errors
/// The file is missing, or holds something else.
pub fn check_update_hash(file: &Path, expected: &str) -> Result<(), String> {
    let want = expected.get(..20).unwrap_or(expected);
    if !file.is_file() {
        return Err("rustup left no update hash for the installed nightly, so the manifest it used cannot be checked".to_owned());
    }
    let got: String = fs::read(file)
        .map_err(|e| format!("cannot read the update hash: {e}"))?
        .into_iter()
        .filter(|b| !b.is_ascii_whitespace() && *b != 0x0b)
        .map(char::from)
        .collect();
    if want.is_empty() || got != want {
        return Err("the manifest rustup installed from is not the one whose SHA-256 is pinned in .github/workflows/fuzz.yml".to_owned());
    }
    Ok(())
}

fn fetch(url: &str, file: &Path) -> Result<(), Fail> {
    Cmd::new("curl")
        .args([
            "--proto",
            "=https",
            "--tlsv1.2",
            "-fsSL",
            "--retry",
            "3",
            "-o",
        ])
        .arg(file)
        .arg(url)
        .run()
        .map_err(|_| fail(1, &format!("download failed: {url}")))
}

/// A new folder `PREFIX.XXXXXX` in `temp`, made by mktemp as before. Left where it is: the runner is
/// thrown away after the job.
fn mktemp(temp: &OsStr, prefix: &str) -> Result<PathBuf, Fail> {
    let mut template = temp.to_owned();
    template.push(format!("/{prefix}.XXXXXX"));
    Ok(PathBuf::from(
        Cmd::new("mktemp").arg("-d").arg(template).capture()?,
    ))
}

/// The channel of the repository's own `rust-toolchain.toml` (the folder this runs in is the root).
fn repo_channel() -> Result<String, Fail> {
    let channel_line = re(r#"^channel *= *"([A-Za-z0-9._-]+)"[[:space:]]*$"#);
    file_lines(&read_text(Path::new("rust-toolchain.toml"))?)
        .into_iter()
        .find_map(|l| channel_line.captures(l))
        .map(|c| c[1].to_owned())
        .ok_or_else(|| {
            fail(
                1,
                "rust-toolchain.toml must name the channel of the repository's toolchain",
            )
        })
}

/// The host triple, from `rustc -vV` of the repository's toolchain, run in the repository root. The
/// toolchain is named in the child's environment, so a `RUSTUP_TOOLCHAIN` somebody exported cannot
/// make it the nightly.
fn repo_host() -> Result<String, Fail> {
    let version_info = Cmd::new("rustc")
        .arg("-vV")
        .env("RUSTUP_TOOLCHAIN", repo_channel()?)
        .capture()?;
    let host: Vec<&str> = version_info
        .split('\n')
        .filter_map(|l| l.strip_prefix("host: "))
        .collect();
    let host = host.join("\n");
    if re("^[a-z0-9_-]+$").is_match(&host) {
        Ok(host)
    } else {
        Err(fail(
            1,
            "could not read the host triple of the repository's toolchain",
        ))
    }
}

/// The install of the pinned toolchain. It names no toolchain on its command line: rustup takes the
/// one in `RUSTUP_TOOLCHAIN`, which wins over any toolchain file in `dir`, and then installs only
/// what `--profile minimal` says. `pub` so that a test can run exactly this with the real rustup.
#[must_use]
pub fn rustup_install(channel: &str, dir: &Path) -> Cmd {
    Cmd::new("rustup")
        .args([
            "toolchain",
            "install",
            "--profile",
            "minimal",
            "--no-self-update",
        ])
        .env("RUSTUP_TOOLCHAIN", channel)
        .current_dir(dir)
}

// What this proves: (1) the manifest of the pinned date, as downloaded here, has the pinned SHA-256
// (early and clear failure for a wrong pin); (2) the manifest rustup used has the same SHA-256.
// rustup downloads the manifest again itself, so its content is not known to be the pinned one until
// this code has compared the hash rustup recorded for it (the first 20 hex digits of its SHA-256,
// in update-hashes) with the pin. No program of the toolchain runs before that comparison, because
// the install names no toolchain on its command line (rustup 1.29; a test checks this with the
// installed rustup). The host triple, which names the update hash file, comes from the repository's
// own `rustc -vV`, read before the install. rustup checks the SHA-256 of every component against the
// manifest. What this does not prove: the 20 digits are 80 bits of the hash, and the file is rustup's
// own record, not a signature; the download from static.rust-lang.org is https only.
fn cmd_install_nightly() -> Result<(), Fail> {
    let (channel, date) = parse_toolchain()?;
    let temp = need_runner_temp()?;
    let dir = mktemp(&temp, "fuzz-nightly")?;
    let manifest = dir.join("channel-rust-nightly.toml");
    fetch(
        &format!("https://static.rust-lang.org/dist/{date}/channel-rust-nightly.toml"),
        &manifest,
    )?;
    let expected = var("FUZZ_NIGHTLY_MANIFEST_SHA256");
    verify_sha256(
        &manifest,
        &expected,
        &format!("the nightly channel manifest of {date}"),
    )
    .map_err(|m| fail(1, &m))?;
    let date_line = format!("date = \"{date}\"");
    if !file_lines(&read_text(&manifest)?).contains(&date_line.as_str()) {
        return Err(fail(
            1,
            &format!("the nightly manifest does not carry the date {date}"),
        ));
    }
    let host = repo_host()?;
    rustup_install(&channel, &dir).run()?;
    let rustup_home = match var("RUSTUP_HOME") {
        home if !home.is_empty() => PathBuf::from(home),
        _ => match var("HOME") {
            home if !home.is_empty() => PathBuf::from(home).join(".rustup"),
            _ => return Err(Fail::new(1, "xtask: HOME is not set")),
        },
    };
    check_update_hash(
        &rustup_home
            .join("update-hashes")
            .join(format!("{channel}-{host}")),
        &expected,
    )
    .map_err(|m| fail(1, &m))?;
    out(&format!(
        "nightly {date}: manifest checked, rustup installed from the pinned manifest\n"
    ))
}

fn cmd_install_cargo_fuzz() -> Result<(), Fail> {
    let temp = need_runner_temp()?;
    let version = var("FUZZ_CARGO_FUZZ_VERSION");
    if !re(r"^[0-9]+\.[0-9]+\.[0-9]+$").is_match(&version) {
        return Err(fail(
            1,
            "FUZZ_CARGO_FUZZ_VERSION must be a version like 0.13.2",
        ));
    }
    let dir = mktemp(&temp, "cargo-fuzz")?;
    let krate = dir.join(format!("cargo-fuzz-{version}.crate"));
    fetch(
        &format!("https://static.crates.io/crates/cargo-fuzz/cargo-fuzz-{version}.crate"),
        &krate,
    )?;
    verify_sha256(
        &krate,
        &var("FUZZ_CARGO_FUZZ_SHA256"),
        &format!("the cargo-fuzz {version} crate"),
    )
    .map_err(|m| fail(1, &m))?;
    let members = Cmd::new("tar").arg("-tzf").arg(&krate).capture()?;
    // The version goes into the pattern as it is, so its dots match any character (as in the bash script).
    let own_folder = re(&format!("^cargo-fuzz-{version}/"));
    if herestring_lines(&members)
        .iter()
        .any(|member| !own_folder.is_match(member))
    {
        return Err(fail(
            1,
            "the cargo-fuzz crate holds files outside its own folder",
        ));
    }
    let src = dir.join("src");
    fs::create_dir(&src)?;
    Cmd::new("tar")
        .arg("-xzf")
        .arg(&krate)
        .arg("-C")
        .arg(&src)
        .arg("--strip-components=1")
        .run()?;
    if !src.join("Cargo.lock").is_file() {
        return Err(fail(1, "the cargo-fuzz crate ships no Cargo.lock"));
    }
    // From the repository root, so that rustup picks the repository's toolchain and not the nightly.
    Cmd::new("cargo")
        .args(["install", "--locked", "--path"])
        .arg(&src)
        .current_dir(env::current_dir()?)
        .run()?;
    // What `cargo fuzz --version` printed counts, whatever its exit code (as inside `[[ $(...) == ... ]]`).
    let installed = Cmd::new("cargo")
        .args(["fuzz", "--version"])
        .capture_partial()
        .unwrap_or_else(|fail| {
            fail.report();
            String::new()
        });
    if !installed.contains(&version) {
        return Err(fail(
            1,
            &format!("the installed cargo-fuzz is not version {version}"),
        ));
    }
    Ok(())
}

// ---- run -----------------------------------------------------------------------------------------

/// Lines of run.sh's summary that may be shown. Anything else is counted and dropped.
const SHOWN: &str = r"^(?:target|result|runs|seed|commit|slow_inputs|finding_sha256|finding_size): [A-Za-z0-9 ._/(),:=-]{0,200}$";

/// The lines of `raw` that may be shown (each with its newline), and how many were dropped.
fn shown_lines(raw: &str) -> (String, usize) {
    let shown_pattern = re(SHOWN);
    let (mut shown, mut dropped) = (String::new(), 0);
    for line in herestring_lines(raw) {
        if shown_pattern.is_match(line) {
            shown.push_str(line);
            shown.push('\n');
        } else {
            dropped += 1;
        }
    }
    (shown, dropped)
}

/// The number of the first `slow_inputs: N` line, as written.
fn slow_inputs(raw: &str) -> Option<String> {
    re(r"(?:^|\n)slow_inputs: ([0-9]{1,9})(?:\n|$)")
        .captures(raw)
        .map(|c| c[1].to_owned())
}

fn cmd_run(args: &[OsString]) -> Result<(), Fail> {
    let target = first_arg(args);
    if !re("^[a-z_]+$").is_match(&target) {
        return Err(fail(1, "not a target name"));
    }
    let temp = need_runner_temp()?;
    let seconds = parse_seconds(default_seconds(&target))?;
    let mut out_dir = temp;
    out_dir.push(format!("/fuzz-{target}"));
    // stderr is dropped: run.sh keeps it empty on purpose, and nothing from it may reach the log.
    let (status, raw) = Cmd::new(path_or("FUZZ_RUN_SH", "fuzz/run.sh")?)
        .arg(&target)
        .arg(seconds.to_string())
        .arg(out_dir)
        .capture_hidden();
    // A shell drops NUL bytes from `$(...)`.
    let raw = raw.replace('\0', "");
    let raw = raw.trim_end_matches('\n');
    let (shown, dropped) = shown_lines(raw);
    out(&shown)?;
    if dropped > 0 {
        out(&format!("({dropped} line(s) of run.sh output not shown)\n"))?;
    }
    summary(&format!("### Fuzz {target} ({seconds} s)"))?;
    summary("```text")?;
    summary(shown.strip_suffix('\n').unwrap_or(&shown))?;
    summary("```")?;
    if let Some(digits) = slow_inputs(raw)
        && digits.parse::<u32>().is_ok_and(|n| n > 0)
    {
        out(&format!(
            "::warning::target {target}: slow inputs found ({digits}), repeat locally (fuzz/README.md)\n"
        ))?;
    }
    // A clean exit status is not enough: run.sh must also say so.
    if status == 0 && !herestring_lines(raw).contains(&"result: clean") {
        return Err(fail(
            2,
            &format!(
                "target {target}: could not run (fuzz/run.sh exited 0 but did not report 'result: clean')."
            ),
        ));
    }
    match status {
        0 => Ok(()),
        1 => Err(fail(
            1,
            &format!(
                "target {target}: FINDING. Nothing was uploaded or cached. The input stays on the runner; repeat it locally with the commit and seed above, starting from the committed seeds (fuzz/README.md); runs are time-limited, so a repeat is not exact. Report it privately (SECURITY.md)."
            ),
        )),
        other => Err(fail(
            2,
            &format!(
                "target {target}: could not run (fuzz/run.sh status {other}). Nothing was uploaded or cached. The result line above says why."
            ),
        )),
    }
}

/// Run `COMMAND` (the arguments after `fuzz-ci`).
///
/// # Errors
/// An unknown command is exit code 2; a check that fails is exit code 1 (2 for `run`, when the
/// fuzzer could not run); both with an `::error::` line on standard output.
pub fn run(args: &[OsString]) -> Result<(), Fail> {
    let rest = args.get(1..).unwrap_or_default();
    match first_arg(args).as_str() {
        "seconds" => cmd_seconds(),
        "matrix" => cmd_matrix(),
        "toolchain" => cmd_toolchain(),
        "install-nightly" => cmd_install_nightly(),
        "install-cargo-fuzz" => cmd_install_cargo_fuzz(),
        "run" => cmd_run(rest),
        _ => Err(fail(2, USAGE)),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// A file with `content` in a folder of its own that is removed when the test ends.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(content: Option<&str>) -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let dir = env::temp_dir().join(format!(
                "xtask-fuzz-ci-unit-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            let file = dir.join("file");
            if let Some(content) = content {
                fs::write(&file, content).unwrap();
            }
            Self(file)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    // The cases of fuzz-ci-selftest.sh, "seconds".
    #[test]
    fn seconds_from_the_input() {
        assert_eq!(seconds_from("", 300), Some(300));
        assert_eq!(seconds_from("", 1800), Some(1800));
        for ok in ["10", "300", "3600", "1234"] {
            assert_eq!(seconds_from(ok, 1800), ok.parse().ok(), "{ok}");
        }
        for bad in [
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
            "\u{663}\u{660}",
            "+30",
            "30\n",
        ] {
            assert_eq!(seconds_from(bad, 300), None, "{bad:?}");
        }
    }

    /// A renamed target would otherwise fall back to the short time without a word.
    #[test]
    fn the_slow_targets_exist_and_run_longer() {
        let listed = manifest_targets(include_str!("../../fuzz/Cargo.toml"));
        for target in listed.lines() {
            let slow = SLOW_TARGETS.contains(&target);
            assert_eq!(default_seconds(target), if slow { 1800 } else { 300 });
        }
        for target in SLOW_TARGETS {
            assert!(listed.lines().any(|l| l == target), "{target}");
        }
        assert!((MIN_SECONDS..=MAX_SECONDS).contains(&SLOW_DEFAULT_SECONDS));
    }

    // fuzz-ci-selftest.sh, "matrix": the manifest and the workflow, at function level.
    const MANIFEST: &str = "[package]\nname = \"x\"\n[[bin]]\nname = \"aa\"\npath = \"a.rs\"\n[[bin]]\nname = \"bb_c\"\npath = \"b.rs\"\n[profile.release]\nname = \"not_a_bin\"\n";

    #[test]
    fn manifest_names_come_from_bin_tables_only() {
        assert_eq!(manifest_targets(MANIFEST), "aa\nbb_c");
        assert_eq!(manifest_targets(""), "");
        assert_eq!(manifest_targets("[package]\nname = \"x\"\n"), "");
        // Sorted, whatever the order; a trailing comment stays in the name (awk did the same).
        assert_eq!(
            manifest_targets(
                "[[bin]]\nname=\"zz\"\n[[bin]]\nname = \"aa\"  \n[[bin]]\nname = \"b\" # c\n"
            ),
            "aa\nb\" # c\nzz"
        );
    }

    #[test]
    fn workflow_names_come_from_exactly_one_line() {
        let wf = |line: &str| format!("jobs:\n  f:\n    strategy:\n      matrix:\n{line}\n");
        assert_eq!(
            workflow_targets(&wf("        target: [aa, bb_c]")).as_deref(),
            Some("aa\nbb_c")
        );
        assert_eq!(
            workflow_targets(&wf("        target: [bb_c, aa]")).as_deref(),
            Some("aa\nbb_c")
        );
        assert_eq!(
            workflow_targets(&wf("        target: [ b ,a,   ]   ")).as_deref(),
            Some("\na\nb")
        );
        for none in [
            "        other: 1",
            "        target: [aa]\n        target: [bb_c]",
            "target: [aa]",
            "        target:[aa]",
            "        target: [Aa]",
            "        target: []",
        ] {
            assert_eq!(workflow_targets(&wf(none)), None, "{none:?}");
        }
    }

    #[test]
    fn names_in_messages_cannot_carry_anything_but_letters() {
        assert_eq!(safe_names("ab_c"), "ab_c");
        assert_eq!(safe_names("A-b2::error::"), "??b???error??");
        assert_eq!(safe_names("\u{e9}"), "??");
        assert_eq!(name_list(&[]), "none");
        assert_eq!(name_list(&["a", "b"]), "a b ");
        assert_eq!(name_list(&[""]), " ");
    }

    #[test]
    fn comm_and_uniq_work_like_the_tools() {
        let (a, b) = comm(&["a", "b", "d"], &["b", "c", "d", "e"]);
        assert_eq!((a, b), (vec!["a"], vec!["c", "e"]));
        // Lines count as often as they stand (comm matches them one by one).
        let (a, b) = comm(&["aa"], &["aa", "aa"]);
        assert_eq!((a, b), (vec![], vec!["aa"]));
        assert_eq!(repeated(&["a", "a", "a", "b", "c", "c"]), ["a", "c"]);
        assert_eq!(repeated(&["a", "b"]), Vec::<&str>::new());
        assert_eq!(repeated(&[]), Vec::<&str>::new());
    }

    // fuzz-ci-selftest.sh, "toolchain".
    #[test]
    fn toolchain_and_pinned_date() {
        let tc = |channel: &str| {
            format!("[toolchain]\nchannel = \"{channel}\"\nprofile = \"minimal\"\n")
        };
        assert_eq!(
            nightly_from(&tc("nightly-2026-12-16"), "2026-12-16"),
            Ok(("nightly-2026-12-16".to_owned(), "2026-12-16".to_owned()))
        );
        let differs = nightly_from(&tc("nightly-2026-12-16"), "2026-12-17").unwrap_err();
        assert!(
            differs.contains("fuzz/rust-toolchain.toml says 2026-12-16"),
            "{differs}"
        );
        assert!(
            differs.contains(".github/workflows/fuzz.yml pins 2026-12-17"),
            "{differs}"
        );
        for bad in [
            "nightly",
            "stable",
            "nightly-2026-12-1",
            "nightly-2026-12-16x",
            "1.85",
        ] {
            let message = nightly_from(&tc(bad), "2026-12-16").unwrap_err();
            assert!(
                message.starts_with("fuzz/rust-toolchain.toml must name one dated nightly"),
                "{bad}: {message}"
            );
        }
        for bad in ["latest", "", "2026-12-1", "2026-12-16 "] {
            let message = nightly_from(&tc("nightly-2026-12-16"), bad).unwrap_err();
            assert!(
                message.starts_with("FUZZ_NIGHTLY_DATE in .github/workflows/fuzz.yml"),
                "{bad}: {message}"
            );
        }
        // No channel line, or two of them: not one dated nightly.
        assert!(nightly_from("[toolchain]\n", "2026-12-16").is_err());
        let twice = "channel = \"nightly-2026-12-16\"\nchannel = \"nightly-2026-12-16\"\n";
        assert!(nightly_from(twice, "2026-12-16").is_err());
        // The text of a person never reaches a message.
        let hostile = nightly_from(&tc("::error::pwn"), "2026-12-16").unwrap_err();
        assert!(!hostile.contains("pwn"), "{hostile}");
    }

    // fuzz-ci-selftest.sh, "checksum and manifest helpers (sourced)".
    #[test]
    fn sha256_check() {
        let file = TempFile::new(Some("hello\n"));
        let good = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";
        assert_eq!(verify_sha256(&file.0, good, "the test file"), Ok(()));
        let mismatch = verify_sha256(&file.0, &"0".repeat(64), "the test file").unwrap_err();
        assert_eq!(
            mismatch,
            "the test file does not match the SHA-256 pinned in .github/workflows/fuzz.yml"
        );
        for pin in [
            good.to_uppercase(),
            good[..63].to_owned(),
            String::new(),
            format!("{good}0"),
        ] {
            let message = verify_sha256(&file.0, &pin, "the test file").unwrap_err();
            assert!(message.contains("64 lower-case hex"), "{pin}: {message}");
        }
    }

    #[test]
    fn update_hash_check() {
        let pin = "5f61c552c54b00b0576dd52fae2315e879bcc5e71a7a2d4a9d9b74d0a3486829";
        let check = |content: Option<&str>, pin: &str| {
            let file = TempFile::new(content);
            check_update_hash(&file.0, pin)
        };
        assert_eq!(check(Some("5f61c552c54b00b0576d"), pin), Ok(()));
        assert_eq!(check(Some("5f61c552c54b00b0576d\n"), pin), Ok(()));
        assert_eq!(check(Some(" 5f61c552\tc54b00b0576d \r\n"), pin), Ok(()));
        assert!(
            check(None, pin)
                .unwrap_err()
                .contains("left no update hash")
        );
        for (content, pin) in [
            ("5f61c552c54b00b0576e", pin),
            ("", pin),
            ("", ""),
            ("5f61c552c54b00b0576", pin),
            (pin, pin),
        ] {
            let message = check(Some(content), pin).unwrap_err();
            assert!(
                message.starts_with("the manifest rustup installed from is not the one"),
                "{content:?}: {message}"
            );
        }
    }

    // fuzz-ci-selftest.sh, "run": what is shown, and what is only counted.
    #[test]
    fn only_summary_lines_of_a_fixed_form_are_shown() {
        let raw =
            "target: api_enroll\nresult: clean\nruns: 10\nseed: 5\ncommit: abc\nslow_inputs: 0";
        assert_eq!(shown_lines(raw), (format!("{raw}\n"), 0));
        let junk = "::error::injected\nthread panicked: SECRETBYTES-IN-STDOUT\nresult: bad`tick\nresult: <b>\nTarget: x\nresult:clean\n\nresult: \u{e9}";
        assert_eq!(shown_lines(junk), (String::new(), 8));
        // The value is cut at 200 characters, the key list is fixed, an empty output is one empty line.
        let long = |n: usize| format!("seed: {}", "1".repeat(n));
        assert_eq!(shown_lines(&long(200)).1, 0);
        assert_eq!(shown_lines(&long(201)).1, 1);
        assert_eq!(shown_lines("").1, 1);
        assert_eq!(
            shown_lines("finding_sha256: ab12\nfinding_size: 99\nother: 1").1,
            1
        );
    }

    #[test]
    fn slow_inputs_are_read_from_the_first_line_only() {
        assert_eq!(slow_inputs("slow_inputs: 3").as_deref(), Some("3"));
        assert_eq!(
            slow_inputs("a: 1\nslow_inputs: 0003\nb: 2").as_deref(),
            Some("0003")
        );
        assert_eq!(
            slow_inputs("slow_inputs: 0\nslow_inputs: 5").as_deref(),
            Some("0")
        );
        for none in [
            "",
            "slow_inputs: 1234567890",
            "slow_inputs: 5 ",
            "xslow_inputs: 5",
            "slow_inputs: x",
            "slow_inputs:5",
        ] {
            assert_eq!(slow_inputs(none), None, "{none:?}");
        }
    }
}
