//! What the release scripts share: the Rust twin of `scripts/release-lib.sh` (which stays in bash,
//! because `release-meta.sh` and the tag's own scripts source it), and the ports of
//! `release-changelog.sh`, `release-prep.sh` and `release-tag.sh`.
//!
//! The twin must never drift from the bash file. `xtask/tests/it/release_lib.rs` runs both against
//! one table of cases, and `xtask __release-lib FUNCTION ARGS...` is how that test reaches this
//! side. Each function says which bash function it replaces.

mod auto_tag;
pub mod changelog;
pub mod prep;
pub mod tag;

use std::ffi::OsString;
use std::io::{self, Write};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::fail::{self, Fail};
use crate::run::Cmd;

pub use crate::text::is_release_version;

/// `git ARGS`.
pub(crate) fn git(args: &[&str]) -> Cmd {
    Cmd::new("git").args(args.iter().copied())
}

/// The output of a command that may fail: what it printed, even if it failed afterwards, or nothing
/// if it did not start. For the places where the bash script put a `$(...)` inside a test, which
/// uses the output whatever the exit code.
pub(crate) fn output_or_empty(cmd: &Cmd) -> String {
    cmd.capture_partial().unwrap_or_default()
}

/// `owner/name` of the repository `gh` picks. The bash scripts asked `gh` to cut the field out with
/// `--jq`; here the JSON is parsed in-process. `command` is the name the message starts with.
pub(crate) fn repository_name(command: &str) -> Result<String, Fail> {
    let json = gh_json()
        .args(["repo", "view", "--json", "nameWithOwner"])
        .capture()?;
    let value: Value = serde_json::from_str(&json).map_err(|_| {
        Fail::new(
            1,
            format!("{command}: cannot read the answer of 'gh repo view'"),
        )
    })?;
    Ok(value["nameWithOwner"].as_str().unwrap_or("null").to_owned())
}

/// The marker of an SSH signature block in a tag object.
const SSH_BLOCK: &str = "-----BEGIN SSH SIGNATURE-----";

/// `has_ssh_signature`: the text of a tag object (`git cat-file tag`) carries an SSH signature block.
/// git picks the verifier from the block it finds, so a tag with a PGP or X.509 block must not pass.
#[must_use]
pub fn has_ssh_signature(text: &str) -> bool {
    text.contains(SSH_BLOCK)
}

/// `verify_ssh_tag`: `tag_ref` is an annotated tag whose object holds an SSH signature by a key in
/// `signers`. Only the SSH verifier can run: the gpg programs are replaced by `false`, so a PGP or
/// X.509 block cannot be handed to a gpg that says yes. Both parts are needed: the first refuses a
/// tag with no SSH block, the second keeps git from choosing another verifier for a tag whose text
/// merely contains the SSH marker.
#[must_use]
pub fn verify_ssh_tag(tag_ref: &str, signers: &str) -> bool {
    verify_ssh_tag_in(tag_ref, signers, false)
}

/// `verify_ssh_tag`, and with `no_replace` also without the replace refs of the repository
/// (`GIT_NO_REPLACE_OBJECTS=1`), so that the object that is checked is the one the name points to and
/// not a stand-in. It does not check the name or the commit of the tag: the caller must.
#[must_use]
pub fn verify_ssh_tag_in(tag_ref: &str, signers: &str, no_replace: bool) -> bool {
    let plain = |cmd: Cmd| {
        if no_replace {
            cmd.env("GIT_NO_REPLACE_OBJECTS", "1")
        } else {
            cmd
        }
    };
    let Ok(object) = plain(Cmd::new("git").args(["cat-file", "tag", tag_ref])).capture() else {
        return false;
    };
    if !has_ssh_signature(&object) {
        let _ = writeln!(io::stderr(), "{tag_ref} has no SSH signature");
        return false;
    }
    plain(
        Cmd::new("git")
            .args([
                "-c",
                "gpg.format=ssh",
                "-c",
                "gpg.program=false",
                "-c",
                "gpg.openpgp.program=false",
                "-c",
                "gpg.x509.program=false",
                "-c",
            ])
            .arg(format!("gpg.ssh.allowedSignersFile={signers}"))
            .args(["verify-tag", tag_ref]),
    )
    .run()
    .is_ok()
}

/// `workspace_version`: what `sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p'`
/// prints for the text of a `Cargo.toml`: the value of every `version = "..."` line between a
/// `[workspace.package]` line and the next line that starts with `[`, one per line, each with its
/// newline. Callers cut trailing newlines, as `$(...)` does.
#[must_use]
pub fn workspace_version(text: &str) -> String {
    let mut out = String::new();
    let mut in_section = false;
    for line in lines(text) {
        if in_section {
            if let Some(value) = line
                .strip_prefix("version = \"")
                .and_then(|rest| rest.strip_suffix('"'))
            {
                out.push_str(value);
                out.push('\n');
            }
            in_section = !line.starts_with('[');
        } else {
            // The start line is not tested for the end, and the line that ends a section is not
            // tested for a start, as in sed.
            in_section = line.starts_with("[workspace.package]");
        }
    }
    out
}

/// The records of a text, as sed and awk see them: split at `\n`, and no empty record after a final
/// newline.
fn lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    text.strip_suffix('\n')
        .unwrap_or(text)
        .split('\n')
        .collect()
}

/// `changelog_has`: `changelog` has a line that starts with `## [VERSION]`. The bash function turns
/// the version into a regular expression with only the dots escaped; callers pass a version that
/// `is_release_version` accepted, where that is the same as a literal match.
#[must_use]
pub fn changelog_has(changelog: &[u8], version: &str) -> bool {
    let heading = format!("## [{version}]").into_bytes();
    changelog
        .split(|b| *b == b'\n')
        .any(|line| line.starts_with(&heading))
}

/// `gh`, for an answer that is parsed as JSON. The bash scripts cut the field out with `gh --jq`, which
/// never colours; the raw JSON of `gh` is coloured when `CLICOLOR_FORCE` is set (to anything but 0) or
/// `GH_FORCE_TTY` is, and then it is not JSON. So the colour is switched off here: `CLICOLOR_FORCE=0`
/// and `NO_COLOR=1` (both are needed: the first wins over the second in `gh`), and `GH_FORCE_TTY`
/// empty, which `gh` takes as not set. Every `gh` call whose JSON is read by a port goes through this.
#[must_use]
pub fn gh_json() -> Cmd {
    Cmd::new("gh")
        .env("CLICOLOR_FORCE", "0")
        .env("NO_COLOR", "1")
        .env("GH_FORCE_TTY", "")
}

/// `ci_ok`: true only if a "CI OK" check run, reported by the GitHub Actions app, succeeded and
/// belongs to the push run of `.github/workflows/ci.yml` on exactly `sha`. A check of the name alone
/// would not do: any app can report a check with that name. Needs `gh` with read access to checks and
/// actions.
#[must_use]
pub fn ci_ok(repo: &str, sha: &str) -> bool {
    ci_ok_with(
        &|endpoint| gh_json().args(["api", endpoint]).capture_partial().ok(),
        repo,
        sha,
    )
}

/// `ci_ok` with the answer to a GitHub API request (the text of the JSON, or `None` when the request
/// failed) given by `get`. A failed request, or an answer that is not what is expected, is a "no",
/// never an error: the bash function ends in "no" for the same input.
#[must_use]
pub fn ci_ok_with(get: &dyn Fn(&str) -> Option<String>, repo: &str, sha: &str) -> bool {
    let checks = format!("repos/{repo}/commits/{sha}/check-runs?check_name=CI%20OK&per_page=100");
    let Some(checks) = get(&checks).and_then(|text| read_answer(&text)) else {
        return false;
    };
    // jq's `.check_runs[]` goes through the items of an array or the values of an object, and fails
    // on anything else.
    let runs: Vec<&Value> = match &checks["check_runs"] {
        Value::Array(items) => items.iter().collect(),
        Value::Object(map) => map.values().collect(),
        _ => return false,
    };
    for check in runs {
        // `.app.slug` fails for an entry that is not an object (or null), and for an `app` that is
        // not one: jq stops there, and so does this (what came before was already looked at).
        match check {
            Value::Null => continue,
            Value::Object(fields)
                if fields
                    .get("app")
                    .is_none_or(|app| app.is_null() || app.is_object()) => {}
            _ => return false,
        }
        let succeeded = check["app"]["slug"] == "github-actions"
            && check["status"] == "completed"
            && check["conclusion"] == "success";
        let Some(url) = check["details_url"].as_str().filter(|_| succeeded) else {
            continue;
        };
        // The bash loop splits the jq output at blanks.
        for word in url.split([' ', '\t', '\n']).filter(|w| !w.is_empty()) {
            let Some(run_id) = run_id_of(word) else {
                continue;
            };
            let Some(run) = get(&format!("repos/{repo}/actions/runs/{run_id}"))
                .and_then(|text| read_answer(&text))
            else {
                continue;
            };
            let path = run["path"].as_str().unwrap_or_default();
            let is_ci_yml =
                path == ".github/workflows/ci.yml" || path.starts_with(".github/workflows/ci.yml@");
            if is_ci_yml
                && run["event"] == "push"
                && run["head_sha"] == sha
                && run["conclusion"] == "success"
            {
                return true;
            }
        }
    }
    false
}

/// The JSON in an answer of `gh api`. An answer that is not JSON (nothing is not an answer: the
/// request failed, and `gh` said why) is a "no", with a line saying so.
fn read_answer(text: &str) -> Option<Value> {
    let value = serde_json::from_str(text).ok();
    if value.is_none() && !text.trim().is_empty() {
        fail::warn("cannot read the answer of 'gh api'");
    }
    value
}

/// The run id in the URL of a job of a GitHub Actions run (`https://github.com/O/R/actions/runs/ID/job/J`).
fn run_id_of(url: &str) -> Option<&str> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^https://github\.com/[^/]*/[^/]*/actions/runs/([0-9]+)/job/")
            .unwrap_or_else(|e| unreachable!("bad pattern: {e}"))
    });
    re.captures(url)?.get(1).map(|m| m.as_str())
}

/// The internal command `__release-lib FUNCTION ARGS...`: one of the functions above with the exit
/// code and output of its bash twin (0 for true, 1 for false), for the shared test table. Not a
/// maintainer command, so it is not in any usage text.
///
/// # Errors
/// A wrong function name or argument count is a usage error; a false answer is exit code 1 without a
/// message.
pub fn lib_command(args: &[OsString]) -> Result<(), Fail> {
    let words: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let answer = match words.as_slice() {
        ["is_release_version", version] => is_release_version(version),
        ["has_ssh_signature", text] => has_ssh_signature(text),
        ["verify_ssh_tag", tag_ref, signers] => verify_ssh_tag(tag_ref, signers),
        ["changelog_has", version] => changelog_has(&std::fs::read("CHANGELOG.md")?, version),
        ["ci_ok", repo, sha] => ci_ok(repo, sha),
        ["workspace_version"] => return print_version("Cargo.toml"),
        ["workspace_version", file] => return print_version(file),
        _ => return Err(Fail::usage("bad arguments for __release-lib")),
    };
    if answer { Ok(()) } else { Err(Fail::silent(1)) }
}

fn print_version(file: &str) -> Result<(), Fail> {
    let text = std::fs::read_to_string(file)?;
    fail::write_all(&mut io::stdout().lock(), &workspace_version(&text))
}
