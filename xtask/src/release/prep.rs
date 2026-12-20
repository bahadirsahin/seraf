//! `just release-prep [VERSION]` (ADR 0013, ADR 0021). Runs on the maintainer's machine.
//!
//! Checks: clean tree, on `main`, `main` equals `origin/main`, "CI OK" is green on that commit (from
//! the `ci.yml` push run). Then runs release-plz on a new `release/vX.Y.Z` branch: `release-plz
//! update` picks the version from the Conventional Commits; with VERSION (needed for `X.Y.Z-rc.N`)
//! it runs `release-plz update` for the changelog and then `release-plz set-version VERSION`.
//! `release-changelog` merges the per-crate changelog sections. It also refreshes `fuzz/Cargo.lock`
//! (own workspace) when `fuzz/` exists. Config: `release-plz.toml`. Commits the result and prints the
//! push and PR commands.
//!
//! Needs: git, gh (logged in), cargo, release-plz. A command that fails and is not checked on its
//! own ends the run with its exit code and no extra text, as `set -e` did in the bash script.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::Value;

use super::{changelog, changelog_has, ci_ok, gh_json, is_release_version, workspace_version};
use crate::fail::{self, Fail};
use crate::run::Cmd;

/// `release-plz.toml` is written for this exact version; a newer one may change its defaults.
const RELEASE_PLZ_VERSION: &str = "0.5.0";
const FUZZ_LOCK: &str = "fuzz/Cargo.lock";

fn fail(message: impl AsRef<str>) -> Fail {
    Fail::new(1, format!("release-prep: {}", message.as_ref()))
}

/// The output of a command that may fail: what it printed, even if it failed afterwards, or nothing
/// if it did not start. For the places where the bash script put a `$(...)` inside a test, which
/// uses the output whatever the exit code.
fn output_or_empty(cmd: &Cmd) -> String {
    cmd.capture_partial().unwrap_or_default()
}

fn git(args: &[&str]) -> Cmd {
    Cmd::new("git").args(args.iter().copied())
}

/// `command -v TOOL`: an executable file of that name in a folder of `PATH`.
fn installed(tool: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| {
            fs::metadata(dir.join(tool))
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    })
}

/// The command.
///
/// # Errors
/// Exit code 1 with a message for a check that fails; any other failure carries the exit code of the
/// command that failed.
pub fn run(args: &[OsString]) -> Result<(), Fail> {
    // The top level of the repository; outside a repository, stay where we are, as `cd ""` did.
    if let Ok(top) = git(&["rev-parse", "--show-toplevel"]).capture()
        && !top.is_empty()
    {
        std::env::set_current_dir(&top).map_err(|_| Fail::silent(1))?;
    }
    if args.len() > 1 {
        return Err(fail("usage: just release-prep [X.Y.Z|X.Y.Z-rc.N]"));
    }
    let wanted = args
        .first()
        .map_or_else(String::new, |a| a.to_string_lossy().into_owned());
    if !wanted.is_empty() && !is_release_version(&wanted) {
        return Err(fail(format!("'{wanted}' is not X.Y.Z or X.Y.Z-rc.N")));
    }
    check_start()?;
    let sections_before = count_sections();
    switch_to_release_branch(&wanted)?;
    let has_fuzz = update_files(&wanted, sections_before)?;
    let version = check_result(&wanted)?;
    if wanted.is_empty() {
        git(&["branch", "-m", &format!("release/v{version}")]).run()?;
    }
    commit(&version, has_fuzz)
}

/// Every check before anything is changed: the tools, a clean `main` that equals `origin/main`, a
/// green "CI OK" on it, and no pre-release tag that release-plz could not see.
fn check_start() -> Result<(), Fail> {
    for tool in ["git", "gh", "cargo", "release-plz"] {
        if !installed(tool) {
            return Err(fail(format!("'{tool}' is not installed")));
        }
    }
    if output_or_empty(&Cmd::new("release-plz").arg("--version"))
        != format!("release-plz {RELEASE_PLZ_VERSION}")
    {
        return Err(fail(format!(
            "need release-plz {RELEASE_PLZ_VERSION}: cargo install --locked release-plz@{RELEASE_PLZ_VERSION}"
        )));
    }

    if !output_or_empty(&git(&["status", "--porcelain"])).is_empty() {
        return Err(fail(
            "the working tree is not clean; commit or stash your changes",
        ));
    }
    if output_or_empty(&git(&["rev-parse", "--abbrev-ref", "HEAD"])) != "main" {
        return Err(fail("switch to main first"));
    }
    git(&["fetch", "--quiet", "origin", "main"]).run()?;
    let head = git(&["rev-parse", "HEAD"]).capture()?;
    if head != output_or_empty(&git(&["rev-parse", "origin/main"])) {
        return Err(fail(
            "main is not up to date with origin/main; run 'git pull --ff-only'",
        ));
    }
    let repo = repository_name()?;
    if !ci_ok(&repo, &head) {
        return Err(fail(format!(
            "'CI OK' is not green on {head} yet; wait for the CI run on main"
        )));
    }

    // release-plz 0.5.0 (git_only) sees only vX.Y.Z tags: after a pre-release tag it would miss the
    // commits since that tag and set-version would rename an old section. Such releases are prepared
    // by hand (docs/release.md, "Release candidates and the first final release").
    // The tags on origin, not local ones (a stale local tag could hide the newest pre-release).
    let tags = git(&[
        "-c",
        "versionsort.suffix=-",
        "ls-remote",
        "--tags",
        "--refs",
        "--sort=-v:refname",
        "origin",
        "v*",
    ])
    .capture()?;
    let newest_tag = tags
        .lines()
        .next()
        .and_then(|line| {
            line.rfind("refs/tags/")
                .map(|at| &line[at + "refs/tags/".len()..])
        })
        .unwrap_or_default();
    if newest_tag.contains('-') {
        return Err(fail(format!(
            "the newest tag is the pre-release {newest_tag}, which release-plz cannot see; prepare this release by hand (docs/release.md)"
        )));
    }
    Ok(())
}

fn switch_to_release_branch(wanted: &str) -> Result<(), Fail> {
    let branch = if wanted.is_empty() {
        "release/next".to_owned()
    } else {
        format!("release/v{wanted}")
    };
    git(&["switch", "-c", &branch]).run()
}

/// Run release-plz and cargo; returns whether `fuzz/` exists.
fn update_files(wanted: &str, sections_before: usize) -> Result<bool, Fail> {
    // update writes one CHANGELOG.md section per crate; release-changelog merges them into one.
    // With VERSION, set-version then sets the exact version and renames that section.
    Cmd::new("release-plz").arg("update").run()?;
    changelog::merge_file(&current_version()?)?;
    // Fail closed if release-plz wrote no new section: set-version would otherwise rename an old one.
    if count_sections() <= sections_before {
        return Err(fail(
            "release-plz wrote no new CHANGELOG.md section (no changes it can see since the last vX.Y.Z tag); prepare this release by hand (docs/release.md)",
        ));
    }
    if !wanted.is_empty() {
        Cmd::new("release-plz")
            .args(["set-version", wanted])
            .run()?;
    }
    Cmd::new("cargo").args(["update", "--workspace"]).run()?;
    // The fuzz harness is its own workspace with its own Cargo.lock, which lists our crates with
    // their version: refresh it, and let only those path crates change (never a registry dependency).
    let has_fuzz = Path::new("fuzz/Cargo.toml").is_file();
    if has_fuzz {
        Cmd::new("cargo")
            .args([
                "update",
                "--workspace",
                "--manifest-path",
                "fuzz/Cargo.toml",
            ])
            .run()?;
        if !only_path_crates_changed() {
            return Err(fail(
                "fuzz/Cargo.lock changed more than the versions of our crates; run 'git checkout fuzz/Cargo.lock' and look at 'cargo update --workspace --manifest-path fuzz/Cargo.toml'",
            ));
        }
    }
    Ok(has_fuzz)
}

/// The new version, after the checks of what release-plz left in `Cargo.toml` and `CHANGELOG.md`.
fn check_result(wanted: &str) -> Result<String, Fail> {
    if git(&["diff", "--quiet", "HEAD", "--", "Cargo.toml"])
        .run()
        .is_ok()
    {
        return Err(fail(
            "release-plz left the workspace version unchanged; pass the version, e.g. just release-prep 0.1.0",
        ));
    }
    let version = current_version()?;
    if !is_release_version(&version) {
        return Err(fail(format!(
            "release-plz left version '{version}' in Cargo.toml"
        )));
    }
    if !wanted.is_empty() && version != wanted {
        return Err(fail(format!(
            "Cargo.toml says {version}, expected {wanted}"
        )));
    }
    if !changelog_has(&fs::read("CHANGELOG.md").unwrap_or_default(), &version) {
        return Err(fail(format!(
            "CHANGELOG.md has no '## [{version}]' section after release-plz; fix it by hand"
        )));
    }
    Ok(version)
}

fn commit(version: &str, has_fuzz: bool) -> Result<(), Fail> {
    Cmd::new("cargo")
        .args(["check", "--workspace", "--locked"])
        .run()?;
    if has_fuzz {
        // Only the exit code matters.
        Cmd::new("cargo")
            .args([
                "metadata",
                "--locked",
                "--format-version",
                "1",
                "--manifest-path",
                "fuzz/Cargo.toml",
            ])
            .capture()?;
    }

    git(&["add", "Cargo.toml", "Cargo.lock", "CHANGELOG.md"]).run()?;
    if has_fuzz {
        git(&["add", FUZZ_LOCK]).run()?;
    }
    git(&[
        "commit",
        "--message",
        &format!("chore(release): v{version}"),
    ])
    .run()?;
    let next = format!(
        "
Prepared release v{version} on branch release/v{version}. Next:
  git push -u origin release/v{version}
  gh pr create --title \"chore(release): v{version}\" --body \"Release v{version} (ADR 0013).\"
After the pull request is squash-merged and CI is green on main: just release-tag
"
    );
    fail::write_all(&mut io::stdout().lock(), &next)
}

/// `owner/name` of the repository `gh` picks. The bash script asked `gh` to cut the field out with
/// `--jq`; here the JSON is parsed in-process.
fn repository_name() -> Result<String, Fail> {
    let json = gh_json()
        .args(["repo", "view", "--json", "nameWithOwner"])
        .capture()?;
    let value: Value = serde_json::from_str(&json)
        .map_err(|_| Fail::new(1, "release-prep: cannot read the answer of 'gh repo view'"))?;
    Ok(value["nameWithOwner"].as_str().unwrap_or("null").to_owned())
}

/// The `[workspace.package]` version of `Cargo.toml`, as `$(workspace_version)` gave it.
fn current_version() -> Result<String, Fail> {
    let text = fs::read_to_string("Cargo.toml")?;
    Ok(workspace_version(&text).trim_end_matches('\n').to_owned())
}

/// The number of lines of `CHANGELOG.md` that start a version section (`## [` and a digit).
fn count_sections() -> usize {
    fs::read("CHANGELOG.md")
        .unwrap_or_default()
        .split(|b| *b == b'\n')
        .filter(|line| {
            line.strip_prefix(b"## [")
                .is_some_and(|rest| rest.first().is_some_and(u8::is_ascii_digit))
        })
        .count()
}

/// True when `fuzz/Cargo.lock` differs from `HEAD` only in packages without a source (our own path
/// crates).
fn only_path_crates_changed() -> bool {
    let committed = output_or_empty(&git(&["show", &format!("HEAD:{FUZZ_LOCK}")]));
    let now = fs::read_to_string(FUZZ_LOCK).unwrap_or_default();
    registry_packages(&committed) == registry_packages(&now)
}

/// Registry packages of a lock file: name, version, source and checksum, sorted. Our own path crates
/// have no source and are left out.
fn registry_packages(lock: &str) -> Vec<[String; 4]> {
    let mut found = Vec::new();
    let mut current: [String; 4] = Default::default();
    let mut finish = |current: &mut [String; 4]| {
        if !current[0].is_empty() && !current[2].is_empty() {
            found.push(std::mem::take(current));
        }
        *current = Default::default();
    };
    for line in lock.lines() {
        // awk's third field: the value after `key = `, split at blanks.
        let third = || {
            line.split([' ', '\t'])
                .filter(|w| !w.is_empty())
                .nth(2)
                .unwrap_or_default()
                .to_owned()
        };
        if line.starts_with("[[package]]") {
            finish(&mut current);
        }
        for (slot, key) in ["name = ", "version = ", "source = ", "checksum = "]
            .iter()
            .enumerate()
        {
            if line.starts_with(key) {
                current[slot] = third();
            }
        }
    }
    finish(&mut current);
    found.sort();
    found
}
