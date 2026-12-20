//! `just release-tag [--print-only]` (ADR 0013, ADR 0021). Runs on the maintainer's machine.
//!
//! Checks: on `main` equal to `origin/main`, clean tree, `HEAD` is the merged release commit
//! (`chore(release): vX.Y.Z`), `Cargo.toml` and `CHANGELOG.md` agree, the tag exists neither locally
//! nor on `origin`, "CI OK" is green on `HEAD` (the `ci.yml` push run), SSH signing is set up and the
//! signing key is listed in `.github/allowed_signers`. Then PRINTS the exact tag and push commands
//! and runs them only after you type the version. Pushing the tag starts the release workflow.
//!
//! Needs: git, gh (logged in), ssh-keygen. A command that fails and is not checked on its own ends
//! the run with its exit code and no extra text, as `set -e` did in the bash script. That includes a
//! failed verify or push: the local tag stays, as it did.

use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead};
use std::path::Path;

use super::{
    changelog_has, ci_ok, git, is_release_version, output_or_empty, repository_name,
    workspace_version,
};
use crate::fail::{self, Fail};
use crate::run::on_path;

fn fail(message: impl AsRef<str>) -> Fail {
    Fail::new(1, format!("release-tag: {}", message.as_ref()))
}

const ALLOWED_SIGNERS: &str = ".github/allowed_signers";

/// The command.
///
/// # Errors
/// Exit code 1 with a message for a check that fails; any other failure carries the exit code of the
/// command that failed.
pub fn run(args: &[OsString]) -> Result<(), Fail> {
    let _ = crate::repo::enter_toplevel();
    // Only the first argument is looked at, as `case "${1:-}"` did; an empty one is none.
    let print_only = match args.first().map(|a| a.to_string_lossy()) {
        None => false,
        Some(a) if a.is_empty() => false,
        Some(a) if a == "--print-only" => true,
        Some(_) => return Err(fail("usage: just release-tag [--print-only]")),
    };
    for tool in ["git", "gh", "ssh-keygen"] {
        if on_path(tool).is_none() {
            return Err(fail(format!("'{tool}' is not installed")));
        }
    }

    let (version, tag, sha) = check_repository()?;
    check_signing_key()?;

    let cmd_tag = format!("git tag -s -a {tag} -m \"seraf {tag}\" {sha}");
    let cmd_push = format!("git push --no-follow-tags origin {tag}");
    fail::say(&format!(
        "About to create and push the signed tag for release {version} at {sha}:"
    ))?;
    fail::say(&format!("  {cmd_tag}"))?;
    fail::say(&format!("  {cmd_push}"))?;
    if print_only {
        return Ok(());
    }
    fail::write_all(
        &mut io::stdout(),
        &format!("Type the tag ({tag}) to run these commands: "),
    )?;
    if read_answer()? != tag {
        return Err(fail("not confirmed; nothing was done"));
    }
    git(&["tag", "-s", "-a", &tag, "-m", &format!("seraf {tag}"), &sha]).run()?;
    git(&[
        "-c",
        "gpg.ssh.allowedSignersFile=.github/allowed_signers",
        "tag",
        "-v",
        &tag,
    ])
    .run()?;
    // `push.followTags` would send other annotated tags along.
    git(&["push", "--no-follow-tags", "origin", &tag]).run()?;
    fail::say(&format!(
        "Pushed {tag}. Open the Actions tab, read the 'assemble' summary (image digest, SHA256SUMS), then approve the 'release' environment."
    ))?;
    fail::say("Check that the Docker Hub token has not expired before approving.")
}

/// `read -r answer`: one line from stdin, without the blanks `read` cuts off both ends. A last line
/// with no newline, or no line at all, makes `read` fail, which ended the script (`set -e`) with 1 and
/// no message.
fn read_answer() -> Result<String, Fail> {
    let mut line = Vec::new();
    let read = io::stdin().lock().read_until(b'\n', &mut line);
    if read.is_err() || line.pop() != Some(b'\n') {
        return Err(Fail::silent(1));
    }
    Ok(String::from_utf8_lossy(&line)
        .trim_matches([' ', '\t'])
        .to_owned())
}

/// Everything about the repository and the version; returns the version, the tag and the commit.
fn check_repository() -> Result<(String, String, String), Fail> {
    if !output_or_empty(&git(&["status", "--porcelain"])).is_empty() {
        return Err(fail("the working tree is not clean"));
    }
    if output_or_empty(&git(&["rev-parse", "--abbrev-ref", "HEAD"])) != "main" {
        return Err(fail("switch to main first"));
    }
    git(&["fetch", "--quiet", "origin", "main"]).run()?;
    let sha = git(&["rev-parse", "HEAD"]).capture()?;
    if sha != output_or_empty(&git(&["rev-parse", "origin/main"])) {
        return Err(fail(
            "main is not equal to origin/main; run 'git pull --ff-only'",
        ));
    }

    let cargo_toml = fs::read("Cargo.toml").map_err(|_| fail("cannot read Cargo.toml"))?;
    let version = workspace_version(&String::from_utf8_lossy(&cargo_toml))
        .trim_end_matches('\n')
        .to_owned();
    if !is_release_version(&version) {
        return Err(fail(format!(
            "Cargo.toml version '{version}' is not X.Y.Z or X.Y.Z-rc.N"
        )));
    }
    let tag = format!("v{version}");
    let subject = git(&["log", "-1", "--format=%s"]).capture()?;
    let release_commit = format!("chore(release): {tag}");
    if subject != release_commit && !subject.starts_with(&format!("{release_commit} (")) {
        return Err(fail(format!(
            "HEAD is '{subject}', not the merged release commit '{release_commit}'"
        )));
    }
    if !changelog_has(&fs::read("CHANGELOG.md").unwrap_or_default(), &version) {
        return Err(fail(format!(
            "CHANGELOG.md has no '## [{version}]' section"
        )));
    }
    if git(&[
        "rev-parse",
        "--quiet",
        "--verify",
        &format!("refs/tags/{tag}"),
    ])
    .capture()
    .is_ok()
    {
        return Err(fail(format!("tag {tag} already exists locally")));
    }
    let remote_tags =
        git(&["ls-remote", "--tags", "origin", &format!("refs/tags/{tag}")]).capture()?;
    if !remote_tags.is_empty() {
        return Err(fail(format!(
            "tag {tag} already exists on origin; a release is never re-tagged, use the next version"
        )));
    }

    let repo = repository_name("release-tag")?;
    if !ci_ok(&repo, &sha) {
        return Err(fail(format!("'CI OK' is not green on {sha}")));
    }
    Ok((version, tag, sha))
}

/// SSH signing is set up, and the key is one the release workflow accepts.
fn check_signing_key() -> Result<(), Fail> {
    if output_or_empty(&git(&["config", "--get", "gpg.format"])) != "ssh" {
        return Err(fail(
            "set 'git config gpg.format ssh' (tags are SSH-signed)",
        ));
    }
    let key = output_or_empty(&git(&["config", "--get", "user.signingkey"]));
    if key.is_empty() {
        return Err(fail(
            "set 'git config user.signingkey' to your SSH public key",
        ));
    }
    let public = if let Some(literal) = key.strip_prefix("key::") {
        literal.to_owned()
    } else if ["ssh-", "ecdsa-", "sk-"].iter().any(|p| key.starts_with(p)) {
        key.clone()
    } else {
        // `${key/#\~/$HOME}`: a leading `~` is the home folder, whatever follows it. With
        // `set -u`, bash stopped here when HOME was not set.
        let mut keyfile = match key.strip_prefix('~') {
            Some(rest) => {
                let home = std::env::var("HOME").map_err(|_| fail("HOME is not set"))?;
                format!("{home}{rest}")
            }
            None => key.clone(),
        };
        if Path::new(&format!("{keyfile}.pub")).is_file() {
            keyfile.push_str(".pub");
        }
        if !Path::new(&keyfile).is_file() {
            return Err(fail(format!("user.signingkey '{key}' is not a file")));
        }
        let text = fs::read(&keyfile)
            .map_err(|_| fail(format!("cannot read {}", fail::clean(&keyfile))))?;
        String::from_utf8_lossy(&text)
            .trim_end_matches('\n')
            .to_owned()
    };
    let key_body = second_fields(&public);
    if key_body.is_empty() {
        return Err(fail("cannot read the public key from user.signingkey"));
    }
    if !fs::metadata(ALLOWED_SIGNERS).is_ok_and(|m| m.len() > 0) {
        return Err(fail(
            ".github/allowed_signers is missing: the release workflow would reject the tag",
        ));
    }
    // A file that cannot be read is a no, as it was for grep.
    if !fs::read(ALLOWED_SIGNERS)
        .is_ok_and(|signers| listed(&key_body, &String::from_utf8_lossy(&signers)))
    {
        return Err(fail(
            "your signing key is not in .github/allowed_signers: the release workflow would reject the tag",
        ));
    }
    Ok(())
}

/// `printf '%s\n' "$pub" | awk '{print $2}'` inside `$(...)`: the second blank-separated word of every
/// line (an empty line for a line without one), one per line, without the trailing newlines.
fn second_fields(text: &str) -> String {
    let words: Vec<&str> = text
        .split('\n')
        .map(|line| {
            line.split([' ', '\t'])
                .filter(|w| !w.is_empty())
                .nth(1)
                .unwrap_or_default()
        })
        .collect();
    words.join("\n").trim_end_matches('\n').to_owned()
}

/// `grep -qF -- "$key_body" file`: each line of `key_body` is a pattern, a line of the file matches
/// if it contains one, and an empty pattern matches every line. (So a short or odd key text can
/// match more than the key: kept as it was.)
fn listed(key_body: &str, signers: &str) -> bool {
    key_body
        .split('\n')
        .any(|pattern| pattern.is_empty() || signers.contains(pattern))
}
