//! `release-tag` (ADR 0013, ADR 0021), on repositories, with `gh` faked, against the results the bash
//! script gave in the same worlds (bash 3.2 and bash 5 alike), saved in
//! `xtask/tests/expected/release-tag/`.
//!
//! Nothing here touches the real repository, a real key or a real tag: every run is in a sandbox
//! (`sandbox.rs`) whose `origin` is a bare repository inside it, whose `HOME` is inside it, whose
//! environment has no ssh agent, and whose keys are throwaway ones made by `ssh-keygen` for this test
//! run. Real git calls are not logged, so each check of the script has a case that makes that check
//! fail, and each case says what it must end in.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::json;

use crate::XTASK;
use crate::parity::{Case, Observed, observe_side};
use crate::ported::{Script, check_observed};
use crate::release_lib::{Row, check_run, checks_call, install_gh, keys, run_call, run_json};
use crate::sandbox::Sandbox;

const SCRIPT: Script = Script {
    command: "release-tag",
};

pub const TOOLS: &[&str] = &["git", "ssh-keygen", "cat", "find", "sleep"];

/// The version, and the subject of the release commit, of the world a case starts in.
pub const VERSION: &str = "0.6.0";
pub const SUBJECT: &str = "chore(release): v0.6.0 (#12)";
pub const CARGO_TOML: &str =
    "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.6.0\"\n";
pub const CHANGELOG: &str = "# Changelog\n\n## [0.6.0] - 2026-02-01\n\n- a change\n";

/// What "CI OK" says on the commit.
#[derive(Clone, Copy, PartialEq)]
pub enum Ci {
    Green,
    Red,
    /// `gh repo view` fails with this exit code (0: it answers `{}`).
    NoRepo(i32),
    /// `gh repo view` answers text that is not JSON.
    Garbage,
}

/// The world a case starts in: `main` equal to `origin/main` with the release commit, SSH signing set
/// up with key 1 (whose public key is in `.github/allowed_signers`), and a green "CI OK".
pub struct World<'a> {
    pub ci: Ci,
    /// Files to write before the commit (`None`: the file is not there).
    pub files: &'a [(&'a str, Option<&'a str>)],
    pub subject: &'a str,
    /// Settings of the repository after the defaults (`None`: not set). `{home}` is the sandbox home.
    pub config: &'a [(&'a str, Option<&'a str>)],
    /// Tools that are not installed.
    pub missing: &'a [&'a str],
    /// A last change, after everything is committed and pushed.
    pub tweak: &'a dyn Fn(&Sandbox),
}

impl World<'_> {
    pub const DEFAULT: World<'static> = World {
        ci: Ci::Green,
        files: &[],
        subject: SUBJECT,
        config: &[],
        missing: &[],
        tweak: &|_| {},
    };

    pub fn build(&self, s: &Sandbox) {
        s.init_repo();
        let home = s.root().join("home");
        for (n, (private, public)) in keys().iter().enumerate() {
            let name = format!("k{}", n + 1);
            fs::write(home.join(&name), private).unwrap();
            fs::set_permissions(home.join(&name), fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(home.join(format!("{name}.pub")), public).unwrap();
        }
        let public = String::from_utf8_lossy(&keys()[0].1).into_owned();
        let signers = format!(
            "* namespaces=\"git\" {}\n",
            public.split(' ').take(2).collect::<Vec<_>>().join(" ")
        );
        let mut files: Vec<(&str, Option<&str>)> = vec![
            ("Cargo.toml", Some(CARGO_TOML)),
            ("CHANGELOG.md", Some(CHANGELOG)),
            (".github/allowed_signers", Some(&signers)),
        ];
        for (name, text) in self.files {
            files.retain(|(n, _)| n != name);
            files.push((name, *text));
        }
        for (name, text) in &files {
            if let Some(text) = text {
                let path = s.work().join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
        }
        s.git(&["add", "-A"]);
        s.git(&["commit", "--quiet", "-m", self.subject]);
        s.git(&["push", "--quiet", "origin", "main"]);
        let home_text = home.to_string_lossy().into_owned();
        let key1 = format!("{home_text}/k1");
        let mut config: Vec<(&str, Option<&str>)> = vec![
            ("gpg.format", Some("ssh")),
            ("user.signingkey", Some(&key1)),
        ];
        for (name, value) in self.config {
            config.retain(|(n, _)| n != name);
            config.push((name, *value));
        }
        for (name, value) in config {
            match value {
                Some(value) => {
                    s.git(&["config", name, &value.replace("{home}", &home_text)]);
                }
                None => {
                    let _ = s.exec(&["git", "config", "--unset", name]);
                }
            }
        }
        let sha = s.git(&["rev-parse", "HEAD"]).trim().to_owned();
        let mut rows: Vec<Row> = Vec::new();
        if let Ci::NoRepo(code) = self.ci {
            rows.push(("repo view --json nameWithOwner".to_owned(), code, json!({})));
        } else if self.ci == Ci::Garbage {
            rows.push((
                "repo view --json nameWithOwner".to_owned(),
                0,
                json!("RAW:<html>not json</html>"),
            ));
        } else {
            rows.push((
                "repo view --json nameWithOwner".to_owned(),
                0,
                json!({"nameWithOwner": "o/r"}),
            ));
            let url = "https://github.com/o/r/actions/runs/42/job/7";
            let conclusion = if self.ci == Ci::Green {
                "success"
            } else {
                "failure"
            };
            rows.push((
                checks_call(&sha),
                0,
                json!({"check_runs": [check_run("github-actions", "completed", "success", url)]}),
            ));
            rows.push((
                run_call(42),
                0,
                run_json(".github/workflows/ci.yml", "push", &sha, conclusion),
            ));
        }
        install_gh(s, &rows);
        for tool in self.missing {
            fs::remove_file(s.root().join("bin").join(tool)).unwrap();
        }
        (self.tweak)(s);
    }
}

/// How one case is run, and what it must end in.
pub struct Run<'a> {
    pub args: &'a [&'a str],
    pub stdin: &'a str,
    /// A command line the program is started through (`env -u HOME`, a `cd`).
    pub wrap: &'a [&'a str],
    /// The exit code, and a text that must be in what it printed.
    pub exit: i32,
    pub says: &'a str,
}

impl Run<'_> {
    pub const DEFAULT: Run<'static> = Run {
        args: &[],
        stdin: "",
        wrap: &[],
        exit: 0,
        says: "",
    };
}

/// Without the throwaway keys, which are different in every test run.
fn without_keys(mut o: Observed) -> Observed {
    for key in ["k1", "k1.pub", "k2", "k2.pub"] {
        o.files.remove(&format!("home/{key}"));
    }
    o
}

/// Run it, check the result against `xtask/tests/expected/release-tag/NAME.txt`, and that it ended as
/// `run` says.
pub fn tag(name: &str, world: &World, run: &Run) -> Observed {
    let setup = |s: &Sandbox| world.build(s);
    let words: Vec<String> = run
        .wrap
        .iter()
        .copied()
        .chain([XTASK, "release-tag"])
        .chain(run.args.iter().copied())
        .map(str::to_owned)
        .collect();
    // `{HEAD}` and `{PARENT}` are commit ids that only the world knows: the shell asks git for them.
    let mut command: Vec<&str> = words.iter().map(String::as_str).collect();
    let script;
    if run.args.iter().any(|a| a.starts_with('{')) {
        let quoted: Vec<String> = words
            .iter()
            .map(|w| match w.as_str() {
                "{HEAD}" => "\"$(git rev-parse HEAD)\"".to_owned(),
                "{PARENT}" => "\"$(git rev-parse HEAD~1)\"".to_owned(),
                _ => format!("'{w}'"),
            })
            .collect();
        script = format!("exec {}", quoted.join(" "));
        command = vec!["sh", "-c", &script];
    }
    let case = Case {
        tools: TOOLS,
        files: &[],
        setup: &setup,
        stdin: run.stdin,
        a: &command,
        b: &command,
    };
    let b = without_keys(observe_side(&case, &command));
    check_observed(&SCRIPT, name, &b);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    assert_eq!(b.code, run.exit, "{name}: {text}");
    assert!(
        text.contains(run.says),
        "{name}: {text:?} lacks {:?}",
        run.says
    );
    b
}

pub fn refuses(name: &str, world: &World, says: &str) {
    tag(
        name,
        world,
        &Run {
            args: &["--print-only"],
            exit: 1,
            says,
            ..Run::DEFAULT
        },
    );
}

pub fn print_only(name: &str, world: &World) {
    tag(
        name,
        world,
        &Run {
            args: &["--print-only"],
            says: "About to create and push the signed tag for release 0.6.0 at ",
            ..Run::DEFAULT
        },
    );
}

pub fn write(s: &Sandbox, name: &str, text: &str) {
    let path = s.work().join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

// ---- it works ---------------------------------------------------------------------------------------

#[test]
fn print_only_prints_the_commands_and_stops() {
    let b = tag(
        "print-only",
        &World::DEFAULT,
        &Run {
            args: &["--print-only"],
            says: "  git push --no-follow-tags origin v0.6.0\n",
            ..Run::DEFAULT
        },
    );
    assert!(b.repos.iter().all(|(_, text)| !text.contains("refs/tags/")));
}

#[test]
fn typing_the_tag_creates_verifies_and_pushes_it() {
    let b = tag(
        "interactive",
        &World::DEFAULT,
        &Run {
            stdin: "v0.6.0\n",
            says: "Pushed v0.6.0. Open the Actions tab, read the 'assemble' summary (image digest, SHA256SUMS), then approve the 'release' environment.\nCheck that the Docker Hub token has not expired before approving.\n",
            ..Run::DEFAULT
        },
    );
    let refs = &b.repos[&("origin".to_owned(), "refs".to_owned())];
    assert!(refs.contains("refs/tags/v0.6.0 "), "{refs}");
    // Blanks around the answer do not matter; a different tag, an empty line and no answer do.
    tag(
        "interactive-blanks-around-the-answer",
        &World::DEFAULT,
        &Run {
            stdin: "  \tv0.6.0 \t\n",
            says: "Pushed v0.6.0.",
            ..Run::DEFAULT
        },
    );
}

#[test]
fn not_confirmed_means_nothing_is_done() {
    for (name, stdin) in [
        ("answer-other-tag", "v0.6.1\n"),
        ("answer-without-v", "0.6.0\n"),
        ("answer-empty-line", "\n"),
        ("answer-yes", "yes\n"),
    ] {
        let b = tag(
            name,
            &World::DEFAULT,
            &Run {
                stdin,
                exit: 1,
                says: "release-tag: not confirmed; nothing was done",
                ..Run::DEFAULT
            },
        );
        assert!(b.repos.iter().all(|(_, text)| !text.contains("refs/tags/")));
    }
    // `read` fails at the end of the input, which ended the script with 1 and no message (`set -e`),
    // also when the text before it was right.
    for (name, stdin) in [("answer-none", ""), ("answer-no-newline", "v0.6.0")] {
        let b = tag(
            name,
            &World::DEFAULT,
            &Run {
                stdin,
                exit: 1,
                says: "Type the tag (v0.6.0) to run these commands: ",
                ..Run::DEFAULT
            },
        );
        assert!(!String::from_utf8_lossy(&b.stderr).contains("release-tag:"));
        assert!(b.repos.iter().all(|(_, text)| !text.contains("refs/tags/")));
    }
}

#[test]
fn the_release_commit_may_carry_the_pull_request_number() {
    for (name, subject) in [
        ("subject-plain", "chore(release): v0.6.0"),
        ("subject-number", "chore(release): v0.6.0 (#12)"),
        ("subject-open-paren", "chore(release): v0.6.0 ("),
    ] {
        print_only(
            name,
            &World {
                subject,
                ..World::DEFAULT
            },
        );
    }
}

#[test]
fn it_works_from_a_folder_inside_the_checkout() {
    tag(
        "from-a-subfolder",
        &World {
            tweak: &|s| fs::create_dir_all(s.work().join("sub/deeper")).unwrap(),
            ..World::DEFAULT
        },
        &Run {
            args: &["--print-only"],
            wrap: &["sh", "-c", "cd sub/deeper && exec \"$@\"", "sh"],
            says: "About to create and push the signed tag for release 0.6.0 at ",
            ..Run::DEFAULT
        },
    );
}

#[test]
fn a_release_candidate() {
    let world = World {
        files: &[(
            "Cargo.toml",
            Some("[workspace.package]\nversion = \"0.6.0-rc.2\"\n"),
        )],
        subject: "chore(release): v0.6.0-rc.2 (#3)",
        ..World::DEFAULT
    };
    // The changelog has no section for it yet.
    refuses(
        "rc-no-changelog-section",
        &world,
        "release-tag: CHANGELOG.md has no '## [0.6.0-rc.2]' section",
    );
    let world = World {
        files: &[
            (
                "Cargo.toml",
                Some("[workspace.package]\nversion = \"0.6.0-rc.2\"\n"),
            ),
            ("CHANGELOG.md", Some("## [0.6.0-rc.2] - 2026-02-01\n")),
        ],
        subject: "chore(release): v0.6.0-rc.2 (#3)",
        ..World::DEFAULT
    };
    tag(
        "rc",
        &world,
        &Run {
            args: &["--print-only"],
            says: "  git tag -s -a v0.6.0-rc.2 -m \"seraf v0.6.0-rc.2\" ",
            ..Run::DEFAULT
        },
    );
}

// ---- every check, with a case that makes it fail ------------------------------------------------------

#[test]
fn the_arguments() {
    for (name, args) in [
        ("usage-unknown", &["--print"][..]),
        ("usage-two-words", &["--print-only --x"]),
        ("usage-version", &["v0.6.0"]),
        ("usage-then-print-only", &["x", "--print-only"]),
        // The bash script looked at the first argument only, and `just` gave it an empty one when there
        // were none; now each argument counts.
        ("print-only-extra-argument", &["--print-only", "x"]),
        ("interactive-empty-argument", &[""]),
    ] {
        tag(
            name,
            &World::DEFAULT,
            &Run {
                args,
                exit: 1,
                says: "release-tag: usage: just release-tag [--print-only] [--tag TAG --commit COMMIT [--final]]",
                ..Run::DEFAULT
            },
        );
    }
}

#[test]
fn the_tools() {
    for tool in ["gh", "ssh-keygen"] {
        refuses(
            &format!("missing-{tool}"),
            &World {
                missing: &[tool],
                ..World::DEFAULT
            },
            &format!("release-tag: '{tool}' is not installed"),
        );
    }
}

#[test]
fn git_has_its_own_check() {
    // The first thing the script does is ask git for the top folder: with no git that says so, and
    // then the check for the tools stops it.
    tag(
        "missing-git",
        &World {
            tweak: &|s| fs::remove_file(s.root().join("bin/git")).unwrap(),
            ..World::DEFAULT
        },
        &Run {
            args: &["--print-only"],
            exit: 1,
            says: "release-tag: 'git' is not installed",
            ..Run::DEFAULT
        },
    );
}

#[test]
fn the_state_of_the_repository() {
    refuses(
        "dirty",
        &World {
            tweak: &|s| write(s, "untracked", "x"),
            ..World::DEFAULT
        },
        "release-tag: the working tree is not clean",
    );
    refuses(
        "modified",
        &World {
            tweak: &|s| write(s, "CHANGELOG.md", "# Changed\n"),
            ..World::DEFAULT
        },
        "release-tag: the working tree is not clean",
    );
    refuses(
        "not-main",
        &World {
            tweak: &|s| {
                s.git(&["switch", "--quiet", "-c", "side"]);
            },
            ..World::DEFAULT
        },
        "release-tag: switch to main first",
    );
    refuses(
        "detached",
        &World {
            tweak: &|s| {
                s.git(&["switch", "--quiet", "--detach"]);
            },
            ..World::DEFAULT
        },
        "release-tag: switch to main first",
    );
}

#[test]
fn main_must_equal_origin_main() {
    refuses(
        "ahead",
        &World {
            tweak: &|s| {
                s.git(&[
                    "commit",
                    "--quiet",
                    "--allow-empty",
                    "-m",
                    "chore: not pushed",
                ]);
            },
            ..World::DEFAULT
        },
        "release-tag: main is not equal to origin/main; run 'git pull --ff-only'",
    );
    refuses(
        "behind",
        &World {
            tweak: &|s| {
                s.git(&["commit", "--quiet", "--allow-empty", "-m", "chore: newer"]);
                s.git(&["push", "--quiet", "origin", "main"]);
                s.git(&["reset", "--quiet", "--hard", "HEAD~1"]);
            },
            ..World::DEFAULT
        },
        "release-tag: main is not equal to origin/main",
    );
    // git cannot fetch `main` from origin: its exit code, with git's own message.
    tag(
        "fetch-fails",
        &World {
            tweak: &|s| {
                s.git(&[
                    "--git-dir=../origin.git",
                    "update-ref",
                    "-d",
                    "refs/heads/main",
                ]);
            },
            ..World::DEFAULT
        },
        &Run {
            args: &["--print-only"],
            exit: 128,
            says: "couldn't find remote ref main",
            ..Run::DEFAULT
        },
    );
}

#[test]
fn the_version_must_be_a_release_version() {
    for (name, cargo, shows) in [
        (
            "version-short",
            "[workspace.package]\nversion = \"1.2\"\n",
            "'1.2'",
        ),
        (
            "version-leading-zero",
            "[workspace.package]\nversion = \"01.2.3\"\n",
            "'01.2.3'",
        ),
        (
            "version-two-lines",
            "[workspace.package]\nversion = \"1.2.3\"\nversion = \"1.2.4\"\n",
            // Messages show printable text only: the line break is a `?` (the bash script printed it).
            "'1.2.3?1.2.4'",
        ),
        ("version-none", "[package]\nversion = \"1.2.3\"\n", "''"),
    ] {
        refuses(
            name,
            &World {
                files: &[("Cargo.toml", Some(cargo))],
                ..World::DEFAULT
            },
            &format!("release-tag: Cargo.toml version {shows} is not X.Y.Z or X.Y.Z-rc.N"),
        );
    }
}

#[test]
fn head_must_be_the_release_commit() {
    for (name, subject) in [
        ("subject-other", "chore: something else"),
        ("subject-other-version", "chore(release): v0.6.1"),
        ("subject-longer-version", "chore(release): v0.6.01"),
        ("subject-text-after", "chore(release): v0.6.0 x"),
        ("subject-no-space", "chore(release): v0.6.0(#1)"),
        ("subject-text-before", "Revert chore(release): v0.6.0"),
        ("subject-no-v", "chore(release): 0.6.0"),
    ] {
        refuses(
            name,
            &World {
                subject,
                ..World::DEFAULT
            },
            &format!(
                "release-tag: HEAD is '{subject}', not the merged release commit 'chore(release): v{VERSION}'"
            ),
        );
    }
}

#[test]
fn the_changelog_must_have_the_section() {
    for (name, text) in [
        ("changelog-other-version", "## [0.5.0] - 2026-01-01\n"),
        ("changelog-longer-version", "## [0.6.01] - 2026-01-01\n"),
        ("changelog-not-at-the-start", " ## [0.6.0] - 2026-01-01\n"),
        ("changelog-empty", ""),
    ] {
        refuses(
            name,
            &World {
                files: &[("CHANGELOG.md", Some(text))],
                ..World::DEFAULT
            },
            "release-tag: CHANGELOG.md has no '## [0.6.0]' section",
        );
    }
}

#[test]
fn the_tag_must_not_exist() {
    refuses(
        "tag-local",
        &World {
            tweak: &|s| {
                s.git(&["tag", "v0.6.0"]);
            },
            ..World::DEFAULT
        },
        "release-tag: tag v0.6.0 already exists locally",
    );
    refuses(
        "tag-local-annotated",
        &World {
            tweak: &|s| {
                s.git(&["tag", "-a", "-m", "x", "v0.6.0"]);
            },
            ..World::DEFAULT
        },
        "release-tag: tag v0.6.0 already exists locally",
    );
    // Only on origin: not seen locally, so origin is asked.
    refuses(
        "tag-on-origin",
        &World {
            tweak: &|s| {
                s.git(&["tag", "v0.6.0"]);
                s.git(&["push", "--quiet", "origin", "v0.6.0"]);
                s.git(&["tag", "-d", "v0.6.0"]);
            },
            ..World::DEFAULT
        },
        "release-tag: tag v0.6.0 already exists on origin; a release is never re-tagged, use the next version",
    );
    // A tag with another name, or only a longer one, is not this one.
    print_only_world(
        "tag-other-on-origin",
        &World {
            tweak: &|s| {
                s.git(&["tag", "v0.6.0-rc.1"]);
                s.git(&["tag", "v0.6.01"]);
                s.git(&["push", "--quiet", "origin", "v0.6.0-rc.1", "v0.6.01"]);
            },
            ..World::DEFAULT
        },
    );
    // A branch of that name is not a tag.
    print_only_world(
        "branch-with-the-name-of-the-tag",
        &World {
            tweak: &|s| {
                s.git(&["branch", "v0.6.0"]);
            },
            ..World::DEFAULT
        },
    );
}

fn print_only_world(name: &str, world: &World) {
    print_only(name, world);
}

#[test]
fn the_list_of_tags_must_be_readable() {
    // origin answers the fetch, then not the list of tags.
    let world = World {
        tweak: &|s| {
            let script = s.root().join("uploadpack.sh");
            crate::sandbox::write_program(&script, "#!/bin/sh\nn=\"$(cat \"$0.count\" 2>/dev/null || echo 0)\"\necho $((n + 1)) > \"$0.count\"\n[ \"$n\" = 0 ] || exit 1\nexec git-upload-pack \"$@\"\n".as_ref());
            s.git(&[
                "config",
                "remote.origin.uploadpack",
                script.to_str().unwrap(),
            ]);
        },
        ..World::DEFAULT
    };
    tag(
        "ls-remote-fails-after-fetch",
        &world,
        &Run {
            args: &["--print-only"],
            exit: 128,
            ..Run::DEFAULT
        },
    );
}

#[test]
fn ci_must_be_green_on_that_commit() {
    refuses(
        "ci-red",
        &World {
            ci: Ci::Red,
            ..World::DEFAULT
        },
        "release-tag: 'CI OK' is not green on ",
    );
    tag(
        "gh-repo-view-fails",
        &World {
            ci: Ci::NoRepo(4),
            ..World::DEFAULT
        },
        &Run {
            args: &["--print-only"],
            exit: 4,
            says: "gh: request failed",
            ..Run::DEFAULT
        },
    );
    // An answer without the name: the name is "null", and no CI answer is found for it.
    refuses(
        "gh-repo-view-empty-answer",
        &World {
            ci: Ci::NoRepo(0),
            ..World::DEFAULT
        },
        "release-tag: 'CI OK' is not green on ",
    );
}

#[test]
fn gh_repo_view_that_is_not_json_is_said() {
    // Not in the bash script (its jq complained and the script ended with jq's code).
    tag(
        "gh-repo-view-not-json",
        &World {
            ci: Ci::Garbage,
            ..World::DEFAULT
        },
        &Run {
            args: &["--print-only"],
            exit: 1,
            says: "release-tag: cannot read the answer of 'gh repo view'",
            ..Run::DEFAULT
        },
    );
}

#[test]
fn ssh_signing_must_be_set_up() {
    refuses(
        "format-unset",
        &World {
            config: &[("gpg.format", None)],
            ..World::DEFAULT
        },
        "release-tag: set 'git config gpg.format ssh' (tags are SSH-signed)",
    );
    for (name, value) in [("format-openpgp", "openpgp"), ("format-upper", "SSH")] {
        refuses(
            name,
            &World {
                config: &[("gpg.format", Some(value))],
                ..World::DEFAULT
            },
            "release-tag: set 'git config gpg.format ssh' (tags are SSH-signed)",
        );
    }
    refuses(
        "signingkey-unset",
        &World {
            config: &[("user.signingkey", None)],
            ..World::DEFAULT
        },
        "release-tag: set 'git config user.signingkey' to your SSH public key",
    );
}

/// The public key 1, as `ssh-ed25519 BODY` (no comment).
pub fn key1() -> String {
    let public = String::from_utf8_lossy(&keys()[0].1).into_owned();
    public.split(' ').take(2).collect::<Vec<_>>().join(" ")
}

#[test]
fn the_ways_to_name_the_key() {
    let literal = format!("key::{} comment", key1());
    for (name, value) in [
        ("key-literal-with-prefix", literal.as_str()),
        ("key-literal-ssh", &key1()),
        ("key-file-private", "{home}/k1"),
        ("key-file-public", "{home}/k1.pub"),
        ("key-file-tilde", "~/k1"),
        ("key-file-tilde-public", "~/k1.pub"),
    ] {
        print_only_world(
            name,
            &World {
                config: &[("user.signingkey", Some(value))],
                ..World::DEFAULT
            },
        );
    }
    // The other kinds of key that a literal can be.
    for (name, key) in [
        ("key-literal-ecdsa", "ecdsa-sha2-nistp256 no_such_key_body"),
        (
            "key-literal-sk",
            "sk-ssh-ed25519@openssh.com no_such_key_body",
        ),
    ] {
        refuses(
            name,
            &World {
                config: &[("user.signingkey", Some(key))],
                ..World::DEFAULT
            },
            "release-tag: your signing key is not in .github/allowed_signers",
        );
    }
    for (name, key) in [
        ("key-not-a-file", "{home}/nothing"),
        ("key-a-folder", "{home}"),
        ("key-relative-not-a-file", "nothing"),
        // `~name` is the home folder with `name` after it, not another user's home.
        ("key-tilde-user", "~k1"),
    ] {
        refuses(
            name,
            &World {
                config: &[("user.signingkey", Some(key))],
                ..World::DEFAULT
            },
            &format!(
                "release-tag: user.signingkey '{}' is not a file",
                key.replace("{home}", "<SANDBOX>/home")
            ),
        );
    }
}

#[test]
fn the_key_must_be_readable() {
    // An empty key, and keys with no second word.
    for (name, key) in [
        ("key-one-word", "ssh-ed25519"),
        ("key-key-prefix-only", "key::"),
        ("key-key-prefix-one-word", "key::word"),
    ] {
        refuses(
            name,
            &World {
                config: &[("user.signingkey", Some(key))],
                ..World::DEFAULT
            },
            "release-tag: cannot read the public key from user.signingkey",
        );
    }
}

#[test]
fn the_key_file_cases() {
    let with_file = |name: &'static str, text: &'static str, exit: i32, says: &'static str| {
        let world = World {
            config: &[("user.signingkey", Some("{home}/other"))],
            tweak: &move |s| write(s, "../home/other", text),
            ..World::DEFAULT
        };
        tag(
            name,
            &world,
            &Run {
                args: &["--print-only"],
                exit,
                says,
                ..Run::DEFAULT
            },
        );
    };
    with_file(
        "keyfile-empty",
        "",
        1,
        "release-tag: cannot read the public key from user.signingkey",
    );
    with_file(
        "keyfile-one-word",
        "word\n",
        1,
        "release-tag: cannot read the public key from user.signingkey",
    );
    with_file(
        "keyfile-blank-lines",
        "\n\n",
        1,
        "release-tag: cannot read the public key from user.signingkey",
    );
    with_file(
        "keyfile-key-not-listed",
        "ssh-ed25519 ZZZnothing\n",
        1,
        "release-tag: your signing key is not in .github/allowed_signers",
    );
    // grep -F takes every line of the key text as a pattern, and an empty one matches every line: a
    // first line with one word only lets any signers file pass this check. (Kept as it was; the tag
    // is still verified before it is pushed.)
    with_file(
        "keyfile-empty-pattern-matches",
        "word\nword2 word3\n",
        0,
        "About to create",
    );
}

#[test]
fn the_signers_file_must_list_the_key() {
    refuses(
        "signers-missing",
        &World {
            files: &[(".github/allowed_signers", None)],
            ..World::DEFAULT
        },
        "release-tag: .github/allowed_signers is missing: the release workflow would reject the tag",
    );
    refuses(
        "signers-empty",
        &World {
            files: &[(".github/allowed_signers", Some(""))],
            ..World::DEFAULT
        },
        "release-tag: .github/allowed_signers is missing: the release workflow would reject the tag",
    );
    let public = String::from_utf8_lossy(&keys()[1].1).into_owned();
    let other = format!(
        "* namespaces=\"git\" {}\n",
        public.split(' ').take(2).collect::<Vec<_>>().join(" ")
    );
    // The other key (key 2) is in the file, ours is not.
    refuses(
        "signers-other-key",
        &World {
            files: &[(".github/allowed_signers", Some(&other))],
            ..World::DEFAULT
        },
        "release-tag: your signing key is not in .github/allowed_signers: the release workflow would reject the tag",
    );
    // The check is a substring match (finding 9): a shortened key is found. `tag -v` would still
    // catch a key that is not ours.
    let short: String = key1().split(' ').nth(1).unwrap().chars().take(40).collect();
    print_only_world(
        "signers-short-key-matches",
        &World {
            config: &[("user.signingkey", Some(&format!("ssh-ed25519 {short}")))],
            ..World::DEFAULT
        },
    );
}

// ---- what happens after the commands were confirmed ------------------------------------------------------

#[test]
fn signing_that_fails_stops_with_gits_code() {
    // The public key is there, the private one is not: the checks pass, git cannot sign.
    let b = tag(
        "sign-fails",
        &World {
            tweak: &|s| fs::remove_file(s.root().join("home/k1")).unwrap(),
            ..World::DEFAULT
        },
        &Run {
            stdin: "v0.6.0\n",
            exit: 128,
            says: "Type the tag (v0.6.0) to run these commands: ",
            ..Run::DEFAULT
        },
    );
    assert!(b.repos.iter().all(|(_, text)| !text.contains("refs/tags/")));
}

#[test]
fn a_tag_that_does_not_verify_stays_here_and_is_not_pushed() {
    // The key text is in the file, but not for the namespace git signs with: grep says yes, `tag -v` no.
    let signers = format!("* namespaces=\"other\" {}\n", key1());
    let b = tag(
        "verify-fails-tag-stays",
        &World {
            files: &[(".github/allowed_signers", Some(&signers))],
            ..World::DEFAULT
        },
        &Run {
            stdin: "v0.6.0\n",
            exit: 1,
            says: "Type the tag (v0.6.0) to run these commands: ",
            ..Run::DEFAULT
        },
    );
    // Finding 5: the local tag stays, origin has none.
    assert!(b.repos[&("work".to_owned(), "refs".to_owned())].contains("refs/tags/v0.6.0 "));
    assert!(!b.repos[&("origin".to_owned(), "refs".to_owned())].contains("refs/tags/"));
}

#[test]
fn follow_tags_does_not_carry_other_tags() {
    // An old annotated tag on the commit before, and the config that sends such tags along.
    let stale = |s: &Sandbox| {
        s.git(&["config", "push.followTags", "true"]);
        s.git(&["tag", "-a", "stale", "-m", "old", "HEAD~1"]);
    };
    let b = tag(
        "interactive-follow-tags",
        &World {
            tweak: &stale,
            ..World::DEFAULT
        },
        &Run {
            stdin: "v0.6.0\n",
            says: "Pushed v0.6.0.",
            ..Run::DEFAULT
        },
    );
    let on_origin = &b.repos[&("origin".to_owned(), "refs".to_owned())];
    assert!(on_origin.contains("refs/tags/v0.6.0 "));
    assert!(!on_origin.contains("refs/tags/stale"), "{on_origin}");
}

#[test]
fn a_push_that_fails_leaves_the_local_tag() {
    let reject = |s: &Sandbox| {
        let hook = s.root().join("origin.git/hooks/pre-receive");
        crate::sandbox::write_program(
            &hook,
            "#!/bin/sh\necho 'no pushes today' >&2\nexit 1\n".as_ref(),
        );
    };
    let b = tag(
        "push-fails-tag-stays",
        &World {
            tweak: &reject,
            ..World::DEFAULT
        },
        &Run {
            stdin: "v0.6.0\n",
            exit: 1,
            says: "no pushes today",
            ..Run::DEFAULT
        },
    );
    // Finding 5: the next run says only "already exists locally".
    assert!(b.repos[&("work".to_owned(), "refs".to_owned())].contains("refs/tags/v0.6.0 "));
    assert!(!b.repos[&("origin".to_owned(), "refs".to_owned())].contains("refs/tags/"));
    assert!(
        !String::from_utf8_lossy(&b.stdout).contains("Pushed v0.6.0"),
        "no success line after a failed push"
    );
}
