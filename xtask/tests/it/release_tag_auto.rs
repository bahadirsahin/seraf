//! `release-tag --tag TAG --commit COMMIT` (design 6): the automatic mode. Same worlds and fakes as
//! `release_tag.rs`; the results are in `xtask/tests/expected/release-tag/auto-*.txt`.
//!
//! Every refusal exits 1 and has a case of its own, and every race has one too. A race is made by a
//! small `git` in the sandbox's `PATH` that does something to the repository or to origin at the
//! moment the command is about to ask for it (`wrap_git`), then passes the call on to the real git.
//! The real repository, a real key or a real tag are never reached: see `release_tag.rs`.

use std::fs;
use std::time::{Duration, Instant};

use crate::XTASK;
use crate::parity::Observed;
use crate::release_tag::{Ci, Run, TOOLS, World, key1, print_only, refuses, tag, write};
use crate::sandbox::Sandbox;

const T: &str = "v0.6.0-rc.2";
const RC_CARGO: &str = "[workspace.package]\nversion = \"0.6.0-rc.2\"\n";
const RC_CHANGELOG: &str = "## [0.6.0-rc.2] - 2026-02-01\n";
const RC_SUBJECT: &str = "chore(release): v0.6.0-rc.2 (#3)";
const RC_FILES: &[(&str, Option<&str>)] = &[
    ("Cargo.toml", Some(RC_CARGO)),
    ("CHANGELOG.md", Some(RC_CHANGELOG)),
];
/// `--tag` and `--commit` for the release candidate in the world, at its commit.
const RC_ARGS: &[&str] = &["--tag", T, "--commit", "{HEAD}"];
const DONE: &str = "Pushed v0.6.0-rc.2. Open the Actions tab, read the 'assemble' summary (image digest, SHA256SUMS), then approve the 'release' environment.\nCheck that the Docker Hub token has not expired before approving.\nOnly the maintainer approves the 'release' environment.\n";

/// The world of a release candidate, with a last change to the repository.
fn rc(tweak: &dyn Fn(&Sandbox)) -> World<'_> {
    World {
        files: RC_FILES,
        subject: RC_SUBJECT,
        tweak,
        ..World::DEFAULT
    }
}

fn args(extra: &[&'static str]) -> Vec<&'static str> {
    RC_ARGS.iter().chain(extra).copied().collect()
}

/// Run the automatic mode for the release candidate (plus `extra` arguments), and check how it ends.
fn auto(name: &str, world: &World, extra: &[&'static str], exit: i32, says: &str) -> Observed {
    tag(
        name,
        world,
        &Run {
            args: &args(extra),
            stdin: "something nobody should read\n",
            exit,
            says,
            ..Run::DEFAULT
        },
    )
}

/// The refs of a repository, as git printed them.
fn refs<'a>(o: &'a Observed, repo: &str) -> &'a str {
    &o.repos[&(repo.to_owned(), "refs".to_owned())]
}

fn nothing_was_made(o: &Observed) {
    for repo in ["work", "origin"] {
        assert!(
            !refs(o, repo).contains("refs/tags/"),
            "{repo} has a tag:\n{}",
            refs(o, repo)
        );
    }
}

/// The id of the tag object at `ref` in the repository `repo`, if it has one.
fn tag_id(o: &Observed, repo: &str) -> Option<String> {
    refs(o, repo)
        .lines()
        .find_map(|line| line.strip_prefix(&format!("refs/tags/{T} ")))
        .and_then(|rest| rest.split(' ').next())
        .map(str::to_owned)
}

/// Put a `git` in front of the real one that runs `body` (`/bin/sh`) before it passes a call on. In
/// `body`: `"$*"` is the call, `here ARGS` the real git, `$ORIGIN` the bare repository, `$WORK` the
/// checkout, `$TAG` the tag, `bump NAME` counts calls (`$N`). The harness's own probes use other
/// arguments than the ones a case looks for. A call that `body` handles itself ends with `exit`.
fn wrap_git(s: &Sandbox, body: &str) {
    let link = s.root().join("bin/git");
    let real = fs::read_link(&link).unwrap();
    fs::remove_file(&link).unwrap();
    let script = format!(
        r#"#!/bin/sh
REAL='{}'
ROOT="$(cd "$SANDBOX_FAKES/.." && pwd)"
ORIGIN="$ROOT/origin.git"
WORK="$ROOT/work"
TAG={T}
here() {{ "$REAL" "$@"; }}
bump() {{ f="$SANDBOX_FAKES/n-$1"; N=0; [ -f "$f" ] && read -r N < "$f"; N=$((N + 1)); echo "$N" > "$f"; }}
{body}
exec "$REAL" "$@"
"#,
        real.display()
    );
    let path = s.root().join("bin/git");
    crate::sandbox::write_program(&path, script.as_ref());
}

/// A hook of origin that refuses every push.
fn reject_pushes(s: &Sandbox) {
    let hook = s.root().join("origin.git/hooks/pre-receive");
    crate::sandbox::write_program(
        &hook,
        "#!/bin/sh\necho 'no pushes today' >&2\nexit 1\n".as_ref(),
    );
}

/// Replace a program in the sandbox by a script.
fn fake(s: &Sandbox, name: &str, script: &str) {
    let path = s.root().join("bin").join(name);
    let _ = fs::remove_file(&path);
    crate::sandbox::write_program(&path, script.as_ref());
}

// ---- it works ---------------------------------------------------------------------------------------

#[test]
fn a_release_candidate_is_tagged_and_pushed_at_once() {
    // The signing program sees no input, though the command was given some. It writes what it saw,
    // and passes the call on to the real one.
    let real_keygen = |s: &Sandbox| {
        let real = fs::read_link(s.root().join("bin/ssh-keygen")).unwrap();
        fake(
            s,
            "ssh-keygen",
            &format!(
                "#!/bin/sh\ncase \"$*\" in *'-Y sign'*) if read -r line; then echo \"sign: input\" >> \"$HOME/ssh-keygen-stdin\"; else echo \"sign: no input\" >> \"$HOME/ssh-keygen-stdin\"; fi ;; esac\nexec '{}' \"$@\"\n",
                real.display()
            ),
        );
    };
    let b = auto(
        "auto-rc",
        &rc(&real_keygen),
        &[],
        0,
        "Tag and commit are as expected. Running these commands now.\n",
    );
    let text = String::from_utf8_lossy(&b.stdout).into_owned();
    assert!(text.ends_with(DONE), "{text}");
    assert!(tag_id(&b, "origin").is_some() && tag_id(&b, "origin") == tag_id(&b, "work"));
    let stdin = &b.files["home/ssh-keygen-stdin"].1;
    assert_eq!(stdin.as_deref(), Some(&b"sign: no input\n"[..]));
    // The same commands as the interactive mode prints, before anything is made.
    assert!(text.starts_with("About to create and push the signed tag for release 0.6.0-rc.2 at "));
    assert!(text.contains(&format!("  git push --no-follow-tags origin {T}\n")));
}

#[test]
fn a_final_version_needs_the_flag() {
    let world = World::DEFAULT;
    let b = tag(
        "auto-final",
        &world,
        &Run {
            args: &["--tag", "v0.6.0", "--commit", "{HEAD}", "--final"],
            says: "Only the maintainer approves the 'release' environment.\n",
            ..Run::DEFAULT
        },
    );
    assert!(tag_id(&b, "origin").is_none(), "tag name is rc.2 in tag_id");
    assert!(refs(&b, "origin").contains("refs/tags/v0.6.0 "));
}

#[test]
fn a_rehearsal_does_everything_but_make_the_tag() {
    let b = tag(
        "auto-rehearsal",
        &rc(&|_| {}),
        &Run {
            args: &["--print-only", "--tag", T, "--commit", "{HEAD}"],
            says: "  git push --no-follow-tags origin v0.6.0-rc.2\n",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    assert!(!String::from_utf8_lossy(&b.stdout).contains("Running these commands"));
    // It needs no `--final`, for a final version either, and it still compares.
    let b = tag(
        "auto-rehearsal-final",
        &World::DEFAULT,
        &Run {
            args: &["--print-only", "--tag", "v0.6.0", "--commit", "{HEAD}"],
            says: "About to create and push the signed tag for release 0.6.0 at ",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    tag(
        "auto-rehearsal-final-flag-on-an-rc",
        &rc(&|_| {}),
        &Run {
            args: &["--print-only", "--tag", T, "--commit", "{HEAD}", "--final"],
            says: "About to create and push the signed tag for release 0.6.0-rc.2 at ",
            ..Run::DEFAULT
        },
    );
    let b = tag(
        "auto-rehearsal-wrong-commit",
        &rc(&|_| {}),
        &Run {
            args: &["--print-only", "--tag", T, "--commit", "{PARENT}"],
            exit: 1,
            says: "release-tag: expected commit ",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
}

// ---- the command line -------------------------------------------------------------------------------

const USAGE: &str =
    "release-tag: usage: just release-tag [--print-only] [--tag TAG --commit COMMIT [--final]]";

fn refused(name: &str, args: &[&str], says: &str) {
    let b = tag(
        name,
        &World::DEFAULT,
        &Run {
            args,
            exit: 1,
            says,
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    assert!(
        b.calls.is_empty(),
        "{name}: a tool was called: {:?}",
        b.calls
    );
}

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

#[test]
fn the_form_of_the_command_line() {
    for (name, args) in [
        (
            "auto-usage-unknown-word",
            vec!["--tag", "v1.0.0", "--commit", SHA, "--now"],
        ),
        (
            "auto-usage-tag-twice",
            vec!["--tag", "v1.0.0", "--tag", "v1.0.1", "--commit", SHA],
        ),
        (
            "auto-usage-commit-twice",
            vec!["--tag", "v1.0.0", "--commit", SHA, "--commit", SHA],
        ),
        (
            "auto-usage-final-twice",
            vec!["--tag", "v1.0.0", "--commit", SHA, "--final", "--final"],
        ),
        (
            "auto-usage-print-only-twice",
            vec!["--print-only", "--print-only"],
        ),
        ("auto-usage-final-alone", vec!["--final"]),
        (
            "auto-usage-empty-word",
            vec!["--tag", "v1.0.0", "--commit", SHA, ""],
        ),
        (
            "auto-usage-equals-form",
            vec!["--tag=v1.0.0", "--commit", SHA],
        ),
    ] {
        refused(name, &args, USAGE);
    }
}

#[test]
fn tag_and_commit_come_together() {
    for (name, args) in [
        ("auto-tag-alone", vec!["--tag", "v1.0.0"]),
        ("auto-commit-alone", vec!["--commit", SHA]),
        (
            "auto-tag-alone-print-only",
            vec!["--print-only", "--tag", "v1.0.0"],
        ),
        ("auto-commit-alone-final", vec!["--commit", SHA, "--final"]),
    ] {
        refused(
            name,
            &args,
            "release-tag: --tag and --commit belong together: give both or neither",
        );
    }
}

#[test]
fn a_value_must_be_there() {
    for (name, args, says) in [
        (
            "auto-tag-without-value",
            vec!["--tag"],
            "release-tag: --tag needs a value",
        ),
        (
            "auto-commit-without-value",
            vec!["--commit"],
            "release-tag: --commit needs a value",
        ),
        (
            "auto-tag-value-is-an-option",
            vec!["--tag", "--commit", SHA],
            "release-tag: --tag needs a value",
        ),
        (
            "auto-commit-value-is-an-option",
            vec!["--tag", "v1.0.0", "--commit", "--final"],
            "release-tag: --commit needs a value",
        ),
        (
            "auto-commit-last",
            vec!["--tag", "v1.0.0", "--commit"],
            "release-tag: --commit needs a value",
        ),
    ] {
        refused(name, &args, says);
    }
}

#[test]
fn the_tag_must_be_a_release_tag() {
    for (name, value) in [
        ("auto-bad-tag-no-v", "0.6.0"),
        ("auto-bad-tag-short", "v0.6"),
        ("auto-bad-tag-word", "vx"),
        ("auto-bad-tag-rc-zero", "v0.6.0-rc.0"),
        ("auto-bad-tag-branch-name", "main"),
        ("auto-bad-tag-empty", ""),
        ("auto-bad-tag-path", "refs/tags/v0.6.0"),
        ("auto-bad-tag-capital-v", "V0.6.0"),
        ("auto-bad-tag-control-characters", "v1\u{1b}[31m\nx"),
    ] {
        let shown: String = value
            .bytes()
            .map(|b| {
                if (b' '..=b'~').contains(&b) {
                    char::from(b)
                } else {
                    '?'
                }
            })
            .collect();
        refused(
            name,
            &["--tag", value, "--commit", SHA],
            &format!("release-tag: '{shown}' is not a release tag (vX.Y.Z or vX.Y.Z-rc.N)"),
        );
    }
}

#[test]
fn the_commit_must_be_a_full_commit_id() {
    let long = format!("{SHA}0");
    let upper = SHA.to_uppercase();
    for (name, value) in [
        ("auto-bad-commit-short", &SHA[..39]),
        ("auto-bad-commit-long", long.as_str()),
        ("auto-bad-commit-upper-case", upper.as_str()),
        (
            "auto-bad-commit-not-hex",
            "0123456789abcdef0123456789abcdef0123456g",
        ),
        ("auto-bad-commit-name", "HEAD"),
        ("auto-bad-commit-empty", ""),
        (
            "auto-bad-commit-ends-in-newline",
            "0123456789abcdef0123456789abcdef01234567\n",
        ),
    ] {
        let shown: String = value
            .bytes()
            .map(|b| {
                if (b' '..=b'~').contains(&b) {
                    char::from(b)
                } else {
                    '?'
                }
            })
            .collect();
        refused(
            name,
            &["--tag", "v1.0.0", "--commit", value, "--final"],
            &format!("release-tag: '{shown}' is not a full commit id (40 lower-case hex digits)"),
        );
    }
}

#[test]
fn a_final_version_is_made_only_on_purpose() {
    refused(
        "auto-final-without-flag",
        &["--tag", "v1.0.0", "--commit", SHA],
        "release-tag: v1.0.0 is a final version: ask the maintainer first, then add --final. Nothing was done.",
    );
    refused(
        "auto-final-flag-on-an-rc",
        &["--tag", "v1.0.0-rc.1", "--commit", SHA, "--final"],
        "release-tag: --final is only for final versions, and v1.0.0-rc.1 is a release candidate. Nothing was done.",
    );
}

#[test]
fn the_interactive_mode_takes_no_flag_of_the_automatic_one() {
    // `--final` and `--print-only` are only for what has `--tag`; the old words stay as they were.
    refused(
        "auto-usage-final-with-print-only",
        &["--print-only", "--final"],
        USAGE,
    );
}

// ---- the two comparisons ----------------------------------------------------------------------------

#[test]
fn the_commit_must_be_the_one_asked_for() {
    let b = tag(
        "auto-commit-differs",
        &rc(&|_| {}),
        &Run {
            args: &["--tag", T, "--commit", "{PARENT}"],
            exit: 1,
            says: "release-tag: expected commit ",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    let text = String::from_utf8_lossy(&b.stderr).into_owned();
    assert!(text.contains(", but main is at "), "{text}");
    assert!(text.ends_with(". Nothing was done.\n"), "{text}");
    // A longer or shorter id is not the commit, and is refused before git is asked anything.
    let b = tag(
        "auto-commit-is-another-commit",
        &rc(&|_| {}),
        &Run {
            args: &["--tag", T, "--commit", &"1".repeat(40)],
            exit: 1,
            says: "release-tag: expected commit 1111111111111111111111111111111111111111, but main is at ",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
}

#[test]
fn the_tag_must_be_the_one_the_version_gives() {
    // main is at the right commit, but the version in Cargo.toml gives another tag.
    let b = tag(
        "auto-tag-differs",
        &rc(&|_| {}),
        &Run {
            args: &["--tag", "v0.6.0-rc.3", "--commit", "{HEAD}"],
            exit: 1,
            says: "release-tag: expected tag v0.6.0-rc.3, but the version in Cargo.toml gives v0.6.0-rc.2. Nothing was done.",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    // A final tag for a release candidate in the tree, and the other way round.
    let b = tag(
        "auto-tag-differs-final",
        &rc(&|_| {}),
        &Run {
            args: &["--tag", "v0.6.0", "--commit", "{HEAD}", "--final"],
            exit: 1,
            says: "release-tag: expected tag v0.6.0, but the version in Cargo.toml gives v0.6.0-rc.2. Nothing was done.",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
}

#[test]
fn the_old_checks_still_come_first() {
    // The commit is compared after main equals origin/main, the tag after the version is valid.
    let b = tag(
        "auto-dirty-before-commit-compare",
        &World {
            tweak: &|s| write(s, "untracked", "x"),
            ..rc(&|_| {})
        },
        &Run {
            args: &["--tag", T, "--commit", "{PARENT}"],
            exit: 1,
            says: "release-tag: the working tree is not clean",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    let b = tag(
        "auto-bad-version-before-tag-compare",
        &World {
            files: &[(
                "Cargo.toml",
                Some("[workspace.package]\nversion = \"1.2\"\n"),
            )],
            ..World::DEFAULT
        },
        &Run {
            args: &["--tag", "v0.6.0", "--commit", "{HEAD}", "--final"],
            exit: 1,
            says: "release-tag: Cargo.toml version '1.2' is not X.Y.Z or X.Y.Z-rc.N",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    let b = tag(
        "auto-ci-red",
        &World {
            ci: Ci::Red,
            ..rc(&|_| {})
        },
        &Run {
            args: &args(&[]),
            exit: 1,
            says: "release-tag: 'CI OK' is not green on ",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    let b = tag(
        "auto-key-not-listed",
        &World {
            files: &[
                ("Cargo.toml", Some(RC_CARGO)),
                ("CHANGELOG.md", Some(RC_CHANGELOG)),
                (".github/allowed_signers", Some("")),
            ],
            subject: RC_SUBJECT,
            ..World::DEFAULT
        },
        &Run {
            args: &args(&[]),
            exit: 1,
            says: "release-tag: .github/allowed_signers is missing",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    let b = tag(
        "auto-tag-exists-on-origin",
        &rc(&|s| {
            s.git(&["tag", T]);
            s.git(&["push", "--quiet", "origin", T]);
            s.git(&["tag", "-d", T]);
        }),
        &Run {
            args: &args(&[]),
            exit: 1,
            says: "release-tag: tag v0.6.0-rc.2 already exists on origin",
            ..Run::DEFAULT
        },
    );
    assert!(!refs(&b, "work").contains("refs/tags/"));
}

// ---- the second look, just before anything is made ---------------------------------------------------

#[test]
fn main_on_origin_must_not_move() {
    let b = auto(
        "auto-main-moved",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "ls-remote origin refs/heads/main refs/tags/$TAG")
  id="$(here --git-dir="$ORIGIN" commit-tree -p refs/heads/main -m moved "refs/heads/main^{tree}")"
  here --git-dir="$ORIGIN" update-ref refs/heads/main "$id" ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: main on origin moved to ",
    );
    nothing_was_made(&b);
    let text = String::from_utf8_lossy(&b.stderr).into_owned();
    assert!(
        text.ends_with(" during the checks. Nothing was done.\n"),
        "{text}"
    );
    assert!(!String::from_utf8_lossy(&b.stdout).contains("Running these commands"));
    // main was deleted on origin: nothing to be at.
    let b = auto(
        "auto-main-gone",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "ls-remote origin refs/heads/main refs/tags/$TAG")
  here --git-dir="$ORIGIN" update-ref -d refs/heads/main ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: main on origin moved to nothing during the checks. Nothing was done.",
    );
    nothing_was_made(&b);
}

#[test]
fn the_tag_must_not_appear_on_origin() {
    let b = auto(
        "auto-tag-appeared",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "ls-remote origin refs/heads/main refs/tags/$TAG")
  here --git-dir="$ORIGIN" tag "$TAG" refs/heads/main ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: tag v0.6.0-rc.2 appeared on origin during the checks. Nothing was done.",
    );
    assert!(!refs(&b, "work").contains("refs/tags/"), "nothing here");
    // origin keeps what it has: the tag is not touched.
    assert!(refs(&b, "origin").contains("refs/tags/v0.6.0-rc.2 "));
    // Both at once: main moved is said first.
    let b = auto(
        "auto-main-moved-and-tag-appeared",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "ls-remote origin refs/heads/main refs/tags/$TAG")
  id="$(here --git-dir="$ORIGIN" commit-tree -p refs/heads/main -m moved "refs/heads/main^{tree}")"
  here --git-dir="$ORIGIN" update-ref refs/heads/main "$id"
  here --git-dir="$ORIGIN" tag "$TAG" refs/heads/main ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: main on origin moved to ",
    );
    assert!(!refs(&b, "work").contains("refs/tags/"));
}

#[test]
fn the_checkout_must_not_change() {
    // The third `git rev-parse HEAD` is the one of the second look (the first is the shell's, for
    // `{HEAD}`, the second is the check's).
    let at_second_look = |change: &'static str| {
        move |s: &Sandbox| {
            wrap_git(
                s,
                &format!(
                    r#"case "$*" in "rev-parse HEAD") bump head; if [ "$N" = 3 ]; then {change}; fi ;; esac"#
                ),
            );
        }
    };
    for (name, change) in [
        (
            "auto-checkout-head-moved",
            "here commit -q --allow-empty -m moved",
        ),
        ("auto-checkout-branch-switched", "here switch -q -c side"),
        ("auto-checkout-dirty", r#"echo x > "$WORK/new-file""#),
        (
            "auto-checkout-file-changed",
            r#"echo x >> "$WORK/CHANGELOG.md""#,
        ),
    ] {
        let tweak = at_second_look(change);
        let b = auto(
            name,
            &rc(&tweak),
            &[],
            1,
            "release-tag: this checkout changed during the checks. Nothing was done.",
        );
        assert!(!refs(&b, "work").contains("refs/tags/"), "{name}");
        assert!(!refs(&b, "origin").contains("refs/tags/"), "{name}");
    }
    // origin cannot be read at the second look: git's own exit code, nothing is made.
    let b = auto(
        "auto-second-look-ls-remote-fails",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "ls-remote origin refs/heads/main refs/tags/$TAG") echo 'fatal: cannot read origin' >&2; exit 128 ;; esac"#,
            );
        }),
        &[],
        128,
        "fatal: cannot read origin",
    );
    nothing_was_made(&b);
}

// ---- signing ----------------------------------------------------------------------------------------

#[test]
fn signing_that_fails_makes_no_tag() {
    let b = auto(
        "auto-sign-fails",
        &rc(&|s| fs::remove_file(s.root().join("home/k1")).unwrap()),
        &[],
        1,
        "release-tag: git could not sign the tag (see its message above). No tag was created.",
    );
    nothing_was_made(&b);
    // A tag that a failing git left behind is not known to be ours: it stays, and the text says so.
    let b = auto(
        "auto-sign-fails-after-making-the-tag",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "tag -s -a "*) here "$@"; exit 1 ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: a local tag v0.6.0-rc.2 exists now that this run did not check or push. It was left alone. Look at it before you run the command again: git show v0.6.0-rc.2",
    );
    assert!(refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "));
    assert!(!refs(&b, "origin").contains("refs/tags/"));
}

#[test]
fn a_tag_that_someone_else_makes_is_never_deleted() {
    // Made by someone else between the second look and `git tag`: git refuses, and the tag is theirs.
    let b = auto(
        "auto-foreign-tag-before-git-tag",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "tag -s -a "*) here tag -a "$TAG" -m theirs HEAD~1 ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: a local tag v0.6.0-rc.2 exists now that this run did not check or push. It was left alone.",
    );
    assert!(refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "));
    assert!(!refs(&b, "origin").contains("refs/tags/"));
    // Made during the checks, before the second look: nothing is made at all.
    let b = auto(
        "auto-foreign-tag-during-the-checks",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "rev-parse HEAD") bump head; if [ "$N" = 3 ]; then here tag -a "$TAG" -m theirs HEAD~1; fi ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: tag v0.6.0-rc.2 appeared in this repository during the checks. Nothing was done.",
    );
    assert!(refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "));
    assert!(!refs(&b, "origin").contains("refs/tags/"));
    // Moved to another object right after signing, while the new tag is checked (the first `cat-file`
    // of the object): the check fails, and the delete finds another object there and leaves it.
    let b = auto(
        "auto-foreign-tag-after-signing",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "cat-file -t "*) here update-ref "refs/tags/$TAG" HEAD~1 ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: the new tag is not what was expected or does not verify. It was not pushed, but it could not be deleted here: check refs/tags/v0.6.0-rc.2.",
    );
    assert!(refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "));
    assert!(!refs(&b, "origin").contains("refs/tags/"));
}

#[test]
fn a_failing_git_in_the_second_look_counts_as_a_change() {
    for (name, body) in [
        (
            "auto-second-look-status-fails",
            r#"case "$*" in "status --porcelain") bump st; if [ "$N" = 2 ]; then echo 'fatal: status failed' >&2; exit 128; fi ;; esac"#,
        ),
        (
            "auto-second-look-rev-parse-fails",
            r#"case "$*" in "rev-parse HEAD") bump head; if [ "$N" = 3 ]; then echo 'fatal: rev-parse failed' >&2; exit 128; fi ;; esac"#,
        ),
        (
            "auto-second-look-branch-read-fails",
            r#"case "$*" in "rev-parse --abbrev-ref HEAD") bump br; if [ "$N" = 2 ]; then exit 128; fi ;; esac"#,
        ),
    ] {
        let tweak = move |s: &Sandbox| wrap_git(s, body);
        let b = auto(
            name,
            &rc(&tweak),
            &[],
            1,
            "release-tag: this checkout changed during the checks. Nothing was done.",
        );
        nothing_was_made(&b);
    }
}

#[test]
fn origin_must_have_exactly_one_push_address() {
    let b = auto(
        "auto-two-push-addresses",
        &rc(&|s| {
            // Two addresses, both inside the sandbox (it refuses others).
            for place in ["origin.git", "origin.git/"] {
                let url = s.root().join(place);
                s.git(&[
                    "remote",
                    "set-url",
                    "--add",
                    "--push",
                    "origin",
                    url.to_str().unwrap(),
                ]);
            }
        }),
        &[],
        1,
        "release-tag: origin must have exactly one push address. Nothing was done.",
    );
    nothing_was_made(&b);
    // `get-url` that fails is the same.
    let b = auto(
        "auto-push-address-unreadable",
        &rc(&|s| {
            wrap_git(
                s, // The harness reads the push addresses before the run (the first call) and after it.
                r#"case "$*" in "remote get-url --push --all origin") bump url; if [ "$N" = 2 ]; then exit 2; fi ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: origin must have exactly one push address. Nothing was done.",
    );
    nothing_was_made(&b);
    // One address that is not the fetch address is not compared with it: it is allowed.
    let b = auto(
        "auto-one-push-address-other-than-fetch",
        &rc(&|s| {
            let origin = s.root().join("origin.git");
            s.git(&[
                "remote",
                "set-url",
                "--push",
                "origin",
                origin.to_str().unwrap(),
            ]);
        }),
        &[],
        0,
        "Only the maintainer approves the 'release' environment.",
    );
    assert!(tag_id(&b, "origin").is_some());
}

#[test]
fn messages_show_what_the_repository_says_in_clean_text() {
    let b = tag(
        "auto-subject-with-escape-codes",
        &World {
            subject: "chore(release): v0.6.0-rc.2\u{1b}[31m red",
            ..rc(&|_| {})
        },
        &Run {
            args: &args(&[]),
            exit: 1,
            says: "release-tag: HEAD is 'chore(release): v0.6.0-rc.2?[31m red', not the merged release commit 'chore(release): v0.6.0-rc.2'",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    let b = tag(
        "interactive-subject-with-escape-codes",
        &World {
            subject: "chore(release): v0.6.0\u{1b}[31m red",
            ..World::DEFAULT
        },
        &Run {
            exit: 1,
            says: "release-tag: HEAD is 'chore(release): v0.6.0?[31m red', not the merged release commit",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
    let b = tag(
        "auto-version-with-escape-codes",
        &World {
            files: &[(
                "Cargo.toml",
                Some("[workspace.package]\nversion = \"1.0\u{1b}[31m\"\n"),
            )],
            ..World::DEFAULT
        },
        &Run {
            args: &["--tag", "v1.0.0", "--commit", "{HEAD}", "--final"],
            exit: 1,
            says: "release-tag: Cargo.toml version '1.0?[31m' is not X.Y.Z or X.Y.Z-rc.N",
            ..Run::DEFAULT
        },
    );
    nothing_was_made(&b);
}

#[test]
fn follow_tags_does_not_carry_other_tags_in_automatic_mode() {
    // An old annotated tag on the commit before, and the config that sends such tags along.
    let stale = |s: &Sandbox| {
        s.git(&["config", "push.followTags", "true"]);
        s.git(&["tag", "-a", "stale", "-m", "old", "HEAD~1"]);
        // Reachable from what is pushed, so that followTags would take it.
    };
    let b = auto(
        "auto-follow-tags",
        &rc(&stale),
        &[],
        0,
        "Only the maintainer approves the 'release' environment.",
    );
    assert!(refs(&b, "origin").contains("refs/tags/v0.6.0-rc.2 "));
    assert!(
        !refs(&b, "origin").contains("refs/tags/stale"),
        "{}",
        refs(&b, "origin")
    );
}

/// A signing program that never answers, and remembers its own id and its child's.
const HANGING_KEYGEN: &str = "#!/bin/sh\nif read -r line; then echo data > \"$SANDBOX_FAKES/stdin\"; else echo eof > \"$SANDBOX_FAKES/stdin\"; fi\necho $$ > \"$SANDBOX_FAKES/pid\"\nsleep 600 &\necho $! > \"$SANDBOX_FAKES/child\"\nwait\n";

#[test]
fn signing_that_takes_too_long_is_stopped_and_leaves_nothing() {
    let s = Sandbox::new(TOOLS);
    rc(&|s| fake(s, "ssh-keygen", HANGING_KEYGEN)).build(&s);
    let head = s.git(&["rev-parse", "HEAD"]).trim().to_owned();
    let started = Instant::now();
    let out = s.exec_stdin(
        &[XTASK, "release-tag", "--tag", T, "--commit", &head],
        "input that signing must not see\n",
    );
    let took = started.elapsed();
    assert_eq!(out.code, 1, "{}", out.stderr);
    assert!(
        out.stderr.ends_with(
            "release-tag: signing took longer than 60 seconds and was stopped. The key may be waiting for a passphrase or a touch: load it into ssh-agent, or run 'just release-tag' yourself. No tag was created.\n"
        ),
        "{}",
        out.stderr
    );
    assert!(took >= Duration::from_secs(60), "stopped after {took:?}");
    assert!(took < Duration::from_secs(80), "stopped after {took:?}");
    // Stdin was closed.
    assert_eq!(
        fs::read_to_string(s.root().join("fakes/stdin")).unwrap(),
        "eof\n"
    );
    // The signing program and what it started are gone.
    for file in ["pid", "child"] {
        let pid = fs::read_to_string(s.root().join("fakes").join(file)).unwrap();
        let alive = std::process::Command::new("/bin/sh")
            .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", pid.trim()])
            .status()
            .unwrap()
            .success();
        assert!(!alive, "{file} {} is still running", pid.trim());
    }
    // No tag, and no file of git's signing left in the temporary folder or the repository.
    assert_eq!(s.git(&["tag", "-l"]), "");
    assert_eq!(fs::read_dir(s.root().join("tmp")).unwrap().count(), 0);
    let leftovers = s.exec(&["find", "work/.git", "-name", "*signing*"]);
    assert_eq!(leftovers.stdout, "", "{}", leftovers.stderr);
}

// ---- checking the new tag ---------------------------------------------------------------------------

#[test]
fn a_tag_that_does_not_verify_is_deleted_and_not_pushed() {
    // The key text is in the file, but not for the namespace git signs with.
    let signers = format!("* namespaces=\"other\" {}\n", key1());
    let b = auto(
        "auto-verify-fails",
        &World {
            files: &[
                ("Cargo.toml", Some(RC_CARGO)),
                ("CHANGELOG.md", Some(RC_CHANGELOG)),
                (".github/allowed_signers", Some(&signers)),
            ],
            subject: RC_SUBJECT,
            ..World::DEFAULT
        },
        &[],
        1,
        "release-tag: the new tag is not what was expected or does not verify. It was deleted here and not pushed.",
    );
    nothing_was_made(&b);
    // It was made, and taken away again.
    assert!(
        refs(&b, "work").lines().all(|l| !l.contains("refs/tags/")),
        "{}",
        refs(&b, "work")
    );
}

/// After the real `git tag -s`, do `post` (it can use `here`, `$TAG`).
fn after_signing(post: &'static str) -> impl Fn(&Sandbox) {
    move |s: &Sandbox| {
        wrap_git(
            s,
            &format!(
                r#"case "$*" in "tag -s -a "*) here "$@" || exit $?; ( {post} ) >/dev/null 2>&1; exit 0 ;; esac"#
            ),
        );
    }
}

#[test]
fn the_new_tag_must_name_this_tag_and_this_commit() {
    for (name, post) in [
        // A good signature on a tag for the commit before.
        (
            "auto-tag-for-another-commit",
            r#"here tag -s -f -a "$TAG" -m x HEAD~1"#,
        ),
        // A good signature on a tag with another name, under this name.
        (
            "auto-tag-with-another-name",
            r#"here tag -s -a other-name -m x HEAD; here update-ref "refs/tags/$TAG" "$(here rev-parse refs/tags/other-name)""#,
        ),
        // Not a tag object at all.
        ("auto-tag-is-lightweight", r#"here tag -f "$TAG" HEAD"#),
        // A tag for a tag: the object it names is not a commit.
        (
            "auto-tag-for-a-tag",
            r#"here tag -s -a inner -m x HEAD; here tag -s -f -a "$TAG" -m x refs/tags/inner"#,
        ),
        // An annotated tag with no signature.
        (
            "auto-tag-unsigned",
            r#"here tag -f -a "$TAG" -m unsigned HEAD"#,
        ),
    ] {
        let tweak = after_signing(post);
        let b = auto(
            name,
            &rc(&tweak),
            &[],
            1,
            "release-tag: the new tag is not what was expected or does not verify. It was deleted here and not pushed.",
        );
        assert!(!refs(&b, "origin").contains("refs/tags/"), "{name}");
        assert!(
            !refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "),
            "{name}: {}",
            refs(&b, "work")
        );
    }
}

#[test]
fn a_replace_ref_cannot_stand_in_for_the_tag() {
    // The ref holds an unsigned tag with the right lines, and a replace ref makes git show the signed
    // one in its place. What is verified must be what is pushed.
    let tweak = after_signing(
        r#"signed="$(here rev-parse "refs/tags/$TAG")"
here tag -f -a "$TAG" -m unsigned HEAD
here replace -f "$(here rev-parse "refs/tags/$TAG")" "$signed""#,
    );
    let b = auto(
        "auto-replace-ref-hides-an-unsigned-tag",
        &rc(&tweak),
        &[],
        1,
        "release-tag: the new tag is not what was expected or does not verify. It was deleted here and not pushed.",
    );
    assert!(!refs(&b, "origin").contains("refs/tags/"));
    assert!(refs(&b, "work").contains("refs/replace/"));
}

#[test]
fn the_ref_must_not_change_while_it_is_checked() {
    // The ref is moved to another good tag during the checks (after the first `cat-file`).
    let b = auto(
        "auto-ref-moved-during-the-checks",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "tag -s -a "*) here "$@" || exit $?; here tag -s -a spare -m x HEAD; exit 0 ;;
"cat-file tag "*) bump cat; out="$("$REAL" "$@")"; rc=$?; printf '%s\n' "$out"
  if [ "$N" = 1 ]; then here update-ref "refs/tags/$TAG" "$(here rev-parse refs/tags/spare)"; fi; exit $rc ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: the new tag is not what was expected or does not verify. It was not pushed, but it could not be deleted here: check refs/tags/v0.6.0-rc.2.",
    );
    assert!(!refs(&b, "origin").contains("refs/tags/"));
    assert!(refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "));
}

// ---- the push ---------------------------------------------------------------------------------------

#[test]
fn only_the_object_that_was_checked_is_pushed() {
    // Before the push the local ref is moved to something else: a bare commit. The push sends the
    // checked object, not whatever the name means by then.
    let b = auto(
        "auto-ref-swapped-before-the-push",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "push --no-follow-tags origin "*) here update-ref "refs/tags/$TAG" HEAD ;; esac"#,
            );
        }),
        &[],
        0,
        "Only the maintainer approves the 'release' environment.",
    );
    let sent = refs(&b, "origin")
        .lines()
        .find(|l| l.starts_with("refs/tags/v0.6.0-rc.2 "))
        .unwrap()
        .to_owned();
    assert!(sent.contains(" tag "), "origin got a tag object: {sent}");
    // The local ref is the bare commit; origin has the object made and checked first.
    let made = refs(&b, "work")
        .lines()
        .find(|l| l.starts_with("refs/tags/v0.6.0-rc.2 "))
        .unwrap()
        .to_owned();
    assert!(made.contains(" commit "), "{made}");
    let log = String::from_utf8_lossy(&b.files["ref-updates.log"].1.clone().unwrap()).into_owned();
    let first_tag_id = log
        .lines()
        .find(|l| l.starts_with("work refs/tags/v0.6.0-rc.2 0000"))
        .and_then(|l| l.split(' ').nth(3))
        .unwrap()
        .to_owned();
    assert!(
        sent.contains(&first_tag_id),
        "{sent} against {first_tag_id}"
    );
}

#[test]
fn a_push_that_fails_deletes_the_local_tag() {
    let b = auto(
        "auto-push-fails",
        &rc(&reject_pushes),
        &[],
        1,
        "release-tag: the push failed (see git's message above). v0.6.0-rc.2 is not on origin and was deleted here. You can run the command again.",
    );
    nothing_was_made(&b);
    assert!(String::from_utf8_lossy(&b.stderr).contains("no pushes today"));
    assert!(!String::from_utf8_lossy(&b.stdout).contains("Pushed"));
}

#[test]
fn a_local_tag_that_is_not_ours_any_more_is_not_deleted() {
    // The push fails, and the local ref was moved to another object in the meantime: only the object
    // that was made here may be deleted.
    let b = auto(
        "auto-push-fails-ref-swapped",
        &rc(&|s| {
            reject_pushes(s);
            wrap_git(
                s,
                r#"case "$*" in "push --no-follow-tags origin "*) here update-ref "refs/tags/$TAG" HEAD ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: the push failed (see git's message above). v0.6.0-rc.2 is not on origin, but the local tag could not be deleted: check refs/tags/v0.6.0-rc.2.",
    );
    assert!(refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "));
    assert!(!refs(&b, "origin").contains("refs/tags/"));
}

#[test]
fn a_push_that_may_have_worked_is_not_undone() {
    // The push is refused and then origin cannot be read: the local tag stays, and the text says what
    // to look at.
    let b = auto(
        "auto-push-unclear",
        &rc(&|s| {
            reject_pushes(s);
            wrap_git(
                s,
                r#"case "$*" in
"push --no-follow-tags origin "*) : > "$SANDBOX_FAKES/pushed" ;;
"ls-remote origin refs/tags/$TAG") if [ -f "$SANDBOX_FAKES/pushed" ]; then echo 'fatal: cannot read origin' >&2; exit 128; fi ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: the push may have worked, but origin could not be read. Check first: git ls-remote origin refs/tags/v0.6.0-rc.2",
    );
    assert!(refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "));
    // The same after a push that went through.
    let b = auto(
        "auto-push-ok-but-origin-unreadable",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in
"push --no-follow-tags origin "*) here "$@"; rc=$?; : > "$SANDBOX_FAKES/pushed"; exit $rc ;;
"ls-remote origin refs/tags/$TAG") if [ -f "$SANDBOX_FAKES/pushed" ]; then echo 'fatal: cannot read origin' >&2; exit 128; fi ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: the push may have worked, but origin could not be read.",
    );
    assert!(refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "));
    assert!(refs(&b, "origin").contains("refs/tags/v0.6.0-rc.2 "));
}

#[test]
fn origin_must_hold_the_object_that_was_made() {
    // After a push that went through, origin has another object under that name.
    let b = auto(
        "auto-origin-has-another-object-after-push",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "push --no-follow-tags origin "*) here "$@"; rc=$?
  here --git-dir="$ORIGIN" update-ref "refs/tags/$TAG" "$(here --git-dir="$ORIGIN" rev-parse refs/heads/main)"; exit $rc ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: origin has another object for v0.6.0-rc.2 than the one made here. Do not approve this release.",
    );
    // Nothing is touched on either side.
    assert!(refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "));
    assert!(refs(&b, "origin").contains(" commit "));
    // Someone else's tag got there first, and the push is refused: it is still not ours; the local tag
    // is deleted (origin was read and does not have it).
    let b = auto(
        "auto-origin-has-another-object-push-refused",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "push --no-follow-tags origin "*) here --git-dir="$ORIGIN" tag "$TAG" refs/heads/main ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: origin has another object for v0.6.0-rc.2 than the one made here. Do not approve this release.",
    );
    assert!(!refs(&b, "work").contains("refs/tags/"));
    assert!(refs(&b, "origin").contains("refs/tags/v0.6.0-rc.2 "));
}

#[test]
fn a_push_that_says_no_but_did_it_is_a_success() {
    let b = auto(
        "auto-push-said-no-but-origin-has-it",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "push --no-follow-tags origin "*) here "$@"; exit 1 ;; esac"#,
            );
        }),
        &[],
        0,
        "Only the maintainer approves the 'release' environment.",
    );
    assert!(tag_id(&b, "origin").is_some() && tag_id(&b, "origin") == tag_id(&b, "work"));
}

#[test]
fn a_push_that_reports_success_but_sends_nothing_is_not_a_success() {
    // The push address leads somewhere else, say: git says yes, origin has nothing.
    let b = auto(
        "auto-push-success-but-not-on-origin",
        &rc(&|s| {
            wrap_git(
                s,
                r#"case "$*" in "push --no-follow-tags origin "*) exit 0 ;; esac"#,
            );
        }),
        &[],
        1,
        "release-tag: the push reported success, but v0.6.0-rc.2 is not on origin. Check the push address: git remote -v. The local tag was left here.",
    );
    assert!(refs(&b, "work").contains("refs/tags/v0.6.0-rc.2 "));
    assert!(!refs(&b, "origin").contains("refs/tags/"));
}

// ---- what the interactive mode keeps ------------------------------------------------------------------

#[test]
fn the_interactive_mode_does_not_close_stdin_or_check_twice() {
    // It reads the answer from stdin, tags without the second look and leaves a local tag after a failed
    // push, as before. (The cases in `release_tag.rs` pin the rest.)
    let b = tag(
        "auto-interactive-still-asks",
        &World::DEFAULT,
        &Run {
            stdin: "v0.6.0\n",
            says: "Type the tag (v0.6.0) to run these commands: ",
            ..Run::DEFAULT
        },
    );
    assert!(!String::from_utf8_lossy(&b.stdout).contains("Only the maintainer approves"));
    print_only("auto-interactive-print-only", &World::DEFAULT);
    refuses(
        "auto-interactive-refusal-has-no-nothing-was-done",
        &World {
            ci: Ci::Red,
            ..World::DEFAULT
        },
        "release-tag: 'CI OK' is not green on ",
    );
}
