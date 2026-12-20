//! `release-prep` (ADR 0013, ADR 0021), on repositories, with `release-plz`, `cargo` and `gh` faked,
//! against the results the bash script gave in the same worlds, saved in
//! `xtask/tests/expected/release-prep/`.
//!
//! `origin` is always the bare repository of the sandbox: nothing real is fetched or pushed, and the
//! harness refuses to start otherwise. Real git calls are not logged, so each check of the script has
//! a case that makes that check fail, and each case says what it must end in.
//!
//! The fakes: `release-plz` (and `cargo`) change the files as the real ones would, in the ways the
//! script has to survive, and read their settings from files in `fakes/` that the world of the case
//! writes. `gh` is the fake of `release_lib.rs`, which gives the bash side the same JSON through `jq`.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::json;

use crate::XTASK;
use crate::parity::{Case, Observed};
use crate::ported::{Script, check_case};
use crate::release_lib::{Row, check_run, checks_call, install_gh, run_call, run_json};
use crate::sandbox::Sandbox;

const SCRIPT: Script = Script {
    command: "release-prep",
};

/// Run the case, check it against `xtask/tests/expected/release-prep/NAME.txt`, give back what it did.
fn check_ported(name: &str, case: &Case) -> Observed {
    check_case(&SCRIPT, name, case)
}

const TOOLS: &[&str] = &["git", "sed", "cat", "mv"];

const PLZ: &str = r#"f="$SANDBOX_FAKES"
case "$1" in
--version) echo "release-plz $(cat "$f/plz-version")"; exit "$(cat "$f/plz-version-exit" 2>/dev/null || echo 0)" ;;
update)
  if [ -f "$f/update-exit" ]; then exit "$(cat "$f/update-exit")"; fi
  next="$(cat "$f/next")"; sections="$(cat "$f/sections")"
  if [ ! -f "$f/no-section" ]; then
    {
      printf '# Changelog\n\n'
      printf '## [%s] - 2026-02-01\n\n### Added\n\n- *(cli)* cli change ([#12](u))\n\n' "$sections"
      if [ -f "$f/bad-changelog" ]; then printf 'stray text\n\n'; fi
      printf '## [%s] - 2026-02-02\n\n### Added\n\n- *(core)* core change ([#13](u))\n\n' "$sections"
      sed '1,2d' CHANGELOG.md
    } > CHANGELOG.md.new
    mv CHANGELOG.md.new CHANGELOG.md
  fi
  if [ -f "$f/stray" ]; then echo x > stray.txt; echo '# changed' >> fuzz/Cargo.toml; fi
  if [ ! -f "$f/keep-version" ]; then
    sed "s/^version = \".*\"\$/version = \"$next\"/" Cargo.toml > Cargo.toml.new
    mv Cargo.toml.new Cargo.toml
  fi
  exit 0 ;;
set-version)
  if [ -f "$f/set-exit" ]; then exit "$(cat "$f/set-exit")"; fi
  v="$2"; if [ -f "$f/set-wrong" ]; then v="$(cat "$f/set-wrong")"; fi
  sections="$(cat "$f/sections")"
  sed "s/^version = \".*\"\$/version = \"$v\"/" Cargo.toml > Cargo.toml.new
  mv Cargo.toml.new Cargo.toml
  if [ ! -f "$f/no-rename" ]; then
    sed "s/^## \[$sections\]/## [$v]/" CHANGELOG.md > CHANGELOG.md.new
    mv CHANGELOG.md.new CHANGELOG.md
  fi
  exit 0 ;;
esac
exit 97
"#;

const CARGO: &str = r#"f="$SANDBOX_FAKES"
case "$1" in
update)
  if [ -f "$f/cargo-update-exit" ]; then exit "$(cat "$f/cargo-update-exit")"; fi
  dir=.; if [ "${3:-}" = --manifest-path ]; then dir=fuzz; fi
  v="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)"
  sed "/^name = \"seraf\"\$/{n;s/.*/version = \"$v\"/;}" "$dir/Cargo.lock" > "$dir/Cargo.lock.new"
  mv "$dir/Cargo.lock.new" "$dir/Cargo.lock"
  if [ "$dir" = fuzz ] && [ -f "$f/fuzz-registry" ]; then
    sed 's/^version = "1.0.1"$/version = "1.0.2"/' fuzz/Cargo.lock > fuzz/Cargo.lock.new
    mv fuzz/Cargo.lock.new fuzz/Cargo.lock
  fi
  if [ "$dir" = fuzz ] && [ -f "$f/fuzz-sed" ]; then
    sed -f "$f/fuzz-sed" fuzz/Cargo.lock > fuzz/Cargo.lock.new
    mv fuzz/Cargo.lock.new fuzz/Cargo.lock
  fi
  if [ "$dir" = fuzz ] && [ -f "$f/fuzz-append" ]; then cat "$f/fuzz-append" >> fuzz/Cargo.lock; fi
  exit 0 ;;
check) exit "$(cat "$f/check-exit")" ;;
metadata) echo '{}'; exit "$(cat "$f/metadata-exit")" ;;
esac
exit 97
"#;

const CARGO_TOML: &str = "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.5.0\"\n";
const LOCK: &str = "version = 4\n\n[[package]]\nname = \"seraf\"\nversion = \"0.5.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n";
const FUZZ_LOCK: &str = "version = 4\n\n[[package]]\nname = \"seraf\"\nversion = \"0.5.0\"\n\n[[package]]\nname = \"seraf-fuzz\"\nversion = \"0.0.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n";
const CHANGELOG: &str = "# Changelog\n\n## [0.5.0] - 2026-01-01\n\n### Added\n\n- old ([#1](u))\n";

/// What "CI OK" says on the commit.
#[derive(Clone, Copy, PartialEq)]
enum Ci {
    Green,
    Red,
    /// `gh repo view` fails with this exit code (0: it answers `{}`).
    NoRepo(i32),
    /// `gh repo view` answers text that is not JSON.
    Garbage,
}

/// The world a case starts in: a repository on `main` equal to `origin/main`, with a green "CI OK".
struct World<'a> {
    fuzz: bool,
    ci: Ci,
    /// Tags on origin.
    tags: &'a [&'a str],
    /// Settings of the fakes, written to `fakes/NAME` (the value, or an empty file).
    knobs: &'a [(&'a str, &'a str)],
    /// Tools that are not installed.
    missing: &'a [&'a str],
    /// A last change to the repository, after everything is committed and pushed.
    tweak: &'a dyn Fn(&Sandbox),
}

impl World<'_> {
    const DEFAULT: World<'static> = World {
        fuzz: false,
        ci: Ci::Green,
        tags: &[],
        knobs: &[],
        missing: &[],
        tweak: &|_| {},
    };

    fn build(&self, s: &Sandbox) {
        s.init_repo();
        let put = |name: &str, text: &str| {
            let path = s.work().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        put("Cargo.toml", CARGO_TOML);
        put("Cargo.lock", LOCK);
        put("CHANGELOG.md", CHANGELOG);
        if self.fuzz {
            put("fuzz/Cargo.toml", "[package]\nname = \"seraf-fuzz\"\n");
            put("fuzz/Cargo.lock", FUZZ_LOCK);
        }
        s.git(&["add", "-A"]);
        s.git(&["commit", "--quiet", "-m", "chore: files"]);
        s.git(&["push", "--quiet", "origin", "main"]);
        for tag in self.tags {
            s.git(&["tag", tag]);
            s.git(&["push", "--quiet", "origin", tag]);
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
        s.fake_script("release-plz", PLZ);
        s.fake_script("cargo", CARGO);
        let knob = |name: &str, value: &str| {
            fs::write(s.root().join("fakes").join(name), value).unwrap();
        };
        for (name, value) in [
            ("plz-version", "0.5.0"),
            ("next", "0.6.0"),
            ("sections", "0.6.0"),
            ("check-exit", "0"),
            ("metadata-exit", "0"),
        ] {
            knob(name, value);
        }
        for (name, value) in self.knobs {
            knob(name, value);
        }
        for tool in self.missing {
            fs::remove_file(s.root().join("bin").join(tool)).unwrap();
        }
        (self.tweak)(s);
    }
}

/// Run it, check the result against the expected file and that it ends as `exit` and `says` (a text
/// that must be in stderr, or in stdout for a success) say.
fn prep(name: &str, args: &[&str], world: &World, exit: i32, says: &str) {
    let setup = |s: &Sandbox| world.build(s);
    let mut rust = vec![XTASK, "release-prep"];
    rust.extend(args);
    let case = Case {
        tools: TOOLS,
        files: &[],
        setup: &setup,
        stdin: "",
        a: &[],
        b: &rust,
    };
    let b = check_ported(name, &case);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    assert_eq!(b.code, exit, "{name}: {text}");
    assert!(text.contains(says), "{name}: {text:?} lacks {says:?}");
}

// ---- it works ---------------------------------------------------------------------------------------

#[test]
fn a_release_candidate_with_its_version() {
    prep(
        "rc",
        &["0.6.0-rc.1"],
        &World::DEFAULT,
        0,
        "Prepared release v0.6.0-rc.1 on branch release/v0.6.0-rc.1. Next:",
    );
}

#[test]
fn a_release_whose_version_release_plz_picks() {
    prep(
        "final",
        &[],
        &World::DEFAULT,
        0,
        "Prepared release v0.6.0 on branch release/v0.6.0. Next:",
    );
    // `just release-prep` passes an empty argument when none is given.
    prep(
        "final-empty-argument",
        &[""],
        &World::DEFAULT,
        0,
        "Prepared release v0.6.0 ",
    );
}

#[test]
fn the_fuzz_workspace_follows() {
    let world = World {
        fuzz: true,
        ..World::DEFAULT
    };
    prep("fuzz", &[], &world, 0, "Prepared release v0.6.0 ");
    prep(
        "fuzz-rc",
        &["0.6.0-rc.1"],
        &world,
        0,
        "Prepared release v0.6.0-rc.1 ",
    );
}

#[test]
fn tags_on_origin_that_release_plz_can_see() {
    for (name, tags) in [
        ("tag-final", &["v0.5.0"][..]),
        ("tag-final-after-rc", &["v0.5.0-rc.1", "v0.5.0"]),
        (
            "tag-numbers-not-text",
            &["v0.9.0", "v0.10.0", "v0.10.0-rc.1"],
        ),
        ("tag-not-ours", &["other-1.0-rc"]),
    ] {
        let world = World {
            tags,
            ..World::DEFAULT
        };
        prep(name, &[], &world, 0, "Prepared release v0.6.0 ");
    }
}

// ---- every check, with a case that makes it fail ------------------------------------------------------

#[test]
fn the_arguments() {
    prep(
        "usage",
        &["0.6.0", "x"],
        &World::DEFAULT,
        1,
        "release-prep: usage: just release-prep [X.Y.Z|X.Y.Z-rc.N]",
    );
    for (name, arg) in [
        ("version-short", "1.2"),
        ("version-v", "v1.2.3"),
        ("version-rc0", "1.2.3-rc.0"),
    ] {
        prep(
            name,
            &[arg],
            &World::DEFAULT,
            1,
            &format!("release-prep: '{arg}' is not X.Y.Z or X.Y.Z-rc.N"),
        );
    }
}

#[test]
fn the_tools() {
    for tool in ["gh", "cargo", "release-plz"] {
        let world = World {
            missing: &[tool],
            ..World::DEFAULT
        };
        prep(
            &format!("missing-{tool}"),
            &[],
            &world,
            1,
            &format!("release-prep: '{tool}' is not installed"),
        );
    }
    let world = World {
        knobs: &[("plz-version", "0.4.9")],
        ..World::DEFAULT
    };
    prep(
        "release-plz-version",
        &[],
        &world,
        1,
        "release-prep: need release-plz 0.5.0: cargo install --locked release-plz@0.5.0",
    );
    // The version is read from what it wrote, whatever its exit code.
    let world = World {
        knobs: &[("plz-version-exit", "1")],
        ..World::DEFAULT
    };
    prep(
        "release-plz-version-then-fails",
        &[],
        &world,
        0,
        "Prepared release v0.6.0 ",
    );
    let world = World {
        knobs: &[("plz-version", "0.5.01")],
        ..World::DEFAULT
    };
    prep(
        "release-plz-version-longer",
        &[],
        &world,
        1,
        "release-prep: need release-plz 0.5.0:",
    );
}

#[test]
fn the_state_of_the_repository() {
    let dirty = World {
        tweak: &|s| fs::write(s.work().join("untracked"), "x").unwrap(),
        ..World::DEFAULT
    };
    prep(
        "dirty",
        &[],
        &dirty,
        1,
        "release-prep: the working tree is not clean; commit or stash your changes",
    );
    let staged = World {
        tweak: &|s| {
            fs::write(s.work().join("CHANGELOG.md"), "# Changed\n").unwrap();
        },
        ..World::DEFAULT
    };
    prep(
        "modified",
        &[],
        &staged,
        1,
        "release-prep: the working tree is not clean",
    );
    let side = World {
        tweak: &|s| {
            s.git(&["switch", "--quiet", "-c", "side"]);
        },
        ..World::DEFAULT
    };
    prep(
        "not-main",
        &[],
        &side,
        1,
        "release-prep: switch to main first",
    );
    let detached = World {
        tweak: &|s| {
            s.git(&["switch", "--quiet", "--detach"]);
        },
        ..World::DEFAULT
    };
    prep(
        "detached",
        &[],
        &detached,
        1,
        "release-prep: switch to main first",
    );
}

#[test]
fn main_must_equal_origin_main() {
    let ahead = World {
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
    };
    prep(
        "ahead",
        &[],
        &ahead,
        1,
        "release-prep: main is not up to date with origin/main; run 'git pull --ff-only'",
    );
    let behind = World {
        tweak: &|s| {
            s.git(&["commit", "--quiet", "--allow-empty", "-m", "chore: newer"]);
            s.git(&["push", "--quiet", "origin", "main"]);
            s.git(&["reset", "--quiet", "--hard", "HEAD~1"]);
        },
        ..World::DEFAULT
    };
    prep(
        "behind",
        &[],
        &behind,
        1,
        "release-prep: main is not up to date with origin/main",
    );
    // git cannot fetch `main` from origin: its exit code, with git's own message.
    let no_main = World {
        tweak: &|s| {
            s.git(&[
                "--git-dir=../origin.git",
                "update-ref",
                "-d",
                "refs/heads/main",
            ]);
        },
        ..World::DEFAULT
    };
    prep(
        "fetch-fails",
        &[],
        &no_main,
        128,
        "couldn't find remote ref main",
    );
}

#[test]
fn ci_must_be_green_on_that_commit() {
    let red = World {
        ci: Ci::Red,
        ..World::DEFAULT
    };
    prep(
        "ci-red",
        &[],
        &red,
        1,
        "release-prep: 'CI OK' is not green on ",
    );
    let no_repo = World {
        ci: Ci::NoRepo(4),
        ..World::DEFAULT
    };
    prep("gh-repo-view-fails", &[], &no_repo, 4, "gh: request failed");
}

#[test]
fn a_pre_release_tag_that_release_plz_cannot_see() {
    for (name, tags) in [
        ("tag-rc-only", &["v0.5.0-rc.1"][..]),
        ("tag-rc-newest", &["v0.4.0", "v0.5.0-rc.1"]),
        ("tag-rc-numbers", &["v0.9.0", "v0.10.0-rc.1"]),
    ] {
        let world = World {
            tags,
            ..World::DEFAULT
        };
        prep(
            name,
            &[],
            &world,
            1,
            "release-prep: the newest tag is the pre-release v0.",
        );
    }
}

#[test]
fn what_release_plz_does_wrong() {
    let with = |knobs: &'static [(&'static str, &'static str)]| World {
        knobs,
        ..World::DEFAULT
    };
    prep("update-fails", &[], &with(&[("update-exit", "7")]), 7, "");
    prep(
        "no-new-section",
        &[],
        &with(&[("no-section", ""), ("keep-version", "")]),
        1,
        "release-prep: release-plz wrote no new CHANGELOG.md section",
    );
    prep(
        "unexpected-line",
        &[],
        &with(&[("bad-changelog", "")]),
        1,
        "release-changelog: unexpected line in a release section: stray text",
    );
    prep(
        "set-version-fails",
        &["0.6.0-rc.1"],
        &with(&[("set-exit", "8")]),
        8,
        "",
    );
    prep(
        "version-unchanged",
        &[],
        &with(&[("keep-version", "")]),
        1,
        "release-prep: release-plz left the workspace version unchanged; pass the version, e.g. just release-prep 0.1.0",
    );
    prep(
        "version-not-a-release-version",
        &[],
        &with(&[("next", "1.0"), ("sections", "1.0")]),
        1,
        "release-prep: release-plz left version '1.0' in Cargo.toml",
    );
    prep(
        "version-is-not-the-wanted-one",
        &["0.6.0-rc.1"],
        &with(&[("set-wrong", "9.9.9")]),
        1,
        "release-prep: Cargo.toml says 9.9.9, expected 0.6.0-rc.1",
    );
    prep(
        "no-section-for-the-version",
        &["0.6.0-rc.1"],
        &with(&[("no-rename", "")]),
        1,
        "release-prep: CHANGELOG.md has no '## [0.6.0-rc.1]' section after release-plz; fix it by hand",
    );
}

#[test]
fn what_cargo_does_wrong() {
    let with = |fuzz: bool, knobs: &'static [(&'static str, &'static str)]| World {
        fuzz,
        knobs,
        ..World::DEFAULT
    };
    prep(
        "cargo-update-fails",
        &[],
        &with(false, &[("cargo-update-exit", "9")]),
        9,
        "",
    );
    prep(
        "fuzz-lock-changes-more",
        &[],
        &with(true, &[("fuzz-registry", "")]),
        1,
        "release-prep: fuzz/Cargo.lock changed more than the versions of our crates; run 'git checkout fuzz/Cargo.lock' and look at 'cargo update --workspace --manifest-path fuzz/Cargo.toml'",
    );
    prep(
        "cargo-check-fails",
        &[],
        &with(false, &[("check-exit", "101")]),
        101,
        "",
    );
    prep(
        "fuzz-metadata-fails",
        &[],
        &with(true, &[("metadata-exit", "3")]),
        3,
        "",
    );
}

// ---- checks that must not be weakened unnoticed ---------------------------------------------------

#[test]
fn the_fuzz_lock_may_change_only_in_our_own_crates() {
    let lock_with = |sed: &'static str, append: &'static str| {
        let mut knobs = vec![];
        if !sed.is_empty() {
            knobs.push(("fuzz-sed", sed));
        }
        if !append.is_empty() {
            knobs.push(("fuzz-append", append));
        }
        knobs
    };
    let cases: [(&str, Vec<(&str, &str)>); 4] = [
        (
            "fuzz-lock-checksum-only",
            lock_with("s/^checksum = \"abc\"$/checksum = \"xyz\"/", ""),
        ),
        (
            "fuzz-lock-other-registry",
            lock_with(
                "s#^source = .*#source = \"registry+https://example.invalid/index\"#",
                "",
            ),
        ),
        (
            "fuzz-lock-git-source",
            lock_with(
                "s#^source = .*#source = \"git+https://example.invalid/serde\\#abc\"#",
                "",
            ),
        ),
        (
            "fuzz-lock-second-version",
            lock_with(
                "",
                "\n[[package]]\nname = \"serde\"\nversion = \"1.0.2\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n",
            ),
        ),
    ];
    for (name, knobs) in &cases {
        let world = World {
            fuzz: true,
            knobs,
            ..World::DEFAULT
        };
        prep(
            name,
            &[],
            &world,
            1,
            "release-prep: fuzz/Cargo.lock changed more than the versions of our crates",
        );
    }
}

#[test]
fn only_what_release_prep_adds_is_committed() {
    // release-plz leaves a stray file and changes another tracked file: neither is committed.
    let world = World {
        fuzz: true,
        knobs: &[("stray", "")],
        ..World::DEFAULT
    };
    prep(
        "stray-files-stay-out",
        &[],
        &world,
        0,
        "Prepared release v0.6.0 ",
    );
}

#[test]
fn the_tags_are_the_ones_on_origin() {
    // Only on origin: a stale local state must not hide it (the local tag is gone).
    let only_origin = World {
        tags: &["v0.5.0-rc.1"],
        tweak: &|s| {
            s.git(&["tag", "-d", "v0.5.0-rc.1"]);
        },
        ..World::DEFAULT
    };
    prep(
        "tag-rc-only-on-origin",
        &[],
        &only_origin,
        1,
        "release-prep: the newest tag is the pre-release v0.5.0-rc.1",
    );
    // Only here: origin does not have it, so it is not a reason to stop.
    let only_local = World {
        tweak: &|s| {
            s.git(&["tag", "v0.5.0-rc.1"]);
        },
        ..World::DEFAULT
    };
    prep(
        "tag-rc-only-local",
        &[],
        &only_local,
        0,
        "Prepared release v0.6.0 ",
    );
}

#[test]
fn the_list_of_tags_must_be_readable() {
    // origin answers the fetch, then not the list of tags.
    let world = World {
        tweak: &|s| {
            let script = s.root().join("uploadpack.sh");
            fs::write(
                &script,
                "#!/bin/sh\nn=\"$(cat \"$0.count\" 2>/dev/null || echo 0)\"\necho $((n + 1)) > \"$0.count\"\n[ \"$n\" = 0 ] || exit 1\nexec git-upload-pack \"$@\"\n",
            )
            .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            s.git(&[
                "config",
                "remote.origin.uploadpack",
                script.to_str().unwrap(),
            ]);
        },
        ..World::DEFAULT
    };
    prep("ls-remote-fails-after-fetch", &[], &world, 128, "");
}

#[test]
fn what_gh_repo_view_says() {
    // An answer without the name: the name is "null", and no CI answer is found for it.
    let empty = World {
        ci: Ci::NoRepo(0),
        ..World::DEFAULT
    };
    prep(
        "gh-repo-view-empty-answer",
        &[],
        &empty,
        1,
        "release-prep: 'CI OK' is not green on",
    );
}

#[test]
fn gh_repo_view_that_is_not_json_is_said() {
    // Not in the bash script (its jq complained and the script ended with jq's code).
    let garbage = World {
        ci: Ci::Garbage,
        ..World::DEFAULT
    };
    prep(
        "gh-repo-view-not-json",
        &[],
        &garbage,
        1,
        "release-prep: cannot read the answer of 'gh repo view'",
    );
}
