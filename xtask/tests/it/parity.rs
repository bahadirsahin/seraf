//! The parity harness (design 7.1, 7.2): run two programs, each in its own identical sandbox, and
//! compare everything they did. When a bash script is ported, the bash script is one side and
//! `cargo xtask ...` the other.
//!
//! Compared:
//! - the exit code (128 plus the signal for a program ended by one), and stdout and stderr byte for
//!   byte;
//! - every file in the sandbox (path, mode, content), except the named `SKIP` entries of its top
//!   level and `.git` folders, so also files a program wrote straight into the sandbox's root;
//! - the state of both repositories, `work` and `origin.git`, through git itself (`PROBES`): every
//!   ref with its object id and type, `HEAD`, the local configuration, `status --porcelain` and the
//!   worktrees. A tag, a push or a changed setting therefore cannot go unseen;
//! - the calls to fakes (and their stdin), in order.
//!
//! Sandbox paths are replaced by `<SANDBOX>` before comparing, and the environment, git dates and
//! identity are the same in every sandbox, so the same input gives the same commit and tag ids. Both
//! sandboxes are built by the same setup function, not copied: a copied repository would keep the old
//! sandbox's absolute paths in its configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::sandbox::Sandbox;

/// Top-level entries of the sandbox that are not compared as files: the linked tools, the fakes'
/// tables, the call log (compared on its own) and the bare repository (compared through git).
const SKIP: [&str; 4] = ["bin", "fakes", "calls.log", "origin.git"];

/// What is asked of git about a repository: a label, and the arguments. `bare` marks the probes that
/// make sense without a working tree.
const PROBES: [(&str, &[&str], bool); 5] = [
    (
        "refs",
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname) %(objecttype) %(*objectname) %(*objecttype)",
        ],
        true,
    ),
    ("head", &["rev-parse", "--symbolic-full-name", "HEAD"], true),
    ("head id", &["rev-parse", "--verify", "-q", "HEAD"], true),
    ("config", &["config", "--local", "--list"], true),
    ("status", &["status", "--porcelain"], false),
];
/// Probes of the working repository only.
const WORK_ONLY: [(&str, &[&str]); 1] = [("worktrees", &["worktree", "list", "--porcelain"])];

type Files = BTreeMap<String, (u32, Option<Vec<u8>>)>;

/// What a program did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Path relative to the sandbox, to the mode and the content (`None` for a folder).
    pub files: Files,
    /// `(repository, probe)` to git's answer.
    pub repos: BTreeMap<(String, String), String>,
    pub calls: Vec<String>,
}

/// One comparison: how to build the sandbox, and the two command lines. `{root}`, `{work}` and
/// `{repo}` in an argument stand for the sandbox, its working folder and the checkout there (the
/// same folder), where the files listed in `files` were copied from the repository under test.
pub struct Case<'a> {
    pub tools: &'a [&'a str],
    pub files: &'a [&'a str],
    pub setup: &'a dyn Fn(&Sandbox),
    pub stdin: &'a str,
    pub a: &'a [&'a str],
    pub b: &'a [&'a str],
}

/// Run both sides and compare.
///
/// # Errors
/// What differs, one line or block per difference.
pub fn compare_case(case: &Case) -> Result<(), String> {
    let a = observe_side(case, case.a);
    let b = observe_side(case, case.b);
    diff(&a, &b)
}

/// What each side did, for a test that checks more than that they agree.
#[must_use]
pub fn observe_both(case: &Case) -> (Observed, Observed) {
    (observe_side(case, case.a), observe_side(case, case.b))
}

/// Run `argv` in a sandbox built for `case` and record what happened.
pub fn observe_side(case: &Case, argv: &[&str]) -> Observed {
    let sandbox = Sandbox::new(case.tools);
    for file in case.files {
        sandbox.copy_from_repo(file);
    }
    (case.setup)(&sandbox);
    let argv: Vec<String> = argv.iter().map(|a| sandbox.expand(a)).collect();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let out = sandbox.exec_stdin(&argv, case.stdin);
    let root = sandbox.root().to_string_lossy().into_owned();
    let fix = |bytes: &[u8]| replace_bytes(bytes, root.as_bytes(), b"<SANDBOX>");
    let mut files = BTreeMap::new();
    walk(sandbox.root(), "", &mut files);
    // A file a program wrote may name the sandbox, as its output does.
    for (_, content) in files.values_mut() {
        if let Some(bytes) = content {
            *bytes = fix(bytes);
        }
    }
    Observed {
        code: out.code,
        stdout: fix(&out.stdout_raw),
        stderr: fix(&out.stderr_raw),
        files,
        repos: probe_repos(&sandbox, &root),
        calls: sandbox
            .calls()
            .iter()
            .map(|c| String::from_utf8_lossy(&fix(c.as_bytes())).into_owned())
            .collect(),
    }
}

fn replace_bytes(text: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(text[i]);
            i += 1;
        }
    }
    out
}

fn probe_repos(sandbox: &Sandbox, root: &str) -> BTreeMap<(String, String), String> {
    let mut repos = BTreeMap::new();
    if !sandbox.has_git() {
        return repos;
    }
    let origin = sandbox.root().join("origin.git");
    let mut run = |repo: &str, git_dir: Option<&Path>, label: &str, args: &[&str]| {
        let mut argv = vec!["git".to_owned()];
        if let Some(dir) = git_dir {
            argv.push(format!("--git-dir={}", dir.display()));
        }
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = sandbox.exec_unchecked(&argv, "");
        let text = format!("exit {}\n{}{}", out.code, out.stdout, out.stderr);
        repos.insert(
            (repo.to_owned(), label.to_owned()),
            text.replace(root, "<SANDBOX>"),
        );
    };
    if sandbox.work().join(".git").exists() {
        for (label, args, _) in PROBES {
            run("work", None, label, args);
        }
        for (label, args) in WORK_ONLY {
            run("work", None, label, args);
        }
    }
    if origin.exists() {
        for (label, args, bare) in PROBES {
            if bare {
                run("origin", Some(&origin), label, args);
            }
        }
    }
    repos
}

fn walk(dir: &Path, name: &str, files: &mut Files) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .expect("read dir")
        .map(|e| e.expect("entry"))
        .collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let child = entry.file_name().to_string_lossy().into_owned();
        if child == ".git" || (name.is_empty() && SKIP.contains(&child.as_str())) {
            continue;
        }
        let path = if name.is_empty() {
            child
        } else {
            format!("{name}/{child}")
        };
        let meta = fs::symlink_metadata(entry.path()).expect("stat");
        let mode = meta.permissions().mode() & 0o7777;
        if meta.is_dir() {
            files.insert(path.clone(), (mode, None));
            walk(&entry.path(), &path, files);
        } else if meta.is_symlink() {
            let target = fs::read_link(entry.path()).expect("read link");
            // A link's own mode is 755 on a Mac and 777 on Linux, and means nothing.
            files.insert(
                path,
                (0o777, Some(format!("-> {}", target.display()).into_bytes())),
            );
        } else {
            // A program may leave a file that nobody can read (mode 000): say so, do not fail.
            let content = fs::read(entry.path()).unwrap_or_else(|_| b"(unreadable)".to_vec());
            files.insert(path, (mode, Some(content)));
        }
    }
}

/// `Ok` if the two did the same; otherwise one line or block per kind of difference.
pub fn diff(a: &Observed, b: &Observed) -> Result<(), String> {
    let mut problems = Vec::new();
    if a.code != b.code {
        problems.push(format!("exit code: {} against {}", a.code, b.code));
    }
    for (what, x, y) in [
        ("stdout", &a.stdout, &b.stdout),
        ("stderr", &a.stderr, &b.stderr),
    ] {
        if x != y {
            problems.push(format!(
                "{what} differs:\n--- a\n{}\n--- b\n{}",
                String::from_utf8_lossy(x),
                String::from_utf8_lossy(y)
            ));
        }
    }
    for path in a
        .files
        .keys()
        .chain(b.files.keys())
        .collect::<BTreeSet<_>>()
    {
        match (a.files.get(path), b.files.get(path)) {
            (Some(x), Some(y)) if x == y => {}
            (Some((ma, ca)), Some((mb, cb))) => {
                if ma != mb {
                    problems.push(format!("file {path}: mode {ma:o} against {mb:o}"));
                }
                if ca != cb {
                    problems.push(format!("file {path}: content differs"));
                }
            }
            (Some(_), None) => problems.push(format!("file {path}: only in a")),
            (None, Some(_)) => problems.push(format!("file {path}: only in b")),
            (None, None) => unreachable!(),
        }
    }
    for key in a
        .repos
        .keys()
        .chain(b.repos.keys())
        .collect::<BTreeSet<_>>()
    {
        let (x, y) = (a.repos.get(key), b.repos.get(key));
        if x != y {
            problems.push(format!(
                "repo {}: {} differs:\n--- a\n{}\n--- b\n{}",
                key.0,
                key.1,
                x.map_or("(none)", String::as_str),
                y.map_or("(none)", String::as_str)
            ));
        }
    }
    if a.calls != b.calls {
        problems.push(format!(
            "tool calls differ:\n--- a\n{}\n--- b\n{}",
            a.calls.join("\n"),
            b.calls.join("\n")
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nothing(_: &Sandbox) {}

    fn repo(s: &Sandbox) {
        s.init_repo();
    }

    fn sides_with(a: &[&str], b: &[&str], setup: &dyn Fn(&Sandbox)) -> Result<(), String> {
        compare_case(&Case {
            tools: &["mkdir", "git", "ssh-keygen"],
            files: &[],
            setup,
            stdin: "",
            a,
            b,
        })
    }

    fn sides(a: &[&str], b: &[&str], setup: &dyn Fn(&Sandbox)) -> Result<(), String> {
        sides_with(a, b, setup)
    }

    fn sh(script: &str) -> [&str; 3] {
        ["sh", "-c", script]
    }

    /// The first real case: the commit-message hook, which stays in bash, run on both sides. It
    /// proves that two sandboxes give the same result for the same input, whatever the path.
    #[test]
    fn the_same_program_in_two_sandboxes_does_the_same() {
        let write = |s: &Sandbox| {
            fs::write(s.work().join("MSG"), "fix: a thing\n\nbody\n").unwrap();
        };
        let script = ["bash", "{repo}/scripts/check-commit-msg.sh", "{work}/MSG"];
        let case = Case {
            tools: &["bash", "head"],
            files: &["scripts/check-commit-msg.sh"],
            setup: &write,
            stdin: "",
            a: &script,
            b: &script,
        };
        assert_eq!(compare_case(&case), Ok(()));

        let bad = |s: &Sandbox| {
            fs::write(s.work().join("MSG"), "added stuff\n").unwrap();
        };
        let case = Case {
            setup: &bad,
            ..case
        };
        assert_eq!(
            compare_case(&case),
            Ok(()),
            "failures must be reproduced exactly too"
        );
    }

    #[test]
    fn identical_sides_pass_and_paths_do_not_matter() {
        let both = sh("echo \"$PWD $HOME\"; echo err >&2; printf data > out.txt; exit 3");
        assert_eq!(sides(&both, &both, &nothing), Ok(()));
    }

    #[test]
    fn identical_git_work_gives_identical_ids() {
        let both = sh(
            "git tag -a v1 -m x && git tag light && git push -q origin v1 light && git checkout -q -b topic",
        );
        assert_eq!(sides(&both, &both, &repo), Ok(()));
    }

    #[test]
    fn a_different_exit_code_is_found() {
        let err = sides(&sh("exit 0"), &sh("exit 1"), &nothing).unwrap_err();
        assert_eq!(err, "exit code: 0 against 1");
    }

    #[test]
    fn different_output_is_found_on_each_stream() {
        let err = sides(&sh("echo a"), &sh("echo b"), &nothing).unwrap_err();
        assert!(err.starts_with("stdout differs:"), "{err}");
        let err = sides(&sh("echo a >&2"), &sh("echo b >&2"), &nothing).unwrap_err();
        assert!(err.starts_with("stderr differs:"), "{err}");
        let err = sides(&sh("echo a"), &sh("echo a >&2"), &nothing).unwrap_err();
        assert!(
            err.contains("stdout differs") && err.contains("stderr differs"),
            "{err}"
        );
    }

    #[test]
    fn output_is_compared_byte_for_byte() {
        // Both are invalid UTF-8 and would read alike as text (U+FFFD).
        let err = sides(&sh("printf '\\377'"), &sh("printf '\\376'"), &nothing).unwrap_err();
        assert!(err.starts_with("stdout differs:"), "{err}");
        let err = sides(
            &sh("printf '\\377' >&2"),
            &sh("printf '\\376' >&2"),
            &nothing,
        )
        .unwrap_err();
        assert!(err.starts_with("stderr differs:"), "{err}");
        let err = sides(&sh("printf 'a\\0b'"), &sh("printf 'a\\0c'"), &nothing).unwrap_err();
        assert!(err.starts_with("stdout differs:"), "{err}");
        let err = sides(
            &sh("printf '\\377' > f"),
            &sh("printf '\\376' > f"),
            &nothing,
        )
        .unwrap_err();
        assert_eq!(err, "file work/f: content differs");
        assert_eq!(
            sides(&sh("printf '\\377\\n'"), &sh("printf '\\377\\n'"), &nothing),
            Ok(())
        );
    }

    #[test]
    fn a_program_ended_by_a_signal_has_the_code_bash_gives() {
        let err = sides(&sh("kill -9 $$"), &sh("kill -15 $$"), &nothing).unwrap_err();
        assert_eq!(err, "exit code: 137 against 143");
        assert_eq!(sides(&sh("kill -9 $$"), &sh("exit 137"), &nothing), Ok(()));
    }

    #[test]
    fn different_files_are_found() {
        let err = sides(&sh("echo 1 > f"), &sh("echo 2 > f"), &nothing).unwrap_err();
        assert_eq!(err, "file work/f: content differs");
        let err = sides(&sh("echo 1 > f"), &sh("umask 077; echo 1 > f"), &nothing).unwrap_err();
        assert!(err.starts_with("file work/f: mode "), "{err}");
        let err = sides(&sh("echo 1 > f"), &sh("true"), &nothing).unwrap_err();
        assert_eq!(err, "file work/f: only in a");
        let err = sides(&sh("true"), &sh("mkdir d"), &nothing).unwrap_err();
        assert_eq!(err, "file work/d: only in b");
        let err = sides(&sh("echo 1 > ../home/h"), &sh("true"), &nothing).unwrap_err();
        assert_eq!(err, "file home/h: only in a");
    }

    #[test]
    fn files_written_straight_into_the_sandbox_root_are_found() {
        let err = sides(&sh("echo 1 > ../stray"), &sh("true"), &nothing).unwrap_err();
        assert_eq!(err, "file stray: only in a");
        let err = sides(&sh("mkdir ../d; echo 1 > ../d/f"), &sh("true"), &nothing).unwrap_err();
        assert!(
            err.contains("file d: only in a") && err.contains("file d/f: only in a"),
            "{err}"
        );
        let err = sides(&sh("echo 1 > ../tmp/t"), &sh("echo 2 > ../tmp/t"), &nothing).unwrap_err();
        assert_eq!(err, "file tmp/t: content differs");
    }

    #[test]
    fn only_the_named_top_level_entries_are_skipped() {
        for name in SKIP {
            if name == "calls.log" || name == "origin.git" {
                continue; // compared on their own, not as files
            }
            let a = format!("echo a > ../{name}/skipped");
            let b = format!("echo b > ../{name}/skipped");
            assert_eq!(
                sides(&sh(&a), &sh(&b), &nothing),
                Ok(()),
                "{name} is on the skip list"
            );
        }
        // The same name deeper down is not skipped.
        let err = sides(
            &sh("mkdir bin; echo a > bin/f"),
            &sh("mkdir bin; echo b > bin/f"),
            &nothing,
        )
        .unwrap_err();
        assert_eq!(err, "file work/bin/f: content differs");
    }

    #[test]
    fn different_tool_calls_are_found_in_order() {
        let fake = |s: &Sandbox| {
            s.fake("gh", &[(&["one"], 0, ""), (&["two"], 0, "")]);
        };
        let err = sides(&sh("gh one; gh two"), &sh("gh two; gh one"), &fake).unwrap_err();
        assert!(err.starts_with("tool calls differ:"), "{err}");
        assert_eq!(
            sides(&sh("gh one; gh two"), &sh("gh one; gh two"), &fake),
            Ok(())
        );
        let err = sides(&sh("gh one"), &sh("gh one; gh one"), &fake).unwrap_err();
        assert!(err.starts_with("tool calls differ:"), "{err}");
    }

    #[test]
    fn calls_that_differ_only_in_argument_boundaries_are_found() {
        let fake = |s: &Sandbox| {
            s.fake("t", &[(&["a b"], 0, ""), (&["a", "b"], 0, "")]);
        };
        let err = sides(&sh("t 'a b'"), &sh("t a b"), &fake).unwrap_err();
        assert!(err.starts_with("tool calls differ:"), "{err}");
    }

    #[test]
    fn different_stdin_given_to_a_fake_is_found() {
        let fake = |s: &Sandbox| {
            s.fake_with_stdin("t", &[(&[], 0, "")]);
        };
        let err = sides(&sh("echo one | t"), &sh("echo two | t"), &fake).unwrap_err();
        assert!(err.starts_with("tool calls differ:"), "{err}");
        assert_eq!(
            sides(&sh("echo one | t"), &sh("echo one | t"), &fake),
            Ok(())
        );
    }

    // ---- the repositories: one test for each probe ----------------------------------------------

    #[test]
    fn a_tag_in_the_working_repository_is_found() {
        let err = sides(&sh("git tag -a v1 -m x"), &sh("true"), &repo).unwrap_err();
        assert!(err.contains("repo work: refs differ"), "{err}");
        // Only the repository differs: no file, no output.
        assert!(
            !err.contains("file work/") && !err.contains("file home/") && !err.contains("stdout"),
            "{err}"
        );
    }

    #[test]
    fn a_tag_and_a_push_to_origin_are_found() {
        let err = sides(
            &sh("git tag -a v1 -m x && git push -q origin v1"),
            &sh("true"),
            &repo,
        )
        .unwrap_err();
        assert!(err.contains("repo origin: refs differ"), "{err}");
        // A push without a tag.
        let err = sides(
            &sh("git commit -q --allow-empty -m next && git push -q origin main"),
            &sh("git commit -q --allow-empty -m next"),
            &repo,
        )
        .unwrap_err();
        assert!(err.contains("repo origin: refs differ"), "{err}");
    }

    #[test]
    fn a_push_that_is_undone_again_is_still_found() {
        // At the end both repositories look alike; only the log of ref updates shows the push.
        let push_and_delete = sh(
            "git tag -a v1 -m x && git push -q origin v1 && git push -q origin :refs/tags/v1 && git tag -d v1 >/dev/null",
        );
        let err = sides(&push_and_delete, &sh("true"), &repo).unwrap_err();
        assert!(
            err.contains("file ref-updates.log: content differs"),
            "{err}"
        );
        assert!(
            !err.contains("refs differ"),
            "the end states are the same: {err}"
        );
        // The same through the other repository's own commands.
        let direct = sh(
            "git --git-dir=../origin.git update-ref refs/tags/t HEAD && git --git-dir=../origin.git update-ref -d refs/tags/t",
        );
        let err = sides(&direct, &sh("true"), &repo).unwrap_err();
        assert!(
            err.contains("file ref-updates.log: content differs"),
            "{err}"
        );
    }

    #[test]
    fn an_annotated_and_a_lightweight_tag_are_told_apart() {
        let err = sides(
            &sh("git tag -a v1 -m x && git push -q origin v1"),
            &sh("git tag v1 && git push -q origin v1"),
            &repo,
        )
        .unwrap_err();
        assert!(err.contains("repo origin: refs differ"), "{err}");
        assert!(err.contains("repo work: refs differ"), "{err}");
    }

    #[test]
    fn a_signed_and_an_unsigned_tag_are_told_apart() {
        let key = "ssh-keygen -q -t ed25519 -N '' -f \"$HOME/key\"";
        let signed = format!(
            "{key} && git -c gpg.format=ssh -c \"user.signingkey=$HOME/key.pub\" tag -s v1 -m x"
        );
        let unsigned = format!("{key} && git tag -a v1 -m x");
        let err = sides(&sh(&signed), &sh(&unsigned), &repo).unwrap_err();
        assert!(err.contains("repo work: refs differ"), "{err}");
    }

    #[test]
    fn a_moved_head_is_found() {
        let err = sides(
            &sh("git symbolic-ref HEAD refs/heads/other"),
            &sh("true"),
            &repo,
        )
        .unwrap_err();
        assert!(err.contains("repo work: head differs"), "{err}");
        let err = sides(
            &sh("git commit -q --allow-empty -m more"),
            &sh("true"),
            &repo,
        )
        .unwrap_err();
        assert!(err.contains("repo work: head id differs"), "{err}");
    }

    #[test]
    fn a_changed_repository_setting_is_found() {
        let err = sides(&sh("git config user.signingkey /x/key"), &sh("true"), &repo).unwrap_err();
        assert!(err.contains("repo work: config differs"), "{err}");
        let err = sides(
            &sh("git --git-dir=../origin.git config receive.denyDeletes true"),
            &sh("true"),
            &repo,
        )
        .unwrap_err();
        assert!(err.contains("repo origin: config differs"), "{err}");
    }

    #[test]
    fn a_staged_or_untracked_change_is_found_by_status() {
        // The same file on both sides, so only the index differs.
        let err = sides(&sh("echo 1 > f; git add f"), &sh("echo 1 > f"), &repo).unwrap_err();
        assert!(err.contains("repo work: status differs"), "{err}");
        assert!(!err.contains("file work/f"), "{err}");
    }

    #[test]
    fn a_new_worktree_is_found() {
        // Created in `fakes/`, which is not compared as files, so only the probe can see it.
        let err = sides(
            &sh("git worktree add -q --detach ../fakes/wt"),
            &sh("true"),
            &repo,
        )
        .unwrap_err();
        assert!(err.contains("repo work: worktrees differ"), "{err}");
        assert!(
            !err.contains("file work/") && !err.contains("file fakes"),
            "{err}"
        );
    }
}
