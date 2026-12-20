//! `scripts/check-commit-msg.sh` stays in bash (it must work when the tree does not compile). This
//! runs it against a table of messages, with every bash that is available: `bash` from the path, and
//! `/bin/bash` (3.2 on a Mac).

use std::fs;

use crate::sandbox::Sandbox;

const HEADER: &str = "Commit message does not follow Conventional Commits:";

/// (message file content, accepted)
const MESSAGES: &[(&str, bool)] = &[
    ("feat(cli): add run --only flag\n", true),
    ("fix: x\n", true),
    ("feat!: break it\n", true),
    ("feat(a-b1)!: break it\n", true),
    ("chore(release): v0.5.0-rc.1 (#168)\n", true),
    ("security: fix a thing\n", true),
    ("revert: undo\n", true),
    (
        "fix: first line only\n\nthe body is not checked\nnor is this: line\n",
        true,
    ),
    ("fix: no newline at the end", true),
    ("Merge branch 'main' into x\n", true),
    ("Revert \"feat: x\"\n", true),
    ("fixup! anything at all\n", true),
    ("squash! anything\n", true),
    ("amend! anything\n", true),
    ("", false),
    ("\n", false),
    ("added stuff\n", false),
    ("feat:no space\n", false),
    ("feat: \n", false),
    ("feat:  \n", false),
    ("Feat: x\n", false),
    ("feat(CLI): x\n", false),
    ("feat(): x\n", false),
    ("feat(a b): x\n", false),
    ("feat (cli): x\n", false),
    ("feature: x\n", false),
    (" feat: x\n", false),
    ("feat(cli)!!: x\n", false),
    ("merge x\n", false),
    ("Merge\n", false),
    ("Revert x\n", false),
    ("fixup!x\n", false),
    ("bad first line\nfeat: good second line\n", false),
];

fn shells() -> Vec<String> {
    let mut shells = vec!["bash".to_owned()];
    if std::path::Path::new("/bin/bash").exists() {
        shells.push("/bin/bash".to_owned());
    }
    shells
}

#[test]
fn the_message_table() {
    let sandbox = Sandbox::new(&["bash", "head"]);
    sandbox.copy_from_repo("scripts/check-commit-msg.sh");
    let script = sandbox.expand("{repo}/scripts/check-commit-msg.sh");
    let msg = sandbox.work().join("MSG");
    let msg_arg = msg.to_string_lossy().into_owned();
    for shell in shells() {
        for (text, accepted) in MESSAGES {
            fs::write(&msg, text).unwrap();
            let out = sandbox.exec(&[&shell, &script, &msg_arg]);
            assert_eq!(out.stdout, "", "{shell}: {text:?}");
            if *accepted {
                assert_eq!(
                    (out.code, out.stderr.as_str()),
                    (0, ""),
                    "{shell}: {text:?}"
                );
            } else {
                assert_eq!(out.code, 1, "{shell}: {text:?}");
                assert!(
                    out.stderr.starts_with(HEADER),
                    "{shell}: {text:?}: {}",
                    out.stderr
                );
            }
        }
    }
}

#[test]
fn a_rejected_message_gets_the_full_explanation() {
    let sandbox = Sandbox::new(&["bash", "head"]);
    sandbox.copy_from_repo("scripts/check-commit-msg.sh");
    let msg = sandbox.work().join("MSG");
    fs::write(&msg, "added stuff\nsecond line\n").unwrap();
    let out = sandbox.exec(&[
        "bash",
        &sandbox.expand("{repo}/scripts/check-commit-msg.sh"),
        &msg.to_string_lossy(),
    ]);
    assert_eq!(out.code, 1);
    assert_eq!(
        out.stderr,
        "Commit message does not follow Conventional Commits:\n  added stuff\n\n\
         Expected: type(scope): summary   e.g. feat(cli): add run --only flag\n\
         Types: feat, fix, docs, refactor, perf, test, build, ci, chore, security, revert\n"
    );
}

#[test]
fn a_missing_message_file_fails() {
    let sandbox = Sandbox::new(&["bash", "head"]);
    sandbox.copy_from_repo("scripts/check-commit-msg.sh");
    let out = sandbox.exec(&[
        "bash",
        &sandbox.expand("{repo}/scripts/check-commit-msg.sh"),
        "no-such-file",
    ]);
    assert_ne!(out.code, 0);
}
