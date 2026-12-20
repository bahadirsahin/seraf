use std::process::Command;

use crate::XTASK;

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(XTASK).args(args).output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

const USAGE: &str = "usage: cargo xtask COMMAND [ARGUMENT...]\n";

#[test]
fn no_command_is_a_usage_error() {
    let (code, stdout, stderr) = run(&[]);
    assert_eq!((code, stdout.as_str()), (2, ""));
    assert_eq!(stderr, format!("xtask: no command given\n{USAGE}"));
}

#[test]
fn an_unknown_command_is_a_usage_error() {
    for name in ["build", "--help", "-h", "help", "", "release-tags"] {
        let (code, stdout, stderr) = run(&[name]);
        assert_eq!((code, stdout.as_str()), (2, ""), "{name:?}");
        assert_eq!(
            stderr,
            format!("xtask: unknown command '{name}'\n{USAGE}"),
            "{name:?}"
        );
    }
}

#[test]
fn the_name_in_the_message_cannot_inject_anything() {
    let (code, _, stderr) = run(&["::error::x\u{1b}[31m\nsecond line"]);
    assert_eq!(code, 2);
    assert_eq!(
        stderr,
        format!("xtask: unknown command '::error::x?[31m?second line'\n{USAGE}")
    );
}

#[test]
fn the_internal_helper_command_takes_no_arguments() {
    let (code, _, stderr) = run(&["__scratch-cleanup", "extra"]);
    assert_eq!(code, 2);
    assert!(
        stderr.starts_with("xtask: unknown command '__scratch-cleanup'"),
        "{stderr}"
    );
}
