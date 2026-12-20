//! `seraf run` with a job token, with the real binary against the mock `serafd` of the crate's
//! tests (included from `src/testing`): the token is gone from the environment of the command
//! on both ways of starting it (`exec`, and as a child when File values are written), with a
//! certificate as well as with a token.
//!
//! Every token here is made up.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::manual_assert_eq)]

#[path = "../src/testing/mock_serafd.rs"]
mod mock_serafd;

use std::process::{Command, Output};

use mock_serafd::{Mock, now_secs};

/// Built from pieces so that no whole token is in the source.
fn token() -> String {
    format!("e{}.e{}.sigbin", "yJfixturehead", "yJfixturebody")
}

fn seraf(mock: &Mock) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_seraf"));
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("SERAF_ID_TOKEN", token())
        .env("SERAF_SERVER", mock.server())
        .env("SERAF_CA_PIN", mock.pin());
    c
}

fn text(o: &Output) -> (i32, String, String) {
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

const EXEC: &str = "printf '%s|%s' \"${SERAF_ID_TOKEN-unset}\" \"$DB_PASSWORD\"";
const LAUNCH: &str =
    "printf '%s|%s|%s' \"${SERAF_ID_TOKEN-unset}\" \"$DB_PASSWORD\" \"$(cat \"$KEYSTORE_FILE\")\"";
/// "hello" in base64.
const HELLO: &str = "aGVsbG8=";

#[test]
fn a_job_run_by_exec_does_not_pass_the_token_on() {
    let mock = Mock::start();
    let o = seraf(&mock)
        .args(["run", "--", "sh", "-c", EXEC])
        .output()
        .unwrap();
    let (code, out, err) = text(&o);
    assert!(code == 0 && out == "unset|fixture-db-value", "{code} {err}");
    let seen = mock.seen();
    assert!(seen.len() == 1 && seen[0].token.as_deref() == Some(token().as_str()));
    assert!(!seen[0].client_cert);
    assert!(!err.contains("eyJ") && !out.contains("fixturebody"));
}

#[test]
fn a_job_run_that_keeps_a_parent_for_files_does_not_pass_the_token_on() {
    let mock = Mock::start();
    mock.set_file_variable("KEYSTORE", HELLO);
    let o = seraf(&mock)
        .args(["run", "--", "sh", "-c", LAUNCH])
        .output()
        .unwrap();
    let (code, out, err) = text(&o);
    assert!(
        code == 0 && out == "unset|fixture-db-value|hello",
        "{code} {out} {err}"
    );
    assert!(mock.seen()[0].token.is_some());
}

/// The guide says so: only the token itself is removed. In GitHub Actions the command can still
/// ask for a token of its own, as every step of the job can. The request address is not one of
/// GitHub's, so the inner `seraf` stops at its check: nothing is sent.
#[test]
fn the_command_of_a_github_job_can_still_ask_for_its_own_token() {
    let mock = Mock::start();
    let o = seraf(&mock)
        .env("GITHUB_ACTIONS", "true")
        .env("SERAF_AUDIENCE", "https://seraf.example.com")
        .env("ACTIONS_ID_TOKEN_REQUEST_URL", "https://127.0.0.1/x?y=1")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "fixture-request")
        .args(["run", "--", env!("CARGO_BIN_EXE_seraf"), "claims"])
        .output()
        .unwrap();
    let (code, out, err) = text(&o);
    assert!(code != 0 && out.is_empty(), "{code} {out}");
    assert!(
        err.contains("GitHub") && !err.contains("is not set"),
        "{err}"
    );
    assert!(!err.contains("fixture-request"));
}

fn machine(mock: &Mock) -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    mock.write_machine_dir(dir.path(), now_secs());
    dir
}

fn certificate_run(mock: &Mock, dir: &std::path::Path, script: &str) -> (i32, String, String) {
    // `SERAF_ID_TOKEN` is set, as on a runner that has both; the certificate is used.
    let o = Command::new(env!("CARGO_BIN_EXE_seraf"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("SERAF_ID_TOKEN", token())
        .env("SERAF_CONFIG_DIR", dir)
        .args(["--repo", "web", "run", "--", "sh", "-c", script])
        .output()
        .unwrap();
    let _ = mock;
    text(&o)
}

#[test]
fn a_certificate_run_by_exec_also_removes_the_token_variable() {
    let mock = Mock::start();
    let dir = machine(&mock);
    let (code, out, err) = certificate_run(&mock, dir.path(), EXEC);
    assert!(code == 0 && out == "unset|fixture-db-value", "{code} {err}");
    let seen = mock.seen();
    assert!(seen[0].client_cert && seen[0].token.is_none());
}

#[test]
fn a_certificate_run_with_files_also_removes_the_token_variable() {
    let mock = Mock::start();
    mock.set_file_variable("KEYSTORE", HELLO);
    let dir = machine(&mock);
    let (code, out, err) = certificate_run(&mock, dir.path(), LAUNCH);
    assert!(
        code == 0 && out == "unset|fixture-db-value|hello",
        "{code} {out} {err}"
    );
    assert!(mock.seen()[0].client_cert && mock.seen()[0].token.is_none());
}

#[test]
fn a_command_that_is_not_found_still_ends_with_127_and_no_token_in_the_message() {
    let mock = Mock::start();
    let o = seraf(&mock)
        .args(["run", "--", "no-such-command-here"])
        .output()
        .unwrap();
    let (code, out, err) = text(&o);
    assert!(code == 127 && out.is_empty(), "{code} {err}");
    assert!(!err.contains("eyJ") && !err.contains("fixturebody"));
}

#[test]
fn the_binary_cuts_a_pasted_token_from_a_usage_error() {
    let mock = Mock::start();
    let o = seraf(&mock).args(["get", &token()]).output().unwrap();
    let (code, _, err) = text(&o);
    assert!(code != 0);
    assert!(
        !err.contains("eyJ") && !err.contains("fixturebody"),
        "{err}"
    );
    let o = seraf(&mock)
        .args(["ls", "--auth", &token()])
        .output()
        .unwrap();
    let (code, _, err) = text(&o);
    assert!(code == 64 && !err.contains("fixturebody"), "{err}");
}

/// An unsigned token with GitHub-shaped claims; `seraf claims` verifies nothing.
fn claims_token() -> String {
    use base64ct::{Base64UrlUnpadded, Encoding as _};
    let enc = |v: &serde_json::Value| Base64UrlUnpadded::encode_string(v.to_string().as_bytes());
    format!(
        "{}.{}.{}",
        enc(&serde_json::json!({"alg": "RS256", "kid": "k1"})),
        enc(&serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "https://seraf.example.com",
            "repository": "acme/web-app",
            "repository_id": "123456789",
            "repository_owner": "acme",
            "repository_owner_id": "987654",
            "ref": "refs/heads/main",
            "environment": "production\u{1b}[31m",
            "event_name": "push",
            "job_workflow_ref": "acme/web-app/.github/workflows/deploy.yml@refs/heads/main",
        })),
        Base64UrlUnpadded::encode_string(b"sig")
    )
}

#[test]
fn claims_with_the_real_binary_from_the_variable_and_from_a_file() {
    use std::os::unix::fs::PermissionsExt as _;
    let token = claims_token();
    let expect = |out: &str| {
        assert!(out.contains("repository:     acme/web-app (id 123456789)\n"));
        assert!(out.contains("environment:    production\\u{1b}[31m\n"));
        assert!(out.ends_with("--id 123456789 --owner-id 987654\n"));
        assert!(!out.contains(&token) && !out.contains('\u{1b}'));
    };
    let o = Command::new(env!("CARGO_BIN_EXE_seraf"))
        .env_clear()
        .env("SERAF_ID_TOKEN", &token)
        .arg("claims")
        .output()
        .unwrap();
    let (code, out, err) = text(&o);
    assert!(code == 0 && err.is_empty(), "{code} {err}");
    expect(&out);

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = dir.path().join("token");
    std::fs::write(&file, format!("{token}\n")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_seraf"))
        .env_clear()
        .env("SERAF_ID_TOKEN_FILE", &file)
        .arg("claims")
        .output()
        .unwrap();
    let (code, out, err) = text(&o);
    assert!(code == 0 && err.is_empty(), "{code} {err}");
    expect(&out);

    // Nothing set: the usual text and exit 3.
    let o = Command::new(env!("CARGO_BIN_EXE_seraf"))
        .env_clear()
        .arg("claims")
        .output()
        .unwrap();
    assert!(text(&o).0 == 3);
}
