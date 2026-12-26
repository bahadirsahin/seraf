//! `seraf claims`: what it shows, what it leaves out, and that it never shows the token nor
//! contacts a server. The tokens are made up and unsigned: `claims` verifies nothing.

use std::os::unix::fs::PermissionsExt as _;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use serde_json::{Value, json};

use super::mock_serafd::Mock;
use super::{Case, Ran};

/// An unsigned token with these claims, in the shape of GitHub's.
pub(crate) fn token_with(payload: &Value) -> String {
    let enc = |v: &Value| Base64UrlUnpadded::encode_string(v.to_string().as_bytes());
    format!(
        "{}.{}.{}",
        enc(&json!({"alg": "RS256", "kid": "k1", "typ": "JWT"})),
        enc(payload),
        Base64UrlUnpadded::encode_string(b"not a real signature")
    )
}

pub(crate) fn github_claims() -> Value {
    json!({
        "iss": "https://token.actions.githubusercontent.com",
        "aud": "https://seraf.example.com",
        "repository": "acme/web-app",
        "repository_id": "123456789",
        "repository_owner": "acme",
        "repository_owner_id": "987654",
        "ref": "refs/heads/main",
        "environment": "production",
        "event_name": "push",
        "job_workflow_ref": "acme/web-app/.github/workflows/deploy.yml@refs/heads/main",
        "workflow_ref": "acme/web-app/.github/workflows/other.yml@refs/heads/main",
        "sub": "repo:acme/web-app:environment:production",
        "exp": 1_800_000_000_u64,
    })
}

fn run_with(token: &str) -> Ran {
    Case::empty().set("SERAF_ID_TOKEN", token).run(&["claims"])
}

pub(crate) const FULL: &str = "\
issuer:         https://token.actions.githubusercontent.com
audience:       https://seraf.example.com
repository:     acme/web-app (id 123456789)
owner:          acme (id 987654)
ref:            refs/heads/main
environment:    production
trigger:        push
workflow:       acme/web-app/.github/workflows/deploy.yml@refs/heads/main
To map this repository, an operator runs:
  serafd oidc repo add REPO --issuer NAME --id 123456789 --owner-id 987654
";

fn clean(r: &Ran, token: &str) {
    for part in token.split('.') {
        assert!(
            !r.out.contains(part) && !r.err.contains(part),
            "the token was shown"
        );
    }
}

#[test]
fn a_github_token_shows_every_claim_and_the_line_to_paste() {
    let token = token_with(&github_claims());
    let r = run_with(&token);
    assert!(
        r.code == 0 && r.out == FULL && r.err.is_empty(),
        "{}{}",
        r.out,
        r.err
    );
    clean(&r, &token);
}

#[test]
fn missing_claims_say_none_and_the_workflow_is_the_job_workflow_ref() {
    let mut claims = github_claims();
    for name in [
        "environment",
        "event_name",
        "ref",
        "job_workflow_ref",
        "aud",
    ] {
        claims.as_object_mut().unwrap().remove(name);
    }
    let r = run_with(&token_with(&claims));
    assert!(r.code == 0, "{}", r.err);
    for line in [
        "audience:       none\n",
        "ref:            none\n",
        "environment:    none\n",
        "trigger:        none\n",
        // `workflow_ref` is there but is not the claim the server maps.
        "workflow:       none\n",
    ] {
        assert!(r.out.contains(line), "{line}");
    }
    // Both ids are still good: the line to paste stays.
    assert!(r.out.ends_with("--id 123456789 --owner-id 987654\n"));
}

/// An environment can have the name `none`: another policy may apply than without one.
#[test]
fn an_environment_named_none_differs_from_no_environment() {
    let mut claims = github_claims();
    claims["environment"] = json!("none");
    let r = run_with(&token_with(&claims));
    assert!(
        r.code == 0 && r.out == FULL.replace("production", "\\u{6e}one"),
        "{}",
        r.out
    );
}

/// `serafd oidc explain --claims` reads this output with the same type that printed it.
#[test]
fn the_output_can_be_read_back() {
    let r = run_with(&token_with(&github_claims()));
    let report = seraf_oidc::ClaimsReport::read(r.out.as_bytes()).unwrap();
    for name in seraf_oidc::ClaimsReport::CLAIMS {
        assert!(
            report.claim(name) == github_claims()[name].as_str(),
            "{name}"
        );
    }
}

#[test]
fn a_list_for_the_audience_and_numbers_for_ids_show_none() {
    let mut claims = github_claims();
    claims["aud"] = json!(["https://seraf.example.com"]);
    claims["repository_id"] = json!(123);
    let r = run_with(&token_with(&claims));
    assert!(r.out.contains("audience:       none\n"));
    assert!(r.out.contains("repository:     acme/web-app\n"));
    assert!(!r.out.contains("To map"), "{}", r.out);
}

#[test]
fn the_last_two_lines_need_both_ids_to_be_one_to_twenty_digits() {
    let ids = |repo: Option<&str>, owner: Option<&str>| {
        let mut claims = github_claims();
        for (name, v) in [("repository_id", repo), ("repository_owner_id", owner)] {
            match v {
                Some(v) => claims[name] = json!(v),
                None => {
                    claims.as_object_mut().unwrap().remove(name);
                }
            }
        }
        run_with(&token_with(&claims))
    };
    let twenty = "9".repeat(20);
    let r = ids(Some(&twenty), Some("1"));
    assert!(r.out.ends_with(&format!("--id {twenty} --owner-id 1\n")));
    for (repo, owner) in [
        (None, Some("1")),
        (Some("1"), None),
        (None, None),
        (Some(""), Some("1")),
        (Some("1"), Some("")),
        (Some("12a"), Some("1")),
        (Some("1"), Some("-1")),
        (Some("1"), Some("1 2")),
        (Some("1"), Some("1\n")),
        (Some("\u{661}"), Some("1")),
        (Some("1"), Some("+1")),
        (Some(&"1".repeat(21)), Some("1")),
        (Some("1"), Some(&"1".repeat(21))),
    ] {
        let r = ids(repo, owner);
        assert!(r.code == 0, "{}", r.err);
        assert!(
            !r.out.contains("To map") && !r.out.contains("serafd oidc"),
            "{repo:?} {owner:?}"
        );
        assert!(r.out.lines().count() == 8, "{repo:?} {owner:?}");
    }
    // Neither name nor id is one "none"; an id alone is shown with "none".
    let r = ids(None, None);
    assert!(
        r.out.contains("repository:     acme/web-app\n")
            && r.out.contains("owner:          acme\n")
    );
    let mut claims = github_claims();
    for name in [
        "repository",
        "repository_id",
        "repository_owner",
        "repository_owner_id",
    ] {
        claims.as_object_mut().unwrap().remove(name);
    }
    let r = run_with(&token_with(&claims));
    assert!(r.out.contains("repository:     none\n") && r.out.contains("owner:          none\n"));
}

#[test]
fn hostile_values_are_escaped_and_the_command_to_paste_holds_only_digits() {
    let mut claims = github_claims();
    claims["repository"] = json!("evil\u{1b}[2J\nfake: line");
    claims["repository_owner"] = json!("$(rm -rf ~);`id`|\"'&\u{202e}");
    claims["ref"] = json!("refs/heads/a\\b\r\n\t\u{7f}\u{0}");
    claims["environment"] = json!("x".repeat(5000));
    claims["iss"] = json!("\u{200b}https://\u{fe0f}issuer");
    let token = token_with(&claims);
    let r = run_with(&token);
    assert!(r.code == 0, "{}", r.err);
    assert!(r.out.is_ascii());
    assert!(!r.out.chars().any(|c| c.is_control() && c != '\n'));
    // One line per label: no newline from a value made a line of its own.
    assert!(r.out.lines().count() == 10, "{}", r.out);
    assert!(r.out.contains("\\u{1b}") && r.out.contains("\\u{a}") && r.out.contains("\\u{202e}"));
    assert!(
        r.out.contains("$(rm -rf ~)"),
        "shell characters are shown, never run"
    );
    // Only the digits come from the token.
    assert!(
        r.out.ends_with(
            "  serafd oidc repo add REPO --issuer NAME --id 123456789 --owner-id 987654\n"
        )
    );
    clean(&r, &token);
}

#[test]
fn a_token_that_cannot_be_read_is_the_does_not_hold_a_token_text() {
    // Three parts of the right shape that are not a token.
    for bad in ["a.b.c", "eyJhbGciOiJSUzI1NiJ9.e30.AAAA"] {
        let r = run_with(bad);
        assert!(
            r.code == 1
                && r.err
                    == "seraf: SERAF_ID_TOKEN does not hold a token: check that the step sets it\n"
                && r.out.is_empty(),
            "{bad}: {}",
            r.err
        );
    }
    let mut claims = github_claims();
    claims["iss"] = json!(5);
    assert!(run_with(&token_with(&claims)).code == 1);
}

#[test]
fn a_token_file_is_read_and_a_bad_one_names_the_file() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = tmp.path().join("token");
    std::fs::write(&file, format!("{}\n", token_with(&github_claims()))).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let r = Case::empty()
        .set("SERAF_ID_TOKEN_FILE", file.to_str().unwrap())
        .run(&["claims"]);
    assert!(r.code == 0 && r.out == FULL, "{}", r.err);

    std::fs::write(&file, "a.b.c").unwrap();
    let r = Case::empty()
        .set("SERAF_ID_TOKEN_FILE", file.to_str().unwrap())
        .run(&["claims"]);
    assert!(
        r.code == 1 && r.err.contains(file.to_str().unwrap()),
        "{}",
        r.err
    );
    assert!(r.err.contains("it does not hold a token"));
}

#[test]
fn no_source_and_a_missing_audience_are_the_usual_texts() {
    let r = Case::empty().run(&["claims"]);
    assert!(
        r.code == 3
            && r.err
                == "seraf: no job token found: run this in GitHub Actions, or set SERAF_ID_TOKEN or SERAF_ID_TOKEN_FILE\n",
        "{}",
        r.err
    );
    let r = Case::empty().set("GITHUB_ACTIONS", "true").run(&["claims"]);
    assert!(
        r.code == 64 && r.err.contains("SERAF_AUDIENCE is not set"),
        "{}",
        r.err
    );
    // A job that may not request a token.
    let r = Case::empty()
        .set("GITHUB_ACTIONS", "true")
        .set("SERAF_AUDIENCE", "x")
        .run(&["claims"]);
    assert!(
        r.code == 3 && r.err.contains("id-token: write"),
        "{}",
        r.err
    );
}

#[test]
fn claims_needs_no_server_makes_no_connection_and_takes_no_auth() {
    let mock = Mock::start();
    let token = token_with(&github_claims());
    // On a machine that is enrolled, with the server settings present: still no connection.
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    mock.write_machine_dir(dir.path(), super::mock_serafd::now_secs());
    let r = Case::job(&mock)
        .set("SERAF_ID_TOKEN", &token)
        .set("SERAF_CONFIG_DIR", dir.path().to_str().unwrap())
        .set("SERAF_AUTH", "bogus")
        .run(&["claims"]);
    assert!(r.code == 0 && r.out == FULL, "{}", r.err);
    assert!(mock.connections() == 0 && mock.requests() == 0);
    // No `--auth`, and no arguments at all.
    for args in [
        vec!["claims", "--auth", "job-token"],
        vec!["claims", "extra"],
    ] {
        let r = Case::empty().set("SERAF_ID_TOKEN", &token).run(&args);
        assert!(r.code == 64 && r.out.is_empty(), "{args:?}");
        assert!(!r.err.contains(&token));
    }
}

#[test]
fn the_help_says_what_claims_does() {
    let r = Case::empty().run(&["--help"]);
    assert!(r.out.contains(
        "Show the claims of this job's token, to write a policy for it. The token itself is never shown"
    ), "{}", r.out);
}
