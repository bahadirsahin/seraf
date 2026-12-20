//! `scripts/release-lib.sh` stays in bash (`release-meta.sh` and the tag's own scripts source it), so
//! its Rust twin in `xtask/src/release/mod.rs` is tested against it for as long as both exist: one
//! table of cases, each run by the bash function and by the twin (`xtask __release-lib FUNCTION ...`)
//! in two identical sandboxes, with every output, file, repository state and tool call compared.
//! Each case also says what the answer must be, so two wrong twins cannot agree.
//!
//! `ci_ok` is the check that decides whether a release may be published, so it has a case for every
//! way it must refuse. The fake `gh` gives the bash side the same JSON through the real `jq`.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::OnceLock;

use serde_json::{Value, json};

use crate::XTASK;
use crate::parity::{Case, diff, observe_both};
use crate::sandbox::Sandbox;

const TOOLS: &[&str] = &[
    "bash",
    "git",
    "sed",
    "grep",
    "jq",
    "ssh-keygen",
    "false",
    "cat",
];

/// One entry of the table: what to set up, which function with which arguments, what must come out.
struct Lib<'a> {
    setup: &'a dyn Fn(&Sandbox),
    call: &'a [&'a str],
    /// The exit code: 0 for true, 1 for false.
    exit: i32,
    /// What the function must print, when that is the point of the case.
    stdout: Option<&'a str>,
    /// Programs that must not be called at all (a fake of each is installed by the case).
    never_called: &'a [&'a str],
    /// The bash side's `jq` complains about an answer it cannot use; the twin says nothing.
    jq_complains: bool,
}

fn nothing(_: &Sandbox) {}

fn yes<'a>(call: &'a [&'a str]) -> Lib<'a> {
    Lib {
        setup: &nothing,
        call,
        exit: 0,
        stdout: None,
        never_called: &[],
        jq_complains: false,
    }
}

fn no<'a>(call: &'a [&'a str]) -> Lib<'a> {
    Lib {
        exit: 1,
        ..yes(call)
    }
}

/// Run the case with bash and with the port, and check that they agree.
fn run(lib: &Lib) {
    let mut bash = vec![
        "bash",
        "-c",
        // `|| exit 1`: every caller of a function that can fail calls it in a condition, where `set -e`
        // does not apply inside it.
        "set -euo pipefail; . {repo}/scripts/release-lib.sh; \"$@\" || exit 1",
        "bash",
    ];
    bash.extend(lib.call);
    let mut rust = vec![XTASK, "__release-lib"];
    rust.extend(lib.call);
    let case = Case {
        tools: TOOLS,
        files: &["scripts/release-lib.sh"],
        setup: lib.setup,
        stdin: "",
        a: &bash,
        b: &rust,
    };
    let (mut a, mut b) = observe_both(&case);
    let what = lib.call.join(" ");
    let said = String::from_utf8_lossy(&a.stderr);
    let jq_said = said.contains("jq: error") || said.contains("parse error");
    assert_eq!(jq_said, lib.jq_complains, "{what:?}: stderr {:?}", a.stderr);
    if jq_said {
        a.stderr.clear();
        b.stderr.clear();
    }
    if let Err(problems) = diff(&a, &b) {
        panic!("{what:?}: bash and the twin differ:\n{problems}");
    }
    assert_eq!(a.code, lib.exit, "{what:?}: stderr {:?}", a.stderr);
    if let Some(stdout) = lib.stdout {
        assert_eq!(String::from_utf8_lossy(&a.stdout), stdout, "{what:?}");
    }
    for program in lib.never_called {
        assert!(
            !a.calls.iter().any(|c| c.starts_with(program)),
            "{what:?}: {program} was called: {:?}",
            a.calls
        );
    }
}

// ---- is_release_version, has_ssh_signature ---------------------------------------------------------

#[test]
fn release_versions() {
    for version in ["0.0.0", "1.2.3", "10.20.30", "0.5.0-rc.1", "1.0.0-rc.12"] {
        run(&yes(&["is_release_version", version]));
    }
    for version in [
        "",
        "1",
        "1.2",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "1.2.3-rc.0",
        "1.2.3-rc.01",
        "1.2.3-rc",
        "1.2.3-beta.1",
        "v1.2.3",
        "1.2.3 ",
        " 1.2.3",
        "1.2.3\n",
        "1.2.3\n4.5.6",
        "1.2.3.4",
        "1.2.3-rc.1-x",
        "1.2.3-rc.1\n",
    ] {
        run(&no(&["is_release_version", version]));
    }
}

#[test]
fn ssh_signature_blocks() {
    let ssh = "tag v1\n\nmsg\n-----BEGIN SSH SIGNATURE-----\nabc\n-----END SSH SIGNATURE-----";
    run(&yes(&["has_ssh_signature", ssh]));
    run(&yes(&[
        "has_ssh_signature",
        "-----BEGIN SSH SIGNATURE-----",
    ]));
    for text in [
        "tag v1\n\nmsg\n-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----",
        "tag v1\n\nmsg\n-----BEGIN SIGNED MESSAGE-----\nabc",
        "tag v1 unsigned",
        "",
        "-----BEGIN SSH SIGNATURE----",
        "----BEGIN SSH SIGNATURE-----",
        "BEGIN SSH SIGNATURE",
        "-----begin ssh signature-----",
    ] {
        run(&no(&["has_ssh_signature", text]));
    }
}

// ---- workspace_version ---------------------------------------------------------------------------

fn write(s: &Sandbox, name: &str, text: &str) {
    fs::write(s.work().join(name), text).unwrap();
}

#[test]
fn workspace_versions() {
    let cargo = |text: &'static str, want: &str| {
        let setup = move |s: &Sandbox| write(s, "Cargo.toml", text);
        run(&Lib {
            setup: &setup,
            stdout: Some(want),
            ..yes(&["workspace_version"])
        });
    };
    cargo(
        "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"1.2.3\"\nedition = \"2024\"\n\n[dependencies]\nversion = \"9.9.9\"\n",
        "1.2.3\n",
    );
    // Before the section, in another section, after the section ended: not the workspace version.
    cargo(
        "version = \"0.0.1\"\n[workspace.package]\nname = \"x\"\n",
        "",
    );
    cargo("[package]\nversion = \"0.0.1\"\n", "");
    cargo(
        "[workspace.package]\nname = \"x\"\n[other]\nversion = \"9.9.9\"\n",
        "",
    );
    cargo("[workspace.package.sub]\nversion = \"9.9.9\"\n", "");
    cargo("", "");
    // Every line in the section counts, in order; a second section is found too.
    cargo(
        "[workspace.package]\nversion = \"1.0.0\"\nversion = \"2.0.0\"\n[x]\n[workspace.package]\nversion = \"3.0.0\"\n",
        "1.0.0\n2.0.0\n3.0.0\n",
    );
    // A header right after the header ends the section, and does not start another.
    cargo(
        "[workspace.package]\n[workspace.package]\nversion = \"5\"\n",
        "",
    );
    cargo(
        "[workspace.package]\n[workspace.package]\nversion = \"5\"\n[workspace.package]\nversion = \"6\"\n",
        "6\n",
    );
    // The header may be followed by text; the version line must be exact.
    cargo("[workspace.package] # c\nversion = \"1.2.3\"\n", "1.2.3\n");
    for line in [
        "version = \"1.2.3\" # c",
        "version=\"1.2.3\"",
        " version = \"1.2.3\"",
        "version = '1.2.3'",
        "version = \"1.2.3\"\r",
        "version = \"1.2.3",
        "version = \"",
        "Version = \"1.2.3\"",
    ] {
        let text = format!("[workspace.package]\n{line}\n");
        let setup = move |s: &Sandbox| write(s, "Cargo.toml", &text);
        run(&Lib {
            setup: &setup,
            stdout: Some(""),
            ..yes(&["workspace_version"])
        });
    }
    // The greedy match takes everything up to the last quote; an empty version is empty.
    cargo("[workspace.package]\nversion = \"a\"b\"\n", "a\"b\n");
    cargo("[workspace.package]\nversion = \"\"\n", "\n");
    // The file may be named.
    let setup = |s: &Sandbox| {
        write(
            s,
            "Cargo.toml",
            "[workspace.package]\nversion = \"1.0.0\"\n",
        );
        write(
            s,
            "other.toml",
            "[workspace.package]\nversion = \"2.0.0\"\n",
        );
    };
    run(&Lib {
        setup: &setup,
        stdout: Some("2.0.0\n"),
        ..yes(&["workspace_version", "other.toml"])
    });
}

// ---- changelog_has -------------------------------------------------------------------------------

#[test]
fn changelog_headings() {
    let has = |changelog: &'static str, version: &'static str, found: bool| {
        let setup = move |s: &Sandbox| write(s, "CHANGELOG.md", changelog);
        let call = ["changelog_has", version];
        let lib = Lib {
            setup: &setup,
            ..if found { yes(&call) } else { no(&call) }
        };
        run(&lib);
    };
    let log =
        "# Changelog\n\n## [Unreleased]\n\n## [1.2.3] - 2026-01-01\n\n- x\n\n## [1.2.3-rc.1]\n";
    has(log, "1.2.3", true);
    has(log, "1.2.3-rc.1", true);
    has("## [1.2.3]", "1.2.3", true);
    has("## [1.2.3]\n", "1.2.3", true);
    // Not the same version, in the way a loose pattern would accept.
    has("## [1.2.30]\n", "1.2.3", false);
    has("## [11.2.3]\n", "1.2.3", false);
    has("## [1.2.3-rc.1]\n", "1.2.3", false);
    has("## [1.2.3]\n", "1.2.3-rc.1", false);
    has("## [1x2x3]\n", "1.2.3", false);
    has("## [0.5.0]\n", "0.5.1", false);
    // Not a heading of that level, at the start of the line, or on its own line.
    has(" ## [1.2.3]\n", "1.2.3", false);
    has("### [1.2.3]\n", "1.2.3", false);
    has("# [1.2.3]\n", "1.2.3", false);
    has("see ## [1.2.3]\n", "1.2.3", false);
    has("## 1.2.3\n", "1.2.3", false);
    has("## [ 1.2.3]\n", "1.2.3", false);
    has("", "1.2.3", false);
    has("\n\n", "1.2.3", false);
}

// ---- ci_ok ---------------------------------------------------------------------------------------

const REPO: &str = "o/r";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const OTHER_SHA: &str = "fedcba9876543210fedcba9876543210fedcba98";
const GOOD_URL: &str = "https://github.com/o/r/actions/runs/42/job/7";

/// The fake `gh`: logs a call as its arguments without `--jq FILTER` (so the bash side, which asks
/// `gh` to cut with a filter, and the Rust side, which parses the JSON itself, log the same call:
/// calls are compared by endpoint), answers from `fakes/gh.tsv` (`call TAB exit code TAB json`), and
/// applies the filter with the real `jq`, as `gh --jq` does.
const GH: &str = r#"#!/bin/sh
tab="$(printf '\t')"
filter=""; has_filter=0; key=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--jq" ]; then filter="$2"; has_filter=1; shift 2; continue; fi
  key="${key:+$key }$1"; shift
done
printf 'gh %s\n' "$key" >> "$SANDBOX_CALLS"
while IFS="$tab" read -r want code json; do
  if [ "$want" = "$key" ]; then
    # A code of 100 or more: the answer is written, then the call fails with code - 100.
    fail=0; if [ "$code" -ge 100 ]; then fail=$((code - 100)); code=0; fi
    [ "$code" = 0 ] || { echo "gh: request failed" >&2; exit "$code"; }
    if [ "$has_filter" = 1 ]; then printf '%s\n' "$json" | jq -r "$filter"
    elif { [ -n "${CLICOLOR_FORCE:-}" ] && [ "$CLICOLOR_FORCE" != 0 ]; } || { [ -n "${GH_FORCE_TTY:-}" ] && [ -z "${NO_COLOR:-}" ]; }; then
      # Like gh: coloured JSON, which is not JSON.
      printf '\033[1;38m%s\033[m\n' "$json"
    else printf '%s\n' "$json"; fi
    if [ "$fail" != 0 ]; then echo "gh: broke off" >&2; fi
    exit "$fail"
  fi
done < "$SANDBOX_FAKES/gh.tsv"
echo "fake gh: unexpected call: $key" >&2
exit 99
"#;

/// A row of the table of `gh`: the arguments of the call (`--jq` left out), its exit code and its
/// answer.
pub type Row = (String, i32, Value);

pub fn install_gh(s: &Sandbox, rows: &[Row]) {
    let mut table = String::new();
    for (call, code, json) in rows {
        // A string "RAW:text" is answered as `text`, which need not be JSON.
        match json.as_str().and_then(|text| text.strip_prefix("RAW:")) {
            Some(raw) => writeln!(table, "{call}\t{code}\t{raw}").unwrap(),
            None => writeln!(table, "{call}\t{code}\t{json}").unwrap(),
        }
    }
    fs::write(s.root().join("fakes/gh.tsv"), table).unwrap();
    s.install_script("gh", GH);
}

pub fn checks_call(sha: &str) -> String {
    format!("api repos/{REPO}/commits/{sha}/check-runs?check_name=CI%20OK&per_page=100")
}

pub fn run_call(id: u32) -> String {
    format!("api repos/{REPO}/actions/runs/{id}")
}

pub fn check_run(slug: &str, status: &str, conclusion: &str, url: &str) -> Value {
    json!({"app": {"slug": slug}, "status": status, "conclusion": conclusion, "details_url": url})
}

pub fn run_json(path: &str, event: &str, sha: &str, conclusion: &str) -> Value {
    json!({"path": path, "event": event, "head_sha": sha, "conclusion": conclusion})
}

fn good_run() -> Value {
    run_json(".github/workflows/ci.yml", "push", SHA, "success")
}

fn good_check() -> Value {
    check_run("github-actions", "completed", "success", GOOD_URL)
}

/// `ci_ok o/r SHA` with `gh` answering `rows`, which must end in `want`.
fn ci(rows: &[Row], want: bool) {
    ci_with(rows, want, false);
}

fn ci_with(rows: &[Row], want: bool, jq_complains: bool) {
    let setup = |s: &Sandbox| install_gh(s, rows);
    let call = ["ci_ok", REPO, SHA];
    let lib = Lib {
        setup: &setup,
        jq_complains,
        ..if want { yes(&call) } else { no(&call) }
    };
    run(&lib);
}

fn with_checks(checks: &[Value], runs: &[(u32, Value)]) -> Vec<Row> {
    let mut rows = vec![(checks_call(SHA), 0, json!({ "check_runs": checks }))];
    rows.extend(runs.iter().map(|(id, v)| (run_call(*id), 0, v.clone())));
    rows
}

#[test]
fn ci_ok_accepts_the_one_good_case() {
    ci(&with_checks(&[good_check()], &[(42, good_run())]), true);
}

#[test]
fn ci_ok_accepts_a_workflow_path_with_a_ref_and_a_later_good_check() {
    let run = run_json(
        ".github/workflows/ci.yml@refs/heads/main",
        "push",
        SHA,
        "success",
    );
    ci(&with_checks(&[good_check()], &[(42, run)]), true);
    // The first check fails the run test, the second passes: the loop goes on.
    let other = check_run(
        "github-actions",
        "completed",
        "success",
        "https://github.com/o/r/actions/runs/41/job/6",
    );
    let bad = run_json(".github/workflows/other.yml", "push", SHA, "success");
    ci(
        &with_checks(&[other, good_check()], &[(41, bad), (42, good_run())]),
        true,
    );
    // A check of another app or with another result before it does not matter.
    let failed = check_run("github-actions", "completed", "failure", GOOD_URL);
    ci(
        &with_checks(&[failed, good_check()], &[(42, good_run())]),
        true,
    );
}

#[test]
fn ci_ok_refuses_a_check_run_that_is_not_a_success_of_github_actions() {
    let runs = [(42, good_run())];
    for (what, check) in [
        (
            "another app",
            check_run("some-app", "completed", "success", GOOD_URL),
        ),
        (
            "a name that only looks like it",
            check_run("github-actions-bot", "completed", "success", GOOD_URL),
        ),
        (
            "no app",
            json!({"status": "completed", "conclusion": "success", "details_url": GOOD_URL}),
        ),
        (
            "still running",
            check_run("github-actions", "in_progress", "success", GOOD_URL),
        ),
        (
            "queued",
            check_run("github-actions", "queued", "", GOOD_URL),
        ),
        (
            "failed",
            check_run("github-actions", "completed", "failure", GOOD_URL),
        ),
        (
            "skipped",
            check_run("github-actions", "completed", "skipped", GOOD_URL),
        ),
        (
            "neutral",
            check_run("github-actions", "completed", "neutral", GOOD_URL),
        ),
        (
            "no conclusion",
            json!({"app": {"slug": "github-actions"}, "status": "completed", "details_url": GOOD_URL}),
        ),
        (
            "no url",
            json!({"app": {"slug": "github-actions"}, "status": "completed", "conclusion": "success"}),
        ),
        (
            "a url that is null",
            json!({"app": {"slug": "github-actions"}, "status": "completed", "conclusion": "success", "details_url": null}),
        ),
    ] {
        eprintln!("ci_ok refuses: {what}");
        ci(&with_checks(&[check], &runs), false);
    }
}

#[test]
fn ci_ok_refuses_a_url_that_is_not_a_job_of_a_github_actions_run() {
    let runs = [(42, good_run())];
    for url in [
        "https://example.com/o/r/actions/runs/42/job/7",
        "xhttps://github.com/o/r/actions/runs/42/job/7",
        "https://github.com.evil.example/o/r/actions/runs/42/job/7",
        "http://github.com/o/r/actions/runs/42/job/7",
        "https://github.com/o/r/actions/runs/42",
        "https://github.com/o/r/actions/runs/42/",
        "https://github.com/o/r/actions/runs/x/job/7",
        "https://github.com/o/r/actions/runs//job/7",
        "https://github.com/o/r/pull/42/job/7",
        "https://github.com/o/actions/runs/42/job/7",
        "https://github.com/o/r/x/actions/runs/42/job/7",
        "https://app.circleci.com/pipelines/42",
        "",
        "null",
    ] {
        let check = check_run("github-actions", "completed", "success", url);
        ci(&with_checks(&[check], &runs), false);
    }
}

#[test]
fn ci_ok_refuses_a_run_that_is_not_the_push_run_of_ci_yml_on_that_commit() {
    let check = [good_check()];
    for (what, run) in [
        (
            "another workflow",
            run_json(".github/workflows/other.yml", "push", SHA, "success"),
        ),
        (
            "a name that only starts alike",
            run_json(".github/workflows/ci.yml.bak", "push", SHA, "success"),
        ),
        (
            "a longer file name",
            run_json(".github/workflows/ci.ymlx", "push", SHA, "success"),
        ),
        (
            "a workflow in a folder",
            run_json("x/.github/workflows/ci.yml", "push", SHA, "success"),
        ),
        ("an empty path", run_json("", "push", SHA, "success")),
        (
            "a pull request run",
            run_json(".github/workflows/ci.yml", "pull_request", SHA, "success"),
        ),
        (
            "a manual run",
            run_json(
                ".github/workflows/ci.yml",
                "workflow_dispatch",
                SHA,
                "success",
            ),
        ),
        (
            "a scheduled run",
            run_json(".github/workflows/ci.yml", "schedule", SHA, "success"),
        ),
        (
            "another commit",
            run_json(".github/workflows/ci.yml", "push", OTHER_SHA, "success"),
        ),
        (
            "a short commit id",
            run_json(".github/workflows/ci.yml", "push", &SHA[..39], "success"),
        ),
        (
            "a run that failed",
            run_json(".github/workflows/ci.yml", "push", SHA, "failure"),
        ),
        (
            "a run that was cancelled",
            run_json(".github/workflows/ci.yml", "push", SHA, "cancelled"),
        ),
        (
            "a run with no conclusion",
            run_json(".github/workflows/ci.yml", "push", SHA, ""),
        ),
        (
            "a run with null fields",
            json!({"path": null, "event": null, "head_sha": null, "conclusion": null}),
        ),
        ("an empty answer", json!({})),
    ] {
        eprintln!("ci_ok refuses: {what}");
        ci(&with_checks(&check, &[(42, run)]), false);
    }
}

#[test]
fn ci_ok_refuses_when_there_is_nothing_to_go_on() {
    // No check runs, none that match, no answer at all, and an answer that is not what is expected.
    ci(&with_checks(&[], &[]), false);
    // (Here the bash side's jq says "Cannot iterate over null"; the twin refuses without a word.)
    ci_with(&[(checks_call(SHA), 0, json!({}))], false, true);
    ci_with(
        &[(checks_call(SHA), 0, json!({"check_runs": null}))],
        false,
        true,
    );
    ci(&[(checks_call(SHA), 1, json!({}))], false);
    ci(&[], false);
    // The check run is fine, but its run cannot be read, or belongs to a run id that is not there.
    ci(
        &[(checks_call(SHA), 0, json!({"check_runs": [good_check()]}))],
        false,
    );
    ci(
        &[
            (checks_call(SHA), 0, json!({"check_runs": [good_check()]})),
            (run_call(42), 1, good_run()),
        ],
        false,
    );
    ci(&with_checks(&[good_check()], &[(43, good_run())]), false);
    // The answer for another commit is not used: the question names the commit.
    ci(
        &[
            (
                checks_call(OTHER_SHA),
                0,
                json!({"check_runs": [good_check()]}),
            ),
            (run_call(42), 0, good_run()),
        ],
        false,
    );
}

#[test]
fn ci_ok_stops_at_an_entry_that_jq_cannot_look_into() {
    let rows = |entries: Vec<Value>| with_checks(&entries, &[(42, good_run())]);
    // Where jq fails (an entry that is not an object, an `app` that is not one), it never gets to
    // the good entry after it; this is why they refuse, not that the good entry is missing.
    ci_with(&rows(vec![json!("x"), good_check()]), false, true);
    ci_with(&rows(vec![json!(5), good_check()]), false, true);
    ci_with(&rows(vec![json!([1]), good_check()]), false, true);
    ci_with(&rows(vec![json!(true), good_check()]), false, true);
    for app in [json!("x"), json!(5), json!(["a"]), json!(false)] {
        let mut bad = good_check();
        bad["app"] = app;
        ci_with(&rows(vec![bad, good_check()]), false, true);
    }
    // What jq accepts: null entries, a missing or null `app`, then the good one.
    let mut no_app = good_check();
    no_app.as_object_mut().unwrap().remove("app");
    let mut null_app = good_check();
    null_app["app"] = Value::Null;
    ci(
        &rows(vec![Value::Null, no_app, null_app, good_check()]),
        true,
    );
    // The good entry before the bad one counts: the lines jq wrote before it are used.
    ci_with(&rows(vec![good_check(), json!("x")]), true, true);
    // `.check_runs[]` also goes through the values of an object.
    ci(
        &[
            (
                checks_call(SHA),
                0,
                json!({"check_runs": {"a": good_check()}}),
            ),
            (run_call(42), 0, good_run()),
        ],
        true,
    );
    ci_with(
        &[(checks_call(SHA), 0, json!({"check_runs": "x"}))],
        false,
        true,
    );
}

#[test]
fn ci_ok_says_when_it_cannot_read_an_answer() {
    let raw = |text: &str| Value::String(format!("RAW:{text}"));
    // Not JSON at all: refused (the bash side's jq complains), and the twin says so.
    let first = [(checks_call(SHA), 0, raw("<html>not json</html>"))];
    ci_with(&first, false, true);
    let second = vec![
        (checks_call(SHA), 0, json!({"check_runs": [good_check()]})),
        (run_call(42), 0, raw("not json")),
    ];
    ci_with(&second, false, true);
    for rows in [&first[..], &second[..]] {
        let said = twin_stderr(rows, &[]);
        assert!(
            said.contains("cannot read the answer of 'gh api'\n"),
            "{said:?}"
        );
    }
    // Nothing at all is a failed request, which `gh` explains itself.
    let said = twin_stderr(&[(checks_call(SHA), 1, json!({}))], &[]);
    assert!(!said.contains("cannot read"), "{said:?}");
}

/// What the twin's `ci_ok` writes on stderr, with `gh` answering `rows` and `env` set.
fn twin_stderr(rows: &[Row], env: &[&str]) -> String {
    let setup = |s: &Sandbox| install_gh(s, rows);
    let mut rust = vec!["env"];
    rust.extend(env);
    rust.extend([XTASK, "__release-lib", "ci_ok", REPO, SHA]);
    let case = Case {
        tools: TOOLS,
        files: &[],
        setup: &setup,
        stdin: "",
        a: &rust,
        b: &rust,
    };
    let (_, b) = observe_both(&case);
    String::from_utf8_lossy(&b.stderr).into_owned()
}

fn twin_code(rows: &[Row], env: &[&str]) -> i32 {
    let setup = |s: &Sandbox| install_gh(s, rows);
    let mut rust = vec!["env"];
    rust.extend(env);
    rust.extend([XTASK, "__release-lib", "ci_ok", REPO, SHA]);
    let case = Case {
        tools: TOOLS,
        files: &[],
        setup: &setup,
        stdin: "",
        a: &rust,
        b: &rust,
    };
    observe_both(&case).1.code
}

#[test]
fn ci_ok_asks_gh_for_plain_json_whatever_the_environment_says() {
    let rows = with_checks(&[good_check()], &[(42, good_run())]);
    assert_eq!(twin_code(&rows, &[]), 0);
    // Each of these makes the fake `gh` colour its JSON, as the real one does; the port must switch
    // it off itself.
    for env in [
        &["CLICOLOR_FORCE=1"][..],
        &["GH_FORCE_TTY=1"],
        &["CLICOLOR_FORCE=1", "GH_FORCE_TTY=120"],
    ] {
        assert_eq!(twin_code(&rows, env), 0, "{env:?}");
    }
    // The fake does colour when asked to (otherwise the cases above prove nothing): called by hand.
    let setup = |s: &Sandbox| install_gh(s, &rows);
    let case = Case {
        tools: TOOLS,
        files: &[],
        setup: &setup,
        stdin: "",
        a: &["env", "CLICOLOR_FORCE=1", "gh", "api", "x"],
        b: &[
            "env",
            "CLICOLOR_FORCE=1",
            "gh",
            "api",
            &checks_call(SHA)[4..],
        ],
    };
    let (_, coloured) = observe_both(&case);
    assert!(
        coloured.stdout.starts_with(b"\x1b[1;38m"),
        "{:?}",
        String::from_utf8_lossy(&coloured.stdout)
    );
}

#[test]
fn ci_ok_uses_what_gh_wrote_before_it_failed() {
    // bash puts `gh` in `$(...)` and goes on with the output whatever the exit code.
    let check = json!({"check_runs": [good_check()]});
    ci(
        &[
            (checks_call(SHA), 101, check.clone()),
            (run_call(42), 0, good_run()),
        ],
        true,
    );
    ci(
        &[
            (checks_call(SHA), 0, check.clone()),
            (run_call(42), 101, good_run()),
        ],
        true,
    );
    // Not a pass by itself: what was written is still judged.
    let bad = run_json(".github/workflows/other.yml", "push", SHA, "success");
    ci(
        &[(checks_call(SHA), 101, check), (run_call(42), 101, bad)],
        false,
    );
}

#[test]
fn ci_ok_asks_about_the_commit_it_was_given() {
    // The calls are part of what is compared; here they are also checked by name.
    let rows = with_checks(&[good_check()], &[(42, good_run())]);
    let setup = |s: &Sandbox| install_gh(s, &rows);
    let case = Case {
        tools: TOOLS,
        files: &[],
        setup: &setup,
        stdin: "",
        a: &[XTASK, "__release-lib", "ci_ok", REPO, SHA],
        b: &[XTASK, "__release-lib", "ci_ok", REPO, SHA],
    };
    let (a, _) = observe_both(&case);
    assert_eq!(a.code, 0, "{}", String::from_utf8_lossy(&a.stderr));
    assert_eq!(
        a.calls,
        [
            format!("gh {}", checks_call(SHA)),
            format!("gh {}", run_call(42))
        ]
    );
}

// ---- verify_ssh_tag ------------------------------------------------------------------------------

/// Two ed25519 keys, made once with the real `ssh-keygen` (in a sandbox), and written into every
/// sandbox, so that the same tag gives the same object and the same output on both sides.
pub fn keys() -> &'static [(Vec<u8>, Vec<u8>); 2] {
    static KEYS: OnceLock<[(Vec<u8>, Vec<u8>); 2]> = OnceLock::new();
    KEYS.get_or_init(|| {
        let sandbox = Sandbox::new(&["ssh-keygen"]);
        let make = |name: &str| {
            let file = format!("{}/home/{name}", sandbox.root().display());
            let out = sandbox.exec(&[
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "test",
                "-f",
                &file,
            ]);
            assert_eq!(out.code, 0, "{}", out.stderr);
            (
                fs::read(&file).unwrap(),
                fs::read(format!("{file}.pub")).unwrap(),
            )
        };
        [make("k1"), make("k2")]
    })
}

/// The repository for the tag cases: tags `v1` (signed by key 1), `v2` (key 2), `v3` (annotated, not
/// signed), `v5` (lightweight), `v6` (signed by key 1, on the commit before `main`), `v4` (a PGP block),
/// `v7` (an SSH block that is no signature, then a PGP block: git takes the last block) and `v8` (the same
/// with an X.509 block);
/// `home/signers` lists key 1 only. The tools `gpg` and `gpgsm` are fakes that log any call.
fn tag_repo(s: &Sandbox) {
    s.init_repo();
    let home = s.root().join("home");
    for (n, (private, public)) in keys().iter().enumerate() {
        let name = format!("k{}", n + 1);
        fs::write(home.join(&name), private).unwrap();
        fs::set_permissions(home.join(&name), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(home.join(format!("{name}.pub")), public).unwrap();
    }
    let public = String::from_utf8_lossy(&keys()[0].1).into_owned();
    let key_of_signers: Vec<&str> = public.split(' ').take(2).collect();
    fs::write(
        home.join("signers"),
        format!("* {}\n", key_of_signers.join(" ")),
    )
    .unwrap();
    s.git(&["commit", "--quiet", "--allow-empty", "-m", "chore: second"]);
    let first = s.git(&["rev-parse", "HEAD~1"]).trim().to_owned();
    let head = s.git(&["rev-parse", "HEAD"]).trim().to_owned();
    let signed = |tag: &str, key: &str, commit: &str| {
        let signing_key = format!("user.signingkey={}/{key}", home.display());
        s.git(&[
            "-c",
            "gpg.format=ssh",
            "-c",
            &signing_key,
            "tag",
            "-s",
            "-m",
            "signed",
            tag,
            commit,
        ]);
    };
    signed("v1", "k1", &head);
    signed("v2", "k2", &head);
    signed("v6", "k1", &first);
    s.git(&["tag", "-a", "-m", "unsigned", "v3", &head]);
    s.git(&["tag", "v5", &head]);
    let by_hand = |tag: &str, signature: &str| {
        let object = format!(
            "object {head}\ntype commit\ntag {tag}\ntagger Test <test@example.invalid> 1767225600 +0000\n\nmsg\n{signature}"
        );
        let out = s.exec_stdin(
            &[
                "git",
                "hash-object",
                "-t",
                "tag",
                "-w",
                "--literally",
                "--stdin",
            ],
            &object,
        );
        assert_eq!(out.code, 0, "{}", out.stderr);
        s.git(&["update-ref", &format!("refs/tags/{tag}"), out.stdout.trim()]);
    };
    let pgp = "-----BEGIN PGP SIGNATURE-----\nAAAA\n-----END PGP SIGNATURE-----\n";
    let x509 = "-----BEGIN SIGNED MESSAGE-----\nAAAA\n-----END SIGNED MESSAGE-----\n";
    let ssh = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";
    by_hand("v4", pgp);
    by_hand("v7", &format!("{ssh}{pgp}"));
    by_hand("v8", &format!("{ssh}{x509}"));
    s.fake("gpg", &[]);
    s.fake("gpgsm", &[]);
}

fn tag_case(tag: &str, signers: &str, exit: i32, stderr_has: &str) {
    let setup = tag_repo;
    let signers = signers.to_owned();
    let call = ["verify_ssh_tag", tag, &signers];
    let lib = Lib {
        setup: &setup,
        call: &call,
        exit,
        stdout: None,
        never_called: &["gpg", "gpgsm"],
        jq_complains: false,
    };
    run(&lib);
    if !stderr_has.is_empty() {
        // The message comes from the bash function; the twin must print it too (run compares them).
        let rust = [XTASK, "__release-lib", "verify_ssh_tag", tag, &signers];
        let case = Case {
            tools: TOOLS,
            files: &[],
            setup: &setup,
            stdin: "",
            a: &rust,
            b: &rust,
        };
        let (a, _) = observe_both(&case);
        assert!(
            String::from_utf8_lossy(&a.stderr).contains(stderr_has),
            "{tag}: {}",
            String::from_utf8_lossy(&a.stderr)
        );
    }
}

const SIGNERS: &str = "{root}/home/signers";

#[test]
fn a_tag_signed_by_an_allowed_key_passes() {
    tag_case("refs/tags/v1", SIGNERS, 0, "");
    tag_case("v1", SIGNERS, 0, "");
}

#[test]
fn a_tag_signed_by_a_key_that_is_not_listed_is_refused() {
    tag_case("refs/tags/v2", SIGNERS, 1, "");
}

#[test]
fn an_unsigned_tag_is_refused_with_its_message() {
    tag_case(
        "refs/tags/v3",
        SIGNERS,
        1,
        "refs/tags/v3 has no SSH signature",
    );
}

#[test]
fn a_lightweight_tag_is_refused() {
    // `git cat-file tag` has no tag object to read.
    tag_case("refs/tags/v5", SIGNERS, 1, "");
    tag_case("refs/tags/nothing", SIGNERS, 1, "");
}

#[test]
fn an_openpgp_block_is_refused_before_git_is_asked() {
    tag_case(
        "refs/tags/v4",
        SIGNERS,
        1,
        "refs/tags/v4 has no SSH signature",
    );
}

#[test]
fn a_tag_that_only_mentions_the_ssh_marker_never_reaches_a_gpg_program() {
    // The text has the SSH marker, so the first part says yes. git takes the first block it finds, a
    // PGP or X.509 one, and would start `gpg` or `gpgsm`: both are replaced by `false`, so the
    // fakes of both are never called (`never_called` checks that) and the tag is refused.
    tag_case("refs/tags/v7", SIGNERS, 1, "");
    tag_case("refs/tags/v8", SIGNERS, 1, "");
}

#[test]
fn the_decoy_tags_would_get_through_a_gpg_that_says_yes() {
    // The cases above prove nothing unless git really does choose the gpg program for these tags.
    // The fake `gpg` here accepts everything; git without the replacement asks it and accepts.
    let sandbox = Sandbox::new(TOOLS);
    tag_repo(&sandbox);
    sandbox.install_script(
        "gpg",
        "#!/bin/sh\ncat >/dev/null\necho '[GNUPG:] NEWSIG'\necho '[GNUPG:] GOODSIG 0123456789ABCDEF fake'\necho '[GNUPG:] VALIDSIG 0123456789ABCDEF 2026-01-01 1700000000 0 4 0 1 10 00 0123456789ABCDEF'\necho '[GNUPG:] TRUST_ULTIMATE 0 pgp'\nexit 0\n",
    );
    let signers = format!(
        "gpg.ssh.allowedSignersFile={}/home/signers",
        sandbox.root().display()
    );
    for tag in ["refs/tags/v4", "refs/tags/v7"] {
        let out = sandbox.exec(&[
            "git",
            "-c",
            "gpg.format=ssh",
            "-c",
            &signers,
            "verify-tag",
            tag,
        ]);
        assert_eq!(out.code, 0, "{tag}: {}", out.stderr);
    }
}

#[test]
fn an_ssh_tag_with_no_usable_list_of_signers_is_refused() {
    tag_case("refs/tags/v1", "{root}/home/missing", 1, "");
    tag_case("refs/tags/v1", "{root}/home", 1, "");
    let empty = |s: &Sandbox| {
        tag_repo(s);
        fs::write(s.root().join("home/signers"), "").unwrap();
    };
    let signers = SIGNERS.to_owned();
    run(&Lib {
        setup: &empty,
        call: &["verify_ssh_tag", "refs/tags/v1", &signers],
        exit: 1,
        stdout: None,
        never_called: &["gpg", "gpgsm"],
        jq_complains: false,
    });
}

#[test]
fn the_signature_is_checked_and_not_what_the_tag_points_at() {
    // v6 is signed by an allowed key and points at an older commit than main: the function says yes.
    // That the commit is the right one is for the caller to check (release-meta.sh does).
    tag_case("refs/tags/v6", SIGNERS, 0, "");
}
