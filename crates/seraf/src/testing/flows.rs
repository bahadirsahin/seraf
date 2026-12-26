//! `seraf` signs in with a job token, against the mock `serafd` in this process: the decision
//! tables of the design (which credential, which server and trust, which context, which token
//! source), every answer of the server, and the proof that a token goes only where it should.
//!
//! Nothing here uses the network beyond loopback, and every token is made up.

#![allow(clippy::too_many_lines, clippy::type_complexity, clippy::unused_self)]

use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use seraf_proto::v1::EnrollRequest;
use seraf_proto::{HEADER_ID_TOKEN, Reason};

use super::mock_serafd::{Answer, Fail, HOST, Mock, Place, new_ca, now_secs};
use super::{Case, Ran, fake_token};
use crate::RetryPolicy;
use crate::client::{IssuerRetry, Link, Target};
use crate::config::ServerAddr;
use crate::messages::CallInfo;
use crate::tls::Trust;

const VALUE: &str = "fixture-db-value";
const GET: [&str; 2] = ["get", "DB_PASSWORD"];

thread_local! {
    /// The directories that [`quiet_dir`] made in this test. Their names are random, and a
    /// message may name them.
    static DIRS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// What in `text` could be a token, if anything. The directories in `dirs` are taken out first:
/// a random name can hold the three letters by chance.
fn token_in(text: &str, dirs: &[String]) -> Option<&'static str> {
    let text = dirs
        .iter()
        .fold(text.to_owned(), |text, dir| text.replace(dir, "DIR"));
    ["fixturehead", "fixturebody", "eyJ"]
        .into_iter()
        .find(|part| text.contains(part))
}

/// Every run of this file: nothing that could be a token is ever printed.
fn clean(r: &Ran) {
    let dirs = DIRS.with_borrow(Clone::clone);
    for text in [&r.out, &r.err] {
        if let Some(found) = token_in(text, &dirs) {
            let shown = ["fixturehead", "fixturebody", "eyJ"]
                .into_iter()
                .fold(text.clone(), |text, part| text.replace(part, "[masked]"));
            panic!("a token reached the output (found {found:?}): {shown}");
        }
    }
}

#[test]
fn the_check_for_a_token_finds_one_and_ignores_the_name_of_a_directory() {
    let dirs = ["/tmp/.tmpeyJabc".to_owned()];
    assert!(token_in("cannot read /tmp/.tmpeyJabc/credentials.pem", &dirs).is_none());
    // Without the directory taken out, its name looks like a token.
    assert!(token_in("cannot read /tmp/.tmpeyJabc/credentials.pem", &[]) == Some("eyJ"));
    let token = fake_token("x");
    assert!(token_in(&format!("in /tmp/.tmpeyJabc: {token}"), &dirs) == Some("fixturehead"));
    let (_, body) = token.split_once('.').unwrap();
    assert!(token_in(body, &dirs) == Some("fixturebody"));
    // Any other token, not only the made-up ones.
    assert!(token_in(&format!("e{}", "yJhbGciOi"), &dirs) == Some("eyJ"));
}

fn failed(r: &Ran, code: u8, message: &str) {
    clean(r);
    assert!(r.out.is_empty(), "a failure printed a result");
    assert!(
        r.code == code && r.err == format!("seraf: {message}\n"),
        "got {}: {}",
        r.code,
        r.err
    );
}

fn quiet_dir() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    DIRS.with_borrow_mut(|dirs| dirs.push(dir_arg(tmp.path())));
    tmp
}

fn dir_arg(dir: &Path) -> String {
    dir.to_str().unwrap().to_owned()
}

/// A machine that is enrolled with `mock`: the directory, with a good certificate.
fn enrolled(mock: &Mock) -> tempfile::TempDir {
    let tmp = quiet_dir();
    mock.write_machine_dir(tmp.path(), now_secs());
    tmp
}

// ---- a job reads with its token ----

#[test]
fn a_job_reads_a_variable_and_sends_its_token_and_nothing_else_to_sign_in() {
    let mock = Mock::start();
    let r = Case::job(&mock).run(&GET);
    clean(&r);
    assert!(r.code == 0 && r.out == VALUE, "got {}: {}", r.code, r.err);
    let seen = mock.seen();
    assert!(seen.len() == 1 && seen[0].method == "GetVariable");
    assert!(seen[0].token.as_deref() == Some(fake_token("one").as_str()));
    assert!(!seen[0].client_cert, "a job shows no certificate");
    assert!(seen[0].header_names.iter().any(|n| n == HEADER_ID_TOKEN));
    assert!(mock.connections() == 1 && mock.handshakes() == 1);
}

#[test]
fn every_reading_command_signs_in_with_the_token() {
    let mock = Mock::start();
    for args in [
        ["ls"].as_slice(),
        ["export"].as_slice(),
        ["status"].as_slice(),
    ] {
        let r = Case::job(&mock).run(args);
        clean(&r);
        assert!(r.code == 0, "{args:?} got {}: {}", r.code, r.err);
    }
    let methods: Vec<_> = mock.seen().iter().map(|s| s.method).collect();
    assert!(methods == ["ListVariableNames", "ListVariables", "GetStatus"]);
    assert!(
        mock.seen()
            .iter()
            .all(|s| s.token.as_deref() == Some(fake_token("one").as_str()) && !s.client_cert)
    );
}

#[test]
fn the_token_may_come_from_a_file_with_a_newline() {
    let mock = Mock::start();
    let tmp = quiet_dir();
    let file = tmp.path().join("token");
    std::fs::write(&file, format!("  {}\n\n", fake_token("file"))).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let r = Case::job(&mock)
        .without("SERAF_ID_TOKEN")
        .set("SERAF_ID_TOKEN_FILE", file.to_str().unwrap())
        .run(&GET);
    clean(&r);
    assert!(r.code == 0 && r.out == VALUE, "got {}: {}", r.code, r.err);
    assert!(mock.seen()[0].token.as_deref() == Some(fake_token("file").as_str()));
}

#[test]
fn the_variable_with_a_newline_is_trimmed_and_an_empty_one_gives_way_to_the_file() {
    let mock = Mock::start();
    let r = Case::job(&mock)
        .set("SERAF_ID_TOKEN", &format!("{}\n", fake_token("nl")))
        .run(&GET);
    assert!(r.code == 0, "{}", r.err);
    assert!(mock.seen()[0].token.as_deref() == Some(fake_token("nl").as_str()));

    let tmp = quiet_dir();
    let file = tmp.path().join("token");
    std::fs::write(&file, fake_token("file")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let r = Case::job(&mock)
        .set("SERAF_ID_TOKEN", "")
        .set("SERAF_ID_TOKEN_FILE", file.to_str().unwrap())
        .run(&GET);
    assert!(r.code == 0, "{}", r.err);
    assert!(mock.seen()[1].token.as_deref() == Some(fake_token("file").as_str()));
}

#[test]
fn the_variable_and_the_file_together_are_refused_before_anything_is_sent() {
    let mock = Mock::start();
    let r = Case::job(&mock)
        .set("SERAF_ID_TOKEN_FILE", "/nowhere")
        .run(&GET);
    failed(
        &r,
        64,
        "SERAF_ID_TOKEN and SERAF_ID_TOKEN_FILE are both set: remove one of them",
    );
    assert!(mock.connections() == 0);
}

#[test]
fn a_token_variable_that_holds_no_token_is_said_so() {
    let mock = Mock::start();
    for value in [
        "",
        "   ",
        "not-a-token",
        "a.b",
        "a.b.c.d",
        "a.b.c=",
        "a b.c.d",
    ] {
        let r = Case::job(&mock).set("SERAF_ID_TOKEN", value).run(&GET);
        failed(
            &r,
            1,
            "SERAF_ID_TOKEN does not hold a token: check that the step sets it",
        );
    }
    assert!(mock.connections() == 0);
}

#[test]
fn a_token_of_8192_bytes_goes_and_one_of_8193_is_refused_with_its_own_text() {
    let mock = Mock::start();
    let sized = |len: usize| format!("{}.b.c", "a".repeat(len - 4));
    let r = Case::job(&mock)
        .set("SERAF_ID_TOKEN", &sized(8192))
        .run(&GET);
    assert!(r.code == 0 && r.out == VALUE, "{}", r.err);
    assert!(mock.seen()[0].token.as_deref().map(str::len) == Some(8192));

    let r = Case::job(&mock)
        .set("SERAF_ID_TOKEN", &sized(8193))
        .run(&GET);
    failed(
        &r,
        1,
        "the token in SERAF_ID_TOKEN is larger than 8 KiB, the most that Seraf accepts: set up the issuer so that it puts less into the token",
    );
    assert!(mock.requests() == 1, "the larger one was sent");
}

#[test]
fn no_source_for_a_token_is_said_so() {
    let mock = Mock::start();
    let r = Case::job(&mock).without("SERAF_ID_TOKEN").run(&[
        "get",
        "DB_PASSWORD",
        "--auth",
        "job-token",
    ]);
    failed(
        &r,
        3,
        "no job token found: run this in GitHub Actions, or set SERAF_ID_TOKEN or SERAF_ID_TOKEN_FILE",
    );
    // An empty variable in GitHub Actions does not hide the request to GitHub; elsewhere it
    // is the one source there is, and it holds nothing.
    let r = Case::job(&mock).set("SERAF_ID_TOKEN", "").run(&GET);
    assert!(r.code == 1 && r.err.contains("does not hold a token"));
    assert!(mock.connections() == 0);
}

// ---- which credential ----

#[test]
fn a_machine_with_a_certificate_keeps_its_certificate_whatever_the_variables_say() {
    let mock = Mock::start();
    let dir = enrolled(&mock);
    let r = Case::empty()
        .set("SERAF_ID_TOKEN", &fake_token("unused"))
        .set("SERAF_AUDIENCE", "https://seraf.example.org")
        .set("SERAF_SERVER", &mock.server())
        .set("SERAF_CA_PIN", &mock.pin())
        .run(&[
            "--config-dir",
            &dir_arg(dir.path()),
            "--repo",
            "web",
            "get",
            "DB_PASSWORD",
        ]);
    clean(&r);
    assert!(r.code == 0 && r.out == VALUE, "{}", r.err);
    let seen = mock.seen();
    assert!(
        seen.len() == 1 && seen[0].client_cert,
        "no certificate was shown"
    );
    assert!(seen[0].token.is_none(), "a token went with a certificate");
    let context = seen[0].context.as_ref().unwrap();
    assert!(context.repository == "web" && !context.environment_from_token);
}

#[test]
fn certificate_mode_sends_the_headers_it_always_did_and_no_token() {
    let mock = Mock::start();
    let dir = enrolled(&mock);
    for args in [["status"].as_slice(), GET.as_slice()] {
        let mut argv = vec![
            "--config-dir",
            dir.path().to_str().unwrap(),
            "--repo",
            "web",
        ];
        argv.extend_from_slice(args);
        let r = Case::empty().run(&argv);
        assert!(r.code == 0, "{}", r.err);
    }
    for seen in mock.seen() {
        assert!(seen.client_cert && seen.token.is_none());
        assert!(
            seen.header_names
                == [
                    "content-type",
                    "seraf-api-revision",
                    "seraf-client-version",
                    "te",
                    "user-agent"
                ],
            "{:?}",
            seen.header_names
        );
        assert!(seen.client_version.as_deref() == Some(env!("CARGO_PKG_VERSION")));
    }
}

#[test]
fn a_damaged_expired_or_unreadable_certificate_never_turns_into_the_token() {
    let mock = Mock::start();
    let job_vars = |case: Case| {
        case.set("SERAF_ID_TOKEN", &fake_token("fallback"))
            .set("SERAF_AUDIENCE", "x")
            .set("SERAF_SERVER", &mock.server())
            .set("SERAF_CA_PIN", &mock.pin())
    };
    // Damaged.
    let dir = enrolled(&mock);
    std::fs::write(dir.path().join("credentials.pem"), "not a key").unwrap();
    let r =
        job_vars(Case::empty()).run(&["--config-dir", &dir_arg(dir.path()), "--repo", "web", "ls"]);
    clean(&r);
    assert!(r.code == 1 && r.err.contains("is not usable"), "{}", r.err);
    // Expired: the clock is two years later.
    let dir = enrolled(&mock);
    let mut late = job_vars(Case::empty());
    late.options.now = Some(rustls_pki_types::UnixTime::since_unix_epoch(
        Duration::from_secs(now_secs() + 2 * 365 * 86_400),
    ));
    let r = late.run(&["--config-dir", &dir_arg(dir.path()), "--repo", "web", "ls"]);
    clean(&r);
    assert!(r.code == 3 && r.err.contains("expired"), "{}", r.err);
    // A dangling link is "there", and then it cannot be opened.
    let dir = enrolled(&mock);
    std::fs::remove_file(dir.path().join("credentials.pem")).unwrap();
    std::os::unix::fs::symlink("/nowhere/at/all", dir.path().join("credentials.pem")).unwrap();
    let r =
        job_vars(Case::empty()).run(&["--config-dir", &dir_arg(dir.path()), "--repo", "web", "ls"]);
    clean(&r);
    assert!(r.code == 3 && r.err.contains("not enrolled"), "{}", r.err);
    // The wrong owner or mode.
    let dir = enrolled(&mock);
    std::fs::set_permissions(
        dir.path().join("credentials.pem"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let r =
        job_vars(Case::empty()).run(&["--config-dir", &dir_arg(dir.path()), "--repo", "web", "ls"]);
    clean(&r);
    assert!(
        r.code == 1 && r.err.contains("can be read by other users"),
        "{}",
        r.err
    );
    // The configuration directory is a file: it cannot be looked into, which is not "not found".
    let tmp = quiet_dir();
    let file = tmp.path().join("a-file");
    std::fs::write(&file, "x").unwrap();
    let r = job_vars(Case::empty()).run(&["--config-dir", file.to_str().unwrap(), "ls"]);
    clean(&r);
    assert!(
        r.code == 1 && r.err.contains("is not a directory"),
        "{}",
        r.err
    );
    // An unreadable credentials file (not for root, which reads everything).
    if !nix::unistd::geteuid().is_root() {
        let dir = enrolled(&mock);
        std::fs::set_permissions(
            dir.path().join("credentials.pem"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let r = job_vars(Case::empty()).run(&[
            "--config-dir",
            &dir_arg(dir.path()),
            "--repo",
            "web",
            "ls",
        ]);
        clean(&r);
        assert!(r.code == 1 && r.err.contains("cannot read"), "{}", r.err);
    }
    assert!(
        mock.connections() == 0 && mock.requests() == 0,
        "something was sent although the certificate was the credential"
    );
}

#[test]
fn without_a_certificate_each_of_the_three_variables_chooses_the_token() {
    let mock = Mock::start();
    let tmp = quiet_dir();
    let file = tmp.path().join("token");
    std::fs::write(&file, fake_token("f")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let nothing = quiet_dir();
    let base = || {
        Case::empty()
            .set("SERAF_SERVER", &mock.server())
            .set("SERAF_CA_PIN", &mock.pin())
            .set("SERAF_CONFIG_DIR", nothing.path().to_str().unwrap())
    };
    // The audience alone chooses the token: the source is then "no job token found".
    let r = base().set("SERAF_AUDIENCE", "x").run(&["ls"]);
    assert!(
        r.code == 3 && r.err.contains("no job token found"),
        "{}",
        r.err
    );
    let r = base().set("SERAF_ID_TOKEN", &fake_token("v")).run(&["ls"]);
    assert!(r.code == 0, "{}", r.err);
    let r = base()
        .set("SERAF_ID_TOKEN_FILE", file.to_str().unwrap())
        .run(&["ls"]);
    assert!(r.code == 0, "{}", r.err);
    assert!(mock.requests() == 2 && mock.seen().iter().all(|s| s.token.is_some()));
    // Empty values count as not set, except that an empty SERAF_ID_TOKEN says so.
    for (name, text) in [
        ("SERAF_AUDIENCE", "not enrolled: no credentials in"),
        ("SERAF_ID_TOKEN_FILE", "not enrolled: no credentials in"),
    ] {
        let r = base().set(name, "").run(&["ls"]);
        assert!(r.code == 3 && r.err.contains(text), "{}", r.err);
    }
    let r = base().set("SERAF_ID_TOKEN", "").run(&["ls"]);
    assert!(
        r.code == 1 && r.err.contains("does not hold a token"),
        "{}",
        r.err
    );
}

#[test]
fn not_enrolled_and_nothing_set_is_the_old_text_and_in_github_actions_the_long_one() {
    let nothing = quiet_dir();
    let case = || Case::empty().set("SERAF_CONFIG_DIR", nothing.path().to_str().unwrap());
    let r = case().run(&["ls"]);
    let dir = nothing.path().display();
    failed(
        &r,
        3,
        &format!(
            "not enrolled: no credentials in {dir}: run `seraf enroll`, or point --config-dir at the right directory"
        ),
    );
    let r = case().set("GITHUB_ACTIONS", "true").run(&["ls"]);
    failed(
        &r,
        3,
        &format!(
            "not enrolled: no credentials in {dir}: run `seraf enroll`; or, to use the job's token, set SERAF_SERVER, SERAF_CA_PIN and SERAF_AUDIENCE"
        ),
    );
    // A directory with a broken client.toml keeps its own message, also in GitHub Actions.
    std::fs::write(nothing.path().join("client.toml"), "nonsense = 1\n").unwrap();
    let r = case().set("GITHUB_ACTIONS", "true").run(&["ls"]);
    assert!(r.code == 1 && r.err.contains("client.toml"), "{}", r.err);
    // `certificate` never looks at the variables.
    let r = case()
        .set("SERAF_ID_TOKEN", &fake_token("v"))
        .set("SERAF_AUDIENCE", "x")
        .run(&["ls", "--auth", "certificate"]);
    assert!(r.code == 1 && r.err.contains("client.toml"), "{}", r.err);
}

#[test]
fn the_flag_and_seraf_auth_choose_the_method() {
    let mock = Mock::start();
    let dir = enrolled(&mock);
    let base = || Case::job(&mock).set("SERAF_CONFIG_DIR", dir.path().to_str().unwrap());
    // A job asked for explicitly, on a machine that is enrolled: the token, not the certificate.
    let r = base().run(&["--repo", "web", "get", "DB_PASSWORD", "--auth", "job-token"]);
    assert!(r.code == 0, "{}", r.err);
    assert!(mock.seen()[0].token.is_some() && !mock.seen()[0].client_cert);
    let r = base().set("SERAF_AUTH", "job-token").run(&GET);
    assert!(r.code == 0, "{}", r.err);
    assert!(mock.seen()[1].token.is_some() && !mock.seen()[1].client_cert);
    // The flag wins over SERAF_AUTH.
    let r = base().set("SERAF_AUTH", "job-token").run(&[
        "--repo",
        "web",
        "get",
        "DB_PASSWORD",
        "--auth",
        "certificate",
    ]);
    assert!(r.code == 0, "{}", r.err);
    assert!(mock.seen()[2].token.is_none() && mock.seen()[2].client_cert);
    // `auto` by the flag, and SERAF_AUTH=certificate.
    let r = base()
        .set("SERAF_AUTH", "certificate")
        .run(&["--repo", "web", "get", "DB_PASSWORD"]);
    assert!(r.code == 0 && mock.seen()[3].client_cert, "{}", r.err);
    let r = base().set("SERAF_AUTH", "certificate").run(&[
        "--repo",
        "web",
        "get",
        "DB_PASSWORD",
        "--auth",
        "auto",
    ]);
    assert!(r.code == 0 && mock.seen()[4].client_cert, "{}", r.err);
}

#[test]
fn a_job_on_an_enrolled_machine_uses_client_toml_and_every_ca_of_ca_pem() {
    let mock = Mock::start();
    let dir = enrolled(&mock);
    // Two CAs in the bundle (as in a rollover): the one that signed the server is the second.
    let other = new_ca();
    let pem = format!(
        "{}{}",
        seraf_pki::certificates_to_pem(&[other.certificate().der().clone()]),
        mock.ca_pem()
    );
    std::fs::write(dir.path().join("ca.pem"), pem).unwrap();
    // Only a token variable: the server and the trust come from the files, and a repository in
    // client.toml is not sent.
    std::fs::write(
        dir.path().join("client.toml"),
        format!(
            "server = \"{}\"\nrepository = \"from-toml\"\nenvironment = \"staging\"\n",
            mock.server()
        ),
    )
    .unwrap();
    let r = Case::empty()
        .set("SERAF_ID_TOKEN", &fake_token("bundle"))
        .run(&[
            "--config-dir",
            &dir_arg(dir.path()),
            "get",
            "DB_PASSWORD",
            "--auth",
            "job-token",
        ]);
    clean(&r);
    assert!(r.code == 0 && r.out == VALUE, "{}", r.err);
    let seen = mock.seen();
    assert!(!seen[0].client_cert && seen[0].token.is_some());
    let context = seen[0].context.as_ref().unwrap();
    assert!(
        context.repository.is_empty()
            && context.environment.is_empty()
            && context.environment_from_token,
        "client.toml reached the wire"
    );
}

/// What a job trusts when it reads `ca.pem` is those certificates and nothing else, so no
/// public web root is in the store.
#[test]
fn the_root_store_of_a_job_holds_exactly_the_certificates_of_ca_pem() {
    use clap::Parser as _;

    let dir = quiet_dir();
    let (first, second) = (new_ca(), new_ca());
    let ders = [
        first.certificate().der().clone(),
        second.certificate().der().clone(),
    ];
    std::fs::write(
        dir.path().join("ca.pem"),
        seraf_pki::certificates_to_pem(&ders),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("client.toml"),
        "server = \"vault.example.org:8443\"\n",
    )
    .unwrap();
    let cli = crate::cli::Cli::try_parse_from([
        "seraf",
        "--config-dir",
        &dir_arg(dir.path()),
        "get",
        "DB_PASSWORD",
    ])
    .unwrap();
    let (_, trust) =
        crate::session::server_and_trust(&cli, &crate::Env::from_pairs([]), true).unwrap();
    let Trust::Bundle(store) = trust else {
        panic!("the files give a bundle");
    };
    let mut expected = rustls::RootCertStore::empty();
    for der in ders {
        expected.add(der).unwrap();
    }
    assert!(store.roots.len() == 2);
    assert!(store.roots == expected.roots, "the store holds other roots");
}

#[test]
fn without_a_server_or_a_pin_the_missing_setting_is_named() {
    let mock = Mock::start();
    let tmp = quiet_dir();
    let setting = |name: &str| {
        format!(
            "{name} is not set: a job token needs SERAF_SERVER and SERAF_CA_PIN; `serafd ca show` prints the pin"
        )
    };
    let token = fake_token("t");
    // One of the two: never a mix with the files.
    let r = Case::empty()
        .set("SERAF_SERVER", &mock.server())
        .set("SERAF_ID_TOKEN", &token)
        .run(&GET);
    failed(&r, 64, &setting("SERAF_CA_PIN"));
    let r = Case::empty()
        .set("SERAF_CA_PIN", &mock.pin())
        .set("SERAF_ID_TOKEN", &token)
        .run(&GET);
    failed(&r, 64, &setting("SERAF_SERVER"));
    // Neither, under `auto` and with `job-token` and nothing in the directory.
    for args in [
        vec!["--config-dir", tmp.path().to_str().unwrap(), "get", "X"],
        vec![
            "--config-dir",
            tmp.path().to_str().unwrap(),
            "get",
            "X",
            "--auth",
            "job-token",
        ],
        vec![
            "--config-dir",
            "/nowhere/at/all",
            "get",
            "X",
            "--auth",
            "job-token",
        ],
    ] {
        let r = Case::empty().set("SERAF_ID_TOKEN", &token).run(&args);
        failed(&r, 64, &setting("SERAF_SERVER"));
    }
    // A directory with `client.toml` and without `ca.pem`.
    std::fs::write(tmp.path().join("client.toml"), "server = \"h:1\"\n").unwrap();
    let r = Case::empty().set("SERAF_ID_TOKEN", &token).run(&[
        "--config-dir",
        tmp.path().to_str().unwrap(),
        "ls",
        "--auth",
        "job-token",
    ]);
    failed(&r, 64, &setting("SERAF_SERVER"));
    assert!(mock.connections() == 0);
}

#[test]
fn a_pin_and_a_server_that_are_not_valid_are_refused_before_anything_is_sent() {
    let mock = Mock::start();
    for pin in [
        "sha256:12",
        "SHA256:00",
        "",
        &format!("{} {}", mock.pin(), mock.pin()),
        &format!("{},{}", mock.pin(), mock.pin()),
        &mock.pin().replace("sha256:", ""),
    ] {
        if pin.is_empty() {
            continue; // empty counts as not set
        }
        let r = Case::job(&mock).set("SERAF_CA_PIN", pin).run(&GET);
        failed(
            &r,
            64,
            "SERAF_CA_PIN is not valid: it must be `sha256:` and 64 hex digits, as `serafd ca show` prints it",
        );
    }
    for server in ["a b", "h:0", "h:99999", "[::1", "h/x", "::1"] {
        let r = Case::job(&mock).set("SERAF_SERVER", server).run(&GET);
        failed(
            &r,
            64,
            "SERAF_SERVER is not valid: it must be HOST or HOST:PORT",
        );
    }
    // A pin with a newline at the end is a pin: a CI variable often has one.
    let r = Case::job(&mock)
        .set("SERAF_CA_PIN", &format!("{}\n", mock.pin()))
        .run(&GET);
    assert!(r.code == 0, "{}", r.err);
    assert!(mock.connections() == 1);
}

#[test]
fn the_configuration_directory_is_not_touched_when_both_settings_are_given() {
    let mock = Mock::start();
    let r = Case::job(&mock).run(&["--config-dir", "/nowhere/at/all", "get", "DB_PASSWORD"]);
    assert!(r.code == 0 && r.out == VALUE, "{}", r.err);
}

// ---- the server is who the pin or the CA says it is, before the token is sent ----

#[test]
fn a_server_with_another_ca_gets_no_token_and_no_request() {
    let mock = Mock::start();
    let impostor = Mock::start();
    // The pin is the real server's; the connection goes to the impostor.
    let r = Case::job(&mock)
        .set("SERAF_SERVER", &impostor.server())
        .run(&GET);
    clean(&r);
    assert!(r.code == 1, "{}", r.err);
    assert!(
        r.err
            .starts_with("seraf: the server's CA does not match SERAF_CA_PIN sha256:"),
        "{}",
        r.err
    );
    assert!(r.err.contains("`serafd ca show`"));
    assert!(impostor.requests() == 0 && impostor.handshakes() == 0);
    assert!(mock.connections() == 0);
}

/// Every certificate of `serafd` names `localhost` too, so a wrong name cannot be dialled over
/// loopback; the verifiers are asked about the chain directly instead.
#[test]
fn the_right_ca_with_the_wrong_name_is_refused_by_both_verifiers() {
    use rustls_pki_types::{ServerName, UnixTime};

    let mock = Mock::start();
    let wrong = ServerName::try_from("vault.example.org").unwrap();
    let right = ServerName::try_from("127.0.0.1").unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(mock.ca.certificate().der().clone()).unwrap();
    for trust in [Trust::Pin(mock.ca_pin()), Trust::Bundle(roots)] {
        let (verifier, _) = crate::tls::job_verifier(trust).unwrap();
        let check = |name: &ServerName<'_>| {
            verifier.verify_server_cert(
                &mock.chain[0],
                &mock.chain[1..],
                name,
                &[],
                UnixTime::now(),
            )
        };
        assert!(check(&right).is_ok());
        assert!(check(&wrong).is_err(), "a wrong name was accepted");
    }
}

/// The same, over a real connection. Loopback cannot be dialled by a wrong name through
/// `SERAF_SERVER` (the certificate names every loopback address), so the job's own
/// configuration connects to the mock under another name: the handshake is reached, refused,
/// and the server gets no request.
#[test]
fn a_connection_under_a_name_the_certificate_does_not_carry_sends_no_request() {
    let mock = Mock::start();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(mock.ca.certificate().der().clone()).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for (n, trust) in [Trust::Pin(mock.ca_pin()), Trust::Bundle(roots)]
        .into_iter()
        .enumerate()
    {
        let (config, _) = crate::tls::job_config(trust).unwrap();
        let name = rustls_pki_types::ServerName::try_from("vault.example.org").unwrap();
        let result = runtime.block_on(async {
            let tcp = tokio::net::TcpStream::connect(mock.addr).await.unwrap();
            tokio_rustls::TlsConnector::from(config)
                .connect(name, tcp)
                .await
        });
        assert!(result.is_err(), "a wrong name was accepted");
        // Only the connection of this round was made, and the handshake did not finish.
        let waited = std::time::Instant::now();
        while mock.connections() < n + 1 && waited.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(mock.connections() == n + 1, "the client did not connect");
    }
    assert!(mock.handshakes() == 0 && mock.requests() == 0);
}

/// A server that speaks TLS 1.2 alone, with a certificate for loopback from `ca`. Returns the
/// port and the number of connections it took.
fn tls12_only_server(ca: &seraf_pki::Ca) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let creds = ca
        .issue_server(
            seraf_pki::ServerRole::Grpc,
            &[],
            rustls_pki_types::UnixTime::now(),
        )
        .unwrap();
    let config = std::sync::Arc::new(
        rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(creds.chain.clone(), creds.private_key())
        .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let taken = std::sync::Arc::new(AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&taken);
    std::thread::spawn(move || {
        while let Ok((mut tcp, _)) = listener.accept() {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut conn = rustls::ServerConnection::new(std::sync::Arc::clone(&config)).unwrap();
            let _ = conn.complete_io(&mut tcp);
        }
    });
    (port, taken)
}

/// `serafd` is reached over TLS 1.3 alone, whatever is compiled in for GitHub's request: a
/// server that speaks only TLS 1.2 is refused for a job with a pin and for a job with `ca.pem`.
#[test]
fn a_tls12_only_server_is_refused_for_a_job_with_a_pin_and_a_job_with_ca_pem() {
    use std::sync::atomic::Ordering;

    let ca = new_ca();
    let (port, taken) = tls12_only_server(&ca);
    let server = format!("127.0.0.1:{port}");
    let dir = quiet_dir();
    std::fs::write(
        dir.path().join("ca.pem"),
        seraf_pki::certificates_to_pem(&[ca.certificate().der().clone()]),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("client.toml"),
        format!("server = \"{server}\"\n"),
    )
    .unwrap();
    let with_pin = Case::empty()
        .set("SERAF_SERVER", &server)
        .set("SERAF_CA_PIN", &ca.certificate().pin().to_string())
        .set("SERAF_ID_TOKEN", &fake_token("tls12"))
        .run(&GET);
    let with_ca_pem = Case::empty()
        .set("SERAF_ID_TOKEN", &fake_token("tls12"))
        .run(&[
            "--config-dir",
            &dir_arg(dir.path()),
            "get",
            "DB_PASSWORD",
            "--auth",
            "job-token",
        ]);
    for r in [with_pin, with_ca_pem] {
        clean(&r);
        assert!(r.code == 1 && r.out.is_empty(), "{} {}", r.code, r.err);
        assert!(r.err.contains("the TLS handshake with"), "{}", r.err);
    }
    // Each job reached the server, and neither got further than the handshake.
    assert!(taken.load(Ordering::SeqCst) == 2);
}

// ---- the public web roots do not reach serafd ----

/// Proof 1 is in `github/tests.rs`, next to the roots it needs.
///
/// Proof 1b. The public web roots cannot be tried against a real chain without contacting a
/// real host, so this guard shows that they were left out: they are named in `github.rs` and
/// nowhere else of the program. Whole files are read; only the test modules are left out.
#[test]
fn the_public_web_roots_are_named_only_where_the_github_request_is_made() {
    /// The text of a file without its test modules: `#[cfg(test)]` before `mod x;` (a file of
    /// its own) or before `mod x {` up to the `}` that closes it in the first column.
    fn without_test_modules(text: &str) -> String {
        let mut kept = String::new();
        let mut lines = text.lines().peekable();
        while let Some(line) = lines.next() {
            let is_test_mod = line.trim() == "#[cfg(test)]"
                && lines.peek().is_some_and(|next| {
                    let next = next.trim_start();
                    let next = next.strip_prefix("pub(crate) ").unwrap_or(next);
                    let next = next.strip_prefix("pub ").unwrap_or(next);
                    next.starts_with("mod ")
                });
            if !is_test_mod {
                kept.push_str(line);
                kept.push('\n');
                continue;
            }
            let declaration = lines.next().unwrap_or_default();
            if !declaration.trim_end().ends_with(';') {
                for inner in lines.by_ref() {
                    if inner == "}" {
                        break;
                    }
                }
            }
        }
        kept
    }

    fn walk(dir: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            // Test code is not the program: the files of the test modules.
            if name == "testing" || name == "tests" || name == "tests.rs" {
                continue;
            }
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = without_test_modules(&std::fs::read_to_string(&path).unwrap());
                if text.contains("webpki_roots") || text.contains("webpki-roots") {
                    found.push(name);
                }
            }
        }
    }
    let mut found = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    found.sort();
    // `github.rs` only; its doc comment on the module is there too.
    assert!(found == ["github.rs"], "{found:?}");
}

/// Proof 2: a mock `serafd` whose certificate comes from the test root that the GitHub client
/// would accept is refused over a real connection, and gets no request.
#[test]
fn a_server_whose_certificate_comes_from_a_root_github_would_trust_gets_nothing() {
    let github_root = std::sync::Arc::new(new_ca());
    let impostor = Mock::start_with(std::sync::Arc::clone(&github_root), &["127.0.0.1"]);
    // The job knows its own server's CA (the pin and the bundle both), not the impostor's.
    let real = Mock::start();
    let r = Case::job(&real)
        .set("SERAF_SERVER", &impostor.server())
        .run(&GET);
    clean(&r);
    assert!(r.code == 1, "{}", r.err);
    assert!(impostor.requests() == 0 && impostor.handshakes() == 0);
}

#[test]
fn a_ca_that_ca_pem_does_not_hold_gets_no_token() {
    let mock = Mock::start();
    let dir = enrolled(&mock);
    let other = new_ca();
    std::fs::write(
        dir.path().join("ca.pem"),
        seraf_pki::certificates_to_pem(&[other.certificate().der().clone()]),
    )
    .unwrap();
    let r = Case::empty().set("SERAF_ID_TOKEN", &fake_token("n")).run(&[
        "--config-dir",
        &dir_arg(dir.path()),
        "ls",
        "--auth",
        "job-token",
    ]);
    clean(&r);
    assert!(
        r.code == 1 && r.err.contains("is not signed by a CA in"),
        "{}",
        r.err
    );
    assert!(mock.requests() == 0 && mock.handshakes() == 0);
}

#[test]
fn a_server_that_is_not_there_is_the_usual_text_with_the_variable_named() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mock = Mock::start();
    let r = Case::job(&mock)
        .set("SERAF_SERVER", &format!("127.0.0.1:{port}"))
        .run(&GET);
    clean(&r);
    assert!(r.code == 4, "{}", r.err);
    assert!(
        r.err
            .contains("connection refused: check `server` in the variable SERAF_SERVER")
    );
}

// ---- the context ----

fn wire(mock: &Mock, n: usize) -> (String, String, bool) {
    let seen = mock.seen();
    let c = seen[n].context.clone().unwrap();
    (c.repository, c.environment, c.environment_from_token)
}

#[test]
fn what_the_job_names_is_what_is_sent_and_the_rest_is_taken_from_the_token() {
    let mock = Mock::start();
    let s = |a: &str, b: &str, c: bool| (a.to_owned(), b.to_owned(), c);
    let cases: Vec<(Vec<&str>, Vec<(&str, &str)>, (String, String, bool))> = vec![
        (vec![], vec![], s("", "", true)),
        (vec!["--repo", "web-app"], vec![], s("web-app", "", true)),
        (
            vec![],
            vec![("SERAF_REPO", "web-app")],
            s("web-app", "", true),
        ),
        (
            vec!["--repo", "from-flag"],
            vec![("SERAF_REPO", "from-var")],
            s("from-flag", "", true),
        ),
        (vec![], vec![("SERAF_REPO", "")], s("", "", true)),
        (
            vec!["--env", "production"],
            vec![],
            s("", "production", false),
        ),
        (
            vec![],
            vec![("SERAF_ENV", "production")],
            s("", "production", false),
        ),
        (
            vec!["--env", "staging"],
            vec![("SERAF_ENV", "production")],
            s("", "staging", false),
        ),
        (vec![], vec![("SERAF_ENV", "")], s("", "", true)),
        (vec!["--no-env"], vec![], s("", "", false)),
        (
            vec!["--no-env"],
            vec![("SERAF_ENV", "production")],
            s("", "", false),
        ),
        (
            vec!["--repo", "web-app", "--env", "production"],
            vec![],
            s("web-app", "production", false),
        ),
        (
            vec!["--repo", "web-app"],
            vec![("SERAF_ENV", "production")],
            s("web-app", "production", false),
        ),
        // The CI platform's variables are not used.
        (
            vec![],
            vec![
                ("GITHUB_ACTIONS", "true"),
                ("GITHUB_REPOSITORY", "acme/other-app"),
            ],
            s("", "", true),
        ),
        (
            vec![],
            vec![
                ("BITBUCKET_BUILD_NUMBER", "1"),
                ("BITBUCKET_REPO_SLUG", "other-app"),
                ("BITBUCKET_DEPLOYMENT_ENVIRONMENT", "staging"),
            ],
            s("", "", true),
        ),
    ];
    for (n, (flags, vars, expected)) in cases.into_iter().enumerate() {
        let mut case = Case::job(&mock);
        for (k, v) in vars {
            case = case.set(k, v);
        }
        let mut args = flags;
        args.extend(GET);
        let r = case.run(&args);
        assert!(r.code == 0, "case {n}: {}", r.err);
        assert!(wire(&mock, n) == expected, "case {n}");
    }
}

#[test]
fn a_name_that_is_not_valid_is_refused_with_its_source_before_anything_is_sent() {
    let mock = Mock::start();
    let r = Case::job(&mock).run(&["--repo", "bad name", "get", "X"]);
    clean(&r);
    assert!(r.code == 64, "{}", r.err);
    assert!(
        r.err
            .starts_with("seraf: repository `bad name` (from flag --repo) is not valid: ")
    );
    let r = Case::job(&mock).set("SERAF_ENV", "-x").run(&["get", "X"]);
    assert!(r.code == 64, "{}", r.err);
    assert!(
        r.err
            .starts_with("seraf: environment `-x` (from variable SERAF_ENV) is not valid: ")
    );
    assert!(mock.connections() == 0);
}

// ---- what the server answers ----

fn answered(fail: Fail) -> (Ran, usize) {
    let mock = Mock::start();
    mock.fail(fail);
    // Retries that would cost nothing: an answer must still be asked for once.
    let mut case = Case::job(&mock);
    case.options.retry = RetryPolicy {
        delays: vec![Duration::ZERO, Duration::ZERO],
    };
    case.options.issuer_retry = Some(quick(Duration::from_secs(5)));
    let r = case.run(&GET);
    let n = mock.requests();
    (r, n)
}

#[test]
fn every_reason_has_its_text_and_exit_code_and_only_issuer_unavailable_is_asked_twice() {
    let rows: Vec<(Reason, u8, &str)> = vec![
        (
            Reason::BadToken,
            3,
            "the server did not accept this job's token: check SERAF_AUDIENCE; if it is right, an operator finds the reason in the serafd log",
        ),
        (
            Reason::TokenExpired,
            3,
            "the token in SERAF_ID_TOKEN is too old: request it right before this step",
        ),
        (
            Reason::NoTrust,
            3,
            "no policy lets this job in: run `seraf claims` in the job and give its output to an operator, who can add one with `serafd oidc trust add`",
        ),
        (
            Reason::ContextMismatch,
            3,
            "this job's token is for another repository or environment: remove --repo, --env, SERAF_REPO and SERAF_ENV, or correct them",
        ),
        (
            Reason::ContextDenied,
            3,
            "no access to this job's repository and environment: ask an operator to check the access rules of its job identity",
        ),
        (
            Reason::IssuerUnavailable,
            4,
            "the server cannot check tokens right now because it has no current keys of the issuer: try again in a few minutes, or ask an operator to look at `serafd status`",
        ),
        (
            Reason::TwoCredentials,
            1,
            "a request may carry a certificate or a job token, not both: update seraf",
        ),
        (
            Reason::NoCertificate,
            5,
            "this server does not accept job tokens: ask an operator to upgrade serafd to 0.6.0 or later",
        ),
        (
            Reason::NotFound,
            2,
            "variable `DB_PASSWORD` not found for this job's repository and environment: check the name with `seraf ls`",
        ),
        (
            Reason::TooManyRequests,
            4,
            "too many requests at once for this identity: run fewer jobs at the same time with this identity, or give each runner its own identity",
        ),
    ];
    for (reason, code, text) in rows {
        let (r, requests) = answered(Fail::reason(reason));
        failed(&r, code, text);
        let expected = if reason == Reason::IssuerUnavailable {
            2
        } else {
            1
        };
        assert!(
            requests == expected,
            "{reason:?} was asked {requests} times"
        );
    }
}

#[test]
fn too_many_requests_names_the_job_identity_only_if_the_name_is_valid() {
    let (r, _) = answered(Fail::reason(Reason::TooManyRequests).with_identity("web-deploy"));
    failed(
        &r,
        4,
        "too many requests at once for job identity `web-deploy`: run fewer jobs at the same time, or split them over several job identities",
    );
    for bad in ["bad name!", "", "a`b", &"x".repeat(300)] {
        let mut fail = Fail::reason(Reason::TooManyRequests);
        fail.identity = Some(bad.to_owned());
        let (r, _) = answered(fail);
        clean(&r);
        assert!(r.code == 4, "{bad:?}");
        assert!(
            r.err
                .starts_with("seraf: too many requests at once for this identity: "),
            "{bad:?}: {}",
            r.err
        );
    }
}

#[test]
fn a_token_shaped_identity_name_is_cut_from_the_message() {
    let (r, _) = answered(Fail::reason(Reason::TooManyRequests).with_identity("eyJabc.def.ghi"));
    clean(&r);
    assert!(
        r.code == 4 && r.err.contains("[token removed]"),
        "{}",
        r.err
    );
}

#[test]
fn an_old_server_is_exit_5_with_a_token_and_exit_3_with_a_certificate() {
    let mock = Mock::start();
    mock.fail(Fail::reason(Reason::NoCertificate));
    let dir = enrolled(&mock);
    let r = Case::empty().run(&["--config-dir", &dir_arg(dir.path()), "--repo", "web", "ls"]);
    failed(
        &r,
        3,
        "a client certificate is required: enroll this machine with `seraf enroll`",
    );
    let r = Case::job(&mock).run(&GET);
    assert!(r.code == 5, "{}", r.err);
}

#[test]
fn a_token_that_is_too_old_says_where_it_came_from() {
    let mock = Mock::start();
    mock.fail(Fail::reason(Reason::TokenExpired));
    let tmp = quiet_dir();
    let file = tmp.path().join("token");
    std::fs::write(&file, fake_token("f")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let r = Case::job(&mock)
        .without("SERAF_ID_TOKEN")
        .set("SERAF_ID_TOKEN_FILE", file.to_str().unwrap())
        .run(&GET);
    failed(
        &r,
        3,
        "the token in SERAF_ID_TOKEN_FILE is too old: request it right before this step",
    );
}

#[test]
fn a_reason_a_certificate_never_gets_keeps_its_text_with_a_certificate() {
    // Not-found and context-denied, with a certificate: the machine's words.
    let mock = Mock::start();
    mock.fail(Fail::reason(Reason::ContextDenied));
    let dir = enrolled(&mock);
    let r = Case::empty().run(&["--config-dir", &dir_arg(dir.path()), "--repo", "web", "ls"]);
    assert!(r.code == 3, "{}", r.err);
    assert!(
        r.err
            .contains("no access to repository `web` (no environment) for identity ")
    );
}

#[test]
fn an_unknown_reason_is_the_servers_text_cleaned() {
    let mut fail = Fail::reason(Reason::Internal);
    fail.reason = Some("brand-new".to_owned());
    fail.message = "odd\u{1b}[31m failure: eyJabc.def.ghi do this".to_owned();
    fail.code = tonic::Code::PermissionDenied;
    let (r, _) = answered(fail);
    clean(&r);
    assert!(r.code == 3, "{}", r.err);
    assert!(!r.err.chars().filter(|c| *c != '\n').any(char::is_control));
}

// ---- status ----

#[test]
fn status_with_a_token_says_who_and_until_when_and_leaves_out_the_certificate() {
    let mock = Mock::start();
    mock.set_job_status("web-app", "production", 1_797_786_000 + 900);
    let r = Case::job(&mock).run(&["status"]);
    clean(&r);
    assert!(r.code == 0, "{}", r.err);
    let expected = format!(
        "\
server:      {}
versions:    seraf {} (API seraf.v1, revision 1); serafd 0.6.0 (revision 1)
identity:    web-deploy (job, id 3f2a0b9e-5c6a-4d8e-9a51-7a3c2f1e4b6d)
signed in:   with this job's token (issuer github, valid until 2026-12-20 17:15 UTC)
context:     web-app, environment production (from the token)
rules:       repository web-app
",
        mock.server(),
        env!("CARGO_PKG_VERSION"),
    );
    assert!(r.out == expected, "{}", r.out);
    // No environment, and a status without the token's part.
    mock.set_job_status("web-app", "", 1_797_786_000 + 900);
    let r = Case::job(&mock).run(&["status"]);
    assert!(
        r.out
            .contains("context:     web-app, no environment (from the token)\n")
    );
}

#[test]
fn status_compares_what_was_named_with_the_token_after_the_report() {
    let mock = Mock::start();
    mock.set_job_status("web-app", "production", 1_797_786_000);
    let mismatch = "this job's token is for another repository or environment: remove --repo, --env, SERAF_REPO and SERAF_ENV, or correct them";
    for args in [
        vec!["--repo", "other-app", "status"],
        vec!["--env", "staging", "status"],
        vec!["--no-env", "status"],
    ] {
        let r = Case::job(&mock).run(&args);
        assert!(r.out.contains("signed in:"), "the report comes first");
        assert!(
            r.code == 3 && r.err == format!("seraf: {mismatch}\n"),
            "{args:?}: {}",
            r.err
        );
    }
    for args in [
        vec!["--repo", "web-app", "status"],
        vec!["--env", "production", "status"],
        vec!["--repo", "web-app", "--env", "production", "status"],
    ] {
        let r = Case::job(&mock).run(&args);
        assert!(r.code == 0, "{args:?}: {}", r.err);
    }
    // The same through the variables, and with a token that holds no environment.
    let r = Case::job(&mock)
        .set("SERAF_REPO", "other-app")
        .run(&["status"]);
    assert!(r.code == 3);
    mock.set_job_status("web-app", "", 1);
    let r = Case::job(&mock).run(&["--no-env", "status"]);
    assert!(r.code == 0, "{}", r.err);
    let r = Case::job(&mock).run(&["--env", "production", "status"]);
    assert!(r.code == 3);
}

#[test]
fn status_without_the_tokens_part_says_unknown() {
    let mock = Mock::start();
    let r = Case::job(&mock).run(&["status"]);
    // The mock's default status is a runner's: no token part.
    assert!(r.code == 0, "{}", r.err);
    assert!(
        r.out
            .contains("signed in:   unknown\ncontext:     unknown\n"),
        "{}",
        r.out
    );
    assert!(!r.out.contains("certificate:") && !r.out.contains("CA pins:"));
}

// ---- renew and unenroll never hold a token ----

#[test]
fn renew_and_unenroll_refuse_a_job_token() {
    let mock = Mock::start();
    let renew = "`seraf renew` is for enrolled machines: a job token needs no renewal";
    let unenroll =
        "`seraf unenroll` is for enrolled machines: a job token leaves nothing to remove";
    for (cmd, text) in [("renew", renew), ("unenroll", unenroll)] {
        let r = Case::job(&mock).run(&[cmd, "--auth", "job-token"]);
        failed(&r, 64, text);
        let r = Case::job(&mock).set("SERAF_AUTH", "job-token").run(&[cmd]);
        failed(&r, 64, text);
        // With variables only, and nothing enrolled: today's refusal, never a token.
        let r = Case::job(&mock).set("SERAF_AUDIENCE", "x").run(&[
            "--config-dir",
            "/nowhere/at/all",
            cmd,
        ]);
        clean(&r);
        assert!(r.code != 0 && r.requests_none(&mock));
    }
    assert!(mock.connections() == 0);
}

impl Ran {
    fn requests_none(&self, mock: &Mock) -> bool {
        mock.requests() == 0 && mock.connections() == 0
    }
}

// ---- SERAF_AUTH and --auth as options ----

#[test]
fn seraf_auth_must_be_exactly_a_method_and_is_not_repeated() {
    let mock = Mock::start();
    for value in [
        "Auto",
        "job_token",
        "token",
        " auto",
        "auto ",
        "certificate\n",
        "eyJabc.def.ghi",
    ] {
        let r = Case::job(&mock).set("SERAF_AUTH", value).run(&GET);
        failed(
            &r,
            64,
            "SERAF_AUTH is not valid: it must be `auto`, `certificate` or `job-token`",
        );
    }
    // Empty counts as not set, and the flag does not look at it.
    let r = Case::job(&mock).set("SERAF_AUTH", "").run(&GET);
    assert!(r.code == 0, "{}", r.err);
    let r = Case::job(&mock).set("SERAF_AUTH", "bogus").run(&[
        "get",
        "DB_PASSWORD",
        "--auth",
        "job-token",
    ]);
    assert!(r.code == 0, "{}", r.err);
    // `enroll`, `claims` and `ui` do not read it (here: the error is the missing --server).
    let r = Case::empty().set("SERAF_AUTH", "bogus").run(&["enroll"]);
    assert!(r.code == 64 && !r.err.contains("SERAF_AUTH"));
}

#[test]
fn auth_is_an_option_of_the_commands_that_sign_in_and_of_no_other() {
    let mock = Mock::start();
    for args in [
        vec![
            "enroll",
            "--server",
            "h",
            "--ca-pin",
            "sha256:x",
            "--auth",
            "job-token",
        ],
        vec!["ui", "--host", "h", "--auth", "job-token"],
        vec!["--auth", "job-token", "ls"],
        vec!["ls", "--auth", "token"],
        vec!["ls", "--auth"],
    ] {
        let r = Case::job(&mock).run(&args);
        assert!(r.code == 64 && r.out.is_empty(), "{args:?}: {}", r.err);
    }
    for cmd in [
        vec!["get", "X"],
        vec!["ls"],
        vec!["export"],
        vec!["status"],
        vec!["renew"],
        vec!["unenroll"],
        vec!["run", "--", "true"],
    ] {
        let mut args = cmd.clone();
        // Before the command after `--` for `run`.
        args.insert(1, "--help");
        let r = Case::empty().run(&args);
        assert!(r.code == 0, "{args:?}");
        assert!(
            r.out.contains("--auth <METHOD>")
                && r.out.contains(
                    "How to sign in: `auto` (the certificate if this machine is enrolled, otherwise the job token), `certificate` or `job-token` (overrides `SERAF_AUTH`)"
                ),
            "{cmd:?}"
        );
        assert!(
            !r.out.contains("possible values"),
            "the help lists values the text does not"
        );
    }
    for cmd in ["enroll", "ui"] {
        let r = Case::empty().run(&[cmd, "--help"]);
        assert!(r.code == 0 && !r.out.contains("--auth"), "{cmd}");
    }
}

#[test]
fn the_help_of_run_says_what_happens_to_the_token_variable() {
    let r = Case::empty().run(&["run", "--help"]);
    assert!(r.code == 0);
    assert!(
        r.out
            .contains("`SERAF_ID_TOKEN` is removed from the environment of CMD.")
    );
}

// ---- a pasted job token is cut out of every message ----

#[test]
fn a_pasted_job_token_is_cut_out_of_errors_and_usage_errors() {
    let mock = Mock::start();
    let pasted = fake_token("pasted");
    let cases: Vec<Vec<String>> = vec![
        vec!["get".into(), pasted.clone()],
        vec!["get".into(), "X".into(), "--version".into(), pasted.clone()],
        vec![
            "ls".into(),
            "--expiring".into(),
            "--within".into(),
            pasted.clone(),
        ],
        vec!["--repo".into(), pasted.clone(), "ls".into()],
        vec!["--env".into(), pasted.clone(), "ls".into()],
        vec!["ls".into(), "--auth".into(), pasted.clone()],
        vec![pasted.clone()],
        vec![
            "run".into(),
            "--only".into(),
            format!("A,{pasted}"),
            "--".into(),
            "true".into(),
        ],
        vec!["export".into(), "--prefix".into(), pasted.clone()],
        vec!["--config-dir".into(), pasted.clone(), "ls".into()],
    ];
    for args in cases {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let r = Case::job(&mock).run(&refs);
        assert!(
            !r.err.contains("eyJ") && !r.err.contains("fixturebody"),
            "{args:?}: {}",
            r.err
        );
    }
    // The variable that names the repository.
    let r = Case::job(&mock).set("SERAF_REPO", &pasted).run(&GET);
    assert!(!r.err.contains("eyJ"), "{}", r.err);
    let r = Case::job(&mock).set("SERAF_ENV", &pasted).run(&GET);
    assert!(!r.err.contains("eyJ"), "{}", r.err);
}

#[test]
fn an_answer_that_none_of_the_texts_covers_is_still_cleaned() {
    let mock = Mock::start();
    mock.answer(Answer::Fail(Fail {
        code: tonic::Code::Internal,
        reason: None,
        message: format!(
            "internal error: {} was seen: ask an operator",
            fake_token("x")
        ),
        identity: None,
        retry_after: None,
    }));
    let r = Case::job(&mock).run(&GET);
    clean(&r);
    assert!(
        r.code == 1 && r.err.contains("[token removed]"),
        "{}",
        r.err
    );
}

// ---- one retry after issuer-unavailable ----

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A pause of 20 to 40 ms and the given limit for the whole call.
fn quick(limit: Duration) -> IssuerRetry {
    IssuerRetry {
        pause_min: ms(20),
        pause_max: ms(40),
        limit,
    }
}

fn job_with(mock: &Mock, timings: IssuerRetry) -> Case {
    let mut case = Case::job(mock);
    case.options.issuer_retry = Some(timings);
    case
}

fn issuer_unavailable() -> Answer {
    Answer::Fail(Fail::reason(Reason::IssuerUnavailable))
}

const ISSUER_TEXT: &str = "the server cannot check tokens right now because it has no current keys of the issuer: try again in a few minutes, or ask an operator to look at `serafd status`";

#[test]
fn every_reading_command_of_a_job_asks_once_more_after_issuer_unavailable() {
    for (args, method) in [
        (GET.as_slice(), "GetVariable"),
        (["ls"].as_slice(), "ListVariableNames"),
        (["export"].as_slice(), "ListVariables"),
        (["status"].as_slice(), "GetStatus"),
    ] {
        let mock = Mock::start();
        mock.answer_next(&[issuer_unavailable()]);
        let r = job_with(&mock, quick(Duration::from_secs(5))).run(args);
        clean(&r);
        assert!(r.code == 0, "{args:?} got {}: {}", r.code, r.err);
        let seen = mock.seen();
        assert!(seen.len() == 2, "{args:?}: {} requests", seen.len());
        assert!(seen.iter().all(|s| s.method == method
            && s.token.as_deref() == Some(fake_token("one").as_str())
            && !s.client_cert));
        // The retry goes over a new connection, and the old one was closed by then.
        assert!(mock.connections() == 2, "{args:?}");
        assert!(mock.open_before() == [0, 0], "{args:?}");
    }
}

#[test]
fn a_second_issuer_unavailable_ends_as_before_and_there_is_no_third_try() {
    let mock = Mock::start();
    mock.fail(Fail::reason(Reason::IssuerUnavailable));
    let r = job_with(&mock, quick(Duration::from_secs(5))).run(&GET);
    failed(&r, 4, ISSUER_TEXT);
    assert!(mock.requests() == 2);
}

#[test]
fn an_issuer_unavailable_then_another_reason_ends_with_that_reason() {
    let mock = Mock::start();
    mock.answer_next(&[issuer_unavailable()]);
    mock.fail(Fail::reason(Reason::TokenExpired));
    let r = job_with(&mock, quick(Duration::from_secs(5))).run(&GET);
    failed(
        &r,
        3,
        "the token in SERAF_ID_TOKEN is too old: request it right before this step",
    );
    assert!(mock.requests() == 2);
}

#[test]
fn the_retry_waits_for_the_pause_first() {
    let mock = Mock::start();
    mock.answer_next(&[issuer_unavailable()]);
    let timings = IssuerRetry {
        pause_min: ms(300),
        pause_max: ms(400),
        limit: Duration::from_secs(5),
    };
    let started = std::time::Instant::now();
    let r = job_with(&mock, timings).run(&GET);
    assert!(r.code == 0, "{}", r.err);
    assert!(started.elapsed() >= ms(300), "{:?}", started.elapsed());
    assert!(mock.requests() == 2);
}

#[test]
fn a_machine_with_a_certificate_is_never_asked_twice() {
    let mock = Mock::start();
    let dir = enrolled(&mock);
    mock.fail(Fail::reason(Reason::IssuerUnavailable));
    let mut case = Case::empty();
    case.options.issuer_retry = Some(quick(Duration::from_secs(5)));
    let r = case.run(&[
        "--config-dir",
        dir.path().to_str().unwrap(),
        "--repo",
        "web",
        "get",
        "DB_PASSWORD",
    ]);
    assert!(r.code == 4, "{}", r.err);
    assert!(mock.requests() == 1);
}

#[test]
fn no_retry_when_less_time_is_left_than_the_pause() {
    let mock = Mock::start();
    mock.delay(ms(450));
    mock.answer_next(&[issuer_unavailable()]);
    let timings = IssuerRetry {
        pause_min: ms(200),
        pause_max: ms(250),
        limit: ms(600),
    };
    let r = job_with(&mock, timings).run(&GET);
    failed(&r, 4, ISSUER_TEXT);
    assert!(mock.requests() == 1);
}

#[test]
fn a_slow_retry_ends_at_the_limit_of_the_whole_call() {
    let mock = Mock::start();
    mock.delay(ms(2000));
    mock.answer_next(&[issuer_unavailable()]);
    // Without the limit, the two tries alone would take 4 s.
    let limit = ms(2500);
    let started = std::time::Instant::now();
    let r = job_with(&mock, quick(limit)).run(&GET);
    let took = started.elapsed();
    assert!(r.code == 4, "{}", r.err);
    assert!(r.err.contains("no answer from"), "{}", r.err);
    assert!(mock.requests() == 2);
    // Connecting is not part of the limit; 1.2 s is room for it on a busy machine, and still
    // well below the 4 s that two whole tries take.
    assert!(took < limit + ms(1200), "took {took:?}");
}

// ---- the server speaks first ----

fn failures_to_connect(delays: usize) -> RetryPolicy {
    RetryPolicy {
        delays: vec![ms(10); delays],
    }
}

const CLOSED_TEXT: &str = "closed the connection before answering: it has no free place for connections now, or it is restarting. Try again in a minute; if it keeps happening, ask an operator to look in the serafd log for \"dropped a connection from\"";

/// A job and a machine with a certificate, both reading `DB_PASSWORD`.
fn both_kinds(mock: &Mock, dir: &Path) -> [(Case, Vec<String>); 2] {
    let get = GET.map(str::to_owned).to_vec();
    let mut machine = vec![
        "--config-dir".to_owned(),
        dir_arg(dir),
        "--repo".to_owned(),
        "web".to_owned(),
    ];
    machine.extend(get.clone());
    [(Case::job(mock), get), (Case::empty(), machine)]
}

fn run_with(case: &Case, args: &[String]) -> Ran {
    case.run(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

#[test]
fn nothing_is_sent_until_the_server_speaks_however_long_that_takes() {
    let mock = Mock::start();
    let dir = enrolled(&mock);
    for (case, args) in both_kinds(&mock, dir.path()) {
        mock.next_places(&[Place::After(ms(700))]);
        let r = run_with(&case, &args);
        assert!(r.code == 0 && r.out == VALUE, "got {}: {}", r.code, r.err);
    }
    assert!(mock.early() == 0, "a request was sent without a place");
    assert!(mock.connections() == 2 && mock.requests() == 2);
}

#[test]
fn a_connection_closed_before_the_server_speaks_is_made_again() {
    let mock = Mock::start();
    let dir = enrolled(&mock);
    for (mut case, args) in both_kinds(&mock, dir.path()) {
        // The first closes late: a short silence is not yet an accepted connection.
        mock.next_places(&[Place::Never(ms(400)), Place::Never(Duration::ZERO)]);
        case.options.retry = failures_to_connect(2);
        let r = run_with(&case, &args);
        assert!(r.code == 0 && r.out == VALUE, "got {}: {}", r.code, r.err);
    }
    assert!(mock.early() == 0);
    assert!(mock.connections() == 6 && mock.requests() == 2);
}

#[test]
fn a_server_that_always_closes_before_it_speaks_is_tried_three_times_and_named() {
    let mock = Mock::start();
    let dir = enrolled(&mock);
    for (mut case, args) in both_kinds(&mock, dir.path()) {
        mock.next_places(&[Place::Never(ms(50)); 3]);
        case.options.retry = failures_to_connect(2);
        let r = run_with(&case, &args);
        assert!(r.code == 4 && r.out.is_empty());
        assert!(
            r.err
                .trim_end()
                .ends_with(&format!("the server at {} {CLOSED_TEXT}", mock.server())),
            "{}",
            r.err
        );
    }
    assert!(mock.connections() == 6 && mock.requests() == 0 && mock.early() == 0);
}

/// Enrollment too: its one-time token goes nowhere until the server speaks. The mock has no
/// enrollment service, so what gets through is answered with an error and never sent twice.
#[test]
fn an_enrollment_waits_for_the_server_and_connects_again_like_the_others() {
    let mock = Mock::start();
    let pin = mock.pin();
    let target = Target {
        server: ServerAddr::parse(&mock.server()).unwrap(),
        config_path: "client.toml".into(),
        ca_path: "ca.pem".into(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let connect = || {
        let (link, _) = Link::enrollment(target.clone(), mock.ca_pin(), &pin).unwrap();
        runtime.block_on(async {
            let policy = failures_to_connect(2);
            let session = link.connect(&policy, CallInfo::default()).await?;
            session.enroll(EnrollRequest::default()).await
        })
    };
    mock.next_places(&[Place::Never(ms(400)), Place::After(ms(400))]);
    let answered = connect().unwrap_err();
    assert!(!answered.message.contains(CLOSED_TEXT), "{answered:?}");
    assert!(mock.connections() == 2 && mock.early() == 0);

    mock.next_places(&[Place::Never(ms(20)); 3]);
    let closed = connect().unwrap_err();
    assert!(
        closed.code == 4 && closed.message.ends_with(CLOSED_TEXT),
        "{closed:?}"
    );
    assert!(mock.connections() == 5 && mock.early() == 0);
}

#[test]
fn a_server_that_says_nothing_for_ten_seconds_is_no_answer() {
    let mock = Mock::start();
    mock.next_places(&[Place::After(Duration::from_secs(12))]);
    let r = Case::job(&mock).run(&GET);
    assert!(r.code == 4 && r.err.contains("within 10 s"), "{}", r.err);
    assert!(mock.requests() == 0 && mock.early() == 0);
}

#[test]
fn the_new_connection_of_the_retry_may_wait_for_a_place_too() {
    let mock = Mock::start();
    mock.answer_next(&[issuer_unavailable()]);
    mock.next_places(&[
        Place::After(Duration::ZERO),
        Place::Never(ms(300)),
        Place::After(ms(300)),
    ]);
    let mut case = job_with(&mock, quick(Duration::from_secs(5)));
    case.options.retry = failures_to_connect(2);
    let r = case.run(&GET);
    assert!(r.code == 0 && r.out == VALUE, "got {}: {}", r.code, r.err);
    assert!(mock.connections() == 3 && mock.requests() == 2);
}

#[test]
fn without_a_new_connection_the_first_answer_stands() {
    let mock = Mock::start();
    mock.answer_next(&[issuer_unavailable()]);
    mock.next_places(&[Place::After(Duration::ZERO), Place::Never(ms(20))]);
    let r = job_with(&mock, quick(Duration::from_secs(5))).run(&GET);
    failed(&r, 4, ISSUER_TEXT);
    assert!(mock.connections() == 2 && mock.requests() == 1);
}

#[test]
fn the_limit_of_the_whole_call_also_ends_the_wait_for_a_new_connection() {
    let mock = Mock::start();
    mock.answer_next(&[issuer_unavailable()]);
    mock.next_places(&[
        Place::After(Duration::ZERO),
        Place::After(Duration::from_secs(8)),
    ]);
    let started = std::time::Instant::now();
    let r = job_with(&mock, quick(ms(1000))).run(&GET);
    let took = started.elapsed();
    failed(&r, 4, ISSUER_TEXT);
    assert!(mock.requests() == 1);
    assert!(took < Duration::from_secs(5), "took {took:?}");
}

/// The new connection of the retry passes the same checks as the first: a server with a
/// certificate from another CA gets no token, and the person hears about it. (A wrong name
/// cannot be tried here: every certificate names the loopback addresses.)
#[test]
fn the_new_connection_of_the_retry_is_checked_like_the_first() {
    for bundle in [false, true] {
        let mock = Mock::start();
        let dir = enrolled(&mock);
        let mut case = job_with(&mock, quick(Duration::from_secs(5)));
        case.options.retry = failures_to_connect(2);
        let mut args = vec![];
        if bundle {
            // Without a pin, `ca.pem` of the enrolled machine is what the job trusts.
            case = case
                .without("SERAF_CA_PIN")
                .without("SERAF_SERVER")
                .set("SERAF_AUTH", "job-token");
            args = vec!["--config-dir".to_owned(), dir_arg(dir.path())];
        }
        args.extend(GET.map(str::to_owned));
        mock.answer_next(&[issuer_unavailable()]);
        mock.delay(ms(300));
        let r = std::thread::scope(|scope| {
            let run = scope.spawn(|| run_with(&case, &args));
            let started = std::time::Instant::now();
            while mock.requests() == 0 && started.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(ms(2));
            }
            mock.present(&new_ca(), &[HOST]);
            run.join().unwrap()
        });
        let what = format!("bundle {bundle}: {}", r.err);
        assert!(r.code == 1 && r.out.is_empty(), "{what}");
        assert!(!r.err.contains(ISSUER_TEXT), "{what}");
        // Refused at once: not tried again, and no second request.
        assert!(mock.connections() == 2 && mock.handshakes() == 1, "{what}");
        assert!(mock.requests() == 1, "{what}");
    }
}
