//! The request to GitHub against a mock GitHub in this process.
//!
//! The mock listens on loopback with a certificate from a test CA. The test client
//! differs from the real one in two things only: TCP goes to the mock's address, and the
//! test CA is one more root. The URL check, the name check and everything else are the
//! real code, so the URL names a host like GitHub's own, `run-actions-1-azure-eastus.actions.githubusercontent.com`.

#![allow(clippy::too_many_lines)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::version::{TLS12, TLS13};
use rustls::{CertificateError, RootCertStore, SupportedProtocolVersion};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use seraf_pki::{Ca, PkiError, ServerRole};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::*;
use crate::credentials::testing::{at, issue, new_ca, now_secs, write_dir};
use crate::tls;

const HOST: &str = "run-actions-1-azure-eastus.actions.githubusercontent.com";
const PATH: &str = "/_apis/distributedtask/hubs/Actions/plans/p1/jobs/j1/idtoken";
const REQUEST_TOKEN: &str = "req-token-SECRET-123";
const GOOD_TOKEN: &str = "eyJhbGciOi.eyJzdWIiOi.c2ln";

fn url() -> GithubUrl {
    GithubUrl::parse(&format!("https://{HOST}{PATH}?api-version=2.0"))
        .unwrap()
        .with_audience("seraf")
}

/// No pauses, so retries cost nothing.
fn fast(delays: usize) -> RetryPolicy {
    RetryPolicy {
        delays: vec![Duration::from_millis(1); delays],
    }
}

const LIMITS: Limits = Limits {
    connect: Duration::from_secs(5),
    exchange: Duration::from_secs(5),
};

/// One scripted answer: the bytes, then a pause before the connection is closed.
#[derive(Clone)]
struct Reply {
    bytes: Vec<u8>,
    hold: Duration,
}

fn raw(bytes: &[u8]) -> Reply {
    Reply {
        bytes: bytes.to_vec(),
        hold: Duration::ZERO,
    }
}

/// No answer at all: the connection is dropped after the request, without a TLS close.
fn lost() -> Reply {
    raw(b"")
}

fn status(code: u16) -> Reply {
    raw(format!("HTTP/1.1 {code} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
}

fn ok(body: &str) -> Reply {
    raw(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
}

fn good_json() -> String {
    format!(r#"{{"count":1,"value":"{GOOD_TOKEN}"}}"#)
}

/// What GitHub sends: a declared length, and a further field next to `value`.
fn good() -> Reply {
    ok(&good_json())
}

/// The same answer in chunked encoding, split in the middle of the token.
fn good_chunked() -> Reply {
    let body = good_json();
    let (a, b) = body.split_at(body.len() / 2);
    raw(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
            a.len(),
            b.len()
        )
        .as_bytes(),
    )
}

struct Mock {
    addr: SocketAddr,
    /// The CA of the mock's certificate: the root the test client adds.
    root: CertificateDer<'static>,
    heads: Arc<Mutex<Vec<String>>>,
    /// Every TCP connection, also one whose handshake failed.
    connections: Arc<AtomicUsize>,
}

impl Mock {
    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}

fn server_config(
    ca: &Ca,
    name: &str,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    let name = ServerName::try_from(name.to_owned()).unwrap();
    let creds = ca
        .issue_server(ServerRole::Grpc, &[name], UnixTime::now())
        .unwrap();
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(creds.chain.clone(), creds.private_key())
            .unwrap(),
    )
}

/// Starts a mock GitHub. The nth request gets the nth reply, the last one repeats.
async fn start(
    config: Arc<ServerConfig>,
    root: CertificateDer<'static>,
    replies: Vec<Reply>,
) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let heads = Arc::new(Mutex::new(Vec::<String>::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let acceptor = TlsAcceptor::from(config);
    let (log, count) = (Arc::clone(&heads), Arc::clone(&connections));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let (acceptor, log, replies) = (acceptor.clone(), Arc::clone(&log), replies.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::new();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let mut chunk = [0_u8; 1024];
                    match tls.read(&mut chunk).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let reply = {
                    let mut log = log.lock().unwrap();
                    log.push(String::from_utf8_lossy(&buf).into_owned());
                    replies[(log.len() - 1).min(replies.len() - 1)].clone()
                };
                if reply.bytes.is_empty() {
                    // Dropped, not shut down: the client sees the connection end.
                    return;
                }
                if tls.write_all(&reply.bytes).await.is_err() {
                    return;
                }
                let _ = tls.flush().await;
                tokio::time::sleep(reply.hold).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Mock {
        addr,
        root,
        heads,
        connections,
    }
}

/// A mock with a good certificate for [`HOST`] from a fresh test CA.
async fn mock(replies: Vec<Reply>) -> Mock {
    mock_with(&[&TLS13, &TLS12], replies).await
}

async fn mock_with(versions: &[&'static SupportedProtocolVersion], replies: Vec<Reply>) -> Mock {
    let ca = new_ca(now_secs());
    let config = server_config(&ca, HOST, versions);
    start(config, ca.certificate().der().clone(), replies).await
}

async fn get(mock: &Mock, policy: &RetryPolicy) -> Result<JobToken, FetchError> {
    get_with(mock, LIMITS, policy).await
}

async fn get_with(
    mock: &Mock,
    limits: Limits,
    policy: &RetryPolicy,
) -> Result<JobToken, FetchError> {
    Client::for_tests(mock.addr, mock.root.clone(), limits)
        .fetch(&url(), REQUEST_TOKEN, policy)
        .await
}

fn err(r: Result<JobToken, FetchError>) -> FetchError {
    r.err().expect("the request should fail")
}

// ---- the URL ----

#[test]
fn a_github_url_is_accepted_and_normalised() {
    let u =
        GithubUrl::parse("https://pipelines.Actions.GitHubUserContent.com/a/b?x=1&y=2").unwrap();
    assert!(u.host() == "pipelines.actions.githubusercontent.com");
    assert!(u.path_and_query() == "/a/b?x=1&y=2");
    assert!(
        GithubUrl::parse("HTTPS://a.actions.githubusercontent.com")
            .unwrap()
            .path_and_query()
            == "/"
    );
    assert!(
        GithubUrl::parse("https://a.actions.githubusercontent.com?x=1")
            .unwrap()
            .path_and_query()
            == "/?x=1"
    );
    assert!(GithubUrl::parse("https://a.b.actions.githubusercontent.com:443/p").is_ok());
    assert!(format!("{u:?}") == "GithubUrl(pipelines.actions.githubusercontent.com)");
}

fn suffix(host: &str) -> UrlError {
    UrlError::Suffix(host.to_owned())
}

#[test]
fn urls_that_could_send_the_token_elsewhere_are_refused() {
    let cases: &[(&str, UrlError)] = &[
        ("", UrlError::Form),
        ("https://a.actions.githubusercontent.com/ x", UrlError::Form),
        (
            "https://a.actions.githubusercontent.com/\u{e9}",
            UrlError::Form,
        ),
        ("http://a.actions.githubusercontent.com/", UrlError::Scheme),
        ("ftp://a.actions.githubusercontent.com/", UrlError::Scheme),
        ("//a.actions.githubusercontent.com/", UrlError::Scheme),
        (
            "https://a.actions.githubusercontent.com:8443/",
            UrlError::Port,
        ),
        ("https://a.actions.githubusercontent.com:/", UrlError::Port),
        (
            "https://a.actions.githubusercontent.com:0443/",
            UrlError::Port,
        ),
        (
            "https://user@a.actions.githubusercontent.com/",
            UrlError::UserInfo,
        ),
        (
            "https://a.actions.githubusercontent.com@evil.example/",
            UrlError::UserInfo,
        ),
        (
            "https://a.actions.githubusercontent.com\\@evil.example/",
            UrlError::Backslash,
        ),
        (
            "https://a.actions.githubusercontent.com/a\\b",
            UrlError::Backslash,
        ),
        (
            "https://a.actions.githubusercontent.com/#x",
            UrlError::Fragment,
        ),
        // The first dot of the suffix.
        (
            "https://evilactions.githubusercontent.com/",
            suffix("evilactions.githubusercontent.com"),
        ),
        (
            "https://actions.githubusercontent.com/",
            suffix("actions.githubusercontent.com"),
        ),
        (".actions.githubusercontent.com", UrlError::Scheme),
        ("https://.actions.githubusercontent.com/", UrlError::Host),
        (
            "https://A.actions.githubusercontent.com.evil.example/p?q=1",
            suffix("a.actions.githubusercontent.com.evil.example"),
        ),
        (
            "https://a.actions.githubusercontent.org/",
            suffix("a.actions.githubusercontent.org"),
        ),
        ("https://a..actions.githubusercontent.com/", UrlError::Host),
        ("https://-a.actions.githubusercontent.com/", UrlError::Host),
        ("https://a_b.actions.githubusercontent.com/", UrlError::Host),
        ("https://[::1]/", UrlError::Port),
        ("https://127.0.0.1/", suffix("127.0.0.1")),
    ];
    for (text, want) in cases {
        assert!(
            GithubUrl::parse(text).err().as_ref() == Some(want),
            "{text:?}"
        );
    }
}

/// The address comes from the job's environment, and a message names its host.
#[test]
fn a_host_that_is_not_safe_to_print_is_never_handed_on() {
    for bad in [
        "ho\x1b[31mst.example",
        "ho\nst.example",
        "ho\0st.example",
        "ho\u{202e}st.example",
        "h%1b.example",
        "h`x`.example",
        "h\"x.example",
    ] {
        let e = GithubUrl::parse(&format!("https://{bad}/")).err().unwrap();
        assert!(matches!(e, UrlError::Form | UrlError::Host), "{bad:?}");
    }
    // 253 characters in labels of at most 63 are the most a message can show.
    let longest = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(61));
    assert!(longest.len() == 253);
    let parse = |host: &str| GithubUrl::parse(&format!("https://{host}/")).err();
    assert!(parse(&longest) == Some(suffix(&longest)));
    assert!(parse(&format!("{longest}b")) == Some(UrlError::Host));
    assert!(parse(&format!("{}.example", "a".repeat(64))) == Some(UrlError::Host));
}

#[test]
fn the_url_may_have_2048_bytes_and_not_more() {
    let base = "https://a.actions.githubusercontent.com/";
    let at_limit = format!("{base}{}", "p".repeat(MAX_URL_LEN - base.len()));
    assert!(at_limit.len() == MAX_URL_LEN);
    assert!(GithubUrl::parse(&at_limit).is_ok());
    assert!(GithubUrl::parse(&format!("{at_limit}p")).err() == Some(UrlError::Form));
}

#[test]
fn the_audience_is_appended_and_percent_encoded() {
    let with_query =
        GithubUrl::parse("https://a.actions.githubusercontent.com/p?api-version=2.0").unwrap();
    assert!(
        with_query.with_audience("seraf").path_and_query() == "/p?api-version=2.0&audience=seraf"
    );
    let without = GithubUrl::parse("https://a.actions.githubusercontent.com/p").unwrap();
    assert!(without.with_audience("seraf").path_and_query() == "/p?audience=seraf");
    let encoded = without.with_audience("https://x.example/a b&c=d#e~._-\u{e9}");
    assert!(
        encoded.path_and_query()
            == "/p?audience=https%3A%2F%2Fx.example%2Fa%20b%26c%3Dd%23e~._-%C3%A9"
    );
    assert!(without.with_audience("").path_and_query() == "/p?audience=");
}

// ---- the request ----

#[tokio::test]
async fn a_good_answer_gives_the_token_and_the_request_has_the_expected_headers() {
    let m = mock(vec![good()]).await;
    let token = get(&m, &fast(2)).await.unwrap();
    assert!(token.expose() == GOOD_TOKEN);
    let heads = m.heads();
    assert!(heads.len() == 1);
    let mut lines = heads[0].split("\r\n");
    assert!(
        lines.next()
            == Some(&*format!(
                "GET {PATH}?api-version=2.0&audience=seraf HTTP/1.1"
            ))
    );
    let mut names: Vec<String> = Vec::new();
    for line in lines.take_while(|l| !l.is_empty()) {
        let (name, value) = line.split_once(": ").unwrap();
        let name = name.to_ascii_lowercase();
        match name.as_str() {
            "host" => assert!(value == HOST),
            "authorization" => assert!(value == format!("Bearer {REQUEST_TOKEN}")),
            "accept" => assert!(value == "application/json"),
            "user-agent" => assert!(value == concat!("seraf/", env!("CARGO_PKG_VERSION"))),
            _ => {}
        }
        names.push(name);
    }
    names.sort();
    assert!(
        names == ["accept", "authorization", "host", "user-agent"],
        "{names:?}"
    );
}

#[test]
fn the_request_token_is_marked_sensitive() {
    let r = request(&url(), REQUEST_TOKEN).unwrap();
    assert!(r.headers()[AUTHORIZATION].is_sensitive());
    assert!(!r.headers()[ACCEPT].is_sensitive());
    // Not a header value: refused, not sent.
    assert!(request(&url(), "bad\ntoken").err() == Some(FetchError::RequestTokenUnusable));
}

#[tokio::test]
async fn a_tls12_only_server_is_accepted() {
    let m = mock_with(&[&TLS12], vec![good()]).await;
    assert!(get(&m, &fast(0)).await.unwrap().expose() == GOOD_TOKEN);
}

#[tokio::test]
async fn a_tls13_only_server_is_accepted() {
    let m = mock_with(&[&TLS13], vec![good()]).await;
    assert!(get(&m, &fast(0)).await.unwrap().expose() == GOOD_TOKEN);
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let reply =
        raw(b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n");
    let m = mock(vec![reply, good()]).await;
    assert!(err(get(&m, &fast(2)).await) == FetchError::Status(302));
    assert!(m.heads().len() == 1, "no second request, to anywhere");
    assert!(m.connections.load(Ordering::SeqCst) == 1);
}

#[tokio::test]
async fn answers_that_cannot_change_are_not_retried() {
    for code in [401, 403, 404, 400] {
        let m = mock(vec![status(code), good()]).await;
        assert!(err(get(&m, &fast(2)).await) == FetchError::Status(code));
        assert!(m.heads().len() == 1, "{code}");
    }
}

#[tokio::test]
async fn busy_and_broken_answers_are_retried_until_one_works() {
    let m = mock(vec![status(429), status(500), good()]).await;
    assert!(get(&m, &fast(2)).await.unwrap().expose() == GOOD_TOKEN);
    assert!(m.heads().len() == 3);
    let m = mock(vec![status(503), good()]).await;
    assert!(get(&m, &fast(2)).await.is_ok());
}

#[tokio::test]
async fn there_are_at_most_three_tries() {
    let m = mock(vec![status(500)]).await;
    // A policy with more pauses does not give more tries.
    assert!(err(get(&m, &fast(5)).await) == FetchError::Status(500));
    assert!(m.heads().len() == MAX_TRIES);
    // The policy's own pauses count, too.
    let m = mock(vec![status(500)]).await;
    assert!(err(get(&m, &fast(1)).await) == FetchError::Status(500));
    assert!(m.heads().len() == 2);
    let m = mock(vec![status(500)]).await;
    assert!(err(get(&m, &RetryPolicy::none()).await) == FetchError::Status(500));
    assert!(m.heads().len() == 1);
}

#[tokio::test]
async fn no_connection_is_retried_and_ends_as_connect_failed() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let ca = new_ca(now_secs());
    let r = Client::for_tests(addr, ca.certificate().der().clone(), LIMITS)
        .fetch(&url(), REQUEST_TOKEN, &fast(2))
        .await;
    assert!(err(r) == FetchError::ConnectFailed);
}

// ---- the answer ----

fn json_of_len(len: usize) -> String {
    let base = format!(r#"{{"value":"{GOOD_TOKEN}"}}"#);
    format!("{base}{}", " ".repeat(len - base.len()))
}

#[tokio::test]
async fn the_body_limit_is_16_kib() {
    let m = mock(vec![ok(&json_of_len(BODY_LIMIT))]).await;
    assert!(get(&m, &fast(0)).await.is_ok());
    let m = mock(vec![ok(&json_of_len(BODY_LIMIT + 1))]).await;
    assert!(err(get(&m, &fast(0)).await) == FetchError::TooLarge);
}

#[tokio::test]
async fn a_declared_size_over_the_limit_is_refused_before_the_body() {
    // Only a few bytes follow: the size alone decides, not a cut body.
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{{",
        BODY_LIMIT + 1
    );
    let m = mock(vec![raw(head.as_bytes())]).await;
    assert!(err(get(&m, &fast(0)).await) == FetchError::TooLarge);
}

#[tokio::test]
async fn a_body_without_a_declared_size_is_limited_too() {
    let data = "x".repeat(BODY_LIMIT + 1000);
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let body = format!("{head}{:x}\r\n{data}\r\n0\r\n\r\n", data.len());
    let m = mock(vec![raw(body.as_bytes())]).await;
    assert!(err(get(&m, &fast(0)).await) == FetchError::TooLarge);
}

#[tokio::test]
async fn a_cut_body_is_refused() {
    let cut = raw(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"value\":");
    let m = mock(vec![cut.clone()]).await;
    assert!(err(get(&m, &fast(2)).await) == FetchError::CutOff);
    assert!(m.heads().len() == MAX_TRIES, "a cut body is tried again");
    let m = mock(vec![cut, good()]).await;
    assert!(get(&m, &fast(2)).await.is_ok());
}

#[tokio::test]
async fn a_connection_lost_before_the_status_line_is_tried_again() {
    // Dropped after the request: ends as no connection, and the third try works.
    let m = mock(vec![lost()]).await;
    assert!(err(get(&m, &fast(2)).await) == FetchError::ConnectFailed);
    assert!(m.heads().len() == MAX_TRIES);
    let m = mock(vec![lost(), lost(), good()]).await;
    assert!(get(&m, &fast(2)).await.is_ok());
    // Closed during the handshake: a plain I/O failure, not a TLS verdict.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            drop(tcp);
        }
    });
    let ca = new_ca(now_secs());
    let r = Client::for_tests(addr, ca.certificate().der().clone(), LIMITS)
        .fetch(&url(), REQUEST_TOKEN, &fast(2))
        .await;
    assert!(err(r) == FetchError::ConnectFailed);
    assert!(count.load(Ordering::SeqCst) == MAX_TRIES);
}

#[tokio::test]
async fn both_encodings_of_the_real_answer_are_read() {
    let m = mock(vec![good_chunked()]).await;
    assert!(get(&m, &fast(0)).await.unwrap().expose() == GOOD_TOKEN);
    let m = mock(vec![good()]).await;
    assert!(get(&m, &fast(0)).await.unwrap().expose() == GOOD_TOKEN);
}

#[tokio::test]
async fn a_slow_body_runs_into_the_time_limit_on_every_try() {
    let mut slow = raw(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{");
    slow.hold = Duration::from_secs(30);
    let m = mock(vec![slow]).await;
    let limits = Limits {
        connect: Duration::from_secs(5),
        exchange: Duration::from_millis(150),
    };
    assert!(err(get_with(&m, limits, &fast(2)).await) == FetchError::Timeout);
    assert!(m.heads().len() == MAX_TRIES);
}

#[tokio::test]
async fn an_oversized_head_is_refused() {
    let pad = "a".repeat(HEAD_LIMIT + 100);
    let head = format!("HTTP/1.1 200 OK\r\nX-Pad: {pad}\r\nContent-Length: 2\r\n\r\n{{}}");
    let m = mock(vec![raw(head.as_bytes())]).await;
    assert!(err(get(&m, &fast(0)).await) == FetchError::TooLarge);
}

#[tokio::test]
async fn something_that_is_not_http_is_refused() {
    let m = mock(vec![raw(b"hello\r\n\r\n")]).await;
    assert!(err(get(&m, &fast(2)).await) == FetchError::NotHttp);
    assert!(m.heads().len() == 1);
}

#[tokio::test]
async fn a_value_that_is_not_one_plain_token_is_refused() {
    let big = format!("{}.b.c", "a".repeat(8192));
    let not_json = [
        "{}".to_owned(),
        "not json".to_owned(),
        r#"{"value":1}"#.to_owned(),
        r#"{"value":null}"#.to_owned(),
        // An escape: the borrowed text cannot hold it.
        r#"{"value":"a\u002eb.c"}"#.to_owned(),
        r#"{"value":"a.b\n.c"}"#.to_owned(),
        // Repeated.
        r#"{"value":"a.b.c","value":"d.e.f"}"#.to_owned(),
        r#"{"value":"a.b.c"} {}"#.to_owned(),
    ];
    let malformed = [
        r#"{"value":""}"#.to_owned(),
        r#"{"value":"not a token"}"#.to_owned(),
        r#"{"value":"a.b"}"#.to_owned(),
    ];
    let too_long = [format!(r#"{{"value":"{big}"}}"#)];
    let groups = [
        (FetchError::NotJson, &not_json[..]),
        (FetchError::TokenMalformed, &malformed[..]),
        (FetchError::TokenTooLong, &too_long[..]),
    ];
    for (want, bodies) in groups {
        for body in bodies {
            let m = mock(vec![ok(body)]).await;
            assert!(err(get(&m, &fast(2)).await) == want, "{body:.60}");
            assert!(m.heads().len() == 1, "no retry for an answer: {body:.60}");
        }
    }
    // The largest token that is accepted, and one with spaces around it.
    let largest = format!("{}.b.c", "a".repeat(8192 - 4));
    let m = mock(vec![ok(&format!(r#"{{"value":"{largest}"}}"#))]).await;
    assert!(get(&m, &fast(0)).await.unwrap().expose() == largest);
    let m = mock(vec![ok(
        r#"{"value":" a.b.c\t"}"#.replace("\\t", " ").as_str(),
    )])
    .await;
    assert!(get(&m, &fast(0)).await.unwrap().expose() == "a.b.c");
}

// ---- certificates ----

#[tokio::test]
async fn a_certificate_for_another_name_is_refused_and_nothing_is_sent() {
    let ca = new_ca(now_secs());
    let config = server_config(
        &ca,
        "other.actions.githubusercontent.com",
        &[&TLS13, &TLS12],
    );
    let m = start(config, ca.certificate().der().clone(), vec![good()]).await;
    assert!(err(get(&m, &fast(2)).await) == FetchError::CertificateRefused);
    assert!(m.heads().is_empty(), "the request token was not sent");
    assert!(m.connections.load(Ordering::SeqCst) == 1, "no retry");
}

#[tokio::test]
async fn a_certificate_from_an_untrusted_ca_is_refused_and_nothing_is_sent() {
    let ca = new_ca(now_secs());
    let config = server_config(&ca, HOST, &[&TLS13, &TLS12]);
    // The client trusts another test CA, not this one.
    let other = new_ca(now_secs());
    let m = start(config, other.certificate().der().clone(), vec![good()]).await;
    assert!(err(get(&m, &fast(2)).await) == FetchError::CertificateRefused);
    assert!(m.heads().is_empty());
}

#[tokio::test]
async fn a_server_that_is_not_tls_fails_the_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        }
    });
    let ca = new_ca(now_secs());
    let r = Client::for_tests(addr, ca.certificate().der().clone(), LIMITS)
        .fetch(&url(), REQUEST_TOKEN, &fast(0))
        .await;
    assert!(err(r) == FetchError::TlsFailed);
}

// ---- what the errors show ----

/// A text that no error may ever show.
const SENTINEL: &str = "SENTINEL";

/// Every variant, listed through an exhaustive match so that a new one cannot be missed.
fn all_variants() -> Vec<FetchError> {
    let all = vec![
        FetchError::DnsFailed,
        FetchError::ConnectFailed,
        FetchError::Timeout,
        FetchError::CertificateRefused,
        FetchError::TlsFailed,
        FetchError::Status(403),
        FetchError::NotHttp,
        FetchError::CutOff,
        FetchError::TooLarge,
        FetchError::NotJson,
        FetchError::TokenTooLong,
        FetchError::TokenMalformed,
        FetchError::RequestTokenUnusable,
        FetchError::ConfigRefused,
    ];
    for e in &all {
        match e {
            FetchError::DnsFailed
            | FetchError::ConnectFailed
            | FetchError::Timeout
            | FetchError::CertificateRefused
            | FetchError::TlsFailed
            | FetchError::Status(_)
            | FetchError::NotHttp
            | FetchError::CutOff
            | FetchError::TooLarge
            | FetchError::NotJson
            | FetchError::TokenTooLong
            | FetchError::TokenMalformed
            | FetchError::RequestTokenUnusable
            | FetchError::ConfigRefused => {}
        }
    }
    all
}

fn shows(e: FetchError) -> String {
    format!("{e:?} | {e} | {}", e.reason())
}

#[tokio::test]
async fn no_error_shows_the_request_token_the_job_token_the_path_the_query_or_the_answer() {
    let request_token = format!("req-{SENTINEL}-token");
    let secret_url = GithubUrl::parse(&format!(
        "https://{HOST}/{SENTINEL}path/{SENTINEL}more?{SENTINEL}query=1"
    ))
    .unwrap();
    let junk = format!("{SENTINEL}junk\r\n\r\n");
    let long = format!("{SENTINEL}{}.b.c", "a".repeat(8192));
    let bodies = [
        format!(r#"{{"value":"{SENTINEL}job.x y.z"}}"#),
        format!(r#"{{"value":"{long}"}}"#),
        format!("{SENTINEL} not json"),
        format!(r#"{{"value":"{SENTINEL}\u002e.b.c"}}"#),
    ];
    let mut replies = vec![
        status(403),
        status(500),
        raw(junk.as_bytes()),
        lost(),
        raw(format!("HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{SENTINEL}").as_bytes()),
    ];
    replies.extend(bodies.iter().map(|b| ok(b)));
    let mut errors = all_variants();
    for reply in replies {
        let m = mock(vec![reply]).await;
        let client = Client::for_tests(m.addr, m.root.clone(), LIMITS);
        let r = client.fetch(&secret_url, &request_token, &fast(1)).await;
        errors.push(err(r));
        // The request really carried the sentinels, so the check is not empty.
        assert!(m.heads()[0].contains(SENTINEL));
    }
    // A request token that cannot be a header, with the sentinel in it.
    let r = Client::for_tests(
        "127.0.0.1:9".parse().unwrap(),
        new_ca(now_secs()).certificate().der().clone(),
        LIMITS,
    )
    .fetch(&secret_url, &format!("{SENTINEL}\n"), &fast(0))
    .await;
    errors.push(err(r));
    // Certificate and TLS failures.
    let ca = new_ca(now_secs());
    let config = server_config(&ca, "other.actions.githubusercontent.com", &[&TLS13]);
    let m = start(config, ca.certificate().der().clone(), vec![good()]).await;
    let r = Client::for_tests(m.addr, m.root.clone(), LIMITS)
        .fetch(&secret_url, &request_token, &fast(0))
        .await;
    errors.push(err(r));
    for e in &errors {
        let shown = shows(*e);
        assert!(!shown.contains(SENTINEL), "{shown}");
    }
    // The URL itself shows its host only.
    assert!(!format!("{secret_url:?}").contains(SENTINEL));
    assert!(!format!("{:?}", url()).contains("audience"));
}

#[test]
fn url_errors_show_nothing_of_the_address_except_the_host_of_the_suffix_error() {
    let h = "a.actions.githubusercontent.com";
    let secret = format!("{SENTINEL}path?q={SENTINEL}");
    let bad = [
        format!("https://{SENTINEL}user@{h}/{secret}"),
        format!("https://{h}:{SENTINEL}/{secret}"),
        format!("https://{h}:8443/{secret}"),
        format!("https://{h}/{secret}#{SENTINEL}"),
        format!("https://{h}/{secret}\\{SENTINEL}"),
        format!("http://{h}/{secret}"),
        format!("https://{h}/{secret} {SENTINEL}"),
        format!("https://-{h}/{secret}"),
        format!("https://{h}/{secret}\u{e9}"),
    ];
    for url in &bad {
        let e = GithubUrl::parse(url).err().unwrap();
        assert!(!format!("{e:?}").contains(SENTINEL), "{e:?}");
    }
    // The suffix error holds the host, and only the host.
    let e = GithubUrl::parse(&format!("https://evil.example/{secret}"))
        .err()
        .unwrap();
    assert!(e == UrlError::Suffix("evil.example".to_owned()));
    assert!(format!("{e:?}") == r#"Suffix("evil.example")"#);
    // A host with the sentinel in a user-information position never reaches it.
    let e = GithubUrl::parse(&format!("https://{SENTINEL}.example/{secret}"))
        .err()
        .unwrap();
    assert!(!format!("{e:?}").contains("path"));
}

#[test]
fn every_error_has_one_of_the_approved_reasons() {
    const CONNECT: &str = "the connection failed";
    const BROKEN: &str = "its answer broke off or is not HTTP";
    // In the order of `all_variants`.
    let expected = [
        "its name does not resolve",
        CONNECT,
        "no answer in time",
        "its certificate is not trusted",
        "the TLS handshake failed",
        "HTTP status 403",
        BROKEN,
        BROKEN,
        "its answer is larger than 16 KiB",
        "its answer is not JSON with one text field `value`",
        "the token in its answer is larger than 8 KiB",
        "the token in its answer does not have the form of a token",
        CONNECT,
        CONNECT,
    ];
    let all = all_variants();
    assert!(all.len() == expected.len());
    for (e, words) in all.into_iter().zip(expected) {
        assert!(e.reason() == words && e.to_string() == words, "{e:?}");
    }
}

// ---- condition 2: a publicly trusted chain does not reach serafd ----

/// No recorded public chain is in the repository, so the case is built: the mock's chain
/// comes from a test root that the GitHub client accepts, and its certificate is valid for
/// a GitHub name, as a public chain is. The connection to `serafd` must refuse it twice,
/// by the pin verifier (`seraf enroll` and `SERAF_CA_PIN`) and by the `ca.pem` verifier.
/// The first half shows that the chain is good: the GitHub client takes it.
#[tokio::test]
async fn a_chain_that_github_trusts_is_refused_by_both_serafd_verifiers() {
    let now = now_secs();
    let github_ca = new_ca(now);
    let config = server_config(&github_ca, HOST, &[&TLS13]);
    let m = start(config, github_ca.certificate().der().clone(), vec![good()]).await;

    // The GitHub verifier accepts it.
    assert!(get(&m, &fast(0)).await.is_ok());
    assert!(m.heads().len() == 1);

    // The CA of serafd is another one.
    let serafd_ca = new_ca(now);
    let name = ServerName::try_from(HOST.to_owned()).unwrap();

    // The pin verifier.
    let (pin_config, handle) = tls::pinned_config(serafd_ca.certificate().pin()).unwrap();
    let tcp = tokio::net::TcpStream::connect(m.addr).await.unwrap();
    let result = TlsConnector::from(pin_config)
        .connect(name.clone(), tcp)
        .await;
    assert!(result.is_err());
    assert!(matches!(handle.refusal(), Some(PkiError::PinMismatch)));

    // The `ca.pem` verifier.
    let tmp = tempfile::tempdir().unwrap();
    write_dir(tmp.path(), "localhost:8443", &issue(new_ca(now), now));
    let (chain, key) = crate::credentials::load(tmp.path(), at(now))
        .unwrap()
        .into_tls();
    let mut roots = RootCertStore::empty();
    roots.add(serafd_ca.certificate().der().clone()).unwrap();
    let machine = tls::machine_config(roots, chain, key).unwrap();
    let tcp = tokio::net::TcpStream::connect(m.addr).await.unwrap();
    let e = TlsConnector::from(machine)
        .connect(name, tcp)
        .await
        .expect_err("refused");
    let inner = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>());
    assert!(
        matches!(
            inner,
            Some(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        ),
        "{e:?}"
    );

    // Neither connection got as far as a request.
    assert!(m.heads().len() == 1, "only the GitHub client's request");
}

const GITHUB_NAME: &str = "pipelines.actions.githubusercontent.com";
/// A fixed time for the chains below, 2026-12-20.
const FIXED_AT: u64 = 1_797_786_000;

/// Proof 1: a chain that the GitHub verifier accepts (its certificate comes from a root that
/// is added to the public roots, and names a GitHub host) is refused by what a job uses for
/// `serafd`, by the pin and by the `ca.pem` roots. No certificate of a real host is used.
#[test]
fn a_chain_that_the_github_verifier_accepts_is_refused_by_serafd_verifiers() {
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier as _;

    let when = UnixTime::since_unix_epoch(Duration::from_secs(FIXED_AT));
    let github_root = seraf_pki::Ca::generate(when).unwrap();
    let name = ServerName::try_from(GITHUB_NAME).unwrap();
    let creds = github_root
        .issue_server(
            seraf_pki::ServerRole::Grpc,
            std::slice::from_ref(&name),
            when,
        )
        .unwrap();

    let github = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots(Some(github_root.certificate().der().clone())).unwrap()),
        std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .unwrap();
    assert!(
        github
            .verify_server_cert(&creds.chain[0], &creds.chain[1..], &name, &[], when)
            .is_ok(),
        "the GitHub verifier does not accept the test chain"
    );

    let serafd = seraf_pki::Ca::generate(when).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(serafd.certificate().der().clone()).unwrap();
    for trust in [
        tls::Trust::Pin(serafd.certificate().pin()),
        tls::Trust::Bundle(roots),
    ] {
        let (verifier, _) = crate::tls::job_verifier(trust).unwrap();
        assert!(
            verifier
                .verify_server_cert(&creds.chain[0], &creds.chain[1..], &name, &[], when)
                .is_err(),
            "a chain that GitHub trusts was accepted for serafd"
        );
    }
}

// ---- the whole sign-in: GitHub's token request, then serafd ----

mod sign_in {
    use super::*;
    use crate::testing::Case;
    use crate::testing::mock_serafd::Mock as Serafd;

    struct Both {
        github: Mock,
        serafd: Serafd,
        // The runtime that keeps the mock GitHub running.
        _runtime: tokio::runtime::Runtime,
    }

    fn both(reply: Reply) -> Both {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let ca = new_ca(now_secs());
        let github = runtime.block_on(async {
            let config = server_config(&ca, HOST, &[&TLS13]);
            start(config, ca.certificate().der().clone(), vec![reply]).await
        });
        Both {
            github,
            serafd: Serafd::start(),
            _runtime: runtime,
        }
    }

    fn case(b: &Both) -> Case {
        let tmp = tempfile::tempdir().unwrap();
        // The directory must outlive the run; it is removed with the process.
        let dir = tmp.keep();
        let mut case = Case::empty()
            .set("SERAF_CONFIG_DIR", dir.to_str().unwrap())
            .set("GITHUB_ACTIONS", "true")
            .set("SERAF_AUDIENCE", "seraf")
            .set("SERAF_SERVER", &b.serafd.server())
            .set("SERAF_CA_PIN", &b.serafd.pin())
            .set(
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                &format!("https://{HOST}{PATH}?api-version=2.0"),
            )
            .set("ACTIONS_ID_TOKEN_REQUEST_TOKEN", REQUEST_TOKEN);
        case.options.github = Some(crate::GithubTest {
            addr: b.github.addr,
            root: b.github.root.clone(),
            limits: LIMITS,
        });
        case
    }

    #[test]
    fn the_job_gets_a_token_from_github_and_signs_in_with_it() {
        let b = both(good());
        let r = case(&b).run(&["get", "DB_PASSWORD"]);
        assert!(r.code == 0 && r.out == "fixture-db-value", "{}", r.err);
        let heads = b.github.heads();
        assert!(heads.len() == 1 && heads[0].contains("audience=seraf"));
        let seen = b.serafd.seen();
        assert!(seen.len() == 1);
        assert!(seen[0].token.as_deref() == Some(GOOD_TOKEN));
        assert!(!seen[0].client_cert);
        // The request token went to GitHub and nowhere else.
        assert!(!seen[0].header_names.iter().any(|n| n == "authorization"));
        assert!(!r.err.contains(REQUEST_TOKEN) && !r.out.contains(REQUEST_TOKEN));
    }

    #[test]
    fn an_impostor_serafd_gets_no_request_when_the_token_comes_from_github() {
        let b = both(good());
        let other = Serafd::start();
        let r = case(&b)
            .set("SERAF_SERVER", &other.server())
            .run(&["get", "DB_PASSWORD"]);
        assert!(r.code == 1, "{}", r.err);
        assert!(other.requests() == 0);
        // The token is requested first, as the design says; what matters is that the
        // impostor got no request and the output holds neither token.
        assert!(!r.err.contains(GOOD_TOKEN) && !r.err.contains(REQUEST_TOKEN));
    }

    #[test]
    fn the_missing_pieces_of_the_github_source_are_named() {
        let b = both(good());
        let r =
            case(&b)
                .without("SERAF_AUDIENCE")
                .run(&["get", "DB_PASSWORD", "--auth", "job-token"]);
        assert!(
            r.code == 64 && r.err.contains("SERAF_AUDIENCE is not set"),
            "{}",
            r.err
        );
        let r = case(&b)
            .without("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .run(&["get", "DB_PASSWORD"]);
        assert!(
            r.code == 3 && r.err.contains("id-token: write"),
            "{}",
            r.err
        );
        let r = case(&b)
            .without("ACTIONS_ID_TOKEN_REQUEST_URL")
            .run(&["get", "DB_PASSWORD"]);
        assert!(
            r.code == 3 && r.err.contains("id-token: write"),
            "{}",
            r.err
        );
        for url in [
            "http://run-actions-1.actions.githubusercontent.com/x",
            "https://evil.example/x",
            "https://user@run-actions-1.actions.githubusercontent.com/x",
        ] {
            let r = case(&b)
                .set("ACTIONS_ID_TOKEN_REQUEST_URL", url)
                .run(&["get", "DB_PASSWORD"]);
            assert!(r.code == 1 && r.err.contains("GitHub"), "{url}: {}", r.err);
            assert!(!r.err.contains(REQUEST_TOKEN));
        }
        assert!(
            b.github.heads().is_empty(),
            "a request went out for a refused address"
        );
        assert!(b.serafd.requests() == 0);
    }

    #[test]
    fn claims_shows_the_claims_of_the_token_github_gives_and_not_the_token() {
        use crate::testing::claims::{FULL, github_claims, token_with};
        let token = token_with(&github_claims());
        let b = both(ok(&format!(r#"{{"count":1,"value":"{token}"}}"#)));
        // No server or pin is needed, and serafd is never contacted.
        let r = case(&b)
            .without("SERAF_SERVER")
            .without("SERAF_CA_PIN")
            .run(&["claims"]);
        assert!(r.code == 0 && r.out == FULL, "{}", r.err);
        assert!(b.github.heads().len() == 1 && b.github.heads()[0].contains("audience=seraf"));
        assert!(b.serafd.connections() == 0);
        assert!(!r.out.contains(&token) && !r.err.contains(REQUEST_TOKEN));
    }

    #[test]
    fn claims_with_an_answer_that_is_no_token_says_it_is_not_usable() {
        // GitHub's answer holds a string of the right shape that is not a token.
        let b = both(good());
        let r = case(&b).run(&["claims"]);
        assert!(
            r.code == 4
                && r.err
                    .contains("cannot get a token from GitHub (the token in its answer does not have the form of a token)"),
            "{}",
            r.err
        );
        assert!(!r.err.contains(GOOD_TOKEN));
    }

    #[test]
    fn a_variable_wins_over_github_and_no_request_goes_to_github() {
        let b = both(good());
        let r = case(&b)
            .set("SERAF_ID_TOKEN", "aaa.bbb.ccc")
            .run(&["get", "DB_PASSWORD"]);
        assert!(r.code == 0, "{}", r.err);
        assert!(b.github.heads().is_empty());
        assert!(b.serafd.seen()[0].token.as_deref() == Some("aaa.bbb.ccc"));
    }
}
