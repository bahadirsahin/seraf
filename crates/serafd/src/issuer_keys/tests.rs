//! The key cache against a mock issuer in the test process. Time is a [`FakeClock`]: a test
//! moves it, and the tasks of the module wake when it passes their deadlines. The waits in these
//! tests are for a state ("the fetch was made"), never for a fixed time, except where a test
//! shows that nothing happens, which it does with a short pause after the clock moved.

#![allow(clippy::too_many_lines)]

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use seraf_oidc::{
    Algorithm, ClaimMap, DiscoveryError, ErrorClass, Field, IssuerRules, KeySetError,
    MAX_DISCOVERY_BYTES, MAX_KEY_SET_BYTES, Presence, TokenError, UnverifiedToken, VerifiedToken,
};

use super::clock::FakeClock;
use super::*;
use crate::mock_issuer::{self, Fault, MockIssuer, MockKey};
use crate::outbound::address::Resolver;
use crate::outbound::client::{Client, Limits};

const WALL0: i64 = 1_800_000_000;
const AUDIENCE: &str = "seraf.test";
/// Past the longest wait to a refresh after a success (an hour and five minutes).
const AFTER_SUCCESS: Duration = Duration::from_secs(66 * 60);
/// Past the longest wait to a retry after a failure (fifteen minutes).
const AFTER_FAILURE: Duration = Duration::from_secs(16 * 60);

fn id(n: u8) -> [u8; 16] {
    [n; 16]
}

#[derive(Default)]
struct Events(Mutex<Vec<([u8; 16], FetchError)>>);

/// A report comes shortly after the status has changed, so a test that has waited for the
/// status must still wait for the report.
impl KeyEvents for Events {
    fn refresh_failed(&self, id: [u8; 16], error: FetchError) {
        self.0.lock().unwrap().push((id, error));
    }
}

impl Events {
    fn all(&self) -> Vec<([u8; 16], FetchError)> {
        self.0.lock().unwrap().clone()
    }

    fn count(&self, n: u8) -> usize {
        self.all().iter().filter(|(i, _)| *i == id(n)).count()
    }
}

/// Waits until `cond` holds, for at most twenty seconds.
async fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !cond() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// A short pause, to show that something does not happen.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(80)).await;
}

struct Rig {
    mock: MockIssuer,
    clock: Arc<FakeClock>,
    events: Arc<Events>,
    keys: IssuerKeys,
}

impl Rig {
    fn new() -> Self {
        Self::with_mock(MockIssuer::start())
    }

    fn with_mock(mock: MockIssuer) -> Self {
        let client = mock.client();
        Self::with_client(mock, client)
    }

    fn with_client(mock: MockIssuer, client: Client) -> Self {
        let clock = FakeClock::new(WALL0);
        let events = Arc::new(Events::default());
        let keys = IssuerKeys::with_clock(client, events.clone(), clock.clone());
        Self {
            mock,
            clock,
            events,
            keys,
        }
    }

    fn url(&self, path: &str) -> String {
        self.mock.url(path)
    }

    fn source(&self, n: u8, path: &str) -> IssuerSource {
        IssuerSource {
            id: id(n),
            url: self.url(path),
            keys: KeySource::Fetched {
                allow_private: false,
                jwks: JwksRule::UnderIssuer,
            },
        }
    }

    fn status_of(&self, n: u8) -> KeyStatus {
        self.keys
            .status()
            .into_iter()
            .find(|s| s.id == id(n))
            .expect("status of the issuer")
    }

    /// Moves the clock and waits until the issuer's next attempt has ended, well or badly.
    async fn attempt(&self, n: u8, by: Duration) {
        self.clock.advance(by);
        self.wait_attempt(n).await;
    }

    async fn wait_attempt(&self, n: u8) {
        let wall = self.clock.wall();
        wait_for("an attempt to end", || {
            let s = self.status_of(n);
            s.last_success == Some(wall) || s.last_error.is_some_and(|(at, _)| at == wall)
        })
        .await;
    }

    /// Configures one issuer at `/org` and waits for its keys.
    async fn load(&self) -> KeysInUse {
        self.keys.configure(vec![self.source(1, "/org")]);
        self.keys.current(id(1)).await.unwrap()
    }
}

fn rules(issuer: &str) -> IssuerRules {
    IssuerRules::new(
        issuer,
        AUDIENCE,
        &[Algorithm::Rs256, Algorithm::Ps256, Algorithm::Es256],
        ClaimMap::new("repository_id")
            .unwrap()
            .with(Field::Ref, "ref", Presence::Required)
            .unwrap(),
    )
    .unwrap()
}

/// Checks `token` against the keys in use, at the fake clock's start.
fn verify(keys: &KeysInUse, issuer: &str, token: &str) -> Result<VerifiedToken, TokenError> {
    UnverifiedToken::parse(token.as_bytes())?.verify(
        &rules(issuer),
        &keys.keys,
        u64::try_from(WALL0).unwrap(),
    )
}

fn token(rig: &Rig, kid: &str, alg: Algorithm, issuer: &str) -> String {
    rig.mock.sign(
        kid,
        alg,
        &mock_issuer::claims(issuer, AUDIENCE, u64::try_from(WALL0).unwrap()),
    )
}

fn newer(refetched: Refetched) -> KeysInUse {
    match refetched {
        Refetched::Newer(keys) => keys,
        Refetched::NothingNewer => panic!("expected newer keys"),
    }
}

fn nothing_newer(refetched: &Refetched) {
    assert!(
        matches!(refetched, Refetched::NothingNewer),
        "expected nothing newer"
    );
}

// ---------------------------------------------------------------- the good path

#[tokio::test]
async fn keys_load_at_configure_and_check_a_token() {
    let rig = Rig::new();
    rig.keys.configure(vec![rig.source(1, "/org")]);
    wait_for("the first load", || rig.status_of(1).keys == 1).await;
    let status = rig.status_of(1);
    assert_eq!(status.last_success, Some(WALL0));
    assert_eq!(status.last_error, None);
    assert!(!status.pinned);
    assert_eq!(rig.mock.discovery_requests(), 1);
    assert_eq!(rig.mock.key_requests(), 1);

    let keys = rig.keys.current(id(1)).await.unwrap();
    let issuer = rig.url("/org");
    let t = token(&rig, "key-1", Algorithm::Rs256, &issuer);
    assert_eq!(verify(&keys, &issuer, &t).unwrap().repository(), "repo-1");
    let t = token(&rig, "key-1", Algorithm::Ps256, &issuer);
    assert!(verify(&keys, &issuer, &t).is_ok());
}

#[tokio::test]
async fn an_ec_key_checks_an_es256_token() {
    let rig = Rig::with_mock(MockIssuer::start_with(vec![MockKey::ec("ec-1")]));
    let keys = rig.load().await;
    let issuer = rig.url("/org");
    let t = token(&rig, "ec-1", Algorithm::Es256, &issuer);
    assert!(verify(&keys, &issuer, &t).is_ok());
}

#[tokio::test]
async fn current_waits_for_the_first_load() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![rig.source(1, "/org")]);
    wait_for("the fetch to start", || rig.mock.hung() == 1).await;

    let keys = rig.keys.clone();
    let waiting = tokio::spawn(async move { keys.current(id(1)).await });
    settle().await;
    assert!(!waiting.is_finished());
    rig.mock.release();
    assert!(waiting.await.unwrap().is_ok());
}

#[tokio::test]
async fn an_unknown_issuer_is_not_configured() {
    let rig = Rig::new();
    assert_eq!(
        rig.keys.current(id(9)).await.unwrap_err(),
        KeysUnavailable::NotConfigured
    );
    nothing_newer(&rig.keys.after_unknown_key(id(9), 0).await);
    assert_eq!(rig.keys.status().len(), 0);
}

#[tokio::test]
async fn the_issuer_url_may_have_a_path_and_a_trailing_slash() {
    let rig = Rig::new();
    // A path of several segments.
    rig.keys.configure(vec![rig.source(1, "/org/team")]);
    assert!(rig.keys.current(id(1)).await.is_ok());

    // A trailing slash: the document is fetched from the same place, and its `issuer` must
    // equal the configured string, slash included.
    let slashed = rig.source(2, "/org/");
    rig.keys.configure(vec![slashed.clone()]);
    assert_eq!(
        rig.keys.current(id(2)).await.unwrap_err(),
        KeysUnavailable::Failed(FetchError::Discovery(DiscoveryError::IssuerMismatch))
    );
    rig.mock.set_issuer(Some(&slashed.url));
    rig.attempt(2, AFTER_FAILURE).await;
    assert_eq!(rig.status_of(2).keys, 1);
    // And the other way round: a document with the slash, an issuer without it.
    rig.keys.configure(vec![rig.source(3, "/org")]);
    assert_eq!(
        rig.keys.current(id(3)).await.unwrap_err(),
        KeysUnavailable::Failed(FetchError::Discovery(DiscoveryError::IssuerMismatch))
    );
}

// ---------------------------------------------------------------- answers that are refused

type Setup = Box<dyn Fn(&MockIssuer)>;

fn reset(mock: &MockIssuer) {
    mock.set_fault(None);
    mock.set_issuer(None);
    mock.set_jwks_uri(None);
    mock.set_discovery_body(None);
    mock.set_keys_body(None);
}

#[tokio::test]
async fn every_bad_answer_leaves_the_old_keys_in_use() {
    let rig = Rig::new();
    let issuer = rig.url("/org");
    let first = rig.load().await;
    let old_token = token(&rig, "key-1", Algorithm::Rs256, &issuer);
    // A refresh that worked would replace the set with this one.
    rig.mock.set_keys(vec![MockKey::ec("key-2")]);
    let origin = rig.mock.origin().to_owned();
    let other_host = origin.replace("issuer.test", "keys.test");
    let plain = origin.replace("https", "http");

    let cases: Vec<(&str, Setup, FetchError)> = vec![
        (
            "another issuer",
            Box::new({
                let u = format!("{origin}/other");
                move |m| m.set_issuer(Some(&u))
            }),
            FetchError::Discovery(DiscoveryError::IssuerMismatch),
        ),
        (
            "an issuer that differs by a trailing slash",
            Box::new({
                let u = format!("{origin}/org/");
                move |m| m.set_issuer(Some(&u))
            }),
            FetchError::Discovery(DiscoveryError::IssuerMismatch),
        ),
        (
            "a jwks_uri on another host",
            Box::new({
                let u = format!("{other_host}/org/keys");
                move |m| m.set_jwks_uri(Some(&u))
            }),
            FetchError::JwksUriRefused,
        ),
        (
            "a jwks_uri outside the issuer's path",
            Box::new({
                let u = format!("{origin}/organisation/keys");
                move |m| m.set_jwks_uri(Some(&u))
            }),
            FetchError::JwksUriRefused,
        ),
        (
            "a jwks_uri with dots",
            Box::new({
                let u = format!("{origin}/org/../org/keys");
                move |m| m.set_jwks_uri(Some(&u))
            }),
            FetchError::JwksUriRefused,
        ),
        (
            "a jwks_uri with an escape",
            Box::new({
                let u = format!("{origin}/org/%6beys");
                move |m| m.set_jwks_uri(Some(&u))
            }),
            FetchError::JwksUriRefused,
        ),
        (
            "a jwks_uri with a query",
            Box::new({
                let u = format!("{origin}/org/keys?x=1");
                move |m| m.set_jwks_uri(Some(&u))
            }),
            FetchError::JwksUriRefused,
        ),
        (
            "a jwks_uri over plain http",
            Box::new({
                let u = format!("{plain}/org/keys");
                move |m| m.set_jwks_uri(Some(&u))
            }),
            FetchError::JwksUriRefused,
        ),
        (
            "a redirect for the discovery document",
            Box::new(|m| m.set_discovery_fault(Some(Fault::Redirect))),
            FetchError::Redirect,
        ),
        (
            "a redirect for the key set",
            Box::new(|m| m.set_keys_fault(Some(Fault::Redirect))),
            FetchError::Redirect,
        ),
        (
            "status 404 for the discovery document",
            Box::new(|m| m.set_discovery_fault(Some(Fault::Status(404)))),
            FetchError::Status,
        ),
        (
            "status 500 for the key set",
            Box::new(|m| m.set_keys_fault(Some(Fault::Status(500)))),
            FetchError::Status,
        ),
        (
            "status 204 for the discovery document",
            Box::new(|m| m.set_discovery_fault(Some(Fault::Status(204)))),
            FetchError::Status,
        ),
        (
            "status 203 for the key set",
            Box::new(|m| m.set_keys_fault(Some(Fault::Status(203)))),
            FetchError::Status,
        ),
        (
            "a discovery document over the limit",
            Box::new(|m| m.set_discovery_fault(Some(Fault::Padded(MAX_DISCOVERY_BYTES + 1)))),
            FetchError::TooLarge,
        ),
        (
            "a key set over the limit",
            Box::new(|m| m.set_keys_fault(Some(Fault::Padded(MAX_KEY_SET_BYTES + 1)))),
            FetchError::TooLarge,
        ),
        (
            "a discovery document that is not JSON",
            Box::new(|m| m.set_discovery_fault(Some(Fault::Garbage))),
            FetchError::Discovery(DiscoveryError::BadJson),
        ),
        (
            "a key set that is not JSON",
            Box::new(|m| m.set_keys_fault(Some(Fault::Garbage))),
            FetchError::Keys(KeySetError::BadJson),
        ),
        (
            "a key set that is cut short",
            Box::new(|m| m.set_keys_fault(Some(Fault::Truncated))),
            FetchError::BadResponse,
        ),
        (
            "a key set with private key material",
            Box::new(|m| {
                m.set_keys_body(Some(
                    br#"{"keys":[{"kty":"RSA","kid":"x","n":"AQ","e":"AQ","d":"AQ"}]}"#,
                ));
            }),
            FetchError::Keys(KeySetError::PrivateMember),
        ),
        (
            "an empty key set",
            Box::new(|m| m.set_keys_body(Some(br#"{"keys":[]}"#))),
            FetchError::Keys(KeySetError::NoUsableKey),
        ),
    ];

    let mut by = AFTER_SUCCESS;
    for (name, setup, expected) in cases {
        setup(&rig.mock);
        rig.attempt(1, by).await;
        by = AFTER_FAILURE;
        let status = rig.status_of(1);
        assert_eq!(
            status.last_error,
            Some((rig.clock.wall(), expected)),
            "{name}"
        );
        assert_eq!(status.keys, 1, "{name}");
        let still = rig.keys.current(id(1)).await.unwrap();
        assert_eq!(still.version, first.version, "{name}");
        assert!(verify(&still, &issuer, &old_token).is_ok(), "{name}");
        reset(&rig.mock);
    }

    // With the faults gone the refresh works, and the set is replaced as a whole: the key that
    // is no longer published is gone at once.
    rig.attempt(1, AFTER_FAILURE).await;
    let now = rig.keys.current(id(1)).await.unwrap();
    assert!(now.version > first.version);
    assert_eq!(rig.status_of(1).last_error, None);
    let err = verify(&now, &issuer, &old_token).unwrap_err();
    assert_eq!(err.class(), ErrorClass::UnknownKey);
    let t = token(&rig, "key-2", Algorithm::Es256, &issuer);
    assert!(verify(&now, &issuer, &t).is_ok());
}

#[tokio::test]
async fn nothing_from_an_answer_shows_in_an_error() {
    let rig = Rig::new();
    rig.keys.configure(vec![rig.source(1, "/org")]);
    rig.keys.current(id(1)).await.unwrap();
    rig.mock
        .set_issuer(Some("https://secret-issuer.test/secret-path"));
    rig.attempt(1, AFTER_SUCCESS).await;
    let (_, error) = rig.status_of(1).last_error.unwrap();
    let shown = format!("{error:?} {} {:?}", error.code(), rig.events.all());
    for hidden in ["secret", "issuer.test", "key-1", "127.0.0.1"] {
        assert!(!shown.contains(hidden), "{shown}");
    }
    let source = format!("{:?}", rig.source(1, "/org"));
    assert!(!source.contains("issuer.test"), "{source}");
}

#[tokio::test]
async fn the_size_limits_are_exact() {
    let rig = Rig::new();
    rig.mock
        .set_discovery_fault(Some(Fault::Padded(MAX_DISCOVERY_BYTES)));
    rig.mock
        .set_keys_fault(Some(Fault::Padded(MAX_KEY_SET_BYTES)));
    assert_eq!(rig.load().await.keys.len(), 1);
}

#[tokio::test]
async fn only_https_is_fetched_also_for_a_private_issuer() {
    let rig = Rig::new();
    let plain = rig.url("/org").replace("https", "http");
    let mut source = rig.source(1, "/org");
    source.url = plain;
    source.keys = KeySource::Fetched {
        allow_private: true,
        jwks: JwksRule::UnderIssuer,
    };
    rig.keys.configure(vec![source.clone()]);
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::Failed(FetchError::BadUrl)
    );
    assert_eq!(rig.keys.probe(&source).await, Err(FetchError::BadUrl));

    // The key URL too, with a rule that lets the plain URL through.
    let mut source = rig.source(2, "/org");
    let plain_keys = rig.url("/org/keys").replace("https", "http");
    rig.mock.set_jwks_uri(Some(&plain_keys));
    source.keys = KeySource::Fetched {
        allow_private: true,
        jwks: JwksRule::Exact(plain_keys),
    };
    assert_eq!(rig.keys.probe(&source).await, Err(FetchError::BadUrl));
    assert_eq!(rig.mock.key_requests(), 0);
    assert_eq!(rig.mock.requests(), 1);
}

#[tokio::test]
async fn a_private_address_is_refused_without_the_operators_permission() {
    struct Private;
    impl Resolver for Private {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
            _: u16,
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
            Box::pin(async { Ok(vec!["10.0.0.5".parse().unwrap()]) })
        }
    }
    let mock = MockIssuer::start();
    let client = mock.client_with(Arc::new(Private));
    let rig = Rig::with_client(mock, client);
    let source = rig.source(1, "/org");
    assert_eq!(rig.keys.probe(&source).await, Err(FetchError::Blocked));
    assert_eq!(rig.mock.requests(), 0);
}

#[tokio::test]
async fn the_key_rule_of_a_preset_is_an_exact_string() {
    let rig = Rig::new();
    let exact = |uri: &str| {
        let mut s = rig.source(1, "/org");
        s.keys = KeySource::Fetched {
            allow_private: false,
            jwks: JwksRule::Exact(uri.to_owned()),
        };
        s
    };
    // The key set may be anywhere on the preset's list: another host, another path.
    let elsewhere = rig.url("/elsewhere/keys");
    rig.mock.set_jwks_uri(Some(&elsewhere));
    assert_eq!(rig.keys.probe(&exact(&elsewhere)).await, Ok(1));
    // But only the string the preset names.
    assert_eq!(
        rig.keys.probe(&exact(&rig.url("/org/keys"))).await,
        Err(FetchError::JwksUriRefused)
    );
    assert_eq!(
        rig.keys.probe(&exact(&format!("{elsewhere}/"))).await,
        Err(FetchError::JwksUriRefused)
    );
    // The custom rule refuses the same place: it is not under the issuer's path.
    assert_eq!(
        rig.keys.probe(&rig.source(1, "/org")).await,
        Err(FetchError::JwksUriRefused)
    );
}

// ---------------------------------------------------------------- concurrency

#[tokio::test]
async fn a_thousand_callers_cause_one_fetch() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![rig.source(1, "/org")]);
    wait_for("the fetch to start", || rig.mock.hung() == 1).await;

    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..1000 {
        let keys = rig.keys.clone();
        callers.spawn(async move { keys.current(id(1)).await });
    }
    settle().await;
    rig.mock.release();
    let mut versions = Vec::new();
    while let Some(done) = callers.join_next().await {
        versions.push(done.unwrap().unwrap().version);
    }
    assert_eq!(versions.len(), 1000);
    assert!(versions.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(rig.mock.discovery_requests(), 1);
    assert_eq!(rig.mock.key_requests(), 1);
}

#[tokio::test]
async fn a_thousand_unknown_key_ids_cause_one_refetch() {
    let rig = Rig::new();
    let first = rig.load().await;
    rig.mock.set_keys(vec![MockKey::ec("key-2")]);
    rig.mock.set_fault(Some(Fault::Hang));
    let before = rig.mock.discovery_requests();

    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..1000 {
        let keys = rig.keys.clone();
        let seen = first.version;
        callers.spawn(async move { keys.after_unknown_key(id(1), seen).await });
    }
    wait_for("the refetch to start", || rig.mock.hung() == 1).await;
    settle().await;
    rig.mock.release();
    let mut versions = Vec::new();
    while let Some(done) = callers.join_next().await {
        versions.push(newer(done.unwrap()).version);
    }
    assert_eq!(versions.len(), 1000);
    assert!(versions.iter().all(|v| *v > first.version));
    assert_eq!(rig.mock.discovery_requests(), before + 1);
}

#[tokio::test]
async fn a_caller_that_goes_away_does_not_cancel_the_fetch() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![rig.source(1, "/org")]);
    wait_for("the fetch to start", || rig.mock.hung() == 1).await;
    // A call that gives up after a moment: its future is dropped.
    let gave_up = tokio::time::timeout(Duration::from_millis(50), rig.keys.current(id(1))).await;
    assert!(gave_up.is_err());
    rig.mock.release();
    wait_for("the keys", || rig.status_of(1).keys == 1).await;
    assert_eq!(rig.mock.discovery_requests(), 1);
    assert!(rig.keys.current(id(1)).await.is_ok());
}

#[tokio::test]
async fn a_call_waits_ten_seconds_at_most_and_the_fetch_goes_on() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![rig.source(1, "/org")]);
    wait_for("the fetch to start", || rig.mock.hung() == 1).await;
    let keys = rig.keys.clone();
    let waiting = tokio::spawn(async move { keys.current(id(1)).await });
    // The call picks its deadline when its task starts; one-second steps cover either order.
    for _ in 0..12 {
        if waiting.is_finished() {
            break;
        }
        rig.clock.advance(Duration::from_secs(1));
        settle().await;
    }
    assert_eq!(
        waiting.await.unwrap().unwrap_err(),
        KeysUnavailable::Pending
    );
    rig.mock.release();
    wait_for("the keys", || rig.status_of(1).keys == 1).await;
}

#[tokio::test]
async fn a_whole_refresh_ends_after_thirty_seconds() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![rig.source(1, "/org")]);
    wait_for("the fetch to start", || rig.mock.hung() == 1).await;
    rig.clock.advance(FETCH_TIMEOUT);
    rig.wait_attempt(1).await;
    assert_eq!(
        rig.status_of(1).last_error,
        Some((rig.clock.wall(), FetchError::Timeout))
    );
    wait_for("the report", || rig.events.count(1) == 1).await;
}

#[tokio::test]
async fn at_most_four_fetches_run_at_once() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    let issuers: Vec<_> = (0..8)
        .map(|n| rig.source(n + 1, &format!("/t{n}")))
        .collect();
    rig.keys.configure(issuers);
    wait_for("four fetches", || rig.mock.hung() == 4).await;
    settle().await;
    assert_eq!(rig.mock.hung(), 4);
    assert_eq!(rig.mock.max_active(), 4);
    rig.mock.release();
    wait_for("all eight", || {
        rig.keys.status().iter().filter(|s| s.keys == 1).count() == 8
    })
    .await;
    assert_eq!(rig.mock.max_active(), 4);
    assert_eq!(rig.mock.discovery_requests(), 8);
}

// ---------------------------------------------------------------- configure and clear

#[tokio::test]
async fn an_unchanged_issuer_keeps_its_keys_age_and_limits() {
    let rig = Rig::new();
    let first = rig.load().await;
    rig.mock.set_keys(vec![MockKey::ec("key-2")]);
    // Use the unknown-key refetch of this minute.
    let second = newer(rig.keys.after_unknown_key(id(1), first.version).await);
    let requests = rig.mock.requests();
    let at = rig.status_of(1).last_success;

    rig.clock.advance(Duration::from_secs(10));
    rig.keys.configure(vec![rig.source(1, "/org")]);
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap().version,
        second.version
    );
    assert_eq!(rig.status_of(1).last_success, at);
    // The limit is kept: nothing is fetched for another unknown key.
    nothing_newer(&rig.keys.after_unknown_key(id(1), second.version).await);
    settle().await;
    assert_eq!(rig.mock.requests(), requests);
}

#[tokio::test]
async fn a_changed_issuer_loses_its_keys_before_configure_returns() {
    let rig = Rig::new();
    rig.load().await;
    assert_eq!(rig.status_of(1).keys, 1);

    rig.mock.set_fault(Some(Fault::Hang));
    let mut changed = rig.source(1, "/org");
    changed.keys = KeySource::Fetched {
        allow_private: true,
        jwks: JwksRule::UnderIssuer,
    };
    rig.keys.configure(vec![changed]);
    let status = rig.status_of(1);
    assert_eq!(status.keys, 0);
    assert_eq!(status.last_success, None);
    rig.mock.release();
    assert!(rig.keys.current(id(1)).await.is_ok());

    // An issuer that is no longer handed over is gone.
    rig.keys.configure(vec![rig.source(2, "/other")]);
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::NotConfigured
    );
    assert_eq!(rig.keys.status().len(), 1);
}

#[tokio::test]
async fn configure_during_a_fetch_never_stores_the_old_result() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![rig.source(1, "/org")]);
    wait_for("the fetch to start", || rig.mock.hung() == 1).await;
    let stale_generation = rig.keys.generation_of(id(1)).unwrap();

    // The configuration changes while the fetch runs.
    let mut changed = rig.source(1, "/org");
    changed.keys = KeySource::Fetched {
        allow_private: true,
        jwks: JwksRule::UnderIssuer,
    };
    rig.keys.configure(vec![changed]);
    assert_ne!(rig.keys.generation_of(id(1)), Some(stale_generation));

    // The old fetch comes back with a result, as if nothing had happened: it is thrown away.
    let late_key = MockKey::ec("late-key");
    let late = KeySet::parse(format!(r#"{{"keys":[{}]}}"#, late_key.jwk()).as_bytes()).unwrap();
    assert!(!rig.keys.finish_for_test(
        id(1),
        stale_generation,
        Ok(late),
        (rig.clock.mono(), rig.clock.wall())
    ));
    assert_eq!(rig.status_of(1).keys, 0);
    assert_eq!(rig.status_of(1).last_success, None);

    rig.mock.release();
    let now = rig.keys.current(id(1)).await.unwrap();
    let issuer = rig.url("/org");
    let claims = mock_issuer::claims(&issuer, AUDIENCE, u64::try_from(WALL0).unwrap());
    assert!(
        verify(
            &now,
            &issuer,
            &token(&rig, "key-1", Algorithm::Rs256, &issuer)
        )
        .is_ok()
    );
    assert!(verify(&now, &issuer, &late_key.sign(Algorithm::Es256, &claims)).is_err());
}

#[tokio::test]
async fn clear_during_a_fetch_forgets_everything_and_the_result_is_thrown_away() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![rig.source(1, "/org")]);
    wait_for("the fetch to start", || rig.mock.hung() == 1).await;
    let generation = rig.keys.generation_of(id(1)).unwrap();

    let started = Instant::now();
    rig.keys.clear();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(rig.keys.status().len(), 0);
    assert!(!rig.keys.has_runtime());
    assert!(
        !rig.keys.finish_for_test(
            id(1),
            generation,
            Ok(
                KeySet::parse(format!(r#"{{"keys":[{}]}}"#, MockKey::ec("late").jwk()).as_bytes())
                    .unwrap()
            ),
            (rig.clock.mono(), rig.clock.wall())
        )
    );
    rig.mock.release();
    settle().await;
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::NotConfigured
    );
    assert_eq!(rig.mock.discovery_requests(), 1);

    // The module starts again after a clear, as after the next unseal.
    rig.keys.configure(vec![rig.source(1, "/org")]);
    assert!(rig.keys.current(id(1)).await.is_ok());
}

#[test]
fn configure_and_clear_work_without_a_runtime_of_the_caller() {
    let rig = Rig::new();
    rig.keys.configure(vec![rig.source(1, "/org")]);
    let end = Instant::now() + Duration::from_secs(20);
    while rig.status_of(1).keys == 0 {
        assert!(Instant::now() < end, "no load");
        std::thread::sleep(Duration::from_millis(2));
    }
    rig.keys.clear();
    assert_eq!(rig.keys.status().len(), 0);
}

#[tokio::test]
async fn configure_and_clear_can_be_called_from_async_code() {
    let rig = Rig::new();
    rig.keys.configure(vec![rig.source(1, "/org")]);
    assert!(rig.keys.current(id(1)).await.is_ok());
    rig.keys.configure(Vec::new());
    assert!(!rig.keys.has_runtime());
    rig.keys.configure(vec![rig.source(1, "/org")]);
    assert!(rig.keys.current(id(1)).await.is_ok());
    rig.keys.clear();
    assert!(!rig.keys.has_runtime());
}

/// A resolver whose lookup never returns until the test lets it, on a blocking thread, as the
/// system resolver does.
struct HangingResolver {
    entered: Arc<AtomicBool>,
    gate: Arc<(Mutex<bool>, Condvar)>,
}

impl Resolver for HangingResolver {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
        _: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        let (entered, gate) = (Arc::clone(&self.entered), Arc::clone(&self.gate));
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || {
                entered.store(true, Ordering::SeqCst);
                let (open, signal) = &*gate;
                let mut open = open.lock().unwrap();
                while !*open {
                    open = signal.wait(open).unwrap();
                }
            })
            .await;
            Ok(Vec::new())
        })
    }
}

#[tokio::test]
async fn a_stop_during_a_lookup_that_never_returns_does_not_block() {
    let entered = Arc::new(AtomicBool::new(false));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mock = MockIssuer::start();
    let client = Client::for_tests(
        Arc::new(HangingResolver {
            entered: entered.clone(),
            gate: gate.clone(),
        }),
        Limits::DEFAULT,
        Some(mock.root()),
    )
    .unwrap();
    let rig = Rig::with_client(mock, client);

    for how in ["clear", "configure", "drop"] {
        entered.store(false, Ordering::SeqCst);
        rig.keys.configure(vec![rig.source(1, "/org")]);
        wait_for("the lookup to start", || entered.load(Ordering::SeqCst)).await;
        let started = Instant::now();
        match how {
            "clear" => rig.keys.clear(),
            "configure" => rig.keys.configure(Vec::new()),
            _ => {
                // The last handle goes away while the lookup hangs.
                let second = IssuerKeys::with_clock(
                    rig.mock.client_with(Arc::new(HangingResolver {
                        entered: entered.clone(),
                        gate: gate.clone(),
                    })),
                    rig.events.clone(),
                    rig.clock.clone(),
                );
                entered.store(false, Ordering::SeqCst);
                second.configure(vec![rig.source(2, "/org")]);
                wait_for("the lookup to start", || entered.load(Ordering::SeqCst)).await;
                let started = Instant::now();
                drop(second);
                assert!(started.elapsed() < Duration::from_secs(2), "{how}");
                rig.keys.clear();
            }
        }
        assert!(started.elapsed() < Duration::from_secs(2), "{how}");
    }
    assert_eq!(rig.keys.status().len(), 0);
    // Let the blocked threads go.
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
}

#[tokio::test]
async fn a_probe_is_not_held_by_a_lookup_that_never_returns() {
    let entered = Arc::new(AtomicBool::new(false));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mock = MockIssuer::start();
    let client = Client::for_tests(
        Arc::new(HangingResolver {
            entered: entered.clone(),
            gate: gate.clone(),
        }),
        Limits {
            resolve: Duration::from_millis(200),
            ..Limits::DEFAULT
        },
        Some(mock.root()),
    )
    .unwrap();
    let rig = Rig::with_client(mock, client);
    let started = Instant::now();
    assert_eq!(
        rig.keys.probe(&rig.source(1, "/org")).await,
        Err(FetchError::Timeout)
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
}

#[tokio::test]
async fn nothing_runs_without_issuers() {
    let rig = Rig::new();
    assert!(!rig.keys.has_runtime());
    rig.clock.advance(Duration::from_secs(48 * 3600));
    settle().await;
    assert_eq!(rig.mock.requests(), 0);

    rig.keys.configure(Vec::new());
    assert!(!rig.keys.has_runtime());

    rig.keys.configure(vec![rig.source(1, "/org")]);
    assert!(rig.keys.has_runtime());
    rig.keys.current(id(1)).await.unwrap();
    rig.keys.clear();
    let requests = rig.mock.requests();
    rig.clock.advance(Duration::from_secs(48 * 3600));
    settle().await;
    assert_eq!(rig.mock.requests(), requests);
    assert!(!rig.keys.has_runtime());
}

// ---------------------------------------------------------------- timing

#[test]
fn the_waits_after_failures_follow_the_steps() {
    let waits: Vec<u64> = (1..=7).map(|n| backoff(n).as_secs()).collect();
    assert_eq!(waits, [60, 120, 240, 480, 900, 900, 900]);
    assert_eq!(backoff(0).as_secs(), 60);
    assert_eq!(backoff(u32::MAX).as_secs(), 900);
}

#[tokio::test]
async fn a_failed_refresh_is_retried_after_one_two_four_eight_and_fifteen_minutes() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Status(503)));
    rig.keys.configure(vec![rig.source(1, "/org")]);
    wait_for("the first attempt", || rig.mock.discovery_requests() == 1).await;
    wait_for("its end", || rig.status_of(1).last_error.is_some()).await;
    // Without keys, a call is answered at once with the last error.
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::Failed(FetchError::Status)
    );

    for (before, minutes) in (1..).zip([1_u64, 2, 4, 8, 15, 15]) {
        rig.clock.advance(Duration::from_secs(minutes * 60 - 1));
        settle().await;
        assert_eq!(rig.mock.discovery_requests(), before, "{minutes} min");
        rig.clock.advance(Duration::from_secs(1));
        wait_for("the retry", || rig.mock.discovery_requests() == before + 1).await;
        rig.wait_attempt(1).await;
    }
    // Recovery: the next retry works, and the schedule starts over at an hour.
    rig.mock.set_fault(None);
    rig.clock.advance(Duration::from_secs(15 * 60));
    rig.wait_attempt(1).await;
    assert!(rig.keys.current(id(1)).await.is_ok());
    assert_eq!(rig.status_of(1).last_error, None);
}

#[tokio::test]
async fn a_good_set_is_refreshed_after_an_hour_and_at_most_five_minutes() {
    let rig = Rig::new();
    rig.load().await;
    assert_eq!(rig.mock.discovery_requests(), 1);
    rig.clock.advance(Duration::from_secs(60 * 60 - 1));
    settle().await;
    assert_eq!(rig.mock.discovery_requests(), 1);
    rig.clock
        .advance(REFRESH_JITTER_MAX + Duration::from_secs(1));
    wait_for("the refresh", || rig.mock.discovery_requests() == 2).await;
}

#[tokio::test]
async fn old_keys_are_used_for_24_hours_after_the_last_success_and_not_longer() {
    let rig = Rig::new();
    let first = rig.load().await;
    rig.mock.set_fault(Some(Fault::Status(500)));
    rig.attempt(1, AFTER_SUCCESS).await;
    rig.clock.advance(Duration::from_secs(22 * 3600 + 53 * 60));
    settle().await;
    // Exactly 24 hours after the success: still usable.
    rig.clock.advance(Duration::from_secs(60));
    settle().await;
    assert_eq!(rig.clock.wall() - WALL0, 24 * 3600);
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap().version,
        first.version
    );
    assert_eq!(rig.status_of(1).keys, 1);
    // A second later, not any more.
    rig.clock.advance(Duration::from_secs(1));
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::Expired
    );
    assert_eq!(rig.status_of(1).keys, 0);
    // A success brings the issuer back.
    rig.mock.set_fault(None);
    rig.clock.advance(AFTER_FAILURE);
    wait_for("the recovery", || rig.status_of(1).keys == 1).await;
    assert!(rig.keys.current(id(1)).await.unwrap().version > first.version);
}

#[tokio::test]
async fn the_age_is_the_larger_of_the_monotonic_and_the_wall_clock_age() {
    // Only the monotonic clock moves: a wall clock that was set back.
    let rig = Rig::new();
    rig.load().await;
    rig.mock.set_fault(Some(Fault::Status(500)));
    rig.clock.advance_mono_only(Duration::from_secs(25 * 3600));
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::Expired
    );

    // Only the wall clock moves: a machine that was suspended.
    let rig = Rig::new();
    rig.load().await;
    rig.mock.set_fault(Some(Fault::Status(500)));
    rig.clock.advance_wall_only(Duration::from_secs(25 * 3600));
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::Expired
    );

    // The wall clock is set back after 23 hours: the keys do not live longer.
    let rig = Rig::new();
    rig.load().await;
    rig.mock.set_fault(Some(Fault::Status(500)));
    rig.clock.advance(Duration::from_secs(23 * 3600));
    settle().await;
    rig.clock.set_wall_back(Duration::from_secs(10 * 3600));
    assert!(rig.keys.current(id(1)).await.is_ok());
    rig.clock.advance_mono_only(Duration::from_secs(3600 + 1));
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::Expired
    );
}

#[test]
fn the_age_of_keys_is_never_negative() {
    let loaded = Loaded {
        set: Arc::new(
            KeySet::parse(format!(r#"{{"keys":[{}]}}"#, MockKey::ec("a").jwk()).as_bytes())
                .unwrap(),
        ),
        digest: [0; 32],
        version: 1,
        mono: Duration::from_secs(100),
        wall: 1000,
    };
    assert_eq!(age(&loaded, Duration::from_secs(100), 1000), Duration::ZERO);
    assert_eq!(
        age(&loaded, Duration::from_secs(150), 900),
        Duration::from_secs(50)
    );
    assert_eq!(
        age(&loaded, Duration::from_secs(100), 1090),
        Duration::from_secs(90)
    );
    assert_eq!(
        age(&loaded, Duration::from_secs(10), i64::MIN),
        Duration::ZERO
    );
}

// ---------------------------------------------------------------- unknown key ids

#[tokio::test]
async fn an_unknown_key_causes_one_refetch_a_minute_and_a_failed_one_counts() {
    let rig = Rig::new();
    let first = rig.load().await;
    rig.mock.set_keys(vec![MockKey::ec("key-2")]);
    let base = rig.mock.discovery_requests();

    let second = newer(rig.keys.after_unknown_key(id(1), first.version).await);
    assert!(second.version > first.version);
    assert_eq!(rig.mock.discovery_requests(), base + 1);

    // The keys change again, but the minute is not over.
    rig.mock.set_keys(vec![MockKey::ec("key-3")]);
    nothing_newer(&rig.keys.after_unknown_key(id(1), second.version).await);
    rig.clock.advance(Duration::from_secs(59));
    settle().await;
    nothing_newer(&rig.keys.after_unknown_key(id(1), second.version).await);
    assert_eq!(rig.mock.discovery_requests(), base + 1);

    rig.clock.advance(Duration::from_secs(1));
    let third = newer(rig.keys.after_unknown_key(id(1), second.version).await);
    assert!(third.version > second.version);
    assert_eq!(rig.mock.discovery_requests(), base + 2);

    // A refetch that fails counts as well.
    rig.mock.set_fault(Some(Fault::Status(500)));
    rig.clock.advance(UNKNOWN_KEY_INTERVAL);
    settle().await;
    let attempts = rig.mock.discovery_requests();
    nothing_newer(&rig.keys.after_unknown_key(id(1), third.version).await);
    assert_eq!(rig.mock.discovery_requests(), attempts + 1);
    nothing_newer(&rig.keys.after_unknown_key(id(1), third.version).await);
    nothing_newer(&rig.keys.after_unknown_key(id(1), third.version).await);
    assert_eq!(rig.mock.discovery_requests(), attempts + 1);
    assert_eq!(rig.status_of(1).keys, 1);
}

#[tokio::test]
async fn newer_keys_that_are_already_stored_are_returned_at_once() {
    let rig = Rig::new();
    let first = rig.load().await;
    rig.mock.set_keys(vec![MockKey::ec("key-2")]);
    rig.attempt(1, AFTER_SUCCESS).await;
    let requests = rig.mock.requests();
    let got = newer(rig.keys.after_unknown_key(id(1), first.version).await);
    let now = rig.keys.current(id(1)).await.unwrap();
    assert_eq!(got.version, now.version);
    assert_eq!(rig.mock.requests(), requests);
    // Nothing newer than what the caller has: a refetch, which finds the same keys.
    nothing_newer(&rig.keys.after_unknown_key(id(1), now.version).await);
    assert_eq!(rig.mock.discovery_requests(), 3);
}

#[tokio::test]
async fn an_unknown_key_waits_for_a_fetch_that_is_running() {
    let rig = Rig::new();
    let first = rig.load().await;
    rig.mock.set_keys(vec![MockKey::ec("key-2")]);
    rig.mock.set_fault(Some(Fault::Hang));
    // The hourly refresh is running.
    rig.clock.advance(AFTER_SUCCESS);
    wait_for("the refresh to start", || rig.mock.hung() == 1).await;
    let before = rig.mock.discovery_requests();
    let keys = rig.keys.clone();
    let seen = first.version;
    let waiting = tokio::spawn(async move { keys.after_unknown_key(id(1), seen).await });
    settle().await;
    assert!(!waiting.is_finished());
    rig.mock.release();
    let got = newer(waiting.await.unwrap());
    assert!(got.version > first.version);
    // No second fetch was started for it.
    assert_eq!(rig.mock.discovery_requests(), before);
}

#[tokio::test]
async fn an_unknown_key_waits_ten_seconds_at_most() {
    let rig = Rig::new();
    let first = rig.load().await;
    rig.mock.set_fault(Some(Fault::Hang));
    let keys = rig.keys.clone();
    let seen = first.version;
    let waiting = tokio::spawn(async move { keys.after_unknown_key(id(1), seen).await });
    wait_for("the refetch to start", || rig.mock.hung() == 1).await;
    for _ in 0..12 {
        if waiting.is_finished() {
            break;
        }
        rig.clock.advance(Duration::from_secs(1));
        settle().await;
    }
    nothing_newer(&waiting.await.unwrap());
    rig.mock.release();
}

#[tokio::test]
async fn a_pinned_set_never_connects_and_never_ages() {
    let mock = MockIssuer::start_with(vec![MockKey::rsa("pin-1"), MockKey::ec("pin-2")]);
    let rig = Rig::with_mock(mock);
    let document = format!(
        r#"{{"keys":[{},{}]}}"#,
        rig.mock.key("pin-1").unwrap().jwk(),
        rig.mock.key("pin-2").unwrap().jwk()
    );
    let pinned = IssuerSource {
        id: id(1),
        url: rig.url("/org"),
        keys: KeySource::Pinned(Arc::from(document.into_bytes())),
    };
    rig.keys.configure(vec![pinned.clone()]);
    // Pinned issuers alone need no runtime, no thread and no timer.
    assert!(!rig.keys.has_runtime());
    let keys = rig.keys.current(id(1)).await.unwrap();
    assert_eq!(keys.keys.len(), 2);
    let issuer = rig.url("/org");
    assert!(
        verify(
            &keys,
            &issuer,
            &token(&rig, "pin-2", Algorithm::Es256, &issuer)
        )
        .is_ok()
    );
    // A caller that has older keys than the stored set is given the stored set at once.
    assert!(matches!(
        rig.keys.after_unknown_key(id(1), 0).await,
        Refetched::Newer(_)
    ));
    nothing_newer(&rig.keys.after_unknown_key(id(1), keys.version).await);

    rig.clock.advance(Duration::from_secs(400 * 24 * 3600));
    settle().await;
    assert_eq!(rig.keys.current(id(1)).await.unwrap().version, keys.version);
    let status = rig.status_of(1);
    assert!(status.pinned);
    assert_eq!(status.keys, 2);
    assert_eq!(status.last_success, None);
    assert_eq!(rig.mock.requests(), 0);
    // A probe of a pinned source only parses it.
    assert_eq!(rig.keys.probe(&pinned).await, Ok(2));
    assert_eq!(rig.mock.requests(), 0);

    // A pinned set that does not parse is refused, still without a connection.
    rig.keys.configure(vec![IssuerSource {
        keys: KeySource::Pinned(Arc::from(&b"not json"[..])),
        ..pinned
    }]);
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::Failed(FetchError::Keys(KeySetError::BadJson))
    );
    assert_eq!(rig.mock.requests(), 0);
    assert!(!rig.keys.has_runtime());
}

#[tokio::test]
async fn a_probe_leaves_the_cache_and_the_limits_alone() {
    let rig = Rig::new();
    let first = rig.load().await;
    rig.mock
        .set_keys(vec![MockKey::ec("key-2"), MockKey::ec("key-3")]);
    let status = rig.keys.status();
    let requests = rig.mock.requests();

    // For a stored issuer, and for one that is not stored.
    assert_eq!(rig.keys.probe(&rig.source(1, "/org")).await, Ok(2));
    assert_eq!(rig.keys.probe(&rig.source(7, "/other")).await, Ok(2));
    assert_eq!(rig.mock.requests(), requests + 4);
    assert_eq!(rig.keys.status(), status);
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap().version,
        first.version
    );
    assert!(rig.keys.current(id(7)).await.is_err());

    // The minute for an unknown key was not used up by the probe.
    assert!(matches!(
        rig.keys.after_unknown_key(id(1), first.version).await,
        Refetched::Newer(_)
    ));

    // A failing probe reports the reason, and reports nothing to the events.
    rig.mock.set_fault(Some(Fault::Status(500)));
    assert_eq!(
        rig.keys.probe(&rig.source(1, "/org")).await,
        Err(FetchError::Status)
    );
    assert_eq!(rig.events.all().len(), 0);
    assert_eq!(rig.status_of(1).last_error, None);
}

// ---------------------------------------------------------------- events

#[tokio::test]
async fn a_failed_refresh_is_reported_once_per_issuer_and_hour() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Status(500)));
    rig.keys
        .configure(vec![rig.source(1, "/a"), rig.source(2, "/b")]);
    wait_for("both first attempts", || {
        rig.status_of(1).last_error.is_some() && rig.status_of(2).last_error.is_some()
    })
    .await;
    wait_for("both reports", || {
        rig.events.count(1) == 1 && rig.events.count(2) == 1
    })
    .await;
    assert_eq!(rig.events.all()[0].1, FetchError::Status);

    // Three more failed attempts of each within the hour.
    let mut attempts = rig.mock.discovery_requests();
    for _ in 0..3 {
        rig.clock.advance(AFTER_FAILURE);
        attempts += 2;
        wait_for("both attempts", || {
            rig.mock.discovery_requests() == attempts
        })
        .await;
        wait_for("both ends", || {
            let wall = rig.clock.wall();
            [1, 2].iter().all(|n| {
                rig.status_of(*n)
                    .last_error
                    .is_some_and(|(at, _)| at == wall)
            })
        })
        .await;
    }
    assert_eq!(rig.events.count(1), 1);
    assert_eq!(rig.events.count(2), 1);

    // An hour after the first report, the next failure is reported again, for each.
    rig.clock.advance(AFTER_FAILURE);
    wait_for("the second reports", || {
        rig.events.count(1) == 2 && rig.events.count(2) == 2
    })
    .await;
}

#[tokio::test]
async fn the_hourly_refresh_failing_is_reported_with_the_issuers_id() {
    let rig = Rig::new();
    rig.load().await;
    rig.mock.set_fault(Some(Fault::Status(500)));
    rig.attempt(1, AFTER_SUCCESS).await;
    wait_for("the report", || !rig.events.all().is_empty()).await;
    assert_eq!(rig.events.all(), vec![(id(1), FetchError::Status)]);
}

#[tokio::test]
async fn a_slow_issuer_is_waited_for() {
    let rig = Rig::new();
    rig.mock
        .set_fault(Some(Fault::Delay(Duration::from_millis(300))));
    let started = Instant::now();
    rig.keys.configure(vec![rig.source(1, "/org")]);
    assert!(rig.keys.current(id(1)).await.is_ok());
    // Two requests, each held back.
    assert!(started.elapsed() >= Duration::from_millis(600));
}

#[tokio::test]
async fn hostile_bodies_are_refused_without_a_panic() {
    let rig = Rig::new();
    let deep = format!("{}1{}", "[".repeat(5000), "]".repeat(5000));
    let bodies: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0xff; 4096],
        b"\0\0\0".to_vec(),
        deep.into_bytes(),
        br#"{"keys":[{"kty":"RSA","kid":"a","n":"!!!","e":"AQAB"}]}"#.to_vec(),
        br#"{"keys":[{"kty":"EC","crv":"P-256","kid":"a","x":"AQ","y":"AQ"}]}"#.to_vec(),
        br#"{"keys":{"a":1}}"#.to_vec(),
        br#"{"keys":[1,2,3]}"#.to_vec(),
        br#"{"keys":[{"kty":"RSA","kid":"a","n":"AQ","e":"AQ"},{"kty":"RSA","kid":"a"}]}"#.to_vec(),
        "{\"keys\":[{\"kid\":\"\u{0}\",\"kty\":\"RSA\"}]}"
            .as_bytes()
            .to_vec(),
        b"{\"keys\":[]}\xff".to_vec(),
    ];
    for body in &bodies {
        rig.mock.set_keys_body(Some(body));
        let result = rig.keys.probe(&rig.source(1, "/org")).await;
        assert!(
            matches!(result, Err(FetchError::Keys(_))),
            "{result:?} for {} bytes",
            body.len()
        );
        rig.mock.set_keys_body(None);
        rig.mock.set_discovery_body(Some(body));
        let result = rig.keys.probe(&rig.source(1, "/org")).await;
        assert!(
            matches!(result, Err(FetchError::Discovery(_))),
            "{result:?} for {} bytes",
            body.len()
        );
        rig.mock.set_discovery_body(None);
    }
}

// ---------------------------------------------------------------- review fixes

/// A resolver with a list of answers, one per lookup; the last one repeats.
struct Answers {
    list: Vec<Vec<IpAddr>>,
    calls: AtomicUsize,
}

impl Answers {
    fn new(list: Vec<Vec<&str>>) -> Arc<Self> {
        Arc::new(Self {
            list: list
                .into_iter()
                .map(|l| l.into_iter().map(|a| a.parse().unwrap()).collect())
                .collect(),
            calls: AtomicUsize::new(0),
        })
    }
}

impl Resolver for Answers {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
        _: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        let n = self
            .calls
            .fetch_add(1, Ordering::SeqCst)
            .min(self.list.len() - 1);
        let answer = self.list[n].clone();
        Box::pin(async move { Ok(answer) })
    }
}

#[tokio::test]
async fn expired_keys_cause_a_fetch_when_the_issuer_works() {
    let rig = Rig::new();
    let first = rig.load().await;
    assert_eq!(rig.mock.discovery_requests(), 1);
    // The wall clock jumps; the hourly refresh is not due by the monotonic clock.
    rig.clock.advance_wall_only(Duration::from_secs(25 * 3600));
    let second = rig.keys.current(id(1)).await.unwrap();
    assert_eq!(rig.mock.discovery_requests(), 2);
    // The old keys were dropped, so the same document is a new load.
    assert!(second.version > first.version);
    assert_eq!(rig.status_of(1).keys, 1);
    // And with a changed key set, a new version.
    rig.mock.set_keys(vec![MockKey::ec("key-2")]);
    rig.clock.advance_wall_only(Duration::from_secs(25 * 3600));
    let third = rig.keys.current(id(1)).await.unwrap();
    assert!(third.version > second.version);
    assert_eq!(rig.mock.discovery_requests(), 3);
}

#[tokio::test]
async fn expired_keys_after_failures_wait_for_the_backoff() {
    let rig = Rig::new();
    rig.load().await;
    rig.mock.set_fault(Some(Fault::Status(500)));
    rig.attempt(1, AFTER_SUCCESS).await;
    let requests = rig.mock.discovery_requests();
    rig.clock.advance_wall_only(Duration::from_secs(25 * 3600));
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::Expired
    );
    settle().await;
    assert_eq!(rig.mock.discovery_requests(), requests);
}

#[tokio::test]
async fn the_age_counts_from_the_start_of_the_fetch() {
    let rig = Rig::new();
    rig.load().await;
    rig.mock.set_keys_fault(Some(Fault::Hang));
    rig.clock.advance(AFTER_SUCCESS);
    wait_for("the key request to hang", || rig.mock.hung() == 1).await;
    // While the answer is on its way, the wall clock jumps by three days.
    rig.clock.advance_wall_only(Duration::from_secs(72 * 3600));
    rig.mock.set_keys_fault(None);
    rig.mock.release();
    wait_for("the key request", || rig.mock.key_requests() == 2).await;
    settle().await;
    // The set that came back is as old as the start of that fetch, so it is not in use. A
    // fetch for a new one is made, and fails here.
    rig.mock.set_fault(Some(Fault::Status(500)));
    assert_eq!(
        rig.keys.current(id(1)).await.unwrap_err(),
        KeysUnavailable::Expired
    );
}

#[test]
fn the_debug_text_of_a_source_shows_no_url() {
    let exact = JwksRule::Exact("https://secret-host.example/keys".to_owned());
    assert!(!format!("{exact:?}").contains("secret-host"));
    let source = IssuerSource {
        id: id(3),
        url: "https://secret-issuer.example/org".to_owned(),
        keys: KeySource::Fetched {
            allow_private: false,
            jwks: exact,
        },
    };
    let text = format!("{source:?}");
    assert!(!text.contains("secret"), "{text}");
}

#[tokio::test]
async fn callers_that_go_away_take_their_waiting_tasks_with_them() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![rig.source(1, "/org")]);
    wait_for("the fetch to start", || rig.mock.hung() == 1).await;
    let calls: Vec<_> = (0..500)
        .map(|_| {
            let keys = rig.keys.clone();
            tokio::spawn(async move { keys.current(id(1)).await })
        })
        .collect();
    wait_for("the waiting tasks", || rig.keys.alive_tasks() > 400).await;
    for call in &calls {
        call.abort();
    }
    wait_for("the waiting tasks to end", || rig.keys.alive_tasks() < 10).await;
    // The fetch itself went on.
    assert_eq!(rig.mock.hung(), 1);
    rig.mock.release();
    assert!(rig.keys.current(id(1)).await.is_ok());
    assert_eq!(rig.mock.discovery_requests(), 1);
}

#[tokio::test]
async fn unknown_key_callers_that_go_away_take_their_waiting_tasks_with_them() {
    let rig = Rig::new();
    let seen = rig.load().await.version;
    rig.mock.set_fault(Some(Fault::Hang));
    let calls: Vec<_> = (0..300)
        .map(|_| {
            let keys = rig.keys.clone();
            tokio::spawn(async move { keys.after_unknown_key(id(1), seen).await })
        })
        .collect();
    wait_for("the waiting tasks", || rig.keys.alive_tasks() > 250).await;
    wait_for("the refetch to start", || rig.mock.hung() == 1).await;
    for call in &calls {
        call.abort();
    }
    wait_for("the waiting tasks to end", || rig.keys.alive_tasks() < 10).await;
    assert_eq!(rig.mock.hung(), 1);
    rig.mock.release();
    assert!(rig.keys.current(id(1)).await.is_ok());
}

#[tokio::test]
async fn a_task_that_has_ended_is_started_again_by_configure() {
    let rig = Rig::new();
    let source = rig.source(1, "/org");
    rig.keys.configure(vec![source.clone()]);
    rig.keys.current(id(1)).await.unwrap();
    let generation = rig.keys.generation_of(id(1)).unwrap();
    // An unchanged issuer with a running task keeps everything.
    rig.keys.configure(vec![source.clone()]);
    assert_eq!(rig.keys.generation_of(id(1)), Some(generation));
    assert_eq!(rig.mock.discovery_requests(), 1);

    // Its task ends for some reason.
    let task = rig.keys.end_task_for_test(id(1)).unwrap();
    wait_for("the task to end", || task.is_finished()).await;
    rig.keys.configure(vec![source]);
    assert_ne!(rig.keys.generation_of(id(1)), Some(generation));
    assert!(rig.keys.current(id(1)).await.is_ok());
    assert_eq!(rig.mock.discovery_requests(), 2);
}

#[tokio::test]
async fn an_unchanged_pinned_issuer_is_kept() {
    let rig = Rig::new();
    let document = format!(r#"{{"keys":[{}]}}"#, MockKey::ec("p").jwk());
    let pinned = IssuerSource {
        id: id(1),
        url: rig.url("/org"),
        keys: KeySource::Pinned(Arc::from(document.into_bytes())),
    };
    rig.keys.configure(vec![pinned.clone()]);
    let generation = rig.keys.generation_of(id(1)).unwrap();
    let version = rig.keys.current(id(1)).await.unwrap().version;
    rig.keys.configure(vec![pinned]);
    assert_eq!(rig.keys.generation_of(id(1)), Some(generation));
    assert_eq!(rig.keys.current(id(1)).await.unwrap().version, version);
}

#[tokio::test]
async fn one_probe_at_a_time_and_it_uses_a_slot() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    let slots = Arc::clone(&rig.keys.shared.core.slots);
    let (a, b) = (rig.source(7, "/a"), rig.source(8, "/b"));
    let (keys_a, keys_b) = (rig.keys.clone(), rig.keys.clone());
    let first = tokio::spawn(async move { keys_a.probe(&a).await });
    wait_for("the first probe's request", || rig.mock.hung() == 1).await;
    assert_eq!(slots.available_permits(), MAX_PARALLEL_FETCHES - 1);
    let second = tokio::spawn(async move { keys_b.probe(&b).await });
    settle().await;
    // The second one waits for the first; it holds no slot and made no request.
    assert_eq!(rig.mock.hung(), 1);
    assert_eq!(slots.available_permits(), 3);
    rig.mock.release();
    assert_eq!(first.await.unwrap(), Ok(1));
    assert_eq!(second.await.unwrap(), Ok(1));
    assert_eq!(slots.available_permits(), 4);
}

#[tokio::test]
async fn fetches_and_a_probe_together_are_at_most_four() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![
        rig.source(1, "/a"),
        rig.source(2, "/b"),
        rig.source(3, "/c"),
        rig.source(4, "/d"),
        rig.source(5, "/e"),
    ]);
    wait_for("four requests", || rig.mock.hung() == 4).await;
    let keys = rig.keys.clone();
    let probe_source = rig.source(9, "/p");
    let probe = tokio::spawn(async move { keys.probe(&probe_source).await });
    settle().await;
    assert_eq!(rig.mock.hung(), 4);
    assert_eq!(rig.mock.max_active(), 4);
    // One fetch ends; the waiting fifth issuer or the probe takes the slot, never both.
    rig.mock.release();
    assert_eq!(probe.await.unwrap(), Ok(1));
    assert!(rig.mock.max_active() <= 4);
}

#[tokio::test]
async fn the_wait_for_a_slot_counts_into_the_probe_time_limit() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![
        rig.source(1, "/a"),
        rig.source(2, "/b"),
        rig.source(3, "/c"),
        rig.source(4, "/d"),
    ]);
    wait_for("four requests", || rig.mock.hung() == 4).await;
    let keys = rig.keys.clone();
    let probe_source = rig.source(9, "/p");
    let probe = tokio::spawn(async move { keys.probe(&probe_source).await });
    settle().await;
    assert!(!probe.is_finished());
    rig.clock.advance(FETCH_TIMEOUT + Duration::from_secs(1));
    let result = tokio::time::timeout(Duration::from_secs(10), probe).await;
    assert_eq!(result.unwrap().unwrap(), Err(FetchError::Timeout));
    rig.mock.release();
}

#[tokio::test]
async fn a_probe_ends_when_the_issuers_are_cleared() {
    let rig = Rig::new();
    rig.mock.set_fault(Some(Fault::Hang));
    let keys = rig.keys.clone();
    let source = rig.source(9, "/p");
    let probe = tokio::spawn(async move { keys.probe(&source).await });
    wait_for("the request", || rig.mock.hung() == 1).await;
    rig.keys.clear();
    let result = tokio::time::timeout(Duration::from_secs(10), probe).await;
    assert_eq!(result.unwrap().unwrap(), Err(FetchError::Internal));
    // The slot is free again.
    assert_eq!(rig.keys.shared.core.slots.available_permits(), 4);
    rig.mock.release();
}

#[tokio::test]
async fn the_same_row_with_another_url_loses_its_old_keys() {
    let rig = Rig::new();
    let old = rig.load().await;
    // The new issuer's fetch hangs, so that nothing can have been loaded for it yet.
    rig.mock.set_fault(Some(Fault::Hang));
    rig.keys.configure(vec![rig.source(1, "/other")]);
    assert_eq!(rig.status_of(1).keys, 0);
    assert_eq!(rig.status_of(1).last_success, None);
    wait_for("the new fetch", || rig.mock.hung() == 1).await;
    assert_eq!(rig.status_of(1).keys, 0);
    // A caller does not get the old keys either.
    let keys = rig.keys.clone();
    let waiting = tokio::spawn(async move { keys.current(id(1)).await });
    settle().await;
    assert!(!waiting.is_finished());
    rig.mock.release();
    let new = waiting.await.unwrap().unwrap();
    assert!(new.version > old.version);
}

#[tokio::test]
async fn an_identical_document_restarts_the_age() {
    let rig = Rig::new();
    let first = rig.load().await;
    // Thirty hourly refreshes of the same document: 33 hours, the keys never go stale.
    for _ in 0..30 {
        rig.attempt(1, AFTER_SUCCESS).await;
    }
    assert!(rig.clock.wall() - WALL0 > 24 * 3600);
    let now = rig.keys.current(id(1)).await.unwrap();
    assert_eq!(now.version, first.version);
    assert_eq!(rig.mock.discovery_requests(), 31);
}

#[tokio::test]
async fn expired_keys_never_come_back_through_an_unknown_key() {
    // At the start of the call.
    let rig = Rig::new();
    rig.load().await;
    rig.mock.set_fault(Some(Fault::Status(500)));
    rig.attempt(1, AFTER_SUCCESS).await;
    rig.clock.advance_wall_only(Duration::from_secs(25 * 3600));
    nothing_newer(&rig.keys.after_unknown_key(id(1), 0).await);
    assert_eq!(rig.status_of(1).keys, 0);

    // While the call waits for the fetch it started: the set that fetch brings is already old.
    let rig = Rig::new();
    let first = rig.load().await;
    rig.mock.set_keys(vec![MockKey::ec("key-2")]);
    rig.mock.set_keys_fault(Some(Fault::Hang));
    let keys = rig.keys.clone();
    let call = tokio::spawn(async move { keys.after_unknown_key(id(1), first.version).await });
    wait_for("the key request to hang", || rig.mock.hung() == 1).await;
    rig.clock.advance_wall_only(Duration::from_secs(25 * 3600));
    rig.mock.set_keys_fault(None);
    rig.mock.release();
    nothing_newer(&call.await.unwrap());
}

#[tokio::test]
async fn generations_and_versions_never_restart_after_a_clear() {
    let rig = Rig::new();
    let first = rig.load().await;
    let generation = rig.keys.generation_of(id(1)).unwrap();
    rig.keys.clear();
    rig.keys.configure(vec![rig.source(1, "/org")]);
    assert!(rig.keys.generation_of(id(1)).unwrap() > generation);
    let second = rig.keys.current(id(1)).await.unwrap();
    assert!(second.version > first.version);
}

#[tokio::test]
async fn a_private_address_is_allowed_only_with_the_operators_permission() {
    // The first answer is the mock itself. The second address is private and never connected
    // to, since the first one answers.
    let answers = Answers::new(vec![vec!["127.0.0.1", "10.0.0.5"]]);
    let mock = MockIssuer::start();
    let client = mock.client_with(answers);
    let rig = Rig::with_client(mock, client);
    let mut source = rig.source(1, "/org");
    assert_eq!(rig.keys.probe(&source).await, Err(FetchError::Blocked));
    source.keys = KeySource::Fetched {
        allow_private: true,
        jwks: JwksRule::UnderIssuer,
    };
    assert_eq!(rig.keys.probe(&source).await, Ok(1));
    rig.keys.configure(vec![source]);
    assert!(rig.keys.current(id(1)).await.is_ok());
}

#[tokio::test]
async fn the_key_request_checks_the_address_again() {
    // The discovery request gets the mock; the key request is told a private address.
    let answers = Answers::new(vec![vec!["127.0.0.1"], vec!["10.0.0.5"]]);
    let mock = MockIssuer::start();
    let client = mock.client_with(answers);
    let rig = Rig::with_client(mock, client);
    assert_eq!(
        rig.keys.probe(&rig.source(1, "/org")).await,
        Err(FetchError::Blocked)
    );
    assert_eq!(rig.mock.discovery_requests(), 1);
    assert_eq!(rig.mock.key_requests(), 0);
}

#[tokio::test]
async fn dot_segments_in_the_issuers_own_path_are_refused() {
    let rig = Rig::new();
    assert_eq!(
        rig.keys.probe(&rig.source(1, "/org/../x")).await,
        Err(FetchError::JwksUriRefused)
    );
    assert_eq!(rig.mock.key_requests(), 0);
}
