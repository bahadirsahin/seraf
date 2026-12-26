//! Tests 54 to 59: enrollment, renewal and unenrolling over real TLS.
//!
//! Like the other tests of the runner API, nothing here prints a token, a key or a
//! response: assertions compare with `==` and use fixed messages.

use rcgen::{BasicConstraints, DnType};
use seraf_pki::{TokenId, TokenVerifier};
use seraf_proto::HEADER_RETRY_AFTER;
use seraf_proto::v1::enrollment_service_server::EnrollmentService;
use seraf_proto::v1::{EnrollResponse, GetStatusResponse, IssuedCertificate, RenewResponse};
use seraf_store::{AuditEvent, AuditOutcome, IdentityInfo, IdentityStatus};
use tonic::service::interceptor::InterceptedService;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use super::*;
use crate::api::pki::unix_time;

type Enrolling = EnrollmentServiceClient<InterceptedService<Channel, Revision>>;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A pending identity with `rules`.
fn make_identity(fx: &Fixture, who: &str, kind: IdentityKind, rules: &[Rule]) -> IdentityInfo {
    let name = IdentityName::new(who).unwrap();
    let info = fx.store.create_identity(&name, kind).unwrap();
    for rule in rules {
        fx.store.add_rule(&name, rule).unwrap();
    }
    info
}

fn mac(fx: &Fixture) -> TokenMacKey {
    TokenMacKey::from_bytes(fx.store.enrollment_token_key().unwrap().as_bytes())
}

/// Stores `verifier` under `id` for `info`, as `serafd token create` would.
fn store_token(
    fx: &Fixture,
    info: &IdentityInfo,
    id: [u8; 10],
    verifier: &TokenVerifier,
    created_at: i64,
    expires_at: i64,
) {
    fx.store
        .put_enrollment_token_for(
            &info.name,
            info.id,
            id,
            &verifier.to_bytes(),
            info.kind,
            created_at,
            expires_at,
        )
        .unwrap();
}

/// A token made `issued_ago` seconds ago that lives `ttl` seconds, stored for `info`.
fn token_made(fx: &Fixture, info: &IdentityInfo, issued_ago: i64, ttl: u64) -> String {
    let at = ca::now_secs() - issued_ago;
    let new = EnrollmentToken::generate(
        &mac(fx),
        info.id,
        info.kind,
        unix_time(at),
        Duration::from_secs(ttl),
    )
    .unwrap();
    let expires = i64::try_from(new.binding.expires_at.as_secs()).unwrap();
    store_token(
        fx,
        info,
        new.token.id().to_bytes(),
        &new.verifier,
        at,
        expires,
    );
    new.token.to_text().expose_secret().to_owned()
}

/// A valid token for `info`, good for 15 minutes.
fn new_token(fx: &Fixture, info: &IdentityInfo) -> String {
    token_made(fx, info, 0, 900)
}

fn csr_of(key: &KeyPair) -> Vec<u8> {
    CertificateParams::default()
        .serialize_request(key)
        .unwrap()
        .der()
        .as_ref()
        .to_vec()
}

async fn anonymous(fx: &Fixture) -> Enrolling {
    EnrollmentServiceClient::with_interceptor(fx.channel(None).await, Revision::current())
}

async fn enroll_with(
    client: &mut Enrolling,
    token: &str,
    csr: Vec<u8>,
) -> Result<EnrollResponse, Status> {
    client
        .enroll(EnrollRequest {
            token: token.to_owned(),
            csr,
        })
        .await
        .map(tonic::Response::into_inner)
}

/// The client a certificate from the API makes, with the key it was requested for.
fn client_from(name: &str, id: IdentityId, issued: &IssuedCertificate, key: &KeyPair) -> Client {
    let der = CertificateDer::from(issued.certificate.clone());
    let parsed = seraf_pki::parse_client_certificate(&der).unwrap();
    Client {
        name: IdentityName::new(name).unwrap(),
        id,
        serial: *parsed.serial.as_bytes(),
        not_after: issued.not_after,
        chain: vec![der],
        key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    }
}

fn enrolled_client(response: &EnrollResponse, key: &KeyPair) -> Client {
    let identity = response.identity.as_ref().unwrap();
    client_from(
        &identity.name,
        identity.id.parse().unwrap(),
        response.certificate.as_ref().unwrap(),
        key,
    )
}

async fn status_of(fx: &Fixture, client: &Client) -> Result<GetStatusResponse, Status> {
    fx.identities(fx.channel(Some(client)).await)
        .get_status(GetStatusRequest {})
        .await
        .map(tonic::Response::into_inner)
}

async fn answer_of(fx: &Fixture, client: &Client) -> Answer {
    answer(status_of(fx, client).await)
}

async fn renew_as(
    fx: &Fixture,
    client: &Client,
    new_key: &KeyPair,
) -> Result<RenewResponse, Status> {
    fx.identities(fx.channel(Some(client)).await)
        .renew(RenewRequest {
            csr: csr_of(new_key),
        })
        .await
        .map(tonic::Response::into_inner)
}

fn audit(fx: &Fixture, action: &str, outcome: AuditOutcome) -> Vec<AuditEvent> {
    fx.store
        .audit_events(500)
        .unwrap()
        .into_iter()
        .filter(|e| e.action == action && e.outcome == outcome)
        .collect()
}

fn refused(status: &Status) -> Option<Reason> {
    reason_of(status)
}

fn status_of_identity(fx: &Fixture, name: &str) -> IdentityStatus {
    let wanted = IdentityName::new(name).unwrap();
    fx.store
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name == wanted)
        .unwrap()
        .status
}

/// Whether the log has a line with all of `parts`.
fn logged(parts: &[&str]) -> bool {
    log_text()
        .lines()
        .any(|line| parts.iter().all(|p| line.contains(p)))
}

/// A certificate for `key` that the CA signed but the server has no record of.
fn unrecorded(fx: &Fixture, info: &IdentityInfo, key: &KeyPair) -> Client {
    let csr = VerifiedCsr::from_der(&csr_of(key)).unwrap();
    let issued = fx
        .active_ca()
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: info.id,
                kind: info.kind,
                name: &info.name,
                not_after_cap: None,
            },
            ca::now(),
        )
        .unwrap();
    Client {
        name: info.name.clone(),
        id: info.id,
        serial: *issued.serial.as_bytes(),
        not_after: 0,
        chain: vec![issued.der],
        key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    }
}

// ---------------------------------------------------------------------------
// Test 54: the happy path, and every token failure
// ---------------------------------------------------------------------------

#[tokio::test]
async fn enroll_issues_a_certificate_that_works() {
    let fx = fixture();
    let info = make_identity(&fx, "enr-runner", IdentityKind::Runner, &web_rules());
    let token = new_token(&fx, &info);
    let key = keypair_p384();
    let mut enroll = anonymous(&fx).await;
    let before = ca::now_secs();
    let response = enroll_with(&mut enroll, &token, csr_of(&key))
        .await
        .unwrap();

    let identity = response.identity.as_ref().unwrap();
    assert!(identity.id == info.id.to_string());
    assert!(identity.name == "enr-runner");
    assert!(identity.kind == seraf_proto::v1::IdentityKind::Runner as i32);
    assert!(identity.enrolled_at >= before);
    assert!(identity.expires_at.is_none());
    let issued = response.certificate.as_ref().unwrap();
    // Every CA the client must trust, and a runner certificate of 30 days.
    assert!(issued.ca_certificates == [fx.ca_der.clone()]);
    assert!(issued.not_after > before + 29 * 86_400 && issued.not_after <= before + 31 * 86_400);

    // The certificate is the one the server recorded, and it gets in.
    let client = enrolled_client(&response, &key);
    let status = status_of(&fx, &client).await.unwrap();
    assert!(status.certificate_serial == client.serial.to_vec());
    assert!(status.certificate_state == CertificateState::Current as i32);
    assert!(status.certificate_not_after == issued.not_after);
    assert!(status.rules.len() == 2);
    assert!(status_of_identity(&fx, "enr-runner") == IdentityStatus::Active);
    assert!(logged(&["identity enr-runner enrolled from"]));
    let ok = audit(&fx, "identity.enroll", AuditOutcome::Success);
    assert!(
        ok.iter().any(|e| e.actor == "identity:enr-runner"),
        "the enrollment was not audited"
    );
    // The token and the key are nowhere in the log.
    assert!(!log_text().contains(&token));
}

#[tokio::test]
async fn a_personal_identity_expires_thirty_days_after_enrolling() {
    let fx = fixture();
    let info = make_identity(&fx, "enr-person", IdentityKind::Personal, &web_rules());
    let token = new_token(&fx, &info);
    let key = keypair_p256();
    let mut enroll = anonymous(&fx).await;
    let before = ca::now_secs();
    let response = enroll_with(&mut enroll, &token, csr_of(&key))
        .await
        .unwrap();
    let identity = response.identity.as_ref().unwrap();
    assert!(identity.kind == seraf_proto::v1::IdentityKind::Personal as i32);
    let expires = identity.expires_at.unwrap();
    assert!(expires >= before + 30 * 86_400 && expires <= before + 30 * 86_400 + 60);
    // Its certificate lives 7 days.
    let not_after = response.certificate.as_ref().unwrap().not_after;
    assert!(not_after >= before + 7 * 86_400 - 60 && not_after <= before + 7 * 86_400 + 60);
    let client = enrolled_client(&response, &key);
    assert!(answer_of(&fx, &client).await == Answer::Ok);
}

#[tokio::test]
async fn every_token_failure_gets_one_answer_and_the_exact_reason_goes_to_log_and_audit() {
    let fx = fixture();
    let mut enroll = anonymous(&fx).await;
    let key = keypair_p384();
    let csr = csr_of(&key);
    let mut answers: Vec<Status> = Vec::new();
    let mut texts: Vec<String> = Vec::new();

    // Reuse.
    let used = make_identity(&fx, "tok-used", IdentityKind::Runner, &web_rules());
    let token = new_token(&fx, &used);
    enroll_with(&mut enroll, &token, csr.clone()).await.unwrap();
    answers.push(
        enroll_with(&mut enroll, &token, csr_of(&keypair_p384()))
            .await
            .unwrap_err(),
    );
    texts.push(token);

    // Expiry: made 2000 s ago for 60 s.
    let old = make_identity(&fx, "tok-old", IdentityKind::Runner, &web_rules());
    let token = token_made(&fx, &old, 2000, 60);
    answers.push(
        enroll_with(&mut enroll, &token, csr.clone())
            .await
            .unwrap_err(),
    );
    texts.push(token);

    // A wrong secret: the id of one token with the verifier of another.
    let wrong = make_identity(&fx, "tok-wrong", IdentityKind::Runner, &web_rules());
    let a = EnrollmentToken::generate(
        &mac(&fx),
        wrong.id,
        wrong.kind,
        ca::now(),
        Duration::from_secs(900),
    )
    .unwrap();
    let b = EnrollmentToken::generate(
        &mac(&fx),
        wrong.id,
        wrong.kind,
        ca::now(),
        Duration::from_secs(900),
    )
    .unwrap();
    let expires = i64::try_from(a.binding.expires_at.as_secs()).unwrap();
    store_token(
        &fx,
        &wrong,
        b.token.id().to_bytes(),
        &a.verifier,
        ca::now_secs(),
        expires,
    );
    let token = b.token.to_text().expose_secret().to_owned();
    answers.push(
        enroll_with(&mut enroll, &token, csr.clone())
            .await
            .unwrap_err(),
    );
    texts.push(token);

    // An id the server does not know.
    let unknown = make_identity(&fx, "tok-none", IdentityKind::Runner, &web_rules());
    let never_stored = EnrollmentToken::generate(
        &mac(&fx),
        unknown.id,
        unknown.kind,
        ca::now(),
        Duration::from_secs(900),
    )
    .unwrap();
    let token = never_stored.token.to_text().expose_secret().to_owned();
    answers.push(
        enroll_with(&mut enroll, &token, csr.clone())
            .await
            .unwrap_err(),
    );
    texts.push(token);

    // Text that is not a token at all.
    answers.push(
        enroll_with(&mut enroll, "not a token", csr.clone())
            .await
            .unwrap_err(),
    );

    // The client sees the same answer five times.
    let first = &answers[0];
    for status in &answers {
        assert!(refused(status) == Some(Reason::EnrollmentRefused));
        assert!(status.code() == Code::Unauthenticated);
        assert!(status.message() == ApiError::EnrollmentRefused.message());
        assert!(status.message() == first.message());
    }
    // None of the identities got a certificate from these calls.
    for name in ["tok-old", "tok-wrong", "tok-none"] {
        assert!(status_of_identity(&fx, name) == IdentityStatus::Pending);
    }

    // The log and the audit say which check failed.
    assert!(logged(&[
        "identity tok-used",
        "refused from",
        "already used at"
    ]));
    assert!(logged(&["identity tok-old", "refused from", "expired at"]));
    assert!(logged(&[
        "identity tok-wrong",
        "refused from",
        "wrong secret"
    ]));
    assert!(logged(&[
        "refused from",
        "was not created on this server",
        &TokenId::from_bytes(never_stored.token.id().to_bytes()).to_string()
    ]));
    assert!(logged(&["refused from", "is not an enrollment token"]));
    let denied = audit(&fx, "identity.enroll", AuditOutcome::Denied);
    let has = |actor: &str, part: &str| {
        denied
            .iter()
            .any(|e| e.actor == actor && e.detail.contains(part))
    };
    assert!(has("identity:tok-used", "already used at"));
    assert!(has("identity:tok-old", "expired at"));
    assert!(has("identity:tok-wrong", "wrong secret"));
    assert!(has("anonymous", "unknown token id"));
    // No token's text reaches the log or the audit.
    let log = log_text();
    for text in &texts {
        assert!(!log.contains(text.as_str()), "a token reached the log");
        assert!(
            denied.iter().all(|e| !e.detail.contains(text.as_str())),
            "a token reached the audit"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 55: the rate limit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_eleventh_enroll_in_a_minute_is_rate_limited() {
    let fx = fixture();
    let info = make_identity(&fx, "rate-1", IdentityKind::Runner, &web_rules());
    let token = new_token(&fx, &info);
    let mut enroll = anonymous(&fx).await;
    let csr = csr_of(&keypair_p384());
    // Ten calls with text that is no token: each is refused as such.
    for _ in 0..10 {
        let status = enroll_with(&mut enroll, "x", csr.clone())
            .await
            .unwrap_err();
        assert!(refused(&status) == Some(Reason::EnrollmentRefused));
    }
    // The eleventh is limited, even with a good token, and uses the token up for nobody.
    let status = enroll_with(&mut enroll, &token, csr.clone())
        .await
        .unwrap_err();
    assert!(refused(&status) == Some(Reason::RateLimited));
    assert!(status.code() == Code::ResourceExhausted);
    assert!(status.message() == ApiError::RateLimited { retry_after: 1 }.message());
    assert!(status_of_identity(&fx, "rate-1") == IdentityStatus::Pending);
    assert!(logged(&["enrollment rate limit reached (10 per minute)"]));
    // The limit is over all callers, not per connection: another connection is limited too.
    let mut other = anonymous(&fx).await;
    let status = enroll_with(&mut other, &token, csr).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::RateLimited));
    // Authenticated calls are not counted against it.
    let runner = fx.runner("rate-2", &web_rules());
    assert!(answer_of(&fx, &runner).await == Answer::Ok);
}

/// Whether the `seraf-retry-after` trailer of an answer is the wait of a limit that gives one
/// request every `seconds`. The limit refills while the test sends its requests, so on a slow
/// machine the wait is shorter by up to the time since `first`, taken before the first request.
fn waits_for(status: &Status, seconds: u64, first: Instant) -> bool {
    let wait = status.metadata().get(HEADER_RETRY_AFTER);
    let wait: u64 = wait.unwrap().to_str().unwrap().parse().unwrap();
    let wait = Duration::from_secs(wait);
    let full = Duration::from_secs(seconds);
    wait <= full && wait + first.elapsed() >= full
}

#[tokio::test]
async fn a_configured_total_limit_takes_effect_with_its_wait_and_survives_a_restart() {
    let fx = fixture_with(|c| c.enroll_per_minute = 5);
    let mut enroll = anonymous(&fx).await;
    let csr = csr_of(&keypair_p384());
    let first = Instant::now();
    for _ in 0..5 {
        let status = enroll_with(&mut enroll, "x", csr.clone())
            .await
            .unwrap_err();
        assert!(refused(&status) == Some(Reason::EnrollmentRefused));
    }
    // The sixth is limited, and the wait is the one the configured rate gives: 12 seconds.
    let status = enroll_with(&mut enroll, "x", csr.clone())
        .await
        .unwrap_err();
    assert!(refused(&status) == Some(Reason::RateLimited));
    assert!(waits_for(&status, 12, first));
    assert!(logged(&[
        "enrollment rate limit reached (5 per minute)",
        "raise `--enroll-limit`;",
    ]));
    assert!(!logged(&["enrollment rate limit reached (10 per minute)"]));

    // Seal and unseal build the listener again: the configured limit is still the one.
    fx.seal();
    fx.wait_for(Listener::Closed(ListenerReason::Sealed));
    fx.unseal();
    fx.wait_for(Listener::Listening);
    let mut enroll = anonymous(&fx).await;
    let first = Instant::now();
    for _ in 0..5 {
        let status = enroll_with(&mut enroll, "x", csr.clone())
            .await
            .unwrap_err();
        assert!(refused(&status) == Some(Reason::EnrollmentRefused));
    }
    let status = enroll_with(&mut enroll, "x", csr).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::RateLimited));
    assert!(waits_for(&status, 12, first));
}

#[tokio::test]
async fn a_configured_limit_per_source_takes_effect_with_its_wait_and_survives_a_restart() {
    let fx = fixture_with(|c| c.enroll_per_source = 4);
    let mut enroll = anonymous(&fx).await;
    let csr = csr_of(&keypair_p384());
    let first = Instant::now();
    for _ in 0..4 {
        let status = enroll_with(&mut enroll, "x", csr.clone())
            .await
            .unwrap_err();
        assert!(refused(&status) == Some(Reason::EnrollmentRefused));
    }
    let status = enroll_with(&mut enroll, "x", csr.clone())
        .await
        .unwrap_err();
    assert!(refused(&status) == Some(Reason::RateLimited));
    assert!(waits_for(&status, 15, first));
    assert!(logged(&[
        "enrollment rate limit for one source reached (4 per minute)",
        "raise `--enroll-limit-per-source`;",
    ]));

    fx.seal();
    fx.wait_for(Listener::Closed(ListenerReason::Sealed));
    fx.unseal();
    fx.wait_for(Listener::Listening);
    let mut enroll = anonymous(&fx).await;
    let first = Instant::now();
    for _ in 0..4 {
        let status = enroll_with(&mut enroll, "x", csr.clone())
            .await
            .unwrap_err();
        assert!(refused(&status) == Some(Reason::EnrollmentRefused));
    }
    let status = enroll_with(&mut enroll, "x", csr).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::RateLimited));
    assert!(waits_for(&status, 15, first));
}

#[tokio::test]
async fn one_source_gets_three_enrolls_a_minute_and_cannot_drain_the_total() {
    // Over TLS, from one address, with the production limit of 3 per source.
    let fx = fixture_with(|c| c.enroll_per_source = 3);
    let info = make_identity(&fx, "src-1", IdentityKind::Runner, &web_rules());
    let token = new_token(&fx, &info);
    let mut enroll = anonymous(&fx).await;
    let csr = csr_of(&keypair_p384());
    for _ in 0..3 {
        let status = enroll_with(&mut enroll, "x", csr.clone())
            .await
            .unwrap_err();
        assert!(refused(&status) == Some(Reason::EnrollmentRefused));
    }
    let status = enroll_with(&mut enroll, &token, csr).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::RateLimited));
    assert!(status_of_identity(&fx, "src-1") == IdentityStatus::Pending);
    assert!(logged(&["enrollment rate limit for one source reached"]));

    // Calls that a source's limit refuses do not use up the total of 10 a minute: the
    // service is called directly, with the peer addresses of five sources.
    let shared = Arc::new(
        super::super::Shared::new(Arc::clone(&fx.store), None).with_ca(Arc::new(
            crate::api::pki::load(&fx.store, crate::ca::now_secs()).unwrap(),
        )),
    );
    let service = super::super::enrollment::Enrollment::new(shared);
    let call = |source: &str| {
        let mut request = Request::new(EnrollRequest {
            token: "x".to_owned(),
            csr: vec![],
        });
        request
            .extensions_mut()
            .insert(crate::api::listener::PeerInfo {
                addr: format!("{source}:5000").parse().unwrap(),
                client_cert: None,
                seat: None,
            });
        request
    };
    let reason = |result: Result<_, Status>| result.err().and_then(|s| reason_of(&s));
    // The first source uses its three and is limited, many times over.
    for _ in 0..3 {
        let result = service.enroll(call("10.0.0.1")).await;
        assert!(reason(result) == Some(Reason::EnrollmentRefused));
    }
    for _ in 0..20 {
        let result = service.enroll(call("10.0.0.1")).await;
        assert!(reason(result) == Some(Reason::RateLimited));
    }
    // Three more sources use nine more calls: ten in all, none of them from the 20 above.
    for source in ["10.0.0.2", "10.0.0.3", "10.0.0.4"] {
        let used = if source == "10.0.0.4" { 1 } else { 3 };
        for _ in 0..used {
            let result = service.enroll(call(source)).await;
            assert!(reason(result) == Some(Reason::EnrollmentRefused));
        }
    }
    // The total is now spent: a fresh source is limited by it.
    let result = service.enroll(call("10.0.0.5")).await;
    assert!(reason(result) == Some(Reason::RateLimited));
}

// ---------------------------------------------------------------------------
// Test 56: two Enrolls with one token
// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_enrolls_with_one_token_record_exactly_one_certificate() {
    let fx = fixture();
    let mut one = anonymous(&fx).await;
    let mut two = anonymous(&fx).await;
    for round in 0..4 {
        let who = format!("race-{round}");
        let info = make_identity(&fx, &who, IdentityKind::Runner, &web_rules());
        let token = new_token(&fx, &info);
        let (key_a, key_b) = (keypair_p384(), keypair_p256());
        let (csr_a, csr_b) = (csr_of(&key_a), csr_of(&key_b));
        let (a, b) = tokio::join!(
            enroll_with(&mut one, &token, csr_a),
            enroll_with(&mut two, &token, csr_b)
        );
        // Exactly one wins; the other gets the one answer for a used token.
        let (winner, key, loser) = match (a, b) {
            (Ok(won), Err(lost)) => (won, key_a, lost),
            (Err(lost), Ok(won)) => (won, key_b, lost),
            _ => panic!("not exactly one enrollment succeeded"),
        };
        assert!(refused(&loser) == Some(Reason::EnrollmentRefused));
        let client = enrolled_client(&winner, &key);
        assert!(answer_of(&fx, &client).await == Answer::Ok);
        assert!(status_of_identity(&fx, &who) == IdentityStatus::Active);

        // The certificate the loser's call issued was never recorded: if it ever got out,
        // the server does not know it.
        let stray = unrecorded(&fx, &info, &keypair_p384());
        assert!(
            answer_of(&fx, &stray).await == Answer::Refused(Reason::UnknownCertificate),
            "a certificate that was never recorded was accepted"
        );
        // And the winner's is still the identity's only current one.
        let status = status_of(&fx, &client).await.unwrap();
        assert!(status.certificate_state == CertificateState::Current as i32);
        let wins = audit(&fx, "identity.enroll", AuditOutcome::Success)
            .into_iter()
            .filter(|e| e.actor == format!("identity:{who}"))
            .count();
        assert!(wins == 1, "an identity enrolled twice with one token");
    }
}

// ---------------------------------------------------------------------------
// Test 57: the certificate request
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_refused_request_leaves_the_token_usable_and_extras_in_it_are_ignored() {
    let fx = fixture();
    let info = make_identity(&fx, "csr-1", IdentityKind::Runner, &web_rules());
    let token = new_token(&fx, &info);
    let mut enroll = anonymous(&fx).await;

    // A signature that does not verify.
    let mut bad = csr_of(&keypair_p384());
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    let status = enroll_with(&mut enroll, &token, bad).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::CsrRefused));
    assert!(status.code() == Code::InvalidArgument);
    assert!(status.message().contains("bad signature"));

    // Key types other than P-384 and P-256.
    for algorithm in [&PKCS_ECDSA_P521_SHA512, &PKCS_ED25519, &PKCS_RSA_SHA256] {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let status = enroll_with(&mut enroll, &token, csr_of(&key))
            .await
            .unwrap_err();
        assert!(refused(&status) == Some(Reason::CsrRefused));
        assert!(status.message().contains("unsupported key type"));
    }

    // Larger than 4 KiB, and not a request at all.
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "x".repeat(5000));
    let large = params
        .serialize_request(&keypair_p384())
        .unwrap()
        .der()
        .as_ref()
        .to_vec();
    assert!(large.len() > 4096);
    let status = enroll_with(&mut enroll, &token, large).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::CsrRefused));
    assert!(status.message().contains("larger than 4 KiB"));
    for junk in [vec![], vec![1, 2, 3]] {
        let status = enroll_with(&mut enroll, &token, junk).await.unwrap_err();
        assert!(refused(&status) == Some(Reason::CsrRefused));
        assert!(status.message().contains("not a well-formed request"));
    }
    // Every refusal left the token unused, so it still works.
    assert!(status_of_identity(&fx, "csr-1") == IdentityStatus::Pending);

    // A request for names, a CA and other usages is answered with a plain client
    // certificate for its key (a P-256 key here): everything else in it is ignored.
    let key = keypair_p256();
    let mut params = CertificateParams::new(vec!["evil.example.org".to_owned()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params
        .distinguished_name
        .push(DnType::CommonName, "somebody-else");
    let csr = params
        .serialize_request(&key)
        .unwrap()
        .der()
        .as_ref()
        .to_vec();
    let response = enroll_with(&mut enroll, &token, csr).await.unwrap();
    let issued = response.certificate.as_ref().unwrap();
    let (_, cert) = X509Certificate::from_der(&issued.certificate).unwrap();
    assert!(cert.subject().to_string() == "CN=csr-1");
    let names: Vec<_> = cert
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|n| matches!(n, GeneralName::URI(_)))
        .collect();
    assert!(
        names == [true],
        "the certificate has other names than its URI"
    );
    let usage = cert.extended_key_usage().unwrap().unwrap().value;
    assert!(usage.client_auth && !usage.server_auth && !usage.any && !usage.code_signing);
    assert!(!cert.is_ca());
    let key_usage = cert.key_usage().unwrap().unwrap().value;
    assert!(key_usage.digital_signature() && !key_usage.key_cert_sign() && !key_usage.crl_sign());
    // It is for the request's key: a P-256 client uses it.
    let client = enrolled_client(&response, &key);
    assert!(answer_of(&fx, &client).await == Answer::Ok);
}

// ---------------------------------------------------------------------------
// Test 58: renewal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn renewal_runs_the_current_previous_replaced_cycle() {
    let fx = fixture();
    let (k1, k2, k3) = (keypair_p384(), keypair_p384(), keypair_p256());
    let c1 = fx.enroll("ren-1", IdentityKind::Runner, &web_rules(), &k1);

    // c1 renews: c2 is current and c1 previous. Both get in; c1 reports `previous`.
    let before = ca::now_secs();
    let first = renew_as(&fx, &c1, &k2).await.unwrap();
    let issued = first.certificate.as_ref().unwrap();
    assert!(issued.ca_certificates == [fx.ca_der.clone()]);
    assert!(
        issued.not_after > before + 29 * 86_400,
        "a runner renews for 30 days"
    );
    let c2 = client_from("ren-1", c1.id, issued, &k2);
    let status = status_of(&fx, &c1).await.unwrap();
    assert!(status.certificate_state == CertificateState::Previous as i32);
    let status = status_of(&fx, &c2).await.unwrap();
    assert!(status.certificate_state == CertificateState::Current as i32);
    assert!(status.certificate_serial == c2.serial.to_vec());

    // c2 renews: c3 current, c2 previous, and c1, two renewals old, is replaced.
    let second = renew_as(&fx, &c2, &k3).await.unwrap();
    let c3 = client_from("ren-1", c1.id, second.certificate.as_ref().unwrap(), &k3);
    assert!(answer_of(&fx, &c1).await == Answer::Refused(Reason::Superseded));
    assert!(answer_of(&fx, &c2).await == Answer::Ok);
    let status = status_of(&fx, &c3).await.unwrap();
    assert!(status.certificate_state == CertificateState::Current as i32);
    assert!(audit(&fx, "certificate.renew", AuditOutcome::Success).len() == 2);
    assert!(
        !audit(&fx, "certificate.reuse", AuditOutcome::Denied).is_empty(),
        "the use of a replaced certificate was not audited"
    );
    // The identity itself is untouched.
    assert!(status_of_identity(&fx, "ren-1") == IdentityStatus::Active);
}

#[tokio::test]
async fn a_renewal_with_the_same_key_is_refused_and_changes_nothing() {
    let fx = fixture();
    let key = keypair_p384();
    let c1 = fx.enroll("ren-same", IdentityKind::Runner, &web_rules(), &key);
    // A new request for the same key (a new request, not the same bytes).
    let status = renew_as(&fx, &c1, &key).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::SameKey));
    assert!(status.code() == Code::InvalidArgument);
    assert!(status.message() == ApiError::SameKey.message());
    let after = status_of(&fx, &c1).await.unwrap();
    assert!(after.certificate_serial == c1.serial.to_vec());
    assert!(after.certificate_state == CertificateState::Current as i32);
    // A request that fails its own check is refused before the key is compared.
    let status = fx
        .identities(fx.channel(Some(&c1)).await)
        .renew(RenewRequest { csr: vec![1, 2, 3] })
        .await
        .unwrap_err();
    assert!(refused(&status) == Some(Reason::CsrRefused));
}

#[tokio::test]
async fn a_lost_renewal_response_is_retried_from_the_old_certificate() {
    let fx = fixture();
    let (k1, k2, k3) = (keypair_p384(), keypair_p384(), keypair_p384());
    let c1 = fx.enroll("ren-lost", IdentityKind::Runner, &web_rules(), &k1);

    // The first renewal happens on the server, but its response never arrives: the client
    // has no c2. (It is built here only to see what became of it.)
    let lost = renew_as(&fx, &c1, &k2).await.unwrap();
    let c2 = client_from("ren-lost", c1.id, lost.certificate.as_ref().unwrap(), &k2);
    // c1 still works: it is previous, and its successor was never used.
    assert!(answer_of(&fx, &c1).await == Answer::Ok);
    // The client renews again, from c1, with a new key.
    let retried = renew_as(&fx, &c1, &k3).await.unwrap();
    let c3 = client_from(
        "ren-lost",
        c1.id,
        retried.certificate.as_ref().unwrap(),
        &k3,
    );
    // The unused certificate of the lost response was deleted, not kept; c3 is current.
    assert!(answer_of(&fx, &c2).await == Answer::Refused(Reason::UnknownCertificate));
    let status = status_of(&fx, &c3).await.unwrap();
    assert!(status.certificate_state == CertificateState::Current as i32);
    // And c1 is previous, still within its grace period.
    let status = status_of(&fx, &c1).await.unwrap();
    assert!(status.certificate_state == CertificateState::Previous as i32);
}

/// The number of rows in the `certificates` table, read from the database by the
/// store's own check, which also confirms that the rows still match their MACs.
fn certificate_rows(fx: &Fixture) -> i64 {
    let report = fx.store.verify_access().unwrap();
    assert!(report.is_ok(), "the access data failed its check");
    let at = seraf_store::Table::ALL
        .iter()
        .position(|t| *t == seraf_store::Table::Certificates)
        .unwrap();
    i64::from(report.counts[at])
}

#[tokio::test]
async fn renewing_too_often_is_rate_limited_per_identity() {
    let fx = fixture();
    let c1 = fx.enroll(
        "ren-fast",
        IdentityKind::Runner,
        &web_rules(),
        &keypair_p384(),
    );
    let other = fx.enroll(
        "ren-calm",
        IdentityKind::Runner,
        &web_rules(),
        &keypair_p384(),
    );
    // Three quick renewals (a burst), then the fourth is refused.
    let mut current = c1;
    for _ in 0..3 {
        let key = keypair_p384();
        let renewed = renew_as(&fx, &current, &key).await.unwrap();
        current = client_from(
            "ren-fast",
            current.id,
            renewed.certificate.as_ref().unwrap(),
            &key,
        );
    }
    let status = renew_as(&fx, &current, &keypair_p384()).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::RateLimited));
    assert!(status.code() == Code::ResourceExhausted);
    assert!(status.message() == ApiError::RenewRateLimited { retry_after: 1 }.message());
    assert!(logged(&["identity ren-fast", "renew too often"]));
    // Nothing was signed for the refused call, and the certificate in use still works.
    assert!(answer_of(&fx, &current).await == Answer::Ok);
    // Another identity is not affected.
    assert!(renew_as(&fx, &other, &keypair_p384()).await.is_ok());
}

#[tokio::test]
async fn a_looping_lost_response_renewal_does_not_grow_the_certificates_table() {
    let fx = fixture();
    let c1 = fx.enroll(
        "ren-loop",
        IdentityKind::Runner,
        &web_rules(),
        &keypair_p384(),
    );
    assert!(certificate_rows(&fx) == 1);
    // The first renewal adds the successor; every retry from the old certificate replaces
    // the unused successor, so the table stays at two rows.
    renew_as(&fx, &c1, &keypair_p384()).await.unwrap();
    assert!(certificate_rows(&fx) == 2);
    for _ in 0..2 {
        renew_as(&fx, &c1, &keypair_p384()).await.unwrap();
        assert!(certificate_rows(&fx) == 2);
    }
    // And the limit stops the loop.
    let status = renew_as(&fx, &c1, &keypair_p384()).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::RateLimited));
    assert!(certificate_rows(&fx) == 2);
}

#[tokio::test]
async fn a_previous_certificate_cannot_renew_once_its_successor_was_used() {
    let fx = fixture();
    let (k1, k2, k3) = (keypair_p384(), keypair_p384(), keypair_p384());
    let c1 = fx.enroll("ren-used", IdentityKind::Runner, &web_rules(), &k1);
    let renewed = renew_as(&fx, &c1, &k2).await.unwrap();
    let c2 = client_from(
        "ren-used",
        c1.id,
        renewed.certificate.as_ref().unwrap(),
        &k2,
    );
    // The successor is used: c1 may only finish its jobs, not renew.
    assert!(answer_of(&fx, &c2).await == Answer::Ok);
    assert!(answer_of(&fx, &c1).await == Answer::Ok);
    let status = renew_as(&fx, &c1, &k3).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::Superseded));
    assert!(status.code() == Code::Unauthenticated);
    // Nothing changed for c2.
    let status = status_of(&fx, &c2).await.unwrap();
    assert!(status.certificate_state == CertificateState::Current as i32);
}

/// A personal identity that enrolled 30 days minus `left` seconds ago, so that it expires
/// in `left` seconds; its certificate ends there too.
fn personal_expiring_in(fx: &Fixture, who: &str, left: i64, key: &KeyPair) -> Client {
    let kind = IdentityKind::Personal;
    let info = make_identity(fx, who, kind, &web_rules());
    let text = new_token(fx, &info);
    let token_id = EnrollmentToken::parse(text.as_bytes())
        .unwrap()
        .id()
        .to_bytes();
    let now = ca::now_secs();
    let enrolled_at = now - 30 * 86_400 + left;
    let csr = VerifiedCsr::from_der(&csr_of(key)).unwrap();
    let issued = fx
        .active_ca()
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: info.id,
                kind,
                name: &info.name,
                not_after_cap: Some(unix_time(now + left)),
            },
            ca::now(),
        )
        .unwrap();
    let not_after = i64::try_from(issued.validity.not_after.as_secs()).unwrap();
    fx.store
        .complete_enrollment(
            token_id,
            &NewCertificate {
                serial: *issued.serial.as_bytes(),
                ca_id: ca::FIRST_CA_ID,
                issued_at: now,
                not_after,
            },
            enrolled_at,
            "127.0.0.1:1".parse().unwrap(),
        )
        .unwrap();
    Client {
        name: info.name,
        id: info.id,
        serial: *issued.serial.as_bytes(),
        not_after,
        chain: vec![issued.der],
        key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    }
}

#[tokio::test]
async fn a_personal_certificate_never_outlives_its_identity() {
    let fx = fixture();
    // Three days left: the new certificate ends with the identity, not 7 days from now.
    let key = keypair_p384();
    let c1 = personal_expiring_in(&fx, "per-cap", 3 * 86_400, &key);
    let expires = status_of(&fx, &c1)
        .await
        .unwrap()
        .identity
        .unwrap()
        .expires_at
        .unwrap();
    let renewed = renew_as(&fx, &c1, &keypair_p384()).await.unwrap();
    assert!(renewed.certificate.as_ref().unwrap().not_after == expires);

    // Less than an hour left: no renewal; the client must enroll again.
    let c2 = personal_expiring_in(&fx, "per-late", 1800, &keypair_p384());
    let status = renew_as(&fx, &c2, &keypair_p384()).await.unwrap_err();
    assert!(refused(&status) == Some(Reason::ReenrollmentRequired));
    assert!(status.code() == Code::PermissionDenied);
    assert!(status.message().contains("expires on"));
    assert!(status.message().contains("seraf enroll"));
    // The certificate it has still works until the identity expires.
    assert!(answer_of(&fx, &c2).await == Answer::Ok);
}

// ---------------------------------------------------------------------------
// Test 59: Unenroll
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unenroll_revokes_the_identity_and_enrolling_again_brings_it_back() {
    let fx = fixture();
    let (k1, k2) = (keypair_p384(), keypair_p384());
    let c1 = fx.enroll("un-1", IdentityKind::Runner, &web_rules(), &k1);
    let renewed = renew_as(&fx, &c1, &k2).await.unwrap();
    let c2 = client_from("un-1", c1.id, renewed.certificate.as_ref().unwrap(), &k2);
    // An unused token that Unenroll drops.
    let info = fx
        .store
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.id == c1.id)
        .unwrap();
    let dropped = new_token(&fx, &info);

    // The call, on one connection that is then used again.
    let channel = fx.channel(Some(&c2)).await;
    let mut identities = fx.identities(channel);
    identities.unenroll(UnenrollRequest {}).await.unwrap();
    let status = identities
        .get_status(GetStatusRequest {})
        .await
        .unwrap_err();
    assert!(refused(&status) == Some(Reason::Revoked));
    // Both certificates are revoked, the identity too.
    assert!(answer_of(&fx, &c1).await == Answer::Refused(Reason::Revoked));
    assert!(answer_of(&fx, &c2).await == Answer::Refused(Reason::Revoked));
    assert!(status_of_identity(&fx, "un-1") == IdentityStatus::Revoked);
    // A second Unenroll has nothing left to revoke and says so.
    let again = identities.unenroll(UnenrollRequest {}).await.unwrap_err();
    assert!(refused(&again) == Some(Reason::Revoked));
    let done = audit(&fx, "identity.unenroll", AuditOutcome::Success);
    assert!(done.len() == 1 && done[0].actor == "identity:un-1");
    assert!(logged(&["identity un-1 unenrolled itself from"]));

    // The unused token is gone too.
    let mut enroll = anonymous(&fx).await;
    let key = keypair_p384();
    let status = enroll_with(&mut enroll, &dropped, csr_of(&key))
        .await
        .unwrap_err();
    assert!(refused(&status) == Some(Reason::EnrollmentRefused));
    // A new token brings the identity back, with its rules.
    let fresh = new_token(&fx, &info);
    let response = enroll_with(&mut enroll, &fresh, csr_of(&key))
        .await
        .unwrap();
    let back = enrolled_client(&response, &key);
    let status = status_of(&fx, &back).await.unwrap();
    assert!(status.rules.len() == 2);
    assert!(status_of_identity(&fx, "un-1") == IdentityStatus::Active);
    // The old certificates stay revoked.
    assert!(answer_of(&fx, &c2).await == Answer::Refused(Reason::Revoked));
}
