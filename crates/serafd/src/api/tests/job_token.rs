//! The runner API with job tokens (ADR 0027): the path of a token in the layer, the answers, the
//! context and the status, and the keys of the issuer. Tokens are signed for real by the mock
//! issuer (`crate::mock_issuer`), the keys are fetched from it over TLS, and the store is the
//! real one with real rows; nothing is recorded or committed.
//!
//! Two kinds of test: over a real TLS connection with tonic clients (what a job does), and at the
//! layer with hand-made requests (what no client library will send: two values, bytes that are
//! not ASCII, a certificate with a token, and requests that are held inside).

#![allow(clippy::assert_is_empty)]

use seraf_core::OidcIssuerName;
use seraf_oidc::{Algorithm, ClaimMap, Field, IssuerRules, Presence};
use seraf_proto::v1::JobTokenStatus;
use seraf_proto::{HEADER_ID_TOKEN, HEADER_IDENTITY};
use seraf_store::{
    EnvironmentCondition, IssuerKeys as StoredKeys, OidcIssuerSpec, OidcRepositorySpec,
    OidcTrustId, OidcTrustSpec, PinnedKeys, RefCondition, TrustConditions,
};
use std::convert::Infallible;

use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tonic::codegen::http;
use tower::{Layer, Service, ServiceExt};

use super::*;
use crate::api::issuers::IssuerHub;
use crate::api::layer::AuthLayer;
use crate::api::{
    MAX_IN_FLIGHT, MAX_IN_FLIGHT_PER_IDENTITY, MAX_KEY_WAITERS, MAX_KEY_WAITERS_PER_ISSUER,
    MAX_TOKEN_CHECKS, MAX_UNKNOWN_KEY_WAITERS, MAX_UNKNOWN_KEY_WAITERS_PER_ISSUER,
};
use crate::issuer_keys::IssuerKeys;
use crate::mock_issuer::{Fault, MockIssuer};

const AUDIENCE: &str = "seraf.test";
const GET: &str = "/seraf.v1.VariableService/GetVariable";
const LIST: &str = "/seraf.v1.VariableService/ListVariables";
const NAMES: &str = "/seraf.v1.VariableService/ListVariableNames";
const STATUS: &str = "/seraf.v1.IdentityService/GetStatus";
const RENEW: &str = "/seraf.v1.IdentityService/Renew";
const UNENROLL: &str = "/seraf.v1.IdentityService/Unenroll";
/// Held at the gate of the layer tests.
const GATED: &str = GET;

// The approved texts (the user's answers on 2026-12-20), word for word.
const TEXT_BAD_TOKEN: &str = "the server did not accept this job's token: check SERAF_AUDIENCE; if it is right, an operator finds the reason in the serafd log";
const TEXT_EXPIRED: &str = "this job's token is too old: start the step again to get a new one";
const TEXT_NO_TRUST: &str = "no policy lets this job in: run `seraf claims` in the job and give its output to an operator, who can add one with `serafd oidc trust add`";
const TEXT_MISMATCH: &str = "this job's token is for another repository or environment: remove --repo, --env, SERAF_REPO and SERAF_ENV, or correct them";
const TEXT_UNAVAILABLE: &str = "the server cannot check tokens right now because it has no current keys of the issuer: try again in a few minutes, or ask an operator to look at `serafd status`";
const TEXT_TWO: &str = "a request may carry a certificate or a job token, not both: update seraf";

/// The claims of a token as JSON text.
fn claims_json(url: &str, iat: i64, exp: i64, extra: &str) -> String {
    format!(
        r#"{{"iss":"{url}","aud":"{AUDIENCE}","sub":"job","iat":{iat},"exp":{exp},"repository_id":"repo-1","ref":"refs/heads/main","event_name":"push"{extra}}}"#
    )
}

fn now_i() -> i64 {
    ca::now_secs()
}

struct Job {
    fx: Fixture,
    mock: MockIssuer,
    hub: Arc<IssuerHub>,
    url: String,
    repo: seraf_store::RepositoryId,
    deploy: OidcTrustId,
}

fn issuer_rules(url: &str) -> IssuerRules {
    let map = ClaimMap::new("repository_id")
        .unwrap()
        .with(Field::Ref, "ref", Presence::Required)
        .unwrap()
        .with(Field::Environment, "environment", Presence::Optional)
        .unwrap()
        .with(Field::Trigger, "event_name", Presence::Required)
        .unwrap();
    IssuerRules::new(url, AUDIENCE, &[Algorithm::Rs256, Algorithm::Es256], map).unwrap()
}

fn triggers() -> std::collections::BTreeSet<seraf_core::OidcTrigger> {
    ["push"]
        .iter()
        .map(|t| seraf_core::OidcTrigger::new(*t).unwrap())
        .collect()
}

fn ident(name: &str) -> IdentityName {
    IdentityName::new(name).unwrap()
}

fn issuer_name() -> OidcIssuerName {
    OidcIssuerName::new("mock").unwrap()
}

fn main_policy() -> TrustConditions {
    TrustConditions {
        git_ref: RefCondition::Exact("refs/heads/main".to_owned()),
        environment: EnvironmentCondition::Any,
        step: None,
        extra_triggers: std::collections::BTreeSet::new(),
    }
}

fn env_policy(environment: &str) -> TrustConditions {
    TrustConditions {
        git_ref: RefCondition::Exact("refs/heads/release".to_owned()),
        environment: EnvironmentCondition::Exact {
            claim: environment.to_owned(),
            environment: EnvironmentName::new(environment).unwrap(),
        },
        step: None,
        extra_triggers: std::collections::BTreeSet::new(),
    }
}

fn trust(store: &Store, identity: &str, conditions: TrustConditions) -> OidcTrustId {
    store
        .add_oidc_trust_as(
            &seraf_auth::audit::Actor::Container,
            &OidcTrustSpec {
                issuer: issuer_name(),
                external_id: "repo-1".to_owned(),
                identity: ident(identity),
                conditions,
            },
        )
        .unwrap()
        .0
}

/// The rows of a server that accepts job tokens: the issuer `mock` (keys fetched from the mock),
/// the repository `repo-1` mapped to `web`, the job identity `web-deploy` (repository rule) with
/// a policy for pushes to `main`, and the job identity `web-prod` (environment rule) with a policy
/// for the environment `production`.
fn seed(
    store: &Store,
    url: &str,
    skew: Option<u64>,
) -> (seraf_store::RepositoryId, OidcTrustId, OidcTrustId) {
    let actor = seraf_auth::audit::Actor::Container;
    store
        .add_oidc_issuer_as(
            &actor,
            &OidcIssuerSpec {
                name: issuer_name(),
                preset: None,
                rules: match skew {
                    None => issuer_rules(url),
                    Some(skew) => {
                        let rules = issuer_rules(url);
                        let (age, life) = (rules.max_token_age(), rules.max_lifetime());
                        rules.with_time_limits(skew, age, life).unwrap()
                    }
                },
                keys: StoredKeys::Fetched {
                    allow_private: false,
                },
                triggers: triggers(),
            },
        )
        .unwrap();
    store
        .add_oidc_repository_as(
            &actor,
            &OidcRepositorySpec {
                issuer: issuer_name(),
                external_id: "repo-1".to_owned(),
                owner_id: None,
                repository: RepositorySlug::new("web").unwrap(),
            },
        )
        .unwrap();
    for name in ["web-deploy", "web-prod"] {
        store
            .create_job_identity_as(&actor, &ident(name), None)
            .unwrap();
    }
    store
        .add_rule_as(
            &actor,
            &ident("web-deploy"),
            &Rule::Repository(Pattern::Exact(RepositorySlug::new("web").unwrap())),
        )
        .unwrap();
    store
        .add_rule_as(
            &actor,
            &ident("web-prod"),
            &Rule::Environment {
                repository: Pattern::Exact(RepositorySlug::new("web").unwrap()),
                environment: Pattern::Exact(EnvironmentName::new("production").unwrap()),
                allow_protected: true,
            },
        )
        .unwrap();
    let deploy = trust(store, "web-deploy", main_policy());
    let prod = trust(store, "web-prod", env_policy("production"));
    let repo = store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    store
        .set_variable(
            &Target::Repository(repo.clone()),
            &VariableName::new("DEPLOY").unwrap(),
            &SecretValue::new("deploy-secret".to_owned()).unwrap(),
            true,
        )
        .unwrap();
    let env = store
        .ensure_environment(&repo, &EnvironmentName::new("production").unwrap())
        .unwrap();
    store
        .set_variable(
            &Target::Environment(env),
            &VariableName::new("PROD").unwrap(),
            &SecretValue::new("prod-secret".to_owned()).unwrap(),
            true,
        )
        .unwrap();
    (repo, deploy, prod)
}

fn job() -> Job {
    job_with(|_| {})
}

/// A server with the rows of [`seed`] and a mock issuer that `prepare` may spoil first.
fn job_with(prepare: impl FnOnce(&MockIssuer)) -> Job {
    job_cfg(prepare, |_| {})
}

/// The same, with `tweak` applied to the configuration of the runner API.
fn job_cfg(prepare: impl FnOnce(&MockIssuer), tweak: impl FnOnce(&mut ApiConfig)) -> Job {
    job_skewed(None, prepare, tweak)
}

/// The same, with the issuer's clock skew set to `skew` seconds (the default if `None`).
fn job_skewed(
    skew: Option<u64>,
    prepare: impl FnOnce(&MockIssuer),
    tweak: impl FnOnce(&mut ApiConfig),
) -> Job {
    capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let (store, ca_der) = new_store(dir.path());
    let store = Arc::new(store);
    let mock = MockIssuer::start();
    prepare(&mock);
    let url = mock.url("/org");
    let keys = IssuerKeys::new(mock.client(), IssuerHub::audit_events(&store));
    let hub = IssuerHub::with_keys(Arc::clone(&store), keys);
    let (repo, deploy, _) = seed(&store, &url, skew);
    let issuers = Arc::clone(&hub);
    let fx = launch(dir, store, ca_der, move |c| {
        c.issuers = Some(issuers);
        tweak(c);
    });
    // What the control server does after `oidc issuer add`.
    fx.poke(false);
    Job {
        fx,
        mock,
        hub,
        url,
        repo,
        deploy,
    }
}

impl Job {
    /// A token that the policy for `main` accepts.
    fn token(&self) -> String {
        self.token_with("")
    }

    fn token_with(&self, extra: &str) -> String {
        let now = now_i();
        self.mock.sign(
            "key-1",
            Algorithm::Rs256,
            &claims_json(&self.url, now, now + 600, extra),
        )
    }

    /// A token for the environment `production`, from a branch no other policy names.
    fn prod_token(&self) -> String {
        let now = now_i();
        self.mock.sign(
            "key-1",
            Algorithm::Rs256,
            &claims_json(&self.url, now, now + 600, r#","environment":"production""#)
                .replace("refs/heads/main", "refs/heads/release"),
        )
    }

    fn token_at(&self, iat: i64, exp: i64) -> String {
        self.mock.sign(
            "key-1",
            Algorithm::Rs256,
            &claims_json(&self.url, iat, exp, ""),
        )
    }

    async fn channel(&self) -> Channel {
        self.fx.channel(None).await
    }

    fn var_client(&self, channel: &Channel, token: Option<&str>) -> TVariables {
        VariableServiceClient::with_interceptor(
            channel.clone(),
            TokenHeader(token.map(str::to_owned)),
        )
    }

    fn id_client(&self, channel: &Channel, token: Option<&str>) -> TIdentities {
        IdentityServiceClient::with_interceptor(
            channel.clone(),
            TokenHeader(token.map(str::to_owned)),
        )
    }

    /// Reads `DEPLOY` of `web`, in a context that takes everything from the token.
    async fn read(&self, channel: &Channel, token: &str) -> Result<String, Status> {
        self.var_client(channel, Some(token))
            .get_variable(GetVariableRequest {
                context: from_token(),
                name: "DEPLOY".into(),
                version: None,
            })
            .await
            .map(|r| r.into_inner().variable.unwrap().value.clone())
    }

    fn audits(&self, action: &str) -> Vec<seraf_store::AuditEvent> {
        self.fx
            .store
            .audit_events(10_000)
            .unwrap()
            .into_iter()
            .filter(|e| e.action == action)
            .collect()
    }

    fn actor() -> seraf_auth::audit::Actor {
        seraf_auth::audit::Actor::Container
    }
}

type TVariables =
    VariableServiceClient<tonic::service::interceptor::InterceptedService<Channel, TokenHeader>>;
type TIdentities =
    IdentityServiceClient<tonic::service::interceptor::InterceptedService<Channel, TokenHeader>>;

/// Sets the revision and, if given, the token.
#[derive(Clone)]
struct TokenHeader(Option<String>);

impl Interceptor for TokenHeader {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        request
            .metadata_mut()
            .insert(HEADER_API_REVISION, "1".parse().unwrap());
        if let Some(token) = &self.0 {
            request
                .metadata_mut()
                .insert(HEADER_ID_TOKEN, token.parse().unwrap());
        }
        Ok(request)
    }
}

/// A context that names nothing: the repository and the environment come from the token.
fn from_token() -> Option<WireContext> {
    Some(WireContext {
        repository: String::new(),
        environment: String::new(),
        environment_from_token: true,
    })
}

fn named(repository: &str, environment: &str, from_token: bool) -> Option<WireContext> {
    Some(WireContext {
        repository: repository.into(),
        environment: environment.into(),
        environment_from_token: from_token,
    })
}

/// The code, the reason and the text of a refusal.
fn refusal(status: &Status) -> (Code, Option<Reason>, String) {
    (
        status.code(),
        reason_of(status),
        status.message().to_owned(),
    )
}

#[track_caller]
fn assert_refused(
    result: Result<impl std::fmt::Debug, Status>,
    code: Code,
    reason: Reason,
    text: &str,
) {
    let Err(status) = result else {
        panic!("a call was served that had to be refused");
    };
    let (got_code, got_reason, got_text) = refusal(&status);
    assert!(got_code == code, "the gRPC code differs");
    assert!(got_reason == Some(reason), "the reason differs");
    assert!(got_text == text, "the text differs");
}

// ---------------------------------------------------------------------------
// The happy path, the status and the four calls
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_job_reads_with_its_token_and_the_answer_has_no_certificate_fields() {
    let job = job();
    let channel = job.channel().await;
    let token = job.token();
    // Nothing is named: the repository and the environment come from the token.
    assert!(job.read(&channel, &token).await.unwrap() == "deploy-secret");

    let status = job
        .id_client(&channel, Some(&token))
        .get_status(GetStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    let identity = status.identity.unwrap();
    assert!(identity.name == "web-deploy");
    assert!(identity.kind == seraf_proto::v1::IdentityKind::Job as i32);
    assert!(status.certificate_serial.is_empty());
    assert!(status.certificate_state == CertificateState::Unspecified as i32);
    assert!(status.certificate_not_after == 0);
    let JobTokenStatus {
        issuer,
        valid_until,
        repository,
        environment,
    } = status.job_token.unwrap();
    assert!(issuer == "mock");
    assert!(repository == "web");
    assert!(environment.is_empty());
    // The earlier of exp (600 s) and iat + the longest age (900 s): without the skew.
    let now = now_i();
    assert!((now + 590..=now + 601).contains(&valid_until));
    // Only the rules that matter for this token's context.
    assert!(status.rules == ["repository web"]);
    assert!(status.api_revision == API_REVISION);
}

#[tokio::test]
async fn valid_until_is_the_age_limit_when_that_comes_first() {
    let job = job();
    let channel = job.channel().await;
    // Issued 600 seconds ago, valid for 6000 more: the age limit of 900 seconds ends it first.
    let now = now_i();
    let token = job.token_at(now - 600, now + 5000);
    let status = job
        .id_client(&channel, Some(&token))
        .get_status(GetStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    let until = status.job_token.unwrap().valid_until;
    assert!((now + 299..=now + 301).contains(&until));
}

#[tokio::test]
async fn all_four_calls_work_and_renew_and_unenroll_are_refused() {
    let job = job();
    let channel = job.channel().await;
    let token = job.token();
    let vars = job.var_client(&channel, Some(&token));
    let names = vars
        .clone()
        .list_variable_names(ListVariableNamesRequest {
            context: from_token(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(names.variables.len() == 1 && names.variables[0].name == "DEPLOY");
    let list = vars
        .clone()
        .list_variables(ListVariablesRequest {
            context: from_token(),
            names: vec![],
            include_secured: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(list.variables.len() == 1 && list.variables[0].value == "deploy-secret");
    assert!(job.read(&channel, &token).await.is_ok());
    assert!(
        job.id_client(&channel, Some(&token))
            .get_status(GetStatusRequest {})
            .await
            .is_ok()
    );

    // Anything else is `no-trust`, before any handler ran, and the same text for each.
    let ids = job.id_client(&channel, Some(&token));
    let renew = ids.clone().renew(RenewRequest { csr: vec![1; 8] }).await;
    assert_refused(
        renew,
        Code::PermissionDenied,
        Reason::NoTrust,
        TEXT_NO_TRUST,
    );
    let unenroll = ids.clone().unenroll(UnenrollRequest {}).await;
    assert_refused(
        unenroll,
        Code::PermissionDenied,
        Reason::NoTrust,
        TEXT_NO_TRUST,
    );
    // The identity is still there, with no certificate change.
    let after = job.fx.store.list_identities().unwrap();
    assert!(
        after
            .iter()
            .any(|i| i.name.as_str() == "web-deploy" && i.verified)
    );
    // The refusal is noted as a refused token, once a minute: one `oidc.denied` entry, and the
    // log line names the reason.
    let denied = job.audits("oidc.denied");
    assert!(denied.len() == 1, "one entry, the second is left out");
    assert!(
        denied[0]
            .detail
            .contains("a job token may only read variables and its own status")
    );
    assert!(denied[0].detail.contains("issuer mock"));
}

// ---------------------------------------------------------------------------
// Every row of the table of reasons
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bad_tokens_get_the_one_answer_whatever_failed() {
    let job = job();
    let channel = job.channel().await;
    let good = job.token();
    let now = now_i();
    // A wrong signature: one character in the middle of the signature changed, so that it is
    // still a well-formed signature.
    let forged = forge_signature(&good);
    // Another audience.
    let audience = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json(&job.url, now, now + 600, "").replace(AUDIENCE, "other"),
    );
    // Another issuer: unknown to the server.
    let unknown = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json("https://nobody.test/x", now, now + 600, ""),
    );
    // Not yet valid: the cause is a wrong clock, so it is `bad-token` and not `token-expired`.
    let future = job.token_at(now + 3600, now + 4200);
    let cases = [
        "not.a.jwt".to_owned(),
        "x".to_owned(),
        forged,
        audience,
        unknown,
        future,
    ];
    for token in &cases {
        let result = job.read(&channel, token).await;
        assert_refused(
            result,
            Code::Unauthenticated,
            Reason::BadToken,
            TEXT_BAD_TOKEN,
        );
    }
    // A key id the issuer does not publish, even after a refetch.
    let unknown_key = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json(&job.url, now, now + 600, ""),
    );
    let other = unknown_key.replacen(
        unknown_key.split('.').next().unwrap(),
        &b64_header(r#"{"alg":"RS256","kid":"nope","typ":"JWT"}"#),
        1,
    );
    let result = job.read(&channel, &other).await;
    assert_refused(
        result,
        Code::Unauthenticated,
        Reason::BadToken,
        TEXT_BAD_TOKEN,
    );
}

/// The token with one character in the middle of its signature changed, so that the signature
/// still has the right form and fails only the check.
fn forge_signature(token: &str) -> String {
    let (head, signature) = token.rsplit_once('.').unwrap();
    let mut chars: Vec<char> = signature.chars().collect();
    let middle = chars.len() / 2;
    chars[middle] = if chars[middle] == 'A' { 'B' } else { 'A' };
    format!("{head}.{}", chars.into_iter().collect::<String>())
}

fn b64_header(json: &str) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::encode_string(json.as_bytes())
}

#[tokio::test]
async fn expired_and_too_old_tokens_are_token_expired() {
    let job = job();
    let channel = job.channel().await;
    let now = now_i();
    // Past exp and the skew of 60 seconds.
    let expired = job.token_at(now - 1000, now - 100);
    // Not expired, but issued more than the 900 seconds the issuer allows.
    let old = job.token_at(now - 1000, now + 5000);
    for token in [expired, old] {
        let result = job.read(&channel, &token).await;
        assert_refused(
            result,
            Code::Unauthenticated,
            Reason::TokenExpired,
            TEXT_EXPIRED,
        );
    }
}

#[tokio::test]
async fn no_policy_and_the_other_trust_failures_are_no_trust() {
    let job = job();
    let channel = job.channel().await;
    // A branch no policy names.
    let now = now_i();
    let other_branch = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json(&job.url, now, now + 600, "").replace("refs/heads/main", "refs/heads/dev"),
    );
    let result = job.read(&channel, &other_branch).await;
    assert_refused(
        result,
        Code::PermissionDenied,
        Reason::NoTrust,
        TEXT_NO_TRUST,
    );
    // A repository that is not mapped.
    let unmapped = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json(&job.url, now, now + 600, "").replace("repo-1", "repo-9"),
    );
    let result = job.read(&channel, &unmapped).await;
    assert_refused(
        result,
        Code::PermissionDenied,
        Reason::NoTrust,
        TEXT_NO_TRUST,
    );
    // A revoked job identity.
    job.fx
        .store
        .revoke_identity_as(&Job::actor(), &ident("web-deploy"))
        .unwrap();
    let result = job.read(&channel, &job.token()).await;
    assert_refused(
        result,
        Code::PermissionDenied,
        Reason::NoTrust,
        TEXT_NO_TRUST,
    );
}

#[tokio::test]
async fn a_protected_environment_is_no_trust_and_the_same_text() {
    let job = job();
    let channel = job.channel().await;
    // A second policy for `web-prod`, for tags and the environment `staging`: it names no exact
    // branch or tag, so once `staging` is protected nothing serves it.
    trust(
        &job.fx.store,
        "web-prod",
        TrustConditions {
            git_ref: RefCondition::Prefix("refs/tags/rel/".to_owned()),
            environment: EnvironmentCondition::Exact {
                claim: "staging".to_owned(),
                environment: EnvironmentName::new("staging").unwrap(),
            },
            step: None,
            extra_triggers: std::collections::BTreeSet::new(),
        },
    );
    let now = now_i();
    let staging = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json(&job.url, now, now + 600, r#","environment":"staging""#)
            .replace("refs/heads/main", "refs/tags/rel/1"),
    );
    let prod = job.prod_token();
    let web = RepositorySlug::new("web").unwrap();
    let protect = |name: &str| {
        job.fx
            .store
            .set_environment_protected(&web, &EnvironmentName::new(name).unwrap(), true)
            .unwrap();
    };
    let read = |token: &str| {
        let vars = job.var_client(&channel, Some(token));
        async move {
            vars.clone()
                .get_variable(GetVariableRequest {
                    context: from_token(),
                    name: "PROD".into(),
                    version: None,
                })
                .await
        }
    };
    // A protected environment that an exact policy names is served: its rule allows it.
    protect("production");
    assert!(read(&prod).await.is_ok());
    // One that no exact policy names is not, and the answer is the one `no-trust`.
    protect("staging");
    assert_refused(
        read(&staging).await,
        Code::PermissionDenied,
        Reason::NoTrust,
        TEXT_NO_TRUST,
    );
}

#[tokio::test]
async fn a_rule_that_does_not_allow_the_context_is_context_denied() {
    let job = job();
    let channel = job.channel().await;
    // `web-deploy` may read `web` without an environment; take its rule away and the right
    // context is still the token's, but the rules no longer allow it.
    job.fx
        .store
        .remove_rule(
            &ident("web-deploy"),
            &Rule::Repository(Pattern::Exact(RepositorySlug::new("web").unwrap())),
        )
        .unwrap();
    let result = job.read(&channel, &job.token()).await;
    let Err(status) = result else {
        panic!("served");
    };
    let (code, reason, _) = refusal(&status);
    assert!(code == Code::PermissionDenied && reason == Some(Reason::ContextDenied));
}

#[tokio::test]
async fn a_context_other_than_the_tokens_is_context_mismatch() {
    let job = job();
    let channel = job.channel().await;
    let token = job.token();
    let ask = |context: Option<WireContext>| {
        let vars = job.var_client(&channel, Some(&token));
        async move {
            vars.clone()
                .get_variable(GetVariableRequest {
                    context,
                    name: "DEPLOY".into(),
                    version: None,
                })
                .await
        }
    };
    // The same as the token's, named: served. An environment that is not named and not asked
    // from the token means none, which is the token's here.
    assert!(ask(named("web", "", false)).await.is_ok());
    assert!(ask(named("web", "", true)).await.is_ok());
    assert!(ask(named("", "", false)).await.is_ok());
    assert!(ask(None).await.is_ok());
    // Another repository, another environment: refused with the one text.
    for context in [
        named("other", "", false),
        named("web", "production", false),
        named("web", "production", true),
        named("other", "production", true),
    ] {
        assert_refused(
            ask(context).await,
            Code::PermissionDenied,
            Reason::ContextMismatch,
            TEXT_MISMATCH,
        );
    }
    // The store noted it: one `access.denied` entry in the throttle window, with the context that
    // was asked for and the reason, however many calls asked.
    let denied = job.audits("access.denied");
    assert!(
        denied.len() == 1,
        "one entry for the same reason in a minute"
    );
    assert!(
        denied[0].detail.contains("other"),
        "the asked context is missing"
    );
    assert!(
        denied[0]
            .detail
            .contains("a job token reads only the context its claims name")
    );
    // The same answer from the other two reads.
    let vars = job.var_client(&channel, Some(&token));
    let list = vars
        .clone()
        .list_variables(ListVariablesRequest {
            context: named("other", "", false),
            names: vec![],
            include_secured: true,
        })
        .await;
    assert_refused(
        list,
        Code::PermissionDenied,
        Reason::ContextMismatch,
        TEXT_MISMATCH,
    );
    let names = vars
        .clone()
        .list_variable_names(ListVariableNamesRequest {
            context: named("web", "production", false),
        })
        .await;
    assert_refused(
        names,
        Code::PermissionDenied,
        Reason::ContextMismatch,
        TEXT_MISMATCH,
    );
    assert!(job.audits("access.denied").len() == 1);
    // A named field that is malformed is a bad request, before the comparison.
    for context in [named("a b", "", false), named("web", "bad env!", false)] {
        let Err(status) = ask(context).await else {
            panic!("served");
        };
        assert!(reason_of(&status) == Some(Reason::BadRequest));
    }
    // The environment of an environment token: the flag takes it, `none` does not match.
    let prod = job.prod_token();
    let vars = job.var_client(&channel, Some(&prod));
    let get = |context: Option<WireContext>| {
        let vars = vars.clone();
        async move {
            vars.clone()
                .get_variable(GetVariableRequest {
                    context,
                    name: "PROD".into(),
                    version: None,
                })
                .await
        }
    };
    assert!(get(from_token()).await.is_ok());
    assert!(get(named("web", "production", false)).await.is_ok());
    assert_refused(
        get(named("web", "", false)).await,
        Code::PermissionDenied,
        Reason::ContextMismatch,
        TEXT_MISMATCH,
    );
}

#[tokio::test]
async fn environment_from_token_is_ignored_with_a_certificate() {
    let job = job();
    let runner = job.fx.runner("ci-1", &web_rules());
    let channel = job.fx.channel(Some(&runner)).await;
    // A variable of the environment `prod` and one of the repository: a certificate chooses its
    // context, and the flag must not make it read the environment.
    let repo = job.repo.clone();
    let env = job
        .fx
        .store
        .ensure_environment(&repo, &EnvironmentName::new("prod").unwrap())
        .unwrap();
    job.fx
        .put(&Target::Repository(repo), "WHICH", "repository", false);
    job.fx
        .put(&Target::Environment(env), "WHICH", "environment", false);
    let vars = job.fx.variables(channel);
    for flag in [false, true] {
        let got = vars
            .clone()
            .get_variable(GetVariableRequest {
                context: named("web", "", flag),
                name: "WHICH".into(),
                version: None,
            })
            .await
            .unwrap()
            .into_inner()
            .variable
            .unwrap();
        assert!(
            got.value == "repository",
            "the flag changed a certificate's context"
        );
    }
    // And the repository is still required with a certificate.
    let result = vars
        .clone()
        .get_variable(GetVariableRequest {
            context: named("", "", true),
            name: "WHICH".into(),
            version: None,
        })
        .await;
    let Err(status) = result else {
        panic!("served")
    };
    assert!(reason_of(&status) == Some(Reason::BadRequest));
}

// ---------------------------------------------------------------------------
// The header and the two credentials
// ---------------------------------------------------------------------------

#[tokio::test]
async fn without_the_header_and_a_certificate_the_answer_is_no_certificate_as_before() {
    let job = job();
    let channel = job.channel().await;
    let result = job
        .var_client(&channel, None)
        .get_variable(GetVariableRequest {
            context: web_context(),
            name: "DEPLOY".into(),
            version: None,
        })
        .await;
    let Err(status) = result else {
        panic!("served")
    };
    assert!(reason_of(&status) == Some(Reason::NoCertificate));
}

#[tokio::test]
async fn with_the_header_the_answer_is_never_no_certificate_also_with_no_issuer_set_up() {
    // A server that has no issuer at all, and one that has no key cache either.
    let bare = fixture();
    let channel = bare.channel(None).await;
    let vars: TVariables =
        VariableServiceClient::with_interceptor(channel, TokenHeader(Some("a.b.c".into())));
    let result = vars
        .clone()
        .get_variable(GetVariableRequest {
            context: from_token(),
            name: "DEPLOY".into(),
            version: None,
        })
        .await;
    assert_refused(
        result,
        Code::Unauthenticated,
        Reason::BadToken,
        TEXT_BAD_TOKEN,
    );

    // A key cache with no issuer row.
    let dir = tempfile::tempdir().unwrap();
    let (store, ca_der) = new_store(dir.path());
    let store = Arc::new(store);
    let mock = MockIssuer::start();
    let keys = IssuerKeys::new(mock.client(), IssuerHub::audit_events(&store));
    let hub = IssuerHub::with_keys(Arc::clone(&store), keys);
    let issuers = Arc::clone(&hub);
    let fx = launch(dir, store, ca_der, move |c| c.issuers = Some(issuers));
    fx.poke(false);
    let channel = fx.channel(None).await;
    let vars: TVariables =
        VariableServiceClient::with_interceptor(channel, TokenHeader(Some("a.b.c".into())));
    let result = vars
        .clone()
        .get_variable(GetVariableRequest {
            context: from_token(),
            name: "DEPLOY".into(),
            version: None,
        })
        .await;
    assert_refused(
        result,
        Code::Unauthenticated,
        Reason::BadToken,
        TEXT_BAD_TOKEN,
    );
    // With no issuer nothing connected anywhere.
    assert!(mock.requests() == 0);
    assert!(hub.keys().status().is_empty());
}

#[tokio::test]
async fn enroll_with_the_header_is_bad_request_and_a_certificate_with_it_is_two_credentials() {
    let job = job();
    let channel = job.channel().await;
    let enroll: EnrollmentServiceClient<
        tonic::service::interceptor::InterceptedService<Channel, TokenHeader>,
    > = EnrollmentServiceClient::with_interceptor(channel, TokenHeader(Some(job.token())));
    let result = enroll
        .clone()
        .enroll(EnrollRequest {
            token: "x".into(),
            csr: vec![],
        })
        .await;
    let Err(status) = result else {
        panic!("served")
    };
    assert!(status.code() == Code::InvalidArgument);
    assert!(reason_of(&status) == Some(Reason::BadRequest));

    // A verified certificate and a token.
    let runner = job.fx.runner("ci-1", &web_rules());
    let channel = job.fx.channel(Some(&runner)).await;
    let result = job
        .var_client(&channel, Some(&job.token()))
        .get_variable(GetVariableRequest {
            context: web_context(),
            name: "DEPLOY".into(),
            version: None,
        })
        .await;
    assert_refused(
        result,
        Code::InvalidArgument,
        Reason::TwoCredentials,
        TEXT_TWO,
    );
    // The same, with a token that is no token: the certificate and the header still come first.
    let result = job
        .var_client(&channel, Some("a.b.c"))
        .get_variable(GetVariableRequest {
            context: web_context(),
            name: "DEPLOY".into(),
            version: None,
        })
        .await;
    assert_refused(
        result,
        Code::InvalidArgument,
        Reason::TwoCredentials,
        TEXT_TWO,
    );
}

// ---------------------------------------------------------------------------
// Changes between two requests on one connection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_policy_a_mapping_or_the_issuer_removed_between_two_requests_refuses_the_second() {
    let job = job();
    let channel = job.channel().await;
    let token = job.token();
    // One connection, the same token, a change in between each time.
    assert!(job.read(&channel, &token).await.is_ok());
    // The policy goes.
    job.fx
        .store
        .remove_oidc_trust_as(&Job::actor(), job.deploy)
        .unwrap();
    assert_refused(
        job.read(&channel, &token).await,
        Code::PermissionDenied,
        Reason::NoTrust,
        TEXT_NO_TRUST,
    );
    // Put it back and it is served again; then the repository mapping goes, with its policies.
    trust(&job.fx.store, "web-deploy", main_policy());
    assert!(job.read(&channel, &token).await.is_ok());
    for policy in job.fx.store.list_oidc_trust(None).unwrap() {
        job.fx
            .store
            .remove_oidc_trust_as(&Job::actor(), policy.id)
            .unwrap();
    }
    job.fx
        .store
        .remove_oidc_repository_as(&Job::actor(), &issuer_name(), "repo-1")
        .unwrap();
    assert_refused(
        job.read(&channel, &token).await,
        Code::PermissionDenied,
        Reason::NoTrust,
        TEXT_NO_TRUST,
    );
    // The issuer switched off: its tokens are not accepted, the cache forgets it at the poke.
    job.fx
        .store
        .set_oidc_issuer_enabled_as(&Job::actor(), &issuer_name(), false)
        .unwrap();
    job.fx.poke(false);
    assert!(job.hub.keys().status().is_empty());
    assert_refused(
        job.read(&channel, &token).await,
        Code::Unauthenticated,
        Reason::BadToken,
        TEXT_BAD_TOKEN,
    );
    // Removed: the same.
    job.fx
        .store
        .remove_oidc_issuer_as(&Job::actor(), &issuer_name())
        .unwrap();
    job.fx.poke(false);
    assert_refused(
        job.read(&channel, &token).await,
        Code::Unauthenticated,
        Reason::BadToken,
        TEXT_BAD_TOKEN,
    );
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_key_rotation_during_use_costs_one_refetch() {
    let job = job();
    let channel = job.channel().await;
    let old = job.token();
    assert!(job.read(&channel, &old).await.is_ok());
    let before = job.mock.key_requests();
    // The issuer rotates: a new key, the old one gone, and the next token uses the new one.
    let fresh = crate::mock_issuer::MockKey::rsa("key-2");
    job.mock.set_keys(vec![Arc::clone(&fresh)]);
    let now = now_i();
    let token = fresh.sign(Algorithm::Rs256, &claims_json(&job.url, now, now + 600, ""));
    assert!(job.read(&channel, &token).await.is_ok());
    assert!(job.mock.key_requests() == before + 1, "one refetch only");
    // The old key is gone at once: a token that it signed is refused, and the minute is not
    // over, so no new fetch is made for it.
    assert_refused(
        job.read(&channel, &old).await,
        Code::Unauthenticated,
        Reason::BadToken,
        TEXT_BAD_TOKEN,
    );
    assert!(job.mock.key_requests() == before + 1);
}

#[tokio::test]
async fn an_unknown_key_that_stays_unknown_is_refused_after_one_refetch() {
    let job = job();
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    let before = job.mock.key_requests();
    let stranger = crate::mock_issuer::MockKey::rsa("key-9");
    let now = now_i();
    let token = stranger.sign(Algorithm::Rs256, &claims_json(&job.url, now, now + 600, ""));
    for _ in 0..3 {
        assert_refused(
            job.read(&channel, &token).await,
            Code::Unauthenticated,
            Reason::BadToken,
            TEXT_BAD_TOKEN,
        );
    }
    assert!(
        job.mock.key_requests() <= before + 1,
        "never a loop of fetches"
    );
}

#[tokio::test]
async fn keys_that_cannot_be_fetched_are_issuer_unavailable_and_noted_once() {
    let job = job_with(|mock| mock.set_fault(Some(Fault::Status(500))));
    let channel = job.channel().await;
    // The keys were never loaded: the call waits for the first load, which fails.
    let token = job.token_unsigned_by_unavailable_issuer();
    for _ in 0..2 {
        assert_refused(
            job.read(&channel, &token).await,
            Code::Unavailable,
            Reason::IssuerUnavailable,
            TEXT_UNAVAILABLE,
        );
    }
    // The refusals of a known issuer are noted, throttled to one entry a minute and reason.
    let denied = job.audits("oidc.denied");
    assert!(
        denied.len() == 1,
        "one entry for the same reason in a minute"
    );
    assert!(denied[0].detail.contains("issuer mock"));
    assert!(denied[0].detail.contains("fetch-status"));
    // The failed refresh is audited by the key cache's own event, once.
    let end = Instant::now() + Duration::from_secs(10);
    while job.audits("oidc.keys.refresh").is_empty() {
        assert!(Instant::now() < end, "no entry about the failed refresh");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        job.audits("oidc.keys.refresh")[0]
            .detail
            .contains("fetch-status")
    );
}

impl Job {
    /// A token signed with the mock's key, for a test where the keys cannot be fetched (so the
    /// signature is never checked).
    fn token_unsigned_by_unavailable_issuer(&self) -> String {
        self.token()
    }
}

#[tokio::test]
async fn the_refresh_entry_is_dropped_when_the_store_is_sealed() {
    let job = job();
    let id = job.fx.store.list_oidc_issuers().unwrap()[0]
        .issuer
        .id
        .to_bytes();
    let events = IssuerHub::audit_events(&job.fx.store);
    events.refresh_failed(id, crate::issuer_keys::FetchError::Timeout);
    assert!(job.audits("oidc.keys.refresh").len() == 1);
    job.fx.seal();
    // Just after the seal: no entry, no panic.
    events.refresh_failed(id, crate::issuer_keys::FetchError::Timeout);
    job.fx.unseal();
    assert!(job.audits("oidc.keys.refresh").len() == 1);
}

#[tokio::test]
async fn the_keys_follow_the_seal_and_the_unseal() {
    let job = job();
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    assert!(job.hub.keys().status().len() == 1);
    job.fx.seal();
    assert!(
        job.hub.keys().status().is_empty(),
        "the keys outlived the seal"
    );
    // Wait for the old listener to close: `Listening` below must be the new one.
    job.fx.wait_for(Listener::Closed(ListenerReason::Sealed));
    job.fx.unseal();
    assert!(
        job.hub.keys().status().len() == 1,
        "the issuer was not configured again"
    );
    job.fx.wait_for(Listener::Listening);
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
}

#[tokio::test]
async fn stopping_the_runner_api_forgets_the_keys_without_waiting() {
    let job = job_with(|mock| mock.set_fault(Some(Fault::Hang)));
    let Job { fx, hub, mock, .. } = job;
    assert!(hub.keys().status().len() == 1);
    // The fetch hangs: dropping the runner API must not wait for it.
    let started = Instant::now();
    drop(fx);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(hub.keys().status().is_empty());
    mock.release();
}

#[tokio::test]
async fn a_stopped_hub_forgets_the_keys_for_good() {
    let job = job();
    assert!(job.hub.keys().status().len() == 1);
    job.hub.stop();
    assert!(job.hub.keys().status().is_empty());
    // A later poke does not bring them back.
    job.fx.poke(false);
    assert!(job.hub.keys().status().is_empty());
}

// ---------------------------------------------------------------------------
// The text of a token is nowhere
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_token_is_in_no_log_audit_row_or_answer() {
    let job = job();
    let channel = job.channel().await;
    let now = now_i();
    let good = job.token();
    let expired = job.token_at(now - 2000, now - 1000);
    let other_aud = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json(&job.url, now, now + 600, "").replace(AUDIENCE, "x"),
    );
    let unknown = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json("https://nobody.test/x", now, now + 600, ""),
    );
    let tokens = [
        good,
        expired,
        other_aud,
        unknown,
        "junk.junk.junk".to_owned(),
    ];
    let mut answers = String::new();
    for token in &tokens {
        let channel = channel.clone();
        let result = job.read(&channel, token).await;
        if let Err(status) = result {
            answers.push_str(status.message());
        }
        // The status call and the calls that are refused as well.
        let _ = job
            .id_client(&channel, Some(token))
            .renew(RenewRequest { csr: vec![1] })
            .await
            .map_err(|s| answers.push_str(s.message()));
    }
    let mut seen = String::new();
    for e in job.fx.store.audit_events(10_000).unwrap() {
        seen.push_str(&e.actor);
        seen.push(' ');
        seen.push_str(&e.detail);
        seen.push('\n');
    }
    seen.push_str(&log_text());
    seen.push_str(&answers);
    for token in &tokens {
        // Not the token, not any of its three parts, not the claims or the signature part of
        // it that is longer than a fingerprint.
        for part in token.split('.').chain(std::iter::once(token.as_str())) {
            if part.len() >= 12 {
                assert!(
                    !seen.contains(part),
                    "a part of a token is in a log, audit entry or answer"
                );
            }
        }
    }
    // The url of an unknown issuer is not printed either.
    assert!(!seen.contains("nobody.test"));
    // A log line says that a token of an unknown issuer was refused, without it.
    assert!(seen.contains("its issuer is not set up here"));
}

// ---------------------------------------------------------------------------
// The layer, with hand-made requests
// ---------------------------------------------------------------------------

type Response = http::Response<tonic::body::Body>;

struct LRig {
    shared: Arc<crate::api::Shared>,
    gate: Arc<Semaphore>,
    inside: Arc<AtomicUsize>,
    service:
        tower::util::BoxCloneSyncService<http::Request<tonic::body::Body>, Response, Infallible>,
}

impl LRig {
    fn new(job: &Job, wait: Duration) -> Self {
        let shared = Arc::new(
            crate::api::Shared::new(Arc::clone(&job.fx.store), None)
                .with_identity_wait(wait)
                .with_issuers(Some(Arc::clone(&job.hub))),
        );
        let gate = Arc::new(Semaphore::new(0));
        let inside = Arc::new(AtomicUsize::new(0));
        let inner = {
            let (gate, inside) = (Arc::clone(&gate), Arc::clone(&inside));
            service_fn(move |request: http::Request<tonic::body::Body>| {
                let (gate, inside) = (Arc::clone(&gate), Arc::clone(&inside));
                async move {
                    let who = request
                        .extensions()
                        .get::<seraf_store::Principal>()
                        .map(|p| p.name().to_string());
                    // Nothing behind the layer can see the token.
                    assert!(
                        request.headers().get(HEADER_ID_TOKEN).is_none(),
                        "the token reached the service"
                    );
                    if request.uri().path() == GATED {
                        inside.fetch_add(1, Ordering::SeqCst);
                        gate.acquire().await.unwrap().forget();
                        inside.fetch_sub(1, Ordering::SeqCst);
                    }
                    let mut response = http::Response::new(tonic::body::Body::empty());
                    if let Some(who) = who {
                        response
                            .headers_mut()
                            .insert("x-who", http::HeaderValue::from_str(&who).unwrap());
                    }
                    Ok::<_, Infallible>(response)
                }
            })
        };
        let service =
            tower::util::BoxCloneSyncService::new(AuthLayer::new(Arc::clone(&shared)).layer(inner));
        Self {
            shared,
            gate,
            inside,
            service,
        }
    }

    fn request(
        path: &str,
        tokens: &[&[u8]],
        client: Option<&Client>,
    ) -> http::Request<tonic::body::Body> {
        let mut builder = http::Request::builder()
            .uri(path)
            .header(HEADER_API_REVISION, "1");
        for token in tokens {
            builder = builder.header(
                HEADER_ID_TOKEN,
                http::HeaderValue::from_bytes(token).unwrap(),
            );
        }
        let mut request = builder.body(tonic::body::Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(crate::api::listener::PeerInfo {
                addr: "127.0.0.1:1".parse().unwrap(),
                client_cert: client.map(|c| c.chain[0].clone()),
                seat: None,
            });
        request
    }

    fn spawn(&self, request: http::Request<tonic::body::Body>) -> JoinHandle<Response> {
        let mut service = self.service.clone();
        tokio::spawn(async move { service.ready().await.unwrap().call(request).await.unwrap() })
    }

    async fn call(&self, request: http::Request<tonic::body::Body>) -> Response {
        self.spawn(request).await.unwrap()
    }

    async fn until_inside(&self, n: usize) {
        let end = Instant::now() + Duration::from_secs(10);
        while self.inside.load(Ordering::SeqCst) != n {
            assert!(
                Instant::now() < end,
                "the number inside never reached the goal"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

fn status_of(response: &Response) -> Option<Status> {
    Status::from_header_map(response.headers())
}

fn reason_in(response: &Response) -> Option<Reason> {
    status_of(response).and_then(|s| reason_of(&s))
}

#[tokio::test]
async fn the_header_must_be_one_visible_ascii_value_within_8_kib() {
    let job = job();
    let rig = LRig::new(&job, Duration::from_secs(1));
    let long_ok = vec![b'a'; seraf_proto::MAX_ID_TOKEN_BYTES];
    let too_long = vec![b'a'; seraf_proto::MAX_ID_TOKEN_BYTES + 1];
    let token = job.token();
    let cases: Vec<(Vec<&[u8]>, Reason)> = vec![
        (vec![b"a.b.c", b"a.b.c"], Reason::BadToken),
        (vec![b""], Reason::BadToken),
        (vec![b"abc\x80def"], Reason::BadToken),
        (vec![b"abc def"], Reason::BadToken),
        // 8192 bytes pass the header check and fail as a token; 8193 fail at the header.
        (vec![&long_ok], Reason::BadToken),
        (vec![&too_long], Reason::BadToken),
        (vec![token.as_bytes(), token.as_bytes()], Reason::BadToken),
    ];
    for (tokens, expected) in cases {
        let response = rig.call(LRig::request(LIST, &tokens, None)).await;
        assert!(reason_in(&response) == Some(expected));
        assert!(status_of(&response).unwrap().message() == TEXT_BAD_TOKEN);
    }
    // And a good one is served, with the principal of the token.
    let response = rig
        .call(LRig::request(LIST, &[token.as_bytes()], None))
        .await;
    assert!(status_of(&response).is_none());
    assert!(response.headers().get("x-who").unwrap() == "web-deploy");
    // The answers carry the server's headers, as for a certificate.
    assert!(response.headers().get(HEADER_API_REVISION).is_some());
}

#[tokio::test]
async fn the_order_is_revision_then_store_then_header_then_enroll_and_certificate() {
    let job = job();
    let rig = LRig::new(&job, Duration::from_secs(1));
    let runner = job.fx.runner("ci-1", &web_rules());
    let token = job.token();
    // Revision first, whatever the header.
    let mut old = LRig::request(LIST, &[b"a b"], None);
    old.headers_mut().remove(HEADER_API_REVISION);
    assert!(reason_in(&rig.call(old).await) == Some(Reason::ClientTooOld));
    // Enroll with a good token and with a bad one: the header is judged first.
    let enroll = rig
        .call(LRig::request(ENROLL_PATH, &[token.as_bytes()], None))
        .await;
    assert!(reason_in(&enroll) == Some(Reason::BadRequest));
    let enroll = rig.call(LRig::request(ENROLL_PATH, &[b"a b"], None)).await;
    assert!(reason_in(&enroll) == Some(Reason::BadToken));
    // A certificate with a good token: two credentials, before the token is looked at (it is
    // not even parsed: a token that is junk gives the same).
    for tokens in [token.as_bytes(), b"a.b.c"] {
        let response = rig
            .call(LRig::request(LIST, &[tokens], Some(&runner)))
            .await;
        assert!(reason_in(&response) == Some(Reason::TwoCredentials));
    }
    // Sealed first.
    job.fx.store.seal();
    let sealed = rig
        .call(LRig::request(LIST, &[token.as_bytes()], None))
        .await;
    assert!(reason_in(&sealed) == Some(Reason::Sealed));
}

#[tokio::test]
async fn only_the_four_reads_pass_and_everything_else_is_no_trust_before_a_handler() {
    let job = job();
    let rig = LRig::new(&job, Duration::from_secs(1));
    let token = job.token();
    for path in [LIST, NAMES, STATUS] {
        let response = rig
            .call(LRig::request(path, &[token.as_bytes()], None))
            .await;
        assert!(status_of(&response).is_none(), "a read was refused");
    }
    for path in [
        RENEW,
        UNENROLL,
        "/seraf.v1.VariableService/SetVariable",
        "/seraf.v1.Other/Thing",
    ] {
        let response = rig
            .call(LRig::request(path, &[token.as_bytes()], None))
            .await;
        assert!(
            reason_in(&response) == Some(Reason::NoTrust),
            "a call got through"
        );
        assert!(response.headers().get("x-who").is_none(), "a handler ran");
    }
}

#[tokio::test]
async fn fifty_requests_of_one_job_identity_sixteen_run_and_the_others_wait() {
    // A slow issuer: without the wait below, the requests would come before the first keys, and
    // the ones over the places for waiting for keys would be refused as `issuer-unavailable`.
    // That limit has its own tests; this one is about the limit of the identity.
    let job = job_with(|mock| mock.set_fault(Some(Fault::Delay(Duration::from_millis(200)))));
    until("the keys never came", || {
        job.hub.keys().status().iter().any(|s| s.keys > 0)
    })
    .await;
    // A long wait: nothing is refused, the others wait for a place.
    let rig = LRig::new(&job, Duration::from_secs(20));
    let token = job.token();
    let calls: Vec<_> = (0..50)
        .map(|_| rig.spawn(LRig::request(GATED, &[token.as_bytes()], None)))
        .collect();
    rig.until_inside(MAX_IN_FLIGHT_PER_IDENTITY).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        rig.inside.load(Ordering::SeqCst) == MAX_IN_FLIGHT_PER_IDENTITY,
        "more than 16 run at once"
    );
    // The waiting ones hold no check permit and no shared one.
    assert!(rig.shared.token_checks.available_permits() == MAX_TOKEN_CHECKS);
    assert!(rig.shared.calls.available_permits() == MAX_IN_FLIGHT - MAX_IN_FLIGHT_PER_IDENTITY);
    // Let them all through, in waves.
    let end = Instant::now() + Duration::from_secs(20);
    let mut done = 0;
    while done < 50 {
        assert!(Instant::now() < end, "requests were stuck");
        rig.gate.add_permits(16);
        tokio::time::sleep(Duration::from_millis(20)).await;
        done = calls.iter().filter(|c| c.is_finished()).count();
    }
    for call in calls {
        let response = call.await.unwrap();
        assert!(
            status_of(&response).is_none(),
            "a waiting request was refused: {:?}",
            reason_in(&response)
        );
    }
    assert!(rig.shared.calls.available_permits() == MAX_IN_FLIGHT);
}

#[tokio::test]
async fn a_request_that_waits_too_long_is_too_many_requests_with_the_identity_name() {
    let job = job();
    let rig = LRig::new(&job, Duration::from_millis(300));
    let token = job.token();
    let held: Vec<_> = (0..MAX_IN_FLIGHT_PER_IDENTITY)
        .map(|_| rig.spawn(LRig::request(GATED, &[token.as_bytes()], None)))
        .collect();
    rig.until_inside(MAX_IN_FLIGHT_PER_IDENTITY).await;
    let response = rig
        .call(LRig::request(GATED, &[token.as_bytes()], None))
        .await;
    let status = status_of(&response).unwrap();
    assert!(status.code() == Code::ResourceExhausted);
    assert!(reason_of(&status) == Some(Reason::TooManyRequests));
    assert!(
        status.message()
            == "too many requests at once for job identity `web-deploy`: run fewer jobs at the same time, or split them over several job identities"
    );
    assert!(status.metadata().get(HEADER_IDENTITY).unwrap() == "web-deploy");
    // The log line, once, with the approved text.
    assert!(log_text().contains(
        "job identity web-deploy has 16 requests in progress, and another one was refused after 10 seconds, last from 127.0.0.1:1: run fewer jobs at the same time with this identity, or split them over several job identities"
    ));
    rig.gate.add_permits(held.len());
    for call in held {
        assert!(status_of(&call.await.unwrap()).is_none());
    }
}

/// Adds a second issuer `name` at `path` of the mock, with the repository `repo-1` mapped to
/// `web` and the policy for `main` of `web-deploy`, and waits until the key cache has it.
fn add_issuer(job: &Job, name: &str, path: &str, keys: StoredKeys) -> String {
    let url = job.mock.url(path);
    let actor = Job::actor();
    let issuer = OidcIssuerName::new(name).unwrap();
    job.fx
        .store
        .add_oidc_issuer_as(
            &actor,
            &OidcIssuerSpec {
                name: issuer.clone(),
                preset: None,
                rules: issuer_rules(&url),
                keys,
                triggers: triggers(),
            },
        )
        .unwrap();
    job.fx
        .store
        .add_oidc_repository_as(
            &actor,
            &OidcRepositorySpec {
                issuer: issuer.clone(),
                external_id: "repo-1".to_owned(),
                owner_id: None,
                repository: RepositorySlug::new("web").unwrap(),
            },
        )
        .unwrap();
    job.fx
        .store
        .add_oidc_trust_as(
            &actor,
            &OidcTrustSpec {
                issuer,
                external_id: "repo-1".to_owned(),
                identity: ident("web-deploy"),
                conditions: main_policy(),
            },
        )
        .unwrap();
    job.fx.poke(false);
    let end = Instant::now() + Duration::from_secs(10);
    while job.hub.keys().status().len() < 2 {
        assert!(Instant::now() < end, "the key cache never got the issuer");
        std::thread::sleep(Duration::from_millis(10));
    }
    url
}

fn token_of(url: &str, sign: impl FnOnce(&str) -> String) -> String {
    let now = now_i();
    sign(&claims_json(url, now, now + 600, ""))
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < end, "{what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn until_fetch_hangs(job: &Job) {
    until("the fetch never started", || job.mock.hung() > 0).await;
}

#[tokio::test]
async fn waiting_for_keys_holds_no_permit_and_one_issuer_cannot_use_all_places() {
    let job = job_with(|mock| mock.set_fault(Some(Fault::Hang)));
    let rig = LRig::new(&job, Duration::from_secs(20));
    let token = job.token();
    let waiting: Vec<_> = (0..MAX_KEY_WAITERS_PER_ISSUER)
        .map(|_| rig.spawn(LRig::request(GATED, &[token.as_bytes()], None)))
        .collect();
    // They wait for the first load of the keys, which hangs.
    until_fetch_hangs(&job).await;
    until("the waiters are not all counted", || {
        rig.shared.key_waiters.free() == MAX_KEY_WAITERS - MAX_KEY_WAITERS_PER_ISSUER
    })
    .await;
    // None of them holds a check permit or a shared one.
    assert!(rig.shared.token_checks.available_permits() == MAX_TOKEN_CHECKS);
    assert!(rig.shared.calls.available_permits() == MAX_IN_FLIGHT);
    // One more of the same issuer is answered at once, although places are free.
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        rig.call(LRig::request(GATED, &[token.as_bytes()], None)),
    )
    .await
    .expect("the request above the share of its issuer waited");
    assert!(reason_in(&response) == Some(Reason::IssuerUnavailable));
    assert!(rig.shared.key_waiters.free() == MAX_KEY_WAITERS - MAX_KEY_WAITERS_PER_ISSUER);

    // Another issuer's first load is not blocked by them: its request waits for its keys.
    let url_b = add_issuer(
        &job,
        "second",
        "/org2",
        StoredKeys::Fetched {
            allow_private: false,
        },
    );
    let token_b = token_of(&url_b, |claims| {
        job.mock.sign("key-1", Algorithm::Rs256, claims)
    });
    let waiting_b = rig.spawn(LRig::request(GATED, &[token_b.as_bytes()], None));
    until("the second issuer's request took no place", || {
        rig.shared.key_waiters.free() == MAX_KEY_WAITERS - MAX_KEY_WAITERS_PER_ISSUER - 1
    })
    .await;
    assert!(!waiting_b.is_finished(), "the second issuer was refused");

    // Let the keys come: all of them go on and are served.
    job.mock.release();
    rig.gate.add_permits(100);
    for call in waiting.into_iter().chain([waiting_b]) {
        let response = tokio::time::timeout(Duration::from_secs(20), call)
            .await
            .expect("a waiter never ended")
            .unwrap();
        assert!(status_of(&response).is_none(), "a waiter was refused");
    }
    assert!(rig.shared.key_waiters.free() == MAX_KEY_WAITERS);
}

#[tokio::test]
async fn keys_that_are_ready_need_no_place_even_when_every_place_is_taken() {
    let job = job();
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    // A token with a key id that the issuer does not have: one refetch, then `bad-token`.
    let stranger = crate::mock_issuer::MockKey::rsa("key-9");
    let unknown_key = token_of(&job.url, |claims| stranger.sign(Algorithm::Rs256, claims));
    assert_refused(
        job.read(&channel, &unknown_key).await,
        Code::Unauthenticated,
        Reason::BadToken,
        TEXT_BAD_TOKEN,
    );
    // The issuer now hangs, and every place of both kinds is taken (by two other issuers, as
    // many as the limits let each have).
    job.mock.set_fault(Some(Fault::Hang));
    let rig = LRig::new(&job, Duration::from_secs(20));
    let take = |places: &Arc<crate::api::places::Places>, each: usize| {
        [[1u8; 16], [2; 16]]
            .iter()
            .flat_map(|id| {
                (0..each)
                    .map(|_| places.take(*id, None).unwrap())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    let first = take(&rig.shared.key_waiters, MAX_KEY_WAITERS_PER_ISSUER);
    let apart = take(
        &rig.shared.unknown_key_waiters,
        MAX_UNKNOWN_KEY_WAITERS_PER_ISSUER,
    );
    assert!(first.len() == MAX_KEY_WAITERS);
    assert!(apart.len() == MAX_UNKNOWN_KEY_WAITERS);
    assert!(rig.shared.key_waiters.free() == 0);
    assert!(rig.shared.unknown_key_waiters.free() == 0);
    // The same unknown key again, within the minute: the answer is ready (nothing newer), so it
    // needs no place and is `bad-token`, not `issuer-unavailable`.
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        rig.call(LRig::request(LIST, &[unknown_key.as_bytes()], None)),
    )
    .await
    .expect("a ready answer waited");
    assert!(reason_in(&response) == Some(Reason::BadToken));
    // A good token, whose keys are ready, is served at once.
    let good = job.token();
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        rig.call(LRig::request(LIST, &[good.as_bytes()], None)),
    )
    .await
    .expect("a good token waited");
    assert!(status_of(&response).is_none(), "a good token was refused");
    assert!(rig.shared.key_waiters.free() == 0, "a place was given away");
    drop((first, apart));
    job.mock.release();
}

#[tokio::test]
async fn requests_that_wait_for_a_refetch_take_the_places_of_their_own_kind() {
    let job = job();
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    job.mock.set_fault(Some(Fault::Hang));
    let rig = LRig::new(&job, Duration::from_secs(20));
    let stranger = crate::mock_issuer::MockKey::rsa("key-9");
    let unknown_key = token_of(&job.url, |claims| stranger.sign(Algorithm::Rs256, claims));
    let waiting: Vec<_> = (0..MAX_UNKNOWN_KEY_WAITERS_PER_ISSUER)
        .map(|_| rig.spawn(LRig::request(LIST, &[unknown_key.as_bytes()], None)))
        .collect();
    until("the waiters are not counted", || {
        rig.shared.unknown_key_waiters.free()
            == MAX_UNKNOWN_KEY_WAITERS - MAX_UNKNOWN_KEY_WAITERS_PER_ISSUER
    })
    .await;
    // The places for first keys are not used, and the one above the share is answered at once.
    assert!(rig.shared.key_waiters.free() == MAX_KEY_WAITERS);
    assert!(rig.shared.token_checks.available_permits() == MAX_TOKEN_CHECKS);
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        rig.call(LRig::request(LIST, &[unknown_key.as_bytes()], None)),
    )
    .await
    .expect("a request above the share of its issuer waited");
    assert!(reason_in(&response) == Some(Reason::IssuerUnavailable));
    // They go on when the issuer answers: the key stays unknown, so `bad-token`.
    job.mock.release();
    for call in waiting {
        let response = tokio::time::timeout(Duration::from_secs(20), call)
            .await
            .expect("a waiter never ended")
            .unwrap();
        assert!(reason_in(&response) == Some(Reason::BadToken));
    }
    assert!(rig.shared.unknown_key_waiters.free() == MAX_UNKNOWN_KEY_WAITERS);
}

#[tokio::test]
async fn places_are_free_again_after_requests_are_cancelled() {
    // First keys.
    let first = job_with(|mock| mock.set_fault(Some(Fault::Hang)));
    let rig = LRig::new(&first, Duration::from_secs(20));
    let token = first.token();
    let waiting: Vec<_> = (0..MAX_KEY_WAITERS_PER_ISSUER)
        .map(|_| rig.spawn(LRig::request(GATED, &[token.as_bytes()], None)))
        .collect();
    until_fetch_hangs(&first).await;
    until("the waiters are not counted", || {
        rig.shared.key_waiters.free() == MAX_KEY_WAITERS - MAX_KEY_WAITERS_PER_ISSUER
    })
    .await;
    for call in &waiting {
        call.abort();
    }
    until("the places stayed taken", || {
        rig.shared.key_waiters.free() == MAX_KEY_WAITERS
    })
    .await;
    first.mock.release();

    // After an unknown key id.
    let job = job();
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    job.mock.set_fault(Some(Fault::Hang));
    let rig = LRig::new(&job, Duration::from_secs(20));
    let stranger = crate::mock_issuer::MockKey::rsa("key-9");
    let unknown_key = token_of(&job.url, |claims| stranger.sign(Algorithm::Rs256, claims));
    let waiting: Vec<_> = (0..MAX_UNKNOWN_KEY_WAITERS_PER_ISSUER)
        .map(|_| rig.spawn(LRig::request(LIST, &[unknown_key.as_bytes()], None)))
        .collect();
    until("the waiters are not counted", || {
        rig.shared.unknown_key_waiters.free()
            == MAX_UNKNOWN_KEY_WAITERS - MAX_UNKNOWN_KEY_WAITERS_PER_ISSUER
    })
    .await;
    for call in &waiting {
        call.abort();
    }
    until("the places stayed taken", || {
        rig.shared.unknown_key_waiters.free() == MAX_UNKNOWN_KEY_WAITERS
    })
    .await;
    assert!(rig.shared.token_checks.available_permits() == MAX_TOKEN_CHECKS);
    job.mock.release();
}

#[tokio::test]
async fn a_seal_while_requests_wait_for_keys_ends_them_at_once() {
    let job = job_with(|mock| mock.set_fault(Some(Fault::Hang)));
    let rig = LRig::new(&job, Duration::from_secs(20));
    let token = job.token();
    let waiting: Vec<_> = (0..5)
        .map(|_| rig.spawn(LRig::request(GATED, &[token.as_bytes()], None)))
        .collect();
    let end = Instant::now() + Duration::from_secs(10);
    while job.mock.hung() == 0 {
        assert!(Instant::now() < end, "the fetch never started");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let started = Instant::now();
    job.fx.seal();
    for call in waiting {
        let response = tokio::time::timeout(Duration::from_secs(5), call)
            .await
            .expect("a waiting request outlived the seal")
            .unwrap();
        // Either the keys were gone (`issuer-unavailable`) or the store was sealed.
        let reason = reason_in(&response);
        assert!(
            reason == Some(Reason::IssuerUnavailable) || reason == Some(Reason::Sealed),
            "a waiting request was served or answered wrongly"
        );
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the seal waited for the fetch"
    );
    assert!(rig.shared.token_checks.available_permits() == MAX_TOKEN_CHECKS);
    // Stopping while a lookup hangs does not wait for it either.
    let stopped = Instant::now();
    job.hub.stop();
    assert!(stopped.elapsed() < Duration::from_secs(2));
    job.mock.release();
}

#[tokio::test]
async fn refusals_before_the_decision_are_noted_for_a_known_issuer_and_throttled() {
    let job = job();
    let channel = job.channel().await;
    let now = now_i();
    let expired = job.token_at(now - 2000, now - 1000);
    for _ in 0..3 {
        let _ = job.read(&channel, &expired).await;
    }
    let denied = job.audits("oidc.denied");
    assert!(
        denied.len() == 1,
        "the same reason is written once a minute"
    );
    assert!(denied[0].detail.contains("token-expired"));
    assert!(denied[0].detail.contains("issuer mock"));
    assert!(
        denied[0].detail.contains("token "),
        "the fingerprint is written"
    );
    // Another reason is another entry; an unknown issuer is never an audit entry.
    let other_aud = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json(&job.url, now, now + 600, "").replace(AUDIENCE, "x"),
    );
    let _ = job.read(&channel, &other_aud).await;
    let unknown = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json("https://nobody.test/x", now, now + 600, ""),
    );
    let _ = job.read(&channel, &unknown).await;
    let _ = job.read(&channel, "junk").await;
    assert!(job.audits("oidc.denied").len() == 2);
    assert!(
        log_text()
            .contains("job token refused before the policy check: token-expired; issuer mock")
    );
}

#[tokio::test]
async fn a_forged_signature_is_refused_and_noted_with_the_signature_code() {
    let job = job();
    let channel = job.channel().await;
    // One character in the middle of the signature changed: the form is still a signature, so
    // the token is read, found, and fails exactly at the signature check.
    let forged = forge_signature(&job.token());
    assert_refused(
        job.read(&channel, &forged).await,
        Code::Unauthenticated,
        Reason::BadToken,
        TEXT_BAD_TOKEN,
    );
    let denied = job.audits("oidc.denied");
    assert!(denied.len() == 1);
    assert!(denied[0].detail.contains("signature-invalid"));
    assert!(denied[0].detail.contains("issuer mock"));
}

#[tokio::test]
async fn a_token_of_one_issuer_signed_with_the_key_of_another_is_refused() {
    let job = job();
    let channel = job.channel().await;
    // The second issuer has its own key, with the same key id as the first one's.
    let key_b = crate::mock_issuer::MockKey::rsa("key-1");
    let jwks = format!(r#"{{"keys":[{}]}}"#, key_b.jwk());
    let url_b = add_issuer(
        &job,
        "pinned",
        "/org2",
        StoredKeys::Pinned(PinnedKeys::new(jwks.as_bytes())),
    );
    let by_b = token_of(&url_b, |claims| key_b.sign(Algorithm::Rs256, claims));
    let by_a_for_b = token_of(&url_b, |claims| {
        job.mock.sign("key-1", Algorithm::Rs256, claims)
    });
    let by_b_for_a = token_of(&job.url, |claims| key_b.sign(Algorithm::Rs256, claims));
    assert!(job.read(&channel, &job.token()).await.is_ok());
    // Pinned keys work through the API: the token that its own key signed is served, as the
    // issuer `pinned`.
    assert!(job.read(&channel, &by_b).await.is_ok());
    let status = job
        .id_client(&channel, Some(&by_b))
        .get_status(GetStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(status.job_token.unwrap().issuer == "pinned");
    // Neither issuer's tokens pass with the other's key.
    for token in [&by_a_for_b, &by_b_for_a] {
        assert_refused(
            job.read(&channel, token).await,
            Code::Unauthenticated,
            Reason::BadToken,
            TEXT_BAD_TOKEN,
        );
    }
    let denied = job.audits("oidc.denied");
    assert!(denied.len() == 2, "one entry for each issuer");
    assert!(
        denied
            .iter()
            .all(|e| e.detail.contains("signature-invalid"))
    );
    assert!(denied.iter().any(|e| e.detail.contains("issuer pinned")));
    assert!(denied.iter().any(|e| e.detail.contains("issuer mock")));
}

#[tokio::test]
async fn pinned_keys_are_never_fetched_and_an_unknown_key_id_is_refused_at_once() {
    let job = job();
    let channel = job.channel().await;
    let key_b = crate::mock_issuer::MockKey::rsa("key-b");
    let jwks = format!(r#"{{"keys":[{}]}}"#, key_b.jwk());
    let url_b = add_issuer(
        &job,
        "pinned",
        "/org2",
        StoredKeys::Pinned(PinnedKeys::new(jwks.as_bytes())),
    );
    assert!(job.read(&channel, &job.token()).await.is_ok());
    let before = job.mock.requests();
    // The pinned key serves, with nothing fetched.
    let known = token_of(&url_b, |claims| key_b.sign(Algorithm::Rs256, claims));
    assert!(job.read(&channel, &known).await.is_ok());
    // A key id that the pinned set does not have: no refetch, `bad-token`.
    let stranger = crate::mock_issuer::MockKey::rsa("key-c");
    let unknown = token_of(&url_b, |claims| stranger.sign(Algorithm::Rs256, claims));
    assert_refused(
        job.read(&channel, &unknown).await,
        Code::Unauthenticated,
        Reason::BadToken,
        TEXT_BAD_TOKEN,
    );
    assert!(job.mock.requests() == before, "a pinned issuer was fetched");
}

#[tokio::test]
async fn a_request_cancelled_while_the_store_works_gives_every_permit_back() {
    let job = job();
    let rig = LRig::new(&job, Duration::from_secs(20));
    let token = job.token();
    let served = rig
        .call(LRig::request(LIST, &[token.as_bytes()], None))
        .await;
    assert!(status_of(&served).is_none());
    // Requests cancelled at every point of their path, among them inside the store's work.
    for round in 0..60u64 {
        let calls: Vec<_> = (0..8)
            .map(|_| rig.spawn(LRig::request(LIST, &[token.as_bytes()], None)))
            .collect();
        tokio::time::sleep(Duration::from_micros(round * 150)).await;
        for call in &calls {
            call.abort();
        }
        for call in calls {
            let _ = call.await;
        }
    }
    until("a permit was never given back", || {
        rig.shared.token_checks.available_permits() == MAX_TOKEN_CHECKS
            && rig.shared.calls.available_permits() == MAX_IN_FLIGHT
            && rig.shared.identity_calls.tracked() == 0
    })
    .await;
    // And the next request is served as before.
    let served = rig
        .call(LRig::request(LIST, &[token.as_bytes()], None))
        .await;
    assert!(status_of(&served).is_none());
}

/// Calls `refresh_issuers` from three threads until `stop` is set.
fn refreshers(
    hub: &Arc<IssuerHub>,
    stop: &Arc<std::sync::atomic::AtomicBool>,
) -> Vec<std::thread::JoinHandle<()>> {
    (0..3)
        .map(|_| {
            let (hub, stop) = (Arc::clone(hub), Arc::clone(stop));
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    hub.refresh_issuers();
                }
            })
        })
        .collect()
}

#[tokio::test]
async fn refreshing_at_the_same_time_as_a_seal_leaves_no_keys_configured() {
    let job = job();
    for _ in 0..15 {
        assert!(job.hub.keys().status().len() == 1);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let threads = refreshers(&job.hub, &stop);
        tokio::time::sleep(Duration::from_millis(20)).await;
        job.fx.seal();
        stop.store(true, Ordering::SeqCst);
        for thread in threads {
            thread.join().unwrap();
        }
        until("the keys outlived the seal", || {
            job.hub.keys().status().is_empty()
        })
        .await;
        // Nothing brings them back.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            job.hub.keys().status().is_empty(),
            "a refresh brought the keys back after the seal"
        );
        job.fx.unseal();
        until("the issuer was not configured again", || {
            job.hub.keys().status().len() == 1
        })
        .await;
    }
}

#[tokio::test]
async fn refreshing_at_the_same_time_as_a_stop_leaves_no_keys_configured() {
    for _ in 0..5 {
        let job = job();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let threads = refreshers(&job.hub, &stop);
        tokio::time::sleep(Duration::from_millis(10)).await;
        job.hub.stop();
        // At once, with the refreshers still running: no one brings the keys back.
        assert!(job.hub.keys().status().is_empty());
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.store(true, Ordering::SeqCst);
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(
            job.hub.keys().status().is_empty(),
            "a refresh brought the keys back after the stop"
        );
    }
}

impl LRig {
    /// A request from the peer `127.0.0.1:port`, so that a log line can be found by its peer.
    fn request_from(path: &str, tokens: &[&[u8]], port: u16) -> http::Request<tonic::body::Body> {
        let mut request = Self::request(path, tokens, None);
        request
            .extensions_mut()
            .insert(crate::api::listener::PeerInfo {
                addr: format!("127.0.0.1:{port}").parse().unwrap(),
                client_cert: None,
                seat: None,
            });
        request
    }
}

#[tokio::test]
async fn the_log_lines_for_tokens_that_no_issuer_could_check() {
    let job = job();
    let rig = LRig::new(&job, Duration::from_secs(1));
    let now = now_i();
    let unknown = job.mock.sign(
        "key-1",
        Algorithm::Rs256,
        &claims_json("https://nobody.test/x", now, now + 600, ""),
    );
    // Each kind has its own bucket: the first of each is written, the second is left out.
    for (port, token) in [(41001u16, unknown.as_str()), (41002, unknown.as_str())] {
        let response = rig
            .call(LRig::request_from(LIST, &[token.as_bytes()], port))
            .await;
        assert!(reason_in(&response) == Some(Reason::BadToken));
    }
    for (port, token) in [(41003u16, "x"), (41004, "y")] {
        let response = rig
            .call(LRig::request_from(LIST, &[token.as_bytes()], port))
            .await;
        assert!(reason_in(&response) == Some(Reason::BadToken));
    }
    // An invalid header is "cannot be read", in the same bucket as the other unreadable tokens.
    let response = rig.call(LRig::request_from(LIST, &[b"a b"], 41005)).await;
    assert!(reason_in(&response) == Some(Reason::BadToken));
    let log = log_text();
    assert!(log.contains(
        "job token refused: its issuer is not set up here; peer 127.0.0.1:41001: if this job should have access, check the issuers with `serafd oidc issuer ls`"
    ));
    assert!(!log.contains("peer 127.0.0.1:41002"));
    assert!(log.contains(
        "job token refused: it cannot be read (token-structure); peer 127.0.0.1:41003: check that the job sends the token of its platform unchanged"
    ));
    assert!(!log.contains("peer 127.0.0.1:41004"));
    assert!(!log.contains("peer 127.0.0.1:41005"));

    // The header that cannot be read has the fixed code `token-header`.
    let fresh = LRig::new(&job, Duration::from_secs(1));
    let response = fresh
        .call(LRig::request_from(LIST, &[b"a.b.c", b"d.e.f"], 41006))
        .await;
    assert!(reason_in(&response) == Some(Reason::BadToken));
    assert!(log_text().contains(
        "job token refused: it cannot be read (token-header); peer 127.0.0.1:41006: check that the job sends the token of its platform unchanged"
    ));
}

#[tokio::test]
async fn the_log_line_for_an_issuer_whose_settings_cannot_be_used() {
    let job = job();
    let rig = LRig::new(&job, Duration::from_secs(1));
    for port in [41011u16, 41012] {
        rig.shared
            .log_issuer_rules_unusable(format!("127.0.0.1:{port}").parse().unwrap());
    }
    let log = log_text();
    assert!(log.contains(
        "job token refused: the stored settings of its issuer cannot be used; peer 127.0.0.1:41011: check the access data with `serafd access verify`, then the issuers with `serafd oidc issuer ls`"
    ));
    // At most one line a minute.
    assert!(!log.contains("peer 127.0.0.1:41012"));
}

#[test]
fn the_count_of_left_out_lines_comes_before_the_advice() {
    assert!(crate::api::job_token::left_out_text(0).is_empty());
    assert!(
        crate::api::job_token::left_out_text(3)
            == "; 3 more like it left out since the line before"
    );
}

// The pools of connections without a certificate, the seats and the waits (step 6b).
#[path = "pools.rs"]
mod pools;
