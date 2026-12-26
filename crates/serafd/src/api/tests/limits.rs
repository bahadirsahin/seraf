//! The limit on requests in progress per identity, and the retry hint, at the layer.
//!
//! The inner service of these tests holds a request at a gate until the test opens it, so
//! the tests decide how many requests of an identity are in progress. Waits are set short
//! with `Shared::with_identity_wait`; nothing sleeps for the production 10 seconds.

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tonic::codegen::http;
use tower::{Layer, Service, ServiceExt};

use super::*;
use crate::api::layer::AuthLayer;
use crate::api::{MAX_IN_FLIGHT, MAX_IN_FLIGHT_PER_IDENTITY};
use seraf_proto::HEADER_RETRY_AFTER;

const GATED: &str = "/seraf.v1.VariableService/GetVariable";
const OPEN: &str = "/seraf.v1.IdentityService/GetStatus";
/// Held at the gate like `GATED`, but counted apart: it marks the request that waited.
const LATE: &str = "/seraf.v1.VariableService/ListVariableNames";
const PANICS: &str = "/seraf.v1.VariableService/ListVariables";

/// Runs store work that ends only when a work permit is added.
const WORKS: &str = "/seraf.v1.IdentityService/Renew";

type Response = http::Response<tonic::body::Body>;

/// The layer over an inner service that holds `GATED` requests until a gate permit is
/// added, and counts how many are inside.
struct Rig {
    shared: Arc<crate::api::Shared>,
    gate: Arc<Semaphore>,
    inside: Arc<AtomicUsize>,
    late: Arc<AtomicUsize>,
    /// Store work started by `WORKS` requests that has not ended.
    working: Arc<AtomicUsize>,
    work_gate: Arc<Semaphore>,
    service:
        tower::util::BoxCloneSyncService<http::Request<tonic::body::Body>, Response, Infallible>,
}

impl Rig {
    fn new(fx: &Fixture, wait: Duration) -> Self {
        capture_logs();
        let shared =
            Arc::new(crate::api::Shared::new(Arc::clone(&fx.store), None).with_identity_wait(wait));
        let gate = Arc::new(Semaphore::new(0));
        let inside = Arc::new(AtomicUsize::new(0));
        let late = Arc::new(AtomicUsize::new(0));
        let working = Arc::new(AtomicUsize::new(0));
        let work_gate = Arc::new(Semaphore::new(0));
        let inner = {
            let (shared, working, work_gate) = (
                Arc::clone(&shared),
                Arc::clone(&working),
                Arc::clone(&work_gate),
            );
            let (gate, inside, late) = (Arc::clone(&gate), Arc::clone(&inside), Arc::clone(&late));
            service_fn(move |request: http::Request<tonic::body::Body>| {
                let (gate, inside, late) =
                    (Arc::clone(&gate), Arc::clone(&inside), Arc::clone(&late));
                let (shared, working, work_gate) = (
                    Arc::clone(&shared),
                    Arc::clone(&working),
                    Arc::clone(&work_gate),
                );
                async move {
                    if request.uri().path() == WORKS {
                        let work = move || {
                            working.fetch_add(1, Ordering::SeqCst);
                            // The end keeps a failing test from hanging.
                            let end = Instant::now() + Duration::from_secs(20);
                            while Instant::now() < end
                                && work_gate
                                    .try_acquire()
                                    .map(tokio::sync::SemaphorePermit::forget)
                                    .is_err()
                            {
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            working.fetch_sub(1, Ordering::SeqCst);
                        };
                        shared.blocking(work).await.unwrap();
                    }
                    if request.uri().path() == LATE {
                        late.fetch_add(1, Ordering::SeqCst);
                        gate.acquire().await.unwrap().forget();
                    }
                    assert!(request.uri().path() != PANICS, "a panic inside the service");
                    if request.uri().path() == GATED {
                        inside.fetch_add(1, Ordering::SeqCst);
                        gate.acquire().await.unwrap().forget();
                        inside.fetch_sub(1, Ordering::SeqCst);
                    }
                    Ok::<_, Infallible>(http::Response::new(tonic::body::Body::empty()))
                }
            })
        };
        let service =
            tower::util::BoxCloneSyncService::new(AuthLayer::new(Arc::clone(&shared)).layer(inner));
        Self {
            shared,
            gate,
            inside,
            late,
            working,
            work_gate,
            service,
        }
    }

    fn request(
        path: &str,
        client: Option<&Client>,
        body: &'static [u8],
    ) -> http::Request<tonic::body::Body> {
        let mut request = http::Request::builder()
            .uri(path)
            .header(HEADER_API_REVISION, "1")
            .body(tonic::body::Body::new(http_body_util::Full::new(
                tonic::codegen::Bytes::from_static(body),
            )))
            .unwrap();
        request
            .extensions_mut()
            .insert(crate::api::listener::PeerInfo {
                addr: "127.0.0.1:1".parse().unwrap(),
                client_cert: client.map(|c| c.chain[0].clone()),
                seat: None,
            });
        request
    }

    fn spawn(&self, path: &str, client: Option<&Client>) -> JoinHandle<Response> {
        self.spawn_with(path, client, b"")
    }

    fn spawn_with(
        &self,
        path: &str,
        client: Option<&Client>,
        body: &'static [u8],
    ) -> JoinHandle<Response> {
        let mut service = self.service.clone();
        let request = Self::request(path, client, body);
        tokio::spawn(async move { service.ready().await.unwrap().call(request).await.unwrap() })
    }

    /// Waits until `counter` is `n`.
    async fn until(counter: &AtomicUsize, n: usize) {
        let end = Instant::now() + Duration::from_secs(10);
        while counter.load(Ordering::SeqCst) != n {
            assert!(Instant::now() < end, "a counter never reached its goal");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Waits until `n` requests are inside the service.
    async fn until_inside(&self, n: usize) {
        let end = Instant::now() + Duration::from_secs(10);
        while self.inside.load(Ordering::SeqCst) != n {
            assert!(
                Instant::now() < end,
                "the number of requests inside never reached the goal"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn shared_permits(&self) -> usize {
        self.shared.calls.available_permits()
    }

    /// Nothing is held and nothing is remembered.
    fn assert_idle(&self) {
        assert!(
            self.shared_permits() == MAX_IN_FLIGHT,
            "a shared permit was not released"
        );
        assert!(
            self.shared.identity_calls.tracked() == 0,
            "an identity's entry was left behind"
        );
    }

    /// Fills the identity's 16 places with requests held at the gate.
    async fn fill(&self, client: &Client) -> Vec<JoinHandle<Response>> {
        let held: Vec<_> = (0..MAX_IN_FLIGHT_PER_IDENTITY)
            .map(|_| self.spawn(GATED, Some(client)))
            .collect();
        self.until_inside(MAX_IN_FLIGHT_PER_IDENTITY).await;
        held
    }

    async fn finish(&self, held: Vec<JoinHandle<Response>>) {
        self.gate.add_permits(held.len());
        for call in held {
            tokio::time::timeout(Duration::from_secs(10), call)
                .await
                .expect("a held request never finished")
                .unwrap();
        }
    }
}

/// Waits until the log has `line`, which a task of its own writes.
async fn until_logged(line: &str) {
    let end = Instant::now() + Duration::from_secs(10);
    while !log_text().contains(line) {
        assert!(Instant::now() < end, "the line was never logged: {line}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn status_of(response: &Response) -> tonic::Status {
    tonic::Status::from_header_map(response.headers()).expect("a gRPC status")
}

fn reason_header(response: &Response) -> Option<String> {
    response
        .headers()
        .get(HEADER_REASON)
        .map(|v| v.to_str().unwrap().to_owned())
}

fn is_ok(response: &Response) -> bool {
    response.headers().get("grpc-status").is_none()
}

// The 17th request of an identity waits, and another identity is served at once.
#[tokio::test]
async fn the_17th_request_waits_while_another_identity_is_served_and_gets_in_when_one_ends() {
    let fx = fixture();
    let one = fx.runner("ci-1", &web_rules());
    let two = fx.runner("ci-2", &web_rules());
    let rig = Rig::new(&fx, Duration::from_secs(30));
    let held = rig.fill(&one).await;

    let seventeenth = rig.spawn(LATE, Some(&one));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!seventeenth.is_finished());
    assert!(
        rig.late.load(Ordering::SeqCst) == 0,
        "the 17th request got in"
    );
    assert!(rig.inside.load(Ordering::SeqCst) == MAX_IN_FLIGHT_PER_IDENTITY);
    // It waits without a shared permit: only the 16 running requests hold one.
    assert!(rig.shared_permits() == MAX_IN_FLIGHT - MAX_IN_FLIGHT_PER_IDENTITY);

    // Another identity, and a call without any gate, are served at once.
    let served = tokio::time::timeout(Duration::from_secs(5), rig.spawn(OPEN, Some(&two)))
        .await
        .expect("another identity waited behind the first")
        .unwrap();
    assert!(is_ok(&served));
    let other_gated = rig.spawn(GATED, Some(&two));
    rig.until_inside(MAX_IN_FLIGHT_PER_IDENTITY + 1).await;
    assert!(!seventeenth.is_finished());

    // One request of the first identity ends, and the 17th gets in.
    rig.gate.add_permits(1);
    let end = Instant::now() + Duration::from_secs(10);
    while rig.late.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < end, "the 17th request never got in");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(rig.shared_permits() == MAX_IN_FLIGHT - MAX_IN_FLIGHT_PER_IDENTITY - 1);
    rig.finish(held).await;
    rig.finish(vec![seventeenth, other_gated]).await;
    rig.assert_idle();
}

// After the wait the request is refused, with the exact code, reason and text, no
// trailer, and no shared permit was ever held for it.
#[tokio::test]
async fn the_17th_request_is_refused_after_the_wait_with_its_own_reason() {
    let fx = fixture();
    let one = fx.runner("ci-at-its-limit", &web_rules());
    let wait = Duration::from_millis(250);
    let rig = Rig::new(&fx, wait);
    let held = rig.fill(&one).await;

    let started = Instant::now();
    let call = rig.spawn(GATED, Some(&one));
    // While it waits, it holds no shared permit.
    tokio::time::sleep(wait / 3).await;
    assert!(!call.is_finished());
    assert!(rig.shared_permits() == MAX_IN_FLIGHT - MAX_IN_FLIGHT_PER_IDENTITY);
    let response = call.await.unwrap();
    assert!(
        started.elapsed() >= wait,
        "it was refused before the wait ran out"
    );

    let status = status_of(&response);
    assert!(status.code() == Code::ResourceExhausted);
    assert!(reason_header(&response).as_deref() == Some("too-many-requests"));
    assert!(reason_header(&response).as_deref() == Some(Reason::TooManyRequests.as_str()));
    let expected = format!(
        "too many requests at once for identity `{}`: run fewer jobs at the same time with this identity, or give each runner its own identity",
        one.id
    );
    assert!(status.message() == expected);
    assert!(response.headers().get(HEADER_RETRY_AFTER).is_none());
    assert!(rig.shared_permits() == MAX_IN_FLIGHT - MAX_IN_FLIGHT_PER_IDENTITY);

    // The log line (T5) names the identity, and a second refusal in the minute adds none.
    let line = format!(
        "identity {} has 16 requests in progress, and another one was refused after 10 seconds, last from 127.0.0.1:1: run fewer jobs at the same time with this identity, or give each runner its own identity",
        one.name
    );
    until_logged(&line).await;
    let again = rig.spawn(GATED, Some(&one)).await.unwrap();
    assert!(reason_header(&again).as_deref() == Some("too-many-requests"));
    assert!(log_text().matches(&line).count() == 1);

    rig.finish(held).await;
    rig.assert_idle();
}

// A request that is cancelled while it waits, and one that is cancelled while it runs,
// give everything back.
#[tokio::test]
async fn a_cancelled_request_releases_its_permits_and_its_entry() {
    let fx = fixture();
    let one = fx.runner("ci-1", &web_rules());
    let rig = Rig::new(&fx, Duration::from_secs(30));
    let held = rig.fill(&one).await;

    // Cancelled while it waits for its identity's permit.
    let waiting = rig.spawn(GATED, Some(&one));
    tokio::time::sleep(Duration::from_millis(100)).await;
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    assert!(rig.shared_permits() == MAX_IN_FLIGHT - MAX_IN_FLIGHT_PER_IDENTITY);

    // Cancelled while they run: all 16 at once.
    for call in &held {
        call.abort();
    }
    for call in held {
        assert!(call.await.unwrap_err().is_cancelled());
    }
    // The cancelled waiting request left no user behind, or the entry would stay.
    rig.assert_idle();
    // And the identity can use all 16 places again.
    let again = rig.fill(&one).await;
    rig.finish(again).await;
    rig.assert_idle();
}

#[tokio::test]
async fn a_request_that_ends_normally_leaves_nothing_behind() {
    let fx = fixture();
    let one = fx.runner("ci-1", &web_rules());
    let rig = Rig::new(&fx, Duration::from_secs(30));
    let response = rig.spawn(OPEN, Some(&one)).await.unwrap();
    assert!(is_ok(&response));
    rig.assert_idle();
    let held = rig.fill(&one).await;
    assert!(rig.shared.identity_calls.tracked() == 1);
    rig.finish(held).await;
    rig.assert_idle();
}

#[tokio::test]
async fn a_panic_inside_a_request_releases_its_permits_and_its_entry() {
    let fx = fixture();
    let one = fx.runner("ci-1", &web_rules());
    let rig = Rig::new(&fx, Duration::from_secs(30));
    let call = rig.spawn(PANICS, Some(&one));
    assert!(call.await.unwrap_err().is_panic());
    rig.assert_idle();
}

#[tokio::test]
async fn an_early_refusal_releases_its_permits_and_its_entry() {
    let fx = fixture();
    let one = fx.runner("ci-1", &web_rules());
    let rig = Rig::new(&fx, Duration::from_secs(30));
    // The identity is revoked after both permits are taken: the store refuses the call.
    fx.store.revoke_identity(&one.name).unwrap();
    let response = rig.spawn(OPEN, Some(&one)).await.unwrap();
    assert!(reason_header(&response).as_deref() == Some(Reason::Revoked.as_str()));
    rig.assert_idle();
}

// Enroll comes before any identity is known, and the limit does not touch it.
#[tokio::test]
async fn enroll_is_not_affected_by_the_limit() {
    let fx = fixture();
    let one = fx.runner("ci-1", &web_rules());
    let rig = Rig::new(&fx, Duration::from_millis(100));
    let held = rig.fill(&one).await;
    let response = tokio::time::timeout(Duration::from_secs(5), rig.spawn(ENROLL_PATH, None))
        .await
        .expect("Enroll waited")
        .unwrap();
    assert!(is_ok(&response));
    rig.finish(held).await;
    rig.assert_idle();
}

// The answer is decided before any lookup: it is the same whether the variable asked for
// exists or not.
#[tokio::test]
async fn the_refusal_is_the_same_for_an_existing_and_a_missing_variable() {
    let fx = fixture();
    fx.put(&Target::Global, "PRESENT", "a value", false);
    let one = fx.runner("ci-1", &web_rules());
    let rig = Rig::new(&fx, Duration::from_millis(100));
    let held = rig.fill(&one).await;
    let present = rig.spawn_with(GATED, Some(&one), b"PRESENT").await.unwrap();
    let missing = rig.spawn_with(GATED, Some(&one), b"MISSING").await.unwrap();
    assert!(reason_header(&present).as_deref() == Some("too-many-requests"));
    assert!(status_of(&present).code() == status_of(&missing).code());
    assert!(status_of(&present).message() == status_of(&missing).message());
    assert!(reason_header(&present) == reason_header(&missing));
    assert!(present.headers().len() == missing.headers().len());
    rig.finish(held).await;
}

// The retry hint reaches the caller as a trailer on every `rate-limited` answer.
#[test]
fn rate_limited_answers_carry_the_wait_and_the_new_reason_does_not() {
    for (error, wait) in [
        (ApiError::RateLimited { retry_after: 18 }, "18"),
        (ApiError::RenewRateLimited { retry_after: 540 }, "540"),
    ] {
        let status = error.to_status();
        assert!(status.code() == Code::ResourceExhausted);
        assert!(reason_of(&status) == Some(Reason::RateLimited));
        let sent = status.metadata().get(HEADER_RETRY_AFTER).unwrap();
        assert!(sent.to_str().unwrap() == wait);
    }
    let status = ApiError::TooManyRequests {
        identity: "x".into(),
    }
    .to_status();
    assert!(reason_of(&status) == Some(Reason::TooManyRequests));
    assert!(status.metadata().get(HEADER_RETRY_AFTER).is_none());
    // No other answer has one.
    assert!(
        ApiError::Sealed
            .to_status()
            .metadata()
            .get(HEADER_RETRY_AFTER)
            .is_none()
    );
}

// Store work cannot be cancelled. If cancelled requests gave their places back while their
// work still ran, one identity could queue work without limit.
#[tokio::test]
async fn a_cancelled_request_keeps_its_permits_until_its_store_work_ends() {
    let fx = fixture();
    let one = fx.runner("ci-1", &web_rules());
    let rig = Rig::new(&fx, Duration::from_millis(100));
    let calls: Vec<_> = (0..MAX_IN_FLIGHT_PER_IDENTITY)
        .map(|_| rig.spawn(WORKS, Some(&one)))
        .collect();
    Rig::until(&rig.working, MAX_IN_FLIGHT_PER_IDENTITY).await;
    for call in &calls {
        call.abort();
    }
    for call in calls {
        assert!(call.await.unwrap_err().is_cancelled());
    }

    // The requests are gone, their work is not: every place is still taken.
    assert!(rig.shared_permits() == MAX_IN_FLIGHT - MAX_IN_FLIGHT_PER_IDENTITY);
    let refused = rig.spawn(OPEN, Some(&one)).await.unwrap();
    assert!(reason_header(&refused).as_deref() == Some("too-many-requests"));
    assert!(rig.working.load(Ordering::SeqCst) == MAX_IN_FLIGHT_PER_IDENTITY);

    // The work ends, and the places are free.
    rig.work_gate.add_permits(MAX_IN_FLIGHT_PER_IDENTITY);
    Rig::until(&rig.working, 0).await;
    let end = Instant::now() + Duration::from_secs(10);
    while rig.shared_permits() != MAX_IN_FLIGHT || rig.shared.identity_calls.tracked() != 0 {
        assert!(Instant::now() < end, "the places were never given back");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(is_ok(&rig.spawn(OPEN, Some(&one)).await.unwrap()));
}

// With every thread for store work busy, the refusal still comes, and so does the log
// line, with the id because the name cannot be read.
#[test]
fn a_slow_store_holds_up_neither_the_refusal_nor_the_log_line() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let fx = fixture();
        let one = fx.runner("ci-slow-store", &web_rules());
        let rig = Rig::new(&fx, Duration::from_millis(100));
        let held = rig.fill(&one).await;
        let (release, released) = std::sync::mpsc::channel::<()>();
        let busy = tokio::task::spawn_blocking(move || released.recv());

        let refused = tokio::time::timeout(Duration::from_secs(1), rig.spawn(OPEN, Some(&one)))
            .await
            .expect("the refusal waited for the store")
            .unwrap();
        assert!(reason_header(&refused).as_deref() == Some("too-many-requests"));
        until_logged(&format!("identity {} has 16 requests in progress", one.id)).await;

        release.send(()).unwrap();
        busy.await.unwrap().unwrap();
        rig.finish(held).await;
        rig.assert_idle();
    });
}
