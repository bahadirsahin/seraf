//! The door on new connections while keys are derived (ADR 0019), and the limit of requests
//! on one connection.

use http_body_util::StreamBody;
use seraf_store::DerivationDoor;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::codegen::{Bytes, http};
use tower::{Service, ServiceExt};

use super::*;
use crate::api::door::{Door, StoreDoor};
use crate::api::listener::{Budget, PoolSize, take_while_open};

const STATUS_PATH: &str = "/seraf.v1.IdentityService/GetStatus";
/// Long enough to see that something does not happen. A slow machine only makes it surer.
const A_WHILE: Duration = Duration::from_millis(300);
/// Far more than anything here takes; only a hang reaches it.
const HANG: Duration = Duration::from_secs(60);

fn new_passphrase() -> Passphrase {
    Passphrase::from_bytes(b"another long enough test passphrase").unwrap()
}

/// A passphrase change on its own thread, as the control server makes it.
fn change(fx: &Fixture, current: Passphrase) -> JoinHandle<bool> {
    let store = Arc::clone(&fx.store);
    tokio::task::spawn_blocking(move || {
        store
            .change_passphrase(&current, &new_passphrase(), kdf())
            .is_ok()
    })
}

async fn ends(task: JoinHandle<bool>) -> bool {
    tokio::time::timeout(HANG, task)
        .await
        .expect("the passphrase change never ended")
        .unwrap()
}

async fn status_of_runner(fx: &Fixture, channel: Channel) -> Answer {
    answer(fx.identities(channel).get_status(GetStatusRequest {}).await)
}

/// A new connection with `client`'s certificate, and one call on it.
fn newcomer(fx: &Fixture, client: &Client) -> JoinHandle<Answer> {
    let (addr, config) = (fx.addr(), fx.tls(Some(client)));
    tokio::spawn(async move {
        let channel = connect(addr, config).await.unwrap();
        let mut identities = IdentityServiceClient::with_interceptor(channel, Revision::current());
        answer(identities.get_status(GetStatusRequest {}).await)
    })
}

async fn served(newcomer: JoinHandle<Answer>) {
    let got = tokio::time::timeout(HANG, newcomer)
        .await
        .expect("a new connection was never served")
        .unwrap();
    assert!(got == Answer::Ok);
}

/// A connection without a certificate that keeps its place in the small pool.
async fn stranger(fx: &Fixture) -> Channel {
    let channel = fx.channel(None).await;
    let got = raw_call(channel.clone(), STATUS_PATH).await;
    assert!(answer(got) == Answer::Refused(Reason::NoCertificate));
    channel
}

fn with_stranger(door_wait: Duration) -> Fixture {
    fixture_with(|c| {
        c.door_wait = door_wait;
        c.unverified_lifetime = Duration::from_secs(600);
    })
}

#[tokio::test]
async fn new_connections_wait_at_the_closed_door_and_open_ones_go_on() {
    let fx = fixture();
    let client = fx.runner("ci-1", &web_rules());
    let open = fx.channel(Some(&client)).await;
    assert!(status_of_runner(&fx, open.clone()).await == Answer::Ok);
    #[allow(clippy::used_underscore_binding)] // Kept for its drop elsewhere.
    let door = StoreDoor(Arc::clone(&fx._api.door));
    let closed = tokio::task::spawn_blocking(move || door.close())
        .await
        .unwrap();

    let waiting = [newcomer(&fx, &client), newcomer(&fx, &client)];
    tokio::time::sleep(A_WHILE).await;
    assert!(waiting.iter().all(|w| !w.is_finished()), "one got in");
    assert!(status_of_runner(&fx, open).await == Answer::Ok);

    drop(closed);
    for newcomer in waiting {
        served(newcomer).await;
    }
}

#[tokio::test]
async fn closing_waits_for_the_connections_without_a_certificate_to_end() {
    let fx = with_stranger(HANG * 2);
    let held = stranger(&fx).await;
    let changing = change(&fx, pass());
    tokio::time::sleep(A_WHILE).await;
    assert!(
        !changing.is_finished(),
        "it did not wait for the small pool"
    );
    drop(held);
    assert!(ends(changing).await);
}

#[tokio::test]
async fn closing_waits_for_handshakes_in_progress() {
    let fx = fixture_with(|c| {
        c.door_wait = HANG * 2;
        c.handshake_timeout = HANG * 2;
    });
    // A client that connects and says nothing: its handshake does not end.
    let silent = TcpStream::connect(fx.addr()).await.unwrap();
    #[allow(clippy::used_underscore_binding)] // Kept for its drop elsewhere.
    let door = Arc::clone(&fx._api.door);
    let end = Instant::now() + HANG;
    while door.in_use() == 0 {
        assert!(Instant::now() < end, "the handshake never started");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let changing = change(&fx, pass());
    tokio::time::sleep(A_WHILE).await;
    assert!(!changing.is_finished(), "it did not wait for the handshake");
    drop(silent);
    assert!(ends(changing).await);
}

/// A connection that was accepted just as the door closed takes its place only when the door is
/// open again.
#[tokio::test]
async fn a_connection_accepted_as_the_door_closes_waits_for_its_place() {
    let size = PoolSize {
        total: 1,
        per_source: 1,
    };
    let (door, pool) = (Door::new(HANG), Budget::new(size, size));
    let closed = StoreDoor(Arc::clone(&door)).close();
    let taking = {
        let pool = Arc::clone(&pool);
        tokio::spawn(async move { take_while_open(&door, &pool, [192, 0, 2, 1].into()).await })
    };
    tokio::time::sleep(A_WHILE).await;
    assert!(!taking.is_finished());
    assert_eq!(pool.in_use(), 0);
    drop(closed);
    let slot = tokio::time::timeout(HANG, taking).await.unwrap().unwrap();
    assert!(slot.is_ok());
    assert_eq!(pool.in_use(), 1);
}

#[tokio::test]
async fn a_stranger_that_stays_holds_a_change_back_only_for_the_limit() {
    let wait = Duration::from_millis(500);
    let fx = with_stranger(wait);
    let client = fx.runner("ci-1", &web_rules());
    let held = stranger(&fx).await;
    let start = Instant::now();
    assert!(ends(change(&fx, pass())).await);
    assert!(start.elapsed() >= wait);
    // The stranger's connection was left alone, and the door is open again.
    let got = raw_call(held, STATUS_PATH).await;
    assert!(answer(got) == Answer::Refused(Reason::NoCertificate));
    served(newcomer(&fx, &client)).await;
}

#[tokio::test]
async fn the_door_opens_again_after_a_change_that_failed() {
    let fx = fixture();
    let client = fx.runner("ci-1", &web_rules());
    assert!(!ends(change(&fx, new_passphrase())).await);
    served(newcomer(&fx, &client)).await;
}

#[tokio::test]
async fn a_stop_ends_the_wait_at_the_door() {
    let fx = with_stranger(HANG * 10);
    let _held = stranger(&fx).await;
    let changing = change(&fx, pass());
    tokio::time::sleep(A_WHILE).await;
    fx.store.begin_stop();
    assert!(ends(changing).await);
}

/// A request whose body has not ended: it stays in progress until `end` is dropped.
fn unfinished() -> (
    http::Request<tonic::body::Body>,
    mpsc::Sender<Result<hyper::body::Frame<Bytes>, Status>>,
) {
    let (end, body) = mpsc::channel(1);
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("http://localhost:8443{STATUS_PATH}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header(HEADER_API_REVISION, API_REVISION.to_string())
        .body(tonic::body::Body::new(StreamBody::new(
            ReceiverStream::new(body),
        )))
        .unwrap();
    (request, end)
}

#[tokio::test]
async fn a_fifth_request_on_a_connection_waits_and_is_answered() {
    let fx = fixture();
    let client = fx.runner("ci-1", &web_rules());
    let mut channel = fx.channel(Some(&client)).await;
    // The server's settings have arrived once a call was answered.
    assert!(status_of_runner(&fx, channel.clone()).await == Answer::Ok);
    let mut held = Vec::new();
    for _ in 0..4 {
        let (request, end) = unfinished();
        let call = channel.ready().await.unwrap().call(request);
        held.push((tokio::spawn(call), end));
    }
    // Time for the four to open their streams.
    tokio::time::sleep(A_WHILE).await;
    let fifth = {
        let mut identities = fx.identities(channel);
        tokio::spawn(async move { answer(identities.get_status(GetStatusRequest {}).await) })
    };
    tokio::time::sleep(A_WHILE).await;
    assert!(!fifth.is_finished(), "a fifth request got in");
    // Another connection is not held back by this one.
    served(newcomer(&fx, &client)).await;

    // One of the four ends.
    let (call, end) = held.pop().unwrap();
    drop(end);
    drop(tokio::time::timeout(HANG, call).await.unwrap().unwrap());
    served(fifth).await;
}
