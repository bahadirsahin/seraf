//! The pools of connections without a client certificate, the seats on them and the waits for a
//! place (step 6b). Three kinds of test:
//!
//! * the pool and the seat on their own, with no network (every limit exactly at its value and one
//!   above, the wait, the moves);
//! * the layer with hand-made requests that carry a seat from a real pool, where the places and
//!   permits can be counted;
//! * a real server with short timers from `ApiConfig`, over TLS.
//!
//! Waits end on states (a place freed, a connection closed, a counter reached), not on fixed
//! sleeps. The timers of the real server are short and only the lower side of a time is asserted.

use std::net::IpAddr;

use tokio::sync::watch;
use tokio::time::Instant as Tick;

use super::*;
use crate::api::listener::{Budget, Full, PeerInfo, PoolSize, Seat, SeatTimes, moved_end};
use crate::api::places::Places;
use crate::api::ratelimit::{AcceptLog, LogLimiter};
use crate::api::{
    ENROLL_LIFETIME, IDENTITY_WAIT, MAX_HANDSHAKES, MAX_HANDSHAKES_PER_SOURCE, MAX_UNVERIFIED,
    MAX_UNVERIFIED_PER_SOURCE, MAX_UNVERIFIED_PER_SOURCE_WITH_ISSUER, MAX_UNVERIFIED_WITH_ISSUER,
    MAX_WAITERS_PER_SOURCE, UNVERIFIED_KEY_MARGIN, UNVERIFIED_LIFETIME, UNVERIFIED_WAIT,
};

fn size(total: usize, per_source: usize) -> PoolSize {
    PoolSize { total, per_source }
}

/// An address of the documentation range, by its last byte.
fn ip(last: u8) -> IpAddr {
    format!("192.0.2.{last}").parse().unwrap()
}

/// What is left of a token that lives long: the connection's own maximum age ends it first.
const LONG: Duration = Duration::from_secs(24 * 3600);

/// The maximum age of a moved connection in these tests: an hour, as in the server.
const MAX_AGE: Duration = Duration::from_secs(3600);

fn times(lifetime: Duration) -> SeatTimes {
    SeatTimes {
        lifetime,
        enroll_lifetime: lifetime * 3,
        key_margin: UNVERIFIED_KEY_MARGIN,
        max_age: MAX_AGE,
    }
}

/// The small pool and the main cap of a listener, for layer tests: the seats that it gives are
/// the ones the listener gives.
#[derive(Clone)]
struct Pool {
    budget: Arc<Budget>,
    main: Arc<Semaphore>,
    /// The share of `main` that moved connections may use.
    jobs: Arc<Semaphore>,
    cut: Arc<watch::Sender<bool>>,
    times: SeatTimes,
}

impl Pool {
    fn new(small: PoolSize, main: usize, times: SeatTimes) -> Self {
        Self {
            budget: Budget::new(small, small),
            main: Arc::new(Semaphore::new(main)),
            jobs: Arc::new(Semaphore::new(main)),
            cut: Arc::new(watch::channel(false).0),
            times,
        }
    }

    /// The same with `jobs` permits for moved connections, as in the server.
    fn with_jobs(mut self, jobs: usize) -> Self {
        self.jobs = Arc::new(Semaphore::new(jobs));
        self
    }

    /// A seat, waiting for a place as long as it takes (the listener waits 5 seconds; a test
    /// that has to be independent of the speed of the machine waits for the state instead).
    async fn seat(&self, from: IpAddr) -> Arc<Seat> {
        let mut cut = self.cut.subscribe();
        let slot = self
            .budget
            .wait_take(from, || true, Duration::from_secs(60), &mut cut)
            .await
            .expect("a job was not given a place");
        Seat::new(
            slot,
            Arc::clone(&self.main),
            Arc::clone(&self.jobs),
            self.times,
        )
    }

    fn seat_now(&self, from: IpAddr) -> Arc<Seat> {
        let slot = self.budget.take(from, true).expect("no place");
        Seat::new(
            slot,
            Arc::clone(&self.main),
            Arc::clone(&self.jobs),
            self.times,
        )
    }
}

/// A request that the listener would have made: no certificate, and a seat.
fn request_on(
    path: &str,
    token: Option<&str>,
    from: IpAddr,
    seat: &Arc<Seat>,
) -> http::Request<tonic::body::Body> {
    let mut builder = http::Request::builder()
        .uri(path)
        .header(HEADER_API_REVISION, "1");
    if let Some(token) = token {
        builder = builder.header(HEADER_ID_TOKEN, token);
    }
    let mut request = builder.body(tonic::body::Body::empty()).unwrap();
    request.extensions_mut().insert(PeerInfo {
        addr: SocketAddr::new(from, 1),
        client_cert: None,
        seat: Some(Arc::clone(seat)),
    });
    request
}

/// A token of about 8 KiB, the longest the header allows.
fn big_extra(token_of: impl Fn(&str) -> String) -> String {
    let bare = token_of("").len();
    // Base64 makes three bytes of claims four bytes of token.
    let pad = (seraf_proto::MAX_ID_TOKEN_BYTES - bare - 16) / 4 * 3;
    let extra = format!(r#","pad":"{}""#, "x".repeat(pad));
    let long = token_of(&extra).len();
    assert!(
        (8000..=seraf_proto::MAX_ID_TOKEN_BYTES).contains(&long),
        "the token is not about 8 KiB"
    );
    extra
}

// ---------------------------------------------------------------------------
// The values
// ---------------------------------------------------------------------------

#[test]
fn the_approved_values_are_in_the_code() {
    let c = ApiConfig::new("127.0.0.1:0".parse().unwrap(), vec![]);
    assert!(c.max_unverified == 16 && c.max_unverified_per_source == 4);
    assert!(c.max_unverified_with_issuer == 64 && c.max_unverified_per_source_with_issuer == 16);
    assert!(c.unverified_wait == Duration::from_secs(5));
    assert!(c.unverified_lifetime == Duration::from_secs(10));
    assert!(c.enroll_lifetime == Duration::from_secs(30));
    assert!(c.unverified_key_margin == Duration::from_millis(500));
    assert!(c.max_connections == 128);
    assert!(c.handshake_timeout == Duration::from_secs(5));
    let counts = [
        MAX_UNVERIFIED,
        MAX_UNVERIFIED_PER_SOURCE,
        MAX_UNVERIFIED_WITH_ISSUER,
        MAX_UNVERIFIED_PER_SOURCE_WITH_ISSUER,
        MAX_TOKEN_CHECKS,
        MAX_IN_FLIGHT_PER_IDENTITY,
        MAX_KEY_WAITERS,
        MAX_KEY_WAITERS_PER_ISSUER,
        MAX_UNKNOWN_KEY_WAITERS,
        MAX_UNKNOWN_KEY_WAITERS_PER_ISSUER,
        MAX_WAITERS_PER_SOURCE,
    ];
    assert!(counts == [16, 4, 64, 16, 4, 16, 128, 64, 128, 64, 16]);
    let times = [
        UNVERIFIED_WAIT,
        UNVERIFIED_LIFETIME,
        ENROLL_LIFETIME,
        IDENTITY_WAIT,
    ];
    assert!(times.map(|t| t.as_secs()) == [5, 10, 30, 10]);
}

// ---------------------------------------------------------------------------
// The pool
// ---------------------------------------------------------------------------

#[test]
fn the_pool_without_an_issuer_is_16_and_4_and_each_limit_holds_at_its_value_and_not_above() {
    let budget = Budget::new(
        size(MAX_UNVERIFIED, MAX_UNVERIFIED_PER_SOURCE),
        size(
            MAX_UNVERIFIED_WITH_ISSUER,
            MAX_UNVERIFIED_PER_SOURCE_WITH_ISSUER,
        ),
    );
    // Four sources fill their four each: 16 in all.
    let mut held = Vec::new();
    for source in 1..=4 {
        for _ in 0..4 {
            held.push(
                budget
                    .take(ip(source), false)
                    .expect("a place at the limit"),
            );
        }
        // One above the share of one source.
        assert!(budget.take(ip(source), false).is_none());
    }
    assert!(budget.in_use() == 16);
    // One above the total, for a source that holds nothing yet.
    assert!(budget.take(ip(5), false).is_none());
    // A place given back is free again, for any source.
    held.pop();
    assert!(budget.in_use() == 15);
    assert!(budget.take(ip(5), false).is_some());
}

#[test]
fn the_pool_with_an_issuer_is_64_and_16_and_each_limit_holds_at_its_value_and_not_above() {
    let budget = Budget::new(
        size(MAX_UNVERIFIED, MAX_UNVERIFIED_PER_SOURCE),
        size(
            MAX_UNVERIFIED_WITH_ISSUER,
            MAX_UNVERIFIED_PER_SOURCE_WITH_ISSUER,
        ),
    );
    let mut held = Vec::new();
    for source in 1..=4 {
        for _ in 0..16 {
            held.push(budget.take(ip(source), true).expect("a place at the limit"));
        }
        assert!(budget.take(ip(source), true).is_none());
    }
    assert!(budget.in_use() == 64);
    assert!(budget.take(ip(5), true).is_none());
    // The narrow sizes still apply to a caller that asks for them: 64 are in use, over 16.
    assert!(budget.take(ip(5), false).is_none());
    held.pop();
    assert!(budget.take(ip(5), true).is_some());
    // IPv4-mapped IPv6 is the IPv4 address: the same share.
    assert!(
        budget
            .take("::ffff:192.0.2.1".parse().unwrap(), true)
            .is_none()
    );
}

#[tokio::test]
async fn a_wait_for_a_place_ends_when_one_is_freed_when_the_time_is_over_and_at_the_cut() {
    let budget = Budget::new(size(1, 1), size(1, 1));
    let (cut, _) = watch::channel(false);

    // Freed while it waits (or just before it starts to: either way it is served).
    let held = budget.take(ip(1), false).unwrap();
    let waiter = {
        let (budget, mut rx) = (Arc::clone(&budget), cut.subscribe());
        tokio::spawn(async move {
            budget
                .wait_take(ip(2), || false, Duration::from_secs(60), &mut rx)
                .await
                .is_some()
        })
    };
    drop(held);
    assert!(
        tokio::time::timeout(Duration::from_secs(10), waiter)
            .await
            .expect("the waiter was not served when a place was freed")
            .unwrap()
    );
    assert!(budget.in_use() == 0, "the place was not given back");

    // Not freed: none after the time, and not before.
    let held = budget.take(ip(1), false).unwrap();
    let started = Tick::now();
    let mut rx = cut.subscribe();
    let none = budget
        .wait_take(ip(2), || false, Duration::from_millis(200), &mut rx)
        .await;
    assert!(none.is_none());
    assert!(started.elapsed() >= Duration::from_millis(200));

    // The cut ends it at once, and so does the sender going away.
    let waiter = {
        let (budget, mut rx) = (Arc::clone(&budget), cut.subscribe());
        tokio::spawn(async move {
            budget
                .wait_take(ip(2), || false, Duration::from_secs(60), &mut rx)
                .await
                .is_none()
        })
    };
    cut.send_replace(true);
    assert!(
        tokio::time::timeout(Duration::from_secs(10), waiter)
            .await
            .expect("the cut did not end the wait")
            .unwrap()
    );
    let (gone, mut rx) = {
        let (tx, rx) = watch::channel(false);
        (tx, rx)
    };
    let waiter = {
        let budget = Arc::clone(&budget);
        tokio::spawn(async move {
            budget
                .wait_take(ip(2), || false, Duration::from_secs(60), &mut rx)
                .await
                .is_none()
        })
    };
    drop(gone);
    assert!(
        tokio::time::timeout(Duration::from_secs(10), waiter)
            .await
            .expect("the end of the cycle did not end the wait")
            .unwrap()
    );
    drop(held);
}

// ---------------------------------------------------------------------------
// The seat
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_seat_moves_to_the_main_cap_once_and_gives_its_small_place_back_at_once() {
    let pool = Pool::new(size(4, 4), 2, times(Duration::from_secs(10)));
    let (first, second, third) = (
        pool.seat_now(ip(1)),
        pool.seat_now(ip(1)),
        pool.seat_now(ip(1)),
    );
    assert!(pool.budget.in_use() == 3);
    assert!(first.unmoved_source() == Some(ip(1)));
    assert!(first.promote(LONG) && second.promote(LONG));
    // The small places are back, the main cap is used.
    assert!(pool.budget.in_use() == 1);
    assert!(pool.main.available_permits() == 0);
    assert!(first.is_moved() && first.unmoved_source().is_none());
    // Again: nothing more is taken.
    assert!(first.promote(LONG));
    assert!(pool.main.available_permits() == 0);
    // A full main cap: the seat stays where it is, nothing waits, the place is kept.
    assert!(!third.promote(LONG));
    assert!(!third.is_moved() && third.unmoved_source() == Some(ip(1)));
    assert!(pool.budget.in_use() == 1);
    // A connection that ends gives its permit back, and the next one can move.
    first.close();
    assert!(pool.main.available_permits() == 1);
    assert!(third.promote(LONG));
    assert!(pool.budget.in_use() == 0);
    // Closed: nothing moves, nothing is held, closing again changes nothing.
    second.close();
    second.close();
    assert!(!second.promote(LONG));
    assert!(pool.main.available_permits() == 1);
    third.close();
    assert!(pool.main.available_permits() == 2);
}

#[tokio::test]
async fn closing_a_seat_in_the_small_pool_gives_the_place_back() {
    let pool = Pool::new(size(1, 1), 1, times(Duration::from_secs(10)));
    let seat = pool.seat_now(ip(1));
    assert!(pool.budget.take(ip(1), true).is_none());
    seat.close();
    assert!(pool.budget.in_use() == 0);
    assert!(pool.budget.take(ip(1), true).is_some());
    assert!(!seat.promote(LONG));
    assert!(seat.unmoved_source().is_none());
}

#[tokio::test]
async fn the_end_of_a_seat_depends_on_where_it_stands() {
    let lifetime = Duration::from_secs(10);
    let pool = Pool::new(size(8, 8), 8, times(lifetime));
    let seat = pool.seat_now(ip(1));
    let start = seat.end() - lifetime;
    // Not enrolling: the short end.
    assert!(seat.end() == start + lifetime);
    // The wait for keys ends half a second before it, never after.
    let give_up = seat.key_wait_end().unwrap();
    assert!(give_up == start + lifetime - UNVERIFIED_KEY_MARGIN);
    // Enrolling: more time.
    seat.mark_enrolling();
    assert!(seat.end() == start + lifetime * 3);
    assert!(seat.key_wait_end().unwrap() == start + lifetime * 3 - UNVERIFIED_KEY_MARGIN);
    // Moved: the end of its token, whatever it did before; no limit on a wait for keys.
    assert!(seat.promote(Duration::from_secs(100)));
    assert!(seat.end() <= Tick::now() + Duration::from_secs(100));
    assert!(seat.end() > start + lifetime * 3);
    assert!(seat.key_wait_end().is_none());
    // `mark_enrolling` on a moved or closed seat changes nothing.
    let moved_end = seat.end();
    seat.mark_enrolling();
    assert!(seat.end() == moved_end);
    // Closed: it ends at once.
    seat.close();
    assert!(seat.end() <= Tick::now());
    // A lifetime shorter than the margin gives up at once, and does not fail.
    let short = Pool::new(size(1, 1), 1, times(Duration::from_millis(100)));
    let seat = short.seat_now(ip(1));
    assert!(seat.key_wait_end().unwrap() <= Tick::now());
}

#[test]
fn places_are_counted_for_a_source_only_while_the_connection_has_not_moved() {
    // `None` as the source is the moved connection: not counted, whatever the others hold.
    let places = Places::new(40, 40, MAX_WAITERS_PER_SOURCE);
    let a = Some(ip(1));
    let held: Vec<_> = (0..MAX_WAITERS_PER_SOURCE)
        .map(|_| places.take([1; 16], a).expect("a place at the limit"))
        .collect();
    assert!(places.take([2; 16], a).is_none(), "one above the share");
    assert!(places.take([2; 16], None).is_some());
    assert!(places.take([2; 16], Some(ip(2))).is_some());
    drop(held);
    assert!(places.sources_holding() == 0);
}

// ---------------------------------------------------------------------------
// The issuer flag
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_hub_says_whether_an_issuer_is_set_up() {
    let job = job();
    assert!(job.hub.any_set_up(), "the seeded issuer is set up");
    // Sealed: nothing is served, so nothing is set up.
    job.fx.seal();
    assert!(!job.hub.any_set_up());
    job.fx.wait_for(Listener::Closed(ListenerReason::Sealed));
    job.fx.unseal();
    assert!(job.hub.any_set_up());
    job.hub.stop();
    assert!(!job.hub.any_set_up());
    // A stop is for good: a later refresh does not bring it back.
    job.hub.refresh_issuers();
    assert!(!job.hub.any_set_up());
}

// ---------------------------------------------------------------------------
// The layer: a connection moves only for an accepted token
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_connection_moves_only_for_an_accepted_token_on_an_allowed_call() {
    let job = job();
    let rig = LRig::new(&job, Duration::from_millis(300));
    let pool = Pool::new(size(64, 16), 128, times(Duration::from_secs(60)));
    let token = job.token();
    let from = ip(1);

    // Not for a token that is bad, for no header, for a call the token may not make, for an
    // expired token.
    let seat = pool.seat_now(from);
    let response = rig.call(request_on(LIST, Some("a.b.c"), from, &seat)).await;
    assert!(reason_in(&response) == Some(Reason::BadToken));
    let response = rig.call(request_on(LIST, None, from, &seat)).await;
    assert!(reason_in(&response) == Some(Reason::NoCertificate));
    let response = rig.call(request_on(RENEW, Some(&token), from, &seat)).await;
    assert!(reason_in(&response) == Some(Reason::NoTrust));
    let now = now_i();
    let old = job.token_at(now - 5000, now - 4000);
    let response = rig.call(request_on(LIST, Some(&old), from, &seat)).await;
    assert!(reason_in(&response) == Some(Reason::TokenExpired));
    assert!(!seat.is_moved(), "a refused request moved the connection");
    assert!(pool.budget.in_use() == 1);

    // For an accepted token: the small place is back at once and the main cap holds the seat.
    let response = rig.call(request_on(LIST, Some(&token), from, &seat)).await;
    assert!(status_of(&response).is_none());
    assert!(seat.is_moved());
    assert!(pool.budget.in_use() == 0);
    assert!(pool.main.available_permits() == 127);
    // On a moved connection a request without a header is still `no-certificate`, a bad token
    // is still `bad-token`, and the connection stays where it is.
    let response = rig.call(request_on(LIST, None, from, &seat)).await;
    assert!(reason_in(&response) == Some(Reason::NoCertificate));
    let response = rig.call(request_on(LIST, Some("a.b.c"), from, &seat)).await;
    assert!(reason_in(&response) == Some(Reason::BadToken));
    assert!(seat.is_moved());
    seat.close();
    assert!(pool.main.available_permits() == 128);
}

#[tokio::test]
async fn a_connection_moves_before_the_wait_for_its_identity_and_stays_if_the_main_cap_is_full() {
    let job = job();
    let rig = LRig::new(&job, Duration::from_millis(300));
    let pool = Pool::new(size(64, 16), 128, times(Duration::from_secs(60)));
    let token = job.token();
    // The identity has all its permits taken by requests that are held inside.
    let holders: Vec<_> = (0..MAX_IN_FLIGHT_PER_IDENTITY)
        .map(|i| {
            let seat = pool.seat_now(ip(10 + u8::try_from(i).unwrap()));
            rig.spawn(request_on(GATED, Some(&token), ip(10), &seat))
        })
        .collect();
    rig.until_inside(MAX_IN_FLIGHT_PER_IDENTITY).await;
    // One more is refused after its wait, but its token was accepted: the connection moved.
    let seat = pool.seat_now(ip(2));
    let response = rig
        .call(request_on(GATED, Some(&token), ip(2), &seat))
        .await;
    assert!(reason_in(&response) == Some(Reason::TooManyRequests));
    assert!(seat.is_moved(), "the move waited for the identity's permit");
    rig.gate.add_permits(holders.len());
    for call in holders {
        assert!(status_of(&call.await.unwrap()).is_none());
    }

    // A main cap that is full: the request is served, the connection stays small, no line.
    let full = Pool::new(size(64, 16), 0, times(Duration::from_secs(60)));
    let seat = full.seat_now(ip(3));
    let response = rig.call(request_on(LIST, Some(&token), ip(3), &seat)).await;
    assert!(status_of(&response).is_none());
    assert!(!seat.is_moved());
    assert!(full.budget.in_use() == 1);
    assert!(!log_text().contains("no free slot among the connections with a client certificate"));
}

#[tokio::test]
async fn a_hundred_bad_tokens_never_block_an_address_and_a_good_one_still_works() {
    let job = job();
    let rig = LRig::new(&job, Duration::from_secs(1));
    let pool = Pool::new(size(64, 16), 128, times(Duration::from_secs(60)));
    let from = ip(1);
    let good = job.token();
    // A bad signature: the issuer is known, the keys are ready, the check fails.
    let mut tampered = good.clone();
    tampered.truncate(tampered.len() - 8);
    tampered.push_str("AAAAAAAA");

    // A hundred unreadable tokens on one connection.
    let seat = pool.seat_now(from);
    for _ in 0..100 {
        let response = rig.call(request_on(LIST, Some("a.b.c"), from, &seat)).await;
        assert!(reason_in(&response) == Some(Reason::BadToken));
    }
    assert!(!seat.is_moved());
    seat.close();
    // A hundred connections from one address, each with one bad token, each closed after: the
    // address has no place held back by any of them.
    for _ in 0..100 {
        let seat = pool.seat(from).await;
        let response = rig
            .call(request_on(LIST, Some(&tampered), from, &seat))
            .await;
        assert!(reason_in(&response) == Some(Reason::BadToken));
        seat.close();
    }
    assert!(pool.budget.in_use() == 0);
    // And a hundred bad tokens that keep their connections open, up to the share of the address.
    let held: Vec<_> = (0..16).map(|_| pool.seat_now(from)).collect();
    for seat in &held {
        let response = rig
            .call(request_on(LIST, Some(&tampered), from, seat))
            .await;
        assert!(reason_in(&response) == Some(Reason::BadToken));
    }
    // The address is at its share, but another address is not, and the good token of the first
    // is served as soon as one of its places is free.
    let other = pool.seat_now(ip(2));
    let response = rig.call(request_on(LIST, Some(&good), ip(2), &other)).await;
    assert!(status_of(&response).is_none());
    held[0].close();
    let seat = pool.seat(from).await;
    let response = rig.call(request_on(LIST, Some(&good), from, &seat)).await;
    assert!(status_of(&response).is_none());
    assert!(seat.is_moved());
    assert!(response.headers().get("x-who").unwrap() == "web-deploy");
}

// ---------------------------------------------------------------------------
// The layer: the waits for keys
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_wait_for_keys_on_a_connection_that_has_not_moved_ends_before_the_connection_does() {
    let job = job_with(|mock| mock.set_fault(Some(Fault::Hang)));
    let rig = LRig::new(&job, Duration::from_secs(20));
    // The connection ends in 60 seconds, so its waits end after one.
    let pool = Pool::new(
        size(64, 16),
        128,
        SeatTimes {
            lifetime: Duration::from_secs(60),
            enroll_lifetime: Duration::from_secs(60),
            key_margin: Duration::from_secs(59),
            max_age: MAX_AGE,
        },
    );
    let token = job.token();
    let unmoved = pool.seat_now(ip(1));
    let moved = pool.seat_now(ip(2));
    assert!(moved.promote(LONG));
    let first = rig.spawn(request_on(GATED, Some(&token), ip(1), &unmoved));
    let second = rig.spawn(request_on(GATED, Some(&token), ip(2), &moved));
    until_fetch_hangs(&job).await;
    until("the waiters are not counted", || {
        rig.shared.key_waiters.free() == MAX_KEY_WAITERS - 2
    })
    .await;
    // The cache itself would let them wait for ten seconds. The first is answered long before.
    let response = tokio::time::timeout(Duration::from_secs(8), first)
        .await
        .expect("the wait did not end before the end of its connection")
        .unwrap();
    assert!(reason_in(&response) == Some(Reason::IssuerUnavailable));
    assert!(status_of(&response).unwrap().message() == TEXT_UNAVAILABLE);
    // The connection that moved has no such end: its request still waits, with its place.
    assert!(!second.is_finished());
    assert!(rig.shared.key_waiters.free() == MAX_KEY_WAITERS - 1);
    // The refusal is noted with the fixed word.
    until("the refusal was not noted", || {
        job.audits("oidc.denied")
            .iter()
            .any(|e| e.detail.contains("keys-pending"))
    })
    .await;
    job.mock.release();
    rig.gate.add_permits(10);
    let response = tokio::time::timeout(Duration::from_secs(20), second)
        .await
        .expect("a waiter never ended")
        .unwrap();
    assert!(status_of(&response).is_none());
    assert!(rig.shared.key_waiters.free() == MAX_KEY_WAITERS);
}

#[tokio::test]
async fn one_source_cannot_hold_more_places_than_its_share_until_its_connections_move() {
    let job = job_with(|mock| mock.set_fault(Some(Fault::Hang)));
    let rig = LRig::new(&job, Duration::from_secs(20));
    let pool = Pool::new(size(64, 64), 128, times(Duration::from_secs(600)));
    let token = job.token();
    let from = ip(1);
    let waiting: Vec<_> = (0..MAX_WAITERS_PER_SOURCE)
        .map(|_| {
            let seat = pool.seat_now(from);
            rig.spawn(request_on(GATED, Some(&token), from, &seat))
        })
        .collect();
    until_fetch_hangs(&job).await;
    until("the waiters are not counted", || {
        rig.shared.key_waiters.free() == MAX_KEY_WAITERS - MAX_WAITERS_PER_SOURCE
    })
    .await;
    // One above the share of the source: answered at once, although places are free.
    let seat = pool.seat_now(from);
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        rig.call(request_on(GATED, Some(&token), from, &seat)),
    )
    .await
    .expect("a request above the share of its source waited");
    assert!(reason_in(&response) == Some(Reason::IssuerUnavailable));
    // Another source waits; so does a connection of the same source that moved before.
    let elsewhere = pool.seat_now(ip(2));
    let other = rig.spawn(request_on(GATED, Some(&token), ip(2), &elsewhere));
    let moved = pool.seat_now(from);
    assert!(moved.promote(LONG));
    let known = rig.spawn(request_on(GATED, Some(&token), from, &moved));
    until("the two were not counted", || {
        rig.shared.key_waiters.free() == MAX_KEY_WAITERS - MAX_WAITERS_PER_SOURCE - 2
    })
    .await;
    // The places go back with the requests.
    job.mock.release();
    rig.gate.add_permits(100);
    for call in waiting.into_iter().chain([other, known]) {
        let response = tokio::time::timeout(Duration::from_secs(20), call)
            .await
            .expect("a waiter never ended")
            .unwrap();
        assert!(status_of(&response).is_none());
    }
    until("the places stayed taken", || {
        rig.shared.key_waiters.free() == MAX_KEY_WAITERS
    })
    .await;
}

#[tokio::test]
async fn strangers_with_unknown_keys_use_their_share_and_never_hold_back_known_keys() {
    let job = job();
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    job.mock.set_fault(Some(Fault::Hang));
    let rig = LRig::new(&job, Duration::from_secs(20));
    let pool = Pool::new(size(64, 64), 128, times(Duration::from_secs(600)));
    let stranger = crate::mock_issuer::MockKey::rsa("key-9");
    let unknown = token_of(&job.url, |claims| stranger.sign(Algorithm::Rs256, claims));
    let known = job.token();
    let from = ip(1);
    // The strangers, from one address, on connections that have not moved: up to their share.
    let waiting: Vec<_> = (0..MAX_WAITERS_PER_SOURCE)
        .map(|_| {
            let seat = pool.seat_now(from);
            rig.spawn(request_on(LIST, Some(&unknown), from, &seat))
        })
        .collect();
    until("the strangers are not counted", || {
        rig.shared.unknown_key_waiters.free() == MAX_UNKNOWN_KEY_WAITERS - MAX_WAITERS_PER_SOURCE
    })
    .await;
    // One more of them is answered at once.
    let seat = pool.seat_now(from);
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        rig.call(request_on(LIST, Some(&unknown), from, &seat)),
    )
    .await
    .expect("a stranger above its share waited");
    assert!(reason_in(&response) == Some(Reason::IssuerUnavailable));
    // A job with a known key, from the same address, is served at once: no place, no wait.
    let seat = pool.seat_now(from);
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        rig.call(request_on(LIST, Some(&known), from, &seat)),
    )
    .await
    .expect("a known key waited behind the strangers");
    assert!(status_of(&response).is_none());
    assert!(seat.is_moved());
    // A job of another address, and one of this address that moved earlier, with an unknown
    // key (a rotation) wait for the refetch like anybody: the strangers did not use their
    // places.
    let elsewhere = pool.seat_now(ip(2));
    let rotation = rig.spawn(request_on(LIST, Some(&unknown), ip(2), &elsewhere));
    until("the rotation did not take a place", || {
        rig.shared.unknown_key_waiters.free()
            == MAX_UNKNOWN_KEY_WAITERS - MAX_WAITERS_PER_SOURCE - 1
    })
    .await;
    job.mock.release();
    for call in waiting.into_iter().chain([rotation]) {
        let response = tokio::time::timeout(Duration::from_secs(20), call)
            .await
            .expect("a waiter never ended")
            .unwrap();
        // The key stays unknown.
        assert!(reason_in(&response) == Some(Reason::BadToken));
    }
    until("the places stayed taken", || {
        rig.shared.unknown_key_waiters.free() == MAX_UNKNOWN_KEY_WAITERS
    })
    .await;
}

// ---------------------------------------------------------------------------
// Fifty jobs with tokens of 8 KiB
// ---------------------------------------------------------------------------

/// What the layer has to show after fifty jobs from one address are done: every job served,
/// everything given back.
async fn fifty_at_the_layer(job: &Job, rig: &LRig, token: &str) {
    let pool = Pool::new(size(64, 16), 128, times(Duration::from_secs(600)));
    let from = ip(1);
    let tasks: Vec<_> = (0..50)
        .map(|_| {
            let (pool, mut service) = (pool.clone(), rig.service.clone());
            let token = token.to_owned();
            tokio::spawn(async move {
                // Like the listener: a place of the small pool first, the request after.
                let seat = pool.seat(from).await;
                let response = service
                    .ready()
                    .await
                    .unwrap()
                    .call(request_on(LIST, Some(&token), from, &seat))
                    .await
                    .unwrap();
                (seat, response)
            })
        })
        .collect();
    let mut seats = Vec::new();
    for task in tasks {
        let (seat, response) = tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .expect("a job never ended")
            .unwrap();
        assert!(status_of(&response).is_none(), "a job was refused");
        assert!(seat.is_moved(), "a job did not move");
        seats.push(seat);
    }
    let _ = job;
    // Fifty moved connections hold fifty of the 128 and none of the small pool.
    assert!(pool.budget.in_use() == 0);
    assert!(pool.main.available_permits() == 128 - 50);
    for seat in &seats {
        seat.close();
    }
    assert!(pool.main.available_permits() == 128);
    until("permits or places stayed taken", || {
        rig.shared.token_checks.available_permits() == MAX_TOKEN_CHECKS
            && rig.shared.calls.available_permits() == MAX_IN_FLIGHT
            && rig.shared.key_waiters.free() == MAX_KEY_WAITERS
            && rig.shared.unknown_key_waiters.free() == MAX_UNKNOWN_KEY_WAITERS
    })
    .await;
}

#[tokio::test]
async fn fifty_jobs_with_big_tokens_and_keys_that_are_ready_are_all_served() {
    let job = job();
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    let extra = big_extra(|extra| job.token_with(extra));
    let token = job.token_with(&extra);
    let rig = LRig::new(&job, Duration::from_secs(20));
    fifty_at_the_layer(&job, &rig, &token).await;
}

#[tokio::test]
async fn fifty_jobs_with_big_tokens_and_first_keys_that_are_late_are_all_served() {
    let job = job_with(|mock| mock.set_fault(Some(Fault::Hang)));
    let extra = big_extra(|extra| job.token_with(extra));
    let token = job.token_with(&extra);
    let rig = LRig::new(&job, Duration::from_secs(20));
    let released = {
        let (mock_job, shared) = (&job, &rig.shared);
        async move {
            // The first sixteen connections wait for the first keys, as many as one address may
            // have; the others wait for a place. The keys come when the first are all waiting.
            until_fetch_hangs(mock_job).await;
            until("the waiters are not counted", || {
                shared.key_waiters.free() == MAX_KEY_WAITERS - MAX_WAITERS_PER_SOURCE
            })
            .await;
            mock_job.mock.release();
        }
    };
    tokio::join!(fifty_at_the_layer(&job, &rig, &token), released);
}

#[tokio::test]
async fn fifty_jobs_with_big_tokens_and_an_unknown_key_id_are_all_served() {
    let job = job();
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    // The issuer rotates: every job has a token of the new key, and the refetch is held.
    let fresh = crate::mock_issuer::MockKey::rsa("key-2");
    job.mock.set_keys(vec![Arc::clone(&fresh)]);
    job.mock.set_fault(Some(Fault::Hang));
    let sign = |extra: &str| {
        let now = now_i();
        fresh.sign(
            Algorithm::Rs256,
            &claims_json(&job.url, now, now + 600, extra),
        )
    };
    let token = sign(&big_extra(sign));
    let rig = LRig::new(&job, Duration::from_secs(20));
    let released = {
        let (job, shared) = (&job, &rig.shared);
        async move {
            until_fetch_hangs(job).await;
            until("the waiters are not counted", || {
                shared.unknown_key_waiters.free()
                    == MAX_UNKNOWN_KEY_WAITERS - MAX_WAITERS_PER_SOURCE
            })
            .await;
            job.mock.release();
        }
    };
    tokio::join!(fifty_at_the_layer(&job, &rig, &token), released);
}

/// One job over a real connection: its own connection, its token, one read.
async fn read_once(
    addr: SocketAddr,
    config: ClientConfig,
    token: String,
) -> Result<String, Status> {
    let channel = connect(addr, config).await.expect("the connection failed");
    VariableServiceClient::with_interceptor(channel, TokenHeader(Some(token)))
        .get_variable(GetVariableRequest {
            context: from_token(),
            name: "DEPLOY".into(),
            version: None,
        })
        .await
        .map(|r| r.into_inner().variable.unwrap().value.clone())
}

/// Fifty jobs from this address at once, each with its connection and the token, then the check
/// that sixteen new connections from the address get their place, so none was left held.
async fn fifty_over_tls(job: &Job, token: &str) {
    let (addr, config) = (job.fx.addr(), job.fx.tls(None));
    let jobs: Vec<_> = (0..50)
        .map(|_| tokio::spawn(read_once(addr, config.clone(), token.to_owned())))
        .collect();
    for task in jobs {
        let served = tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .expect("a job never ended")
            .unwrap();
        assert!(served.unwrap() == "deploy-secret", "a job was refused");
    }
    // Once their connections are gone, the address has its whole share again.
    let held = held_connections(&job.fx, 16).await;
    assert!(held.len() == 16);
}

/// The configuration of the fifty-job tests: nobody is dropped for waiting, whatever the speed of
/// the machine (the wait has its own tests).
fn patient(c: &mut ApiConfig) {
    c.unverified_wait = Duration::from_secs(60);
}

#[tokio::test]
async fn fifty_jobs_over_tls_with_big_tokens_and_keys_that_are_ready_are_all_served() {
    let job = job_cfg(|_| {}, patient);
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    let extra = big_extra(|extra| job.token_with(extra));
    fifty_over_tls(&job, &job.token_with(&extra)).await;
}

#[tokio::test]
async fn fifty_jobs_over_tls_with_big_tokens_and_first_keys_one_second_late_are_all_served() {
    let job = job_cfg(
        |mock| mock.set_fault(Some(Fault::Delay(Duration::from_secs(1)))),
        patient,
    );
    let extra = big_extra(|extra| job.token_with(extra));
    fifty_over_tls(&job, &job.token_with(&extra)).await;
}

#[tokio::test]
async fn fifty_jobs_over_tls_with_big_tokens_and_an_unknown_key_id_are_all_served() {
    let job = job_cfg(|_| {}, patient);
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    let fresh = crate::mock_issuer::MockKey::rsa("key-2");
    job.mock.set_keys(vec![Arc::clone(&fresh)]);
    let sign = |extra: &str| {
        let now = now_i();
        fresh.sign(
            Algorithm::Rs256,
            &claims_json(&job.url, now, now + 600, extra),
        )
    };
    let token = sign(&big_extra(sign));
    fifty_over_tls(&job, &token).await;
}

// ---------------------------------------------------------------------------
// A real server with short timers
// ---------------------------------------------------------------------------

/// A channel and the number of connections that were made for it. A second one means that the
/// first was closed.
async fn counted(addr: SocketAddr, config: ClientConfig) -> (Channel, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let connector = TlsConnector::from(Arc::new(config));
    let counter = Arc::clone(&count);
    let channel = Endpoint::from_static("http://localhost:8443")
        .connect_with_connector(service_fn(move |_: Uri| {
            let (connector, counter) = (connector.clone(), Arc::clone(&counter));
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                let tcp = TcpStream::connect(addr).await?;
                let tls = connector
                    .connect(ServerName::try_from("localhost").unwrap(), tcp)
                    .await?;
                Ok::<_, io::Error>(TokioIo::new(tls))
            }
        }))
        .await
        .unwrap();
    (channel, count)
}

/// Waits until the server has closed the connection behind `channel`: the next call needs a new
/// connection, or fails. It calls every 50 ms, so it is for waits of seconds: h2 itself sends
/// GOAWAY after about a thousand small DATA frames on one connection (some 500 calls).
async fn ended(channel: &Channel, count: &Arc<AtomicUsize>) {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let result = raw_call(channel.clone(), STATUS).await;
        if count.load(Ordering::SeqCst) > 1 || answer(result) == Answer::Transport {
            return;
        }
        assert!(Instant::now() < end, "the connection was never closed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Whether the connection behind `channel` is still the first one and works.
async fn alive(channel: &Channel, count: &Arc<AtomicUsize>) -> bool {
    let result = raw_call(channel.clone(), STATUS).await;
    count.load(Ordering::SeqCst) == 1 && answer(result) == Answer::Refused(Reason::NoCertificate)
}

/// `n` connections from this host without a certificate, each answered.
async fn held_connections(fx: &Fixture, n: usize) -> Vec<Channel> {
    let mut held = Vec::new();
    for _ in 0..n {
        let channel = fx.channel(None).await;
        let result =
            tokio::time::timeout(Duration::from_secs(60), raw_call(channel.clone(), STATUS))
                .await
                .expect("a connection was kept waiting for a place");
        assert!(answer(result) == Answer::Refused(Reason::NoCertificate));
        held.push(channel);
    }
    held
}

/// One more connection from this host without a certificate, once the server has a place for it:
/// a connection that finds none is dropped after the (short) wait, so it tries again, and the
/// wait is for the state, not for a time.
async fn served_once_a_place_is_free(fx: &Fixture) -> Channel {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let channel = fx.channel(None).await;
        let result = raw_call(channel.clone(), STATUS).await;
        if answer(result) == Answer::Refused(Reason::NoCertificate) {
            return channel;
        }
        assert!(Instant::now() < end, "the place was never given back");
    }
}

/// What the server tells a client in its first frames: its settings and the window it gives the
/// whole connection.
async fn first_frames(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
) -> (std::collections::HashMap<u16, u32>, u32) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The preface and an empty SETTINGS frame.
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    let mut settings = std::collections::HashMap::new();
    let mut window = None;
    let read = async {
        while settings.is_empty() || window.is_none() {
            let mut head = [0_u8; 9];
            stream.read_exact(&mut head).await.unwrap();
            let len = usize::try_from(u32::from_be_bytes([0, head[0], head[1], head[2]])).unwrap();
            let kind = head[3];
            let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
            let mut payload = vec![0_u8; len];
            stream.read_exact(&mut payload).await.unwrap();
            // SETTINGS that are not an acknowledgement; a WINDOW_UPDATE for the connection.
            if kind == 4 && head[4] & 1 == 0 {
                for entry in payload.as_chunks::<6>().0 {
                    let key = u16::from_be_bytes([entry[0], entry[1]]);
                    let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
                    settings.insert(key, value);
                }
            } else if kind == 8 && id == 0 {
                window = Some(
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7fff_ffff,
                );
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .expect("the server did not send its settings");
    (settings, window.unwrap())
}

#[tokio::test]
async fn the_server_offers_sixteen_streams_and_small_flow_control_windows() {
    let fx = fixture();
    let mut stream = raw_tls(&fx, None).await;
    let (settings, window) = first_frames(&mut stream).await;
    // SETTINGS_MAX_CONCURRENT_STREAMS (3) and SETTINGS_INITIAL_WINDOW_SIZE (4): 16 streams of
    // 128 KiB each.
    assert!(settings.get(&3) == Some(&16), "not 16 streams");
    assert!(
        settings.get(&4) == Some(&(128 * 1024)),
        "the window of a stream differs"
    );
    // The connection window starts at 65 535 bytes; the update brings it to 256 KiB.
    assert!(
        window == 256 * 1024 - 65_535,
        "the window of a connection differs"
    );
}

#[tokio::test]
async fn a_connection_lives_until_its_token_is_accepted_and_not_longer() {
    let job = job_cfg(|_| {}, |c| c.unverified_lifetime = Duration::from_secs(3));
    // Taken just before connecting: the key fetch below may be slow, and the server's timer
    // started when this connection was set up.
    let connecting = Instant::now();
    let mut control = raw_tls(&job.fx, None).await;
    let token = job.token();
    // A job: its token is accepted, the connection moves.
    let (moved, moved_count) = counted(job.fx.addr(), job.fx.tls(None)).await;
    assert!(job.read(&moved, &token).await.unwrap() == "deploy-secret");
    // A client that sends nothing a connection can live on: no header, and a token that is bad.
    let (plain, plain_count) = counted(job.fx.addr(), job.fx.tls(None)).await;
    assert!(alive(&plain, &plain_count).await);
    let (bad, bad_count) = counted(job.fx.addr(), job.fx.tls(None)).await;
    assert_refused(
        job.read(&bad, "a.b.c").await,
        Code::Unauthenticated,
        Reason::BadToken,
        TEXT_BAD_TOKEN,
    );
    // The idle connection is closed at its lifetime.
    closed_within(&mut control, Duration::from_secs(60))
        .await
        .expect("a connection without a certificate was kept open");
    assert!(
        connecting.elapsed() >= Duration::from_secs(3),
        "it was closed too early"
    );
    ended(&plain, &plain_count).await;
    ended(&bad, &bad_count).await;
    // The job's connection is the same one, and it still works.
    assert!(job.read(&moved, &token).await.unwrap() == "deploy-secret");
    assert!(moved_count.load(Ordering::SeqCst) == 1, "it was closed");
}

/// A connection whose `Enroll` call passed both rate limits lives longer; one whose call was
/// refused by a rate limit does not. `tweak` sets the limit that refuses the second call.
async fn enroll_case(tweak: impl FnOnce(&mut ApiConfig)) {
    let job = job_cfg(
        |_| {},
        |c| {
            c.unverified_lifetime = Duration::from_secs(3);
            c.enroll_lifetime = Duration::from_secs(10);
            tweak(c);
        },
    );
    let (enrolling, enrolling_count) = counted(job.fx.addr(), job.fx.tls(None)).await;
    let (refused, refused_count) = counted(job.fx.addr(), job.fx.tls(None)).await;
    let (idle, idle_count) = counted(job.fx.addr(), job.fx.tls(None)).await;
    // The first call passes both limits (and fails as an enrollment: it holds nothing).
    let first = answer(raw_call(enrolling.clone(), ENROLL_PATH).await);
    assert!(first != Answer::Refused(Reason::RateLimited));
    assert!(first != Answer::Transport);
    // The second is refused by a limit.
    let second = answer(raw_call(refused.clone(), ENROLL_PATH).await);
    assert!(second == Answer::Refused(Reason::RateLimited));
    assert!(alive(&idle, &idle_count).await);
    // The ones that did not enroll end at their lifetime; the enrolling one is still there.
    ended(&idle, &idle_count).await;
    ended(&refused, &refused_count).await;
    assert!(alive(&enrolling, &enrolling_count).await);
    // And it ends at the longer time.
    ended(&enrolling, &enrolling_count).await;
}

#[tokio::test]
async fn an_enroll_that_passed_the_rate_limits_gives_a_longer_life_one_refused_by_the_total_does_not()
 {
    enroll_case(|c| c.enroll_per_minute = 1).await;
}

#[tokio::test]
async fn an_enroll_refused_by_the_limit_of_its_source_gives_no_longer_life() {
    enroll_case(|c| c.enroll_per_source = 1).await;
}

#[tokio::test]
async fn without_an_issuer_a_source_has_four_places_and_with_one_it_has_sixteen() {
    // No issuer: the narrow pool, the production values.
    let fx = fixture_with(|c| c.unverified_wait = Duration::from_millis(300));
    let mut held = held_connections(&fx, 4).await;
    let above = fx.channel(None).await;
    assert!(answer(raw_call(above, STATUS).await) == Answer::Transport);
    // Giving one back frees a place.
    drop(held.pop());
    held.push(served_once_a_place_is_free(&fx).await);

    // An issuer is set up: the wide pool.
    let job = job_cfg(|_| {}, |c| c.unverified_wait = Duration::from_millis(300));
    let mut held = held_connections(&job.fx, 16).await;
    let above = job.fx.channel(None).await;
    assert!(answer(raw_call(above, STATUS).await) == Answer::Transport);
    drop(held.pop());
    held.push(served_once_a_place_is_free(&job.fx).await);
}

#[tokio::test]
async fn a_connection_that_finds_no_place_waits_and_is_served_when_one_is_given_back() {
    let job = job_cfg(
        |_| {},
        |c| {
            c.max_unverified_with_issuer = 1;
            c.max_unverified_per_source_with_issuer = 1;
            c.unverified_wait = Duration::from_secs(60);
        },
    );
    let holder = job.channel().await;
    assert!(
        answer(raw_call(holder.clone(), STATUS).await) == Answer::Refused(Reason::NoCertificate)
    );
    let waiting = job.channel().await;
    let token = job.token();
    let freeing = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(holder);
    };
    let (served, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(job.read(&waiting, &token), freeing)
    })
    .await
    .expect("the waiting connection was never served");
    assert!(served.unwrap() == "deploy-secret");
}

#[tokio::test]
async fn a_connection_that_finds_no_place_is_dropped_after_the_wait_with_the_approved_line() {
    let job = job_cfg(
        |_| {},
        |c| {
            c.max_unverified_with_issuer = 1;
            c.max_unverified_per_source_with_issuer = 1;
            c.unverified_wait = Duration::from_secs(1);
        },
    );
    let holder = job.channel().await;
    assert!(
        answer(raw_call(holder.clone(), STATUS).await) == Answer::Refused(Reason::NoCertificate)
    );
    let started = Instant::now();
    let waiting = job.channel().await;
    let result = job.read(&waiting, &job.token()).await;
    assert!(answer(result) == Answer::Transport);
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "it was dropped before the wait was over"
    );
    assert!(log_text().contains(
        "dropped a connection from 127.0.0.1: no free place for connections without a client certificate after 1 seconds"
    ));
    // The holder was not touched.
    assert!(answer(raw_call(holder, STATUS).await) == Answer::Refused(Reason::NoCertificate));
}

/// The first byte the server sends on `stream`, or `None` if it closes it without one.
async fn first_byte(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
    limit: Duration,
) -> Result<Option<u8>, tokio::time::error::Elapsed> {
    use tokio::io::AsyncReadExt;
    let mut byte = [0_u8; 1];
    let read = tokio::time::timeout(limit, stream.read(&mut byte)).await?;
    Ok(matches!(read, Ok(1)).then_some(byte[0]))
}

/// The client sends nothing here, as `seraf` does until it sees the server's first bytes: the
/// server must speak first once there is a place, or both would wait for each other.
#[tokio::test]
async fn the_server_sends_nothing_until_a_connection_has_a_place() {
    // The client takes the server's first bytes as "it has a place" (`seraf` waits 10 seconds
    // for them), so the wait here must end well before the client's.
    assert!(crate::api::UNVERIFIED_WAIT <= Duration::from_secs(5));

    // The small pool: silence, then the settings once a place is free.
    let job = job_cfg(
        |_| {},
        |c| {
            c.max_unverified_with_issuer = 1;
            c.max_unverified_per_source_with_issuer = 1;
            c.unverified_wait = Duration::from_secs(60);
            c.unverified_lifetime = Duration::from_secs(120);
        },
    );
    let holder = job.channel().await;
    assert!(
        answer(raw_call(holder.clone(), STATUS).await) == Answer::Refused(Reason::NoCertificate)
    );
    let mut waiting = raw_tls(&job.fx, None).await;
    assert!(
        first_byte(&mut waiting, Duration::from_millis(700))
            .await
            .is_err(),
        "the server sent something, or closed, before there was a place"
    );
    drop(holder);
    let first = first_byte(&mut waiting, Duration::from_secs(30)).await;
    assert!(first.expect("nothing came after the place").is_some());

    // The main cap, for a runner with a certificate.
    let fx = fixture_with(|c| {
        c.max_connections = 1;
        c.handshake_timeout = Duration::from_secs(60);
    });
    let client = fx.runner("ci-1", &web_rules());
    let holder = fx.channel(Some(&client)).await;
    assert!(
        answer(
            fx.identities(holder.clone())
                .get_status(GetStatusRequest {})
                .await
        ) == Answer::Ok
    );
    let mut waiting = raw_tls(&fx, Some(&client)).await;
    assert!(
        first_byte(&mut waiting, Duration::from_millis(700))
            .await
            .is_err(),
        "the server sent something, or closed, before there was a permit"
    );
    drop(holder);
    let first = first_byte(&mut waiting, Duration::from_secs(30)).await;
    assert!(first.expect("nothing came after the permit").is_some());
}

#[tokio::test]
async fn a_connection_dropped_for_want_of_a_place_never_got_a_byte() {
    use tokio::io::AsyncWriteExt;
    let job = job_cfg(
        |_| {},
        |c| {
            c.max_unverified_with_issuer = 1;
            c.max_unverified_per_source_with_issuer = 1;
            c.unverified_wait = Duration::from_secs(1);
            c.unverified_lifetime = Duration::from_secs(120);
        },
    );
    let holder = job.channel().await;
    assert!(
        answer(raw_call(holder.clone(), STATUS).await) == Answer::Refused(Reason::NoCertificate)
    );
    let mut waiting = raw_tls(&job.fx, None).await;
    waiting
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    let first = first_byte(&mut waiting, Duration::from_secs(30)).await;
    assert!(first.expect("it was never closed").is_none());
    assert!(answer(raw_call(holder, STATUS).await) == Answer::Refused(Reason::NoCertificate));
}

#[tokio::test]
async fn a_seal_ends_the_waits_for_a_place_in_either_pool() {
    // The small pool.
    let job = job_cfg(
        |_| {},
        |c| {
            c.max_unverified_with_issuer = 1;
            c.max_unverified_per_source_with_issuer = 1;
            c.unverified_wait = Duration::from_secs(120);
        },
    );
    let holder = job.channel().await;
    assert!(
        answer(raw_call(holder.clone(), STATUS).await) == Answer::Refused(Reason::NoCertificate)
    );
    let mut waiting = raw_tls(&job.fx, None).await;
    job.fx.seal();
    job.fx.wait_for(Listener::Closed(ListenerReason::Sealed));
    assert!(
        closed_within(&mut waiting, Duration::from_secs(60))
            .await
            .is_some(),
        "the wait for a place outlived the cycle"
    );

    // The main cap, for a connection with a certificate.
    let fx = fixture_with(|c| {
        c.max_connections = 1;
        c.handshake_timeout = Duration::from_secs(120);
    });
    let client = fx.runner("ci-1", &web_rules());
    let first = fx.channel(Some(&client)).await;
    assert!(
        answer(
            fx.identities(first.clone())
                .get_status(GetStatusRequest {})
                .await
        ) == Answer::Ok
    );
    let mut second = raw_tls(&fx, Some(&client)).await;
    fx.seal();
    fx.wait_for(Listener::Closed(ListenerReason::Sealed));
    assert!(
        closed_within(&mut second, Duration::from_secs(60))
            .await
            .is_some(),
        "the wait for a permit outlived the cycle"
    );
}

#[tokio::test]
async fn moved_connections_count_against_the_main_cap_and_give_their_permit_back() {
    let job = job_cfg(
        |_| {},
        |c| {
            c.max_connections = 2;
            c.handshake_timeout = Duration::from_secs(1);
        },
    );
    let token = job.token();
    let first = job.channel().await;
    let second = job.channel().await;
    assert!(job.read(&first, &token).await.unwrap() == "deploy-secret");
    assert!(job.read(&second, &token).await.unwrap() == "deploy-secret");
    // A third job is served although the main cap is full: it stays where it is.
    let third = job.channel().await;
    assert!(job.read(&third, &token).await.unwrap() == "deploy-secret");
    // A runner with a certificate finds no permit and is dropped after the wait.
    let client = job.fx.runner("ci-1", &web_rules());
    let mut runner = raw_tls(&job.fx, Some(&client)).await;
    assert!(
        closed_within(&mut runner, Duration::from_secs(60))
            .await
            .is_some()
    );
    assert!(log_text().contains("no free slot among the connections with a client certificate"));
    // When a job's connection ends, its permit is free and a runner is served.
    drop(first);
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let channel = job.fx.channel(Some(&client)).await;
        let served = job
            .fx
            .identities(channel)
            .get_status(GetStatusRequest {})
            .await;
        if answer(served) == Answer::Ok {
            break;
        }
        assert!(Instant::now() < end, "the permit was not given back");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ---------------------------------------------------------------------------
// A share of the main cap for moved job connections
// ---------------------------------------------------------------------------

#[test]
fn the_share_of_the_main_cap_for_moved_jobs_is_half() {
    let c = ApiConfig::new("127.0.0.1:0".parse().unwrap(), vec![]);
    assert!(c.max_moved_job_connections == 64);
    assert!(c.max_moved_job_connections * 2 == c.max_connections);
}

#[tokio::test]
async fn jobs_move_up_to_their_share_and_runners_with_a_certificate_always_find_the_rest() {
    let pool = Pool::new(size(100, 100), 128, times(Duration::from_secs(10))).with_jobs(64);
    let seats: Vec<_> = (0..65).map(|_| pool.seat_now(ip(1))).collect();
    // 64 move; the 65th stays in the small pool, with its place, and nothing waited for it.
    for seat in &seats[..64] {
        assert!(seat.promote(LONG));
    }
    assert!(!seats[64].promote(LONG));
    assert!(!seats[64].is_moved() && seats[64].unmoved_source() == Some(ip(1)));
    assert!(pool.budget.in_use() == 1);
    assert!(pool.main.available_permits() == 64);
    assert!(pool.jobs.available_permits() == 0);
    // The other 64 permits are all there for certificates, and the 65th certificate is the first
    // that finds none.
    let runners: Vec<_> = (0..64)
        .map(|_| {
            Arc::clone(&pool.main)
                .try_acquire_owned()
                .expect("a runner's permit")
        })
        .collect();
    assert!(Arc::clone(&pool.main).try_acquire_owned().is_err());
    assert!(!seats[64].promote(LONG));
    // A job that ends gives both permits back, and the 65th can move.
    seats[0].close();
    assert!(pool.jobs.available_permits() == 1);
    assert!(pool.main.available_permits() == 1);
    assert!(seats[64].promote(LONG));
    drop(runners);
    for seat in &seats {
        seat.close();
    }
    assert!(pool.main.available_permits() == 128);
    assert!(pool.jobs.available_permits() == 64);
    assert!(pool.budget.in_use() == 0);
}

#[tokio::test]
async fn a_permit_of_the_share_is_not_kept_when_the_main_cap_is_full() {
    // Runners hold 100 of the 128, so only 28 jobs can move, and none of them keeps a permit of
    // the share that it did not use.
    let pool = Pool::new(size(100, 100), 128, times(Duration::from_secs(10))).with_jobs(64);
    let runners: Vec<_> = (0..100)
        .map(|_| Arc::clone(&pool.main).try_acquire_owned().unwrap())
        .collect();
    let seats: Vec<_> = (0..30).map(|_| pool.seat_now(ip(1))).collect();
    let moved = seats.iter().filter(|seat| seat.promote(LONG)).count();
    assert!(moved == 28);
    assert!(pool.jobs.available_permits() == 64 - 28);
    assert!(pool.main.available_permits() == 0);
    drop(runners);
    assert!(seats.iter().all(|seat| seat.promote(LONG)));
}

#[tokio::test]
async fn jobs_above_their_share_never_take_a_permit_that_a_waiting_runner_needs() {
    let pool = Pool::new(size(8, 8), 4, times(Duration::from_secs(10))).with_jobs(2);
    let (a, b, over) = (
        pool.seat_now(ip(1)),
        pool.seat_now(ip(1)),
        pool.seat_now(ip(1)),
    );
    assert!(a.promote(LONG) && b.promote(LONG));
    // The runners fill the rest, and one more waits (as in the listener).
    let held: Vec<_> = (0..2)
        .map(|_| Arc::clone(&pool.main).try_acquire_owned().unwrap())
        .collect();
    let waiting = tokio::spawn(Arc::clone(&pool.main).acquire_owned());
    tokio::task::yield_now().await;
    assert!(!over.promote(LONG));
    // A permit comes free: the job is still above its share and does not take it; the runner that
    // waits does.
    let mut held = held.into_iter();
    drop(held.next());
    let permit = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("a waiting runner was starved")
        .unwrap()
        .unwrap();
    assert!(!over.promote(LONG));
    assert!(!over.is_moved());
    drop(permit);
    assert!(!over.promote(LONG), "still above the share of jobs");
}

#[tokio::test]
async fn seventy_jobs_at_the_layer_sixty_four_move_six_stay_and_all_are_served() {
    let job = job();
    let channel = job.channel().await;
    assert!(job.read(&channel, &job.token()).await.is_ok());
    let token = job.token();
    let rig = LRig::new(&job, Duration::from_secs(20));
    let pool = Pool::new(size(100, 100), 128, times(Duration::from_secs(600))).with_jobs(64);
    let tasks: Vec<_> = (0..70)
        .map(|n| {
            let (pool, mut service, token) = (pool.clone(), rig.service.clone(), token.clone());
            // Seventy addresses, so that the cap of one source is not what is tested.
            let from = ip(u8::try_from(n + 1).unwrap());
            tokio::spawn(async move {
                let seat = pool.seat(from).await;
                let response = service
                    .ready()
                    .await
                    .unwrap()
                    .call(request_on(LIST, Some(&token), from, &seat))
                    .await
                    .unwrap();
                (seat, response)
            })
        })
        .collect();
    let mut seats = Vec::new();
    for task in tasks {
        let (seat, response) = tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .expect("a job never ended")
            .unwrap();
        assert!(status_of(&response).is_none(), "a job was refused");
        seats.push(seat);
    }
    assert!(seats.iter().filter(|seat| seat.is_moved()).count() == 64);
    assert!(pool.budget.in_use() == 6);
    assert!(pool.main.available_permits() == 64);
    // The runners' half is whole.
    let runners = pool.main.try_acquire_many(64).expect("the runners' half");
    drop(runners);
    for seat in &seats {
        seat.close();
    }
    assert!(pool.main.available_permits() == 128 && pool.budget.in_use() == 0);
}

#[tokio::test]
async fn a_job_above_the_share_is_served_but_stays_small_and_runners_still_find_their_places() {
    let job = job_cfg(
        |_| {},
        |c| {
            c.max_connections = 4;
            c.max_moved_job_connections = 2;
            c.unverified_lifetime = Duration::from_secs(3);
            c.handshake_timeout = Duration::from_secs(1);
        },
    );
    let token = job.token();
    let first = job.channel().await;
    let second = job.channel().await;
    let (third, third_count) = counted(job.fx.addr(), job.fx.tls(None)).await;
    assert!(job.read(&first, &token).await.unwrap() == "deploy-secret");
    assert!(job.read(&second, &token).await.unwrap() == "deploy-secret");
    // The third is above the share: served all the same.
    assert!(job.read(&third, &token).await.unwrap() == "deploy-secret");
    // Two of the four permits are the runners', and both are given: the third job did not take
    // one.
    let (a, b) = (
        job.fx.runner("ci-1", &web_rules()),
        job.fx.runner("ci-2", &web_rules()),
    );
    let (one, two) = (
        job.fx.channel(Some(&a)).await,
        job.fx.channel(Some(&b)).await,
    );
    for channel in [&one, &two] {
        let served = tokio::time::timeout(
            Duration::from_secs(30),
            job.fx
                .identities(channel.clone())
                .get_status(GetStatusRequest {}),
        )
        .await
        .expect("a runner was kept waiting");
        assert!(answer(served) == Answer::Ok, "a runner found no permit");
    }
    // The third connection stays small and ends at the short life; the two that moved stay.
    ended(&third, &third_count).await;
    assert!(job.read(&first, &token).await.unwrap() == "deploy-secret");
    assert!(job.read(&second, &token).await.unwrap() == "deploy-secret");
}

// ---------------------------------------------------------------------------
// The end of a moved connection
// ---------------------------------------------------------------------------

#[test]
fn a_moved_connection_ends_with_its_token_and_never_after_the_maximum_age() {
    let start = Tick::from_std(std::time::Instant::now());
    let now = start + Duration::from_secs(5);
    let ten = Duration::from_secs(10);
    // A token that ends soon: the token's end.
    assert!(moved_end(start, now, ten, MAX_AGE) == now + ten);
    // A token that lives for days: the maximum age, counted from the start of the connection.
    assert!(moved_end(start, now, LONG, MAX_AGE) == start + MAX_AGE);
    assert!(moved_end(start, now, Duration::MAX, MAX_AGE) == start + MAX_AGE);
    // Exactly at the maximum age: the same.
    assert!(moved_end(start, now, Duration::from_secs(3595), MAX_AGE) == start + MAX_AGE);
    // A token with nothing left ends it at once.
    assert!(moved_end(start, now, Duration::ZERO, MAX_AGE) == now);
}

#[tokio::test]
async fn a_seat_that_moved_ends_with_its_token_and_a_later_token_does_not_extend_it() {
    let pool = Pool::new(size(8, 8), 8, times(Duration::from_secs(10)));
    let seat = pool.seat_now(ip(1));
    let start = seat.end() - Duration::from_secs(10);
    // The token ends in 20 seconds: the connection lives longer than its short life for it.
    assert!(seat.promote(Duration::from_secs(20)));
    let end = seat.end();
    assert!(end > start + Duration::from_secs(10) && end <= Tick::now() + Duration::from_secs(20));
    // Another token with more time, then one with less: neither changes it.
    assert!(seat.promote(LONG));
    assert!(seat.end() == end);
    assert!(seat.promote(Duration::from_secs(1)));
    assert!(seat.end() == end);
    // A token that ends before the short life ends it before that.
    let short = pool.seat_now(ip(2));
    assert!(short.promote(Duration::from_secs(1)));
    assert!(short.end() < start + Duration::from_secs(10));
    // A token that lives for a day: the hour.
    let long = pool.seat_now(ip(3));
    assert!(long.promote(LONG));
    assert!(long.end() > Tick::now() + MAX_AGE - Duration::from_secs(60));
}

/// The issuer's clock skew in the tests of the end of a moved connection: a connection ends at
/// its token's `exp` plus this.
const SKEW: u64 = 2;

/// A job whose token ends `secs` seconds after it was signed, and the time from signing until the
/// connection that carried it was closed. A request with a later token does not extend it.
async fn moved_job_ends_with_its_token(secs: i64, lifetime: Duration) -> Duration {
    let job = job_skewed(Some(SKEW), |_| {}, |c| c.unverified_lifetime = lifetime);
    let signed = Instant::now();
    let now = now_i();
    let token = job.token_at(now, now + secs);
    let (moved, count) = counted(job.fx.addr(), job.fx.tls(None)).await;
    assert!(job.read(&moved, &token).await.unwrap() == "deploy-secret");
    // A request with another token, valid for ten minutes, does not extend it.
    assert!(job.read(&moved, &job.token()).await.unwrap() == "deploy-secret");
    ended(&moved, &count).await;
    signed.elapsed()
}

/// The bounds of the end of a connection whose token ends `secs` seconds after it was signed:
/// the token's `exp` is a whole second, so the end is at least `secs` + skew - 1 seconds after
/// signing (not before the token and its skew are over), and at most `secs` + skew plus a margin
/// for polling and a slow machine (not extended by a later token or the short life).
fn assert_ends_with_token(took: Duration, secs: u64) {
    let end = secs + SKEW;
    assert!(
        took >= Duration::from_secs(end - 1),
        "it was closed before its token and the skew ended: {took:?}"
    );
    assert!(
        took < Duration::from_secs(end + 4),
        "it lived on after its token and the skew: {took:?}"
    );
}

#[tokio::test]
async fn a_moved_connection_ends_at_its_token_and_not_before_even_after_the_short_life() {
    // The short life is one second; the token ends 6 seconds after it was signed.
    let job = job_skewed(
        Some(SKEW),
        |_| {},
        |c| c.unverified_lifetime = Duration::from_secs(1),
    );
    let signed = Instant::now();
    let now = now_i();
    let token = job.token_at(now, now + 6);
    let (moved, count) = counted(job.fx.addr(), job.fx.tls(None)).await;
    let (plain, plain_count) = counted(job.fx.addr(), job.fx.tls(None)).await;
    assert!(alive(&plain, &plain_count).await);
    assert!(job.read(&moved, &token).await.unwrap() == "deploy-secret");
    // The connection that did not move ends at the short life; the one that moved is still
    // there, and a request with a longer token does not extend it.
    ended(&plain, &plain_count).await;
    assert!(job.read(&moved, &job.token()).await.unwrap() == "deploy-secret");
    assert!(count.load(Ordering::SeqCst) == 1, "it was closed too early");
    ended(&moved, &count).await;
    assert_ends_with_token(signed.elapsed(), 6);
}

#[tokio::test]
async fn a_moved_connection_whose_token_ends_before_the_short_life_ends_with_the_token() {
    // The short life is a minute: the end is far before it.
    let took = moved_job_ends_with_its_token(3, Duration::from_secs(60)).await;
    assert_ends_with_token(took, 3);
}

// ---------------------------------------------------------------------------
// Defensive paths: each of these tests fails when its code is taken out
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_request_that_outlives_its_connection_does_not_keep_the_place_of_the_connection() {
    let job = job_cfg(
        |_| {},
        |c| {
            c.max_unverified_with_issuer = 1;
            c.max_unverified_per_source_with_issuer = 1;
            c.unverified_wait = Duration::from_millis(500);
            c.unverified_lifetime = Duration::from_secs(120);
        },
    );
    crate::api::listener::tap::watch(job.fx.addr());
    let holder = job.channel().await;
    assert!(
        answer(raw_call(holder.clone(), STATUS).await) == Answer::Refused(Reason::NoCertificate)
    );
    // Held as a request that is still running holds it: the connection is gone, this is not.
    let end = Instant::now() + Duration::from_secs(10);
    let kept = loop {
        if let Some(seat) = crate::api::listener::tap::take(job.fx.addr()) {
            break seat;
        }
        assert!(Instant::now() < end, "the seat was never seen");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    drop(holder);
    // The place is back once the server has dropped the connection.
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let channel = job.fx.channel(None).await;
        let result = raw_call(channel.clone(), STATUS).await;
        if answer(result) == Answer::Refused(Reason::NoCertificate) {
            break;
        }
        assert!(
            Instant::now() < end,
            "a request that is still running kept the place of its connection"
        );
    }
    assert!(kept.unmoved_source().is_none(), "the seat was not closed");
    drop(kept);
}

#[tokio::test]
async fn the_end_of_the_cycle_ends_a_wait_for_a_permit_that_nothing_else_will_free() {
    use crate::api::listener::{AcceptLimits, place};
    let limits = AcceptLimits {
        max_connections: 1,
        handshakes: size(1, 1),
        unverified: size(1, 1),
        unverified_with_issuer: size(1, 1),
        max_moved_jobs: 1,
        unverified_wait: Duration::from_secs(1),
        // A wait that nothing but the cut ends in time.
        handshake_timeout: Duration::from_secs(3600),
        times: times(Duration::from_secs(10)),
    };
    let budget = Budget::new(limits.unverified, limits.unverified_with_issuer);
    let jobs = Arc::new(Semaphore::new(1));
    let log = AcceptLog::new(Arc::new(LogLimiter::per_minute()));
    // The permit is held here, not by a connection: the cut does not free it.
    let main = Arc::new(Semaphore::new(1));
    let held = Arc::clone(&main).try_acquire_owned().unwrap();
    let (cut, mut cut_rx) = watch::channel(false);
    let waiting = tokio::spawn({
        let (main, jobs, budget) = (Arc::clone(&main), Arc::clone(&jobs), Arc::clone(&budget));
        async move {
            place(
                ip(1),
                true,
                &main,
                &jobs,
                &budget,
                None,
                &limits,
                &mut cut_rx,
                &log,
            )
            .await
            .is_none()
        }
    });
    // It really waits.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiting.is_finished(), "it did not wait for the permit");
    cut.send(true).unwrap();
    let gave_up = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("the cut did not end the wait for a permit")
        .unwrap();
    assert!(gave_up);
    assert!(main.available_permits() == 0, "the permit was never freed");
    drop(held);
}

// ---------------------------------------------------------------------------
// Flow control: a body larger than the announced window
// ---------------------------------------------------------------------------

/// Writes one HTTP/2 frame.
async fn write_frame(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
    kind: u8,
    flags: u8,
    id: u32,
    payload: &[u8],
) {
    use tokio::io::AsyncWriteExt;
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut frame = vec![len[1], len[2], len[3], kind, flags];
    frame.extend_from_slice(&id.to_be_bytes());
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await.unwrap();
}

/// Reads one frame: its type, stream and payload.
async fn read_frame(stream: &mut tokio_rustls::client::TlsStream<TcpStream>) -> (u8, u32, Vec<u8>) {
    use tokio::io::AsyncReadExt;
    let mut head = [0_u8; 9];
    stream.read_exact(&mut head).await.unwrap();
    let len = usize::try_from(u32::from_be_bytes([0, head[0], head[1], head[2]])).unwrap();
    let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
    let mut payload = vec![0_u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    (head[3], id, payload)
}

/// An HPACK integer with a 7-bit prefix (strings are never Huffman coded here).
fn hpack_length(out: &mut Vec<u8>, mut value: usize) {
    if value < 127 {
        out.push(u8::try_from(value).unwrap());
        return;
    }
    out.push(127);
    value -= 127;
    while value >= 128 {
        out.push(u8::try_from(value % 128).unwrap() | 0x80);
        value /= 128;
    }
    out.push(u8::try_from(value).unwrap());
}

/// A header field with a new name, not added to the table.
fn hpack_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0);
    hpack_length(out, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_length(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

#[tokio::test]
async fn a_request_body_above_the_announced_window_is_refused_when_the_server_does_not_read_it() {
    // The first key fetch hangs, so the request waits in the layer and its body is never read:
    // the server has no reason to give the window back.
    let job = job_cfg(
        |mock| mock.set_fault(Some(Fault::Hang)),
        |c| c.unverified_lifetime = Duration::from_secs(120),
    );
    let mut stream = raw_tls(&job.fx, None).await;
    let (settings, _) = first_frames(&mut stream).await;
    let window = usize::try_from(settings[&4]).unwrap();
    assert!(window == 128 * 1024, "the window is not the announced one");
    // The server's settings take effect for what it receives once the client has acknowledged them.
    write_frame(&mut stream, 4, 0x1, 0, &[]).await;
    // The request: HEADERS without END_STREAM, so that a body can follow.
    let mut headers = vec![0x83, 0x87]; // :method POST, :scheme https
    headers.push(0x04); // :path, indexed name
    let path = "/seraf.v1.VariableService/GetVariable";
    hpack_length(&mut headers, path.len());
    headers.extend_from_slice(path.as_bytes());
    headers.push(0x01); // :authority, indexed name
    hpack_length(&mut headers, "localhost".len());
    headers.extend_from_slice(b"localhost");
    hpack_literal(&mut headers, "content-type", "application/grpc");
    hpack_literal(&mut headers, "te", "trailers");
    hpack_literal(&mut headers, "seraf-api-revision", "1");
    hpack_literal(&mut headers, "seraf-id-token", &job.token());
    write_frame(&mut stream, 1, 0x4, 1, &headers).await;
    // Exactly the window, in frames of 16 KiB; then a PING, which the server answers in order:
    // the answer comes only if nothing before it went wrong.
    for _ in 0..window / 16384 {
        write_frame(&mut stream, 0, 0, 1, &vec![0_u8; 16384]).await;
    }
    write_frame(&mut stream, 6, 0, 0, b"windowed").await;
    let read_until_ping_answer = async {
        loop {
            let (kind, id, payload) = read_frame(&mut stream).await;
            match kind {
                // RST_STREAM or GOAWAY.
                3 | 7 => panic!(
                    "the server refused a body that fits the window: frame {kind}, {payload:?}"
                ),
                // WINDOW_UPDATE for the stream: the body was read, nothing to test.
                8 if id == 1 => panic!("the server gave the window back without reading"),
                6 if payload == b"windowed" => return,
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), read_until_ping_answer)
        .await
        .expect("the server did not answer the ping");
    // One byte more than the window: FLOW_CONTROL_ERROR, for the stream or the connection.
    write_frame(&mut stream, 0, 0, 1, b"x").await;
    let read_refusal = async {
        loop {
            let (kind, _, payload) = read_frame(&mut stream).await;
            match kind {
                // RST_STREAM: error code in the first four bytes; GOAWAY: after the last stream.
                3 => return u32::from_be_bytes(payload[..4].try_into().unwrap()),
                7 => return u32::from_be_bytes(payload[4..8].try_into().unwrap()),
                _ => {}
            }
        }
    };
    let code = tokio::time::timeout(Duration::from_secs(20), read_refusal)
        .await
        .expect("a body above the window was not refused");
    assert!(code == 3, "the error was not FLOW_CONTROL_ERROR");
}

// ---------------------------------------------------------------------------
// Measurement (step 8, part A): fifty real `seraf get` processes
// ---------------------------------------------------------------------------

/// What one client process did.
struct ClientRun {
    /// Connections that its own proxy accepted: one per attempt.
    attempts: usize,
    code: i32,
    secs: f64,
    served: bool,
    /// The last line of its standard error (never a token: made sure below).
    message: String,
}

/// Peak and last resident size of this process in KiB, sampled with `ps`.
fn sample_rss(stop: Arc<std::sync::atomic::AtomicBool>) -> std::thread::JoinHandle<(u64, u64)> {
    std::thread::spawn(move || {
        let pid = std::process::id().to_string();
        let (mut peak, mut last) = (0, 0);
        while !stop.load(Ordering::SeqCst) {
            let out = std::process::Command::new("ps")
                .args(["-o", "rss=", "-p", &pid])
                .output()
                .unwrap();
            if let Ok(kib) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>() {
                peak = peak.max(kib);
                last = kib;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        (peak, last)
    })
}

/// `jobs` jobs (fifty; seventy to go past the share of 64 moved connections) from one address at
/// once: the real `seraf get`, each process with its own TLS
/// connection and a token of about 8 KiB, against the real server whose first fetch of the
/// issuer's keys takes `first_fetch`. Each process goes through its own forwarding port, which
/// only counts how many connections it made (the server sees the same address for all).
/// Needs the binary: `cargo build -p seraf`, or `SERAF_BIN`. Prints the counts, never a token.
async fn real_clients(jobs: usize, first_fetch: Duration) {
    let job = job_cfg(
        |mock| mock.set_keys_fault(Some(Fault::Delay(first_fetch))),
        |c| {
            // The names of the certificate: the client connects to the address itself.
            c.server_names
                .push(ServerName::try_from("127.0.0.1").unwrap());
        },
    );
    let launched_at = Instant::now();
    let bin = std::env::var("SERAF_BIN")
        .unwrap_or_else(|_| format!("{}/../../target/debug/seraf", env!("CARGO_MANIFEST_DIR")));
    assert!(
        Path::new(&bin).exists(),
        "build the client first: cargo build -p seraf"
    );
    let pin = CaCertificate::from_der(&job.fx.ca_der)
        .unwrap()
        .pin()
        .to_string();
    let extra = big_extra(|extra| job.token_with(extra));
    let token = job.token_with(&extra);
    assert!(token.len() > 8000);
    let server = job.fx.addr();
    // Setting an issuer up starts loading its keys at once in the background (as after an
    // unseal), so the first fetch may begin a little before the first job: `head_start` says
    // how much at most.

    // One forwarding port for each job.
    let mut ports = Vec::new();
    let mut counts = Vec::new();
    for _ in 0..jobs {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        ports.push(listener.local_addr().unwrap().port());
        let count = Arc::new(AtomicUsize::new(0));
        counts.push(Arc::clone(&count));
        tokio::spawn(async move {
            while let Ok((mut from_client, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Ok(mut to_server) = tokio::net::TcpStream::connect(server).await {
                        let _ =
                            tokio::io::copy_bidirectional(&mut from_client, &mut to_server).await;
                    }
                });
            }
        });
    }

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let before_kib = {
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .unwrap()
    };
    let sampler = sample_rss(Arc::clone(&stop));
    let started = Instant::now();
    let head_start = started - launched_at;
    let fetches_at_start = job.mock.key_requests();
    let handles: Vec<_> = ports
        .iter()
        .zip(&counts)
        .map(|(port, count)| {
            let (bin, pin, token, port, count) = (
                bin.clone(),
                pin.clone(),
                token.clone(),
                *port,
                Arc::clone(count),
            );
            std::thread::spawn(move || {
                let begin = Instant::now();
                let output = std::process::Command::new(bin)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("SERAF_ID_TOKEN", &token)
                    .env("SERAF_SERVER", format!("127.0.0.1:{port}"))
                    .env("SERAF_CA_PIN", pin)
                    .args(["get", "DEPLOY"])
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
                assert!(!stderr.contains("eyJ"), "a token is in a message");
                ClientRun {
                    attempts: count.load(Ordering::SeqCst),
                    code: output.status.code().unwrap_or(-1),
                    secs: begin.elapsed().as_secs_f64(),
                    served: output.stdout == b"deploy-secret",
                    message: stderr.lines().last().unwrap_or("").to_owned(),
                }
            })
        })
        .collect();
    let runs = tokio::task::spawn_blocking(move || {
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    let total = started.elapsed().as_secs_f64();
    stop.store(true, Ordering::SeqCst);
    let (peak_kib, _) = sampler.join().unwrap();
    // The attempts of a process are counted when it ends; a late attempt would show here.
    let first_try = runs.iter().filter(|r| r.served && r.attempts == 1).count();
    let retried = runs.iter().filter(|r| r.served && r.attempts > 1).count();
    let failed: Vec<_> = runs.iter().filter(|r| !r.served).collect();
    let drops = log_text()
        .matches("no free place for connections without a client certificate after 5 seconds")
        .count();
    println!("PART A first fetch {first_fetch:?}: {jobs} jobs in {total:.1} s");
    println!(
        "  the keys were first asked for at most {} ms before the first job started ({fetches_at_start} key request(s) at that moment)",
        head_start.as_millis()
    );
    println!("  served on the first try: {first_try}");
    println!("  dropped, then served by the client's retry: {retried}");
    for n in 2..=3 {
        println!(
            "    of them after {n} attempts: {}",
            runs.iter().filter(|r| r.served && r.attempts == n).count()
        );
    }
    println!("  failed for good: {}", failed.len());
    for r in &failed {
        println!(
            "    exit {} after {} attempts, {:.1} s: {}",
            r.code, r.attempts, r.secs, r.message
        );
    }
    let mut times: Vec<f64> = runs.iter().filter(|r| r.served).map(|r| r.secs).collect();
    times.sort_by(f64::total_cmp);
    println!(
        "  seconds of the served jobs: min {:.1}, median {:.1}, max {:.1}",
        times.first().copied().unwrap_or(0.0),
        times.get(times.len() / 2).copied().unwrap_or(0.0),
        times.last().copied().unwrap_or(0.0)
    );
    println!("  'dropped a connection' lines in the server log: {drops}");
    println!(
        "  key fetches that reached the mock issuer: {}",
        job.mock.key_requests()
    );
    println!(
        "  RSS of this process (server, mock issuer and test together; clients are separate processes): {} MiB before, {} MiB peak",
        before_kib / 1024,
        peak_kib / 1024
    );
    drop(job);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: needs the seraf binary (cargo build -p seraf) and takes about 20 seconds"]
async fn measure_fifty_real_clients_with_a_first_key_fetch_of_six_seconds() {
    real_clients(50, Duration::from_secs(6)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: needs the seraf binary (cargo build -p seraf) and takes about 30 seconds"]
async fn measure_fifty_real_clients_with_a_first_key_fetch_of_eight_seconds() {
    real_clients(50, Duration::from_secs(8)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: needs the seraf binary (cargo build -p seraf) and takes about 10 seconds"]
async fn measure_fifty_real_clients_with_a_first_key_fetch_of_one_second() {
    real_clients(50, Duration::from_secs(1)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: needs the seraf binary (cargo build -p seraf) and takes about 10 seconds"]
async fn measure_seventy_real_clients_with_keys_that_are_one_second_late() {
    real_clients(70, Duration::from_secs(1)).await;
}

// ---------------------------------------------------------------------------
// Handshakes in progress: a limit for each source, and log lines that never hide each other
// ---------------------------------------------------------------------------

#[test]
fn one_source_gets_half_of_the_handshake_places_and_the_rest_stays_free() {
    assert_eq!((MAX_HANDSHAKES, MAX_HANDSHAKES_PER_SOURCE), (256, 128));
    let config = ApiConfig::new("127.0.0.1:0".parse().unwrap(), Vec::new());
    let all = size(config.max_handshakes, config.max_handshakes_per_source);
    let pool = Budget::new(all, all);
    let mut held: Vec<_> = (0..128)
        .map(|_| pool.try_take(ip(1), false).unwrap())
        .collect();
    assert!(pool.try_take(ip(1), false).unwrap_err() == Full::Source);
    // An IPv4 address written as IPv6 is the same source.
    let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
    assert!(pool.try_take(mapped, false).unwrap_err() == Full::Source);
    // Another source has all it may have, then the pool is full for a third one.
    held.extend((0..128).map(|_| pool.try_take(ip(2), false).unwrap()));
    assert!(pool.try_take(ip(3), false).unwrap_err() == Full::Pool);
    // The first source is told about its own limit, although the pool is full too.
    assert!(pool.try_take(ip(1), false).unwrap_err() == Full::Source);
    // A place given back is free again, for any source.
    held.pop();
    assert!(pool.try_take(ip(3), false).is_ok());
}

/// Whether the server closes `stream` without a word.
async fn refused(mut stream: TcpStream) -> bool {
    use tokio::io::AsyncReadExt;
    let mut byte = [0_u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut byte)).await;
    matches!(read, Ok(Ok(0) | Err(_)))
}

#[tokio::test]
async fn a_runner_from_another_source_gets_in_while_one_source_holds_all_it_may_have() {
    // Both address families on one port: 127.0.0.1 and ::1 are two sources.
    let fx = fixture_with(|c| {
        c.listen = "[::]:0".parse().unwrap();
        c.max_handshakes = 8;
        c.max_handshakes_per_source = 4;
        c.handshake_timeout = Duration::from_secs(120);
    });
    let port = fx.addr().port();
    let v4: SocketAddr = ([127, 0, 0, 1], port).into();
    let v6: SocketAddr = (std::net::Ipv6Addr::LOCALHOST, port).into();
    let client = fx.runner("ci-1", &web_rules());
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(TcpStream::connect(v4).await.unwrap());
    }
    assert!(refused(TcpStream::connect(v4).await.unwrap()).await);
    let line = "refused a connection from ::ffff:127.0.0.1: 4 handshakes from this source are already in progress. If many runners share this address, start them a few seconds apart";
    assert!(log_text().contains(line), "{}", log_text());
    // More refusals add no line, and a runner from the other source is served meanwhile.
    for _ in 0..10 {
        assert!(refused(TcpStream::connect(v4).await.unwrap()).await);
    }
    assert_eq!(log_text().matches(line).count(), 1);
    let channel = connect(v6, fx.tls(Some(&client))).await.unwrap();
    assert!(answer(fx.identities(channel).get_status(GetStatusRequest {}).await) == Answer::Ok);
    // Places given back are free for the first source again.
    held.clear();
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(channel) = connect(v4, fx.tls(Some(&client))).await
            && answer(fx.identities(channel).get_status(GetStatusRequest {}).await) == Answer::Ok
        {
            break;
        }
        assert!(Instant::now() < end, "the places were not given back");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A served connection, a timeout, a failed handshake and a drop after the wait each give the
/// place back: with one place for a source, one that is not given back would keep the next runner
/// out for good.
#[tokio::test]
async fn a_handshake_place_is_given_back_when_the_handshake_ends() {
    use tokio::io::AsyncWriteExt;
    let fx = fixture_with(|c| {
        c.max_handshakes = 8;
        c.max_handshakes_per_source = 1;
        c.max_unverified = 1;
        c.max_unverified_per_source = 1;
        c.handshake_timeout = Duration::from_secs(1);
        c.unverified_wait = Duration::from_millis(300);
        c.unverified_lifetime = Duration::from_secs(120);
    });
    let client = fx.runner("ci-1", &web_rules());
    let runner_gets_in = async |after: &str| {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(channel) = connect(fx.addr(), fx.tls(Some(&client))).await
                && answer(fx.identities(channel).get_status(GetStatusRequest {}).await)
                    == Answer::Ok
            {
                return;
            }
            assert!(Instant::now() < end, "no place after {after}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    runner_gets_in("the start").await;
    runner_gets_in("a handshake that was served").await;
    // The client says nothing: the timeout ends it.
    assert!(refused(TcpStream::connect(fx.addr()).await.unwrap()).await);
    runner_gets_in("a timeout").await;
    // Not TLS at all: the handshake fails, with an alert or without.
    let mut garbage = TcpStream::connect(fx.addr()).await.unwrap();
    garbage.write_all(&[0; 64]).await.unwrap();
    runner_gets_in("a failed handshake").await;
    // The handshake succeeds, then the connection waits for a place and is dropped.
    let holder = served_once_a_place_is_free(&fx).await;
    let dropped = || {
        let line = "dropped a connection from 127.0.0.1: no free place for connections without";
        log_text().matches(line).count()
    };
    let before = dropped();
    let mut waiting = raw_tls(&fx, None).await;
    assert!(
        closed_within(&mut waiting, Duration::from_secs(30))
            .await
            .is_some()
    );
    assert!(dropped() > before, "something else closed the connection");
    runner_gets_in("a drop after the wait").await;
    drop(holder);
}

#[test]
fn a_flood_of_one_kind_of_line_never_hides_another_kind_or_another_source() {
    type Line = fn(&AcceptLog, IpAddr);
    capture_logs();
    let from = |net: u8, last: u8| -> IpAddr { [198, 51, net, last].into() };
    // Each kind of line, with the text it is known by.
    let kinds: [(&str, Line); 5] = [
        ("refused a connection from {}: 128 handshakes", |log, ip| {
            log.no_handshake(ip, Full::Source, 128);
        }),
        ("refused a connection from {}: too many", |log, ip| {
            log.no_handshake(ip, Full::Pool, 128);
        }),
        ("dropped a connection from {}: no free place", |log, ip| {
            log.no_place(ip, Duration::from_secs(5));
        }),
        ("dropped a connection from {}: no free slot", |log, ip| {
            log.no_permit(ip);
        }),
        ("TLS handshake from {} failed", |log, ip| {
            log.other(&format_args!("TLS handshake from {ip} failed"));
        }),
    ];
    for (i, (_, flood)) in kinds.iter().enumerate() {
        let net = 100 + u8::try_from(i).unwrap();
        let log = AcceptLog::new(Arc::new(LogLimiter::per_minute()));
        for _ in 0..500 {
            flood(&log, from(net, 1));
        }
        for (j, (text, line)) in kinds.iter().enumerate() {
            if i == j {
                continue;
            }
            let ip = from(net, 10 + u8::try_from(j).unwrap());
            line(&log, ip);
            let text = text.replace("{}", &ip.to_string());
            assert!(log_text().contains(&text), "flood {i} hid line {j}");
        }
    }
    // The line about one source's limit: another source gets its own.
    let log = AcceptLog::new(Arc::new(LogLimiter::per_minute()));
    for _ in 0..500 {
        log.no_handshake(from(110, 1), Full::Source, 128);
    }
    log.no_handshake(from(110, 2), Full::Source, 128);
    let count = |ip: &str| log_text().matches(&format!("from {ip}: 128")).count();
    assert_eq!((count("198.51.110.1"), count("198.51.110.2")), (1, 1));
}
