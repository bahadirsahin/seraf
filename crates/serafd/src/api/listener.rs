//! Accepting connections: the connection budgets, the TLS handshake with its timeout, and
//! the connection type that hands the peer's certificate to the layers above.
//!
//! There are three limits, so that clients without credentials cannot use up what
//! authenticated runners need:
//! * handshakes in progress have their own large pool and no cap per source address,
//!   because many honest runners can sit behind one NAT address and start together. A
//!   connection holds a slot of it only until its handshake ends;
//! * established connections that presented no client certificate (they can only enroll, or
//!   carry a job token) have a small pool with a cap per source, and a short life. Once an
//!   issuer of job tokens is set up the pool is wider, because every job starts that way. A
//!   connection takes a place of it only after its handshake finished without a certificate,
//!   waits for one for a few seconds, keeping its place among the handshakes, and is dropped if
//!   there is none. A [`Seat`] on the connection says where it stands: it moves to the main cap
//!   when a job token on it is accepted (at most a fixed share of the main cap, so that
//!   certificate runners always keep the rest), and its life is extended once an `Enroll` call
//!   on it passed the enrollment rate limits. A moved connection ends when its token expires,
//!   and at the latest at the maximum age of a connection;
//! * connections with a client certificate that rustls verified use the main cap.
//!
//! Every connection is cut when the cycle ends, once the grace period has passed.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, Sleep, sleep, sleep_until, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::Stream;
use tokio_stream::wrappers::{ReceiverStream, WatchStream};
use tonic::transport::server::Connected;
use tracing::warn;

use super::door::Door;
use super::issuers::IssuerHub;
use super::ratelimit::{AcceptLog, LogLimiter};

/// What the layers know about the peer: its address and, if it presented one and rustls
/// verified it against the CAs, its certificate.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    /// The peer's address.
    pub addr: SocketAddr,
    /// The end-entity certificate, if the client sent one.
    pub client_cert: Option<CertificateDer<'static>>,
    /// Where a connection without a client certificate stands among the pools; `None` for a
    /// connection with one.
    pub seat: Option<Arc<Seat>>,
}

/// The sizes of a pool: all of it, and what one source may have.
#[derive(Clone, Copy, Debug)]
pub struct PoolSize {
    /// Most places over all sources.
    pub total: usize,
    /// Most places for one source.
    pub per_source: usize,
}

/// Why a [`Budget`] has no place for a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    /// The source has all the places that one source may have.
    Source,
    /// All places are taken, and the source has fewer than it may have.
    Pool,
}

/// A pool of places with a limit for each source: for established connections without a client
/// certificate, and for handshakes in progress. The first has two sizes: the narrow one while no
/// issuer of job tokens is set up, the wide one after.
#[derive(Debug)]
pub struct Budget {
    narrow: PoolSize,
    wide: PoolSize,
    used: Mutex<Used>,
    /// Told when a place is given back, for connections that wait for one.
    freed: Notify,
}

#[derive(Debug, Default)]
struct Used {
    total: usize,
    per_source: HashMap<IpAddr, usize>,
}

/// One place of a [`Budget`]; it is given back when dropped.
#[derive(Debug)]
pub struct BudgetSlot {
    budget: Arc<Budget>,
    source: IpAddr,
}

/// The address that a source is counted under: IPv4-mapped addresses as IPv4, and an
/// IPv6 address as its /56, the smallest block that a site is usually given.
pub(super) fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[7..].fill(0);
            IpAddr::from(octets)
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Budget {
    /// A budget with the sizes `narrow` and `wide`.
    #[must_use]
    pub fn new(narrow: PoolSize, wide: PoolSize) -> Arc<Self> {
        Arc::new(Self {
            narrow,
            wide,
            used: Mutex::new(Used::default()),
            freed: Notify::new(),
        })
    }

    /// Takes a place for a connection from `ip`, if the budget has one, by the wide sizes if
    /// `wide`.
    #[must_use]
    pub fn take(self: &Arc<Self>, ip: IpAddr, wide: bool) -> Option<BudgetSlot> {
        self.try_take(ip, wide).ok()
    }

    /// Takes a place like [`Self::take`], or says what is full.
    ///
    /// # Errors
    ///
    /// [`Full::Source`] if the source has all it may have, whether or not the pool is full too.
    pub fn try_take(self: &Arc<Self>, ip: IpAddr, wide: bool) -> Result<BudgetSlot, Full> {
        let size = if wide { self.wide } else { self.narrow };
        let source = source_of(ip);
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = used.per_source.get(&source).copied().unwrap_or(0);
        if mine >= size.per_source {
            return Err(Full::Source);
        }
        if used.total >= size.total {
            return Err(Full::Pool);
        }
        used.total += 1;
        used.per_source.insert(source, mine + 1);
        Ok(BudgetSlot {
            budget: Arc::clone(self),
            source,
        })
    }

    /// Takes a place like [`Self::take`], waiting up to `wait` for one to be given back. `wide`
    /// is asked again on every attempt. Ends with `None` when the time is over or `cut` fires.
    pub async fn wait_take(
        self: &Arc<Self>,
        ip: IpAddr,
        wide: impl Fn() -> bool,
        wait: Duration,
        cut: &mut watch::Receiver<bool>,
    ) -> Option<BudgetSlot> {
        let end = Instant::now() + wait;
        loop {
            // Armed before the attempt, so that a place given back in between is not missed.
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Some(slot) = self.take(ip, wide()) {
                return Some(slot);
            }
            tokio::select! {
                () = &mut freed => {}
                () = sleep_until(end) => return None,
                () = cut_fired(cut) => return None,
            }
        }
    }

    /// Places in use, for tests.
    #[must_use]
    pub fn in_use(&self) -> usize {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total
    }
}

/// Completes when the cycle is cut: the signal was sent, or its sender is gone.
async fn cut_fired(cut: &mut watch::Receiver<bool>) {
    loop {
        if *cut.borrow_and_update() || cut.changed().await.is_err() {
            return;
        }
    }
}

impl Drop for BudgetSlot {
    fn drop(&mut self) {
        {
            let mut used = self
                .budget
                .used
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            used.total = used.total.saturating_sub(1);
            if let Some(count) = used.per_source.get_mut(&self.source) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    used.per_source.remove(&self.source);
                }
            }
        }
        self.budget.freed.notify_waiters();
    }
}

/// How long a connection without a client certificate lives.
#[derive(Clone, Copy, Debug)]
pub struct SeatTimes {
    /// Until a job token is accepted or an `Enroll` call passed the rate limits.
    pub lifetime: Duration,
    /// Once an `Enroll` call on it passed both enrollment rate limits.
    pub enroll_lifetime: Duration,
    /// How long before its end a wait for keys is given up.
    pub key_margin: Duration,
    /// The longest a moved connection lives, whatever its token says.
    pub max_age: Duration,
}

/// When a connection ends that moved at `now`: when its token expires, in `token_life`, and at
/// the latest `max_age` after the connection's `start`.
#[must_use]
pub fn moved_end(start: Instant, now: Instant, token_life: Duration, max_age: Duration) -> Instant {
    // Capped first, so that a token with a far `exp` cannot overflow the clock.
    (now + token_life.min(max_age)).min(start + max_age)
}

#[derive(Debug)]
enum SeatState {
    /// In the small pool; `enrolled` once an `Enroll` call passed both rate limits.
    Small {
        /// Only held.
        _slot: BudgetSlot,
        enrolled: bool,
    },
    /// Moved to the main cap: no place in the small pool, and an end of its own.
    Moved {
        /// Only held: the share of the main cap that moved connections may use.
        _job: OwnedSemaphorePermit,
        /// Only held: the main cap itself.
        _main: OwnedSemaphorePermit,
        /// When the connection ends: its token's expiry, at most the maximum age. A later token
        /// on the connection does not change it.
        until: Instant,
    },
    /// The connection is gone.
    Closed,
}

/// Where a connection without a client certificate stands: in the small pool, moved to the main
/// cap, or closed. It is shared by the connection and by the requests on it. Places are given
/// back outside its lock, and it never takes another lock while holding its own.
#[derive(Debug)]
pub struct Seat {
    state: Mutex<SeatState>,
    main: Arc<Semaphore>,
    jobs: Arc<Semaphore>,
    source: IpAddr,
    start: Instant,
    times: SeatTimes,
}

impl Seat {
    /// A seat that holds `slot` of the small pool. `main` is the pool that it may move to, and
    /// `jobs` limits how many seats may be moved there at once: a moved seat holds a permit of
    /// each.
    #[must_use]
    pub fn new(
        slot: BudgetSlot,
        main: Arc<Semaphore>,
        jobs: Arc<Semaphore>,
        times: SeatTimes,
    ) -> Arc<Self> {
        Arc::new(Self {
            source: slot.source,
            state: Mutex::new(SeatState::Small {
                _slot: slot,
                enrolled: false,
            }),
            main,
            jobs,
            start: Instant::now(),
            times,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SeatState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Moves the connection to the main cap, if the share of it that moved connections may use
    /// and the cap itself both have a free permit and the connection is still in the small pool:
    /// the small place is given back at once. With no free permit it stays where it is.
    /// `token_life` is what is left of the accepted token; the connection ends then, at most at
    /// the maximum age. A connection that is moved already keeps its end. Returns whether the
    /// connection is moved now. Never waits.
    pub fn promote(&self, token_life: Duration) -> bool {
        match &*self.lock() {
            SeatState::Moved { .. } => return true,
            SeatState::Closed => return false,
            SeatState::Small { .. } => {}
        }
        // Always in this order, and only tried: a moved connection never waits, and never holds
        // more than its share of the main cap, so a runner with a certificate that waits for a
        // permit is not kept waiting by jobs. A permit that was taken and is not needed goes back
        // when it is dropped, with no lock held.
        let Ok(job) = Arc::clone(&self.jobs).try_acquire_owned() else {
            return false;
        };
        let Ok(main) = Arc::clone(&self.main).try_acquire_owned() else {
            return false;
        };
        let moved = SeatState::Moved {
            _job: job,
            _main: main,
            until: moved_end(self.start, Instant::now(), token_life, self.times.max_age),
        };
        let (given_back, now_moved) = {
            let mut state = self.lock();
            if matches!(&*state, SeatState::Small { .. }) {
                (std::mem::replace(&mut *state, moved), true)
            } else {
                // Closed or moved in between: the permits just taken go back.
                let moved_already = matches!(&*state, SeatState::Moved { .. });
                (moved, moved_already)
            }
        };
        // The small place (or the unused permits) go back outside the lock.
        drop(given_back);
        now_moved
    }

    /// Notes that an `Enroll` call on the connection passed both enrollment rate limits.
    pub fn mark_enrolling(&self) {
        if let SeatState::Small { enrolled, .. } = &mut *self.lock() {
            *enrolled = true;
        }
    }

    /// Ends the seat: every place it holds is given back. Idempotent.
    pub fn close(&self) {
        let given_back = std::mem::replace(&mut *self.lock(), SeatState::Closed);
        drop(given_back);
    }

    /// The source to count a wait of this connection under, while it is in the small pool; `None`
    /// once it moved (or closed).
    #[must_use]
    pub fn unmoved_source(&self) -> Option<IpAddr> {
        matches!(&*self.lock(), SeatState::Small { .. }).then_some(self.source)
    }

    /// Whether the connection has moved to the main cap.
    #[must_use]
    pub fn is_moved(&self) -> bool {
        matches!(&*self.lock(), SeatState::Moved { .. })
    }

    /// When the connection ends, as it stands now. It can change: an `Enroll` call that passed
    /// the rate limits makes it later, a move gives it the token's end.
    #[must_use]
    pub fn end(&self) -> Instant {
        match &*self.lock() {
            SeatState::Moved { until, .. } => *until,
            SeatState::Small { enrolled, .. } => {
                self.start
                    + if *enrolled {
                        self.times.enroll_lifetime
                    } else {
                        self.times.lifetime
                    }
            }
            SeatState::Closed => self.start,
        }
    }

    /// When a wait for keys has to be given up: shortly before the connection ends. `None` if the
    /// connection moved, so that the wait is not limited by it.
    #[must_use]
    pub fn key_wait_end(&self) -> Option<Instant> {
        self.unmoved_source().map(|_| {
            self.end()
                .checked_sub(self.times.key_margin)
                .unwrap_or(self.start)
        })
    }
}

/// An established TLS connection. Its place is given back when it is dropped.
pub struct TlsConn {
    io: TlsStream<TcpStream>,
    info: PeerInfo,
    /// A permit of the main cap, for a connection with a certificate. Only held. A connection
    /// without one holds its place in `info.seat`.
    _permit: Option<OwnedSemaphorePermit>,
    /// When a connection without a certificate has to end: follows `info.seat`.
    deadline: Option<Pin<Box<Sleep>>>,
    /// Fires when the cycle ends and the grace period is over.
    cut: WatchStream<bool>,
    cut_now: bool,
}

impl TlsConn {
    /// Fails if the connection has to end now. Registers the waker for both reasons.
    fn alive(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if let (Some(timer), Some(seat)) = (self.deadline.as_mut(), self.info.seat.as_ref()) {
            loop {
                // The end moves with the seat: an `Enroll` call makes it later, a move gives it
                // the token's end, which can be earlier or later than the timer's.
                let end = seat.end();
                if timer.deadline() != end {
                    timer.as_mut().reset(end);
                }
                if timer.as_mut().poll(cx).is_pending() {
                    break;
                }
                // Fired. If the end moved meanwhile, go round again with the new one.
                if seat.end() == timer.deadline() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "a connection without a client certificate was open for too long",
                    ));
                }
            }
        }
        // The sender sends once, or is dropped: either ends the connection.
        if !self.cut_now && Pin::new(&mut self.cut).poll_next(cx).is_ready() {
            self.cut_now = true;
        }
        if self.cut_now {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the runner API was closed",
            ));
        }
        Ok(())
    }
}

impl Drop for TlsConn {
    fn drop(&mut self) {
        // Requests that are still served hold the seat too: it is closed here, so that the
        // places are back when the connection is.
        if let Some(seat) = &self.info.seat {
            seat.close();
        }
    }
}

impl Connected for TlsConn {
    type ConnectInfo = PeerInfo;

    fn connect_info(&self) -> PeerInfo {
        self.info.clone()
    }
}

impl AsyncRead for TlsConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.alive(cx)?;
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.alive(cx)?;
        Pin::new(&mut this.io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.alive(cx)?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// The connection limits.
#[derive(Clone, Copy, Debug)]
pub struct AcceptLimits {
    /// Most connections with a verified client certificate at once.
    pub max_connections: usize,
    /// Most handshakes in progress at once: over all sources, and for one source.
    pub handshakes: PoolSize,
    /// The pool of connections without a client certificate while no issuer is set up.
    pub unverified: PoolSize,
    /// The same once an issuer is set up.
    pub unverified_with_issuer: PoolSize,
    /// How long a connection waits for a place in that pool.
    pub unverified_wait: Duration,
    /// Most moved job connections at once: their share of `max_connections`.
    pub max_moved_jobs: usize,
    /// How long a client has to finish the TLS handshake.
    pub handshake_timeout: Duration,
    /// How long a connection without a client certificate may stay open, and how much more
    /// after an `Enroll` call that passed the rate limits.
    pub times: SeatTimes,
}

/// The stream of connections that tonic serves.
pub type Incoming = ReceiverStream<io::Result<TlsConn>>;

/// Starts accepting on `listener`. Aborting the returned task closes the port.
///
/// A connection gets a handshake slot before its handshake and is shed at once if there is
/// none, or if its source has all that one source may have. When the handshake is over the slot
/// is given back: a connection with a verified certificate takes a permit of the main cap
/// (waiting for one for as long as the handshake timeout); one without waits for a place of the
/// small pool for as long as `unverified_wait`, keeping its handshake slot, and is dropped if
/// there is none. The pool is the wide one once `issuers` has an issuer set up. While `door`
/// is closed nothing is accepted (one connection that the system handed over already is held
/// until it opens), and closing it waits for the handshakes and the small pool. When `cut`
/// fires, or its sender is dropped, the open connections fail their next read or write and the
/// waits for a place end, so nothing of the cycle outlives its grace period.
pub fn spawn_accept(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    limits: AcceptLimits,
    cut: &watch::Receiver<bool>,
    log: Arc<LogLimiter>,
    issuers: Option<Arc<IssuerHub>>,
    door: Arc<Door>,
) -> (JoinHandle<()>, Incoming) {
    let (tx, rx) = mpsc::channel(limits.max_connections.max(1));
    let main = Arc::new(Semaphore::new(limits.max_connections.max(1)));
    let jobs = Arc::new(Semaphore::new(limits.max_moved_jobs));
    let handshakes = Budget::new(limits.handshakes, limits.handshakes);
    let log = Arc::new(AcceptLog::new(log));
    let budget = Budget::new(limits.unverified, limits.unverified_with_issuer);
    door.wait_for(&handshakes);
    door.wait_for(&budget);
    let cut = cut.clone();
    #[cfg(test)]
    let server = listener.local_addr().ok();
    let task = tokio::spawn(async move {
        loop {
            let (tcp, addr) = match accept_while_open(&listener, &door).await {
                Ok(accepted) => accepted,
                Err(e) => {
                    warn!("cannot accept a connection: {e}");
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let handshake_slot = match take_while_open(&door, &handshakes, addr.ip()).await {
                Ok(slot) => slot,
                Err(full) => {
                    log.no_handshake(addr.ip(), full, limits.handshakes.per_source);
                    continue;
                }
            };
            let (acceptor, tx, main, jobs, budget, log, mut cut, issuers) = (
                acceptor.clone(),
                tx.clone(),
                Arc::clone(&main),
                Arc::clone(&jobs),
                Arc::clone(&budget),
                Arc::clone(&log),
                cut.clone(),
                issuers.clone(),
            );
            tokio::spawn(async move {
                let _ = tcp.set_nodelay(true);
                match timeout(limits.handshake_timeout, acceptor.accept(tcp)).await {
                    Ok(Ok(io)) => {
                        let client_cert = io
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|chain| chain.first())
                            .map(|cert| cert.clone().into_owned());
                        let Some(placed) = place(
                            addr.ip(),
                            client_cert.is_some(),
                            &main,
                            &jobs,
                            &budget,
                            issuers.as_deref(),
                            &limits,
                            &mut cut,
                            &log,
                        )
                        .await
                        else {
                            return;
                        };
                        let Placed { permit, seat } = placed;
                        #[cfg(test)]
                        if let (Some(server), Some(seat)) = (server, &seat) {
                            tap::offer(server, seat);
                        }
                        let deadline = seat
                            .as_ref()
                            .map(|seat| Box::pin(sleep_until(seat.end())));
                        drop(handshake_slot);
                        let conn = TlsConn {
                            io,
                            info: PeerInfo {
                                addr,
                                client_cert,
                                seat,
                            },
                            _permit: permit,
                            deadline,
                            cut: WatchStream::from_changes(cut),
                            cut_now: false,
                        };
                        let _ = tx.send(Ok(conn)).await;
                    }
                    Ok(Err(e)) => log.other(&format_args!(
                        "TLS handshake from {addr} failed: {}",
                        cause(&e)
                    )),
                    Err(_) => log.other(&format_args!(
                        "TLS handshake from {addr} failed: no complete handshake within {} s: the client is too slow or is not speaking TLS",
                        limits.handshake_timeout.as_secs()
                    )),
                }
            });
        }
    });
    (task, ReceiverStream::new(rx))
}

/// The next connection, taken from the system only while the door is open.
async fn accept_while_open(
    listener: &TcpListener,
    door: &Door,
) -> io::Result<(TcpStream, SocketAddr)> {
    loop {
        door.opened().await;
        tokio::select! {
            biased;
            () = door.closed() => {}
            accepted = listener.accept() => return accepted,
        }
    }
}

/// A handshake slot for a connection from `ip`, taken only while the door is open: one that was
/// accepted just as the door closed waits here.
pub(super) async fn take_while_open(
    door: &Door,
    handshakes: &Arc<Budget>,
    ip: IpAddr,
) -> Result<BudgetSlot, Full> {
    loop {
        if let Some(taken) = door.admit(|| handshakes.try_take(ip, false)) {
            return taken;
        }
        door.opened().await;
    }
}

/// What a connection holds once its handshake is over: a permit of the main cap if it has a
/// client certificate, a seat in the small pool if it has none.
pub(super) struct Placed {
    permit: Option<OwnedSemaphorePermit>,
    seat: Option<Arc<Seat>>,
}

/// Finds the place of a connection whose handshake is over, and says in the log if there is none:
/// a connection with a client certificate waits for a permit of the main cap for as long as the
/// handshake timeout, one without waits for a place of the small pool for `unverified_wait`. A
/// cut ends either wait. Nothing is sent on the connection meanwhile: the server's first bytes
/// tell the client that it has a place.
#[allow(clippy::too_many_arguments)]
pub(super) async fn place(
    from: IpAddr,
    has_certificate: bool,
    main: &Arc<Semaphore>,
    jobs: &Arc<Semaphore>,
    budget: &Arc<Budget>,
    issuers: Option<&IssuerHub>,
    limits: &AcceptLimits,
    cut: &mut watch::Receiver<bool>,
    log: &AcceptLog,
) -> Option<Placed> {
    if has_certificate {
        let wait = timeout(limits.handshake_timeout, Arc::clone(main).acquire_owned());
        let permit = tokio::select! {
            got = wait => got.ok().and_then(Result::ok),
            () = cut_fired(cut) => None,
        };
        let Some(permit) = permit else {
            log.no_permit(from);
            return None;
        };
        return Some(Placed {
            permit: Some(permit),
            seat: None,
        });
    }
    let wide = || issuers.is_some_and(IssuerHub::any_set_up);
    let waited = budget
        .wait_take(from, wide, limits.unverified_wait, cut)
        .await;
    let Some(slot) = waited else {
        log.no_place(from, limits.unverified_wait);
        return None;
    };
    Some(Placed {
        permit: None,
        seat: Some(Seat::new(
            slot,
            Arc::clone(main),
            Arc::clone(jobs),
            limits.times,
        )),
    })
}

/// What to tell an operator about a handshake that failed (catalogue L8).
fn cause(err: &io::Error) -> &'static str {
    match err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(_)) => {
            "the client certificate was refused (see the line above): check the client's configuration"
        }
        Some(rustls::Error::PeerIncompatible(_) | rustls::Error::NoCertificatesPresented) => {
            "no TLS 1.3 or no common algorithm: upgrade the client"
        }
        Some(_) => {
            "the client broke the TLS protocol or sent a bad certificate: check the client's configuration"
        }
        None => "the connection ended during the handshake: nothing to do unless it repeats",
    }
}

/// A hook for tests: it lets a test hold the seat of a connection the way a request that is still
/// running does, after the connection itself is gone.
#[cfg(test)]
pub(super) mod tap {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex, PoisonError};

    use super::Seat;

    type Taken = Vec<(SocketAddr, Option<Arc<Seat>>)>;

    static WATCHED: Mutex<Taken> = Mutex::new(Vec::new());

    /// Starts collecting the seats of the listener at `server`.
    pub(in crate::api) fn watch(server: SocketAddr) {
        WATCHED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((server, None));
    }

    /// Offered by the listener at `server` for each seat it makes.
    pub(super) fn offer(server: SocketAddr, seat: &Arc<Seat>) {
        let mut watched = WATCHED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = watched.iter_mut().find(|(addr, _)| *addr == server) {
            entry.1.get_or_insert_with(|| Arc::clone(seat));
        }
    }

    /// The first seat that the listener at `server` made, once there is one (and forgets the
    /// listener).
    pub(in crate::api) fn take(server: SocketAddr) -> Option<Arc<Seat>> {
        let mut watched = WATCHED.lock().unwrap_or_else(PoisonError::into_inner);
        let at = watched.iter().position(|(addr, _)| *addr == server)?;
        watched[at].1.is_some().then(|| watched.remove(at).1)?
    }
}
