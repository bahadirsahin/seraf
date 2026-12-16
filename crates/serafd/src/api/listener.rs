//! Accepting connections: the connection budgets, the TLS handshake with its timeout, and
//! the connection type that hands the peer's certificate to the layers above.
//!
//! There are three limits, so that clients without credentials cannot use up what
//! authenticated runners need:
//! * handshakes in progress have their own large pool and no cap per source address,
//!   because many honest runners can sit behind one NAT address and start together. A
//!   connection holds a slot of it only until its handshake ends;
//! * established connections that presented no client certificate (they can only enroll)
//!   have a small pool with a cap per source, and a short life. A connection takes a slot
//!   of it only after its handshake finished without a certificate, and is dropped if
//!   there is none;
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
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Sleep, sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::Stream;
use tokio_stream::wrappers::{ReceiverStream, WatchStream};
use tonic::transport::server::Connected;
use tracing::warn;

use super::ratelimit::LogLimiter;

/// What the layers know about the peer: its address and, if it presented one and rustls
/// verified it against the CAs, its certificate.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    /// The peer's address.
    pub addr: SocketAddr,
    /// The end-entity certificate, if the client sent one.
    pub client_cert: Option<CertificateDer<'static>>,
}

/// The pool for established connections without a client certificate.
#[derive(Debug)]
pub struct Budget {
    max_total: usize,
    max_per_source: usize,
    used: Mutex<Used>,
}

#[derive(Debug, Default)]
struct Used {
    total: usize,
    per_source: HashMap<IpAddr, usize>,
}

/// One slot of a [`Budget`]; it is given back when dropped.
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
    /// A budget of `max_total` slots, at most `max_per_source` of them for one source.
    #[must_use]
    pub fn new(max_total: usize, max_per_source: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_source,
            used: Mutex::new(Used::default()),
        })
    }

    /// Takes a slot for a connection from `ip`, if the budget has one.
    #[must_use]
    pub fn take(self: &Arc<Self>, ip: IpAddr) -> Option<BudgetSlot> {
        let source = source_of(ip);
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = used.per_source.get(&source).copied().unwrap_or(0);
        if used.total >= self.max_total || mine >= self.max_per_source {
            return None;
        }
        used.total += 1;
        used.per_source.insert(source, mine + 1);
        Some(BudgetSlot {
            budget: Arc::clone(self),
            source,
        })
    }

    /// Slots in use, for tests.
    #[must_use]
    pub fn in_use(&self) -> usize {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total
    }
}

impl Drop for BudgetSlot {
    fn drop(&mut self) {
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
}

/// An established TLS connection. Its slot is given back when it is dropped.
pub struct TlsConn {
    io: TlsStream<TcpStream>,
    info: PeerInfo,
    /// A permit of the main cap, or a slot of the budget for connections without a
    /// certificate. Only held.
    _slot: Box<dyn std::any::Any + Send>,
    /// When a connection without a certificate has to end.
    deadline: Option<Pin<Box<Sleep>>>,
    /// Fires when the cycle ends and the grace period is over.
    cut: WatchStream<bool>,
    cut_now: bool,
}

impl TlsConn {
    /// Fails if the connection has to end now. Registers the waker for both reasons.
    fn alive(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Some(deadline) = self.deadline.as_mut()
            && deadline.as_mut().poll(cx).is_ready()
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "a connection without a client certificate was open for too long",
            ));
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
    /// Most handshakes in progress at once, over all sources.
    pub max_handshakes: usize,
    /// Most established connections at once that have no client certificate.
    pub max_unverified: usize,
    /// Most of those from one source (an IPv4 address or an IPv6 /56).
    pub max_unverified_per_source: usize,
    /// How long a client has to finish the TLS handshake.
    pub handshake_timeout: Duration,
    /// How long a connection without a client certificate may stay open.
    pub unverified_lifetime: Duration,
}

/// The stream of connections that tonic serves.
pub type Incoming = ReceiverStream<io::Result<TlsConn>>;

/// Starts accepting on `listener`. Aborting the returned task closes the port.
///
/// A connection gets a handshake slot before its handshake and is shed at once if there is
/// none. When the handshake is over the slot is given back: a connection with a verified
/// certificate takes a permit of the main cap (waiting for one for as long as the
/// handshake timeout); one without takes a slot of the small pool, or is dropped. When
/// `cut` fires, or its sender is dropped, the open connections fail their next read or
/// write, so nothing of the cycle outlives its grace period.
pub fn spawn_accept(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    limits: AcceptLimits,
    cut: &watch::Receiver<bool>,
    log: Arc<LogLimiter>,
) -> (JoinHandle<()>, Incoming) {
    let (tx, rx) = mpsc::channel(limits.max_connections.max(1));
    let main = Arc::new(Semaphore::new(limits.max_connections.max(1)));
    let handshakes = Arc::new(Semaphore::new(limits.max_handshakes.max(1)));
    let budget = Budget::new(limits.max_unverified, limits.max_unverified_per_source);
    let cut = cut.clone();
    let task = tokio::spawn(async move {
        loop {
            let (tcp, addr) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    warn!("cannot accept a connection: {e}");
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(handshake_slot) = Arc::clone(&handshakes).try_acquire_owned() else {
                log.info(&format_args!(
                    "refused a connection from {}: too many handshakes are in progress",
                    addr.ip()
                ));
                continue;
            };
            let (acceptor, tx, main, budget, log, cut) = (
                acceptor.clone(),
                tx.clone(),
                Arc::clone(&main),
                Arc::clone(&budget),
                Arc::clone(&log),
                cut.clone(),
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
                        let (held, deadline): (Box<dyn std::any::Any + Send>, _) =
                            if client_cert.is_some() {
                                let wait = timeout(limits.handshake_timeout, main.acquire_owned());
                                let Ok(Ok(permit)) = wait.await else {
                                    log.info(&format_args!(
                                        "dropped a connection from {}: no free slot among the connections with a client certificate",
                                        addr.ip()
                                    ));
                                    return;
                                };
                                (Box::new(permit), None)
                            } else {
                                let Some(slot) = budget.take(addr.ip()) else {
                                    log.info(&format_args!(
                                        "dropped a connection from {}: too many connections from there have no client certificate",
                                        addr.ip()
                                    ));
                                    return;
                                };
                                (
                                    Box::new(slot),
                                    Some(Box::pin(sleep(limits.unverified_lifetime))),
                                )
                            };
                        drop(handshake_slot);
                        let conn = TlsConn {
                            io,
                            info: PeerInfo { addr, client_cert },
                            _slot: held,
                            deadline,
                            cut: WatchStream::from_changes(cut),
                            cut_now: false,
                        };
                        let _ = tx.send(Ok(conn)).await;
                    }
                    Ok(Err(e)) => log.info(&format_args!(
                        "TLS handshake from {addr} failed: {}",
                        cause(&e)
                    )),
                    Err(_) => log.info(&format_args!(
                        "TLS handshake from {addr} failed: no complete handshake within {} s: the client is too slow or is not speaking TLS",
                        limits.handshake_timeout.as_secs()
                    )),
                }
            });
        }
    });
    (task, ReceiverStream::new(rx))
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
