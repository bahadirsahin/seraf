//! The expiry webhook (ADR 0024): signed JSON messages for expiry reminders and expiry notices,
//! sent to one configured URL.
//!
//! - [`address`]: the URL rules and the address checks (SSRF);
//! - [`client`]: the HTTP/1.1 client with rustls;
//! - [`sign`]: Standard Webhooks signatures;
//! - [`payload`]: the message body;
//! - [`Service`]: signs and sends one message, sends the test message, and keeps the 10-second
//!   limit of the test;
//! - [`WebhookSink`]: the [`crate::notify::Sink`] that delivers what the scheduler recorded,
//!   with retries.
//!
//! No secret value, signing secret, URL path or query appears in a log line, an audit entry or
//! an error: a log line names the host (`scheme://host[:port]`) and a fixed reason code.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use seraf_store::{
    AccessError, Acting, Attempt, AttemptOutcome, PendingNotice, SealState, Store, StoreError,
    random_event_id,
};
use tracing::{debug, info, warn};

use crate::notify::{Sink, Stop};

pub mod address;
pub mod client;
pub mod commands;
pub mod payload;
pub mod sign;

#[cfg(test)]
mod tests;

use client::{Client, Prepared, Reason, Reply, SendError};
use payload::Event;

/// The shortest time between two test messages.
pub const TEST_INTERVAL: Duration = Duration::from_secs(10);
/// How long `webhook test` waits for the answer of its worker thread.
pub const TEST_WAIT: Duration = Duration::from_secs(20);
/// How many notices one tick delivers at most.
pub const BATCH: u32 = 50;
/// The waits before retries 1 to 5, in seconds: 1 minute, 5 minutes, 30 minutes, 2 hours and
/// 6 hours. A sixth failed attempt gives up.
pub const BACKOFF_SECS: [i64; 5] = [60, 300, 1800, 7200, 21_600];
/// `Retry-After` is honoured between these bounds, in seconds.
pub const RETRY_AFTER_MIN: u64 = 60;
/// See [`RETRY_AFTER_MIN`].
pub const RETRY_AFTER_MAX: u64 = 21_600;

/// When to try again after attempt number `attempts` (1 for the first) failed at `now`, or
/// `None` to give up. `jitter` is in `[0, 1)` and spreads the wait by ±10 %. A `Retry-After`
/// from the receiver replaces the wait, clamped to 1 minute to 6 hours, and is not jittered.
#[must_use]
pub fn retry_at(attempts: u32, retry_after: Option<u64>, jitter: f64, now: i64) -> Option<i64> {
    let index = usize::try_from(attempts.checked_sub(1)?).ok()?;
    let base = *BACKOFF_SECS.get(index)?;
    let wait = match retry_after {
        Some(secs) => i64::try_from(secs.clamp(RETRY_AFTER_MIN, RETRY_AFTER_MAX)).ok()?,
        #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
        None => ((base as f64) * (0.9 + 0.2 * jitter.clamp(0.0, 1.0))).round() as i64,
    };
    Some(now.saturating_add(wait))
}

fn random_jitter() -> f64 {
    let mut bytes = [0_u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        return 0.5;
    }
    f64::from(u32::from_be_bytes(bytes)) / (f64::from(u32::MAX) + 1.0)
}

fn system_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// What one send did: where it went, and the answer or the failure.
#[derive(Debug)]
pub struct Sent {
    /// `scheme://host[:port]`: all of the URL that is logged.
    pub origin: String,
    /// The host as written, for the refusal texts.
    pub host: String,
    /// What the receiver answered, or why nothing was delivered.
    pub outcome: Result<Reply, SendError>,
}

impl Sent {
    /// The reason it was not delivered, if it was not.
    #[must_use]
    pub fn failure(&self) -> Option<Reason> {
        match &self.outcome {
            Ok(reply) => reply.result().err(),
            Err(e) => Some(e.reason),
        }
    }

    /// The HTTP status of the answer, if there was one.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        self.outcome.as_ref().ok().map(|r| r.status)
    }

    /// The sentence for the log, the test answer and the next step.
    #[must_use]
    pub fn describe(&self) -> String {
        match self.failure() {
            None => format!(
                "delivered to {} (HTTP {})",
                self.origin,
                self.status().unwrap_or(0)
            ),
            Some(reason) => failure_text(
                reason,
                self.status(),
                self.outcome.as_ref().err().and_then(|e| e.blocked),
                &self.host,
                &self.origin,
            ),
        }
    }

    /// What the store records for this attempt. `retry` computes the next time from the
    /// receiver's `Retry-After`; `None` gives up.
    fn attempt(&self, retry: impl FnOnce(Option<u64>) -> Option<i64>) -> Attempt {
        match &self.outcome {
            Ok(reply) => match reply.result() {
                Ok(()) => Attempt {
                    outcome: AttemptOutcome::Delivered,
                    http_status: Some(reply.status),
                    error: None,
                    retry_at: None,
                },
                Err(reason) => Attempt {
                    outcome: AttemptOutcome::Failed,
                    http_status: Some(reply.status),
                    error: Some(reason.code()),
                    retry_at: retry(reply.retry_after),
                },
            },
            Err(e) => Attempt {
                outcome: if e.reason == Reason::Blocked {
                    AttemptOutcome::Blocked
                } else {
                    AttemptOutcome::Failed
                },
                http_status: None,
                error: Some(e.reason.code()),
                retry_at: retry(None),
            },
        }
    }
}

/// What a failed send says, and what to do next.
#[must_use]
pub fn failure_text(
    reason: Reason,
    status: Option<u16>,
    blocked: Option<address::Blocked>,
    host: &str,
    origin: &str,
) -> String {
    let status = status.map_or_else(String::new, |s| s.to_string());
    match reason {
        Reason::Blocked => blocked.map_or_else(
            || "Webhook not sent: the address is not allowed: set another receiver with `serafd webhook set` and type the URL.".to_owned(),
            |b| b.message(host),
        ),
        Reason::Redirect => format!(
            "Webhook not delivered: the receiver answered HTTP {status}, and redirects are not followed. Set the final URL in Settings or with `serafd webhook set` and type the URL."
        ),
        Reason::HttpStatus => format!(
            "Webhook not delivered: {origin} answered HTTP {status}. Check what the receiver expects (its log shows why), then run `serafd webhook test`."
        ),
        Reason::DnsFailed => format!(
            "Webhook not sent: the name {host} did not resolve. Check the host name in the URL and the container's DNS, then run `serafd webhook test`."
        ),
        Reason::ConnectFailed => format!(
            "Webhook not delivered: nothing accepted a connection at {origin}. Check that the receiver is up and that the container may open TCP connections to it, then run `serafd webhook test`."
        ),
        Reason::Timeout => format!(
            "Webhook not delivered: {origin} did not answer in time. Check the receiver and the network, then run `serafd webhook test`."
        ),
        Reason::TlsFailed => format!(
            "Webhook not delivered: the TLS handshake with {origin} failed. The receiver needs a certificate from a public CA for {host}; for an internal receiver use plain http:// with `serafd webhook set --allow-internal` and type the URL."
        ),
        Reason::BadResponse => format!(
            "Webhook not delivered: {origin} did not answer like an HTTP server (or its answer was too large). Check the URL, then run `serafd webhook test`."
        ),
        Reason::UrlInvalid => "Webhook not sent: the stored URL does not pass the URL rules. Set it again with `serafd webhook set` and type the URL.".to_owned(),
        Reason::Internal => "Webhook not sent: serafd could not build the request. See the serafd log, then run `serafd webhook test`.".to_owned(),
    }
}

/// Why a webhook message could not even be tried.
#[derive(Debug)]
pub enum Unavailable {
    /// No webhook is set.
    NotConfigured,
    /// The store is sealed.
    Sealed,
    /// The store failed.
    Store(StoreError),
}

/// What a test message did, or why none was sent.
#[derive(Debug)]
pub enum TestOutcome {
    /// The answer, or the failure: `message` says which and what to do next.
    Done {
        /// Whether the receiver accepted it.
        delivered: bool,
        /// The sentence to show.
        message: String,
        /// Why it failed, as an underscore code ([`client::Reason::code`]); `None` after
        /// a delivery.
        reason: Option<&'static str>,
        /// The HTTP status of the answer, if the receiver answered.
        http: Option<u16>,
    },
    /// The last test was less than ten seconds ago.
    TooSoon {
        /// Seconds to wait.
        wait_secs: u64,
    },
    /// Nothing was sent.
    Unavailable(Unavailable),
}

/// Signs and sends webhook messages. One per daemon, shared by the scheduler and the control
/// socket.
pub struct Service {
    client: Client,
    last_test: Mutex<Option<Instant>>,
    test_wait: Duration,
    clock: Box<dyn Fn() -> i64 + Send + Sync>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Service")
    }
}

impl Service {
    /// The daemon's service: the system resolver and the public web roots.
    ///
    /// # Errors
    ///
    /// If rustls refuses its configuration.
    pub fn new() -> Result<Self, rustls::Error> {
        Ok(Self {
            client: Client::new()?,
            last_test: Mutex::new(None),
            test_wait: TEST_WAIT,
            clock: Box::new(system_now),
        })
    }

    /// A service for tests: a given resolver, timeouts, one more trusted root, loopback
    /// reachable and a clock the test reads. Only in test builds.
    #[cfg(test)]
    pub(crate) fn for_tests(
        resolver: Arc<dyn address::Resolver>,
        limits: client::Limits,
        extra_root: Option<rustls_pki_types::CertificateDer<'static>>,
        clock: impl Fn() -> i64 + Send + Sync + 'static,
    ) -> Result<Self, rustls::Error> {
        Ok(Self {
            client: Client::for_tests(resolver, limits, extra_root)?,
            last_test: Mutex::new(None),
            test_wait: TEST_WAIT,
            clock: Box::new(clock),
        })
    }

    /// Shortens the wait of [`Service::test`]. Only in test builds.
    #[cfg(test)]
    pub(crate) fn with_test_wait(mut self, wait: Duration) -> Self {
        self.test_wait = wait;
        self
    }

    /// The time stamped on messages: serafd's clock, Unix seconds.
    #[must_use]
    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    /// Signs and sends one message with the stored URL and secret. The secret is used to sign
    /// and dropped (zeroized) before the network wait.
    ///
    /// # Errors
    ///
    /// [`Unavailable`] if there is no webhook or the store cannot be read.
    pub fn send_message(
        &self,
        store: &Store,
        event_id: &str,
        body: Vec<u8>,
        now: i64,
    ) -> Result<Sent, Unavailable> {
        let material = match store.webhook_signing_material() {
            Ok(Some(m)) => m,
            Ok(None) => return Err(Unavailable::NotConfigured),
            Err(StoreError::Sealed | StoreError::NotInitialized) => {
                return Err(Unavailable::Sealed);
            }
            Err(e) => return Err(Unavailable::Store(e)),
        };
        let Ok(target) = address::parse(&material.url, material.allow_internal) else {
            return Ok(Sent {
                origin: "(invalid URL)".to_owned(),
                host: String::new(),
                outcome: Err(Reason::UrlInvalid.into()),
            });
        };
        let (origin, host) = (target.origin(), target.host.text());
        let Some(signature) = sign::signature(&*material.secret, event_id, now, &body) else {
            return Ok(Sent {
                origin,
                host,
                outcome: Err(Reason::Internal.into()),
            });
        };
        let prepared = Prepared {
            allow_internal: material.allow_internal,
            headers: vec![
                ("content-type", "application/json".to_owned()),
                ("user-agent", format!("seraf/{}", env!("CARGO_PKG_VERSION"))),
                ("webhook-id", event_id.to_owned()),
                ("webhook-timestamp", now.to_string()),
                ("webhook-signature", signature),
                ("seraf-key-id", material.key_id.clone()),
                ("connection", "close".to_owned()),
            ],
            target,
            body,
        };
        // The secret and the stored URL are zeroized here, before the wait on the network.
        drop(material);
        let outcome = Self::block_on(self.client.send(&prepared));
        Ok(Sent {
            origin,
            host,
            outcome,
        })
    }

    /// Runs a future on a runtime of its own: the scheduler and the control socket are plain
    /// threads, and a slow receiver must not hold up anything else.
    fn block_on<F: std::future::Future<Output = Result<Reply, SendError>>>(
        future: F,
    ) -> Result<Reply, SendError> {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return Err(Reason::Internal.into());
        };
        let result = runtime.block_on(future);
        // Dropping a runtime waits for its blocking tasks, and `getaddrinfo` runs as one: a
        // resolver that never answers would hold this thread long past every deadline.
        // The stuck call is left to finish alone.
        runtime.shutdown_background();
        result
    }

    /// Sends a `webhook.test` message at once, at most once every ten seconds, records it in
    /// the history and the audit log for the actor (with the UI's audit detail, if `acting`
    /// carries one), and says what happened and what to do next.
    /// A switched-off webhook can be tested too.
    ///
    /// The message is sent by a worker thread; this waits at most [`TEST_WAIT`] for it, so a
    /// receiver or a name server that does not answer cannot hold the control socket.
    pub fn test<'a>(
        self: &Arc<Self>,
        store: &Arc<Store>,
        acting: impl Into<Acting<'a>>,
    ) -> TestOutcome {
        {
            let mut last = self
                .last_test
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(at) = *last {
                let since = at.elapsed();
                if since < TEST_INTERVAL {
                    return TestOutcome::TooSoon {
                        wait_secs: TEST_INTERVAL.saturating_sub(since).as_secs() + 1,
                    };
                }
            }
            *last = Some(Instant::now());
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let acting: Acting<'static> = acting.into().into_owned();
        let (service, store) = (Arc::clone(self), Arc::clone(store));
        let spawned = std::thread::Builder::new()
            .name("webhook-test".into())
            .spawn(move || {
                let _ = tx.send(service.run_test(&store, acting));
            });
        if spawned.is_err() {
            return TestOutcome::Done {
                delivered: false,
                reason: Some(Reason::Internal.code()),
                http: None,
                message: "Webhook not sent: serafd could not start a worker for the test. See the serafd log, then run `serafd webhook test` again.".to_owned(),
            };
        }
        rx.recv_timeout(self.test_wait).unwrap_or_else(|_| TestOutcome::Done {
            delivered: false,
            reason: Some(Reason::Timeout.code()),
            http: None,
            message: format!(
                "Webhook test timed out after {} seconds: the receiver or the name server did not answer. The attempt may still finish and then shows in `serafd webhook show`; check the receiver and the container's DNS and network, then run `serafd webhook test` again.",
                self.test_wait.as_secs()
            ),
        })
    }

    /// The test message itself, on the worker thread.
    fn run_test(&self, store: &Store, acting: Acting<'_>) -> TestOutcome {
        let Ok(event_id) = random_event_id() else {
            return TestOutcome::Unavailable(Unavailable::Store(StoreError::Random));
        };
        let now = self.now();
        let body = payload::body(Event::Test, now);
        let sent = match self.send_message(store, &event_id, body, now) {
            Ok(sent) => sent,
            Err(e) => {
                // Nothing was tried: do not hold the next test back.
                *self
                    .last_test
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                return TestOutcome::Unavailable(e);
            }
        };
        let attempt = sent.attempt(|_| None);
        match store.record_test_as(acting, &event_id, &attempt) {
            Ok(()) => {}
            // Sealed meanwhile, for example because the process is stopping.
            Err(e @ StoreError::Sealed) => {
                debug!("the store was sealed before the webhook test was recorded: {e}");
            }
            Err(e) => {
                warn!(
                    "cannot record the webhook test: {e}: check free space on the database volume"
                );
            }
        }
        TestOutcome::Done {
            delivered: sent.failure().is_none(),
            reason: sent.failure().map(Reason::code),
            http: sent.status(),
            message: sent.describe(),
        }
    }
}

/// The scheduler's sink: delivers what the planner recorded as pending, one message at a
/// time, with retries.
pub struct WebhookSink {
    service: Arc<Service>,
    queue: bool,
}

impl WebhookSink {
    /// A sink that sends through `service`.
    #[must_use]
    pub fn new(service: Arc<Service>) -> Self {
        Self {
            service,
            queue: false,
        }
    }
}

impl Sink for WebhookSink {
    fn queues(&self) -> bool {
        self.queue
    }

    fn prepare(&mut self, store: &Store) {
        // A notice is queued for delivery only while a webhook is set and switched on.
        self.queue = matches!(store.webhook_view(), Ok(Some(v)) if v.enabled);
    }

    fn deliver(&mut self, store: &Store, _plan: &seraf_store::NoticePlan, now: i64, stop: &Stop) {
        if stop.is_set() || store.state() != SealState::Unsealed {
            return;
        }
        match store.webhook_view() {
            Ok(Some(v)) if v.enabled => {}
            _ => return,
        }
        let pending = match store.pending_notices(now, BATCH) {
            Ok(p) => p,
            // The lifecycle is not verified, or the store is sealed: nothing is sent from it.
            Err(AccessError::AccessIntegrity | AccessError::Sealed) => return,
            Err(e) => {
                debug!("cannot list the notices to deliver: {e}");
                return;
            }
        };
        for p in &pending {
            // After a stop was asked for, no new notice is begun: it stays pending and is
            // sent after the next unseal, with the same event id.
            if stop.is_set() {
                break;
            }
            // A receiver that does not answer would hold this thread for every notice in a
            // row; the rest wait for the next pass.
            if !self.deliver_one(store, p) {
                break;
            }
        }
    }
}

impl WebhookSink {
    /// Returns whether the next notice may be tried in this pass.
    fn deliver_one(&self, store: &Store, pending: &PendingNotice) -> bool {
        let at = self.service.now();
        let body = payload::body(Event::Notice(pending), at);
        // Nothing configured or sealed meanwhile: the notice stays pending.
        let Ok(sent) = self
            .service
            .send_message(store, &pending.event_id, body, at)
        else {
            return false;
        };
        let attempts = pending.notice.attempts.saturating_add(1);
        let jitter = random_jitter();
        let after = self.service.now();
        let attempt = sent.attempt(|ra| retry_at(attempts, ra, jitter, after));
        let name = pending.notice.name.as_str();
        match sent.failure() {
            None => info!(
                variable = %name,
                "webhook: {} delivered to {}",
                pending.subject(),
                sent.origin
            ),
            Some(reason) => {
                let next = attempt.retry_at.map_or_else(
                    || "giving up: the notice stays failed, see `serafd webhook show`".to_owned(),
                    |t| format!("trying again at {} UTC", seraf_core::format_utc(t)),
                );
                warn!(
                    variable = %name,
                    reason = reason.code(),
                    "webhook: {} not delivered to {} (attempt {attempts}); {next}: check the receiver, then run `serafd webhook test`",
                    pending.subject(),
                    sent.origin
                );
            }
        }
        if let Err(e) = store.record_attempt(pending, &attempt, after) {
            // Sealed meanwhile (the process is stopping): the notice stays pending and is
            // sent again after the next unseal.
            if matches!(
                e,
                AccessError::Sealed | AccessError::Store(StoreError::Sealed)
            ) {
                debug!("the store was sealed before the webhook attempt was recorded: {e}");
                return false;
            }
            warn!(
                "cannot record a webhook attempt: {e}: check free space on the database volume; the notice is tried again"
            );
        }
        // After a receiver that is down or unreachable, the rest of the batch waits.
        !matches!(
            sent.failure(),
            Some(Reason::Timeout | Reason::ConnectFailed | Reason::DnsFailed | Reason::TlsFailed)
        )
    }
}
