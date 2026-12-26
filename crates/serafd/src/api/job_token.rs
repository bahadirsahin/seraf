//! A request with a job token instead of a certificate (ADR 0027).
//!
//! The layer calls [`take_header`] before anything else, so the token never stays in the
//! request that goes on to the handlers, and then [`Shared::admit_token`] for a request that
//! has no client certificate but the header `seraf-id-token`.
//!
//! # The path of a token
//!
//! 1. The header: exactly one value, visible ASCII, at most [`MAX_ID_TOKEN_BYTES`], otherwise
//!    `bad-token` and a line in the container log (`token-header`, see step 2). `Enroll` with it
//!    is `bad-request`, and a verified client certificate with it is `two-credentials`: both
//!    before the token is looked at.
//! 2. `UnverifiedToken::parse`, then the store's `oidc_issuer_for(iss)`. A token that cannot be
//!    read, and a token of an issuer that is not set up, are `bad-token` and a line in the
//!    container log, one shared bucket (at most one line a minute) for each of the two kinds, so
//!    that neither can fill the log or cost memory; nothing is fetched. **The one
//!    [`TokenIssuer`] that comes back verifies the token and signs it in**: it is never looked up
//!    a second time.
//! 3. The keys: `current`, `verify`, on `UnknownKey` once `after_unknown_key`, on `Newer` verify
//!    once more, otherwise refuse. Never a loop. No keys is `issuer-unavailable`. Keys that are
//!    ready are used at once, with no place to wait (see below).
//! 4. `authenticate_token` gives the principal, and a call that a token may not make (anything
//!    but [`ALLOWED_PATHS`]) is `no-trust` right there, noted by the store as it notes every
//!    refused token.
//! 5. The connection moves: a token that the store accepted for an allowed call moves its
//!    connection from the small pool of connections without a certificate to the main cap
//!    ([`Seat::promote`]), before the wait for the identity's permit. It only tries: with no free
//!    place in the main cap, or none in the share of it that moved connections may use
//!    ([`MAX_MOVED_JOB_CONNECTIONS`](super::MAX_MOVED_JOB_CONNECTIONS)), the connection stays where
//!    it is and the request is served. A moved connection ends when this token expires, at the
//!    latest at the maximum age of a connection; a later token on it does not extend that.
//! 6. The permits: the job identity's (16 at once, waiting up to 10 seconds, then
//!    `too-many-requests` with the identity's name), then a shared one. **This order differs
//!    from the one for certificates**: the identity is known only after the store's decision, so
//!    the identity's permit cannot come first. A request that waits for it holds no shared
//!    permit, and no check permit either.
//!
//! # Permits and waits
//!
//! At most [`MAX_TOKEN_CHECKS`](super::MAX_TOKEN_CHECKS) signature checks and sign-ins run at
//! once; the others wait and none is refused for it. The check is short (0.015 ms for a valid
//! RS256 token in a release build, measured for the limits proposal), so it runs inline, not on a
//! blocking thread. The sign-in is store work and runs on a blocking thread that keeps its permit
//! until it ends.
//!
//! A request that waits for an issuer's keys (up to ten seconds) holds neither a check permit nor
//! a shared one, and it takes a place only if it really has to wait: keys that are ready, and an
//! answer after an unknown key id that is ready, cost no place. On a connection that has not
//! moved the wait ends half a second before the connection does, with `issuer-unavailable`
//! (`keys-pending` in the audit log), and the place is counted for the connection's source too,
//! at most [`MAX_WAITERS_PER_SOURCE`](super::MAX_WAITERS_PER_SOURCE) for one source. At most
//! [`MAX_KEY_WAITERS`](super::MAX_KEY_WAITERS) wait for first keys at once, and at most
//! [`MAX_UNKNOWN_KEY_WAITERS`](super::MAX_UNKNOWN_KEY_WAITERS) wait for a refetch after an
//! unknown key id; these are separate places, so the second kind can never use up the first.
//! One issuer may use at most half of each. A request above a limit is `issuer-unavailable`. A
//! place is given back when the request ends or is cancelled.
//!
//! # What is never written
//!
//! The token is not in a log, an error, a `Debug` output or a panic text: [`IdToken`] shows
//! nothing, wipes its bytes when dropped and is dropped as soon as it is parsed. A refusal before
//! the store's decision is noted with a fixed word and the token's fingerprint (a short hash),
//! never with a claim, a key id or the issuer's text. The url of an unknown issuer is not
//! printed.
//!
//! # What an answer can show
//!
//! The time an answer takes, and `issuer-unavailable`, can show that an issuer is set up: a token
//! of an issuer that is not set up is refused at once, and one of an issuer that is set up may
//! wait for its keys. This is accepted, because jobs need the refetch of keys after a rotation.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use seraf_oidc::{ErrorClass, TokenError, UnverifiedToken};
use seraf_proto::{HEADER_ID_TOKEN, MAX_ID_TOKEN_BYTES};
use seraf_store::{AccessError, TokenIssuer};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, timeout_at};
use tonic::body::Body;
use tonic::codegen::http;
use tracing::warn;

use super::errors::ApiError;
use super::layer::Admitted;
use super::listener::Seat;
use super::places::Places;
use super::{IDENTITY_WAIT, MAX_IN_FLIGHT_PER_IDENTITY, Shared};
use crate::issuer_keys::{KeysInUse, KeysUnavailable, Refetched};
use zeroize::Zeroizing;

/// The calls a job token may make: reading variables and its own status. Everything else is
/// `no-trust` before a handler runs.
pub const ALLOWED_PATHS: [&str; 4] = [
    "/seraf.v1.VariableService/GetVariable",
    "/seraf.v1.VariableService/ListVariables",
    "/seraf.v1.VariableService/ListVariableNames",
    "/seraf.v1.IdentityService/GetStatus",
];

/// The text of a token that was sent in the header. It shows nothing and wipes itself when it
/// is dropped.
pub struct IdToken(Zeroizing<Vec<u8>>);

impl IdToken {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for IdToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdToken(..)")
    }
}

/// What the header `seraf-id-token` of a request held.
#[derive(Debug)]
pub enum Header {
    /// There was none.
    Absent,
    /// Exactly one value of visible ASCII, not empty and not over [`MAX_ID_TOKEN_BYTES`].
    Present(IdToken),
    /// Anything else: several values, none, a character that is not visible ASCII, too long.
    Invalid,
}

/// Takes the header out of `headers` (all its values), so that nothing behind the layer can see
/// or print it, and says what it held.
pub fn take_header(headers: &mut http::HeaderMap) -> Header {
    let found = {
        let mut values = headers.get_all(HEADER_ID_TOKEN).iter();
        match values.next() {
            None => Header::Absent,
            Some(first) => {
                let bytes = first.as_bytes();
                let one = values.next().is_none();
                let visible = bytes.iter().all(|b| (0x21..=0x7e).contains(b));
                if one && !bytes.is_empty() && bytes.len() <= MAX_ID_TOKEN_BYTES && visible {
                    Header::Present(IdToken(Zeroizing::new(bytes.to_vec())))
                } else {
                    Header::Invalid
                }
            }
        }
    };
    headers.remove(HEADER_ID_TOKEN);
    found
}

/// Gives `req` copies of its own of the headers and the URI. As received they are slices of
/// the connection's buffer for the whole header block, the token's bytes included, and keep all
/// of it in memory for as long as the request lives. A part that cannot be copied stays as it
/// is.
fn release_header_buffer<B>(req: &mut http::Request<B>) {
    let mut own = http::HeaderMap::with_capacity(req.headers().len());
    for (name, value) in req.headers() {
        let (Ok(name), Ok(mut copy)) = (
            http::HeaderName::from_bytes(name.as_str().as_bytes()),
            http::HeaderValue::from_bytes(value.as_bytes()),
        ) else {
            return;
        };
        copy.set_sensitive(value.is_sensitive());
        own.append(name, copy);
    }
    *req.headers_mut() = own;
    if let Ok(uri) = req.uri().to_string().parse() {
        *req.uri_mut() = uri;
    }
}

/// Whether a token may make the call.
#[must_use]
pub fn path_allowed(path: &str) -> bool {
    ALLOWED_PATHS.contains(&path)
}

/// What `current` and `after_unknown_key` could not give, as the fixed word for the log and the
/// audit log.
fn unavailable_code(why: KeysUnavailable) -> &'static str {
    match why {
        KeysUnavailable::NotConfigured => "keys-not-configured",
        KeysUnavailable::Pending => "keys-pending",
        KeysUnavailable::Failed(error) => error.code(),
        KeysUnavailable::Expired => "keys-expired",
    }
}

/// The answer for a token that failed its check. The answer never says which check failed: a
/// token that is too old gets its own, because a new one helps; every other failure is `bad-token`
/// (also a token that is not yet valid, where the cause is a wrong clock).
fn answer_for(error: TokenError) -> ApiError {
    match error.class() {
        ErrorClass::Expired => ApiError::TokenExpired,
        ErrorClass::BadToken | ErrorClass::UnknownKey => ApiError::BadToken,
    }
}

/// Runs store work on a blocking thread that keeps `permit` until it ends, even if the request
/// is cancelled meanwhile, and gives the permit back with the result.
async fn run_checked<T, F>(
    permit: OwnedSemaphorePermit,
    work: F,
) -> Result<(T, OwnedSemaphorePermit), ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let out = work();
        (out, permit)
    })
    .await
    .map_err(|e| ApiError::internal("blocking task", &e))
}

/// Polls `call` once. If it is ready, its answer is returned and no place is taken. If it has to
/// wait, it takes a place for `issuer` (and for the source in `wait`, if there is one) and then waits for the
/// same call, with the place held until it ends, is dropped, or the time in `wait` passes. No place is
/// `full`; giving up is `keys-pending`.
async fn wait_in_place<F: Future>(
    mut call: Pin<&mut F>,
    places: &Arc<Places>,
    issuer: [u8; 16],
    wait: Wait,
    full: &'static str,
) -> Result<F::Output, &'static str> {
    if let Poll::Ready(answer) =
        std::future::poll_fn(|cx| Poll::Ready(call.as_mut().poll(cx))).await
    {
        return Ok(answer);
    }
    let Some(_place) = places.take(issuer, wait.source) else {
        return Err(full);
    };
    match wait.give_up {
        Some(at) => timeout_at(at, call).await.map_err(|_| "keys-pending"),
        None => Ok(call.await),
    }
}

/// What a connection that has not moved adds to a wait: the source its place is counted under, and
/// when the wait ends. Both are empty for a connection that moved or has a certificate.
#[derive(Clone, Copy, Default)]
struct Wait {
    source: Option<IpAddr>,
    give_up: Option<Instant>,
}

impl Wait {
    /// For a request on the connection with `seat`, as it stands now.
    fn of(seat: Option<&Arc<Seat>>) -> Self {
        seat.map_or_else(Self::default, |seat| Self {
            source: seat.unmoved_source(),
            give_up: seat.key_wait_end(),
        })
    }
}

/// The part of a log line that says how many like it were left out, with its separator.
pub(super) fn left_out_text(left_out: u64) -> String {
    if left_out == 0 {
        String::new()
    } else {
        format!("; {left_out} more like it left out since the line before")
    }
}

fn unix_u64(now: i64) -> u64 {
    // A clock before 1970 gives 0, and every token is then not yet valid: it fails closed.
    u64::try_from(now).unwrap_or(0)
}

impl Shared {
    /// Logs a token whose issuer is not set up here, in one shared bucket: at most one line a
    /// minute for all of them. Nothing from the token is in the line.
    fn log_issuer_not_set_up(&self, addr: SocketAddr) {
        let Some(left_out) = self.unknown_issuer_log.check(std::time::Instant::now()) else {
            return;
        };
        let more = left_out_text(left_out);
        warn!(
            "job token refused: its issuer is not set up here; peer {addr}{more}: if this job should have access, check the issuers with `serafd oidc issuer ls`"
        );
    }

    /// Logs a token that cannot be read, in one shared bucket: at most one line a minute for all
    /// of them. `code` is a fixed word; nothing from the token is in the line.
    pub(super) fn log_unreadable_token(&self, code: &str, addr: SocketAddr) {
        let Some(left_out) = self.unreadable_token_log.check(std::time::Instant::now()) else {
            return;
        };
        let more = left_out_text(left_out);
        warn!(
            "job token refused: it cannot be read ({code}); peer {addr}{more}: check that the job sends the token of its platform unchanged"
        );
    }

    /// Logs a token of an issuer whose stored rules cannot be used (the issuer's row is there,
    /// but the store cannot build its rules, so the issuer is not known by name here). It shares
    /// the bucket of the issuers that are not set up.
    pub(super) fn log_issuer_rules_unusable(&self, addr: SocketAddr) {
        let Some(left_out) = self.unknown_issuer_log.check(std::time::Instant::now()) else {
            return;
        };
        let more = left_out_text(left_out);
        warn!(
            "job token refused: the stored settings of its issuer cannot be used; peer {addr}{more}: check the access data with `serafd access verify`, then the issuers with `serafd oidc issuer ls`"
        );
    }

    /// Notes a token that a known issuer refused before the store's decision, and gives the
    /// permit back.
    async fn note_refusal(
        &self,
        permit: OwnedSemaphorePermit,
        issuer: &TokenIssuer,
        key: &'static str,
        fingerprint: &str,
        addr: SocketAddr,
    ) -> Result<OwnedSemaphorePermit, ApiError> {
        let store = Arc::clone(&self.store);
        let issuer = issuer.clone();
        let fingerprint = fingerprint.to_owned();
        let now = crate::ca::now_secs();
        let ((), permit) = run_checked(permit, move || {
            store.note_unverified_token_refusal(&issuer, key, Some(&fingerprint), now, addr);
        })
        .await?;
        Ok(permit)
    }

    /// The keys of an issuer, waiting if there are none yet. No permit is held here, and no
    /// place unless the call has to wait.
    async fn keys_of(
        &self,
        id: [u8; 16],
        seat: Option<&Arc<Seat>>,
    ) -> Result<KeysInUse, &'static str> {
        let Some(hub) = &self.issuers else {
            return Err("keys-not-configured");
        };
        let call = pin!(hub.keys().current(id));
        wait_in_place(
            call,
            &self.key_waiters,
            id,
            Wait::of(seat),
            "keys-waiting-full",
        )
        .await?
        .map_err(unavailable_code)
    }

    /// The keys after a token named a key that the set did not have. A wait for the refetch
    /// takes a place of its own kind.
    async fn newer_keys_of(
        &self,
        id: [u8; 16],
        seen: u64,
        seat: Option<&Arc<Seat>>,
    ) -> Result<Refetched, &'static str> {
        let Some(hub) = &self.issuers else {
            return Err("keys-not-configured");
        };
        let call = pin!(hub.keys().after_unknown_key(id, seen));
        wait_in_place(
            call,
            &self.unknown_key_waiters,
            id,
            Wait::of(seat),
            "refetch-waiting-full",
        )
        .await
    }

    /// One signature check against `keys` at a clock value taken now, under a check permit.
    /// Gives the result, that clock value and the permit.
    async fn verify_once(
        &self,
        issuer: &TokenIssuer,
        token: &UnverifiedToken,
        keys: &KeysInUse,
    ) -> Result<
        (
            Result<seraf_oidc::VerifiedToken, TokenError>,
            i64,
            OwnedSemaphorePermit,
        ),
        ApiError,
    > {
        let permit = Self::permit(&self.token_checks).await?;
        // After any wait for keys, so the clock is the one of the check.
        let now = crate::ca::now_secs();
        let result = token.verify(issuer.rules(), &keys.keys, unix_u64(now));
        Ok((result, now, permit))
    }

    /// The issuer of a parsed token, found once, as step 2 of the module's path says.
    async fn find_issuer(
        &self,
        unverified: &UnverifiedToken,
        addr: SocketAddr,
    ) -> Result<TokenIssuer, ApiError> {
        // The lookup is store work, so it holds a check permit.
        let permit = Self::permit(&self.token_checks).await?;
        let store = Arc::clone(&self.store);
        let iss = unverified.issuer().to_owned();
        let (found, permit) = run_checked(permit, move || store.oidc_issuer_for(&iss)).await?;
        drop(permit);
        match found {
            Ok(Some(issuer)) => Ok(issuer),
            Ok(None) => {
                self.log_issuer_not_set_up(addr);
                Err(ApiError::BadToken)
            }
            Err(AccessError::Oidc(_)) => {
                self.log_issuer_rules_unusable(addr);
                Err(ApiError::BadToken)
            }
            Err(e) => Err(ApiError::from_access(
                &e,
                "authenticate",
                "a job token",
                None,
            )),
        }
    }

    /// Notes a refusal that comes with the keys and answers `issuer-unavailable`.
    async fn keys_missing(
        &self,
        issuer: &TokenIssuer,
        code: &'static str,
        fingerprint: &str,
        addr: SocketAddr,
    ) -> ApiError {
        match Self::permit(&self.token_checks).await {
            Ok(permit) => match self
                .note_refusal(permit, issuer, code, fingerprint, addr)
                .await
            {
                Ok(permit) => drop(permit),
                Err(e) => return e,
            },
            Err(e) => return e,
        }
        ApiError::IssuerUnavailable
    }

    /// Step 3 of the module's path: the keys, the signature check, at most one refetch. Gives
    /// the verified token, the clock value of the check and the check permit, which the sign-in
    /// keeps.
    async fn verify_token(
        &self,
        issuer: &TokenIssuer,
        unverified: &UnverifiedToken,
        addr: SocketAddr,
        seat: Option<&Arc<Seat>>,
    ) -> Result<(seraf_oidc::VerifiedToken, i64, OwnedSemaphorePermit), ApiError> {
        let id = issuer.row().id.to_bytes();
        let fingerprint = unverified.fingerprint();
        // No permit is held while waiting for keys.
        let keys = match self.keys_of(id, seat).await {
            Ok(keys) => keys,
            Err(code) => return Err(self.keys_missing(issuer, code, fingerprint, addr).await),
        };
        let (mut result, mut now, mut permit) = self.verify_once(issuer, unverified, &keys).await?;
        // A key that the set does not have: one refetch and one more check, never a loop.
        if matches!(&result, Err(e) if e.class() == ErrorClass::UnknownKey) {
            drop(permit);
            match self.newer_keys_of(id, keys.version, seat).await {
                Ok(Refetched::Newer(newer)) => {
                    (result, now, permit) = self.verify_once(issuer, unverified, &newer).await?;
                }
                Ok(Refetched::NothingNewer) => {
                    let permit = Self::permit(&self.token_checks).await?;
                    drop(
                        self.note_refusal(permit, issuer, "key-unknown", fingerprint, addr)
                            .await?,
                    );
                    return Err(ApiError::BadToken);
                }
                Err(code) => return Err(self.keys_missing(issuer, code, fingerprint, addr).await),
            }
        }
        match result {
            Ok(verified) => Ok((verified, now, permit)),
            Err(e) => {
                drop(
                    self.note_refusal(permit, issuer, e.code(), fingerprint, addr)
                        .await?,
                );
                Err(answer_for(e))
            }
        }
    }

    /// Applies the steps of the module's path to a request that carries a job token and no
    /// client certificate.
    pub(super) async fn admit_token(
        &self,
        req: &mut http::Request<Body>,
        addr: SocketAddr,
        seat: Option<&Arc<Seat>>,
        token: IdToken,
    ) -> Result<Arc<Admitted>, ApiError> {
        let unverified = match UnverifiedToken::parse(token.as_bytes()) {
            Ok(unverified) => unverified,
            Err(e) => {
                self.log_unreadable_token(e.code(), addr);
                return Err(ApiError::BadToken);
            }
        };
        // Parsed: the text is wiped now.
        drop(token);
        let issuer = self.find_issuer(&unverified, addr).await?;
        let (verified, now, permit) = self.verify_token(&issuer, &unverified, addr, seat).await?;
        // The claims are not needed any more, and a wait follows.
        drop(unverified);

        // The store decides, with the same issuer value and the same clock value. A call that a
        // token may not make is refused right here, after the decision, so that it is noted
        // against the issuer and the job identity.
        let allowed = path_allowed(req.uri().path());
        // The token stays valid until its expiry plus the issuer's clock skew, as the check above
        // counts it; the connection lives as long, so a token accepted inside the skew is not cut.
        let expires_at = verified.expires_at().saturating_add(issuer.rules().skew());
        let store = Arc::clone(&self.store);
        let (decided, permit) = run_checked(permit, move || {
            let principal = store.authenticate_token(&issuer, &verified, now, addr)?;
            if allowed {
                Ok(principal)
            } else {
                Err(store.refuse_token_call(&principal, now, addr))
            }
        })
        .await?;
        drop(permit);
        let principal =
            decided.map_err(|e| ApiError::from_access(&e, "authenticate", "a job token", None))?;
        let token_life = Duration::from_secs(expires_at.saturating_sub(unix_u64(now)));

        // A token that the store accepted for an allowed call: the connection moves to the main
        // cap, if that has room. Nothing waits here, and nothing from the token is used.
        if let Some(seat) = seat {
            seat.promote(token_life);
        }

        // The job identity is known only now, so its permit comes after the decision. A request
        // that waits for it holds nothing else, and as little memory as it can.
        release_header_buffer(req);
        let name = principal.name().to_string();
        let Ok(identity_permit) = self
            .identity_calls
            .acquire(principal.identity(), self.identity_wait)
            .await
        else {
            self.log_job_identity_limit(&name, addr);
            return Err(ApiError::TooManyJobRequests { identity: name });
        };
        let permits = Arc::new(Admitted {
            _calls: Self::permit(&self.calls).await?,
            _identity: Some(identity_permit),
        });
        req.extensions_mut().insert(principal);
        Ok(permits)
    }

    /// Logs that a job identity is at its limit, at most one line a minute.
    fn log_job_identity_limit(&self, name: &str, addr: SocketAddr) {
        if self.identity_log.check(std::time::Instant::now()).is_none() {
            return;
        }
        warn!(
            "job identity {name} has {MAX_IN_FLIGHT_PER_IDENTITY} requests in progress, and another one was refused after {} seconds, last from {addr}: run fewer jobs at the same time with this identity, or split them over several job identities",
            IDENTITY_WAIT.as_secs()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&[u8]]) -> http::HeaderMap {
        let mut map = http::HeaderMap::new();
        for value in values {
            map.append(
                HEADER_ID_TOKEN,
                http::HeaderValue::from_bytes(value).unwrap(),
            );
        }
        map
    }

    fn kind(header: &Header) -> &'static str {
        match header {
            Header::Absent => "absent",
            Header::Present(_) => "present",
            Header::Invalid => "invalid",
        }
    }

    #[test]
    fn a_request_keeps_its_headers_and_uri_when_they_are_copied() {
        let mut req = http::Request::builder()
            .uri("https://seraf.example:8443/a.B/C?x=1&y=%20")
            .header("twice", "one")
            .header("other", "o")
            .header("twice", "two")
            .body(())
            .unwrap();
        let mut hidden = http::HeaderValue::from_static("h");
        hidden.set_sensitive(true);
        req.headers_mut().insert("hidden", hidden);
        let (headers, uri) = (req.headers().clone(), req.uri().clone());

        release_header_buffer(&mut req);

        assert_eq!(req.headers(), &headers);
        let twice: Vec<_> = req.headers().get_all("twice").iter().collect();
        assert_eq!(twice, ["one", "two"]);
        assert!(req.headers()["hidden"].is_sensitive());
        assert!(!req.headers()["other"].is_sensitive());
        assert_eq!(req.uri(), &uri);
        // The values have a buffer of their own.
        assert_ne!(
            req.headers()["other"].as_bytes().as_ptr(),
            headers["other"].as_bytes().as_ptr()
        );
    }

    #[test]
    fn the_header_is_checked_and_always_taken_out() {
        let long_ok = vec![b'a'; MAX_ID_TOKEN_BYTES];
        let too_long = vec![b'a'; MAX_ID_TOKEN_BYTES + 1];
        let cases: Vec<(Vec<&[u8]>, &str)> = vec![
            (vec![], "absent"),
            (vec![b"a.b.c"], "present"),
            (vec![&long_ok], "present"),
            (vec![&too_long], "invalid"),
            (vec![b""], "invalid"),
            (vec![b"a.b.c", b"d.e.f"], "invalid"),
            (vec![b"a b"], "invalid"),
            (vec![b"a\x80b"], "invalid"),
            (vec![b"a\tb"], "invalid"),
        ];
        for (values, expected) in cases {
            let mut map = headers(&values);
            map.insert("seraf-api-revision", http::HeaderValue::from_static("1"));
            let found = take_header(&mut map);
            assert!(kind(&found) == expected, "a header was judged wrong");
            assert!(map.get(HEADER_ID_TOKEN).is_none(), "the header stayed");
            assert!(map.get("seraf-api-revision").is_some());
        }
    }

    #[test]
    fn the_token_shows_nothing() {
        let mut map = headers(&[b"secret.token.text"]);
        let found = take_header(&mut map);
        assert!(!format!("{found:?}").contains("secret"));
    }

    #[test]
    fn only_four_calls_are_allowed() {
        assert!(path_allowed("/seraf.v1.VariableService/GetVariable"));
        assert!(path_allowed("/seraf.v1.IdentityService/GetStatus"));
        assert!(!path_allowed("/seraf.v1.IdentityService/Renew"));
        assert!(!path_allowed("/seraf.v1.IdentityService/Unenroll"));
        assert!(!path_allowed(seraf_proto::ENROLL_PATH));
        assert!(!path_allowed("/seraf.v1.VariableService/GetVariable/"));
        assert!(!path_allowed(""));
    }
}
