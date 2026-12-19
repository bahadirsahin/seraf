//! The webhook requests (ADR 0024): show, set, enable and disable, rotate the secret, send a
//! test message, clear.
//!
//! The socket is the container's: only its owner reaches it, so a request is made as the
//! container, and only here may internal targets be allowed.
//!
//! What the answers carry:
//!
//! - The **message** is logged by the server and printed by the client. It names the origin
//!   (`scheme://host[:port]`) at most, never the URL's path or query and never the secret.
//! - `show` puts its report in the **body**, which is never logged.
//! - `set` (when it creates the webhook) and `rotate` put the secret in the **body**, in
//!   zeroizing memory, as [`SecretRecord`]: `lp8(secret)`, `lp8(key id)`. The client prints it
//!   once on standard output.
//!
//! `test` sends the message on a `webhook-test` thread, so the answer says what the receiver
//! did; the control thread waits for it at most 20 seconds (`TEST_WAIT`), and the answer then
//! says that the test is still running.

use seraf_auth::audit::Actor;
use seraf_core::format_utc;
use seraf_store::{SealState, Store, StoreError, WebhookError, WebhookView};
use std::fmt::Write as _;
use std::sync::Arc;

use zeroize::Zeroizing;

use super::protocol::{
    Cursor, ProtocolError, Response, Status, WebhookRequest, WireState, put_lp8,
};
use crate::webhook::address::{self, Host, Policy};
use crate::webhook::{Service, TestOutcome, Unavailable};

/// The refusals of the webhook requests that do not come from the store.
pub mod texts {
    /// The store is sealed.
    pub const SEALED: &str = "the store is sealed, so the webhook cannot be read or changed: run `serafd unseal`, then run the command again";
    /// The store has no keystore yet.
    pub const UNINITIALIZED: &str =
        "the store is not set up yet: run `serafd init`, then set the webhook";
    /// A daemon without the delivery service.
    pub const NO_SERVICE: &str = "this daemon does not deliver webhooks: start it with `serafd serve`, then run `serafd webhook test` again";

    /// A test message was sent less than ten seconds ago.
    #[must_use]
    pub fn too_soon(wait_secs: u64) -> String {
        format!(
            "a test message was sent a moment ago: wait {wait_secs} seconds, then run `serafd webhook test` again"
        )
    }
}

/// The secret of a new or rotated webhook, as the answer's body.
pub struct SecretRecord {
    /// `whsec_` and the base64 of the 32 bytes.
    pub secret: Zeroizing<String>,
    /// The key id receivers see in `seraf-key-id`.
    pub key_id: String,
}

impl SecretRecord {
    /// The body of the answer, in zeroizing memory.
    ///
    /// # Errors
    ///
    /// If a field is too long (never for a real secret).
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        let mut out = Zeroizing::new(Vec::new());
        put_lp8(&mut out, self.secret.as_bytes())?;
        put_lp8(&mut out, self.key_id.as_bytes())?;
        Ok(out)
    }

    /// Reads the body of an answer.
    ///
    /// # Errors
    ///
    /// If the body is not a record.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut cursor = Cursor { rest: body };
        let secret = std::str::from_utf8(cursor.lp8()?)
            .map_err(|_| ProtocolError::BadFields)?
            .to_owned();
        let key_id = std::str::from_utf8(cursor.lp8()?)
            .map_err(|_| ProtocolError::BadFields)?
            .to_owned();
        if !cursor.rest.is_empty() {
            return Err(ProtocolError::BadFields);
        }
        Ok(Self {
            secret: Zeroizing::new(secret),
            key_id,
        })
    }
}

/// What `webhook test` needs: the delivery service and the shared store (the message is sent by
/// a worker thread that holds its own handle on both).
#[derive(Clone, Copy)]
pub(crate) struct Tester<'a> {
    pub(crate) service: &'a Arc<Service>,
    pub(crate) store: &'a Arc<Store>,
}

/// Applies a webhook request. `tester` sends the test message; without one (a daemon that
/// does not deliver) the test is refused.
pub(crate) fn handle(store: &Store, tester: Option<Tester<'_>>, req: WebhookRequest) -> Response {
    let state = WireState::from(store.state());
    match run(store, tester, state, req) {
        Ok(response) | Err(response) => response,
    }
}

type Reply = Result<Response, Response>;

fn fail(status: Status, state: WireState, message: impl Into<String>) -> Response {
    Response::new(status, state, message)
}

fn run(store: &Store, tester: Option<Tester<'_>>, state: WireState, req: WebhookRequest) -> Reply {
    match store.state() {
        SealState::Unsealed => {}
        SealState::Sealed => {
            return Err(fail(Status::InvalidState, state, texts::SEALED));
        }
        SealState::Uninitialized => {
            return Err(fail(Status::InvalidState, state, texts::UNINITIALIZED));
        }
    }
    match req {
        WebhookRequest::Show => show(store, state),
        WebhookRequest::Set {
            url,
            allow_internal,
        } => set(store, state, &url, allow_internal),
        WebhookRequest::Enable(on) => enable(store, state, on),
        WebhookRequest::Rotate => rotate(store, state),
        WebhookRequest::Test => test(tester, state),
        WebhookRequest::Clear => clear(store, state),
    }
}

fn webhook_failure(err: &WebhookError, state: WireState) -> Response {
    match err {
        WebhookError::NotConfigured => fail(Status::NotFound, state, err.to_string()),
        WebhookError::Store(StoreError::Sealed | StoreError::NotInitialized) => {
            fail(Status::InvalidState, state, err.to_string())
        }
        _ => fail(Status::Error, state, err.to_string()),
    }
}

fn store_failure(err: &StoreError, state: WireState) -> Response {
    match err {
        StoreError::Sealed | StoreError::NotInitialized => {
            fail(Status::InvalidState, state, err.to_string())
        }
        _ => fail(Status::Error, state, err.to_string()),
    }
}

fn secret_answer(state: WireState, message: String, secret: &seraf_store::NewSecret) -> Reply {
    let record = SecretRecord {
        secret: Zeroizing::new(secret.expose().to_owned()),
        key_id: secret.key_id().to_owned(),
    };
    let body = record.encode().map_err(|e| {
        fail(
            Status::Error,
            state,
            format!("cannot build the answer: {e}: run `serafd webhook rotate-secret` again"),
        )
    })?;
    Ok(Response::new(Status::Ok, state, message).with_body(body.to_vec()))
}

/// The report of `show`.
fn show(store: &Store, state: WireState) -> Reply {
    let view = store.webhook_view().map_err(|e| store_failure(&e, state))?;
    let Some(view) = view else {
        return Ok(
            Response::new(Status::Ok, state, "no webhook is set").with_body(
                b"Webhook: not set\nSet one with `serafd webhook set` and type the URL.\n".to_vec(),
            ),
        );
    };
    let status = store
        .webhook_status()
        .map_err(|e| store_failure(&e, state))?;
    let mut text = describe(&view);
    if let Some(last) = &status.last {
        let _ = writeln!(
            text,
            "Last delivery: {} UTC, {} ({}), {}",
            format_utc(last.created_at),
            last.event,
            last.subject,
            outcome_text(last.outcome, last.http_status, last.error.as_deref()),
        );
    } else {
        text.push_str("Last delivery: none yet\n");
    }
    let next = status.next_attempt_at.map_or_else(String::new, |t| {
        format!(", next attempt {} UTC", format_utc(t))
    });
    let _ = writeln!(
        text,
        "Waiting: {} notice(s){next}; given up: {}",
        status.pending, status.failed
    );
    if status.failed > 0 {
        text.push_str(
            "Some notices were given up after 6 attempts: check the receiver, then run `serafd webhook test`.\n",
        );
    }
    Ok(Response::new(Status::Ok, state, "webhook settings").with_body(text.into_bytes()))
}

fn outcome_text(
    outcome: seraf_store::AttemptOutcome,
    http_status: Option<u16>,
    error: Option<&str>,
) -> String {
    use seraf_store::AttemptOutcome as O;
    let status = http_status.map_or_else(String::new, |s| format!(" (HTTP {s})"));
    // Rows written before the codes had underscores keep a hyphen (`http-status`): show them
    // the same way as new ones.
    let code = |fallback: &str| error.unwrap_or(fallback).replace('-', "_");
    match outcome {
        O::Delivered => format!("delivered{status}"),
        O::Failed => format!("failed: {}{status}", code("unknown")),
        O::Blocked => format!("not sent: {}", code("blocked_address")),
    }
}

/// The settings, one per line, with no secret and no path.
fn describe(view: &WebhookView) -> String {
    let mut text = format!(
        "Webhook: {}\nURL: {}\nInternal targets: {}\nSigning key id: {}\nSet: {} UTC, changed {} UTC\n",
        if view.enabled { "on" } else { "off" },
        view.display_url(),
        if view.allow_internal {
            "allowed"
        } else {
            "not allowed"
        },
        view.key_id,
        format_utc(view.created_at),
        format_utc(view.updated_at),
    );
    if !view.enabled {
        text.push_str(
            "Notices are not sent while it is off: switch it on with `serafd webhook enable`.\n",
        );
    }
    text
}

/// Refuses a URL that breaks the rules, or whose literal address is blocked.
fn check_url(url: &str, allow_internal: bool) -> Result<address::Target, String> {
    let target = address::parse(url, allow_internal).map_err(|e| e.to_string())?;
    if let Host::Ip(ip) = &target.host {
        let policy = Policy::new(allow_internal);
        let checked = if target.scheme == address::Scheme::Http {
            address::check_all_http(&[*ip], policy)
        } else {
            address::check_all(&[*ip], policy)
        };
        checked.map_err(|b| b.message(&target.host.text()))?;
    }
    Ok(target)
}

fn set(store: &Store, state: WireState, url: &str, allow_internal: bool) -> Reply {
    let target =
        check_url(url, allow_internal).map_err(|message| fail(Status::Error, state, message))?;
    let origin = target.origin();
    let set = store
        .webhook_set_as(&Actor::Container, url, allow_internal)
        .map_err(|e| webhook_failure(&e, state))?;
    let mut message = format!("webhook set to {origin}/*** (the path and query are hidden)");
    if !set.view.enabled {
        message.push_str("; it is switched off: run `serafd webhook enable` to send notices");
    }
    if set.internal_cleared {
        message.push_str("; internal targets were switched off because the URL changed");
    }
    let _ = write!(
        message,
        ". Run `serafd webhook test` to check it. Signing key id: {}",
        set.view.key_id
    );
    match &set.secret {
        Some(secret) => secret_answer(
            state,
            format!(
                "{message}. The signing secret is shown once: put it into the receiver now, or run `serafd webhook rotate-secret` for a new one"
            ),
            secret,
        ),
        None => Ok(Response::new(Status::Ok, state, message)),
    }
}

fn enable(store: &Store, state: WireState, on: bool) -> Reply {
    let view = store
        .webhook_set_enabled_as(&Actor::Container, on)
        .map_err(|e| webhook_failure(&e, state))?;
    Ok(Response::new(
        Status::Ok,
        state,
        if view.enabled {
            "webhook switched on: expiry notices are sent to the receiver"
        } else {
            "webhook switched off: notices that fall due now are not sent; switch it on with `serafd webhook enable`"
        },
    ))
}

fn rotate(store: &Store, state: WireState) -> Reply {
    let secret = store
        .webhook_rotate_as(&Actor::Container)
        .map_err(|e| webhook_failure(&e, state))?;
    secret_answer(
        state,
        format!(
            "webhook secret replaced (new signing key id {}). The old secret stops working at once: put the new one into the receiver now; the next message is signed with it",
            secret.key_id()
        ),
        &secret,
    )
}

fn clear(store: &Store, state: WireState) -> Reply {
    let removed = store
        .webhook_clear_as(&Actor::Container)
        .map_err(|e| webhook_failure(&e, state))?;
    Ok(Response::new(
        Status::Ok,
        state,
        if removed {
            "webhook removed; notices that were waiting for delivery stay and are sent if you set a webhook again"
        } else {
            "no webhook was set"
        },
    ))
}

fn test(tester: Option<Tester<'_>>, state: WireState) -> Reply {
    let Some(Tester { service, store }) = tester else {
        return Err(fail(Status::Error, state, texts::NO_SERVICE));
    };
    match service.test(store, &Actor::Container) {
        TestOutcome::Done {
            delivered: true,
            message,
            ..
        } => Ok(Response::new(Status::Ok, state, message)),
        TestOutcome::Done { message, .. } => Err(fail(Status::Error, state, message)),
        TestOutcome::TooSoon { wait_secs } => {
            Err(fail(Status::Error, state, texts::too_soon(wait_secs)))
        }
        TestOutcome::Unavailable(Unavailable::NotConfigured) => Err(fail(
            Status::NotFound,
            state,
            WebhookError::NotConfigured.to_string(),
        )),
        TestOutcome::Unavailable(Unavailable::Sealed) => {
            Err(fail(Status::InvalidState, state, texts::SEALED))
        }
        TestOutcome::Unavailable(Unavailable::Store(e)) => Err(store_failure(&e, state)),
    }
}

#[cfg(test)]
mod describe_tests {
    use super::*;

    fn view(origin: &str, path_hidden: bool) -> WebhookView {
        WebhookView {
            enabled: true,
            allow_internal: false,
            origin: origin.to_owned(),
            path_hidden,
            key_id: "abcd1234".to_owned(),
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn show_prints_the_url_line_byte_for_byte() {
        let hidden = describe(&view("https://hooks.example.com", true));
        assert!(
            hidden
                .contains("\nURL: https://hooks.example.com/*** (the path and query are hidden)\n"),
            "{hidden}"
        );
        let bare = describe(&view("https://hooks.example.com", false));
        assert!(
            bare.contains("\nURL: https://hooks.example.com\n"),
            "{bare}"
        );
    }

    #[test]
    fn a_reason_code_is_shown_with_underscores_even_in_an_old_row() {
        use seraf_store::AttemptOutcome as O;
        for (stored, shown) in [
            (Some("http-status"), "failed: http_status (HTTP 500)"),
            (Some("http_status"), "failed: http_status (HTTP 500)"),
        ] {
            assert_eq!(outcome_text(O::Failed, Some(500), stored), shown);
        }
        assert_eq!(
            outcome_text(O::Failed, None, Some("dns-failed")),
            "failed: dns_failed"
        );
        assert_eq!(
            outcome_text(O::Blocked, None, Some("blocked-address")),
            "not sent: blocked_address"
        );
        assert_eq!(
            outcome_text(O::Blocked, None, None),
            "not sent: blocked_address"
        );
        assert_eq!(outcome_text(O::Failed, None, None), "failed: unknown");
        assert_eq!(
            outcome_text(O::Delivered, Some(204), None),
            "delivered (HTTP 204)"
        );
    }
}
