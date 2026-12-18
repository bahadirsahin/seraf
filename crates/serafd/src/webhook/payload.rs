//! The webhook's message body (ADR 0024, "The body").
//!
//! It holds names and dates, never values: the variable's name, scope, repository slug and
//! environment name, the expiry, the reminder day and the time it fell due. It never holds
//! the `secured` flag, versions, actors, identities, rules, the server's address or anything
//! about other variables. The fields come in a fixed order and the bytes are built by hand,
//! so the signature covers exactly what is documented. The body is at most 2 KiB.

use std::fmt::Write as _;

use seraf_core::Scope;
use seraf_store::PendingNotice;

/// The longest body, in bytes.
pub const MAX_BODY: usize = 2048;

/// What a message is about.
#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    /// A reminder, or the expiry itself.
    Notice(&'a PendingNotice),
    /// `webhook.test`, with no data.
    Test,
}

impl Event<'_> {
    /// The `type` of the message.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Notice(p) => p.event_type(),
            Self::Test => "webhook.test",
        }
    }
}

/// The body of a message sent at `now` (Unix seconds, serafd's clock).
///
/// ```text
/// {"type":"variable.expiring","timestamp":"2026-12-23T12:00:04Z",
///  "data":{"name":"DB_PASSWORD","scope":"repository","repository":"payments-service",
///          "environment":null,"expires_at":"2026-12-30T12:00:00Z","days_before":7,
///          "due_at":"2026-12-23T12:00:00Z"}}
/// ```
///
/// (on one line, without spaces). `variable.expired` has no `days_before`; `webhook.test` has
/// `"data":{}`.
#[must_use]
pub fn body(event: Event<'_>, now: i64) -> Vec<u8> {
    let mut out = String::with_capacity(320);
    out.push_str("{\"type\":");
    string(&mut out, event.kind());
    out.push_str(",\"timestamp\":\"");
    out.push_str(&rfc3339(now));
    out.push_str("\",\"data\":");
    match event {
        Event::Test => out.push_str("{}"),
        Event::Notice(pending) => {
            let n = &pending.notice;
            out.push_str("{\"name\":");
            string(&mut out, n.name.as_str());
            out.push_str(",\"scope\":");
            string(
                &mut out,
                match n.scope {
                    Scope::Global => "global",
                    Scope::Repository => "repository",
                    Scope::Environment => "environment",
                },
            );
            out.push_str(",\"repository\":");
            optional(
                &mut out,
                n.repository
                    .as_ref()
                    .map(seraf_core::RepositorySlug::as_str),
            );
            out.push_str(",\"environment\":");
            optional(
                &mut out,
                n.environment
                    .as_ref()
                    .map(seraf_core::EnvironmentName::as_str),
            );
            out.push_str(",\"expires_at\":\"");
            out.push_str(&rfc3339(n.expires_at));
            out.push('"');
            if !n.is_expiry() {
                let _ = write!(out, ",\"days_before\":{}", n.days);
            }
            out.push_str(",\"due_at\":\"");
            out.push_str(&rfc3339(n.due_at()));
            out.push_str("\"}");
        }
    }
    out.push('}');
    out.into_bytes()
}

fn optional(out: &mut String, text: Option<&str>) {
    match text {
        Some(t) => string(out, t),
        None => out.push_str("null"),
    }
}

/// A JSON string. Names are limited to a small alphabet already; the escaping is here so
/// that no input can break the document.
fn string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `2026-12-23T12:00:04Z` for Unix seconds (proleptic Gregorian, UTC).
#[must_use]
pub fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    // Days since 1970-01-01 to a civil date (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use seraf_core::{EnvironmentName, RepositorySlug, VariableName};
    use seraf_store::{Delivery, Notice, NoticeState};

    fn pending(scope: Scope, repo: Option<&str>, env: Option<&str>, days: u32) -> PendingNotice {
        PendingNotice {
            notice: Notice {
                scope,
                repository: repo.map(|r| RepositorySlug::new(r).unwrap()),
                environment: env.map(|e| EnvironmentName::new(e).unwrap()),
                name: VariableName::new("DB_PASSWORD").unwrap(),
                // 2026-12-30T12:00:00Z
                expires_at: 1_798_632_000,
                days,
                state: NoticeState::Sent,
                delivery: Delivery::Pending,
                attempts: 0,
                created_at: 0,
            },
            event_id: "evt_X".into(),
        }
    }

    #[test]
    fn the_time_text_is_rfc3339_in_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_798_632_000), "2026-12-30T12:00:00Z");
        assert_eq!(
            rfc3339(1_798_632_000 - 7 * 86_400 + 4),
            "2026-12-23T12:00:04Z"
        );
        assert_eq!(rfc3339(951_782_399), "2000-02-28T23:59:59Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(4_102_444_799), "2099-12-31T23:59:59Z");
        assert_eq!(rfc3339(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn the_reminder_body_is_exactly_the_documented_bytes() {
        let p = pending(Scope::Repository, Some("payments-service"), None, 7);
        let got = body(Event::Notice(&p), 1_798_632_000 - 7 * 86_400 + 4);
        assert_eq!(
            String::from_utf8(got).unwrap(),
            "{\"type\":\"variable.expiring\",\"timestamp\":\"2026-12-23T12:00:04Z\",\"data\":{\"name\":\"DB_PASSWORD\",\"scope\":\"repository\",\"repository\":\"payments-service\",\"environment\":null,\"expires_at\":\"2026-12-30T12:00:00Z\",\"days_before\":7,\"due_at\":\"2026-12-23T12:00:00Z\"}}"
        );
    }

    #[test]
    fn the_expiry_body_has_no_days_before_and_is_due_at_the_expiry() {
        let p = pending(Scope::Environment, Some("api"), Some("production"), 0);
        let got = String::from_utf8(body(Event::Notice(&p), 1_798_632_001)).unwrap();
        assert_eq!(
            got,
            "{\"type\":\"variable.expired\",\"timestamp\":\"2026-12-30T12:00:01Z\",\"data\":{\"name\":\"DB_PASSWORD\",\"scope\":\"environment\",\"repository\":\"api\",\"environment\":\"production\",\"expires_at\":\"2026-12-30T12:00:00Z\",\"due_at\":\"2026-12-30T12:00:00Z\"}}"
        );
        let g = String::from_utf8(body(
            Event::Notice(&pending(Scope::Global, None, None, 1)),
            0,
        ))
        .unwrap();
        assert!(g.contains("\"scope\":\"global\",\"repository\":null,\"environment\":null"));
        assert!(g.contains("\"days_before\":1,"));
    }

    #[test]
    fn the_test_body_has_empty_data() {
        assert_eq!(
            String::from_utf8(body(Event::Test, 1_798_632_000)).unwrap(),
            "{\"type\":\"webhook.test\",\"timestamp\":\"2026-12-30T12:00:00Z\",\"data\":{}}"
        );
    }

    #[test]
    fn a_body_never_holds_what_the_notice_does_not_name_and_stays_small() {
        // The notice type has no value, flag, version, actor or address to leak; the body
        // for the largest names is still under the limit.
        let big = "a".repeat(128);
        let mut p = pending(Scope::Environment, Some(&big), Some(&"e".repeat(64)), 30);
        p.notice.name = VariableName::new("N".repeat(128)).unwrap();
        let got = body(Event::Notice(&p), 1_798_632_000);
        assert!(got.len() <= MAX_BODY, "{}", got.len());
        let text = String::from_utf8(got).unwrap();
        for forbidden in ["secured", "version", "actor", "identity", "value", "rule"] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn strings_are_escaped() {
        let mut s = String::new();
        string(&mut s, "a\"b\\c\n\u{1}\u{7f}é");
        assert_eq!(s, "\"a\\\"b\\\\c\\u000a\\u0001\\u007fé\"");
    }
}
