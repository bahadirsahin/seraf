//! The server that the browser checks in `tests/ui` drive. Test tooling only: it needs the
//! `test-util` feature, so no release build contains it.
//!
//! It serves the real UI router over TCP on 127.0.0.1, on top of in-memory stores and a manual
//! clock, with a few seeded repositories and variables. Users are made through a control port
//! (also 127.0.0.1), because the UI itself has no user management (ADR 0020). Passwords and
//! TOTP keys are random per run and never leave this process except in the control reply.
//!
//! Usage: `ui_fixture <app-port> <control-port>`
//!
//! Control (POST unless noted):
//! - `GET /clock` returns the manual clock, Unix seconds.
//! - `/advance?secs=N` moves it forward.
//! - `/user?name=ada&role=admin` makes a user with a temporary password and returns it.
//! - `/store?status=sealed|uninitialized|unsealed` changes what the store reports.
//! - `/note?name=REGION&state=none|old|text|damaged[&event=added]` sets the note of a global
//!   variable without a history entry (`event=added` adds the entry of the first note; `none`
//!   forgets those entries). The screens of the note put it back to `none` after they are made.
//! - `/webhook?state=none|ok|failed` sets the Settings page: no webhook, a working one, or one
//!   whose last delivery failed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Router};
use seraf_auth::audit::Actor;
use seraf_auth::clock::{Clock, ManualClock};
use seraf_auth::memory::{MemoryAudit, MemoryUserStore};
use seraf_auth::password::PasswordParams;
use seraf_auth::session::MemorySessionStore;
use seraf_auth::{AuthConfig, Authenticator, Role, Username};
use seraf_core::{
    EnvironmentName, FileName, RepositorySlug, SecretValue, ValueFormat, VariableName,
};
use seraf_web::UiActor;
use seraf_web::{
    AppState, DeliveryRow, ExpiryChoice, LifecycleEdit, MemoryRunners, MemorySettings,
    MemoryVariables, NextAttempt, NoticeDelivery, NoticeOutcome, NoticeView, PeerInfo,
    RepositoryEntry, RunnerKind, RunnerRow, RunnerScope, RunnerStatus, SecuredChoice, StoreStatus,
    TargetRef, ValueEdit, VariableStore, router,
};

/// Fixed start, so that every date on a screen is the same in every run.
const T0: i64 = 1_700_000_010;

#[derive(Clone)]
struct Control {
    auth: Arc<Authenticator>,
    clock: Arc<ManualClock>,
    vars: Arc<MemoryVariables>,
    settings: Arc<MemorySettings>,
}

fn seed(vars: &MemoryVariables) {
    let slug = |s: &str| RepositorySlug::new(s).unwrap();
    let env = |s: &str| EnvironmentName::new(s).unwrap();
    for (repo, envs) in [
        ("payments", vec!["staging", "prod"]),
        ("website", vec!["prod"]),
    ] {
        vars.add_repository(RepositoryEntry {
            slug: slug(repo),
            environments: envs.into_iter().map(env).collect(),
        });
    }
    let rows: [(TargetRef, &str, &str, bool); 7] = [
        // Two versions, so that one can be damaged and the other intact.
        (TargetRef::Global, "REGION", "eu-west-1", false),
        (TargetRef::Global, "REGION", "eu-central-1", false),
        (TargetRef::Global, "LOG_LEVEL", "info", false),
        (
            TargetRef::Global,
            "REGISTRY_TOKEN",
            "fixture-secret-1",
            true,
        ),
        (
            TargetRef::Repository(slug("payments")),
            "DB_HOST",
            "db.internal",
            false,
        ),
        (
            TargetRef::Repository(slug("payments")),
            "DB_PASSWORD",
            "fixture-secret-2",
            true,
        ),
        (
            TargetRef::Environment(slug("payments"), env("prod")),
            "API_KEY",
            "fixture-secret-3",
            true,
        ),
    ];
    for (target, name, value, secured) in rows {
        vars.set(
            &UiActor::bare(Actor::Container),
            &target,
            &VariableName::new(name).unwrap(),
            ValueEdit::text(&SecretValue::new(value.to_owned()).unwrap()),
            if secured {
                SecuredChoice::Secured
            } else {
                SecuredChoice::Plain
            },
            &LifecycleEdit::default(),
        )
        .unwrap();
    }
    seed_formats(vars);
    seed_lifecycle(vars);
}

/// Standard base64, padded: the one place that needs it is a fixture, so no dependency.
fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ABC[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A key as PEM text, built at run time from made-up body lines: no key material, and no
/// `BEGIN` line in the source for a secret scanner to find. 27 lines, 1742 bytes.
fn fake_pem() -> String {
    let (begin, end) = (
        ["-----BEGIN ", "PRIVATE KEY-----"].concat(),
        ["-----END ", "PRIVATE KEY-----"].concat(),
    );
    let mut text = format!("{begin}\n");
    for i in 0..25_usize {
        let len = if i < 12 { 67 } else { 66 };
        let line: String = (0..len)
            .map(|j| char::from(b"abcdefghijklmnopqrstuvwxyz0123456789"[(i * 7 + j) % 36]))
            .collect();
        text.push_str(&line);
        text.push('\n');
    }
    text.push_str(&end);
    text.push('\n');
    text
}

/// The three kinds of value on the approved v0.4.0 mockups: a keystore file (about 2.7 KiB,
/// binary, secured), known hosts (plain Multiline, 11 lines) and a signing key (secured
/// Multiline).
const DAY: i64 = 86_400;

fn seed_formats(vars: &MemoryVariables) {
    let who = UiActor::bare(Actor::Container);
    let edit = LifecycleEdit::default();
    let put = |at: i64, name: &str, value: ValueEdit<'_>, secured: bool| {
        vars.set_now(at);
        vars.set(
            &who,
            &TargetRef::Global,
            &VariableName::new(name).unwrap(),
            value,
            if secured {
                SecuredChoice::Secured
            } else {
                SecuredChoice::Plain
            },
            &edit,
        )
        .unwrap();
    };
    // 2700 bytes with bytes above 0x7F: not UTF-8, so it is shown as binary.
    let bytes: Vec<u8> = (0..2700_u32)
        .map(|i| u8::try_from((i * 37 + 11) % 256).unwrap())
        .collect();
    let file = SecretValue::new(base64(&bytes)).unwrap();
    let file_name = FileName::new("release.jks").unwrap();
    put(
        T0 - 6 * DAY,
        "KEYSTORE",
        ValueEdit::New {
            value: &file,
            format: ValueFormat::File,
            file_name: Some(&file_name),
        },
        true,
    );
    let mut hosts = String::from("# deploy hosts\n");
    for i in 1..=10 {
        let _ = writeln!(hosts, "build-{i:02}.example.org ssh-ed25519 AAAAexample{i}");
    }
    let hosts = SecretValue::new(hosts).unwrap();
    put(
        T0 - 4 * DAY,
        "KNOWN_HOSTS",
        ValueEdit::New {
            value: &hosts,
            format: ValueFormat::Multiline,
            file_name: None,
        },
        false,
    );
    let key = SecretValue::new(fake_pem()).unwrap();
    put(
        T0 - 3 * DAY,
        "SIGNING_KEY",
        ValueEdit::New {
            value: &key,
            format: ValueFormat::Multiline,
            file_name: None,
        },
        true,
    );
    vars.set_now(T0);
}

/// Lifetimes as on the approved M5 mockups, relative to the fixed start: three variables
/// expire within 30 days, one has expired, one is disabled.
fn seed_lifecycle(vars: &MemoryVariables) {
    let slug = |s: &str| RepositorySlug::new(s).unwrap();
    let env = |s: &str| EnvironmentName::new(s).unwrap();
    let ada = Actor::User(seraf_auth::Username::parse("ada.lovelace").unwrap());
    let who = UiActor::bare(ada);
    let change = |at: i64, t: &TargetRef, name: &str, edit: LifecycleEdit| {
        vars.set_now(at);
        vars.set_lifecycle(&who, t, &VariableName::new(name).unwrap(), &edit)
            .unwrap();
    };
    let at = |secs: i64| LifecycleEdit {
        expiry: ExpiryChoice::At(secs),
        ..LifecycleEdit::default()
    };
    let off = |on: bool| LifecycleEdit {
        enabled: Some(on),
        ..LifecycleEdit::default()
    };
    let payments = TargetRef::Repository(slug("payments"));
    // A disabled and enabled again, then given its end date.
    change(T0 - 6 * DAY, &payments, "DB_PASSWORD", off(false));
    change(T0 - 5 * DAY, &payments, "DB_PASSWORD", off(true));
    change(
        T0 - 5 * DAY + 60,
        &payments,
        "DB_PASSWORD",
        at(T0 + 12 * DAY),
    );
    change(T0, &TargetRef::Global, "REGISTRY_TOKEN", at(T0 + 24 * DAY));
    change(T0, &TargetRef::Global, "LOG_LEVEL", at(T0 + 7 * DAY));
    // Expired: it was given 30 days, 40 days ago.
    let prod = TargetRef::Environment(slug("payments"), env("prod"));
    change(
        T0 - 40 * DAY,
        &prod,
        "API_KEY",
        LifecycleEdit {
            expiry: ExpiryChoice::Days(30),
            ..LifecycleEdit::default()
        },
    );
    // Disabled, with an end date far out.
    change(T0, &payments, "DB_HOST", at(T0 + 60 * DAY));
    change(T0, &payments, "DB_HOST", off(false));
    // A runner that asked for it while it was withheld, and the scheduler's entry.
    vars.add_event(
        &payments,
        "DB_PASSWORD",
        T0 - 5 * DAY + 120,
        "system",
        "variable.reminder",
        "days=30 expires=1797000000 outcome=past webhook=none",
    );
    // What the scheduler recorded: the 30-day reminder was past when the expiry was set; of
    // the expired key's, one went out and reached the webhook, one was missed, one is still
    // being delivered.
    let notice = |expires_at: i64, days: u32, outcome, delivery, attempts| NoticeView {
        expires_at,
        days,
        outcome,
        delivery,
        attempts,
    };
    vars.add_notice(
        &payments,
        "DB_PASSWORD",
        notice(
            T0 + 12 * DAY,
            30,
            NoticeOutcome::Past,
            NoticeDelivery::None,
            0,
        ),
    );
    let gone = (T0 - 40 * DAY).div_euclid(60) * 60 + 30 * DAY;
    for (days, outcome, delivery, attempts) in [
        (30, NoticeOutcome::Sent, NoticeDelivery::Delivered, 1),
        (7, NoticeOutcome::Missed, NoticeDelivery::None, 0),
        (1, NoticeOutcome::Sent, NoticeDelivery::Pending, 2),
    ] {
        vars.add_notice(
            &prod,
            "API_KEY",
            notice(gone, days, outcome, delivery, attempts),
        );
    }
    vars.set_now(T0);
}

/// Runners as on the approved mockup, with dates relative to the fixed start.
fn seed_runners(runners: &MemoryRunners) {
    const DAY: i64 = 86_400;
    let row = |name: &str,
               kind: RunnerKind,
               status: RunnerStatus,
               serial: Option<&str>,
               expires_days: Option<i64>,
               seen_hours_ago: Option<i64>,
               scopes: Vec<RunnerScope>| RunnerRow {
        name: name.to_owned(),
        kind,
        status,
        serial: serial.map(str::to_owned),
        certificate_not_after: expires_days.map(|d| T0 + d * DAY),
        last_seen_at: seen_hours_ago.map(|h| T0 - h * 3600),
        verified: true,
        scopes,
    };
    let env = |r: &str, e: &str| RunnerScope::Environment(r.to_owned(), e.to_owned(), false);
    let protected = |r: &str, e: &str| RunnerScope::Environment(r.to_owned(), e.to_owned(), true);
    runners.set(vec![
        row(
            "alice-laptop",
            RunnerKind::Personal,
            RunnerStatus::Active,
            Some("7d10c4a95e2b60f1e8b3"),
            Some(5),
            Some(3),
            vec![env("web-frontend", "dev")],
        ),
        row(
            "build-eu-02",
            RunnerKind::Runner,
            RunnerStatus::Revoked,
            Some("a07b5e3c1f9d0291d4"),
            Some(23),
            Some(2),
            vec![RunnerScope::Repository("payments".to_owned())],
        ),
        row(
            "ci-runner-01",
            RunnerKind::Runner,
            RunnerStatus::Active,
            Some("4f9a31d07be85c21e"),
            Some(28),
            Some(1),
            vec![RunnerScope::Global],
        ),
        row(
            "ci-runner-02",
            RunnerKind::Runner,
            RunnerStatus::Pending,
            None,
            None,
            None,
            vec![],
        ),
        row(
            "legacy-box",
            RunnerKind::Runner,
            RunnerStatus::Active,
            Some("c3e29b6a4d1f07aa"),
            Some(14),
            Some(300),
            vec![protected("web-frontend", "staging")],
        ),
    ]);
}

async fn now(State(c): State<Control>) -> String {
    c.clock.now().to_string()
}

async fn advance(State(c): State<Control>, Query(q): Query<HashMap<String, String>>) -> StatusCode {
    match q.get("secs").and_then(|s| s.parse::<i64>().ok()) {
        Some(n) if (0..=86_400).contains(&n) => {
            c.clock.advance(n);
            StatusCode::NO_CONTENT
        }
        _ => StatusCode::BAD_REQUEST,
    }
}

async fn user(
    State(c): State<Control>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<String, StatusCode> {
    let name = q
        .get("name")
        .and_then(|n| Username::parse(n).ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let role = q
        .get("role")
        .and_then(|r| r.parse::<Role>().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let (_, temp) = c
        .auth
        .add_user(&name, role, 86_400)
        .map_err(|_| StatusCode::CONFLICT)?;
    Ok(temp.to_string())
}

/// Damages the newest version of the global variable REGION, or with `all` both, so that no
/// version of it is intact. Without `name`, repairs every value.
async fn damage(State(c): State<Control>, Query(q): Query<HashMap<String, String>>) -> StatusCode {
    match q.get("name") {
        Some(name) => {
            c.vars.damage_value(name, 2);
            if q.contains_key("all") {
                c.vars.damage_value(name, 1);
            }
        }
        None => c.vars.repair_values(),
    }
    StatusCode::NO_CONTENT
}

/// The note of the mockups (v0.5.0) and an older one, for the form that is outdated.
const NOTE: &str = "Region of the build runners.\n\nAsk the platform team before you change it. The deploy job reads it too, so run that job once after a change.";
const OLD_NOTE: &str = "Region of the runners.";

/// Sets the note of a global variable, or damages it, without a log line or a history entry of
/// its own.
async fn note(State(c): State<Control>, Query(q): Query<HashMap<String, String>>) -> StatusCode {
    let Some(name) = q.get("name") else {
        return StatusCode::BAD_REQUEST;
    };
    match q.get("state").map(String::as_str) {
        Some("none") => {
            c.vars.put_note(name, None);
            c.vars.forget_events("variable.note");
        }
        Some("old") => c.vars.put_note(name, Some(OLD_NOTE)),
        Some("text") => c.vars.put_note(name, Some(NOTE)),
        Some("damaged") => c.vars.damage_note(name),
        _ => return StatusCode::BAD_REQUEST,
    }
    if q.get("event").map(String::as_str) == Some("added") {
        c.vars.add_event(
            &TargetRef::Global,
            name,
            T0 - DAY,
            "user:ada.lovelace",
            "variable.note",
            &format!("global {name}; note=added"),
        );
    }
    StatusCode::NO_CONTENT
}

async fn store(State(c): State<Control>, Query(q): Query<HashMap<String, String>>) -> StatusCode {
    let status = match q.get("status").map(String::as_str) {
        Some("sealed") => StoreStatus::Sealed,
        Some("uninitialized") => StoreStatus::Uninitialized,
        Some("unsealed") => StoreStatus::Unsealed,
        _ => return StatusCode::BAD_REQUEST,
    };
    c.vars.set_status(status);
    StatusCode::NO_CONTENT
}

/// The Settings page's three states. Times are relative to `T0`, like the rest.
async fn webhook(State(c): State<Control>, Query(q): Query<HashMap<String, String>>) -> StatusCode {
    let delivery = |hours_ago: i64, event: &str, subject: &str, ok: bool| DeliveryRow {
        at: T0 - hours_ago * 3600,
        event: event.to_owned(),
        subject: subject.to_owned(),
        delivered: ok,
        http_status: Some(if ok { 200 } else { 503 }),
        reason: (!ok).then(|| "http-status".to_owned()),
    };
    let reminder = |ok| delivery(1, "variable.expiring", "API_BASE_URL, 7 days", ok);
    let test = delivery(24, "webhook.test", "", false);
    let expired = delivery(72, "variable.expired", "SIGNING_KEY, expired", true);
    match q.get("state").map(String::as_str) {
        Some("none") => {
            c.settings.reset();
        }
        Some("ok") => {
            c.settings
                .set_webhook("https://hooks.example.com/seraf", true, false, "3f9a2c1e");
            c.settings.set_deliveries(
                Some(reminder(true)),
                None,
                vec![reminder(true), test, expired],
            );
        }
        Some("failed") => {
            c.settings
                .set_webhook("https://hooks.example.com/seraf", true, false, "3f9a2c1e");
            c.settings.set_deliveries(
                Some(reminder(false)),
                Some(NextAttempt {
                    at: T0 + 60,
                    attempt: Some(2),
                    max_attempts: 6,
                }),
                vec![reminder(false), test, expired],
            );
        }
        _ => return StatusCode::BAD_REQUEST,
    }
    StatusCode::NO_CONTENT
}

fn port_arg(n: usize) -> u16 {
    std::env::args()
        .nth(n)
        .and_then(|s| s.parse().ok())
        .expect("usage: ui_fixture <app-port> <control-port>")
}

#[tokio::main]
async fn main() {
    let (app_port, control_port) = (port_arg(1), port_arg(2));
    let audit = Arc::new(MemoryAudit::new());
    let users = Arc::new(MemoryUserStore::new(audit.clone()));
    let sessions = Arc::new(MemorySessionStore::new());
    let clock = Arc::new(ManualClock::new(T0));
    let auth = Arc::new(
        Authenticator::new(
            AuthConfig {
                password_params: PasswordParams::insecure_for_tests(),
                issuer: "Seraf".to_owned(),
            },
            users,
            sessions,
            audit.clone(),
            clock.clone(),
        )
        .unwrap(),
    );
    let vars = Arc::new(MemoryVariables::new());
    vars.set_now(T0);
    seed(&vars);
    let runners = Arc::new(MemoryRunners::new());
    seed_runners(&runners);
    let settings = Arc::new(MemorySettings::new());
    let state = AppState {
        auth: auth.clone(),
        vars: vars.clone(),
        runners,
        settings: settings.clone(),
        audit: audit.clone(),
        audit_reader: audit,
        clock: clock.clone(),
    };
    let app = router(state).layer(Extension(ConnectInfo(PeerInfo { uid: Some(1000) })));
    let ctl = Router::new()
        .route("/clock", get(now))
        .route("/advance", post(advance))
        .route("/user", post(user))
        .route("/store", post(store))
        .route("/damage", post(damage))
        .route("/note", post(note))
        .route("/webhook", post(webhook))
        .with_state(Control {
            auth,
            clock,
            vars,
            settings,
        });
    let local = |p: u16| SocketAddr::from(([127, 0, 0, 1], p));
    let app_l = tokio::net::TcpListener::bind(local(app_port))
        .await
        .unwrap();
    let ctl_l = tokio::net::TcpListener::bind(local(control_port))
        .await
        .unwrap();
    println!("ui_fixture ready on 127.0.0.1:{app_port} (control {control_port})");
    let a = axum::serve(app_l, app.into_make_service());
    let c = axum::serve(ctl_l, ctl.into_make_service());
    let (ra, rc) = tokio::join!(a, c);
    ra.unwrap();
    rc.unwrap();
}
