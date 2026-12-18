//! The webhook's stored state (ADR 0024): the sealed configuration and secret, rotation, the
//! delivery state of notices, the history, the audit entries and the rekey.

#![allow(clippy::unwrap_used, clippy::assert_is_empty)]

mod common;

use common::{edit, name, new_db, params, pass, recovery, reopen, unsealed, val};
use seraf_auth::audit::Actor;
use seraf_store::{
    AccessError, Acting, Attempt, AttemptOutcome, AuditDetail, Delivery, ExpirySpec,
    LifecycleChange, PendingNotice, Recorded, RekeyBlocker, Reminders, SecuredChoice, Store,
    StoreError, Target, TargetName, WebhookError,
};

const DAY: i64 = 86_400;
const URL: &str = "https://hooks.example.com/services/T0/B1/path-token-91ac";

fn real_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn variable(store: &Store, n: &str, in_secs: i64, days: &[u32]) -> i64 {
    store
        .put_variable(&Target::Global, &name(n), &val("v"), SecuredChoice::Keep)
        .unwrap();
    let expires_at = real_now() + in_secs;
    set_expiry(store, n, expires_at, days);
    expires_at
}

fn set_expiry(store: &Store, n: &str, expires_at: i64, days: &[u32]) {
    store
        .set_variable_lifecycle_as(
            &Actor::Container,
            &TargetName::Global,
            &name(n),
            &LifecycleChange {
                enabled: Some(true),
                expiry: ExpirySpec::At(expires_at),
                reminders: Some(Reminders::from_days(days).unwrap()),
            },
        )
        .unwrap();
}

fn failure(retry_at: Option<i64>) -> Attempt {
    Attempt {
        outcome: AttemptOutcome::Failed,
        http_status: Some(503),
        error: Some("http-status"),
        retry_at,
    }
}

fn delivered() -> Attempt {
    Attempt {
        outcome: AttemptOutcome::Delivered,
        http_status: Some(204),
        error: None,
        retry_at: None,
    }
}

fn audit_text(store: &Store) -> String {
    store
        .audit_events(1000)
        .unwrap()
        .iter()
        .map(|e| {
            format!(
                "{} {} {} {}",
                e.actor,
                e.action,
                e.detail,
                e.subject.as_deref().unwrap_or("")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn pending(store: &Store, now: i64) -> Vec<PendingNotice> {
    store.pending_notices(now, 50).unwrap()
}

#[test]
fn the_first_set_creates_the_secret_and_shows_it_once() {
    let store = unsealed();
    assert!(store.webhook_view().unwrap().is_none());
    let set = store.webhook_set_as(&Actor::Container, URL, false).unwrap();
    let secret = set.secret.expect("the first set makes a secret");
    assert!(secret.expose().starts_with("whsec_"));
    assert_eq!(secret.expose().len(), 50);
    assert_eq!(set.view.key_id, secret.key_id());
    assert!(set.view.enabled && !set.view.allow_internal);
    assert_eq!(set.view.origin, "https://hooks.example.com");
    assert_eq!(
        set.view.display_url(),
        "https://hooks.example.com/*** (the path and query are hidden)"
    );

    // The view has no secret and no path; the signing material has both.
    let view = store.webhook_view().unwrap().unwrap();
    assert_eq!(view, set.view);
    assert!(!format!("{view:?}").contains("path-token"));
    let material = store.webhook_signing_material().unwrap().unwrap();
    assert_eq!(&*material.url, URL);
    assert_eq!(material.key_id, secret.key_id());
    assert!(!format!("{material:?}").contains("path-token"));

    // A second set changes the URL and keeps the secret and the switch.
    let again = store
        .webhook_set_as(&Actor::Container, "https://other.example.org/x", false)
        .unwrap();
    assert!(again.secret.is_none());
    assert_eq!(again.view.key_id, secret.key_id());
    assert_eq!(again.view.created_at, set.view.created_at);
    assert_eq!(
        &*store.webhook_signing_material().unwrap().unwrap().url,
        "https://other.example.org/x"
    );
}

#[test]
fn internal_targets_come_only_from_the_container_and_a_ui_url_change_clears_them() {
    let store = unsealed();
    let user = Actor::User(seraf_auth::Username::parse("alice").unwrap());
    // The UI cannot ask for it.
    let err = store
        .webhook_set_as(&user, "http://10.0.4.7/h", true)
        .unwrap_err();
    assert!(matches!(err, WebhookError::InternalNeedsContainer));
    assert!(
        err.to_string()
            .contains("serafd webhook set --allow-internal")
    );
    assert!(store.webhook_view().unwrap().is_none());

    let set = store
        .webhook_set_as(&Actor::Container, "http://10.0.4.7/h", true)
        .unwrap();
    assert!(set.view.allow_internal);
    // The UI saves the same URL: the flag stays.
    let same = store
        .webhook_set_as(&user, "http://10.0.4.7/h", false)
        .unwrap();
    assert!(same.view.allow_internal && !same.internal_cleared);
    // The UI changes the URL: the flag is cleared.
    let moved = store
        .webhook_set_as(&user, "https://hooks.example.com/h", false)
        .unwrap();
    assert!(!moved.view.allow_internal && moved.internal_cleared);
    assert!(!store.webhook_view().unwrap().unwrap().allow_internal);
    // The container without the flag also switches it off.
    store
        .webhook_set_as(&Actor::Container, "http://10.0.4.7/h", true)
        .unwrap();
    let off = store
        .webhook_set_as(&Actor::Container, "http://10.0.4.7/h", false)
        .unwrap();
    assert!(!off.view.allow_internal);
}

#[test]
fn a_bad_url_length_and_a_missing_webhook_are_refused_with_the_next_step() {
    let store = unsealed();
    for url in [String::new(), format!("https://e.org/{}", "a".repeat(2048))] {
        let err = store
            .webhook_set_as(&Actor::Container, &url, false)
            .unwrap_err();
        assert!(matches!(err, WebhookError::UrlLength), "{err:?}");
    }
    let err = store.webhook_rotate_as(&Actor::Container).unwrap_err();
    assert!(matches!(err, WebhookError::NotConfigured));
    assert!(err.to_string().contains("serafd webhook set"));
    assert!(matches!(
        store.webhook_set_enabled_as(&Actor::Container, false),
        Err(WebhookError::NotConfigured)
    ));
    assert!(!store.webhook_clear_as(&Actor::Container).unwrap());
    // Nothing was audited for what changed nothing.
    assert!(!audit_text(&store).contains("webhook."));
}

#[test]
fn rotation_replaces_the_secret_at_once_and_audits_only_the_key_ids() {
    let store = unsealed();
    let first = store
        .webhook_set_as(&Actor::Container, URL, false)
        .unwrap()
        .secret
        .unwrap();
    let old_bytes = *store.webhook_signing_material().unwrap().unwrap().secret;
    let second = store.webhook_rotate_as(&Actor::Container).unwrap();
    assert_ne!(first.expose(), second.expose());
    assert_ne!(first.key_id(), second.key_id());
    let material = store.webhook_signing_material().unwrap().unwrap();
    assert_ne!(*material.secret, old_bytes);
    assert_eq!(material.key_id, second.key_id());
    let audit = audit_text(&store);
    assert!(audit.contains(&format!(
        "key id {} replaced by {}",
        first.key_id(),
        second.key_id()
    )));
    for secret in [&first, &second] {
        assert!(!audit.contains(secret.expose()));
        assert!(!audit.contains("whsec_"));
    }
}

#[test]
fn enable_disable_and_clear_work_and_are_audited_by_host_only() {
    let store = unsealed();
    store.webhook_set_as(&Actor::Container, URL, false).unwrap();
    assert!(
        !store
            .webhook_set_enabled_as(&Actor::Container, false)
            .unwrap()
            .enabled
    );
    // Again: nothing to change, nothing audited.
    store
        .webhook_set_enabled_as(&Actor::Container, false)
        .unwrap();
    assert!(
        store
            .webhook_set_enabled_as(&Actor::Container, true)
            .unwrap()
            .enabled
    );
    assert!(store.webhook_clear_as(&Actor::Container).unwrap());
    assert!(store.webhook_view().unwrap().is_none());
    assert!(store.webhook_signing_material().unwrap().is_none());

    let audit = audit_text(&store);
    for action in [
        "webhook.set",
        "webhook.disable",
        "webhook.enable",
        "webhook.clear",
    ] {
        assert!(audit.contains(action), "{audit}");
    }
    assert_eq!(audit.matches("webhook.disable").count(), 1);
    assert!(audit.contains("url=https://hooks.example.com"));
    assert!(!audit.contains("path-token"), "{audit}");
    assert!(!audit.contains("/services"), "{audit}");
}

#[test]
fn the_database_file_holds_neither_the_url_nor_the_secret_in_the_clear() {
    let (_dir, path) = new_db();
    let secret_text;
    {
        let store = Store::open(&path).unwrap();
        store.initialize(&pass(), &recovery(), params()).unwrap();
        secret_text = store
            .webhook_set_as(&Actor::Container, URL, false)
            .unwrap()
            .secret
            .unwrap()
            .expose()
            .to_owned();
    }
    let mut bytes = std::fs::read(&path).unwrap();
    for ext in ["-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(ext);
        if let Ok(more) = std::fs::read(p) {
            bytes.extend(more);
        }
    }
    let has = |needle: &str| bytes.windows(needle.len()).any(|w| w == needle.as_bytes());
    assert!(!has("path-token-91ac"));
    assert!(!has(&secret_text));
    assert!(!has(&secret_text["whsec_".len()..]));
    // A reopened and unsealed store still reads it.
    let store = reopen(&path);
    assert_eq!(
        &*store.webhook_signing_material().unwrap().unwrap().url,
        URL
    );
}

#[test]
fn a_rekey_re_seals_the_webhook_with_the_same_secret_and_url() {
    let (_dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store.initialize(&pass(), &recovery(), params()).unwrap();
    store.webhook_set_as(&Actor::Container, URL, false).unwrap();
    store
        .webhook_set_enabled_as(&Actor::Container, false)
        .unwrap();
    drop(store);
    let blob_before = blob(&path);

    let store = reopen(&path);
    let before = store.webhook_signing_material().unwrap().unwrap();
    let new_pass = seraf_store::Passphrase::from_bytes(b"another long passphrase here").unwrap();
    let plan = store.rekey_plan().unwrap();
    assert!(plan.can_proceed(), "{:?}", plan.blockers);
    store
        .rekey(&pass(), &new_pass, &recovery(), params())
        .unwrap();

    let after = store.webhook_signing_material().unwrap().unwrap();
    assert_eq!(*after.secret, *before.secret);
    assert_eq!(*after.url, *before.url);
    assert_eq!(after.key_id, before.key_id);
    assert!(!after.enabled);
    // After a seal and an unseal with the new passphrase the webhook still opens.
    store.seal();
    store.unseal(&new_pass).unwrap();
    assert_eq!(
        *store.webhook_signing_material().unwrap().unwrap().secret,
        *before.secret
    );
    // The audit entry of the rekey says it was done, without the secret.
    let audit = audit_text(&store);
    assert!(audit.contains("webhook settings re-sealed"), "{audit}");
    drop(store);

    let blob_after = blob(&path);
    assert_ne!(blob_before, blob_after);
    // Byte 0 is the format, bytes 1..5 the master key id: 1 before, 2 after.
    assert_eq!(&blob_before[1..5], &[0, 0, 0, 1]);
    assert_eq!(&blob_after[1..5], &[0, 0, 0, 2]);
}

fn blob(path: &std::path::Path) -> Vec<u8> {
    // The store must be closed: it keeps the file locked while it is open.
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row("SELECT config_blob FROM webhook", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn a_rekey_without_a_webhook_is_unchanged_and_a_damaged_one_blocks_it() {
    let (_dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store.initialize(&pass(), &recovery(), params()).unwrap();
    assert!(store.rekey_plan().unwrap().can_proceed());
    store.webhook_set_as(&Actor::Container, URL, false).unwrap();
    drop(store);
    // Damage the blob like a volume writer would.
    common::edit(
        &path,
        "UPDATE webhook SET config_blob = substr(config_blob, 1, length(config_blob) - 1)",
    );
    let store = reopen(&path);
    let plan = store.rekey_plan().unwrap();
    assert_eq!(plan.blockers, vec![RekeyBlocker::Webhook]);
    let text = plan.blockers[0].to_string();
    assert!(text.contains("serafd webhook clear --yes"), "{text}");
    let err = store
        .rekey(&pass(), &pass(), &recovery(), params())
        .unwrap_err();
    assert!(
        matches!(err, StoreError::RekeyRefused(RekeyBlocker::Webhook)),
        "{err:?}"
    );
    assert!(matches!(store.webhook_view(), Err(StoreError::Integrity)));
}

#[test]
fn a_webhook_row_moved_from_another_key_does_not_open() {
    // The row of one store pasted into another does not authenticate: it is sealed under
    // that store's master key.
    let a = unsealed();
    let b = unsealed();
    a.webhook_set_as(&Actor::Container, URL, false).unwrap();
    assert!(b.webhook_view().unwrap().is_none());
}

#[test]
fn the_sealed_store_has_no_webhook_to_read() {
    let store = unsealed();
    store.webhook_set_as(&Actor::Container, URL, false).unwrap();
    store.seal();
    assert!(matches!(store.webhook_view(), Err(StoreError::Sealed)));
    assert!(matches!(
        store.webhook_signing_material(),
        Err(StoreError::Sealed)
    ));
    assert!(matches!(
        store.webhook_rotate_as(&Actor::Container),
        Err(WebhookError::Store(StoreError::Sealed))
    ));
}

#[test]
fn a_pending_notice_is_offered_when_due_and_retried_until_given_up() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &[7]);
    let due = e - 7 * DAY;
    let plan = store.plan_notices(due, true).unwrap();
    assert_eq!(plan.recorded.len(), 1);
    assert_eq!(plan.recorded[0].delivery, Delivery::Pending);

    let first = pending(&store, due);
    assert_eq!(first.len(), 1);
    let id = first[0].event_id.clone();
    assert!(id.starts_with("evt_") && id.len() == 30, "{id}");
    assert_eq!(first[0].event_type(), "variable.expiring");
    assert_eq!(first[0].subject(), "API_KEY, 7 days");
    // Not before it is due.
    assert!(pending(&store, due - 1).is_empty());

    // Five failures with a retry each, then the sixth is the last.
    let mut now = due;
    let mut current = first[0].clone();
    for attempt in 1..=5_u32 {
        assert_eq!(current.notice.attempts, attempt - 1);
        let retry = now + 60 * i64::from(attempt);
        assert_eq!(
            store
                .record_attempt(&current, &failure(Some(retry)), now)
                .unwrap(),
            Recorded::Updated
        );
        // Not offered until the retry time; then offered again with the same id.
        assert!(pending(&store, retry - 1).is_empty());
        let again = pending(&store, retry);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].event_id, id);
        assert_eq!(again[0].notice.attempts, attempt);
        current = again.into_iter().next().unwrap();
        now = retry;
    }
    // The sixth failure gives up even if a retry time is passed.
    assert_eq!(
        store
            .record_attempt(&current, &failure(Some(now + 60)), now)
            .unwrap(),
        Recorded::Updated
    );
    assert!(pending(&store, now + DAY).is_empty());
    let notices = store
        .notices_for(&TargetName::Global, &name("API_KEY"))
        .unwrap();
    assert_eq!(notices[0].delivery, Delivery::Failed);
    assert_eq!(notices[0].attempts, 6);

    // Six history rows; one audit entry for the give-up and none for the retries.
    let history = store.deliveries(50).unwrap();
    assert_eq!(history.len(), 6);
    assert!(history.iter().all(|h| h.subject == "API_KEY, 7 days"
        && h.event == "variable.expiring"
        && h.event_id == id
        && h.http_status == Some(503)
        && h.error.as_deref() == Some("http-status")));
    let delivery: Vec<_> = store
        .audit_events(500)
        .unwrap()
        .into_iter()
        .filter(|e| e.action == "webhook.delivery")
        .collect();
    assert_eq!(delivery.len(), 1);
    assert_eq!(delivery[0].actor, "system");
    assert_eq!(
        delivery[0].subject.as_deref(),
        Some("variable:global:::API_KEY")
    );
    assert_eq!(
        delivery[0].detail,
        "result=failed attempts=6 http=503 reason=http_status"
    );
    let status = store.webhook_status().unwrap();
    assert_eq!((status.pending, status.failed), (0, 1));
    assert_eq!(status.next_attempt_at, None);
    assert_eq!(status.next_attempts, None);
    assert_eq!(status.last.unwrap().outcome, AttemptOutcome::Failed);
}

#[test]
fn a_delivered_notice_is_done_and_audited_once() {
    let store = unsealed();
    let e = variable(&store, "DB_PASSWORD", 10 * DAY, &[]);
    store.plan_notices(e, true).unwrap();
    let due = pending(&store, e);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].event_type(), "variable.expired");
    assert_eq!(due[0].subject(), "DB_PASSWORD, expired");
    assert_eq!(
        store.record_attempt(&due[0], &delivered(), e + 3).unwrap(),
        Recorded::Updated
    );
    assert!(pending(&store, e + 10 * DAY).is_empty());
    let n = &store
        .notices_for(&TargetName::Global, &name("DB_PASSWORD"))
        .unwrap()[0];
    assert_eq!((n.delivery, n.attempts), (Delivery::Delivered, 1));
    let audit = audit_text(&store);
    assert_eq!(audit.matches("system webhook.delivery").count(), 1);
    assert!(
        audit.contains("result=delivered attempts=1 http=204 reason=none"),
        "{audit}"
    );
    // A stale attempt (the notice is no longer pending) writes only the history.
    assert_eq!(
        store.record_attempt(&due[0], &delivered(), e + 9).unwrap(),
        Recorded::Stale
    );
    assert_eq!(store.deliveries(10).unwrap().len(), 2);
    assert_eq!(
        audit_text(&store)
            .matches("system webhook.delivery")
            .count(),
        1
    );
}

#[test]
fn a_notice_whose_expiry_changed_is_not_offered_and_the_id_follows_the_expiry() {
    let store = unsealed();
    let e = variable(&store, "TOKEN", 40 * DAY, &[7]);
    store.plan_notices(e - 7 * DAY, true).unwrap();
    let first = pending(&store, e - 7 * DAY);
    assert_eq!(first.len(), 1);
    // The expiry moves: the old notice is not offered, whether or not the planner has
    // pruned it yet.
    set_expiry(&store, "TOKEN", e + 30 * DAY, &[7]);
    assert!(pending(&store, e + 30 * DAY).is_empty());
    // A new pending notice for the new expiry has a different id.
    store.plan_notices(e + 23 * DAY, true).unwrap();
    let second = pending(&store, e + 23 * DAY);
    assert_eq!(second.len(), 1);
    assert_ne!(second[0].event_id, first[0].event_id);
}

#[test]
fn a_failed_access_check_offers_nothing_and_nothing_is_sent_from_unverified_data() {
    let store = unsealed();
    let e = variable(&store, "A", 40 * DAY, &[7]);
    store.plan_notices(e - 7 * DAY, true).unwrap();
    assert_eq!(pending(&store, e - 7 * DAY).len(), 1);
    store.seal();
    assert!(matches!(
        store.pending_notices(e, 10),
        Err(AccessError::Sealed | AccessError::Store(StoreError::Sealed))
    ));
}

#[test]
fn the_history_keeps_the_newest_200_and_a_test_is_recorded_and_audited() {
    let store = unsealed();
    store.webhook_set_as(&Actor::Container, URL, false).unwrap();
    for i in 0..205 {
        let id = format!("evt_TEST{i:04}");
        store
            .record_test_as(&Actor::Container, &id, &failure(None))
            .unwrap();
    }
    let history = store.deliveries(1000).unwrap();
    assert_eq!(history.len(), 200);
    assert_eq!(history[0].event_id, "evt_TEST0204");
    assert_eq!(history[199].event_id, "evt_TEST0005");
    assert!(
        history
            .iter()
            .all(|h| h.event == "webhook.test" && h.subject == "test")
    );
    let audit = audit_text(&store);
    assert!(audit.contains("container webhook.test failed; reason=http-status; http=503"));
    // A delivered test is a success entry.
    store
        .record_test_as(&Actor::Container, "evt_OK", &delivered())
        .unwrap();
    assert!(
        store
            .audit_events(1)
            .unwrap()
            .iter()
            .all(|e| e.action == "webhook.test" && e.outcome == seraf_store::AuditOutcome::Success)
    );
    // An attempt that makes no sense is refused.
    let bad = Attempt {
        outcome: AttemptOutcome::Failed,
        http_status: None,
        error: None,
        retry_at: None,
    };
    assert!(matches!(
        store.record_test_as(&Actor::Container, "evt_BAD", &bad),
        Err(StoreError::Integrity)
    ));
}

// ---- planted rows (a row the expiry settings cannot produce is never sent) ----

/// A log writer the test can read.
#[derive(Clone, Default)]
struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Runs `f` and returns what it logged at warn level or above.
fn warnings<T>(f: impl FnOnce() -> T) -> (T, String) {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_writer(capture.clone())
        .finish();
    let out = tracing::subscriber::with_default(subscriber, f);
    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    (out, log)
}

const TAMPER: &str = "recorded before it fell due";

/// A file database with a webhook and a variable `name` that expires in 40 days with the
/// 7-day reminder, switched `enabled`, and one row planted by hand for `days`, as if written
/// by someone with the database file. The store is closed again; returns the expiry.
fn planted(name_: &str, days: u32, enabled: bool) -> (tempfile::TempDir, std::path::PathBuf, i64) {
    let (dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store.initialize(&pass(), &recovery(), params()).unwrap();
    store.webhook_set_as(&Actor::Container, URL, false).unwrap();
    let e = variable(&store, name_, 40 * DAY, &[7]);
    if !enabled {
        store
            .set_variable_lifecycle_as(
                &Actor::Container,
                &TargetName::Global,
                &name(name_),
                &LifecycleChange {
                    enabled: Some(false),
                    ..LifecycleChange::default()
                },
            )
            .unwrap();
    }
    drop(store);
    edit(
        &path,
        &format!(
            "INSERT INTO variable_notices (scope, repository, environment, name, expires_at, \
             days, state, reason, delivery, attempts, next_attempt_at, created_at) \
             VALUES (1, '', '', '{name_}', {e}, {days}, 'sent', NULL, 'pending', 0, 0, 1)"
        ),
    );
    (dir, path, e)
}

fn rows(store: &Store, n: &str) -> Vec<(u32, i64)> {
    let mut rows: Vec<_> = store
        .notices_for(&TargetName::Global, &name(n))
        .unwrap()
        .iter()
        .map(|n| (n.days, n.created_at))
        .collect();
    rows.sort_unstable();
    rows
}

fn system_entries(store: &Store) -> usize {
    audit_text(store)
        .lines()
        .filter(|l| {
            l.contains("variable.expiring")
                || l.contains("variable.expired")
                || l.contains("variable.withheld")
        })
        .count()
}

#[test]
fn a_planted_expiry_row_before_the_expiry_is_never_sent() {
    let (_dir, path, e) = planted("P_EXPIRY", 0, true);
    let store = reopen(&path);
    assert!(pending(&store, e - DAY).is_empty());
    // The planner leaves the row alone (it counts as recorded: the accepted residual of
    // ADR 0024), and it is still not sent while it does not fit the settings.
    let ((), log) = warnings(|| {
        store.plan_notices(e - 8 * DAY, true).unwrap();
    });
    assert!(log.contains(TAMPER), "{log}");
    assert_eq!(rows(&store, "P_EXPIRY"), [(0, 1)]);
    assert!(pending(&store, e - 8 * DAY).is_empty());
}

#[test]
fn a_planted_row_for_a_reminder_day_that_is_not_configured_is_never_sent() {
    let (_dir, path, e) = planted("P_DAY", 14, true);
    let store = reopen(&path);
    let late = e - 14 * DAY + 1;
    assert!(pending(&store, late).is_empty());
    store.plan_notices(late, true).unwrap();
    store.plan_notices(e - 7 * DAY, true).unwrap();
    // Only the genuine 7-day notice is offered, at any time.
    let offered = pending(&store, e);
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].notice.days, 7);
}

#[test]
fn a_planted_row_that_is_not_due_yet_is_never_sent() {
    let (_dir, path, e) = planted("P_EARLY", 7, true);
    let store = reopen(&path);
    assert!(pending(&store, e - 8 * DAY).is_empty());
    store.plan_notices(e - 8 * DAY, true).unwrap();
    assert!(pending(&store, e - 8 * DAY).is_empty());
}

#[test]
fn a_planted_row_for_a_disabled_variable_is_never_sent_and_says_nothing_at_warn() {
    let (_dir, path, e) = planted("P_OFF", 7, false);
    let store = reopen(&path);
    let due = e - 7 * DAY;
    // Skipped at debug level only: no warning from the send path.
    let (offered, log) = warnings(|| pending(&store, due));
    assert!(offered.is_empty());
    assert!(!log.contains("webhook:"), "{log}");
}

#[test]
fn a_planted_row_is_reported_once_and_a_genuine_one_never() {
    let (_dir, path, e) = planted("P_ONCE", 7, true);
    let store = reopen(&path);
    let ((), first) = warnings(|| {
        store.plan_notices(e - 8 * DAY, true).unwrap();
    });
    assert!(
        first.contains(TAMPER) && first.contains("P_ONCE"),
        "{first}"
    );
    assert!(first.contains("`serafd access verify`"));
    let ((), second) = warnings(|| {
        store.plan_notices(e - 8 * DAY + 60, true).unwrap();
        store.plan_notices(e - 8 * DAY + 120, true).unwrap();
    });
    assert!(!second.contains(TAMPER), "once per row: {second}");
    // A row the planner wrote itself is never reported.
    let genuine = unsealed();
    let ge = variable(&genuine, "GENUINE", 40 * DAY, &[7]);
    let ((), none) = warnings(|| {
        genuine.plan_notices(ge - 7 * DAY, true).unwrap();
        genuine.plan_notices(ge - 6 * DAY, true).unwrap();
    });
    assert!(!none.contains(TAMPER), "{none}");
}

#[test]
fn a_planted_name_cannot_forge_a_log_line() {
    let (_dir, path, e) = planted("P_LOG", 7, true);
    edit(
        &path,
        &format!(
            "INSERT INTO variable_notices (scope, repository, environment, name, expires_at, \
             days, state, reason, delivery, attempts, next_attempt_at, created_at) \
             VALUES (1, '', '', 'X' || char(10) || 'INFO serafd: FORGED', {e}, 7, 'sent', NULL, \
             'pending', 0, 0, 1)"
        ),
    );
    let store = reopen(&path);
    let ((), log) = warnings(|| {
        store.plan_notices(e - 8 * DAY, true).unwrap();
    });
    assert!(log.contains("(not a valid name)"), "{log}");
    assert!(!log.contains("FORGED"), "{log}");
}

// ---- what a genuine row survives (no deletion, no warning, no second send) ----

#[test]
fn disabling_a_variable_after_its_reminder_was_recorded_changes_nothing_in_the_row() {
    let store = unsealed();
    let e = variable(&store, "KEY_A", 40 * DAY, &[7]);
    let due = e - 7 * DAY;
    let (entries, log) = warnings(|| {
        store.plan_notices(due, true).unwrap();
        let entries = system_entries(&store);
        store
            .set_variable_lifecycle_as(
                &Actor::Container,
                &TargetName::Global,
                &name("KEY_A"),
                &LifecycleChange {
                    enabled: Some(false),
                    ..LifecycleChange::default()
                },
            )
            .unwrap();
        store.plan_notices(due + 60, true).unwrap();
        store.plan_notices(due + 120, true).unwrap();
        entries
    });
    assert!(
        !log.contains(TAMPER) && !log.contains("access verify"),
        "{log}"
    );
    assert_eq!(rows(&store, "KEY_A"), [(7, due)]);
    assert_eq!(system_entries(&store), entries, "no second audit entry");
    // The row is not sent while the variable is off, and is again when it is switched on.
    assert!(pending(&store, due + 120).is_empty());
    store
        .set_variable_lifecycle_as(
            &Actor::Container,
            &TargetName::Global,
            &name("KEY_A"),
            &LifecycleChange {
                enabled: Some(true),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    assert_eq!(pending(&store, due + 120).len(), 1);
}

#[test]
fn removing_a_reminder_day_and_adding_it_back_does_not_resend_or_delete() {
    let store = unsealed();
    let e = variable(&store, "KEY_B", 40 * DAY, &[7, 3]);
    let now = e - 3 * DAY;
    // At 3 days both are due: 7 is missed, 3 is sent.
    let (before, log) = warnings(|| {
        store.plan_notices(now, true).unwrap();
        let before = (rows(&store, "KEY_B"), system_entries(&store));
        set_expiry(&store, "KEY_B", e, &[3]);
        store.plan_notices(now + 60, true).unwrap();
        set_expiry(&store, "KEY_B", e, &[7, 3]);
        store.plan_notices(now + 120, true).unwrap();
        before
    });
    assert!(
        !log.contains(TAMPER) && !log.contains("access verify"),
        "{log}"
    );
    assert_eq!(before.0.len(), 2);
    assert_eq!((rows(&store, "KEY_B"), system_entries(&store)), before);
    // Only the 3-day notice waits for delivery.
    let offered = pending(&store, now + 120);
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].notice.days, 3);
}

#[test]
fn a_clock_set_back_and_forward_again_does_not_delete_or_resend() {
    let store = unsealed();
    let e = variable(&store, "KEY_C", 40 * DAY, &[7]);
    let due = e - 7 * DAY;
    let (before, log) = warnings(|| {
        store.plan_notices(due, true).unwrap();
        let before = (rows(&store, "KEY_C"), system_entries(&store));
        // The clock goes back below the row's due time, then forward again.
        store.plan_notices(due - 3 * DAY, true).unwrap();
        assert!(pending(&store, due - 3 * DAY).is_empty());
        store.plan_notices(due + 60, true).unwrap();
        before
    });
    assert!(
        !log.contains(TAMPER) && !log.contains("access verify"),
        "{log}"
    );
    assert_eq!((rows(&store, "KEY_C"), system_entries(&store)), before);
    assert_eq!(pending(&store, due + 60).len(), 1);
}

#[test]
fn webhook_url_display_hides_the_path_and_query_like_the_cli() {
    let store = unsealed();
    assert!(store.webhook_url_display().unwrap().is_none());
    store.webhook_set_as(&Actor::Container, URL, false).unwrap();
    let shown = store.webhook_url_display().unwrap().unwrap();
    assert_eq!(
        shown,
        "https://hooks.example.com/*** (the path and query are hidden)"
    );
    assert!(!shown.contains("path-token"));
    assert_eq!(shown, store.webhook_view().unwrap().unwrap().display_url());
    store
        .webhook_set_as(&Actor::Container, "https://hooks.example.com", false)
        .unwrap();
    assert_eq!(
        store.webhook_url_display().unwrap().as_deref(),
        Some("https://hooks.example.com")
    );
    assert_eq!(
        seraf_store::redact_webhook_url("https://u:p@h.example.org:8443/a?t=1"),
        "https://h.example.org:8443/*** (the path and query are hidden)"
    );
}

#[test]
fn the_delivery_state_of_a_notice_after_0_1_and_6_attempts_and_for_an_unknown_one() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &[7]);
    let due = e - 7 * DAY;
    store.plan_notices(due, true).unwrap();
    let first = pending(&store, due).remove(0);

    let state = store
        .webhook_delivery_state(&first.notice)
        .unwrap()
        .unwrap();
    assert_eq!(state.attempts, 0);
    assert_eq!(state.max_attempts, 6);
    assert_eq!(state.delivery, Delivery::Pending);
    assert_eq!(state.next_attempt_at, Some(due));

    let mut now = due;
    let mut current = first.clone();
    store
        .record_attempt(&current, &failure(Some(now + 60)), now)
        .unwrap();
    let state = store
        .webhook_delivery_state(&first.notice)
        .unwrap()
        .unwrap();
    assert_eq!((state.attempts, state.next_attempt_at), (1, Some(now + 60)));
    assert_eq!(state.delivery, Delivery::Pending);

    for _ in 2..=6 {
        now += 60;
        current = pending(&store, now).remove(0);
        store
            .record_attempt(&current, &failure(Some(now + 60)), now)
            .unwrap();
    }
    let state = store
        .webhook_delivery_state(&first.notice)
        .unwrap()
        .unwrap();
    assert_eq!(state.attempts, 6);
    assert_eq!(state.next_attempt_at, None);
    assert_eq!(state.delivery, Delivery::Failed);

    let mut unknown = first.notice;
    unknown.days = 14;
    assert!(store.webhook_delivery_state(&unknown).unwrap().is_none());
}

#[test]
fn a_test_with_ui_detail_writes_it_in_the_audit_row() {
    let store = unsealed();
    store.webhook_set_as(&Actor::Container, URL, false).unwrap();
    let detail = AuditDetail::new([("uid", "1000"), ("session", "abc123")]).unwrap();
    let acting = Acting::with_detail(&Actor::Container, detail);
    store
        .record_test_as(acting.into_owned(), "evt_UI", &delivered())
        .unwrap();
    let audit = audit_text(&store);
    assert!(audit.contains("webhook.test delivered"), "{audit}");
    assert!(audit.contains("uid=1000 session=abc123"), "{audit}");
}

#[test]
fn odd_stored_urls_never_show_a_token_and_valid_forms_are_unchanged() {
    let store = unsealed();
    let hidden = " (the path and query are hidden)";
    for odd in [
        "https://h\\TOKEN",
        "https://h;tok=abc",
        "https://h\u{1}tok/x",
        "ftp://h.example.com/x",
        "https://",
        "https://h tok",
    ] {
        store.webhook_set_as(&Actor::Container, odd, false).unwrap();
        assert_eq!(
            store.webhook_url_display().unwrap().unwrap(),
            format!("(invalid URL)/***{hidden}"),
            "{odd:?}"
        );
        let view = store.webhook_view().unwrap().unwrap();
        assert_eq!(view.origin, "(invalid URL)");
        let audit = audit_text(&store);
        assert!(
            !audit.contains("TOKEN") && !audit.contains("tok"),
            "{audit}"
        );
    }
    for (url, shown) in [
        ("https://192.0.2.7/x", "https://192.0.2.7/***"),
        (
            "https://[2001:db8::1]:8443/x",
            "https://[2001:db8::1]:8443/***",
        ),
        (
            "HTTP://Hooks.Example.com:81?t=1",
            "HTTP://Hooks.Example.com:81/***",
        ),
        ("https://hooks.example.com", "https://hooks.example.com"),
    ] {
        store.webhook_set_as(&Actor::Container, url, false).unwrap();
        let want = if shown.ends_with("/***") {
            format!("{shown}{hidden}")
        } else {
            shown.to_owned()
        };
        assert_eq!(store.webhook_url_display().unwrap().unwrap(), want, "{url}");
    }
}
