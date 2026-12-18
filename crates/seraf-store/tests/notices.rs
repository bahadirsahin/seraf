//! Expiry notices (ADR 0024): the planner records each due reminder and the expiry notice
//! once, with its audit entry, and a restart neither repeats nor misses one.
//!
//! The planner takes the time as an argument, so the tests pick the moment. The lifecycle
//! itself is written with the real clock: every expiry here is a fixed distance from the real
//! time of the write, and the planner is asked about times relative to that expiry.

#![allow(clippy::unwrap_used, clippy::assert_is_empty)]

mod common;

use common::{edit, name, new_db, query_i64, reopen, unsealed, val};
use seraf_auth::audit::Actor;
use seraf_store::{
    AccessError, AuditEvent, Delivery, ExpirySpec, LifecycleChange, Notice, NoticeState, Reminders,
    SecuredChoice, SkipReason, Store, StoreError, Target, TargetName,
};

const DAY: i64 = 86_400;

fn real_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// Creates a global variable `n` that expires `in_secs` from the real time and has these
/// reminders, enabled or not. Returns the expiry.
fn variable(store: &Store, n: &str, in_secs: i64, days: &[u32], enabled: bool) -> i64 {
    store
        .put_variable(&Target::Global, &name(n), &val("v"), SecuredChoice::Keep)
        .unwrap();
    let expires_at = real_now() + in_secs;
    expire(store, n, expires_at, days, enabled);
    expires_at
}

fn expire(store: &Store, n: &str, expires_at: i64, days: &[u32], enabled: bool) {
    store
        .set_variable_lifecycle_as(
            &Actor::Container,
            &TargetName::Global,
            &name(n),
            &LifecycleChange {
                enabled: Some(enabled),
                expiry: ExpirySpec::At(expires_at),
                reminders: Some(Reminders::from_days(days).unwrap()),
            },
        )
        .unwrap();
}

const ALL: [u32; 5] = [30, 14, 7, 3, 1];

fn plan(store: &Store, now: i64) -> Vec<Notice> {
    store.plan_notices(now, false).unwrap().recorded
}

fn days_of(notices: &[Notice]) -> Vec<(u32, NoticeState)> {
    notices.iter().map(|n| (n.days, n.state)).collect()
}

fn system_entries(store: &Store) -> Vec<AuditEvent> {
    store
        .audit_events(500)
        .unwrap()
        .into_iter()
        .filter(|e| e.actor == "system")
        .collect()
}

/// The rows of `variable_notices`. The store keeps the database file locked while it is open,
/// so this is for a closed one.
fn notice_rows(path: &std::path::Path) -> i64 {
    query_i64(path, "SELECT count(*) FROM variable_notices")
}

/// How many notices the store holds for these global variables.
fn held(store: &Store, names: &[&str]) -> usize {
    names
        .iter()
        .map(|n| {
            store
                .notices_for(&TargetName::Global, &name(n))
                .unwrap()
                .len()
        })
        .sum()
}

#[test]
fn each_preset_is_due_at_its_exact_second_and_recorded_once() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &ALL, true);
    let mut seen = Vec::new();
    for d in ALL {
        let due = e - i64::from(d) * DAY;
        // One second early: nothing new.
        assert!(plan(&store, due - 1).is_empty(), "{d} days, early");
        // At the second: exactly this reminder, and it is to be sent.
        let got = plan(&store, due);
        assert_eq!(days_of(&got), vec![(d, NoticeState::Sent)], "{d} days");
        assert_eq!(got[0].expires_at, e);
        assert_eq!(got[0].delivery, Delivery::None);
        seen.push(d);
        // Again: the row is the dedup, so nothing.
        assert!(plan(&store, due + 5).is_empty(), "{d} days, repeated");
    }
    // The expiry itself: one second early nothing, at the second the expiry notice.
    assert!(plan(&store, e - 1).is_empty());
    let got = plan(&store, e);
    assert_eq!(days_of(&got), vec![(0, NoticeState::Sent)]);
    assert!(got[0].is_expiry());
    assert!(plan(&store, e + 1).is_empty());
    assert_eq!(seen, ALL.to_vec());

    // Six notices, six audit entries by `system`, each about this variable.
    let entries = system_entries(&store);
    assert_eq!(entries.len(), 6);
    let subject = "variable:global:::API_KEY";
    for entry in &entries {
        assert_eq!(entry.subject.as_deref(), Some(subject));
        assert!(
            entry.detail.ends_with("outcome=sent webhook=none"),
            "{entry:?}"
        );
    }
    // Newest first: the expiry, then the reminders from 1 day up to 30.
    assert_eq!(entries[0].action, "variable.expired");
    assert!(
        entries[0].detail.starts_with("days=0 expires="),
        "{:?}",
        entries[0]
    );
    assert_eq!(entries[1].action, "variable.reminder");
    assert!(entries[1].detail.starts_with("days=1 expires="));
    assert!(entries[5].detail.starts_with("days=30 expires="));
}

#[test]
fn only_the_chosen_reminders_are_planned() {
    let store = unsealed();
    let e = variable(&store, "A", 40 * DAY, &[14, 1], true);
    // Far past every reminder: 14 is missed, 1 is the newest, the expiry is not due.
    let got = plan(&store, e - 1);
    assert_eq!(
        days_of(&got),
        vec![
            (14, NoticeState::Skipped(SkipReason::Missed)),
            (1, NoticeState::Sent)
        ]
    );
    // A variable with an expiry and no reminders still gets the expiry notice.
    let other = unsealed();
    let e2 = variable(&other, "B", 40 * DAY, &[], true);
    assert!(plan(&other, e2 - 1).is_empty());
    assert_eq!(days_of(&plan(&other, e2)), vec![(0, NoticeState::Sent)]);
}

#[test]
fn a_restart_neither_resends_nor_misses() {
    let (_dir, path) = new_db();
    let e;
    {
        let store = reopen_new(&path);
        e = variable(&store, "API_KEY", 40 * DAY, &ALL, true);
        assert_eq!(
            days_of(&plan(&store, e - 7 * DAY)),
            vec![
                (30, NoticeState::Skipped(SkipReason::Missed)),
                (14, NoticeState::Skipped(SkipReason::Missed)),
                (7, NoticeState::Sent)
            ]
        );
    }
    assert_eq!(notice_rows(&path), 3);
    let audit_before;
    {
        // The daemon restarts: the same moment again records nothing, and the next one picks
        // up where the old process stopped.
        let store = reopen(&path);
        audit_before = system_entries(&store).len();
        assert_eq!(audit_before, 3);
        assert!(plan(&store, e - 7 * DAY).is_empty());
        assert!(plan(&store, e - 7 * DAY + 3600).is_empty());
        assert_eq!(
            days_of(&plan(&store, e - 3 * DAY)),
            vec![(3, NoticeState::Sent)]
        );
    }
    let store = reopen(&path);
    assert_eq!(system_entries(&store).len(), audit_before + 1);
    assert_eq!(held(&store, &["API_KEY"]), 4);
}

/// A new database at `path`, initialized and unsealed.
fn reopen_new(path: &std::path::Path) -> Store {
    let store = Store::open(path).unwrap();
    store
        .initialize(&common::pass(), &common::recovery(), common::params())
        .unwrap();
    store
}

#[test]
fn nothing_is_planned_while_sealed() {
    let (_dir, path) = new_db();
    let store = reopen_new(&path);
    let e = variable(&store, "API_KEY", 40 * DAY, &ALL, true);
    store.seal();
    let err = store.plan_notices(e, false).unwrap_err();
    assert!(
        matches!(
            err,
            AccessError::Sealed | AccessError::Store(StoreError::Sealed)
        ),
        "{err:?}"
    );
    // After the unseal the first pass catches up: only the expiry notice, the rest missed.
    store.unseal(&common::pass()).unwrap();
    let got = plan(&store, e + 10);
    assert_eq!(got.len(), 6);
    assert_eq!(
        got.iter().filter(|n| n.state == NoticeState::Sent).count(),
        1
    );
    // Nothing was recorded while it was sealed: these six are all there is.
    assert_eq!(held(&store, &["API_KEY"]), 6);
    assert_eq!(system_entries(&store).len(), 6);
}

#[test]
fn after_a_gap_only_the_newest_due_reminder_is_sent() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &ALL, true);
    // serafd was down from before 30 days until 2 days before: 30, 14, 7 and 3 are due.
    let got = plan(&store, e - 2 * DAY);
    assert_eq!(
        days_of(&got),
        vec![
            (30, NoticeState::Skipped(SkipReason::Missed)),
            (14, NoticeState::Skipped(SkipReason::Missed)),
            (7, NoticeState::Skipped(SkipReason::Missed)),
            (3, NoticeState::Sent)
        ]
    );
    let notices = store.plan_notices(e - 2 * DAY, false).unwrap();
    assert!(notices.recorded.is_empty());
    // Skipped notices are audited too, with the reason.
    let entries = system_entries(&store);
    assert_eq!(entries.len(), 4);
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.detail.contains("outcome=missed"))
            .count(),
        3
    );
}

#[test]
fn after_the_expiry_only_the_expiry_notice_is_sent() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &ALL, true);
    let plan1 = store.plan_notices(e + 5 * DAY, false).unwrap();
    assert_eq!(plan1.recorded.len(), 6);
    let sent: Vec<u32> = plan1.to_send().map(|n| n.days).collect();
    assert_eq!(sent, vec![0]);
    assert!(
        plan1
            .recorded
            .iter()
            .filter(|n| !n.is_expiry())
            .all(|n| n.state == NoticeState::Skipped(SkipReason::Missed))
    );
}

#[test]
fn the_expiry_notice_is_recorded_once() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &[], true);
    assert_eq!(plan(&store, e).len(), 1);
    for later in [e + 1, e + 60, e + 40 * DAY] {
        assert!(plan(&store, later).is_empty());
    }
    let expired: Vec<_> = system_entries(&store)
        .into_iter()
        .filter(|e| e.action == "variable.expired")
        .collect();
    assert_eq!(expired.len(), 1);
}

#[test]
fn a_reminder_already_past_when_the_expiry_was_set_is_skipped_as_past_at_once() {
    let store = unsealed();
    // An expiry ten days out with every reminder: 30 and 14 were past when it was set.
    let e = variable(&store, "API_KEY", 10 * DAY, &ALL, true);
    let target = TargetName::Global;
    let rows = store.notices_for(&target, &name("API_KEY")).unwrap();
    let mut got: Vec<_> = rows.iter().map(|n| (n.days, n.state)).collect();
    got.sort_by_key(|(d, _)| std::cmp::Reverse(*d));
    assert_eq!(
        got,
        vec![
            (30, NoticeState::Skipped(SkipReason::Past)),
            (14, NoticeState::Skipped(SkipReason::Past))
        ]
    );
    // Recorded with their audit entries, in the transaction of the change.
    let entries = system_entries(&store);
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .all(|e| e.detail.ends_with("outcome=past webhook=none")),
        "{entries:?}"
    );
    // The planner has nothing more to say about them, and the next reminder is sent.
    assert!(plan(&store, real_now() + 60).is_empty());
    assert_eq!(
        days_of(&plan(&store, e - 7 * DAY)),
        vec![(7, NoticeState::Sent)]
    );
}

#[test]
fn a_notice_due_while_nobody_planned_survives_a_disable_and_enable() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &ALL, true);
    let toggle = |enabled| {
        store
            .set_variable_lifecycle_as(
                &Actor::Container,
                &TargetName::Global,
                &name("API_KEY"),
                &LifecycleChange {
                    enabled: Some(enabled),
                    ..LifecycleChange::default()
                },
            )
            .unwrap();
    };
    // 30 and 14 and 7 came due while sealed, then the variable was switched off and on before
    // the first pass after the unseal: the newest is still sent, never `past`.
    toggle(false);
    toggle(true);
    assert_eq!(
        days_of(&plan(&store, e - 7 * DAY)),
        vec![
            (30, NoticeState::Skipped(SkipReason::Missed)),
            (14, NoticeState::Skipped(SkipReason::Missed)),
            (7, NoticeState::Sent)
        ]
    );
    // Left disabled, the same moment gives `disabled`.
    let other = unsealed();
    let e2 = variable(&other, "API_KEY", 40 * DAY, &ALL, true);
    other
        .set_variable_lifecycle_as(
            &Actor::Container,
            &TargetName::Global,
            &name("API_KEY"),
            &LifecycleChange {
                enabled: Some(false),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    assert!(
        plan(&other, e2 - 7 * DAY)
            .iter()
            .all(|n| n.state == NoticeState::Skipped(SkipReason::Disabled))
    );
}

#[test]
fn editing_the_reminders_does_not_swallow_a_due_notice() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &[7], true);
    // The 7-day reminder is due, and nobody has planned yet; the reminder set is edited.
    store
        .set_variable_lifecycle_as(
            &Actor::Container,
            &TargetName::Global,
            &name("API_KEY"),
            &LifecycleChange {
                reminders: Some(Reminders::from_days(&[7, 3]).unwrap()),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    assert_eq!(held(&store, &["API_KEY"]), 0);
    assert_eq!(
        days_of(&plan(&store, e - 7 * DAY)),
        vec![(7, NoticeState::Sent)]
    );
}

#[test]
fn disabled_variables_are_skipped_but_the_expiry_notice_is_recorded() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &ALL, false);
    let got = plan(&store, e - 7 * DAY);
    assert_eq!(got.len(), 3);
    assert!(
        got.iter()
            .all(|n| n.state == NoticeState::Skipped(SkipReason::Disabled))
    );
    let got = plan(&store, e);
    assert_eq!(
        days_of(&got),
        vec![
            (3, NoticeState::Skipped(SkipReason::Disabled)),
            (1, NoticeState::Skipped(SkipReason::Disabled)),
            (0, NoticeState::Skipped(SkipReason::Disabled))
        ]
    );
    let entry = system_entries(&store).remove(0);
    assert_eq!(entry.action, "variable.expired");
    assert!(
        entry.detail.ends_with("outcome=disabled webhook=none"),
        "{}",
        entry.detail
    );
}

#[test]
fn a_deleted_variable_has_no_notices_and_loses_the_ones_it_had() {
    let (_dir, path) = new_db();
    let e;
    {
        let store = reopen_new(&path);
        e = variable(&store, "GONE", 40 * DAY, &ALL, true);
        variable(&store, "ORPHAN", 40 * DAY, &ALL, true);
        assert_eq!(plan(&store, e - 30 * DAY + 5).len(), 2);
        assert_eq!(held(&store, &["GONE", "ORPHAN"]), 2);
    }
    // Deleted behind the store's back: the lifecycle row is left, naming nothing.
    edit(&path, "DELETE FROM variables WHERE name = 'ORPHAN'");
    let store = reopen(&path);
    // Deleted through the store: its lifecycle row goes, and so do its notices.
    assert!(
        store
            .delete_variable_as(&Actor::Container, &TargetName::Global, &name("GONE"))
            .unwrap()
    );
    // The delete took the notices of GONE with it, in its own transaction.
    assert_eq!(held(&store, &["GONE"]), 0);
    let again = store.plan_notices(e - 14 * DAY, false).unwrap();
    assert!(again.recorded.is_empty());
    // The orphan's are found and removed by the planner.
    assert_eq!(again.pruned, 1);
    assert_eq!(held(&store, &["GONE", "ORPHAN"]), 0);
    // Nothing is ever recorded for either, however late.
    assert!(plan(&store, e + DAY).is_empty());
}

#[test]
fn changing_the_expiry_drops_the_old_notices_and_plans_the_new_ones() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &ALL, true);
    assert_eq!(days_of(&plan(&store, e - 7 * DAY)).last().unwrap().0, 7);
    let target = TargetName::Global;
    assert_eq!(
        store.notices_for(&target, &name("API_KEY")).unwrap().len(),
        3
    );

    // Extended by 60 days: the reminders of the old time are removed, the new time starts
    // clean.
    let e2 = e + 60 * DAY;
    expire(&store, "API_KEY", e2, &ALL, true);
    // The old ones went in the transaction of the change, not at the next pass.
    assert_eq!(held(&store, &["API_KEY"]), 0);
    let plan2 = store.plan_notices(e2 - 7 * DAY, false).unwrap();
    assert_eq!(plan2.pruned, 0);
    assert_eq!(
        days_of(&plan2.recorded),
        vec![
            (30, NoticeState::Skipped(SkipReason::Missed)),
            (14, NoticeState::Skipped(SkipReason::Missed)),
            (7, NoticeState::Sent)
        ]
    );
    let rows_now = store.notices_for(&target, &name("API_KEY")).unwrap();
    assert!(rows_now.iter().all(|n| n.expires_at == e2));
    // Newest expiry first, longest reminder first within it.
    assert_eq!(
        rows_now.iter().map(|n| n.days).collect::<Vec<_>>(),
        vec![30, 14, 7]
    );

    // No expiry at all: every notice goes.
    store
        .set_variable_lifecycle_as(
            &Actor::Container,
            &target,
            &name("API_KEY"),
            &LifecycleChange {
                expiry: ExpirySpec::Never,
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    assert_eq!(held(&store, &["API_KEY"]), 0);
    let plan3 = store.plan_notices(e2, false).unwrap();
    assert_eq!((plan3.pruned, plan3.recorded.len()), (0, 0));
}

#[test]
fn a_newer_sent_notice_ends_the_retries_of_an_older_pending_one() {
    let store = unsealed();
    let e = variable(&store, "API_KEY", 40 * DAY, &ALL, true);
    // With a webhook, a sent notice waits for delivery.
    let first = store.plan_notices(e - 7 * DAY, true).unwrap();
    let pending: Vec<_> = first
        .recorded
        .iter()
        .filter(|n| n.delivery == Delivery::Pending)
        .collect();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].days, 7);
    assert!(
        system_entries(&store)[0]
            .detail
            .ends_with("outcome=sent webhook=pending"),
        "{}",
        system_entries(&store)[0].detail
    );
    let target = TargetName::Global;
    // The 3-day reminder falls due before the 7-day one was delivered.
    store.plan_notices(e - 3 * DAY, true).unwrap();
    let rows_now = store.notices_for(&target, &name("API_KEY")).unwrap();
    let state = |d: u32| rows_now.iter().find(|n| n.days == d).unwrap().delivery;
    assert_eq!(state(7), Delivery::Superseded);
    assert_eq!(state(3), Delivery::Pending);
    // Skipped notices never wait for delivery.
    assert_eq!(state(30), Delivery::None);
}

#[test]
fn a_planted_row_does_not_invent_a_reminder_or_keep_a_stale_one() {
    let (_dir, path) = new_db();
    let e;
    {
        let store = reopen_new(&path);
        e = variable(&store, "API_KEY", 40 * DAY, &[30], true);
    }
    // A row for a reminder the variable does not have is never looked at...
    let plant = |n: &str, days: u32| {
        edit(
            &path,
            &format!(
                "INSERT INTO variable_notices (scope, repository, environment, name,                  expires_at, days, state, reason, delivery, attempts, next_attempt_at,                  created_at) VALUES (1, '', '', '{n}', {e}, {days}, 'sent', NULL, 'none', 0,                  NULL, 0)"
            ),
        );
    };
    plant("API_KEY", 3);
    // ...and a row for a variable that has none is pruned.
    plant("NOT_THERE", 7);
    let store = reopen(&path);
    let got = store.plan_notices(e - 30 * DAY, false).unwrap();
    assert_eq!(days_of(&got.recorded), vec![(30, NoticeState::Sent)]);
    assert_eq!(got.pruned, 1);
    assert_eq!(held(&store, &["API_KEY"]), 2);
    assert_eq!(held(&store, &["NOT_THERE"]), 0);
}

#[test]
fn the_clock_warning_is_kept_until_the_next_unseal() {
    let store = unsealed();
    assert_eq!(store.clock_warning(), None);
    store.set_clock_warning(Some("the clock moved".to_owned()));
    assert_eq!(store.clock_warning().as_deref(), Some("the clock moved"));
    store.seal();
    assert_eq!(store.clock_warning().as_deref(), Some("the clock moved"));
    store.unseal(&common::pass()).unwrap();
    assert_eq!(store.clock_warning(), None);
}

#[test]
fn the_notice_and_its_audit_entry_always_come_together() {
    let store = unsealed();
    let e = variable(&store, "A", 40 * DAY, &ALL, true);
    variable(&store, "B", 40 * DAY, &ALL, false);
    for step in [e - 30 * DAY + 5, e - 3 * DAY, e + 5 * DAY] {
        store.plan_notices(step, false).unwrap();
        assert_eq!(held(&store, &["A", "B"]), system_entries(&store).len());
    }
}

#[test]
fn a_clock_more_than_five_minutes_behind_the_audit_log_is_warned_about_at_unseal() {
    let store = unsealed();
    let newest = store.audit_events(1).unwrap()[0].created_at;
    // Up to five minutes behind is drift; a clock that is on time says nothing.
    assert_eq!(store.check_clock_at_unseal(newest), None);
    assert_eq!(store.check_clock_at_unseal(newest - 300), None);
    assert_eq!(store.clock_warning(), None);
    // One second more: the warning names the gap, the next step and what follows the clock,
    // and `status` shows it (it is the stored clock warning).
    let warning = store.check_clock_at_unseal(newest - 301).unwrap();
    assert!(
        warning.contains("301 s behind the newest audit entry"),
        "{warning}"
    );
    assert!(
        warning.contains("check time synchronisation (NTP)"),
        "{warning}"
    );
    assert!(
        warning.contains("expiry and reminders follow this clock"),
        "{warning}"
    );
    assert_eq!(store.clock_warning(), Some(warning));
    // The next unseal clears it.
    store.seal();
    store.unseal(&common::pass()).unwrap();
    assert_eq!(store.clock_warning(), None);
}

/// The pairs of a detail under the rules of `AuditDetail`: an optional leading word, then
/// `key=value` pairs, at most four.
fn assert_pairs_valid(detail: &str) {
    let pairs: Vec<(&str, &str)> = detail
        .split(' ')
        .filter(|t| t.contains('='))
        .map(|t| t.split_once('=').unwrap())
        .collect();
    assert!(detail.split(' ').filter(|t| !t.contains('=')).count() <= 1);
    seraf_store::AuditDetail::new(pairs).unwrap();
}

#[test]
fn reminder_and_expired_entries_have_the_fixed_machine_readable_text() {
    let store = unsealed();
    let e = variable(&store, "A", 40 * DAY, &[14, 1], true);
    // Past, set time: the 30-day reminder is already due for a short expiry.
    let short = variable(&store, "S", 20 * DAY, &[30], true);
    // Missed and sent: at e - 1 day the 14-day one is missed, the 1-day one is sent.
    store.plan_notices(e - DAY, true).unwrap();
    store.plan_notices(e, false).unwrap();
    // Disabled.
    let d = variable(&store, "D", 10 * DAY, &[], false);
    store.plan_notices(d, false).unwrap();

    let entries = system_entries(&store);
    let text = |action: &str, subject: &str| -> Vec<String> {
        entries
            .iter()
            .rev()
            .filter(|x| x.action == action && x.subject.as_deref() == Some(subject))
            .map(|x| x.detail.clone())
            .collect()
    };
    assert_eq!(
        text("variable.reminder", "variable:global:::S"),
        vec![format!("days=30 expires={short} outcome=past webhook=none")]
    );
    assert_eq!(
        text("variable.reminder", "variable:global:::A"),
        vec![
            format!("days=14 expires={e} outcome=missed webhook=none"),
            format!("days=1 expires={e} outcome=sent webhook=pending"),
        ]
    );
    assert_eq!(
        text("variable.expired", "variable:global:::A"),
        vec![format!("days=0 expires={e} outcome=sent webhook=none")]
    );
    assert_eq!(
        text("variable.expired", "variable:global:::D"),
        vec![format!("days=0 expires={d} outcome=disabled webhook=none")]
    );
    for x in &entries {
        assert_pairs_valid(&x.detail);
    }
}
