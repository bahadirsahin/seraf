//! Expiry notices: what is due, what was recorded, and why some were skipped (ADR 0024).
//!
//! The scheduler in `serafd` calls [`Store::plan_notices`] every tick. In one `IMMEDIATE`
//! transaction it works out which reminders (30, 14, 7, 3 and 1 days before an expiry) and
//! which expiry notice (`days = 0`) have become due, writes a `variable_notices` row for each
//! with its audit entry (actor `system`), and returns what is to be delivered. The rows are
//! the dedup state: a notice with a row is never planned again, and the row and its audit
//! entry commit together, so a restart neither sends one twice nor misses one.
//!
//! Notices hold state only. Nothing here sends anything, and no value or secret is ever
//! recorded: a notice names the variable, its expiry time and the reminder day.
//!
//! The planner takes the time as an argument and never reads the clock, so tests drive it
//! with any time they like. A wall clock that jumped is the scheduler's concern; it is
//! reported there and not corrected here.

use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, TransactionBehavior, params};
use seraf_core::{EnvironmentName, RepositorySlug, Scope, VariableName};

use crate::access::AccessError;
use crate::audit::{self, AuditOutcome, action};
use crate::error::StoreError;
use crate::lifecycle::{Lifecycle, LifecycleEntry, REMINDER_DAYS};
use crate::store::Store;
use crate::variables::{TargetName, named_variable_exists};

/// The `days` of the notice for the expiry itself.
pub const EXPIRY_NOTICE_DAYS: u32 = 0;

const SECS_PER_DAY: i64 = 86_400;

/// Why a due notice was recorded but not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// It was already past when the expiry was set: nobody needs a warning for a moment
    /// that has gone.
    Past,
    /// Several were due at once (serafd was sealed or down) and a newer one covers it.
    Missed,
    /// The variable is switched off.
    Disabled,
}

impl SkipReason {
    /// `past`, `missed` or `disabled`: the stored text and the audit text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Past => "past",
            Self::Missed => "missed",
            Self::Disabled => "disabled",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "past" => Some(Self::Past),
            "missed" => Some(Self::Missed),
            "disabled" => Some(Self::Disabled),
            _ => None,
        }
    }
}

/// What became of a due notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeState {
    /// To be sent: the log line was written, and the webhook gets it when there is one.
    Sent,
    /// Recorded and audited, not sent.
    Skipped(SkipReason),
}

/// Where delivery of a sent notice stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Nothing to deliver: no webhook, or the notice was skipped.
    None,
    /// Waiting for the webhook, or for a retry of it.
    Pending,
    /// The receiver accepted it.
    Delivered,
    /// Given up after the last attempt.
    Failed,
    /// A newer notice for the same variable ended the retries.
    Superseded,
}

impl Delivery {
    /// The stored text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
            Self::Superseded => "superseded",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text {
            "none" => Some(Self::None),
            "pending" => Some(Self::Pending),
            "delivered" => Some(Self::Delivered),
            "failed" => Some(Self::Failed),
            "superseded" => Some(Self::Superseded),
            _ => None,
        }
    }
}

/// One notice: a reminder, or the expiry itself, for one variable and one expiry time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    /// The scope the variable lives in.
    pub scope: Scope,
    /// The repository; `None` for a global variable.
    pub repository: Option<RepositorySlug>,
    /// The environment; `None` for global and repository variables.
    pub environment: Option<EnvironmentName>,
    /// The variable's name.
    pub name: VariableName,
    /// The expiry this notice is about, Unix seconds. A changed expiry makes new notices.
    pub expires_at: i64,
    /// Days before the expiry: 30, 14, 7, 3 or 1; 0 for the expiry itself.
    pub days: u32,
    /// Sent or skipped, and why.
    pub state: NoticeState,
    /// Where delivery stands.
    pub delivery: Delivery,
    /// Delivery attempts so far.
    pub attempts: u32,
    /// When the row was written, Unix seconds.
    pub created_at: i64,
}

impl Notice {
    /// Whether this is the expiry notice (`variable.expired`), not a reminder.
    #[must_use]
    pub const fn is_expiry(&self) -> bool {
        self.days == EXPIRY_NOTICE_DAYS
    }

    /// When the notice falls due, Unix seconds: `expires_at - days * 86400`.
    #[must_use]
    pub fn due_at(&self) -> i64 {
        self.expires_at
            .saturating_sub(i64::from(self.days) * SECS_PER_DAY)
    }

    /// Where the variable lives, in words: `global`, `repository myapp` or
    /// `environment myapp/production`.
    #[must_use]
    pub fn place(&self) -> String {
        match (&self.repository, &self.environment) {
            (Some(r), Some(e)) => format!("environment {r}/{e}"),
            (Some(r), None) => format!("repository {r}"),
            _ => "global".to_owned(),
        }
    }

    /// The `serafd var` options that name the variable's place: `--global`,
    /// `--repo myapp` or `--repo myapp --env production`.
    #[must_use]
    pub fn place_options(&self) -> String {
        match (&self.repository, &self.environment) {
            (Some(r), Some(e)) => format!("--repo {r} --env {e}"),
            (Some(r), None) => format!("--repo {r}"),
            _ => "--global".to_owned(),
        }
    }

    pub(crate) fn subject(&self) -> String {
        audit::subject(
            self.scope,
            self.repository.as_ref().map_or("", RepositorySlug::as_str),
            self.environment
                .as_ref()
                .map_or("", EnvironmentName::as_str),
            self.name.as_str(),
        )
    }
}

/// What one planning pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NoticePlan {
    /// The notices recorded in this pass, oldest reminder first, with the state they got.
    pub recorded: Vec<Notice>,
    /// Notices of an expiry that no longer applies (the expiry was changed or removed, or
    /// the variable was deleted) that were removed.
    pub pruned: usize,
}

impl NoticePlan {
    /// The notices that are to be sent: the log line, and the webhook when there is one.
    pub fn to_send(&self) -> impl Iterator<Item = &Notice> {
        self.recorded
            .iter()
            .filter(|n| n.state == NoticeState::Sent)
    }
}

/// The text `variable.reminder` and `variable.expired` entries carry for a notice: exactly
/// `days=<N> expires=<unix> outcome=<sent|past|missed|disabled> webhook=<none|pending>`
/// (the grammar of `AuditDetail`; the admin UI parses it). `days` is 0 for the expired notice,
/// and `webhook` is `none` unless the notice was sent to a webhook that is still to deliver.
fn audit_detail(notice: &Notice) -> String {
    let days = if notice.is_expiry() { 0 } else { notice.days };
    let (outcome, webhook) = match notice.state {
        NoticeState::Sent => (
            "sent",
            if notice.delivery == Delivery::Pending {
                "pending"
            } else {
                "none"
            },
        ),
        NoticeState::Skipped(reason) => (reason.as_str(), "none"),
    };
    format!(
        "days={days} expires={} outcome={outcome} webhook={webhook}",
        notice.expires_at
    )
}

fn target_name(
    scope: Scope,
    repository: Option<&RepositorySlug>,
    environment: Option<&EnvironmentName>,
) -> TargetName {
    match (scope, repository, environment) {
        (Scope::Environment, Some(r), Some(e)) => TargetName::Environment(r.clone(), e.clone()),
        (Scope::Repository, Some(r), _) => TargetName::Repository(r.clone()),
        _ => TargetName::Global,
    }
}

pub(crate) const fn scope_tag(scope: Scope) -> i64 {
    match scope {
        Scope::Global => 1,
        Scope::Repository => 2,
        Scope::Environment => 3,
    }
}

fn scope_from_tag(tag: i64) -> Option<Scope> {
    match tag {
        1 => Some(Scope::Global),
        2 => Some(Scope::Repository),
        3 => Some(Scope::Environment),
        _ => None,
    }
}

/// The decision of the planner for one notice that is due and has no row yet. (A reminder
/// that was already past when the expiry was set is recorded as `past` by the write that set
/// it, see [`record_expiry_change`]; the planner never judges that.)
///
/// - A disabled variable gets `disabled`, also for the expiry notice, which is still
///   recorded so that the audit and the history show it.
/// - Of several notices due at once only the newest (the fewest days) is sent; the older
///   ones are `missed`. If the expiry has passed, the expiry notice is the newest.
fn decide(enabled: bool, is_newest: bool) -> NoticeState {
    if !enabled {
        NoticeState::Skipped(SkipReason::Disabled)
    } else if !is_newest {
        NoticeState::Skipped(SkipReason::Missed)
    } else {
        NoticeState::Sent
    }
}

/// The days (`0` for the expiry itself) that are due at `now` for a variable with this
/// expiry and these reminders, newest first (fewest days first).
fn due_days(entry: &LifecycleEntry, expires_at: i64, now: i64) -> Vec<u32> {
    let mut due: Vec<u32> = REMINDER_DAYS
        .iter()
        .copied()
        .filter(|d| entry.lifecycle.reminders.contains(*d))
        .filter(|d| expires_at.saturating_sub(i64::from(*d) * SECS_PER_DAY) <= now)
        .collect();
    if expires_at <= now {
        due.push(EXPIRY_NOTICE_DAYS);
    }
    due.sort_unstable();
    due
}

/// Whether a recorded notice may be sent for this verified lifecycle entry at `now`: the day
/// is the expiry (`0`) or a configured reminder, it is due, and a notice that is to be sent
/// belongs to a variable that is switched on. This is the send-time gate: a row that fails it
/// is not sent, whoever wrote it. The planner never deletes a row for failing it (a variable
/// disabled, a reminder removed or a clock set back make genuine rows fail it for a while).
pub(crate) fn row_is_genuine(
    entry: &LifecycleEntry,
    expires_at: i64,
    days: u32,
    sent: bool,
    now: i64,
) -> bool {
    (days == EXPIRY_NOTICE_DAYS || entry.lifecycle.reminders.contains(days))
        && expires_at.saturating_sub(i64::from(days) * SECS_PER_DAY) <= now
        && (!sent || entry.lifecycle.enabled)
}

/// Keys of planted rows already reported, so that each is warned about once per process.
/// Fingerprints of the rows already reported: fixed-size, as planted names are unbounded.
static WARNED: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());

/// The planner writes a row only once it is due, so `created_at` is never before the row's
/// `due_at`. A row for which it is was written by something else: it is reported, once. The
/// check does not depend on the clock, the switch or the reminders.
fn warn_if_planted(key: &NoticeKey, days: i64, created_at: i64) {
    let due_at = key.4.saturating_sub(days.saturating_mul(SECS_PER_DAY));
    if created_at >= due_at {
        return;
    }
    let mut warned = WARNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fingerprint = {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (key, days).hash(&mut h);
        h.finish()
    };
    if warned.contains(&fingerprint) {
        return;
    }
    if warned.len() >= 1024 {
        warned.clear();
    }
    warned.push(fingerprint);
    // The name comes from an unchecked row: only a valid variable name is logged, so a planted
    // name cannot forge log lines.
    let variable = VariableName::new(&key.3).map_or("(not a valid name)", |_| key.3.as_str());
    tracing::warn!(
        variable,
        "a notice row was recorded before it fell due, so this daemon did not write it; it is never sent: run `serafd access verify` and check who can write the database file"
    );
}

/// The key of a variable's notices: scope tag, repository, environment, name, expiry.
type NoticeKey = (i64, String, String, String, i64);

fn key_of(entry: &LifecycleEntry, expires_at: i64) -> NoticeKey {
    (
        scope_tag(entry.scope),
        entry
            .repository
            .as_ref()
            .map_or_else(String::new, |r| r.as_str().to_owned()),
        entry
            .environment
            .as_ref()
            .map_or_else(String::new, |e| e.as_str().to_owned()),
        entry.name.as_str().to_owned(),
        expires_at,
    )
}

impl Store {
    /// Works out which notices are due at `now`, records each with its audit entry and
    /// returns them. One `IMMEDIATE` transaction does all of it, so a crash leaves either
    /// everything or nothing of one pass.
    ///
    /// For every variable that has an expiry and still exists:
    /// - reminder `d` is due at `expires_at - d * 86400` if it is one of the variable's
    ///   reminders, and the expiry notice (`days = 0`) at `expires_at`;
    /// - a due notice that has a row is left alone (the dedup);
    /// - a due notice without a row gets one, with the state [`decide`] gives it, and an
    ///   audit entry by actor `system`: `variable.reminder`, or `variable.expired` for the
    ///   expiry notice, with the variable as subject;
    /// - when a notice is sent and an older one of the same variable is still pending
    ///   delivery, the older one is marked superseded.
    ///
    /// Notices of an expiry that no longer applies are removed first: after the expiry was
    /// changed or removed, or the variable was deleted.
    ///
    /// `queue_delivery` says whether a sent notice waits for delivery (`pending`, to be tried
    /// from `now`) or is only recorded (`none`). With no webhook it is `false`.
    ///
    /// While the store is sealed, or the access data has failed its check, the lifecycle is
    /// not known and nothing is evaluated or recorded.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`], [`AccessError::AccessIntegrity`] while the access data has
    /// failed its check, or a database error; nothing is written after an error.
    pub fn plan_notices(&self, now: i64, queue_delivery: bool) -> Result<NoticePlan, AccessError> {
        self.with_unsealed_as(|_, conn| {
            let entries = self.lifecycle_entries_ready()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let plan = plan_in(&tx, &entries, now, queue_delivery)?;
            tx.commit().map_err(StoreError::from)?;
            Ok(plan)
        })
    }

    /// The notices of one variable, newest expiry first and the longest reminder first within
    /// one expiry: what the variable page shows as pending, sent or skipped.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] (inside [`AccessError::Store`]) while sealed, or a database
    /// error.
    pub fn notices_for(
        &self,
        target: &TargetName,
        name: &VariableName,
    ) -> Result<Vec<Notice>, AccessError> {
        let (scope, repository, environment) = match target {
            TargetName::Global => (Scope::Global, None, None),
            TargetName::Repository(r) => (Scope::Repository, Some(r), None),
            TargetName::Environment(r, e) => (Scope::Environment, Some(r), Some(e)),
        };
        self.with_unsealed_as(|_, conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT scope, repository, environment, name, expires_at, days, state, \
                            reason, delivery, attempts, created_at \
                     FROM variable_notices \
                     WHERE scope = ?1 AND repository = ?2 AND environment = ?3 AND name = ?4 \
                     ORDER BY expires_at DESC, days DESC",
                )
                .map_err(StoreError::from)?;
            let rows = stmt
                .query_map(
                    params![
                        scope_tag(scope),
                        repository.map_or("", RepositorySlug::as_str),
                        environment.map_or("", EnvironmentName::as_str),
                        name.as_str()
                    ],
                    read_notice,
                )
                .map_err(StoreError::from)?;
            let mut out = Vec::new();
            for row in rows {
                if let Some(n) = row.map_err(StoreError::from)? {
                    out.push(n);
                }
            }
            Ok(out)
        })
    }
}

/// One stored row, or `None` for one that does not parse (the `CHECK`s keep that from
/// happening; a row that does is ignored, not trusted).
pub(crate) fn read_notice(row: &rusqlite::Row<'_>) -> rusqlite::Result<Option<Notice>> {
    let scope: i64 = row.get(0)?;
    let repository: String = row.get(1)?;
    let environment: String = row.get(2)?;
    let name: String = row.get(3)?;
    let days: i64 = row.get(5)?;
    let state: String = row.get(6)?;
    let reason: Option<String> = row.get(7)?;
    let delivery: String = row.get(8)?;
    let attempts: i64 = row.get(9)?;
    let parse = || -> Option<Notice> {
        let state = match (state.as_str(), reason.as_deref()) {
            ("sent", None) => NoticeState::Sent,
            ("skipped", Some(r)) => NoticeState::Skipped(SkipReason::parse(r)?),
            _ => return None,
        };
        Some(Notice {
            scope: scope_from_tag(scope)?,
            repository: (!repository.is_empty())
                .then(|| RepositorySlug::new(&repository).ok())
                .flatten(),
            environment: (!environment.is_empty())
                .then(|| EnvironmentName::new(&environment).ok())
                .flatten(),
            name: VariableName::new(&name).ok()?,
            expires_at: row.get(4).ok()?,
            days: u32::try_from(days).ok()?,
            state,
            delivery: Delivery::parse(&delivery)?,
            attempts: u32::try_from(attempts).ok()?,
            created_at: row.get(10).ok()?,
        })
    };
    Ok(parse())
}

/// The planning pass, inside the transaction.
#[allow(
    clippy::too_many_lines,
    reason = "one pass in three steps: live, recorded, new"
)]
fn plan_in(
    conn: &Connection,
    entries: &[LifecycleEntry],
    now: i64,
    queue_delivery: bool,
) -> Result<NoticePlan, StoreError> {
    // The variables that have an expiry and exist: only their notices stay.
    let mut live: Vec<(&LifecycleEntry, i64)> = Vec::new();
    for entry in entries {
        let Some(expires_at) = entry.lifecycle.expires_at else {
            continue;
        };
        let target = target_name(
            entry.scope,
            entry.repository.as_ref(),
            entry.environment.as_ref(),
        );
        // A lifecycle row may outlive its variable: no notices for a variable that is gone.
        if !named_variable_exists(conn, &target, &entry.name)? {
            continue;
        }
        live.push((entry, expires_at));
    }

    // What is recorded already. A row of a key that is no longer live (the expiry changed or
    // was removed, the variable is gone) is pruned; any other row counts as recorded.
    let mut recorded: HashMap<NoticeKey, HashSet<u32>> = HashMap::new();
    let mut gone: Vec<(NoticeKey, i64)> = Vec::new();
    let active: HashSet<NoticeKey> = live
        .iter()
        .map(|(entry, expires_at)| key_of(entry, *expires_at))
        .collect();
    {
        let mut stmt = conn.prepare(
            "SELECT scope, repository, environment, name, expires_at, days, created_at \
             FROM variable_notices",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?),
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?;
        for row in rows {
            let (key, days, created_at) = row?;
            warn_if_planted(&key, days, created_at);
            if active.contains(&key) {
                if let Ok(days) = u32::try_from(days) {
                    recorded.entry(key).or_default().insert(days);
                }
            } else {
                gone.push((key, days));
            }
        }
    }
    for ((scope, repository, environment, name, expires_at), days) in &gone {
        conn.execute(
            "DELETE FROM variable_notices WHERE scope = ?1 AND repository = ?2 \
             AND environment = ?3 AND name = ?4 AND expires_at = ?5 AND days = ?6",
            params![scope, repository, environment, name, expires_at, days],
        )?;
    }

    let mut plan = NoticePlan {
        recorded: Vec::new(),
        pruned: gone.len(),
    };
    for (entry, expires_at) in live {
        let key = key_of(entry, expires_at);
        let have = recorded.get(&key);
        let due = due_days(entry, expires_at, now);
        let Some(&newest) = due.first() else { continue };
        // Oldest reminder first, so the audit log reads in the order the notices fell due.
        for &days in due.iter().rev() {
            if have.is_some_and(|h| h.contains(&days)) {
                continue;
            }
            let state = decide(entry.lifecycle.enabled, days == newest);
            let delivery = if state == NoticeState::Sent && queue_delivery {
                Delivery::Pending
            } else {
                Delivery::None
            };
            let notice = Notice {
                scope: entry.scope,
                repository: entry.repository.clone(),
                environment: entry.environment.clone(),
                name: entry.name.clone(),
                expires_at,
                days,
                state,
                delivery,
                attempts: 0,
                created_at: now,
            };
            insert(conn, &notice, now)?;
            if state == NoticeState::Sent {
                supersede_older(conn, &notice)?;
            }
            plan.recorded.push(notice);
        }
    }
    Ok(plan)
}

fn bad<E>(_: E) -> StoreError {
    StoreError::Integrity
}

/// Called inside the transaction of a lifecycle write (ADR 0024, "Past when set"). If the write
/// changes the expiry (or removes the variable's lifecycle with `removed`), the variable's
/// notices of the old expiry are deleted; for a new expiry, each reminder of `new` that is
/// already due at `now` is recorded as `skipped(past)` with its audit entry, so that nobody is
/// warned about a moment that had gone before the expiry was set. A write that leaves the
/// expiry alone (enable, disable, a reminder edit) touches no notice: what came due and was
/// not sent stays for the planner.
///
/// # Errors
///
/// A database error, or [`StoreError::Integrity`] for a key that is not a valid name.
pub(crate) fn record_expiry_change(
    conn: &Connection,
    (scope, repository, environment, name): (Scope, &str, &str, &str),
    old_expires_at: Option<i64>,
    new: &Lifecycle,
    removed: bool,
    now: i64,
) -> Result<(), StoreError> {
    if !removed && old_expires_at == new.expires_at {
        return Ok(());
    }
    conn.execute(
        "DELETE FROM variable_notices WHERE scope = ?1 AND repository = ?2 \
         AND environment = ?3 AND name = ?4",
        params![scope_tag(scope), repository, environment, name],
    )?;
    let Some(expires_at) = new.expires_at.filter(|_| !removed) else {
        return Ok(());
    };
    for days in REMINDER_DAYS {
        let due_at = expires_at.saturating_sub(i64::from(days) * SECS_PER_DAY);
        if !new.reminders.contains(days) || due_at > now {
            continue;
        }
        let notice = Notice {
            scope,
            repository: (!repository.is_empty())
                .then(|| RepositorySlug::new(repository))
                .transpose()
                .map_err(bad)?,
            environment: (!environment.is_empty())
                .then(|| EnvironmentName::new(environment))
                .transpose()
                .map_err(bad)?,
            name: VariableName::new(name).map_err(bad)?,
            expires_at,
            days,
            state: NoticeState::Skipped(SkipReason::Past),
            delivery: Delivery::None,
            attempts: 0,
            created_at: now,
        };
        insert(conn, &notice, now)?;
    }
    Ok(())
}

/// Writes a notice row and its audit entry.
fn insert(conn: &Connection, notice: &Notice, now: i64) -> Result<(), StoreError> {
    let (state, reason) = match notice.state {
        NoticeState::Sent => ("sent", None),
        NoticeState::Skipped(r) => ("skipped", Some(r.as_str())),
    };
    let next_attempt = (notice.delivery == Delivery::Pending).then_some(now);
    conn.execute(
        "INSERT INTO variable_notices (scope, repository, environment, name, expires_at, days, \
             state, reason, delivery, attempts, next_attempt_at, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?11)",
        params![
            scope_tag(notice.scope),
            notice
                .repository
                .as_ref()
                .map_or("", RepositorySlug::as_str),
            notice
                .environment
                .as_ref()
                .map_or("", EnvironmentName::as_str),
            notice.name.as_str(),
            notice.expires_at,
            notice.days,
            state,
            reason,
            notice.delivery.as_str(),
            next_attempt,
            notice.created_at,
        ],
    )?;
    audit::record_full(
        conn,
        now,
        audit::ACTOR_SYSTEM,
        if notice.is_expiry() {
            action::VARIABLE_EXPIRED
        } else {
            action::VARIABLE_REMINDER
        },
        AuditOutcome::Success,
        &audit_detail(notice),
        Some(&notice.subject()),
    )
}

/// A newer notice for a variable ends the retries of an older one that is still pending.
fn supersede_older(conn: &Connection, newer: &Notice) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE variable_notices SET delivery = 'superseded', next_attempt_at = NULL \
         WHERE scope = ?1 AND repository = ?2 AND environment = ?3 AND name = ?4 \
           AND expires_at = ?5 AND days > ?6 AND delivery = 'pending'",
        params![
            scope_tag(newer.scope),
            newer.repository.as_ref().map_or("", RepositorySlug::as_str),
            newer
                .environment
                .as_ref()
                .map_or("", EnvironmentName::as_str),
            newer.name.as_str(),
            newer.expires_at,
            newer.days,
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decide_orders_disabled_then_missed() {
        use NoticeState::{Sent, Skipped};
        assert_eq!(decide(false, true), Skipped(SkipReason::Disabled));
        assert_eq!(decide(false, false), Skipped(SkipReason::Disabled));
        assert_eq!(decide(true, false), Skipped(SkipReason::Missed));
        assert_eq!(decide(true, true), Sent);
    }

    #[test]
    fn skip_reasons_and_delivery_round_trip() {
        for r in [SkipReason::Past, SkipReason::Missed, SkipReason::Disabled] {
            assert_eq!(SkipReason::parse(r.as_str()), Some(r));
        }
        for d in [
            Delivery::None,
            Delivery::Pending,
            Delivery::Delivered,
            Delivery::Failed,
            Delivery::Superseded,
        ] {
            assert_eq!(Delivery::parse(d.as_str()), Some(d));
        }
        assert_eq!(SkipReason::parse("x"), None);
    }
}
