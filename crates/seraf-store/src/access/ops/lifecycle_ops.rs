//! The operations on a variable's lifecycle (ADR 0024): changing it, reading it, and writing
//! the audit entries for runner requests that a lifecycle row refused.
//!
//! A lifecycle row is access data (table 7 of ADR 0019). A change goes through
//! [`Store::change_with`]: the row, the generation, the set MAC and the audit entry commit
//! together with whatever else the change needs, such as the variable's value, and the
//! verified copy in memory is swapped after the commit. Nothing here runs unless the access
//! data is verified, except updating the value of an existing variable.

use seraf_core::{Context, EnvironmentName, IdentityId, RepositorySlug, Scope, VariableName};

use super::{
    AccessData, AccessError, Connection, Done, MasterKey, Step, Store, Transaction,
    TransactionBehavior, wall_clock,
};
use crate::access::snapshot::{LifecycleKey, LifecycleRow};
use crate::audit::{self, Acting, AuditOutcome, action};
use crate::error::StoreError;
use crate::lifecycle::{
    Drained, Lifecycle, LifecycleChange, LifecycleEntry, LifecycleOutcome, QueuedEntry, Reminders,
    Withheld,
};
use crate::notes::{self, NoteChange};
use crate::notices;
use crate::store::checkpoint;
use crate::variables::{
    Hit, SeenVariable, TargetName, find_target, named_variable_exists, still_as_seen,
};

/// What a variable write does to the variable's existence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// The variable does not exist yet: it starts from the default lifecycle, and a stale row
    /// of that name is removed.
    Create,
    /// The variable exists.
    Update,
    /// The variable is being deleted: its row goes with it.
    Delete,
}

impl LifecycleRow {
    /// The lifecycle the row holds. A row's mask is checked when it is read, so the
    /// fallback to no reminders is never taken for a row that passed.
    pub(crate) fn lifecycle(&self) -> Lifecycle {
        Lifecycle {
            enabled: self.enabled,
            expires_at: self.expires_at,
            reminders: Reminders::from_bits(self.remind_mask).unwrap_or(Reminders::NONE),
        }
    }
}

/// The audit entries of a lifecycle change, in the order they are written.
fn entries(old: Lifecycle, new: Lifecycle, mode: Mode) -> Vec<(&'static str, String)> {
    if mode == Mode::Delete {
        return vec![(
            action::VARIABLE_EXPIRY,
            format!("lifecycle removed with the variable: {}", old.describe()),
        )];
    }
    let mut out = Vec::new();
    if old.enabled != new.enabled {
        // `<word> expires=<unix|none>`: the expiry in force after the change (the grammar of
        // `AuditDetail`; the admin UI parses it).
        let expires = new
            .expires_at
            .map_or_else(|| "none".to_owned(), |t| t.to_string());
        out.push(if new.enabled {
            (
                action::VARIABLE_ENABLE,
                format!("enabled expires={expires}"),
            )
        } else {
            (
                action::VARIABLE_DISABLE,
                format!("disabled expires={expires}"),
            )
        });
    }
    if old.expires_at != new.expires_at || old.reminders != new.reminders {
        out.push((
            action::VARIABLE_EXPIRY,
            format!("{} -> {}", old.describe(), new.describe()),
        ));
    }
    if out.is_empty() {
        out.push((
            action::VARIABLE_EXPIRY,
            format!("replaced a stale lifecycle row: {}", old.describe()),
        ));
    }
    out
}

impl Store {
    /// Runs `work`, which writes or deletes a variable inside the transaction it is given,
    /// together with the lifecycle change that goes with it.
    ///
    /// The lifecycle after the write is `change` applied to the variable's current state (to
    /// the default for [`Mode::Create`], to nothing for [`Mode::Delete`]). If that differs from
    /// what is stored, the row, the generation, the set MAC and the audit entries commit in
    /// the same transaction as `work`; otherwise only `work` is written. Returns what `work`
    /// returned and the lifecycle before and after (both the default if the lifecycle was not
    /// consulted).
    ///
    /// Updating a value with no change asked for does not consult the lifecycle and works
    /// while the access data has failed its check. Everything else needs verified access data.
    #[allow(clippy::too_many_arguments)] // the key, the mode and the change belong together, but are given as they are used
    pub(crate) fn with_lifecycle<R>(
        &self,
        mk: &MasterKey,
        conn: &mut Connection,
        (actor, suffix): (&str, &str),
        key: &LifecycleKey,
        mode: Mode,
        change: Option<&LifecycleChange>,
        work: impl FnOnce(&Transaction<'_>) -> Result<R, StoreError>,
    ) -> Result<(R, Lifecycle, Lifecycle), AccessError> {
        let change = change.filter(|c| !c.is_empty());
        if mode == Mode::Update && change.is_none() {
            return Ok((
                self.write_alone(conn, work)?,
                Lifecycle::DEFAULT,
                Lifecycle::DEFAULT,
            ));
        }
        let snap = self.ready()?;
        let now = wall_clock();
        let old_row = snap.data.lifecycle.get(key);
        let old = old_row.map_or(Lifecycle::DEFAULT, LifecycleRow::lifecycle);
        let new = match mode {
            Mode::Delete => Lifecycle::DEFAULT,
            Mode::Create => {
                change.map_or(Ok(Lifecycle::DEFAULT), |c| c.apply(Lifecycle::DEFAULT, now))?
            }
            Mode::Update => change.map_or(Ok(old), |c| c.apply(old, now))?,
        };
        let unchanged = match old_row {
            Some(_) => new == old,
            None => new.is_default(),
        };
        if unchanged {
            return Ok((self.write_alone(conn, work)?, old, new));
        }
        let mut result = None;
        let mut steps = entries(old, new, mode).into_iter();
        let (first_action, first_detail) = steps.next().ok_or(StoreError::Integrity)?;
        let rest: Vec<(&'static str, String)> = steps.collect();
        let subject = key.subject();
        self.change_with(
            mk,
            conn,
            now,
            |data: &mut AccessData| {
                if new.is_default() {
                    data.lifecycle.remove(key);
                } else {
                    data.lifecycle.insert(
                        key.clone(),
                        LifecycleRow {
                            key: key.clone(),
                            enabled: new.enabled,
                            expires_at: new.expires_at,
                            remind_mask: new.reminders.bits(),
                            updated_at: now,
                        },
                    );
                }
                Ok(Step::Change(Done {
                    value: (),
                    actor: actor.to_owned(),
                    action: first_action,
                    outcome: AuditOutcome::Success,
                    detail: first_detail,
                    subject: Some(subject.clone()),
                    suffix: suffix.to_owned(),
                }))
            },
            |tx| {
                for (action, detail) in &rest {
                    audit::record_subject_as(
                        tx,
                        actor,
                        action,
                        AuditOutcome::Success,
                        &format!("{detail}{suffix}"),
                        &subject,
                    )?;
                }
                // A new expiry: the old notices go, and the reminders already past are
                // recorded as such, in this same transaction.
                notices::record_expiry_change(
                    tx,
                    key.parts(),
                    old.expires_at,
                    &new,
                    mode == Mode::Delete,
                    now,
                )?;
                result = Some(work(tx)?);
                Ok(())
            },
        )?;
        Ok((result.ok_or(StoreError::Integrity)?, old, new))
    }

    /// Runs `work` in its own transaction.
    fn write_alone<R>(
        &self,
        conn: &mut Connection,
        work: impl FnOnce(&Transaction<'_>) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        self.open_files.check()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let value = work(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    /// The lifecycle of `key` now, or `None` while the access data is not verified.
    pub(crate) fn current_lifecycle(&self, key: &LifecycleKey) -> Option<Lifecycle> {
        let snap = self.ready().ok()?;
        let row = snap.data.lifecycle.get(key);
        Some(row.map_or(Lifecycle::DEFAULT, LifecycleRow::lifecycle))
    }

    /// The lifecycle of a variable: the default if it has no row. It does not say whether the
    /// variable exists.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`], and [`AccessError::AccessIntegrity`] while the access data has
    /// failed its integrity check.
    pub fn variable_lifecycle(
        &self,
        target: &TargetName,
        name: &VariableName,
    ) -> Result<Lifecycle, AccessError> {
        self.with_unsealed_as(|_, _| {
            let snap = self.ready()?;
            Ok(snap
                .data
                .lifecycle
                .get(&target.lifecycle_key(name))
                .map_or(Lifecycle::DEFAULT, LifecycleRow::lifecycle))
        })
    }

    /// Every variable whose lifecycle is not the default (disabled, or with an expiry), sorted
    /// by scope, repository, environment and name. A row may name a variable that no longer
    /// exists.
    ///
    /// # Errors
    ///
    /// As [`Store::variable_lifecycle`], and [`StoreError::Integrity`] for a name that does
    /// not validate.
    pub fn list_variable_lifecycles(&self) -> Result<Vec<LifecycleEntry>, AccessError> {
        self.with_unsealed_as(|_, _| self.lifecycle_entries_ready())
    }

    /// [`Store::list_variable_lifecycles`] for a caller that already holds the key and the
    /// connection (inside `with_unsealed_as`), so that what it reads cannot change before it
    /// writes. The scheduler plans its notices this way.
    pub(crate) fn lifecycle_entries_ready(&self) -> Result<Vec<LifecycleEntry>, AccessError> {
        let snap = self.ready()?;
        snap.data
            .lifecycle
            .values()
            .map(|row| {
                let scope = match row.key.scope {
                    1 => Scope::Global,
                    2 => Scope::Repository,
                    _ => Scope::Environment,
                };
                let bad = || AccessError::Store(StoreError::Integrity);
                Ok(LifecycleEntry {
                    scope,
                    repository: (!row.key.repository.is_empty())
                        .then(|| RepositorySlug::new(&row.key.repository))
                        .transpose()
                        .map_err(|_| bad())?,
                    environment: (!row.key.environment.is_empty())
                        .then(|| EnvironmentName::new(&row.key.environment))
                        .transpose()
                        .map_err(|_| bad())?,
                    name: VariableName::new(&row.key.name).map_err(|_| bad())?,
                    lifecycle: row.lifecycle(),
                    updated_at: row.updated_at,
                })
            })
            .collect()
    }

    /// Changes a variable's lifecycle: the switch, the expiry, the reminders. It writes no
    /// value version and does not touch the variable's `updated_at`, so a runner cannot tell
    /// it from the outside. Only an admin may call it; the caller checks that.
    ///
    /// The change, the generation, the set MAC and the audit entries (`variable.enable`,
    /// `variable.disable`, `variable.expiry`, with the variable as subject) commit together.
    /// A change that changes nothing writes nothing. Enabling an expired variable is allowed;
    /// the outcome's `withheld` says it stays withheld until a new expiry is set.
    ///
    /// # Errors
    ///
    /// [`AccessError::AccessIntegrity`] while the access data has failed its check,
    /// [`AccessError::Lifecycle`] for an invalid change, and [`StoreError::VariableNotFound`]
    /// (inside [`AccessError::Store`]) if no such variable exists. Nothing is changed after an
    /// error.
    pub fn set_variable_lifecycle_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        change: &LifecycleChange,
    ) -> Result<LifecycleOutcome, AccessError> {
        self.set_variable_lifecycle_seen_as(actor, target, name, change, NoteChange::Keep, None)
    }

    /// [`Store::set_variable_lifecycle_as`] for a variable that must still be as `seen`, checked
    /// in the transaction of the change, which also changes the note (ADR 0028). This is the
    /// save of the details of a variable: it writes no value version, and leaves the variable's
    /// `updated_at` alone.
    ///
    /// A `change` that is empty, with a `note` that is not [`NoteChange::Keep`], is a change of
    /// the note alone: it works while the access data has failed its check, like a new value.
    /// Any other change needs verified access data.
    ///
    /// # Errors
    ///
    /// As [`Store::set_variable_lifecycle_as`], and [`StoreError::VariableChanged`] (inside
    /// [`AccessError::Store`]); nothing is changed then.
    pub fn set_variable_lifecycle_seen_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        change: &LifecycleChange,
        note: NoteChange<'_>,
        seen: Option<SeenVariable>,
    ) -> Result<LifecycleOutcome, AccessError> {
        let actor: Acting<'_> = actor.into();
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            if !change.is_empty() || matches!(note, NoteChange::Keep) {
                self.ready()?;
            }
            let key = target.lifecycle_key(name);
            let current = self.current_lifecycle(&key);
            let (noted, before, after) = self.with_lifecycle(
                mk,
                conn,
                (&actor, &suffix),
                &key,
                Mode::Update,
                Some(change),
                |tx| {
                    if let Some(seen) = seen {
                        still_as_seen(tx, target, name, seen, current)?;
                    } else if !named_variable_exists(tx, target, name)? {
                        return Err(StoreError::VariableNotFound);
                    }
                    let resolved = find_target(tx, target)?.ok_or(StoreError::VariableNotFound)?;
                    notes::apply(tx, mk, (&actor, &suffix), &resolved, name, note)
                },
            )?;
            if noted.replaced() {
                checkpoint(conn);
            }
            Ok(LifecycleOutcome {
                before,
                after,
                withheld: after.withheld(wall_clock()),
            })
        })
    }

    // ---- the audit queue of withheld names ----

    /// Queues a `variable.withheld` entry for each name a runner asked for that a lifecycle row
    /// withholds. Memory only: no database write, no log line, so the request does the same
    /// work as one for a missing name. The entries are written by
    /// [`Store::flush_withheld`].
    pub(crate) fn queue_withheld(
        &self,
        identity: IdentityId,
        actor: &str,
        ctx: &Context,
        who: &str,
        hits: &[Hit],
        now: i64,
    ) {
        if hits.is_empty() {
            return;
        }
        let mut queue = self
            .withheld
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for hit in hits {
            let (repository, environment) = match hit.scope {
                Scope::Global => (String::new(), String::new()),
                Scope::Repository => (ctx.repository.as_str().to_owned(), String::new()),
                Scope::Environment => (
                    ctx.repository.as_str().to_owned(),
                    ctx.environment
                        .as_ref()
                        .map_or_else(String::new, |e| e.as_str().to_owned()),
                ),
            };
            let subject = audit::subject(hit.scope, &repository, &environment, hit.name.as_str());
            let reason = hit.withheld.reason();
            queue.push(identity, &subject, reason, now, || {
                let why = match hit.withheld {
                    Withheld::Disabled => "reason=disabled".to_owned(),
                    Withheld::Expired { at } => format!(
                        "reason=expired expired_at={} UTC",
                        seraf_core::format_utc(at)
                    ),
                };
                QueuedEntry {
                    at: now,
                    actor: actor.to_owned(),
                    detail: format!("{ctx}; {} ({:?}); {why}; {who}", hit.name, hit.scope),
                    subject: subject.clone(),
                }
            });
        }
    }

    /// Queues one `variable.withheld` entry as if a runner had asked for `subject`'s variable,
    /// so that a test of the flush timer needs no certificate and no fetch. Tests only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn queue_withheld_for_test(&self, identity: IdentityId, subject: &str, now: i64) {
        self.withheld
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(identity, subject, "disabled", now, || QueuedEntry {
                at: now,
                actor: "identity:test".to_owned(),
                subject: subject.to_owned(),
                detail: "queued by a test; reason=disabled".to_owned(),
            });
    }

    /// Writes the queued `variable.withheld` entries (outcome `denied`) and the container log
    /// line for them. The serafd scheduler calls this every 10 seconds, and `seal` and
    /// shutdown call it before the queue is forgotten. Entries that cannot be written are
    /// dropped and counted in the log: nothing was disclosed.
    ///
    /// The `keys` guard is held throughout: the queue is emptied before the connection is
    /// taken, and a seal in between would end the process with the entries in nobody's hands.
    pub fn flush_withheld(&self) {
        self.holding_keys(|| self.flush_withheld_now());
    }

    /// [`Store::flush_withheld`] for shutdown: also writes every count of left-out job-token
    /// entries, whatever the minute of its mark, since nothing runs after it.
    pub fn flush_withheld_final(&self) {
        self.flush_oidc_counts(true);
        self.flush_withheld_now();
    }

    /// [`Store::flush_withheld`] without the `keys` guard, for `seal`, which holds it.
    pub(crate) fn flush_withheld_now(&self) {
        // The counts of job-token entries that the throttle left out, whose minute is over.
        self.flush_oidc_counts(false);
        let now = wall_clock();
        let drained = self
            .withheld
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(now);
        if drained.entries.is_empty() && drained.suppressed == 0 && drained.overflow == 0 {
            return;
        }
        self.with_conn_raw(|conn| write_drained(conn, &drained));
    }
}

fn write_drained(conn: &Connection, drained: &Drained) {
    let mut failed = 0_u64;
    // One transaction for the whole flush: one commit, not one per entry.
    let tx = conn.unchecked_transaction().ok();
    let conn = tx.as_deref().unwrap_or(conn);
    for e in &drained.entries {
        tracing::warn!(
            "a runner asked for a variable that is switched off or expired, and got \"not found\": {} asked for {}; to serve it again, an admin enables it or sets a new expiry",
            e.actor,
            e.subject
        );
        if audit::record_full(
            conn,
            e.at,
            &e.actor,
            action::VARIABLE_WITHHELD,
            AuditOutcome::Denied,
            &e.detail,
            Some(&e.subject),
        )
        .is_err()
        {
            failed += 1;
        }
    }
    if let Some(tx) = tx
        && tx.commit().is_err()
    {
        failed = u64::try_from(drained.entries.len()).unwrap_or(u64::MAX);
    }
    if drained.suppressed > 0 {
        tracing::warn!(
            "{} more request(s) for withheld variables were not audited (one entry per identity, variable and reason per minute)",
            drained.suppressed
        );
    }
    if drained.overflow > 0 {
        tracing::warn!(
            "{} request(s) for withheld variables were dropped from the audit because the queue was full: the runner API is being probed; check the identities in the log above",
            drained.overflow
        );
    }
    if failed > 0 {
        tracing::error!(
            "{failed} audit entr(ies) for withheld variables could not be written: check free space on the volume"
        );
    }
}
