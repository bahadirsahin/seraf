//! The UI's variables, on top of the store: [`StoreVariables`] implements
//! `seraf_web::VariableStore`.
//!
//! No method here returns a secured value. `list` decrypts only rows listed as plain, and
//! drops the value of any row that turned out secured in between. A damaged value marks its
//! row and does not fail the list; nothing else that is malformed is tolerated.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use seraf_core::{FileName, Scope, ValueFormat, VariableName};
use seraf_store::{
    AccessError, Delivery, ExpirySpec, Lifecycle, LifecycleChange, NoteChange, NoticeState,
    ReadVariable, Reminders, SealState, SkipReason, Store, StoreError, Target, TargetName,
    ValueChange, WriteWhen, variable_audit_subject,
};
use seraf_web::{
    ExpiryChoice, HistoryEntry, LifecycleEdit, LifecycleResult, LifecycleView, NoteEdit, NoteState,
    NoticeDelivery, NoticeOutcome, NoticeView, OverviewItem, RepositoryEntry, SaveWhen,
    SecuredChoice, SeenLifetime, SeenVariable, SetResult, StoreStatus, TargetRef, UiActor,
    ValueEdit, VarStoreError, VariableNote, VariableRow, VariableStore, WithheldNow,
};
use tracing::{error, warn};

/// The UI's window onto the shared store.
pub struct StoreVariables {
    store: Arc<Store>,
}

impl StoreVariables {
    /// Wraps the one store `serafd` has open.
    #[must_use]
    pub const fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    /// The store's target for `t`, or `None` if its repository or environment is missing.
    fn find(&self, t: &TargetRef) -> Result<Option<Target>, StoreError> {
        let (slug, env) = match t {
            TargetRef::Global => return Ok(Some(Target::Global)),
            TargetRef::Repository(r) => (r, None),
            TargetRef::Environment(r, e) => (r, Some(e)),
        };
        let Some(repo) = self.store.find_repository(slug)? else {
            return Ok(None);
        };
        match env {
            None => Ok(Some(Target::Repository(repo))),
            Some(e) => Ok(self
                .store
                .find_environment(&repo, e)?
                .map(Target::Environment)),
        }
    }
}

fn name_of(t: &TargetRef) -> TargetName {
    match t {
        TargetRef::Global => TargetName::Global,
        TargetRef::Repository(r) => TargetName::Repository(r.clone()),
        TargetRef::Environment(r, e) => TargetName::Environment(r.clone(), e.clone()),
    }
}

fn seen_of(s: &SeenVariable) -> Result<seraf_store::SeenVariable, VarStoreError> {
    let lifecycle = s.lifetime.as_ref().map(|l| {
        Ok::<_, VarStoreError>(Lifecycle {
            enabled: l.enabled,
            expires_at: l.expires_at,
            reminders: Reminders::from_days(&l.reminders)
                .map_err(|e| VarStoreError::Refused(e.to_string()))?,
        })
    });
    Ok(seraf_store::SeenVariable {
        version: s.version,
        created_at: s.created_at,
        lifecycle: lifecycle.transpose()?,
        note_revision: s.note_revision,
    })
}

fn map_err(e: &StoreError) -> VarStoreError {
    match e {
        StoreError::Sealed | StoreError::NotInitialized => VarStoreError::Sealed,
        StoreError::CannotUnsecure => VarStoreError::CannotUnsecure,
        StoreError::VersionDamaged => {
            error!("a variable was not made secured: {e}");
            VarStoreError::VersionDamaged
        }
        StoreError::VariableNotFound => VarStoreError::NotFound,
        StoreError::VariableExists => VarStoreError::Exists,
        StoreError::VariableChanged => VarStoreError::Changed,
        StoreError::NoIntactVersion => {
            error!("a value was not replaced: {e}");
            VarStoreError::NoIntactVersion
        }
        StoreError::AccessIntegrity => VarStoreError::AccessCheck,
        // The approved texts of ADR 0026; they name a size or a file name at most, never
        // content.
        StoreError::ValueRule(_) | StoreError::FileName(_) | StoreError::FormatChange(_) => {
            VarStoreError::Value(e.to_string())
        }
        other => {
            // The text has no value or key in it (see StoreError).
            error!("the UI's store call failed: {other}");
            VarStoreError::Unavailable
        }
    }
}

fn access_err(e: AccessError) -> VarStoreError {
    match e {
        AccessError::Sealed => VarStoreError::Sealed,
        AccessError::AccessIntegrity => VarStoreError::AccessCheck,
        // The message says what to choose instead and has no value in it.
        AccessError::Lifecycle(l) => VarStoreError::Refused(l.to_string()),
        AccessError::Store(full @ StoreError::AccessFull { .. }) => {
            VarStoreError::Refused(full.to_string())
        }
        AccessError::Store(e) => map_err(&e),
        other => {
            error!("the UI's lifecycle call failed: {other}");
            VarStoreError::Unavailable
        }
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// `scope|repository|environment|name`: how a lifecycle row and a variable find each other.
fn key_of(scope: Scope, repo: Option<&str>, env: Option<&str>, name: &str) -> String {
    let tag = match scope {
        Scope::Global => 'g',
        Scope::Repository => 'r',
        Scope::Environment => 'e',
    };
    format!("{tag}|{}|{}|{name}", repo.unwrap_or(""), env.unwrap_or(""))
}

fn target_key(t: &TargetRef, name: &str) -> String {
    match t {
        TargetRef::Global => key_of(Scope::Global, None, None, name),
        TargetRef::Repository(r) => key_of(Scope::Repository, Some(r.as_str()), None, name),
        TargetRef::Environment(r, e) => {
            key_of(Scope::Environment, Some(r.as_str()), Some(e.as_str()), name)
        }
    }
}

fn view_of(l: &Lifecycle, set_at: Option<i64>) -> LifecycleView {
    LifecycleView {
        enabled: l.enabled,
        expires_at: l.expires_at,
        reminders: l.reminders.days(),
        set_at,
        known: true,
    }
}

fn withheld_of(l: &Lifecycle) -> Option<WithheldNow> {
    l.withheld(now_secs()).map(|w| match w {
        seraf_store::Withheld::Disabled => WithheldNow::Disabled,
        seraf_store::Withheld::Expired { at } => WithheldNow::Expired(at),
    })
}

/// The store's change for what the UI asks. `None` if it asks for nothing.
fn change_of(edit: &LifecycleEdit) -> Result<Option<LifecycleChange>, VarStoreError> {
    if edit.is_empty() {
        return Ok(None);
    }
    let reminders = edit
        .reminders
        .as_deref()
        .map(Reminders::from_days)
        .transpose()
        .map_err(|e| VarStoreError::Refused(e.to_string()))?;
    Ok(Some(LifecycleChange {
        enabled: edit.enabled,
        expiry: match edit.expiry {
            ExpiryChoice::Keep => ExpirySpec::Keep,
            ExpiryChoice::Never => ExpirySpec::Never,
            ExpiryChoice::Days(d) => ExpirySpec::Days(d),
            ExpiryChoice::At(at) => ExpirySpec::At(at),
        },
        reminders,
    }))
}

/// The store's change of the note for what the UI asks.
fn note_of(edit: &NoteEdit) -> NoteChange<'_> {
    match edit {
        NoteEdit::Keep => NoteChange::Keep,
        NoteEdit::Set(n) => NoteChange::Set(n),
        NoteEdit::Clear => NoteChange::Clear,
    }
}

/// The store's actor with the session detail; a detail that cannot be built fails the
/// request, so no change is written without its attribution.
fn acting_of(who: &UiActor) -> Result<seraf_store::Acting<'_>, VarStoreError> {
    super::acting(who).map_err(|e| {
        error!("the UI cannot build the audit detail: {e}");
        VarStoreError::Unavailable
    })
}

impl StoreVariables {
    /// Every lifecycle row by variable, or `None` while the access data fails its integrity
    /// check: the rows cannot be trusted then, and the callers show every variable's state as
    /// unknown. Fails closed: a failed check is never read as "enabled, no expiry". The
    /// failure is logged by [`VariableStore::access_verified`], once per request, not here.
    fn lifecycles(&self) -> Result<Option<HashMap<String, LifecycleView>>, VarStoreError> {
        match self.store.list_variable_lifecycles() {
            Ok(entries) => Ok(Some(
                entries
                    .into_iter()
                    .map(|e| {
                        (
                            key_of(
                                e.scope,
                                e.repository
                                    .as_ref()
                                    .map(seraf_core::RepositorySlug::as_str),
                                e.environment
                                    .as_ref()
                                    .map(seraf_core::EnvironmentName::as_str),
                                e.name.as_str(),
                            ),
                            view_of(&e.lifecycle, Some(e.updated_at)),
                        )
                    })
                    .collect(),
            )),
            Err(AccessError::AccessIntegrity) => Ok(None),
            Err(e) => Err(access_err(e)),
        }
    }
}

/// The lifecycle of the variable under `key`: the stored row, the default for a variable with
/// no row, and unknown while the rows cannot be trusted.
fn lifecycle_of(rows: Option<&HashMap<String, LifecycleView>>, key: &str) -> LifecycleView {
    rows.map_or_else(LifecycleView::unknown, |r| {
        r.get(key).cloned().unwrap_or_default()
    })
}

/// What the store says about a variable's newest version after the last read.
struct Shown {
    secured: bool,
    version: u32,
    format: ValueFormat,
    file_name: Option<FileName>,
    plain_value: Option<seraf_core::SecretValue>,
    damaged: bool,
    no_intact_version: bool,
}

impl VariableStore for StoreVariables {
    fn access_verified(&self) -> bool {
        // Only an integrity failure is a verdict; any other failure is reported by the calls
        // that follow, so it counts as verified here.
        if matches!(
            self.store.list_variable_lifecycles(),
            Err(AccessError::AccessIntegrity)
        ) {
            warn!(
                "the access data failed its integrity check: variable states are not shown and lifecycle changes are refused. Run `serafd access verify`"
            );
            return false;
        }
        true
    }

    fn status(&self) -> StoreStatus {
        match self.store.state() {
            SealState::Uninitialized => StoreStatus::Uninitialized,
            SealState::Sealed => StoreStatus::Sealed,
            SealState::Unsealed => StoreStatus::Unsealed,
        }
    }

    fn targets(&self) -> Result<Vec<RepositoryEntry>, VarStoreError> {
        Ok(self
            .store
            .list_targets()
            .map_err(|e| map_err(&e))?
            .into_iter()
            .map(|l| RepositoryEntry {
                slug: l.repository,
                environments: l.environments,
            })
            .collect())
    }

    fn list(&self, t: &TargetRef) -> Result<Vec<VariableRow>, VarStoreError> {
        let Some(target) = self.find(t).map_err(|e| map_err(&e))? else {
            return Ok(Vec::new());
        };
        let infos = self
            .store
            .list_variables_tolerant(&target)
            .map_err(|e| map_err(&e))?;
        let lifecycles = self.lifecycles()?;
        let mut rows = Vec::with_capacity(infos.len());
        for info in infos {
            let mut row = Shown {
                secured: info.secured,
                version: info.current_version,
                format: info.format,
                file_name: info.file_name.clone(),
                plain_value: None,
                // Too short to be a value: known without reading it, for every format.
                damaged: info.size_bytes.is_none(),
                no_intact_version: false,
            };
            // The content of a file is never read for the UI, and a secured value never is. For a
            // plain file that is damaged, this only asks whether another version is intact.
            if !row.secured && (row.format != ValueFormat::File || row.damaged) {
                match self
                    .store
                    .get_variable_or_damage(&target, &info.name, None)
                    .map_err(|e| map_err(&e))?
                {
                    // Deleted between the listing and the read.
                    None => continue,
                    Some(ReadVariable::Damaged(d)) => {
                        row.damaged = true;
                        row.no_intact_version = !d.secured && !d.flag_confirmed;
                        row.secured = d.secured;
                        row.version = d.version;
                        row.format = d.format;
                        row.file_name = d.file_name;
                    }
                    Some(ReadVariable::Intact(v)) => {
                        row.damaged = false;
                        row.secured = v.secured;
                        row.version = v.version;
                        row.format = v.format;
                        row.file_name = v.file_name;
                        // Secured or turned into a file in between: the value is dropped.
                        if !v.secured && v.format != ValueFormat::File {
                            row.plain_value = Some(v.value);
                        }
                    }
                }
            }
            let lifecycle = lifecycle_of(lifecycles.as_ref(), &target_key(t, info.name.as_str()));
            // The size and line count of a secured Text value stop here.
            let counted = !(row.secured && row.format == ValueFormat::Text);
            rows.push(VariableRow {
                name: info.name,
                secured: row.secured,
                version: row.version,
                updated_at: info.updated_at,
                created_at: info.created_at,
                format: row.format,
                file_name: row.file_name,
                size_bytes: info.size_bytes.filter(|_| counted),
                line_count: info.line_count.filter(|_| counted),
                plain_value: row.plain_value,
                damaged: row.damaged,
                no_intact_version: row.no_intact_version,
                lifecycle,
            });
        }
        let damaged = rows.iter().filter(|r| r.damaged).count();
        if damaged > 0 {
            warn!(
                "{damaged} value(s) in a scope failed their integrity check: the UI marks them as damaged, and runner requests for them fail. Check the database file, or restore a backup"
            );
        }
        Ok(rows)
    }

    fn look(
        &self,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<Option<SeenVariable>, VarStoreError> {
        let seen = self
            .store
            .variable_seen(&name_of(t), name)
            .map_err(|e| map_err(&e))?;
        Ok(seen.map(|s| SeenVariable {
            version: s.version,
            created_at: s.created_at,
            lifetime: s.lifecycle.map(|l| SeenLifetime {
                enabled: l.enabled,
                expires_at: l.expires_at,
                reminders: l.reminders.days(),
            }),
            note_revision: s.note_revision,
        }))
    }

    fn note(
        &self,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<Option<VariableNote>, VarStoreError> {
        let note = self
            .store
            .variable_note(&name_of(t), name)
            .map_err(|e| map_err(&e))?;
        Ok(note.map(|n| VariableNote {
            revision: n.revision,
            state: match n.state {
                seraf_store::NoteState::None => NoteState::None,
                seraf_store::NoteState::Text(t) => NoteState::Text(t),
                seraf_store::NoteState::Damaged => NoteState::Damaged,
            },
        }))
    }

    fn plain_value_at(
        &self,
        t: &TargetRef,
        name: &VariableName,
        version: u32,
    ) -> Result<Option<seraf_core::SecretValue>, VarStoreError> {
        let Some(target) = self.find(t).map_err(|e| map_err(&e))? else {
            return Ok(None);
        };
        // `secured` is the variable's flag now, also for an old version.
        let read = self
            .store
            .get_variable_or_damage(&target, name, Some(version))
            .map_err(|e| map_err(&e))?;
        Ok(match read {
            Some(ReadVariable::Intact(v)) if !v.secured && v.format != ValueFormat::File => {
                Some(v.value)
            }
            _ => None,
        })
    }

    fn overview(&self) -> Result<Vec<OverviewItem>, VarStoreError> {
        let lifecycles = self.lifecycles()?;
        self.store
            .list_all_variables_tolerant()
            .map_err(|e| map_err(&e))?
            .into_iter()
            .map(|v| {
                let target = match (v.repository, v.environment) {
                    (Some(r), Some(e)) => TargetRef::Environment(r, e),
                    (Some(r), None) => TargetRef::Repository(r),
                    _ => TargetRef::Global,
                };
                let lifecycle = lifecycle_of(
                    lifecycles.as_ref(),
                    &target_key(&target, v.info.name.as_str()),
                );
                Ok(OverviewItem {
                    target,
                    name: v.info.name,
                    lifecycle,
                })
            })
            .collect()
    }

    fn save(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        (value, choice): (ValueEdit<'_>, SecuredChoice),
        edit: &LifecycleEdit,
        when: SaveWhen,
    ) -> Result<SetResult, VarStoreError> {
        let choice = match choice {
            SecuredChoice::Secured => seraf_store::SecuredChoice::Secured,
            SecuredChoice::Plain => seraf_store::SecuredChoice::Plain,
        };
        let change = change_of(edit)?;
        let value = match value {
            ValueEdit::Keep => ValueChange::Keep,
            ValueEdit::Switch(to) => ValueChange::Switch(to),
            ValueEdit::New {
                value,
                format,
                file_name,
            } => ValueChange::New {
                value,
                format,
                file_name,
            },
        };
        let (who, target, change) = (acting_of(who)?, name_of(t), change.as_ref());
        let when = match when {
            SaveWhen::Always => WriteWhen::Always,
            SaveWhen::New => WriteWhen::New,
            SaveWhen::Same(seen) => WriteWhen::Same(seen_of(&seen)?),
        };
        let value = (value, choice);
        let (out, lifecycle) = self
            .store
            .put_variable_when_as(
                who,
                &target,
                name,
                value,
                (change, note_of(&edit.note)),
                when,
            )
            .map_err(access_err)?;
        // Without a change the lifecycle is not consulted and the store reports the default:
        // ask for the real state. If that cannot be read, the state is unknown, not "served".
        let withheld = if change.is_some() {
            withheld_of(&lifecycle)
        } else {
            self.store
                .variable_lifecycle(&name_of(t), name)
                .map_or(Some(WithheldNow::Unknown), |l| withheld_of(&l))
        };
        Ok(SetResult {
            version: out.version,
            created: out.created,
            secured: out.secured,
            withheld,
            warnings: out.warnings,
        })
    }

    fn set_lifecycle_seen(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        edit: &LifecycleEdit,
        seen: Option<SeenVariable>,
    ) -> Result<LifecycleResult, VarStoreError> {
        let change = match (change_of(edit)?, &edit.note) {
            (Some(change), _) => change,
            (None, NoteEdit::Keep) => return Ok(LifecycleResult { withheld: None }),
            // A change of the note alone.
            (None, _) => LifecycleChange::default(),
        };
        let out = self
            .store
            .set_variable_lifecycle_seen_as(
                acting_of(who)?,
                &name_of(t),
                name,
                &change,
                note_of(&edit.note),
                seen.as_ref().map(seen_of).transpose()?,
            )
            .map_err(access_err)?;
        // As in `save`: without a lifetime change the store reports the default, so ask.
        let withheld = if change.is_empty() {
            self.store
                .variable_lifecycle(&name_of(t), name)
                .map_or(Some(WithheldNow::Unknown), |l| withheld_of(&l))
        } else {
            withheld_of(&out.after)
        };
        Ok(LifecycleResult { withheld })
    }

    fn delete_seen(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        seen: Option<SeenVariable>,
    ) -> Result<bool, VarStoreError> {
        let seen = seen.as_ref().map(seen_of).transpose()?;
        self.store
            .delete_variable_seen_as(acting_of(who)?, &name_of(t), name, seen)
            .map_err(|e| map_err(&e))
    }

    fn history(
        &self,
        t: &TargetRef,
        name: &VariableName,
        limit: usize,
    ) -> Result<Vec<HistoryEntry>, VarStoreError> {
        // The repository is ignored by the store for the global scope; any valid slug does.
        let unused =
            seraf_core::RepositorySlug::new("none").map_err(|_| VarStoreError::Unavailable)?;
        let subject = match t {
            TargetRef::Global => variable_audit_subject(Scope::Global, &unused, None, name),
            TargetRef::Repository(r) => variable_audit_subject(Scope::Repository, r, None, name),
            TargetRef::Environment(r, e) => {
                variable_audit_subject(Scope::Environment, r, Some(e), name)
            }
        };
        let limit = u32::try_from(limit).unwrap_or(u32::MAX);
        Ok(self
            // Newest first; every read of a secured value is audited too, and the page is
            // about changes.
            .store
            .audit_events_for_subject(&subject, &["variable.read"], limit)
            .map_err(|e| map_err(&e))?
            .into_iter()
            .map(|e| HistoryEntry {
                at: e.created_at,
                actor: e.actor,
                action: e.action,
                detail: e.detail,
            })
            .collect())
    }

    fn notices(
        &self,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<Vec<NoticeView>, VarStoreError> {
        // The caller shows nothing when the access data fails its check.
        let rows = self
            .store
            .notices_for(&name_of(t), name)
            .map_err(access_err)?;
        Ok(rows
            .into_iter()
            .map(|n| NoticeView {
                expires_at: n.expires_at,
                days: n.days,
                outcome: match n.state {
                    NoticeState::Sent => NoticeOutcome::Sent,
                    NoticeState::Skipped(SkipReason::Past) => NoticeOutcome::Past,
                    NoticeState::Skipped(SkipReason::Missed) => NoticeOutcome::Missed,
                    NoticeState::Skipped(SkipReason::Disabled) => NoticeOutcome::Disabled,
                },
                delivery: match n.delivery {
                    Delivery::None => NoticeDelivery::None,
                    Delivery::Pending => NoticeDelivery::Pending,
                    Delivery::Delivered => NoticeDelivery::Delivered,
                    Delivery::Failed => NoticeDelivery::Failed,
                    Delivery::Superseded => NoticeDelivery::Superseded,
                },
                attempts: n.attempts,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seraf_auth::audit::Actor;
    use seraf_core::SecretValue;
    use seraf_store::{KdfParams, Passphrase, RecoveryKey};

    fn ui_user() -> UiActor {
        UiActor {
            actor: Actor::User(seraf_auth::Username::parse("alice").unwrap()),
            peer_uid: Some(501),
            session: Some("ab12cd34".to_owned()),
        }
    }

    #[test]
    fn a_ui_variable_change_carries_the_uid_and_session_but_a_cli_one_does_not() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        store
            .initialize(
                &Passphrase::from_bytes(b"correct horse battery staple 42").unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let vars = StoreVariables::new(store.clone());
        let name = VariableName::new("API_URL").unwrap();
        let value = SecretValue::new("https://example.test".to_owned()).unwrap();
        vars.set(
            &ui_user(),
            &TargetRef::Global,
            &name,
            ValueEdit::text(&value),
            SecuredChoice::Plain,
            &seraf_web::LifecycleEdit::default(),
        )
        .unwrap();
        vars.delete(&ui_user(), &TargetRef::Global, &name).unwrap();
        vars.set(
            &UiActor::bare(Actor::Container),
            &TargetRef::Global,
            &name,
            ValueEdit::text(&value),
            SecuredChoice::Plain,
            &seraf_web::LifecycleEdit::default(),
        )
        .unwrap();
        let events = store.audit_events(50).unwrap();
        let ui: Vec<_> = events.iter().filter(|e| e.actor == "user:alice").collect();
        assert_eq!(ui.len(), 2, "{events:?}");
        for e in ui {
            assert!(
                e.detail.ends_with(" uid=501 session=ab12cd34"),
                "{}: {}",
                e.action,
                e.detail
            );
        }
        let cli: Vec<_> = events
            .iter()
            .filter(|e| e.actor == "container" && e.action.starts_with("variable"))
            .collect();
        assert_eq!(cli.len(), 1);
        assert!(!cli[0].detail.contains("uid=") && !cli[0].detail.contains("session="));
    }

    fn open_store() -> Arc<Store> {
        let store = Arc::new(Store::open_in_memory().unwrap());
        store
            .initialize(
                &Passphrase::from_bytes(b"correct horse battery staple 42").unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        store
    }

    fn put(
        vars: &StoreVariables,
        name: &str,
        edit: ValueEdit<'_>,
        choice: SecuredChoice,
    ) -> Result<SetResult, VarStoreError> {
        vars.set(
            &UiActor::bare(Actor::Container),
            &TargetRef::Global,
            &VariableName::new(name).unwrap(),
            edit,
            choice,
            &seraf_web::LifecycleEdit::default(),
        )
    }

    fn row(vars: &StoreVariables, name: &str) -> VariableRow {
        vars.list(&TargetRef::Global)
            .unwrap()
            .into_iter()
            .find(|r| r.name.as_str() == name)
            .unwrap()
    }

    fn new_value(value: &SecretValue, format: ValueFormat) -> ValueEdit<'_> {
        ValueEdit::New {
            value,
            format,
            file_name: None,
        }
    }

    #[test]
    fn the_size_and_lines_of_a_secured_text_value_never_reach_the_ui() {
        let vars = StoreVariables::new(open_store());
        let word = SecretValue::new("hunter2-fixture".to_owned()).unwrap();
        let text = SecretValue::new("one\ntwo\nthree\n".to_owned()).unwrap();
        put(
            &vars,
            "SECRET_TEXT",
            new_value(&word, ValueFormat::Text),
            SecuredChoice::Secured,
        )
        .unwrap();
        put(
            &vars,
            "PLAIN_TEXT",
            new_value(&word, ValueFormat::Text),
            SecuredChoice::Plain,
        )
        .unwrap();
        put(
            &vars,
            "SECRET_LINES",
            new_value(&text, ValueFormat::Multiline),
            SecuredChoice::Secured,
        )
        .unwrap();
        let secret = row(&vars, "SECRET_TEXT");
        assert!(secret.secured && secret.plain_value.is_none());
        assert_eq!((secret.size_bytes, secret.line_count), (None, None));
        let plain = row(&vars, "PLAIN_TEXT");
        assert_eq!(plain.size_bytes, Some(15));
        assert_eq!(plain.line_count, Some(1));
        assert_eq!(
            plain.plain_value.unwrap().expose_secret(),
            "hunter2-fixture"
        );
        let lines = row(&vars, "SECRET_LINES");
        assert!(lines.plain_value.is_none());
        assert_eq!(lines.format, ValueFormat::Multiline);
        assert_eq!((lines.size_bytes, lines.line_count), (Some(14), Some(3)));
        // A secured Text value switched to Multiline shows its counts only from then on.
        put(
            &vars,
            "SECRET_TEXT",
            ValueEdit::Switch(ValueFormat::Multiline),
            SecuredChoice::Secured,
        )
        .unwrap();
        let switched = row(&vars, "SECRET_TEXT");
        assert_eq!(switched.format, ValueFormat::Multiline);
        assert_eq!(switched.size_bytes, Some(15));
    }

    #[test]
    fn a_file_is_listed_with_its_name_and_size_but_never_its_content() {
        let vars = StoreVariables::new(open_store());
        // Base64 of "fixture-bytes".
        let b64 = SecretValue::new("Zml4dHVyZS1ieXRlcw==".to_owned()).unwrap();
        let file_name = FileName::new("release.jks").unwrap();
        for (name, choice) in [
            ("FILE_PLAIN", SecuredChoice::Plain),
            ("FILE_SECRET", SecuredChoice::Secured),
        ] {
            put(
                &vars,
                name,
                ValueEdit::New {
                    value: &b64,
                    format: ValueFormat::File,
                    file_name: Some(&file_name),
                },
                choice,
            )
            .unwrap();
            let r = row(&vars, name);
            assert_eq!(r.format, ValueFormat::File);
            assert!(
                r.plain_value.is_none(),
                "the content of a file is never shown"
            );
            assert_eq!(
                r.file_name.as_ref().map(FileName::as_str),
                Some("release.jks")
            );
            assert!(r.size_bytes.is_some_and(|n| (13..=15).contains(&n)));
        }
    }

    #[test]
    fn a_value_that_breaks_a_rule_comes_back_as_the_approved_text() {
        let vars = StoreVariables::new(open_store());
        let multi = SecretValue::new("a\nb".to_owned()).unwrap();
        let err = put(
            &vars,
            "T",
            new_value(&multi, ValueFormat::Text),
            SecuredChoice::Plain,
        )
        .unwrap_err();
        assert_eq!(
            err,
            VarStoreError::Value(
                "A Text value cannot contain a line break. Choose Multiline text for values with line breaks.".to_owned()
            )
        );
        put(
            &vars,
            "M",
            new_value(&multi, ValueFormat::Multiline),
            SecuredChoice::Plain,
        )
        .unwrap();
        for (edit, text) in [
            (
                ValueEdit::Switch(ValueFormat::File),
                "Choose a file. Changing the format to File needs a new value.",
            ),
            (
                ValueEdit::Switch(ValueFormat::Text),
                "A Text value cannot contain a line break. Choose Multiline text for values with line breaks.",
            ),
        ] {
            let err = put(&vars, "M", edit, SecuredChoice::Plain).unwrap_err();
            assert_eq!(err, VarStoreError::Value(text.to_owned()));
        }
        let empty = SecretValue::new("   ".to_owned()).unwrap();
        let name = FileName::new("x.bin").unwrap();
        let err = put(
            &vars,
            "F",
            ValueEdit::New {
                value: &empty,
                format: ValueFormat::File,
                file_name: Some(&name),
            },
            SecuredChoice::Plain,
        )
        .unwrap_err();
        assert!(matches!(err, VarStoreError::Value(_)), "{err:?}");
    }

    #[test]
    fn a_warning_of_the_checks_comes_back_with_the_result() {
        let vars = StoreVariables::new(open_store());
        let begin = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        let end = ["-----END ", "PRIVATE KEY-----"].concat();
        let key = SecretValue::new(format!("{begin}\nZml4dHVyZQ==\n{end}\n")).unwrap();
        let out = put(
            &vars,
            "K",
            new_value(&key, ValueFormat::Multiline),
            SecuredChoice::Secured,
        )
        .unwrap();
        assert_eq!(out.warnings.codes(), "private-key");
    }
}
