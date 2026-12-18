//! The UI's variables, on top of the store: [`StoreVariables`] implements
//! `seraf_web::VariableStore`.
//!
//! No method here returns a secured value. `list` decrypts only rows listed as plain, and
//! drops the value of any row that turned out secured in between.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use seraf_core::{Scope, SecretValue, VariableName};
use seraf_store::{
    AccessError, Delivery, ExpirySpec, Lifecycle, LifecycleChange, NoticeState, Reminders,
    SealState, SkipReason, Store, StoreError, Target, TargetName, variable_audit_subject,
};
use seraf_web::{
    ExpiryChoice, HistoryEntry, LifecycleEdit, LifecycleResult, LifecycleView, NoticeDelivery,
    NoticeOutcome, NoticeView, OverviewItem, RepositoryEntry, SecuredChoice, SetResult,
    StoreStatus, TargetRef, UiActor, VarStoreError, VariableRow, VariableStore, WithheldNow,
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

fn map_err(e: &StoreError) -> VarStoreError {
    match e {
        StoreError::Sealed | StoreError::NotInitialized => VarStoreError::Sealed,
        StoreError::CannotUnsecure => VarStoreError::CannotUnsecure,
        StoreError::VariableNotFound => VarStoreError::NotFound,
        StoreError::AccessIntegrity => VarStoreError::AccessCheck,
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
            .list_variables(&target)
            .map_err(|e| map_err(&e))?;
        let lifecycles = self.lifecycles()?;
        let mut rows = Vec::with_capacity(infos.len());
        for info in infos {
            let mut secured = info.secured;
            let mut plain_value = None;
            let mut version = info.current_version;
            if !secured {
                match self
                    .store
                    .get_variable(&target, &info.name, None)
                    .map_err(|e| map_err(&e))?
                {
                    // Deleted between the listing and the read.
                    None => continue,
                    Some(v) => {
                        secured = v.secured;
                        version = v.version;
                        if !v.secured {
                            plain_value = Some(v.value);
                        }
                    }
                }
            }
            let lifecycle = lifecycle_of(lifecycles.as_ref(), &target_key(t, info.name.as_str()));
            rows.push(VariableRow {
                name: info.name,
                secured,
                version,
                updated_at: info.updated_at,
                plain_value,
                lifecycle,
            });
        }
        Ok(rows)
    }

    fn overview(&self) -> Result<Vec<OverviewItem>, VarStoreError> {
        let lifecycles = self.lifecycles()?;
        self.store
            .list_all_variables()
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

    fn set(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        value: Option<&SecretValue>,
        choice: SecuredChoice,
        edit: &LifecycleEdit,
    ) -> Result<SetResult, VarStoreError> {
        let choice = match choice {
            SecuredChoice::Secured => seraf_store::SecuredChoice::Secured,
            SecuredChoice::Plain => seraf_store::SecuredChoice::Plain,
        };
        let change = change_of(edit)?;
        let (out, lifecycle) = self
            .store
            .put_variable_lifecycle_as(
                acting_of(who)?,
                &name_of(t),
                name,
                value,
                choice,
                change.as_ref(),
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
        })
    }

    fn set_lifecycle(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        edit: &LifecycleEdit,
    ) -> Result<LifecycleResult, VarStoreError> {
        let Some(change) = change_of(edit)? else {
            return Ok(LifecycleResult { withheld: None });
        };
        let out = self
            .store
            .set_variable_lifecycle_as(acting_of(who)?, &name_of(t), name, &change)
            .map_err(access_err)?;
        Ok(LifecycleResult {
            withheld: withheld_of(&out.after),
        })
    }

    fn delete(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<bool, VarStoreError> {
        self.store
            .delete_variable_as(acting_of(who)?, &name_of(t), name)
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
            Some(&value),
            SecuredChoice::Plain,
            &seraf_web::LifecycleEdit::default(),
        )
        .unwrap();
        vars.delete(&ui_user(), &TargetRef::Global, &name).unwrap();
        vars.set(
            &UiActor::bare(Actor::Container),
            &TargetRef::Global,
            &name,
            Some(&value),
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
}
