//! The UI's variables, on top of the store: [`StoreVariables`] implements
//! `seraf_web::VariableStore`.
//!
//! No method here returns a secured value. `list` decrypts only rows listed as plain, and
//! drops the value of any row that turned out secured in between.

use std::sync::Arc;

use seraf_core::{SecretValue, VariableName};
use seraf_store::{SealState, Store, StoreError, Target, TargetName};
use seraf_web::{
    RepositoryEntry, SecuredChoice, SetResult, StoreStatus, TargetRef, UiActor, VarStoreError,
    VariableRow, VariableStore,
};
use tracing::error;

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
        other => {
            // The text has no value or key in it (see StoreError).
            error!("the UI's store call failed: {other}");
            VarStoreError::Unavailable
        }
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

impl VariableStore for StoreVariables {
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
            rows.push(VariableRow {
                name: info.name,
                secured,
                version,
                updated_at: info.updated_at,
                plain_value,
            });
        }
        Ok(rows)
    }

    fn set(
        &self,
        actor: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        value: Option<&SecretValue>,
        choice: SecuredChoice,
    ) -> Result<SetResult, VarStoreError> {
        let choice = match choice {
            SecuredChoice::Secured => seraf_store::SecuredChoice::Secured,
            SecuredChoice::Plain => seraf_store::SecuredChoice::Plain,
        };
        let out = self
            .store
            .put_variable_as(acting_of(actor)?, &name_of(t), name, value, choice)
            .map_err(|e| map_err(&e))?;
        Ok(SetResult {
            version: out.version,
            created: out.created,
            secured: out.secured,
        })
    }

    fn delete(
        &self,
        actor: &UiActor,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<bool, VarStoreError> {
        self.store
            .delete_variable_as(acting_of(actor)?, &name_of(t), name)
            .map_err(|e| map_err(&e))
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
        )
        .unwrap();
        vars.delete(&ui_user(), &TargetRef::Global, &name).unwrap();
        vars.set(
            &UiActor::bare(Actor::Container),
            &TargetRef::Global,
            &name,
            Some(&value),
            SecuredChoice::Plain,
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
