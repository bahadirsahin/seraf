//! The UI's view of the variable store. No method returns a secured value.

use crate::runners::UiActor;
use seraf_core::{EnvironmentName, RepositorySlug, SecretValue, VariableName};

/// Whether the store can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreStatus {
    /// No store has been created yet.
    Uninitialized,
    /// The store exists but is locked.
    Sealed,
    /// The store is open.
    Unsealed,
}

/// Where a variable lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetRef {
    /// Visible everywhere.
    Global,
    /// One repository.
    Repository(RepositorySlug),
    /// One environment of a repository.
    Environment(RepositorySlug, EnvironmentName),
}

/// Whether a variable is stored secured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecuredChoice {
    /// Write-only.
    Secured,
    /// Plain: the UI shows the value.
    Plain,
}

/// One variable as the UI sees it.
pub struct VariableRow {
    /// Name.
    pub name: VariableName,
    /// Secured values are write-only.
    pub secured: bool,
    /// Version counter.
    pub version: u32,
    /// Last change, Unix seconds.
    pub updated_at: i64,
    /// The value of a plain variable. Always `None` when `secured` is true.
    pub plain_value: Option<SecretValue>,
}

/// A repository and its environments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryEntry {
    /// Slug.
    pub slug: RepositorySlug,
    /// Environments.
    pub environments: Vec<EnvironmentName>,
}

/// What `set` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetResult {
    /// New version.
    pub version: u32,
    /// The variable did not exist before.
    pub created: bool,
    /// Stored secured.
    pub secured: bool,
}

/// Why the store refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VarStoreError {
    /// The store is sealed.
    #[error("the store is sealed")]
    Sealed,
    /// No such variable, repository or environment.
    #[error("not found")]
    NotFound,
    /// A secured variable cannot be made plain.
    #[error("a secured variable cannot be made plain")]
    CannotUnsecure,
    /// The request is not valid.
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// Any other failure.
    #[error("the store is unavailable")]
    Unavailable,
}

/// Synchronous access to variables. The UI calls it on blocking threads.
///
/// There is deliberately no method that returns a secured value.
pub trait VariableStore: Send + Sync {
    /// Whether the store is usable.
    fn status(&self) -> StoreStatus;
    /// Repositories and their environments.
    fn targets(&self) -> Result<Vec<RepositoryEntry>, VarStoreError>;
    /// The variables of one target, sorted by name. Secured values are never included.
    fn list(&self, t: &TargetRef) -> Result<Vec<VariableRow>, VarStoreError>;
    /// Sets a variable. `value` of `None` keeps the current value (the variable must exist).
    /// The change and its audit entry are written in one transaction, with `actor`, which adds the peer uid and session id to the row.
    fn set(
        &self,
        actor: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        value: Option<&SecretValue>,
        choice: SecuredChoice,
    ) -> Result<SetResult, VarStoreError>;
    /// Deletes a variable. False if there was none.
    fn delete(
        &self,
        actor: &UiActor,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<bool, VarStoreError>;
}

#[cfg(any(test, feature = "test-util"))]
pub use memory::MemoryVariables;

#[cfg(any(test, feature = "test-util"))]
mod memory {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::{
        RepositoryEntry, SecretValue, SecuredChoice, SetResult, StoreStatus, TargetRef, UiActor,
        VarStoreError, VariableName, VariableRow, VariableStore,
    };

    struct Stored {
        value: String,
        secured: bool,
        version: u32,
        updated_at: i64,
    }

    /// Variables in memory, for tests. Records `(actor, action)` pairs.
    pub struct MemoryVariables {
        data: Mutex<BTreeMap<(String, String), Stored>>,
        repos: Mutex<Vec<RepositoryEntry>>,
        log: Mutex<Vec<(String, String)>>,
        status: AtomicU8,
        now: Mutex<i64>,
    }

    impl Default for MemoryVariables {
        fn default() -> Self {
            Self::new()
        }
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn target_key(t: &TargetRef) -> String {
        match t {
            TargetRef::Global => "global".to_owned(),
            TargetRef::Repository(r) => format!("repo:{r}"),
            TargetRef::Environment(r, e) => format!("env:{r}/{e}"),
        }
    }

    impl MemoryVariables {
        /// An empty, unsealed store.
        #[must_use]
        pub fn new() -> Self {
            Self {
                data: Mutex::new(BTreeMap::new()),
                repos: Mutex::new(Vec::new()),
                log: Mutex::new(Vec::new()),
                status: AtomicU8::new(2),
                now: Mutex::new(1_700_000_000),
            }
        }

        /// Changes the reported status.
        pub fn set_status(&self, s: StoreStatus) {
            let v = match s {
                StoreStatus::Uninitialized => 0,
                StoreStatus::Sealed => 1,
                StoreStatus::Unsealed => 2,
            };
            self.status.store(v, Ordering::SeqCst);
        }

        /// Registers a repository with environments.
        pub fn add_repository(&self, entry: RepositoryEntry) {
            lock(&self.repos).push(entry);
        }

        /// Sets the time stamped on changes.
        pub fn set_now(&self, now: i64) {
            *lock(&self.now) = now;
        }

        /// The recorded `(actor, action)` pairs.
        #[must_use]
        pub fn log(&self) -> Vec<(String, String)> {
            lock(&self.log).clone()
        }
    }

    impl VariableStore for MemoryVariables {
        fn status(&self) -> StoreStatus {
            match self.status.load(Ordering::SeqCst) {
                0 => StoreStatus::Uninitialized,
                1 => StoreStatus::Sealed,
                _ => StoreStatus::Unsealed,
            }
        }

        fn targets(&self) -> Result<Vec<RepositoryEntry>, VarStoreError> {
            Ok(lock(&self.repos).clone())
        }

        fn list(&self, t: &TargetRef) -> Result<Vec<VariableRow>, VarStoreError> {
            let tk = target_key(t);
            let mut out = Vec::new();
            for ((k, name), s) in lock(&self.data).iter() {
                if *k != tk {
                    continue;
                }
                let name =
                    VariableName::new(name.clone()).map_err(|_| VarStoreError::Unavailable)?;
                let plain_value = if s.secured {
                    None
                } else {
                    Some(
                        SecretValue::new(s.value.clone())
                            .map_err(|_| VarStoreError::Unavailable)?,
                    )
                };
                out.push(VariableRow {
                    name,
                    secured: s.secured,
                    version: s.version,
                    updated_at: s.updated_at,
                    plain_value,
                });
            }
            Ok(out)
        }

        fn set(
            &self,
            actor: &UiActor,
            t: &TargetRef,
            name: &VariableName,
            value: Option<&SecretValue>,
            choice: SecuredChoice,
        ) -> Result<SetResult, VarStoreError> {
            let key = (target_key(t), name.as_str().to_owned());
            let now = *lock(&self.now);
            let mut data = lock(&self.data);
            let want_secured = choice == SecuredChoice::Secured;
            let result = if let Some(s) = data.get_mut(&key) {
                if s.secured && !want_secured {
                    return Err(VarStoreError::CannotUnsecure);
                }
                if let Some(v) = value {
                    v.expose_secret().clone_into(&mut s.value);
                }
                s.secured = want_secured;
                s.version += 1;
                s.updated_at = now;
                SetResult {
                    version: s.version,
                    created: false,
                    secured: s.secured,
                }
            } else {
                let v = value.ok_or(VarStoreError::NotFound)?;
                data.insert(
                    key,
                    Stored {
                        value: v.expose_secret().to_owned(),
                        secured: want_secured,
                        version: 1,
                        updated_at: now,
                    },
                );
                SetResult {
                    version: 1,
                    created: true,
                    secured: want_secured,
                }
            };
            drop(data);
            lock(&self.log).push((actor.to_string(), "variable.set".to_owned()));
            Ok(result)
        }

        fn delete(
            &self,
            actor: &UiActor,
            t: &TargetRef,
            name: &VariableName,
        ) -> Result<bool, VarStoreError> {
            let key = (target_key(t), name.as_str().to_owned());
            let existed = lock(&self.data).remove(&key).is_some();
            if existed {
                lock(&self.log).push((actor.to_string(), "variable.delete".to_owned()));
            }
            Ok(existed)
        }
    }
}
