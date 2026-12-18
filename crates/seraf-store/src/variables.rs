//! Encrypted variables: scopes, versions, the secured upgrade and resolution.
//!
//! Every value is encrypted under a context that binds its scope, repository
//! and environment ids, repository slug, environment name, name, version and
//! `secured` flag (ADR 0015). Names,
//! scopes and flags read back from the database are validated; anything that
//! fails validation or authentication is [`StoreError::Integrity`].

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use seraf_core::{EnvironmentName, RepositorySlug, Scope, SecretValue, VariableName};
use zeroize::Zeroizing;

use crate::aad::{VariableContext, scope_tag, variable_context};
use crate::audit::{self, ACTOR_CONTAINER, Acting, AuditOutcome, action};
use crate::crypto::{MasterKey, open_value, seal_value};
use crate::error::StoreError;
use crate::store::{Store, checkpoint};

/// A repository, as returned by [`Store::ensure_repository`]: its internal id
/// together with the validated slug it was found or created by. The slug is
/// what gets bound into the encryption context, never one read back from the
/// database.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RepositoryId {
    slug: RepositorySlug,
    id: i64,
}

impl RepositoryId {
    /// The slug this repository was looked up by.
    #[must_use]
    pub const fn slug(&self) -> &RepositorySlug {
        &self.slug
    }
}

/// An environment, as returned by [`Store::ensure_environment`]: its internal
/// id together with its repository and the validated name it was found or
/// created by.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnvironmentId {
    repository: RepositoryId,
    name: EnvironmentName,
    id: i64,
}

impl EnvironmentId {
    /// The repository this environment belongs to.
    #[must_use]
    pub const fn repository(&self) -> &RepositoryId {
        &self.repository
    }

    /// The name this environment was looked up by.
    #[must_use]
    pub const fn name(&self) -> &EnvironmentName {
        &self.name
    }
}

/// Where a variable lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// Visible to every repository and environment.
    Global,
    /// Visible to one repository.
    Repository(RepositoryId),
    /// Visible to one repository in one environment.
    Environment(EnvironmentId),
}

impl Target {
    fn scope(&self) -> Scope {
        match self {
            Self::Global => Scope::Global,
            Self::Repository(_) => Scope::Repository,
            Self::Environment(_) => Scope::Environment,
        }
    }

    fn repository_id(&self) -> Option<i64> {
        match self {
            Self::Global => None,
            Self::Repository(r) => Some(r.id),
            Self::Environment(e) => Some(e.repository.id),
        }
    }

    /// The names the caller addressed this target by; bound into the context.
    fn names(&self) -> Names {
        match self {
            Self::Global => Names::none(),
            Self::Repository(r) => Names {
                repository: r.slug.as_str().to_owned(),
                environment: String::new(),
            },
            Self::Environment(e) => Names {
                repository: e.repository.slug.as_str().to_owned(),
                environment: e.name.as_str().to_owned(),
            },
        }
    }

    fn environment_id(&self) -> Option<i64> {
        match self {
            Self::Environment(e) => Some(e.id),
            _ => None,
        }
    }

    /// The target in words: `global`, `repository myapp` or
    /// `environment myapp/production`. Used in messages and audit details.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Global => "global".to_owned(),
            Self::Repository(r) => format!("repository {}", r.slug),
            Self::Environment(e) => format!("environment {}/{}", e.repository.slug, e.name),
        }
    }
}

/// Where a variable lives, addressed by names: what the admin UI knows. Unlike [`Target`]
/// it needs no lookup first, so the repository or environment may not exist yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetName {
    /// Visible to every repository and environment.
    Global,
    /// Visible to one repository.
    Repository(RepositorySlug),
    /// Visible to one repository in one environment.
    Environment(RepositorySlug, EnvironmentName),
}

/// A repository and its environments, as returned by [`Store::list_targets`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepositoryListing {
    /// The repository.
    pub repository: RepositorySlug,
    /// Its environments, sorted by name.
    pub environments: Vec<EnvironmentName>,
}

/// What a write does with the `secured` flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecuredChoice {
    /// An existing variable keeps its flag; a new one is secured.
    Keep,
    /// The variable is secured (a plain one is upgraded for good).
    Secured,
    /// The variable is plain; refused for an existing secured variable.
    Plain,
}

/// What [`Store::put_variable`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetOutcome {
    /// The version just written (1 for a new variable).
    pub version: u32,
    /// Whether the variable is secured now.
    pub secured: bool,
    /// Whether the variable did not exist before.
    pub created: bool,
    /// Whether an existing plain variable was made secured by this write.
    pub newly_secured: bool,
}

/// A variable's metadata with the repository and environment it lives in.
#[derive(Debug, Clone)]
pub struct ListedVariable {
    /// The repository slug; `None` for a global variable.
    pub repository: Option<RepositorySlug>,
    /// The environment name; `None` for global and repository variables.
    pub environment: Option<EnvironmentName>,
    /// The variable itself, without its value.
    pub info: VariableInfo,
}

/// A decrypted variable. `Debug` never shows the value.
#[derive(Debug)]
pub struct Variable {
    /// The variable's name.
    pub name: VariableName,
    /// The decrypted value.
    pub value: SecretValue,
    /// Whether the variable is secured (hidden from plain listings).
    pub secured: bool,
    /// The scope it was defined in.
    pub scope: Scope,
    /// The version of the value.
    pub version: u32,
}

/// A variable's metadata, without its value.
#[derive(Debug, Clone)]
pub struct VariableInfo {
    /// The variable's name.
    pub name: VariableName,
    /// Whether the variable is secured.
    pub secured: bool,
    /// The scope it is defined in.
    pub scope: Scope,
    /// The newest version.
    pub current_version: u32,
    /// When the newest version was written, in Unix seconds (UTC).
    pub updated_at: i64,
}

fn now() -> Result<i64, StoreError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::Integrity)?
        .as_secs();
    i64::try_from(secs).map_err(|_| StoreError::Integrity)
}

fn scope_from_tag(tag: i64) -> Result<Scope, StoreError> {
    match tag {
        1 => Ok(Scope::Global),
        2 => Ok(Scope::Repository),
        3 => Ok(Scope::Environment),
        _ => Err(StoreError::Integrity),
    }
}

fn flag(value: i64) -> Result<bool, StoreError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StoreError::Integrity),
    }
}

fn version_from(value: i64) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| StoreError::Integrity)
}

fn id_for_context(id: Option<i64>) -> Result<u64, StoreError> {
    u64::try_from(id.unwrap_or(0)).map_err(|_| StoreError::Integrity)
}

fn parse_name(raw: &str) -> Result<VariableName, StoreError> {
    VariableName::new(raw).map_err(|_| StoreError::Integrity)
}

/// Decrypted bytes to a [`SecretValue`]; only one plaintext copy outlives the call.
fn secret_from(bytes: &Zeroizing<Vec<u8>>) -> Result<SecretValue, StoreError> {
    let text = std::str::from_utf8(bytes).map_err(|_| StoreError::Integrity)?;
    SecretValue::new(text.to_owned()).map_err(|_| StoreError::Integrity)
}

/// Builds the encryption context of one stored value.
fn context(
    scope: Scope,
    repository_id: Option<i64>,
    environment_id: Option<i64>,
    names: &Names,
    name: &VariableName,
    secured: bool,
    version: u32,
) -> Result<Vec<u8>, StoreError> {
    variable_context(&VariableContext {
        scope,
        repository_id: id_for_context(repository_id)?,
        environment_id: id_for_context(environment_id)?,
        repository_slug: &names.repository,
        environment_name: &names.environment,
        secured,
        version,
        name,
    })
}

/// The repository slug and environment name bound into a value's context;
/// empty where the scope has none.
#[derive(PartialEq, Eq)]
struct Names {
    repository: String,
    environment: String,
}

impl Names {
    fn none() -> Self {
        Self {
            repository: String::new(),
            environment: String::new(),
        }
    }

    /// The names the caller looked a winner of `scope` up by.
    fn for_lookup(scope: Scope, repo: &RepositorySlug, env: Option<&EnvironmentName>) -> Self {
        match scope {
            Scope::Global => Self::none(),
            Scope::Repository => Self {
                repository: repo.as_str().to_owned(),
                environment: String::new(),
            },
            Scope::Environment => Self {
                repository: repo.as_str().to_owned(),
                environment: env.map_or_else(String::new, |e| e.as_str().to_owned()),
            },
        }
    }
}

/// Cross-checks the names of `target` against the rows its ids point to.
///
/// Returns the target's own names (the ones that go into the context) if the
/// database agrees, `None` if the repository or environment row is missing,
/// and [`StoreError::Integrity`] if the database holds different names for
/// the ids: it was edited, and the caller's names must not be trusted to
/// address those ids.
fn verified_names(conn: &Connection, target: &Target) -> Result<Option<Names>, StoreError> {
    let slug = |repo: &RepositoryId| -> Result<Option<String>, StoreError> {
        Ok(conn
            .query_row(
                "SELECT slug FROM repositories WHERE id = ?1",
                [repo.id],
                |r| r.get(0),
            )
            .optional()?)
    };
    let stored = match target {
        Target::Global => Some(Names::none()),
        Target::Repository(r) => slug(r)?.map(|repository| Names {
            repository,
            environment: String::new(),
        }),
        Target::Environment(e) => {
            let environment: Option<String> = conn
                .query_row(
                    "SELECT name FROM environments WHERE id = ?1 AND repository_id = ?2",
                    params![e.id, e.repository.id],
                    |r| r.get(0),
                )
                .optional()?;
            let repository = slug(&e.repository)?;
            repository
                .zip(environment)
                .map(|(repository, environment)| Names {
                    repository,
                    environment,
                })
        }
    };
    let own = target.names();
    match stored {
        None => Ok(None),
        Some(stored) if stored == own => Ok(Some(own)),
        Some(_) => Err(StoreError::Integrity),
    }
}

/// A variable row joined with its current version, as stored.
struct RawRow {
    scope: i64,
    repository_id: Option<i64>,
    environment_id: Option<i64>,
    secured: i64,
    version: i64,
    blob: Option<Vec<u8>>,
}

impl RawRow {
    /// Reads columns 0 to 5: scope, repository, environment, secured, version, blob.
    fn read(row: &Row<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            scope: row.get(0)?,
            repository_id: row.get(1)?,
            environment_id: row.get(2)?,
            secured: row.get(3)?,
            version: row.get(4)?,
            blob: match row.get_ref(5)? {
                rusqlite::types::ValueRef::Null => None,
                other => Some(other.as_blob()?.to_vec()),
            },
        })
    }

    fn decrypt(
        self,
        mk: &MasterKey,
        names: &Names,
        name: VariableName,
    ) -> Result<Variable, StoreError> {
        // A missing current-version row is tampering: fail closed, no fallback.
        let blob = self.blob.ok_or(StoreError::Integrity)?;
        let scope = scope_from_tag(self.scope)?;
        let secured = flag(self.secured)?;
        let version = version_from(self.version)?;
        let ctx = context(
            scope,
            self.repository_id,
            self.environment_id,
            names,
            &name,
            secured,
            version,
        )?;
        let plain = open_value(mk, &ctx, &blob)?;
        Ok(Variable {
            name,
            value: secret_from(&plain)?,
            secured,
            scope,
            version,
        })
    }
}

const IDENTITY: &str = "scope = ?1 AND ifnull(repository_id, 0) = ?2 \
                        AND ifnull(environment_id, 0) = ?3 AND name = ?4";

fn find_repository_id(conn: &Connection, slug: &RepositorySlug) -> Result<Option<i64>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT id FROM repositories WHERE slug = ?1",
            [slug.as_str()],
            |r| r.get(0),
        )
        .optional()?)
}

fn find_environment_id(
    conn: &Connection,
    repo: i64,
    name: &EnvironmentName,
) -> Result<Option<i64>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT id FROM environments WHERE repository_id = ?1 AND name = ?2",
            params![repo, name.as_str()],
            |r| r.get(0),
        )
        .optional()?)
}

impl Store {
    /// Returns the id of the repository `slug`, creating it if needed.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] or [`StoreError::NotInitialized`] unless unsealed.
    pub fn ensure_repository(&self, slug: &RepositorySlug) -> Result<RepositoryId, StoreError> {
        self.with_unsealed(|_, conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO repositories (slug, created_at) VALUES (?1, ?2)",
                params![slug.as_str(), now()?],
            )?;
            let id = find_repository_id(&tx, slug)?.ok_or(StoreError::Integrity)?;
            if inserted > 0 {
                audit::record(
                    &tx,
                    action::REPOSITORY_CREATE,
                    AuditOutcome::Success,
                    &format!("repository {slug}"),
                )?;
            }
            tx.commit()?;
            Ok(RepositoryId {
                slug: slug.clone(),
                id,
            })
        })
    }

    /// Looks up a repository without creating it.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] or [`StoreError::NotInitialized`] unless unsealed.
    pub fn find_repository(
        &self,
        slug: &RepositorySlug,
    ) -> Result<Option<RepositoryId>, StoreError> {
        self.with_unsealed(|_, conn| {
            Ok(find_repository_id(conn, slug)?.map(|id| RepositoryId {
                slug: slug.clone(),
                id,
            }))
        })
    }

    /// Returns the id of environment `name` of `repo`, creating it if needed.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] or [`StoreError::NotInitialized`] unless unsealed;
    /// a database error if `repo` does not exist.
    pub fn ensure_environment(
        &self,
        repo: &RepositoryId,
        name: &EnvironmentName,
    ) -> Result<EnvironmentId, StoreError> {
        self.with_unsealed(|_, conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO environments (repository_id, name, created_at) \
                 VALUES (?1, ?2, ?3)",
                params![repo.id, name.as_str(), now()?],
            )?;
            let id = find_environment_id(&tx, repo.id, name)?.ok_or(StoreError::Integrity)?;
            if inserted > 0 {
                audit::record(
                    &tx,
                    action::ENVIRONMENT_CREATE,
                    AuditOutcome::Success,
                    &format!("environment {}/{name}", repo.slug),
                )?;
            }
            tx.commit()?;
            Ok(EnvironmentId {
                repository: repo.clone(),
                name: name.clone(),
                id,
            })
        })
    }

    /// Looks up an environment without creating it.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] or [`StoreError::NotInitialized`] unless unsealed.
    pub fn find_environment(
        &self,
        repo: &RepositoryId,
        name: &EnvironmentName,
    ) -> Result<Option<EnvironmentId>, StoreError> {
        self.with_unsealed(|_, conn| {
            Ok(
                find_environment_id(conn, repo.id, name)?.map(|id| EnvironmentId {
                    repository: repo.clone(),
                    name: name.clone(),
                    id,
                }),
            )
        })
    }

    /// Writes a new version of a variable and returns its version number
    /// (1 for a new variable). `secured` is [`SecuredChoice::Secured`] or
    /// [`SecuredChoice::Plain`]; see [`Store::put_variable`].
    ///
    /// # Errors
    ///
    /// As [`Store::put_variable`].
    pub fn set_variable(
        &self,
        target: &Target,
        name: &VariableName,
        value: &SecretValue,
        secured: bool,
    ) -> Result<u32, StoreError> {
        let choice = if secured {
            SecuredChoice::Secured
        } else {
            SecuredChoice::Plain
        };
        self.put_variable(target, name, value, choice)
            .map(|outcome| outcome.version)
    }

    /// Writes a new version of a variable.
    ///
    /// `choice` decides the `secured` flag: see [`SecuredChoice`]. Making a
    /// plain variable secured re-encrypts all its versions. A secured
    /// variable cannot be made plain again. Everything, including the audit
    /// entry (scope, names and version, never the value), happens in one
    /// transaction.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] / [`StoreError::NotInitialized`] unless
    /// unsealed, [`StoreError::CannotUnsecure`], [`StoreError::Integrity`] if
    /// stored data fails authentication, and database errors (including for a
    /// target whose repository or environment does not exist).
    pub fn put_variable(
        &self,
        target: &Target,
        name: &VariableName,
        value: &SecretValue,
        choice: SecuredChoice,
    ) -> Result<SetOutcome, StoreError> {
        self.with_unsealed(|mk, conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let outcome = write_in_tx(
                &tx,
                mk,
                (ACTOR_CONTAINER, ""),
                target,
                name,
                Some(value),
                choice,
            )?;
            tx.commit()?;
            if outcome.newly_secured {
                // The plain blobs it replaced must not stay in the write-ahead log.
                checkpoint(conn);
            }
            Ok(outcome)
        })
    }

    /// [`Store::put_variable`] for a change made by `actor` (a signed-in UI user, say),
    /// addressed by names.
    ///
    /// A missing repository or environment is created in the same transaction, and
    /// audited as `actor` too (`repository.create`, `environment.create`), before the
    /// `variable.set` entry. A `value` of `None` writes a new version with the current
    /// value, which is how the `secured` flag changes without the value being known to
    /// the caller; the variable must exist, and nothing is created for it.
    /// If any step fails, nothing is written.
    ///
    /// # Errors
    ///
    /// As [`Store::put_variable`], and [`StoreError::VariableNotFound`] for a `value` of
    /// `None` and no such variable (also if its repository or environment does not exist).
    pub fn put_variable_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        value: Option<&SecretValue>,
        choice: SecuredChoice,
    ) -> Result<SetOutcome, StoreError> {
        let actor: Acting<'_> = actor.into();
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed(|mk, conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let resolved = if value.is_some() {
                Some(ensure_target(&tx, &actor, &suffix, target)?)
            } else {
                find_target(&tx, target)?
            };
            let resolved = resolved.ok_or(StoreError::VariableNotFound)?;
            let outcome = write_in_tx(&tx, mk, (&actor, &suffix), &resolved, name, value, choice)?;
            tx.commit()?;
            if outcome.newly_secured {
                checkpoint(conn);
            }
            Ok(outcome)
        })
    }

    /// Reads a variable: the current version, or `version` if given.
    ///
    /// Returns `None` if the variable or that version does not exist.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] / [`StoreError::NotInitialized`] unless
    /// unsealed, and [`StoreError::Integrity`] if the stored value does not
    /// authenticate for this variable.
    pub fn get_variable(
        &self,
        target: &Target,
        name: &VariableName,
        version: Option<u32>,
    ) -> Result<Option<Variable>, StoreError> {
        self.with_unsealed(|mk, conn| {
            let scope = target.scope();
            let (repo, env) = (target.repository_id(), target.environment_id());
            let row: Option<(i64, i64)> = conn
                .query_row(
                    &format!("SELECT id, secured FROM variables WHERE {IDENTITY}"),
                    params![
                        scope_tag(scope),
                        repo.unwrap_or(0),
                        env.unwrap_or(0),
                        name.as_str()
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((id, secured)) = row else {
                return Ok(None);
            };
            // The caller's names, cross-checked against the rows the ids point to.
            let names = verified_names(conn, target)?.ok_or(StoreError::Integrity)?;
            let current: i64 = conn.query_row(
                "SELECT current_version FROM variables WHERE id = ?1",
                [id],
                |r| r.get(0),
            )?;
            let wanted = match version {
                Some(v) => v,
                None => version_from(current)?,
            };
            let blob: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT value_blob FROM variable_versions \
                     WHERE variable_id = ?1 AND version = ?2",
                    params![id, wanted],
                    |r| Ok(r.get_ref(0)?.as_blob()?.to_vec()),
                )
                .optional()?;
            let Some(blob) = blob else {
                return Ok(None);
            };
            RawRow {
                scope: i64::from(scope_tag(scope)),
                repository_id: repo,
                environment_id: env,
                secured,
                version: i64::from(wanted),
                blob: Some(blob),
            }
            .decrypt(mk, &names, name.clone())
            .map(Some)
        })
    }

    /// Deletes a variable and all its versions. Returns whether it existed.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] or [`StoreError::NotInitialized`] unless unsealed.
    pub fn delete_variable(
        &self,
        target: &Target,
        name: &VariableName,
    ) -> Result<bool, StoreError> {
        self.with_unsealed(|_, conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let deleted = delete_in_tx(&tx, (ACTOR_CONTAINER, ""), target, name)?;
            tx.commit()?;
            if deleted {
                // The deleted ciphertext must not stay in the write-ahead log.
                checkpoint(conn);
            }
            Ok(deleted)
        })
    }

    /// [`Store::delete_variable`] for a change made by `actor`, addressed by names.
    /// A missing repository or environment is simply "no such variable": nothing is
    /// created and the answer is `false`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] or [`StoreError::NotInitialized`] unless unsealed.
    pub fn delete_variable_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
    ) -> Result<bool, StoreError> {
        let actor: Acting<'_> = actor.into();
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed(|_, conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some(resolved) = find_target(&tx, target)? else {
                return Ok(false);
            };
            let deleted = delete_in_tx(&tx, (&actor, &suffix), &resolved, name)?;
            tx.commit()?;
            if deleted {
                checkpoint(conn);
            }
            Ok(deleted)
        })
    }

    /// Every repository with its environments, sorted by slug and then by name, whether
    /// or not they hold variables. For the admin UI's target picker.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] / [`StoreError::NotInitialized`] unless unsealed, and
    /// [`StoreError::Integrity`] for a name that does not validate.
    pub fn list_targets(&self) -> Result<Vec<RepositoryListing>, StoreError> {
        self.with_unsealed(|_, conn| {
            let mut stmt = conn.prepare(
                "SELECT r.slug, e.name FROM repositories r \
                 LEFT JOIN environments e ON e.repository_id = r.id \
                 ORDER BY r.slug, e.name",
            )?;
            let mut rows = stmt.query([])?;
            let mut out: Vec<RepositoryListing> = Vec::new();
            while let Some(row) = rows.next()? {
                let slug = RepositorySlug::new(row.get::<_, String>(0)?)
                    .map_err(|_| StoreError::Integrity)?;
                if out.last().is_none_or(|l| l.repository != slug) {
                    out.push(RepositoryListing {
                        repository: slug,
                        environments: Vec::new(),
                    });
                }
                if let Some(env) = row.get::<_, Option<String>>(1)? {
                    let env = EnvironmentName::new(env).map_err(|_| StoreError::Integrity)?;
                    if let Some(last) = out.last_mut() {
                        last.environments.push(env);
                    }
                }
            }
            Ok(out)
        })
    }

    /// Lists the variables defined directly at `target`, by name. No values.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] / [`StoreError::NotInitialized`] unless
    /// unsealed, and [`StoreError::Integrity`] for a malformed stored row.
    pub fn list_variables(&self, target: &Target) -> Result<Vec<VariableInfo>, StoreError> {
        self.with_unsealed(|_, conn| {
            let mut stmt = conn.prepare(
                "SELECT name, secured, scope, current_version, updated_at FROM variables \
                 WHERE scope = ?1 AND ifnull(repository_id, 0) = ?2 \
                 AND ifnull(environment_id, 0) = ?3 ORDER BY name",
            )?;
            let mut rows = stmt.query(params![
                scope_tag(target.scope()),
                target.repository_id().unwrap_or(0),
                target.environment_id().unwrap_or(0)
            ])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(VariableInfo {
                    name: parse_name(&row.get::<_, String>(0)?)?,
                    secured: flag(row.get(1)?)?,
                    scope: scope_from_tag(row.get(2)?)?,
                    current_version: version_from(row.get(3)?)?,
                    updated_at: row.get(4)?,
                });
            }
            Ok(out)
        })
    }

    /// Lists every variable with the repository and environment it lives in,
    /// without values: global first, then each repository (by slug) followed
    /// by its environments (by name), names sorted within each group.
    ///
    /// The result is display metadata only. Anything that does not validate
    /// is [`StoreError::Integrity`].
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] / [`StoreError::NotInitialized`] unless
    /// unsealed, and [`StoreError::Integrity`] for a malformed stored row.
    pub fn list_all_variables(&self) -> Result<Vec<ListedVariable>, StoreError> {
        self.with_unsealed(|_, conn| {
            let mut stmt = conn.prepare(
                "SELECT v.scope, r.slug, e.name, v.name, v.secured, v.current_version, \
                        v.updated_at, v.repository_id, v.environment_id \
                 FROM variables v \
                 LEFT JOIN repositories r ON r.id = v.repository_id \
                 LEFT JOIN environments e \
                   ON e.id = v.environment_id AND e.repository_id = v.repository_id \
                 ORDER BY v.scope = 1 DESC, r.slug, v.scope, e.name, v.name",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let scope = scope_from_tag(row.get(0)?)?;
                let slug: Option<String> = row.get(1)?;
                let env: Option<String> = row.get(2)?;
                let repo_id: Option<i64> = row.get(7)?;
                let env_id: Option<i64> = row.get(8)?;
                // The join must have found a row for every id the variable holds.
                if slug.is_some() != repo_id.is_some() || env.is_some() != env_id.is_some() {
                    return Err(StoreError::Integrity);
                }
                let repository = slug
                    .map(|s| RepositorySlug::new(s).map_err(|_| StoreError::Integrity))
                    .transpose()?;
                let environment = env
                    .map(|e| EnvironmentName::new(e).map_err(|_| StoreError::Integrity))
                    .transpose()?;
                let shape_ok = match scope {
                    Scope::Global => repository.is_none() && environment.is_none(),
                    Scope::Repository => repository.is_some() && environment.is_none(),
                    Scope::Environment => repository.is_some() && environment.is_some(),
                };
                if !shape_ok {
                    return Err(StoreError::Integrity);
                }
                out.push(ListedVariable {
                    repository,
                    environment,
                    info: VariableInfo {
                        name: parse_name(&row.get::<_, String>(3)?)?,
                        secured: flag(row.get(4)?)?,
                        scope,
                        current_version: version_from(row.get(5)?)?,
                        updated_at: row.get(6)?,
                    },
                });
            }
            Ok(out)
        })
    }

    /// Finds the variable `name` as seen from a repository and environment:
    /// environment beats repository beats global.
    ///
    /// An unknown repository sees only global variables; no environment
    /// means no environment variables. A secured winner is returned as is
    /// (with `secured = true`).
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] / [`StoreError::NotInitialized`] unless
    /// unsealed, and [`StoreError::Integrity`] if the winner does not
    /// authenticate.
    pub fn resolve(
        &self,
        repo: &RepositorySlug,
        env: Option<&EnvironmentName>,
        name: &VariableName,
    ) -> Result<Option<Variable>, StoreError> {
        self.with_unsealed(|mk, conn| resolve_in(mk, conn, repo, env, name, None, true))
    }

    /// Resolves every variable visible from a repository and environment.
    ///
    /// The most specific definition of each name wins. If the winner is
    /// secured and `include_secured` is false, the name is omitted entirely:
    /// there is no fallback to a less specific, plain definition.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] / [`StoreError::NotInitialized`] unless
    /// unsealed, and [`StoreError::Integrity`] if a winner does not
    /// authenticate.
    pub fn resolve_all(
        &self,
        repo: &RepositorySlug,
        env: Option<&EnvironmentName>,
        include_secured: bool,
    ) -> Result<Vec<Variable>, StoreError> {
        self.with_unsealed(|mk, conn| {
            resolve_all_in(mk, conn, repo, env, include_secured, &[], true)
        })
    }
}

/// Writes a new version inside `tx` and audits it as `actor`. The caller commits.
///
/// A `value` of `None` keeps the current value: the variable must exist, and its current
/// value is written again as the new version (under the flag the write ends with).
fn write_in_tx(
    tx: &rusqlite::Transaction<'_>,
    mk: &MasterKey,
    (actor, suffix): (&str, &str),
    target: &Target,
    name: &VariableName,
    value: Option<&SecretValue>,
    choice: SecuredChoice,
) -> Result<SetOutcome, StoreError> {
    let scope = target.scope();
    let (repo, env) = (target.repository_id(), target.environment_id());
    let ts = now()?;

    let names = verified_names(tx, target)?
        .ok_or(StoreError::Database(rusqlite::Error::QueryReturnedNoRows))?;
    let ctx = |secured, version| context(scope, repo, env, &names, name, secured, version);
    let existing: Option<(i64, i64, i64)> = tx
        .query_row(
            &format!("SELECT id, secured, current_version FROM variables WHERE {IDENTITY}"),
            params![
                scope_tag(scope),
                repo.unwrap_or(0),
                env.unwrap_or(0),
                name.as_str()
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    // The value to keep, read under the flag and version it has now.
    let mut kept: Option<Zeroizing<Vec<u8>>> = None;
    let (id, version, secured, created, newly_secured) =
        if let Some((id, was_secured, current)) = existing {
            let was_secured = flag(was_secured)?;
            let current = version_from(current)?;
            let secured = match choice {
                SecuredChoice::Keep => was_secured,
                SecuredChoice::Secured => true,
                SecuredChoice::Plain => false,
            };
            if was_secured && !secured {
                return Err(StoreError::CannotUnsecure);
            }
            if value.is_none() {
                kept = Some(current_plain(
                    tx,
                    mk,
                    id,
                    current,
                    &ctx(was_secured, current)?,
                )?);
            }
            let newly_secured = !was_secured && secured;
            if newly_secured {
                reencrypt_all(tx, mk, id, &ctx)?;
                tx.execute("UPDATE variables SET secured = 1 WHERE id = ?1", [id])?;
            }
            let version = current.checked_add(1).ok_or(StoreError::Integrity)?;
            (id, version, secured, false, newly_secured)
        } else {
            if value.is_none() {
                return Err(StoreError::VariableNotFound);
            }
            let secured = choice != SecuredChoice::Plain;
            tx.execute(
                "INSERT INTO variables (scope, repository_id, environment_id, name, secured, \
                 current_version, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6)",
                params![
                    scope_tag(scope),
                    repo,
                    env,
                    name.as_str(),
                    i64::from(secured),
                    ts
                ],
            )?;
            (tx.last_insert_rowid(), 1, secured, true, false)
        };

    let plain: &[u8] = match (value, &kept) {
        (Some(v), _) => v.expose_secret().as_bytes(),
        (None, Some(k)) => k.as_slice(),
        (None, None) => return Err(StoreError::Integrity),
    };
    let blob = seal_value(mk, &ctx(secured, version)?, plain)?;
    tx.execute(
        "INSERT INTO variable_versions (variable_id, version, value_blob, created_at) \
         VALUES (?1, ?2, ?3, ?4)",
        params![id, version, blob, ts],
    )?;
    tx.execute(
        "UPDATE variables SET current_version = ?1, updated_at = ?2 WHERE id = ?3",
        params![version, ts, id],
    )?;
    let detail = set_detail(target, name, version, secured, created, newly_secured);
    audit::record_as(
        tx,
        actor,
        action::VARIABLE_SET,
        AuditOutcome::Success,
        &format!("{detail}{suffix}"),
    )?;
    Ok(SetOutcome {
        version,
        secured,
        created,
        newly_secured,
    })
}

/// The audit detail of a write: scope, names, version and flags; never the value.
fn set_detail(
    target: &Target,
    name: &VariableName,
    version: u32,
    secured: bool,
    created: bool,
    newly_secured: bool,
) -> String {
    format!(
        "{} {name} version {version} {}{}{}",
        target.describe(),
        if secured { "secured" } else { "plain" },
        if created { "; created" } else { "" },
        if newly_secured { "; now secured" } else { "" },
    )
}

/// The current version's plaintext of variable `id`, opened under `ctx`.
fn current_plain(
    tx: &rusqlite::Transaction<'_>,
    mk: &MasterKey,
    id: i64,
    version: u32,
    ctx: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let blob: Vec<u8> = tx
        .query_row(
            "SELECT value_blob FROM variable_versions WHERE variable_id = ?1 AND version = ?2",
            params![id, version],
            |r| Ok(r.get_ref(0)?.as_blob()?.to_vec()),
        )
        .optional()?
        .ok_or(StoreError::Integrity)?;
    open_value(mk, ctx, &blob)
}

/// Deletes a variable inside `tx` and audits it as `actor` if it existed. The caller commits.
fn delete_in_tx(
    tx: &rusqlite::Transaction<'_>,
    (actor, suffix): (&str, &str),
    target: &Target,
    name: &VariableName,
) -> Result<bool, StoreError> {
    let deleted = tx.execute(
        &format!("DELETE FROM variables WHERE {IDENTITY}"),
        params![
            scope_tag(target.scope()),
            target.repository_id().unwrap_or(0),
            target.environment_id().unwrap_or(0),
            name.as_str()
        ],
    )?;
    if deleted > 0 {
        audit::record_as(
            tx,
            actor,
            action::VARIABLE_DELETE,
            AuditOutcome::Success,
            &format!("{} {name}{suffix}", target.describe()),
        )?;
    }
    Ok(deleted > 0)
}

/// The target `spec` names, with its repository and environment created (and audited as
/// `actor`) if missing.
fn ensure_target(
    tx: &rusqlite::Transaction<'_>,
    actor: &str,
    suffix: &str,
    spec: &TargetName,
) -> Result<Target, StoreError> {
    let (slug, env) = match spec {
        TargetName::Global => return Ok(Target::Global),
        TargetName::Repository(r) => (r, None),
        TargetName::Environment(r, e) => (r, Some(e)),
    };
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO repositories (slug, created_at) VALUES (?1, ?2)",
        params![slug.as_str(), now()?],
    )?;
    let id = find_repository_id(tx, slug)?.ok_or(StoreError::Integrity)?;
    if inserted > 0 {
        audit::record_as(
            tx,
            actor,
            action::REPOSITORY_CREATE,
            AuditOutcome::Success,
            &format!("repository {slug}{suffix}"),
        )?;
    }
    let repository = RepositoryId {
        slug: slug.clone(),
        id,
    };
    let Some(name) = env else {
        return Ok(Target::Repository(repository));
    };
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO environments (repository_id, name, created_at) VALUES (?1, ?2, ?3)",
        params![id, name.as_str(), now()?],
    )?;
    let env_id = find_environment_id(tx, id, name)?.ok_or(StoreError::Integrity)?;
    if inserted > 0 {
        audit::record_as(
            tx,
            actor,
            action::ENVIRONMENT_CREATE,
            AuditOutcome::Success,
            &format!("environment {slug}/{name}{suffix}"),
        )?;
    }
    Ok(Target::Environment(EnvironmentId {
        repository,
        name: name.clone(),
        id: env_id,
    }))
}

/// The target `spec` names, or `None` if its repository or environment does not exist.
fn find_target(conn: &Connection, spec: &TargetName) -> Result<Option<Target>, StoreError> {
    let (slug, env) = match spec {
        TargetName::Global => return Ok(Some(Target::Global)),
        TargetName::Repository(r) => (r, None),
        TargetName::Environment(r, e) => (r, Some(e)),
    };
    let Some(id) = find_repository_id(conn, slug)? else {
        return Ok(None);
    };
    let repository = RepositoryId {
        slug: slug.clone(),
        id,
    };
    let Some(name) = env else {
        return Ok(Some(Target::Repository(repository)));
    };
    Ok(find_environment_id(conn, id, name)?.map(|env_id| {
        Target::Environment(EnvironmentId {
            repository,
            name: name.clone(),
            id: env_id,
        })
    }))
}

/// [`Store::resolve`] with the global scope optional and a choice of version.
///
/// With `include_global` false, global definitions do not exist for this lookup: a name
/// defined only globally looks the same as a missing one. `version` selects an older
/// version of the winning definition; `None` if that version does not exist.
pub(crate) fn resolve_in(
    mk: &MasterKey,
    conn: &Connection,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    name: &VariableName,
    version: Option<u32>,
    include_global: bool,
) -> Result<Option<Variable>, StoreError> {
    let (repo_id, env_id) = resolve_ids(conn, repo, env)?;
    let found = conn
        .query_row(
            "SELECT v.scope, v.repository_id, v.environment_id, v.secured, \
                    v.current_version, vv.value_blob, v.id \
             FROM variables v LEFT JOIN variable_versions vv \
               ON vv.variable_id = v.id AND vv.version = v.current_version \
             WHERE v.name = ?1 AND ((v.scope = 1 AND ?4 = 1) \
                OR (v.scope = 2 AND v.repository_id = ?2) \
                OR (v.scope = 3 AND v.repository_id = ?2 AND v.environment_id = ?3)) \
             ORDER BY v.scope DESC LIMIT 1",
            params![name.as_str(), repo_id, env_id, i64::from(include_global)],
            |r| Ok((RawRow::read(r), r.get::<_, i64>(6)?)),
        )
        .optional()?;
    let Some((raw, variable_id)) = found else {
        return Ok(None);
    };
    let mut raw = raw?;
    if let Some(wanted) = version
        && i64::from(wanted) != raw.version
    {
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value_blob FROM variable_versions WHERE variable_id = ?1 AND version = ?2",
                params![variable_id, wanted],
                |r| Ok(r.get_ref(0)?.as_blob()?.to_vec()),
            )
            .optional()?;
        let Some(blob) = blob else {
            return Ok(None);
        };
        raw.blob = Some(blob);
        raw.version = i64::from(wanted);
    }
    let names = Names::for_lookup(scope_from_tag(raw.scope)?, repo, env);
    raw.decrypt(mk, &names, name.clone()).map(Some)
}

/// [`Store::resolve_all`] with the global scope optional and an optional filter on names
/// (empty means all). The filter only narrows what is returned: it never changes which
/// definition wins.
pub(crate) fn resolve_all_in(
    mk: &MasterKey,
    conn: &Connection,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    include_secured: bool,
    only: &[VariableName],
    include_global: bool,
) -> Result<Vec<Variable>, StoreError> {
    let (repo_id, env_id) = resolve_ids(conn, repo, env)?;
    let mut stmt = conn.prepare(
        "SELECT v.scope, v.repository_id, v.environment_id, v.secured, \
                v.current_version, vv.value_blob, v.name \
         FROM variables v LEFT JOIN variable_versions vv \
           ON vv.variable_id = v.id AND vv.version = v.current_version \
         WHERE (v.scope = 1 AND ?3 = 1) \
            OR (v.scope = 2 AND v.repository_id = ?1) \
            OR (v.scope = 3 AND v.repository_id = ?1 AND v.environment_id = ?2) \
         ORDER BY v.name, v.scope DESC",
    )?;
    let mut rows = stmt.query(params![repo_id, env_id, i64::from(include_global)])?;
    let mut out = Vec::new();
    let mut last: Option<String> = None;
    while let Some(row) = rows.next()? {
        let raw_name: String = row.get(6)?;
        if last.as_deref() == Some(raw_name.as_str()) {
            continue; // a less specific definition of a name already decided
        }
        let name = parse_name(&raw_name)?;
        last = Some(raw_name);
        if !include_secured && flag(row.get(3)?)? {
            continue; // hidden winner: no fallback
        }
        if !only.is_empty() && !only.contains(&name) {
            continue;
        }
        let raw = RawRow::read(row)?;
        let names = Names::for_lookup(scope_from_tag(raw.scope)?, repo, env);
        out.push(raw.decrypt(mk, &names, name)?);
    }
    Ok(out)
}

/// The names, scopes and versions of what [`resolve_all_in`] would find, secured ones
/// included. No value is read or decrypted.
pub(crate) fn resolve_info_in(
    conn: &Connection,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    include_global: bool,
) -> Result<Vec<VariableInfo>, StoreError> {
    let (repo_id, env_id) = resolve_ids(conn, repo, env)?;
    let mut stmt = conn.prepare(
        "SELECT v.scope, v.secured, v.current_version, v.updated_at, v.name \
         FROM variables v \
         WHERE (v.scope = 1 AND ?3 = 1) \
            OR (v.scope = 2 AND v.repository_id = ?1) \
            OR (v.scope = 3 AND v.repository_id = ?1 AND v.environment_id = ?2) \
         ORDER BY v.name, v.scope DESC",
    )?;
    let mut rows = stmt.query(params![repo_id, env_id, i64::from(include_global)])?;
    let mut out = Vec::new();
    let mut last: Option<String> = None;
    while let Some(row) = rows.next()? {
        let raw_name: String = row.get(4)?;
        if last.as_deref() == Some(raw_name.as_str()) {
            continue;
        }
        let name = parse_name(&raw_name)?;
        last = Some(raw_name);
        out.push(VariableInfo {
            name,
            secured: flag(row.get(1)?)?,
            scope: scope_from_tag(row.get(0)?)?,
            current_version: version_from(row.get(2)?)?,
            updated_at: row.get(3)?,
        });
    }
    Ok(out)
}

/// Looks up the repository and environment ids; unknown ones become `None`.
fn resolve_ids(
    conn: &Connection,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
) -> Result<(Option<i64>, Option<i64>), StoreError> {
    let repo_id = find_repository_id(conn, repo)?;
    let env_id = match (repo_id, env) {
        (Some(r), Some(e)) => find_environment_id(conn, r, e)?,
        _ => None,
    };
    Ok((repo_id, env_id))
}

/// Re-encrypts every stored version of a variable from plain to secured,
/// each under a fresh data key.
fn reencrypt_all(
    tx: &rusqlite::Transaction<'_>,
    mk: &MasterKey,
    variable_id: i64,
    ctx: &dyn Fn(bool, u32) -> Result<Vec<u8>, StoreError>,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(
        "SELECT version, value_blob FROM variable_versions \
         WHERE variable_id = ?1 ORDER BY version",
    )?;
    let mut rows = stmt.query([variable_id])?;
    let mut versions: Vec<(u32, Vec<u8>)> = Vec::new();
    while let Some(row) = rows.next()? {
        versions.push((
            version_from(row.get(0)?)?,
            row.get_ref(1)?.as_blob()?.to_vec(),
        ));
    }
    drop(rows);
    drop(stmt);
    for (version, blob) in versions {
        let plain = open_value(mk, &ctx(false, version)?, &blob)?;
        let fresh = seal_value(mk, &ctx(true, version)?, &plain)?;
        tx.execute(
            "UPDATE variable_versions SET value_blob = ?1 WHERE variable_id = ?2 AND version = ?3",
            params![fresh, variable_id, version],
        )?;
    }
    Ok(())
}
