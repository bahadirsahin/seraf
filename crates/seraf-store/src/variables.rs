//! Encrypted variables: scopes, versions, the secured upgrade and resolution.
//!
//! Every value is encrypted under a context that binds its scope, repository
//! and environment ids, repository slug, environment name, name, version and
//! `secured` flag (ADR 0015) and, for Multiline and File values, their format and file name
//! (ADR 0026). Names, scopes, flags and formats read back from the database are validated;
//! anything that fails validation or authentication is [`StoreError::Integrity`].

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::ControlFlow;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use seraf_core::{
    Checked, EnvironmentName, FileName, FormatChangeError, Normalized, RepositorySlug, Scope,
    SecretValue, ValueFormat, VariableName, Warnings, check_new_value, has_line_break,
    inspect_kept,
};
use zeroize::Zeroizing;

use crate::aad::{VariableContext, scope_tag, variable_context_for};
use crate::access::{AccessError, LifecycleKey, LifecycleRow, Mode};
use crate::audit::{self, ACTOR_CONTAINER, Acting, AuditOutcome, action};
use crate::crypto::{MasterKey, VALUE_OVERHEAD, open_value, seal_value};
use crate::error::StoreError;
use crate::lifecycle::{Lifecycle, LifecycleChange, Withheld};
use crate::notes::{self, NoteChange};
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
    pub(crate) fn scope(&self) -> Scope {
        match self {
            Self::Global => Scope::Global,
            Self::Repository(_) => Scope::Repository,
            Self::Environment(_) => Scope::Environment,
        }
    }

    pub(crate) fn repository_id(&self) -> Option<i64> {
        match self {
            Self::Global => None,
            Self::Repository(r) => Some(r.id),
            Self::Environment(e) => Some(e.repository.id),
        }
    }

    /// The names the caller addressed this target by; bound into the context.
    pub(crate) fn names(&self) -> Names {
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

    pub(crate) fn environment_id(&self) -> Option<i64> {
        match self {
            Self::Environment(e) => Some(e.id),
            _ => None,
        }
    }

    /// The lifecycle key of variable `name` here.
    pub(crate) fn lifecycle_key(&self, name: &VariableName) -> LifecycleKey {
        let names = self.names();
        LifecycleKey {
            scope: scope_tag(self.scope()),
            repository: names.repository,
            environment: names.environment,
            name: name.as_str().to_owned(),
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

impl TargetName {
    /// The lifecycle key of variable `name` here.
    pub(crate) fn lifecycle_key(&self, name: &VariableName) -> LifecycleKey {
        let (scope, repository, environment) = match self {
            Self::Global => (Scope::Global, "", ""),
            Self::Repository(r) => (Scope::Repository, r.as_str(), ""),
            Self::Environment(r, e) => (Scope::Environment, r.as_str(), e.as_str()),
        };
        LifecycleKey {
            scope: scope_tag(scope),
            repository: repository.to_owned(),
            environment: environment.to_owned(),
            name: name.as_str().to_owned(),
        }
    }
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

/// What [`Store::put_variable_change`] did.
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
    /// The format of the version just written.
    pub format: ValueFormat,
    /// The format the content was switched from, if this write was a switch (ADR 0026).
    pub switched_from: Option<ValueFormat>,
    /// What normalization of a new Multiline value changed.
    pub normalized: Normalized,
    /// The warnings of the checks on the content just written (Multiline only). Never content.
    pub warnings: Warnings,
    /// The number of lines of the version just written; `None` for a file that is not text.
    pub line_count: Option<u32>,
    /// The size of the content in bytes: the text, or the decoded file.
    pub size_bytes: u64,
}

/// The state of a variable a change was made for: its version, when it was created, which
/// tells it from one deleted and created again, its lifecycle, which has no version, and the
/// revision of its note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeenVariable {
    /// The current version.
    pub version: u32,
    /// When it was created, Unix seconds.
    pub created_at: i64,
    /// Its lifecycle; `None` if that could not be read (the access data had failed its check).
    /// Once it can be read again, that counts as a change.
    pub lifecycle: Option<Lifecycle>,
    /// The revision of its note: 0 if it never had one. Any other revision is a change, even
    /// to the same text; the text itself is never compared.
    pub note_revision: u32,
}

/// What must hold for a write to happen. Checked in one step with the write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteWhen {
    /// Whatever is stored.
    Always,
    /// There is no such variable, else [`StoreError::VariableExists`].
    New,
    /// The variable is still as seen, else [`StoreError::VariableChanged`], or
    /// [`StoreError::VariableNotFound`] if it is gone.
    Same(SeenVariable),
}

/// What a write does with the value (ADR 0026).
#[derive(Clone, Copy, Debug)]
pub enum ValueChange<'a> {
    /// Write the current value again as a new version, in its own format and file name. The
    /// variable must exist.
    Keep,
    /// Write the current content again, byte for byte, as a new version in this format. Only
    /// between Text and Multiline: to or from File needs a new value, and Multiline to Text
    /// is refused if the content has a line break. The variable must exist.
    Switch(ValueFormat),
    /// A new value. The rules of its format are enforced here, whoever the caller is.
    New {
        /// The value as entered. Multiline values are normalized by the store.
        value: &'a SecretValue,
        /// The format to store it in.
        format: ValueFormat,
        /// The file name of a File; refused for the other formats.
        file_name: Option<&'a FileName>,
    },
}

/// [`ValueChange`], plus the value without a format that the test helpers write.
enum Change<'a> {
    Keep,
    Switch(ValueFormat),
    New {
        value: &'a SecretValue,
        format: ValueFormat,
        file_name: Option<&'a FileName>,
    },
    /// A value written as 0.3.0 did: Text, with line breaks allowed. Only tests write it, to
    /// stand for what a database from before the formats holds.
    #[cfg(any(test, feature = "test-util"))]
    Legacy(&'a SecretValue),
}

impl<'a> From<ValueChange<'a>> for Change<'a> {
    fn from(change: ValueChange<'a>) -> Self {
        match change {
            ValueChange::Keep => Self::Keep,
            ValueChange::Switch(to) => Self::Switch(to),
            ValueChange::New {
                value,
                format,
                file_name,
            } => Self::New {
                value,
                format,
                file_name,
            },
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
impl<'a> Change<'a> {
    fn of_value(value: Option<&'a SecretValue>) -> Self {
        value.map_or(Self::Keep, Self::Legacy)
    }
}

impl Change<'_> {
    /// Whether the change brings its own value (and so may create the variable).
    fn has_value(&self) -> bool {
        !matches!(self, Self::Keep | Self::Switch(_))
    }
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
    /// The format of this version. For a File, `value` is the stored base64 text.
    pub format: ValueFormat,
    /// The file name of a File value, if it has one.
    pub file_name: Option<FileName>,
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
    /// When the variable was first written at its scope, in Unix seconds (UTC).
    pub created_at: i64,
    /// The format of the newest version.
    pub format: ValueFormat,
    /// The file name of the newest version, if it is a File with one.
    pub file_name: Option<FileName>,
    /// The size of the newest version in bytes, from the stored blob's length: nothing is
    /// decrypted. For a File it is three quarters of the base64, so it can be up to 2 bytes
    /// above the file's size. `None` only in the lists that tolerate damage
    /// ([`Store::list_variables_tolerant`]), for a blob too short to hold a value.
    pub size_bytes: Option<u64>,
    /// The number of lines of the newest version. `None` for a file that is not text, and
    /// for a version written before formats existed.
    pub line_count: Option<u32>,
}

/// What a listing shows of the newest version of a variable, read without opening it.
struct Shown {
    fmt: StoredFormat,
    size_bytes: Option<u64>,
    line_count: Option<u32>,
}

/// What a listing does with a blob that is too short to hold a value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShortBlob {
    /// The listing fails.
    Refuse,
    /// The variable is listed without a size.
    List,
}

/// What [`Store::get_variable_or_damage`] read.
#[derive(Debug)]
pub enum ReadVariable {
    /// The value authenticated.
    Intact(Variable),
    /// The stored value did not authenticate. Nothing of it is returned.
    Damaged(DamagedVariable),
}

/// A variable whose stored value is damaged, or was changed outside serafd.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamagedVariable {
    /// The flag of the row.
    pub secured: bool,
    /// Another version of the variable authenticates under that flag, so the flag is the one
    /// serafd wrote. Without one, the flag may have been changed together with the value.
    pub flag_confirmed: bool,
    /// The version that was read.
    pub version: u32,
    /// The format of the version row.
    pub format: ValueFormat,
    /// The file name of the version row.
    pub file_name: Option<FileName>,
}

/// The size shown for a value of `stored_len` plaintext bytes: the text itself, or three
/// quarters of a File's base64.
fn shown_size(format: ValueFormat, stored_len: u64) -> u64 {
    if format == ValueFormat::File {
        stored_len * 3 / 4
    } else {
        stored_len
    }
}

impl Shown {
    /// From the columns `format, file_name, line_count, length(value_blob)` of the version
    /// row; all `None` when the row is missing, which is tampering.
    fn from_columns(
        format: Option<i64>,
        file_name: Option<String>,
        line_count: Option<i64>,
        blob_len: Option<i64>,
        short: ShortBlob,
    ) -> Result<Self, StoreError> {
        let format = format.ok_or(StoreError::Integrity)?;
        let fmt = StoredFormat::from_columns(format, file_name)?;
        let blob_len = u64::try_from(blob_len.ok_or(StoreError::Integrity)?)
            .map_err(|_| StoreError::Integrity)?;
        let overhead = u64::try_from(VALUE_OVERHEAD).map_err(|_| StoreError::Integrity)?;
        let stored = blob_len.checked_sub(overhead);
        if stored.is_none() && short == ShortBlob::Refuse {
            return Err(StoreError::Integrity);
        }
        // Display data that nothing authenticates: out of range is shown as unknown.
        let line_count = line_count.and_then(|n| u32::try_from(n).ok());
        Ok(Self {
            size_bytes: stored.map(|n| shown_size(fmt.format, n)),
            fmt,
            line_count,
        })
    }

    fn info(
        self,
        name: VariableName,
        secured: bool,
        scope: Scope,
        current_version: u32,
        updated_at: i64,
        created_at: i64,
    ) -> VariableInfo {
        VariableInfo {
            name,
            secured,
            scope,
            current_version,
            updated_at,
            created_at,
            format: self.fmt.format,
            file_name: self.fmt.file_name,
            size_bytes: self.size_bytes,
            line_count: self.line_count,
        }
    }
}

/// The columns of [`Shown`] of the newest version, joined onto `variables v`.
const SHOWN_COLUMNS: &str = "cv.format, cv.file_name, cv.line_count, length(cv.value_blob)";
const SHOWN_JOIN: &str = "LEFT JOIN variable_versions cv \
                          ON cv.variable_id = v.id AND cv.version = v.current_version";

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

pub(crate) fn id_for_context(id: Option<i64>) -> Result<u64, StoreError> {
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

/// The format and file name of one stored version: what its encryption context is built from.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredFormat {
    format: ValueFormat,
    file_name: Option<FileName>,
}

impl StoredFormat {
    #[cfg(any(test, feature = "test-util"))]
    const TEXT: Self = Self {
        format: ValueFormat::Text,
        file_name: None,
    };

    /// From the `format` and `file_name` columns; anything invalid is tampering.
    fn from_columns(format: i64, file_name: Option<String>) -> Result<Self, StoreError> {
        let code = u8::try_from(format).map_err(|_| StoreError::Integrity)?;
        let format = ValueFormat::from_code(code).ok_or(StoreError::Integrity)?;
        let file_name = file_name
            .map(|n| FileName::from_stored(&n))
            .transpose()
            .map_err(|_| StoreError::Integrity)?;
        if format != ValueFormat::File && file_name.is_some() {
            return Err(StoreError::Integrity);
        }
        Ok(Self { format, file_name })
    }

    fn name(&self) -> Option<&str> {
        self.file_name.as_ref().map(FileName::as_str)
    }
}

/// Builds the encryption context of one stored value.
#[allow(clippy::too_many_arguments)] // every field of the context, once
fn context(
    scope: Scope,
    repository_id: Option<i64>,
    environment_id: Option<i64>,
    names: &Names,
    name: &VariableName,
    secured: bool,
    version: u32,
    fmt: &StoredFormat,
) -> Result<Vec<u8>, StoreError> {
    variable_context_for(
        &VariableContext {
            scope,
            repository_id: id_for_context(repository_id)?,
            environment_id: id_for_context(environment_id)?,
            repository_slug: &names.repository,
            environment_name: &names.environment,
            secured,
            version,
            name,
        },
        fmt.format,
        fmt.name(),
    )
}

/// The repository slug and environment name bound into a value's context;
/// empty where the scope has none.
#[derive(PartialEq, Eq)]
pub(crate) struct Names {
    pub(crate) repository: String,
    pub(crate) environment: String,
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

/// The audit subject of the definition of `name` at `scope`, as seen from a context.
pub(crate) fn subject_in_context(
    scope: Scope,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    name: &VariableName,
) -> String {
    let names = Names::for_lookup(scope, repo, env);
    audit::subject(scope, &names.repository, &names.environment, name.as_str())
}

/// The audit subject of variable `name` at `scope`, as the store records it
/// (`variable:<scope>:<repository>:<environment>:<name>`), for
/// [`Store::audit_events_for_subject`]. `repository` and `environment` are
/// ignored where the scope does not use them.
#[must_use]
pub fn variable_audit_subject(
    scope: Scope,
    repository: &RepositorySlug,
    environment: Option<&EnvironmentName>,
    name: &VariableName,
) -> String {
    subject_in_context(scope, repository, environment, name)
}

/// Cross-checks the names of `target` against the rows its ids point to.
///
/// Returns the target's own names (the ones that go into the context) if the
/// database agrees, `None` if the repository or environment row is missing,
/// and [`StoreError::Integrity`] if the database holds different names for
/// the ids: it was edited, and the caller's names must not be trusted to
/// address those ids.
pub(crate) fn verified_names(
    conn: &Connection,
    target: &Target,
) -> Result<Option<Names>, StoreError> {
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
    /// The format and file name stored with that version.
    fmt: StoredFormat,
}

impl RawRow {
    /// The row of a winner's metadata, with the value and format that were read for `version`.
    fn from_meta(meta: &Meta, version: i64, stored: StoredVersion) -> Self {
        Self {
            scope: meta.scope,
            repository_id: meta.repository_id,
            environment_id: meta.environment_id,
            secured: meta.secured,
            version,
            blob: Some(stored.blob),
            fmt: stored.fmt,
        }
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
            &self.fmt,
        )?;
        #[cfg(any(test, feature = "test-util"))]
        crate::probe::count_decryption();
        let plain = open_value(mk, &ctx, &blob)?;
        Ok(Variable {
            name,
            value: secret_from(&plain)?,
            secured,
            scope,
            version,
            format: self.fmt.format,
            file_name: self.fmt.file_name,
        })
    }
}

pub(crate) const IDENTITY: &str = "scope = ?1 AND ifnull(repository_id, 0) = ?2 \
                        AND ifnull(environment_id, 0) = ?3 AND name = ?4";

fn find_repository_id(conn: &Connection, slug: &RepositorySlug) -> Result<Option<i64>, StoreError> {
    Ok(conn
        .prepare_cached("SELECT id FROM repositories WHERE slug = ?1")?
        .query_row([slug.as_str()], |r| r.get(0))
        .optional()?)
}

fn find_environment_id(
    conn: &Connection,
    repo: i64,
    name: &EnvironmentName,
) -> Result<Option<i64>, StoreError> {
    Ok(conn
        .prepare_cached("SELECT id FROM environments WHERE repository_id = ?1 AND name = ?2")?
        .query_row(params![repo, name.as_str()], |r| r.get(0))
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
            self.open_files.check()?;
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
            self.open_files.check()?;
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
    #[cfg(any(test, feature = "test-util"))]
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

    /// Writes a new version of a variable as 0.3.0 did: Text, without the rules of the formats.
    /// Test support; the product calls [`Store::put_variable_change_as`].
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
    #[cfg(any(test, feature = "test-util"))]
    pub fn put_variable(
        &self,
        target: &Target,
        name: &VariableName,
        value: &SecretValue,
        choice: SecuredChoice,
    ) -> Result<SetOutcome, StoreError> {
        self.put_variable_in(target, name, &Change::Legacy(value), choice)
    }

    /// Test support; the product calls [`Store::put_variable_change_as`], which also checks the
    /// secured flag.
    ///
    /// Writes a new version of a variable: a new value in a format (Text, Multiline or File,
    /// with its file name), the same value again, or a switch between Text and Multiline
    /// (ADR 0026). The rules of the format are enforced here on every new value, and the audit
    /// entry says what was done (never the content).
    ///
    /// `choice` decides the `secured` flag: see [`SecuredChoice`]. Making a plain variable
    /// secured re-encrypts all its versions. A secured variable cannot be made plain again.
    /// Everything, including the audit entry, happens in one transaction.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] / [`StoreError::NotInitialized`] unless unsealed,
    /// [`StoreError::CannotUnsecure`], [`StoreError::Integrity`] if stored data fails
    /// authentication, database errors (including for a target whose repository or environment
    /// does not exist), [`StoreError::ValueRule`] if the value does not fit its
    /// format, [`StoreError::FormatChange`] if a switch is not allowed, and
    /// [`StoreError::VariableNotFound`] for [`ValueChange::Keep`] or [`ValueChange::Switch`]
    /// on a variable that does not exist.
    #[cfg(any(test, feature = "test-util"))]
    pub fn put_variable_change(
        &self,
        target: &Target,
        name: &VariableName,
        change: ValueChange<'_>,
        choice: SecuredChoice,
    ) -> Result<SetOutcome, StoreError> {
        self.put_variable_in(target, name, &change.into(), choice)
    }

    #[cfg(any(test, feature = "test-util"))]
    fn put_variable_in(
        &self,
        target: &Target,
        name: &VariableName,
        change: &Change<'_>,
        choice: SecuredChoice,
    ) -> Result<SetOutcome, StoreError> {
        self.with_unsealed(|mk, conn| {
            let mode = if stored_variable_exists(conn, target, name)? {
                Mode::Update
            } else {
                Mode::Create
            };
            let key = target.lifecycle_key(name);
            let (outcome, ..) = self
                .with_lifecycle(mk, conn, (ACTOR_CONTAINER, ""), &key, mode, None, |tx| {
                    write_in_tx(tx, mk, (ACTOR_CONTAINER, ""), target, name, change, choice)
                })
                .map_err(AccessError::into_store)?;
            if outcome.newly_secured {
                // The plain blobs it replaced must not stay in the write-ahead log.
                checkpoint(conn);
            }
            Ok(outcome)
        })
    }

    /// [`Store::put_variable`] for a change made by `actor`, addressed by names. Test support.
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
    #[cfg(any(test, feature = "test-util"))]
    pub fn put_variable_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        value: Option<&SecretValue>,
        choice: SecuredChoice,
    ) -> Result<SetOutcome, StoreError> {
        self.put_variable_lifecycle_as(actor, target, name, value, choice, None)
            .map(|(outcome, _)| outcome)
            .map_err(AccessError::into_store)
    }

    /// [`Store::put_variable_as`] that also applies a lifecycle `change` (switch, expiry,
    /// reminders) in the same transaction as the value (ADR 0024). Test support. Returns what the write did
    /// and the lifecycle the variable has now.
    ///
    /// A new variable starts from the default lifecycle (enabled, no expiry) and any stale
    /// lifecycle row of that name is removed, whether or not a `change` is given. Writing a
    /// new value does not touch an existing variable's lifecycle unless `change` says so.
    /// While the access data has failed its integrity check, creating a variable or changing
    /// its lifecycle is refused; updating the value of an existing one still works.
    ///
    /// # Errors
    ///
    /// As [`Store::put_variable_as`] (inside [`AccessError::Store`]),
    /// [`AccessError::AccessIntegrity`], and [`AccessError::Lifecycle`] if the change is not
    /// valid (the message says what to choose). Nothing is written after an error.
    #[cfg(any(test, feature = "test-util"))]
    pub fn put_variable_lifecycle_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        value: Option<&SecretValue>,
        choice: SecuredChoice,
        change: Option<&LifecycleChange>,
    ) -> Result<(SetOutcome, Lifecycle), AccessError> {
        self.put_variable_lifecycle_in(
            actor,
            target,
            name,
            (&Change::of_value(value), choice),
            (change, NoteChange::Keep),
            WriteWhen::Always,
        )
    }

    /// [`Store::put_variable_change`] for a change made by `actor`, addressed by names, that
    /// also applies a `lifecycle` change (switch, expiry, reminders) in the same transaction
    /// (ADR 0024, ADR 0026): this is what the admin UI and `serafd var set` call. Returns what
    /// the write did and the lifecycle the variable has now.
    ///
    /// A new value creates the variable and a missing repository or environment, audited as
    /// `actor` too, before the `variable.set` entry; a [`ValueChange::Keep`] or
    /// [`ValueChange::Switch`] needs the variable to exist and creates nothing. If any step
    /// fails, nothing is written.
    ///
    /// A new variable starts from the default lifecycle (enabled, no expiry) and any stale
    /// lifecycle row of that name is removed, whether or not a `lifecycle` change is given.
    /// A new value does not touch an existing variable's lifecycle unless `lifecycle` says so.
    /// While the access data has failed its integrity check, creating a variable or changing
    /// its lifecycle is refused; updating the value of an existing one still works.
    ///
    /// # Errors
    ///
    /// As [`Store::put_variable_change`] (inside [`AccessError::Store`]),
    /// [`AccessError::AccessIntegrity`], and [`AccessError::Lifecycle`] if the change is not
    /// valid (the message says what to choose). [`StoreError::WasSecured`] if the variable would
    /// stay plain although an intact version shows that it was secured: the current one, or any
    /// if the current one is damaged. Nothing is written after an error.
    pub fn put_variable_change_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        value: ValueChange<'_>,
        choice: SecuredChoice,
        lifecycle: Option<&LifecycleChange>,
    ) -> Result<(SetOutcome, Lifecycle), AccessError> {
        let value = (&value.into(), choice);
        let change = (lifecycle, NoteChange::Keep);
        self.put_variable_lifecycle_in(actor, target, name, value, change, WriteWhen::Always)
    }

    /// [`Store::put_variable_change_as`] for a variable that must not exist yet: this is what
    /// Add in the admin UI calls. The check and the write happen under one hold of the
    /// connection, so of two callers that add the same name one gets the error. A disabled or
    /// expired variable exists too.
    ///
    /// # Errors
    ///
    /// As [`Store::put_variable_change_as`], and [`StoreError::VariableExists`] if there is a
    /// variable of this name at `target`; nothing is written then, not even an audit entry.
    pub fn create_variable_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        value: ValueChange<'_>,
        choice: SecuredChoice,
        lifecycle: Option<&LifecycleChange>,
    ) -> Result<(SetOutcome, Lifecycle), AccessError> {
        self.put_variable_when_as(
            actor,
            target,
            name,
            (value, choice),
            (lifecycle, NoteChange::Keep),
            WriteWhen::New,
        )
    }

    /// [`Store::put_variable_change_as`] that happens only `when` its condition holds, and that
    /// also changes the note (ADR 0028): `lifecycle` and `note` are given as a pair. The
    /// condition of [`WriteWhen::Same`] is checked in the transaction of the write, and covers
    /// the revision of the note. Such a write keeps a variable plain only if an intact version
    /// shows that it was plain. The note is changed in the same transaction as the new version,
    /// audited as `variable.note`; the same text writes nothing.
    ///
    /// # Errors
    ///
    /// As [`Store::put_variable_change_as`], those of [`WriteWhen`], and for
    /// [`WriteWhen::Same`] [`StoreError::NoIntactVersion`], or [`StoreError::Integrity`] if the
    /// secured flag was changed outside serafd; nothing is written then.
    pub fn put_variable_when_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        (value, choice): (ValueChange<'_>, SecuredChoice),
        change: (Option<&LifecycleChange>, NoteChange<'_>),
        when: WriteWhen,
    ) -> Result<(SetOutcome, Lifecycle), AccessError> {
        let value = (&value.into(), choice);
        self.put_variable_lifecycle_in(actor, target, name, value, change, when)
    }

    fn put_variable_lifecycle_in<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        (value, choice): (&Change<'_>, SecuredChoice),
        (change, note): (Option<&LifecycleChange>, NoteChange<'_>),
        when: WriteWhen,
    ) -> Result<(SetOutcome, Lifecycle), AccessError> {
        let actor: Acting<'_> = actor.into();
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            let exists = match find_target(conn, target)? {
                Some(resolved) => stored_variable_exists(conn, &resolved, name)?,
                None => false,
            };
            if exists && when == WriteWhen::New {
                return Err(StoreError::VariableExists.into());
            }
            let mode = if exists { Mode::Update } else { Mode::Create };
            let key = target.lifecycle_key(name);
            let current = self.current_lifecycle(&key);
            let ((outcome, noted), _, after) =
                self.with_lifecycle(mk, conn, (&actor, &suffix), &key, mode, change, |tx| {
                    if let WriteWhen::Same(seen) = when {
                        still_as_seen(tx, target, name, seen, current)?;
                    }
                    let resolved = if value.has_value() {
                        Some(ensure_target(tx, &actor, &suffix, target)?)
                    } else {
                        find_target(tx, target)?
                    };
                    let resolved = resolved.ok_or(StoreError::VariableNotFound)?;
                    if choice != SecuredChoice::Secured {
                        match when {
                            WriteWhen::Same(_) => was_plain_or_secured(tx, mk, &resolved, name)?,
                            WriteWhen::Always => not_known_secured(tx, mk, &resolved, name)?,
                            WriteWhen::New => {}
                        }
                    }
                    let outcome =
                        write_in_tx(tx, mk, (&actor, &suffix), &resolved, name, value, choice)?;
                    let noted = notes::apply(tx, mk, (&actor, &suffix), &resolved, name, note)?;
                    Ok((outcome, noted))
                })?;
            if outcome.newly_secured || noted.replaced() {
                checkpoint(conn);
            }
            Ok((outcome, after))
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
            // Version N is read with the format and file name version N was written with.
            let Some(stored) = stored_version(conn, id, i64::from(wanted))? else {
                return Ok(None);
            };
            RawRow {
                scope: i64::from(scope_tag(scope)),
                repository_id: repo,
                environment_id: env,
                secured,
                version: i64::from(wanted),
                blob: Some(stored.blob),
                fmt: stored.fmt,
            }
            .decrypt(mk, &names, name.clone())
            .map(Some)
        })
    }

    /// [`Store::get_variable`] for the admin UI: a value that does not authenticate is
    /// reported as [`ReadVariable::Damaged`], without any of it, so that one damaged value
    /// does not hide the variables next to it. Never use it to serve a value.
    ///
    /// Only the value is tolerated. The secured flag is part of what authenticates, so if any
    /// version of the variable authenticates under the other flag, the flag was changed, and
    /// that is an error. If none authenticates under either flag, nothing proves the flag: see
    /// [`DamagedVariable::flag_confirmed`]. A row moved to another scope or name cannot be told from a damaged
    /// value.
    ///
    /// # Errors
    ///
    /// As [`Store::get_variable`], except for a value that does not authenticate. A missing
    /// row of the current version, a malformed row and a changed secured flag are
    /// [`StoreError::Integrity`].
    pub fn get_variable_or_damage(
        &self,
        target: &Target,
        name: &VariableName,
        version: Option<u32>,
    ) -> Result<Option<ReadVariable>, StoreError> {
        self.with_unsealed(|mk, conn| {
            let scope = target.scope();
            let (repo, env) = (target.repository_id(), target.environment_id());
            let row: Option<(i64, i64, i64)> = conn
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
            let Some((id, secured, current)) = row else {
                return Ok(None);
            };
            let names = verified_names(conn, target)?.ok_or(StoreError::Integrity)?;
            let secured = flag(secured)?;
            let wanted = match version {
                Some(v) => v,
                None => version_from(current)?,
            };
            let Some(StoredVersion { blob, fmt }) = stored_version(conn, id, i64::from(wanted))?
            else {
                return match version {
                    Some(_) => Ok(None),
                    None => Err(StoreError::Integrity),
                };
            };
            let ctx = |secured, version, fmt: &StoredFormat| {
                context(scope, repo, env, &names, name, secured, version, fmt)
            };
            let plain = open_or_damaged(mk, &ctx(secured, wanted, &fmt)?, &blob)?;
            if let Some(value) = plain.as_ref().and_then(|p| secret_from(p).ok()) {
                return Ok(Some(ReadVariable::Intact(Variable {
                    name: name.clone(),
                    value,
                    secured,
                    scope,
                    version: wanted,
                    format: fmt.format,
                    file_name: fmt.file_name,
                })));
            }
            let flag_confirmed = confirm_flag(conn, mk, id, secured, &ctx)?;
            Ok(Some(ReadVariable::Damaged(DamagedVariable {
                secured,
                flag_confirmed,
                version: wanted,
                format: fmt.format,
                file_name: fmt.file_name,
            })))
        })
    }

    /// Deletes a variable and all its versions, and its lifecycle row. Returns whether it
    /// existed.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] or [`StoreError::NotInitialized`] unless unsealed, and
    /// [`StoreError::AccessIntegrity`] while the access data has failed its integrity check.
    pub fn delete_variable(
        &self,
        target: &Target,
        name: &VariableName,
    ) -> Result<bool, StoreError> {
        self.with_unsealed(|mk, conn| {
            if !stored_variable_exists(conn, target, name)? {
                return Ok(false);
            }
            let key = target.lifecycle_key(name);
            let (deleted, ..) = self
                .with_lifecycle(
                    mk,
                    conn,
                    (ACTOR_CONTAINER, ""),
                    &key,
                    Mode::Delete,
                    None,
                    |tx| delete_in_tx(tx, (ACTOR_CONTAINER, ""), target, name),
                )
                .map_err(AccessError::into_store)?;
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
        self.delete_variable_seen_as(actor, target, name, None)
    }

    /// [`Store::delete_variable_as`] for a variable that must still be as `seen`, checked in the
    /// transaction that deletes it. One that is gone already is `false`.
    ///
    /// # Errors
    ///
    /// As [`Store::delete_variable_as`], and [`StoreError::VariableChanged`]; nothing is deleted
    /// then.
    pub fn delete_variable_seen_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        seen: Option<SeenVariable>,
    ) -> Result<bool, StoreError> {
        let actor: Acting<'_> = actor.into();
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed(|mk, conn| {
            let Some(resolved) = find_target(conn, target)? else {
                return Ok(false);
            };
            if !stored_variable_exists(conn, &resolved, name)? {
                return Ok(false);
            }
            let key = target.lifecycle_key(name);
            let current = self.current_lifecycle(&key);
            let (deleted, ..) = self
                .with_lifecycle(
                    mk,
                    conn,
                    (&actor, &suffix),
                    &key,
                    Mode::Delete,
                    None,
                    |tx| {
                        if let Some(seen) = seen {
                            still_as_seen(tx, target, name, seen, current)?;
                        }
                        delete_in_tx(tx, (&actor, &suffix), &resolved, name)
                    },
                )
                .map_err(AccessError::into_store)?;
            if deleted {
                checkpoint(conn);
            }
            Ok(deleted)
        })
    }

    /// The state of the variable `name` as a later change can name it, or `None` if there is no
    /// such variable. It reads no value, no note text and no other variable, so a damaged value
    /// or note does not matter.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] / [`StoreError::NotInitialized`] unless unsealed, and
    /// [`StoreError::Integrity`] for a malformed stored row.
    pub fn variable_seen(
        &self,
        target: &TargetName,
        name: &VariableName,
    ) -> Result<Option<SeenVariable>, StoreError> {
        self.with_unsealed(|_, conn| {
            let Some((version, created_at, note_revision)) = stored_state(conn, target, name)?
            else {
                return Ok(None);
            };
            Ok(Some(SeenVariable {
                version: version_from(version)?,
                created_at,
                lifecycle: self.current_lifecycle(&target.lifecycle_key(name)),
                note_revision,
            }))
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
        self.list_variables_in(target, ShortBlob::Refuse)
    }

    /// [`Store::list_variables`] for the admin UI: a value cut so short that it has no size
    /// does not fail the list. Everything else that is malformed still does.
    ///
    /// # Errors
    ///
    /// As [`Store::list_variables`].
    pub fn list_variables_tolerant(
        &self,
        target: &Target,
    ) -> Result<Vec<VariableInfo>, StoreError> {
        self.list_variables_in(target, ShortBlob::List)
    }

    fn list_variables_in(
        &self,
        target: &Target,
        short: ShortBlob,
    ) -> Result<Vec<VariableInfo>, StoreError> {
        self.with_unsealed(|_, conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT v.name, v.secured, v.scope, v.current_version, v.updated_at, v.created_at, \
                        {SHOWN_COLUMNS} \
                 FROM variables v {SHOWN_JOIN} \
                 WHERE v.scope = ?1 AND ifnull(v.repository_id, 0) = ?2 \
                 AND ifnull(v.environment_id, 0) = ?3 ORDER BY v.name"
            ))?;
            let mut rows = stmt.query(params![
                scope_tag(target.scope()),
                target.repository_id().unwrap_or(0),
                target.environment_id().unwrap_or(0)
            ])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let shown =
                    Shown::from_columns(row.get(6)?, row.get(7)?, row.get(8)?, row.get(9)?, short)?;
                out.push(shown.info(
                    parse_name(&row.get::<_, String>(0)?)?,
                    flag(row.get(1)?)?,
                    scope_from_tag(row.get(2)?)?,
                    version_from(row.get(3)?)?,
                    row.get(4)?,
                    row.get(5)?,
                ));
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
        self.list_all_variables_in(ShortBlob::Refuse)
    }

    /// [`Store::list_all_variables`] for the admin UI, with the tolerance of
    /// [`Store::list_variables_tolerant`].
    ///
    /// # Errors
    ///
    /// As [`Store::list_all_variables`].
    pub fn list_all_variables_tolerant(&self) -> Result<Vec<ListedVariable>, StoreError> {
        self.list_all_variables_in(ShortBlob::List)
    }

    fn list_all_variables_in(&self, short: ShortBlob) -> Result<Vec<ListedVariable>, StoreError> {
        self.with_unsealed(|_, conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT v.scope, r.slug, e.name, v.name, v.secured, v.current_version, \
                        v.updated_at, v.repository_id, v.environment_id, v.created_at, \
                        {SHOWN_COLUMNS} \
                 FROM variables v {SHOWN_JOIN} \
                 LEFT JOIN repositories r ON r.id = v.repository_id \
                 LEFT JOIN environments e \
                   ON e.id = v.environment_id AND e.repository_id = v.repository_id \
                 ORDER BY v.scope = 1 DESC, r.slug, v.scope, e.name, v.name"
            ))?;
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
                let shown = Shown::from_columns(
                    row.get(10)?,
                    row.get(11)?,
                    row.get(12)?,
                    row.get(13)?,
                    short,
                )?;
                out.push(ListedVariable {
                    repository,
                    environment,
                    info: shown.info(
                        parse_name(&row.get::<_, String>(3)?)?,
                        flag(row.get(4)?)?,
                        scope,
                        version_from(row.get(5)?)?,
                        row.get(6)?,
                        row.get(9)?,
                    ),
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
        self.with_unsealed(|mk, conn| {
            resolve_in(mk, conn, repo, env, name, None, true, None, &mut Vec::new())
        })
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
            let mut found = Vec::new();
            // Never stopped: every value is collected.
            let _ = resolve_each_in(
                mk,
                conn,
                repo,
                env,
                include_secured,
                &[],
                true,
                None,
                &mut Vec::new(),
                &mut |v| {
                    found.push(v);
                    ControlFlow::Continue(())
                },
            )?;
            Ok(found)
        })
    }
}

/// What a write puts in the new version row, besides the secured flag and the version.
struct Plan<'a> {
    fmt: StoredFormat,
    content: &'a [u8],
    line_count: Option<u32>,
    size_bytes: u64,
    warnings: Warnings,
    normalized: Normalized,
    switched_from: Option<ValueFormat>,
    /// The audit words about the value (never the value).
    audit: String,
}

/// The audit words of a new value: `format=`, for a File `file_name=` and `bytes=`, then
/// `normalized=` and `warnings=` where they apply.
fn new_value_audit(
    fmt: &StoredFormat,
    bytes: usize,
    normalized: Normalized,
    warnings: Warnings,
) -> String {
    // Writing to a `String` cannot fail.
    let mut out = format!("; format={}", fmt.format);
    if fmt.format == ValueFormat::File {
        if let Some(name) = fmt.name() {
            let _ = write!(out, "; file_name={name:?}");
        }
        let _ = write!(out, "; bytes={bytes}");
    }
    if !normalized.is_empty() {
        let _ = write!(out, "; normalized={}", normalized.codes());
    }
    if !warnings.is_empty() {
        let _ = write!(out, "; warnings={}", warnings.codes());
    }
    out
}

fn text_of(content: &[u8]) -> Result<&str, StoreError> {
    std::str::from_utf8(content).map_err(|_| StoreError::Integrity)
}

/// The plan of a keep or a switch: `kept` is the current content, `cur` and `cur_lines` its
/// format, file name and line count. Only Text and Multiline switch, and the content is kept
/// byte for byte; the checks run on it as it is.
fn plan_kept<'a>(
    change: &Change<'_>,
    kept: &'a Zeroizing<Vec<u8>>,
    cur: &StoredFormat,
    cur_lines: Option<u32>,
) -> Result<Plan<'a>, StoreError> {
    let switch_to = match change {
        Change::Switch(to) if *to != cur.format => Some(*to),
        _ => None,
    };
    let fmt = match switch_to {
        Some(to) => {
            if to == ValueFormat::File {
                return Err(FormatChangeError::ToFileNeedsValue.into());
            }
            if cur.format == ValueFormat::File {
                return Err(FormatChangeError::FromFileNeedsValue.into());
            }
            StoredFormat {
                format: to,
                file_name: None,
            }
        }
        None => cur.clone(),
    };
    // The content is kept byte for byte; the checks run on it as it is.
    let (line_count, warnings) = if fmt.format == ValueFormat::File {
        (cur_lines, Warnings::NONE)
    } else {
        let text = text_of(kept)?;
        if switch_to == Some(ValueFormat::Text) && has_line_break(text) {
            return Err(FormatChangeError::LineBreakInText.into());
        }
        let (lines, warnings) = inspect_kept(fmt.format, text);
        (Some(lines), warnings)
    };
    let switched_from = switch_to.map(|_| cur.format);
    let mut audit = String::new();
    if let Some(from) = switched_from {
        audit = format!("; format={} from={from} value=kept", fmt.format);
        if !warnings.is_empty() {
            let _ = write!(audit, "; warnings={}", warnings.codes());
        }
    }
    Ok(Plan {
        size_bytes: shown_size(
            fmt.format,
            u64::try_from(kept.len()).map_err(|_| StoreError::Integrity)?,
        ),
        fmt,
        content: kept.as_slice(),
        line_count,
        warnings,
        normalized: Normalized::default(),
        switched_from,
        audit,
    })
}

/// What goes into the new version for `change`: the format rules for a new value, or the
/// current content kept (and switched, if asked) byte for byte.
fn plan_change<'a>(
    change: &'a Change<'_>,
    checked: Option<&'a Checked>,
    kept: Option<&'a Zeroizing<Vec<u8>>>,
    current: Option<(StoredFormat, Option<u32>)>,
) -> Result<Plan<'a>, StoreError> {
    match (change, checked, kept, current) {
        (
            Change::New {
                value,
                format,
                file_name,
            },
            Some(checked),
            _,
            _,
        ) => {
            let fmt = StoredFormat {
                format: *format,
                file_name: (*file_name).cloned(),
            };
            let content = checked.content(value.expose_secret()).as_bytes();
            Ok(Plan {
                audit: new_value_audit(
                    &fmt,
                    checked.content_len(),
                    checked.normalized(),
                    checked.warnings(),
                ),
                fmt,
                content,
                line_count: checked.line_count(),
                size_bytes: u64::try_from(checked.content_len())
                    .map_err(|_| StoreError::Integrity)?,
                warnings: checked.warnings(),
                normalized: checked.normalized(),
                switched_from: None,
            })
        }
        #[cfg(any(test, feature = "test-util"))]
        (Change::Legacy(value), _, _, _) => {
            let content = value.expose_secret().as_bytes();
            let fmt = StoredFormat::TEXT;
            Ok(Plan {
                audit: new_value_audit(&fmt, content.len(), Normalized::default(), Warnings::NONE),
                fmt,
                content,
                line_count: Some(seraf_core::count_lines(content)),
                size_bytes: u64::try_from(content.len()).map_err(|_| StoreError::Integrity)?,
                warnings: Warnings::NONE,
                normalized: Normalized::default(),
                switched_from: None,
            })
        }
        (Change::Keep | Change::Switch(_), _, Some(kept), Some((cur, cur_lines))) => {
            plan_kept(change, kept, &cur, cur_lines)
        }
        _ => Err(StoreError::Integrity),
    }
}

/// Writes a new version inside `tx` and audits it as `actor`. The caller commits.
///
/// With [`Change::Keep`] or [`Change::Switch`] the variable must exist, and its current value
/// is written again as the new version (under the flag the write ends with): in its own
/// format for a keep, in the new one for a switch. With a new value, its format's rules are
/// enforced before anything is written.
fn write_in_tx(
    tx: &rusqlite::Transaction<'_>,
    mk: &MasterKey,
    (actor, suffix): (&str, &str),
    target: &Target,
    name: &VariableName,
    change: &Change<'_>,
    choice: SecuredChoice,
) -> Result<SetOutcome, StoreError> {
    let scope = target.scope();
    let (repo, env) = (target.repository_id(), target.environment_id());
    let ts = now()?;

    // The rules of the format come first: a refused value changes nothing.
    let checked = match change {
        Change::New {
            value,
            format,
            file_name,
        } => Some(check_new_value(*format, value.expose_secret(), *file_name)?),
        _ => None,
    };

    let names = verified_names(tx, target)?
        .ok_or(StoreError::Database(rusqlite::Error::QueryReturnedNoRows))?;
    let ctx = |secured, version, fmt: &StoredFormat| {
        context(scope, repo, env, &names, name, secured, version, fmt)
    };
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

    // The value to keep, read under the flag, version and format it has now.
    let mut kept: Option<Zeroizing<Vec<u8>>> = None;
    let mut current: Option<(StoredFormat, Option<u32>)> = None;
    let (id, version, secured, created, newly_secured) =
        if let Some((id, was_secured, current_version)) = existing {
            let was_secured = flag(was_secured)?;
            let current_version = version_from(current_version)?;
            let secured = match choice {
                SecuredChoice::Keep => was_secured,
                SecuredChoice::Secured => true,
                SecuredChoice::Plain => false,
            };
            if was_secured && !secured {
                return Err(StoreError::CannotUnsecure);
            }
            // A new value replaces the current one without reading it, so a damaged row
            // of the current version does not block it.
            if !change.has_value() {
                let row = current_row(tx, id, current_version)?;
                kept = Some(current_plain(
                    tx,
                    mk,
                    id,
                    current_version,
                    &ctx(was_secured, current_version, &row.0)?,
                )?);
                current = Some(row);
            }
            let newly_secured = !was_secured && secured;
            if newly_secured {
                reencrypt_all(tx, mk, id, &ctx)?;
                tx.execute("UPDATE variables SET secured = 1 WHERE id = ?1", [id])?;
            }
            let version = current_version
                .checked_add(1)
                .ok_or(StoreError::Integrity)?;
            (id, version, secured, false, newly_secured)
        } else {
            if !change.has_value() {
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

    let plan = plan_change(change, checked.as_ref(), kept.as_ref(), current)?;

    let blob = seal_value(mk, &ctx(secured, version, &plan.fmt)?, plan.content)?;
    insert_version(
        tx,
        (actor, suffix),
        target,
        name,
        NewVersion {
            id,
            version,
            secured,
            created,
            newly_secured,
        },
        &plan,
        &blob,
        ts,
    )
}

/// Which version of which variable [`insert_version`] writes, and what this write did to it.
#[derive(Clone, Copy)]
struct NewVersion {
    id: i64,
    version: u32,
    secured: bool,
    created: bool,
    newly_secured: bool,
}

/// Inserts the sealed version, moves the variable's current version and `updated_at`, and
/// audits the write.
#[allow(clippy::too_many_arguments)] // one write, once
fn insert_version(
    tx: &rusqlite::Transaction<'_>,
    (actor, suffix): (&str, &str),
    target: &Target,
    name: &VariableName,
    row: NewVersion,
    plan: &Plan<'_>,
    blob: &[u8],
    ts: i64,
) -> Result<SetOutcome, StoreError> {
    let NewVersion {
        id,
        version,
        secured,
        created,
        newly_secured,
    } = row;
    tx.execute(
        "INSERT INTO variable_versions \
         (variable_id, version, value_blob, created_at, format, file_name, line_count) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id,
            version,
            blob,
            ts,
            i64::from(plan.fmt.format.code()),
            plan.fmt.name(),
            plan.line_count
        ],
    )?;
    tx.execute(
        "UPDATE variables SET current_version = ?1, updated_at = ?2 WHERE id = ?3",
        params![version, ts, id],
    )?;
    let detail = set_detail(target, name, version, secured, created, newly_secured);
    audit::record_subject_as(
        tx,
        actor,
        action::VARIABLE_SET,
        AuditOutcome::Success,
        &format!("{detail}{}{suffix}", plan.audit),
        &target.lifecycle_key(name).subject(),
    )?;
    Ok(SetOutcome {
        version,
        secured,
        created,
        newly_secured,
        format: plan.fmt.format,
        switched_from: plan.switched_from,
        normalized: plan.normalized,
        warnings: plan.warnings,
        line_count: plan.line_count,
        size_bytes: plan.size_bytes,
    })
}

/// The format, file name and line count stored with version `version` of variable `id`.
fn current_row(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    version: u32,
) -> Result<(StoredFormat, Option<u32>), StoreError> {
    let (format, file_name, lines): (i64, Option<String>, Option<i64>) = tx
        .query_row(
            "SELECT format, file_name, line_count FROM variable_versions \
             WHERE variable_id = ?1 AND version = ?2",
            params![id, version],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(StoreError::Integrity)?;
    Ok((
        StoredFormat::from_columns(format, file_name)?,
        lines.and_then(|n| u32::try_from(n).ok()),
    ))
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
        audit::record_subject_as(
            tx,
            actor,
            action::VARIABLE_DELETE,
            AuditOutcome::Success,
            &format!("{} {name}{suffix}", target.describe()),
            &target.lifecycle_key(name).subject(),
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

/// Whether the variable `name` is stored at `target`.
pub(crate) fn stored_variable_exists(
    conn: &Connection,
    target: &Target,
    name: &VariableName,
) -> Result<bool, StoreError> {
    Ok(conn
        .prepare_cached(&format!("SELECT 1 FROM variables WHERE {IDENTITY}"))?
        .query_row(
            params![
                scope_tag(target.scope()),
                target.repository_id().unwrap_or(0),
                target.environment_id().unwrap_or(0),
                name.as_str()
            ],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// The current version of the variable `name`, when it was created and the revision of its
/// note, if it is stored.
fn stored_state(
    conn: &Connection,
    spec: &TargetName,
    name: &VariableName,
) -> Result<Option<(i64, i64, u32)>, StoreError> {
    let Some(target) = find_target(conn, spec)? else {
        return Ok(None);
    };
    let row: Option<(i64, i64, i64)> = conn
        .query_row(
            &format!("SELECT id, current_version, created_at FROM variables WHERE {IDENTITY}"),
            params![
                scope_tag(target.scope()),
                target.repository_id().unwrap_or(0),
                target.environment_id().unwrap_or(0),
                name.as_str()
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(id, version, created_at)| Ok((version, created_at, notes::revision(conn, id)?)))
        .transpose()
}

/// Fails unless the variable `name` at the target `spec` names is as `seen`. `current` is its
/// lifecycle now, read under the connection lock the caller holds: every lifecycle change takes
/// that lock, so it cannot change before the write. While it is not known (`None`), only a
/// `seen` that did not know it either is the same: that write then changes no lifecycle.
pub(crate) fn still_as_seen(
    conn: &Connection,
    spec: &TargetName,
    name: &VariableName,
    seen: SeenVariable,
    current: Option<Lifecycle>,
) -> Result<(), StoreError> {
    let now = stored_state(conn, spec, name)?.ok_or(StoreError::VariableNotFound)?;
    let (version, created_at, note_revision) = now;
    if seen.lifecycle == current
        && (i64::from(seen.version), seen.created_at, seen.note_revision)
            == (version, created_at, note_revision)
    {
        Ok(())
    } else {
        Err(StoreError::VariableChanged)
    }
}

/// Whether the variable `name` is stored at the target `spec` names.
pub(crate) fn named_variable_exists(
    conn: &Connection,
    spec: &TargetName,
    name: &VariableName,
) -> Result<bool, StoreError> {
    match find_target(conn, spec)? {
        Some(target) => stored_variable_exists(conn, &target, name),
        None => Ok(false),
    }
}

/// The target `spec` names, or `None` if its repository or environment does not exist.
pub(crate) fn find_target(
    conn: &Connection,
    spec: &TargetName,
) -> Result<Option<Target>, StoreError> {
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

/// The lifecycle rows of the verified copy and the time they are judged at (ADR 0024). One
/// per request, so the rows and the clock cannot disagree within it.
pub(crate) struct Gate<'a> {
    pub rows: &'a BTreeMap<LifecycleKey, LifecycleRow>,
    pub now: i64,
}

/// A name the caller asked for and a lifecycle row withholds.
pub(crate) struct Hit {
    pub name: VariableName,
    /// The scope whose lifecycle row withholds it.
    pub scope: Scope,
    pub withheld: Withheld,
}

impl Gate<'_> {
    /// The lifecycle row of `name` at `scope` as seen from this context, if there is one. A
    /// row counts whether or not a variable with that name exists there.
    fn row_at(
        &self,
        scope: Scope,
        repo: &RepositorySlug,
        env: Option<&EnvironmentName>,
        name: &str,
    ) -> Option<Lifecycle> {
        let names = Names::for_lookup(scope, repo, env);
        let key = LifecycleKey {
            scope: scope_tag(scope),
            repository: names.repository,
            environment: names.environment,
            name: name.to_owned(),
        };
        self.rows.get(&key).map(LifecycleRow::lifecycle)
    }
}

/// The metadata of one candidate definition, read without its value.
#[derive(Clone)]
struct Meta {
    scope: i64,
    repository_id: Option<i64>,
    environment_id: Option<i64>,
    secured: i64,
    version: i64,
    id: i64,
    updated_at: i64,
    created_at: i64,
}

impl Meta {
    /// Reads columns 1 to 8 of the candidate query (column 0 is the name).
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            scope: row.get(1)?,
            repository_id: row.get(2)?,
            environment_id: row.get(3)?,
            secured: row.get(4)?,
            version: row.get(5)?,
            id: row.get(6)?,
            updated_at: row.get(7)?,
            created_at: row.get(8)?,
        })
    }
}

/// The columns [`Meta::read`] takes, after the name.
macro_rules! select_candidate {
    () => {
        "SELECT v.name, v.scope, v.repository_id, v.environment_id, v.secured, \
         v.current_version, v.id, v.updated_at, v.created_at FROM variables v "
    };
}

/// The candidates of a context: every definition that could be seen from it. No value column
/// is read. With `?1` the repository id, `?2` the environment id (each `NULL` if unknown) and
/// `?3` whether global definitions are seen, a row is a candidate exactly if
///
/// ```text
/// (scope = 1 AND ?3) OR (scope = 2 AND repository_id = ?1)
///     OR (scope = 3 AND repository_id = ?1 AND environment_id = ?2)
/// ```
///
/// [`lookup_candidates`], [`ordered_candidates`] and [`irregular_candidates`] read this set.
const CANDIDATES: &str = concat!(
    select_candidate!(),
    "WHERE ((v.scope = 1 AND ?3 = 1) \
        OR (v.scope = 2 AND v.repository_id = ?1) \
        OR (v.scope = 3 AND v.repository_id = ?1 AND v.environment_id = ?2))"
);

/// The candidates whose id columns are what the table's CHECK allows for their scope, ordered
/// by name, most specific scope first. Each scope is searched with every column of the
/// identity index before the name fixed, so SQLite merges them without sorting.
const ORDERED_CANDIDATES: &str = concat!(
    select_candidate!(),
    "WHERE v.scope = 1 AND ?3 = 1 AND ifnull(v.repository_id, 0) = 0 \
        AND ifnull(v.environment_id, 0) = 0 \
        AND v.repository_id IS NULL AND v.environment_id IS NULL \
     UNION ALL ",
    select_candidate!(),
    "WHERE v.scope = 2 AND ifnull(v.repository_id, 0) = ?1 AND v.repository_id = ?1 \
        AND ifnull(v.environment_id, 0) = 0 AND v.environment_id IS NULL \
     UNION ALL ",
    select_candidate!(),
    "WHERE v.scope = 3 AND ifnull(v.repository_id, 0) = ?1 AND v.repository_id = ?1 \
        AND ifnull(v.environment_id, 0) = ?2 AND v.environment_id = ?2 \
     ORDER BY 1, 2 DESC"
);

/// The other candidates of [`CANDIDATES`]: rows that break the table's CHECK, and rows whose
/// ids are stored as text: `=` on a column still finds those, the index expressions do not.
/// None exist unless the database file was changed outside serafd. They are candidates all
/// the same, so that a definition that cannot be read fails the list and never uncovers a
/// broader one.
const IRREGULAR_CANDIDATES: &str = concat!(
    select_candidate!(),
    "WHERE (v.scope = 1 AND ?3 = 1 \
            AND (v.repository_id IS NOT NULL OR v.environment_id IS NOT NULL)) \
        OR (v.scope = 2 AND v.repository_id = ?1 \
            AND (v.environment_id IS NOT NULL OR ifnull(v.repository_id, 0) <> ?1)) \
        OR (v.scope = 3 AND v.repository_id = ?1 AND v.environment_id = ?2 \
            AND (ifnull(v.repository_id, 0) <> ?1 OR ifnull(v.environment_id, 0) <> ?2))"
);

/// How a name resolves in a context.
enum Walked {
    /// This scope's definition is served.
    Winner(Scope),
    /// A lifecycle row at this scope withholds the name, here and at every broader scope.
    Masked(Scope, Withheld),
    /// Nothing is defined, and nothing withholds it.
    Missing,
}

/// Walks the scopes of a context from the most specific (environment, repository, then
/// global if allowed). At each scope: a lifecycle row that withholds the name ends the walk
/// as masked; otherwise a definition at that scope wins; otherwise on to the next scope. A
/// withheld definition therefore hides the name at its own scope and every broader one, with
/// no fallback (ADR 0024).
fn walk(
    gate: Option<&Gate<'_>>,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    include_global: bool,
    name: &str,
    defined: impl Fn(Scope) -> bool,
) -> Walked {
    for scope in [Scope::Environment, Scope::Repository, Scope::Global] {
        match scope {
            Scope::Environment if env.is_none() => continue,
            Scope::Global if !include_global => continue,
            _ => {}
        }
        if let Some(g) = gate
            && let Some(why) = g
                .row_at(scope, repo, env, name)
                .and_then(|l| l.withheld(g.now))
        {
            return Walked::Masked(scope, why);
        }
        if defined(scope) {
            return Walked::Winner(scope);
        }
    }
    Walked::Missing
}

/// One stored version's value with its format and file name.
struct StoredVersion {
    blob: Vec<u8>,
    fmt: StoredFormat,
}

/// Reads the value, format and file name of one version of variable `id`, without counting
/// the read for the work probes (see [`read_blob`]).
fn stored_version(
    conn: &Connection,
    id: i64,
    version: i64,
) -> Result<Option<StoredVersion>, StoreError> {
    #[cfg(any(test, feature = "test-util"))]
    crate::probe::count_format_read();
    let row: Option<(Vec<u8>, i64, Option<String>)> = conn
        .query_row(
            "SELECT value_blob, format, file_name FROM variable_versions \
             WHERE variable_id = ?1 AND version = ?2",
            params![id, version],
            |r| Ok((r.get_ref(0)?.as_blob()?.to_vec(), r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(blob, format, file_name)| {
        Ok(StoredVersion {
            blob,
            fmt: StoredFormat::from_columns(format, file_name)?,
        })
    })
    .transpose()
}

/// Whether `e` says that a stored value, and not the store, is at fault. The format version
/// and the key id are the first bytes of the blob, which damage can change too.
fn is_damage(e: &StoreError) -> bool {
    matches!(
        e,
        StoreError::Integrity | StoreError::UnsupportedFormat(_) | StoreError::UnknownMasterKey(_)
    )
}

/// The opened value, or `None` if it does not authenticate under `ctx`.
pub(crate) fn open_or_damaged(
    mk: &MasterKey,
    ctx: &[u8],
    blob: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
    match open_value(mk, ctx, blob) {
        Ok(plain) => Ok(Some(plain)),
        Err(e) if is_damage(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The id, secured flag and current version of a variable.
pub(crate) fn flag_and_version(
    conn: &Connection,
    target: &Target,
    name: &VariableName,
) -> Result<Option<(i64, bool, i64)>, StoreError> {
    let (repo, env) = (target.repository_id(), target.environment_id());
    let row: Option<(i64, i64, i64)> = conn
        .query_row(
            &format!("SELECT id, secured, current_version FROM variables WHERE {IDENTITY}"),
            params![
                scope_tag(target.scope()),
                repo.unwrap_or(0),
                env.unwrap_or(0),
                name.as_str()
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(id, secured, version)| Ok((id, flag(secured)?, version)))
        .transpose()
}

/// Refuses a variable stored as plain that an intact version shows to be secured. Reads only
/// the current version, unless that one is damaged. Passes if no version is intact: a damaged
/// value can be replaced by name.
fn not_known_secured(
    conn: &Connection,
    mk: &MasterKey,
    target: &Target,
    name: &VariableName,
) -> Result<(), StoreError> {
    let Some((id, false, current)) = flag_and_version(conn, target, name)? else {
        return Ok(());
    };
    let names = verified_names(conn, target)?.ok_or(StoreError::Integrity)?;
    // Whether the version authenticates with this flag; not if its row is malformed.
    let opens = |version: i64, secured: bool| -> Result<bool, StoreError> {
        let read = || {
            let Some(StoredVersion { blob, fmt }) = stored_version(conn, id, version)? else {
                return Ok(false);
            };
            let (scope, number) = (target.scope(), version_from(version)?);
            let (repo, env) = (target.repository_id(), target.environment_id());
            let ctx = context(scope, repo, env, &names, name, secured, number, &fmt)?;
            open_value(mk, &ctx, &blob).map(|_| true)
        };
        match read() {
            Err(e) if is_damage(&e) => Ok(false),
            other => other,
        }
    };
    if opens(current, false)? {
        return Ok(());
    }
    let mut stmt = conn.prepare(
        "SELECT version FROM variable_versions WHERE variable_id = ?1 ORDER BY version DESC",
    )?;
    let versions = stmt
        .query_map([id], |r| r.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for version in versions {
        if opens(version, true)? {
            return Err(StoreError::WasSecured);
        }
    }
    Ok(())
}

/// Checks that a variable stored as plain is plain: an intact version must say so, and none may
/// say otherwise. A variable stored as secured passes: it stays secured.
fn was_plain_or_secured(
    conn: &Connection,
    mk: &MasterKey,
    target: &Target,
    name: &VariableName,
) -> Result<(), StoreError> {
    let (id, secured, _) =
        flag_and_version(conn, target, name)?.ok_or(StoreError::VariableNotFound)?;
    if secured {
        return Ok(());
    }
    let scope = target.scope();
    let (repo, env) = (target.repository_id(), target.environment_id());
    let names = verified_names(conn, target)?.ok_or(StoreError::Integrity)?;
    let ctx = |secured, version, fmt: &StoredFormat| {
        context(scope, repo, env, &names, name, secured, version, fmt)
    };
    if confirm_flag(conn, mk, id, false, &ctx)? {
        Ok(())
    } else {
        Err(StoreError::NoIntactVersion)
    }
}

/// Whether a version of variable `id` authenticates under its flag `secured`. Refuses the
/// variable if one authenticates under the other flag: then the flag was changed outside
/// serafd, and the value may be a secret.
fn confirm_flag(
    conn: &Connection,
    mk: &MasterKey,
    id: i64,
    secured: bool,
    ctx: &ContextFn<'_>,
) -> Result<bool, StoreError> {
    let mut confirmed = false;
    let mut stmt = conn.prepare("SELECT version FROM variable_versions WHERE variable_id = ?1")?;
    let versions = stmt
        .query_map([id], |r| r.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for version in versions {
        let Some(StoredVersion { blob, fmt }) = stored_version(conn, id, version)? else {
            continue;
        };
        let version = version_from(version)?;
        if open_or_damaged(mk, &ctx(!secured, version, &fmt)?, &blob)?.is_some() {
            return Err(StoreError::Integrity);
        }
        confirmed =
            confirmed || open_or_damaged(mk, &ctx(secured, version, &fmt)?, &blob)?.is_some();
    }
    Ok(confirmed)
}

/// Reads the value of one version of variable `id`, with the format and file name that go
/// with it. This is the only read of the value and of the new columns on the fetch path, and
/// it happens only for a name that is served (ADR 0024, ADR 0026).
fn read_blob(
    conn: &Connection,
    id: i64,
    version: i64,
) -> Result<Option<StoredVersion>, StoreError> {
    #[cfg(any(test, feature = "test-util"))]
    crate::probe::count_value_read();
    stored_version(conn, id, version)
}

fn has_scope(metas: &[Meta], scope: Scope) -> bool {
    metas.iter().any(|m| m.scope == i64::from(scope_tag(scope)))
}

/// [`Store::resolve`] with the global scope optional and a choice of version.
///
/// With `include_global` false, global definitions do not exist for this lookup: a name
/// defined only globally looks the same as a missing one. `version` selects an older
/// version of the winning definition; `None` if that version does not exist.
///
/// With a `gate`, the decision is made from the candidates' metadata and the lifecycle rows
/// before any value is read: a withheld name returns `None` exactly as a missing one does,
/// after the same single query, and is added to `hits` for the caller to audit.
#[allow(clippy::too_many_arguments)] // one lookup; grouping the inputs would only rename them
pub(crate) fn resolve_in(
    mk: &MasterKey,
    conn: &Connection,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    name: &VariableName,
    version: Option<u32>,
    include_global: bool,
    gate: Option<&Gate<'_>>,
    hits: &mut Vec<Hit>,
) -> Result<Option<Variable>, StoreError> {
    let (repo_id, env_id) = resolve_ids(conn, repo, env)?;
    let mut stmt = conn.prepare_cached(&format!(
        "{CANDIDATES} AND v.name = ?4 ORDER BY v.scope DESC"
    ))?;
    let metas = stmt
        .query_map(
            params![repo_id, env_id, i64::from(include_global), name.as_str()],
            Meta::read,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    let scope = match walk(gate, repo, env, include_global, name.as_str(), |s| {
        has_scope(&metas, s)
    }) {
        Walked::Missing => return Ok(None),
        Walked::Masked(scope, withheld) => {
            hits.push(Hit {
                name: name.clone(),
                scope,
                withheld,
            });
            return Ok(None);
        }
        Walked::Winner(scope) => scope,
    };
    let meta = metas
        .iter()
        .find(|m| m.scope == i64::from(scope_tag(scope)))
        .ok_or(StoreError::Integrity)?;
    let (stored, version) = match version {
        Some(wanted) if i64::from(wanted) != meta.version => {
            match read_blob(conn, meta.id, i64::from(wanted))? {
                Some(stored) => (stored, i64::from(wanted)),
                None => return Ok(None),
            }
        }
        // A missing current-version row is tampering: fail closed, no fallback.
        _ => (
            read_blob(conn, meta.id, meta.version)?.ok_or(StoreError::Integrity)?,
            meta.version,
        ),
    };
    let names = Names::for_lookup(scope_from_tag(meta.scope)?, repo, env);
    RawRow::from_meta(meta, version, stored)
        .decrypt(mk, &names, name.clone())
        .map(Some)
}

/// The arguments of the candidate queries.
#[derive(Clone, Copy)]
struct Scopes {
    repo_id: Option<i64>,
    env_id: Option<i64>,
    include_global: bool,
}

impl Scopes {
    fn params(self) -> (Option<i64>, Option<i64>, i64) {
        (self.repo_id, self.env_id, i64::from(self.include_global))
    }
}

/// The irregular candidates by name (see [`IRREGULAR_CANDIDATES`]); normally none.
fn irregular_candidates(
    conn: &Connection,
    scopes: Scopes,
) -> Result<BTreeMap<String, Vec<Meta>>, StoreError> {
    let mut stmt = conn.prepare_cached(IRREGULAR_CANDIDATES)?;
    let (repo, env, global) = scopes.params();
    let mut rows = stmt.query(params![repo, env, global])?;
    let mut groups: BTreeMap<String, Vec<Meta>> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        groups
            .entry(row.get(0)?)
            .or_default()
            .push(Meta::read(row)?);
    }
    Ok(groups)
}

/// What is done with the candidates of one name.
type EachName<'a> = dyn FnMut(&str, &[Meta]) -> Result<ControlFlow<()>, StoreError> + 'a;

/// Hands the candidates of one name after the other to `each`, in byte order of the names and
/// the most specific scope first within a name, holding those of one name at a time.
///
/// The order comes from an index. Rows out of order mean that it is damaged; that is an error,
/// because a name that came twice would be decided twice, each time without all its rows.
/// Returns how many candidates it read, for [`check_complete`], or `None` if `each` stopped it.
fn ordered_candidates(
    conn: &Connection,
    scopes: Scopes,
    each: &mut EachName<'_>,
) -> Result<Option<usize>, StoreError> {
    let mut irregular = irregular_candidates(conn, scopes)?;
    let mut count: usize = irregular.values().map(Vec::len).sum();
    let mut stmt = conn.prepare_cached(ORDERED_CANDIDATES)?;
    let (repo, env, global) = scopes.params();
    let mut rows = stmt.query(params![repo, env, global])?;
    let mut name = String::new();
    let mut metas: Vec<Meta> = Vec::new();
    loop {
        let next = match rows.next()? {
            Some(row) => Some((row.get::<_, String>(0)?, Meta::read(row)?)),
            None => None,
        };
        if !metas.is_empty() && next.as_ref().is_none_or(|(n, _)| *n != name) {
            if next.as_ref().is_some_and(|(n, _)| *n < name) {
                return Err(StoreError::Integrity);
            }
            // Names that have irregular rows only come first if they sort first.
            while irregular.first_key_value().is_some_and(|(n, _)| *n < name) {
                if let Some((n, group)) = irregular.pop_first()
                    && each(&n, &group)?.is_break()
                {
                    return Ok(None);
                }
            }
            if let Some(more) = irregular.remove(&name) {
                metas.extend(more);
                metas.sort_by_key(|m| std::cmp::Reverse(m.scope));
            }
            if each(&name, &metas)?.is_break() {
                return Ok(None);
            }
            metas.clear();
        }
        let Some((n, meta)) = next else { break };
        name = n;
        metas.push(meta);
        count += 1;
    }
    for (n, group) in irregular {
        if each(&n, &group)?.is_break() {
            return Ok(None);
        }
    }
    Ok(Some(count))
}

/// Fails unless `read` is the number of [`CANDIDATES`]: that query looks up only the scope in
/// the index and compares the ids of the rows themselves. A damaged index could hide a
/// definition from [`ordered_candidates`], and a broader one would then be served instead.
fn check_complete(conn: &Connection, scopes: Scopes, read: usize) -> Result<(), StoreError> {
    let (repo, env, global) = scopes.params();
    let all: i64 = conn
        .prepare_cached(&format!("SELECT count(*) FROM ({CANDIDATES})"))?
        .query_row(params![repo, env, global], |r| r.get(0))?;
    if usize::try_from(all).is_ok_and(|all| all == read) {
        Ok(())
    } else {
        Err(StoreError::Integrity)
    }
}

/// The definition of `name` that `metas` holds for `scope`.
fn meta_at(metas: &[Meta], scope: Scope) -> Result<&Meta, StoreError> {
    metas
        .iter()
        .find(|m| m.scope == i64::from(scope_tag(scope)))
        .ok_or(StoreError::Integrity)
}

/// What [`resolve_each_in`] was asked for.
struct Lookup<'a> {
    repo: &'a RepositorySlug,
    env: Option<&'a EnvironmentName>,
    include_secured: bool,
    include_global: bool,
    gate: Option<&'a Gate<'a>>,
}

impl Lookup<'_> {
    /// The definition of `name` that is served, if any. A withheld one is added to `hits`.
    fn winner<'m>(
        &self,
        name: &VariableName,
        metas: &'m [Meta],
        hits: Option<&mut Vec<Hit>>,
    ) -> Result<Option<&'m Meta>, StoreError> {
        let scope = match walk(
            self.gate,
            self.repo,
            self.env,
            self.include_global,
            name.as_str(),
            |s| has_scope(metas, s),
        ) {
            Walked::Missing => return Ok(None),
            Walked::Masked(scope, withheld) => {
                if let Some(hits) = hits {
                    hits.push(Hit {
                        name: name.clone(),
                        scope,
                        withheld,
                    });
                }
                return Ok(None);
            }
            Walked::Winner(scope) => scope,
        };
        let meta = meta_at(metas, scope)?;
        if !self.include_secured && flag(meta.secured)? {
            return Ok(None); // hidden winner: no fallback
        }
        Ok(Some(meta))
    }

    /// Reads and opens the current version of `meta`.
    fn open(
        &self,
        mk: &MasterKey,
        conn: &Connection,
        meta: &Meta,
        name: VariableName,
    ) -> Result<Variable, StoreError> {
        let stored = read_blob(conn, meta.id, meta.version)?.ok_or(StoreError::Integrity)?;
        let names = Names::for_lookup(scope_from_tag(meta.scope)?, self.repo, self.env);
        RawRow::from_meta(meta, meta.version, stored).decrypt(mk, &names, name)
    }
}

/// [`Store::resolve_all`] with the global scope optional and an optional filter on names
/// (empty means all), handing each variable to `each` in byte order of the names. The filter
/// only narrows what is returned: it never changes which definition wins.
///
/// With a `gate`, withheld names are left out as missing ones are, decided from metadata
/// before any value is read. The names in `only` that are withheld are added to `hits`; with
/// no filter, nothing specific was asked for and `hits` stays empty.
///
/// Once `each` returns [`ControlFlow::Break`] no further value is read and it is not called
/// again; `hits` is completed all the same.
#[allow(clippy::too_many_arguments)] // as `resolve_in`
pub(crate) fn resolve_each_in(
    mk: &MasterKey,
    conn: &Connection,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    include_secured: bool,
    only: &[VariableName],
    include_global: bool,
    gate: Option<&Gate<'_>>,
    hits: &mut Vec<Hit>,
    each: &mut dyn FnMut(Variable) -> ControlFlow<()>,
) -> Result<ControlFlow<()>, StoreError> {
    let (repo_id, env_id) = resolve_ids(conn, repo, env)?;
    let scopes = Scopes {
        repo_id,
        env_id,
        include_global,
    };
    let lookup = Lookup {
        repo,
        env,
        include_secured,
        include_global,
        gate,
    };
    let mut wanted: BTreeMap<&str, (&VariableName, Vec<Meta>)> =
        only.iter().map(|n| (n.as_str(), (n, Vec::new()))).collect();
    // Every stored name must be valid, whether or not it is asked for, and this is checked
    // before any value is read. The definitions that are asked for by name are kept.
    let read = ordered_candidates(conn, scopes, &mut |raw, metas| {
        parse_name(raw)?;
        if let Some((_, kept)) = wanted.get_mut(raw) {
            kept.extend_from_slice(metas);
        }
        Ok(ControlFlow::Continue(()))
    })?;
    if let Some(read) = read {
        check_complete(conn, scopes, read)?;
    }
    let mut flow = ControlFlow::Continue(());
    if only.is_empty() {
        ordered_candidates(conn, scopes, &mut |raw, metas| {
            let name = parse_name(raw)?;
            if let Some(meta) = lookup.winner(&name, metas, None)? {
                flow = each(lookup.open(mk, conn, meta, name)?);
            }
            Ok(flow)
        })?;
        return Ok(flow);
    }
    for (name, metas) in wanted.into_values() {
        if let Some(meta) = lookup.winner(name, &metas, Some(&mut *hits))?
            && flow.is_continue()
        {
            flow = each(lookup.open(mk, conn, meta, name.clone())?);
        }
    }
    Ok(flow)
}

/// The names, scopes and versions of what [`resolve_each_in`] would find, secured ones
/// included, each with the expiry of the winning definition's lifecycle row (a served
/// variable may have one), handed to `each` in byte order of the names until it returns
/// [`ControlFlow::Break`]. No value is read or decrypted.
pub(crate) fn resolve_info_each_in(
    conn: &Connection,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    include_global: bool,
    gate: Option<&Gate<'_>>,
    each: &mut dyn FnMut(VariableInfo, Option<i64>) -> ControlFlow<()>,
) -> Result<ControlFlow<()>, StoreError> {
    let (repo_id, env_id) = resolve_ids(conn, repo, env)?;
    let scopes = Scopes {
        repo_id,
        env_id,
        include_global,
    };
    let mut flow = ControlFlow::Continue(());
    let read = ordered_candidates(conn, scopes, &mut |raw_name, metas| {
        let name = parse_name(raw_name)?;
        let scope = match walk(gate, repo, env, include_global, raw_name, |s| {
            has_scope(metas, s)
        }) {
            Walked::Winner(scope) => scope,
            Walked::Missing | Walked::Masked(..) => return Ok(flow),
        };
        let meta = meta_at(metas, scope)?;
        let expires_at = gate
            .and_then(|g| g.row_at(scope, repo, env, raw_name))
            .and_then(|l| l.expires_at);
        // Only for a served name, after the lifecycle decision: the new columns are never read
        // for a withheld or missing one (ADR 0026). The value itself is not opened.
        #[cfg(any(test, feature = "test-util"))]
        crate::probe::count_format_read();
        let shown = conn
            .query_row(
                "SELECT format, file_name, line_count, length(value_blob) \
                 FROM variable_versions WHERE variable_id = ?1 AND version = ?2",
                params![meta.id, meta.version],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .unwrap_or((None, None, None, None));
        let shown = Shown::from_columns(shown.0, shown.1, shown.2, shown.3, ShortBlob::Refuse)?;
        let info = shown.info(
            name,
            flag(meta.secured)?,
            scope_from_tag(meta.scope)?,
            version_from(meta.version)?,
            meta.updated_at,
            meta.created_at,
        );
        flow = each(info, expires_at);
        Ok(flow)
    })?;
    // `each` has the names by now, but the caller gets an error and must not use them.
    if let Some(read) = read {
        check_complete(conn, scopes, read)?;
    }
    Ok(flow)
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

/// Builds the context of a variable's version from its flag, number and format.
type ContextFn<'a> = dyn Fn(bool, u32, &StoredFormat) -> Result<Vec<u8>, StoreError> + 'a;

/// Re-encrypts every stored version of a variable from plain to secured,
/// each under a fresh data key, and under the context of that version's own format and file
/// name (ADR 0026): a history can mix formats.
fn reencrypt_all(
    tx: &rusqlite::Transaction<'_>,
    mk: &MasterKey,
    variable_id: i64,
    ctx: &ContextFn<'_>,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(
        "SELECT version, value_blob, format, file_name FROM variable_versions \
         WHERE variable_id = ?1 ORDER BY version",
    )?;
    let mut rows = stmt.query([variable_id])?;
    let mut versions: Vec<(u32, Vec<u8>, StoredFormat)> = Vec::new();
    while let Some(row) = rows.next()? {
        versions.push((
            version_from(row.get(0)?)?,
            row.get_ref(1)?.as_blob()?.to_vec(),
            StoredFormat::from_columns(row.get(2)?, row.get(3)?)?,
        ));
    }
    drop(rows);
    drop(stmt);
    for (version, blob, fmt) in versions {
        let Some(plain) = open_or_damaged(mk, &ctx(false, version, &fmt)?, &blob)? else {
            // Intact as a secured value: the flag was changed, which is more than damage.
            let secret = open_or_damaged(mk, &ctx(true, version, &fmt)?, &blob)?.is_some();
            return Err(if secret {
                StoreError::Integrity
            } else {
                StoreError::VersionDamaged
            });
        };
        let fresh = seal_value(mk, &ctx(true, version, &fmt)?, &plain)?;
        tx.execute(
            "UPDATE variable_versions SET value_blob = ?1 WHERE variable_id = ?2 AND version = ?3",
            params![fresh, variable_id, version],
        )?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod reference;

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeSet;

    use rusqlite::config::DbConfig;
    use rusqlite::{Connection, params};

    use super::{CANDIDATES, IRREGULAR_CANDIDATES, ORDERED_CANDIDATES};

    /// Lets the id columns of `variables` hold any type, as an edited file could.
    pub(crate) const ID_COLUMNS_TAKE_ANYTHING: &str = "PRAGMA writable_schema = ON; \
        UPDATE sqlite_schema SET sql = replace(replace(sql, \
            'repository_id   INTEGER', 'repository_id   ANY'), \
            'environment_id  INTEGER', 'environment_id  ANY') \
        WHERE type = 'table' AND name = 'variables'; \
        PRAGMA writable_schema = RESET;";
    /// Puts back the table's own text; the rows stay as they are.
    pub(crate) const ID_COLUMNS_TAKE_INTEGERS: &str = "PRAGMA writable_schema = ON; \
        UPDATE sqlite_schema SET sql = replace(replace(sql, \
            'repository_id   ANY', 'repository_id   INTEGER'), \
            'environment_id  ANY', 'environment_id  INTEGER') \
        WHERE type = 'table' AND name = 'variables'; \
        PRAGMA writable_schema = RESET;";

    /// Runs `sql` as someone who edits the file with another tool: without the protection of
    /// the schema that serafd's own connections have.
    pub(crate) fn edit(conn: &Connection, sql: &str) {
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, false)
            .unwrap();
        conn.execute_batch(sql).unwrap();
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
            .unwrap();
    }

    const QUERIES: [&str; 3] = [CANDIDATES, ORDERED_CANDIDATES, IRREGULAR_CANDIDATES];

    #[test]
    fn the_candidate_query_never_reads_versions_or_the_format_columns() {
        // ADR 0026: a withheld or missing name costs what it did before formats, so the
        // queries that find the candidates must not touch a version row or its new columns.
        for query in QUERIES {
            let sql = query.to_ascii_lowercase();
            for word in [
                "variable_versions",
                "format",
                "file_name",
                "line_count",
                "value_blob",
            ] {
                assert!(!sql.contains(word), "a candidate query reads {word}");
            }
        }
    }

    fn plan(conn: &Connection, query: &str) -> Vec<String> {
        conn.prepare(&format!("EXPLAIN QUERY PLAN {query}"))
            .unwrap()
            .query_map(params![1, 1, 1], |r| r.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// With the bundled SQLite, neither query holds its rows to sort them.
    #[test]
    fn the_list_queries_are_answered_without_sorting() {
        let conn = crate::db::open_in_memory().unwrap();
        for query in [ORDERED_CANDIDATES, IRREGULAR_CANDIDATES] {
            let plan = plan(&conn, query);
            println!("{plan:#?}");
            assert!(
                plan.iter().all(|step| !step.contains("TEMP B-TREE")),
                "{plan:?}"
            );
        }
        let ordered = plan(&conn, ORDERED_CANDIDATES);
        let searches = ordered
            .iter()
            .filter(|s| s.contains("variables_identity"))
            .count();
        assert_eq!(searches, 3, "{ordered:?}");
    }

    /// The ordered and the irregular candidates are, between them, exactly the candidates,
    /// with no row in both: for every scope and every shape of the id columns.
    #[test]
    fn ordered_and_irregular_candidates_split_the_candidates() {
        // NULL, 0, the context's own, another one.
        const IDS: [Option<i64>; 4] = [None, Some(0), Some(1), Some(2)];
        // What a column can hold, and the id it equals.
        const STORED: [(&str, Option<i64>); 9] = [
            ("NULL", None),
            ("0", Some(0)),
            ("1", Some(1)),
            ("2", Some(2)),
            ("'0'", Some(0)),
            ("'1'", Some(1)),
            ("'01'", Some(1)),
            ("'x'", None),
            ("x'31'", None),
        ];
        let conn = crate::db::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF")
            .unwrap();
        edit(&conn, ID_COLUMNS_TAKE_ANYTHING);
        let mut rows = Vec::new();
        for scope in [1_i64, 2, 3] {
            for (repository_sql, repository) in STORED {
                for (environment_sql, environment) in STORED {
                    let name = format!("V{}", rows.len());
                    conn.execute(
                        &format!(
                            "INSERT INTO variables (scope, repository_id, environment_id, name, \
                             secured, current_version, created_at, updated_at) \
                             VALUES (?1, {repository_sql}, {environment_sql}, ?2, 0, 1, 0, 0)"
                        ),
                        params![scope, name],
                    )
                    .unwrap();
                    rows.push((name, scope, repository, environment));
                }
            }
        }
        edit(&conn, ID_COLUMNS_TAKE_INTEGERS);
        let names = |query: &str, repo: Option<i64>, env: Option<i64>, global: i64| {
            let found: Vec<String> = conn
                .prepare(query)
                .unwrap()
                .query_map(params![repo, env, global], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let set: BTreeSet<String> = found.iter().cloned().collect();
            assert_eq!(set.len(), found.len(), "a row twice in {query}");
            set
        };
        for repo in IDS {
            for env in IDS {
                for global in [0, 1] {
                    // SQL's equality: nothing equals NULL.
                    let is = |a: Option<i64>, b: Option<i64>| a.is_some() && a == b;
                    let expected: BTreeSet<String> = rows
                        .iter()
                        .filter(|(_, scope, r, e)| match scope {
                            1 => global == 1,
                            2 => is(*r, repo),
                            _ => is(*r, repo) && is(*e, env),
                        })
                        .map(|(name, ..)| name.clone())
                        .collect();
                    let ordered = names(ORDERED_CANDIDATES, repo, env, global);
                    let irregular = names(IRREGULAR_CANDIDATES, repo, env, global);
                    assert!(ordered.is_disjoint(&irregular));
                    assert_eq!(names(CANDIDATES, repo, env, global), expected);
                    let both: BTreeSet<String> = ordered.union(&irregular).cloned().collect();
                    assert_eq!(both, expected, "{repo:?} {env:?} {global}");
                }
            }
        }
    }
}
