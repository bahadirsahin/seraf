//! The UI's view of the variable store. No method returns a secured value.

use crate::runners::UiActor;
use seraf_core::{
    EnvironmentName, FileName, Note, RepositorySlug, SecretValue, StoredNote, ValueFormat,
    VariableName, Warnings,
};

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

/// The reminder presets, in days before the expiry, longest first (ADR 0024).
pub const REMINDER_DAYS: [u32; 5] = [30, 14, 7, 3, 1];

/// Why a variable is not served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithheldNow {
    /// Switched off. Wins over expired.
    Disabled,
    /// `now >= expires_at`; the time is the expiry, Unix seconds.
    Expired(i64),
    /// The access data failed its integrity check: the state cannot be told, and runners are
    /// refused until it is checked.
    Unknown,
}

/// The lifecycle of one variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleView {
    /// Switched on.
    pub enabled: bool,
    /// When it expires, Unix seconds (UTC).
    pub expires_at: Option<i64>,
    /// The reminders, in days before the expiry, longest first.
    pub reminders: Vec<u32>,
    /// When the lifecycle was last written, Unix seconds; `None` for the default state.
    pub set_at: Option<i64>,
    /// False while the access data fails its integrity check: the other fields then mean
    /// nothing and must not be shown or acted on.
    pub known: bool,
}

impl LifecycleView {
    /// Enabled, no expiry, no reminders.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            enabled: true,
            expires_at: None,
            reminders: Vec::new(),
            set_at: None,
            known: true,
        }
    }

    /// The state of a variable whose lifecycle cannot be read.
    #[must_use]
    pub const fn unknown() -> Self {
        Self {
            enabled: false,
            expires_at: None,
            reminders: Vec::new(),
            set_at: None,
            known: false,
        }
    }

    /// Why the variable is withheld at `now`, or `None` if it is served.
    #[must_use]
    pub fn withheld(&self, now: i64) -> Option<WithheldNow> {
        if !self.known {
            return Some(WithheldNow::Unknown);
        }
        if !self.enabled {
            return Some(WithheldNow::Disabled);
        }
        self.expires_at
            .filter(|at| now >= *at)
            .map(WithheldNow::Expired)
    }
}

impl Default for LifecycleView {
    fn default() -> Self {
        Self::new()
    }
}

/// What to do with the expiry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExpiryChoice {
    /// Leave it as it is.
    #[default]
    Keep,
    /// No expiry.
    Never,
    /// 30, 90 or 365 days from now.
    Days(u32),
    /// This time, Unix seconds.
    At(i64),
}

/// What a save does with the note of a variable (ADR 0028).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum NoteEdit {
    /// Leave it as it is.
    #[default]
    Keep,
    /// Make this the note. The same text again changes nothing.
    Set(Note),
    /// Remove it.
    Clear,
}

/// What a variable's note holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoteState {
    /// No note: never set, or cleared.
    None,
    /// The note.
    Text(StoredNote),
    /// A note is stored but does not authenticate or is not text: it was damaged or changed
    /// outside serafd.
    Damaged,
}

/// The note of a variable with the revision an outdated form is detected by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariableNote {
    /// 0 if the variable never had a note, else the number of changes made to it.
    pub revision: u32,
    /// What it holds.
    pub state: NoteState,
}

/// A change to the details of a variable: its lifecycle and its note. The default changes
/// nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LifecycleEdit {
    /// Switch on or off.
    pub enabled: Option<bool>,
    /// The expiry.
    pub expiry: ExpiryChoice,
    /// The reminders; `None` keeps them (or picks the default for a first expiry).
    pub reminders: Option<Vec<u32>>,
    /// The note. A note-only change works while the access data fails its check, and writes
    /// no value version.
    pub note: NoteEdit,
}

impl LifecycleEdit {
    /// Whether it asks for nothing in the lifecycle. The note is not part of this.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none() && self.expiry == ExpiryChoice::Keep && self.reminders.is_none()
    }
}

/// What a lifecycle change did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleResult {
    /// Why runners get "not found" now; `Expired` after enabling an expired variable is the
    /// cue to say that a new expiry is needed.
    pub withheld: Option<WithheldNow>,
}

/// One existing variable with its lifecycle, for the counts and the state filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverviewItem {
    /// Where it lives.
    pub target: TargetRef,
    /// Its name.
    pub name: VariableName,
    /// Its lifecycle.
    pub lifecycle: LifecycleView,
}

/// One audit entry about a variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// Unix seconds.
    pub at: i64,
    /// The actor as written (`user:ada`, `container`, `system`, `identity:ci`).
    pub actor: String,
    /// The action, such as `variable.disable`.
    pub action: String,
    /// The audit detail: never a value.
    pub detail: String,
}

/// What became of a due reminder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeOutcome {
    /// Sent: the log line, and the webhook when there is one.
    Sent,
    /// Not sent: already past when the expiry was set.
    Past,
    /// Not sent: a newer one covered it.
    Missed,
    /// Not sent: the variable was disabled.
    Disabled,
}

/// Where the webhook delivery of a notice stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeDelivery {
    /// Nothing to deliver: no webhook, or the notice was not sent.
    None,
    /// Waiting for the webhook, or for a retry.
    Pending,
    /// The receiver accepted it.
    Delivered,
    /// Given up after the last attempt.
    Failed,
    /// A newer notice ended the retries.
    Superseded,
}

/// One recorded notice of a variable, as the scheduler keeps it: no value, no URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeView {
    /// The expiry the notice is about, Unix seconds.
    pub expires_at: i64,
    /// Days before the expiry; `0` for the expiry notice itself.
    pub days: u32,
    /// What became of it.
    pub outcome: NoticeOutcome,
    /// Where its webhook delivery stands.
    pub delivery: NoticeDelivery,
    /// Delivery attempts so far.
    pub attempts: u32,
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
    /// First write at this scope, Unix seconds.
    pub created_at: i64,
    /// The format of the newest version.
    pub format: ValueFormat,
    /// The file name of a File, if it has one.
    pub file_name: Option<FileName>,
    /// The size of the content in bytes. `None` for a secured Text value: a password's length
    /// helps guessing, so an adapter never hands it over.
    pub size_bytes: Option<u64>,
    /// The number of lines. `None` for a secured Text value (as `size_bytes`), and for a file
    /// that is not text.
    pub line_count: Option<u32>,
    /// The value of a plain Text or Multiline variable. Always `None` when `secured` is true,
    /// and for a File: the content of a file is never shown.
    pub plain_value: Option<SecretValue>,
    /// The stored value is damaged, so `plain_value` is `None`. A secured value or a file is
    /// never read, so this tells only of one that is too short to be a value.
    pub damaged: bool,
    /// No stored version of this plain variable is intact: nothing shows that it was not
    /// secured, so its value cannot be replaced.
    pub no_intact_version: bool,
    /// Enabled, expiry and reminders.
    pub lifecycle: LifecycleView,
}

/// The state of a variable a change was made for: its version, when it was created, which
/// tells it from one deleted and created again, and its lifetime, which has no version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenVariable {
    /// The current version.
    pub version: u32,
    /// When it was created, Unix seconds.
    pub created_at: i64,
    /// Its lifetime; `None` while the access data fails its check.
    pub lifetime: Option<SeenLifetime>,
    /// The revision of its note: 0 if it never had one. Any other revision is a change.
    pub note_revision: u32,
}

/// The lifetime part of [`SeenVariable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenLifetime {
    /// Switched on.
    pub enabled: bool,
    /// When it expires, Unix seconds (UTC).
    pub expires_at: Option<i64>,
    /// The reminders, in days before the expiry, longest first.
    pub reminders: Vec<u32>,
}

impl SeenLifetime {
    /// The lifetime as `l` shows it, or `None` if it is not known.
    #[must_use]
    pub fn of(l: &LifecycleView) -> Option<Self> {
        l.known.then(|| Self {
            enabled: l.enabled,
            expires_at: l.expires_at,
            reminders: l.reminders.clone(),
        })
    }
}

/// What must hold for a save to happen. The store checks it in one step with the write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveWhen {
    /// Whatever is stored.
    Always,
    /// There is no such variable, else [`VarStoreError::Exists`].
    New,
    /// The variable is still as seen, else [`VarStoreError::Changed`], or
    /// [`VarStoreError::NotFound`] if it is gone.
    Same(SeenVariable),
}

/// What a save does with the value (ADR 0026).
#[derive(Debug, Clone, Copy)]
pub enum ValueEdit<'a> {
    /// Keep the current value and format (the variable must exist).
    Keep,
    /// Write the current content again under the other format. Only between Text and
    /// Multiline; the store refuses the rest.
    Switch(ValueFormat),
    /// A new value. Its format rules are enforced by the store.
    New {
        /// The value as entered; for a File, its base64 text.
        value: &'a SecretValue,
        /// The format it is stored in.
        format: ValueFormat,
        /// The file name of a File.
        file_name: Option<&'a FileName>,
    },
}

impl<'a> ValueEdit<'a> {
    /// A new Text value.
    #[must_use]
    pub const fn text(value: &'a SecretValue) -> Self {
        Self::New {
            value,
            format: ValueFormat::Text,
            file_name: None,
        }
    }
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
    /// Why runners get "not found" for it now, if they do.
    pub withheld: Option<WithheldNow>,
    /// The warnings of the checks on what was written (Multiline only). Never content.
    pub warnings: Warnings,
}

/// Why the store refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VarStoreError {
    /// The store is sealed.
    #[error("the store is sealed")]
    Sealed,
    /// No such variable, repository or environment.
    #[error("not found")]
    NotFound,
    /// A variable to create exists already.
    #[error("the variable exists already")]
    Exists,
    /// The variable is no longer as it was seen.
    #[error("the variable was changed in the meantime")]
    Changed,
    /// A secured variable cannot be made plain.
    #[error("a secured variable cannot be made plain")]
    CannotUnsecure,
    /// The request is not valid.
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// A lifecycle change was refused. The message says what to choose instead.
    #[error("{0}")]
    Refused(String),
    /// The value, file name or format change broke a rule of ADR 0026. The message is the
    /// approved text and has no content in it.
    #[error("{0}")]
    Value(String),
    /// A stored version of the variable is damaged, so that it cannot be made secured.
    #[error("a stored version is damaged")]
    VersionDamaged,
    /// No stored version of the variable is intact, so its value cannot be replaced.
    #[error("no stored version is intact")]
    NoIntactVersion,
    /// The access data failed its integrity check: lifecycle changes are refused.
    #[error("the access data failed its integrity check")]
    AccessCheck,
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
    /// Whether the access data passes its integrity check, so that lifecycles can be trusted.
    /// While it does not, lists and overviews carry [`LifecycleView::unknown`]. A request asks
    /// once; an implementation logs the failure here and nowhere else.
    fn access_verified(&self) -> bool {
        true
    }
    /// Repositories and their environments.
    fn targets(&self) -> Result<Vec<RepositoryEntry>, VarStoreError>;
    /// The variables of one target, sorted by name. Secured values are never included. A
    /// damaged value does not fail the list: its row says so and carries nothing of it.
    fn list(&self, t: &TargetRef) -> Result<Vec<VariableRow>, VarStoreError>;
    /// The value that version `version` of a plain Text or Multiline variable held, to tell
    /// whether a form opened at that version changed it. `None` if the variable is secured now,
    /// if that version was a File, and if there is no such variable or version.
    /// `None` also for a damaged value.
    fn plain_value_at(
        &self,
        t: &TargetRef,
        name: &VariableName,
        version: u32,
    ) -> Result<Option<SecretValue>, VarStoreError>;
    /// Every existing variable with its lifecycle (no values), for the state counts and
    /// filters. Sorted by target and name.
    fn overview(&self) -> Result<Vec<OverviewItem>, VarStoreError>;
    /// The note of one variable, or `None` if there is no such variable. This is the only call
    /// that returns a note: it is in no row and no list. A damaged note is a state, not an
    /// error.
    fn note(
        &self,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<Option<VariableNote>, VarStoreError>;
    /// The state of one variable, to name it in a later change, or `None` if there is none. It
    /// reads no value, no note and no other variable: it also works for one whose value is
    /// damaged.
    fn look(
        &self,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<Option<SeenVariable>, VarStoreError>;
    /// Saves a variable `when` its condition holds, checked in one step with the write. The
    /// value says what happens to it: keep it, switch its format, or a new one (a new one is the
    /// only way to create a variable). `edit` changes the lifecycle and the note in the same
    /// transaction. The
    /// change and its audit entries are written together, with `who`.
    fn save(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        value: (ValueEdit<'_>, SecuredChoice),
        edit: &LifecycleEdit,
        when: SaveWhen,
    ) -> Result<SetResult, VarStoreError>;
    /// Changes the lifecycle and the note of an existing variable: no new value version. With
    /// `seen`, only if the variable is still that one, else [`VarStoreError::Changed`]. A
    /// change of the note alone works while the access data fails its check.
    fn set_lifecycle_seen(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        edit: &LifecycleEdit,
        seen: Option<SeenVariable>,
    ) -> Result<LifecycleResult, VarStoreError>;
    /// Deletes a variable that is still as `seen`, else [`VarStoreError::Changed`]. False if
    /// there was none.
    fn delete_seen(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        seen: Option<SeenVariable>,
    ) -> Result<bool, VarStoreError>;
    /// [`VariableStore::save`], whatever is stored.
    ///
    /// # Errors
    ///
    /// As [`VariableStore::save`].
    fn set(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        value: ValueEdit<'_>,
        choice: SecuredChoice,
        edit: &LifecycleEdit,
    ) -> Result<SetResult, VarStoreError> {
        self.save(who, t, name, (value, choice), edit, SaveWhen::Always)
    }
    /// [`VariableStore::set_lifecycle_seen`], whatever its version is.
    ///
    /// # Errors
    ///
    /// As [`VariableStore::set_lifecycle_seen`].
    fn set_lifecycle(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        edit: &LifecycleEdit,
    ) -> Result<LifecycleResult, VarStoreError> {
        self.set_lifecycle_seen(who, t, name, edit, None)
    }
    /// [`VariableStore::delete_seen`], whatever its version is.
    ///
    /// # Errors
    ///
    /// As [`VariableStore::delete_seen`].
    fn delete(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<bool, VarStoreError> {
        self.delete_seen(who, t, name, None)
    }
    /// The audit entries about one variable, newest first, at most `limit`. Never values.
    /// The caller decides who may see them.
    fn history(
        &self,
        t: &TargetRef,
        name: &VariableName,
        limit: usize,
    ) -> Result<Vec<HistoryEntry>, VarStoreError>;
    /// The notices the scheduler recorded for one variable (reminders and the expiry notice,
    /// for every expiry it has rows for). No value and no URL. The caller checks
    /// [`VariableStore::access_verified`] first and shows nothing when it fails.
    fn notices(&self, t: &TargetRef, name: &VariableName)
    -> Result<Vec<NoticeView>, VarStoreError>;
}

#[cfg(any(test, feature = "test-util"))]
pub use memory::MemoryVariables;

#[cfg(any(test, feature = "test-util"))]
mod memory {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use seraf_core::{FormatChangeError, check_new_value, has_line_break, inspect_kept};

    use super::{
        ExpiryChoice, FileName, HistoryEntry, LifecycleEdit, LifecycleResult, LifecycleView,
        NoteEdit, NoteState, NoticeView, OverviewItem, REMINDER_DAYS, RepositoryEntry, SaveWhen,
        SecretValue, SecuredChoice, SeenLifetime, SeenVariable, SetResult, StoreStatus, TargetRef,
        UiActor, ValueEdit, ValueFormat, VarStoreError, VariableName, VariableNote, VariableRow,
        VariableStore, Warnings,
    };

    /// The note of one stored variable, as the store keeps it.
    #[derive(Default)]
    struct StoredNoteSlot {
        /// Changes made to it; 0 if it never had one.
        revision: u32,
        text: Option<String>,
        /// A blob is stored, but it does not authenticate.
        damaged: bool,
    }

    impl StoredNoteSlot {
        /// Applies `edit`, as the store does: the same text again writes nothing. Returns the
        /// audit word and whether the old note was damaged.
        fn change(&mut self, edit: &NoteEdit) -> Option<(&'static str, bool)> {
            let had = self.text.is_some() || self.damaged;
            let was_damaged = self.damaged;
            let (word, new) = match edit {
                NoteEdit::Keep => return None,
                NoteEdit::Set(n) if !self.damaged && self.text.as_deref() == Some(n.as_str()) => {
                    return None;
                }
                NoteEdit::Set(n) => (
                    if had { "changed" } else { "added" },
                    Some(n.as_str().to_owned()),
                ),
                NoteEdit::Clear if !had => return None,
                NoteEdit::Clear => ("removed", None),
            };
            self.revision += 1;
            self.text = new;
            self.damaged = false;
            Some((word, was_damaged))
        }
    }

    struct Stored {
        target: TargetRef,
        /// The text, or for a File its base64.
        value: String,
        format: ValueFormat,
        file_name: Option<FileName>,
        size_bytes: u64,
        line_count: Option<u32>,
        secured: bool,
        version: u32,
        /// The text and format of every version, the first one first.
        versions: Vec<(String, ValueFormat)>,
        /// The versions whose value is damaged.
        damaged: Vec<u32>,
        created_at: i64,
        updated_at: i64,
        lifecycle: LifecycleView,
        note: StoredNoteSlot,
    }

    impl Stored {
        /// A plain variable of which every version is damaged.
        fn no_intact(&self) -> bool {
            !self.secured && (1..=self.version).all(|v| self.damaged.contains(&v))
        }
    }

    /// What a [`ValueEdit`] leaves stored, worked out by the rules of `seraf_core`.
    struct Content {
        /// `None` keeps the stored text as it is.
        value: Option<String>,
        format: ValueFormat,
        file_name: Option<FileName>,
        size_bytes: u64,
        line_count: Option<u32>,
        warnings: Warnings,
    }

    fn value_error(e: &impl std::fmt::Display) -> VarStoreError {
        VarStoreError::Value(e.to_string())
    }

    /// The rules of ADR 0026 for a change of value, as the store applies them.
    fn content_of(old: Option<&Stored>, edit: ValueEdit<'_>) -> Result<Content, VarStoreError> {
        match edit {
            ValueEdit::New {
                value,
                format,
                file_name,
            } => {
                let raw = value.expose_secret();
                let checked =
                    check_new_value(format, raw, file_name).map_err(|e| value_error(&e))?;
                Ok(Content {
                    value: Some(checked.content(raw).to_owned()),
                    format,
                    file_name: file_name.cloned(),
                    size_bytes: u64::try_from(checked.content_len()).unwrap_or(u64::MAX),
                    line_count: checked.line_count(),
                    warnings: checked.warnings(),
                })
            }
            ValueEdit::Keep | ValueEdit::Switch(_) => {
                let old = old.ok_or(VarStoreError::NotFound)?;
                let format = match edit {
                    ValueEdit::Switch(to) => to,
                    _ => old.format,
                };
                let is_file = |f: ValueFormat| f == ValueFormat::File;
                if is_file(format) && !is_file(old.format) {
                    return Err(value_error(&FormatChangeError::ToFileNeedsValue));
                }
                if is_file(old.format) && !is_file(format) {
                    return Err(value_error(&FormatChangeError::FromFileNeedsValue));
                }
                // A Text value written before 0.4.0 keeps its format when it is only kept.
                if matches!(edit, ValueEdit::Switch(ValueFormat::Text))
                    && has_line_break(&old.value)
                {
                    return Err(value_error(&FormatChangeError::LineBreakInText));
                }
                let (line_count, warnings) = if is_file(format) {
                    (old.line_count, Warnings::NONE)
                } else {
                    let (lines, warnings) = inspect_kept(format, &old.value);
                    (Some(lines), warnings)
                };
                Ok(Content {
                    value: None,
                    format,
                    file_name: old.file_name.clone(),
                    size_bytes: old.size_bytes,
                    line_count,
                    warnings,
                })
            }
        }
    }

    struct Event {
        key: (String, String),
        entry: HistoryEntry,
    }

    /// Variables in memory, for tests. Records `(actor, action)` pairs.
    pub struct MemoryVariables {
        data: Mutex<BTreeMap<(String, String), Stored>>,
        repos: Mutex<Vec<RepositoryEntry>>,
        log: Mutex<Vec<(String, String)>>,
        details: Mutex<Vec<String>>,
        events: Mutex<Vec<Event>>,
        notices: Mutex<Vec<((String, String), NoticeView)>>,
        status: AtomicU8,
        now: Mutex<i64>,
        access_failed: std::sync::atomic::AtomicBool,
        list_stale: std::sync::atomic::AtomicBool,
        before_write: Mutex<Option<BeforeWrite>>,
        after_list: Mutex<Option<BeforeWrite>>,
        damaged: std::sync::atomic::AtomicBool,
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

    /// `2026-12-18 10:30`, like the store's `format_utc`.
    fn utc(secs: i64) -> String {
        crate::time::fmt_minute(secs)
    }

    /// The old and new state in words, as the store writes it into an audit entry.
    fn describe(l: &LifecycleView) -> String {
        let reminders = if l.reminders.is_empty() {
            "none".to_owned()
        } else {
            let days: Vec<String> = l.reminders.iter().map(ToString::to_string).collect();
            format!("{} days before", days.join(", "))
        };
        format!(
            "{}, expires {}, reminders {reminders}",
            if l.enabled { "enabled" } else { "disabled" },
            l.expires_at
                .map_or_else(|| "never".to_owned(), |t| format!("{} UTC", utc(t)))
        )
    }

    /// The rules of ADR 0024 for a change, as the store applies them.
    fn apply(
        edit: &LifecycleEdit,
        old: &LifecycleView,
        now: i64,
    ) -> Result<LifecycleView, VarStoreError> {
        let expires_at = match edit.expiry {
            ExpiryChoice::Keep => old.expires_at,
            ExpiryChoice::Never => None,
            ExpiryChoice::Days(d) => {
                if ![30, 90, 365].contains(&d) {
                    return Err(VarStoreError::Refused(format!(
                        "{d} days is not an expiry preset: choose 30, 90 or 365 days, or a date and time, or No expiry."
                    )));
                }
                Some(now.div_euclid(60) * 60 + i64::from(d) * 86_400)
            }
            ExpiryChoice::At(at) => {
                if old.expires_at != Some(at) {
                    if at <= now {
                        return Err(VarStoreError::Refused(format!(
                            "The expiry must be in the future. {} UTC has already passed (now: {} UTC). Choose a later date, or No expiry.",
                            utc(at),
                            utc(now)
                        )));
                    }
                    if at > now + 3650 * 86_400 {
                        return Err(VarStoreError::Refused(
                            "The expiry must be within 10 years. Choose an earlier date, or No expiry."
                                .to_owned(),
                        ));
                    }
                }
                Some(at)
            }
        };
        let reminders = match (&edit.reminders, expires_at) {
            (Some(r), None) if !r.is_empty() => {
                return Err(VarStoreError::Refused(
                    "Reminders need an expiry. Choose one above first.".to_owned(),
                ));
            }
            (_, None) => Vec::new(),
            (Some(r), Some(_)) => {
                let mut r = r.clone();
                r.sort_unstable_by(|a, b| b.cmp(a));
                r.dedup();
                if let Some(bad) = r.iter().find(|d| !REMINDER_DAYS.contains(d)) {
                    return Err(VarStoreError::Refused(format!(
                        "{bad} days is not a reminder: choose from 30, 14, 7, 3 and 1 days before the expiry."
                    )));
                }
                r
            }
            (None, Some(_)) if old.expires_at.is_none() => vec![30, 7, 1],
            (None, Some(_)) => old.reminders.clone(),
        };
        Ok(LifecycleView {
            enabled: edit.enabled.unwrap_or(old.enabled),
            expires_at,
            reminders,
            set_at: Some(now),
            known: true,
        })
    }

    impl MemoryVariables {
        /// An empty, unsealed store.
        #[must_use]
        pub fn new() -> Self {
            Self {
                data: Mutex::new(BTreeMap::new()),
                repos: Mutex::new(Vec::new()),
                log: Mutex::new(Vec::new()),
                details: Mutex::new(Vec::new()),
                events: Mutex::new(Vec::new()),
                notices: Mutex::new(Vec::new()),
                status: AtomicU8::new(2),
                now: Mutex::new(1_700_000_000),
                access_failed: std::sync::atomic::AtomicBool::new(false),
                list_stale: std::sync::atomic::AtomicBool::new(false),
                before_write: Mutex::new(None),
                after_list: Mutex::new(None),
                damaged: std::sync::atomic::AtomicBool::new(false),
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

        /// Makes creating, deleting and lifecycle changes fail as if the access data had
        /// failed its integrity check, and hides every lifecycle.
        pub fn set_access_failed(&self, failed: bool) {
            self.access_failed.store(failed, Ordering::SeqCst);
        }

        /// Makes every read of a value fail, as if a row in the scope were malformed.
        pub fn set_damaged(&self, damaged: bool) {
            self.damaged.store(damaged, Ordering::SeqCst);
        }

        /// Damages the stored value of one version of a global variable.
        ///
        /// # Panics
        ///
        /// If there is no such variable.
        pub fn damage_value(&self, name: &str, version: u32) {
            let key = (target_key(&TargetRef::Global), name.to_owned());
            let mut data = lock(&self.data);
            let Some(s) = data.get_mut(&key) else {
                panic!("no variable {name}");
            };
            s.damaged.push(version);
        }

        /// Damages the note of a global variable, as if its blob did not authenticate. A
        /// variable without a note gets a damaged one.
        ///
        /// # Panics
        ///
        /// If there is no such variable.
        pub fn damage_note(&self, name: &str) {
            let key = (target_key(&TargetRef::Global), name.to_owned());
            let mut data = lock(&self.data);
            let Some(s) = data.get_mut(&key) else {
                panic!("no variable {name}");
            };
            s.note.damaged = true;
            s.note.revision = s.note.revision.max(1);
        }

        /// Sets or removes the note of a global variable without a history entry or a log
        /// line, as the fixture of the browser checks needs it. The revision goes up, and a
        /// damaged note is replaced.
        ///
        /// # Panics
        ///
        /// If there is no such variable.
        pub fn put_note(&self, name: &str, text: Option<&str>) {
            let key = (target_key(&TargetRef::Global), name.to_owned());
            let mut data = lock(&self.data);
            let Some(s) = data.get_mut(&key) else {
                panic!("no variable {name}");
            };
            s.note.revision += 1;
            s.note.text = text.map(str::to_owned);
            s.note.damaged = false;
        }

        /// Forgets the history entries of one action, as if they were never written.
        pub fn forget_events(&self, action: &str) {
            lock(&self.events).retain(|e| e.entry.action != action);
        }

        /// Undoes every [`MemoryVariables::damage_value`].
        pub fn repair_values(&self) {
            for s in lock(&self.data).values_mut() {
                s.damaged.clear();
            }
        }

        /// Makes the next `list` find nothing, as one that ran before somebody else's write.
        pub fn set_list_stale(&self) {
            self.list_stale.store(true, Ordering::SeqCst);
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

        /// The request details (`peer=.. session=..`) given with each recorded change.
        #[must_use]
        pub fn details(&self) -> Vec<String> {
            lock(&self.details).clone()
        }

        /// Writes a history entry as the scheduler would, for tests of the variable page.
        pub fn add_event(
            &self,
            t: &TargetRef,
            name: &str,
            at: i64,
            actor: &str,
            action: &str,
            detail: &str,
        ) {
            lock(&self.events).push(Event {
                key: (target_key(t), name.to_owned()),
                entry: HistoryEntry {
                    at,
                    actor: actor.to_owned(),
                    action: action.to_owned(),
                    detail: detail.to_owned(),
                },
            });
        }

        /// Records a notice as the scheduler would, for tests of the variable page.
        pub fn add_notice(&self, t: &TargetRef, name: &str, notice: NoticeView) {
            lock(&self.notices).push(((target_key(t), name.to_owned()), notice));
        }

        /// The lifecycle as the UI may see it.
        fn shown(&self, l: &LifecycleView) -> LifecycleView {
            if self.access_failed.load(Ordering::SeqCst) {
                LifecycleView::unknown()
            } else {
                l.clone()
            }
        }

        /// Fails unless the stored variable is as `seen`.
        fn as_seen(
            &self,
            stored: Option<&Stored>,
            seen: &SeenVariable,
        ) -> Result<(), VarStoreError> {
            let s = stored.ok_or(VarStoreError::NotFound)?;
            if seen.lifetime == SeenLifetime::of(&self.shown(&s.lifecycle))
                && (s.version, s.created_at, s.note.revision)
                    == (seen.version, seen.created_at, seen.note_revision)
            {
                Ok(())
            } else {
                Err(VarStoreError::Changed)
            }
        }

        /// Forgets every history entry, as for a variable changed before the audit rows had a
        /// subject.
        pub fn clear_events(&self) {
            lock(&self.events).clear();
        }

        fn record(&self, who: &UiActor, key: &(String, String), action: &str, detail: &str) {
            let now = *lock(&self.now);
            lock(&self.log).push((who.actor.to_string(), action.to_owned()));
            lock(&self.details).push(format!(
                "uid={} session={}",
                who.peer_uid
                    .map_or_else(|| "none".to_owned(), |p| p.to_string()),
                who.session.as_deref().unwrap_or("none")
            ));
            self.add_event_key(key, now, &who.actor.to_string(), action, detail);
        }

        fn add_event_key(
            &self,
            key: &(String, String),
            at: i64,
            actor: &str,
            action: &str,
            detail: &str,
        ) {
            lock(&self.events).push(Event {
                key: key.clone(),
                entry: HistoryEntry {
                    at,
                    actor: actor.to_owned(),
                    action: action.to_owned(),
                    detail: detail.to_owned(),
                },
            });
        }

        fn record_note(&self, who: &UiActor, key: &(String, String), done: (&str, bool)) {
            let (word, was_damaged) = done;
            let damaged = if was_damaged { "; was=damaged" } else { "" };
            self.record(
                who,
                key,
                "variable.note",
                &format!("{} {}; note={word}{damaged}", key.0, key.1),
            );
        }

        fn record_lifecycle(
            &self,
            who: &UiActor,
            key: &(String, String),
            old: &LifecycleView,
            new: &LifecycleView,
        ) {
            if old.enabled != new.enabled {
                self.record(
                    who,
                    key,
                    if new.enabled {
                        "variable.enable"
                    } else {
                        "variable.disable"
                    },
                    &format!(
                        "{} expires={}",
                        if new.enabled { "enabled" } else { "disabled" },
                        new.expires_at
                            .map_or_else(|| "none".to_owned(), |t| t.to_string())
                    ),
                );
            }
            if old.expires_at != new.expires_at || old.reminders != new.reminders {
                self.record(
                    who,
                    key,
                    "variable.expiry",
                    &format!("{} -> {}", describe(old), describe(new)),
                );
            }
        }
    }

    type BeforeWrite = Box<dyn FnOnce(&MemoryVariables) + Send>;

    impl MemoryVariables {
        /// Runs `f` once, right before the next write: what somebody else does between the look
        /// and the write of a request, in a fixed order.
        pub fn before_next_write(&self, f: impl FnOnce(&Self) + Send + 'static) {
            *lock(&self.before_write) = Some(Box::new(f));
        }

        /// Runs `f` once, right after the next `list` has read: what somebody else does between
        /// two looks of one request.
        pub fn after_next_list(&self, f: impl FnOnce(&Self) + Send + 'static) {
            *lock(&self.after_list) = Some(Box::new(f));
        }

        fn run_before_write(&self) {
            let f = lock(&self.before_write).take();
            if let Some(f) = f {
                f(self);
            }
        }

        #[allow(clippy::too_many_lines)] // one save, step by step
        fn write(
            &self,
            who: &UiActor,
            t: &TargetRef,
            name: &VariableName,
            (value, choice): (ValueEdit<'_>, SecuredChoice),
            edit: &LifecycleEdit,
            when: &SaveWhen,
        ) -> Result<SetResult, VarStoreError> {
            let key = (target_key(t), name.as_str().to_owned());
            let now = *lock(&self.now);
            let mut data = lock(&self.data);
            match when {
                SaveWhen::New if data.contains_key(&key) => return Err(VarStoreError::Exists),
                SaveWhen::Always | SaveWhen::New => {}
                SaveWhen::Same(seen) => self.as_seen(data.get(&key), seen)?,
            }
            let want_secured = choice == SecuredChoice::Secured;
            let failed = self.access_failed.load(Ordering::SeqCst);
            let noted;
            let (result, old, new, created) = if let Some(s) = data.get_mut(&key) {
                if s.secured && !want_secured {
                    return Err(VarStoreError::CannotUnsecure);
                }
                if failed && !edit.is_empty() {
                    return Err(VarStoreError::AccessCheck);
                }
                let new = apply(edit, &s.lifecycle, now)?;
                // As the store: a kept value is read, and securing reads every version.
                if !matches!(value, ValueEdit::New { .. }) && s.damaged.contains(&s.version) {
                    return Err(VarStoreError::Unavailable);
                }
                if want_secured && !s.secured && !s.damaged.is_empty() {
                    return Err(VarStoreError::VersionDamaged);
                }
                if matches!(when, SaveWhen::Same(_)) && !want_secured && s.no_intact() {
                    return Err(VarStoreError::NoIntactVersion);
                }
                let content = content_of(Some(s), value)?;
                if let Some(v) = &content.value {
                    v.clone_into(&mut s.value);
                }
                s.format = content.format;
                s.file_name = content.file_name;
                s.size_bytes = content.size_bytes;
                s.line_count = content.line_count;
                s.secured = want_secured;
                s.version += 1;
                s.versions.push((s.value.clone(), s.format));
                s.updated_at = now;
                let old = std::mem::replace(&mut s.lifecycle, new.clone());
                noted = s.note.change(&edit.note);
                (
                    SetResult {
                        version: s.version,
                        created: false,
                        secured: s.secured,
                        withheld: new.withheld(now),
                        warnings: content.warnings,
                    },
                    old,
                    new,
                    false,
                )
            } else {
                let content = content_of(None, value)?;
                if failed {
                    return Err(VarStoreError::AccessCheck);
                }
                let new = apply(edit, &LifecycleView::new(), now)?;
                let value = content.value.unwrap_or_default();
                let mut note = StoredNoteSlot::default();
                noted = note.change(&edit.note);
                data.insert(
                    key.clone(),
                    Stored {
                        target: t.clone(),
                        versions: vec![(value.clone(), content.format)],
                        damaged: Vec::new(),
                        value,
                        format: content.format,
                        file_name: content.file_name,
                        size_bytes: content.size_bytes,
                        line_count: content.line_count,
                        secured: want_secured,
                        version: 1,
                        created_at: now,
                        updated_at: now,
                        lifecycle: new.clone(),
                        note,
                    },
                );
                (
                    SetResult {
                        version: 1,
                        created: true,
                        secured: want_secured,
                        withheld: new.withheld(now),
                        warnings: content.warnings,
                    },
                    LifecycleView::new(),
                    new,
                    true,
                )
            };
            drop(data);
            let _ = created;
            self.record(who, &key, "variable.set", "value");
            self.record_lifecycle(who, &key, &old, &new);
            if let Some(done) = noted {
                self.record_note(who, &key, done);
            }
            Ok(result)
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

        fn access_verified(&self) -> bool {
            !self.access_failed.load(Ordering::SeqCst)
        }

        fn targets(&self) -> Result<Vec<RepositoryEntry>, VarStoreError> {
            Ok(lock(&self.repos).clone())
        }

        fn list(&self, t: &TargetRef) -> Result<Vec<VariableRow>, VarStoreError> {
            if self.list_stale.swap(false, Ordering::SeqCst) {
                return Ok(Vec::new());
            }
            if self.damaged.load(Ordering::SeqCst) {
                return Err(VarStoreError::Unavailable);
            }
            let tk = target_key(t);
            let mut out = Vec::new();
            for ((k, name), s) in lock(&self.data).iter() {
                if *k != tk {
                    continue;
                }
                let name =
                    VariableName::new(name.clone()).map_err(|_| VarStoreError::Unavailable)?;
                let read = !s.secured && s.format != ValueFormat::File;
                // For a secured value or a file: as if cut short, which shows without reading.
                let damaged = s.damaged.contains(&s.version);
                let plain_value = if !read || damaged {
                    None
                } else {
                    Some(
                        SecretValue::new(s.value.clone())
                            .map_err(|_| VarStoreError::Unavailable)?,
                    )
                };
                // The size and line count of a secured Text value never leave this store.
                let counted = !(s.secured && s.format == ValueFormat::Text);
                out.push(VariableRow {
                    name,
                    secured: s.secured,
                    version: s.version,
                    updated_at: s.updated_at,
                    created_at: s.created_at,
                    format: s.format,
                    file_name: s.file_name.clone(),
                    size_bytes: (counted && !damaged).then_some(s.size_bytes),
                    line_count: s.line_count.filter(|_| counted),
                    plain_value,
                    damaged,
                    no_intact_version: s.no_intact(),
                    lifecycle: self.shown(&s.lifecycle),
                });
            }
            let f = lock(&self.after_list).take();
            if let Some(f) = f {
                f(self);
            }
            Ok(out)
        }

        fn look(
            &self,
            t: &TargetRef,
            name: &VariableName,
        ) -> Result<Option<SeenVariable>, VarStoreError> {
            let key = (target_key(t), name.as_str().to_owned());
            Ok(lock(&self.data).get(&key).map(|s| SeenVariable {
                version: s.version,
                created_at: s.created_at,
                lifetime: SeenLifetime::of(&self.shown(&s.lifecycle)),
                note_revision: s.note.revision,
            }))
        }

        fn note(
            &self,
            t: &TargetRef,
            name: &VariableName,
        ) -> Result<Option<VariableNote>, VarStoreError> {
            let key = (target_key(t), name.as_str().to_owned());
            Ok(lock(&self.data).get(&key).map(|s| VariableNote {
                revision: s.note.revision,
                state: match (&s.note.text, s.note.damaged) {
                    (_, true) => NoteState::Damaged,
                    (Some(t), false) => NoteState::Text(seraf_core::StoredNote::new(t.clone())),
                    (None, false) => NoteState::None,
                },
            }))
        }

        fn plain_value_at(
            &self,
            t: &TargetRef,
            name: &VariableName,
            version: u32,
        ) -> Result<Option<SecretValue>, VarStoreError> {
            let key = (target_key(t), name.as_str().to_owned());
            let data = lock(&self.data);
            let readable = |s: &&Stored| !s.secured && !s.damaged.contains(&version);
            let Some(s) = data.get(&key).filter(readable) else {
                return Ok(None);
            };
            let at = usize::try_from(version).ok().and_then(|v| v.checked_sub(1));
            at.and_then(|i| s.versions.get(i))
                .filter(|(_, format)| *format != ValueFormat::File)
                .map(|(v, _)| SecretValue::new(v.clone()))
                .transpose()
                .map_err(|_| VarStoreError::Unavailable)
        }

        fn overview(&self) -> Result<Vec<OverviewItem>, VarStoreError> {
            let mut out = Vec::new();
            for ((_, name), s) in lock(&self.data).iter() {
                out.push(OverviewItem {
                    target: s.target.clone(),
                    name: VariableName::new(name.clone())
                        .map_err(|_| VarStoreError::Unavailable)?,
                    lifecycle: self.shown(&s.lifecycle),
                });
            }
            Ok(out)
        }

        fn save(
            &self,
            who: &UiActor,
            t: &TargetRef,
            name: &VariableName,
            value: (ValueEdit<'_>, SecuredChoice),
            edit: &LifecycleEdit,
            when: SaveWhen,
        ) -> Result<SetResult, VarStoreError> {
            self.run_before_write();
            self.write(who, t, name, value, edit, &when)
        }

        fn set_lifecycle_seen(
            &self,
            who: &UiActor,
            t: &TargetRef,
            name: &VariableName,
            edit: &LifecycleEdit,
            seen: Option<SeenVariable>,
        ) -> Result<LifecycleResult, VarStoreError> {
            self.run_before_write();
            let key = (target_key(t), name.as_str().to_owned());
            let now = *lock(&self.now);
            // A change of the note alone works while the access data fails its check.
            let note_only = edit.is_empty() && edit.note != NoteEdit::Keep;
            if self.access_failed.load(Ordering::SeqCst) && !note_only {
                return Err(VarStoreError::AccessCheck);
            }
            let mut data = lock(&self.data);
            if let Some(seen) = &seen {
                self.as_seen(data.get(&key), seen)?;
            }
            let s = data.get_mut(&key).ok_or(VarStoreError::NotFound)?;
            let (old, new) = if note_only {
                (s.lifecycle.clone(), s.lifecycle.clone())
            } else {
                let new = apply(edit, &s.lifecycle, now)?;
                (std::mem::replace(&mut s.lifecycle, new.clone()), new)
            };
            let noted = s.note.change(&edit.note);
            drop(data);
            self.record_lifecycle(who, &key, &old, &new);
            if let Some(done) = noted {
                self.record_note(who, &key, done);
            }
            Ok(LifecycleResult {
                withheld: new.withheld(now),
            })
        }

        fn delete_seen(
            &self,
            who: &UiActor,
            t: &TargetRef,
            name: &VariableName,
            seen: Option<SeenVariable>,
        ) -> Result<bool, VarStoreError> {
            self.run_before_write();
            let key = (target_key(t), name.as_str().to_owned());
            if self.access_failed.load(Ordering::SeqCst) {
                return Err(VarStoreError::AccessCheck);
            }
            let mut data = lock(&self.data);
            if let (Some(seen), Some(s)) = (&seen, data.get(&key)) {
                self.as_seen(Some(s), seen)?;
            }
            let existed = data.remove(&key).is_some();
            drop(data);
            if existed {
                self.record(who, &key, "variable.delete", "deleted");
            }
            Ok(existed)
        }

        fn history(
            &self,
            t: &TargetRef,
            name: &VariableName,
            limit: usize,
        ) -> Result<Vec<HistoryEntry>, VarStoreError> {
            let key = (target_key(t), name.as_str().to_owned());
            let mut out: Vec<HistoryEntry> = lock(&self.events)
                .iter()
                .filter(|e| e.key == key)
                .map(|e| e.entry.clone())
                .collect();
            out.reverse();
            out.sort_by_key(|e| std::cmp::Reverse(e.at));
            out.truncate(limit);
            Ok(out)
        }

        fn notices(
            &self,
            t: &TargetRef,
            name: &VariableName,
        ) -> Result<Vec<NoticeView>, VarStoreError> {
            let key = (target_key(t), name.as_str().to_owned());
            Ok(lock(&self.notices)
                .iter()
                .filter(|(k, _)| *k == key)
                .map(|(_, n)| n.clone())
                .collect())
        }
    }
}
