//! The note of a variable (ADR 0028): optional text that every signed-in user of the admin UI
//! can read and no runner ever gets.
//!
//! **Storage.** Table `variable_notes`, one row per variable that ever had a note, and only this
//! file names it in SQL. The runner API never reads it. A note is sealed with the format of
//! ADR 0015 under its own context, [`note_context`], which starts with `lp8("variable-note")`
//! where a value's context starts with `lp8("variable")`, so neither can open as the other. It
//! binds the scope, the ids and the names, not the secured flag, a version, or the revision.
//!
//! **Revision.** Counts the changes of the note, from 1; 0 means no row. Clearing keeps the row
//! with no blob and raises the revision, so that "clear, then set" never returns to an old
//! number. It is plain data, used only to notice that a form is out of date.
//!
//! **What is not detected.** A note deleted in the database file, or an older note of the same
//! variable name and scope put back, is not noticed: the blob authenticates for its name, not
//! for its age. A note moved to another name, scope or repository, or swapped with a value
//! blob, does not authenticate and reads as damaged.
//!
//! **Changes** never write a value version and never touch `variables.updated_at`, which
//! runners receive. A change that changes nothing, such as the same text again, writes
//! nothing: no revision, no audit entry. The audit entry (`variable.note`) says added, changed
//! or removed, and whether the old note was damaged; never the text or its length.
//!
//! **Rekey** re-seals every note under the new master key. A note that does not decrypt stops
//! the rekey before anything is changed, like a value does.

use std::fmt;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use seraf_core::{EnvironmentName, Note, RepositorySlug, Scope, StoredNote, VariableName};
use zeroize::Zeroizing;

use crate::aad::put_lp8;
use crate::access::{AccessError, Mode};
use crate::audit::{self, Acting, AuditOutcome, action};
use crate::crypto::{MasterKey, open_value, reseal_value, seal_value};
use crate::error::StoreError;
use crate::rekey::{RekeyBlocker, scope_of};
use crate::store::{Store, checkpoint};
use crate::variables::{
    SeenVariable, Target, TargetName, find_target, flag_and_version, id_for_context,
    open_or_damaged, still_as_seen, verified_names,
};

const CONTEXT_LABEL: &[u8] = b"variable-note";

/// What a variable's note holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoteState {
    /// No note: never set, or cleared.
    None,
    /// The note.
    Text(StoredNote),
    /// A blob is stored, but it does not authenticate for this variable or is not text: it was
    /// damaged or changed outside serafd.
    Damaged,
}

/// The note of a variable, with the revision an outdated form is detected by.
#[derive(Clone, PartialEq, Eq)]
pub struct VariableNote {
    /// 0 if the variable never had a note, else the number of changes made to it.
    pub revision: u32,
    /// What it holds.
    pub state: NoteState,
}

/// Shows the revision and the kind, never the text.
impl fmt::Debug for VariableNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.state {
            NoteState::None => "none",
            NoteState::Text(_) => "text",
            NoteState::Damaged => "damaged",
        };
        write!(f, "VariableNote {{ revision: {}, {kind} }}", self.revision)
    }
}

/// What a write does with the note of the variable it changes.
#[derive(Clone, Copy, Debug)]
pub enum NoteChange<'a> {
    /// Leave the note alone.
    Keep,
    /// Make this the note. The same text again changes nothing.
    Set(&'a Note),
    /// Remove the note. A variable without one is left as it is.
    Clear,
}

/// What a note change did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteDone {
    /// Nothing was written.
    Unchanged,
    /// The variable had no note and now has one.
    Added,
    /// The note was replaced.
    Changed,
    /// The note was removed.
    Removed,
}

/// The result of a note change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteOutcome {
    /// What was done.
    pub done: NoteDone,
    /// Whether the note that was replaced or removed did not authenticate.
    pub was_damaged: bool,
}

impl NoteOutcome {
    const UNCHANGED: Self = Self {
        done: NoteDone::Unchanged,
        was_damaged: false,
    };

    /// Whether an old blob was overwritten or emptied: its ciphertext must not stay in the
    /// write-ahead log.
    pub(crate) const fn replaced(self) -> bool {
        matches!(self.done, NoteDone::Changed | NoteDone::Removed)
    }
}

/// What a note is bound to.
pub(crate) struct NoteContext<'a> {
    pub scope: Scope,
    /// Internal repository id; 0 if none.
    pub repository_id: u64,
    /// Internal environment id; 0 if none.
    pub environment_id: u64,
    /// Repository slug as stored; empty if none.
    pub repository_slug: &'a str,
    /// Environment name as stored; empty if none.
    pub environment_name: &'a str,
    pub name: &'a VariableName,
}

/// Context bytes of a note:
///
/// `lp8("variable-note") | scope (u8) | repository_id (u64) | environment_id (u64)
/// | lp8(repository_slug) | lp8(environment_name) | lp8(name)`
pub(crate) fn note_context(ctx: &NoteContext<'_>) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::with_capacity(36 + ctx.name.as_str().len());
    put_lp8(&mut out, CONTEXT_LABEL)?;
    out.push(crate::aad::scope_tag(ctx.scope));
    out.extend_from_slice(&ctx.repository_id.to_be_bytes());
    out.extend_from_slice(&ctx.environment_id.to_be_bytes());
    put_lp8(&mut out, ctx.repository_slug.as_bytes())?;
    put_lp8(&mut out, ctx.environment_name.as_bytes())?;
    put_lp8(&mut out, ctx.name.as_str().as_bytes())?;
    Ok(out)
}

/// The context of the note of `name` at `target`, whose names `verified_names` confirmed.
fn context_of(
    target: &Target,
    names: &crate::variables::Names,
    name: &VariableName,
) -> Result<Vec<u8>, StoreError> {
    note_context(&NoteContext {
        scope: target.scope(),
        repository_id: id_for_context(target.repository_id())?,
        environment_id: id_for_context(target.environment_id())?,
        repository_slug: &names.repository,
        environment_name: &names.environment,
        name,
    })
}

/// The stored row of a variable's note.
struct Stored {
    revision: u32,
    /// `None` once cleared.
    blob: Option<Vec<u8>>,
}

/// The stored row of variable `id`.
fn stored(conn: &Connection, id: i64) -> Result<Option<Stored>, StoreError> {
    let row: Option<(i64, Option<Vec<u8>>)> = conn
        .query_row(
            "SELECT revision, note_blob FROM variable_notes WHERE variable_id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.map(|(revision, blob)| {
        Ok(Stored {
            revision: u32::try_from(revision).map_err(|_| StoreError::Integrity)?,
            blob,
        })
    })
    .transpose()
}

/// The revision of the note of variable `id`: 0 without a row. Reads no blob.
pub(crate) fn revision(conn: &Connection, id: i64) -> Result<u32, StoreError> {
    let revision: Option<i64> = conn
        .query_row(
            "SELECT revision FROM variable_notes WHERE variable_id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    revision.map_or(Ok(0), |r| {
        u32::try_from(r).map_err(|_| StoreError::Integrity)
    })
}

/// What `blob` holds, opened under `ctx`. A blob that does not authenticate, or whose text is
/// not UTF-8, is [`NoteState::Damaged`].
fn open_text(
    mk: &MasterKey,
    ctx: &[u8],
    blob: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
    Ok(open_or_damaged(mk, ctx, blob)?.filter(|p| std::str::from_utf8(p).is_ok()))
}

/// Writes `change` for variable `name` at `target`, inside `tx`, and audits it as `actor` if
/// it changed anything. The caller commits, and truncates the log if the outcome
/// [`replaced`](NoteOutcome::replaced) a blob.
///
/// The old note is opened only to compare it with the new text, so that the same text writes
/// nothing; a damaged one is simply replaced.
pub(crate) fn apply(
    tx: &Transaction<'_>,
    mk: &MasterKey,
    (actor, suffix): (&str, &str),
    target: &Target,
    name: &VariableName,
    change: NoteChange<'_>,
) -> Result<NoteOutcome, StoreError> {
    let wanted = match change {
        NoteChange::Keep => return Ok(NoteOutcome::UNCHANGED),
        NoteChange::Set(note) => Some(note),
        NoteChange::Clear => None,
    };
    let (id, ..) = flag_and_version(tx, target, name)?.ok_or(StoreError::VariableNotFound)?;
    let names = verified_names(tx, target)?.ok_or(StoreError::Integrity)?;
    let ctx = context_of(target, &names, name)?;
    let Stored {
        revision: old_revision,
        blob,
    } = stored(tx, id)?.unwrap_or(Stored {
        revision: 0,
        blob: None,
    });
    let current = blob
        .as_deref()
        .map(|b| open_text(mk, &ctx, b))
        .transpose()?;
    let was_damaged = matches!(current, Some(None));
    let same = match (&current, wanted) {
        (Some(Some(old)), Some(note)) => old.as_slice() == note.as_str().as_bytes(),
        _ => false,
    };
    let done = match (wanted.is_some(), blob.is_some()) {
        (_, _) if same => return Ok(NoteOutcome::UNCHANGED),
        (true, false) => NoteDone::Added,
        (true, true) => NoteDone::Changed,
        (false, true) => NoteDone::Removed,
        (false, false) => return Ok(NoteOutcome::UNCHANGED),
    };
    let revision = old_revision.checked_add(1).ok_or(StoreError::Integrity)?;
    let sealed = wanted
        .map(|note| seal_value(mk, &ctx, note.as_str().as_bytes()))
        .transpose()?;
    tx.execute(
        "INSERT INTO variable_notes (variable_id, revision, note_blob) VALUES (?1, ?2, ?3) \
         ON CONFLICT (variable_id) DO UPDATE SET revision = excluded.revision, \
         note_blob = excluded.note_blob",
        params![id, revision, sealed],
    )?;
    let word = match done {
        NoteDone::Added => "added",
        NoteDone::Changed => "changed",
        _ => "removed",
    };
    let damaged = if was_damaged { "; was=damaged" } else { "" };
    audit::record_subject_as(
        tx,
        actor,
        action::VARIABLE_NOTE,
        AuditOutcome::Success,
        &format!("{} {name}; note={word}{damaged}{suffix}", target.describe()),
        &target.lifecycle_key(name).subject(),
    )?;
    Ok(NoteOutcome { done, was_damaged })
}

impl Store {
    /// The note of variable `name`, or `None` if there is no such variable. A variable without
    /// a note has revision 0 and [`NoteState::None`]; a blob that does not authenticate is
    /// [`NoteState::Damaged`], not an error. This is the only call that returns a note: it is
    /// in no type the runner API uses.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] / [`StoreError::NotInitialized`] unless unsealed, and
    /// [`StoreError::Integrity`] for a malformed stored row or names that do not match their
    /// ids.
    pub fn variable_note(
        &self,
        target: &TargetName,
        name: &VariableName,
    ) -> Result<Option<VariableNote>, StoreError> {
        self.with_unsealed(|mk, conn| {
            let Some(resolved) = find_target(conn, target)? else {
                return Ok(None);
            };
            let Some((id, ..)) = flag_and_version(conn, &resolved, name)? else {
                return Ok(None);
            };
            let Some(Stored { revision, blob }) = stored(conn, id)? else {
                return Ok(Some(VariableNote {
                    revision: 0,
                    state: NoteState::None,
                }));
            };
            let state = match blob {
                None => NoteState::None,
                Some(blob) => {
                    let names = verified_names(conn, &resolved)?.ok_or(StoreError::Integrity)?;
                    let ctx = context_of(&resolved, &names, name)?;
                    match open_text(mk, &ctx, &blob)? {
                        Some(plain) => String::from_utf8(plain.to_vec())
                            .map_or(NoteState::Damaged, |t| NoteState::Text(StoredNote::new(t))),
                        None => NoteState::Damaged,
                    }
                }
            };
            Ok(Some(VariableNote { revision, state }))
        })
    }

    /// Makes `note` the note of variable `name`, as `actor`. Writes no value version, leaves
    /// the variable's `updated_at` alone, and works while the access data has failed its
    /// check. The same text again writes nothing.
    ///
    /// # Errors
    ///
    /// [`StoreError::VariableNotFound`] (inside [`AccessError::Store`]) if there is no such
    /// variable, [`StoreError::VariableChanged`] if `seen` is given and no longer holds, and
    /// the errors of [`Store::variable_note`]. Nothing is written after an error.
    pub fn set_variable_note_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        note: &Note,
        seen: Option<SeenVariable>,
    ) -> Result<NoteOutcome, AccessError> {
        let actor: Acting<'_> = actor.into();
        self.note_alone(&actor, target, name, NoteChange::Set(note), seen)
    }

    /// Removes the note of variable `name`, as `actor`; the revision still goes up. A variable
    /// without a note is left as it is.
    ///
    /// # Errors
    ///
    /// As [`Store::set_variable_note_as`].
    pub fn clear_variable_note_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        target: &TargetName,
        name: &VariableName,
        seen: Option<SeenVariable>,
    ) -> Result<NoteOutcome, AccessError> {
        let actor: Acting<'_> = actor.into();
        self.note_alone(&actor, target, name, NoteChange::Clear, seen)
    }

    /// Seals `text` as the note of variable `name` without the rules of [`Note`], as a database
    /// written by another version, or by hand, could hold it: for tests of the reading side
    /// only. The variable must exist.
    ///
    /// # Errors
    ///
    /// The errors of [`Store::variable_note`].
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_unchecked_note_for_tests(
        &self,
        target: &TargetName,
        name: &VariableName,
        text: &str,
    ) -> Result<(), StoreError> {
        self.with_unsealed(|mk, conn| {
            let resolved = find_target(conn, target)?.ok_or(StoreError::VariableNotFound)?;
            let (id, ..) =
                flag_and_version(conn, &resolved, name)?.ok_or(StoreError::VariableNotFound)?;
            let names = verified_names(conn, &resolved)?.ok_or(StoreError::Integrity)?;
            let sealed = seal_value(mk, &context_of(&resolved, &names, name)?, text.as_bytes())?;
            conn.execute(
                "INSERT INTO variable_notes (variable_id, revision, note_blob) VALUES (?1, 1, ?2) \
                 ON CONFLICT (variable_id) DO UPDATE SET revision = revision + 1, \
                 note_blob = excluded.note_blob",
                params![id, sealed],
            )?;
            Ok(())
        })
    }

    fn note_alone(
        &self,
        actor: &Acting<'_>,
        target: &TargetName,
        name: &VariableName,
        change: NoteChange<'_>,
        seen: Option<SeenVariable>,
    ) -> Result<NoteOutcome, AccessError> {
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            let key = target.lifecycle_key(name);
            let current = self.current_lifecycle(&key);
            // No lifecycle change is asked for, so the access data need not be verified.
            let (outcome, ..) = self.with_lifecycle(
                mk,
                conn,
                (&actor, &suffix),
                &key,
                Mode::Update,
                None,
                |tx| {
                    if let Some(seen) = seen {
                        still_as_seen(tx, target, name, seen, current)?;
                    }
                    let resolved = find_target(tx, target)?.ok_or(StoreError::VariableNotFound)?;
                    apply(tx, mk, (&actor, &suffix), &resolved, name, change)
                },
            )?;
            if outcome.replaced() {
                checkpoint(conn);
            }
            Ok(outcome)
        })
    }
}

// ---- rekey ----

/// One stored note, with the text that names it.
struct NoteRow {
    variable_id: i64,
    blob: Vec<u8>,
    /// `None` when the stored columns do not form a valid context.
    context: Option<Vec<u8>>,
    description: String,
    /// The command that removes the note; `None` when the stored names are not valid.
    clear: Option<String>,
}

impl NoteRow {
    fn blocker(&self) -> RekeyBlocker {
        RekeyBlocker::Note {
            description: self.description.clone(),
            clear: self.clear.clone(),
        }
    }
}

/// Every stored note with a blob, and the context its columns give. Cleared notes have
/// nothing to re-seal. A note whose variable is gone, which only an edit of the file can leave,
/// is listed without a context, so that it blocks the rekey.
fn note_rows(conn: &Connection) -> Result<Vec<NoteRow>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT n.variable_id, n.note_blob, COALESCE(v.scope, 0), v.repository_id, \
                v.environment_id, COALESCE(v.name, ''), r.slug, e.name \
         FROM variable_notes n \
         LEFT JOIN variables v ON v.id = n.variable_id \
         LEFT JOIN repositories r ON r.id = v.repository_id \
         LEFT JOIN environments e ON e.id = v.environment_id \
         WHERE n.note_blob IS NOT NULL ORDER BY n.variable_id",
    )?;
    let raw = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get_ref(1)?.as_blob()?.to_vec(),
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })?
        .collect::<Result<Vec<RawNote>, _>>()?;
    Ok(raw.into_iter().map(note_row).collect())
}

/// A stored note and what names it: the variable id, the blob, the scope tag, the repository and
/// environment ids, the variable name, the repository slug and the environment name.
type RawNote = (
    i64,
    Vec<u8>,
    i64,
    Option<i64>,
    Option<i64>,
    String,
    Option<String>,
    Option<String>,
);

fn note_row(
    (variable_id, blob, scope_tag, repository_id, environment_id, name, slug, env_name): RawNote,
) -> NoteRow {
    let scope = scope_of(scope_tag);
    let slug_text = slug.unwrap_or_default();
    let env_text = env_name.unwrap_or_default();
    // Names read from the database are untrusted: only names that parse are printed as they
    // are and put in a command.
    let valid = VariableName::new(&name).is_ok()
        && match scope {
            Some(Scope::Global) => true,
            Some(Scope::Repository) => RepositorySlug::new(&slug_text).is_ok(),
            Some(Scope::Environment) => {
                RepositorySlug::new(&slug_text).is_ok() && EnvironmentName::new(&env_text).is_ok()
            }
            None => false,
        };
    let (description, clear) = if valid {
        let (place, flags) = match scope {
            Some(Scope::Repository) => (
                format!("repository {slug_text}"),
                format!("--repo {slug_text}"),
            ),
            Some(Scope::Environment) => (
                format!("environment {env_text} of repository {slug_text}"),
                format!("--repo {slug_text} --env {env_text}"),
            ),
            _ => ("global".to_owned(), "--global".to_owned()),
        };
        (
            format!("{name} ({place})"),
            Some(format!("serafd var note clear {flags} {name}")),
        )
    } else {
        (
            format!(
                "{name:?} (scope {scope_tag}, repository {slug_text:?}, environment {env_text:?})"
            ),
            None,
        )
    };
    let context = (|| {
        note_context(&NoteContext {
            scope: scope?,
            repository_id: u64::try_from(repository_id.unwrap_or(0)).ok()?,
            environment_id: u64::try_from(environment_id.unwrap_or(0)).ok()?,
            repository_slug: &slug_text,
            environment_name: &env_text,
            name: &VariableName::new(&name).ok()?,
        })
        .ok()
    })();
    NoteRow {
        variable_id,
        blob,
        context,
        description,
        clear,
    }
}

/// Decrypts every stored note under `mk` and throws the plaintext away. Returns how many there
/// are and which do not decrypt.
pub(crate) fn check_notes(
    conn: &Connection,
    mk: &MasterKey,
) -> Result<(u32, Vec<RekeyBlocker>), StoreError> {
    let mut count = 0_u32;
    let mut blockers = Vec::new();
    for row in note_rows(conn)? {
        let ok = row
            .context
            .as_ref()
            .is_some_and(|ctx| open_value(mk, ctx, &row.blob).is_ok());
        if ok {
            count = count.checked_add(1).ok_or(StoreError::Integrity)?;
        } else {
            blockers.push(row.blocker());
        }
    }
    Ok((count, blockers))
}

/// Re-seals every stored note from `old` to `new`, each under a fresh data key. A note that does
/// not decrypt stops the rekey with [`StoreError::RekeyRefused`]; the caller's transaction then
/// rolls back. Revisions are not changed: no form is out of date because of a rekey.
pub(crate) fn reencrypt_notes(
    tx: &Transaction<'_>,
    old: &MasterKey,
    new: &MasterKey,
) -> Result<u32, StoreError> {
    let mut done = 0_u32;
    for row in note_rows(tx)? {
        let Some(context) = &row.context else {
            return Err(StoreError::RekeyRefused(row.blocker()));
        };
        let fresh = match reseal_value(old, new, context, &row.blob) {
            Ok(fresh) => fresh,
            Err(StoreError::Random) => return Err(StoreError::Random),
            Err(_) => return Err(StoreError::RekeyRefused(row.blocker())),
        };
        let changed = tx.execute(
            "UPDATE variable_notes SET note_blob = ?1 WHERE variable_id = ?2",
            params![fresh, row.variable_id],
        )?;
        if changed != 1 {
            return Err(StoreError::Integrity);
        }
        done = done.checked_add(1).ok_or(StoreError::Integrity)?;
    }
    Ok(done)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_context_bytes_are_exact() {
        let name = VariableName::new("DB_PASSWORD").unwrap();
        let ctx = note_context(&NoteContext {
            scope: Scope::Environment,
            repository_id: 0x0102_0304_0506_0708,
            environment_id: 0x1112_1314_1516_1718,
            repository_slug: "acme/api",
            environment_name: "production",
            name: &name,
        })
        .unwrap();
        let mut expected = vec![13];
        expected.extend_from_slice(b"variable-note");
        expected.push(3);
        expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        expected.extend_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
        expected.push(8);
        expected.extend_from_slice(b"acme/api");
        expected.push(10);
        expected.extend_from_slice(b"production");
        expected.push(11);
        expected.extend_from_slice(b"DB_PASSWORD");
        assert_eq!(ctx, expected);
    }

    #[test]
    fn debug_shows_the_kind_and_never_the_text() {
        let note = VariableNote {
            revision: 3,
            state: NoteState::Text(StoredNote::new("marker text".into())),
        };
        assert_eq!(format!("{note:?}"), "VariableNote { revision: 3, text }");
        assert!(
            !format!("{:?}", NoteState::Text(StoredNote::new("marker".into()))).contains("marker")
        );
    }
}
