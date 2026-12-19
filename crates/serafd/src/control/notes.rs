//! `VAR_NOTE_SHOW`, `VAR_NOTE_SET` and `VAR_NOTE_CLEAR` (ADR 0028).
//!
//! A note is not a secret, but it is kept out of every message and log: the only place it
//! leaves this file is the body of a `show` answer. A new note is checked here again with
//! [`Note::new`], whatever the client did. Every change is made as the container and audited by
//! the store (`variable.note`), without the text.

use seraf_auth::audit::Actor;
use seraf_core::{Note, VariableName};
use seraf_store::{NoteDone, NoteState, Store, StoreError, TargetName};

use super::protocol::{NoteAction, NoteBody, Response, Secret, Selector, Status, WireState};
use super::vars::{access_failure, describe_target, existing_target, fail, require_unsealed};
use crate::expiry::texts;

pub(super) fn handle(
    store: &Store,
    state: WireState,
    selector: &Selector,
    name: &VariableName,
    action: NoteAction,
) -> Result<Response, Response> {
    require_unsealed(store, state)?;
    // Checked before the store is asked, so a bad note is refused whatever else is wrong.
    let new = match &action {
        NoteAction::Set(text) => Some(checked(text, state)?),
        NoteAction::Show | NoteAction::Clear => None,
    };
    let target = existing_target(store, state, selector)?;
    let place = format!("{name} in {}", describe_target(&target));
    match (action, new) {
        (NoteAction::Show, _) => show(store, state, &target, name, &place),
        (_, Some(note)) => {
            let done = store.set_variable_note_as(&Actor::Container, &target, name, &note, None);
            finish(done, state, &target, name, (&place, true))
        }
        _ => {
            let done = store.clear_variable_note_as(&Actor::Container, &target, name, None);
            finish(done, state, &target, name, (&place, false))
        }
    }
}

/// The note as the rules make of it. Refusals are fixed texts and never hold the note.
fn checked(text: &Secret, state: WireState) -> Result<Note, Response> {
    crate::var::parse_note(text).map_err(|why| fail(Status::BadRequest, state, why))
}

fn show(
    store: &Store,
    state: WireState,
    target: &TargetName,
    name: &VariableName,
    place: &str,
) -> Result<Response, Response> {
    let found = store
        .variable_note(target, name)
        .map_err(|e| store_failure(&e, state))?
        .ok_or_else(|| missing(state, target, name))?;
    let (message, body) = match found.state {
        NoteState::None => (
            format!("{place} has no note: set one with `serafd var note set`"),
            NoteBody::None,
        ),
        NoteState::Text(text) => (String::new(), NoteBody::Text(text.as_str().to_owned())),
        NoteState::Damaged => (
            format!(
                "the note of {place} is damaged or was changed outside serafd, so it is not shown: replace it with `serafd var note set`, or remove it with `serafd var note clear`"
            ),
            NoteBody::Damaged,
        ),
    };
    Ok(Response::new(Status::Ok, state, message).with_secret_body(body.encode()))
}

fn finish(
    done: Result<seraf_store::NoteOutcome, seraf_store::AccessError>,
    state: WireState,
    target: &TargetName,
    name: &VariableName,
    (place, setting): (&str, bool),
) -> Result<Response, Response> {
    let outcome = done.map_err(|e| match e {
        seraf_store::AccessError::Store(StoreError::VariableNotFound) => {
            missing(state, target, name)
        }
        other => access_failure(&other, state, Some(name)),
    })?;
    let message = match outcome.done {
        NoteDone::Added => format!("note of {place} added"),
        NoteDone::Changed => format!("note of {place} changed"),
        NoteDone::Removed => format!("note of {place} removed"),
        NoteDone::Unchanged if setting => format!("{place} already has this note: nothing changed"),
        NoteDone::Unchanged => format!("{place} has no note: nothing changed"),
    };
    Ok(Response::new(Status::Ok, state, message))
}

fn missing(state: WireState, target: &TargetName, name: &VariableName) -> Response {
    fail(
        Status::NotFound,
        state,
        texts::no_such_variable(name.as_str(), &describe_target(target)),
    )
}

fn store_failure(err: &StoreError, state: WireState) -> Response {
    match err {
        StoreError::Sealed | StoreError::NotInitialized => {
            fail(Status::InvalidState, state, err.to_string())
        }
        _ => fail(Status::Error, state, err.to_string()),
    }
}
