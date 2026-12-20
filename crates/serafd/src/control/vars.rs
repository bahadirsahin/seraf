//! The variable requests: list, set, delete, expire and enable or disable.
//!
//! Values arrive only inside `VarSet` and are never echoed: no message and no
//! body contains one, and nothing here logs a request.
//!
//! Every write goes through the store's actor-aware lifecycle API as the container (ADR
//! 0024): the value, the switch, the expiry and the reminders commit together with their
//! audit entries. Expiry is judged by this daemon's clock only.

use std::collections::HashMap;

use seraf_auth::audit::Actor;
use seraf_core::{
    EnvironmentName, FileName, MAX_VALUE_LEN, RepositorySlug, SecretValue, ValueError, ValueFormat,
    ValueRuleError, VariableName, Warning, check_new_value, format_utc,
};
use seraf_store::{
    AccessError, ExpirySpec, Lifecycle, LifecycleChange, LifecycleError, LifecycleOutcome,
    ListedVariable, SealState, SecuredChoice, SetOutcome, Store, StoreError, Target, TargetName,
    ValueChange, Withheld,
};
use tracing::error;
use zeroize::Zeroizing;

use super::protocol::{
    MAX_BODY, Request, Response, Selector, SetSummary, Status, VarEntry, VarLifecycle, WireState,
    encode_list,
};
use crate::expiry::{self, texts};

/// Applies a variable request. Any other request is a bad request.
pub(crate) fn handle(store: &Store, req: Request) -> Response {
    let state = WireState::from(store.state());
    let outcome = match req {
        Request::VarList(selector) => list(store, state, &selector),
        Request::VarSet {
            target,
            name,
            secured,
            create,
            lifecycle,
            format,
            file_name,
            value,
        } => set(
            store,
            state,
            &target,
            &name,
            secured,
            create,
            &lifecycle,
            NewValue {
                format,
                file_name: file_name.as_deref(),
                bytes: value,
            },
        ),
        Request::VarDelete { target, name } => delete(store, state, &target, &name),
        Request::VarNote {
            target,
            name,
            action,
        } => super::notes::handle(store, state, &target, &name, action),
        Request::VarExpire {
            target,
            name,
            change,
        } => expire(store, state, &target, &name, &change),
        Request::VarEnable {
            target,
            name,
            enable,
        } => switch(store, state, &target, &name, enable),
        _ => Err(Response::new(
            Status::BadRequest,
            state,
            "not a variable request: use the `serafd` command of the same version as the daemon",
        )),
    };
    outcome.unwrap_or_else(|refusal| refusal)
}

type Reply = Result<Response, Response>;

pub(super) fn fail(status: Status, state: WireState, message: impl Into<String>) -> Response {
    Response::new(status, state, message)
}

/// The generic mapping of store errors to responses.
fn store_failure(err: &StoreError, state: WireState) -> Response {
    match err {
        StoreError::Sealed | StoreError::NotInitialized => {
            fail(Status::InvalidState, state, err.to_string())
        }
        // The value, the file name or the format is not acceptable: the text says what to change.
        StoreError::ValueRule(_) | StoreError::FileName(_) | StoreError::FormatChange(_) => {
            fail(Status::BadRequest, state, err.to_string())
        }
        _ => fail(Status::Error, state, err.to_string()),
    }
}

/// Refuses early unless the store is unsealed, so the answer does not depend on the request.
pub(super) fn require_unsealed(store: &Store, state: WireState) -> Result<(), Response> {
    match store.state() {
        SealState::Unsealed => Ok(()),
        SealState::Sealed => Err(store_failure(&StoreError::Sealed, state)),
        SealState::Uninitialized => Err(store_failure(&StoreError::NotInitialized, state)),
    }
}

fn missing_repository(state: WireState, slug: &RepositorySlug) -> Response {
    fail(
        Status::NotFound,
        state,
        format!(
            "repository '{slug}' does not exist: check the spelling (names are case-sensitive), or create it with `serafd var set --create`"
        ),
    )
}

fn missing_environment(state: WireState, slug: &RepositorySlug, env: &EnvironmentName) -> Response {
    fail(
        Status::NotFound,
        state,
        format!(
            "environment '{env}' does not exist in repository '{slug}': check the spelling (names are case-sensitive), or create it with `serafd var set --create`"
        ),
    )
}

/// Looks up the target of a request, creating a missing repository or environment if `create`.
fn resolve(
    store: &Store,
    state: WireState,
    selector: &Selector,
    create: bool,
) -> Result<Target, Response> {
    let err = |e: StoreError| store_failure(&e, state);
    match selector {
        Selector::Global => Ok(Target::Global),
        Selector::Repository(slug) => {
            let repo = if create {
                store.ensure_repository(slug).map_err(err)?
            } else {
                store
                    .find_repository(slug)
                    .map_err(err)?
                    .ok_or_else(|| missing_repository(state, slug))?
            };
            Ok(Target::Repository(repo))
        }
        Selector::Environment(slug, env) => {
            let repo = if create {
                store.ensure_repository(slug).map_err(err)?
            } else {
                store
                    .find_repository(slug)
                    .map_err(err)?
                    .ok_or_else(|| missing_repository(state, slug))?
            };
            let env = if create {
                store.ensure_environment(&repo, env).map_err(err)?
            } else {
                store
                    .find_environment(&repo, env)
                    .map_err(err)?
                    .ok_or_else(|| missing_environment(state, slug, env))?
            };
            Ok(Target::Environment(env))
        }
        Selector::All => Err(fail(
            Status::BadRequest,
            state,
            "a target is needed, not all variables: name one with --global, --repo or --env",
        )),
    }
}

/// The lifecycles the store keeps, by where a variable lives and its name.
type Lifecycles = HashMap<
    (
        Option<RepositorySlug>,
        Option<EnvironmentName>,
        VariableName,
    ),
    Lifecycle,
>;

fn entry(listed: &ListedVariable, lifecycles: Option<&Lifecycles>) -> VarEntry {
    let key = (
        listed.repository.clone(),
        listed.environment.clone(),
        listed.info.name.clone(),
    );
    VarEntry {
        repository: listed.repository.clone(),
        environment: listed.environment.clone(),
        name: listed.info.name.clone(),
        secured: listed.info.secured,
        version: listed.info.current_version,
        updated_at: listed.info.updated_at,
        format: listed.info.format,
        // The name and the size are those of a File only: the size of a Text or Multiline
        // value is never sent, secured or not.
        file_name: listed
            .info
            .file_name
            .clone()
            .filter(|_| listed.info.format == ValueFormat::File),
        file_size: listed
            .info
            .size_bytes
            .filter(|_| listed.info.format == ValueFormat::File),
        // No row means the default: enabled, no expiry. `None` is for an untrusted store.
        lifecycle: lifecycles.map(|all| {
            let lc = all.get(&key).copied().unwrap_or(Lifecycle::DEFAULT);
            VarLifecycle {
                enabled: lc.enabled,
                expires_at: lc.expires_at,
            }
        }),
    }
}

/// The lifecycle rows of the store. `None` while the access data failed its check: the
/// rows are not trusted then, and a listing says so instead of showing them.
fn load_lifecycles(store: &Store, state: WireState) -> Result<Option<Lifecycles>, Response> {
    match store.list_variable_lifecycles() {
        Ok(rows) => Ok(Some(
            rows.into_iter()
                .map(|r| ((r.repository, r.environment, r.name), r.lifecycle))
                .collect(),
        )),
        Err(AccessError::AccessIntegrity) => Ok(None),
        Err(e) => Err(access_failure(&e, state, None)),
    }
}

fn selected(selector: &Selector, listed: &ListedVariable) -> bool {
    match selector {
        Selector::All => true,
        Selector::Global => listed.repository.is_none(),
        Selector::Repository(slug) => listed.repository.as_ref() == Some(slug),
        Selector::Environment(slug, env) => {
            listed.repository.as_ref() == Some(slug) && listed.environment.as_ref() == Some(env)
        }
    }
}

fn list(store: &Store, state: WireState, selector: &Selector) -> Reply {
    require_unsealed(store, state)?;
    // A repository or environment that does not exist is an error, not an empty list.
    resolve_for_list(store, state, selector)?;
    let all = store
        .list_all_variables()
        .map_err(|e| store_failure(&e, state))?;
    let lifecycles = load_lifecycles(store, state)?;
    let entries: Vec<VarEntry> = all
        .iter()
        .filter(|l| selected(selector, l))
        .map(|l| entry(l, lifecycles.as_ref()))
        .collect();
    list_response(&entries, crate::ca::now_secs(), state, MAX_BODY)
}

/// The listing as a response. A body over `max_body` is an error, never a cut-off list.
fn list_response(entries: &[VarEntry], now: i64, state: WireState, max_body: usize) -> Reply {
    let body = encode_list(entries, now).map_err(|_| {
        fail(
            Status::Error,
            state,
            "cannot encode the listing: see the serafd log, then try again",
        )
    })?;
    if body.len() > max_body {
        return Err(fail(
            Status::Error,
            state,
            "too many variables to list: narrow it with --repo or --env",
        ));
    }
    let count = entries.len();
    let noun = if count == 1 { "variable" } else { "variables" };
    Ok(Response::new(Status::Ok, state, format!("{count} {noun}")).with_body(body))
}

fn resolve_for_list(store: &Store, state: WireState, selector: &Selector) -> Result<(), Response> {
    if matches!(selector, Selector::All | Selector::Global) {
        return Ok(());
    }
    resolve(store, state, selector, false).map(|_| ())
}

/// The scope of a request as the store's names, or `None` for "all", which no write accepts.
fn target_name(selector: &Selector) -> Option<TargetName> {
    match selector {
        Selector::All => None,
        Selector::Global => Some(TargetName::Global),
        Selector::Repository(r) => Some(TargetName::Repository(r.clone())),
        Selector::Environment(r, e) => Some(TargetName::Environment(r.clone(), e.clone())),
    }
}

fn no_target(state: WireState) -> Response {
    fail(
        Status::BadRequest,
        state,
        "a target is needed, not all variables: name one with --global, --repo or --env",
    )
}

/// The flag that means "no expiry" in the command a request came from, for the messages.
#[derive(Clone, Copy)]
enum Command {
    Set,
    Expire,
    /// `enable` and `disable`: they never touch the expiry.
    Switch,
}

impl Command {
    const fn never(self) -> &'static str {
        match self {
            Self::Set => "--expires never",
            Self::Expire => "--never",
            Self::Switch => "",
        }
    }
}

/// Words for a refused lifecycle change, in terms of the command that was run.
fn lifecycle_failure(err: &LifecycleError, state: WireState, command: Command) -> Response {
    let text = match err {
        // `enable` and `disable` never change the expiry, so they have no flag to suggest.
        LifecycleError::ExpiryInPast { .. } | LifecycleError::ExpiryTooFar
            if matches!(command, Command::Switch) =>
        {
            err.to_string()
        }
        LifecycleError::ExpiryInPast { at, now } => {
            texts::expiry_in_past(*at, *now, command.never())
        }
        LifecycleError::ExpiryTooFar => texts::expiry_too_far(command.never()),
        LifecycleError::BadPreset(d) => texts::bad_preset(*d),
        LifecycleError::BadReminder(d) => texts::bad_reminder(*d),
        LifecycleError::RemindersNeedExpiry => texts::REMINDERS_NEED_EXPIRY.to_owned(),
        // A refusal this version does not know: the store's own words say what to choose.
        other => other.to_string(),
    };
    fail(Status::BadRequest, state, text)
}

/// The generic mapping of failed access operations. `name` is the variable of a change.
pub(super) fn access_failure(
    err: &AccessError,
    state: WireState,
    name: Option<&VariableName>,
) -> Response {
    match err {
        AccessError::Sealed => store_failure(&StoreError::Sealed, state),
        AccessError::AccessIntegrity => fail(
            Status::AccessFailed,
            state,
            name.map_or_else(
                || AccessError::AccessIntegrity.to_string(),
                |n| texts::access_failed(n.as_str()),
            ),
        ),
        AccessError::Store(e) => store_failure(e, state),
        other => fail(Status::Error, state, other.to_string()),
    }
}

/// A new value as the request carried it: not yet checked.
struct NewValue<'a> {
    format: ValueFormat,
    file_name: Option<&'a str>,
    bytes: Zeroizing<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)] // one argument per field of the request
fn set(
    store: &Store,
    state: WireState,
    target: &Selector,
    name: &VariableName,
    secured: SecuredChoice,
    create: bool,
    lifecycle: &LifecycleChange,
    new: NewValue<'_>,
) -> Reply {
    require_unsealed(store, state)?;
    // The rules are enforced here whatever the client checked: the file name, the format's
    // rules on the raw input, and (in the store) once more on what is written.
    let file_name = new
        .file_name
        .map(FileName::new)
        .transpose()
        .map_err(|e| fail(Status::BadRequest, state, e.to_string()))?;
    let value = checked_value(new.bytes, new.format, file_name.as_ref(), state)?;
    // Without `--create` a missing repository or environment is refused with its own words;
    // with it the store creates them in the same transaction as the value.
    if !create {
        resolve(store, state, target, false)?;
    }
    let target = target_name(target).ok_or_else(|| no_target(state))?;
    let change = (!lifecycle.is_empty()).then_some(lifecycle);
    match store.put_variable_change_as(
        &Actor::Container,
        &target,
        name,
        ValueChange::New {
            value: &value,
            format: new.format,
            file_name: file_name.as_ref(),
        },
        secured,
        change,
    ) {
        Ok((outcome, after)) => {
            // A value update that asked for no lifecycle change does not consult it: read it
            // for the message, so an expired or disabled variable is called that.
            let after = if change.is_some() {
                after
            } else {
                store.variable_lifecycle(&target, name).unwrap_or(after)
            };
            let summary = SetSummary {
                format: outcome.format,
                normalized: outcome.normalized,
                warnings: outcome.warnings.iter().collect::<Vec<Warning>>(),
            };
            Ok(Response::new(
                Status::Ok,
                state,
                set_message(name, &target, outcome, &after),
            )
            .with_body(summary.encode()))
        }
        Err(AccessError::Store(StoreError::CannotUnsecure)) => Err(fail(
            Status::Conflict,
            state,
            format!(
                "{name} is secured and cannot be made plain; \
                 delete it with `serafd var rm` and set it again"
            ),
        )),
        Err(AccessError::Store(StoreError::WasSecured)) => {
            error!("{name} was not set: {}", StoreError::WasSecured);
            Err(fail(
                Status::Error,
                state,
                format!(
                    "{name} was secured, but the database now marks it as plain: it was changed \
                 outside serafd. Nothing was saved. Stop serafd and restore the database from a \
                 backup, or delete the variable with `serafd var rm` and set it again."
                ),
            ))
        }
        Err(AccessError::Lifecycle(e)) => Err(lifecycle_failure(&e, state, Command::Set)),
        Err(e) => Err(access_failure(&e, state, Some(name))),
    }
}

/// Runs the rules of `format` on the raw input before anything is built from it, so the
/// approved texts show and not the older ones of `SecretValue`, and moves the bytes into a
/// value. The bytes are zeroized on every path.
fn checked_value(
    mut bytes: Zeroizing<Vec<u8>>,
    format: ValueFormat,
    file_name: Option<&FileName>,
    state: WireState,
) -> Result<SecretValue, Response> {
    let refuse = |text: String| fail(Status::BadRequest, state, text);
    // A raw Text or Multiline value over the limit is too long, whatever else is wrong with
    // it and even if normalization would shorten it: the store keeps the raw size in bounds.
    if format != ValueFormat::File && bytes.len() > MAX_VALUE_LEN {
        return Err(refuse(
            ValueRuleError::TooLong { len: bytes.len() }.to_string(),
        ));
    }
    let mut text = match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(text) => Zeroizing::new(text),
        Err(e) => {
            // Zeroized when dropped.
            drop(Zeroizing::new(e.into_bytes()));
            return Err(refuse(if format == ValueFormat::File {
                ValueRuleError::FileNotBase64.to_string()
            } else {
                crate::var::NOT_UTF8.to_owned()
            }));
        }
    };
    check_new_value(format, &text, file_name).map_err(|e| refuse(e.to_string()))?;
    // The rules above already ran, so `SecretValue::new` is not expected to refuse; if it
    // does, each reason gets its own approved text, not the older ones of `ValueError`.
    SecretValue::new(std::mem::take(&mut *text)).map_err(|e| refuse(value_error_text(&e)))
}

/// The approved text for each reason `SecretValue::new` can refuse a value.
fn value_error_text(e: &ValueError) -> String {
    match e {
        ValueError::TooLong { len } => ValueRuleError::TooLong { len: *len }.to_string(),
        ValueError::ContainsNul => ValueRuleError::ContainsNul.to_string(),
    }
}

fn set_message(
    name: &VariableName,
    target: &TargetName,
    outcome: SetOutcome,
    after: &Lifecycle,
) -> String {
    let mut notes = String::from(if outcome.secured { "secured" } else { "plain" });
    if outcome.created {
        notes.push_str(", new");
    }
    if outcome.newly_secured {
        notes.push_str(", now secured");
    }
    // Text, the default format, is not mentioned.
    match outcome.format {
        ValueFormat::Text => {}
        other => {
            notes.push_str(", ");
            notes.push_str(other.as_str());
        }
    }
    let mut message = format!(
        "{name} set in {}: version {} ({notes})",
        describe_target(target),
        outcome.version
    );
    if let Some(note) = lifecycle_note(name, after, crate::ca::now_secs()) {
        message.push_str("; ");
        message.push_str(&note);
    }
    message
}

/// The target in words, as the other messages word it.
pub(super) fn describe_target(target: &TargetName) -> String {
    match target {
        TargetName::Global => "global".to_owned(),
        TargetName::Repository(r) => format!("repository {r}"),
        TargetName::Environment(r, e) => format!("environment {r}/{e}"),
    }
}

/// What a variable's lifecycle means for runners, or `None` for the default (enabled, no
/// expiry), which a message does not mention.
fn lifecycle_note(name: &VariableName, lc: &Lifecycle, now: i64) -> Option<String> {
    match lc.withheld(now) {
        Some(Withheld::Disabled) => Some(texts::is_disabled(name.as_str())),
        Some(Withheld::Expired { at }) => Some(format!(
            "it expired on {} UTC, so runners get \"not found\": set a new expiry with `serafd var expire`",
            format_utc(at)
        )),
        None => lc.expires_at.map(|at| {
            format!(
                "expires {} UTC (reminders {})",
                format_utc(at),
                expiry::describe_reminders(lc.reminders)
            )
        }),
    }
}

fn delete(store: &Store, state: WireState, selector: &Selector, name: &VariableName) -> Reply {
    require_unsealed(store, state)?;
    let target = resolve(store, state, selector, false)?;
    match store.delete_variable(&target, name) {
        Ok(true) => Ok(Response::new(
            Status::Ok,
            state,
            format!("{name} deleted from {}", target.describe()),
        )),
        Ok(false) => Err(fail(
            Status::NotFound,
            state,
            format!(
                "{name} does not exist in {}: see `serafd var ls`",
                target.describe()
            ),
        )),
        Err(e) => Err(store_failure(&e, state)),
    }
}

/// The variables that are expiring soon, expired or disabled, for `status`. `None` unless
/// the store is unsealed and the access data verified: the lifecycle is not known otherwise.
///
/// It counts the lifecycle rows, which the store keeps in memory, so `status` and the
/// health check do not read the variables. A row outlives its variable only after damage
/// (a delete removes both), and `serafd access verify` shows that.
pub(crate) fn counts(store: &Store, now: i64) -> Option<super::records::VarCounts> {
    use crate::cli::DEFAULT_WITHIN_DAYS;
    use crate::var::LsFilter;
    if store.state() != SealState::Unsealed {
        return None;
    }
    let rows = store.list_variable_lifecycles().ok()?;
    let mut counts = super::records::VarCounts::default();
    for row in &rows {
        let lc = Some(VarLifecycle {
            enabled: row.lifecycle.enabled,
            expires_at: row.lifecycle.expires_at,
        });
        for (filter, n) in [
            (
                LsFilter::Expiring(DEFAULT_WITHIN_DAYS),
                &mut counts.expiring,
            ),
            (LsFilter::Expired, &mut counts.expired),
            (LsFilter::Disabled, &mut counts.disabled),
        ] {
            if filter.matches(lc, now) {
                *n += 1;
            }
        }
    }
    Some(counts)
}

/// The target of a lifecycle command, which never creates one: a missing repository or
/// environment is refused with words that do not suggest `--create`.
pub(super) fn existing_target(
    store: &Store,
    state: WireState,
    selector: &Selector,
) -> Result<TargetName, Response> {
    let err = |e: StoreError| store_failure(&e, state);
    let name = target_name(selector).ok_or_else(|| no_target(state))?;
    if let Selector::Repository(slug) | Selector::Environment(slug, _) = selector {
        let repo = store.find_repository(slug).map_err(err)?.ok_or_else(|| {
            fail(
                Status::NotFound,
                state,
                texts::no_such_repository(slug.as_str()),
            )
        })?;
        if let Selector::Environment(_, env) = selector {
            store
                .find_environment(&repo, env)
                .map_err(err)?
                .ok_or_else(|| {
                    fail(
                        Status::NotFound,
                        state,
                        texts::no_such_environment(slug.as_str(), env.as_str()),
                    )
                })?;
        }
    }
    Ok(name)
}

/// The answer to a lifecycle change that failed.
fn change_failure(
    err: &AccessError,
    state: WireState,
    target: &TargetName,
    name: &VariableName,
    command: Command,
) -> Response {
    match err {
        AccessError::Store(StoreError::VariableNotFound) => fail(
            Status::NotFound,
            state,
            texts::no_such_variable(name.as_str(), &describe_target(target)),
        ),
        AccessError::Lifecycle(e) => lifecycle_failure(e, state, command),
        other => access_failure(other, state, Some(name)),
    }
}

fn expire(
    store: &Store,
    state: WireState,
    selector: &Selector,
    name: &VariableName,
    change: &LifecycleChange,
) -> Reply {
    require_unsealed(store, state)?;
    let target = existing_target(store, state, selector)?;
    let outcome = store
        .set_variable_lifecycle_as(&Actor::Container, &target, name, change)
        .map_err(|e| change_failure(&e, state, &target, name, Command::Expire))?;
    Ok(Response::new(
        Status::Ok,
        state,
        expire_message(name, &target, &outcome),
    ))
}

fn expire_message(name: &VariableName, target: &TargetName, outcome: &LifecycleOutcome) -> String {
    let place = describe_target(target);
    let (before, after) = (&outcome.before, &outcome.after);
    if before == after {
        return format!(
            "{name} in {place} already has this expiry and these reminders: nothing changed"
        );
    }
    let mut message = match (before.expires_at, after.expires_at) {
        (_, Some(at)) => format!(
            "{name} in {place} now expires {} UTC (reminders {})",
            format_utc(at),
            expiry::describe_reminders(after.reminders)
        ),
        (Some(was), None) => format!(
            "{name} in {place} no longer expires (it was {} UTC)",
            format_utc(was)
        ),
        (None, None) => format!("{name} in {place} has no expiry: nothing changed"),
    };
    match outcome.withheld {
        Some(Withheld::Disabled) => {
            message.push_str("; ");
            message.push_str(&texts::is_disabled(name.as_str()));
        }
        Some(Withheld::Expired { at }) => {
            message.push_str("; it is already past: ");
            message.push_str(&format_utc(at));
            message.push_str(" UTC, so runners get \"not found\"");
        }
        None => {}
    }
    message
}

fn switch(
    store: &Store,
    state: WireState,
    selector: &Selector,
    name: &VariableName,
    enable: bool,
) -> Reply {
    require_unsealed(store, state)?;
    let target = existing_target(store, state, selector)?;
    let change = LifecycleChange {
        enabled: Some(enable),
        expiry: ExpirySpec::Keep,
        reminders: None,
    };
    let outcome = store
        .set_variable_lifecycle_as(&Actor::Container, &target, name, &change)
        .map_err(|e| change_failure(&e, state, &target, name, Command::Switch))?;
    Ok(Response::new(
        Status::Ok,
        state,
        enable_message(name, &target, enable, &outcome, crate::ca::now_secs()),
    ))
}

fn enable_message(
    name: &VariableName,
    target: &TargetName,
    enable: bool,
    outcome: &LifecycleOutcome,
    now: i64,
) -> String {
    let place = describe_target(target);
    if outcome.before.enabled == enable {
        // Already enabled, but past its expiry (same boundary as for runners: `now >= at`).
        if enable && let Some(Withheld::Expired { at }) = outcome.after.withheld(now) {
            return texts::already_enabled_but_expired(name.as_str(), &place, at);
        }
        let word = if enable { "enabled" } else { "disabled" };
        return texts::nothing_to_change(name.as_str(), &place, word);
    }
    match (enable, outcome.after.withheld(now)) {
        (true, Some(Withheld::Expired { at })) => texts::enabled_but_expired(name.as_str(), at),
        (true, _) => format!("{name} enabled in {place}: runners get it again"),
        (false, _) => format!(
            "{name} disabled in {place}: runners get \"not found\" for it until `serafd var enable`"
        ),
    }
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::items_after_statements
)]
mod tests {
    use seraf_store::{KdfParams, Passphrase, RecoveryKey};

    use super::*;
    use crate::control::protocol::decode_list;
    use crate::control::server::dispatch;

    const PW: &[u8] = b"a long enough test passphrase";
    const MARKER: &str = "zq-marker-5d1e8b";

    fn secret(b: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b.to_vec())
    }

    fn slug(s: &str) -> RepositorySlug {
        RepositorySlug::new(s).unwrap()
    }

    fn env(s: &str) -> EnvironmentName {
        EnvironmentName::new(s).unwrap()
    }

    fn name(s: &str) -> VariableName {
        VariableName::new(s).unwrap()
    }

    fn kdf() -> KdfParams {
        KdfParams::insecure_for_tests()
    }

    fn unsealed_store() -> Store {
        let store = Store::open_in_memory().unwrap();
        let key = RecoveryKey::generate().unwrap();
        let r = dispatch(
            &store,
            kdf(),
            Request::Init {
                passphrase: secret(PW),
                recovery_key: secret(key.to_text().expose_secret().as_bytes()),
            },
        );
        assert_eq!(r.status, Status::Ok);
        store
    }

    fn call(store: &Store, req: Request) -> Response {
        dispatch(store, kdf(), req)
    }

    fn set(
        store: &Store,
        target: Selector,
        n: &str,
        secured: SecuredChoice,
        create: bool,
        value: &[u8],
    ) -> Response {
        call(
            store,
            Request::VarSet {
                target,
                name: name(n),
                secured,
                create,
                lifecycle: LifecycleChange::default(),
                format: ValueFormat::Text,
                file_name: None,
                value: secret(value),
            },
        )
    }

    fn listing(store: &Store, selector: Selector) -> Vec<String> {
        let r = call(store, Request::VarList(selector));
        assert!(r.status == Status::Ok, "expected an ok response");
        decode_list(&r.body)
            .unwrap()
            .entries
            .iter()
            .map(|e| {
                format!(
                    "{}/{}/{}{}",
                    e.repository.as_ref().map_or("-", |r| r.as_str()),
                    e.environment.as_ref().map_or("-", |r| r.as_str()),
                    e.name,
                    if e.secured { "!" } else { "" }
                )
            })
            .collect()
    }

    fn env_target() -> Selector {
        Selector::Environment(slug("myapp"), env("production"))
    }

    #[test]
    fn a_sealed_or_uninitialized_store_is_an_invalid_state_for_all_three() {
        let fresh = Store::open_in_memory().unwrap();
        let sealed = unsealed_store();
        sealed.seal();
        for (store, state) in [
            (&fresh, WireState::Uninitialized),
            (&sealed, WireState::Sealed),
        ] {
            for req in [
                Request::VarList(Selector::All),
                Request::VarList(Selector::Global),
                Request::VarSet {
                    target: Selector::Global,
                    name: name("K"),
                    secured: SecuredChoice::Keep,
                    create: false,
                    lifecycle: LifecycleChange::default(),
                    format: ValueFormat::Text,
                    file_name: None,
                    value: secret(b"v"),
                },
                Request::VarDelete {
                    target: Selector::Global,
                    name: name("K"),
                },
            ] {
                let r = call(store, req);
                assert_eq!((r.status, r.state), (Status::InvalidState, state));
                assert!(r.body.is_empty());
            }
        }
    }

    #[test]
    fn a_missing_repository_or_environment_is_not_found_unless_created() {
        let s = unsealed_store();
        let r = set(
            &s,
            Selector::Repository(slug("myapp")),
            "K",
            SecuredChoice::Keep,
            false,
            b"v",
        );
        assert_eq!(r.status, Status::NotFound);
        assert!(r.message.starts_with("repository 'myapp' does not exist: "));
        let r = set(&s, env_target(), "K", SecuredChoice::Keep, false, b"v");
        assert_eq!(r.status, Status::NotFound);
        assert!(r.message.starts_with("repository 'myapp' does not exist: "));
        // Case matters.
        let r = set(&s, env_target(), "K", SecuredChoice::Keep, true, b"v");
        assert!(r.status == Status::Ok, "expected an ok response");
        assert_eq!(
            r.message,
            "K set in environment myapp/production: version 1 (secured, new)"
        );
        let r = set(
            &s,
            Selector::Environment(slug("myapp"), env("Production")),
            "K",
            SecuredChoice::Keep,
            false,
            b"v",
        );
        assert_eq!(r.status, Status::NotFound);
        assert!(
            r.message
                .starts_with("environment 'Production' does not exist in repository 'myapp': ")
        );
        let r = set(
            &s,
            Selector::Repository(slug("MyApp")),
            "K",
            SecuredChoice::Keep,
            false,
            b"v",
        );
        assert_eq!(r.status, Status::NotFound);
        // The same goes for delete and for listing a specific target.
        let r = call(
            &s,
            Request::VarDelete {
                target: Selector::Repository(slug("nope")),
                name: name("K"),
            },
        );
        assert_eq!(r.status, Status::NotFound);
        assert_eq!(
            call(&s, Request::VarList(Selector::Repository(slug("nope")))).status,
            Status::NotFound
        );
        assert_eq!(
            call(
                &s,
                Request::VarList(Selector::Environment(slug("myapp"), env("nope")))
            )
            .status,
            Status::NotFound
        );
        // A listing of everything or of the global scope never needs a target.
        assert_eq!(call(&s, Request::VarList(Selector::All)).status, Status::Ok);
        assert_eq!(
            call(&s, Request::VarList(Selector::Global)).status,
            Status::Ok
        );
    }

    /// The secured flag is cleared in the file: `var set` without `--secured` notices it from
    /// any intact version, and otherwise replaces the value as it always did.
    #[test]
    fn a_cleared_secured_flag_is_noticed_from_an_intact_version() {
        const TEXT: &str = "DB_PASSWORD was secured, but the database now marks it as plain: it was changed outside serafd. Nothing was saved. Stop serafd and restore the database from a backup, or delete the variable with `serafd var rm` and set it again.";
        let zero = "UPDATE variable_versions SET value_blob = zeroblob(120)";
        let relabel = "UPDATE variable_versions SET format = 3";
        for (damage, refused) in [
            (String::new(), true),
            (format!("{zero} WHERE version = 2;"), true),
            (format!("{relabel} WHERE version = 2;"), true),
            (format!("{zero} WHERE version = 1;"), true),
            (format!("{zero};"), false),
            (format!("{relabel};"), false),
        ] {
            for choice in [SecuredChoice::Keep, SecuredChoice::Plain] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("seraf.db");
                let s = Store::open(&path).unwrap();
                let key = RecoveryKey::generate().unwrap();
                let init = Request::Init {
                    passphrase: secret(PW),
                    recovery_key: secret(key.to_text().expose_secret().as_bytes()),
                };
                assert_eq!(call(&s, init).status, Status::Ok);
                let put = |s: &Store, c| set(s, Selector::Global, "DB_PASSWORD", c, false, b"v");
                for _ in 0..2 {
                    assert_eq!(put(&s, SecuredChoice::Keep).status, Status::Ok);
                }
                drop(s);
                let count = || -> i64 {
                    rusqlite::Connection::open(&path)
                        .unwrap()
                        .query_row(
                            "SELECT (SELECT COUNT(*) FROM variable_versions) * 1000 \
                             + (SELECT COUNT(*) FROM audit_log WHERE action LIKE 'variable.%')",
                            [],
                            |r| r.get(0),
                        )
                        .unwrap()
                };
                rusqlite::Connection::open(&path)
                    .unwrap()
                    .execute_batch(&format!("{damage} UPDATE variables SET secured = 0;"))
                    .unwrap();
                let before = count();
                let open = || {
                    let s = Store::open(&path).unwrap();
                    s.unseal(&Passphrase::from_bytes(PW).unwrap()).unwrap();
                    s
                };
                let s = open();
                let r = put(&s, choice);
                if refused {
                    assert_eq!((r.status, r.message.as_str()), (Status::Error, TEXT));
                    drop(s);
                    assert_eq!(count(), before, "{damage}");
                    let s = open();
                    // What the text advises works.
                    let target = Selector::Global;
                    let name = name("DB_PASSWORD");
                    let r = call(&s, Request::VarDelete { target, name });
                    assert_eq!(r.status, Status::Ok, "{}", r.message);
                    let r = put(&s, SecuredChoice::Keep);
                    assert!(r.message.ends_with("(secured, new)"), "{}", r.message);
                } else {
                    assert_eq!(r.status, Status::Ok, "{damage}: {}", r.message);
                    assert!(r.message.contains("version 3 (plain)"), "{}", r.message);
                }
            }
        }
    }

    #[test]
    fn keep_secured_and_plain_behave_as_specified() {
        let s = unsealed_store();
        let g = || Selector::Global;
        let msg = |r: Response| (r.status, r.message);
        use SecuredChoice::{Keep, Plain, Secured};
        assert_eq!(
            msg(set(&s, g(), "A", Keep, false, b"v")),
            (
                Status::Ok,
                "A set in global: version 1 (secured, new)".into()
            )
        );
        assert_eq!(
            msg(set(&s, g(), "B", Plain, false, b"v")),
            (Status::Ok, "B set in global: version 1 (plain, new)".into())
        );
        // Keep leaves a plain variable plain; secured upgrades it for good.
        assert_eq!(
            msg(set(&s, g(), "B", Keep, false, b"w")),
            (Status::Ok, "B set in global: version 2 (plain)".into())
        );
        assert_eq!(
            msg(set(&s, g(), "B", Secured, false, b"x")),
            (
                Status::Ok,
                "B set in global: version 3 (secured, now secured)".into()
            )
        );
        // Plain on a secured variable is a conflict and writes nothing.
        let r = set(&s, g(), "B", Plain, false, b"y");
        assert_eq!(r.status, Status::Conflict);
        assert!(r.message.contains("B is secured and cannot be made plain"));
        assert!(r.message.contains("serafd var rm"));
        assert_eq!(
            msg(set(&s, g(), "B", Keep, false, b"z")),
            (Status::Ok, "B set in global: version 4 (secured)".into())
        );
        assert_eq!(listing(&s, Selector::Global), ["-/-/A!", "-/-/B!"]);
    }

    #[test]
    fn listing_filters_by_scope() {
        let s = unsealed_store();
        use SecuredChoice::{Keep, Plain};
        set(&s, Selector::Global, "G", Plain, false, b"v");
        set(&s, Selector::Repository(slug("a")), "R", Keep, true, b"v");
        set(
            &s,
            Selector::Environment(slug("a"), env("dev")),
            "D",
            Plain,
            true,
            b"v",
        );
        set(
            &s,
            Selector::Environment(slug("a"), env("prod")),
            "P",
            Keep,
            true,
            b"v",
        );
        set(&s, Selector::Repository(slug("b")), "X", Keep, true, b"v");
        assert_eq!(
            listing(&s, Selector::All),
            ["-/-/G", "a/-/R!", "a/dev/D", "a/prod/P!", "b/-/X!"]
        );
        assert_eq!(listing(&s, Selector::Global), ["-/-/G"]);
        // A repository lists its own variables and those of all its environments.
        assert_eq!(
            listing(&s, Selector::Repository(slug("a"))),
            ["a/-/R!", "a/dev/D", "a/prod/P!"]
        );
        assert_eq!(
            listing(&s, Selector::Environment(slug("a"), env("dev"))),
            ["a/dev/D"]
        );
        // An existing repository with no variables lists nothing, and says so.
        set(
            &s,
            Selector::Environment(slug("c"), env("e")),
            "K",
            Keep,
            true,
            b"v",
        );
        let r = call(
            &s,
            Request::VarDelete {
                target: Selector::Environment(slug("c"), env("e")),
                name: name("K"),
            },
        );
        assert_eq!(r.status, Status::Ok);
        let r = call(&s, Request::VarList(Selector::Repository(slug("c"))));
        assert_eq!((r.status, r.message.as_str()), (Status::Ok, "0 variables"));
        assert_eq!(
            call(&s, Request::VarList(Selector::Global)).message,
            "1 variable"
        );
    }

    #[test]
    fn delete_removes_a_variable_and_a_missing_one_is_not_found() {
        let s = unsealed_store();
        set(&s, env_target(), "K", SecuredChoice::Keep, true, b"v");
        let del = |n: &str| {
            call(
                &s,
                Request::VarDelete {
                    target: env_target(),
                    name: name(n),
                },
            )
        };
        let r = del("K");
        assert_eq!(
            (r.status, r.message.as_str()),
            (Status::Ok, "K deleted from environment myapp/production")
        );
        let r = del("K");
        assert_eq!(
            (r.status, r.message.as_str()),
            (
                Status::NotFound,
                "K does not exist in environment myapp/production: see `serafd var ls`"
            )
        );
        assert!(listing(&s, Selector::All).is_empty());
    }

    #[test]
    fn invalid_values_are_bad_requests_without_the_value_in_the_message() {
        let s = unsealed_store();
        for value in [
            &[0xff, 0xfe, b'z'][..],
            b"has\0nul",
            &vec![b'x'; seraf_core::MAX_VALUE_LEN + 1],
        ] {
            let r = set(&s, Selector::Global, "K", SecuredChoice::Keep, false, value);
            assert_eq!(r.status, Status::BadRequest);
            assert!(!r.message.contains("nul") || r.message.contains("NUL"));
        }
        let r = set(
            &s,
            Selector::Global,
            "K",
            SecuredChoice::Keep,
            false,
            &[0xff],
        );
        assert_eq!(r.message, crate::var::NOT_UTF8);
        assert!(listing(&s, Selector::All).is_empty());
        // Empty is a valid value.
        let r = set(&s, Selector::Global, "E", SecuredChoice::Keep, false, b"");
        assert_eq!(r.status, Status::Ok);
    }

    /// A `VarSet` in a format, with a file name, for the tests of ADR 0026.
    fn set_format(
        store: &Store,
        n: &str,
        format: ValueFormat,
        file_name: Option<&str>,
        value: &[u8],
    ) -> Response {
        call(
            store,
            Request::VarSet {
                target: Selector::Global,
                name: name(n),
                secured: SecuredChoice::Keep,
                create: false,
                lifecycle: LifecycleChange::default(),
                format,
                file_name: file_name.map(str::to_owned),
                value: secret(value),
            },
        )
    }

    fn b64(bytes: &[u8]) -> String {
        use base64ct::{Base64, Encoding};
        Base64::encode_string(bytes)
    }

    #[test]
    fn the_server_enforces_the_rules_of_each_format() {
        use ValueFormat::{File, Multiline, Text};
        let s = unsealed_store();
        // Text refuses a line break, whatever the client checked.
        for value in [&b"a\nb"[..], b"a\r\nb", b"token\n", b"a\rb"] {
            let r = set_format(&s, "T", Text, None, value);
            assert_eq!(r.status, Status::BadRequest);
            assert_eq!(
                r.message,
                "A Text value cannot contain a line break. Choose Multiline text for values with line breaks."
            );
            assert!(r.body.is_empty());
        }
        // A NUL, in text and in multiline text, with the approved text.
        for format in [Text, Multiline] {
            let r = set_format(&s, "T", format, None, b"a\0b");
            assert_eq!(r.status, Status::BadRequest);
            assert_eq!(
                r.message,
                "A value cannot contain a NUL character. Remove it, or choose File for binary content."
            );
        }
        // Over 64 KiB, with the approved size text.
        let r = set_format(&s, "T", Multiline, None, &vec![b'x'; 65_536 + 1]);
        assert_eq!(r.status, Status::BadRequest);
        assert_eq!(
            r.message,
            "The value must be 64 KiB or smaller. It is 64.1 KiB."
        );
        // A file name only goes with File.
        for format in [Text, Multiline] {
            let r = set_format(&s, "T", format, Some("a.jks"), b"v");
            assert_eq!(r.status, Status::BadRequest);
            assert_eq!(
                r.message,
                "A file name only goes with the File format. Remove the file name, or choose File."
            );
        }
        // Not UTF-8 text, and the same bytes as a file that is not base64.
        let r = set_format(&s, "T", Multiline, None, &[0xff, 0xfe]);
        assert_eq!(r.message, crate::var::NOT_UTF8);
        let r = set_format(&s, "F", File, None, &[0xff, 0xfe]);
        assert_eq!(
            r.message,
            "The file could not be read. Choose the file again."
        );
        // Nothing was stored by any of them.
        assert!(listing(&s, Selector::All).is_empty());
    }

    #[test]
    fn the_server_checks_the_file_and_its_name() {
        use ValueFormat::File;
        let s = unsealed_store();
        let good = b64(b"\x00\x01\xffbinary");
        // Not base64: not canonical, not padded, whitespace, not ASCII, empty.
        for bad in [
            "not base64!",
            "AAA",
            "AAEC\n",
            "AAE=\u{e9}",
            // A base64 whose last character has non-zero padding bits.
            "AAF=",
        ] {
            let r = set_format(&s, "F", File, None, bad.as_bytes());
            assert_eq!(r.status, Status::BadRequest, "{bad:?}");
            assert_eq!(
                r.message, "The file could not be read. Choose the file again.",
                "{bad:?}"
            );
        }
        let r = set_format(&s, "F", File, None, b"");
        assert_eq!(
            r.message,
            "The file is empty. Choose a file that has content."
        );
        // The file name rules, with the approved texts.
        for (name, text) in [
            (
                "   ",
                Some(
                    "The file name is empty. Give a file name of 1 to 128 bytes, or leave it out.",
                ),
            ),
            (
                "dir/",
                Some(
                    "The file name is empty. Give a file name of 1 to 128 bytes, or leave it out.",
                ),
            ),
            (
                "a\tb",
                Some("The file name contains a hidden character. Rename the file and try again."),
            ),
            (
                "a\u{202e}b",
                Some("The file name contains a hidden character. Rename the file and try again."),
            ),
            (
                "..",
                Some(
                    "The file name cannot be \".\" or \"..\". Give the name of the file, such as release.jks.",
                ),
            ),
        ] {
            // An empty name is "none" on the wire, so it is a valid request.
            let r = set_format(&s, "F", File, Some(name), good.as_bytes());
            match text {
                Some(text) => {
                    assert_eq!(r.status, Status::BadRequest, "{name:?}");
                    assert_eq!(r.message, text, "{name:?}");
                }
                None => assert_eq!(r.status, Status::Ok, "{name:?}: {}", r.message),
            }
        }
        let long = "n".repeat(129);
        let r = set_format(&s, "F", File, Some(&long), good.as_bytes());
        assert_eq!(
            r.message,
            "The file name is 129 bytes long. Give a file name of at most 128 bytes."
        );
        // The path is dropped and the name stored.
        let r = set_format(
            &s,
            "G",
            File,
            Some("/home/me/Keys\\release.jks"),
            good.as_bytes(),
        );
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        let entries = decode_list(&call(&s, Request::VarList(Selector::All)).body)
            .unwrap()
            .entries;
        let g = entries.iter().find(|e| e.name.as_str() == "G").unwrap();
        assert_eq!(
            g.file_name.as_ref().map(FileName::as_str),
            Some("release.jks")
        );
        // A file over 48 KiB (its base64 over 64 KiB is cut by the framing; one byte over the
        // limit as a file is refused by the rule).
        let big = b64(&vec![7_u8; seraf_core::MAX_FILE_BYTES + 3]);
        let r = set_format(&s, "H", File, Some("big.bin"), big.as_bytes());
        assert_eq!(r.status, Status::BadRequest);
        assert!(
            r.message.starts_with(
                "The file must be 48 KiB or smaller, which is 64 KiB as base64. big.bin is "
            ),
            "{}",
            r.message
        );
        let r = set_format(&s, "H", File, None, big.as_bytes());
        assert!(r.message.contains(" The file is 48."), "{}", r.message);
    }

    #[test]
    fn each_value_error_has_its_own_approved_text() {
        assert_eq!(
            value_error_text(&ValueError::TooLong {
                len: seraf_core::MAX_VALUE_LEN + 1
            }),
            "The value must be 64 KiB or smaller. It is 64.1 KiB."
        );
        assert_eq!(
            value_error_text(&ValueError::ContainsNul),
            "A value cannot contain a NUL character. Remove it, or choose File for binary content."
        );
    }

    #[test]
    fn a_raw_value_over_the_limit_is_too_long_before_any_other_check() {
        use ValueFormat::{Multiline, Text};
        let s = unsealed_store();
        let limit = seraf_core::MAX_VALUE_LEN;
        // A hand-made frame: one byte over the limit raw, and exactly at it after CRLF
        // becomes LF. The size of what was received counts, so it is refused as too long.
        let mut crlf = vec![b'x'; limit - 1];
        crlf.extend_from_slice(b"\r\n");
        // Over the limit and also with a NUL or not UTF-8: too long still comes first.
        let mut nul = vec![b'x'; limit + 1];
        nul[3] = 0;
        let mut not_utf8 = vec![b'x'; limit + 1];
        not_utf8[3] = 0xff;
        for (format, value) in [
            (Multiline, &crlf),
            (Multiline, &nul),
            (Text, &nul),
            (Multiline, &not_utf8),
            (Text, &not_utf8),
        ] {
            let r = set_format(&s, "BIG", format, None, value);
            assert_eq!(r.status, Status::BadRequest);
            assert!(
                r.message
                    .starts_with("The value must be 64 KiB or smaller. It is 64."),
                "{}",
                r.message
            );
        }
        assert!(listing(&s, Selector::All).is_empty());
    }

    #[test]
    fn a_set_answers_with_its_format_and_warnings_and_never_a_size() {
        use ValueFormat::{File, Multiline, Text};
        let s = unsealed_store();
        let r = set_format(&s, "T", Text, None, MARKER.as_bytes());
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert_eq!(r.message, "T set in global: version 1 (secured, new)");
        let summary = SetSummary::decode(&r.body).unwrap();
        assert_eq!(summary.format, Text);
        assert!(summary.warnings.is_empty() && summary.normalized.is_empty());

        // CRLF and a byte order mark are normalized, and said so in the summary only.
        let r = set_format(&s, "M", Multiline, None, "\u{feff}a\r\nb\r\n".as_bytes());
        assert_eq!(
            r.message,
            "M set in global: version 1 (secured, new, multiline)"
        );
        let summary = SetSummary::decode(&r.body).unwrap();
        assert!(summary.normalized.crlf && summary.normalized.bom);
        // A private key with and without its final line break.
        let begin = format!("-----BEGIN {} KEY-----", "OPENSSH PRIVATE");
        let end = format!("-----END {} KEY-----", "OPENSSH PRIVATE");
        let key = format!("{begin}\nAAAA\n{end}\n");
        let r = set_format(&s, "K", Multiline, None, key.as_bytes());
        assert_eq!(
            SetSummary::decode(&r.body).unwrap().warnings,
            vec![Warning::PrivateKey]
        );
        let r = set_format(&s, "K", Multiline, None, key.trim_end().as_bytes());
        assert_eq!(
            SetSummary::decode(&r.body).unwrap().warnings,
            vec![Warning::NoFinalNewline]
        );
        let broken = format!("{begin}\nAAAA\n");
        let r = set_format(&s, "B", Multiline, None, broken.as_bytes());
        assert!(
            SetSummary::decode(&r.body)
                .unwrap()
                .warnings
                .contains(&Warning::PemInvalid)
        );
        // A file.
        let r = set_format(&s, "F", File, Some("x.p12"), b64(b"\0\x01\x02").as_bytes());
        assert_eq!(r.message, "F set in global: version 1 (secured, new, file)");
        assert_eq!(SetSummary::decode(&r.body).unwrap().format, File);
        // The message and the body hold no value, and no size of a Text value.
        for r in [
            set_format(&s, "T", Text, None, MARKER.as_bytes()),
            set_format(&s, "T", Text, None, b"x"),
        ] {
            assert_eq!(r.body.len(), 3);
            assert!(!r.message.contains(MARKER));
            assert!(!r.message.contains("byte") && !r.message.contains("KiB"));
        }
    }

    #[test]
    fn the_listing_has_formats_and_file_names_but_no_size_of_text() {
        use ValueFormat::{File, Multiline, Text};
        let s = unsealed_store();
        set_format(&s, "T", Text, None, b"secret-text-of-some-length");
        set_format(&s, "M", Multiline, None, b"a\nb\n");
        set_format(
            &s,
            "F",
            File,
            Some("release.jks"),
            b64(&[3_u8; 100]).as_bytes(),
        );
        let body = call(&s, Request::VarList(Selector::All)).body;
        let entries = decode_list(&body).unwrap().entries;
        let by = |n: &str| entries.iter().find(|e| e.name.as_str() == n).unwrap();
        assert_eq!(
            (by("T").format, by("T").file_size, by("T").file_name.clone()),
            (Text, None, None)
        );
        assert_eq!((by("M").format, by("M").file_size), (Multiline, None));
        assert_eq!(by("F").format, File);
        assert_eq!(
            by("F").file_name.as_ref().map(FileName::as_str),
            Some("release.jks")
        );
        // Three quarters of the base64: at most 2 bytes over the file's size.
        assert!((100..=102).contains(&by("F").file_size.unwrap()));
    }

    #[test]
    fn setting_a_new_value_changes_the_format_of_an_existing_variable() {
        use ValueFormat::{File, Multiline, Text};
        let s = unsealed_store();
        let store_format = |n: &str| {
            let v = s
                .get_variable(&Target::Global, &name(n), None)
                .unwrap()
                .unwrap();
            (v.version, v.format, v.file_name.map(|f| f.to_string()))
        };
        set_format(&s, "V", Text, None, b"one");
        assert_eq!(store_format("V"), (1, Text, None));
        let r = set_format(&s, "V", Multiline, None, b"a\nb");
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert_eq!(store_format("V"), (2, Multiline, None));
        let r = set_format(&s, "V", File, Some("k.p12"), b64(b"\0\x01").as_bytes());
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert_eq!(store_format("V"), (3, File, Some("k.p12".into())));
        let r = set_format(&s, "V", Text, None, b"back");
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert_eq!(store_format("V"), (4, Text, None));
        // The secured flag stays (a new variable is secured, in every format).
        assert!(
            s.get_variable(&Target::Global, &name("V"), None)
                .unwrap()
                .unwrap()
                .secured
        );
    }

    #[test]
    fn a_file_with_every_byte_value_is_stored_byte_for_byte() {
        let s = unsealed_store();
        let bytes: Vec<u8> = (0..=255_u8)
            .cycle()
            .take(seraf_core::MAX_FILE_BYTES)
            .collect();
        let r = set_format(
            &s,
            "BIN",
            ValueFormat::File,
            Some("all.bin"),
            b64(&bytes).as_bytes(),
        );
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        let v = s
            .get_variable(&Target::Global, &name("BIN"), None)
            .unwrap()
            .unwrap();
        use base64ct::{Base64, Encoding};
        let back = Base64::decode_vec(v.value.expose_secret()).unwrap();
        assert!(back == bytes, "the decoded file differs");
        // One byte more is refused.
        let mut more = bytes;
        more.push(0);
        let r = set_format(&s, "BIN", ValueFormat::File, None, b64(&more).as_bytes());
        assert_eq!(r.status, Status::BadRequest);
    }

    #[test]
    fn the_audit_entry_names_the_format_and_never_the_content() {
        use ValueFormat::{File, Multiline};
        let s = unsealed_store();
        let line = "audit-probe-line-77";
        let file_bytes = [b"audit-probe-file-88".as_slice(), &[9_u8; 11]].concat();
        let file_b64 = b64(&file_bytes);
        set_format(&s, "M", Multiline, None, format!("{line}\r\n").as_bytes());
        set_format(
            &s,
            "F",
            File,
            Some("k.p12 uid=0 \"x\""),
            file_b64.as_bytes(),
        );
        let events = s.audit_events(50).unwrap();
        let detail = |needle: &str| {
            let Some(e) = events
                .iter()
                .find(|e| e.action == "variable.set" && e.detail.contains(needle))
            else {
                panic!("no entry for {needle}: {events:?}")
            };
            e.detail.clone()
        };
        let m = detail("format=multiline");
        assert!(m.contains("normalized=crlf"), "{m}");
        let f = detail("format=file");
        // Neither the text, the file bytes nor their base64 are in any entry.
        for e in &events {
            for secret in [line, "audit-probe-file-88", file_b64.as_str()] {
                assert!(
                    !e.detail.contains(secret),
                    "content in the audit detail: {e:?}"
                );
            }
        }
        assert!(f.contains("bytes=30"), "{f}");
        // The name is quoted and escaped, so it cannot pass for another field.
        assert!(f.contains("file_name=\"k.p12 uid=0 \\\"x\\\"\""), "{f}");
    }

    #[test]
    fn no_response_ever_contains_the_value() {
        let s = unsealed_store();
        let value = MARKER.as_bytes();
        use SecuredChoice::{Keep, Plain, Secured};
        let mut responses = vec![
            set(&s, env_target(), "K", Keep, false, value),
            set(&s, env_target(), "K", Keep, true, value),
            set(&s, env_target(), "K", Plain, true, value),
            set(&s, env_target(), "K", Secured, true, value),
            set(&s, env_target(), "K", Plain, true, value),
            set(&s, Selector::Global, "K", Keep, false, value),
            set(&s, Selector::Global, "bad", Keep, false, &[0xff, 0xfe]),
            call(&s, Request::VarList(Selector::All)),
            call(&s, Request::VarList(env_target())),
            call(
                &s,
                Request::VarDelete {
                    target: env_target(),
                    name: name("K"),
                },
            ),
            call(
                &s,
                Request::VarDelete {
                    target: env_target(),
                    name: name("K"),
                },
            ),
        ];
        s.seal();
        responses.push(set(&s, Selector::Global, "K", Keep, false, value));
        for r in responses {
            assert!(!r.message.contains(MARKER));
            assert!(!String::from_utf8_lossy(&r.body).contains(MARKER));
        }
        // Nor does any audit entry.
        let s2 = unsealed_store();
        set(&s2, env_target(), "K", Keep, true, value);
        set(&s2, env_target(), "K", Secured, true, value);
        for e in s2.audit_events(100).unwrap() {
            assert!(!e.detail.contains(MARKER) && !e.action.contains(MARKER));
        }
    }

    #[test]
    fn the_listing_is_refused_not_cut_when_it_is_too_large() {
        let entry = |n: &str| VarEntry {
            repository: None,
            environment: None,
            name: name(n),
            secured: true,
            version: 1,
            updated_at: 0,
            format: ValueFormat::Text,
            file_name: None,
            file_size: None,
            lifecycle: None,
        };
        let entries = [entry("A"), entry("B"), entry("C")];
        let size = encode_list(&entries, 0).unwrap().len();
        let ok = list_response(&entries, 0, WireState::Unsealed, size).unwrap();
        assert_eq!(ok.body.len(), size);
        let refused = list_response(&entries, 0, WireState::Unsealed, size - 1).unwrap_err();
        assert_eq!(refused.status, Status::Error);
        assert!(refused.message.contains("narrow it"));
        assert!(refused.body.is_empty());
    }

    // ---- The lifecycle (ADR 0024) ----

    use seraf_store::Reminders;

    fn lifecycle_set(
        store: &Store,
        target: Selector,
        n: &str,
        change: LifecycleChange,
        create: bool,
    ) -> Response {
        call(
            store,
            Request::VarSet {
                target,
                name: name(n),
                secured: SecuredChoice::Keep,
                create,
                lifecycle: change,
                format: ValueFormat::Text,
                file_name: None,
                value: secret(b"v"),
            },
        )
    }

    fn expire_to(store: &Store, target: Selector, n: &str, expiry: ExpirySpec) -> Response {
        call(
            store,
            Request::VarExpire {
                target,
                name: name(n),
                change: LifecycleChange {
                    enabled: None,
                    expiry,
                    reminders: None,
                },
            },
        )
    }

    fn switch_to(store: &Store, target: Selector, n: &str, enable: bool) -> Response {
        call(
            store,
            Request::VarEnable {
                target,
                name: name(n),
                enable,
            },
        )
    }

    fn lifecycle_in(store: &Store, n: &str) -> Lifecycle {
        store
            .variable_lifecycle(
                &TargetName::Environment(slug("myapp"), env("production")),
                &name(n),
            )
            .unwrap()
    }

    fn actions(store: &Store) -> Vec<(String, String)> {
        let mut events = store.audit_events(200).unwrap();
        events.sort_by_key(|e| e.id);
        events
            .into_iter()
            .map(|e| (e.actor, e.action))
            .filter(|(_, a)| a.starts_with("variable."))
            .collect()
    }

    /// Waits until the daemon's clock has passed `at`.
    fn wait_past(at: i64) {
        while crate::ca::now_secs() <= at {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    #[test]
    fn a_set_with_a_lifecycle_writes_value_expiry_and_audit_as_the_container() {
        let store = unsealed_store();
        let now = crate::ca::now_secs();
        let r = lifecycle_set(
            &store,
            env_target(),
            "DB_PASSWORD",
            LifecycleChange {
                enabled: None,
                expiry: ExpirySpec::Days(90),
                reminders: Some(Reminders::from_days(&[14, 3]).unwrap()),
            },
            true,
        );
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert!(r.message.starts_with("DB_PASSWORD set in environment myapp/production: version 1 (secured, new); expires "), "{}", r.message);
        assert!(
            r.message.contains("(reminders 14, 3 days before)"),
            "{}",
            r.message
        );
        let lc = lifecycle_in(&store, "DB_PASSWORD");
        assert!(lc.enabled);
        let at = lc.expires_at.unwrap();
        assert!((at - now - 90 * 86_400).abs() <= 120, "{at}");
        assert_eq!(lc.reminders, Reminders::from_days(&[14, 3]).unwrap());
        // The value and the lifecycle are audited as the container, with no value in either.
        let acts = actions(&store);
        assert!(
            acts.iter().all(|(actor, _)| actor == "container"),
            "{acts:?}"
        );
        let names: Vec<&str> = acts.iter().map(|(_, a)| a.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, ["variable.expiry", "variable.set"]);
        // The listing carries the lifecycle and the daemon's time.
        let listed = decode_list(&call(&store, Request::VarList(Selector::All)).body).unwrap();
        assert!((listed.now - now).abs() <= 2);
        assert_eq!(listed.entries[0].lifecycle.unwrap().expires_at, Some(at));
    }

    #[test]
    fn a_value_update_keeps_the_lifecycle_and_a_disabled_new_variable_says_so() {
        let store = unsealed_store();
        let r = lifecycle_set(
            &store,
            env_target(),
            "K",
            LifecycleChange {
                enabled: Some(false),
                ..LifecycleChange::default()
            },
            true,
        );
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert!(
            r.message
                .contains("K is disabled, so runners get \"not found\""),
            "{}",
            r.message
        );
        assert!(r.message.contains("`serafd var enable`"), "{}", r.message);
        // A plain value update does not switch it on, and says nothing new about it.
        let r = set(&store, env_target(), "K", SecuredChoice::Keep, false, b"v2");
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert!(!lifecycle_in(&store, "K").enabled);
        // The default lifecycle is not mentioned at all.
        let r = set(
            &store,
            env_target(),
            "PLAIN",
            SecuredChoice::Keep,
            true,
            b"v",
        );
        assert_eq!(
            r.message,
            "PLAIN set in environment myapp/production: version 1 (secured, new)"
        );
    }

    #[test]
    fn a_past_expiry_is_refused_with_the_servers_time_and_creates_nothing() {
        let store = unsealed_store();
        let now = crate::ca::now_secs();
        let r = lifecycle_set(
            &store,
            env_target(),
            "K",
            LifecycleChange {
                enabled: None,
                expiry: ExpirySpec::At(now - 86_400),
                reminders: None,
            },
            true,
        );
        assert_eq!(r.status, Status::BadRequest);
        assert!(r.message.contains("must be in the future"), "{}", r.message);
        assert!(
            r.message.contains("has already passed (now: "),
            "{}",
            r.message
        );
        assert!(r.message.contains("--expires never"), "{}", r.message);
        // Not even the repository was created.
        assert!(store.find_repository(&slug("myapp")).unwrap().is_none());
        assert!(actions(&store).is_empty());
        // Too far ahead.
        let r = lifecycle_set(
            &store,
            env_target(),
            "K",
            LifecycleChange {
                enabled: None,
                expiry: ExpirySpec::At(now + 3651 * 86_400),
                reminders: None,
            },
            true,
        );
        assert_eq!(r.status, Status::BadRequest);
        assert!(r.message.contains("within 10 years"), "{}", r.message);
        // Neither refusal created the repository, the environment or the variable.
        assert!(store.find_repository(&slug("myapp")).unwrap().is_none());
        assert!(store.list_variable_lifecycles().unwrap().is_empty());
        assert!(actions(&store).is_empty());
        // Reminders with no expiry, whether or not the variable exists.
        let r = lifecycle_set(
            &store,
            env_target(),
            "K",
            LifecycleChange {
                enabled: None,
                expiry: ExpirySpec::Keep,
                reminders: Some(Reminders::DEFAULT),
            },
            true,
        );
        assert_eq!(r.status, Status::BadRequest);
        assert!(
            r.message.contains("reminders need an expiry"),
            "{}",
            r.message
        );
        assert!(r.message.contains("--expires"), "{}", r.message);
    }

    #[test]
    fn expire_changes_the_expiry_and_keeps_the_reminders_without_a_new_value() {
        let store = unsealed_store();
        set(&store, env_target(), "K", SecuredChoice::Keep, true, b"v");
        let first = expire_to(&store, env_target(), "K", ExpirySpec::Days(30));
        assert_eq!(first.status, Status::Ok, "{}", first.message);
        assert!(
            first
                .message
                .starts_with("K in environment myapp/production now expires "),
            "{}",
            first.message
        );
        // A first expiry gets the default reminders; a new one keeps the chosen ones.
        assert_eq!(lifecycle_in(&store, "K").reminders, Reminders::DEFAULT);
        let r = call(
            &store,
            Request::VarExpire {
                target: env_target(),
                name: name("K"),
                change: LifecycleChange {
                    enabled: None,
                    expiry: ExpirySpec::Days(365),
                    reminders: Some(Reminders::from_days(&[1]).unwrap()),
                },
            },
        );
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert!(
            r.message.contains("(reminders 1 day before)"),
            "{}",
            r.message
        );
        let r = expire_to(&store, env_target(), "K", ExpirySpec::Days(90));
        assert_eq!(r.status, Status::Ok);
        assert_eq!(
            lifecycle_in(&store, "K").reminders,
            Reminders::from_days(&[1]).unwrap()
        );
        // No value version was written.
        let listed = decode_list(&call(&store, Request::VarList(Selector::All)).body).unwrap();
        assert_eq!(listed.entries[0].version, 1);
        // The same expiry twice changes nothing and says so; removing it says what it was.
        let at = lifecycle_in(&store, "K").expires_at.unwrap();
        let r = expire_to(&store, env_target(), "K", ExpirySpec::At(at));
        assert!(r.message.contains("nothing changed"), "{}", r.message);
        let r = expire_to(&store, env_target(), "K", ExpirySpec::Never);
        assert!(
            r.message.contains("no longer expires (it was "),
            "{}",
            r.message
        );
        assert_eq!(lifecycle_in(&store, "K").expires_at, None);
        // A past time is refused, naming the flag of this command.
        let r = expire_to(&store, env_target(), "K", ExpirySpec::At(1));
        assert_eq!(r.status, Status::BadRequest);
        assert!(
            r.message.contains("use --never for no expiry"),
            "{}",
            r.message
        );
        let acts: Vec<String> = actions(&store).into_iter().map(|(_, a)| a).collect();
        assert_eq!(
            acts.iter().filter(|a| *a == "variable.expiry").count(),
            4,
            "{acts:?}"
        );
    }

    #[test]
    fn disable_and_enable_switch_without_a_new_version_and_say_when_nothing_changed() {
        let store = unsealed_store();
        set(&store, env_target(), "K", SecuredChoice::Keep, true, b"v");
        let r = switch_to(&store, env_target(), "K", false);
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert_eq!(
            r.message,
            "K disabled in environment myapp/production: runners get \"not found\" for it until `serafd var enable`"
        );
        assert!(!lifecycle_in(&store, "K").enabled);
        let r = switch_to(&store, env_target(), "K", false);
        assert_eq!(r.status, Status::Ok);
        assert!(
            r.message.contains("already disabled: nothing changed"),
            "{}",
            r.message
        );
        let r = switch_to(&store, env_target(), "K", true);
        assert_eq!(
            r.message,
            "K enabled in environment myapp/production: runners get it again"
        );
        assert!(lifecycle_in(&store, "K").is_default());
        let r = switch_to(&store, env_target(), "K", true);
        assert!(
            r.message.contains("already enabled: nothing changed"),
            "{}",
            r.message
        );
        let acts: Vec<String> = actions(&store).into_iter().map(|(_, a)| a).collect();
        assert_eq!(
            acts,
            ["variable.set", "variable.disable", "variable.enable"]
        );
        let listed = decode_list(&call(&store, Request::VarList(Selector::All)).body).unwrap();
        assert_eq!(listed.entries[0].version, 1);
    }

    #[test]
    fn enabling_an_already_enabled_variable_notes_an_expiry_that_has_passed() {
        let at = 1_800_000_000;
        let lifecycle = Lifecycle {
            enabled: true,
            expires_at: Some(at),
            reminders: seraf_store::Reminders::NONE,
        };
        let outcome = LifecycleOutcome {
            before: lifecycle,
            after: lifecycle,
            withheld: None,
        };
        let target = TargetName::Environment(slug("web"), env("production"));
        let name = VariableName::new("KEY").unwrap();
        let place = "environment web/production";
        // One second before the expiry: still served, so the plain text.
        assert_eq!(
            enable_message(&name, &target, true, &outcome, at - 1),
            format!("KEY in {place} is already enabled: nothing changed, see `serafd var ls`")
        );
        // At the expiry second and after: expired, the same boundary as for runners.
        for now in [at, at + 1] {
            assert_eq!(
                enable_message(&name, &target, true, &outcome, now),
                format!(
                    "KEY in {place} is already enabled, but it expired on {} UTC, so runners still get \"not found\": set a new expiry with `serafd var expire`",
                    format_utc(at)
                ),
                "now {now}"
            );
        }
        // Switching off an expired, enabled variable is a change, not a note.
        assert!(enable_message(&name, &target, false, &outcome, at + 1).contains("disabled in"));
    }

    #[test]
    fn enabling_an_expired_variable_says_it_is_still_withheld() {
        let store = unsealed_store();
        let at = crate::ca::now_secs() + 2;
        let r = lifecycle_set(
            &store,
            env_target(),
            "K",
            LifecycleChange {
                enabled: None,
                expiry: ExpirySpec::At(at),
                reminders: None,
            },
            true,
        );
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        switch_to(&store, env_target(), "K", false);
        wait_past(at);
        let r = switch_to(&store, env_target(), "K", true);
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert!(
            r.message.starts_with("K is enabled, but it expired on "),
            "{}",
            r.message
        );
        assert!(
            r.message.contains("runners still get \"not found\""),
            "{}",
            r.message
        );
        assert!(r.message.contains("`serafd var expire`"), "{}", r.message);
        // The expired state is listed, and a value update keeps the old expiry.
        let listed = decode_list(&call(&store, Request::VarList(Selector::All)).body).unwrap();
        assert_eq!(listed.entries[0].lifecycle.unwrap().expires_at, Some(at));
        let r = set(&store, env_target(), "K", SecuredChoice::Keep, false, b"v2");
        assert!(r.message.contains("it expired on "), "{}", r.message);
        assert!(
            r.message
                .contains("set a new expiry with `serafd var expire`"),
            "{}",
            r.message
        );
        // Counted as expired by `status`.
        let counts = counts(&store, crate::ca::now_secs()).unwrap();
        assert_eq!(
            (counts.expiring, counts.expired, counts.disabled),
            (0, 1, 0)
        );
    }

    #[test]
    fn lifecycle_commands_never_create_and_refuse_with_the_next_step() {
        let store = unsealed_store();
        // A repository or an environment that does not exist is not found, and the
        // advice is not `--create` (these commands never create).
        for target in [
            Selector::Repository(slug("nope")),
            Selector::Environment(slug("nope"), env("production")),
        ] {
            for r in [
                switch_to(&store, target.clone(), "K", true),
                expire_to(&store, target.clone(), "K", ExpirySpec::Never),
            ] {
                assert_eq!(r.status, Status::NotFound);
                assert!(
                    r.message.contains("repository 'nope' does not exist"),
                    "{}",
                    r.message
                );
                assert!(r.message.contains("`serafd var ls`"), "{}", r.message);
                assert!(!r.message.contains("--create"), "{}", r.message);
            }
        }
        set(&store, env_target(), "K", SecuredChoice::Keep, true, b"v");
        let r = switch_to(
            &store,
            Selector::Environment(slug("myapp"), env("staging")),
            "K",
            true,
        );
        assert_eq!(r.status, Status::NotFound);
        assert!(
            r.message
                .contains("environment 'staging' does not exist in repository 'myapp'"),
            "{}",
            r.message
        );
        assert!(!r.message.contains("--create"), "{}", r.message);
        // A variable that is not defined in that scope.
        for r in [
            switch_to(&store, env_target(), "NOPE", false),
            expire_to(&store, env_target(), "NOPE", ExpirySpec::Never),
        ] {
            assert_eq!(r.status, Status::NotFound);
            assert_eq!(
                r.message,
                "NOPE does not exist in environment myapp/production: see `serafd var ls`"
            );
        }
        // Nothing was written.
        assert!(store.list_variable_lifecycles().unwrap().is_empty());
    }

    #[test]
    fn a_sealed_or_uninitialized_store_is_an_invalid_state_for_the_lifecycle_requests() {
        let fresh = Store::open_in_memory().unwrap();
        let sealed = unsealed_store();
        sealed.seal();
        for (store, state) in [
            (&fresh, WireState::Uninitialized),
            (&sealed, WireState::Sealed),
        ] {
            for req in [
                Request::VarEnable {
                    target: Selector::Global,
                    name: name("K"),
                    enable: true,
                },
                Request::VarExpire {
                    target: Selector::Global,
                    name: name("K"),
                    change: LifecycleChange {
                        enabled: None,
                        expiry: ExpirySpec::Never,
                        reminders: None,
                    },
                },
            ] {
                let r = call(store, req);
                assert_eq!((r.status, r.state), (Status::InvalidState, state));
                assert!(r.body.is_empty());
            }
        }
    }

    #[test]
    fn a_failed_access_check_refuses_lifecycle_changes_names_the_next_step_and_marks_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        {
            let store = Store::open(&path).unwrap();
            let key = RecoveryKey::generate().unwrap();
            let r = dispatch(
                &store,
                kdf(),
                Request::Init {
                    passphrase: secret(PW),
                    recovery_key: secret(key.to_text().expose_secret().as_bytes()),
                },
            );
            assert_eq!(r.status, Status::Ok);
            set(&store, env_target(), "K", SecuredChoice::Keep, true, b"v");
            let r = switch_to(&store, env_target(), "K", false);
            assert_eq!(r.status, Status::Ok);
        }
        // A volume writer edits the lifecycle row behind the daemon's back.
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            let changed = conn
                .execute(
                    "UPDATE variable_lifecycle SET updated_at = updated_at + 1",
                    [],
                )
                .unwrap();
            assert_eq!(changed, 1);
        }
        let store = Store::open(&path).unwrap();
        let r = call(&store, Request::Unseal(secret(PW)));
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        // The listing still works, but does not show a lifecycle it cannot trust.
        let listed = decode_list(&call(&store, Request::VarList(Selector::All)).body).unwrap();
        assert_eq!(listed.entries.len(), 1);
        assert_eq!(listed.entries[0].lifecycle, None);
        // Every lifecycle change is refused with the way out; so is creating a variable.
        let refused = [
            switch_to(&store, env_target(), "K", true),
            expire_to(&store, env_target(), "K", ExpirySpec::Never),
            lifecycle_set(
                &store,
                env_target(),
                "NEW",
                LifecycleChange::default(),
                false,
            ),
        ];
        for r in refused {
            assert_eq!(r.status, Status::AccessFailed, "{}", r.message);
            assert!(
                r.message
                    .contains("the access data failed its integrity check"),
                "{}",
                r.message
            );
            assert!(
                r.message.contains("`serafd access verify`"),
                "{}",
                r.message
            );
            assert!(
                r.message.contains("`serafd access accept`"),
                "{}",
                r.message
            );
        }
        // Updating the value of an existing variable still works.
        let r = set(&store, env_target(), "K", SecuredChoice::Keep, false, b"v2");
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        // `status` counts nothing it cannot trust.
        assert_eq!(counts(&store, crate::ca::now_secs()), None);
    }

    #[test]
    fn status_counts_expiring_expired_and_disabled_variables() {
        let store = unsealed_store();
        let now = crate::ca::now_secs();
        assert_eq!(
            counts(&store, now).map(|c| (c.expiring, c.expired, c.disabled)),
            Some((0, 0, 0))
        );
        for (n, change) in [
            ("SOON", ExpirySpec::At(now + 5 * 86_400)),
            ("LATER", ExpirySpec::Days(90)),
            ("EDGE", ExpirySpec::At(now + 30 * 86_400)),
        ] {
            let r = lifecycle_set(
                &store,
                env_target(),
                n,
                LifecycleChange {
                    enabled: None,
                    expiry: change,
                    reminders: None,
                },
                true,
            );
            assert_eq!(r.status, Status::Ok, "{}", r.message);
        }
        set(&store, env_target(), "OFF", SecuredChoice::Keep, true, b"v");
        switch_to(&store, env_target(), "OFF", false);
        assert_eq!(
            counts(&store, now).map(|c| (c.expiring, c.expired, c.disabled)),
            Some((2, 0, 1))
        );
        // A sealed store reports nothing.
        store.seal();
        assert_eq!(counts(&store, now), None);
    }
}
