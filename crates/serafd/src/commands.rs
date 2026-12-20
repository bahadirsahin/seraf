//! The client subcommands and their exit codes.

use std::io::{self, Write};
use std::path::Path;

use seraf_store::{RecoveryKey, RecoveryKeyId};
use zeroize::Zeroizing;

use crate::control::cas::{CaActivateRecord, CaPlanRecord, CaReplaceRecord, CaRotateRecord, texts};
use crate::control::protocol::CaAction;
use crate::control::records::{RekeyOutcomeRecord, RekeyPlanRecord, StatusInfo};
use crate::control::{
    ClientError, ProtocolError, Request, Response, Secret, Status, Timeouts, WireRecovery,
    WireState, call, call_with,
};
use crate::interactive::{
    Attempts, MAX_ATTEMPTS, confirm_new_recovery_key, confirm_yes, confirm_yn, enter_recovery_key,
    existing_passphrase, give_up, new_passphrase, new_passphrase_prompted,
};

/// Success. For `status` only when unsealed; for `recovery status` only when a key is present.
pub const EXIT_OK: u8 = 0;
/// Errors, invalid state, bad request, no terminal, server uid mismatch, cancelled;
/// for `var` also not found and conflict.
pub const EXIT_ERROR: u8 = 1;
/// Wrong, rejected or mismatched passphrase or recovery key, an unconfirmed key, or a refused peer.
pub const EXIT_DENIED: u8 = 3;
/// The daemon is unreachable; for `status` and `var` also sealed or uninitialized.
pub const EXIT_DOWN: u8 = 4;

/// Which client command is running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `init`
    Init,
    /// `unseal`
    Unseal,
    /// `unseal --recovery`
    UnsealRecovery,
    /// `seal`
    Seal,
    /// `status`
    Status,
    /// `health`
    Health,
    /// `passphrase change`
    PassphraseChange,
    /// `passphrase reset`
    PassphraseReset,
    /// `recovery rotate`
    RecoveryRotate,
    /// `rekey`
    Rekey,
    /// `backup`
    Backup,
    /// `recovery status`
    RecoveryStatus,
    /// `ca init`
    CaInit,
    /// `ca show`
    CaShow,
    /// `ca replace`
    CaReplace,
    /// `ca rotate`
    CaRotate,
    /// `ca activate`
    CaActivate,
    /// `var set`
    VarSet,
    /// `var ls`
    VarList,
    /// `var rm`
    VarDelete,
    /// `identity`, `rule`, `token`, `env` and `access`
    Access,
}

/// The word `recovery status` prints, and its exit code.
fn recovery_status_line(resp: &Response) -> (String, u8) {
    match (resp.state, resp.recovery) {
        (WireState::Uninitialized, _) => ("uninitialized".into(), EXIT_DOWN),
        (_, WireRecovery::Present(id)) => (RecoveryKeyId::from_bytes(id).to_string(), EXIT_OK),
        (_, WireRecovery::Missing) => ("none".into(), EXIT_DOWN),
        (_, WireRecovery::Damaged) => ("damaged".into(), EXIT_ERROR),
        (_, WireRecovery::NotReported) => ("unknown".into(), EXIT_ERROR),
    }
}

/// Maps a daemon response to the process exit code.
#[must_use]
pub fn exit_code_for_response(kind: Kind, resp: &Response) -> u8 {
    match kind {
        // Any answer in any seal state means the daemon is up.
        Kind::Health => {
            if resp.status == Status::Ok {
                EXIT_OK
            } else {
                EXIT_ERROR
            }
        }
        Kind::Status => match resp.status {
            // A failed integrity check of the access data is an error, however the seal.
            Status::Ok if status_info(resp).is_some_and(|i| i.access_failed()) => EXIT_ERROR,
            Status::Ok if resp.state == WireState::Unsealed => EXIT_OK,
            Status::Ok => EXIT_DOWN,
            other => denied_or_error(other),
        },
        Kind::RecoveryStatus => match resp.status {
            Status::Ok => recovery_status_line(resp).1,
            other => denied_or_error(other),
        },
        // Like `status`, a sealed or uninitialized store is 4; not found and
        // conflict are 1.
        Kind::VarSet
        | Kind::VarList
        | Kind::VarDelete
        | Kind::CaInit
        | Kind::CaShow
        | Kind::Access => match resp.status {
            Status::Ok => EXIT_OK,
            Status::InvalidState
                if matches!(resp.state, WireState::Sealed | WireState::Uninitialized) =>
            {
                EXIT_DOWN
            }
            other => denied_or_error(other),
        },
        Kind::Init
        | Kind::Unseal
        | Kind::UnsealRecovery
        | Kind::Seal
        | Kind::PassphraseChange
        | Kind::PassphraseReset
        | Kind::RecoveryRotate
        // `backup`: 0, 1, 3 for a refused peer, or (from the call itself) 4.
        | Kind::Rekey
        | Kind::CaReplace
        | Kind::CaRotate
        | Kind::CaActivate
        | Kind::Backup => match resp.status {
            Status::Ok => EXIT_OK,
            other => denied_or_error(other),
        },
    }
}

const fn denied_or_error(status: Status) -> u8 {
    match status {
        Status::Forbidden
        | Status::WrongPassphrase
        | Status::PassphraseRejected
        | Status::WrongRecoveryKey => EXIT_DENIED,
        _ => EXIT_ERROR,
    }
}

/// Maps a client failure to the process exit code.
#[must_use]
pub fn exit_code_for_error(kind: Kind, err: &ClientError) -> u8 {
    match (kind, err) {
        // The container is unhealthy whenever the daemon cannot be asked.
        (Kind::Health, _) => EXIT_ERROR,
        (_, ClientError::NotRunning(_)) => EXIT_DOWN,
        _ => EXIT_ERROR,
    }
}

/// Runs a client command and returns its exit code.
#[must_use]
pub fn run_client(kind: Kind, socket: &Path) -> u8 {
    match kind {
        Kind::Status => simple(kind, socket, &Request::Status, Timeouts::INTERACTIVE),
        Kind::Health | Kind::RecoveryStatus => {
            simple(kind, socket, &Request::Status, Timeouts::HEALTH)
        }
        Kind::Seal => simple(kind, socket, &Request::Seal, Timeouts::INTERACTIVE),
        Kind::CaInit => simple(kind, socket, &Request::CaInit, Timeouts::INTERACTIVE),
        Kind::CaShow => simple(kind, socket, &Request::CaShow, Timeouts::INTERACTIVE),
        Kind::Init => init(socket),
        Kind::Unseal => unseal(socket),
        Kind::UnsealRecovery => recover(kind, socket, false).unwrap_or_else(|code| code),
        Kind::PassphraseReset => recover(kind, socket, true).unwrap_or_else(|code| code),
        Kind::PassphraseChange => change(socket).unwrap_or_else(|code| code),
        Kind::RecoveryRotate => rotate(socket).unwrap_or_else(|code| code),
        Kind::Rekey => rekey(socket).unwrap_or_else(|code| code),
        Kind::CaReplace => ca_replace(socket),
        // The `var` commands carry their own arguments: see `crate::var`.
        // `backup` carries its own arguments: see `crate::backup`.
        // `ca rotate` and `ca activate` carry `--yes`: see `ca_rotate` and `ca_activate`.
        Kind::VarSet
        | Kind::VarList
        | Kind::VarDelete
        | Kind::Access
        | Kind::Backup
        | Kind::CaRotate
        | Kind::CaActivate => EXIT_ERROR,
    }
}

/// The status record in a `status` answer; `None` for an answer without one.
fn status_info(resp: &Response) -> Option<StatusInfo> {
    StatusInfo::decode(&resp.body).ok()
}

fn simple(kind: Kind, socket: &Path, req: &Request, timeouts: Timeouts) -> u8 {
    conclude(kind, call_with(socket, req, timeouts))
}

/// Reports the outcome of a call and returns the exit code.
fn conclude(kind: Kind, result: Result<Response, ClientError>) -> u8 {
    match result {
        Ok(resp) => {
            report(kind, &resp);
            exit_code_for_response(kind, &resp)
        }
        Err(e) => {
            // After a broken connection the key commands print their own advice (see
            // `key_advice`): "run the command again" would be unsafe there.
            let key_kind = matches!(kind, Kind::Init | Kind::RecoveryRotate | Kind::Rekey);
            let unknown_outcome = !matches!(
                e,
                ClientError::NotRunning(_)
                    | ClientError::ServerUidMismatch
                    | ClientError::NotSent(_)
            );
            if !(key_kind && unknown_outcome) {
                match &e {
                    ClientError::Protocol(ProtocolError::Truncated | ProtocolError::Io(_)) => {
                        eprintln!("serafd: {e}, then run the command again");
                    }
                    _ => eprintln!("serafd: {e}"),
                }
            }
            exit_code_for_error(kind, &e)
        }
    }
}

fn say(text: &str) {
    // A closed stdout must not turn into a panic or a different exit code.
    let _ = writeln!(io::stdout(), "{text}");
}

fn report(kind: Kind, resp: &Response) {
    let mut err = io::stderr();
    // A closed stdout must not turn into a panic or a different exit code.
    let _ = match (kind, resp.status) {
        // The state, then the access data, the CA and the runner API once unsealed.
        (Kind::Status, Status::Ok) if resp.state == WireState::Unsealed => {
            let lines = status_info(resp)
                .map(|info| info.lines(crate::ca::now_secs()))
                .unwrap_or_default();
            let mut text = resp.state.as_str().to_owned();
            for line in lines {
                text.push('\n');
                text.push_str(&line);
            }
            writeln!(io::stdout(), "{text}")
        }
        (Kind::Status | Kind::Health, Status::Ok) => {
            writeln!(io::stdout(), "{}", resp.state.as_str())
        }
        (Kind::RecoveryStatus, Status::Ok) => {
            writeln!(io::stdout(), "{}", recovery_status_line(resp).0)
        }
        (_, Status::Ok) => writeln!(io::stdout(), "{}", resp.message),
        _ => writeln!(err, "serafd: {}", resp.message),
    };
    let warns = resp.status == Status::Ok && matches!(kind, Kind::Status | Kind::Unseal);
    if let Some(warning) = recovery_warning(resp.recovery).filter(|_| warns) {
        let _ = writeln!(err, "{warning}");
    }
}

/// A warning for stores that cannot be recovered from a lost passphrase.
fn recovery_warning(recovery: WireRecovery) -> Option<&'static str> {
    match recovery {
        WireRecovery::Missing => {
            Some("warning: this store has no recovery key; create one with: serafd recovery rotate")
        }
        WireRecovery::Damaged => Some(
            "warning: the recovery key record is damaged: see the daemon log, then restore the database from a backup",
        ),
        WireRecovery::NotReported | WireRecovery::Present(_) => None,
    }
}

/// Asks the daemon for its state before prompting, so a missing daemon does not cost a typed passphrase.
fn probe(socket: &Path) -> Result<Response, u8> {
    match call_with(socket, &Request::Status, Timeouts::HEALTH) {
        Ok(resp) if resp.status == Status::Ok => Ok(resp),
        Ok(resp) => {
            eprintln!("serafd: {}", resp.message);
            Err(exit_code_for_response(Kind::Status, &resp).max(EXIT_ERROR))
        }
        Err(e) => {
            eprintln!("serafd: {e}");
            Err(exit_code_for_error(Kind::Status, &e))
        }
    }
}

/// A copy of a secret in its own zeroized buffer of exact size.
fn dup(secret: &Secret) -> Secret {
    let mut copy = Zeroizing::new(Vec::with_capacity(secret.len()));
    copy.extend_from_slice(secret);
    copy
}

/// The written form of a key, in a zeroized buffer of exact size.
fn key_secret(key: &RecoveryKey) -> Secret {
    let text = key.to_text();
    let bytes = text.expose_secret().as_bytes();
    let mut copy = Zeroizing::new(Vec::with_capacity(bytes.len()));
    copy.extend_from_slice(bytes);
    copy
}

fn fail(message: &str) -> u8 {
    eprintln!("serafd: {message}");
    EXIT_ERROR
}

fn init(socket: &Path) -> u8 {
    init_inner(socket).unwrap_or_else(|code| code)
}

fn init_inner(socket: &Path) -> Result<u8, u8> {
    let state = probe(socket)?.state;
    if state != WireState::Uninitialized {
        return Err(fail(&format!(
            "already initialized (the store is {}): see `serafd status`, or run `serafd unseal` if it is sealed",
            state.as_str()
        )));
    }
    let passphrase = new_passphrase()?;
    let key = RecoveryKey::generate().map_err(|e| fail(&e.to_string()))?;
    // Nothing is sent before the key is confirmed, so a cancel leaves nothing behind.
    confirm_new_recovery_key(&key, "Recovery key")?;
    let result = call(
        socket,
        &Request::Init {
            passphrase,
            recovery_key: key_secret(&key),
        },
    );
    let advice = key_advice(&result, key.id(), "recovery key shown", Wording::Install);
    let code = conclude(Kind::Init, result);
    if let Some(text) = advice {
        eprintln!("serafd: {text}");
    }
    Ok(code)
}

/// Which command a recovery key advice is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wording {
    /// `init` and `recovery rotate`: the key was either installed or not.
    Install,
    /// `rekey`: everything else changed with it.
    Rekey,
}

/// What to tell the operator about a recovery key that was shown, after the
/// request that was meant to install it. `None` when it was installed.
///
/// Only an answer from the daemon says the key was not installed. A transport
/// error after the request went out leaves the outcome unknown: the daemon may
/// have committed the key before the connection failed.
fn key_advice(
    result: &Result<Response, ClientError>,
    id: RecoveryKeyId,
    name: &str,
    wording: Wording,
) -> Option<String> {
    match result {
        Ok(resp) if resp.status == Status::Ok => None,
        Ok(_) => Some(format!("the {name} was not installed; discard it")),
        Err(
            ClientError::NotRunning(_) | ClientError::ServerUidMismatch | ClientError::NotSent(_),
        ) => Some(format!(
            "nothing was changed; the {name} was not installed; discard it"
        )),
        Err(_) if wording == Wording::Rekey => Some(format!(
            "the outcome is unknown: the daemon may have finished the rekey. \
             Run `serafd recovery status` (after `serafd status`): if it reports ID {id}, \
             the rekey finished: keep the {name} and destroy the old sheet; \
             otherwise discard the {name}, because the old passphrase and recovery key still work"
        )),
        Err(_) => Some(format!(
            "the outcome is unknown: the daemon may have installed the {name}. \
             Run `serafd recovery status` (after `serafd status`): keep the {name} \
             only if it reports ID {id}, otherwise discard it"
        )),
    }
}

fn unseal(socket: &Path) -> u8 {
    unseal_inner(socket).unwrap_or_else(|code| code)
}

fn unseal_inner(socket: &Path) -> Result<u8, u8> {
    match probe(socket)?.state {
        WireState::Sealed => {}
        WireState::Unsealed => {
            say("already unsealed");
            return Ok(EXIT_OK);
        }
        _ => return Err(fail("not initialized; run `serafd init` first")),
    }
    let passphrase = existing_passphrase("Unseal passphrase: ")?;
    Ok(conclude(
        Kind::Unseal,
        call(socket, &Request::Unseal(passphrase)),
    ))
}

/// `unseal --recovery` (sealed stores only) and `passphrase reset` (any state).
fn recover(kind: Kind, socket: &Path, allow_unsealed: bool) -> Result<u8, u8> {
    let probed = probe(socket)?;
    match probed.state {
        WireState::Uninitialized | WireState::Unknown => {
            return Err(fail("not initialized; run `serafd init` first"));
        }
        WireState::Unsealed if !allow_unsealed => {
            say("already unsealed");
            say("To set a new passphrase with the recovery key anyway: serafd passphrase reset");
            return Ok(EXIT_OK);
        }
        _ => {}
    }
    let id = match probed.recovery {
        WireRecovery::Present(id) => RecoveryKeyId::from_bytes(id),
        WireRecovery::Missing => {
            return Err(fail(
                "this store has no recovery key: unseal it with the passphrase, then run `serafd recovery rotate`",
            ));
        }
        WireRecovery::Damaged => {
            return Err(fail(
                "the recovery key record is damaged: see the daemon log, then restore the database from a backup",
            ));
        }
        WireRecovery::NotReported => {
            return Err(fail(
                "the recovery state is unknown: run `serafd status`, then try again",
            ));
        }
    };
    let mut key = enter_recovery_key(id)?;
    let new_passphrase = new_passphrase()?;
    let mut attempts = Attempts::new(MAX_ATTEMPTS);
    loop {
        let req = Request::Recover {
            recovery_key: key_secret(&key),
            new_passphrase: dup(&new_passphrase),
        };
        match call(socket, &req) {
            Ok(resp) if resp.status == Status::WrongRecoveryKey => {
                eprintln!("serafd: {}", resp.message);
                if !attempts.fail() {
                    return Ok(give_up());
                }
                key = enter_recovery_key(id)?;
            }
            other => {
                let code = conclude(kind, other);
                if code == EXIT_OK {
                    say(
                        "If anyone else may have seen the recovery key, replace it: \
                         serafd recovery rotate",
                    );
                }
                return Ok(code);
            }
        }
    }
}

fn change(socket: &Path) -> Result<u8, u8> {
    if matches!(
        probe(socket)?.state,
        WireState::Uninitialized | WireState::Unknown
    ) {
        return Err(fail("not initialized; run `serafd init` first"));
    }
    let prompt = "Current unseal passphrase: ";
    let mut current = existing_passphrase(prompt)?;
    let new = new_passphrase()?;
    let mut attempts = Attempts::new(MAX_ATTEMPTS);
    loop {
        let req = Request::ChangePassphrase {
            current: dup(&current),
            new: dup(&new),
        };
        match call(socket, &req) {
            Ok(resp)
                if matches!(
                    resp.status,
                    Status::WrongPassphrase | Status::PassphraseRejected
                ) =>
            {
                eprintln!("serafd: {}", resp.message);
                if !attempts.fail() {
                    return Ok(give_up());
                }
                current = existing_passphrase(prompt)?;
            }
            other => return Ok(conclude(Kind::PassphraseChange, other)),
        }
    }
}

fn rotate(socket: &Path) -> Result<u8, u8> {
    match probe(socket)?.state {
        WireState::Unsealed => {}
        WireState::Sealed => return Err(fail("the store is sealed: run `serafd unseal` first")),
        _ => return Err(fail("not initialized; run `serafd init` first")),
    }
    let prompt = "Unseal passphrase: ";
    let mut passphrase = existing_passphrase(prompt)?;
    let key = RecoveryKey::generate().map_err(|e| fail(&e.to_string()))?;
    confirm_new_recovery_key(&key, "New recovery key")?;
    let mut attempts = Attempts::new(MAX_ATTEMPTS);
    loop {
        let req = Request::RotateRecovery {
            passphrase: dup(&passphrase),
            new_recovery_key: key_secret(&key),
        };
        match call(socket, &req) {
            Ok(resp)
                if matches!(
                    resp.status,
                    Status::WrongPassphrase | Status::PassphraseRejected
                ) =>
            {
                eprintln!("serafd: {}", resp.message);
                if attempts.fail() {
                    // The daemon refused this key, so a cancelled re-prompt must not
                    // leave the operator believing it was installed.
                    passphrase = existing_passphrase(prompt).inspect_err(|_| {
                        eprintln!("serafd: the new recovery key was not installed; discard it");
                    })?;
                } else {
                    eprintln!("serafd: the new recovery key was not installed; discard it");
                    return Ok(give_up());
                }
            }
            other => {
                let advice = key_advice(&other, key.id(), "new recovery key", Wording::Install);
                let code = conclude(Kind::RecoveryRotate, other);
                if let Some(text) = advice {
                    eprintln!("serafd: {text}");
                }
                return Ok(code);
            }
        }
    }
}

/// Two figures and a noun: `3 values`, `1 value`.
fn counted(n: u32, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A list of names for one line, with the rest counted.
fn names(listed: &[String], total: u32) -> String {
    let more = usize::try_from(total).map_or(0, |t| t.saturating_sub(listed.len()));
    let mut text = listed.join(", ");
    if more > 0 {
        text.push_str(" and ");
        text.push_str(&more.to_string());
        text.push_str(" more");
    }
    text
}

fn mib(bytes: u64) -> u64 {
    bytes.div_ceil(1 << 20)
}

/// What the plan says, before the operator confirms.
fn plan_lines(plan: &RekeyPlanRecord) -> Vec<String> {
    let mut lines = vec![format!(
        "Rekey plan: master key id {} becomes {}",
        plan.master_key_id,
        plan.master_key_id.saturating_add(1)
    )];
    lines.push(format!(
        "  re-encrypted under the new key: {}, {}, {}, {}",
        counted(plan.values, "stored value version", "stored value versions"),
        counted(plan.notes, "variable note", "variable notes"),
        counted(plan.credentials, "UI credential", "UI credentials"),
        counted(plan.ca_keys, "CA key", "CA keys")
    ));
    if plan.generation > 0 {
        lines.push(format!(
            "  access data: generation {} -> {}",
            plan.generation,
            plan.generation.saturating_add(1)
        ));
    }
    if plan.unused_tokens > 0 {
        lines.push(format!(
            "  {} for {} will stop working: create new ones afterwards with `serafd token create NAME`",
            counted(
                plan.unused_tokens,
                "unused enrollment token",
                "unused enrollment tokens"
            ),
            names(&plan.token_identities, plan.unused_tokens)
        ));
    }
    if plan.users_signed_out_count > 0 {
        lines.push(format!(
            "  {} will be signed out and get new recovery codes at their next sign-in: {}",
            counted(plan.users_signed_out_count, "UI user", "UI users"),
            names(&plan.users_signed_out, plan.users_signed_out_count)
        ));
    }
    lines.push("  runners keep working; their requests wait a few seconds".to_owned());
    if let Some(free) = plan.free_bytes {
        lines.push(format!(
            "  database: {} MiB, {} MiB free on its volume",
            mib(plan.database_bytes),
            free >> 20
        ));
    }
    lines.push(
        "  a new recovery key replaces the old one; the old passphrase and key stop working"
            .to_owned(),
    );
    lines
}

/// What the rekey did and what to do now.
fn outcome_lines(done: &RekeyOutcomeRecord) -> Vec<String> {
    let new_key = RecoveryKeyId::from_bytes(done.recovery_key);
    let mut lines = vec![
        format!(
            "master key replaced: key id {} -> {}, access generation {}",
            done.previous_master_key_id, done.master_key_id, done.generation
        ),
        format!(
            "re-encrypted {}, {}, {}, {}",
            counted(done.values, "stored value version", "stored value versions"),
            counted(done.notes, "variable note", "variable notes"),
            counted(done.credentials, "UI credential", "UI credentials"),
            counted(done.ca_keys, "CA key", "CA keys")
        ),
        if done.passphrase_kept {
            "the unseal passphrase is unchanged".to_owned()
        } else {
            "the unseal passphrase is the new one".to_owned()
        },
        "Next steps:".to_owned(),
    ];
    let old = done
        .previous_recovery_key
        .map(|id| format!(" (the old one was {})", RecoveryKeyId::from_bytes(id)))
        .unwrap_or_default();
    lines.push(format!(
        "  1. keep the new recovery key (ID {new_key}) and destroy the old sheet{old}"
    ));
    lines.push(
        "  2. take a new backup, and delete older backups if a credential leaked: they still open with the old credentials"
            .to_owned(),
    );
    let mut step = 3;
    if !done.tokens_deleted.is_empty() {
        lines.push(format!(
            "  {step}. create new enrollment tokens with `serafd token create NAME` for: {}",
            done.tokens_deleted.join(", ")
        ));
        step += 1;
    }
    if done.users_signed_out_count > 0 {
        lines.push(format!(
            "  {step}. tell the signed-out UI users to sign in again: {}",
            names(&done.users_signed_out, done.users_signed_out_count)
        ));
        step += 1;
    }
    lines.push(format!(
        "  {step}. after a confirmed leak of a credential together with a copy of the database: also rotate every secret at its source, run `serafd user reset NAME` for each UI user, and read \"Limits of a rekey\" in docs/operations.md"
    ));
    lines
}

/// The checks and the question before any secret is typed: the seal state, the plan, its
/// blockers and the `yes`.
fn rekey_plan_confirmed(socket: &Path) -> Result<(), u8> {
    match probe(socket)?.state {
        WireState::Unsealed => {}
        WireState::Sealed => {
            return Err(fail(
                "the store is sealed: run `serafd unseal`, then `serafd rekey` again",
            ));
        }
        _ => {
            return Err(fail(
                "the store is not initialized: there is no master key to replace; run `serafd init`",
            ));
        }
    }
    let planned = call(socket, &Request::RekeyPlan).map_err(|e| {
        eprintln!("serafd: {e}");
        exit_code_for_error(Kind::Rekey, &e)
    })?;
    if planned.status != Status::Ok {
        eprintln!("serafd: {}", planned.message);
        return Err(exit_code_for_response(Kind::Rekey, &planned).max(EXIT_ERROR));
    }
    let plan = RekeyPlanRecord::decode(&planned.body).map_err(|_| {
        fail("bad answer from serafd: the plan is malformed: use the `serafd` command of the same version as the daemon, then try again")
    })?;
    if !plan.blockers.is_empty() {
        eprintln!("serafd: a rekey cannot go ahead yet, nothing was changed:");
        for blocker in &plan.blockers {
            eprintln!("serafd: {blocker}");
        }
        return Err(EXIT_ERROR);
    }
    for line in plan_lines(&plan) {
        say(&line);
    }
    confirm_yes("Continue? Type yes: ", "`serafd rekey`")?;
    Ok(())
}

/// `rekey` (ADR 0022): the plan, a confirmation, the passphrases, the new recovery key, then
/// the request.
fn rekey(socket: &Path) -> Result<u8, u8> {
    rekey_plan_confirmed(socket)?;
    let prompt = "Current unseal passphrase: ";
    let mut current = existing_passphrase(prompt)?;
    say("To keep the current passphrase, type it again as the new one.");
    let new = new_passphrase_prompted("New unseal passphrase (type the current one to keep it): ")?;
    let key = RecoveryKey::generate().map_err(|e| fail(&e.to_string()))?;
    // Nothing is sent before the key is confirmed, so a cancel leaves nothing behind.
    confirm_new_recovery_key(&key, "New recovery key")?;
    let mut attempts = Attempts::new(MAX_ATTEMPTS);
    loop {
        // An empty passphrase cannot be sent: ask again, as for a wrong one.
        if current.is_empty() {
            eprintln!("serafd: the passphrase is empty: type your current unseal passphrase");
            if !attempts.fail() {
                eprintln!(
                    "serafd: nothing was changed; the new recovery key was not installed: discard it"
                );
                return Ok(give_up());
            }
            current = existing_passphrase(prompt).inspect_err(|_| {
                eprintln!(
                    "serafd: nothing was changed; the new recovery key was not installed: discard it"
                );
            })?;
            continue;
        }
        let req = Request::Rekey {
            passphrase: dup(&current),
            new_passphrase: dup(&new),
            new_recovery_key: key_secret(&key),
        };
        match call(socket, &req) {
            Ok(resp)
                if matches!(
                    resp.status,
                    Status::WrongPassphrase | Status::PassphraseRejected
                ) =>
            {
                eprintln!("serafd: {}", resp.message);
                if attempts.fail() {
                    // The daemon refused this key, so a cancelled re-prompt must not
                    // leave the operator believing it was installed.
                    current = existing_passphrase(prompt).inspect_err(|_| {
                        eprintln!(
                            "serafd: nothing was changed; the new recovery key was not installed: discard it"
                        );
                    })?;
                } else {
                    eprintln!(
                        "serafd: nothing was changed; the new recovery key was not installed: discard it"
                    );
                    return Ok(give_up());
                }
            }
            Ok(resp) if resp.status == Status::Ok => {
                if let Ok(done) = RekeyOutcomeRecord::decode(&resp.body) {
                    for line in outcome_lines(&done) {
                        say(&line);
                    }
                } else {
                    // The rekey is done whatever the body says.
                    say(&resp.message);
                    say(
                        "run `serafd recovery status` to read the new recovery key ID, and destroy the old sheet",
                    );
                }
                return Ok(EXIT_OK);
            }
            other => {
                let advice = key_advice(&other, key.id(), "new recovery key", Wording::Rekey);
                let code = conclude(Kind::Rekey, other);
                if let Some(text) = advice {
                    eprintln!("serafd: {text}");
                }
                return Ok(code);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ca replace (ADR 0023)
// ---------------------------------------------------------------------------

/// What the plan says, before the operator confirms.
#[must_use]
pub fn ca_plan_lines(plan: &CaPlanRecord) -> Vec<String> {
    let mut lines = vec![
        "CA replace plan".to_owned(),
        "  If a copy of the database leaked with a passphrase or recovery key, cancel and run `serafd rekey` first, then `serafd ca replace`: the new CA key must never exist under the leaked master key."
            .to_owned(),
    ];
    for ca in &plan.cas {
        lines.push(format!(
            "  deleted and distrusted at once: ca {} ({}) {}",
            ca.ca_id,
            ca_state_word(ca.state),
            ca.pin
        ));
    }
    lines.push(format!("  created: ca {}, with a new key", plan.next_ca_id));
    lines.push(format!(
        "  {} deleted: every runner certificate stops working, and the runner API restarts, so open connections end",
        counted(plan.certificates, "certificate record", "certificate records")
    ));
    if plan.identities_count > 0 {
        lines.push(format!(
            "  {} {} pending and must enroll again: {}",
            counted(
                plan.identities_count,
                "active identity",
                "active identities"
            ),
            if plan.identities_count == 1 {
                "becomes"
            } else {
                "become"
            },
            names(&plan.identities, plan.identities_count)
        ));
    }
    if plan.unused_tokens > 0 {
        lines.push(format!(
            "  {} deleted (for {}): create new ones afterwards with `serafd token create NAME`",
            counted(
                plan.unused_tokens,
                "unused enrollment token",
                "unused enrollment tokens"
            ),
            names(&plan.token_identities, plan.unused_tokens)
        ));
    }
    lines.push("  kept: the rules, the revoked identities and the used tokens' records".to_owned());
    lines.push(
        "  a backup taken before the replace brings back the old CA: take a new one afterwards, and delete the older ones"
            .to_owned(),
    );
    lines
}

fn ca_state_word(state: seraf_store::CaState) -> &'static str {
    match state {
        seraf_store::CaState::Active => "active",
        seraf_store::CaState::Next => "next",
        seraf_store::CaState::Retired => "retired",
    }
}

/// What the replace did and what to do now: the new pin and the next steps.
#[must_use]
pub fn ca_outcome_lines(done: &CaReplaceRecord) -> Vec<String> {
    let old = done
        .old_ca_ids
        .iter()
        .map(|id| format!("ca {id}"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut lines = vec![
        format!(
            "CA replaced: {old} deleted; the new CA is ca {}, access generation {}",
            done.new_ca_id, done.generation
        ),
        format!("new CA pin: {}", done.new_pin),
        format!(
            "expires: {} UTC",
            seraf_core::format_utc(done.new_not_after)
        ),
        format!(
            "{} deleted, {} must enroll again, {} deleted",
            counted(
                done.certificates_deleted,
                "certificate record",
                "certificate records"
            ),
            counted(done.identities_reset, "identity", "identities"),
            counted(done.tokens_deleted, "unused token", "unused tokens")
        ),
        "Next steps:".to_owned(),
        "  1. take a new backup, and delete the older ones: a backup from before the replace brings back the old CA"
            .to_owned(),
        "  2. rotate every secret at its source, and run `serafd user reset NAME` for each UI user"
            .to_owned(),
        format!(
            "  3. for each identity that must enroll again (see `serafd identity ls`): run `serafd token create NAME`, then give its holder the token and the new pin ({}) over a trusted channel, not through this server; on the runner run `seraf enroll --ca-pin {}` with the token",
            done.new_pin, done.new_pin
        ),
        "  4. on a machine that cannot enroll again soon, delete the seraf config directory: its jobs then fail, instead of trusting a server that may be fake"
            .to_owned(),
        "  5. if you ran this before `serafd rekey` after a leak, run `serafd rekey` now, then `serafd ca replace` again: the new CA key must not exist under the leaked master key"
            .to_owned(),
    ];
    if done.identities_reset == 0 {
        lines.retain(|l| !l.starts_with("  3. "));
    }
    lines
}

/// What to tell the operator when the connection broke after the request was sent.
/// `old_pin` is the pin of the CA that was active in the plan, if there was one.
#[must_use]
pub fn ca_replace_unknown_outcome(old_pin: Option<&str>) -> String {
    let old = old_pin.map_or_else(
        || "the active CA pin from the plan above".to_owned(),
        |pin| format!("the old one from the plan, {pin}"),
    );
    format!(
        "the outcome is unknown: the daemon may have finished the replace. Run `serafd ca show` and compare the active CA pin it prints with {old}: if it is different, the replace finished, and the new pin is the one to give to runners; if it is the same, nothing was changed, so run `serafd ca replace` again"
    )
}

/// `ca replace`: the plan, a confirmation on the terminal, then the request. Without a
/// terminal nothing is sent (there is no `--yes`, as for `rekey`).
fn ca_replace(socket: &Path) -> u8 {
    ca_replace_with(socket, || {
        confirm_yes("Continue? Type yes: ", "`serafd ca replace`")
    })
}

/// [`ca_replace`] with the confirmation given, so that tests need no terminal. `confirm`
/// returns an exit code when the operator declines or there is no terminal.
pub fn ca_replace_with(socket: &Path, confirm: impl FnOnce() -> Result<(), u8>) -> u8 {
    ca_replace_inner(socket, confirm).unwrap_or_else(|code| code)
}

fn ca_replace_inner(socket: &Path, confirm: impl FnOnce() -> Result<(), u8>) -> Result<u8, u8> {
    match probe(socket)?.state {
        WireState::Unsealed => {}
        WireState::Sealed => {
            return Err(fail(texts::SEALED));
        }
        _ => return Err(fail(texts::NOT_INITIALIZED)),
    }
    let planned = call(socket, &Request::CaPlan(CaAction::Replace)).map_err(|e| {
        eprintln!("serafd: {e}");
        exit_code_for_error(Kind::CaReplace, &e)
    })?;
    if planned.status != Status::Ok {
        eprintln!("serafd: {}", planned.message);
        return Err(exit_code_for_response(Kind::CaReplace, &planned).max(EXIT_ERROR));
    }
    let plan = CaPlanRecord::decode(&planned.body).map_err(|_| fail(texts::MALFORMED_PLAN))?;
    for line in ca_plan_lines(&plan) {
        say(&line);
    }
    confirm()?;
    let old_ids = plan.ca_ids();
    let old_pin = plan
        .cas
        .iter()
        .find(|ca| ca.state == seraf_store::CaState::Active)
        .map(|ca| ca.pin.clone());
    let result = call(
        socket,
        &Request::CaReplace {
            planned_ids: old_ids.clone(),
        },
    );
    match result {
        Ok(resp) if resp.status == Status::Ok => {
            if let Ok(done) = CaReplaceRecord::decode(&resp.body) {
                for line in ca_outcome_lines(&done) {
                    say(&line);
                }
            } else {
                // The replace is done whatever the body says.
                say(&resp.message);
                say("run `serafd ca show` to read the new CA pin");
            }
            Ok(EXIT_OK)
        }
        Ok(resp) => {
            eprintln!("serafd: {}", resp.message);
            Ok(exit_code_for_response(Kind::CaReplace, &resp).max(EXIT_ERROR))
        }
        Err(e) => {
            eprintln!("serafd: {e}");
            if !matches!(
                e,
                ClientError::NotRunning(_)
                    | ClientError::ServerUidMismatch
                    | ClientError::NotSent(_)
            ) {
                eprintln!("serafd: {}", ca_replace_unknown_outcome(old_pin.as_deref()));
            }
            Ok(exit_code_for_error(Kind::CaReplace, &e))
        }
    }
}

// ---------------------------------------------------------------------------
// ca rotate and ca activate (ADR 0023, section 1)
// ---------------------------------------------------------------------------

/// UTC text of a time for the plans and the outcomes.
fn utc(secs: i64) -> String {
    format!("{} UTC", seraf_core::format_utc(secs))
}

fn ca_pin_of(plan: &CaPlanRecord, id: u32) -> String {
    plan.cas
        .iter()
        .find(|c| c.ca_id == id)
        .map_or_else(|| "(unknown)".to_owned(), |c| c.pin.clone())
}

/// What the rotate plan says, before the operator confirms.
#[must_use]
pub fn ca_rotate_plan_lines(plan: &CaPlanRecord) -> Vec<String> {
    let now = crate::ca::now_secs();
    let mut lines = vec!["CA rotate plan".to_owned()];
    for ca in &plan.cas {
        lines.push(format!("  {}", ca.line(now)));
    }
    if plan.retired_to_delete != 0 {
        lines.push(format!(
            "  deleted: ca {} (retired): no certificate record names it any more",
            plan.retired_to_delete
        ));
    }
    lines.push(format!(
        "  created: ca {} as the next CA, with a new key; the active CA keeps signing",
        plan.next_ca_id
    ));
    lines.push(
        "  the runner API restarts with the next CA in the bundle that runners get at their next renewal; open connections end"
            .to_owned(),
    );
    lines.push(
        "  an activation is refused until every certificate issued before the next CA was trusted has ended or was renewed; `serafd status` says when it is ready"
            .to_owned(),
    );
    lines.push(
        "  this is for the normal CA lifetime: after a leak run `serafd rekey`, then `serafd ca replace` instead"
            .to_owned(),
    );
    lines
}

/// What the rotate did and what to do now.
#[must_use]
pub fn ca_rotate_outcome_lines(done: &CaRotateRecord) -> Vec<String> {
    let mut lines = vec![
        format!(
            "CA rotated: ca {} is the next CA, access generation {}",
            done.ca_id, done.generation
        ),
        format!("next CA pin: {}", done.pin),
        format!("expires: {}", utc(done.not_after)),
    ];
    if done.retired_deleted != 0 {
        lines.push(format!(
            "the retired ca {} was deleted",
            done.retired_deleted
        ));
    }
    lines.push(
        "runners pick up the next CA at their next renewal: no action on any machine".to_owned(),
    );
    lines.push(format!(
        "activation is possible once every machine has renewed, by {} at the latest; `serafd status` says when it is ready",
        utc(done.activate_by)
    ));
    lines.push(
        "Next step: run `serafd ca activate` once `serafd status` says the next CA is ready (a daily timer can run `serafd ca activate --yes`)"
            .to_owned(),
    );
    lines
}

/// What the activation plan says, before the operator confirms.
#[must_use]
pub fn ca_activate_plan_lines(plan: &CaPlanRecord) -> Vec<String> {
    let now = crate::ca::now_secs();
    let new_pin = ca_pin_of(plan, plan.activate_ca_id);
    let old_pin = ca_pin_of(plan, plan.retire_ca_id);
    let mut lines = vec!["CA activate plan".to_owned()];
    for ca in &plan.cas {
        lines.push(format!("  {}", ca.line(now)));
    }
    lines.push(format!(
        "  ca {} becomes active: the server certificate comes from it, and the runner API restarts, so open connections end",
        plan.activate_ca_id
    ));
    lines.push(format!(
        "  ca {} is retired and its key is destroyed: it no longer signs, and stays trusted only for certificates it issued, until they end",
        plan.retire_ca_id
    ));
    lines.push(format!(
        "  the enrollment pin changes from {old_pin} to {new_pin}: update provisioning and any script that hard-codes the pin"
    ));
    if plan.unused_tokens > 0 {
        lines.push(format!(
            "  {} kept (for {}): give their holders the new pin",
            counted(
                plan.unused_tokens,
                "unused enrollment token",
                "unused enrollment tokens"
            ),
            names(&plan.token_identities, plan.unused_tokens)
        ));
    }
    if plan.ready {
        lines.push(
            "  ready: yes, no certificate that the server accepts predates the next CA".to_owned(),
        );
    } else {
        lines.push(format!(
            "  ready: no, {} still use certificates issued before the next CA was trusted:",
            counted(plan.blocking_count, "identity", "identities")
        ));
        for b in &plan.blocking {
            lines.push(format!(
                "    {} (its certificate ends {})",
                b.identity,
                utc(b.not_after)
            ));
        }
        if let Some(by) = plan.ready_by {
            lines.push(format!(
                "  ready once every identity above has renewed, by {} at the latest",
                utc(by)
            ));
        }
    }
    lines
}

/// What the activation did and what to do now: the new pin.
#[must_use]
pub fn ca_activate_outcome_lines(done: &CaActivateRecord) -> Vec<String> {
    let mut lines = vec![
        format!(
            "CA activated: ca {} is active, ca {} is retired and its key was destroyed, access generation {}",
            done.activated_ca_id, done.retired_ca_id, done.generation
        ),
        format!(
            "the new enrollment pin is {}: update provisioning and any script that hard-codes the pin",
            done.pin
        ),
        format!("expires: {}", utc(done.not_after)),
    ];
    if done.tokens_kept > 0 {
        lines.push(format!(
            "{} kept (for {}): give their holders the new pin {}",
            counted(
                done.tokens_kept,
                "unused enrollment token",
                "unused enrollment tokens"
            ),
            names(&done.token_identities, done.tokens_kept),
            done.pin
        ));
    }
    lines.push(
        "runners drop the retired CA at their first renewal; it leaves the server's roots once no certificate it issued is accepted, and its row is deleted after their records are pruned (`serafd status` shows both times)"
            .to_owned(),
    );
    lines
}

/// Which rollover command is running.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rollover {
    Rotate,
    Activate,
}

impl Rollover {
    const fn word(self) -> &'static str {
        match self {
            Self::Rotate => "rotate",
            Self::Activate => "activate",
        }
    }

    const fn kind(self) -> Kind {
        match self {
            Self::Rotate => Kind::CaRotate,
            Self::Activate => Kind::CaActivate,
        }
    }

    const fn action(self) -> CaAction {
        match self {
            Self::Rotate => CaAction::Rotate,
            Self::Activate => CaAction::Activate,
        }
    }
}

/// `ca rotate [--yes]`: the plan, a confirmation (unless `--yes`), then the request.
#[must_use]
pub fn ca_rotate(socket: &Path, yes: bool) -> u8 {
    ca_rotate_with(socket, || confirm_for(Rollover::Rotate, yes))
}

/// `ca activate [--yes]`: the plan, a confirmation (unless `--yes`), then the request.
#[must_use]
pub fn ca_activate(socket: &Path, yes: bool) -> u8 {
    ca_activate_with(socket, || confirm_for(Rollover::Activate, yes))
}

fn confirm_for(which: Rollover, yes: bool) -> Result<(), u8> {
    if yes {
        return Ok(());
    }
    confirm_yn("Continue? [y/N] ", &texts::not_confirmed(which.word()))
}

/// [`ca_rotate`] with the confirmation given, so that tests need no terminal.
pub fn ca_rotate_with(socket: &Path, confirm: impl FnOnce() -> Result<(), u8>) -> u8 {
    ca_rollover_inner(socket, Rollover::Rotate, confirm).unwrap_or_else(|code| code)
}

/// [`ca_activate`] with the confirmation given, so that tests need no terminal.
pub fn ca_activate_with(socket: &Path, confirm: impl FnOnce() -> Result<(), u8>) -> u8 {
    ca_rollover_inner(socket, Rollover::Activate, confirm).unwrap_or_else(|code| code)
}

/// The CAs as `status` lists them, to find out what happened after a lost connection.
fn listed_cas(socket: &Path) -> Option<Vec<crate::control::cas::CaListEntry>> {
    let resp = call_with(socket, &Request::Status, Timeouts::HEALTH).ok()?;
    (resp.status == Status::Ok)
        .then(|| status_info(&resp))
        .flatten()
        .map(|info| info.cas)
        // An empty list is no evidence: the store may be sealed now, or the list unreadable.
        .filter(|cas| !cas.is_empty())
}

/// What to tell the operator when the connection broke after the request was sent: a
/// verdict from the CAs the daemon lists now, by pin, or the steps to check by hand.
fn lost_connection_text(socket: &Path, which: Rollover, plan: &CaPlanRecord) -> String {
    let old_pins: Vec<String> = plan.cas.iter().map(|c| c.pin.clone()).collect();
    let next_entry = plan
        .cas
        .iter()
        .find(|c| c.state == seraf_store::CaState::Next);
    let by_hand = match which {
        Rollover::Rotate => texts::rotate_unknown_outcome(plan.next_ca_id, &old_pins),
        Rollover::Activate => texts::activate_unknown_outcome(
            plan.activate_ca_id,
            &ca_pin_of(plan, plan.activate_ca_id),
        ),
    };
    let Some(listed) = listed_cas(socket) else {
        return by_hand;
    };
    match which {
        // Finished if a next CA with the planned number and a pin that was not there before.
        Rollover::Rotate => {
            if let Some(made) = listed.iter().find(|c| {
                c.state == seraf_store::CaState::Next
                    && c.ca_id == plan.next_ca_id
                    && !old_pins.contains(&c.pin)
            }) {
                format!(
                    "the rotate finished although the connection broke: ca {} (pin {}) is the next CA; see the steps above with `serafd ca show`",
                    made.ca_id, made.pin
                )
            } else if unchanged(&listed, plan)
                && !listed.iter().any(|c| c.state == seraf_store::CaState::Next)
            {
                format!(
                    "the rotate did not finish and nothing was changed: run `serafd ca rotate` again. ({by_hand})"
                )
            } else {
                by_hand
            }
        }
        // Finished if the active pin is now the next CA's pin.
        Rollover::Activate => {
            let planned = next_entry.map(|c| c.pin.as_str());
            if listed
                .iter()
                .any(|c| c.state == seraf_store::CaState::Active && Some(c.pin.as_str()) == planned)
            {
                format!(
                    "the activation finished although the connection broke: the active pin is now {}; update provisioning",
                    planned.unwrap_or_default()
                )
            } else if unchanged(&listed, plan)
                && listed.iter().any(|c| {
                    c.state == seraf_store::CaState::Next && Some(c.pin.as_str()) == planned
                })
            {
                format!(
                    "the activation did not finish and nothing was changed: run `serafd ca activate` again. ({by_hand})"
                )
            } else {
                by_hand
            }
        }
    }
}

/// Whether the listed CAs are exactly the plan's: the same numbers, states and pins.
fn unchanged(listed: &[crate::control::cas::CaListEntry], plan: &CaPlanRecord) -> bool {
    let key = |c: &crate::control::cas::CaListEntry| (c.ca_id, c.state as u8, c.pin.clone());
    let mut a: Vec<_> = listed.iter().map(key).collect();
    let mut b: Vec<_> = plan.cas.iter().map(key).collect();
    a.sort();
    b.sort();
    a == b
}

fn ca_rollover_inner(
    socket: &Path,
    which: Rollover,
    confirm: impl FnOnce() -> Result<(), u8>,
) -> Result<u8, u8> {
    let word = which.word();
    match probe(socket)?.state {
        WireState::Unsealed => {}
        WireState::Sealed => return Err(fail(&texts::sealed(word))),
        _ => return Err(fail(&texts::not_initialized(word))),
    }
    let planned = call(socket, &Request::CaPlan(which.action())).map_err(|e| {
        eprintln!("serafd: {e}");
        exit_code_for_error(which.kind(), &e)
    })?;
    if planned.status != Status::Ok {
        eprintln!("serafd: {}", planned.message);
        return Err(exit_code_for_response(which.kind(), &planned).max(EXIT_ERROR));
    }
    let plan = CaPlanRecord::decode(&planned.body).map_err(|_| fail(texts::MALFORMED_PLAN))?;
    let lines = match which {
        Rollover::Rotate => ca_rotate_plan_lines(&plan),
        Rollover::Activate => ca_activate_plan_lines(&plan),
    };
    for line in lines {
        say(&line);
    }
    // An activation that is not ready is refused here, before anything is asked: the plan
    // above lists who blocks it.
    if which == Rollover::Activate && !plan.ready {
        return Err(fail(&texts::not_ready(plan.blocking_count, plan.ready_by)));
    }
    confirm()?;
    let ids = plan.ca_ids();
    let request = match which {
        Rollover::Rotate => Request::CaRotate { planned_ids: ids },
        Rollover::Activate => Request::CaActivate { planned_ids: ids },
    };
    match call(socket, &request) {
        Ok(resp) if resp.status == Status::Ok => {
            let printed = match which {
                Rollover::Rotate => CaRotateRecord::decode(&resp.body)
                    .ok()
                    .map(|done| ca_rotate_outcome_lines(&done)),
                Rollover::Activate => CaActivateRecord::decode(&resp.body)
                    .ok()
                    .map(|done| ca_activate_outcome_lines(&done)),
            };
            if let Some(lines) = printed {
                for line in lines {
                    say(&line);
                }
            } else {
                // The change is done whatever the body says.
                say(&resp.message);
                say("run `serafd ca show` to read the CAs and their pins");
            }
            Ok(EXIT_OK)
        }
        Ok(resp) => {
            eprintln!("serafd: {}", resp.message);
            Ok(exit_code_for_response(which.kind(), &resp).max(EXIT_ERROR))
        }
        Err(e) => {
            eprintln!("serafd: {e}");
            if !matches!(
                e,
                ClientError::NotRunning(_)
                    | ClientError::ServerUidMismatch
                    | ClientError::NotSent(_)
            ) {
                eprintln!("serafd: {}", lost_connection_text(socket, which, &plan));
            }
            Ok(exit_code_for_error(which.kind(), &e).max(EXIT_ERROR))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: Status, state: WireState) -> Response {
        Response::new(status, state, "m")
    }

    fn advice(result: &Result<Response, ClientError>) -> Option<String> {
        key_advice(
            result,
            RecoveryKeyId::from_bytes([1, 2, 3, 4]),
            "new recovery key",
            Wording::Install,
        )
    }

    #[test]
    fn an_installed_key_needs_no_advice() {
        assert_eq!(advice(&Ok(resp(Status::Ok, WireState::Unsealed))), None);
    }

    #[test]
    fn a_refusal_from_the_daemon_says_discard() {
        let text = advice(&Ok(resp(Status::WrongPassphrase, WireState::Unsealed))).unwrap();
        assert!(text.contains("not installed; discard it"), "{text}");
        assert!(!text.contains("unknown"), "{text}");
    }

    #[test]
    fn nothing_sent_says_nothing_changed() {
        for err in [
            ClientError::NotRunning("s".into()),
            ClientError::ServerUidMismatch,
        ] {
            let text = advice(&Err(err)).unwrap();
            assert!(text.contains("nothing was changed"), "{text}");
            assert!(text.contains("discard it"), "{text}");
        }
    }

    #[test]
    fn a_transport_error_after_sending_leaves_the_outcome_unknown() {
        for err in [
            ClientError::TimedOut,
            ClientError::Io(io::ErrorKind::UnexpectedEof.into()),
        ] {
            let text = advice(&Err(err)).unwrap();
            assert!(text.contains("outcome is unknown"), "{text}");
            assert!(text.contains("serafd recovery status"), "{text}");
            assert!(text.contains(&RecoveryKeyId::from_bytes([1, 2, 3, 4]).to_string()));
            assert!(!text.starts_with("nothing was changed"), "{text}");
        }
    }

    #[test]
    fn status_is_zero_only_when_unsealed() {
        let code = |s, st| exit_code_for_response(Kind::Status, &resp(s, st));
        assert_eq!(code(Status::Ok, WireState::Unsealed), 0);
        assert_eq!(code(Status::Ok, WireState::Sealed), 4);
        assert_eq!(code(Status::Ok, WireState::Uninitialized), 4);
        assert_eq!(code(Status::Forbidden, WireState::Unknown), 3);
        assert_eq!(code(Status::Error, WireState::Unknown), 1);
    }

    #[test]
    fn health_is_zero_in_every_seal_state() {
        for state in [
            WireState::Uninitialized,
            WireState::Sealed,
            WireState::Unsealed,
        ] {
            assert_eq!(
                exit_code_for_response(Kind::Health, &resp(Status::Ok, state)),
                0
            );
        }
        for status in [Status::Forbidden, Status::BadRequest, Status::Error] {
            assert_eq!(
                exit_code_for_response(Kind::Health, &resp(status, WireState::Unknown)),
                1
            );
        }
    }

    #[test]
    fn changing_commands_map_statuses() {
        for kind in [
            Kind::Init,
            Kind::Unseal,
            Kind::UnsealRecovery,
            Kind::Seal,
            Kind::PassphraseChange,
            Kind::PassphraseReset,
            Kind::RecoveryRotate,
            Kind::Rekey,
        ] {
            let code = |s| exit_code_for_response(kind, &resp(s, WireState::Sealed));
            assert_eq!(code(Status::Ok), 0, "{kind:?}");
            assert_eq!(code(Status::WrongPassphrase), 3, "{kind:?}");
            assert_eq!(code(Status::PassphraseRejected), 3, "{kind:?}");
            assert_eq!(code(Status::WrongRecoveryKey), 3, "{kind:?}");
            assert_eq!(code(Status::Forbidden), 3, "{kind:?}");
            assert_eq!(code(Status::InvalidState), 1, "{kind:?}");
            assert_eq!(code(Status::BadRequest), 1, "{kind:?}");
            assert_eq!(code(Status::Error), 1, "{kind:?}");
        }
    }

    #[test]
    fn var_commands_map_statuses_like_status_does_for_a_sealed_store() {
        for kind in [Kind::VarSet, Kind::VarList, Kind::VarDelete] {
            let code = |s, st| exit_code_for_response(kind, &resp(s, st));
            assert_eq!(code(Status::Ok, WireState::Unsealed), 0, "{kind:?}");
            assert_eq!(code(Status::InvalidState, WireState::Sealed), 4, "{kind:?}");
            assert_eq!(
                code(Status::InvalidState, WireState::Uninitialized),
                4,
                "{kind:?}"
            );
            assert_eq!(
                code(Status::InvalidState, WireState::Unsealed),
                1,
                "{kind:?}"
            );
            assert_eq!(code(Status::NotFound, WireState::Unsealed), 1, "{kind:?}");
            assert_eq!(code(Status::Conflict, WireState::Unsealed), 1, "{kind:?}");
            assert_eq!(code(Status::BadRequest, WireState::Unsealed), 1, "{kind:?}");
            assert_eq!(code(Status::Error, WireState::Unsealed), 1, "{kind:?}");
            assert_eq!(code(Status::Forbidden, WireState::Unknown), 3, "{kind:?}");
            let down = ClientError::NotRunning("x".into());
            assert_eq!(exit_code_for_error(kind, &down), 4, "{kind:?}");
            assert_eq!(
                exit_code_for_error(kind, &ClientError::ServerUidMismatch),
                1,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn recovery_status_prints_and_exits_by_the_recovery_state() {
        let with = |state, recovery| {
            let r = resp(Status::Ok, state).with_recovery(recovery);
            (
                recovery_status_line(&r),
                exit_code_for_response(Kind::RecoveryStatus, &r),
            )
        };
        let id = WireRecovery::Present([0x18, 0xf6, 0x58, 0xb3]);
        for state in [WireState::Sealed, WireState::Unsealed] {
            assert_eq!(with(state, id), (("18f658b3".to_owned(), 0), 0));
            assert_eq!(
                with(state, WireRecovery::Missing),
                (("none".to_owned(), 4), 4)
            );
            assert_eq!(
                with(state, WireRecovery::Damaged),
                (("damaged".to_owned(), 1), 1)
            );
        }
        assert_eq!(
            with(WireState::Uninitialized, WireRecovery::NotReported),
            (("uninitialized".to_owned(), 4), 4)
        );
        // Refusals and errors still map as usual.
        let code = |s| exit_code_for_response(Kind::RecoveryStatus, &resp(s, WireState::Unknown));
        assert_eq!(code(Status::Forbidden), 3);
        assert_eq!(code(Status::Error), 1);
    }

    #[test]
    fn the_recovery_warning_is_for_missing_and_damaged_keys_only() {
        assert!(
            recovery_warning(WireRecovery::Missing)
                .unwrap()
                .contains("recovery rotate")
        );
        assert!(
            recovery_warning(WireRecovery::Damaged)
                .unwrap()
                .contains("damaged")
        );
        assert!(recovery_warning(WireRecovery::NotReported).is_none());
        assert!(recovery_warning(WireRecovery::Present([1, 2, 3, 4])).is_none());
    }

    #[test]
    fn secrets_are_copied_into_exact_zeroizing_buffers() {
        let original = Zeroizing::new(b"abc".to_vec());
        let copy = dup(&original);
        assert_eq!(copy, original);
        assert_eq!(copy.capacity(), 3);
        let key = RecoveryKey::generate().unwrap();
        let bytes = key_secret(&key);
        assert_eq!(bytes.len(), 69);
        assert_eq!(bytes.capacity(), 69);
        assert!(RecoveryKey::parse(&bytes).unwrap().same_key(&key));
    }

    #[test]
    fn unreachable_daemon_is_4_except_for_health() {
        let down = ClientError::NotRunning("x".into());
        let other = ClientError::ServerUidMismatch;
        assert_eq!(exit_code_for_error(Kind::Status, &down), 4);
        assert_eq!(exit_code_for_error(Kind::Unseal, &down), 4);
        assert_eq!(exit_code_for_error(Kind::RecoveryStatus, &down), 4);
        assert_eq!(exit_code_for_error(Kind::RecoveryRotate, &down), 4);
        assert_eq!(exit_code_for_error(Kind::RecoveryStatus, &other), 1);
        assert_eq!(exit_code_for_error(Kind::Health, &down), 1);
        assert_eq!(exit_code_for_error(Kind::Status, &other), 1);
        assert_eq!(exit_code_for_error(Kind::Seal, &other), 1);
    }

    #[test]
    fn backup_exits_0_1_or_4() {
        let code = |s, st| exit_code_for_response(Kind::Backup, &resp(s, st));
        assert_eq!(code(Status::Ok, WireState::Sealed), EXIT_OK);
        assert_eq!(code(Status::Ok, WireState::Unsealed), EXIT_OK);
        for status in [Status::Error, Status::InvalidState, Status::BadRequest] {
            assert_eq!(code(status, WireState::Uninitialized), EXIT_ERROR);
        }
        assert_eq!(code(Status::Forbidden, WireState::Unknown), EXIT_DENIED);
        let down = ClientError::NotRunning("x".into());
        assert_eq!(exit_code_for_error(Kind::Backup, &down), EXIT_DOWN);
        assert_eq!(
            exit_code_for_error(Kind::Backup, &ClientError::TimedOut),
            EXIT_ERROR
        );
    }

    // Test 39: `status` exits 1 when the access data failed its check.
    #[test]
    fn status_exits_1_only_for_a_failed_access_check() {
        use crate::control::records::{AccessWire, CaWire, Listener, ListenerReason, StatusInfo};
        let status = |access| {
            let info = StatusInfo {
                access,
                ca: CaWire::Unknown,
                listener: Listener::Closed(ListenerReason::NotStarted),
                cas: Vec::new(),
                variables: None,
                clock_warning: None,
            };
            Response::new(Status::Ok, WireState::Unsealed, "ok").with_body(info.encode())
        };
        for access in [
            AccessWire::Empty,
            AccessWire::Verified {
                generation: 4,
                changed_at: Some(1_800_000_000),
            },
            AccessWire::Sealed,
        ] {
            assert_eq!(
                exit_code_for_response(Kind::Status, &status(access)),
                EXIT_OK
            );
        }
        assert_eq!(
            exit_code_for_response(Kind::Status, &status(AccessWire::Failed(4))),
            EXIT_ERROR
        );
        // A daemon that answers without a record, or with a sealed store, keeps the old codes.
        assert_eq!(
            exit_code_for_response(Kind::Status, &resp(Status::Ok, WireState::Unsealed)),
            EXIT_OK
        );
        assert_eq!(
            exit_code_for_response(Kind::Status, &resp(Status::Ok, WireState::Sealed)),
            EXIT_DOWN
        );
    }

    fn plan() -> RekeyPlanRecord {
        RekeyPlanRecord {
            master_key_id: 3,
            values: 12,
            notes: 3,
            credentials: 4,
            ca_keys: 1,
            generation: 42,
            unused_tokens: 2,
            token_identities: vec!["ci-7".into(), "ci-8".into()],
            users_signed_out_count: 3,
            users_signed_out: vec!["ayse".into(), "mehmet".into()],
            database_bytes: 3 << 20,
            free_bytes: Some(900 << 20),
            blockers: vec![],
        }
    }

    #[test]
    fn the_plan_names_what_changes_and_what_stops_working() {
        let text = plan_lines(&plan()).join("\n");
        for want in [
            "master key id 3 becomes 4",
            "12 stored value versions, 3 variable notes, 4 UI credentials, 1 CA key",
            "generation 42 -> 43",
            "2 unused enrollment tokens for ci-7, ci-8 will stop working",
            "`serafd token create NAME`",
            "3 UI users will be signed out",
            "ayse, mehmet and 1 more",
            "3 MiB, 900 MiB free",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        // Nothing to say about tokens, users or generation when there are none.
        let quiet = RekeyPlanRecord {
            unused_tokens: 0,
            token_identities: vec![],
            users_signed_out_count: 0,
            users_signed_out: vec![],
            generation: 0,
            free_bytes: None,
            ..plan()
        };
        let text = plan_lines(&quiet).join("\n");
        for gone in ["token", "signed out", "generation", "MiB"] {
            assert!(!text.contains(gone), "{gone}: {text}");
        }
    }

    #[test]
    fn the_outcome_gives_the_next_steps() {
        let done = RekeyOutcomeRecord {
            previous_master_key_id: 3,
            master_key_id: 4,
            previous_recovery_key: Some([1, 2, 3, 4]),
            recovery_key: [5, 6, 7, 8],
            passphrase_kept: false,
            values: 1,
            notes: 0,
            credentials: 0,
            ca_keys: 1,
            generation: 43,
            tokens_deleted: vec!["ci-7".into()],
            users_signed_out_count: 1,
            users_signed_out: vec!["ayse".into()],
            recovery_codes_deleted: 3,
        };
        let text = outcome_lines(&done).join("\n");
        for want in [
            "key id 3 -> 4",
            "re-encrypted 1 stored value version, 0 variable notes, 0 UI credentials, 1 CA key",
            "the new one",
            "keep the new recovery key (ID ",
            "the old one was ",
            "take a new backup",
            "`serafd token create NAME` for: ci-7",
            "sign in again: ayse",
            "`serafd user reset NAME`",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        assert!(
            !outcome_lines(&RekeyOutcomeRecord {
                tokens_deleted: vec![],
                users_signed_out_count: 0,
                users_signed_out: vec![],
                ..done
            })
            .join("\n")
            .contains("sign in again")
        );
    }

    #[test]
    fn a_lost_rekey_connection_says_how_to_find_out() {
        let id = RecoveryKeyId::from_bytes([1, 2, 3, 4]);
        let lost: Result<Response, ClientError> =
            Err(ClientError::Io(io::ErrorKind::UnexpectedEof.into()));
        let text = key_advice(&lost, id, "new recovery key", Wording::Rekey).unwrap();
        assert!(text.contains("`serafd recovery status`"), "{text}");
        assert!(text.contains("the rekey finished"), "{text}");
        assert!(text.contains(&id.to_string()), "{text}");
        assert!(text.contains("destroy the old sheet"), "{text}");
        assert!(
            text.contains("old passphrase and recovery key still work"),
            "{text}"
        );
        // An answer that refused the request, or no daemon, leaves the key unused.
        let refused: Result<Response, ClientError> = Ok(resp(Status::Error, WireState::Unsealed));
        assert!(
            key_advice(&refused, id, "new recovery key", Wording::Rekey)
                .unwrap()
                .contains("discard it")
        );
        let ok: Result<Response, ClientError> = Ok(resp(Status::Ok, WireState::Unsealed));
        assert!(key_advice(&ok, id, "new recovery key", Wording::Rekey).is_none());
    }

    #[test]
    fn an_unsent_request_leaves_the_key_unused() {
        let id = RecoveryKeyId::from_bytes([1, 2, 3, 4]);
        let unsent: Result<Response, ClientError> =
            Err(ClientError::NotSent(ProtocolError::BadLength(0)));
        for wording in [Wording::Install, Wording::Rekey] {
            let text = key_advice(&unsent, id, "new recovery key", wording).unwrap();
            assert!(text.contains("nothing was changed"), "{text}");
            assert!(text.contains("discard it"), "{text}");
        }
    }

    fn ca_plan(identities: u32) -> CaPlanRecord {
        let mut plan = CaPlanRecord::new(
            vec![crate::control::cas::CaListEntry {
                ca_id: 1,
                state: seraf_store::CaState::Active,
                pin: format!("sha256:{}", "ab".repeat(32)),
                not_after: 0,
                detail: crate::control::cas::CaDetail::None,
            }],
            1,
        );
        plan.next_ca_id = 2;
        plan.identities_count = identities;
        plan.identities = (0..identities).map(|i| format!("r{i}")).collect();
        plan.certificates = identities;
        plan
    }

    #[test]
    fn the_ca_plan_says_becomes_for_one_identity_and_become_for_more() {
        let one = ca_plan_lines(&ca_plan(1)).join("\n");
        assert!(one.contains("1 active identity becomes pending"), "{one}");
        let two = ca_plan_lines(&ca_plan(2)).join("\n");
        assert!(two.contains("2 active identities become pending"), "{two}");
    }

    #[test]
    fn an_unknown_replace_outcome_says_to_compare_pins_not_numbers() {
        let pin = format!("sha256:{}", "ab".repeat(32));
        let text = ca_replace_unknown_outcome(Some(&pin));
        assert!(text.contains("`serafd ca show`"), "{text}");
        assert!(text.contains(&pin), "{text}");
        assert!(
            text.contains("if it is different, the replace finished"),
            "{text}"
        );
        assert!(
            text.contains("if it is the same, nothing was changed"),
            "{text}"
        );
        assert!(!text.contains("number"), "{text}");
        let none = ca_replace_unknown_outcome(None);
        assert!(
            none.contains("the active CA pin from the plan above"),
            "{none}"
        );
    }
    /// After a lost connection the command reads the CAs again and decides by pin.
    #[test]
    fn a_lost_connection_is_judged_by_the_pins_the_daemon_lists_now() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;

        use seraf_store::{KdfParams, Store};

        use crate::control::ControlServer;

        let dir = tempfile::Builder::new()
            .prefix("s")
            .tempdir_in("/tmp")
            .unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = Arc::new(Store::open(&dir.path().join("seraf.db")).unwrap());
        let socket = dir.path().join("c.sock");
        let server =
            ControlServer::bind(&socket, Arc::clone(&store), KdfParams::insecure_for_tests())
                .unwrap();
        std::thread::spawn(move || {
            let _ = server.serve();
        });
        let key = RecoveryKey::generate().unwrap();
        let init = call(
            &socket,
            &Request::Init {
                passphrase: Zeroizing::new(b"a long enough test passphrase".to_vec()),
                recovery_key: Zeroizing::new(key.to_text().expose_secret().as_bytes().to_vec()),
            },
        )
        .unwrap();
        assert_eq!(init.status, Status::Ok);
        let plan_of = |action| {
            let r = call(&socket, &Request::CaPlan(action)).unwrap();
            assert_eq!(r.status, Status::Ok, "{}", r.message);
            CaPlanRecord::decode(&r.body).unwrap()
        };

        // The rotate did not happen: the text says so and to run it again.
        let rotate_plan = plan_of(CaAction::Rotate);
        let text = lost_connection_text(&socket, Rollover::Rotate, &rotate_plan);
        assert!(text.contains("did not finish"), "{text}");
        assert!(text.contains("`serafd ca rotate`"), "{text}");
        // It happened: a next CA with the planned number and a new pin is listed.
        let r = call(
            &socket,
            &Request::CaRotate {
                planned_ids: rotate_plan.ca_ids(),
            },
        )
        .unwrap();
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        let text = lost_connection_text(&socket, Rollover::Rotate, &rotate_plan);
        assert!(text.contains("the rotate finished"), "{text}");
        assert!(text.contains("ca 2"), "{text}");

        // The activation did not happen yet, then it did: the active pin is the next pin.
        let activate_plan = plan_of(CaAction::Activate);
        let text = lost_connection_text(&socket, Rollover::Activate, &activate_plan);
        assert!(text.contains("did not finish"), "{text}");
        assert!(text.contains("`serafd ca activate`"), "{text}");
        let r = call(
            &socket,
            &Request::CaActivate {
                planned_ids: activate_plan.ca_ids(),
            },
        )
        .unwrap();
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        let text = lost_connection_text(&socket, Rollover::Activate, &activate_plan);
        assert!(text.contains("the activation finished"), "{text}");
        assert!(text.contains("update provisioning"), "{text}");

        // A daemon that cannot be asked leaves the steps to check by hand.
        let text = lost_connection_text(
            &dir.path().join("none.sock"),
            Rollover::Rotate,
            &rotate_plan,
        );
        assert!(text.contains("`serafd ca show`"), "{text}");
        assert!(text.contains("none of"), "{text}");
        let text = lost_connection_text(
            &dir.path().join("none.sock"),
            Rollover::Activate,
            &activate_plan,
        );
        assert!(text.contains("`serafd ca show`"), "{text}");

        // A sealed daemon lists no CAs: the outcome is unknown, never "did not finish".
        let sealed = call(&socket, &Request::Seal).unwrap();
        assert_eq!(sealed.status, Status::Ok, "{}", sealed.message);
        for (which, plan) in [
            (Rollover::Rotate, &rotate_plan),
            (Rollover::Activate, &activate_plan),
        ] {
            let text = lost_connection_text(&socket, which, plan);
            assert!(text.starts_with("the outcome is unknown"), "{text}");
            assert!(!text.contains("did not finish"), "{text}");
            assert!(text.contains("`serafd ca show`"), "{text}");
        }
    }
}
