//! The client subcommands and their exit codes.

use std::io::{self, Write};
use std::path::Path;

use seraf_store::{RecoveryKey, RecoveryKeyId};
use zeroize::Zeroizing;

use crate::control::records::StatusInfo;
use crate::control::{
    ClientError, Request, Response, Secret, Status, Timeouts, WireRecovery, WireState, call,
    call_with,
};
use crate::interactive::{
    Attempts, MAX_ATTEMPTS, confirm_new_recovery_key, enter_recovery_key, existing_passphrase,
    give_up, new_passphrase,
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
    /// `recovery status`
    RecoveryStatus,
    /// `ca init`
    CaInit,
    /// `ca show`
    CaShow,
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
        | Kind::RecoveryRotate => match resp.status {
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
        // The `var` commands carry their own arguments: see `crate::var`.
        Kind::VarSet | Kind::VarList | Kind::VarDelete | Kind::Access => EXIT_ERROR,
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
            eprintln!("serafd: {e}");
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
    let advice = key_advice(&result, key.id(), "recovery key shown");
    let code = conclude(Kind::Init, result);
    if let Some(text) = advice {
        eprintln!("serafd: {text}");
    }
    Ok(code)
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
) -> Option<String> {
    match result {
        Ok(resp) if resp.status == Status::Ok => None,
        Ok(_) => Some(format!("the {name} was not installed; discard it")),
        Err(ClientError::NotRunning(_) | ClientError::ServerUidMismatch) => Some(format!(
            "nothing was changed; the {name} was not installed; discard it"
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
                let advice = key_advice(&other, key.id(), "new recovery key");
                let code = conclude(Kind::RecoveryRotate, other);
                if let Some(text) = advice {
                    eprintln!("serafd: {text}");
                }
                return Ok(code);
            }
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

    // Test 39: `status` exits 1 when the access data failed its check.
    #[test]
    fn status_exits_1_only_for_a_failed_access_check() {
        use crate::control::records::{AccessWire, CaWire, Listener, ListenerReason, StatusInfo};
        let status = |access| {
            let info = StatusInfo {
                access,
                ca: CaWire::Unknown,
                listener: Listener::Closed(ListenerReason::NotStarted),
            };
            Response::new(Status::Ok, WireState::Unsealed, "ok").with_body(info.encode())
        };
        for access in [
            AccessWire::Empty,
            AccessWire::Verified(4),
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
}
