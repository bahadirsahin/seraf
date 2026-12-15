//! The client subcommands and their exit codes.

use std::io::{self, Write};
use std::path::Path;

use seraf_store::Passphrase;

use crate::control::{
    ClientError, Request, Response, Status, Timeouts, WireState, call, call_with,
};
use crate::tty::{TtyError, prompt_passphrase};

/// Success. For `status` only when unsealed.
pub const EXIT_OK: u8 = 0;
/// Errors, invalid state, bad request, no terminal, server uid mismatch.
pub const EXIT_ERROR: u8 = 1;
/// Wrong, rejected or mismatched passphrase, or a refused peer.
pub const EXIT_DENIED: u8 = 3;
/// The daemon is unreachable; for `status` also sealed or uninitialized.
pub const EXIT_DOWN: u8 = 4;

/// Which client command is running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `init`
    Init,
    /// `unseal`
    Unseal,
    /// `seal`
    Seal,
    /// `status`
    Status,
    /// `health`
    Health,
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
            Status::Ok if resp.state == WireState::Unsealed => EXIT_OK,
            Status::Ok => EXIT_DOWN,
            other => denied_or_error(other),
        },
        Kind::Init | Kind::Unseal | Kind::Seal => match resp.status {
            Status::Ok => EXIT_OK,
            other => denied_or_error(other),
        },
    }
}

const fn denied_or_error(status: Status) -> u8 {
    match status {
        Status::Forbidden | Status::WrongPassphrase | Status::PassphraseRejected => EXIT_DENIED,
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
        Kind::Health => simple(kind, socket, &Request::Status, Timeouts::HEALTH),
        Kind::Seal => simple(kind, socket, &Request::Seal, Timeouts::INTERACTIVE),
        Kind::Init => init(socket),
        Kind::Unseal => unseal(socket),
    }
}

fn simple(kind: Kind, socket: &Path, req: &Request, timeouts: Timeouts) -> u8 {
    match call_with(socket, req, timeouts) {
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

fn report(kind: Kind, resp: &Response) {
    let mut out = io::stdout();
    let mut err = io::stderr();
    // A closed stdout must not turn into a panic or a different exit code.
    let _ = match (kind, resp.status) {
        (Kind::Status | Kind::Health, Status::Ok) => writeln!(out, "{}", resp.state.as_str()),
        (_, Status::Ok) => writeln!(out, "{}", resp.message),
        _ => writeln!(err, "serafd: {}", resp.message),
    };
}

/// Asks the daemon for its state before prompting, so a missing daemon does not cost a typed passphrase.
fn probe(socket: &Path) -> Result<WireState, u8> {
    match call_with(socket, &Request::Status, Timeouts::HEALTH) {
        Ok(resp) if resp.status == Status::Ok => Ok(resp.state),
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

fn tty_failure(err: &TtyError) -> u8 {
    eprintln!("serafd: {err}");
    EXIT_ERROR
}

fn init(socket: &Path) -> u8 {
    match probe(socket) {
        Ok(WireState::Uninitialized) => {}
        Ok(state) => {
            eprintln!(
                "serafd: already initialized (the store is {})",
                state.as_str()
            );
            return EXIT_ERROR;
        }
        Err(code) => return code,
    }
    let first = match prompt_passphrase("New unseal passphrase: ") {
        Ok(p) => p,
        Err(e) => return tty_failure(&e),
    };
    let second = match prompt_passphrase("Repeat passphrase: ") {
        Ok(p) => p,
        Err(e) => return tty_failure(&e),
    };
    if first != second {
        eprintln!("serafd: the passphrases do not match");
        return EXIT_DENIED;
    }
    drop(second);
    let checked = Passphrase::from_bytes(&first).and_then(|p| p.check_new());
    if let Err(e) = checked {
        eprintln!("serafd: {e}");
        return EXIT_DENIED;
    }
    send(Kind::Init, socket, &Request::Init(first))
}

fn unseal(socket: &Path) -> u8 {
    match probe(socket) {
        Ok(WireState::Sealed) => {}
        Ok(WireState::Unsealed) => {
            // A closed stdout must not panic.
            let _ = writeln!(io::stdout(), "already unsealed");
            return EXIT_OK;
        }
        Ok(_) => {
            eprintln!("serafd: not initialized; run `serafd init` first");
            return EXIT_ERROR;
        }
        Err(code) => return code,
    }
    let passphrase = match prompt_passphrase("Unseal passphrase: ") {
        Ok(p) => p,
        Err(e) => return tty_failure(&e),
    };
    send(Kind::Unseal, socket, &Request::Unseal(passphrase))
}

fn send(kind: Kind, socket: &Path, req: &Request) -> u8 {
    match call(socket, req) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: Status, state: WireState) -> Response {
        Response::new(status, state, "m")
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
        for kind in [Kind::Init, Kind::Unseal, Kind::Seal] {
            let code = |s| exit_code_for_response(kind, &resp(s, WireState::Sealed));
            assert_eq!(code(Status::Ok), 0);
            assert_eq!(code(Status::WrongPassphrase), 3);
            assert_eq!(code(Status::PassphraseRejected), 3);
            assert_eq!(code(Status::Forbidden), 3);
            assert_eq!(code(Status::InvalidState), 1);
            assert_eq!(code(Status::BadRequest), 1);
            assert_eq!(code(Status::Error), 1);
        }
    }

    #[test]
    fn unreachable_daemon_is_4_except_for_health() {
        let down = ClientError::NotRunning("x".into());
        let other = ClientError::ServerUidMismatch(1);
        assert_eq!(exit_code_for_error(Kind::Status, &down), 4);
        assert_eq!(exit_code_for_error(Kind::Unseal, &down), 4);
        assert_eq!(exit_code_for_error(Kind::Health, &down), 1);
        assert_eq!(exit_code_for_error(Kind::Status, &other), 1);
        assert_eq!(exit_code_for_error(Kind::Seal, &other), 1);
    }
}
