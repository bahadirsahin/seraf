//! `serafd user`: the client side of the user requests (ADR 0020, "Accounts").
//!
//! The commands go only through the running daemon's control socket: `serve` holds the
//! database's exclusive lock, and the admin UI's sessions live in its memory, so a reset, a
//! role change, a disable or a remove must reach it to end them. They never unseal; a sealed
//! or uninitialized store gives exit 4 and says to unseal first.
//!
//! The one secret is the temporary password of `user add` and `user reset`. It arrives in a
//! zeroizing body and goes to file descriptor 1 directly, alone on its line, like the token
//! of `token create`. Everything else, including the hand-over advice, goes to standard error.
//!
//! Exit codes: 0 done; 1 refused (not found, already exists, busy) or a bad answer;
//! 2 usage, including a build without the admin UI; 3 the peer was refused; 4 the daemon is
//! down, or the store is sealed or uninitialized.

use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use seraf_auth::UserState;
use seraf_core::format_utc;
use zeroize::Zeroizing;

use crate::admin::{render_rows, write_stdout};
use crate::cli::UserCommand;
use crate::commands::{EXIT_ERROR, EXIT_OK, Kind, exit_code_for_error, exit_code_for_response};
use crate::control::{
    ClientError, NO_ADMIN_LEFT, Request, Response, Status, TempPasswordReply, Timeouts, UserEntry,
    call_with, decode_users,
};
use crate::serve::UI_COMPILED_IN;
use crate::var::EXIT_USAGE;

/// What a build without the `ui` feature says to `serafd user` (exit code 2).
pub const NOT_COMPILED_IN: &str = "this serafd was built without the admin UI, so it has no \
user accounts. Use an image or build that has the `ui` feature (the release image from v0.2.0, \
or `cargo build --features ui`), then run this command again";

/// Runs a `user` command and returns the exit code.
#[must_use]
pub fn run(command: &UserCommand) -> u8 {
    if !UI_COMPILED_IN {
        eprintln!("serafd: {NOT_COMPILED_IN}");
        return EXIT_USAGE;
    }
    match command {
        UserCommand::Add(a) => {
            let req = Request::UserAdd {
                name: a.name.clone(),
                role: a.role,
                expires_secs: a.expires,
            };
            temp_password(&a.socket, &req, a.name.as_str(), true)
        }
        UserCommand::Reset(a) => {
            let req = Request::UserReset {
                name: a.name.clone(),
                expires_secs: a.expires,
            };
            temp_password(&a.socket, &req, a.name.as_str(), false)
        }
        UserCommand::Disable(a) => message(
            &a.socket,
            &Request::UserDisable {
                name: a.name.clone(),
                disabled: true,
            },
        ),
        UserCommand::Enable(a) => message(
            &a.socket,
            &Request::UserDisable {
                name: a.name.clone(),
                disabled: false,
            },
        ),
        UserCommand::Remove(a) => message(&a.socket, &Request::UserRemove(a.name.clone())),
        UserCommand::SetRole(a) => message(
            &a.socket,
            &Request::UserSetRole {
                name: a.name.clone(),
                role: a.role,
            },
        ),
        UserCommand::List(a) => list(&a.socket),
    }
}

/// Sends a request; a transport failure is printed and becomes the exit code.
fn send(socket: &Path, req: &Request) -> Result<Response, u8> {
    call_with(socket, req, Timeouts::INTERACTIVE).map_err(|e: ClientError| {
        eprintln!("serafd: {e}");
        exit_code_for_error(Kind::Access, &e)
    })
}

/// Prints a refusal and returns the exit code for it. The daemon's messages say what to do next.
fn refused(resp: &Response) -> u8 {
    eprintln!("serafd: {}", resp.message);
    exit_code_for_response(Kind::Access, resp)
}

fn bad_answer(e: &impl std::fmt::Display) -> u8 {
    eprintln!(
        "serafd: bad answer from serafd: {e}: use the `serafd` command of the same version as the \
         daemon, then try again"
    );
    EXIT_ERROR
}

/// A command that answers with one line.
fn message(socket: &Path, req: &Request) -> u8 {
    match send(socket, req) {
        Ok(resp) if resp.status == Status::Ok => {
            // A closed stdout must not turn into a panic or a different exit code.
            let _ = writeln!(io::stdout(), "{}", resp.message);
            if resp.body.as_slice() == [NO_ADMIN_LEFT] {
                eprintln!(
                    "serafd: warning: no enabled admin is left. The UI has no one who can manage \
                     runners or read the audit log; to recover, run \
                     `serafd user add NAME --role admin`"
                );
            }
            EXIT_OK
        }
        Ok(resp) => refused(&resp),
        Err(code) => code,
    }
}

/// `user add` and `user reset`: the password alone on standard output, the advice on
/// standard error.
fn temp_password(socket: &Path, req: &Request, name: &str, created: bool) -> u8 {
    let resp = match send(socket, req) {
        Ok(resp) if resp.status == Status::Ok => resp,
        Ok(resp) => return refused(&resp),
        Err(code) => return code,
    };
    let reply = match TempPasswordReply::decode(&resp.body) {
        Ok(reply) => reply,
        // The account exists but the password is lost: a reset replaces it.
        Err(e) => {
            eprintln!(
                "serafd: {} (but the answer was damaged, so the temporary password is lost: run \
                 `serafd user reset {name}`)",
                resp.message
            );
            return bad_answer(&e);
        }
    };
    eprintln!("serafd: {}", resp.message);
    eprintln!(
        "Give the temporary password over a separate, secure channel: it works once, until {} UTC.",
        format_utc(reply.expires_at)
    );
    eprintln!(
        "The user opens the UI with `seraf ui --host <tunnel account>@<host>`; it is served only when `serafd serve` runs with --ui."
    );
    if created {
        eprintln!("If it is lost or expires, run `serafd user reset {name}`.");
    }
    let mut line = Zeroizing::new(Vec::with_capacity(reply.password.len() + 1));
    line.extend_from_slice(reply.password.as_bytes());
    line.push(b'\n');
    match write_stdout(&line) {
        Ok(()) => EXIT_OK,
        // The password is gone with the process: a reset issues the next one.
        Err(e) => {
            eprintln!(
                "serafd: cannot write the temporary password: {e}: run `serafd user reset {name}` \
                 to issue a new one"
            );
            EXIT_ERROR
        }
    }
}

fn list(socket: &Path) -> u8 {
    let resp = match send(socket, &Request::UserList) {
        Ok(resp) if resp.status == Status::Ok => resp,
        Ok(resp) => return refused(&resp),
        Err(code) => return code,
    };
    let entries = match decode_users(&resp.body) {
        Ok(entries) => entries,
        Err(e) => return bad_answer(&e),
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    // A closed stdout must not turn into a panic or a different exit code.
    let _ = io::stdout().write_all(render_users(&entries, now).as_bytes());
    if entries.is_empty() {
        eprintln!("no users yet: create one with `serafd user add NAME --role admin`");
    }
    EXIT_OK
}

fn time_or_dash(time: Option<i64>) -> String {
    time.map_or_else(|| "-".to_owned(), format_utc)
}

/// The user list: NAME, ROLE, STATE, DISABLED, LAST SIGN-IN, TEMP EXPIRES (UTC). The
/// temporary password's column matters only before the first sign-in is finished.
pub(crate) fn render_users(entries: &[UserEntry], now: i64) -> String {
    let mut rows = vec![
        [
            "NAME",
            "ROLE",
            "STATE",
            "DISABLED",
            "LAST SIGN-IN",
            "TEMP EXPIRES",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for e in entries {
        let temp = match (e.state, e.temp_expires_at) {
            (UserState::PendingSetup, Some(at)) if e.temp_used => {
                format!("{} (used)", format_utc(at))
            }
            (UserState::PendingSetup, Some(at)) if at < now => {
                format!("{} (expired)", format_utc(at))
            }
            (UserState::PendingSetup, Some(at)) => format_utc(at),
            _ => "-".to_owned(),
        };
        rows.push(vec![
            e.name.as_str().to_owned(),
            e.role.as_str().to_owned(),
            e.state.as_str().to_owned(),
            if e.disabled { "yes" } else { "no" }.to_owned(),
            time_or_dash(e.last_login_at),
            temp,
        ]);
    }
    render_rows(&rows)
}

#[cfg(test)]
mod tests {
    use seraf_auth::{Role, Username};

    use super::*;

    fn entry(name: &str, state: UserState) -> UserEntry {
        UserEntry {
            name: Username::parse(name).unwrap(),
            role: Role::Admin,
            state,
            disabled: false,
            temp_used: false,
            last_login_at: None,
            temp_expires_at: None,
        }
    }

    #[test]
    fn the_list_marks_used_and_expired_temporary_passwords() {
        let now = 1_800_000_000;
        let table = render_users(
            &[
                UserEntry {
                    temp_expires_at: Some(now + 3600),
                    ..entry("fresh", UserState::PendingSetup)
                },
                UserEntry {
                    temp_expires_at: Some(now - 60),
                    ..entry("late", UserState::PendingSetup)
                },
                UserEntry {
                    temp_expires_at: Some(now + 60),
                    temp_used: true,
                    ..entry("half", UserState::PendingSetup)
                },
                UserEntry {
                    disabled: true,
                    last_login_at: Some(now),
                    temp_expires_at: Some(now - 60),
                    ..entry("done", UserState::Active)
                },
            ],
            now,
        );
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].starts_with("NAME"));
        assert!(lines[0].contains("TEMP EXPIRES"));
        assert!(
            !lines[1].contains("expired") && !lines[1].contains("used"),
            "{table}"
        );
        assert!(lines[2].ends_with("(expired)"), "{table}");
        assert!(lines[3].ends_with("(used)"), "{table}");
        assert!(
            lines[4].contains("yes") && lines[4].ends_with('-'),
            "{table}"
        );
    }
}
