//! `serafd var set`, `ls` and `rm`: the client side of the variable requests.
//!
//! A value is read only from the terminal (typed twice, never shown) or from
//! standard input with `--stdin`; it is never an argument. It lives in
//! zeroizing buffers, goes straight into the request, and is never printed.
//!
//! `set` and `rm` ask the daemon about the target first (a `VAR_LIST`), so a
//! stopped daemon, a sealed store, a typo in a repository name or a refused
//! change is reported before anything is typed.
//!
//! Exit codes: 0 done; 1 not found, conflict, an invalid or empty value, a
//! listing that is too large, no terminal, cancelled, or another user's
//! socket; 2 usage; 3 the two entries differ, or the peer was refused; 4 the
//! daemon is down, or the store is sealed or uninitialized (like `status`).

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;

use seraf_core::{MAX_VALUE_LEN, VariableName};
use zeroize::Zeroizing;

use crate::cli::{VarLsArgs, VarRmArgs, VarSetArgs};
use crate::commands::{
    EXIT_DENIED, EXIT_ERROR, EXIT_OK, Kind, exit_code_for_error, exit_code_for_response,
};
use crate::control::protocol::decode_list;
use crate::control::{
    ClientError, Request, Response, Secret, Selector, Status, Timeouts, VarEntry, WireState,
    call_with,
};
use crate::interactive::{Attempts, MAX_ATTEMPTS, tty_exit};
use crate::tty::{TtyError, prompt_line, prompt_value};
use seraf_store::SecuredChoice;

/// A usage error: the arguments are wrong, nothing was tried.
pub const EXIT_USAGE: u8 = 2;

fn fail(message: &str) -> u8 {
    eprintln!("serafd: {message}");
    EXIT_ERROR
}

fn say(text: &str) {
    // A closed stdout must not turn into a panic or a different exit code.
    let _ = writeln!(io::stdout(), "{text}");
}

// ---------------------------------------------------------------------------
// Pure helpers (no terminal, no socket): unit-tested.
// ---------------------------------------------------------------------------

/// Why a value is refused. The messages are fixed texts and never contain the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValueProblem {
    Empty,
    TooLong,
    Nul,
    NotUtf8,
}

impl std::fmt::Display for ValueProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str(
                "the value is empty; pass --allow-empty if that is intended \
                 (with `docker exec` and --stdin, -i is needed)",
            ),
            Self::TooLong => write!(
                f,
                "the value is too long; the maximum is {MAX_VALUE_LEN} bytes"
            ),
            Self::Nul => f.write_str("the value contains a NUL character"),
            Self::NotUtf8 => f.write_str("the value is not valid UTF-8"),
        }
    }
}

/// Checks a value the way the daemon will (size, no NUL, UTF-8), plus the empty value.
///
/// The bytes are checked in place, so no second copy of the value is made.
pub(crate) fn check_value(bytes: &[u8], allow_empty: bool) -> Result<(), ValueProblem> {
    if bytes.len() > MAX_VALUE_LEN {
        return Err(ValueProblem::TooLong);
    }
    if bytes.contains(&0) {
        return Err(ValueProblem::Nul);
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(ValueProblem::NotUtf8);
    }
    if bytes.is_empty() && !allow_empty {
        return Err(ValueProblem::Empty);
    }
    Ok(())
}

/// Why two typed entries are not accepted as the value.
pub(crate) fn check_value_pair(
    first: &[u8],
    second: &[u8],
    allow_empty: bool,
) -> Result<(), String> {
    if first != second {
        return Err("the two entries do not match".into());
    }
    check_value(first, allow_empty).map_err(|p| p.to_string())
}

/// A hint for a `--stdin` value whose only newline is the last byte, which
/// `echo` and most editors add and which is stored as part of the value.
pub(crate) fn trailing_newline_note(bytes: &[u8]) -> Option<&'static str> {
    // One newline splits the bytes into exactly two pieces.
    let one_newline = bytes.split(|b| *b == b'\n').count() == 2;
    (one_newline && bytes.ends_with(b"\n")).then_some(
        "note: the value ends with a newline, which is stored as part of it; \
         strip it, e.g. `tr -d '\\n' < file | serafd var set ... --stdin NAME`",
    )
}

/// The target in words, as the daemon words it.
pub(crate) fn describe(selector: &Selector) -> String {
    match selector {
        Selector::All => "all variables".into(),
        Selector::Global => "global".into(),
        Selector::Repository(r) => format!("repository {r}"),
        Selector::Environment(r, e) => format!("environment {r}/{e}"),
    }
}

/// What `set` is about to do, in one line.
pub(crate) fn plan_line(
    name: &VariableName,
    target: &str,
    existing: Option<(u32, bool)>,
    choice: SecuredChoice,
) -> String {
    match existing {
        None => {
            let flag = if choice == SecuredChoice::Plain {
                "plain"
            } else {
                "secured"
            };
            format!("Setting {name} in {target}: new, {flag}")
        }
        Some((version, false)) if choice == SecuredChoice::Secured => format!(
            "Setting {name} in {target}: replacing version {version}; it becomes secured \
             for good ({version} {} re-encrypted)",
            if version == 1 { "version" } else { "versions" }
        ),
        Some((version, secured)) => format!(
            "Setting {name} in {target}: replacing version {version}, {}",
            if secured { "secured" } else { "plain" }
        ),
    }
}

/// `YYYY-MM-DD HH:MM` in UTC. No time crate: the civil date comes from the day count.
pub(crate) fn format_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        rest / 3600,
        rest % 3600 / 60
    )
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}

fn scope_word(e: &VarEntry) -> &'static str {
    match (&e.repository, &e.environment) {
        (None, _) => "global",
        (Some(_), None) => "repository",
        (Some(_), Some(_)) => "environment",
    }
}

/// The listing as a table: SCOPE, REPOSITORY, ENVIRONMENT, NAME, SECURED, VERSION, UPDATED (UTC).
pub(crate) fn render_table(entries: &[VarEntry]) -> String {
    let mut rows: Vec<[String; 7]> = vec![[
        "SCOPE".into(),
        "REPOSITORY".into(),
        "ENVIRONMENT".into(),
        "NAME".into(),
        "SECURED".into(),
        "VERSION".into(),
        "UPDATED (UTC)".into(),
    ]];
    for e in entries {
        rows.push([
            scope_word(e).into(),
            e.repository
                .as_ref()
                .map_or_else(|| "-".into(), ToString::to_string),
            e.environment
                .as_ref()
                .map_or_else(|| "-".into(), ToString::to_string),
            e.name.to_string(),
            if e.secured { "yes" } else { "no" }.into(),
            e.version.to_string(),
            format_utc(e.updated_at),
        ]);
    }
    let mut widths = [0_usize; 7];
    for row in &rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in &rows {
        let line: Vec<String> = row
            .iter()
            .zip(widths)
            .map(|(cell, w)| format!("{cell:<w$}"))
            .collect();
        out.push_str(line.join("  ").trim_end());
        out.push('\n');
    }
    out
}

/// Whether an answer to a yes/no question is a yes. Anything else is a no.
fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Does `entry` live exactly at `target`?
fn lives_at(entry: &VarEntry, target: &Selector) -> bool {
    match target {
        Selector::All => false,
        Selector::Global => entry.repository.is_none(),
        Selector::Repository(r) => {
            entry.repository.as_ref() == Some(r) && entry.environment.is_none()
        }
        Selector::Environment(r, e) => {
            entry.repository.as_ref() == Some(r) && entry.environment.as_ref() == Some(e)
        }
    }
}

/// Reads at most [`MAX_VALUE_LEN`] bytes into a zeroizing buffer sized up front.
///
/// One byte more than the maximum is read, so a value that is too long is seen
/// as such instead of being cut off. The buffer never grows, so no stale copy
/// is left behind by a reallocation.
pub(crate) fn read_value_limited(r: impl Read) -> Result<Secret, ValueReadError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_VALUE_LEN + 1));
    r.take(MAX_VALUE_LEN as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(ValueReadError::Io)?;
    if buf.len() > MAX_VALUE_LEN {
        return Err(ValueReadError::TooLong);
    }
    Ok(buf)
}

/// Why standard input could not be read as a value.
#[derive(Debug)]
pub(crate) enum ValueReadError {
    TooLong,
    Io(io::Error),
}

// ---------------------------------------------------------------------------
// The commands.
// ---------------------------------------------------------------------------

/// Parses the name argument. The message never repeats the argument: it may be a secret typed in the wrong place.
fn parse_name(raw: &OsStr) -> Result<VariableName, u8> {
    raw.to_str()
        .and_then(|s| VariableName::new(s).ok())
        .ok_or_else(|| {
            eprintln!(
                "serafd: the variable name is not valid; use ASCII letters, digits and '_', \
                 not starting with a digit, at most 128 bytes"
            );
            EXIT_USAGE
        })
}

/// What the daemon said about a target.
enum Listing {
    /// The target exists; these are its variables.
    Found(Vec<VarEntry>),
    /// A repository or environment does not exist (the daemon's words).
    Missing(String),
}

/// Prints a refusal of the daemon and returns the exit code for it.
fn refused(kind: Kind, resp: &Response) -> u8 {
    eprintln!("serafd: {}", resp.message);
    if resp.status == Status::InvalidState {
        match resp.state {
            WireState::Sealed => eprintln!("serafd: unseal the store first: serafd unseal"),
            WireState::Uninitialized => {
                eprintln!("serafd: initialize the store first: serafd init");
            }
            _ => {}
        }
    }
    exit_code_for_response(kind, resp)
}

/// Asks the daemon for the variables of `selector`.
fn list(socket: &Path, kind: Kind, selector: &Selector) -> Result<Listing, u8> {
    match call_with(
        socket,
        &Request::VarList(selector.clone()),
        Timeouts::INTERACTIVE,
    ) {
        Ok(resp) if resp.status == Status::Ok => match decode_list(&resp.body) {
            Ok(entries) => Ok(Listing::Found(entries)),
            Err(e) => {
                eprintln!("serafd: bad answer from serafd: {e}");
                Err(EXIT_ERROR)
            }
        },
        Ok(resp) if resp.status == Status::NotFound => Ok(Listing::Missing(resp.message)),
        Ok(resp) => Err(refused(kind, &resp)),
        Err(e) => {
            eprintln!("serafd: {e}");
            Err(exit_code_for_error(kind, &e))
        }
    }
}

/// Reports the answer to a change and returns the exit code.
fn conclude(kind: Kind, result: Result<Response, ClientError>) -> u8 {
    match result {
        Ok(resp) if resp.status == Status::Ok => {
            say(&resp.message);
            EXIT_OK
        }
        Ok(resp) => refused(kind, &resp),
        Err(e) => {
            eprintln!("serafd: {e}");
            exit_code_for_error(kind, &e)
        }
    }
}

/// `serafd var set`.
#[must_use]
pub fn run_set(args: &VarSetArgs) -> u8 {
    set(args).unwrap_or_else(|code| code)
}

fn set(args: &VarSetArgs) -> Result<u8, u8> {
    if !args.extra.is_empty() {
        eprintln!(
            "serafd: values are never taken from the command line; nothing was set. \
             If that was a real secret, it is now in your shell history and the process \
             list: rotate it."
        );
        return Err(EXIT_USAGE);
    }
    let name = parse_name(&args.name)?;
    let target = args.scope.selector();
    let choice = if args.secured {
        SecuredChoice::Secured
    } else if args.plain {
        SecuredChoice::Plain
    } else {
        SecuredChoice::Keep
    };
    if args.stdin && io::stdin().is_terminal() {
        return Err(fail(
            "--stdin needs the value on standard input (a pipe or a file), not a terminal; \
             without --stdin the value is asked for here",
        ));
    }
    let socket = args.socket.as_path();
    let words = describe(&target);
    let mut notes: Vec<String> = Vec::new();
    let existing = match list(socket, Kind::VarSet, &target)? {
        Listing::Found(entries) => entries
            .iter()
            .find(|e| lives_at(e, &target) && e.name == name)
            .map(|e| (e.version, e.secured)),
        Listing::Missing(why) => {
            if !args.create {
                eprintln!("serafd: {why}");
                eprintln!(
                    "serafd: names are case-sensitive; check the spelling, or add --create \
                     to create it"
                );
                return Err(EXIT_ERROR);
            }
            notes.extend(missing_parts(socket, &target)?);
            None
        }
    };
    if existing.is_some_and(|(_, secured)| secured) && choice == SecuredChoice::Plain {
        return Err(fail(&format!(
            "{name} is secured and cannot be made plain; \
             delete it with `serafd var rm` and set it again"
        )));
    }
    for note in &notes {
        eprintln!("{note}");
    }
    eprintln!("{}", plan_line(&name, &words, existing, choice));

    let value = if args.stdin {
        stdin_value(args.allow_empty)?
    } else {
        enter_value(&name, args.allow_empty)?
    };
    let request = Request::VarSet {
        target,
        name,
        secured: choice,
        create: args.create,
        value,
    };
    Ok(conclude(
        Kind::VarSet,
        call_with(socket, &request, Timeouts::INTERACTIVE),
    ))
}

/// For `--create`: which of the repository and the environment will be created.
fn missing_parts(socket: &Path, target: &Selector) -> Result<Vec<String>, u8> {
    match target {
        Selector::Repository(r) => Ok(vec![format!("repository {r} will be created")]),
        Selector::Environment(r, e) => {
            let repo = Selector::Repository(r.clone());
            let mut notes = Vec::new();
            if matches!(list(socket, Kind::VarSet, &repo)?, Listing::Missing(_)) {
                notes.push(format!("repository {r} will be created"));
            }
            notes.push(format!("environment {r}/{e} will be created"));
            Ok(notes)
        }
        Selector::All | Selector::Global => Ok(Vec::new()),
    }
}

/// Reads the value from standard input (a pipe or a file).
fn stdin_value(allow_empty: bool) -> Result<Secret, u8> {
    // A duplicate of fd 0 read directly: the standard library's stdin keeps an
    // internal buffer that is not zeroized.
    let fd = nix::unistd::dup(io::stdin()).map_err(|e| fail(&format!("cannot read stdin: {e}")))?;
    let value = match read_value_limited(File::from(fd)) {
        Ok(v) => v,
        Err(ValueReadError::TooLong) => return Err(fail(&ValueProblem::TooLong.to_string())),
        Err(ValueReadError::Io(e)) => return Err(fail(&format!("cannot read stdin: {e}"))),
    };
    check_value(&value, allow_empty).map_err(|p| fail(&p.to_string()))?;
    if let Some(note) = trailing_newline_note(&value) {
        eprintln!("serafd: {note}");
    }
    Ok(value)
}

/// One hidden prompt; a refused line is reported and read as `None`.
fn prompt_or_none(prompt: &str) -> Result<Option<Secret>, u8> {
    match prompt_value(prompt, MAX_VALUE_LEN) {
        Ok(line) => Ok(Some(line)),
        Err(e @ (TtyError::TooLong | TtyError::MultiLine)) => {
            eprintln!(
                "serafd: {}",
                if matches!(e, TtyError::TooLong) {
                    ValueProblem::TooLong.to_string()
                } else {
                    e.to_string()
                }
            );
            Ok(None)
        }
        Err(e) => Err(tty_exit(&e)),
    }
}

/// Asks for the value twice on the terminal, up to [`MAX_ATTEMPTS`] rounds.
fn enter_value(name: &VariableName, allow_empty: bool) -> Result<Secret, u8> {
    let mut attempts = Attempts::new(MAX_ATTEMPTS);
    loop {
        let first = prompt_or_none(&format!("Value of {name} (not shown): "))?;
        let second = match &first {
            Some(_) => prompt_or_none("Repeat the value: ")?,
            None => None,
        };
        if let (Some(first), Some(second)) = (first, second) {
            match check_value_pair(&first, &second, allow_empty) {
                Ok(()) => return Ok(first),
                Err(reason) => eprintln!("serafd: {reason}"),
            }
        }
        if !attempts.fail() {
            return Err(EXIT_DENIED);
        }
    }
}

/// `serafd var ls`.
#[must_use]
pub fn run_ls(args: &VarLsArgs) -> u8 {
    let selector = args.scope.selector();
    match list(&args.socket, Kind::VarList, &selector) {
        Ok(Listing::Found(entries)) if entries.is_empty() => {
            eprintln!("no variables");
            EXIT_OK
        }
        Ok(Listing::Found(entries)) => {
            let _ = write!(io::stdout(), "{}", render_table(&entries));
            EXIT_OK
        }
        Ok(Listing::Missing(why)) => fail(&why),
        Err(code) => code,
    }
}

/// `serafd var rm`.
#[must_use]
pub fn run_rm(args: &VarRmArgs) -> u8 {
    rm(args).unwrap_or_else(|code| code)
}

fn rm(args: &VarRmArgs) -> Result<u8, u8> {
    let name = parse_name(&args.name)?;
    let target = args.scope.selector();
    let socket = args.socket.as_path();
    let words = describe(&target);
    let entries = match list(socket, Kind::VarDelete, &target)? {
        Listing::Found(entries) => entries,
        Listing::Missing(why) => return Err(fail(&why)),
    };
    let Some(entry) = entries
        .iter()
        .find(|e| lives_at(e, &target) && e.name == name)
    else {
        return Err(fail(&format!("{name} does not exist in {words}")));
    };
    if !args.yes {
        let question = format!(
            "Delete {name} ({}, version {}, with all its versions) from {words}? [y/N] ",
            if entry.secured { "secured" } else { "plain" },
            entry.version
        );
        match prompt_line(&question, 16) {
            Ok(answer) if is_yes(&answer) => {}
            Ok(_) | Err(TtyError::TooLong) => {
                return Err(fail("cancelled; nothing was deleted"));
            }
            Err(TtyError::NoTerminal) => {
                return Err(fail(
                    "no terminal to ask on; pass --yes to delete without asking",
                ));
            }
            Err(e) => return Err(tty_exit(&e)),
        }
    }
    let request = Request::VarDelete { target, name };
    Ok(conclude(
        Kind::VarDelete,
        call_with(socket, &request, Timeouts::INTERACTIVE),
    ))
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::items_after_statements
)]
mod tests {
    use seraf_core::{EnvironmentName, RepositorySlug};

    use super::*;

    fn n(s: &str) -> VariableName {
        VariableName::new(s).unwrap()
    }

    fn entry(repo: Option<&str>, env: Option<&str>, name: &str, secured: bool) -> VarEntry {
        VarEntry {
            repository: repo.map(|r| RepositorySlug::new(r).unwrap()),
            environment: env.map(|e| EnvironmentName::new(e).unwrap()),
            name: n(name),
            secured,
            version: 3,
            updated_at: 951_782_400,
        }
    }

    #[test]
    fn a_pair_must_match_and_be_a_good_value() {
        assert_eq!(check_value_pair(b"abc", b"abc", false), Ok(()));
        assert_eq!(
            check_value_pair(b"abc", b"abx", false),
            Err("the two entries do not match".into())
        );
        assert!(
            check_value_pair(b"", b"", false)
                .unwrap_err()
                .contains("--allow-empty")
        );
        assert_eq!(check_value_pair(b"", b"", true), Ok(()));
        // The messages never contain what was typed.
        let msg = check_value_pair(b"zz-marker-1", b"zz-marker-2", false).unwrap_err();
        assert!(!msg.contains("marker"));
    }

    #[test]
    fn values_are_checked_like_the_daemon_checks_them() {
        assert_eq!(check_value("şifre 🔑".as_bytes(), false), Ok(()));
        assert_eq!(check_value(b"", false), Err(ValueProblem::Empty));
        assert_eq!(check_value(b"", true), Ok(()));
        assert_eq!(check_value(b"a\0b", false), Err(ValueProblem::Nul));
        assert_eq!(
            check_value(&[0xff, 0xfe], false),
            Err(ValueProblem::NotUtf8)
        );
        assert_eq!(check_value(&vec![b'x'; MAX_VALUE_LEN], false), Ok(()));
        assert_eq!(
            check_value(&vec![b'x'; MAX_VALUE_LEN + 1], false),
            Err(ValueProblem::TooLong)
        );
        for p in [
            ValueProblem::Empty,
            ValueProblem::TooLong,
            ValueProblem::Nul,
            ValueProblem::NotUtf8,
        ] {
            assert!(!p.to_string().is_empty());
        }
    }

    #[test]
    fn the_trailing_newline_note_is_for_a_lone_final_newline() {
        assert!(trailing_newline_note(b"secret\n").is_some());
        assert!(trailing_newline_note(b"secret\r\n").is_some());
        assert!(trailing_newline_note(b"secret").is_none());
        assert!(trailing_newline_note(b"").is_none());
        // A multi-line value (a key) ends with its newline on purpose.
        assert!(trailing_newline_note(b"-----BEGIN-----\nabc\n-----END-----\n").is_none());
        assert!(trailing_newline_note(b"a\nb").is_none());
    }

    #[test]
    fn stdin_is_read_up_to_the_maximum_without_growing() {
        let at_max = vec![b'x'; MAX_VALUE_LEN];
        let got = read_value_limited(&at_max[..]).unwrap();
        assert_eq!(got.len(), MAX_VALUE_LEN);
        assert_eq!(got.capacity(), MAX_VALUE_LEN + 1);
        let over = vec![b'x'; MAX_VALUE_LEN + 1];
        assert!(matches!(
            read_value_limited(&over[..]),
            Err(ValueReadError::TooLong)
        ));
        let endless = io::repeat(b'x');
        assert!(matches!(
            read_value_limited(endless),
            Err(ValueReadError::TooLong)
        ));
        assert!(read_value_limited(&b""[..]).unwrap().is_empty());
        // Bytes are kept as they are, newline included.
        assert_eq!(&**read_value_limited(&b"a\nb\n"[..]).unwrap(), b"a\nb\n");
    }

    #[test]
    fn plan_lines_say_what_will_happen() {
        let name = n("DB_PASSWORD");
        let t = "environment myapp/production";
        let plan = |existing, choice| plan_line(&name, t, existing, choice);
        assert_eq!(
            plan(None, SecuredChoice::Keep),
            "Setting DB_PASSWORD in environment myapp/production: new, secured"
        );
        assert_eq!(
            plan(None, SecuredChoice::Plain),
            "Setting DB_PASSWORD in environment myapp/production: new, plain"
        );
        assert_eq!(
            plan(Some((3, false)), SecuredChoice::Keep),
            "Setting DB_PASSWORD in environment myapp/production: replacing version 3, plain"
        );
        assert_eq!(
            plan(Some((3, true)), SecuredChoice::Secured),
            "Setting DB_PASSWORD in environment myapp/production: replacing version 3, secured"
        );
        assert_eq!(
            plan(Some((3, false)), SecuredChoice::Secured),
            "Setting DB_PASSWORD in environment myapp/production: replacing version 3; \
             it becomes secured for good (3 versions re-encrypted)"
        );
        assert!(plan(Some((1, false)), SecuredChoice::Secured).contains("(1 version re-"));
    }

    #[test]
    fn targets_are_described_in_words() {
        let r = RepositorySlug::new("myapp").unwrap();
        let e = EnvironmentName::new("production").unwrap();
        assert_eq!(describe(&Selector::Global), "global");
        assert_eq!(
            describe(&Selector::Repository(r.clone())),
            "repository myapp"
        );
        assert_eq!(
            describe(&Selector::Environment(r, e)),
            "environment myapp/production"
        );
    }

    #[test]
    fn times_are_formatted_in_utc() {
        assert_eq!(format_utc(0), "1970-01-01 00:00");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00");
        assert_eq!(
            format_utc(951_782_400 + 86_400 + 3600 * 23 + 60 * 59 + 59),
            "2000-03-01 23:59"
        );
        // 2026-12-16 12:34:56 UTC.
        assert_eq!(format_utc(1_797_424_496), "2026-12-16 12:34");
        // Before 1970 and the last second of a year.
        assert_eq!(format_utc(-1), "1969-12-31 23:59");
        assert_eq!(format_utc(1_798_761_599), "2026-12-31 23:59");
    }

    #[test]
    fn the_table_has_a_header_and_aligned_columns() {
        let entries = vec![
            entry(None, None, "LOG_LEVEL", false),
            entry(Some("myapp"), None, "API_KEY", true),
            entry(Some("myapp"), Some("production"), "DB_PASSWORD", true),
        ];
        let table = render_table(&entries);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("SCOPE"));
        assert!(lines[0].ends_with("UPDATED (UTC)"));
        assert_eq!(
            lines[1].split_whitespace().collect::<Vec<_>>(),
            [
                "global",
                "-",
                "-",
                "LOG_LEVEL",
                "no",
                "3",
                "2000-02-29",
                "00:00"
            ]
        );
        assert_eq!(
            lines[3].split_whitespace().collect::<Vec<_>>(),
            [
                "environment",
                "myapp",
                "production",
                "DB_PASSWORD",
                "yes",
                "3",
                "2000-02-29",
                "00:00"
            ]
        );
        // The columns line up: the NAME column starts at the same offset on every row.
        let offset = |l: &str, word: &str| l.find(word).unwrap();
        assert_eq!(offset(lines[0], "NAME"), offset(lines[1], "LOG_LEVEL"));
        assert_eq!(offset(lines[0], "NAME"), offset(lines[3], "DB_PASSWORD"));
        for l in &lines {
            assert_eq!(l.trim_end(), *l);
        }
    }

    #[test]
    fn only_yes_is_a_yes() {
        for yes in ["y", "Y", "yes", " YES \n"] {
            assert!(is_yes(yes), "{yes:?}");
        }
        for no in ["", "n", "no", "yep", "ye", "y y"] {
            assert!(!is_yes(no), "{no:?}");
        }
    }

    #[test]
    fn entries_are_matched_by_their_exact_target() {
        let global = entry(None, None, "A", false);
        let repo = entry(Some("r"), None, "A", false);
        let env = entry(Some("r"), Some("e"), "A", false);
        let r = RepositorySlug::new("r").unwrap();
        let e = EnvironmentName::new("e").unwrap();
        assert!(lives_at(&global, &Selector::Global));
        assert!(!lives_at(&repo, &Selector::Global));
        assert!(lives_at(&repo, &Selector::Repository(r.clone())));
        assert!(!lives_at(&env, &Selector::Repository(r.clone())));
        assert!(lives_at(&env, &Selector::Environment(r.clone(), e.clone())));
        assert!(!lives_at(&repo, &Selector::Environment(r, e)));
        assert!(!lives_at(&global, &Selector::All));
    }

    #[test]
    fn a_bad_name_is_a_usage_error_that_is_not_echoed() {
        use std::ffi::OsString;
        assert!(parse_name(OsStr::new("DB_PASSWORD")).is_ok());
        for bad in ["", "1X", "a b", "hunter2 is my password"] {
            assert_eq!(parse_name(&OsString::from(bad)), Err(EXIT_USAGE));
        }
    }
}
