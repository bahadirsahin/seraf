//! What `seraf` tells people (ADR 0019, B7).
//!
//! Every message reads "what happened: what to do next". The only parameters are what
//! the caller sent, its own identity, names, ids, serials, dates, paths and addresses.
//! Values, tokens and key material never appear.
//!
//! The server sends a message with every error, but `seraf` prints its own for each
//! reason it knows, so that the next step names `seraf` commands. Only for a reason it
//! does not know (C26) is the server's text shown, with control characters removed.
//!
//! The catalogue test at the bottom builds every message of this module and checks the
//! rules above, including that each command it names exists.

use std::path::Path;

use seraf_core::format_utc;
use seraf_proto::{HEADER_REASON, Reason};
use tonic::Status;

use crate::exit::{self, Failure};

/// What a call was about, to fill the parameters of a message.
#[derive(Clone, Debug, Default)]
pub struct CallInfo {
    /// The context, as written by `Display for Context`.
    pub context: Option<String>,
    /// The variable asked for.
    pub name: Option<String>,
    /// The version asked for.
    pub version: Option<u32>,
    /// This machine's identity (the id in its certificate).
    pub identity: Option<String>,
    /// When this machine's certificate expires, Unix seconds.
    pub cert_not_after: Option<i64>,
    /// The server's release version, from its response headers.
    pub server_version: Option<String>,
}

const MAX_ECHO_CHARS: usize = 64;
const MAX_SERVER_TEXT_CHARS: usize = 300;

/// `YYYY-MM-DD HH:MM UTC`.
#[must_use]
pub fn date(secs: i64) -> String {
    format!("{} UTC", format_utc(secs))
}

/// Text from outside, safe to print: control characters replaced, length cut.
pub(crate) fn clean(text: &str, max: usize) -> String {
    let mut out: String = text
        .chars()
        .take(max)
        .map(|c| if is_unsafe_char(c) { '?' } else { c })
        .collect();
    if text.chars().count() > max {
        out.push_str("...");
    }
    out
}

/// Characters that must not reach a terminal from text that came from outside: the
/// control characters (C0, DEL and C1) and the invisible format characters that can
/// reorder or hide text (zero-width and direction marks, embeddings and isolates, the
/// Arabic letter mark, the byte order mark and the line and paragraph separators).
fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{061C}'
                | '\u{FEFF}'
                | '\u{180E}'
                | '\u{00AD}'
        )
}

/// What starts every enrollment token.
pub(crate) const TOKEN_PREFIX: &str = "seraf_enr_";

/// Text from outside, safe to print, and never a token: a token typed into the wrong
/// option is not repeated.
fn echo(text: &str) -> String {
    if text.contains(TOKEN_PREFIX) {
        return "[token removed]".to_owned();
    }
    clean(text, MAX_ECHO_CHARS)
}

fn show(path: &Path) -> String {
    clean(&path.display().to_string(), 512)
}

// ---------------------------------------------------------------------------
// Local errors: C1 to C13, C18, C24, C26 and the ones this build adds
// ---------------------------------------------------------------------------

/// C1: not enrolled.
#[must_use]
pub fn not_enrolled(dir: &Path) -> Failure {
    Failure::new(
        exit::DENIED,
        format!(
            "not enrolled: no credentials in {}: run `seraf enroll`, or point --config-dir at the right directory",
            show(dir)
        ),
    )
}

/// C2: the certificate has expired.
#[must_use]
pub fn cert_expired(not_after: i64) -> Failure {
    Failure::new(
        exit::DENIED,
        format!(
            "certificate expired on {}: an expired certificate cannot renew; ask an operator for a new token, then run `seraf enroll`",
            date(not_after)
        ),
    )
}

/// C3: a renewal is due (a warning; the command goes on).
#[must_use]
pub fn renewal_due(not_after: i64) -> String {
    format!(
        "warning: certificate expires on {}: run `seraf renew`",
        date(not_after)
    )
}

/// C4: the credentials can be read by others.
#[must_use]
pub fn readable_by_others(path: &Path) -> Failure {
    let p = show(path);
    Failure::new(
        exit::ERROR,
        format!("{p} can be read by other users: run `chmod 600 {p}`"),
    )
}

/// C5: the credentials belong to another user.
#[must_use]
pub fn wrong_owner(path: &Path, owner: u32) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "{} belongs to uid {owner}, not to you: run seraf as that user, or enroll this user with its own --config-dir",
            show(path)
        ),
    )
}

/// C6: `client.toml` is not valid.
#[must_use]
pub fn bad_config(path: &Path, why: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "{}: {}: fix the file; the keys are server, repository and environment",
            show(path),
            clean(why, MAX_SERVER_TEXT_CHARS)
        ),
    )
}

/// C7: no repository was found.
#[must_use]
pub fn no_repository(config_path: &Path) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "no repository given: pass --repo, set SERAF_REPO, or set repository in {}",
            show(config_path)
        ),
    )
}

/// C8: the connection was refused.
#[must_use]
pub fn connection_refused(addr: &str, config_path: &Path) -> Failure {
    Failure::new(
        exit::UNAVAILABLE,
        format!(
            "cannot connect to {}: connection refused: check `server` in {}; if it is right, serafd is stopped or sealed, so ask an operator to check `serafd status`",
            echo(addr),
            show(config_path)
        ),
    )
}

/// C9: the name does not resolve.
#[must_use]
pub fn cannot_resolve(host: &str, config_path: &Path) -> Failure {
    Failure::new(
        exit::UNAVAILABLE,
        format!(
            "cannot resolve {}: check `server` in {}",
            echo(host),
            show(config_path)
        ),
    )
}

/// C10: no answer in time.
#[must_use]
pub fn timeout(addr: &str, seconds: u64) -> Failure {
    Failure::new(
        exit::UNAVAILABLE,
        format!(
            "no answer from {} within {seconds} s: check the network path to the server, then try again",
            echo(addr)
        ),
    )
}

/// C11: the server is not signed by a CA in the bundle.
#[must_use]
pub fn untrusted_server(addr: &str, ca_path: &Path, config_path: &Path) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "the server at {} is not signed by a CA in {}: check `server` in {}; if the server's CA was replaced, enroll again",
            echo(addr),
            show(ca_path),
            show(config_path)
        ),
    )
}

/// C12: the server's certificate is not for the name used.
#[must_use]
pub fn wrong_server_name(host: &str, names: &[String], config_path: &Path) -> Failure {
    let listed = if names.is_empty() {
        "it lists no names".to_owned()
    } else {
        let shown: Vec<String> = names.iter().take(8).map(|n| echo(n)).collect();
        format!("it lists {}", shown.join(", "))
    };
    let host = echo(host);
    Failure::new(
        exit::ERROR,
        format!(
            "the server's certificate is not valid for `{host}` ({listed}): use one of those names in {}, or ask an operator to add `--server-name {host}` to `serafd serve`",
            show(config_path)
        ),
    )
}

/// C13: the server refused this machine's certificate (a TLS alert).
#[must_use]
pub fn certificate_refused(alert: &str) -> Failure {
    Failure::new(
        exit::DENIED,
        format!(
            "the server refused this machine's certificate ({}): run `seraf status`; if the certificate has expired or the server's CA changed, ask an operator for a new token and run `seraf enroll`",
            echo(alert)
        ),
    )
}

/// C18: a secured value and a terminal.
#[must_use]
pub fn secured_to_terminal(name: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "`{}` is secured and standard output is a terminal: pipe it to a command, use `seraf run`, or add --reveal",
            echo(name)
        ),
    )
}

/// C24: the server speaks an older API.
#[must_use]
pub fn server_too_old(server_revision: u32, needed: u32) -> Failure {
    Failure::new(
        exit::INCOMPATIBLE,
        format!(
            "the server uses API revision {server_revision} and this seraf needs {needed} or later: ask an operator to upgrade serafd, or use an older seraf"
        ),
    )
}

/// `ls --expiring` against a server that does not report expiry dates.
#[must_use]
pub fn server_reports_no_expiry() -> Failure {
    Failure::new(
        exit::INCOMPATIBLE,
        "the server does not report expiry dates: upgrade serafd to 0.3.0 or later, or run `serafd var ls --expiring` in its container",
    )
}

/// C26: a reason this build does not know, or none: the server's message.
#[must_use]
pub fn unknown_reason(code: tonic::Code, server_message: &str) -> Failure {
    let text = clean(server_message, MAX_SERVER_TEXT_CHARS);
    let message = if text.is_empty() {
        format!(
            "the server answered with code {code:?} and no message: ask an operator to check the serafd log"
        )
    } else {
        text
    };
    Failure::new(exit::for_code(code), message)
}

/// C27: the server's certificate is outside its validity period.
#[must_use]
pub fn server_certificate_not_valid_now(addr: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "the certificate of the server at {} is expired or not yet valid: check the clocks of this machine and of the server, then try again",
            echo(addr)
        ),
    )
}

/// C28: `credentials.pem` is damaged.
#[must_use]
pub fn credentials_damaged(path: &Path) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "{} is not usable (it must hold one private key and its one certificate): enroll again with `seraf enroll`",
            show(path)
        ),
    )
}

/// C29: `ca.pem` is damaged.
#[must_use]
pub fn ca_bundle_unusable(path: &Path) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "{} holds no usable CA certificate: enroll again with `seraf enroll`",
            show(path)
        ),
    )
}

/// C30: the connection broke.
#[must_use]
pub fn connection_lost(addr: &str) -> Failure {
    Failure::new(
        exit::UNAVAILABLE,
        format!(
            "the connection to {} was lost: check the network path to the server, then try again",
            echo(addr)
        ),
    )
}

/// C31: the TLS handshake failed for another reason.
#[must_use]
pub fn tls_failed(addr: &str, why: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "the TLS handshake with {} failed ({}): check that the server runs a current serafd, then try again",
            echo(addr),
            clean(why, 120)
        ),
    )
}

/// C32: the certificate of this machine is not valid yet.
#[must_use]
pub fn cert_not_yet_valid(not_before: i64) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "certificate not valid until {}: check this machine's clock, then try again",
            date(not_before)
        ),
    )
}

/// C33: a repository or environment is not a valid name.
#[must_use]
pub fn invalid_context(
    what: &str,
    value: &str,
    source: crate::context::Source,
    why: &seraf_core::IdentifierError,
) -> Failure {
    let fix = if what == "repository" {
        "pass --repo or set SERAF_REPO to a valid name"
    } else {
        "pass --env or --no-env, or set SERAF_ENV to a valid name"
    };
    Failure::new(
        exit::USAGE,
        format!(
            "{what} `{}` (from {source}) is not valid: {why}: {fix}",
            echo(value)
        ),
    )
}

/// C37: a file or directory that others can change.
#[must_use]
pub fn writable_by_others(path: &Path) -> Failure {
    let p = show(path);
    Failure::new(
        exit::ERROR,
        format!("{p} can be changed by other users: run `chmod go-w {p}`"),
    )
}

/// C38: a file or directory that belongs to someone other than this user or root.
#[must_use]
pub fn owned_by_stranger(path: &Path, owner: u32) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "{} belongs to uid {owner}, who is neither you nor root: change its owner with `chown`, or point --config-dir at a directory of your own",
            show(path)
        ),
    )
}

/// C39: not the kind of file it must be.
#[must_use]
pub fn wrong_file_type(path: &Path, want_dir: bool) -> Failure {
    let (what, fix) = if want_dir {
        ("a directory", "point --config-dir at the right directory")
    } else {
        (
            "a regular file",
            "replace it with a regular file, or point --config-dir at the right directory",
        )
    };
    Failure::new(exit::ERROR, format!("{} is not {what}: {fix}", show(path)))
}

/// C34: a file could not be read.
#[must_use]
pub fn cannot_read(path: &Path, error: &std::io::Error) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot read {}: {}: check that it exists and belongs to you",
            show(path),
            clean(&error.to_string(), 120)
        ),
    )
}

/// C35: a name given on the command line is not a valid variable name.
#[must_use]
pub fn invalid_variable_name(name: &str, why: &seraf_core::NameError) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "variable name `{}` is not valid: {why}: check the name with `seraf ls`",
            echo(name)
        ),
    )
}

/// C36: standard output could not be written.
#[must_use]
pub fn cannot_write_output(error: &std::io::Error) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot write to standard output: {}: check that the program reading it is still running",
            clean(&error.to_string(), 120)
        ),
    )
}

// ---------------------------------------------------------------------------
// `run` and `export`: C19 to C21 and C50 to C53
// ---------------------------------------------------------------------------

/// How many missing names C20 lists before it says how many more there are.
const MAX_NAMES_SHOWN: usize = 10;

/// C19: a name that changes how programs start.
#[must_use]
pub fn refused_name(name: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "`{}` cannot be set by seraf because it changes how programs start: rename the variable on the server, or use --prefix",
            echo(name)
        ),
    )
}

/// C20: names asked for with `--only` that the server did not show.
#[must_use]
pub fn only_names_missing(context: &str, names: &[String]) -> Failure {
    let mut shown: Vec<String> = names
        .iter()
        .take(MAX_NAMES_SHOWN)
        .map(|n| echo(n))
        .collect();
    if names.len() > MAX_NAMES_SHOWN {
        shown.push(format!("and {} more", names.len() - MAX_NAMES_SHOWN));
    }
    Failure::new(
        exit::NOT_FOUND,
        format!(
            "not found for {context}: {}: check the names with `seraf ls`",
            shown.join(", ")
        ),
    )
}

/// C21: the command could not be started.
#[must_use]
pub fn cannot_run(command: &str, error: &std::io::Error) -> Failure {
    let command = echo(command);
    if error.kind() == std::io::ErrorKind::NotFound {
        Failure::new(
            exit::COMMAND_NOT_FOUND,
            format!("cannot run `{command}`: not found: check the command name and PATH"),
        )
    } else {
        Failure::new(
            exit::NOT_EXECUTABLE,
            format!(
                "cannot run `{command}`: {}: check that it is executable",
                clean(&error.to_string(), 120)
            ),
        )
    }
}

/// C50: a value that holds a NUL byte cannot go in an environment or a shell word.
#[must_use]
pub fn value_has_nul(name: &str) -> Failure {
    let name = echo(name);
    Failure::new(
        exit::ERROR,
        format!(
            "variable `{name}` holds a NUL byte, which an environment variable or a shell word cannot hold: use `seraf get {name}` and pipe it to the program that needs it"
        ),
    )
}

/// C51: `export` would write secured values to a terminal.
#[must_use]
pub fn export_secured_to_terminal() -> Failure {
    Failure::new(
        exit::ERROR,
        "`seraf export --include-secured` would write secured values to a terminal: pipe the output to a command, or leave out --include-secured",
    )
}

/// C52: `--prefix` is not a valid start of a variable name.
#[must_use]
pub fn bad_prefix(prefix: &str) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "prefix `{}` is not valid: it may hold only letters, digits and underscores, and must not start with a digit: check the value of --prefix",
            echo(prefix)
        ),
    )
}

/// C53: `--only` lists more names than one request takes.
#[must_use]
pub fn too_many_only(count: usize, max: usize) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "--only lists {count} names but one request takes at most {max}: use fewer names, or run the command again for the others"
        ),
    )
}

// ---------------------------------------------------------------------------
// Enrolling, renewing and unenrolling: C14 to C17, C22, C23, C25 and C40 to C49
// ---------------------------------------------------------------------------

/// C14: the server's CA is not the one that was pinned.
#[must_use]
pub fn pin_mismatch(pin: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "the server's CA does not match --ca-pin {}: stop and compare the pin with the one `serafd token create` printed; if they differ, the CA may have been rotated after this pin was given: ask the operator for the current pin (`serafd ca show`); if they match, something between this machine and the server is intercepting the connection",
            echo(pin)
        ),
    )
}

/// Why a token was refused, in words that never repeat the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFault {
    /// Not `seraf_enr_` first.
    Prefix,
    /// Too short, too long or empty.
    Length,
    /// A typo: the checksum does not match.
    Checksum,
    /// A character that no token has.
    Character,
}

impl TokenFault {
    const fn words(self) -> &'static str {
        match self {
            Self::Prefix => "does not start with seraf_enr_",
            Self::Length => "wrong length",
            Self::Checksum => "checksum mismatch",
            Self::Character => "it has a character that no token has",
        }
    }
}

/// C15: the enrollment token is malformed (found before connecting).
#[must_use]
pub fn malformed_token(fault: TokenFault) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "the enrollment token is not valid ({}): copy it again, or ask an operator for a new one",
            fault.words()
        ),
    )
}

/// C16: `--token-stdin` and nothing on standard input.
#[must_use]
pub fn empty_stdin() -> Failure {
    Failure::new(
        exit::USAGE,
        "no token on standard input: pipe the token in, or leave out --token-stdin to type it",
    )
}

/// C17: as root, `--owner` is needed.
#[must_use]
pub fn root_needs_owner() -> Failure {
    Failure::new(
        exit::USAGE,
        "as root, seraf enroll needs --owner USER, the account that jobs run as: pass --owner USER",
    )
}

/// C22: another `seraf` command holds the lock of the directory.
#[must_use]
pub fn already_running(command: &str, dir: &Path) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "another `seraf {command}` is running for {}: wait for it to finish",
            show(dir)
        ),
    )
}

/// C23: the certificate is not due for renewal (said on standard output; not a failure).
#[must_use]
pub fn renewal_not_due(not_after: i64, due_from: i64) -> String {
    format!(
        "certificate valid until {}; renewal is due from {}: nothing to do yet, or use --force to renew now",
        date(not_after),
        date(due_from)
    )
}

/// C25: a file could not be written.
#[must_use]
pub fn cannot_write(path: &Path, error: &std::io::Error, unchanged: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot write {}: {}: check that the directory exists and belongs to you; {unchanged}",
            show(path),
            clean(&error.to_string(), 120)
        ),
    )
}

/// C40: `--server` is not an address.
#[must_use]
pub fn bad_server_address(value: &str, why: &str) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "--server `{}` is not valid ({}): use HOST or HOST:PORT, the address printed by `serafd token create`",
            echo(value),
            clean(why, 120)
        ),
    )
}

/// C41: `--ca-pin` is not a pin.
#[must_use]
pub fn bad_pin(value: &str) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "--ca-pin `{}` is not valid: use the `sha256:` and 64 hex digits that `serafd token create` printed",
            echo(value)
        ),
    )
}

/// C42: no terminal to type the token on.
#[must_use]
pub fn no_terminal() -> Failure {
    Failure::new(
        exit::USAGE,
        "there is no terminal to type the token on: pipe the token in and use --token-stdin",
    )
}

/// What the server's answer to `Enroll` or `Renew` got wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnswerFault {
    /// The CA that was pinned is not in the answer's bundle.
    PinnedCaMissing,
    /// The certificate is for another key.
    WrongKey,
    /// The certificate does not verify against the answer's CAs.
    NotVerified,
    /// The answer holds no certificate, or one that cannot be read.
    Unreadable,
}

impl AnswerFault {
    const fn words(self) -> &'static str {
        match self {
            Self::PinnedCaMissing => "its CA bundle lacks the pinned or a previously trusted CA",
            Self::WrongKey => "its certificate is not for this machine's key",
            Self::NotVerified => "its certificate does not verify against its CA bundle",
            Self::Unreadable => "its certificate or CA bundle cannot be read",
        }
    }
}

/// C43: the server's answer failed the checks made before anything is written.
#[must_use]
pub fn answer_refused(command: &str, fault: AnswerFault) -> Failure {
    let next = if command == "enroll" {
        "ask an operator for a new token and run `seraf enroll` again; if it happens again, report a bug and do not trust this server"
    } else {
        "nothing was changed: run `seraf renew` again; if it happens again, report a bug and do not trust this server"
    };
    Failure::new(
        exit::ERROR,
        format!(
            "the server's answer was refused ({}): {next}",
            fault.words()
        ),
    )
}

/// C44: `--owner` names a user this machine does not have.
#[must_use]
pub fn unknown_owner(name: &str) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "user `{}` does not exist on this machine: check the name given to --owner",
            echo(name)
        ),
    )
}

/// C45: only root can give files to another user.
#[must_use]
pub fn owner_needs_root(name: &str) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "only root can give files to `{}`: run seraf enroll as root, or leave out --owner",
            echo(name)
        ),
    )
}

/// C46: there is no directory to enroll into.
#[must_use]
pub fn no_config_dir() -> Failure {
    Failure::new(
        exit::USAGE,
        "cannot tell where to write the files: pass --config-dir, or set HOME",
    )
}

/// C48: a directory or file that cannot be trusted with the credentials.
#[must_use]
pub fn unsafe_directory(path: &Path, why: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "{} cannot be used ({}): use a directory that only you control, with --config-dir, and remove anything that is not yours{}",
            show(path),
            clean(why, 120),
            MACOS_DIRECTORY_HINT
        ),
    )
}

/// On macOS, directories under Homebrew's prefix belong to a user, so root refuses them.
#[cfg(target_os = "macos")]
const MACOS_DIRECTORY_HINT: &str = " (on macOS, directories under /opt/homebrew or /usr/local that Homebrew owns do not qualify: use /etc/seraf as root)";
#[cfg(not(target_os = "macos"))]
const MACOS_DIRECTORY_HINT: &str = "";

/// C49: the token entry was cancelled with a control key.
#[must_use]
pub fn token_cancelled() -> Failure {
    Failure::new(
        exit::ERROR,
        "token entry cancelled: nothing was sent; run `seraf enroll` again when you have the token",
    )
}

/// C47: `unenroll` is done (said on standard output; not a failure).
#[must_use]
pub fn unenrolled(dir: &Path) -> String {
    format!(
        "unenrolled: the server revoked this machine's certificates and the files in {} are deleted: to use this machine again, ask an operator for a token and run `seraf enroll`",
        show(dir)
    )
}

// ---------------------------------------------------------------------------
// Answers of the server: G1 to G20, in the client's words
// ---------------------------------------------------------------------------

/// The failure for a reason the server gave. `server_message` is used only where the
/// message carries a parameter `seraf` cannot know (a rule, an error id).
#[must_use]
pub fn for_reason(reason: Reason, call: &CallInfo, server_message: &str) -> Failure {
    let identity = call.identity.as_deref().map_or_else(
        || "of this machine".to_owned(),
        |i| format!("`{}`", echo(i)),
    );
    let expiry = call
        .cert_not_after
        .map_or_else(|| "an earlier date".to_owned(), date);
    let context = call.context.as_deref().unwrap_or("the requested context");
    let name = call.name.as_deref().map_or_else(String::new, echo);
    let text = match reason {
        // G1, G2
        Reason::NotFound => match call.version {
            Some(n) => format!(
                "variable `{name}` has no version {n} for {context}: run `seraf ls` to see the current version"
            ),
            None => format!(
                "variable `{name}` not found for {context}: check the name with `seraf ls`"
            ),
        },
        // G3
        Reason::ContextDenied => format!(
            "no access to {context} for identity {identity}: ask an operator to check the identity's access rules"
        ),
        // G4
        Reason::ReenrollmentRequired => format!(
            "identity {identity} expires on {expiry} and cannot renew: ask an operator for a new enrollment token, then run `seraf enroll`"
        ),
        // G5
        Reason::NoCertificate => {
            "a client certificate is required: enroll this machine with `seraf enroll`".to_owned()
        }
        // G6
        Reason::UnknownCertificate => "this certificate is not known to the server: ask an operator for a new enrollment token, then run `seraf enroll`".to_owned(),
        // G7
        Reason::Revoked => format!(
            "identity {identity} or this certificate was revoked: if this machine should have access, ask an operator for a new enrollment token"
        ),
        // G8
        Reason::Superseded => format!(
            "this certificate was replaced by a renewal: start the job again to load the new one; if this machine did not renew, ask an operator to revoke identity {identity}"
        ),
        // G9
        Reason::IdentityExpired => format!(
            "identity {identity} expired on {expiry}: ask an operator for a new enrollment token"
        ),
        // G10
        Reason::EnrollmentRefused => "enrollment token not accepted (wrong, expired or already used): ask an operator for a new token".to_owned(),
        // G11
        Reason::CsrRefused => {
            "certificate request refused: update seraf, or report a bug".to_owned()
        }
        // G12
        Reason::SameKey => "a renewal must use a new key: update seraf".to_owned(),
        // G13, G14: the rule is the server's
        Reason::BadRequest => with_next_step(
            server_message,
            "check the arguments of the command, or update seraf",
        ),
        // G15
        Reason::TooLarge => "the answer would exceed 4 MiB of values: ask for fewer variables, for example with --only".to_owned(),
        // G16
        Reason::RateLimited => {
            "too many enrollment attempts on this server: wait a minute, then try again".to_owned()
        }
        // G17
        Reason::ClientTooOld => format!(
            "this client uses API revision {} and the server needs a later one: upgrade seraf to {} or later",
            seraf_proto::API_REVISION,
            call.server_version
                .as_deref()
                .map_or_else(|| "the server's version".to_owned(), echo)
        ),
        // G18
        Reason::Sealed => "server sealed: ask an operator to run `serafd unseal`".to_owned(),
        // G19
        Reason::AccessIntegrity => "the server's access data failed its integrity check: ask an operator to run `serafd access verify`".to_owned(),
        // G20: the error id is the server's
        Reason::Internal => with_next_step(
            server_message,
            "ask an operator to look in the serafd log",
        ),
    };
    Failure::new(exit::for_reason(reason), text)
}

/// The server's message, cleaned, with `next` added if it has no next step.
fn with_next_step(server_message: &str, next: &str) -> String {
    let text = clean(server_message, MAX_SERVER_TEXT_CHARS);
    if text.is_empty() {
        format!("the server refused the request: {next}")
    } else if text.contains(": ") {
        text
    } else {
        format!("{text}: {next}")
    }
}

/// The failure for a gRPC error. A known reason in the `seraf-reason` trailer gives
/// that reason's message; otherwise the server's own message is shown (C26).
#[must_use]
pub fn from_status(status: &Status, call: &CallInfo) -> Failure {
    let reason = status
        .metadata()
        .get(HEADER_REASON)
        .and_then(|v| v.to_str().ok())
        .and_then(Reason::parse);
    match reason {
        Some(reason) => for_reason(reason, call, status.message()),
        None => unknown_reason(status.code(), status.message()),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::CommandFactory;

    use super::*;

    // ADR 0019: seraf's full command set.
    const SERAF_COMMANDS: [&str; 8] = [
        "enroll", "get", "run", "export", "ls", "status", "renew", "unenroll",
    ];
    // Options named in messages that belong to commands outside this build.
    const OTHER_FLAGS: [&str; 1] = ["--server-name"];

    /// Planted where a value or a token could leak; it must never come out.
    const SENTINEL: &str = "fixture-value-0f3a9c";

    fn path(p: &str) -> PathBuf {
        PathBuf::from(p)
    }

    fn call() -> CallInfo {
        CallInfo {
            context: Some("repository `web` (no environment)".into()),
            name: Some("CRED_1".into()),
            version: None,
            identity: Some("0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d".into()),
            cert_not_after: Some(1_800_000_000),
            server_version: Some("0.1.0".into()),
        }
    }

    /// Every message of this module, with the exit code it must have.
    #[allow(clippy::too_many_lines)]
    fn catalogue() -> Vec<(String, Failure, u8)> {
        let cfg = path("/c/client.toml");
        let mut all: Vec<(String, Failure, u8)> = vec![
            ("C1".into(), not_enrolled(&path("/c")), 3),
            ("C2".into(), cert_expired(1_800_000_000), 3),
            (
                "C3".into(),
                Failure::new(exit::OK, renewal_due(1_800_000_000)),
                0,
            ),
            (
                "C4".into(),
                readable_by_others(&path("/c/credentials.pem")),
                1,
            ),
            (
                "C5".into(),
                wrong_owner(&path("/c/credentials.pem"), 1234),
                1,
            ),
            ("C6".into(), bad_config(&cfg, "unknown field `x`"), 1),
            ("C7".into(), no_repository(&cfg), 64),
            ("C8".into(), connection_refused("ci:8443", &cfg), 4),
            ("C9".into(), cannot_resolve("ci", &cfg), 4),
            ("C10".into(), timeout("ci:8443", 10), 4),
            (
                "C11".into(),
                untrusted_server("ci:8443", &path("/c/ca.pem"), &cfg),
                1,
            ),
            (
                "C12a".into(),
                wrong_server_name(
                    "10.0.0.1",
                    &["ci.example.org".into(), "localhost".into()],
                    &cfg,
                ),
                1,
            ),
            ("C12b".into(), wrong_server_name("10.0.0.1", &[], &cfg), 1),
            ("C13".into(), certificate_refused("UnknownCA"), 3),
            ("C18".into(), secured_to_terminal("CRED_1"), 1),
            ("C24".into(), server_too_old(0, 1), 5),
            (
                "C26a".into(),
                unknown_reason(
                    tonic::Code::Internal,
                    "something odd: ask an operator to look",
                ),
                1,
            ),
            (
                "C26b".into(),
                unknown_reason(tonic::Code::Unavailable, ""),
                4,
            ),
            ("C27".into(), server_certificate_not_valid_now("ci:8443"), 1),
            (
                "C28".into(),
                credentials_damaged(&path("/c/credentials.pem")),
                1,
            ),
            ("C29".into(), ca_bundle_unusable(&path("/c/ca.pem")), 1),
            ("C30".into(), connection_lost("ci:8443"), 4),
            (
                "C31".into(),
                tls_failed("ci:8443", "peer is incompatible"),
                1,
            ),
            ("C32".into(), cert_not_yet_valid(1_800_000_000), 1),
            (
                "C33".into(),
                invalid_context(
                    "repository",
                    ".github",
                    crate::context::Source::EnvVar("SERAF_REPO"),
                    &seraf_core::IdentifierError::Empty,
                ),
                64,
            ),
            (
                "C33b".into(),
                invalid_context(
                    "environment",
                    "-x",
                    crate::context::Source::Flag("--env"),
                    &seraf_core::IdentifierError::Empty,
                ),
                64,
            ),
            (
                "C34".into(),
                cannot_read(&path("/c/ca.pem"), &std::io::Error::other("denied")),
                1,
            ),
            (
                "C35".into(),
                invalid_variable_name("1X", &seraf_core::VariableName::new("1X").unwrap_err()),
                64,
            ),
            (
                "C36".into(),
                cannot_write_output(&std::io::Error::other("closed")),
                1,
            ),
            (
                "C14".into(),
                pin_mismatch(
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                ),
                1,
            ),
            ("C15a".into(), malformed_token(TokenFault::Prefix), 1),
            ("C15b".into(), malformed_token(TokenFault::Length), 1),
            ("C15c".into(), malformed_token(TokenFault::Checksum), 1),
            ("C15d".into(), malformed_token(TokenFault::Character), 1),
            ("C16".into(), empty_stdin(), 64),
            ("C17".into(), root_needs_owner(), 64),
            ("C22a".into(), already_running("renew", &path("/c")), 1),
            ("C22b".into(), already_running("enroll", &path("/c")), 1),
            ("C22c".into(), already_running("unenroll", &path("/c")), 1),
            (
                "C23".into(),
                Failure::new(exit::OK, renewal_not_due(1_800_000_000, 1_790_000_000)),
                0,
            ),
            (
                "C25a".into(),
                cannot_write(
                    &path("/c/credentials.pem"),
                    &std::io::Error::other("disk full"),
                    "the old credentials are unchanged and still work: run `seraf renew` again",
                ),
                1,
            ),
            (
                "C25b".into(),
                cannot_write(
                    &path("/c"),
                    &std::io::Error::other("denied"),
                    "nothing was written",
                ),
                1,
            ),
            (
                "C40".into(),
                bad_server_address("a b", "the host is empty"),
                64,
            ),
            ("C41".into(), bad_pin("sha256:12"), 64),
            ("C42".into(), no_terminal(), 64),
            (
                "C43a".into(),
                answer_refused("enroll", AnswerFault::PinnedCaMissing),
                1,
            ),
            (
                "C43b".into(),
                answer_refused("renew", AnswerFault::WrongKey),
                1,
            ),
            (
                "C43c".into(),
                answer_refused("renew", AnswerFault::NotVerified),
                1,
            ),
            (
                "C43d".into(),
                answer_refused("enroll", AnswerFault::Unreadable),
                1,
            ),
            ("C44".into(), unknown_owner("ci-runner"), 64),
            ("C45".into(), owner_needs_root("ci-runner"), 64),
            ("C46".into(), no_config_dir(), 64),
            ("C49".into(), token_cancelled(), 1),
            ("C19".into(), refused_name("LD_PRELOAD"), 1),
            (
                "C20a".into(),
                only_names_missing("repository `web` (no environment)", &["A".into()]),
                2,
            ),
            (
                "C20b".into(),
                only_names_missing(
                    "repository `web`, environment `production`",
                    &(0..12).map(|i| format!("NAME_{i}")).collect::<Vec<_>>(),
                ),
                2,
            ),
            (
                "C21a".into(),
                cannot_run(
                    "build-tool",
                    &std::io::Error::from(std::io::ErrorKind::NotFound),
                ),
                127,
            ),
            (
                "C21b".into(),
                cannot_run(
                    "build-tool",
                    &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                ),
                126,
            ),
            ("C50".into(), value_has_nul("CRED_1"), 1),
            ("C51".into(), export_secured_to_terminal(), 1),
            ("C52".into(), bad_prefix("1-x"), 64),
            ("C53".into(), too_many_only(300, 256), 64),
            (
                "C48a".into(),
                unsafe_directory(&path("/c"), "it is a symbolic link"),
                1,
            ),
            (
                "C48b".into(),
                unsafe_directory(
                    &path("/c/.lock"),
                    "the lock file is not a plain file of this user",
                ),
                1,
            ),
            (
                "C47".into(),
                Failure::new(exit::OK, unenrolled(&path("/c"))),
                0,
            ),
        ];
        // G1 to G20: every reason, and G2 with a version.
        for reason in Reason::ALL {
            all.push((
                format!("G:{reason}"),
                for_reason(
                    reason,
                    &call(),
                    "field `x` is not valid: use 1 to 128 characters",
                ),
                exit::for_reason(reason),
            ));
        }
        let versioned = CallInfo {
            version: Some(7),
            ..call()
        };
        all.push(("G2".into(), for_reason(Reason::NotFound, &versioned, ""), 2));
        // The same without the facts the client does not always have.
        for reason in Reason::ALL {
            all.push((
                format!("G-bare:{reason}"),
                for_reason(reason, &CallInfo::default(), ""),
                exit::for_reason(reason),
            ));
        }
        all
    }

    // ADR 0023: after a rotation, an old pin no longer matches. The text says so and
    // names the command that shows the current pin.
    #[test]
    fn a_pin_mismatch_names_a_rotation_and_where_to_get_the_pin() {
        let pin = format!("sha256:{}", "0".repeat(64));
        let m = pin_mismatch(&pin).message;
        assert!(m.contains("the CA may have been rotated after this pin was given"));
        assert!(m.contains("ask the operator for the current pin (`serafd ca show`)"));
        // The interception warning stays for the case where the pins match.
        assert!(m.contains("if they match, something between this machine and the server"));
        assert!(!m.contains('\n'));
    }

    // ADR 0023: C11 tells a machine whose CA was replaced to enroll again.
    #[test]
    fn an_untrusted_server_says_to_enroll_again_after_a_replace() {
        let m = untrusted_server("ci:8443", &path("/c/ca.pem"), &path("/c/client.toml")).message;
        assert!(m.contains("is not signed by a CA in /c/ca.pem"));
        assert!(m.contains("if the server's CA was replaced, enroll again"));
    }

    // Test 67.
    #[test]
    fn every_message_gives_a_next_step() {
        const VERBS: [&str; 16] = [
            "check", "run", "ask", "use", "fix", "pass", "wait", "upgrade", "try", "enroll",
            "start", "update", "pipe", "report", "point", "compare",
        ];
        for (id, failure, _) in catalogue() {
            assert!(!failure.message.is_empty(), "{id}: empty message");
            let (_, step) = failure
                .message
                .rsplit_once(": ")
                .unwrap_or_else(|| panic!("{id}: no `: ` before a next step"));
            assert!(
                VERBS.iter().any(|v| step.contains(v)),
                "{id}: the part after the last `: ` names no action"
            );
            assert!(!failure.message.contains('\n'), "{id}: more than one line");
            assert!(
                !failure.message.chars().any(char::is_control),
                "{id}: control characters"
            );
            // Parameters are never left as templates.
            assert!(
                !failure.message.contains('<'),
                "{id}: an unfilled <parameter>"
            );
        }
    }

    #[test]
    fn every_message_has_its_exit_code() {
        for (id, failure, code) in catalogue() {
            assert!(failure.code == code, "{id}: wrong exit code");
        }
    }

    /// The commands a message names must exist: `seraf` ones in this build or in the
    /// ADR 0019 set that later pull requests add, `serafd` ones in its real command line.
    #[test]
    fn named_commands_exist() {
        let seraf = crate::cli::Cli::command();
        let serafd = serafd::Cli::command();
        let mut seen_seraf = std::collections::BTreeSet::new();
        let mut seen_serafd = 0;
        for (id, failure, _) in catalogue() {
            // Code spans: text between backticks.
            for (i, span) in failure.message.split('`').enumerate() {
                if i % 2 == 0 {
                    continue;
                }
                let words: Vec<&str> = span.split_whitespace().collect();
                match words.first().copied() {
                    Some("seraf") => {
                        let sub = words.get(1).copied().unwrap_or_default();
                        assert!(
                            SERAF_COMMANDS.contains(&sub),
                            "{id}: `{span}` names no seraf command"
                        );
                        seen_seraf.insert(sub.to_owned());
                        // Every command a message names must really exist.
                        assert!(
                            seraf.find_subcommand(sub).is_some(),
                            "{id}: `{span}` is not a seraf command"
                        );
                    }
                    Some("serafd") => {
                        seen_serafd += 1;
                        let mut command = &serafd;
                        for w in words[1..].iter().take_while(|w| !w.starts_with('-')) {
                            command = command.find_subcommand(w).unwrap_or_else(|| {
                                panic!("{id}: `{span}` is not a serafd command")
                            });
                        }
                        // A flag in the code span must belong to that command.
                        for w in words.iter().filter(|w| w.starts_with("--")) {
                            let long = w.trim_start_matches("--");
                            let known = command.get_arguments().any(|a| a.get_long() == Some(long));
                            assert!(
                                known || OTHER_FLAGS.contains(w) || *w == "--server-name",
                                "{id}: `{span}` names no option of serafd"
                            );
                        }
                    }
                    _ => {}
                }
            }
            // Flags written outside code spans.
            for word in failure
                .message
                .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            {
                let flag = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
                if let Some(long) = flag.strip_prefix("--")
                    && !long.is_empty()
                {
                    let known = seraf_flags(&seraf).iter().any(|f| f == long);
                    assert!(
                        known || OTHER_FLAGS.contains(&flag),
                        "{id}: {flag} is not an option of seraf"
                    );
                }
            }
        }
        // The messages do name the commands of this pull request.
        for sub in [
            "enroll", "get", "run", "export", "ls", "status", "renew", "unenroll",
        ] {
            assert!(seen_seraf.contains(sub), "no message names `seraf {sub}`");
        }
        assert!(seen_serafd >= 2);
    }

    fn seraf_flags(command: &clap::Command) -> Vec<String> {
        let mut out: Vec<String> = command
            .get_arguments()
            .filter_map(|a| a.get_long().map(str::to_owned))
            .collect();
        for sub in command.get_subcommands() {
            out.extend(seraf_flags(sub));
        }
        out
    }

    #[test]
    fn nothing_from_outside_leaks_where_it_is_not_a_parameter() {
        // A message that is not the server's own text never repeats the server's text.
        for reason in Reason::ALL {
            let echoes = matches!(reason, Reason::BadRequest | Reason::Internal);
            let text = for_reason(reason, &call(), SENTINEL).message;
            assert!(
                text.contains(SENTINEL) == echoes,
                "a reason echoes the server's text when it should not, or the reverse"
            );
        }
        // The identity and context in the messages are only the ones passed in.
        let text = for_reason(Reason::ContextDenied, &call(), SENTINEL).message;
        assert!(text.contains("repository `web` (no environment)"));
        assert!(text.contains("0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d"));
    }

    #[test]
    fn text_from_the_server_is_made_safe() {
        let nasty = "bad\u{1b}[31m\nred\u{7}: check the log";
        let f = unknown_reason(tonic::Code::Internal, nasty);
        assert!(!f.message.chars().any(char::is_control));
        let long = "x".repeat(10_000);
        assert!(unknown_reason(tonic::Code::Internal, &long).message.len() < 400);
        // Echoed names are cut too.
        let f = secured_to_terminal(&"N".repeat(500));
        assert!(f.message.len() < 400);
        let f = for_reason(Reason::BadRequest, &call(), "no next step here");
        assert!(f.message.contains("no next step here: "));
    }

    #[test]
    fn statuses_map_by_their_reason() {
        use tonic::metadata::MetadataValue;
        let mut status = Status::not_found("whatever the server says");
        status
            .metadata_mut()
            .insert(HEADER_REASON, MetadataValue::from_static("not-found"));
        let f = from_status(&status, &call());
        assert!(f.code == exit::NOT_FOUND);
        assert!(f.message.contains("seraf ls"));
        assert!(!f.message.contains("whatever"));

        // An unknown reason falls back to the server's text and the gRPC code.
        let mut status = Status::permission_denied("server text: do this");
        status
            .metadata_mut()
            .insert(HEADER_REASON, MetadataValue::from_static("brand-new"));
        let f = from_status(&status, &call());
        assert!(f.code == exit::DENIED);
        assert!(f.message == "server text: do this");
        let f = from_status(&Status::unavailable("down: wait"), &call());
        assert!(f.code == exit::UNAVAILABLE);
    }

    #[test]
    fn invisible_format_characters_are_replaced() {
        for c in [
            '\u{200B}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}',
            '\u{202C}', '\u{202D}', '\u{202E}', '\u{2060}', '\u{2066}', '\u{2067}', '\u{2068}',
            '\u{2069}', '\u{061C}', '\u{FEFF}', '\u{2028}', '\u{7f}', '\u{85}', '\u{9f}', '\u{1b}',
        ] {
            let text = clean(&format!("a{c}b"), 10);
            assert!(text == "a?b", "an unsafe character was not replaced");
        }
        // Ordinary text, including other scripts, is kept.
        assert!(clean("naïve ✓ 日本語 مرحبا", 40) == "naïve ✓ 日本語 مرحبا");
    }

    #[test]
    fn date_reads_well() {
        assert!(date(0) == "1970-01-01 00:00 UTC");
    }
}
