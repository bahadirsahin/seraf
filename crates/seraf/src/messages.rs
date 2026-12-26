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
use seraf_proto::{HEADER_REASON, HEADER_RETRY_AFTER, Reason};
use tonic::Status;

use crate::exit::{self, Failure};
use crate::token::TokenFrom;

/// Which call an answer belongs to, for the answers whose text depends on it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CallKind {
    /// `Enroll`.
    Enroll,
    /// `Renew`.
    Renew,
    /// Any other call.
    #[default]
    Other,
}

/// How this call signed in: with the machine's certificate, or with a job's token and where
/// the token came from. The texts of some answers depend on it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignedIn {
    /// The certificate of this machine.
    #[default]
    Certificate,
    /// A job token.
    Job(TokenFrom),
}

/// The longest wait, in seconds, that `seraf-retry-after` may name.
const MAX_RETRY_AFTER_SECS: u64 = 86_400;

/// The wait in the `seraf-retry-after` trailer: digits only, 1 to 86400 seconds.
/// Anything else is treated as missing.
#[must_use]
pub fn parse_retry_after(value: &str) -> Option<u64> {
    if value.is_empty() || value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|n| (1..=MAX_RETRY_AFTER_SECS).contains(n))
}

/// A wait in words: up to 120 seconds as seconds, above that as minutes, rounded up.
#[must_use]
pub fn wait_text(seconds: u64) -> String {
    if seconds == 1 {
        "1 second".to_owned()
    } else if seconds <= 120 {
        format!("{seconds} seconds")
    } else {
        format!("{} minutes", seconds.div_ceil(60))
    }
}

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
    /// Which call this was.
    pub kind: CallKind,
    /// The wait the server named in `seraf-retry-after`, if it sent a valid one.
    pub retry_after: Option<u64>,
    /// How this call signed in.
    pub signed_in: SignedIn,
    /// The name of the job identity, from `seraf-identity`, if the server sent a valid one.
    pub job_identity: Option<String>,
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

/// What starts a job token's header: the base64 of `{"`.
const JWT_PREFIX: &str = "eyJ";

/// What replaces a token.
const REMOVED: &str = "[token removed]";

/// The characters a token is made of, and the ones around it in a word.
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Whether a word (a run of token characters) is a job token: it starts with the header
/// `eyJ`, or has one after a dot, or it is three base64url parts of the sizes of a token's
/// header, claims and signature even when the header starts otherwise. The third rule
/// leaves out host names: a DNS label has 63 characters at most, the second part needs 64.
fn is_job_token(word: &str) -> bool {
    if word.starts_with(JWT_PREFIX) || word.contains(".eyJ") {
        return true;
    }
    let mut parts = word.split('.');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let base64url = |p: &str| {
        p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    a.len() >= 16 && b.len() >= 64 && c.len() >= 32 && [a, b, c].into_iter().all(base64url)
}

/// Cuts every token out of `text`: whole words that are job tokens and, if `enrollment` is
/// set, enrollment tokens from their prefix to the end of the word. The one place that
/// decides what a token looks like: a word that merely has `eyJ` inside (`monkeyJar`) is not
/// one.
pub(crate) fn cut_tokens(text: &str, enrollment: bool) -> String {
    let mut text = text.to_owned();
    if enrollment {
        let mut out = String::with_capacity(text.len());
        let mut rest = text.as_str();
        while let Some(at) = rest.find(TOKEN_PREFIX) {
            out.push_str(&rest[..at]);
            out.push_str(REMOVED);
            let tail = &rest[at..];
            let end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(tail.len());
            rest = &tail[end..];
        }
        out.push_str(rest);
        text = out;
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(start) = rest.find(is_token_char) {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail.find(|c: char| !is_token_char(c)).unwrap_or(tail.len());
        let word = &tail[..end];
        out.push_str(if is_job_token(word) { REMOVED } else { word });
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// Like `cut_tokens` (with enrollment tokens), and also cuts a whole quoted value that holds
/// a token: a usage error repeats a value in single quotes, and white space inside a token
/// would leave the rest of it on the next line.
pub(crate) fn cut_tokens_in_quotes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, part) in text.split('\'').enumerate() {
        if i > 0 {
            out.push('\'');
        }
        // The odd parts are the ones between a pair of quotes.
        if i % 2 == 1 && cut_tokens(part, true) != part {
            out.push_str(REMOVED);
        } else {
            out.push_str(part);
        }
    }
    cut_tokens(&out, true)
}

/// Text from outside, safe to print, and never a token: a token typed into the wrong
/// option is not repeated.
fn echo(text: &str) -> String {
    if cut_tokens(text, true) != text {
        return REMOVED.to_owned();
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

/// C82: the server closed the connection after the handshake, before it sent anything.
#[must_use]
pub fn closed_before_answering(addr: &str) -> Failure {
    Failure::new(
        exit::UNAVAILABLE,
        format!(
            "the server at {} closed the connection before answering: it has no free place for connections now, or it is restarting. Try again in a minute; if it keeps happening, ask an operator to look in the serafd log for \"dropped a connection from\"",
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
// Value formats, `get --to-file` and `export` with files (ADR 0026): C54 to C69
// ---------------------------------------------------------------------------

/// A file name that came from the server, safe to print: control characters, hidden and
/// text-direction characters (the list of ADR 0026) and the other unsafe characters are
/// replaced with `?`, and it is cut at 128 characters. For display only, never a path.
#[must_use]
pub fn file_name_for_display(name: &str) -> String {
    use seraf_core::{FileName, FileNameError};

    let hidden = |c: char| {
        is_unsafe_char(c)
            || matches!(
                FileName::new(c.encode_utf8(&mut [0; 4])),
                Err(FileNameError::ControlCharacter | FileNameError::HiddenCharacter)
            )
    };
    let mut out: String = name
        .chars()
        .take(128)
        .map(|c| if hidden(c) { '?' } else { c })
        .collect();
    if name.chars().count() > 128 {
        out.push_str("...");
    }
    out
}

/// C54: `--force` without `--to-file`.
#[must_use]
pub fn force_needs_to_file() -> Failure {
    Failure::new(
        exit::USAGE,
        "--force only changes what --to-file does with a file that exists: add --to-file PATH, or leave out --force",
    )
}

/// C55: `--base64` with `--to-file`.
#[must_use]
pub fn base64_with_to_file() -> Failure {
    Failure::new(
        exit::USAGE,
        "--base64 writes text to standard output and --to-file writes the decoded value to a file: use one of them",
    )
}

/// C56: `--base64` for a value that is not a file.
#[must_use]
pub fn base64_needs_file(name: &str, format: &str) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "--base64 is for file values and `{}` is {format}: leave out --base64",
            echo(name)
        ),
    )
}

/// C57: a file value on a terminal, whatever `--reveal` says.
#[must_use]
pub fn file_to_terminal(name: &str) -> Failure {
    let name = echo(name);
    Failure::new(
        exit::ERROR,
        format!(
            "`{name}` is a file, and files are never written to a terminal, even with --reveal: use `seraf get {name} --to-file PATH`, or pipe it to a command"
        ),
    )
}

/// C58: the stored text of a file value is not canonical base64. Nothing of it is shown.
#[must_use]
pub fn file_not_decodable(name: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "`{}` is a file whose stored content is not valid base64, so nothing was written: ask an operator to upload the file again",
            echo(name)
        ),
    )
}

/// C59: the server sent a format number this build does not know.
#[must_use]
pub fn unknown_format(name: &str, number: i32) -> Failure {
    Failure::new(
        exit::INCOMPATIBLE,
        format!(
            "`{}` has a value format that this seraf does not know (format {number}) and so nothing was written: upgrade seraf, then try again",
            echo(name)
        ),
    )
}

/// C60: the notice after `get --to-file` has written. The size is left out of a secured Text
/// value's line, as it is everywhere. `mode` is the mode the file really has. Never any content.
#[must_use]
pub fn wrote_file(
    name: &str,
    format: &str,
    size: Option<usize>,
    file_name: Option<&str>,
    path: &Path,
    mode: u32,
) -> String {
    use std::fmt::Write as _;

    let mut details = format!("format {format}");
    if let Some(size) = size {
        let _ = write!(details, ", {size} bytes");
    }
    if let Some(file_name) = file_name {
        let _ = write!(
            details,
            ", file name \"{}\"",
            file_name_for_display(file_name)
        );
    }
    format!(
        "wrote `{}` to {} ({details}, mode {:04o})",
        echo(name),
        show(path),
        mode & 0o7777
    )
}

/// C61: the path does not end in a file name.
#[must_use]
pub fn to_file_no_name(path: &Path) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "cannot write {}: it does not end in a file name: give --to-file the path of the file to create",
            show(path)
        ),
    )
}

/// C62: the target is a directory.
#[must_use]
pub fn to_file_is_directory(path: &Path) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot write {}: it is a directory: give --to-file the path of a file to create, not a directory",
            show(path)
        ),
    )
}

/// C63: the target exists and `--force` was not given.
#[must_use]
pub fn to_file_exists(path: &Path) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot write {}: it already exists and was not changed: add --force to replace it, or give another path",
            show(path)
        ),
    )
}

/// Why a directory or a symlink on the way to the file of `--to-file` is not trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryFault {
    /// A directory owned by someone who is neither this user nor root.
    OtherOwner(u32),
    /// A directory that group or others can write and that is not sticky.
    Shared,
    /// A symlink owned by someone who is neither this user nor root.
    LinkOtherOwner(u32),
}

/// C64: a directory or symlink on the way could be changed by other users, who could swap
/// the file. `at` is the exact directory or symlink at fault.
#[must_use]
pub fn to_file_unsafe_directory(path: &Path, at: &Path, fault: DirectoryFault) -> Failure {
    let (what, why) = fault_parts(fault);
    Failure::new(
        exit::ERROR,
        format!(
            "cannot write {}: the {what} {} {why}: use a private directory, such as one from `mktemp -d`",
            show(path),
            show(at)
        ),
    )
}

/// What a directory or symlink that is not trusted is, and why it is not.
fn fault_parts(fault: DirectoryFault) -> (&'static str, String) {
    match fault {
        DirectoryFault::OtherOwner(uid) => (
            "directory",
            format!("belongs to another user (uid {uid}), who could swap the file"),
        ),
        DirectoryFault::Shared => (
            "directory",
            "can be written by other users and is not sticky, so another user could swap the file"
                .to_owned(),
        ),
        DirectoryFault::LinkOtherOwner(uid) => (
            "symlink",
            format!("belongs to another user (uid {uid}), who could swap the file"),
        ),
    }
}

/// C65: the directory cannot be opened.
#[must_use]
pub fn to_file_no_directory(path: &Path, dir: &Path, error: &std::io::Error) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot write {}: cannot open the directory {}: {}: create the directory, or give --to-file another path",
            show(path),
            show(dir),
            clean(&error.to_string(), 120)
        ),
    )
}

/// A temporary file that could not be removed after a failure, and so may hold the value.
#[derive(Debug)]
pub struct Leftover<'a> {
    /// The temporary file, with its directory.
    pub file: &'a Path,
    /// Why it could not be removed.
    pub why: &'a std::io::Error,
}

/// A temporary file's path, never cut in practice (longer than any path the kernel takes):
/// its name is at the end, and the reader has to find and delete it.
fn show_temp(file: &Path) -> String {
    clean(&file.display().to_string(), 8192)
}

fn leftover_text(left: &Leftover<'_>) -> String {
    format!(
        "the temporary file {} could not be removed ({}) and may contain the value",
        show_temp(left.file),
        clean(&left.why.to_string(), 120)
    )
}

/// Adds the leftover temporary file to a failure that does not claim a clean state.
#[must_use]
pub fn with_leftover(failure: Failure, left: Option<&Leftover<'_>>) -> Failure {
    match left {
        None => failure,
        Some(left) => Failure::new(
            failure.code,
            format!("{}; {}: delete it", failure.message, leftover_text(left)),
        ),
    }
}

/// C66: writing failed. Without a leftover, the temporary file was removed.
#[must_use]
pub fn to_file_io(path: &Path, error: &std::io::Error, left: Option<&Leftover<'_>>) -> Failure {
    let (state, step) = match left {
        None => (
            "nothing was left behind".to_owned(),
            "check the free space and the directory's permissions, then try again",
        ),
        Some(left) => (
            leftover_text(left),
            "delete it, check the free space and the directory's permissions, then try again",
        ),
    };
    let joiner = if left.is_none() { ";" } else { ":" };
    Failure::new(
        exit::ERROR,
        format!(
            "cannot write {}: {}: {state}{joiner} {step}",
            show(path),
            clean(&error.to_string(), 120)
        ),
    )
}

/// C67: the file system cannot make hard links, which the no-overwrite move needs.
#[must_use]
pub fn to_file_no_links(path: &Path, left: Option<&Leftover<'_>>) -> Failure {
    let (state, step) = match left {
        None => (
            "nothing was written".to_owned(),
            "add --force to replace in place, or give a path on another file system",
        ),
        Some(left) => (
            leftover_text(left),
            "delete it, then add --force to replace in place, or give a path on another file system",
        ),
    };
    Failure::new(
        exit::ERROR,
        format!(
            "cannot write {} without overwriting: this file system cannot make hard links and {state}: {step}",
            show(path)
        ),
    )
}

/// C70: the file system did not give the new file mode 0600, so others could read it. Checked
/// before any content is written. `mode` is the real mode.
#[must_use]
pub fn to_file_mode(path: &Path, mode: u32, left: Option<&Leftover<'_>>) -> Failure {
    let what = format!(
        "the file system gave the new file mode {:04o} and not 0600, so other users could read it",
        mode & 0o7777
    );
    not_private(path, &what, left)
}

/// C73: the file system gave the new file to another user (a network share can do that), who
/// could read it. Checked before any content is written.
#[must_use]
pub fn to_file_owner(path: &Path, uid: u32, left: Option<&Leftover<'_>>) -> Failure {
    let what =
        format!("the file system gave the new file to another user (uid {uid}), who could read it");
    not_private(path, &what, left)
}

/// A new file that would not be private. It is always empty: the check comes before the
/// content.
fn not_private(path: &Path, what: &str, left: Option<&Leftover<'_>>) -> Failure {
    let (state, step) = left.map_or_else(
        || (String::new(), ""),
        |left| {
            (
                format!(
                    "; the empty temporary file {} could not be removed ({})",
                    show_temp(left.file),
                    clean(&left.why.to_string(), 120)
                ),
                "delete it, then ",
            )
        },
    );
    Failure::new(
        exit::ERROR,
        format!(
            "cannot write {}: {what}: nothing was written{state}: {step}use a directory on another file system, such as one from `mktemp -d`",
            show(path)
        ),
    )
}

/// C72: the directory that was opened is not the one that was checked.
#[must_use]
pub fn to_file_changed(path: &Path, dir: &Path) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot write {}: the directory {} was replaced while it was being checked, so nothing was written: check who can write there, then try again",
            show(path),
            show(dir)
        ),
    )
}

/// C68: the file is in place, but the directory could not be synced.
#[must_use]
pub fn to_file_not_synced(path: &Path, error: &std::io::Error) -> String {
    format!(
        "wrote {}, but syncing its directory failed ({}): the file is in place, but check that it is still there after a crash or restart",
        show(path),
        clean(&error.to_string(), 120)
    )
}

/// C68b: the file is in place, but the temporary name could not be removed. It is a second
/// name of the same file, so it holds the value.
#[must_use]
pub fn to_file_temp_left(path: &Path, temp: &Path) -> String {
    format!(
        "wrote {}, but could not remove the temporary file {}, which also contains the value: delete it",
        show(path),
        show_temp(temp)
    )
}

/// C69: `export` leaves file values out (`names` are the variables, not prefixed).
#[must_use]
pub fn export_left_out_files(names: &[String]) -> String {
    format!(
        "left out {}: export writes no files: use `seraf get NAME --to-file PATH` for one, or `seraf run` to give a command a path",
        name_list(names)
    )
}

/// C69b: `--only` names file variables, which `export` cannot write.
#[must_use]
pub fn export_only_names_files(names: &[String]) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "--only names {}, and export writes no files: use `seraf get NAME --to-file PATH` for one, or `seraf run` to give a command a path",
            name_list(names)
        ),
    )
}

fn name_list(names: &[String]) -> String {
    let mut shown: Vec<String> = names
        .iter()
        .take(MAX_NAMES_SHOWN)
        .map(|n| format!("`{}`", echo(n)))
        .collect();
    if names.len() > MAX_NAMES_SHOWN {
        shown.push(format!("and {} more", names.len() - MAX_NAMES_SHOWN));
    }
    let noun = if names.len() == 1 {
        "the file variable"
    } else {
        "the file variables"
    };
    format!("{noun} {}", shown.join(", "))
}

// ---------------------------------------------------------------------------
// `run` with File values and signals (ADR 0026, step B3): C74 to C80
// ---------------------------------------------------------------------------

/// Why a place for the files of `seraf run` cannot be used.
#[derive(Debug)]
pub enum PlaceFault {
    /// The path is not absolute (an automatic place must be).
    NotAbsolute,
    /// A directory or symlink on the way that other users could change.
    Untrusted {
        /// The directory or symlink.
        at: std::path::PathBuf,
        /// Why it is not trusted.
        fault: DirectoryFault,
    },
    /// The directory cannot be opened.
    Unusable(std::io::Error),
    /// The directory that was opened is not the one that was checked.
    Changed,
    /// `$XDG_RUNTIME_DIR` must be this user's own, with mode 0700.
    NotPrivate {
        /// Its owner.
        uid: u32,
        /// Its permission bits.
        mode: u32,
    },
    /// The directory for the files cannot be made.
    Create(std::io::Error),
    /// The directory for the files cannot be locked.
    Lock(std::io::Error),
    /// Every directory that was made was locked or removed by someone else before it could be
    /// used, several times in a row.
    Busy,
    /// A file cannot be written.
    Write(std::io::Error),
    /// A file could not be written, and the directory could not be removed either: C81.
    NotCleaned {
        /// The directory that was left.
        dir: std::path::PathBuf,
        /// Why the file could not be written.
        write: Box<PlaceFault>,
        /// Why the directory could not be removed.
        why: String,
    },
    /// The new directory is open to group or others.
    DirMode(u32),
    /// The new directory belongs to another user.
    DirOwner(u32),
    /// The new file is open to group or others.
    FileMode(u32),
    /// The new file belongs to another user.
    FileOwner(u32),
}

/// The reason, as one phrase that follows "it" or a place's name.
#[must_use]
pub fn place_fault(fault: &PlaceFault) -> String {
    match fault {
        PlaceFault::NotAbsolute => "it is not an absolute path".to_owned(),
        PlaceFault::Untrusted { at, fault } => {
            let (what, why) = fault_parts(*fault);
            format!("the {what} {} {why}", show(at))
        }
        PlaceFault::Unusable(e) => format!("it cannot be opened ({})", clean(&e.to_string(), 120)),
        PlaceFault::Changed => "it was replaced while it was being checked".to_owned(),
        PlaceFault::NotPrivate { uid, mode } => format!(
            "it must belong to this user and have mode 0700, and it has uid {uid} and mode {:04o}",
            mode & 0o7777
        ),
        PlaceFault::Create(e) => format!(
            "no directory can be made in it ({})",
            clean(&e.to_string(), 120)
        ),
        PlaceFault::Lock(e) => format!(
            "the directory made in it cannot be locked ({})",
            clean(&e.to_string(), 120)
        ),
        PlaceFault::Busy => {
            "other runs kept locking or removing the directories made in it (run again)".to_owned()
        }
        PlaceFault::Write(e) => format!(
            "a file cannot be written in it ({})",
            clean(&e.to_string(), 120)
        ),
        PlaceFault::NotCleaned { dir, why, .. } => format!(
            "a file cannot be written in it and the directory {} cannot be removed ({})",
            show(dir),
            clean(why, 120)
        ),
        PlaceFault::DirMode(mode) => format!(
            "the file system gave the new directory mode {:04o}, which lets other users in",
            mode & 0o7777
        ),
        PlaceFault::DirOwner(uid) => format!(
            "the file system gave the new directory to another user (uid {uid}), who could read it"
        ),
        PlaceFault::FileMode(mode) => format!(
            "the file system gave the new file mode {:04o}, which lets other users read it",
            mode & 0o7777
        ),
        PlaceFault::FileOwner(uid) => format!(
            "the file system gave the new file to another user (uid {uid}), who could read it"
        ),
    }
}

/// C74: the directory of `--files-dir` cannot be used. There is no fallback: the user chose it.
#[must_use]
pub fn files_dir_unusable(dir: &Path, fault: &PlaceFault) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot put the files of the file variables in {}: {}, so nothing was run: give --files-dir a private directory, such as one from `mktemp -d`",
            show(dir),
            place_fault(fault)
        ),
    )
}

/// C75: no place worked. Each one that was tried is named, with why.
#[must_use]
pub fn no_place_for_files(tried: &[(std::path::PathBuf, PlaceFault)]) -> Failure {
    let list = tried
        .iter()
        .map(|(dir, fault)| format!("{} ({})", show(dir), place_fault(fault)))
        .collect::<Vec<_>>()
        .join("; ");
    Failure::new(
        exit::ERROR,
        format!(
            "cannot find a private place for the files of the file variables, so nothing was run; tried {list}: create a private directory with `mktemp -d` and pass it with --files-dir"
        ),
    )
}

/// C81: a file could not be written and the directory could not be removed either. No other
/// place is tried and nothing is run.
#[must_use]
pub fn files_not_cleaned(dir: &Path, write: &PlaceFault, why: &str) -> Failure {
    let written = match write {
        PlaceFault::Write(e) => clean(&e.to_string(), 120),
        other => place_fault(other),
    };
    Failure::new(
        exit::ERROR,
        format!(
            "a file could not be written in {} ({written}) and the directory could not be removed ({}), so nothing was run: it may contain the values of file variables: delete it, then try again",
            show_temp(dir),
            clean(why, 120)
        ),
    )
}

/// C76: the name that holds a file's path is already used by another variable.
#[must_use]
pub fn file_variable_collision(derived: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "`{}` would be set twice, as the path of a file variable and by another variable, so nothing was run: use `seraf ls` to see the names, and rename one of the variables on the server",
            echo(derived)
        ),
    )
}

/// C77: two file variables would get file names that differ only in case.
#[must_use]
pub fn file_names_clash(first: &str, second: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "the file variables `{}` and `{}` would be written to file names that differ only in case, which some file systems treat as one file, so nothing was run: use `seraf ls` to see the names, and rename one of the variables on the server",
            echo(first),
            echo(second)
        ),
    )
}

/// C78: the directory of the files could not be removed after the command ended. A line for
/// standard error; the exit code stays the command's.
#[must_use]
pub fn files_not_removed(dir: &Path, error: &std::io::Error) -> String {
    format!(
        "could not remove {} ({}), which may contain the values of file variables: delete it",
        show_temp(dir),
        clean(&error.to_string(), 120)
    )
}

/// C78c: the name of the run directory now leads to another directory, a symlink or a file
/// instead of the one `seraf` made, so it was not removed. A line for standard error; the exit
/// code stays the command's.
#[must_use]
pub fn directory_replaced(dir: &Path) -> String {
    format!(
        "something else is now at {}, so it was not removed; the files of the file variables may have been moved elsewhere: check it before you delete it",
        show_temp(dir)
    )
}

/// C78d: the name of the run directory is gone, but the directory itself still exists: the
/// command renamed it, and a copy of the values may be in it. A line for standard error; the
/// exit code stays the command's.
#[must_use]
pub fn directory_moved(dir: &Path) -> String {
    format!(
        "{} was moved by the command, so it was not removed, and it may contain the values of file variables: find it and delete it",
        show_temp(dir)
    )
}

/// C79: signal handlers cannot be installed.
#[must_use]
pub fn signals_unavailable(error: &std::io::Error) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot set up signal handling: {}, so nothing was written or run: check the limits on file descriptors, then try again",
            clean(&error.to_string(), 120)
        ),
    )
}

/// C80: the command was started but waiting for it failed.
#[must_use]
pub fn wait_failed(error: &std::io::Error) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot wait for the command: {}: check whether it is still running, and stop it if it is",
            clean(&error.to_string(), 120)
        ),
    )
}

// ---------------------------------------------------------------------------
// Enrolling, renewing and unenrolling: C14 to C17, C22, C23, C25 and C40 to C49
// ---------------------------------------------------------------------------

/// C14: the server's CA is not the one that was pinned.
#[must_use]
pub fn pin_mismatch(pin: &str) -> Failure {
    pin_mismatch_with("--ca-pin", pin)
}

fn pin_mismatch_with(option: &str, pin: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "the server's CA does not match {option} {}: stop and compare the pin with the one `serafd token create` printed; if they differ, the CA may have been rotated after this pin was given: ask the operator for the current pin (`serafd ca show`); if they match, something between this machine and the server is intercepting the connection",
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
// Signing in with a job token (M6 step 8): approved word for word
// ---------------------------------------------------------------------------

/// In GitHub Actions, neither enrolled nor set up for a token.
#[must_use]
pub fn not_enrolled_for_jobs(dir: &Path) -> Failure {
    Failure::new(
        exit::DENIED,
        format!(
            "not enrolled: no credentials in {}: run `seraf enroll`; or, to use the job's token, set SERAF_SERVER, SERAF_CA_PIN and SERAF_AUDIENCE",
            show(dir)
        ),
    )
}

/// `SERAF_SERVER` or `SERAF_CA_PIN` is missing.
#[must_use]
pub fn job_setting_missing(name: &str) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "{name} is not set: a job token needs SERAF_SERVER and SERAF_CA_PIN; `serafd ca show` prints the pin"
        ),
    )
}

/// `SERAF_CA_PIN` is not a pin.
#[must_use]
pub fn job_pin_invalid() -> Failure {
    Failure::new(
        exit::USAGE,
        "SERAF_CA_PIN is not valid: it must be `sha256:` and 64 hex digits, as `serafd ca show` prints it",
    )
}

/// N2: `SERAF_SERVER` is not an address.
#[must_use]
pub fn job_server_invalid() -> Failure {
    Failure::new(
        exit::USAGE,
        "SERAF_SERVER is not valid: it must be HOST or HOST:PORT",
    )
}

/// `seraf` could not build its own settings for the connection. Nothing was sent, and the
/// server is not the cause: a real handshake error is [`tls_failed`].
#[must_use]
pub fn job_link_not_built(addr: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "internal error: the secure connection to {} could not be set up in seraf: update seraf, and report a bug if it happens again",
            echo(addr)
        ),
    )
}

/// N1: `SERAF_AUTH` is not a method. The value is not repeated.
#[must_use]
pub fn auth_invalid() -> Failure {
    Failure::new(
        exit::USAGE,
        "SERAF_AUTH is not valid: it must be `auto`, `certificate` or `job-token`",
    )
}

/// `SERAF_AUDIENCE` is missing in GitHub Actions.
#[must_use]
pub fn audience_missing() -> Failure {
    Failure::new(
        exit::USAGE,
        "SERAF_AUDIENCE is not set: set it to the audience that `serafd oidc issuer ls` shows",
    )
}

/// The job has no permission to request a token.
#[must_use]
pub fn no_id_token_permission() -> Failure {
    Failure::new(
        exit::DENIED,
        "this job may not request a token: add `permissions: id-token: write` to the job in the workflow file. Jobs for pull requests from forks never get it",
    )
}

/// `--auth job-token`, and no source for a token.
#[must_use]
pub fn no_job_token_found() -> Failure {
    Failure::new(
        exit::DENIED,
        "no job token found: run this in GitHub Actions, or set SERAF_ID_TOKEN or SERAF_ID_TOKEN_FILE",
    )
}

/// Both token variables are set.
#[must_use]
pub fn both_token_variables() -> Failure {
    Failure::new(
        exit::USAGE,
        "SERAF_ID_TOKEN and SERAF_ID_TOKEN_FILE are both set: remove one of them",
    )
}

/// `SERAF_ID_TOKEN` holds no token.
#[must_use]
pub fn token_variable_unusable() -> Failure {
    Failure::new(
        exit::ERROR,
        "SERAF_ID_TOKEN does not hold a token: check that the step sets it",
    )
}

/// The token file cannot be used. `reason` is one of the approved words or the system's
/// error.
#[must_use]
pub fn token_file_unusable(path: &Path, reason: &str) -> Failure {
    Failure::new(
        exit::ERROR,
        format!(
            "cannot read the token file {}: {}: check that it exists and belongs to you",
            show(path),
            clean(reason, 120)
        ),
    )
}

/// N3: the token is over 8 KiB.
#[must_use]
pub fn token_too_large(from: TokenFrom) -> Failure {
    let name = if from == TokenFrom::File {
        "SERAF_ID_TOKEN_FILE"
    } else {
        "SERAF_ID_TOKEN"
    };
    Failure::new(
        exit::ERROR,
        format!(
            "the token in {name} is larger than 8 KiB, the most that Seraf accepts: set up the issuer so that it puts less into the token"
        ),
    )
}

/// The address of the token request is not GitHub's. With a valid host name, text 7 names
/// it; without one, the host is not shown.
#[must_use]
pub fn token_address_not_github(host: Option<&str>) -> Failure {
    let host = host.map_or_else(String::new, |h| {
        format!(" (its host is `{}`)", clean(h, 80))
    });
    Failure::new(
        exit::ERROR,
        format!(
            "the token address this job was given is not on actions.githubusercontent.com{host}: GitHub Enterprise Server is not supported; set SERAF_ID_TOKEN instead"
        ),
    )
}

/// GitHub gave no token. `reason` is from [`crate::github::FetchError::reason`].
#[must_use]
pub fn github_failed(reason: &str) -> Failure {
    Failure::new(
        exit::UNAVAILABLE,
        format!(
            "cannot get a token from GitHub ({reason}): try again; if this runner reaches the internet only through a proxy, set SERAF_ID_TOKEN instead"
        ),
    )
}

/// `seraf renew` with `--auth job-token`.
#[must_use]
pub fn renew_with_token() -> Failure {
    Failure::new(
        exit::USAGE,
        "`seraf renew` is for enrolled machines: a job token needs no renewal",
    )
}

/// `seraf unenroll` with `--auth job-token`.
#[must_use]
pub fn unenroll_with_token() -> Failure {
    Failure::new(
        exit::USAGE,
        "`seraf unenroll` is for enrolled machines: a job token leaves nothing to remove",
    )
}

/// The pin check refused the server of a job: the text of `seraf enroll`, for `SERAF_CA_PIN`.
#[must_use]
pub fn job_pin_mismatch(pin: &str) -> Failure {
    pin_mismatch_with("SERAF_CA_PIN", pin)
}

// ---------------------------------------------------------------------------
// Answers of the server: G1 to G20, in the client's words
// ---------------------------------------------------------------------------

/// The failure for a reason the server gave. `server_message` is used only where the
/// message carries a parameter `seraf` cannot know (a rule, an error id).
#[must_use]
#[allow(clippy::too_many_lines)]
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
    let job = match call.signed_in {
        SignedIn::Job(from) => Some(from),
        SignedIn::Certificate => None,
    };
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
        // G3, and N5 for a job: the text does not say "identity of this machine".
        Reason::ContextDenied if job.is_some() => "no access to this job's repository and environment: ask an operator to check the access rules of its job identity".to_owned(),
        Reason::ContextDenied => format!(
            "no access to {context} for identity {identity}: ask an operator to check the identity's access rules"
        ),
        // G4
        Reason::ReenrollmentRequired => format!(
            "identity {identity} expires on {expiry} and cannot renew: ask an operator for a new enrollment token, then run `seraf enroll`"
        ),
        // The server is older than 0.6.0: it ignored the token and wanted a certificate.
        Reason::NoCertificate if job.is_some() => "this server does not accept job tokens: ask an operator to upgrade serafd to 0.6.0 or later".to_owned(),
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
        Reason::RateLimited => match (call.kind, call.retry_after) {
            // T2
            (CallKind::Enroll, Some(wait)) => format!(
                "too many enrollment attempts on this server: wait {}, then try again",
                wait_text(wait)
            ),
            (CallKind::Enroll, None) => {
                "too many enrollment attempts on this server: wait a minute, then try again"
                    .to_owned()
            }
            // T3, T4
            (CallKind::Renew, Some(wait)) => format!(
                "this identity renewed too often: wait {}, then run `seraf renew` again",
                wait_text(wait)
            ),
            (CallKind::Renew, None) => {
                "this identity renewed too often: wait ten minutes, then run `seraf renew` again"
                    .to_owned()
            }
            // Any other call: the server's own text, with a next step.
            (CallKind::Other, wait) => {
                let next = wait.map_or_else(
                    || "wait a little, then try again".to_owned(),
                    |w| format!("wait {}, then try again", wait_text(w)),
                );
                with_next_step(server_message, &next)
            }
        },
        // The job identity's name comes from the server and passed `IdentityName::new`.
        Reason::TooManyRequests if job.is_some() && call.job_identity.is_some() => format!(
            "too many requests at once for job identity `{}`: run fewer jobs at the same time, or split them over several job identities",
            call.job_identity.as_deref().map_or_else(String::new, echo)
        ),
        // T1: the identity is this machine's own id.
        Reason::TooManyRequests => format!(
            "too many requests at once for {}: run fewer jobs at the same time with this identity, or give each runner its own identity",
            call.identity.as_deref().map_or_else(
                || "this identity".to_owned(),
                |i| format!("identity `{}`", echo(i))
            )
        ),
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
        // Job tokens (ADR 0027): the texts say no more than the job may know.
        Reason::BadToken => "the server did not accept this job's token: check SERAF_AUDIENCE; if it is right, an operator finds the reason in the serafd log".to_owned(),
        Reason::TokenExpired => match job {
            Some(TokenFrom::Variable) => "the token in SERAF_ID_TOKEN is too old: request it right before this step".to_owned(),
            Some(TokenFrom::File) => "the token in SERAF_ID_TOKEN_FILE is too old: request it right before this step".to_owned(),
            _ => "this job's token is too old: start the step again to get a new one".to_owned(),
        },
        Reason::NoTrust => "no policy lets this job in: run `seraf claims` in the job and give its output to an operator, who can add one with `serafd oidc trust add`".to_owned(),
        Reason::ContextMismatch => "this job's token is for another repository or environment: remove --repo, --env, SERAF_REPO and SERAF_ENV, or correct them".to_owned(),
        Reason::IssuerUnavailable => "the server cannot check tokens right now because it has no current keys of the issuer: try again in a few minutes, or ask an operator to look at `serafd status`".to_owned(),
        Reason::TwoCredentials => "a request may carry a certificate or a job token, not both: update seraf".to_owned(),
        // G19
        Reason::AccessIntegrity => "the server's access data failed its integrity check: ask an operator to run `serafd access verify`".to_owned(),
        // G20: the error id is the server's
        Reason::Internal => with_next_step(
            server_message,
            "ask an operator to look in the serafd log",
        ),
    };
    // Exit 5 for an old server, as for any other incompatible version: only with a token.
    let code = if reason == Reason::NoCertificate && job.is_some() {
        exit::INCOMPATIBLE
    } else {
        exit::for_reason(reason)
    };
    Failure::new(code, text)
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
    let retry_after = status
        .metadata()
        .get(HEADER_RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_retry_after);
    let call = CallInfo {
        retry_after,
        ..call.clone()
    };
    match reason {
        Some(reason) => for_reason(reason, &call, status.message()),
        None => unknown_reason(status.code(), status.message()),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::CommandFactory;

    use super::*;

    // ADR 0019: seraf's full command set.
    const SERAF_COMMANDS: [&str; 9] = [
        "enroll", "get", "run", "export", "ls", "status", "renew", "unenroll", "claims",
    ];
    // Commands that messages name before the commands exist (ADR 0027); remove
    // each when its command lands.
    const PENDING_COMMANDS: [&str; 1] = ["serafd oidc trust add"];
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
            kind: CallKind::Other,
            retry_after: None,
            signed_in: SignedIn::Certificate,
            job_identity: None,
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
            ("C82".into(), closed_before_answering("ci:8443"), 4),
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
            ("C54".into(), force_needs_to_file(), 64),
            ("C55".into(), base64_with_to_file(), 64),
            ("C56".into(), base64_needs_file("CRED_1", "multiline"), 64),
            ("C57".into(), file_to_terminal("KEYSTORE"), 1),
            ("C58".into(), file_not_decodable("KEYSTORE"), 1),
            ("C59".into(), unknown_format("KEYSTORE", 9), 5),
            ("C61".into(), to_file_no_name(&path("/tmp/")), 64),
            ("C62".into(), to_file_is_directory(&path("/tmp")), 1),
            ("C63".into(), to_file_exists(&path("/tmp/key")), 1),
            (
                "C64a".into(),
                to_file_unsafe_directory(
                    &path("/srv/x/key"),
                    &path("/srv/x"),
                    DirectoryFault::Shared,
                ),
                1,
            ),
            (
                "C64b".into(),
                to_file_unsafe_directory(
                    &path("/srv/x/key"),
                    &path("/srv/x"),
                    DirectoryFault::OtherOwner(1234),
                ),
                1,
            ),
            (
                "C64c".into(),
                to_file_unsafe_directory(
                    &path("/srv/x/key"),
                    &path("/srv/link"),
                    DirectoryFault::LinkOtherOwner(1234),
                ),
                1,
            ),
            (
                "C65".into(),
                to_file_no_directory(
                    &path("/nope/key"),
                    &path("/nope"),
                    &std::io::Error::from(std::io::ErrorKind::NotFound),
                ),
                1,
            ),
            (
                "C66".into(),
                to_file_io(
                    &path("/tmp/key"),
                    &std::io::Error::from(std::io::ErrorKind::StorageFull),
                    None,
                ),
                1,
            ),
            (
                "C66b".into(),
                to_file_io(
                    &path("/tmp/key"),
                    &std::io::Error::from(std::io::ErrorKind::StorageFull),
                    Some(&Leftover {
                        file: &path("/tmp/.seraf-0123.tmp"),
                        why: &std::io::Error::from_raw_os_error(13),
                    }),
                ),
                1,
            ),
            ("C67".into(), to_file_no_links(&path("/mnt/key"), None), 1),
            (
                "C67b".into(),
                to_file_no_links(
                    &path("/mnt/key"),
                    Some(&Leftover {
                        file: &path("/mnt/.seraf-0123.tmp"),
                        why: &std::io::Error::from_raw_os_error(13),
                    }),
                ),
                1,
            ),
            (
                "C70a".into(),
                to_file_mode(&path("/mnt/key"), 0o644, None),
                1,
            ),
            (
                "C70b".into(),
                to_file_mode(
                    &path("/mnt/key"),
                    0o644,
                    Some(&Leftover {
                        file: &path("/mnt/.seraf-0123.tmp"),
                        why: &std::io::Error::from_raw_os_error(13),
                    }),
                ),
                1,
            ),
            (
                "C73a".into(),
                to_file_owner(&path("/mnt/key"), 65_534, None),
                1,
            ),
            (
                "C73b".into(),
                to_file_owner(
                    &path("/mnt/key"),
                    65_534,
                    Some(&Leftover {
                        file: &path("/mnt/.seraf-0123.tmp"),
                        why: &std::io::Error::from_raw_os_error(13),
                    }),
                ),
                1,
            ),
            (
                "C72".into(),
                to_file_changed(&path("/srv/x/key"), &path("/srv/x")),
                1,
            ),
            (
                "C71".into(),
                with_leftover(
                    to_file_exists(&path("/tmp/key")),
                    Some(&Leftover {
                        file: &path("/tmp/.seraf-0123.tmp"),
                        why: &std::io::Error::from_raw_os_error(13),
                    }),
                ),
                1,
            ),
            (
                "C68a".into(),
                Failure::new(
                    exit::OK,
                    to_file_not_synced(&path("/tmp/key"), &std::io::Error::from_raw_os_error(5)),
                ),
                0,
            ),
            (
                "C68b".into(),
                Failure::new(
                    exit::OK,
                    to_file_temp_left(&path("/tmp/key"), &path("/tmp/.seraf-0123.tmp")),
                ),
                0,
            ),
            (
                "C69a".into(),
                Failure::new(
                    exit::OK,
                    export_left_out_files(&["KEYSTORE".into(), "KUBECONFIG".into()]),
                ),
                0,
            ),
            (
                "C69b".into(),
                export_only_names_files(&["KEYSTORE".into()]),
                64,
            ),
            (
                "C74".into(),
                files_dir_unusable(&path("/srv/x"), &PlaceFault::Changed),
                1,
            ),
            (
                "C75".into(),
                no_place_for_files(&[
                    (
                        "/run/user/1000".into(),
                        PlaceFault::NotPrivate {
                            uid: 0,
                            mode: 0o755,
                        },
                    ),
                    (
                        "/dev/shm".into(),
                        PlaceFault::Write(std::io::Error::from_raw_os_error(28)),
                    ),
                    (
                        "/tmp".into(),
                        PlaceFault::Untrusted {
                            at: "/tmp".into(),
                            fault: DirectoryFault::Shared,
                        },
                    ),
                ]),
                1,
            ),
            ("C76".into(), file_variable_collision("KEY_FILE"), 1),
            ("C77".into(), file_names_clash("Key", "KEY"), 1),
            (
                "C78".into(),
                Failure::new(
                    exit::OK,
                    files_not_removed(
                        &path("/tmp/seraf-run-1-0123456789abcdef"),
                        &std::io::Error::from_raw_os_error(13),
                    ),
                ),
                0,
            ),
            (
                "C78c".into(),
                Failure::new(
                    exit::OK,
                    directory_replaced(&path("/tmp/seraf-run-1-0123456789abcdef")),
                ),
                0,
            ),
            (
                "C78d".into(),
                Failure::new(
                    exit::OK,
                    directory_moved(&path("/tmp/seraf-run-1-0123456789abcdef")),
                ),
                0,
            ),
            (
                "C81".into(),
                files_not_cleaned(
                    &path("/tmp/seraf-run-1-0123456789abcdef"),
                    &PlaceFault::Write(std::io::Error::from_raw_os_error(28)),
                    "Permission denied (os error 13)",
                ),
                1,
            ),
            (
                "C75b".into(),
                no_place_for_files(&[("/tmp".into(), PlaceFault::Busy)]),
                1,
            ),
            (
                "C79".into(),
                signals_unavailable(&std::io::Error::from_raw_os_error(24)),
                1,
            ),
            (
                "C80".into(),
                wait_failed(&std::io::Error::from_raw_os_error(10)),
                1,
            ),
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

    /// The texts of the job token. Some are approved without a verb in the last clause, so
    /// they are not in `catalogue()` (which checks for one); the rest of the rules apply.
    #[test]
    fn the_job_token_texts_are_one_clean_line_with_the_agreed_exit_codes() {
        let pin = format!("sha256:{}", "0".repeat(64));
        let mut all: Vec<(&str, Failure, u8)> = vec![
            (
                "not_enrolled_for_jobs",
                not_enrolled_for_jobs(&path("/c")),
                3,
            ),
            ("setting missing", job_setting_missing("SERAF_SERVER"), 64),
            ("pin invalid", job_pin_invalid(), 64),
            ("server invalid", job_server_invalid(), 64),
            ("link not built", job_link_not_built("h:1"), 1),
            ("auth invalid", auth_invalid(), 64),
            ("audience", audience_missing(), 64),
            ("permission", no_id_token_permission(), 3),
            ("no token", no_job_token_found(), 3),
            ("both", both_token_variables(), 64),
            ("variable", token_variable_unusable(), 1),
            (
                "file",
                token_file_unusable(&path("/run/t"), "it is not a regular file"),
                1,
            ),
            ("large var", token_too_large(TokenFrom::Variable), 1),
            ("large file", token_too_large(TokenFrom::File), 1),
            (
                "not github",
                token_address_not_github(Some("evil.example")),
                1,
            ),
            ("not github, no host", token_address_not_github(None), 1),
            ("github failed", github_failed("the request timed out"), 4),
            ("renew", renew_with_token(), 64),
            ("unenroll", unenroll_with_token(), 64),
            ("pin mismatch", job_pin_mismatch(&pin), 1),
        ];
        for reason in Reason::ALL {
            for from in [TokenFrom::GitHub, TokenFrom::Variable, TokenFrom::File] {
                let call = CallInfo {
                    signed_in: SignedIn::Job(from),
                    job_identity: Some("web-deploy".into()),
                    ..call()
                };
                all.push((
                    "reason",
                    for_reason(reason, &call, "detail"),
                    if reason == Reason::NoCertificate {
                        5
                    } else {
                        exit::for_reason(reason)
                    },
                ));
            }
        }
        for (id, failure, code) in all {
            assert!(
                failure.code == code,
                "{id}: exit {} not {code}",
                failure.code
            );
            assert!(
                !failure.message.contains('\n') && !failure.message.contains('<'),
                "{id}"
            );
            assert!(!failure.message.chars().any(char::is_control), "{id}");
            assert!(
                !failure.message.contains("eyJ") && !failure.message.contains(SENTINEL),
                "{id}"
            );
        }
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
        const VERBS: [&str; 22] = [
            "check", "run", "ask", "use", "fix", "pass", "wait", "upgrade", "try", "enroll",
            "start", "update", "pipe", "report", "point", "compare", "choose", "give", "add",
            "leave", "remove", "delete",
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
    fn the_notice_after_writing_a_file_names_what_was_done_and_never_content() {
        let at = path("/tmp/release.jks");
        assert!(
            wrote_file(
                "KEYSTORE",
                "file",
                Some(2764),
                Some("release.jks"),
                &at,
                0o600
            ) == "wrote `KEYSTORE` to /tmp/release.jks (format file, 2764 bytes, file name \"release.jks\", mode 0600)"
        );
        assert!(
            wrote_file("CRED_1", "multiline", Some(18), None, &at, 0o600)
                == "wrote `CRED_1` to /tmp/release.jks (format multiline, 18 bytes, mode 0600)"
        );
        // A secured Text value is shown without its size.
        assert!(
            wrote_file("CRED_1", "text", None, None, &at, 0o600)
                == "wrote `CRED_1` to /tmp/release.jks (format text, mode 0600)"
        );
        // A name from the server is made safe, and never decides the path.
        let text = wrote_file(
            "K",
            "file",
            Some(1),
            Some("a\u{1b}[2Jb\u{202e}c"),
            &at,
            0o600,
        );
        assert!(!text.chars().any(char::is_control) && !text.contains('\u{202e}'));
        // The mode is the real one.
        assert!(
            wrote_file("K", "text", None, None, &at, 0o640)
                == "wrote `K` to /tmp/release.jks (format text, mode 0640)"
        );
    }

    #[test]
    fn file_names_from_the_server_are_shown_safely() {
        assert!(file_name_for_display("release.jks") == "release.jks");
        assert!(file_name_for_display("my key é ✓.p12") == "my key é ✓.p12");
        // Control, direction, zero-width and blank characters of the ADR list.
        for c in [
            '\u{1b}',
            '\u{7}',
            '\u{85}',
            '\u{202e}',
            '\u{200b}',
            '\u{200d}',
            '\u{2066}',
            '\u{ad}',
            '\u{2800}',
            '\u{3164}',
            '\u{feff}',
            '\u{e0041}',
            '\u{fe00}',
            '\u{2029}',
        ] {
            assert!(
                file_name_for_display(&format!("a{c}b")) == "a?b",
                "an unsafe character in a file name was shown"
            );
        }
        // U+FE0F stays, because emoji contain it.
        assert!(file_name_for_display("a\u{fe0f}") == "a\u{fe0f}");
        assert!(file_name_for_display(&"x".repeat(500)).len() < 140);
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
        // The exception ends by itself: a command that exists must leave the list.
        for pending in PENDING_COMMANDS {
            let mut words = pending.split_whitespace();
            let root = if words.next() == Some("seraf") {
                &seraf
            } else {
                &serafd
            };
            let found = words.try_fold(root, |c, w| c.find_subcommand(w));
            assert!(
                found.is_none(),
                "`{pending}` exists now: remove it from PENDING_COMMANDS"
            );
        }
        let mut seen_seraf = std::collections::BTreeSet::new();
        let mut seen_serafd = 0;
        for (id, failure, _) in catalogue() {
            // Code spans: text between backticks.
            for (i, span) in failure.message.split('`').enumerate() {
                if i % 2 == 0 || PENDING_COMMANDS.contains(&span) {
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
            // `rate-limited` echoes only for a call that has no text of its own.
            let enroll = CallInfo {
                kind: CallKind::Enroll,
                ..call()
            };
            let text = for_reason(reason, &enroll, SENTINEL).message;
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

    // The approved texts for the job token reasons (ADR 0027).
    #[test]
    fn a_link_that_cannot_be_built_is_our_own_error() {
        assert!(
            job_link_not_built("seraf.example.com:8443").message
                == "internal error: the secure connection to seraf.example.com:8443 could not be set up in seraf: update seraf, and report a bug if it happens again"
        );
    }

    #[test]
    fn job_token_reasons_have_their_approved_texts() {
        let text = |r| for_reason(r, &call(), "").message;
        assert_eq!(
            text(Reason::BadToken),
            "the server did not accept this job's token: check SERAF_AUDIENCE; if it is right, an operator finds the reason in the serafd log"
        );
        assert_eq!(
            text(Reason::TokenExpired),
            "this job's token is too old: start the step again to get a new one"
        );
        assert_eq!(
            text(Reason::NoTrust),
            "no policy lets this job in: run `seraf claims` in the job and give its output to an operator, who can add one with `serafd oidc trust add`"
        );
        assert_eq!(
            text(Reason::ContextMismatch),
            "this job's token is for another repository or environment: remove --repo, --env, SERAF_REPO and SERAF_ENV, or correct them"
        );
        assert_eq!(
            text(Reason::IssuerUnavailable),
            "the server cannot check tokens right now because it has no current keys of the issuer: try again in a few minutes, or ask an operator to look at `serafd status`"
        );
        assert_eq!(
            text(Reason::TwoCredentials),
            "a request may carry a certificate or a job token, not both: update seraf"
        );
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

    fn limited(kind: CallKind, retry_after: Option<u64>) -> String {
        let info = CallInfo {
            kind,
            retry_after,
            ..call()
        };
        for_reason(Reason::RateLimited, &info, "the server's own text: do this").message
    }

    // T2, T3, T4: the text belongs to the call, and the wait is the server's.
    #[test]
    fn rate_limited_gives_the_text_of_the_call() {
        assert!(
            limited(CallKind::Enroll, Some(18))
                == "too many enrollment attempts on this server: wait 18 seconds, then try again"
        );
        assert!(
            limited(CallKind::Enroll, None)
                == "too many enrollment attempts on this server: wait a minute, then try again"
        );
        assert!(
            limited(CallKind::Renew, Some(540))
                == "this identity renewed too often: wait 9 minutes, then run `seraf renew` again"
        );
        assert!(
            limited(CallKind::Renew, None)
                == "this identity renewed too often: wait ten minutes, then run `seraf renew` again"
        );
        // Any other call: the server's own text, with a next step.
        assert!(limited(CallKind::Other, None) == "the server's own text: do this");
        assert!(limited(CallKind::Other, Some(30)) == "the server's own text: do this");
        let f = for_reason(
            Reason::RateLimited,
            &CallInfo {
                retry_after: Some(30),
                ..call()
            },
            "slow down",
        );
        assert!(f.message == "slow down: wait 30 seconds, then try again");
        assert!(f.code == 4);
        let f = for_reason(Reason::RateLimited, &call(), "");
        assert!(f.message == "the server refused the request: wait a little, then try again");
    }

    #[test]
    fn waits_are_said_in_whole_seconds_then_minutes_rounded_up() {
        assert!(wait_text(1) == "1 second");
        assert!(wait_text(2) == "2 seconds");
        assert!(wait_text(120) == "120 seconds");
        assert!(wait_text(121) == "3 minutes");
        assert!(wait_text(180) == "3 minutes");
        assert!(wait_text(181) == "4 minutes");
        assert!(wait_text(540) == "9 minutes");
        assert!(wait_text(86_400) == "1440 minutes");
    }

    #[test]
    fn the_retry_trailer_is_read_strictly() {
        assert!(parse_retry_after("1") == Some(1));
        assert!(parse_retry_after("86400") == Some(86_400));
        assert!(parse_retry_after("18") == Some(18));
        for bad in [
            "",
            "0",
            "86401",
            "99999",
            "100000",
            "-1",
            "+5",
            " 5",
            "5 ",
            "1.5",
            "1e3",
            "0x10",
            "five",
            "00",
            "١٢",
            "18\n",
            "999999999999999999999999",
        ] {
            // "00" is zero; the others are not plain digits or are out of range.
            assert!(parse_retry_after(bad).is_none(), "accepted a bad wait");
        }
    }

    #[test]
    fn statuses_carry_the_wait_only_when_it_is_valid() {
        use tonic::metadata::MetadataValue;
        let status = |wait: Option<&'static str>| {
            let mut status = Status::resource_exhausted("the server's text: x");
            status
                .metadata_mut()
                .insert(HEADER_REASON, MetadataValue::from_static("rate-limited"));
            if let Some(wait) = wait {
                status
                    .metadata_mut()
                    .insert(HEADER_RETRY_AFTER, MetadataValue::from_static(wait));
            }
            status
        };
        let enroll = CallInfo {
            kind: CallKind::Enroll,
            ..call()
        };
        let text = |wait| from_status(&status(wait), &enroll).message;
        assert!(text(Some("18")).contains("wait 18 seconds, then"));
        for bad in ["0", "86401", "soon", "-3", "1 2"] {
            assert!(text(Some(bad)).contains("wait a minute, then"));
        }
        assert!(text(None).contains("wait a minute, then"));
        let f = from_status(&status(Some("18")), &enroll);
        assert!(f.code == exit::UNAVAILABLE);
    }

    // T1: the new reason, with this machine's own identity, exit code 4.
    #[test]
    fn too_many_requests_names_the_identity_and_exits_4() {
        let f = for_reason(Reason::TooManyRequests, &call(), "the server's text: y");
        assert!(
            f.message
                == "too many requests at once for identity `0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d`: run fewer jobs at the same time with this identity, or give each runner its own identity"
        );
        assert!(f.code == 4 && f.code == exit::UNAVAILABLE);
        let bare = for_reason(Reason::TooManyRequests, &CallInfo::default(), "");
        assert!(
            bare.message
                .starts_with("too many requests at once for this identity: ")
        );
        assert!(Reason::TooManyRequests.as_str() == "too-many-requests");
        assert!(Reason::parse("too-many-requests") == Some(Reason::TooManyRequests));
    }

    // A client from before this reason existed does not know "too-many-requests": it
    // prints the server's own text, which is T1, and exits 4 by the gRPC code.
    #[test]
    fn a_client_that_does_not_know_the_reason_shows_the_servers_text_and_exits_4() {
        use tonic::metadata::MetadataValue;
        let server_text = "too many requests at once for identity `abc`: run fewer jobs at the same time with this identity, or give each runner its own identity";
        let mut status = Status::resource_exhausted(server_text);
        status.metadata_mut().insert(
            HEADER_REASON,
            MetadataValue::from_static("a-reason-from-a-newer-server"),
        );
        let f = from_status(&status, &call());
        assert!(f.message == server_text);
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
