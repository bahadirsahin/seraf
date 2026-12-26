//! The output of `seraf claims`: printing it and reading it back.
//!
//! Both live here so that they cannot drift apart: `seraf` prints it in a job, and
//! `serafd oidc explain --claims` reads what an operator pastes.
//!
//! **Nothing here is verified.** Whoever pastes a report can have written every value, so a
//! [`ClaimsReport`] is a type of its own, with no way to a
//! [`VerifiedToken`](crate::VerifiedToken). It may answer a question about policies and must
//! never let anyone in.
//!
//! **The input may hold a token** that was pasted by mistake. No error carries any of it: they
//! name a line number or one of our own labels. `Debug` shows no value either.

use std::fmt;
use std::fmt::Write as _;

use crate::sanitize::{CUT_MARK, sanitize_claim};
use crate::token::UnverifiedToken;

/// The longest input that [`ClaimsReport::read`] looks at, in bytes. The longest text that
/// `seraf claims` can print is about 26 KiB: ten values of 256 characters, each written as a
/// code of at most 10 bytes.
pub const MAX_REPORT_BYTES: usize = 32 * 1024;

/// Shown for a claim that is missing or is not a text.
const NONE: &str = "none";
/// A value that is exactly `none`, so that it differs from a missing one.
const NONE_VALUE: &str = "\\u{6e}one";
/// The width of a label with its padding.
const LABEL_WIDTH: usize = 16;
/// Between a name and its id. The id ends with `)`.
const ID: &str = " (id ";
/// What a CI service writes over a part of a log line that equals one of its secrets.
const MASK: &str = "***";
/// The first of the two last lines, which are there for ids that are numbers.
const MAP_TITLE: &str = "To map this repository, an operator runs:";
/// How the second one begins.
const MAP_COMMAND: &str = "  serafd oidc repo add ";

/// One of the eight lines that `seraf claims` always prints, in their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportLine {
    /// `iss`.
    Issuer,
    /// `aud`.
    Audience,
    /// `repository` and `repository_id`.
    Repository,
    /// `repository_owner` and `repository_owner_id`.
    Owner,
    /// `ref`.
    Ref,
    /// `environment`.
    Environment,
    /// `event_name`.
    Trigger,
    /// `job_workflow_ref`.
    Workflow,
}

impl ReportLine {
    /// All lines, in the order in which they are printed.
    pub const ALL: [Self; 8] = [
        Self::Issuer,
        Self::Audience,
        Self::Repository,
        Self::Owner,
        Self::Ref,
        Self::Environment,
        Self::Trigger,
        Self::Workflow,
    ];

    /// The label with its colon, for example `ref:`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Issuer => "issuer:",
            Self::Audience => "audience:",
            Self::Repository => "repository:",
            Self::Owner => "owner:",
            Self::Ref => "ref:",
            Self::Environment => "environment:",
            Self::Trigger => "trigger:",
            Self::Workflow => "workflow:",
        }
    }
}

/// Why a text is not the output of `seraf claims`, or cannot be compared with policies. It never
/// carries any of the text. Line numbers start at 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReportError {
    /// No input, or only empty lines.
    #[error("the input is empty")]
    Empty,
    /// More than [`MAX_REPORT_BYTES`].
    #[error("the input is too long")]
    TooLong,
    /// There is something in it that looks like a token.
    #[error("the input looks like a token")]
    LooksLikeToken,
    /// This line is not one of the output, or not at its place.
    #[error("line {line} is not expected")]
    Unexpected {
        /// The number of the line.
        line: usize,
    },
    /// This line of the output is missing.
    #[error("the line {} is missing", .0.label())]
    Missing(ReportLine),
    /// This line of the output is there more than once.
    #[error("the line {} is there twice", .0.label())]
    Twice(ReportLine),
    /// This line holds a character or a code that is never printed.
    #[error("line {line} holds something that is never printed")]
    BadText {
        /// The number of the line.
        line: usize,
    },
    /// The value was cut when it was printed, so it cannot be compared.
    #[error("the value of {} is cut", .0.label())]
    Cut(ReportLine),
    /// A part of the value was replaced by `***`, so it cannot be compared.
    #[error("a part of {} is hidden", .0.label())]
    Masked(ReportLine),
}

/// The claims that `seraf claims` shows, with their exact values. **Not verified**: anyone can
/// have written them.
///
/// A claim that is missing or is not a text is `None`; an empty text is `Some("")`.
#[derive(Clone, PartialEq, Eq)]
pub struct ClaimsReport {
    /// In the order of [`ClaimsReport::CLAIMS`].
    values: [Option<String>; 10],
}

impl fmt::Debug for ClaimsReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimsReport").finish_non_exhaustive()
    }
}

impl ClaimsReport {
    /// The names of the claims it holds. A claim with another name is not in the output, which
    /// is not the same as missing from the token.
    pub const CLAIMS: [&'static str; 10] = [
        "iss",
        "aud",
        "repository",
        "repository_id",
        "repository_owner",
        "repository_owner_id",
        "ref",
        "environment",
        "event_name",
        "job_workflow_ref",
    ];

    /// The claims of a token whose signature was not checked.
    #[must_use]
    pub fn of_token(token: &UnverifiedToken) -> Self {
        Self {
            values: Self::CLAIMS.map(|name| token.claim_text(name).map(str::to_owned)),
        }
    }

    /// The exact value of the claim `name`. `None` if it is missing, is not a text, or is not
    /// one of [`ClaimsReport::CLAIMS`]. Show it only through
    /// [`sanitize_claim`](crate::sanitize_claim).
    #[must_use]
    pub fn claim(&self, name: &str) -> Option<&str> {
        let at = Self::CLAIMS.iter().position(|n| *n == name)?;
        self.values[at].as_deref()
    }

    /// The output of `seraf claims`: printable ASCII and line ends.
    ///
    /// The last two lines are a command to paste. They are there only if both ids are 1 to 20
    /// ASCII digits, and `REPO` and `NAME` are printed literally, so nothing from the token but
    /// digits is in the command.
    #[must_use]
    pub fn to_text(&self) -> String {
        let repository_id = self.claim("repository_id");
        let owner_id = self.claim("repository_owner_id");
        let mut out = String::new();
        for line in ReportLine::ALL {
            let value = match line {
                ReportLine::Issuer => spell(self.claim("iss")),
                ReportLine::Audience => spell(self.claim("aud")),
                ReportLine::Repository => named(self.claim("repository"), repository_id),
                ReportLine::Owner => named(self.claim("repository_owner"), owner_id),
                ReportLine::Ref => spell(self.claim("ref")),
                ReportLine::Environment => spell(self.claim("environment")),
                ReportLine::Trigger => spell(self.claim("event_name")),
                ReportLine::Workflow => spell(self.claim("job_workflow_ref")),
            };
            // Writing to a String cannot fail.
            let _ = writeln!(out, "{:<LABEL_WIDTH$}{value}", line.label());
        }
        if let (Some(repository), Some(owner)) = (repository_id, owner_id)
            && is_id(repository)
            && is_id(owner)
        {
            let _ = writeln!(
                out,
                "{MAP_TITLE}\n{MAP_COMMAND}REPO --issuer NAME --id {repository} --owner-id {owner}"
            );
        }
        out
    }

    /// Reads the output of `seraf claims`, as pasted or from a file. The input is untrusted.
    ///
    /// Accepted: the eight lines once each and in order, then the two lines of the command,
    /// whose content is not used and which may be missing, then empty lines. Lines end with LF
    /// or CRLF. Either all lines or none begin with the time that GitHub puts into logs
    /// (`2026-12-26T10:00:00.1234567Z `). A value must be spelled exactly as it is printed.
    ///
    /// Two things cannot be noticed:
    ///
    /// - A repository or owner without an id whose *name* ends like `x (id 5)` reads as `x` with
    ///   the id 5. More than one ` (id ` in a line is refused.
    /// - Spaces at the end of a value that were lost when the text was copied. A label alone,
    ///   without its padding, is an empty value.
    ///
    /// # Errors
    ///
    /// The first [`ReportError`]. [`ReportError::TooLong`] comes first, then
    /// [`ReportError::LooksLikeToken`].
    pub fn read(input: &[u8]) -> Result<Self, ReportError> {
        if input.len() > MAX_REPORT_BYTES {
            return Err(ReportError::TooLong);
        }
        if holds_a_token(input) {
            return Err(ReportError::LooksLikeToken);
        }
        let mut lines: Vec<&[u8]> = input
            .split(|b| *b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .collect();
        drop_empty_end(&mut lines);
        if lines.first().is_some_and(|l| without_time(l).is_some()) {
            for (i, line) in lines.iter_mut().enumerate() {
                *line = without_time(line).ok_or(ReportError::Unexpected { line: i + 1 })?;
            }
            drop_empty_end(&mut lines);
        }
        if lines.is_empty() {
            return Err(ReportError::Empty);
        }

        let mut found: [Option<(usize, &str)>; 8] = [None; 8];
        let mut end = End::Nothing;
        for (i, line) in lines.iter().enumerate() {
            let number = i + 1;
            let text = printable(line).ok_or(ReportError::BadText { line: number })?;
            if let Some((at, value)) = labelled(text) {
                if found[at].is_some() {
                    return Err(ReportError::Twice(ReportLine::ALL[at]));
                }
                if end != End::Nothing {
                    return Err(ReportError::Unexpected { line: number });
                }
                found[at] = Some((number, value));
            } else if text == MAP_TITLE && end == End::Nothing {
                end = End::Title;
            } else if text.starts_with(MAP_COMMAND) && end != End::Command {
                end = End::Command;
            } else {
                return Err(ReportError::Unexpected { line: number });
            }
        }

        let mut values: [Option<String>; 10] = Default::default();
        let mut last = 0;
        for (line, entry) in ReportLine::ALL.into_iter().zip(found) {
            let (number, text) = entry.ok_or(ReportError::Missing(line))?;
            if number < last {
                return Err(ReportError::Unexpected { line: number });
            }
            last = number;
            if text.contains(CUT_MARK) {
                return Err(ReportError::Cut(line));
            }
            if text.contains(MASK) {
                return Err(ReportError::Masked(line));
            }
            let bad = ReportError::BadText { line: number };
            let mut put = |name: &str, value: Option<String>| {
                if let Some(at) = Self::CLAIMS.iter().position(|n| *n == name) {
                    values[at] = value;
                }
            };
            let one = |text: &str| {
                if text == NONE {
                    return Ok(None);
                }
                read_value(text).map(Some).ok_or(bad)
            };
            match line {
                ReportLine::Issuer => put("iss", one(text)?),
                ReportLine::Audience => put("aud", one(text)?),
                ReportLine::Repository => {
                    let (name, id) = read_named(text).ok_or(bad)?;
                    put("repository", name);
                    put("repository_id", id);
                }
                ReportLine::Owner => {
                    let (name, id) = read_named(text).ok_or(bad)?;
                    put("repository_owner", name);
                    put("repository_owner_id", id);
                }
                ReportLine::Ref => put("ref", one(text)?),
                ReportLine::Environment => put("environment", one(text)?),
                ReportLine::Trigger => put("event_name", one(text)?),
                ReportLine::Workflow => put("job_workflow_ref", one(text)?),
            }
        }
        Ok(Self { values })
    }

    /// Whether `input` begins like the output of `seraf claims`, for a hint where a token was
    /// expected. It says nothing about the rest.
    #[must_use]
    pub fn is_likely(input: &[u8]) -> bool {
        without_time(input)
            .unwrap_or(input)
            .starts_with(ReportLine::Issuer.label().as_bytes())
    }
}

/// How much of the two last lines was read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Nothing,
    Title,
    Command,
}

/// A value as it is printed.
fn spell(value: Option<&str>) -> String {
    match value {
        None => NONE.to_owned(),
        Some(NONE) => NONE_VALUE.to_owned(),
        Some(value) => sanitize_claim(value),
    }
}

/// A name and the id of an owner or repository, as `NAME (id N)`.
fn named(name: Option<&str>, id: Option<&str>) -> String {
    let name = spell(name);
    match id {
        None => name,
        Some(_) => format!("{name}{ID}{})", spell(id)),
    }
}

/// 1 to 20 ASCII digits.
fn is_id(text: &str) -> bool {
    (1..=20).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

fn drop_empty_end(lines: &mut Vec<&[u8]>) {
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
}

/// The line, if it is printable ASCII.
fn printable(line: &[u8]) -> Option<&str> {
    if line.iter().all(|b| matches!(b, b' '..=b'~')) {
        std::str::from_utf8(line).ok()
    } else {
        None
    }
}

/// The index of the label that `text` begins with, and the value. A label whose padding was
/// lost at the end of the line has an empty value.
fn labelled(text: &str) -> Option<(usize, &str)> {
    ReportLine::ALL.iter().enumerate().find_map(|(at, line)| {
        let rest = text.strip_prefix(line.label())?;
        if rest.is_empty() {
            return Some((at, rest));
        }
        let (padding, value) = rest.split_at_checked(LABEL_WIDTH - line.label().len())?;
        padding.bytes().all(|b| b == b' ').then_some((at, value))
    })
}

/// The name and the id that [`named`] prints as `text`. `None` if nothing is printed like that,
/// or if the text could be split in more than one way.
fn read_named(text: &str) -> Option<(Option<String>, Option<String>)> {
    let one = |text: &str| match text {
        NONE => Some(None),
        text => read_value(text).map(Some),
    };
    // From both ends, so that two that share a space are noticed too.
    let at = text.find(ID);
    if at != text.rfind(ID) {
        return None;
    }
    let (name, id) = match at.zip(text.strip_suffix(')')) {
        Some((at, open)) => (one(&text[..at])?, one(open.get(at + ID.len()..)?)?),
        None => (one(text)?, None),
    };
    // `(id none)` is not how a missing id is printed: then there is only the name.
    (named(name.as_deref(), id.as_deref()) == text).then_some((name, id))
}

/// The value that is printed as `text`, or `None` if no value is printed like that.
fn read_value(text: &str) -> Option<String> {
    let mut value = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((plain, code)) = rest.split_once('\\') {
        value.push_str(plain);
        let (hex, after) = code.strip_prefix("u{")?.split_once('}')?;
        // At most six digits, and no sign, which `from_str_radix` would take.
        if hex.is_empty() || hex.len() > 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        value.push(char::from_u32(u32::from_str_radix(hex, 16).ok()?)?);
        rest = after;
    }
    value.push_str(rest);
    // One spelling per value: anything else was not printed by `spell`.
    (spell(Some(&value)) == text).then_some(value)
}

/// The rest of a line after GitHub's time: `2026-12-26T10:00:00.1234567Z `.
fn without_time(line: &[u8]) -> Option<&[u8]> {
    const FORM: &[u8] = b"dddd-dd-ddTdd:dd:dd.dddddddZ ";
    let (time, rest) = line.split_at_checked(FORM.len())?;
    let fits = |(b, form): (&u8, &u8)| match form {
        b'd' => b.is_ascii_digit(),
        other => b == other,
    };
    time.iter().zip(FORM).all(fits).then_some(rest)
}

/// Whether there is something that looks like a token, whole or cut: a word of at least 20
/// characters of a token in which a part begins with `eyJ`, which is `{"` in base64. Every part
/// counts, because the first one can have lost its beginning or have something before it.
fn holds_a_token(input: &[u8]) -> bool {
    input
        .split(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
        .any(|word| {
            word.len() >= 20
                && word
                    .split(|b| *b == b'.')
                    .any(|part| part.starts_with(b"eyJ"))
        })
}

// Not in a folder `report`: git ignores that name.
#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
