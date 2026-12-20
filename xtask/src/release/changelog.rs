//! `cargo xtask release-changelog VERSION` (ADR 0013), called by `release-prep` after
//! `release-plz update`.
//!
//! Every crate writes its own `## [VERSION]` section into the root `CHANGELOG.md`
//! (`release-plz.toml`), so one release gets one section per crate. This merges the consecutive
//! sections into one: groups (`### Added`, ...) keep their first-seen order, duplicate entries are
//! dropped, and the entries of each group are sorted by pull request number, newest first.
//!
//! The text is handled as bytes, line by line, as the awk program it replaces did.

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use crate::fail::Fail;

const FILE: &str = "CHANGELOG.md";

fn fail(message: impl AsRef<str>) -> Fail {
    Fail::new(1, format!("release-changelog: {}", message.as_ref()))
}

/// The command: one argument, the version.
///
/// # Errors
/// Exit code 1 with a message, and `CHANGELOG.md` is left as it was.
pub fn run(args: &[OsString]) -> Result<(), Fail> {
    let [version] = args else {
        return Err(fail("usage: cargo xtask release-changelog VERSION"));
    };
    merge_file(&version.to_string_lossy())
}

/// Merge the sections of `version` in `CHANGELOG.md` of the current folder.
///
/// # Errors
/// As `run`.
pub fn merge_file(version: &str) -> Result<(), Fail> {
    if !Path::new(FILE).is_file() {
        return Err(fail("CHANGELOG.md not found"));
    }
    let text = fs::read(FILE)?;
    match merge(&text, version) {
        Ok(merged) => Ok(fs::write(FILE, merged)?),
        Err(message) => Err(Fail::new(
            1,
            format!(
                "{message}\nrelease-changelog: could not merge the CHANGELOG.md sections for {version}"
            ),
        )),
    }
}

/// A group of the merged section: its heading line and its entries in first-seen order.
struct Group {
    heading: Vec<u8>,
    entries: Vec<Vec<u8>>,
}

/// The merged text, or the message of what is wrong with the file.
///
/// # Errors
/// There is no section for `version`, its sections have no entries, a second section follows other
/// content, or a line in the sections is neither a heading, an entry nor blank.
pub fn merge(text: &[u8], version: &str) -> Result<Vec<u8>, String> {
    let heading = format!("## [{version}]").into_bytes();
    let mut out = Vec::new();
    // 0: before the first section of the version, 1: in its sections, 2: after them.
    let mut state = 0;
    let mut head: &[u8] = &[];
    let mut groups: Vec<Group> = Vec::new();
    let mut current: Option<usize> = None;
    for line in records(text) {
        if state < 2 && line.starts_with(&heading) {
            if state == 0 {
                head = line;
                state = 1;
            }
            current = None;
        } else if state == 1 && line.starts_with(b"## [") {
            write_section(&mut out, head, &mut groups, version)?;
            state = 2;
            push_line(&mut out, line);
        } else if state == 2 && line.starts_with(&heading) {
            return Err(format!(
                "release-changelog: a second, separate section for {version}"
            ));
        } else if state == 1 && line.starts_with(b"### ") {
            current = Some(group_index(&mut groups, line));
        } else if state == 1 && line.starts_with(b"- ") {
            let at = current.unwrap_or_else(|| group_index(&mut groups, b"### Other"));
            current = Some(at);
            if !groups[at].entries.iter().any(|e| e == line) {
                groups[at].entries.push(line.to_vec());
            }
        } else if state == 1 && line.iter().all(|b| b" \t\n\x0b\x0c\r".contains(b)) {
            // A blank line.
        } else if state == 1 {
            return Err(format!(
                "release-changelog: unexpected line in a release section: {}",
                String::from_utf8_lossy(line)
            ));
        } else {
            push_line(&mut out, line);
        }
    }
    match state {
        1 => write_section(&mut out, head, &mut groups, version)?,
        0 => return Err(format!("release-changelog: no section for {version}")),
        _ => {}
    }
    Ok(out)
}

/// The lines of a text as awk reads them: split at `\n`, no empty line after a final newline.
fn records(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let body = text.strip_suffix(b"\n").unwrap_or(text);
    let lines = if text.is_empty() {
        None
    } else {
        Some(body.split(|b| *b == b'\n'))
    };
    lines.into_iter().flatten()
}

fn push_line(out: &mut Vec<u8>, line: &[u8]) {
    out.extend_from_slice(line);
    out.push(b'\n');
}

fn group_index(groups: &mut Vec<Group>, heading: &[u8]) -> usize {
    if let Some(at) = groups.iter().position(|g| g.heading == heading) {
        return at;
    }
    groups.push(Group {
        heading: heading.to_vec(),
        entries: Vec::new(),
    });
    groups.len() - 1
}

/// The merged section: the first heading, then each group that has entries, its entries sorted by
/// pull request number, newest first (entries with the same number stay in order).
fn write_section(
    out: &mut Vec<u8>,
    head: &[u8],
    groups: &mut [Group],
    version: &str,
) -> Result<(), String> {
    if groups.iter().all(|g| g.entries.is_empty()) {
        return Err(format!(
            "release-changelog: the section for {version} has no entries"
        ));
    }
    push_line(out, head);
    push_line(out, b"");
    for group in groups.iter_mut().filter(|g| !g.entries.is_empty()) {
        group
            .entries
            .sort_by(|a, b| pr_number(b).total_cmp(&pr_number(a)));
        push_line(out, &group.heading);
        push_line(out, b"");
        for entry in &group.entries {
            push_line(out, entry);
        }
        push_line(out, b"");
    }
    Ok(())
}

/// The last `#NNN` on the line is its pull request number; a line without one sorts last. A number
/// is read as awk does, as a floating-point value.
fn pr_number(line: &[u8]) -> f64 {
    let mut number = 0.0;
    let mut at = 0;
    while at < line.len() {
        let digits = if line[at] == b'#' {
            line[at + 1..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count()
        } else {
            0
        };
        if digits == 0 {
            at += 1;
        } else {
            let text = String::from_utf8_lossy(&line[at + 1..at + 1 + digits]);
            number = text.parse().unwrap_or(f64::INFINITY);
            at += 1 + digits;
        }
    }
    number
}
