//! The text rules of the OIDC rows. They are checked when a row is written and again when it
//! is loaded: a loaded row that breaks one is unreadable (a failed row, never a failed load).
//!
//! Url, audience, claim names, external ids, owner ids and triggers are printable ASCII. The
//! names that come from a git host or a CI pipeline (refs, environment claims, step
//! conditions) may hold any letters: they are valid UTF-8 without control characters, are
//! matched byte for byte (no normalisation) and are shown only escaped, through `show` or
//! `show_untrusted`.

use std::collections::BTreeSet;

use seraf_core::{MAX_OIDC_NAME_LEN, OidcTrigger};
use seraf_oidc::{MAX_CLAIM_NAME_BYTES, MAX_TEXT_BYTES};

/// The most triggers one row holds.
pub(crate) const MAX_TRIGGERS: usize = 32;
/// The longest external id and owner id, in bytes.
pub(crate) const MAX_EXTERNAL_ID_BYTES: usize = 255;
/// The longest ref, ref prefix and step condition, in bytes.
pub(crate) const MAX_CONDITION_BYTES: usize = 512;
/// The longest environment claim, in bytes.
pub(crate) const MAX_ENVIRONMENT_CLAIM_BYTES: usize = 255;

/// The result of a text rule: the reason, in a few words, why the text is refused.
pub(crate) type TextResult = Result<(), &'static str>;

fn printable(text: &str) -> bool {
    text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Printable ASCII without a space, between `min` and `max` bytes.
fn ascii_token(text: &str, min: usize, max: usize) -> TextResult {
    if text.len() < min || text.len() > max {
        Err("has the wrong length")
    } else if !printable(text) {
        Err("is not printable ASCII without a space")
    } else {
        Ok(())
    }
}

/// `https://`, a host, printable ASCII without space, `?`, `#`, `@` or `\`.
pub(crate) fn check_url(url: &str) -> TextResult {
    ascii_token(url, 1, MAX_TEXT_BYTES)?;
    if url.bytes().any(|b| matches!(b, b'?' | b'#' | b'@' | b'\\')) {
        return Err("has a `?`, `#`, `@` or `\\`");
    }
    match url.strip_prefix("https://") {
        Some(rest) if !rest.is_empty() && !rest.starts_with('/') => Ok(()),
        _ => Err("is not an https:// address with a host"),
    }
}

pub(crate) fn check_audience(audience: &str) -> TextResult {
    ascii_token(audience, 1, MAX_TEXT_BYTES)
}

pub(crate) fn check_claim_name(claim: &str) -> TextResult {
    ascii_token(claim, 1, MAX_CLAIM_NAME_BYTES)
}

pub(crate) fn check_external_id(id: &str) -> TextResult {
    ascii_token(id, 1, MAX_EXTERNAL_ID_BYTES)
}

/// The owner id of a mapping: empty if the issuer maps no owner.
pub(crate) fn check_owner_id(id: &str) -> TextResult {
    ascii_token(id, 0, MAX_EXTERNAL_ID_BYTES)
}

/// Valid UTF-8 (always, for a `str`) without a control character.
fn no_control(text: &str) -> bool {
    !text.chars().any(char::is_control)
}

/// The characters a git ref may not hold (ASCII space included).
fn ref_char_ok(c: char) -> bool {
    !matches!(c, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\') && !c.is_control()
}

fn ref_body_ok(text: &str) -> TextResult {
    if !text.chars().all(ref_char_ok) {
        Err("has a space, a control character or one of ~ ^ : ? * [ \\")
    } else if text.contains("..") || text.contains("//") || text.contains("@{") {
        Err("has `..`, `//` or `@{`")
    } else if text.ends_with('.') {
        Err("ends with `.`")
    } else {
        Ok(())
    }
}

/// An exact ref: starts with `refs/`, no final `/` or `.`.
pub(crate) fn check_exact_ref(git_ref: &str) -> TextResult {
    if git_ref.len() > MAX_CONDITION_BYTES {
        return Err("is too long");
    }
    let rest = git_ref
        .strip_prefix("refs/")
        .ok_or("does not start with refs/")?;
    if rest.is_empty() || rest.ends_with('/') {
        return Err("ends with `/` or names nothing");
    }
    ref_body_ok(git_ref)
}

/// A ref prefix as stored: `refs/heads/x/` or `refs/tags/x/`, at least one segment after the
/// kind, ending in `/`.
pub(crate) fn check_ref_prefix(prefix: &str) -> TextResult {
    if prefix.len() > MAX_CONDITION_BYTES {
        return Err("is too long");
    }
    let rest = prefix
        .strip_prefix("refs/heads/")
        .or_else(|| prefix.strip_prefix("refs/tags/"))
        .ok_or("does not start with refs/heads/ or refs/tags/")?;
    let segments = rest.strip_suffix('/').ok_or("does not end with `/`")?;
    if segments.is_empty() {
        return Err("names no segment after refs/heads/ or refs/tags/");
    }
    ref_body_ok(prefix.strip_suffix('/').unwrap_or(prefix))
}

/// An environment claim as the token holds it: no control characters, no space at either end.
pub(crate) fn check_environment_claim(claim: &str) -> TextResult {
    if claim.is_empty() || claim.len() > MAX_ENVIRONMENT_CLAIM_BYTES {
        Err("has the wrong length")
    } else if !no_control(claim) {
        Err("has a control character")
    } else if claim.starts_with(' ') || claim.ends_with(' ') {
        Err("starts or ends with a space")
    } else {
        Ok(())
    }
}

/// A step condition: no control characters. A prefix ends in `/` or `@`, so that `deploy.yml`
/// cannot match `deploy.yml.other`.
pub(crate) fn check_step(step: &str, prefix: bool) -> TextResult {
    if step.is_empty() || step.len() > MAX_CONDITION_BYTES {
        Err("has the wrong length")
    } else if !no_control(step) {
        Err("has a control character")
    } else if prefix && !(step.ends_with('/') || step.ends_with('@')) {
        Err("is a prefix that does not end with `/` or `@`")
    } else {
        Ok(())
    }
}

/// Triggers as stored: strictly ascending, at most 32, comma separated.
pub(crate) fn parse_triggers(text: &str) -> Result<BTreeSet<OidcTrigger>, &'static str> {
    if text.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut out = BTreeSet::new();
    let mut last: Option<&str> = None;
    for item in text.split(',') {
        if last.is_some_and(|l| l >= item) {
            return Err("triggers are not strictly ascending");
        }
        if out.len() >= MAX_TRIGGERS {
            return Err("has more than 32 triggers");
        }
        let trigger = OidcTrigger::new(item).map_err(|_| "has an invalid trigger")?;
        out.insert(trigger);
        last = Some(item);
    }
    Ok(out)
}

/// The stored text of a set of triggers.
pub(crate) fn triggers_text(triggers: &BTreeSet<OidcTrigger>) -> String {
    triggers
        .iter()
        .map(OidcTrigger::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

// The longest trigger and the most triggers fit the column of the table.
const _: () = assert!(MAX_TRIGGERS * (MAX_OIDC_NAME_LEN + 1) == 2080);
