//! `seraf claims`: shows the claims of this job's own token, so that an operator can write a
//! policy for it. The token itself is never shown.
//!
//! It makes no connection to `serafd`, needs no server or pin and has no `--auth`; it works on
//! an enrolled machine too, and always uses the job's token. The claims are not verified (this
//! machine has no keys to check them with): every value goes through
//! [`UnverifiedToken::claim_for_display`], so it is plain ASCII with codes for everything else.
//!
//! The last two lines are a command to paste. They appear only if both ids are 1 to 20 ASCII
//! digits, and `REPO` and `NAME` are printed literally, so nothing from the token but digits
//! is in the line.

use std::fmt::Write as _;
use std::path::Path;

use seraf_oidc::UnverifiedToken;

use super::Ctx;
use crate::exit::Failure;
use crate::github::FetchError;
use crate::messages;
use crate::token::{self, TokenFrom, TokenSource};

/// Shown for a claim that is missing or is not a text.
const NONE: &str = "none";

/// Gets the token, shows its claims.
///
/// # Errors
///
/// The token source texts, "cannot get a token from GitHub", the texts for a token that
/// cannot be read, and a failed write.
pub async fn run(ctx: &mut Ctx<'_>) -> Result<(), Failure> {
    let source = TokenSource::choose(ctx.env)?;
    let from = source.from();
    let token = source.obtain(ctx.options).await?;
    let parsed = UnverifiedToken::parse(token.expose().as_bytes()).map_err(|_| match from {
        TokenFrom::Variable => messages::token_variable_unusable(),
        TokenFrom::File => messages::token_file_unusable(
            Path::new(ctx.env.non_empty(token::ID_TOKEN_FILE).unwrap_or_default()),
            "it does not hold a token",
        ),
        TokenFrom::GitHub => messages::github_failed(&FetchError::TokenMalformed.reason()),
    })?;
    drop(token);
    let text = render(&parsed);
    ctx.out
        .write_all(text.as_bytes())
        .map_err(|e| messages::cannot_write_output(&e))
}

/// A name or id of an owner or repository, as `NAME (id N)`.
fn named(name: Option<String>, id: Option<&str>) -> String {
    match (name, id) {
        (None, None) => NONE.to_owned(),
        (Some(name), None) => name,
        (None, Some(id)) => format!("{NONE} (id {id})"),
        (Some(name), Some(id)) => format!("{name} (id {id})"),
    }
}

/// 1 to 20 ASCII digits.
fn is_id(text: &str) -> bool {
    (1..=20).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

/// The report. Public to the crate so that the tests can check it without a process.
pub(crate) fn render(token: &UnverifiedToken) -> String {
    let claim = |name: &str| token.claim_for_display(name);
    let or_none = |name: &str| claim(name).unwrap_or_else(|| NONE.to_owned());
    let repository_id = claim("repository_id");
    let owner_id = claim("repository_owner_id");
    let mut out = String::new();
    let mut line = |label: &str, value: &str| {
        // Writing to a String cannot fail.
        let _ = writeln!(out, "{label:<16}{value}");
    };
    line("issuer:", &or_none("iss"));
    line("audience:", &or_none("aud"));
    line(
        "repository:",
        &named(claim("repository"), repository_id.as_deref()),
    );
    line(
        "owner:",
        &named(claim("repository_owner"), owner_id.as_deref()),
    );
    line("ref:", &or_none("ref"));
    line("environment:", &or_none("environment"));
    line("trigger:", &or_none("event_name"));
    line("workflow:", &or_none("job_workflow_ref"));
    if let (Some(repository), Some(owner)) = (&repository_id, &owner_id)
        && is_id(repository)
        && is_id(owner)
    {
        let _ = write!(
            out,
            "To map this repository, an operator runs:\n  serafd oidc repo add REPO --issuer NAME --id {repository} --owner-id {owner}\n"
        );
    }
    out
}
