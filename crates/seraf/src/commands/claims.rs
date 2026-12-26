//! `seraf claims`: shows the claims of this job's own token, so that an operator can write a
//! policy for it. The token itself is never shown.
//!
//! It makes no connection to `serafd`, needs no server or pin and has no `--auth`; it works on
//! an enrolled machine too, and always uses the job's token. The claims are not verified (this
//! machine has no keys to check them with). [`ClaimsReport`] prints them as plain ASCII with
//! codes for everything else, and `serafd oidc explain --claims` reads them with the same type.

use std::path::Path;

use seraf_oidc::{ClaimsReport, UnverifiedToken};

use super::Ctx;
use crate::exit::Failure;
use crate::github::FetchError;
use crate::messages;
use crate::token::{self, TokenFrom, TokenSource};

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
    let text = ClaimsReport::of_token(&parsed).to_text();
    ctx.out
        .write_all(text.as_bytes())
        .map_err(|e| messages::cannot_write_output(&e))
}
