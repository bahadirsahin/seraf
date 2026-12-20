//! What a job-token request holds between the signature check and the reads (ADR 0027): the
//! issuer as the server found it, and the part of a [`Principal`](crate::access::Principal) that
//! a token fills in.
//!
//! The principal keeps the issuer's row as it was at sign-in and the verified token, so that
//! every read can run the decision again against the current data and compare.

use std::sync::Arc;

use seraf_core::Context;
use seraf_oidc::{ClaimMap, Field, IssuerRules, Presence, VerifiedToken};

use super::api::{OidcError, OidcTrustId};
use super::decide::{preset_usable, short};
use super::{IssuerKeys, IssuerRow, algorithms_of};
use crate::access::AccessError;
use crate::access::snapshot::AccessData;

/// An issuer of job tokens as the server found it by the `iss` of a token: the row, the rules
/// that tokens are verified against (built from the row with the constructors of `seraf-oidc`,
/// so that its limits hold), and where its keys come from.
///
/// It is a snapshot. [`Store::authenticate_token`](crate::Store::authenticate_token) refuses
/// it if the row has changed since.
#[derive(Clone, Debug)]
pub struct TokenIssuer {
    row: Arc<IssuerRow>,
    rules: IssuerRules,
}

impl TokenIssuer {
    /// Builds the rules of `row`.
    ///
    /// # Errors
    ///
    /// [`OidcError::Rules`] if the row does not build: there is no default, so a row that
    /// breaks a limit lets no token in.
    pub(crate) fn from_row(row: &IssuerRow) -> Result<Self, OidcError> {
        let repository = row
            .claims
            .get(Field::Repository)
            .ok_or(OidcError::Rules(seraf_oidc::RulesError::BadClaimName))?;
        let mut map = ClaimMap::new(&repository.claim).map_err(OidcError::Rules)?;
        for (field, spec) in row.claims.iter() {
            if field == Field::Repository {
                continue;
            }
            let presence = if spec.required {
                Presence::Required
            } else {
                Presence::Optional
            };
            map = map
                .with(field, &spec.claim, presence)
                .map_err(OidcError::Rules)?;
        }
        let rules = IssuerRules::new(&row.url, &row.audience, &algorithms_of(row.algorithms), map)
            .and_then(|r| {
                r.with_time_limits(
                    u64::from(row.skew),
                    u64::from(row.max_token_age),
                    u64::from(row.max_lifetime),
                )
            })
            .map_err(OidcError::Rules)?;
        Ok(Self {
            row: Arc::new(row.clone()),
            rules,
        })
    }

    /// The rules a token of this issuer is verified against.
    #[must_use]
    pub fn rules(&self) -> &IssuerRules {
        &self.rules
    }

    /// Where the issuer's keys come from: fetched (and whether a private address is allowed), or
    /// the pinned key set.
    #[must_use]
    pub fn keys(&self) -> &IssuerKeys {
        &self.row.keys
    }

    /// The issuer's row as it was found.
    #[must_use]
    pub fn row(&self) -> &IssuerRow {
        &self.row
    }

    pub(crate) fn shared_row(&self) -> &Arc<IssuerRow> {
        &self.row
    }
}

/// Finds the usable issuer for `iss` in `data`: by exact url, enabled, with a known preset.
pub(crate) fn find_issuer(
    data: &AccessData,
    iss: &str,
) -> Result<Option<TokenIssuer>, AccessError> {
    let Some(row) = data
        .issuers
        .values()
        .find(|i| i.url == iss)
        .filter(|i| i.enabled && preset_usable(i.preset.as_ref()))
    else {
        return Ok(None);
    };
    Ok(Some(TokenIssuer::from_row(row)?))
}

/// What a token principal keeps of its sign-in: the issuer's row, the verified token, and what
/// the decision gave. Every read decides again and compares.
#[derive(Clone, Debug)]
pub(crate) struct TokenCredential {
    pub(crate) issuer: Arc<IssuerRow>,
    pub(crate) token: Arc<VerifiedToken>,
    pub(crate) policy: OidcTrustId,
    pub(crate) context: Context,
}

impl TokenCredential {
    /// The text that says who asked, for the log and the audit log: the issuer, the subject, the
    /// `jti`, the run (the pipeline claim) and the fingerprint of the token. Every claim value
    /// is escaped and cut. Never the token.
    pub(crate) fn detail(&self) -> String {
        token_detail(&self.issuer, &self.token)
    }
}

/// See [`TokenCredential::detail`].
pub(crate) fn token_detail(issuer: &IssuerRow, token: &VerifiedToken) -> String {
    let field =
        |value: Option<&str>| value.map_or_else(|| "-".to_owned(), |v| format!("\"{}\"", short(v)));
    format!(
        "issuer {}; sub {}; jti {}; run {}; token {}",
        issuer.name,
        field(token.subject()),
        field(token.jti()),
        field(token.pipeline()),
        token.fingerprint()
    )
}

/// `text` cut to at most `max` bytes, on a character boundary.
pub(crate) fn cut_on_boundary(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}
