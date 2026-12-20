//! Test support for the job-token tests: real signed tokens (keys are made at test time, nothing
//! is committed), an issuer row that verifies them, and a builder of claims.
//!
//! ES256 is used for most tests because its key is made at once; RS256, the algorithm of an
//! issuer by default, is used by the end-to-end test.

#![allow(
    clippy::unwrap_used,
    clippy::many_single_char_names,
    clippy::similar_names,
    reason = "test support: a bad fixture must stop the test"
)]

use std::sync::LazyLock;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RsaKeyPair,
    RsaPublicKeyComponents,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use seraf_core::{OidcIssuerName, OidcPresetName};
use seraf_oidc::{Field, KeySet, TokenError, UnverifiedToken, VerifiedToken};

use super::testing::{self as t, id};
use super::token_auth::TokenIssuer;
use super::{IssuerKeys, IssuerRow, PinnedKeys};

pub(crate) const GITHUB: &str = "https://token.actions.githubusercontent.com";
pub(crate) const AUDIENCE: &str = "https://seraf.example";
/// The time at which test tokens are verified (and made).
static START: LazyLock<u64> = LazyLock::new(|| {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
});

/// The time at which test tokens are made and verified: the real time at the first call, since
/// the store decides with the real clock. Tokens are issued at this time.
pub(crate) fn now_u() -> u64 {
    *START
}

static EC_PKCS8: LazyLock<Vec<u8>> = LazyLock::new(|| {
    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
        .unwrap()
        .as_ref()
        .to_vec()
});
static EC: LazyLock<EcdsaKeyPair> = LazyLock::new(|| {
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &EC_PKCS8).unwrap()
});
static RSA: LazyLock<RsaKeyPair> =
    LazyLock::new(|| RsaKeyPair::generate(KeySize::Rsa2048).unwrap());

fn enc(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// Reads `n` and `e` from the DER `RSAPublicKey` (`SEQUENCE { INTEGER n, INTEGER e }`).
fn rsa_components(key: &RsaKeyPair) -> RsaPublicKeyComponents<Vec<u8>> {
    fn length(der: &[u8], at: &mut usize) -> usize {
        let first = der[*at];
        *at += 1;
        if first < 0x80 {
            return usize::from(first);
        }
        let count = usize::from(first & 0x7f);
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | usize::from(der[*at]);
            *at += 1;
        }
        len
    }
    fn integer(der: &[u8], at: &mut usize) -> Vec<u8> {
        assert_eq!(der[*at], 0x02);
        *at += 1;
        let len = length(der, at);
        let mut value = &der[*at..*at + len];
        *at += len;
        while value.len() > 1 && value[0] == 0 {
            value = &value[1..];
        }
        value.to_vec()
    }
    let der = key.public_key().as_ref();
    let mut at = 0;
    assert_eq!(der[at], 0x30);
    at += 1;
    let _ = length(der, &mut at);
    let n = integer(der, &mut at);
    let e = integer(der, &mut at);
    RsaPublicKeyComponents { n, e }
}

/// The key set of the test keys: the ES256 key `ec-1`, and with `rsa` the RS256 key `rsa-1`.
pub(crate) fn jwks(rsa: bool) -> Vec<u8> {
    let point = EC.public_key().as_ref().to_vec();
    assert_eq!(point.len(), 65);
    let mut keys = vec![format!(
        r#"{{"kty":"EC","crv":"P-256","kid":"ec-1","x":"{}","y":"{}"}}"#,
        enc(&point[1..33]),
        enc(&point[33..])
    )];
    if rsa {
        let parts = rsa_components(&RSA);
        keys.push(format!(
            r#"{{"kty":"RSA","kid":"rsa-1","n":"{}","e":"{}"}}"#,
            enc(&parts.n),
            enc(&parts.e)
        ));
    }
    format!(r#"{{"keys":[{}]}}"#, keys.join(",")).into_bytes()
}

/// How a test token is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Alg {
    Es256,
    Rs256,
}

/// The claims of a token, as raw JSON values so that a test can write odd ones.
#[derive(Clone, Debug)]
pub(crate) struct Claims(Vec<(String, String)>);

fn json_text(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                use std::fmt::Write as _;
                write!(out, "\\u{:04x}", u32::from(c)).unwrap();
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Claims {
    /// A token of a push to `refs/heads/main` of repository 74, owner 65, with no environment.
    pub(crate) fn github() -> Self {
        Self(Vec::new())
            .text("iss", GITHUB)
            .text("aud", AUDIENCE)
            .text("sub", "repo:octo/web:ref:refs/heads/main")
            .text("jti", "jti-1")
            .raw("exp", &(now_u() + 600).to_string())
            .raw("iat", &now_u().to_string())
            .text("repository_id", "74")
            .text("repository_owner_id", "65")
            .text("ref", "refs/heads/main")
            .text("event_name", "push")
            .text("run_id", "9001")
            .text("repository", "octo/web")
            .text(
                "job_workflow_ref",
                "octo/web/.github/workflows/deploy.yml@refs/heads/main",
            )
    }

    /// Issued at `at` and valid for ten minutes from then.
    pub(crate) fn issued_at(self, at: i64) -> Self {
        let at = u64::try_from(at).unwrap();
        self.raw("iat", &at.to_string())
            .raw("exp", &(at + 600).to_string())
    }

    /// Sets a claim to this text.
    pub(crate) fn text(self, name: &str, value: &str) -> Self {
        self.raw(name, &json_text(value))
    }

    /// Sets a claim to this raw JSON.
    pub(crate) fn raw(mut self, name: &str, raw: &str) -> Self {
        self.0.retain(|(k, _)| k != name);
        self.0.push((name.to_owned(), raw.to_owned()));
        self
    }

    /// Leaves a claim out.
    pub(crate) fn without(mut self, name: &str) -> Self {
        self.0.retain(|(k, _)| k != name);
        self
    }

    pub(crate) fn json(&self) -> String {
        let body: Vec<String> = self
            .0
            .iter()
            .map(|(k, v)| format!("{}:{v}", json_text(k)))
            .collect();
        format!("{{{}}}", body.join(","))
    }
}

/// A signed token.
pub(crate) fn sign(alg: Alg, claims: &Claims) -> String {
    let (name, kid) = match alg {
        Alg::Es256 => ("ES256", "ec-1"),
        Alg::Rs256 => ("RS256", "rsa-1"),
    };
    let header = format!(r#"{{"alg":"{name}","kid":"{kid}","typ":"JWT"}}"#);
    let input = format!(
        "{}.{}",
        enc(header.as_bytes()),
        enc(claims.json().as_bytes())
    );
    let rng = SystemRandom::new();
    let sig = match alg {
        Alg::Es256 => EC.sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec(),
        Alg::Rs256 => {
            let mut sig = vec![0u8; RSA.public_modulus_len()];
            RSA.sign(
                &signature::RSA_PKCS1_SHA256,
                &rng,
                input.as_bytes(),
                &mut sig,
            )
            .unwrap();
            sig
        }
    };
    format!("{input}.{}", enc(&sig))
}

/// An issuer row that verifies the test tokens: all eight claims mapped (owner, ref and trigger
/// required, the others optional), RS256 and ES256, the triggers `push` and `workflow_dispatch`,
/// the test keys pinned.
pub(crate) fn issuer_row(rsa: bool) -> IssuerRow {
    IssuerRow {
        id: id(0x66),
        name: OidcIssuerName::new("github").unwrap(),
        url: GITHUB.to_owned(),
        preset: Some(OidcPresetName::new("github-actions").unwrap()),
        enabled: true,
        audience: AUDIENCE.to_owned(),
        algorithms: 3,
        skew: 60,
        max_token_age: 900,
        max_lifetime: 86_400,
        keys: IssuerKeys::Pinned(PinnedKeys::new(&jwks(rsa))),
        claims: t::claims(&[
            (Field::Repository, true, "repository_id"),
            (Field::Owner, true, "repository_owner_id"),
            (Field::Ref, true, "ref"),
            (Field::Environment, false, "environment"),
            (Field::Pipeline, false, "run_id"),
            (Field::Step, false, "job_workflow_ref"),
            (Field::Trigger, true, "event_name"),
            (Field::DisplayName, false, "repository"),
        ]),
        triggers: t::triggers(&["push", "workflow_dispatch"]),
        created_at: 10_000,
        updated_at: 10_001,
    }
}

/// Verifies a signed token the way the server will: against the rules of the issuer row and
/// its pinned keys, at [`now_u`].
pub(crate) fn verify_with(
    issuer: &TokenIssuer,
    alg: Alg,
    claims: &Claims,
) -> Result<VerifiedToken, TokenError> {
    verify_str(issuer, &sign(alg, claims))
}

/// Verifies a token that is already signed.
pub(crate) fn verify_str(issuer: &TokenIssuer, token: &str) -> Result<VerifiedToken, TokenError> {
    verify_str_at(issuer, token, now_u())
}

/// Verifies a token that is already signed, as of the time `at`.
pub(crate) fn verify_str_at(
    issuer: &TokenIssuer,
    token: &str,
    at: u64,
) -> Result<VerifiedToken, TokenError> {
    let IssuerKeys::Pinned(pinned) = issuer.keys() else {
        panic!("a test issuer pins its keys");
    };
    let keys = KeySet::parse(pinned.as_bytes()).unwrap();
    UnverifiedToken::parse(token.as_bytes())?.verify(issuer.rules(), &keys, at)
}

/// Verifies an ES256 token against the rules of `row`.
pub(crate) fn verified(row: &IssuerRow, claims: &Claims) -> VerifiedToken {
    let issuer = TokenIssuer::from_row(row).unwrap();
    verify_with(&issuer, Alg::Es256, claims).unwrap()
}
