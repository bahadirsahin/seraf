//! What a CI job can hand to the daemon as its identity token (`seraf-oidc`).
//!
//! The first byte picks the mode (modulo 3):
//!
//! * 0: the bytes are the token text. They go to `UnverifiedToken::parse`, and if that works to
//!   `verify`.
//! * 1: the rest is HEADER 0xff PAYLOAD 0xff SIGNATURE as plain bytes. The harness encodes the
//!   three parts, joins them with dots, parses and verifies. This reaches the JSON and header
//!   checks without the fuzzer having to write base64.
//! * 2: the rest is 11 bytes of settings (the time `now`, the clock skew, the maximum token age
//!   and the maximum lifetime), then HEADER 0xff PAYLOAD as plain bytes. The harness encodes and
//!   SIGNS them with a throwaway ES256 key made once per process, so the claim checks behind the
//!   signature are reached.
//!
//! Properties: no panic; a token over `MAX_TOKEN_BYTES` is refused and one that parses is not
//! over it. In modes 0 and 1 nothing verifies: they use a key set whose private half was dropped
//! at once, so no input can have a matching signature. In mode 2, when a token verifies: the
//! issuer is the rules' issuer, `iat < exp`, the lifetime and the age are within the limits, it
//! is not expired at `now` (with the skew), the fingerprint is 16 lower-case hex digits, no
//! mapped claim is empty or over `MAX_CLAIM_VALUE_BYTES`, `sanitize_claim` gives printable ASCII
//! for every claim, a key set with another key under the same `kid` refuses the token, and
//! changing one byte of the signed part (`header.payload`) makes it fail.
//!
//! The seeds are made by `crates/serafd/tests/fuzz_seeds.rs`, which repeats the layout and the
//! rules below: change both together.
#![no_main]

use std::sync::LazyLock;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64ct::{Base64UrlUnpadded, Encoding};
use libfuzzer_sys::fuzz_target;
use seraf_oidc::{
    Algorithm, ClaimMap, Field, IssuerRules, KeySet, MAX_AGE_LIMIT_SECS, MAX_CLAIM_VALUE_BYTES,
    MAX_SKEW_SECS, MAX_TOKEN_BYTES, Presence, TokenError, UnverifiedToken, VerifiedToken,
    sanitize_claim,
};

const ISSUER: &str = "https://issuer.test";
const AUDIENCE: &str = "seraf.test";
const KID: &str = "key-1";
/// `now` in mode 2 is this plus a 16-bit number from the input.
const NOW_BASE: u64 = 1_799_999_000;
/// Bytes of settings after the mode byte in mode 2.
const SETTINGS_LEN: usize = 11;

struct Keys {
    /// The key that signs in mode 2, with its public half as a key set.
    signer: EcdsaKeyPair,
    signing_set: KeySet,
    /// Another key under the same `kid`. Its private half is dropped: nobody can sign for it.
    other_set: KeySet,
}

fn jwks_of(pair: &EcdsaKeyPair) -> KeySet {
    let point = pair.public_key().as_ref();
    assert_eq!(point.len(), 65, "unexpected public key size");
    let json = format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"{KID}","x":"{}","y":"{}"}}]}}"#,
        Base64UrlUnpadded::encode_string(&point[1..33]),
        Base64UrlUnpadded::encode_string(&point[33..]),
    );
    KeySet::parse(json.as_bytes()).expect("the harness key set must parse")
}

fn new_pair() -> EcdsaKeyPair {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("key generation");
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).expect("key load")
}

static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let signer = new_pair();
    let signing_set = jwks_of(&signer);
    let other_set = jwks_of(&new_pair());
    Keys {
        signer,
        signing_set,
        other_set,
    }
});

fn claim_map() -> ClaimMap {
    ClaimMap::new("repository_id")
        .and_then(|m| m.with(Field::Owner, "owner_id", Presence::Optional))
        .and_then(|m| m.with(Field::Ref, "ref", Presence::Optional))
        .and_then(|m| m.with(Field::Environment, "environment", Presence::Optional))
        .and_then(|m| m.with(Field::Pipeline, "pipeline", Presence::Optional))
        .and_then(|m| m.with(Field::Step, "step", Presence::Optional))
        .and_then(|m| m.with(Field::Trigger, "event_name", Presence::Optional))
        .expect("the harness claim map must be valid")
}

fn default_rules() -> IssuerRules {
    IssuerRules::new(
        ISSUER,
        AUDIENCE,
        &[Algorithm::Rs256, Algorithm::Ps256, Algorithm::Es256],
        claim_map(),
    )
    .expect("the harness rules must be valid")
}

fn enc(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn printable(text: &str) -> bool {
    text.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Parse and verify, with the properties that hold for every mode.
fn run(token: &[u8], rules: &IssuerRules, keys: &KeySet, now: u64) -> Option<VerifiedToken> {
    let parsed = UnverifiedToken::parse(token);
    if token.len() > MAX_TOKEN_BYTES {
        assert!(
            matches!(parsed, Err(TokenError::TooLarge)),
            "a token over the size limit was not refused"
        );
        return None;
    }
    parsed.ok()?.verify(rules, keys, now).ok()
}

fn check_verified(v: &VerifiedToken, rules: &IssuerRules, now: u64) {
    assert_eq!(
        v.issuer(),
        rules.issuer(),
        "the issuer is not the rules' issuer"
    );
    assert!(v.issued_at() < v.expires_at(), "iat is not before exp");
    assert!(
        v.expires_at() - v.issued_at() <= rules.max_lifetime(),
        "the lifetime is over the limit"
    );
    assert!(
        now.saturating_sub(rules.skew()) < v.expires_at(),
        "an expired token was accepted"
    );
    assert!(
        v.issued_at() <= now.saturating_add(rules.skew()),
        "a token from the future was accepted"
    );
    assert!(
        now.saturating_sub(v.issued_at()) <= rules.max_token_age(),
        "a token over the maximum age was accepted"
    );
    let fp = v.fingerprint();
    assert!(
        fp.len() == 16 && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "the fingerprint is not 16 lower-case hex digits"
    );
    assert!(v.field(Field::Repository).is_some(), "no repository");
    for field in Field::ALL {
        if let Some(value) = v.field(field) {
            assert!(
                !value.is_empty() && value.len() <= MAX_CLAIM_VALUE_BYTES,
                "a claim value is empty or too long"
            );
            assert!(
                printable(&sanitize_claim(value)),
                "sanitize left a bad character"
            );
        }
    }
    for value in [v.subject(), v.jti()].into_iter().flatten() {
        assert!(
            printable(&sanitize_claim(value)),
            "sanitize left a bad character"
        );
    }
    assert!(
        printable(&sanitize_claim(v.issuer())),
        "sanitize left a bad character"
    );
}

fn number(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

fn mode_two(body: &[u8]) {
    let Some((settings, rest)) = body.split_at_checked(SETTINGS_LEN) else {
        return;
    };
    let now = NOW_BASE + number(&settings[0..2]);
    let skew = u64::from(settings[2]) % (MAX_SKEW_SECS + 1);
    let age = 1 + number(&settings[3..7]) % MAX_AGE_LIMIT_SECS;
    let lifetime = 1 + number(&settings[7..11]) % MAX_AGE_LIMIT_SECS;
    let rules = default_rules()
        .with_time_limits(skew, age, lifetime)
        .expect("the time limits are in range by construction");

    let mut parts = rest.splitn(2, |b| *b == 0xff);
    let (Some(header), Some(payload)) = (parts.next(), parts.next()) else {
        return;
    };
    let signed = format!("{}.{}", enc(header), enc(payload));
    let signature = KEYS
        .signer
        .sign(&SystemRandom::new(), signed.as_bytes())
        .expect("signing");
    let token = format!("{signed}.{}", enc(signature.as_ref())).into_bytes();

    let Some(verified) = run(&token, &rules, &KEYS.signing_set, now) else {
        return;
    };
    check_verified(&verified, &rules, now);

    // Another key under the same kid must refuse the same token.
    assert!(
        run(&token, &rules, &KEYS.other_set, now).is_none(),
        "a token verified with a key that did not sign it"
    );
    // One changed byte of header.payload must make it fail.
    let index = (usize::from(settings[0]) * 251 + usize::from(settings[1])) % signed.len();
    let mut changed = token.clone();
    changed[index] ^= 1;
    assert!(
        run(&changed, &rules, &KEYS.signing_set, now).is_none(),
        "a token with a changed byte still verified"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, body)) = data.split_first() else {
        return;
    };
    // The key set of the first two modes has no private key anywhere.
    let rules = default_rules();
    let now = NOW_BASE + 1000;
    match mode % 3 {
        0 => {
            assert!(
                run(body, &rules, &KEYS.other_set, now).is_none(),
                "a token verified without a matching key"
            );
        }
        1 => {
            let mut parts = body.splitn(3, |b| *b == 0xff);
            let (Some(header), Some(payload), Some(signature)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return;
            };
            let token = format!("{}.{}.{}", enc(header), enc(payload), enc(signature));
            assert!(
                run(token.as_bytes(), &rules, &KEYS.other_set, now).is_none(),
                "a token verified without a matching key"
            );
        }
        _ => mode_two(body),
    }
});
