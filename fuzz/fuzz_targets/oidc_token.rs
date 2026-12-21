//! What a CI job can hand to the daemon as its identity token (`seraf-oidc`).
//!
//! The first byte picks the mode (modulo 3) and, for mode 2, the signing key (the byte divided by
//! 3, modulo 3: 0 ES256, 1 RS256, 2 PS256), so a first byte below 3 keeps its old meaning:
//!
//! * 0: the bytes are the token text. They go to `UnverifiedToken::parse`, and if that works to
//!   `verify`.
//! * 1: the rest is HEADER 0xff PAYLOAD 0xff SIGNATURE as plain bytes. The harness encodes the
//!   three parts, joins them with dots, parses and verifies. This reaches the JSON and header
//!   checks without the fuzzer having to write base64.
//! * 2: the rest is 11 bytes of settings (the time `now`, the clock skew, the maximum token age
//!   and the maximum lifetime), then HEADER 0xff PAYLOAD as plain bytes. The harness encodes and
//!   SIGNS them with a throwaway key made once per process (EC P-256 under the `kid` `key-1`, RSA
//!   2048 under `key-2`), so the claim checks behind the signature are reached. The header
//!   chooses the `kid` and the algorithm; they must fit the key for the token to verify.
//!
//! Properties: no panic; a token over `MAX_TOKEN_BYTES` is refused and one that parses is not
//! over it. In modes 0 and 1 nothing verifies: they use a key set whose private half was dropped
//! at once, so no input can have a matching signature. In mode 2, when a token verifies: the
//! issuer is the rules' issuer, `iat < exp`, the lifetime and the age are within the limits, it
//! is not expired at `now` (with the skew), the fingerprint is 16 lower-case hex digits, no
//! mapped claim is empty or over `MAX_CLAIM_VALUE_BYTES`, `sanitize_claim` gives printable ASCII
//! for every claim, a key set with other keys under the same `kid`s refuses the token, changing
//! one byte of the signed part (`header.payload`) makes it fail, and the same token under rules
//! with another audience is refused (an accepted token has exactly the audience of the rules, so
//! the other one can never be in it).
//!
//! The seeds are made by `crates/serafd/tests/fuzz_seeds.rs`, which repeats the layout and the
//! rules below: change both together.
#![no_main]

use std::sync::LazyLock;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RSA_PSS_SHA256,
    RsaEncoding, RsaKeyPair,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use libfuzzer_sys::fuzz_target;
use seraf_oidc::{
    Algorithm, ClaimMap, Field, IssuerRules, KeySet, MAX_AGE_LIMIT_SECS, MAX_CLAIM_VALUE_BYTES,
    MAX_SKEW_SECS, MAX_TOKEN_BYTES, Presence, TokenError, UnverifiedToken, VerifiedToken,
    sanitize_claim,
};

const ISSUER: &str = "https://issuer.test";
const AUDIENCE: &str = "seraf.test";
/// Never in an accepted token: that token's audience is exactly `AUDIENCE`.
const OTHER_AUDIENCE: &str = "other.test";
const KID: &str = "key-1";
const RSA_KID: &str = "key-2";
/// `now` in mode 2 is this plus a 16-bit number from the input.
const NOW_BASE: u64 = 1_799_999_000;
/// Bytes of settings after the mode byte in mode 2.
const SETTINGS_LEN: usize = 11;

struct Keys {
    /// The keys that sign in mode 2, with their public halves as one key set.
    signer: EcdsaKeyPair,
    rsa_signer: RsaKeyPair,
    signing_set: KeySet,
    /// Other keys under the same `kid`s. Their private halves are dropped: nobody can sign.
    other_set: KeySet,
}

fn ec_jwk(pair: &EcdsaKeyPair) -> String {
    let point = pair.public_key().as_ref();
    assert_eq!(point.len(), 65, "unexpected public key size");
    format!(
        r#"{{"kty":"EC","crv":"P-256","kid":"{KID}","x":"{}","y":"{}"}}"#,
        Base64UrlUnpadded::encode_string(&point[1..33]),
        Base64UrlUnpadded::encode_string(&point[33..]),
    )
}

/// Reads one DER length at the start of `bytes`: the length and the bytes after it.
fn der_len(bytes: &[u8]) -> (usize, &[u8]) {
    let (first, rest) = bytes.split_first().expect("DER length");
    if *first < 0x80 {
        return (usize::from(*first), rest);
    }
    let n = usize::from(*first & 0x7f);
    let (len, rest) = rest.split_at(n);
    (
        len.iter().fold(0, |acc, b| (acc << 8) | usize::from(*b)),
        rest,
    )
}

/// Reads one DER INTEGER at the start of `bytes`: its value and the bytes after it.
fn der_integer(bytes: &[u8]) -> (&[u8], &[u8]) {
    assert_eq!(bytes[0], 0x02, "expected a DER INTEGER");
    let (len, rest) = der_len(&bytes[1..]);
    rest.split_at(len)
}

fn rsa_jwk(pair: &RsaKeyPair) -> String {
    // The public key is a DER `RSAPublicKey`: SEQUENCE { modulus, exponent }.
    let der = pair.public_key().as_ref();
    assert_eq!(der[0], 0x30, "expected a DER SEQUENCE");
    let (_, body) = der_len(&der[1..]);
    let (n, rest) = der_integer(body);
    let (e, _) = der_integer(rest);
    let n = n.strip_prefix(&[0]).unwrap_or(n);
    format!(
        r#"{{"kty":"RSA","kid":"{RSA_KID}","n":"{}","e":"{}"}}"#,
        Base64UrlUnpadded::encode_string(n),
        Base64UrlUnpadded::encode_string(e),
    )
}

fn key_set(ec: &EcdsaKeyPair, rsa: &RsaKeyPair) -> KeySet {
    let json = format!(r#"{{"keys":[{},{}]}}"#, ec_jwk(ec), rsa_jwk(rsa));
    KeySet::parse(json.as_bytes()).expect("the harness key set must parse")
}

fn new_pair() -> EcdsaKeyPair {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("key generation");
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).expect("key load")
}

fn new_rsa() -> RsaKeyPair {
    RsaKeyPair::generate(KeySize::Rsa2048).expect("RSA key generation")
}

static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let signer = new_pair();
    let rsa_signer = new_rsa();
    let signing_set = key_set(&signer, &rsa_signer);
    let other_set = key_set(&new_pair(), &new_rsa());
    Keys {
        signer,
        rsa_signer,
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
    rules_for(AUDIENCE)
}

fn rules_for(audience: &str) -> IssuerRules {
    IssuerRules::new(
        ISSUER,
        audience,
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

/// Signs `signed` (`header.payload`) with the key `variant` names and returns the signature.
fn sign(variant: u8, signed: &[u8]) -> Vec<u8> {
    let rng = SystemRandom::new();
    let rsa = |padding: &'static dyn RsaEncoding| {
        let mut signature = vec![0; KEYS.rsa_signer.public_modulus_len()];
        KEYS.rsa_signer
            .sign(padding, &rng, signed, &mut signature)
            .expect("RSA signing");
        signature
    };
    match variant % 3 {
        0 => KEYS
            .signer
            .sign(&rng, signed)
            .expect("signing")
            .as_ref()
            .to_vec(),
        1 => rsa(&RSA_PKCS1_SHA256),
        _ => rsa(&RSA_PSS_SHA256),
    }
}

fn mode_two(variant: u8, body: &[u8]) {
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
    let signature = sign(variant, signed.as_bytes());
    let token = format!("{signed}.{}", enc(&signature)).into_bytes();

    let Some(verified) = run(&token, &rules, &KEYS.signing_set, now) else {
        return;
    };
    check_verified(&verified, &rules, now);

    // Another key under the same kid must refuse the same token.
    assert!(
        run(&token, &rules, &KEYS.other_set, now).is_none(),
        "a token verified with a key that did not sign it"
    );
    // The same token for another audience must be refused.
    let other_rules = rules_for(OTHER_AUDIENCE)
        .with_time_limits(skew, age, lifetime)
        .expect("the time limits are in range by construction");
    assert!(
        run(&token, &other_rules, &KEYS.signing_set, now).is_none(),
        "a token verified for an audience that is not its own"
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
    let Some((first, body)) = data.split_first() else {
        return;
    };
    // The key set of the first two modes has no private key anywhere.
    let rules = default_rules();
    let now = NOW_BASE + 1000;
    match first % 3 {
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
        _ => mode_two(first / 3, body),
    }
});
