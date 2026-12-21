//! Integration-style tests: keys are generated at test time, nothing is committed.

#![allow(clippy::many_single_char_names, clippy::similar_names)]

use std::fmt::Write as _;
use std::sync::LazyLock;

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    RsaKeyPair, RsaPublicKeyComponents,
};
use proptest::prelude::*;

use crate::*;

const NOW: u64 = 1_800_000_000;
const ISSUER: &str = "https://issuer.test";
const AUDIENCE: &str = "seraf.test";

// ---------------------------------------------------------------- fixtures

static RSA_A: LazyLock<RsaKeyPair> =
    LazyLock::new(|| RsaKeyPair::generate(KeySize::Rsa2048).unwrap());
static RSA_B: LazyLock<RsaKeyPair> =
    LazyLock::new(|| RsaKeyPair::generate(KeySize::Rsa2048).unwrap());
static EC_PKCS8: LazyLock<Vec<u8>> = LazyLock::new(|| {
    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
        .unwrap()
        .as_ref()
        .to_vec()
});
static EC_A: LazyLock<EcdsaKeyPair> = LazyLock::new(|| {
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &EC_PKCS8).unwrap()
});
static KEYS: LazyLock<KeySet> = LazyLock::new(|| {
    KeySet::parse(&jwks(&[
        rsa_jwk("rsa-a", &RSA_A, ""),
        rsa_jwk("rsa-b", &RSA_B, ""),
        ec_jwk("ec-a", ""),
    ]))
    .unwrap()
});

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

fn enc(bytes: &[u8]) -> String {
    crate::b64::encode(bytes)
}

fn rsa_jwk(kid: &str, key: &RsaKeyPair, extra: &str) -> String {
    let parts = rsa_components(key);
    format!(
        r#"{{"kty":"RSA","kid":"{kid}","n":"{}","e":"{}"{extra}}}"#,
        enc(&parts.n),
        enc(&parts.e)
    )
}

fn ec_jwk(kid: &str, extra: &str) -> String {
    let point = EC_A.public_key().as_ref().to_vec();
    assert_eq!(point.len(), 65);
    format!(
        r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","x":"{}","y":"{}"{extra}}}"#,
        enc(&point[1..33]),
        enc(&point[33..])
    )
}

fn jwks(keys: &[String]) -> Vec<u8> {
    format!(r#"{{"keys":[{}]}}"#, keys.join(",")).into_bytes()
}

fn claim_map() -> ClaimMap {
    ClaimMap::new("repository_id")
        .unwrap()
        .with(Field::Owner, "owner_id", Presence::Optional)
        .unwrap()
        .with(Field::Ref, "ref", Presence::Required)
        .unwrap()
        .with(Field::Environment, "environment", Presence::Optional)
        .unwrap()
        .with(Field::Trigger, "event_name", Presence::Optional)
        .unwrap()
}

fn rules() -> IssuerRules {
    IssuerRules::new(
        ISSUER,
        AUDIENCE,
        &[Algorithm::Rs256, Algorithm::Ps256, Algorithm::Es256],
        claim_map(),
    )
    .unwrap()
}

/// Claims as raw JSON member values, so tests can write odd ones.
#[derive(Clone)]
struct Claims(Vec<(String, String)>);

impl Claims {
    fn base() -> Claims {
        let mut c = Claims(Vec::new());
        c = c
            .set("iss", &format!("\"{ISSUER}\""))
            .set("aud", &format!("\"{AUDIENCE}\""))
            .set("sub", "\"job-subject\"")
            .set("jti", "\"jti-1\"")
            .set("exp", &(NOW + 600).to_string())
            .set("iat", &NOW.to_string())
            .set("repository_id", "\"repo-1\"")
            .set("owner_id", "\"owner-1\"")
            .set("ref", "\"refs/heads/main\"")
            .set("event_name", "\"push\"");
        c
    }

    fn set(mut self, name: &str, raw: &str) -> Claims {
        self.0.retain(|(k, _)| k != name);
        self.0.push((name.to_owned(), raw.to_owned()));
        self
    }

    fn del(mut self, name: &str) -> Claims {
        self.0.retain(|(k, _)| k != name);
        self
    }

    fn json(&self) -> String {
        let body: Vec<String> = self.0.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        format!("{{{}}}", body.join(","))
    }
}

fn header(alg: &str, kid: &str) -> String {
    format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"JWT"}}"#)
}

enum Signer<'a> {
    Rs256(&'a RsaKeyPair),
    Ps256(&'a RsaKeyPair),
    Es256,
    Es256Der,
    Raw(Vec<u8>),
}

fn sign(input: &[u8], signer: &Signer<'_>) -> Vec<u8> {
    let rng = SystemRandom::new();
    match signer {
        Signer::Rs256(k) => {
            let mut sig = vec![0u8; k.public_modulus_len()];
            k.sign(&signature::RSA_PKCS1_SHA256, &rng, input, &mut sig)
                .unwrap();
            sig
        }
        Signer::Ps256(k) => {
            let mut sig = vec![0u8; k.public_modulus_len()];
            k.sign(&signature::RSA_PSS_SHA256, &rng, input, &mut sig)
                .unwrap();
            sig
        }
        Signer::Es256 => EC_A.sign(&rng, input).unwrap().as_ref().to_vec(),
        Signer::Es256Der => {
            let der = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &EC_PKCS8).unwrap();
            der.sign(&rng, input).unwrap().as_ref().to_vec()
        }
        Signer::Raw(bytes) => bytes.clone(),
    }
}

fn make(header: &str, payload: &str, signer: &Signer<'_>) -> String {
    let input = format!("{}.{}", enc(header.as_bytes()), enc(payload.as_bytes()));
    let sig = sign(input.as_bytes(), signer);
    format!("{input}.{}", enc(&sig))
}

fn rs_token(claims: &Claims) -> String {
    make(
        &header("RS256", "rsa-a"),
        &claims.json(),
        &Signer::Rs256(&RSA_A),
    )
}

fn check(token: &str, now: u64) -> Result<VerifiedToken, TokenError> {
    check_with(token, &rules(), now)
}

fn check_with(token: &str, rules: &IssuerRules, now: u64) -> Result<VerifiedToken, TokenError> {
    UnverifiedToken::parse(token.as_bytes())?.verify(rules, &KEYS, now)
}

fn check_claims(claims: &Claims, now: u64) -> Result<VerifiedToken, TokenError> {
    check(&rs_token(claims), now)
}

fn parse_err(token: &str) -> TokenError {
    UnverifiedToken::parse(token.as_bytes()).unwrap_err()
}

/// Splits a token and rebuilds it from decoded, modified parts.
fn parts(token: &str) -> [String; 3] {
    let v: Vec<&str> = token.split('.').collect();
    [v[0].to_owned(), v[1].to_owned(), v[2].to_owned()]
}

// ---------------------------------------------------------------- the good path

#[test]
fn accepts_each_algorithm_and_returns_the_claims() {
    let c = Claims::base();
    let tokens = [
        make(&header("RS256", "rsa-a"), &c.json(), &Signer::Rs256(&RSA_A)),
        make(&header("PS256", "rsa-a"), &c.json(), &Signer::Ps256(&RSA_A)),
        make(&header("ES256", "ec-a"), &c.json(), &Signer::Es256),
    ];
    for token in &tokens {
        let t = check(token, NOW).unwrap();
        assert_eq!(t.issuer(), ISSUER);
        assert_eq!(t.repository(), "repo-1");
        assert_eq!(t.owner(), Some("owner-1"));
        assert_eq!(t.git_ref(), Some("refs/heads/main"));
        assert_eq!(t.environment(), None);
        assert_eq!(t.pipeline(), None);
        assert_eq!(t.step(), None);
        assert_eq!(t.trigger(), Some("push"));
        assert_eq!(t.field(Field::Repository), Some("repo-1"));
        assert_eq!(t.subject(), Some("job-subject"));
        assert_eq!(t.jti(), Some("jti-1"));
        assert_eq!(t.expires_at(), NOW + 600);
        assert_eq!(t.issued_at(), NOW);
    }
}

#[test]
fn parse_exposes_only_issuer_and_key_id() {
    let token = rs_token(&Claims::base());
    let u = UnverifiedToken::parse(token.as_bytes()).unwrap();
    assert_eq!(u.issuer(), ISSUER);
    assert_eq!(u.key_id(), "rsa-a");
}

#[test]
fn claim_for_display_shows_text_claims_safely_and_nothing_else() {
    let token = rs_token(
        &Claims::base()
            .set("hostile", "\"a\\u001b[31m\\nb\\\\ \\u202e$(x)\"")
            .set("long", &format!("\"{}\"", "x".repeat(5000)))
            .set("number", "12345")
            .set("list", "[\"a\"]")
            .set("object", "{\"a\":\"b\"}")
            .set("nothing", "null")
            .set("flag", "true"),
    );
    let u = UnverifiedToken::parse(token.as_bytes()).unwrap();
    assert_eq!(
        u.claim_for_display("ref").as_deref(),
        Some("refs/heads/main")
    );
    assert_eq!(u.claim_for_display("iss").as_deref(), Some(ISSUER));
    let hostile = u.claim_for_display("hostile").unwrap();
    assert!(hostile.is_ascii() && !hostile.chars().any(char::is_control));
    assert!(hostile.contains("\\u{1b}") && hostile.contains("\\u{a}"));
    assert!(hostile.contains("\\u{202e}") && hostile.contains("$(x)"));
    let long = u.claim_for_display("long").unwrap();
    assert!(long.ends_with(CUT_MARK) && long.chars().count() <= MAX_DISPLAY_CHARS + CUT_MARK.len());
    for name in [
        "number", "list", "object", "nothing", "flag", "missing", "exp", "",
    ] {
        assert_eq!(u.claim_for_display(name), None, "{name}");
    }
    // Only top-level names: a name inside an object is not reachable.
    assert_eq!(u.claim_for_display("a"), None);
}

#[test]
fn verify_can_be_repeated_on_one_parsed_token() {
    let token = rs_token(&Claims::base());
    let u = UnverifiedToken::parse(token.as_bytes()).unwrap();
    let empty_keys = KeySet::parse(&jwks(&[rsa_jwk("other", &RSA_B, "")])).unwrap();
    assert_eq!(
        u.verify(&rules(), &empty_keys, NOW).unwrap_err().class(),
        ErrorClass::UnknownKey
    );
    assert!(u.verify(&rules(), &KEYS, NOW).is_ok());
}

#[test]
fn fingerprint_is_the_first_eight_bytes_of_sha256_of_the_signed_part() {
    let token = rs_token(&Claims::base());
    let t = check(&token, NOW).unwrap();
    let (signed, _) = token.rsplit_once('.').unwrap();
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, signed.as_bytes());
    let expected = hash.as_ref()[..8].iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").unwrap();
        out
    });
    assert_eq!(t.fingerprint(), expected);
    assert_eq!(t.fingerprint().len(), 16);
}

#[test]
fn a_second_valid_signature_does_not_change_the_fingerprint() {
    // ES256 signatures are randomized, so the same token can be signed twice.
    let one = make(
        &header("ES256", "ec-a"),
        &Claims::base().json(),
        &Signer::Es256,
    );
    let two = make(
        &header("ES256", "ec-a"),
        &Claims::base().json(),
        &Signer::Es256,
    );
    assert_ne!(one, two);
    assert_eq!(
        check(&one, NOW).unwrap().fingerprint(),
        check(&two, NOW).unwrap().fingerprint()
    );
}

/// Signatures made once with `openssl`, so that this crate is also checked against another
/// implementation. The private keys were thrown away.
#[test]
fn verifies_signatures_of_another_implementation() {
    const MESSAGE: &[u8] = b"seraf-oidc known answer";
    const N: &str = "a3767098bf5307a1d490990bed68b323d73fa3c17ef8177db3b76ae21813449f2a3c153261ddfee5\
        d532da2e890f8250b8c066ce8cfbb48f1acf43679503386c4034b7235b6047e3e3597a786c578ced\
        9d4f4f472c6b836511dde3ec43314edb80de3ba6248db416d68cd078ede80e6bda1711f5a72d178f\
        7e37f67992618ce619634ab0cc79aef2717b9ef2246109153612b1ae5ec49ff0341ee565f3df9cf2\
        02f233ba3e44c12e24055119fea7564caf10f18089b96dab5ff3e964cf4a46b287b195f87e0a2ef8\
        2a54e77e63c847d2338dbb1339cbe78cacba8d1be93ac7ecc1810b15275aa9ebcb65c105e19595b8\
        54b40726b732227be62b35b2e5f9ed13";
    const RS256: &str = "86a7e9aeffc82c48db1fd01dcb20c3125e278ae5b2e4e002e2c6b6c73e471be890bb842391cc5761\
        fe49ea12a8ee70396582d8142de5e00a8e34c36b9f981009e8f909578967c7c68c97fd16bfbf8f27\
        13ba229d77e64125d6726ca1f94e64d669701e7c90171a9246e09f054204ca83caf63fdb7c0e2a42\
        083c9443bcb65ff3c1ef801e5664e6560e477c34fa61f47842870466fe1da5f5126933ae422c90af\
        962c4adcbc8b18bc0aaba87fd990cdb06dea91e6afb5c06d26de1b1865b3f14bcd830ab701c31a46\
        4e83100dfbe56256171e45307de17490369ea695b491cbf0e70640324b5039a6b0d9c1a0f2260333\
        74486ca9ea533915bc09c86da4cb3d51";
    const PS256: &str = "52cc44fb4e7f369bb6ed67cd0ee0957df9f8cfeb5ae5a31d48db194e6549fac3097c1a34fe1b5b3a\
        6de5fae71882c5c1c3fa0e6760c3080a87989db0fb56cef294a459ed65b1885b0628f36703b3c1e0\
        9f173d1713bc41e22cafb7c2019f00436d64a50bc9270bec5d7764f0f17d38e05f904299fc598f6d\
        4da8f46a928072f469e1431829e970a39607056ccd27788495eb29abd1992a557ee1ee46410e9010\
        1cba24ce35638ba2b04f914262b43f9ba0976c83c0a6dac8e01c3321d916044fcbc757b5a76a7c21\
        7e9fd0d8f774550aef6302cfd5f69471de78b73f43e578fb28644a17c3a174ea78a11a95fc7739c1\
        e12fb1132ddb38694d5799003723e5e8";
    const X: &str = "d51b18a3b9e4ec8e85933fd7dbd037c82946f68a049b970d5cb88269333b574a";
    const Y: &str = "3170d349a9aee6e12ec41cfd6ed419f8fcc33e70a2d492791546e56ba955582a";
    const ES256: &str = "f3b8c40ff6404c23ab4007a7888d0a0237a5f5821c8b2fcea0288517e0693cbb5d1625394bd27c50\
        fadf0f0774bf8e9e00ebbf360e4bb343fa4b06fed750efbb";
    let bytes = |hex: &str| -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    };
    let (n, x, y) = (enc(&bytes(N)), enc(&bytes(X)), enc(&bytes(Y)));
    let set = KeySet::parse(&jwks(&[
        format!(r#"{{"kty":"RSA","kid":"r","n":"{n}","e":"AQAB"}}"#),
        format!(r#"{{"kty":"EC","crv":"P-256","kid":"e","x":"{x}","y":"{y}"}}"#),
    ]))
    .unwrap();
    for (kid, alg, signature) in [
        ("r", Algorithm::Rs256, RS256),
        ("r", Algorithm::Ps256, PS256),
        ("e", Algorithm::Es256, ES256),
    ] {
        let signature = bytes(signature);
        assert_eq!(set.verify(kid, alg, MESSAGE, &signature), Ok(()), "{alg:?}");
        assert_eq!(
            set.verify(kid, alg, b"another message", &signature),
            Err(TokenError::BadSignature),
            "{alg:?}"
        );
    }
}

/// Showing a claim and matching it are separate: a policy compares the exact value.
#[test]
fn claim_values_are_returned_exactly_and_only_escaped_for_display() {
    let git_ref = "refs/heads/i\u{15f}-\u{e7}\u{f6}z\u{fc}m";
    let escaped = r"refs/heads/i\u015f-\u00e7\u00f6z\u00fcm";
    // Written as UTF-8 and as JSON escapes: the same value.
    for raw in [git_ref, escaped] {
        let token = check_claims(&Claims::base().set("ref", &format!("\"{raw}\"")), NOW).unwrap();
        assert_eq!(token.git_ref(), Some(git_ref));
        assert_eq!(
            sanitize_claim(token.git_ref().unwrap()),
            r"refs/heads/i\u{15f}-\u{e7}\u{f6}z\u{fc}m"
        );
    }
    // The same letter written as two characters is another value, so no policy for the first
    // one matches it.
    let token = check_claims(
        &Claims::base().set("ref", "\"refs/heads/is\u{327}-\u{e7}\u{f6}z\u{fc}m\""),
        NOW,
    )
    .unwrap();
    assert_ne!(token.git_ref(), Some(git_ref));
}

#[test]
fn debug_output_shows_no_token_signature_or_claims() {
    let token = rs_token(&Claims::base());
    let [h, p, s] = parts(&token);
    let u = UnverifiedToken::parse(token.as_bytes()).unwrap();
    let v = u.verify(&rules(), &KEYS, NOW).unwrap();
    let shown = format!("{u:?} {v:?} {:?} {:?}", *KEYS, rules().claim_map());
    for (number, hidden) in [
        &h,
        &p,
        &s,
        "repo-1",
        "owner-1",
        "job-subject",
        "jti-1",
        "refs/heads/main",
        "rsa-a",
    ]
    .into_iter()
    .enumerate()
    {
        // The message gives the position only, never the value.
        assert!(!shown.contains(hidden), "Debug shows value {number}");
    }
    assert!(!format!("{:?}", TokenError::InvalidClaim(Field::Ref)).contains("main"));
}

#[test]
fn subject_and_jti_are_none_unless_strings() {
    let c = Claims::base().set("sub", "5").set("jti", "[1]");
    let t = check_claims(&c, NOW).unwrap();
    assert_eq!(t.subject(), None);
    assert_eq!(t.jti(), None);
    let t = check_claims(&Claims::base().del("sub").del("jti"), NOW).unwrap();
    assert_eq!((t.subject(), t.jti()), (None, None));
}

// ---------------------------------------------------------------- shape and size

fn filler_token(total: usize) -> Option<String> {
    for sig in ["AAAA", "AAA", "AA"] {
        for pad in 0..8000usize {
            let payload = format!(r#"{{"iss":"{ISSUER}","pad":"{}"}}"#, "x".repeat(pad));
            let token = format!(
                "{}.{}.{sig}",
                enc(header("RS256", "rsa-a").as_bytes()),
                enc(payload.as_bytes())
            );
            if token.len() == total {
                return Some(token);
            }
            if token.len() > total {
                break;
            }
        }
    }
    None
}

#[test]
fn size_limit_is_exactly_eight_kib_and_checked_first() {
    let at_limit = filler_token(MAX_TOKEN_BYTES).unwrap();
    assert_eq!(at_limit.len(), 8192);
    assert!(UnverifiedToken::parse(at_limit.as_bytes()).is_ok());
    let over = filler_token(MAX_TOKEN_BYTES + 1).unwrap();
    assert_eq!(parse_err(&over), TokenError::TooLarge);
    // Garbage that is also malformed reports the size first.
    assert_eq!(
        UnverifiedToken::parse(&vec![0xff; MAX_TOKEN_BYTES + 1]).unwrap_err(),
        TokenError::TooLarge
    );
}

#[test]
fn needs_exactly_three_non_empty_parts() {
    let token = rs_token(&Claims::base());
    let [h, p, s] = parts(&token);
    for bad in [
        String::new(),
        ".".into(),
        "..".into(),
        format!("{h}.{p}"),
        format!("{h}.{p}."),
        format!("{h}..{s}"),
        format!(".{p}.{s}"),
        format!("{h}.{p}.{s}.{s}"),
        format!("{h}.{p}.{s}."),
        h.clone(),
    ] {
        assert_eq!(parse_err(&bad), TokenError::BadStructure, "{bad:.30}");
    }
}

#[test]
fn refuses_non_canonical_and_padded_base64() {
    let token = rs_token(&Claims::base());
    let [h, p, s] = parts(&token);
    // Same bytes, different spare bits in the last character of the signature.
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = *s.as_bytes().last().unwrap();
    let idx = alphabet.iter().position(|c| *c == last).unwrap();
    let tweaked = alphabet[idx ^ 1] as char;
    let non_canonical = format!("{h}.{p}.{}{tweaked}", &s[..s.len() - 1]);
    assert_eq!(parse_err(&non_canonical), TokenError::BadEncoding);
    // The same trick on the payload and the header.
    let es = make(
        &header("ES256", "ec-a"),
        &Claims::base().json(),
        &Signer::Es256,
    );
    let [h2, p2, s2] = parts(&es);
    for variant in [
        format!("{h2}=.{p2}.{s2}"),
        format!("{h2}.{p2}=.{s2}"),
        format!("{h2}.{p2}.{s2}=="),
        format!("{h2}.{p2} .{s2}"),
        format!("{h2}.{p2}.{}+", &s2[..s2.len() - 1]),
        format!("{h2}.{p2}.{}/", &s2[..s2.len() - 1]),
        format!("{h2}.{p2}.\n{s2}"),
    ] {
        assert_eq!(parse_err(&variant), TokenError::BadEncoding);
    }
    // A single leftover character cannot be valid base64.
    assert_eq!(parse_err(&format!("{h}.{p}.A")), TokenError::BadEncoding);
}

fn raw_token(header: &str, payload: &str) -> String {
    format!(
        "{}.{}.AAAA",
        enc(header.as_bytes()),
        enc(payload.as_bytes())
    )
}

#[test]
fn header_and_payload_must_be_json_objects() {
    let h = header("RS256", "rsa-a");
    let p = Claims::base().json();
    for bad in [
        "[]",
        "\"x\"",
        "5",
        "null",
        "true",
        "{",
        "{} {}",
        "{\"a\":1}x",
    ] {
        assert!(
            matches!(parse_err(&raw_token(bad, &p)), TokenError::BadJson),
            "header {bad}"
        );
        assert!(
            matches!(parse_err(&raw_token(&h, bad)), TokenError::BadJson),
            "payload {bad}"
        );
    }
}

#[test]
fn refuses_invalid_utf8() {
    let h = header("RS256", "rsa-a");
    let mut payload = format!(r#"{{"iss":"{ISSUER}","x":"a"}}"#).into_bytes();
    let at = payload.iter().position(|b| *b == b'a').unwrap();
    payload[at] = 0xff;
    let token = format!("{}.{}.AAAA", enc(h.as_bytes()), enc(&payload));
    assert_eq!(parse_err(&token), TokenError::BadJson);
    let mut header_bytes = h.into_bytes();
    let at = header_bytes.iter().position(|b| *b == b'J').unwrap();
    header_bytes[at] = 0xc3;
    let token = format!(
        "{}.{}.AAAA",
        enc(&header_bytes),
        enc(Claims::base().json().as_bytes())
    );
    assert_eq!(parse_err(&token), TokenError::BadJson);
}

#[test]
fn refuses_duplicate_keys_in_header_and_payload() {
    let p = Claims::base().json();
    let h = header("RS256", "rsa-a");
    let dup_payloads = [
        format!(r#"{{"iss":"{ISSUER}","iss":"{ISSUER}"}}"#),
        // An escaped spelling of the same name, with a different value.
        format!(r#"{{"iss":"{ISSUER}","\u0069ss":"https://evil.test"}}"#),
        format!(r#"{{"i\u0073s":"{ISSUER}","iss":"https://evil.test"}}"#),
        format!(r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","aud":"other"}}"#),
        format!(r#"{{"iss":"{ISSUER}","\u0061ud":"{AUDIENCE}","aud":"other"}}"#),
        format!(r#"{{"iss":"{ISSUER}","nested":{{"x":1,"x":2}}}}"#),
        format!(r#"{{"iss":"{ISSUER}","list":[{{"x":1,"\u0078":2}}]}}"#),
    ];
    for payload in &dup_payloads {
        assert_eq!(
            parse_err(&raw_token(&h, payload)),
            TokenError::DuplicateMember,
            "{payload}"
        );
    }
    let dup_headers = [
        r#"{"alg":"RS256","alg":"none","kid":"rsa-a"}"#,
        r#"{"alg":"none","\u0061lg":"RS256","kid":"rsa-a"}"#,
        r#"{"alg":"RS256","kid":"rsa-a","kid":"rsa-b"}"#,
        r#"{"alg":"RS256","kid":"rsa-a","k\u0069d":"rsa-a"}"#,
    ];
    for header in dup_headers {
        assert_eq!(
            parse_err(&raw_token(header, &p)),
            TokenError::DuplicateMember,
            "{header}"
        );
    }
}

fn nest(levels: usize) -> String {
    if levels == 1 {
        "{}".to_owned()
    } else {
        format!(r#"{{"a":{}}}"#, nest(levels - 1))
    }
}

#[test]
fn depth_and_member_limits() {
    let h = header("RS256", "rsa-a");
    let with = |extra: &str| format!(r#"{{"iss":"{ISSUER}","x":{extra}}}"#);
    // The payload object is level 1, so `x` may hold 7 nested levels.
    assert!(UnverifiedToken::parse(raw_token(&h, &with(&nest(7))).as_bytes()).is_ok());
    assert_eq!(
        parse_err(&raw_token(&h, &with(&nest(8)))),
        TokenError::JsonLimit
    );
    assert_eq!(
        parse_err(&raw_token(&h, &with(&"[".repeat(5000)))),
        TokenError::JsonLimit
    );
    let array = |n: usize| format!("[{}]", vec!["0"; n].join(","));
    assert!(UnverifiedToken::parse(raw_token(&h, &with(&array(64))).as_bytes()).is_ok());
    assert_eq!(
        parse_err(&raw_token(&h, &with(&array(65)))),
        TokenError::JsonLimit
    );
    let members = |n: usize| {
        let body: Vec<String> = (0..n).map(|i| format!(r#""m{i}":0"#)).collect();
        format!(r#"{{"iss":"{ISSUER}",{}}}"#, body.join(","))
    };
    assert!(UnverifiedToken::parse(raw_token(&h, &members(63)).as_bytes()).is_ok());
    assert_eq!(
        parse_err(&raw_token(&h, &members(64))),
        TokenError::JsonLimit
    );
}

// ---------------------------------------------------------------- header rules

#[test]
fn refuses_forbidden_header_fields_with_any_value() {
    let p = Claims::base().json();
    for field in ["jku", "x5u", "jwk", "x5c", "crit", "b64", "zip", "enc"] {
        for value in ["\"x\"", "true", "null", "{}", "[]", "false"] {
            let h = format!(r#"{{"alg":"RS256","kid":"rsa-a","{field}":{value}}}"#);
            assert_eq!(
                parse_err(&raw_token(&h, &p)),
                TokenError::ForbiddenHeader,
                "{field}"
            );
        }
    }
    // `typ` is ignored, whatever it says.
    for typ in ["\"JWT\"", "\"at+jwt\"", "5", "null"] {
        let h = format!(r#"{{"alg":"RS256","kid":"rsa-a","typ":{typ}}}"#);
        assert!(
            UnverifiedToken::parse(raw_token(&h, &p).as_bytes()).is_ok(),
            "{typ}"
        );
    }
}

#[test]
fn kid_is_required_and_bounded() {
    let p = Claims::base().json();
    let long = "k".repeat(257);
    let ok_long = "k".repeat(256);
    for bad in [
        r#"{"alg":"RS256"}"#.to_owned(),
        r#"{"alg":"RS256","kid":""}"#.to_owned(),
        r#"{"alg":"RS256","kid":5}"#.to_owned(),
        r#"{"alg":"RS256","kid":null}"#.to_owned(),
        r#"{"alg":"RS256","kid":["a"]}"#.to_owned(),
        format!(r#"{{"alg":"RS256","kid":"{long}"}}"#),
    ] {
        assert_eq!(
            parse_err(&raw_token(&bad, &p)),
            TokenError::BadKeyId,
            "{bad:.40}"
        );
    }
    let h = format!(r#"{{"alg":"RS256","kid":"{ok_long}"}}"#);
    assert_eq!(
        UnverifiedToken::parse(raw_token(&h, &p).as_bytes())
            .unwrap()
            .key_id(),
        ok_long
    );
    // Bytes, not characters.
    let wide = "\u{e9}".repeat(129);
    let h = format!(r#"{{"alg":"RS256","kid":"{wide}"}}"#);
    assert_eq!(parse_err(&raw_token(&h, &p)), TokenError::BadKeyId);
}

#[test]
fn only_exact_known_algorithms_parse() {
    let p = Claims::base().json();
    for alg in [
        "\"none\"",
        "\"None\"",
        "\"NONE\"",
        "\"HS256\"",
        "\"HS384\"",
        "\"HS512\"",
        "\"rs256\"",
        "\"Rs256\"",
        "\"es256\"",
        "\"ps256\"",
        "\"RS384\"",
        "\"RS512\"",
        "\"ES384\"",
        "\"ES512\"",
        "\"PS384\"",
        "\"EdDSA\"",
        "\"\"",
        "\"RS256 \"",
        "\" RS256\"",
        "5",
        "null",
        "[\"RS256\"]",
    ] {
        let h = format!(r#"{{"alg":{alg},"kid":"rsa-a"}}"#);
        assert_eq!(
            parse_err(&raw_token(&h, &p)),
            TokenError::UnsupportedAlgorithm,
            "{alg}"
        );
    }
    let h = r#"{"kid":"rsa-a"}"#;
    assert_eq!(
        parse_err(&raw_token(h, &p)),
        TokenError::UnsupportedAlgorithm
    );
}

#[test]
fn issuer_claim_is_required_for_parsing() {
    let h = header("RS256", "rsa-a");
    for payload in [
        "{}",
        r#"{"iss":5}"#,
        r#"{"iss":""}"#,
        r#"{"iss":null}"#,
        r#"{"iss":["a"]}"#,
    ] {
        assert_eq!(
            parse_err(&raw_token(&h, payload)),
            TokenError::BadIssuer,
            "{payload}"
        );
    }
}

// ---------------------------------------------------------------- issuer, algorithm, key

#[test]
fn issuer_must_match_exactly() {
    for other in [
        "https://issuer.test/",
        "HTTPS://issuer.test",
        "https://issuer.test ",
        "https://issuer.tes",
        "https://issuer.test.evil",
    ] {
        let r = IssuerRules::new(other, AUDIENCE, &[Algorithm::Rs256], claim_map()).unwrap();
        let token = rs_token(&Claims::base());
        assert_eq!(
            check_with(&token, &r, NOW).unwrap_err(),
            TokenError::IssuerMismatch,
            "{other}"
        );
    }
}

#[test]
fn algorithm_must_be_in_the_issuers_allow_list() {
    let only_rs = IssuerRules::new(ISSUER, AUDIENCE, &[Algorithm::Rs256], claim_map()).unwrap();
    let c = Claims::base().json();
    let ps = make(&header("PS256", "rsa-a"), &c, &Signer::Ps256(&RSA_A));
    assert_eq!(
        check_with(&ps, &only_rs, NOW).unwrap_err(),
        TokenError::AlgorithmNotAllowed
    );
    let es = make(&header("ES256", "ec-a"), &c, &Signer::Es256);
    assert_eq!(
        check_with(&es, &only_rs, NOW).unwrap_err(),
        TokenError::AlgorithmNotAllowed
    );
    let only_es = IssuerRules::new(ISSUER, AUDIENCE, &[Algorithm::Es256], claim_map()).unwrap();
    assert!(check_with(&es, &only_es, NOW).is_ok());
    assert_eq!(
        check_with(&rs_token(&Claims::base()), &only_es, NOW).unwrap_err(),
        TokenError::AlgorithmNotAllowed
    );
}

#[test]
fn hmac_with_the_public_key_as_secret_is_refused() {
    // The classic confusion: HS256 signed with the RSA public key material.
    let c = Claims::base().json();
    let public_der = RSA_A.public_key().as_ref().to_vec();
    let parts = rsa_components(&RSA_A);
    for secret in [public_der, parts.n] {
        let h = header("HS256", "rsa-a");
        let input = format!("{}.{}", enc(h.as_bytes()), enc(c.as_bytes()));
        let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
        let tag = hmac::sign(&key, input.as_bytes());
        let token = format!("{input}.{}", enc(tag.as_ref()));
        assert_eq!(parse_err(&token), TokenError::UnsupportedAlgorithm);
    }
}

#[test]
fn none_algorithm_is_refused() {
    let c = Claims::base().json();
    let h = header("none", "rsa-a");
    let with_sig = format!("{}.{}.AAAA", enc(h.as_bytes()), enc(c.as_bytes()));
    assert_eq!(parse_err(&with_sig), TokenError::UnsupportedAlgorithm);
    let without_sig = format!("{}.{}.", enc(h.as_bytes()), enc(c.as_bytes()));
    assert_eq!(parse_err(&without_sig), TokenError::BadStructure);
}

#[test]
fn key_type_must_match_the_algorithm() {
    let c = Claims::base().json();
    // ES256 token that names an RSA key.
    let es_on_rsa = make(&header("ES256", "rsa-a"), &c, &Signer::Es256);
    assert_eq!(check(&es_on_rsa, NOW).unwrap_err(), TokenError::KeyMismatch);
    // RS256 and PS256 tokens that name an EC key.
    let rs_on_ec = make(&header("RS256", "ec-a"), &c, &Signer::Rs256(&RSA_A));
    assert_eq!(check(&rs_on_ec, NOW).unwrap_err(), TokenError::KeyMismatch);
    let ps_on_ec = make(&header("PS256", "ec-a"), &c, &Signer::Ps256(&RSA_A));
    assert_eq!(check(&ps_on_ec, NOW).unwrap_err(), TokenError::KeyMismatch);
}

#[test]
fn rsa_signature_scheme_must_match_the_algorithm() {
    let c = Claims::base().json();
    let pss_signed_as_rs = make(&header("RS256", "rsa-a"), &c, &Signer::Ps256(&RSA_A));
    assert_eq!(
        check(&pss_signed_as_rs, NOW).unwrap_err(),
        TokenError::BadSignature
    );
    let pkcs1_signed_as_ps = make(&header("PS256", "rsa-a"), &c, &Signer::Rs256(&RSA_A));
    assert_eq!(
        check(&pkcs1_signed_as_ps, NOW).unwrap_err(),
        TokenError::BadSignature
    );
}

#[test]
fn key_alg_must_equal_the_token_alg() {
    let c = Claims::base().json();
    let pinned = |alg: &str| {
        KeySet::parse(&jwks(&[rsa_jwk(
            "rsa-a",
            &RSA_A,
            &format!(r#","alg":"{alg}""#),
        )]))
        .unwrap()
    };
    let rs = make(&header("RS256", "rsa-a"), &c, &Signer::Rs256(&RSA_A));
    let ps = make(&header("PS256", "rsa-a"), &c, &Signer::Ps256(&RSA_A));
    let u_rs = UnverifiedToken::parse(rs.as_bytes()).unwrap();
    let u_ps = UnverifiedToken::parse(ps.as_bytes()).unwrap();
    let keys = pinned("RS256");
    assert!(u_rs.verify(&rules(), &keys, NOW).is_ok());
    assert_eq!(
        u_ps.verify(&rules(), &keys, NOW).unwrap_err(),
        TokenError::KeyMismatch
    );
    // A key whose alg is something else never matches.
    let keys = pinned("HS256");
    assert_eq!(
        u_rs.verify(&rules(), &keys, NOW).unwrap_err(),
        TokenError::KeyMismatch
    );
    // The check is exact and case sensitive.
    let keys = pinned("rs256");
    assert_eq!(
        u_rs.verify(&rules(), &keys, NOW).unwrap_err(),
        TokenError::KeyMismatch
    );
}

#[test]
fn unknown_kid_is_its_own_result() {
    let c = Claims::base().json();
    let token = make(&header("RS256", "rotated-away"), &c, &Signer::Rs256(&RSA_A));
    let err = check(&token, NOW).unwrap_err();
    assert_eq!(err, TokenError::UnknownKey);
    assert_eq!(err.class(), ErrorClass::UnknownKey);
    assert_eq!(err.code(), "key-unknown");
}

#[test]
fn wrong_key_under_the_same_kid_is_a_bad_signature() {
    let keys = KeySet::parse(&jwks(&[rsa_jwk("rsa-a", &RSA_B, "")])).unwrap();
    let token = rs_token(&Claims::base());
    let u = UnverifiedToken::parse(token.as_bytes()).unwrap();
    assert_eq!(
        u.verify(&rules(), &keys, NOW).unwrap_err(),
        TokenError::BadSignature
    );
}

#[test]
fn signature_is_checked_before_claims() {
    // Bad audience, expired and missing claims, but also a bad signature: the signature
    // is reported, nothing about the claims.
    let c = Claims::base()
        .set("aud", "\"other\"")
        .set("exp", "5")
        .set("iat", "1")
        .del("repository_id");
    let token = make(&header("RS256", "rsa-a"), &c.json(), &Signer::Rs256(&RSA_B));
    assert_eq!(check(&token, NOW).unwrap_err(), TokenError::BadSignature);
}

#[test]
fn every_flipped_bit_in_every_part_is_refused() {
    let token = make(
        &header("ES256", "ec-a"),
        &Claims::base().json(),
        &Signer::Es256,
    );
    let [h, p, s] = parts(&token);
    let decode = |x: &str| crate::b64::decode(x.as_bytes()).unwrap();
    for which in 0..3 {
        let original = decode([&h, &p, &s][which]);
        for bit in 0..original.len() * 8 {
            let mut changed = original.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            let mut pieces = [h.clone(), p.clone(), s.clone()];
            pieces[which] = enc(&changed);
            let mutated = pieces.join(".");
            let outcome = UnverifiedToken::parse(mutated.as_bytes())
                .and_then(|u| u.verify(&rules(), &KEYS, NOW));
            assert!(outcome.is_err(), "part {which} bit {bit} was accepted");
        }
    }
}

#[test]
fn one_changed_bit_in_a_json_value_gives_a_bad_signature() {
    let token = rs_token(&Claims::base());
    let [h, p, s] = parts(&token);
    let flip = |encoded: &str, needle: &[u8]| {
        let mut bytes = crate::b64::decode(encoded.as_bytes()).unwrap();
        let at = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        bytes[at] ^= 1;
        enc(&bytes)
    };
    // `JWT` -> `KWT` in the header (typ is ignored, so only the signature can object).
    let in_header = format!("{}.{p}.{s}", flip(&h, b"JWT"));
    assert_eq!(
        check(&in_header, NOW).unwrap_err(),
        TokenError::BadSignature
    );
    let in_payload = format!("{h}.{}.{s}", flip(&p, b"repo-1"));
    assert_eq!(
        check(&in_payload, NOW).unwrap_err(),
        TokenError::BadSignature
    );
    let mut sig = crate::b64::decode(s.as_bytes()).unwrap();
    sig[10] ^= 0x10;
    let in_sig = format!("{h}.{p}.{}", enc(&sig));
    assert_eq!(check(&in_sig, NOW).unwrap_err(), TokenError::BadSignature);
}

#[test]
fn es256_accepts_only_the_fixed_64_byte_form() {
    let c = Claims::base().json();
    let h = header("ES256", "ec-a");
    let der = make(&h, &c, &Signer::Es256Der);
    let der_len = crate::b64::decode(der.rsplit('.').next().unwrap().as_bytes())
        .unwrap()
        .len();
    assert!(
        (68..=72).contains(&der_len),
        "unexpected DER length {der_len}"
    );
    assert_eq!(check(&der, NOW).unwrap_err(), TokenError::BadSignature);
    for len in [0usize, 1, 63, 65, 96, 128] {
        let token = make(&h, &c, &Signer::Raw(vec![7; len]));
        let outcome =
            UnverifiedToken::parse(token.as_bytes()).and_then(|u| u.verify(&rules(), &KEYS, NOW));
        assert!(outcome.is_err(), "length {len}");
    }
    // A valid signature with a zero byte appended or removed.
    let good = make(&h, &c, &Signer::Es256);
    let [hh, pp, ss] = parts(&good);
    let mut sig = crate::b64::decode(ss.as_bytes()).unwrap();
    assert_eq!(sig.len(), 64);
    sig.push(0);
    assert_eq!(
        check(&format!("{hh}.{pp}.{}", enc(&sig)), NOW).unwrap_err(),
        TokenError::BadSignature
    );
    sig.truncate(63);
    assert_eq!(
        check(&format!("{hh}.{pp}.{}", enc(&sig)), NOW).unwrap_err(),
        TokenError::BadSignature
    );
}

#[test]
fn rsa_signature_of_the_wrong_length_is_refused() {
    let c = Claims::base().json();
    for len in [1usize, 255, 257, 512] {
        let token = make(&header("RS256", "rsa-a"), &c, &Signer::Raw(vec![1; len]));
        assert_eq!(
            check(&token, NOW).unwrap_err(),
            TokenError::BadSignature,
            "{len}"
        );
    }
}

// ---------------------------------------------------------------- audience

#[test]
fn audience_must_be_exactly_one_matching_value() {
    let a = format!("\"{AUDIENCE}\"");
    assert!(check_claims(&Claims::base().set("aud", &a), NOW).is_ok());
    assert!(check_claims(&Claims::base().set("aud", &format!("[{a}]")), NOW).is_ok());
    for bad in [
        format!("[{a},{a}]"),
        format!("[{a},\"other\"]"),
        format!("[\"other\",{a}]"),
        "[]".to_owned(),
        "\"other\"".to_owned(),
        "[\"other\"]".to_owned(),
        format!("\"{AUDIENCE}/\""),
        "\"SERAF.TEST\"".to_owned(),
        "\"\"".to_owned(),
        "5".to_owned(),
        "null".to_owned(),
        "true".to_owned(),
        "{}".to_owned(),
        format!("[[{a}]]"),
        "[5]".to_owned(),
        format!("{{\"x\":{a}}}"),
    ] {
        assert_eq!(
            check_claims(&Claims::base().set("aud", &bad), NOW).unwrap_err(),
            TokenError::BadAudience,
            "{bad}"
        );
    }
    assert_eq!(
        check_claims(&Claims::base().del("aud"), NOW).unwrap_err(),
        TokenError::BadAudience
    );
}

// ---------------------------------------------------------------- time

fn times(iat: u64, exp: u64) -> Claims {
    Claims::base()
        .set("iat", &iat.to_string())
        .set("exp", &exp.to_string())
}

#[test]
fn exp_edge_with_skew() {
    // Defaults: skew 60. Valid up to exp + 59, expired from exp + 60.
    let c = times(1000, 1500);
    assert!(check_claims(&c, 1500).is_ok());
    assert!(check_claims(&c, 1559).is_ok());
    let err = check_claims(&c, 1560).unwrap_err();
    assert_eq!(err, TokenError::Expired);
    assert_eq!(err.class(), ErrorClass::Expired);
    assert_eq!(check_claims(&c, 1561).unwrap_err(), TokenError::Expired);
    // No skew.
    let r = rules().with_time_limits(0, 900, 86_400).unwrap();
    let token = rs_token(&c);
    assert!(check_with(&token, &r, 1499).is_ok());
    assert_eq!(
        check_with(&token, &r, 1500).unwrap_err(),
        TokenError::Expired
    );
    // Largest skew.
    let r = rules().with_time_limits(300, 900, 86_400).unwrap();
    assert!(check_with(&token, &r, 1799).is_ok());
    assert_eq!(
        check_with(&token, &r, 1800).unwrap_err(),
        TokenError::Expired
    );
}

#[test]
fn nbf_edge_with_skew() {
    let c = Claims::base().set("nbf", &(NOW + 60).to_string());
    assert!(check_claims(&c, NOW).is_ok());
    let c = Claims::base().set("nbf", &(NOW + 61).to_string());
    let err = check_claims(&c, NOW).unwrap_err();
    assert_eq!(err, TokenError::NotYetValid);
    assert_eq!(err.class(), ErrorClass::Expired);
    // nbf is optional and may be in the past or zero.
    assert!(check_claims(&Claims::base().set("nbf", "0"), NOW).is_ok());
    assert!(check_claims(&Claims::base().set("nbf", &NOW.to_string()), NOW).is_ok());
}

#[test]
fn iat_in_the_future_edge() {
    let c = times(NOW + 60, NOW + 700);
    assert!(check_claims(&c, NOW).is_ok());
    let c = times(NOW + 61, NOW + 700);
    assert_eq!(check_claims(&c, NOW).unwrap_err(), TokenError::NotYetValid);
}

#[test]
fn max_token_age_edge_has_no_skew() {
    // Age is now - iat. 900 passes, 901 is too old, even though skew would cover it.
    let c = times(NOW - 900, NOW + 100);
    assert!(check_claims(&c, NOW).is_ok());
    let c = times(NOW - 901, NOW + 100);
    let err = check_claims(&c, NOW).unwrap_err();
    assert_eq!(err, TokenError::TooOld);
    assert_eq!(err.class(), ErrorClass::Expired);
    // A smaller limit from the rules.
    let r = rules().with_time_limits(60, 30, 86_400).unwrap();
    let ok = rs_token(&times(NOW - 30, NOW + 100));
    let old = rs_token(&times(NOW - 31, NOW + 100));
    assert!(check_with(&ok, &r, NOW).is_ok());
    assert_eq!(check_with(&old, &r, NOW).unwrap_err(), TokenError::TooOld);
}

#[test]
fn lifetime_edge() {
    let c = times(NOW - 10, NOW - 10 + 86_400);
    assert!(check_claims(&c, NOW).is_ok());
    let c = times(NOW - 10, NOW - 10 + 86_401);
    assert_eq!(
        check_claims(&c, NOW).unwrap_err(),
        TokenError::LifetimeTooLong
    );
    assert_eq!(TokenError::LifetimeTooLong.class(), ErrorClass::BadToken);
    let r = rules().with_time_limits(60, 900, 100).unwrap();
    assert!(check_with(&rs_token(&times(NOW, NOW + 100)), &r, NOW).is_ok());
    assert_eq!(
        check_with(&rs_token(&times(NOW, NOW + 101)), &r, NOW).unwrap_err(),
        TokenError::LifetimeTooLong
    );
}

#[test]
fn exp_must_be_after_iat() {
    for (iat, exp) in [(NOW, NOW), (NOW, NOW - 1), (NOW, 0), (NOW + 1, NOW)] {
        assert_eq!(
            check_claims(&times(iat, exp), NOW).unwrap_err(),
            TokenError::MalformedTime,
            "{iat} {exp}"
        );
    }
}

#[test]
fn exp_and_iat_are_required() {
    assert_eq!(
        check_claims(&Claims::base().del("exp"), NOW).unwrap_err(),
        TokenError::MissingTime
    );
    assert_eq!(
        check_claims(&Claims::base().del("iat"), NOW).unwrap_err(),
        TokenError::MissingTime
    );
}

#[test]
fn time_claims_must_be_plain_non_negative_integers() {
    for bad in [
        "1.5",
        "1.0",
        "1e3",
        "1E3",
        "\"1800000000\"",
        "-1",
        "-0.5",
        "null",
        "true",
        "[1]",
        "{}",
        "9223372036854775808",
        "18446744073709551615",
        "99999999999999999999999999",
        "-9223372036854775808",
    ] {
        for name in ["exp", "iat", "nbf"] {
            let c = Claims::base().set(name, bad);
            assert_eq!(
                check_claims(&c, NOW).unwrap_err(),
                TokenError::MalformedTime,
                "{name}={bad}"
            );
        }
    }
}

#[test]
fn extreme_integers_do_not_overflow() {
    let max = i64::MAX as u64;
    // iat and exp at the top of the range.
    let c = times(max - 1, max);
    assert_eq!(check_claims(&c, NOW).unwrap_err(), TokenError::NotYetValid);
    assert_eq!(check_claims(&c, u64::MAX).unwrap_err(), TokenError::Expired);
    assert!(check_claims(&c, max).is_ok());
    assert!(check_claims(&c, max + 59).is_ok());
    assert_eq!(check_claims(&c, max + 60).unwrap_err(), TokenError::Expired);
    // The whole range is more than any lifetime.
    assert_eq!(
        check_claims(&times(0, max), NOW).unwrap_err(),
        TokenError::LifetimeTooLong
    );
    // now at both ends.
    let c = times(0, 100);
    assert!(check_claims(&c, 0).is_ok());
    assert_eq!(check_claims(&c, u64::MAX).unwrap_err(), TokenError::Expired);
    // nbf at the top.
    assert_eq!(
        check_claims(&Claims::base().set("nbf", &max.to_string()), NOW).unwrap_err(),
        TokenError::NotYetValid
    );
    assert_eq!(
        check_claims(&Claims::base().set("nbf", &max.to_string()), u64::MAX).unwrap_err(),
        TokenError::Expired
    );
    // Largest rule values.
    let r = rules()
        .with_time_limits(300, MAX_AGE_LIMIT_SECS, MAX_AGE_LIMIT_SECS)
        .unwrap();
    assert!(check_with(&rs_token(&Claims::base()), &r, u64::MAX).is_err());
    assert!(check_with(&rs_token(&Claims::base()), &r, 0).is_err());
}

// ---------------------------------------------------------------- claim map

#[test]
fn required_claims_missing_or_mistyped_are_refused() {
    assert_eq!(
        check_claims(&Claims::base().del("repository_id"), NOW).unwrap_err(),
        TokenError::MissingClaim(Field::Repository)
    );
    assert_eq!(
        check_claims(&Claims::base().del("ref"), NOW).unwrap_err(),
        TokenError::MissingClaim(Field::Ref)
    );
    for bad in ["5", "true", "null", "[\"a\"]", "{}", "\"\"", "1.5"] {
        assert_eq!(
            check_claims(&Claims::base().set("repository_id", bad), NOW).unwrap_err(),
            TokenError::InvalidClaim(Field::Repository),
            "{bad}"
        );
        // Optional claims that are present with a wrong type are refused as well.
        assert_eq!(
            check_claims(&Claims::base().set("environment", bad), NOW).unwrap_err(),
            TokenError::InvalidClaim(Field::Environment),
            "{bad}"
        );
    }
}

#[test]
fn optional_claims_may_be_absent_and_are_never_wildcards() {
    let t = check_claims(&Claims::base().del("owner_id").del("event_name"), NOW).unwrap();
    assert_eq!(t.owner(), None);
    assert_eq!(t.trigger(), None);
    assert_eq!(t.environment(), None);
    let t = check_claims(&Claims::base().set("environment", "\"production\""), NOW).unwrap();
    assert_eq!(t.environment(), Some("production"));
}

#[test]
fn the_display_name_is_read_when_mapped_and_absent_otherwise() {
    let t = check_claims(&Claims::base(), NOW).unwrap();
    assert_eq!(t.display_name(), None);
    assert_eq!(t.field(Field::DisplayName), None);
    let map = claim_map()
        .with(Field::DisplayName, "repository", Presence::Optional)
        .unwrap();
    let rules = IssuerRules::new(ISSUER, AUDIENCE, &[Algorithm::Rs256], map).unwrap();
    let token = rs_token(&Claims::base().set("repository", "\"octo/web\""));
    let t = check_with(&token, &rules, NOW).unwrap();
    assert_eq!(t.display_name(), Some("octo/web"));
    // The other fields are not shifted by the new one.
    assert_eq!(t.repository(), "repo-1");
    assert_eq!(t.trigger(), Some("push"));
}

#[test]
fn claim_value_size_limit_is_1024_bytes() {
    let ok = "r".repeat(1024);
    let long = "r".repeat(1025);
    let t = check_claims(
        &Claims::base().set("repository_id", &format!("\"{ok}\"")),
        NOW,
    )
    .unwrap();
    assert_eq!(t.repository(), ok);
    assert_eq!(
        check_claims(
            &Claims::base().set("repository_id", &format!("\"{long}\"")),
            NOW
        )
        .unwrap_err(),
        TokenError::InvalidClaim(Field::Repository)
    );
}

#[test]
fn only_top_level_claims_are_used() {
    let c = Claims::base()
        .del("repository_id")
        .set("claims", r#"{"repository_id":"nested"}"#);
    assert_eq!(
        check_claims(&c, NOW).unwrap_err(),
        TokenError::MissingClaim(Field::Repository)
    );
}

#[test]
fn claim_names_are_matched_exactly() {
    for name in ["Repository_id", "repository_id ", "repository-id"] {
        let c = Claims::base().del("repository_id").set(name, "\"x\"");
        assert_eq!(
            check_claims(&c, NOW).unwrap_err(),
            TokenError::MissingClaim(Field::Repository),
            "{name}"
        );
    }
}

// ---------------------------------------------------------------- errors

#[test]
fn error_codes_are_unique_stable_words_and_classes_are_right() {
    let all = [
        TokenError::TooLarge,
        TokenError::BadStructure,
        TokenError::BadEncoding,
        TokenError::BadJson,
        TokenError::DuplicateMember,
        TokenError::JsonLimit,
        TokenError::ForbiddenHeader,
        TokenError::BadKeyId,
        TokenError::UnsupportedAlgorithm,
        TokenError::BadIssuer,
        TokenError::IssuerMismatch,
        TokenError::AlgorithmNotAllowed,
        TokenError::UnknownKey,
        TokenError::KeyMismatch,
        TokenError::BadSignature,
        TokenError::BadAudience,
        TokenError::MissingTime,
        TokenError::MalformedTime,
        TokenError::LifetimeTooLong,
        TokenError::Expired,
        TokenError::NotYetValid,
        TokenError::TooOld,
        TokenError::MissingClaim(Field::Ref),
        TokenError::InvalidClaim(Field::Ref),
    ];
    let mut seen = std::collections::HashSet::new();
    for e in all {
        let code = e.code();
        assert!(
            code.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
            "{code}"
        );
        assert!(seen.insert(code), "duplicate code {code}");
        let expected = match e {
            TokenError::Expired | TokenError::NotYetValid | TokenError::TooOld => {
                ErrorClass::Expired
            }
            TokenError::UnknownKey => ErrorClass::UnknownKey,
            _ => ErrorClass::BadToken,
        };
        assert_eq!(e.class(), expected, "{code}");
        assert_ne!(e.to_string(), "");
    }
    assert_eq!(
        TokenError::MissingClaim(Field::Step).field(),
        Some(Field::Step)
    );
    assert_eq!(TokenError::Expired.field(), None);
}

#[test]
fn error_text_has_no_token_content() {
    let secret_kid = "very-secret-kid";
    let c = Claims::base()
        .set("repository_id", "\"very-secret-repo\"")
        .set("aud", "\"very-secret-aud\"");
    let token = make(
        &header("RS256", secret_kid),
        &c.json(),
        &Signer::Rs256(&RSA_A),
    );
    let err = check(&token, NOW).unwrap_err();
    let shown = format!("{err} {err:?} {}", err.code());
    assert!(!shown.contains("very-secret"));
    let err = check_claims(&c.set("repository_id", "5"), NOW).unwrap_err();
    assert!(!format!("{err} {err:?}").contains("very-secret"));
}

// ---------------------------------------------------------------- key sets

fn parse_keys(keys: &[String]) -> Result<KeySet, KeySetError> {
    KeySet::parse(&jwks(keys))
}

#[test]
fn key_set_accepts_rsa_and_ec_and_use_sig() {
    assert_eq!(KEYS.len(), 3);
    assert!(!KEYS.is_empty());
    let keys = parse_keys(&[
        rsa_jwk(
            "a",
            &RSA_A,
            r#","use":"sig","key_ops":["verify"],"alg":"RS256""#,
        ),
        ec_jwk(
            "b",
            r#","use":"sig","key_ops":["sign","verify"],"alg":"ES256""#,
        ),
    ])
    .unwrap();
    assert_eq!(keys.len(), 2);
}

#[test]
fn key_set_skips_keys_it_cannot_use() {
    let skipped = [
        r#"{"kty":"oct","kid":"s1"}"#.to_owned(),
        r#"{"kty":"OKP","crv":"Ed25519","kid":"s2","x":"AAAA"}"#.to_owned(),
        r#"{"kty":"EC","crv":"P-384","kid":"s3","x":"AAAA","y":"AAAA"}"#.to_owned(),
        r#"{"kid":"s4"}"#.to_owned(),
        r#"{"kty":5,"kid":"s5"}"#.to_owned(),
        rsa_jwk("s6", &RSA_A, r#","use":"enc""#),
        rsa_jwk("s7", &RSA_A, r#","use":5"#),
        rsa_jwk("s8", &RSA_A, r#","key_ops":["sign"]"#),
        rsa_jwk("s9", &RSA_A, r#","key_ops":[]"#),
        rsa_jwk("s10", &RSA_A, r#","key_ops":"verify""#),
        ec_jwk("s11", r#","use":"enc""#),
    ];
    let mut no_kid = rsa_jwk("x", &RSA_A, "");
    no_kid = no_kid.replace(r#""kid":"x","#, "");
    let mut all = skipped.to_vec();
    all.push(no_kid);
    all.push(rsa_jwk("", &RSA_A, ""));
    all.push(rsa_jwk(&"k".repeat(257), &RSA_A, ""));
    all.push(rsa_jwk("good", &RSA_A, ""));
    let keys = parse_keys(&all).unwrap();
    assert_eq!(keys.len(), 1);
    // The skipped keys cannot verify anything.
    let token = make(
        &header("RS256", "s6"),
        &Claims::base().json(),
        &Signer::Rs256(&RSA_A),
    );
    assert_eq!(
        UnverifiedToken::parse(token.as_bytes())
            .unwrap()
            .verify(&rules(), &keys, NOW)
            .unwrap_err(),
        TokenError::UnknownKey
    );
    // Only skipped keys: no usable key.
    assert_eq!(parse_keys(&skipped).err(), Some(KeySetError::NoUsableKey));
    assert_eq!(parse_keys(&[]).err(), Some(KeySetError::NoUsableKey));
}

#[test]
fn private_members_refuse_the_whole_set() {
    for member in ["d", "p", "q", "dp", "dq", "qi", "k"] {
        let key = rsa_jwk("a", &RSA_A, &format!(r#","{member}":"AQAB""#));
        assert_eq!(
            parse_keys(&[key]).err(),
            Some(KeySetError::PrivateMember),
            "{member}"
        );
        // Also on a key that would otherwise be skipped, next to a good key.
        let skipped = format!(r#"{{"kty":"oct","kid":"s","{member}":"AQAB"}}"#);
        assert_eq!(
            parse_keys(&[rsa_jwk("good", &RSA_A, ""), skipped]).err(),
            Some(KeySetError::PrivateMember),
            "{member}"
        );
        let enc_key = rsa_jwk("e", &RSA_A, &format!(r#","use":"enc","{member}":"AQAB""#));
        assert_eq!(
            parse_keys(&[rsa_jwk("good", &RSA_A, ""), enc_key]).err(),
            Some(KeySetError::PrivateMember)
        );
    }
    let ec = ec_jwk("a", r#","d":"AQAB""#);
    assert_eq!(parse_keys(&[ec]).err(), Some(KeySetError::PrivateMember));
}

#[test]
fn duplicate_kid_refuses_the_set_unless_one_is_skipped() {
    assert_eq!(
        parse_keys(&[rsa_jwk("a", &RSA_A, ""), rsa_jwk("a", &RSA_B, "")]).err(),
        Some(KeySetError::DuplicateKeyId)
    );
    assert_eq!(
        parse_keys(&[rsa_jwk("a", &RSA_A, ""), ec_jwk("a", "")]).err(),
        Some(KeySetError::DuplicateKeyId)
    );
    assert!(
        parse_keys(&[
            rsa_jwk("a", &RSA_A, ""),
            rsa_jwk("a", &RSA_B, r#","use":"enc""#)
        ])
        .is_ok()
    );
}

fn rsa_with(n: &[u8], e: &[u8]) -> String {
    format!(
        r#"{{"kty":"RSA","kid":"k","n":"{}","e":"{}"}}"#,
        enc(n),
        enc(e)
    )
}

fn fake_modulus(bits: usize) -> Vec<u8> {
    let bytes = bits.div_ceil(8);
    let mut n = vec![0xa5u8; bytes];
    let spare = bytes * 8 - bits;
    n[0] = 0xff >> spare;
    n[0] |= 0x80 >> spare;
    *n.last_mut().unwrap() |= 1;
    n
}

#[test]
fn rsa_key_size_limits() {
    let e = [1u8, 0, 1];
    for bits in [512usize, 1024, 2040, 2047, 8193, 8200, 16_384] {
        assert_eq!(
            parse_keys(&[rsa_with(&fake_modulus(bits), &e)]).err(),
            Some(KeySetError::MalformedKey),
            "{bits}"
        );
    }
    // A real 3072-bit key is accepted.
    let key = RsaKeyPair::generate(KeySize::Rsa3072).unwrap();
    assert!(parse_keys(&[rsa_jwk("big", &key, "")]).is_ok());
}

#[test]
fn rsa_exponent_rules() {
    let n = rsa_components(&RSA_A).n;
    for (label, e) in [
        ("1", vec![1u8]),
        ("2", vec![2]),
        ("4", vec![4]),
        ("65536", vec![1, 0, 0]),
        ("2^33+1", vec![2, 0, 0, 0, 1]),
        ("2^33", vec![2, 0, 0, 0, 0]),
        ("6 bytes", vec![1, 0, 0, 0, 0, 1]),
        ("leading zero", vec![0, 1, 0, 1]),
        ("zero", vec![0]),
        ("empty", vec![]),
    ] {
        assert_eq!(
            parse_keys(&[rsa_with(&n, &e)]).err(),
            Some(KeySetError::MalformedKey),
            "{label}"
        );
    }
    for (label, e) in [
        ("3", vec![3u8]),
        ("65537", vec![1, 0, 1]),
        ("2^33-1", vec![1, 0xff, 0xff, 0xff, 0xff]),
    ] {
        assert!(parse_keys(&[rsa_with(&n, &e)]).is_ok(), "{label}");
    }
}

#[test]
fn malformed_rsa_and_ec_keys_refuse_the_set() {
    let n = enc(&rsa_components(&RSA_A).n);
    let good_ec = ec_jwk("ec", "");
    let ec_point = EC_A.public_key().as_ref().to_vec();
    let x = enc(&ec_point[1..33]);
    let y = enc(&ec_point[33..]);
    let bad = [
        // RSA
        r#"{"kty":"RSA","kid":"k","e":"AQAB"}"#.to_owned(),
        format!(r#"{{"kty":"RSA","kid":"k","n":"{n}"}}"#),
        r#"{"kty":"RSA","kid":"k","n":5,"e":"AQAB"}"#.to_owned(),
        format!(r#"{{"kty":"RSA","kid":"k","n":"{n}=","e":"AQAB"}}"#),
        format!(r#"{{"kty":"RSA","kid":"k","n":"{n}","e":"AQAB","alg":5}}"#),
        r#"{"kty":"RSA","kid":"k","n":"","e":"AQAB"}"#.to_owned(),
        // Leading zero byte in the modulus.
        format!(r#"{{"kty":"RSA","kid":"k","n":"AA{n}","e":"AQAB"}}"#),
        // EC
        format!(r#"{{"kty":"EC","kid":"k","x":"{x}","y":"{y}"}}"#),
        format!(r#"{{"kty":"EC","crv":5,"kid":"k","x":"{x}","y":"{y}"}}"#),
        format!(r#"{{"kty":"EC","crv":"P-256","kid":"k","y":"{y}"}}"#),
        format!(r#"{{"kty":"EC","crv":"P-256","kid":"k","x":"{x}"}}"#),
        format!(
            r#"{{"kty":"EC","crv":"P-256","kid":"k","x":"{}","y":"{y}"}}"#,
            enc(&ec_point[1..32])
        ),
        format!(
            r#"{{"kty":"EC","crv":"P-256","kid":"k","x":"{x}","y":"{}"}}"#,
            enc(&[ec_point[33..].to_vec(), vec![0]].concat())
        ),
        // A point that is not on the curve.
        format!(
            r#"{{"kty":"EC","crv":"P-256","kid":"k","x":"{}","y":"{}"}}"#,
            enc(&[1u8; 32]),
            enc(&[1u8; 32])
        ),
        // Swapped coordinates are not on the curve either.
        format!(r#"{{"kty":"EC","crv":"P-256","kid":"k","x":"{y}","y":"{x}"}}"#),
    ];
    for key in bad {
        assert_eq!(
            parse_keys(&[good_ec.clone(), key.clone()]).err(),
            Some(KeySetError::MalformedKey),
            "{key:.80}"
        );
    }
}

#[test]
fn key_count_limit() {
    let many = |n: usize| -> Vec<String> { (0..n).map(|i| ec_jwk(&format!("k{i}"), "")).collect() };
    assert_eq!(parse_keys(&many(MAX_KEYS)).unwrap().len(), MAX_KEYS);
    assert_eq!(
        parse_keys(&many(MAX_KEYS + 1)).err(),
        Some(KeySetError::TooManyKeys)
    );
    // Skipped keys count too.
    let skipped: Vec<String> = (0..=MAX_KEYS)
        .map(|i| format!(r#"{{"kty":"oct","kid":"k{i}"}}"#))
        .collect();
    assert_eq!(parse_keys(&skipped).err(), Some(KeySetError::TooManyKeys));
}

#[test]
fn key_set_shape_size_and_json_rules() {
    for (label, doc) in [
        ("array", "[]".to_owned()),
        ("no keys", "{}".to_owned()),
        ("keys object", r#"{"keys":{}}"#.to_owned()),
        ("keys string", r#"{"keys":"x"}"#.to_owned()),
        ("key not object", r#"{"keys":[5]}"#.to_owned()),
        ("key null", r#"{"keys":[null]}"#.to_owned()),
    ] {
        assert_eq!(
            KeySet::parse(doc.as_bytes()).err(),
            Some(KeySetError::BadShape),
            "{label}"
        );
    }
    assert_eq!(KeySet::parse(b"").err(), Some(KeySetError::BadJson));
    assert_eq!(
        KeySet::parse(b"{\"keys\":[]} x").err(),
        Some(KeySetError::BadJson)
    );
    assert_eq!(
        KeySet::parse(b"{\"keys\":[\xff]}").err(),
        Some(KeySetError::BadJson)
    );
    assert_eq!(
        KeySet::parse(br#"{"keys":[],"keys":[]}"#).err(),
        Some(KeySetError::DuplicateMember)
    );
    assert_eq!(
        KeySet::parse(br#"{"keys":[],"ke\u0079s":[]}"#).err(),
        Some(KeySetError::DuplicateMember)
    );
    let dup_in_key = rsa_jwk("a", &RSA_A, r#","kty":"RSA""#);
    assert_eq!(
        parse_keys(&[dup_in_key]).err(),
        Some(KeySetError::DuplicateMember)
    );
    let deep = format!(r#"{{"keys":[],"x":{}}}"#, "[".repeat(20) + &"]".repeat(20));
    assert_eq!(
        KeySet::parse(deep.as_bytes()).err(),
        Some(KeySetError::JsonLimit)
    );
    // Unknown top-level members are fine.
    let doc = format!(r#"{{"note":"x","keys":[{}]}}"#, ec_jwk("a", ""));
    assert!(KeySet::parse(doc.as_bytes()).is_ok());
    // Size limit.
    let pad = "x".repeat(MAX_KEY_SET_BYTES);
    let doc = format!(r#"{{"keys":[{}],"pad":"{pad}"}}"#, ec_jwk("a", ""));
    assert_eq!(
        KeySet::parse(doc.as_bytes()).err(),
        Some(KeySetError::TooLarge)
    );
    assert!(KeySet::parse(&vec![b' '; MAX_KEY_SET_BYTES + 1]).is_err());
}

#[test]
fn key_set_error_codes_are_distinct_words() {
    let all = [
        KeySetError::TooLarge,
        KeySetError::BadJson,
        KeySetError::DuplicateMember,
        KeySetError::JsonLimit,
        KeySetError::BadShape,
        KeySetError::TooManyKeys,
        KeySetError::PrivateMember,
        KeySetError::MalformedKey,
        KeySetError::DuplicateKeyId,
        KeySetError::NoUsableKey,
    ];
    let set: std::collections::HashSet<_> = all.iter().map(KeySetError::code).collect();
    assert_eq!(set.len(), all.len());
    let rules_errors = [
        RulesError::BadIssuer,
        RulesError::BadAudience,
        RulesError::NoAlgorithm,
        RulesError::SkewTooLarge,
        RulesError::BadMaxTokenAge,
        RulesError::BadMaxLifetime,
        RulesError::BadClaimName,
        RulesError::RepositoryNotRequired,
    ];
    let set: std::collections::HashSet<_> = rules_errors.iter().map(RulesError::code).collect();
    assert_eq!(set.len(), rules_errors.len());
}

// ---------------------------------------------------------------- robustness

/// Text with many characters that need escaping, often over the display limit. (`any::<String>()`
/// would give neither: it makes short strings without control or format characters.)
fn claim_text() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        any::<char>().prop_map(String::from),
        "[ -~]{1,8}",
        prop::sample::select(vec![
            "\u{0}", "\u{1b}", "\u{202e}", "\u{2063}", "\\", "\\u{", "\\[cut]"
        ])
        .prop_map(String::from),
    ];
    prop::collection::vec(piece, 0..200).prop_map(|pieces| pieces.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn parsing_random_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = UnverifiedToken::parse(&bytes);
        let _ = KeySet::parse(&bytes);
        let _ = crate::json::parse(&bytes);
        let _ = sanitize_claim(&String::from_utf8_lossy(&bytes));
    }

    #[test]
    fn random_dotted_text_never_panics(a in "[A-Za-z0-9_-]{0,80}", b in "[A-Za-z0-9_=+/ -]{0,80}", c in "[A-Za-z0-9_-]{0,80}") {
        let _ = UnverifiedToken::parse(format!("{a}.{b}.{c}").as_bytes());
    }

    #[test]
    fn mutated_tokens_never_panic_and_are_never_accepted(
        which in 0usize..3,
        position in any::<prop::sample::Index>(),
        replacement in any::<u8>(),
        mode in 0u8..3,
    ) {
        let token = make(&header("ES256", "ec-a"), &Claims::base().json(), &Signer::Es256);
        let mut bytes = token.clone().into_bytes();
        let [h, p, _] = parts(&token);
        let range = match which {
            0 => 0..h.len(),
            1 => h.len() + 1..h.len() + 1 + p.len(),
            _ => h.len() + p.len() + 2..bytes.len(),
        };
        let at = range.start + position.index(range.len());
        match mode {
            0 => {
                prop_assume!(bytes[at] != replacement);
                bytes[at] = replacement;
            }
            1 => { bytes.remove(at); }
            _ => bytes.insert(at, replacement),
        }
        prop_assume!(bytes != token.as_bytes());
        let outcome = UnverifiedToken::parse(&bytes).and_then(|u| u.verify(&rules(), &KEYS, NOW));
        prop_assert!(outcome.is_err());
    }

    #[test]
    fn sanitised_output_is_printable_and_cannot_be_forged(text in claim_text()) {
        let out = sanitize_claim(&text);
        prop_assert!(out.chars().all(|c| matches!(c, ' '..='~')));
        // Every backslash starts an escape or the cut mark, both written by the sanitiser.
        let marks = usize::from(text.chars().count() > MAX_DISPLAY_CHARS);
        prop_assert_eq!(out.matches(CUT_MARK).count(), marks);
        prop_assert_eq!(out.matches('\\').count(), out.matches("\\u{").count() + marks);
        prop_assert!(out.chars().count() <= MAX_DISPLAY_CHARS * 10 + CUT_MARK.len());
    }
}
