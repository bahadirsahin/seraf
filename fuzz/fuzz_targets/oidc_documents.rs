//! The two documents the daemon fetches from an issuer: the key set (JWKS) and the discovery
//! document. The text is not trusted: it comes from the network.
//!
//! The first byte picks the entry (modulo 2): `KeySet::parse`, or `parse_discovery` with a fixed
//! configured issuer.
//!
//! Properties: no panic; the same bytes give the same outcome twice; an accepted key set has 1 to
//! `MAX_KEYS` keys; an accepted discovery document has a `jwks_uri` that is not empty and at most
//! 2048 bytes; a document over the size limit is refused (the key set limit is more than the
//! longest input, so it is checked once with a padded document). The check of `jwks_uri` as a URL
//! is not made here (see README).
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use seraf_oidc::{
    DiscoveryError, KeySet, KeySetError, MAX_DISCOVERY_BYTES, MAX_KEY_SET_BYTES, MAX_KEYS,
    MAX_TEXT_BYTES, parse_discovery,
};

const ISSUER: &str = "https://issuer.test";

/// A document just over the key set limit, checked once.
static OVERSIZE: LazyLock<()> = LazyLock::new(|| {
    let mut big = br#"{"keys":[]}"#.to_vec();
    big.resize(MAX_KEY_SET_BYTES + 1, b' ');
    assert!(
        matches!(KeySet::parse(&big), Err(KeySetError::TooLarge)),
        "an oversize key set was not refused"
    );
});

fn key_set(body: &[u8]) {
    LazyLock::force(&OVERSIZE);
    let first = KeySet::parse(body);
    let second = KeySet::parse(body);
    match (&first, &second) {
        (Ok(a), Ok(b)) => {
            assert!(
                (1..=MAX_KEYS).contains(&a.len()) && !a.is_empty(),
                "an accepted key set has a bad number of keys"
            );
            assert_eq!(a.len(), b.len(), "parsing twice gave different key sets");
        }
        (Err(a), Err(b)) => assert_eq!(a, b, "parsing twice gave different errors"),
        _ => panic!("parsing twice gave different outcomes"),
    }
    if body.len() > MAX_KEY_SET_BYTES {
        assert!(first.is_err(), "an oversize key set was accepted");
    }
}

fn discovery(body: &[u8]) {
    let first = parse_discovery(body, ISSUER);
    let second = parse_discovery(body, ISSUER);
    match (&first, &second) {
        (Ok(a), Ok(b)) => {
            let uri = a.jwks_uri();
            assert!(
                !uri.is_empty() && uri.len() <= MAX_TEXT_BYTES,
                "an accepted discovery document has a bad jwks_uri"
            );
            assert_eq!(uri, b.jwks_uri(), "parsing twice gave different documents");
        }
        (Err(a), Err(b)) => assert_eq!(a, b, "parsing twice gave different errors"),
        _ => panic!("parsing twice gave different outcomes"),
    }
    if body.len() > MAX_DISCOVERY_BYTES {
        assert!(
            matches!(first, Err(DiscoveryError::TooLarge)),
            "an oversize discovery document was not refused"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, body)) = data.split_first() else {
        return;
    };
    if kind % 2 == 0 {
        key_set(body);
    } else {
        discovery(body);
    }
});
