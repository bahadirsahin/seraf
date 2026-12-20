//! The discovery document of an issuer (`/.well-known/openid-configuration`).
//!
//! Only two members are read: `issuer`, which must equal the configured issuer exactly, and
//! `jwks_uri`, the place of the key set. Whether that place is acceptable is for the caller to
//! judge, because it knows the URL rules and the issuer's configuration. This crate does no I/O.

use crate::json::{self, JsonError, Value};
use crate::rules::MAX_TEXT_BYTES;

/// Largest accepted discovery document, in bytes.
pub const MAX_DISCOVERY_BYTES: usize = 64 * 1024;
/// Most members of one object, and items of one array, in a discovery document. Real documents
/// list many scopes, claims and algorithms, so this is more than for tokens and key sets (64).
/// The depth limit is the same as everywhere.
pub const MAX_DISCOVERY_MEMBERS: usize = 256;

/// Why a discovery document was refused. It carries no text of the document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryError {
    /// The document is over the size limit.
    #[error("discovery document is too large")]
    TooLarge,
    /// The document is not valid JSON.
    #[error("discovery document is not valid JSON")]
    BadJson,
    /// A JSON object repeats a member name.
    #[error("discovery document JSON repeats a member name")]
    DuplicateMember,
    /// JSON nesting or member count over the limit.
    #[error("discovery document JSON is over a size or depth limit")]
    JsonLimit,
    /// The document is not an object, or `issuer` or `jwks_uri` is missing or not a string.
    #[error("discovery document has the wrong shape")]
    BadShape,
    /// `issuer` is not the configured issuer.
    #[error("discovery document names another issuer")]
    IssuerMismatch,
    /// `jwks_uri` is empty or too long.
    #[error("discovery document has an unusable jwks_uri")]
    BadJwksUri,
}

impl DiscoveryError {
    /// A short stable word for logs.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            DiscoveryError::TooLarge => "discovery-too-large",
            DiscoveryError::BadJson => "discovery-json",
            DiscoveryError::DuplicateMember => "discovery-json-duplicate",
            DiscoveryError::JsonLimit => "discovery-json-limit",
            DiscoveryError::BadShape => "discovery-shape",
            DiscoveryError::IssuerMismatch => "discovery-issuer",
            DiscoveryError::BadJwksUri => "discovery-jwks-uri",
        }
    }
}

/// What was read from a discovery document whose `issuer` matched.
///
/// `Debug` shows nothing of the content: it comes from the network.
pub struct Discovery {
    jwks_uri: String,
}

impl std::fmt::Debug for Discovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Discovery").finish_non_exhaustive()
    }
}

impl Discovery {
    /// The `jwks_uri` member, exactly as written: not yet checked as a URL.
    #[must_use]
    pub fn jwks_uri(&self) -> &str {
        &self.jwks_uri
    }
}

/// Reads a discovery document.
///
/// The document must be at most [`MAX_DISCOVERY_BYTES`], strict JSON (see the crate's JSON
/// rules: no repeated member names, limited depth and size), an object whose `issuer` is a
/// string equal to `issuer` byte for byte, and whose `jwks_uri` is a non-empty string of at
/// most 2048 bytes. Other members are ignored.
///
/// Never panics, whatever the bytes.
///
/// # Errors
/// A [`DiscoveryError`], with the first rule that was broken.
pub fn parse_discovery(bytes: &[u8], issuer: &str) -> Result<Discovery, DiscoveryError> {
    if bytes.len() > MAX_DISCOVERY_BYTES {
        return Err(DiscoveryError::TooLarge);
    }
    let doc = json::parse_limited(bytes, MAX_DISCOVERY_MEMBERS).map_err(|e| match e {
        JsonError::Syntax => DiscoveryError::BadJson,
        JsonError::DuplicateKey => DiscoveryError::DuplicateMember,
        JsonError::Limit => DiscoveryError::JsonLimit,
    })?;
    let object = doc.as_object().ok_or(DiscoveryError::BadShape)?;
    let found = object
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or(DiscoveryError::BadShape)?;
    if found != issuer {
        return Err(DiscoveryError::IssuerMismatch);
    }
    let jwks_uri = object
        .get("jwks_uri")
        .and_then(Value::as_str)
        .ok_or(DiscoveryError::BadShape)?;
    if jwks_uri.is_empty() || jwks_uri.len() > MAX_TEXT_BYTES {
        return Err(DiscoveryError::BadJwksUri);
    }
    Ok(Discovery {
        jwks_uri: jwks_uri.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const ISSUER: &str = "https://issuer.test/org";

    fn doc(issuer: &str, jwks: &str) -> Vec<u8> {
        format!(r#"{{"issuer":"{issuer}","jwks_uri":"{jwks}","other":[1,2]}}"#).into_bytes()
    }

    #[test]
    fn a_matching_document_gives_its_jwks_uri() {
        let d = parse_discovery(&doc(ISSUER, "https://issuer.test/org/keys"), ISSUER).unwrap();
        assert_eq!(d.jwks_uri(), "https://issuer.test/org/keys");
        assert!(!format!("{d:?}").contains("issuer.test"));
    }

    #[test]
    fn the_issuer_must_match_byte_for_byte() {
        for other in [
            "https://issuer.test/org/",
            "https://issuer.test/Org",
            "https://ISSUER.test/org",
            "http://issuer.test/org",
            "https://issuer.test/org ",
            "",
        ] {
            assert_eq!(
                parse_discovery(&doc(other, "https://issuer.test/org/keys"), ISSUER).unwrap_err(),
                DiscoveryError::IssuerMismatch,
                "{other}"
            );
        }
        // A trailing slash on the configured side only is also a difference.
        assert_eq!(
            parse_discovery(
                &doc(ISSUER, "https://issuer.test/org/keys"),
                "https://issuer.test/org/"
            )
            .unwrap_err(),
            DiscoveryError::IssuerMismatch
        );
    }

    #[test]
    fn an_escaped_issuer_equals_the_plain_one_after_unescaping() {
        let text =
            br#"{"issuer":"https://issuer.test/\u006frg","jwks_uri":"https://issuer.test/org/k"}"#;
        assert!(parse_discovery(text, ISSUER).is_ok());
    }

    #[test]
    fn missing_or_wrong_typed_members_are_a_bad_shape() {
        for text in [
            r"[]",
            r#""issuer""#,
            r"{}",
            r#"{"jwks_uri":"https://issuer.test/org/k"}"#,
            r#"{"issuer":"https://issuer.test/org"}"#,
            r#"{"issuer":1,"jwks_uri":"https://issuer.test/org/k"}"#,
            r#"{"issuer":["https://issuer.test/org"],"jwks_uri":"https://issuer.test/org/k"}"#,
            r#"{"issuer":"https://issuer.test/org","jwks_uri":["https://issuer.test/org/k"]}"#,
            r#"{"issuer":"https://issuer.test/org","jwks_uri":null}"#,
        ] {
            assert_eq!(
                parse_discovery(text.as_bytes(), ISSUER).unwrap_err(),
                DiscoveryError::BadShape,
                "{text}"
            );
        }
    }

    #[test]
    fn an_empty_or_huge_jwks_uri_is_refused() {
        assert_eq!(
            parse_discovery(&doc(ISSUER, ""), ISSUER).unwrap_err(),
            DiscoveryError::BadJwksUri
        );
        let long = format!("https://issuer.test/org/{}", "a".repeat(MAX_TEXT_BYTES));
        assert_eq!(
            parse_discovery(&doc(ISSUER, &long), ISSUER).unwrap_err(),
            DiscoveryError::BadJwksUri
        );
    }

    #[test]
    fn repeated_names_bad_json_and_deep_nesting_are_refused() {
        let dup = br#"{"issuer":"https://issuer.test/org","issuer":"https://issuer.test/org","jwks_uri":"x"}"#;
        assert_eq!(
            parse_discovery(dup, ISSUER).unwrap_err(),
            DiscoveryError::DuplicateMember
        );
        // The same name written with an escape is the same name.
        let dup = br#"{"issuer":"https://issuer.test/org","\u0069ssuer":"https://evil.test","jwks_uri":"x"}"#;
        assert_eq!(
            parse_discovery(dup, ISSUER).unwrap_err(),
            DiscoveryError::DuplicateMember
        );
        for text in [&b"{"[..], b"", b"\xff\xfe", b"{\"issuer\":\"a\"} x"] {
            assert_eq!(
                parse_discovery(text, ISSUER).unwrap_err(),
                DiscoveryError::BadJson
            );
        }
        let deep = format!(
            r#"{{"issuer":"{ISSUER}","jwks_uri":"https://issuer.test/org/k","x":{}1{}}}"#,
            "[".repeat(20),
            "]".repeat(20)
        );
        assert_eq!(
            parse_discovery(deep.as_bytes(), ISSUER).unwrap_err(),
            DiscoveryError::JsonLimit
        );
    }

    #[test]
    fn the_size_limit_is_exact() {
        let base = doc(ISSUER, "https://issuer.test/org/keys");
        let padded = |len: usize| {
            let mut v = base.clone();
            v.resize(len, b' ');
            v
        };
        assert!(parse_discovery(&padded(MAX_DISCOVERY_BYTES), ISSUER).is_ok());
        assert_eq!(
            parse_discovery(&padded(MAX_DISCOVERY_BYTES + 1), ISSUER).unwrap_err(),
            DiscoveryError::TooLarge
        );
    }

    #[test]
    fn error_codes_are_distinct_fixed_words() {
        let all = [
            DiscoveryError::TooLarge,
            DiscoveryError::BadJson,
            DiscoveryError::DuplicateMember,
            DiscoveryError::JsonLimit,
            DiscoveryError::BadShape,
            DiscoveryError::IssuerMismatch,
            DiscoveryError::BadJwksUri,
        ];
        let codes: std::collections::BTreeSet<_> = all.iter().map(DiscoveryError::code).collect();
        assert_eq!(codes.len(), all.len());
        assert!(codes.iter().all(|c| c.starts_with("discovery-")));
    }

    #[test]
    fn a_discovery_document_may_have_256_members_and_256_items_and_not_more() {
        let head = format!(r#""issuer":"{ISSUER}","jwks_uri":"https://issuer.test/org/keys""#);
        // Members of the top-level object: two named above and the rest filler.
        let members = |n: usize| {
            let filler: Vec<String> = (0..n - 2).map(|i| format!(r#""m{i}":{i}"#)).collect();
            format!("{{{head},{}}}", filler.join(",")).into_bytes()
        };
        assert!(parse_discovery(&members(MAX_DISCOVERY_MEMBERS), ISSUER).is_ok());
        assert_eq!(
            parse_discovery(&members(MAX_DISCOVERY_MEMBERS + 1), ISSUER).unwrap_err(),
            DiscoveryError::JsonLimit
        );
        // Items of an array.
        let items = |n: usize| {
            let list: Vec<String> = (0..n).map(|i| i.to_string()).collect();
            format!(r#"{{{head},"scopes_supported":[{}]}}"#, list.join(",")).into_bytes()
        };
        assert!(parse_discovery(&items(MAX_DISCOVERY_MEMBERS), ISSUER).is_ok());
        assert_eq!(
            parse_discovery(&items(MAX_DISCOVERY_MEMBERS + 1), ISSUER).unwrap_err(),
            DiscoveryError::JsonLimit
        );
        // A nested object has the same limit.
        let nested = |n: usize| {
            let inner: Vec<String> = (0..n).map(|i| format!(r#""a{i}":1"#)).collect();
            format!(
                r#"{{{head},"mtls_endpoint_aliases":{{{}}}}}"#,
                inner.join(",")
            )
            .into_bytes()
        };
        assert!(parse_discovery(&nested(MAX_DISCOVERY_MEMBERS), ISSUER).is_ok());
        assert_eq!(
            parse_discovery(&nested(MAX_DISCOVERY_MEMBERS + 1), ISSUER).unwrap_err(),
            DiscoveryError::JsonLimit
        );
    }

    /// A large discovery document in the style of a self-hosted identity server, written by
    /// hand for this test with a neutral host. It is made up, not a recording of any server.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_large_made_up_keycloak_like_document_is_read() {
        const ISSUER: &str = "https://sso.example.test/realms/ci";
        let base = format!("{ISSUER}/protocol/openid-connect");
        let algs =
            r#""RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES384","ES512","EdDSA""#;
        let mut members: Vec<(String, String)> = Vec::new();
        let mut add = |name: &str, value: String| members.push((name.to_owned(), value));
        add("issuer", format!(r#""{ISSUER}""#));
        for (name, path) in [
            ("authorization_endpoint", "auth"),
            ("token_endpoint", "token"),
            ("introspection_endpoint", "token/introspect"),
            ("userinfo_endpoint", "userinfo"),
            ("end_session_endpoint", "logout"),
            ("check_session_iframe", "login-status-iframe.html"),
            ("revocation_endpoint", "revoke"),
            ("device_authorization_endpoint", "auth/device"),
            ("backchannel_authentication_endpoint", "ext/ciba/auth"),
            ("pushed_authorization_request_endpoint", "ext/par/request"),
        ] {
            add(name, format!(r#""{base}/{path}""#));
        }
        add("jwks_uri", format!(r#""{base}/certs""#));
        add(
            "registration_endpoint",
            format!(r#""{ISSUER}/clients-registrations/openid-connect""#),
        );
        for name in [
            "id_token_signing_alg_values_supported",
            "userinfo_signing_alg_values_supported",
            "request_object_signing_alg_values_supported",
            "token_endpoint_auth_signing_alg_values_supported",
            "introspection_endpoint_auth_signing_alg_values_supported",
            "authorization_signing_alg_values_supported",
            "revocation_endpoint_auth_signing_alg_values_supported",
            "backchannel_authentication_request_signing_alg_values_supported",
            "dpop_signing_alg_values_supported",
        ] {
            add(name, format!("[{algs}]"));
        }
        for name in [
            "id_token_encryption_alg_values_supported",
            "userinfo_encryption_alg_values_supported",
            "request_object_encryption_alg_values_supported",
            "authorization_encryption_alg_values_supported",
        ] {
            add(name, r#"["RSA-OAEP","RSA-OAEP-256","RSA1_5"]"#.to_owned());
        }
        for name in [
            "id_token_encryption_enc_values_supported",
            "userinfo_encryption_enc_values_supported",
            "request_object_encryption_enc_values_supported",
            "authorization_encryption_enc_values_supported",
        ] {
            add(name, r#"["A256GCM","A192GCM","A128GCM","A128CBC-HS256","A192CBC-HS384","A256CBC-HS512"]"#.to_owned());
        }
        for name in [
            "token_endpoint_auth_methods_supported",
            "introspection_endpoint_auth_methods_supported",
            "revocation_endpoint_auth_methods_supported",
        ] {
            add(name, r#"["private_key_jwt","client_secret_basic","client_secret_post","tls_client_auth","client_secret_jwt"]"#.to_owned());
        }
        add("grant_types_supported", r#"["authorization_code","implicit","refresh_token","password","client_credentials","urn:ietf:params:oauth:grant-type:device_code","urn:openid:params:grant-type:ciba"]"#.to_owned());
        add("response_types_supported", r#"["code","none","id_token","token","id_token token","code id_token","code token","code id_token token"]"#.to_owned());
        add(
            "response_modes_supported",
            r#"["query","fragment","form_post","query.jwt","fragment.jwt","form_post.jwt","jwt"]"#
                .to_owned(),
        );
        add(
            "subject_types_supported",
            r#"["public","pairwise"]"#.to_owned(),
        );
        add("acr_values_supported", r#"["0","1"]"#.to_owned());
        add(
            "prompt_values_supported",
            r#"["none","login","consent"]"#.to_owned(),
        );
        add(
            "code_challenge_methods_supported",
            r#"["plain","S256"]"#.to_owned(),
        );
        add("claim_types_supported", r#"["normal"]"#.to_owned());
        add(
            "backchannel_token_delivery_modes_supported",
            r#"["poll","ping"]"#.to_owned(),
        );
        let claims: Vec<String> = [
            "aud",
            "sub",
            "iss",
            "auth_time",
            "name",
            "given_name",
            "family_name",
            "preferred_username",
            "email",
            "acr",
            "azp",
            "email_verified",
            "nickname",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at",
            "phone_number",
            "phone_number_verified",
            "address",
            "middle_name",
            "groups",
            "roles",
            "realm_access",
            "resource_access",
            "sid",
        ]
        .iter()
        .map(|c| format!(r#""{c}""#))
        .collect();
        add("claims_supported", format!("[{}]", claims.join(",")));
        let scopes: Vec<String> = [
            "openid",
            "offline_access",
            "profile",
            "email",
            "address",
            "phone",
            "roles",
            "web-origins",
            "microprofile-jwt",
            "acr",
            "organization",
            "service_account",
            "groups",
            "ci",
        ]
        .iter()
        .map(|c| format!(r#""{c}""#))
        .collect();
        add("scopes_supported", format!("[{}]", scopes.join(",")));
        for name in [
            "frontchannel_logout_session_supported",
            "frontchannel_logout_supported",
            "claims_parameter_supported",
            "request_parameter_supported",
            "request_uri_parameter_supported",
            "require_request_uri_registration",
            "tls_client_certificate_bound_access_tokens",
            "backchannel_logout_supported",
            "backchannel_logout_session_supported",
            "require_pushed_authorization_requests",
            "authorization_response_iss_parameter_supported",
        ] {
            add(name, "true".to_owned());
        }
        let aliases: Vec<String> = [
            "token_endpoint",
            "revocation_endpoint",
            "introspection_endpoint",
            "device_authorization_endpoint",
            "registration_endpoint",
            "userinfo_endpoint",
            "pushed_authorization_request_endpoint",
            "backchannel_authentication_endpoint",
        ]
        .iter()
        .map(|n| {
            format!(r#""{n}":"https://mtls.sso.example.test/realms/ci/protocol/openid-connect/x""#)
        })
        .collect();
        add(
            "mtls_endpoint_aliases",
            format!("{{{}}}", aliases.join(",")),
        );
        // Vendor extensions, invented for this test.
        for i in 0..12 {
            add(&format!("x_made_up_feature_{i}"), "false".to_owned());
        }
        let text = format!(
            "{{{}}}",
            members
                .iter()
                .map(|(k, v)| format!(r#""{k}":{v}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        // More members than a token or a key set may have, fewer than the limit.
        assert!(members.len() > 64 && members.len() < MAX_DISCOVERY_MEMBERS);
        assert!(text.len() < MAX_DISCOVERY_BYTES);
        let d = parse_discovery(text.as_bytes(), ISSUER).unwrap();
        assert_eq!(d.jwks_uri(), format!("{base}/certs"));
        // The same document is refused by the limits for tokens and key sets.
        assert_eq!(json::parse(text.as_bytes()).err(), Some(JsonError::Limit));
    }

    /// The check for repeated names compares each new name with the earlier ones, which is
    /// quadratic. Run in release mode with `--ignored --nocapture` to see what one object with 256
    /// members costs. A document of 64 KiB can hold several such objects and cost more, a few
    /// milliseconds.
    #[test]
    #[ignore = "timing only"]
    fn timing_of_one_large_object() {
        let members: Vec<String> = (0..MAX_DISCOVERY_MEMBERS - 2)
            .map(|i| format!(r#""a-long-member-name-that-shares-a-prefix-{i:04}":0"#))
            .collect();
        let text = format!(
            r#"{{"issuer":"{ISSUER}","jwks_uri":"https://issuer.test/org/keys",{}}}"#,
            members.join(",")
        );
        let start = std::time::Instant::now();
        for _ in 0..1000 {
            assert!(parse_discovery(text.as_bytes(), ISSUER).is_ok());
        }
        eprintln!("256 members: {:?} per document", start.elapsed() / 1000);
    }

    proptest! {
        #[test]
        fn no_bytes_make_it_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048), issuer in ".{0,40}") {
            let _ = parse_discovery(&bytes, &issuer);
        }

        #[test]
        fn nearly_valid_documents_never_panic(prefix in ".{0,10}", tail in ".{0,10}") {
            let text = format!(r#"{prefix}{{"issuer":"https://issuer.test/org","jwks_uri":"https://issuer.test/org/k"}}{tail}"#);
            let _ = parse_discovery(text.as_bytes(), ISSUER);
        }
    }
}
