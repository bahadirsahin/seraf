//! One refresh: the discovery document, then the key set it points to.
//!
//! Both requests go through the shared outbound client (ADR 0024): HTTPS only, also for an
//! issuer on a private address; no redirects; no proxy; answer status 200 only; the size of
//! each body is limited. Nothing the issuer says is kept in an error or a log line.

use seraf_oidc::{
    DiscoveryError, KeySet, KeySetError, MAX_DISCOVERY_BYTES, MAX_KEY_SET_BYTES, parse_discovery,
};
use std::time::Duration;

use sha2::{Digest as _, Sha256};

use super::JwksRule;
use crate::outbound::address::{self, Schemes};
use crate::outbound::client::{BodyHandling, Client, Method, Reason, Request};

/// Why a fetch did not give a key set. A fixed word: never a part of an answer, a key id or
/// an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The issuer's URL, or the `jwks_uri`, is not a URL that may be fetched (not `https`, a
    /// query or fragment on the issuer, a numeric host that is not canonical, and so on).
    BadUrl,
    /// An address check refused the target: a private or special address without the
    /// operator's permission for this issuer.
    Blocked,
    /// The name did not resolve.
    DnsFailed,
    /// Nobody accepted a connection.
    ConnectFailed,
    /// A timeout, of one request or of the whole refresh.
    Timeout,
    /// The TLS handshake failed: the certificate does not verify, or the protocol.
    TlsFailed,
    /// The answer was not HTTP, its head was over the limit, or its body was cut short.
    BadResponse,
    /// A body over the size limit.
    TooLarge,
    /// The answer was a redirect. It is never followed.
    Redirect,
    /// Any answer status other than 200 that is not a redirect.
    Status,
    /// The discovery document was refused.
    Discovery(DiscoveryError),
    /// The `jwks_uri` is not what the issuer's key rule allows.
    JwksUriRefused,
    /// The key set was refused.
    Keys(KeySetError),
    /// serafd could not do it: a request that cannot be built, a thread that cannot start.
    Internal,
}

impl FetchError {
    /// A short stable word for logs and for `serafd status`. It never changes between releases.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            FetchError::BadUrl => "fetch-url",
            FetchError::Blocked => "fetch-blocked",
            FetchError::DnsFailed => "fetch-dns",
            FetchError::ConnectFailed => "fetch-connect",
            FetchError::Timeout => "fetch-timeout",
            FetchError::TlsFailed => "fetch-tls",
            FetchError::BadResponse => "fetch-response",
            FetchError::TooLarge => "fetch-too-large",
            FetchError::Redirect => "fetch-redirect",
            FetchError::Status => "fetch-status",
            FetchError::Discovery(e) => e.code(),
            FetchError::JwksUriRefused => "fetch-jwks-uri-refused",
            FetchError::Keys(e) => e.code(),
            FetchError::Internal => "fetch-internal",
        }
    }
}

impl From<Reason> for FetchError {
    fn from(reason: Reason) -> Self {
        match reason {
            Reason::Blocked => FetchError::Blocked,
            Reason::DnsFailed => FetchError::DnsFailed,
            Reason::ConnectFailed => FetchError::ConnectFailed,
            Reason::Timeout => FetchError::Timeout,
            Reason::TlsFailed => FetchError::TlsFailed,
            Reason::BadResponse => FetchError::BadResponse,
            Reason::BodyTooLarge => FetchError::TooLarge,
            Reason::Internal => FetchError::Internal,
        }
    }
}

/// The path that is added to the issuer's URL.
const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";

/// The URL of the discovery document: the issuer URL without one trailing `/`, then
/// [`DISCOVERY_PATH`]. An issuer URL with a query or fragment has no such document.
///
/// Only one slash is removed. `https://a.test//` becomes `https://a.test/` plus the path, which
/// is a different document than for `https://a.test`, as the issuer is a different string.
pub(super) fn discovery_url(issuer: &str) -> Result<String, FetchError> {
    if issuer.contains(['?', '#']) {
        return Err(FetchError::BadUrl);
    }
    let base = issuer.strip_suffix('/').unwrap_or(issuer);
    Ok(format!("{base}{DISCOVERY_PATH}"))
}

/// Whether the discovery document may point to `jwks_uri` under the issuer's rule.
pub(super) fn jwks_allowed(rule: &JwksRule, issuer: &str, jwks_uri: &str) -> bool {
    match rule {
        JwksRule::Exact(expected) => jwks_uri == expected,
        JwksRule::UnderIssuer => under_issuer(issuer, jwks_uri),
    }
}

/// The same origin (scheme, host and port), and a path of whole segments below the issuer's
/// path. Refused: a query, a `%` escape, an empty segment, `.` or `..` in either path, and any
/// character in a segment of the key URL other than letters, digits, `.`, `_`, `~` and `-`
/// (so no `;` parameters such as `..;`, which some servers read as a dot segment). Nothing may
/// depend on how a server would read the path.
fn under_issuer(issuer: &str, jwks_uri: &str) -> bool {
    let (Ok(issuer), Ok(jwks)) = (
        address::parse(issuer, Schemes::HttpsOnly),
        address::parse(jwks_uri, Schemes::HttpsOnly),
    ) else {
        return false;
    };
    if issuer.origin() != jwks.origin() {
        return false;
    }
    let (issuer_path, jwks_path) = (&**issuer.path_and_query, &**jwks.path_and_query);
    if issuer_path.contains(['?', '%']) || jwks_path.contains(['?', '%']) {
        return false;
    }
    let plain = |segment: &str| !segment.is_empty() && segment != "." && segment != "..";
    let safe = |segment: &str| {
        plain(segment)
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    };
    // "" for an issuer at the root; "/org" for "/org" and for "/org/".
    let base = issuer_path.strip_suffix('/').unwrap_or(issuer_path);
    if !base.split('/').skip(1).all(plain) {
        return false;
    }
    let Some(rest) = jwks_path
        .strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    // One trailing slash is fine; the part before it must be a real path.
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    // Every segment of the key URL, the issuer's own part included, is plain and safe.
    !rest.is_empty() && base.split('/').skip(1).all(safe) && rest.split('/').all(safe)
}

/// GET `url`, answer status 200 only, the body at most `limit` bytes.
async fn get(
    client: &Client,
    url: &str,
    allow_private: bool,
    limit: usize,
) -> Result<Vec<u8>, FetchError> {
    let target = address::parse(url, Schemes::HttpsOnly).map_err(|_| FetchError::BadUrl)?;
    let request = Request {
        target,
        allow_internal: allow_private,
        method: Method::Get,
        headers: vec![
            ("accept", "application/json".to_owned()),
            ("user-agent", format!("seraf/{}", env!("CARGO_PKG_VERSION"))),
            ("connection", "close".to_owned()),
        ],
        body: Vec::new(),
        answer_body: BodyHandling::Collect { limit },
    };
    let response = client
        .send(&request)
        .await
        .map_err(|e| FetchError::from(e.reason))?;
    match response.status {
        200 => Ok(response.body),
        300..=399 => Err(FetchError::Redirect),
        _ => Err(FetchError::Status),
    }
}

/// What a refresh found: the key set, and a digest of the document it was read from, so that a
/// refresh that finds the same document again is recognised.
pub(super) struct Fetched {
    pub(super) set: KeySet,
    pub(super) digest: [u8; 32],
    /// The monotonic and wall-clock time at which the refresh started. The age of the keys is
    /// counted from here, not from the end, so a clock that jumps while the answer is on its
    /// way cannot make old keys look fresh.
    pub(super) started: (Duration, i64),
}

/// The whole refresh of one issuer. The caller applies the time limit of the whole refresh.
pub(super) async fn fetch_keys(
    client: &Client,
    issuer: &str,
    allow_private: bool,
    rule: &JwksRule,
    started: (Duration, i64),
) -> Result<Fetched, FetchError> {
    let url = discovery_url(issuer)?;
    let body = get(client, &url, allow_private, MAX_DISCOVERY_BYTES).await?;
    let discovery = parse_discovery(&body, issuer).map_err(FetchError::Discovery)?;
    if !jwks_allowed(rule, issuer, discovery.jwks_uri()) {
        return Err(FetchError::JwksUriRefused);
    }
    let body = get(
        client,
        discovery.jwks_uri(),
        allow_private,
        MAX_KEY_SET_BYTES,
    )
    .await?;
    let set = KeySet::parse(&body).map_err(FetchError::Keys)?;
    Ok(Fetched {
        set,
        digest: Sha256::digest(&body).into(),
        started,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_discovery_url_drops_exactly_one_trailing_slash() {
        let d = |s: &str| discovery_url(s).unwrap();
        assert_eq!(
            d("https://a.test"),
            "https://a.test/.well-known/openid-configuration"
        );
        assert_eq!(
            d("https://a.test/"),
            "https://a.test/.well-known/openid-configuration"
        );
        assert_eq!(
            d("https://a.test/org"),
            "https://a.test/org/.well-known/openid-configuration"
        );
        assert_eq!(
            d("https://a.test/org/"),
            "https://a.test/org/.well-known/openid-configuration"
        );
        assert_eq!(
            d("https://a.test/org//"),
            "https://a.test/org//.well-known/openid-configuration"
        );
        assert_eq!(
            discovery_url("https://a.test/?x=1"),
            Err(FetchError::BadUrl)
        );
        assert_eq!(discovery_url("https://a.test/#x"), Err(FetchError::BadUrl));
    }

    fn under(issuer: &str, jwks: &str) -> bool {
        jwks_allowed(&JwksRule::UnderIssuer, issuer, jwks)
    }

    #[test]
    fn under_issuer_accepts_the_same_origin_and_a_path_below() {
        assert!(under("https://a.test/org", "https://a.test/org/keys"));
        assert!(under("https://a.test/org/", "https://a.test/org/keys"));
        assert!(under(
            "https://a.test/org",
            "https://a.test/org/a/b/keys.json"
        ));
        assert!(under("https://a.test", "https://a.test/keys"));
        assert!(under("https://a.test/", "https://a.test/a/keys"));
        assert!(under("https://A.test:443/org", "https://a.test/org/keys"));
        assert!(under(
            "https://a.test:8443/org",
            "https://a.test:8443/org/keys"
        ));
        assert!(under("https://a.test/org", "https://a.test/org/keys/"));
    }

    #[test]
    fn under_issuer_refuses_another_origin() {
        for jwks in [
            "https://b.test/org/keys",
            "https://a.test.evil.test/org/keys",
            "https://a.test:8443/org/keys",
            "https://sub.a.test/org/keys",
            "http://a.test/org/keys",
        ] {
            assert!(!under("https://a.test/org", jwks), "{jwks}");
        }
        assert!(!under("https://a.test:8443/org", "https://a.test/org/keys"));
    }

    #[test]
    fn under_issuer_compares_whole_segments() {
        assert!(!under(
            "https://a.test/org",
            "https://a.test/organisation/keys"
        ));
        assert!(!under("https://a.test/org", "https://a.test/org"));
        assert!(!under("https://a.test/org", "https://a.test/org/"));
        assert!(!under("https://a.test/org", "https://a.test/or/keys"));
        assert!(!under("https://a.test/org/team", "https://a.test/org/keys"));
        assert!(!under("https://a.test/org", "https://a.test/keys"));
        assert!(!under("https://a.test", "https://a.test/"));
        assert!(!under("https://a.test", "https://a.test"));
    }

    #[test]
    fn under_issuer_refuses_dots_escapes_queries_and_empty_segments() {
        for jwks in [
            "https://a.test/org/../keys",
            "https://a.test/org/./keys",
            "https://a.test/org/keys/..",
            "https://a.test/org/%2e%2e/keys",
            "https://a.test/org/ke%79s",
            "https://a.test/org/keys?x=1",
            "https://a.test/org//keys",
            "https://a.test/org/keys//",
            "https://a.test/org/a\\b",
        ] {
            assert!(!under("https://a.test/org", jwks), "{jwks}");
        }
        for issuer in [
            "https://a.test/org/../x",
            "https://a.test/o%72g",
            "https://a.test//org",
            "https://a.test/org?x=1",
        ] {
            assert!(!under(issuer, "https://a.test/org/keys"), "{issuer}");
        }
        // `;` parameters and other characters that a server may read as path syntax.
        for jwks in [
            "https://a.test/org/..;/evil/keys",
            "https://a.test/org/..;x=1/keys",
            "https://a.test/org/.;/keys",
            "https://a.test/org/keys;v=1",
            "https://a.test/org/ke ys",
            "https://a.test/org/ke:ys",
            "https://a.test/org/k@ys",
            "https://a.test/org/ke,ys",
        ] {
            assert!(!under("https://a.test/org", jwks), "{jwks}");
        }
        // The dot segments of the issuer's own path.
        assert!(!under(
            "https://a.test/org/../x",
            "https://a.test/org/../x/keys"
        ));
        assert!(!under(
            "https://a.test/org/./x",
            "https://a.test/org/./x/keys"
        ));
        // The same characters in the issuer's own path.
        assert!(!under("https://a.test/org;x", "https://a.test/org;x/keys"));
        assert!(!under("https://a.test/..;/x", "https://a.test/..;/x/keys"));
        // A fragment makes the URL unparsable.
        assert!(!under("https://a.test/org", "https://a.test/org/keys#x"));
        assert!(!under("https://a.test/org", ""));
        assert!(!under("", "https://a.test/org/keys"));
    }

    #[test]
    fn the_exact_rule_compares_the_whole_string() {
        let rule = JwksRule::Exact("https://a.test/jwks".to_owned());
        assert!(jwks_allowed(&rule, "https://a.test", "https://a.test/jwks"));
        for other in [
            "https://a.test/jwks/",
            "https://a.test/jwks?x=1",
            "https://A.test/jwks",
            "https://a.test/jwk",
            "https://a.test/jwks2",
            "http://a.test/jwks",
            "https://b.test/jwks",
            "",
        ] {
            assert!(!jwks_allowed(&rule, "https://a.test", other), "{other}");
        }
    }

    #[test]
    fn every_code_is_a_distinct_fixed_word() {
        let all = [
            FetchError::BadUrl,
            FetchError::Blocked,
            FetchError::DnsFailed,
            FetchError::ConnectFailed,
            FetchError::Timeout,
            FetchError::TlsFailed,
            FetchError::BadResponse,
            FetchError::TooLarge,
            FetchError::Redirect,
            FetchError::Status,
            FetchError::Discovery(DiscoveryError::BadJson),
            FetchError::JwksUriRefused,
            FetchError::Keys(KeySetError::BadJson),
            FetchError::Internal,
        ];
        let codes: std::collections::BTreeSet<_> = all.iter().map(FetchError::code).collect();
        assert_eq!(codes.len(), all.len());
        for code in codes {
            assert!(
                code.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "{code}"
            );
        }
    }
}
