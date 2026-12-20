//! The webhook's address rules (ADR 0024, "Address checks (SSRF)"): the shared rules of
//! [`crate::outbound::address`] with the webhook's wording on top.
//!
//! The URL parser, the address classes, the policy and the resolvers are shared, and are
//! re-exported here under the paths the webhook and its callers have always used. What is the
//! webhook's own: [`UrlError`], whose texts name `serafd webhook set` as the next step, and
//! [`Blocked`], which adds the sentence a refused address gets in the log, a test answer and the
//! history.

use std::net::IpAddr;
use std::ops::Deref;

use crate::outbound::address as shared;
pub use crate::outbound::address::{
    Class, Host, MAX_URL_LEN, Policy, Resolver, Scheme, SystemResolver, Target, classify,
};

/// Why a URL is not usable. Every text says what to do next.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    /// Empty, too long, or not plain ASCII.
    #[error(
        "the webhook URL must be ASCII, at most 2048 bytes, with no spaces or control characters: use punycode for an international host name and a shorter URL if it is too long, then run `serafd webhook set` and type the URL again"
    )]
    Form,
    /// Not `https://` or `http://`.
    #[error(
        "the webhook URL must start with https://: fix the URL and run `serafd webhook set` and type the URL again"
    )]
    Scheme,
    /// `http://` without allow internal targets.
    #[error(
        "the webhook URL must start with https://. Plain http:// is allowed only for internal targets: run `serafd webhook set --allow-internal` and type the URL in the container"
    )]
    PlainHttp,
    /// A user name or password in the URL.
    #[error(
        "the webhook URL must not contain a user name or password: put a token in the path or query instead, then run `serafd webhook set` and type the URL again"
    )]
    UserInfo,
    /// A `#` fragment.
    #[error(
        "the webhook URL must not contain a fragment (a `#` part): remove it, a receiver never sees it, then run `serafd webhook set` and type the URL again"
    )]
    Fragment,
    /// Not a host name or a canonical address.
    #[error(
        "the webhook URL has a host that is neither a DNS name (letters, digits, hyphens and dots, not ending in a number) nor a canonical IPv4 or [IPv6] address: write the host as a DNS name or in the usual dotted form, then run `serafd webhook set` and type the URL again"
    )]
    Host,
    /// A port that is not 1 to 65535.
    #[error(
        "the webhook URL has a port that is not a number from 1 to 65535: fix the port, then run `serafd webhook set` and type the URL again"
    )]
    Port,
    /// A path or query hyper cannot send.
    #[error(
        "the webhook URL has a path or query that cannot be sent: remove spaces and unusual characters or percent-encode them, then run `serafd webhook set` and type the URL again"
    )]
    Path,
}

impl From<shared::UrlError> for UrlError {
    fn from(e: shared::UrlError) -> Self {
        match e {
            shared::UrlError::Form => Self::Form,
            shared::UrlError::Scheme => Self::Scheme,
            shared::UrlError::PlainHttp => Self::PlainHttp,
            shared::UrlError::UserInfo => Self::UserInfo,
            shared::UrlError::Fragment => Self::Fragment,
            shared::UrlError::Host => Self::Host,
            shared::UrlError::Port => Self::Port,
            shared::UrlError::Path => Self::Path,
        }
    }
}

/// Parses and checks a webhook URL.
///
/// # Errors
///
/// [`UrlError`], with the rule that was broken.
pub fn parse(url: &str, allow_internal: bool) -> Result<Target, UrlError> {
    // The webhook's one switch allows both: private addresses, and plain http:// to them.
    let schemes = if allow_internal {
        shared::Schemes::HttpsOrInternalHttp
    } else {
        shared::Schemes::HttpsOnly
    };
    shared::parse(url, schemes).map_err(UrlError::from)
}

/// An address that may not be connected to, as the webhook words it: the shared
/// [`shared::Blocked`] (reachable through `Deref`) and [`Blocked::message`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blocked(pub shared::Blocked);

impl Deref for Blocked {
    type Target = shared::Blocked;

    fn deref(&self) -> &shared::Blocked {
        &self.0
    }
}

impl From<shared::Blocked> for Blocked {
    fn from(b: shared::Blocked) -> Self {
        Self(b)
    }
}

/// `a` or `an` for the kind text, by sound: `an unspecified`, but `a unique local`, `a private`
/// and `a 6to4` (said "six").
fn article(kind: &str) -> &'static str {
    let vowel = kind.starts_with(['a', 'e', 'i', 'o', 'u']);
    if vowel && !kind.starts_with("uni") {
        "an"
    } else {
        "a"
    }
}

impl Blocked {
    /// The refusal for a log, a test answer or the history: what was refused and what to do.
    /// `host` is the URL's host as written.
    #[must_use]
    pub fn message(&self, host: &str) -> String {
        let literal = host == self.addr.to_string() || host == format!("[{}]", self.addr);
        let kind = self.kind;
        let a = article(kind);
        let what = if literal {
            format!("{} is {a} {kind}", self.addr)
        } else {
            format!("{host} resolves to {}, {a} {kind}", self.addr)
        };
        if self.public_http {
            format!(
                "Webhook not sent: {what} address, and plain http:// is only for internal receivers: use an https:// URL for a public receiver, with `serafd webhook set` and type the URL."
            )
        } else if self.never {
            format!(
                "Webhook not sent: {what} address that is never allowed: set another receiver with `serafd webhook set` and type the URL."
            )
        } else {
            format!(
                "Webhook not sent: {what} address. Use a public address, or allow internal targets in the container with `serafd webhook set --allow-internal` and type the URL."
            )
        }
    }
}

/// [`shared::check_all_http`] for a plain `http://` target: every address must also be an
/// internal one.
///
/// # Errors
///
/// The first address that is blocked, or public.
pub fn check_all_http(addrs: &[IpAddr], policy: Policy) -> Result<(), Blocked> {
    shared::check_all_http(addrs, policy).map_err(Blocked)
}

/// Checks every address of an answer: if any one is blocked, the whole answer is.
///
/// # Errors
///
/// The first blocked address.
pub fn check_all(addrs: &[IpAddr], policy: Policy) -> Result<(), Blocked> {
    shared::check_all(addrs, policy).map_err(Blocked)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_url_rules_each_refuse_with_the_next_step() {
        use UrlError as E;
        let long = format!("https://e.org/{}", "a".repeat(2048));
        let cases: [(&str, bool, UrlError); 26] = [
            ("", false, E::Form),
            (&long, false, E::Form),
            ("https://e.org/a b", false, E::Form),
            ("https://e.org/\u{e9}", false, E::Form),
            ("https://e.org/\n", false, E::Form),
            ("ftp://e.org/", false, E::Scheme),
            ("//e.org/", false, E::Scheme),
            ("e.org/x", false, E::Scheme),
            ("http://e.org/", false, E::PlainHttp),
            ("https://user:pw@e.org/", false, E::UserInfo),
            ("https://user@e.org/", false, E::UserInfo),
            ("https://e.org/x#frag", false, E::Fragment),
            ("https://e.org#frag", false, E::Fragment),
            ("https://2130706433/", false, E::Host),
            ("https://0x7f.1/", false, E::Host),
            ("https://127.1/", false, E::Host),
            ("https://0x7f.0x0.0x0.0x1/", false, E::Host),
            ("https://0x7f000001/", false, E::Host),
            ("https://0X7F.1/", false, E::Host),
            ("https://0x/", false, E::Host),
            ("https://010.0.0.1/", false, E::Host),
            ("https://1.2.3.4.5/", false, E::Host),
            ("https://e.org./", false, E::Host),
            ("https://-e.org/", false, E::Host),
            ("https://e_e.org/", false, E::Host),
            ("https://[fe80::1%eth0]/", false, E::Host),
        ];
        for (url, internal, want) in cases {
            let got = parse(url, internal).unwrap_err();
            assert_eq!(got, want, "{url}");
            let text = got.to_string();
            assert!(
                text.contains("run `serafd")
                    || text.contains("use ")
                    || text.contains("fix ")
                    || text.contains("Put a token")
                    || text.contains("remove ")
                    || text.contains("write the host"),
                "no next step in: {text}"
            );
        }
        for url in [
            "https://e.org:0/",
            "https://e.org:65536/",
            "https://e.org:080/",
            "https://e.org:/",
            "https://e.org:x/",
            "https://e.org:1:2/",
            "https://[::1]x/",
            "https://[::1/",
        ] {
            assert!(parse(url, false).is_err(), "{url}");
        }
        assert_eq!(parse("https://e.org:0/", false).unwrap_err(), E::Port);
    }

    #[test]
    fn plain_http_to_a_public_address_is_refused_with_the_next_step() {
        let b =
            check_all_http(&[ip("10.0.4.7"), ip("93.184.216.34")], Policy::new(true)).unwrap_err();
        assert!(b.public_http && !b.never);
        assert_eq!(
            b.message("hooks.example.com"),
            "Webhook not sent: hooks.example.com resolves to 93.184.216.34, a public address, and plain http:// is only for internal receivers: use an https:// URL for a public receiver, with `serafd webhook set` and type the URL."
        );
        assert!(
            b.message("93.184.216.34")
                .contains("93.184.216.34 is a public")
        );
    }

    #[test]
    fn the_refusals_name_the_host_the_address_and_what_to_do() {
        let b = check_all(&[ip("10.0.4.7")], Policy::new(false)).unwrap_err();
        assert_eq!(
            b.message("hooks.example.com"),
            "Webhook not sent: hooks.example.com resolves to 10.0.4.7, a private address. Use a public address, or allow internal targets in the container with `serafd webhook set --allow-internal` and type the URL."
        );
        let b = check_all(&[ip("169.254.169.254")], Policy::new(true)).unwrap_err();
        assert_eq!(
            b.message("hooks.example.com"),
            "Webhook not sent: hooks.example.com resolves to 169.254.169.254, a link-local address that is never allowed: set another receiver with `serafd webhook set` and type the URL."
        );
        // A literal host is not "resolved".
        assert_eq!(
            b.message("169.254.169.254"),
            "Webhook not sent: 169.254.169.254 is a link-local address that is never allowed: set another receiver with `serafd webhook set` and type the URL."
        );
        let b = check_all(&[ip("fd12::1")], Policy::new(false)).unwrap_err();
        assert!(
            b.message("[fd12::1]")
                .contains("fd12::1 is a unique local address")
        );
    }

    #[test]
    fn every_kind_gets_the_article_that_fits_its_sound() {
        let expected = [
            ("unspecified (this network)", "an"),
            ("unspecified", "an"),
            ("loopback", "a"),
            ("link-local", "a"),
            ("reserved (IETF protocol assignments)", "a"),
            ("reserved (IPv4-compatible)", "a"),
            ("reserved (6to4 relay)", "a"),
            ("reserved", "a"),
            ("documentation", "a"),
            ("benchmarking", "a"),
            ("multicast", "a"),
            ("cloud metadata", "a"),
            ("discard-only", "a"),
            ("site-local (deprecated)", "a"),
            ("6to4", "a"),
            ("private", "a"),
            ("shared (carrier-grade NAT)", "a"),
            ("local NAT64", "a"),
            ("unique local", "a"),
            ("public", "a"),
        ];
        // Every kind the classifier can name is in the table.
        let named = shared::NEVER
            .iter()
            .map(|n| n.2)
            .chain(shared::INTERNAL.iter().map(|n| n.2))
            .chain(
                [
                    "::",
                    "::1",
                    "::2",
                    "fe80::1",
                    "fec0::1",
                    "ff02::1",
                    "2001:db8::1",
                    "100::1",
                    "2001::1",
                    "2002::1",
                    "64:ff9b:1::1",
                    "fd12::1",
                ]
                .iter()
                .filter_map(|a| match classify(ip(a)) {
                    Class::Internal(k) | Class::Never(k) => Some(k),
                    Class::Public => None,
                }),
            );
        for kind in named {
            assert!(expected.iter().any(|(k, _)| *k == kind), "{kind}");
        }
        for (kind, a) in expected {
            let b = Blocked(shared::Blocked {
                addr: ip("10.0.4.7"),
                kind,
                never: false,
                public_http: false,
            });
            assert!(
                b.message("10.0.4.7")
                    .starts_with(&format!("Webhook not sent: 10.0.4.7 is {a} {kind} address")),
                "{kind}"
            );
            assert!(
                b.message("hooks.example.com")
                    .contains(&format!("resolves to 10.0.4.7, {a} {kind} address")),
                "{kind}"
            );
        }
    }
}
