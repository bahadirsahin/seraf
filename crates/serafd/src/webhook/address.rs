//! The webhook's address rules (ADR 0024, "Address checks (SSRF)"): what a URL may look like,
//! and which addresses it may resolve to.
//!
//! A URL is parsed here, not by a library that is lenient about numeric hosts and user
//! information. It is checked at save and again at every send. At every send the name is
//! resolved once, every address that came back is classified, and if any one is blocked
//! nothing is sent. The client then connects to those checked addresses only, so an answer
//! that changes between the check and the connect (DNS rebinding) cannot reach another one.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::str::FromStr;

use zeroize::Zeroizing;

/// The longest URL, in bytes.
pub const MAX_URL_LEN: usize = 2048;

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

/// `http` or `https`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// TLS, verified against the public web roots.
    Https,
    /// Plain text, for internal targets only.
    Http,
}

impl Scheme {
    const fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }
}

/// The host of a URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    /// A DNS name, lower case.
    Name(String),
    /// An address literal.
    Ip(IpAddr),
}

impl Host {
    /// The host as it is written in a URL or `Host` header (IPv6 in brackets).
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Name(n) => n.clone(),
            Self::Ip(IpAddr::V6(a)) => format!("[{a}]"),
            Self::Ip(a) => a.to_string(),
        }
    }
}

/// A parsed webhook URL. The path and query may carry a token: they are zeroized on drop,
/// hidden from `Debug`, and not part of [`Target::origin`].
#[derive(Clone)]
pub struct Target {
    /// `http` or `https`.
    pub scheme: Scheme,
    /// The host.
    pub host: Host,
    /// The port, the scheme's default if none was written.
    pub port: u16,
    /// The request target: path and query, at least `/`.
    pub path_and_query: Zeroizing<String>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Target({})", self.origin())
    }
}

impl Target {
    /// `scheme://host[:port]`, the only part of a URL that is logged or audited.
    #[must_use]
    pub fn origin(&self) -> String {
        let default = self.port == self.scheme.default_port();
        if default {
            format!("{}://{}", self.scheme.as_str(), self.host.text())
        } else {
            format!(
                "{}://{}:{}",
                self.scheme.as_str(),
                self.host.text(),
                self.port
            )
        }
    }

    /// The value of the `Host` header.
    #[must_use]
    pub fn host_header(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host.text()
        } else {
            format!("{}:{}", self.host.text(), self.port)
        }
    }
}

/// Parses and checks a webhook URL.
///
/// # Errors
///
/// [`UrlError`], with the rule that was broken.
pub fn parse(url: &str, allow_internal: bool) -> Result<Target, UrlError> {
    if url.is_empty() || url.len() > MAX_URL_LEN || !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(UrlError::Form);
    }
    let lower_prefix = |p: &str| {
        url.get(..p.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p))
    };
    let (scheme, rest) = if lower_prefix("https://") {
        (Scheme::Https, &url["https://".len()..])
    } else if lower_prefix("http://") {
        if !allow_internal {
            return Err(UrlError::PlainHttp);
        }
        (Scheme::Http, &url["http://".len()..])
    } else {
        return Err(UrlError::Scheme);
    };
    if rest.contains('#') {
        return Err(UrlError::Fragment);
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') {
        return Err(UrlError::UserInfo);
    }
    let (host, port) = split_host_port(authority)?;
    let host = parse_host(host)?;
    let port = match port {
        None => scheme.default_port(),
        Some(p) => parse_port(p)?,
    };
    let path = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_owned()
    };
    // Whatever hyper would refuse to send is refused here, at save, not at the first send.
    path.parse::<hyper::http::uri::PathAndQuery>()
        .map_err(|_| UrlError::Path)?;
    if path.contains('\\') {
        return Err(UrlError::Path);
    }
    Ok(Target {
        scheme,
        host,
        port,
        path_and_query: Zeroizing::new(path),
    })
}

fn split_host_port(authority: &str) -> Result<(&str, Option<&str>), UrlError> {
    if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner.split_once(']').ok_or(UrlError::Host)?;
        return match after {
            "" => Ok((&authority[..host.len() + 2], None)),
            _ => match after.strip_prefix(':') {
                Some(port) => Ok((&authority[..host.len() + 2], Some(port))),
                None => Err(UrlError::Host),
            },
        };
    }
    match authority.split_once(':') {
        None => Ok((authority, None)),
        Some((host, port)) if !port.contains(':') => Ok((host, Some(port))),
        Some(_) => Err(UrlError::Host),
    }
}

fn parse_port(text: &str) -> Result<u16, UrlError> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UrlError::Port);
    }
    match text.parse::<u16>() {
        Ok(p) if p != 0 && !text.starts_with('0') => Ok(p),
        _ => Err(UrlError::Port),
    }
}

fn parse_host(text: &str) -> Result<Host, UrlError> {
    if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
        // No zone identifier: `%eth0` names an interface of this machine.
        let ip = Ipv6Addr::from_str(inner).map_err(|_| UrlError::Host)?;
        return Ok(Host::Ip(IpAddr::V6(ip)));
    }
    if text.is_empty() || text.len() > 253 {
        return Err(UrlError::Host);
    }
    let labels: Vec<&str> = text.split('.').collect();
    let all_digits = |l: &str| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit());
    // `0x7f`, `0X0`: a hexadecimal number as a label.
    let hex_number = |l: &str| {
        l.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x"))
            && l[2..].bytes().all(|b| b.is_ascii_hexdigit())
    };
    // Every label a number: some resolvers read `0x7f.0x0.0x0.0x1` or `0x7f000001` as an
    // address. They are numeric host forms and are refused, whatever they would resolve to.
    if labels.iter().all(|l| all_digits(l) || hex_number(l))
        && !text
            .parse::<Ipv4Addr>()
            .is_ok_and(|ip| ip.to_string() == text)
    {
        return Err(UrlError::Host);
    }
    // Dotted or plain numbers are an address or nothing: `2130706433` and `127.1` are not
    // names, and an address is accepted only in its canonical form.
    if labels.last().is_some_and(|l| all_digits(l)) {
        let ip = Ipv4Addr::from_str(text).map_err(|_| UrlError::Host)?;
        return if ip.to_string() == text {
            Ok(Host::Ip(IpAddr::V4(ip)))
        } else {
            Err(UrlError::Host)
        };
    }
    for label in &labels {
        let ok = (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return Err(UrlError::Host);
        }
    }
    Ok(Host::Name(text.to_ascii_lowercase()))
}

// ---- classification ----

/// How an address is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Allowed.
    Public,
    /// Private: allowed only with allow internal targets. The word names the range.
    Internal(&'static str),
    /// Never allowed. The word names the range.
    Never(&'static str),
}

const fn v4_in(ip: Ipv4Addr, net: [u8; 4], bits: u32) -> bool {
    let (a, n) = (u32::from_be_bytes(ip.octets()), u32::from_be_bytes(net));
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    a & mask == n & mask
}

fn v6_in(ip: Ipv6Addr, net: Ipv6Addr, bits: u32) -> bool {
    let (a, n) = (u128::from(ip), u128::from(net));
    let mask = if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits)
    };
    a & mask == n & mask
}

const NEVER: [([u8; 4], u32, &str); 11] = [
    ([0, 0, 0, 0], 8, "unspecified (this network)"),
    ([127, 0, 0, 0], 8, "loopback"),
    ([169, 254, 0, 0], 16, "link-local"),
    ([192, 0, 0, 0], 24, "reserved (IETF protocol assignments)"),
    ([192, 0, 2, 0], 24, "documentation"),
    ([198, 51, 100, 0], 24, "documentation"),
    ([203, 0, 113, 0], 24, "documentation"),
    ([198, 18, 0, 0], 15, "benchmarking"),
    ([192, 88, 99, 0], 24, "reserved (6to4 relay)"),
    ([224, 0, 0, 0], 4, "multicast"),
    ([240, 0, 0, 0], 4, "reserved"),
];

const INTERNAL: [([u8; 4], u32, &str); 4] = [
    ([10, 0, 0, 0], 8, "private"),
    ([172, 16, 0, 0], 12, "private"),
    ([192, 168, 0, 0], 16, "private"),
    ([100, 64, 0, 0], 10, "shared (carrier-grade NAT)"),
];

/// Judges an IPv4 address.
fn classify_v4(ip: Ipv4Addr) -> Class {
    // Never, even with allow internal targets.
    if ip == Ipv4Addr::new(100, 100, 100, 200) || ip == Ipv4Addr::new(168, 63, 129, 16) {
        return Class::Never("cloud metadata");
    }
    for (net, bits, word) in NEVER {
        if v4_in(ip, net, bits) {
            return Class::Never(word);
        }
    }
    for (net, bits, word) in INTERNAL {
        if v4_in(ip, net, bits) {
            return Class::Internal(word);
        }
    }
    Class::Public
}

/// Judges an IPv6 address. IPv4-mapped and NAT64 addresses are judged by the IPv4 address
/// inside them.
fn classify_v6(ip: Ipv6Addr) -> Class {
    let seg = ip.segments();
    let embedded = |ip: Ipv6Addr| {
        let o = ip.octets();
        Ipv4Addr::new(o[12], o[13], o[14], o[15])
    };
    // Mapped (::ffff:0:0/96): the IPv4 address is what is reached.
    if v6_in(ip, Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96) {
        return classify_v4(embedded(ip));
    }
    // NAT64 well-known prefix (64:ff9b::/96): the same.
    if v6_in(ip, Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96) {
        return classify_v4(embedded(ip));
    }
    if ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
        return Class::Never("cloud metadata");
    }
    if ip.is_unspecified() {
        return Class::Never("unspecified");
    }
    if ip.is_loopback() {
        return Class::Never("loopback");
    }
    // ::/96, the deprecated IPv4-compatible form (::a.b.c.d).
    if v6_in(ip, Ipv6Addr::UNSPECIFIED, 96) {
        return Class::Never("reserved (IPv4-compatible)");
    }
    if seg[0] & 0xffc0 == 0xfe80 {
        return Class::Never("link-local");
    }
    if seg[0] & 0xffc0 == 0xfec0 {
        return Class::Never("site-local (deprecated)");
    }
    if seg[0] & 0xff00 == 0xff00 {
        return Class::Never("multicast");
    }
    if v6_in(ip, Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32) {
        return Class::Never("documentation");
    }
    if v6_in(ip, Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64) {
        return Class::Never("discard-only");
    }
    if v6_in(ip, Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23) {
        return Class::Never("reserved (IETF protocol assignments)");
    }
    if seg[0] == 0x2002 {
        return Class::Never("6to4");
    }
    if v6_in(ip, Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48) {
        return Class::Internal("local NAT64");
    }
    if seg[0] & 0xfe00 == 0xfc00 {
        return Class::Internal("unique local");
    }
    Class::Public
}

/// Judges one address.
#[must_use]
pub fn classify(ip: IpAddr) -> Class {
    match ip {
        IpAddr::V4(a) => classify_v4(a),
        IpAddr::V6(a) => classify_v6(a),
    }
}

/// What the address checks allow: public addresses always, private ones with allow internal
/// targets. The "never" ranges stay blocked in every case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Whether private ranges are allowed (`serafd webhook set --allow-internal` and type the URL).
    pub allow_internal: bool,
    /// Tests only: also allow loopback, so that a receiver in the test process can be
    /// reached. It does not exist outside test builds.
    #[cfg(test)]
    pub allow_loopback: bool,
}

impl Policy {
    /// The policy of a webhook.
    #[must_use]
    pub const fn new(allow_internal: bool) -> Self {
        Self {
            allow_internal,
            #[cfg(test)]
            allow_loopback: false,
        }
    }

    /// Judges `ip` under this policy: `Ok` if it may be connected to.
    fn judge(self, ip: IpAddr) -> Result<(), Blocked> {
        let class = classify(ip);
        #[cfg(test)]
        if self.allow_loopback && matches!(class, Class::Never("loopback")) {
            return Ok(());
        }
        match class {
            Class::Public => Ok(()),
            Class::Internal(_) if self.allow_internal => Ok(()),
            Class::Internal(kind) => Err(Blocked {
                addr: ip,
                kind,
                never: false,
                public_http: false,
            }),
            Class::Never(kind) => Err(Blocked {
                addr: ip,
                kind,
                never: true,
                public_http: false,
            }),
        }
    }
}

/// An address that may not be connected to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blocked {
    /// The address.
    pub addr: IpAddr,
    /// What kind of address it is, in words.
    pub kind: &'static str,
    /// Whether it is blocked even with allow internal targets.
    pub never: bool,
    /// Whether it is a public address that plain `http://` may not reach.
    pub public_http: bool,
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

/// [`check_all`] for a plain `http://` target: every address must also be an internal one.
/// A public receiver must use `https://`, so that the signed message and the notice do not
/// cross the internet in clear text.
///
/// # Errors
///
/// The first address that is blocked, or public.
pub fn check_all_http(addrs: &[IpAddr], policy: Policy) -> Result<(), Blocked> {
    check_all(addrs, policy)?;
    for ip in addrs {
        let internal = matches!(classify(*ip), Class::Internal(_));
        #[cfg(test)]
        let internal = internal
            || (policy.allow_loopback && matches!(classify(*ip), Class::Never("loopback")));
        if !internal {
            return Err(Blocked {
                addr: *ip,
                kind: "public",
                never: false,
                public_http: true,
            });
        }
    }
    Ok(())
}

/// Checks every address of an answer: if any one is blocked, the whole answer is.
///
/// # Errors
///
/// The first blocked address.
pub fn check_all(addrs: &[IpAddr], policy: Policy) -> Result<(), Blocked> {
    addrs.iter().try_for_each(|a| policy.judge(*a))
}

// ---- resolving ----

/// A name resolver. Tests give it fixed answers.
pub trait Resolver: Send + Sync {
    /// Resolves `host` once. The caller applies the timeout.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;
}

/// The system resolver.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            let found = tokio::net::lookup_host((host, port)).await?;
            let mut out: Vec<IpAddr> = Vec::new();
            for addr in found {
                if !out.contains(&addr.ip()) {
                    out.push(addr.ip());
                }
            }
            Ok(out)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_good_url_parses_into_its_parts() {
        let t = parse("https://Hooks.Example.com/services/T0/B1?x=1", false).unwrap();
        assert_eq!(t.scheme, Scheme::Https);
        assert_eq!(t.host, Host::Name("hooks.example.com".into()));
        assert_eq!(t.port, 443);
        assert_eq!(&**t.path_and_query, "/services/T0/B1?x=1");
        assert_eq!(t.origin(), "https://hooks.example.com");
        assert_eq!(t.host_header(), "hooks.example.com");
        assert!(!format!("{t:?}").contains("services"));

        let t = parse("https://hooks.example.com:8443", false).unwrap();
        assert_eq!(&**t.path_and_query, "/");
        assert_eq!(t.origin(), "https://hooks.example.com:8443");
        assert_eq!(t.host_header(), "hooks.example.com:8443");
        let t = parse("https://hooks.example.com?token=1", false).unwrap();
        assert_eq!(&**t.path_and_query, "/?token=1");
        let t = parse("HTTPS://[2606:4700::1111]:444/x", false).unwrap();
        assert_eq!(t.host, Host::Ip(ip("2606:4700::1111")));
        assert_eq!(t.origin(), "https://[2606:4700::1111]:444");
        let t = parse("https://1.2.3.4/x", false).unwrap();
        assert_eq!(t.host, Host::Ip(ip("1.2.3.4")));
        let t = parse("http://10.0.4.7:8080/h", true).unwrap();
        assert_eq!((t.scheme, t.port), (Scheme::Http, 8080));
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
    #[allow(clippy::too_many_lines)]
    fn the_classification_table_covers_every_range() {
        use Class::{Internal, Never, Public};
        let never = |ip: &str| matches!(classify(self::ip(ip)), Never(_));
        let internal = |ip: &str| matches!(classify(self::ip(ip)), Internal(_));
        let public = |ip: &str| classify(self::ip(ip)) == Public;
        // IPv4, never: first and last address of each range, and one beyond each end.
        for a in [
            "0.0.0.0",
            "0.255.255.255",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.0.1",
            "169.254.169.254",
            "169.254.255.255",
            "192.0.0.1",
            "192.0.0.255",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.200",
            "198.18.0.1",
            "198.19.255.255",
            "192.88.99.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "100.100.100.200",
            "168.63.129.16",
        ] {
            assert!(never(a), "{a}");
        }
        for a in [
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "192.168.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "100.100.100.199",
        ] {
            assert!(internal(a), "{a}");
        }
        for a in [
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "169.253.255.255",
            "126.255.255.255",
            "128.0.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "192.0.1.1",
            "223.255.255.255",
        ] {
            assert!(public(a), "{a}");
        }
        // IPv6.
        for a in [
            "::",
            "::1",
            "::2",
            "::7f00:1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "feff::1",
            "ff02::1",
            "2001:db8::1",
            "100::1",
            "2001::1",
            "2001:1ff::1",
            "2002::1",
            "2002:7f00:1::1",
            "fd00:ec2::254",
        ] {
            assert!(never(a), "{a}");
        }
        for a in [
            "fc00::1",
            "fd12:3456::1",
            "fdff::1",
            "64:ff9b:1::1",
            "fd00:ec2::255",
        ] {
            assert!(internal(a), "{a}");
        }
        for a in [
            "2606:4700::1111",
            "2a00:1450::1",
            "2001:200::1",
            "2001:4860:4860::8888",
            "100:0:0:1::1",
            "fbff::1",
        ] {
            assert!(public(a), "{a}");
        }
    }

    #[test]
    fn mapped_and_nat64_addresses_are_judged_by_the_address_inside() {
        use Class::{Internal, Never, Public};
        // Mapped: every IPv4 class carries over, in both notations.
        assert!(matches!(
            classify(ip("::ffff:127.0.0.1")),
            Never("loopback")
        ));
        assert!(matches!(classify(ip("::ffff:7f00:1")), Never("loopback")));
        assert!(matches!(
            classify(ip("::ffff:169.254.169.254")),
            Never("link-local")
        ));
        assert!(matches!(
            classify(ip("::ffff:10.0.0.1")),
            Internal("private")
        ));
        assert!(matches!(classify(ip("::ffff:a00:1")), Internal("private")));
        assert!(matches!(classify(ip("::ffff:100.64.0.1")), Internal(_)));
        assert!(matches!(
            classify(ip("::ffff:224.0.0.1")),
            Never("multicast")
        ));
        assert_eq!(classify(ip("::ffff:8.8.8.8")), Public);
        // NAT64: the same.
        assert!(matches!(classify(ip("64:ff9b::7f00:1")), Never("loopback")));
        assert!(matches!(
            classify(ip("64:ff9b::a9fe:a9fe")),
            Never("link-local")
        ));
        assert!(matches!(
            classify(ip("64:ff9b::a00:1")),
            Internal("private")
        ));
        assert!(matches!(
            classify(ip("64:ff9b::c0a8:1")),
            Internal("private")
        ));
        assert_eq!(classify(ip("64:ff9b::808:808")), Public);
        // The metadata address is never allowed, through a mapping too.
        assert!(matches!(
            classify(ip("::ffff:100.100.100.200")),
            Never("cloud metadata")
        ));
    }

    #[test]
    fn any_blocked_address_refuses_the_whole_answer() {
        let strict = Policy::new(false);
        let open = Policy::new(true);
        let mixed = [ip("93.184.216.34"), ip("10.0.4.7")];
        let blocked = check_all(&mixed, strict).unwrap_err();
        assert_eq!(blocked.addr, ip("10.0.4.7"));
        assert!(!blocked.never);
        assert!(check_all(&mixed, open).is_ok());
        // The never ranges stay blocked with allow internal targets.
        let sneaky = [ip("93.184.216.34"), ip("169.254.169.254")];
        assert!(check_all(&sneaky, open).unwrap_err().never);
        assert!(check_all(&[ip("127.0.0.1")], open).unwrap_err().never);
        assert!(check_all(&[ip("::1")], open).unwrap_err().never);
        assert!(check_all(&[ip("93.184.216.34")], strict).is_ok());
        assert!(check_all(&[], strict).is_ok());
    }

    #[test]
    fn plain_http_reaches_internal_addresses_only() {
        let open = Policy::new(true);
        assert!(check_all_http(&[ip("10.0.4.7")], open).is_ok());
        assert!(check_all_http(&[ip("fd12::1"), ip("192.168.1.1")], open).is_ok());
        // One public address among internal ones refuses the whole answer.
        let b = check_all_http(&[ip("10.0.4.7"), ip("93.184.216.34")], open).unwrap_err();
        assert!(b.public_http && !b.never);
        assert_eq!(
            b.message("hooks.example.com"),
            "Webhook not sent: hooks.example.com resolves to 93.184.216.34, a public address, and plain http:// is only for internal receivers: use an https:// URL for a public receiver, with `serafd webhook set` and type the URL."
        );
        assert!(
            b.message("93.184.216.34")
                .contains("93.184.216.34 is a public")
        );
        // The always-blocked ranges stay blocked first.
        assert!(
            check_all_http(&[ip("169.254.169.254")], open)
                .unwrap_err()
                .never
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
        let named = NEVER
            .iter()
            .map(|n| n.2)
            .chain(INTERNAL.iter().map(|n| n.2))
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
            let b = Blocked {
                addr: ip("10.0.4.7"),
                kind,
                never: false,
                public_http: false,
            };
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
