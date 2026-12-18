//! The one peer endpoint grammar: scheme, host and port, nothing else. Pure (`std::net` value
//! types only, no socket). Checked in a fixed order with one code per refusal; no refusal echoes
//! the input.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

/// The endpoint's scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// TLS.
    Https,
    /// Cleartext; only for a loopback literal while TLS is not required.
    Http,
}

/// Whether the caller needs TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsRequirement {
    /// Only `https`.
    Required,
    /// `http` is allowed for a loopback literal only.
    LoopbackCleartextAllowed,
}

/// The endpoint's host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    /// A dotted IPv4 literal.
    V4(Ipv4Addr),
    /// A bracketed IPv6 literal.
    V6(Ipv6Addr),
    /// A lowercase hostname; every address it resolves to must pass [`ip_in_scope`].
    Name(String),
}

/// A parsed endpoint, in canonical form when displayed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerEndpoint {
    /// The scheme.
    pub scheme: Scheme,
    /// The host.
    pub host: Host,
    /// The port, 1 to 65535.
    pub port: NonZeroU16,
}

/// Why an endpoint was refused. One fixed code each; never carries input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointRefusal {
    /// A character outside ASCII.
    NotAscii,
    /// Empty, too long, whitespace or a control character, no scheme, or a bracket out of place.
    SyntaxRefused,
    /// A scheme other than lowercase `https` or `http`.
    SchemeRefused,
    /// A query or a fragment.
    QueryOrFragmentRefused,
    /// A path, a trailing slash included.
    PathRefused,
    /// Userinfo, with or without a password.
    UserinfoRefused,
    /// An IPv6 zone id, raw or percent-encoded.
    ZoneIdRefused,
    /// An IPv6 literal without brackets.
    Ipv6Unbracketed,
    /// A host that is not a strict IPv4, IPv6 or lowercase hostname.
    HostRefused,
    /// A missing, zero, too large or zero-padded port.
    PortRefused,
    /// An IP literal outside loopback and private ranges.
    ScopeRefused,
    /// Cleartext where TLS is required or the host is not a loopback literal.
    CleartextRefused,
}

impl EndpointRefusal {
    /// Every refusal, in declaration order.
    pub const ALL: [EndpointRefusal; 12] = [
        Self::NotAscii,
        Self::SyntaxRefused,
        Self::SchemeRefused,
        Self::QueryOrFragmentRefused,
        Self::PathRefused,
        Self::UserinfoRefused,
        Self::ZoneIdRefused,
        Self::Ipv6Unbracketed,
        Self::HostRefused,
        Self::PortRefused,
        Self::ScopeRefused,
        Self::CleartextRefused,
    ];

    /// The fixed code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotAscii => "ENDPOINT_NOT_ASCII",
            Self::SyntaxRefused => "ENDPOINT_SYNTAX_REFUSED",
            Self::SchemeRefused => "ENDPOINT_SCHEME_REFUSED",
            Self::QueryOrFragmentRefused => "ENDPOINT_QUERY_OR_FRAGMENT_REFUSED",
            Self::PathRefused => "ENDPOINT_PATH_REFUSED",
            Self::UserinfoRefused => "ENDPOINT_USERINFO_REFUSED",
            Self::ZoneIdRefused => "ENDPOINT_ZONE_ID_REFUSED",
            Self::Ipv6Unbracketed => "ENDPOINT_IPV6_UNBRACKETED",
            Self::HostRefused => "ENDPOINT_HOST_REFUSED",
            Self::PortRefused => "ENDPOINT_PORT_REFUSED",
            Self::ScopeRefused => "ENDPOINT_SCOPE_REFUSED",
            Self::CleartextRefused => "ENDPOINT_CLEARTEXT_REFUSED",
        }
    }
}

/// Parse an endpoint under the caller's TLS requirement. The rules, in order: ASCII only;
/// 1 to 300 characters with no space or control character; a `scheme://` prefix; the scheme
/// `https` or `http`; no query or fragment; no path; no userinfo; a bracketed IPv6 host (no zone
/// id, no embedded IPv4) or an unbracketed host with exactly one `:` before the port; a strict
/// dotted IPv4 or a lowercase hostname; port 1 to 65535 without a leading zero; an IP literal in
/// scope; cleartext only for a loopback literal when TLS is not required.
///
/// # Errors
///
/// The first failing rule's refusal.
pub fn parse(text: &str, tls: TlsRequirement) -> Result<PeerEndpoint, EndpointRefusal> {
    use EndpointRefusal as Refused;
    if !text.is_ascii() {
        return Err(Refused::NotAscii);
    }
    if text.is_empty() || text.len() > 300 || text.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(Refused::SyntaxRefused);
    }
    if !text.as_bytes()[0].is_ascii_alphabetic() {
        return Err(Refused::SyntaxRefused);
    }
    let scheme_len = text
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
        .count();
    let (scheme_text, after_scheme) = text.split_at(scheme_len);
    let Some(rest) = after_scheme.strip_prefix("://") else {
        return Err(Refused::SyntaxRefused);
    };
    let scheme = match scheme_text {
        "https" => Scheme::Https,
        "http" => Scheme::Http,
        _ => return Err(Refused::SchemeRefused),
    };
    if rest.contains(['?', '#']) {
        return Err(Refused::QueryOrFragmentRefused);
    }
    if rest.contains('/') {
        return Err(Refused::PathRefused);
    }
    if rest.contains('@') {
        return Err(Refused::UserinfoRefused);
    }
    let (host, port_text) = match rest.strip_prefix('[') {
        Some(bracketed) => bracketed_host(bracketed)?,
        None => plain_host(rest)?,
    };
    let port = port(port_text).ok_or(Refused::PortRefused)?;
    let literal = match &host {
        Host::V4(ip) => Some(IpAddr::V4(*ip)),
        Host::V6(ip) => Some(IpAddr::V6(*ip)),
        Host::Name(_) => None,
    };
    if literal.is_some_and(|ip| !ip_in_scope(ip)) {
        return Err(Refused::ScopeRefused);
    }
    let loopback_literal = literal.is_some_and(|ip| ip.is_loopback());
    if scheme == Scheme::Http && (tls == TlsRequirement::Required || !loopback_literal) {
        return Err(Refused::CleartextRefused);
    }
    Ok(PeerEndpoint { scheme, host, port })
}

/// After `[`: the IPv6 literal and the port text.
fn bracketed_host(bracketed: &str) -> Result<(Host, &str), EndpointRefusal> {
    use EndpointRefusal as Refused;
    let Some((inside, after)) = bracketed.split_once(']') else {
        return Err(Refused::SyntaxRefused);
    };
    if inside.contains('%') {
        return Err(Refused::ZoneIdRefused);
    }
    if inside.contains('[') || after.contains(['[', ']', '%']) {
        return Err(Refused::SyntaxRefused);
    }
    // No embedded dotted IPv4 (the `::ffff:` forms included): one spelling per address.
    if inside.contains('.') {
        return Err(Refused::HostRefused);
    }
    let ip: Ipv6Addr = inside.parse().map_err(|_| Refused::HostRefused)?;
    let Some(port_text) = after.strip_prefix(':') else {
        return Err(Refused::PortRefused);
    };
    Ok((Host::V6(ip), port_text))
}

/// An unbracketed host and the port text.
fn plain_host(rest: &str) -> Result<(Host, &str), EndpointRefusal> {
    use EndpointRefusal as Refused;
    if rest.contains(['%', '[', ']']) {
        return Err(Refused::SyntaxRefused);
    }
    let Some((host, port_text)) = rest.split_once(':') else {
        return Err(Refused::PortRefused);
    };
    if port_text.contains(':') {
        return Err(Refused::Ipv6Unbracketed);
    }
    if host.is_empty() {
        return Err(Refused::HostRefused);
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return dotted_ipv4(host)
            .map(|ip| (Host::V4(ip), port_text))
            .ok_or(Refused::HostRefused);
    }
    if is_hostname(host) {
        Ok((Host::Name(host.to_owned()), port_text))
    } else {
        Err(Refused::HostRefused)
    }
}

/// Exactly four decimal octets 0 to 255, no leading zero (no octal, no shorthand).
fn dotted_ipv4(host: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut parts = host.split('.');
    for slot in &mut octets {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || (part.len() > 1 && part.starts_with('0')) {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    parts.next().is_none().then(|| Ipv4Addr::from(octets))
}

/// Lowercase LDH labels of 1 to 63 characters, 253 in all, no empty label (so no trailing dot);
/// the last label is not numeric, in decimal or as `0x` hex, so no numeric IPv4 spelling passes
/// as a name.
fn is_hostname(host: &str) -> bool {
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if host.len() > 253 || !host.split('.').all(label_ok) {
        return false;
    }
    let last = host.rsplit('.').next().unwrap_or_default();
    let decimal = last.bytes().all(|b| b.is_ascii_digit());
    let hex = last
        .strip_prefix("0x")
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    !decimal && !hex
}

/// 1 to 65535 in decimal, no leading zero, no sign.
fn port(text: &str) -> Option<NonZeroU16> {
    let bytes = text.as_bytes();
    if !(1..=5).contains(&bytes.len()) || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    text.parse().ok()
}

/// Loopback or private only: the 127/8, 10/8, 172.16/12 and 192.168/16 blocks, `::1`, and
/// `fc00::/7`. A resolved hostname must pass this for every address it resolves to.
#[must_use]
pub fn ip_in_scope(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 127 || a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
        }
        IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

impl fmt::Display for PeerEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.scheme {
            Scheme::Https => "https",
            Scheme::Http => "http",
        };
        match &self.host {
            Host::V4(ip) => write!(f, "{scheme}://{ip}:{}", self.port),
            Host::V6(ip) => write!(f, "{scheme}://[{ip}]:{}", self.port),
            Host::Name(name) => write!(f, "{scheme}://{name}:{}", self.port),
        }
    }
}
