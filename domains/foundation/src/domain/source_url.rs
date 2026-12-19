//! The source URL grammar and its scope rule (Slice 7b.3, ADR 0158). Pure: text in, a parsed
//! URL or one fixed refusal out (`std::net` address values only, no IO). A source is a public
//! https endpoint with a path; a private, local or loopback one is refused, and the network
//! adapter checks every resolved address against [`ip_in_public_scope`] again at connect time.
//!
//! Refusals come in one fixed order, one code each, and never echo the URL:
//! not ASCII, syntax, scheme, fragment, userinfo, host, port, scope, cleartext. Cleartext is last
//! so that a private address over http reports its scope.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The longest source URL, in bytes.
pub const MAX_SOURCE_URL: usize = 512;

/// Why a source URL was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceUrlRefusal {
    /// A byte outside ASCII.
    NotAscii,
    /// Not `scheme://authority[path]`, too long, or a forbidden character.
    Syntax,
    /// A scheme other than https or http.
    Scheme,
    /// A `#` fragment.
    Fragment,
    /// A `user@` part.
    Userinfo,
    /// Not lower-case DNS labels, a dotted IPv4 literal or a bracketed IPv6 literal (no zone).
    Host,
    /// Port 0, a leading zero, or not a port.
    Port,
    /// A local name or an address outside public scope.
    Scope,
    /// http: cleartext.
    Cleartext,
}

impl SourceUrlRefusal {
    /// Every refusal, in the order they are checked.
    pub const ORDER: [Self; 9] = [
        Self::NotAscii,
        Self::Syntax,
        Self::Scheme,
        Self::Fragment,
        Self::Userinfo,
        Self::Host,
        Self::Port,
        Self::Scope,
        Self::Cleartext,
    ];

    /// The fixed code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotAscii => "SOURCE_URL_NOT_ASCII",
            Self::Syntax => "SOURCE_URL_SYNTAX_REFUSED",
            Self::Scheme => "SOURCE_URL_SCHEME_REFUSED",
            Self::Fragment => "SOURCE_URL_FRAGMENT_REFUSED",
            Self::Userinfo => "SOURCE_URL_USERINFO_REFUSED",
            Self::Host => "SOURCE_URL_HOST_REFUSED",
            Self::Port => "SOURCE_URL_PORT_REFUSED",
            Self::Scope => "SOURCE_URL_SCOPE_REFUSED",
            Self::Cleartext => "SOURCE_URL_CLEARTEXT_REFUSED",
        }
    }
}

/// A parsed, in-scope https source URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceUrl {
    text: String,
    host: String,
    port: Option<u16>,
}

impl SourceUrl {
    /// Parses `text` and applies the scope rule.
    ///
    /// # Errors
    /// The first [`SourceUrlRefusal`] in [`SourceUrlRefusal::ORDER`] that applies.
    pub fn parse(text: &str) -> Result<Self, SourceUrlRefusal> {
        use SourceUrlRefusal as R;
        if !text.is_ascii() {
            return Err(R::NotAscii);
        }
        let forbidden = |b: u8| b <= 0x20 || b == 0x7F || b"<>\"{}|\\^`".contains(&b);
        if text.len() > MAX_SOURCE_URL || text.bytes().any(forbidden) {
            return Err(R::Syntax);
        }
        let (scheme, rest) = text.split_once("://").ok_or(R::Syntax)?;
        let scheme_ok = scheme
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        if !scheme_ok || authority.is_empty() {
            return Err(R::Syntax);
        }
        let https = match scheme {
            "https" => true,
            "http" => false,
            _ => return Err(R::Scheme),
        };
        if text.contains('#') {
            return Err(R::Fragment);
        }
        if authority.contains('@') {
            return Err(R::Userinfo);
        }
        let (host, ip, port_text) = split_host(authority)?;
        let port = match port_text {
            None => None,
            Some(p) => Some(port(p).ok_or(R::Port)?),
        };
        let local = is_local_name(&host);
        if local || ip.is_some_and(|a| !ip_in_public_scope(a)) {
            return Err(R::Scope);
        }
        if !https {
            return Err(R::Cleartext);
        }
        Ok(Self {
            text: text.to_owned(),
            host,
            port,
        })
    }

    /// The whole URL as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The host (a name, a dotted IPv4 literal, or an IPv6 literal without brackets).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The explicit port, if one was given.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }
}

/// `(host, literal address, port text)` of an authority.
fn split_host(authority: &str) -> Result<(String, Option<IpAddr>, Option<&str>), SourceUrlRefusal> {
    use SourceUrlRefusal as R;
    if let Some(inner) = authority.strip_prefix('[') {
        let (literal, after) = inner.split_once(']').ok_or(R::Host)?;
        if literal.contains('%') {
            return Err(R::Host);
        }
        let ip: Ipv6Addr = literal.parse().map_err(|_| R::Host)?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or(R::Host)?),
        };
        return Ok((literal.to_owned(), Some(IpAddr::V6(ip)), port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let ip = dotted_ipv4(host).ok_or(R::Host)?;
        return Ok((host.to_owned(), Some(IpAddr::V4(ip)), port));
    }
    if !is_hostname(host) {
        return Err(R::Host);
    }
    Ok((host.to_owned(), None, port))
}

fn dotted_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0_u8; 4];
    for (o, p) in octets.iter_mut().zip(parts) {
        if p.is_empty() || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        *o = p.parse().ok()?;
    }
    Some(Ipv4Addr::from(octets))
}

fn is_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn port(text: &str) -> Option<u16> {
    if text.is_empty() || text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn is_local_name(host: &str) -> bool {
    const LOCAL: [&str; 6] = [
        "localhost",
        "local",
        "internal",
        "home.arpa",
        "lan",
        "localdomain",
    ];
    LOCAL
        .iter()
        .any(|l| host == *l || host.strip_suffix(l).is_some_and(|h| h.ends_with('.')))
}

/// Whether `ip` is a public, globally routed unicast address: not loopback, private, link-local,
/// shared (CGNAT), unspecified, multicast, broadcast, documentation, benchmarking, reserved, a
/// unique-local or site-local IPv6 address, an IPv4-mapped non-public one, or any other special
/// range. Only `2000::/3` is public IPv6, less its documentation and transition prefixes.
#[must_use]
pub fn ip_in_public_scope(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => v4_public(a),
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or_else(|| v6_public(a), v4_public),
    }
}

fn v4_public(a: Ipv4Addr) -> bool {
    let [o1, o2, o3, _] = a.octets();
    let special = o1 == 0
        || o1 == 10
        || o1 == 127
        || o1 >= 224
        || (o1 == 100 && (64..128).contains(&o2))
        || (o1 == 169 && o2 == 254)
        || (o1 == 172 && (16..32).contains(&o2))
        || (o1 == 192 && o2 == 168)
        || (o1 == 192 && o2 == 0 && (o3 == 0 || o3 == 2))
        || (o1 == 192 && o2 == 88 && o3 == 99)
        || (o1 == 198 && (o2 == 18 || o2 == 19))
        || (o1 == 198 && o2 == 51 && o3 == 100)
        || (o1 == 203 && o2 == 0 && o3 == 113);
    !special
}

fn v6_public(a: Ipv6Addr) -> bool {
    let s = a.segments();
    let global_unicast = (s[0] & 0xE000) == 0x2000;
    let documentation = s[0] == 0x2001 && s[1] == 0x0DB8;
    let ietf_special = s[0] == 0x2001 && s[1] < 0x0200;
    let six_to_four = s[0] == 0x2002;
    global_unicast && !documentation && !ietf_special && !six_to_four
}
