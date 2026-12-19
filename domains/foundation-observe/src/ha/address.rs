//! The configured base URL, checked in one fixed order and never echoed.

use super::grammar::dns_host_ok;
use super::{HaError, HaResult};

/// A base URL the adapter may call: `http://127.0.0.1:PORT`, or `https://HOST[:PORT]` for a host
/// the owner listed. No userinfo, query, fragment or path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalHostUrl {
    scheme: &'static str,
    host: String,
    port: u16,
}

impl LocalHostUrl {
    /// Checks `text` against the owner's list of https hosts.
    ///
    /// # Errors
    /// `POLICY_MALFORMED` (a bad host in the list), then `URL_NOT_ASCII`, `URL_SYNTAX`,
    /// `URL_SCHEME`, `URL_FRAGMENT`, `URL_USERINFO`, `URL_QUERY`, `URL_PATH`, `URL_HOST`,
    /// `URL_PORT`, `URL_CLEARTEXT_NOT_LOOPBACK` or `URL_HTTPS_HOST_NOT_CONFIGURED`.
    pub fn parse(text: &str, lan_https_hosts: &[&str]) -> HaResult<Self> {
        if !lan_https_hosts.iter().all(|h| dns_host_ok(h)) {
            return Err(HaError("POLICY_MALFORMED"));
        }
        if !text.bytes().all(|b| b > 0x20 && b < 0x7f) {
            return Err(HaError("URL_NOT_ASCII"));
        }
        let Some((scheme, rest)) = text.split_once("://") else {
            return Err(HaError("URL_SYNTAX"));
        };
        if rest.is_empty() || rest.contains('\\') {
            return Err(HaError("URL_SYNTAX"));
        }
        let scheme = match scheme {
            "http" => "http",
            "https" => "https",
            _ => return Err(HaError("URL_SCHEME")),
        };
        for (c, code) in [
            ('#', "URL_FRAGMENT"),
            ('@', "URL_USERINFO"),
            ('?', "URL_QUERY"),
        ] {
            if rest.contains(c) {
                return Err(HaError(code));
            }
        }
        let authority = match rest.split_once('/') {
            Some((a, "")) => a,
            Some(_) => return Err(HaError("URL_PATH")),
            None => rest,
        };
        if authority.starts_with('[') || authority.matches(':').count() > 1 {
            return Err(HaError("URL_HOST"));
        }
        let (host, port_text) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if !dns_host_ok(host) {
            return Err(HaError("URL_HOST"));
        }
        let port = match port_text {
            Some(p) => {
                let ok = (1..=5).contains(&p.len())
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && !(p.len() > 1 && p.starts_with('0'));
                p.parse::<u16>()
                    .ok()
                    .filter(|n| ok && *n >= 1)
                    .ok_or(HaError("URL_PORT"))?
            }
            None if scheme == "https" => 443,
            None => return Err(HaError("URL_PORT")),
        };
        if scheme == "http" && host != "127.0.0.1" {
            return Err(HaError("URL_CLEARTEXT_NOT_LOOPBACK"));
        }
        if scheme == "https" && !lan_https_hosts.contains(&host) {
            return Err(HaError("URL_HTTPS_HOST_NOT_CONFIGURED"));
        }
        Ok(Self {
            scheme,
            host: host.to_owned(),
            port,
        })
    }

    /// `http` or `https`.
    #[must_use]
    pub const fn scheme(&self) -> &str {
        self.scheme
    }

    /// The host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}
