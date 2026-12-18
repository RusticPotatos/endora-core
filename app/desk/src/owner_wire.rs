//! Owner requests (work #267), application: the wire. The existing head parser (`http.rs`
//! `parse_head`) lower-cases each header name and trims each value with Rust `str::trim` (every
//! Unicode `White_Space` code point) before anything else runs. That view stays exactly as it is
//! for every existing route; this module produces it and, from the same bytes in the same pass, the
//! raw `(name, value)` pairs split at the first colon, which the owner routes validate themselves:
//! an RFC 9110 token name, optional whitespace (SP and HTAB only) stripped around the value, no
//! control character and no non-ASCII byte in it.
//!
//! Order: the head rules (400, 414); the existing login check when `allow-login` lines exist (the
//! first `tailscale-user-login`, trimmed, exact); then, only with the flag on and a target in the
//! owner namespace, the owner layer; everything else is the existing method gate and read routes.

use crate::owner_policy::{OwnerReq, Policy, gate, is_owner_path};
use crate::owner_request::{Rejected, bad};

/// Longest request target, in bytes.
pub const MAX_TARGET_BYTES: usize = 2048;

/// The existing server answers this request itself (head error, login check, method gate, or a
/// read route).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Legacy {
    /// The status the existing code answers (200 stands for "a read route answers").
    pub status: u16,
    /// A closed word (audit and tests only).
    pub reason: &'static str,
    /// `Allow`, for the method gate.
    pub allow: Option<&'static str>,
}

const fn legacy(status: u16, reason: &'static str) -> Legacy {
    Legacy {
        status,
        reason,
        allow: None,
    }
}

/// One request head, read once into both views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The method word.
    pub method: String,
    /// The target.
    pub target: String,
    /// `HTTP/1.1` or `HTTP/1.0`.
    pub version: String,
    /// `(lower-cased name, Rust-trimmed value)`: exactly what the read routes have always seen.
    pub legacy_headers: Vec<(String, String)>,
    /// `(name, value)` as received, split at the first colon: what the owner routes validate.
    pub raw_headers: Vec<(String, String)>,
}

impl Head {
    /// The first `tailscale-user-login` of the legacy view.
    #[must_use]
    pub fn legacy_login(&self) -> Option<&str> {
        self.legacy_headers
            .iter()
            .find(|(k, _)| k == "tailscale-user-login")
            .map(|(_, v)| v.as_str())
    }
}

/// The head (a `str`, without the blank line) into both views.
///
/// # Errors
/// [`Legacy`] 400 or 414, exactly where the existing parser answers them.
pub fn parse_head(head: &str) -> Result<Head, Legacy> {
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let parts: Vec<&str> = first.split(' ').collect();
    let [method, target, version] = parts.as_slice() else {
        return Err(legacy(400, "legacy_head_400"));
    };
    if method.is_empty() || !method.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(legacy(400, "legacy_head_400"));
    }
    if *version != "HTTP/1.1" && *version != "HTTP/1.0" {
        return Err(legacy(400, "legacy_head_400"));
    }
    if target.len() > MAX_TARGET_BYTES {
        return Err(legacy(414, "legacy_head_414"));
    }
    if !target.starts_with('/') || target.starts_with("//") || target.chars().any(char::is_control)
    {
        return Err(legacy(400, "legacy_head_400"));
    }
    let mut legacy_headers = Vec::new();
    let mut raw_headers = Vec::new();
    for l in lines.filter(|l| !l.is_empty()) {
        let Some((k, v)) = l.split_once(':') else {
            return Err(legacy(400, "legacy_head_400"));
        };
        legacy_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        raw_headers.push((k.to_owned(), v.to_owned()));
    }
    Ok(Head {
        method: (*method).to_owned(),
        target: (*target).to_owned(),
        version: (*version).to_owned(),
        legacy_headers,
        raw_headers,
    })
}

fn is_tchar(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

/// The owner routes' reading of the wire: lower-case names, OWS-stripped values.
///
/// # Errors
/// `400 bad_request`: `header_name`, `header_non_ascii`, `header_control`.
pub fn owner_headers(raw: &[(String, String)]) -> Result<Vec<(String, String)>, Rejected> {
    let mut out = Vec::with_capacity(raw.len());
    for (name, value) in raw {
        if name.is_empty() || !name.chars().all(is_tchar) {
            return Err(bad("header_name"));
        }
        let value = value.trim_matches([' ', '\t']);
        for c in value.chars() {
            if !c.is_ascii() {
                return Err(bad("header_non_ascii"));
            }
            if (c < ' ' && c != '\t') || c == '\u{7f}' {
                return Err(bad("header_control"));
            }
        }
        out.push((name.to_ascii_lowercase(), value.to_owned()));
    }
    Ok(out)
}

/// Why the wire did not produce an owner request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireStop {
    /// The existing server answers.
    Legacy(Legacy),
    /// The owner layer refused (a 400 of the header reading).
    Owner(Rejected),
}

/// The existing login check: `true` when it lets the request through.
#[must_use]
pub fn legacy_login_ok(head: &Head, allow_logins: &[String]) -> bool {
    allow_logins.is_empty()
        || head
            .legacy_login()
            .is_some_and(|l| allow_logins.iter().any(|a| a == l))
}

/// Raw head bytes to an owner request, or where the request stops instead.
///
/// # Errors
/// [`WireStop`].
pub fn wire_to_req(
    policy: &Policy,
    allow_logins: &[String],
    head_bytes: &[u8],
    body: &[u8],
    peer_loopback: bool,
) -> Result<OwnerReq, WireStop> {
    let text = std::str::from_utf8(head_bytes)
        .map_err(|_| WireStop::Legacy(legacy(400, "legacy_head_400")))?;
    let head = parse_head(text).map_err(WireStop::Legacy)?;
    head_to_req(policy, allow_logins, &head, body, peer_loopback)
}

/// A parsed head to an owner request (the part of [`wire_to_req`] after the head rules).
///
/// # Errors
/// [`WireStop`].
pub fn head_to_req(
    policy: &Policy,
    allow_logins: &[String],
    head: &Head,
    body: &[u8],
    peer_loopback: bool,
) -> Result<OwnerReq, WireStop> {
    if !legacy_login_ok(head, allow_logins) {
        return Err(WireStop::Legacy(legacy(403, "legacy_login_gate")));
    }
    if !(policy.enabled && is_owner_path(&head.target)) {
        if head.method != "GET" && head.method != "HEAD" {
            return Err(WireStop::Legacy(Legacy {
                status: 405,
                reason: "legacy_method_gate",
                allow: Some("GET, HEAD"),
            }));
        }
        return Err(WireStop::Legacy(legacy(200, "legacy_read_route")));
    }
    Ok(OwnerReq {
        method: head.method.clone(),
        path: head.target.clone(),
        headers: owner_headers(&head.raw_headers).map_err(WireStop::Owner)?,
        peer_loopback,
        body: body.to_vec(),
    })
}

/// The verdict of [`wire_gate`] (what the golden `wire` vectors fix).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireVerdict {
    /// Status.
    pub status: u16,
    /// `ok`, `legacy`, or a public code.
    pub code: &'static str,
    /// The reason word.
    pub reason: &'static str,
    /// The route, when the gate passed.
    pub route: Option<&'static str>,
}

/// [`wire_to_req`] then [`gate`].
#[must_use]
pub fn wire_gate(
    policy: &Policy,
    allow_logins: &[String],
    head_bytes: &[u8],
    body: &[u8],
    peer_loopback: bool,
) -> WireVerdict {
    let verdict = |status, code, reason, route| WireVerdict {
        status,
        code,
        reason,
        route,
    };
    match wire_to_req(policy, allow_logins, head_bytes, body, peer_loopback) {
        Err(WireStop::Legacy(l)) => verdict(l.status, "legacy", l.reason, None),
        Err(WireStop::Owner(r)) => verdict(r.status, r.code, r.reason, None),
        Ok(req) => match gate(policy, &req) {
            Ok((route, _)) => verdict(200, "ok", "ok", Some(route.word())),
            Err(r) => verdict(r.status, r.code, r.reason, None),
        },
    }
}
