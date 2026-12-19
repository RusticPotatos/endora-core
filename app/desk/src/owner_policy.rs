//! Owner requests (work #267), application: the policy (validated once, at start-up) and the
//! fail-closed header gate, in a fixed order, before any body byte is parsed. First failure wins;
//! the public answer is uniform and the precise reason is audit-only.

use crate::owner_request::sha_hex;
use crate::owner_request::{
    MAX_BODY, MAX_BODY_HARD, MAX_PENDING, Rejected, TTL_HARD, TTL_S, bad, is_profile,
};

/// The preview route.
pub const PATH_PREVIEW: &str = "/api/v1/owner/preview";
/// The confirm route.
pub const PATH_CONFIRM: &str = "/api/v1/owner/confirm";
/// The read-back route prefix (`/api/v1/owner/task/ID`).
pub const PATH_TASK_PREFIX: &str = "/api/v1/owner/task/";
/// The owner API namespace.
pub const PATH_NAMESPACE: &str = "/api/v1/owner";
/// The owner page.
pub const PATH_PAGE: &str = "/owner";
/// Default preview rate per owner per minute.
pub const PREVIEW_RATE: usize = 20;
/// Default confirm rate per owner per minute.
pub const CONFIRM_RATE: usize = 5;
/// Default open previews per owner.
pub const MAX_PREVIEWS: usize = 16;
/// Most denylist entries.
pub const MAX_DENYLIST: usize = 32;

/// The owner policy. When `enabled` is false nothing else is validated or consulted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The one switch.
    pub enabled: bool,
    /// Logins allowed to preview and confirm (exact, case-sensitive).
    pub owner_logins: Vec<String>,
    /// `https://HOST[:PORT]`.
    pub origin: String,
    /// The origin without its scheme.
    pub host: String,
    /// `LABEL/VERIFIER` profiles a repair may name (empty refuses every repair).
    pub profiles: Vec<String>,
    /// Hex SHA-256 of the step-up secret, when one is required.
    pub step_up_sha256: Option<String>,
    /// Body cap, 1..4096.
    pub max_body: usize,
    /// Preview lifetime, 1..3600 s.
    pub ttl_s: i64,
    /// Previews per owner per minute.
    pub preview_rate: usize,
    /// Confirms per owner per minute.
    pub confirm_rate: usize,
    /// Open previews per owner.
    pub max_previews: usize,
    /// The Desk's advisory bound on waiting requests (inbox plus pending), 1..8.
    pub max_pending: usize,
    /// Output-guard denylist (lower-case, 3 to 64 printable ASCII characters, unique, at most 32).
    pub denylist: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: false,
            owner_logins: Vec::new(),
            origin: String::new(),
            host: String::new(),
            profiles: Vec::new(),
            step_up_sha256: None,
            max_body: MAX_BODY,
            ttl_s: TTL_S,
            preview_rate: PREVIEW_RATE,
            confirm_rate: CONFIRM_RATE,
            max_previews: MAX_PREVIEWS,
            max_pending: MAX_PENDING,
            denylist: Vec::new(),
        }
    }
}

/// `[\x21-\x7e]{1,254}`: printable ASCII without a space.
#[must_use]
pub fn login_shape_ok(login: &str) -> bool {
    (1..=254).contains(&login.len()) && login.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn host_ok(host: &str) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (host, None),
    };
    let nb = name.as_bytes();
    !nb.is_empty()
        && (nb[0].is_ascii_lowercase() || nb[0].is_ascii_digit())
        && nb
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-'))
        && port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_digit()))
}

impl Policy {
    /// Validates the policy once, at start-up. Disabled: always valid.
    ///
    /// # Errors
    /// The field that is wrong, a closed word.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        let mut seen = self.owner_logins.clone();
        seen.sort();
        seen.dedup();
        if self.owner_logins.is_empty() || seen.len() != self.owner_logins.len() {
            return Err("owner_logins");
        }
        if !self
            .owner_logins
            .iter()
            .all(|l| login_shape_ok(l) && l.matches('@').count() == 1 && !l.contains('*'))
        {
            return Err("owner_logins");
        }
        let Some(rest) = self.origin.strip_prefix("https://") else {
            return Err("origin");
        };
        if !host_ok(rest) {
            return Err("origin");
        }
        if !host_ok(&self.host) || self.origin != format!("https://{}", self.host) {
            return Err("host");
        }
        let mut p = self.profiles.clone();
        p.sort();
        p.dedup();
        if p.len() != self.profiles.len() || !self.profiles.iter().all(|x| is_profile(x)) {
            return Err("profiles");
        }
        if let Some(d) = &self.step_up_sha256 {
            let hex64 = d.len() == 64
                && d.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
            // The digest of the empty secret is no secret at all.
            if !hex64 || *d == sha_hex(b"") {
                return Err("step_up_sha256");
            }
        }
        let mut d = self.denylist.clone();
        d.sort();
        d.dedup();
        if self.denylist.len() > MAX_DENYLIST || d.len() != self.denylist.len() {
            return Err("denylist");
        }
        if !self.denylist.iter().all(|e| {
            (3..=64).contains(&e.chars().count())
                && *e == e.to_lowercase()
                && e.chars().all(|c| (' '..='~').contains(&c))
        }) {
            return Err("denylist");
        }
        let ranges: [(&'static str, i64, i64, i64); 6] = [
            ("max_body", as_i64(self.max_body), 1, as_i64(MAX_BODY_HARD)),
            ("ttl_s", self.ttl_s, 1, TTL_HARD),
            ("preview_rate", as_i64(self.preview_rate), 1, 1000),
            ("confirm_rate", as_i64(self.confirm_rate), 1, 1000),
            ("max_previews", as_i64(self.max_previews), 1, 64),
            (
                "max_pending",
                as_i64(self.max_pending),
                1,
                as_i64(MAX_PENDING),
            ),
        ];
        for (name, v, lo, hi) in ranges {
            if !(lo..=hi).contains(&v) {
                return Err(name);
            }
        }
        Ok(())
    }
}

fn as_i64(v: usize) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// One owner-route request as the gate judges it: lower-case header names, values as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerReq {
    /// The method word.
    pub method: String,
    /// The target, exactly as sent.
    pub path: String,
    /// `(name, value)` pairs (names compared lower-cased).
    pub headers: Vec<(String, String)>,
    /// Whether the TCP peer is a loopback address.
    pub peer_loopback: bool,
    /// The body (empty for a read).
    pub body: Vec<u8>,
}

impl OwnerReq {
    /// Every value of a header, in order.
    #[must_use]
    pub fn values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.to_ascii_lowercase() == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn single(
        &self,
        name: &str,
        missing: &'static str,
        dup: &'static str,
    ) -> Result<&str, Rejected> {
        match self.values(name).as_slice() {
            [] => Err(forbidden(missing)),
            [one] => Ok(one),
            _ => Err(forbidden(dup)),
        }
    }
}

/// The owner route a request reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `POST /api/v1/owner/preview`.
    Preview,
    /// `POST /api/v1/owner/confirm`.
    Confirm,
    /// `GET /api/v1/owner/task/ID`.
    Task,
}

impl Route {
    /// The closed word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::Confirm => "confirm",
            Self::Task => "task",
        }
    }
}

const fn forbidden(reason: &'static str) -> Rejected {
    Rejected::new(403, "forbidden", reason)
}

/// Whether the target is in the owner API namespace (`/api/v1/owner` or below it).
#[must_use]
pub fn is_owner_path(target: &str) -> bool {
    target == PATH_NAMESPACE || target.starts_with("/api/v1/owner/")
}

/// The gate, in its fixed order. Returns the route and the authenticated login.
///
/// # Errors
/// The first check that fails ([`Rejected`]).
pub fn gate(policy: &Policy, req: &OwnerReq) -> Result<(Route, String), Rejected> {
    gate_with(policy, req, true)
}

/// The gate before the body is read: identical, except that the declared `Content-Length` is
/// not yet compared with the bytes received (the caller reads exactly that many next).
///
/// # Errors
/// As [`gate`].
pub fn gate_head(policy: &Policy, req: &OwnerReq) -> Result<(Route, String), Rejected> {
    gate_with(policy, req, false)
}

fn gate_with(
    policy: &Policy,
    req: &OwnerReq,
    body_received: bool,
) -> Result<(Route, String), Rejected> {
    let path = req.path.as_str();
    if !policy.enabled {
        if req.method == "GET" || req.method == "HEAD" {
            return Err(Rejected::new(404, "not_found", "owner_submit_off"));
        }
        return Err(Rejected::new(405, "method_not_allowed", "owner_submit_off"));
    }
    let (route, allowed) = if path == PATH_PREVIEW {
        (Route::Preview, "POST")
    } else if path == PATH_CONFIRM {
        (Route::Confirm, "POST")
    } else if path.starts_with(PATH_TASK_PREFIX) {
        (Route::Task, "GET")
    } else if is_owner_path(path) {
        return Err(Rejected::new(404, "not_found", "unknown_owner_route"));
    } else {
        return Err(Rejected::new(
            405,
            "method_not_allowed",
            "not_an_owner_route",
        ));
    };
    if !req.peer_loopback {
        return Err(forbidden("peer_not_loopback"));
    }
    let host = req.single("host", "host_missing", "host_duplicate")?;
    if host != policy.host {
        return Err(forbidden("host_mismatch"));
    }
    let login = req.single("tailscale-user-login", "login_missing", "login_duplicate")?;
    if !login_shape_ok(login) {
        return Err(forbidden("login_malformed"));
    }
    if !policy.owner_logins.iter().any(|l| l == login) {
        return Err(forbidden("login_not_allowed"));
    }
    let login = login.to_owned();
    if req.method != allowed {
        return Err(Rejected::new(405, "method_not_allowed", "wrong_method"));
    }
    if route == Route::Task {
        return Ok((route, login));
    }
    let origin = req.single("origin", "origin_missing", "origin_duplicate")?;
    if origin != policy.origin {
        return Err(forbidden("origin_mismatch"));
    }
    let sfs = req.values("sec-fetch-site");
    if !sfs.is_empty() && (sfs.len() > 1 || sfs[0] != "same-origin") {
        return Err(forbidden("fetch_site_not_same_origin"));
    }
    if req.values("content-type") != ["application/json"] {
        return Err(Rejected::new(415, "unsupported_media_type", "content_type"));
    }
    if !req.values("transfer-encoding").is_empty() {
        return Err(bad("transfer_encoding"));
    }
    let lengths = req.values("content-length");
    let Some(first) = lengths.first() else {
        return Err(bad("length_missing"));
    };
    if lengths.len() > 1
        || !(1..=9).contains(&first.len())
        || !first.bytes().all(|c| c.is_ascii_digit())
    {
        return Err(bad("length_malformed"));
    }
    let declared: usize = first.parse().map_err(|_| bad("length_malformed"))?;
    if declared > policy.max_body {
        return Err(Rejected::new(413, "payload_too_large", "length_over_cap"));
    }
    if body_received && declared != req.body.len() {
        return Err(bad("length_mismatch"));
    }
    if route == Route::Confirm {
        match req.values("x-desk-csrf").len() {
            0 => return Err(forbidden("csrf_missing")),
            1 => {}
            _ => return Err(forbidden("csrf_duplicate")),
        }
    }
    Ok((route, login))
}

/// The declared body length of a request that passed [`gate_head`] (0 for a read).
#[must_use]
pub fn declared_length(req: &OwnerReq) -> usize {
    req.values("content-length")
        .first()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}
