//! The only inbound interface: `GET` and `HEAD` over plain HTTP on a loopback socket (a proxy such
//! as `tailscale serve` is what the owner reaches). Every other method is `405` with
//! `Allow: GET, HEAD`, before anything else is looked at. No request changes anything.
//!
//! The one exception (work #267) is off by default: with `owner-submit on`, the owner routes are
//! dispatched between the login check and the method gate (`owner_http`), and only they may read a
//! body. With the flag off this module answers every request exactly as before.
//!
//! The other (work #343) is the stateless loopback trust seam under `/api/v1/trust/` (`trust_http`),
//! dispatched first: it is the only other place a `POST` is read, and only from this host.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use crate::api;
use crate::desk::Desk;
use crate::owner_http::{self, OwnerStep};
use crate::owner_wire;
use crate::pages;
use crate::ports::ReadError;
use crate::trust_http::{self, TrustStep};

/// What the one policy line says: no script, no frame, no form, nothing from elsewhere.
pub const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// A response before it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// `Content-Type`.
    pub content_type: &'static str,
    /// The body.
    pub body: Vec<u8>,
    /// Extra headers (`Allow`).
    pub extra: Vec<(&'static str, String)>,
}

impl Response {
    fn html(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            body: body.into_bytes(),
            extra: Vec::new(),
        }
    }
    fn json(status: u16, body: &serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.to_string().into_bytes(),
            extra: Vec::new(),
        }
    }
    fn text(status: u16, body: &str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.as_bytes().to_vec(),
            extra: Vec::new(),
        }
    }

    /// The bytes on the wire. `head_only` keeps `Content-Length` and drops the body (`HEAD`).
    #[must_use]
    pub fn to_bytes(&self, head_only: bool) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            202 => "Accepted",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            409 => "Conflict",
            410 => "Gone",
            413 => "Content Too Large",
            414 => "URI Too Long",
            415 => "Unsupported Media Type",
            422 => "Unprocessable Content",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            _ => "Service Unavailable",
        };
        // A route-scoped policy (the owner page, work #267) replaces the global one; every other
        // response carries the global one unchanged.
        let csp = self
            .extra
            .iter()
            .find(|(k, _)| *k == "Content-Security-Policy")
            .map_or(CSP, |(_, v)| v.as_str());
        let mut h = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: {csp}\r\nConnection: close\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        for (k, v) in self
            .extra
            .iter()
            .filter(|(k, _)| *k != "Content-Security-Policy")
        {
            h.push_str(&format!("{k}: {v}\r\n"));
        }
        h.push_str("\r\n");
        let mut out = h.into_bytes();
        if !head_only {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

fn read_error_response(e: &ReadError, json: bool) -> Response {
    if json {
        Response::json(503, &api::error(e))
    } else {
        Response::html(503, pages::unavailable(e))
    }
}

/// The response for a `GET` of `target` (its query is ignored). Pure over the Desk's reads.
#[must_use]
pub fn route(desk: &Desk, target: &str) -> Response {
    let path = target.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    let id = |s: &str| s.parse::<i64>().ok().filter(|n| *n >= 0);
    let is_json = path.starts_with("/api/");
    if path == "/about" {
        let v = desk.view();
        return Response::html(200, pages::about(desk, v.as_ref()));
    }
    // Host health (work #247) is answered before Core's snapshot is read: it does not need Core.
    match segs.as_slice() {
        ["envelopes"] => {
            let r = desk.envelopes();
            let code = crate::envelopes::http_status(r.status);
            return Response::html(code, pages::envelopes(&r));
        }
        ["api", "v1", "envelopes"] => {
            let r = desk.envelopes();
            let code = crate::envelopes::http_status(r.status);
            return Response::json(code, &api::envelopes(&r));
        }
        _ => {}
    }
    let known = matches!(
        segs.as_slice(),
        [""] | ["goals"]
            | ["goals", _]
            | ["routines"]
            | ["episodes"]
            | ["proposals"]
            | ["tasks"]
            | ["responsibilities"]
            | ["items", _]
            | [
                "api",
                "v1",
                "snapshot"
                    | "health"
                    | "episodes"
                    | "diagnoses"
                    | "proposals"
                    | "tasks"
                    | "loops"
                    | "responsibilities"
            ]
    );
    if !known {
        return Response::html(404, pages::not_found());
    }
    // A malformed id is a missing page, whatever the snapshot's state.
    if matches!(segs.as_slice(), ["goals", s] | ["items", s] if id(s).is_none()) {
        return Response::html(404, pages::not_found());
    }
    let view = match desk.view() {
        Ok(v) => v,
        Err(e) if path == "/api/v1/health" => {
            return Response::json(503, &api::health_unavailable(&e));
        }
        Err(e) => return read_error_response(&e, is_json),
    };
    let missing = || Response::html(404, pages::not_found());
    match segs.as_slice() {
        [""] if desk.has_envelopes() => Response::html(
            200,
            pages::home_with_envelope_chip(&view, &desk.envelopes()),
        ),
        [""] => Response::html(200, pages::home(&view)),
        ["goals"] => Response::html(200, pages::goals(&view)),
        ["goals", g] => id(g)
            .and_then(|g| pages::goal(&view, g))
            .map_or_else(missing, |h| Response::html(200, h)),
        ["routines"] => Response::html(200, pages::routines(&view)),
        ["episodes"] => Response::html(200, pages::episodes(&view)),
        ["proposals"] => Response::html(200, pages::proposals(&view)),
        ["tasks"] => Response::html(200, pages::tasks(&view)),
        ["items", i] => id(i)
            .and_then(|i| pages::item(&view, i))
            .map_or_else(missing, |h| Response::html(200, h)),
        ["api", "v1", "snapshot"] => Response::json(200, &api::snapshot(&view)),
        // The one data answer whose status code follows freshness: a stale snapshot is a 503
        // here (and 200 with a banner on the pages and `/api/v1/snapshot`).
        ["api", "v1", "health"] => {
            Response::json(if view.stale { 503 } else { 200 }, &api::health(&view))
        }
        ["api", "v1", "episodes"] => Response::json(200, &api::episodes(&view)),
        ["api", "v1", "diagnoses"] => Response::json(200, &api::diagnoses(&view)),
        ["api", "v1", "proposals"] => Response::json(200, &api::proposals(&view)),
        ["api", "v1", "tasks"] => Response::json(200, &api::tasks(&view)),
        ["api", "v1", "loops"] => Response::json(200, &api::loops(&view)),
        ["responsibilities"] => Response::html(200, pages::responsibilities(&view)),
        ["api", "v1", "responsibilities"] => Response::json(200, &api::responsibilities(&view)),
        _ => missing(),
    }
}

/// A parsed request head: only what the Desk looks at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The method word, as sent.
    pub method: String,
    /// The target (origin form).
    pub target: String,
    /// Header `(lower-case name, value)` pairs.
    pub headers: Vec<(String, String)>,
}

/// Reads a request head (everything before the blank line).
///
/// # Errors
/// The status to answer with: 400 for anything not a plain HTTP/1 request line and headers, 414
/// for a target over 2,048 bytes.
pub fn parse_head(head: &str) -> Result<Request, u16> {
    owner_wire::parse_head(head)
        .map(|h| legacy_request(&h))
        .map_err(|l| l.status)
}

/// The legacy view of a head: what every existing route has always been given (one parser makes
/// both views, so the owner layer and this one never disagree about a header).
fn legacy_request(h: &owner_wire::Head) -> Request {
    Request {
        method: h.method.clone(),
        target: h.target.clone(),
        headers: h.legacy_headers.clone(),
    }
}

/// The answer to a parsed request: the login check, then the method gate, then the route.
#[must_use]
pub fn respond(desk: &Desk, req: &Request) -> Response {
    let allow = &desk.settings().allow_logins;
    if !allow.is_empty() {
        let login = req
            .headers
            .iter()
            .find(|(k, _)| k == "tailscale-user-login")
            .map(|(_, v)| v.as_str());
        if !login.is_some_and(|l| allow.iter().any(|a| a == l)) {
            return Response::text(403, "forbidden\n");
        }
    }
    if req.method != "GET" && req.method != "HEAD" {
        let mut r = Response::text(405, "This window is read-only: GET and HEAD only.\n");
        r.extra.push(("Allow", "GET, HEAD".to_owned()));
        return r;
    }
    route(desk, &req.target)
}

/// Limits that keep one slow or greedy client from holding the Desk.
#[derive(Debug, Clone, Copy)]
pub struct ServerLimits {
    /// How long a client may take to send its request head.
    pub read_timeout: Duration,
    /// Most bytes of request head.
    pub max_head_bytes: usize,
    /// Most connections handled at once; more are answered 503 and closed.
    pub max_in_flight: usize,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            read_timeout: Duration::from_secs(5),
            max_head_bytes: 8 * 1024,
            max_in_flight: 32,
        }
    }
}

/// Reads exactly `want` body bytes after the head (`have` already arrived), within the request's
/// one deadline. `Err(400)`: more arrived than declared; `Err(408)`: fewer, in time.
fn read_body(
    s: &mut TcpStream,
    have: &[u8],
    want: usize,
    started: std::time::Instant,
    limits: ServerLimits,
) -> Result<Vec<u8>, u16> {
    let mut body = have.to_vec();
    let mut chunk = [0u8; 2048];
    while body.len() < want {
        if started.elapsed() > limits.read_timeout {
            return Err(408);
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(408),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    if body.len() > want {
        return Err(400);
    }
    Ok(body)
}

/// The trust seam's answer (work #343), if the request is in its namespace: loopback only, before
/// the login list and the method gate, and it reads a body only after its own gate on the head.
fn trust_answer(
    s: &mut TcpStream,
    arrived: &[u8],
    head: &owner_wire::Head,
    peer_loopback: bool,
    started: std::time::Instant,
    limits: ServerLimits,
) -> Option<Response> {
    match trust_http::before_body(head, peer_loopback) {
        TrustStep::NotTrust => None,
        TrustStep::Answer(r) => Some(r),
        TrustStep::NeedBody(want) => Some(match read_body(s, arrived, want, started, limits) {
            Ok(body) => trust_http::with_body(head, peer_loopback, &body),
            Err(400) => trust_http::length_mismatch(),
            Err(_) => trust_http::timeout(),
        }),
    }
}

fn handle(mut s: TcpStream, peer_loopback: bool, desk: &Desk, limits: ServerLimits) {
    let _ = s.set_nonblocking(false);
    let _ = s.set_read_timeout(Some(limits.read_timeout));
    let _ = s.set_write_timeout(Some(limits.read_timeout));
    let started = std::time::Instant::now();
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > limits.max_head_bytes {
            let _ = s.write_all(&Response::text(431, "request head too large\n").to_bytes(false));
            return;
        }
        if started.elapsed() > limits.read_timeout {
            return;
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let Ok(head) = std::str::from_utf8(&buf[..end]) else {
        let _ = s.write_all(&Response::text(400, "bad request\n").to_bytes(false));
        return;
    };
    let (resp, head_only) = match owner_wire::parse_head(head) {
        Ok(h) => {
            let trust = trust_answer(&mut s, &buf[end + 4..], &h, peer_loopback, started, limits);
            let resp = match trust {
                Some(r) => r,
                None => match owner_http::before_body(desk, &h, peer_loopback) {
                    OwnerStep::NotOwner => respond(desk, &legacy_request(&h)),
                    OwnerStep::Answer(r) => r,
                    OwnerStep::NeedBody(want) => {
                        match read_body(&mut s, &buf[end + 4..], want, started, limits) {
                            Ok(body) => owner_http::with_body(desk, &h, peer_loopback, body),
                            Err(400) => owner_http::length_mismatch(),
                            Err(_) => Response::text(408, "request timeout\n"),
                        }
                    }
                },
            };
            (resp, h.method == "HEAD")
        }
        Err(l) => (Response::text(l.status, "bad request\n"), false),
    };
    let _ = s.write_all(&resp.to_bytes(head_only));
    let _ = s.flush();
}

/// Serves until `stop` is set. One thread per connection, at most `limits.max_in_flight`.
pub fn serve(
    listener: &TcpListener,
    desk: &Arc<Desk>,
    stop: &Arc<AtomicBool>,
    limits: ServerLimits,
) {
    let _ = listener.set_nonblocking(true);
    let in_flight = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Relaxed) {
        let Ok((mut s, peer)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        if in_flight.load(Ordering::SeqCst) >= limits.max_in_flight {
            let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = s.write_all(&Response::text(503, "busy\n").to_bytes(false));
            continue;
        }
        in_flight.fetch_add(1, Ordering::SeqCst);
        let (desk, in_flight) = (Arc::clone(desk), Arc::clone(&in_flight));
        std::thread::spawn(move || {
            handle(s, peer.ip().is_loopback(), &desk, limits);
            in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}
