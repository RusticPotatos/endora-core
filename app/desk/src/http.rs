//! The only inbound interface: `GET` and `HEAD` over plain HTTP on a loopback socket (a proxy such
//! as `tailscale serve` is what the owner reaches). Every other method is `405` with
//! `Allow: GET, HEAD`, before anything else is looked at. No request changes anything.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use crate::api;
use crate::desk::Desk;
use crate::pages;
use crate::ports::ReadError;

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
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            414 => "URI Too Long",
            431 => "Request Header Fields Too Large",
            _ => "Service Unavailable",
        };
        let mut h = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: {CSP}\r\nConnection: close\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        for (k, v) in &self.extra {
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
            | ["items", _]
            | [
                "api",
                "v1",
                "snapshot" | "health" | "episodes" | "diagnoses" | "proposals" | "tasks" | "loops"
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
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let parts: Vec<&str> = first.split(' ').collect();
    let [method, target, version] = parts.as_slice() else {
        return Err(400);
    };
    if method.is_empty() || !method.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(400);
    }
    if *version != "HTTP/1.1" && *version != "HTTP/1.0" {
        return Err(400);
    }
    if target.len() > 2048 {
        return Err(414);
    }
    if !target.starts_with('/') || target.starts_with("//") || target.chars().any(char::is_control)
    {
        return Err(400);
    }
    let mut headers = Vec::new();
    for l in lines.filter(|l| !l.is_empty()) {
        let (k, v) = l.split_once(':').ok_or(400_u16)?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
    }
    Ok(Request {
        method: (*method).to_owned(),
        target: (*target).to_owned(),
        headers,
    })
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

fn handle(mut s: TcpStream, desk: &Desk, limits: ServerLimits) {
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
    let (resp, head_only) = match parse_head(head) {
        Ok(req) => (respond(desk, &req), req.method == "HEAD"),
        Err(code) => (Response::text(code, "bad request\n"), false),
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
        let Ok((mut s, _)) = listener.accept() else {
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
            handle(s, &desk, limits);
            in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}
