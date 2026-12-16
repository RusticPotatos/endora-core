//! The HTTP surface over a real socket: GET and HEAD only, loopback, hardened, bounded.

mod common;
use common::{desk_over, settings, snap_of, world};
use endora_desk::http::{ServerLimits, serve};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

struct Up {
    addr: String,
    stop: Arc<AtomicBool>,
    desk: Arc<endora_desk::desk::Desk>,
}
impl Drop for Up {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn up_with(cfg: endora_desk::desk::Settings, limits: ServerLimits) -> Up {
    let w = world(&[("web", "pull access denied", false)]);
    w.fail_for_a_while();
    let desk = Arc::new(desk_over(Ok(snap_of(&w)), cfg));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let (d2, s2) = (desk.clone(), stop.clone());
    std::thread::spawn(move || serve(&listener, &d2, &s2, limits));
    Up { addr, stop, desk }
}

fn up() -> Up {
    up_with(settings(), ServerLimits::default())
}

/// Sends raw bytes and returns everything the server sends back until it closes.
fn raw(addr: &str, bytes: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = s.write_all(bytes);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn request(addr: &str, method: &str, path: &str, extra: &str) -> String {
    raw(
        addr,
        format!("{method} {path} HTTP/1.1\r\nHost: x\r\n{extra}Connection: close\r\n\r\n")
            .as_bytes(),
    )
}

fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}
fn header<'a>(resp: &'a str, name: &str) -> Option<&'a str> {
    resp.split("\r\n\r\n")
        .next()?
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then_some(v.trim())
        })
}
fn body(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map_or("", |(_, b)| b)
}

#[test]
fn get_serves_the_pages_and_the_api() {
    let u = up();
    let home = request(&u.addr, "GET", "/", "");
    assert_eq!(status(&home), 200);
    assert!(body(&home).contains("watch web"));
    assert!(
        header(&home, "content-type")
            .unwrap()
            .starts_with("text/html")
    );
    let j = request(&u.addr, "GET", "/api/v1/health?x=1", "");
    assert_eq!(status(&j), 200);
    assert!(
        header(&j, "content-type")
            .unwrap()
            .starts_with("application/json")
    );
    assert_eq!(
        request(&u.addr, "GET", "/nothing", "")
            .split_whitespace()
            .nth(1),
        Some("404")
    );
}

#[test]
fn every_other_method_is_405_with_allow_and_changes_nothing() {
    let u = up();
    let before = u.desk.store().recent(50).unwrap().len();
    for method in [
        "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "get", "G3T",
    ] {
        for path in [
            "/",
            "/api/v1/stop",
            "/api/v1/snapshot",
            "/items/1",
            "/nothing",
        ] {
            let r = request(&u.addr, method, path, "Content-Length: 4\r\n");
            assert_eq!(status(&r), 405, "{method} {path}: {r}");
            assert_eq!(header(&r, "allow"), Some("GET, HEAD"), "{method} {path}");
        }
    }
    // A POST with a body, and a POST that lies about its length, are both just 405.
    let r = raw(
        &u.addr,
        b"POST /api/v1/stop HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n{\"stop\":true}",
    );
    assert_eq!(status(&r), 405);
    assert_eq!(u.desk.store().recent(50).unwrap().len(), before);
}

#[test]
fn head_has_the_headers_of_get_and_no_body() {
    let u = up();
    let g = request(&u.addr, "GET", "/api/v1/health", "");
    let h = request(&u.addr, "HEAD", "/api/v1/health", "");
    assert_eq!(status(&h), 200);
    assert_eq!(body(&h), "");
    assert_eq!(header(&h, "content-length"), header(&g, "content-length"));
    assert_eq!(
        header(&h, "content-length")
            .unwrap()
            .parse::<usize>()
            .unwrap(),
        body(&g).len()
    );
}

#[test]
fn every_response_is_hardened_and_never_cached() {
    let u = up();
    for (m, p) in [
        ("GET", "/"),
        ("GET", "/api/v1/snapshot"),
        ("GET", "/nothing"),
        ("POST", "/"),
        ("HEAD", "/about"),
    ] {
        let r = request(&u.addr, m, p, "");
        assert_eq!(header(&r, "cache-control"), Some("no-store"), "{m} {p}");
        assert_eq!(
            header(&r, "x-content-type-options"),
            Some("nosniff"),
            "{m} {p}"
        );
        assert_eq!(
            header(&r, "referrer-policy"),
            Some("no-referrer"),
            "{m} {p}"
        );
        assert_eq!(header(&r, "x-frame-options"), Some("DENY"), "{m} {p}");
        assert_eq!(header(&r, "connection"), Some("close"), "{m} {p}");
        let csp = header(&r, "content-security-policy").unwrap();
        for d in [
            "default-src 'none'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
            "form-action 'none'",
        ] {
            assert!(csp.contains(d), "{m} {p}: {csp}");
        }
        assert!(!csp.contains("script-src"), "no script is ever allowed");
    }
}

#[test]
fn malformed_oversized_and_slow_requests_are_bounded_and_never_panic() {
    let u = up_with(
        settings(),
        ServerLimits {
            read_timeout: Duration::from_millis(400),
            ..ServerLimits::default()
        },
    );
    assert_eq!(status(&raw(&u.addr, b"garbage\r\n\r\n")), 400);
    assert_eq!(status(&raw(&u.addr, b"GET\r\n\r\n")), 400);
    assert_eq!(status(&raw(&u.addr, b"GET / HTTP/9.9\r\n\r\n")), 400);
    assert_eq!(
        status(&raw(&u.addr, b"GET http://evil/ HTTP/1.1\r\n\r\n")),
        400
    );
    let huge = format!("GET /{} HTTP/1.1\r\nHost: x\r\n\r\n", "a".repeat(10_000));
    let r = raw(&u.addr, huge.as_bytes());
    assert!(matches!(status(&r), 414 | 431 | 400), "{}", status(&r));
    let many = format!("GET / HTTP/1.1\r\n{}\r\n", "X-A: b\r\n".repeat(2000));
    assert!(matches!(status(&raw(&u.addr, many.as_bytes())), 431 | 400));
    // A client that connects and says nothing is dropped at the read timeout.
    let t = Instant::now();
    let silent = raw(&u.addr, b"");
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    assert!(silent.is_empty() || status(&silent) == 408);
    // A half request is dropped too.
    let t = Instant::now();
    let _ = raw(&u.addr, b"GET / HTT");
    assert!(t.elapsed() < Duration::from_secs(4));
    // The server is still fine after all that.
    assert_eq!(status(&request(&u.addr, "GET", "/", "")), 200);
}

#[test]
fn a_login_allow_list_when_configured_gates_everything_including_writes() {
    let mut cfg = settings();
    cfg.allow_logins = vec!["jane.doe@example.com".into()];
    let u = up_with(cfg, ServerLimits::default());
    assert_eq!(status(&request(&u.addr, "GET", "/", "")), 403);
    assert_eq!(
        status(&request(
            &u.addr,
            "GET",
            "/",
            "Tailscale-User-Login: john.doe@example.com\r\n"
        )),
        403
    );
    assert_eq!(status(&request(&u.addr, "POST", "/", "")), 403);
    // Authentication comes before the method gate: a forbidden write is a 403 with no `Allow`
    // (it learns nothing about what the Desk accepts), an allowed one is a 405 with `Allow`.
    let forbidden = request(&u.addr, "POST", "/", "");
    assert_eq!(header(&forbidden, "allow"), None, "{forbidden}");
    let allowed_write = request(
        &u.addr,
        "POST",
        "/",
        "Tailscale-User-Login: jane.doe@example.com\r\n",
    );
    assert_eq!(status(&allowed_write), 405);
    assert_eq!(header(&allowed_write, "allow"), Some("GET, HEAD"));
    assert_eq!(
        status(&request(
            &u.addr,
            "GET",
            "/",
            "Tailscale-User-Login: jane.doe@example.com\r\n"
        )),
        200
    );
    assert_eq!(
        status(&request(
            &u.addr,
            "POST",
            "/",
            "Tailscale-User-Login: jane.doe@example.com\r\n"
        )),
        405
    );
}

#[test]
fn connections_over_the_cap_are_turned_away_not_queued_without_end() {
    let u = up_with(
        settings(),
        ServerLimits {
            max_in_flight: 2,
            read_timeout: Duration::from_millis(1500),
            ..ServerLimits::default()
        },
    );
    // Two silent clients hold both slots.
    let _a = TcpStream::connect(&u.addr).unwrap();
    let _b = TcpStream::connect(&u.addr).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let r = request(&u.addr, "GET", "/", "");
    assert_eq!(status(&r), 503, "{r}");
}

// ---- the loops route (work #246): login first, then method, then the route --------------------

/// A reader that counts how often Core's snapshot is read.
struct Counting {
    snap: endora_desk::view::Snapshot,
    reads: Arc<std::sync::atomic::AtomicUsize>,
}
impl endora_desk::ports::SnapshotReader for Counting {
    fn read(&self) -> Result<endora_desk::view::Snapshot, endora_desk::ports::ReadError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.snap.clone())
    }
}

fn up_counting(cfg: endora_desk::desk::Settings) -> (Up, Arc<std::sync::atomic::AtomicUsize>) {
    let w = world(&[("web", "pull access denied", false)]);
    w.fail_for_a_while();
    let snap = snap_of(&w);
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let clock = common::FixedClock(std::sync::Mutex::new(snap.generated_at_ms + 1_000));
    let desk = Arc::new(endora_desk::desk::Desk::new(
        Box::new(Counting {
            snap,
            reads: reads.clone(),
        }),
        endora_desk::store::DeskStore::open_memory().unwrap(),
        endora_desk::advisor::Advisor::new(vec![]),
        Box::new(clock),
        cfg,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let (d2, s2) = (desk.clone(), stop.clone());
    std::thread::spawn(move || serve(&listener, &d2, &s2, ServerLimits::default()));
    (Up { addr, stop, desk }, reads)
}

#[test]
fn the_loops_route_is_login_gated_first_then_get_and_head_only() {
    let mut cfg = settings();
    cfg.allow_logins = vec!["jane.doe@example.com".into()];
    let (u, reads) = up_counting(cfg);
    let owner = "Tailscale-User-Login: jane.doe@example.com\r\n";
    let stranger = "Tailscale-User-Login: john.doe@example.com\r\n";
    // No login, or the wrong one: 403 for every method, with no `Allow`, and Core's snapshot is
    // never read for them.
    for method in ["GET", "HEAD", "POST"] {
        for hdr in ["", stranger] {
            let r = request(&u.addr, method, "/api/v1/loops", hdr);
            assert_eq!(status(&r), 403, "{method} {hdr:?}: {r}");
            assert_eq!(header(&r, "allow"), None, "{method}: {r}");
            assert!(!body(&r).contains("loops"), "{method}: {r}");
        }
    }
    assert_eq!(
        reads.load(Ordering::SeqCst),
        0,
        "a stranger read the snapshot"
    );
    // The owner reads the nine-key elements.
    let get = request(&u.addr, "GET", "/api/v1/loops", owner);
    assert_eq!(status(&get), 200, "{get}");
    assert_eq!(header(&get, "content-type"), Some("application/json"));
    let doc: serde_json::Value = serde_json::from_str(body(&get)).unwrap();
    assert_eq!(doc["schema"], "desk-v1");
    assert_eq!(doc["stale"], false);
    let list = doc["loops"].as_array().unwrap();
    assert!(!list.is_empty(), "a failing watch is a loop: {get}");
    for el in list {
        assert_eq!(el.as_object().unwrap().len(), 9, "{el}");
    }
    // HEAD: the same headers, no body.
    let head = request(&u.addr, "HEAD", "/api/v1/loops", owner);
    assert_eq!(status(&head), 200, "{head}");
    assert_eq!(body(&head), "");
    assert_eq!(
        header(&head, "content-length").and_then(|n| n.parse::<usize>().ok()),
        Some(body(&get).len())
    );
    assert_eq!(header(&head, "content-type"), Some("application/json"));
    let reads_so_far = reads.load(Ordering::SeqCst);
    assert_eq!(reads_so_far, 2, "one read per owner GET and HEAD");
    // Every write method: 405 with `Allow: GET, HEAD`, before the route is looked at.
    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        let r = request(&u.addr, method, "/api/v1/loops", owner);
        assert_eq!(status(&r), 405, "{method}: {r}");
        assert_eq!(header(&r, "allow"), Some("GET, HEAD"), "{method}: {r}");
    }
    assert_eq!(
        reads.load(Ordering::SeqCst),
        reads_so_far,
        "a write read the snapshot"
    );
}

#[test]
fn a_stale_snapshot_still_answers_loops_and_says_so_and_an_unreadable_one_is_an_error() {
    let w = world(&[("web", "pull access denied", false)]);
    w.fail_for_a_while();
    let snap = snap_of(&w);
    let (d, clock) = common::desk_clock(Ok(snap.clone()), settings());
    *clock.0.lock().unwrap() = snap.generated_at_ms + 10_000_000;
    let r = endora_desk::http::route(&d, "/api/v1/loops");
    assert_eq!(r.status, 200);
    let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(doc["stale"], true);
    assert_eq!(doc["schema"], "desk-v1");
    assert!(!doc["loops"].as_array().unwrap().is_empty());
    // No snapshot: the existing error shape, 503.
    let d = desk_over(Err(endora_desk::ports::ReadError::Missing), settings());
    let r = endora_desk::http::route(&d, "/api/v1/loops");
    assert_eq!(r.status, 503);
    let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(doc["schema"], "desk-v1");
    assert_eq!(doc["error"]["kind"], "missing");
    assert!(doc.get("loops").is_none());
    // An unknown sub-path is still a missing page.
    let d = desk_over(Ok(snap), settings());
    assert_eq!(endora_desk::http::route(&d, "/api/v1/loops/x").status, 404);
}
