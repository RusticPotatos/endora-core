//! Owner requests (work #267) over a real socket: default off is today's answer byte for byte,
//! the 35 golden `wire` vectors replayed as real bytes, the body read only after the head gate,
//! the owner page and its route-scoped policy, and one preview and confirm end to end into a real
//! inbox. Every value is synthetic.

mod common;
mod owner_fixture;
mod owner_support;

use common::{desk_over, settings, snap_of, world as snap_world};
use owner_support::*;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use endora_desk::desk::{Desk, Settings};
use endora_desk::http::{CSP, ServerLimits, serve};
use endora_desk::owner_policy::Policy;
use endora_desk::owner_submit::OwnerSubmit;
use endora_desk::reader_receipt::{FsReceiptReader, FsSpoolLocator};
use endora_desk::spool_inbox::FsInbox;
use serde_json::Value;
use sha2::{Digest, Sha256};

struct Up {
    addr: String,
    stop: Arc<AtomicBool>,
}
impl Drop for Up {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn base_desk(allow: &[&str]) -> Desk {
    let w = snap_world(&[("web", "pull access denied", false)]);
    let s = Settings {
        allow_logins: allow.iter().map(|a| (*a).to_owned()).collect(),
        ..settings()
    };
    desk_over(Ok(snap_of(&w)), s)
}

fn with_owner(d: Desk, p: Policy, dir: &Path) -> Desk {
    let (inbox, spool) = (dir.join("inbox"), dir.join("spool"));
    for sub in ["pending", "running", "done", "rejected"] {
        std::fs::create_dir_all(spool.join(sub)).unwrap();
    }
    std::fs::create_dir_all(&inbox).unwrap();
    let rng = counter();
    d.with_owner_submit(OwnerSubmit::new(
        p,
        [9u8; 32],
        Box::new(TestClock::new()),
        rng.clone(),
        Box::new(FsInbox::new(&inbox, Some(&spool.join("pending")), 8, rng)),
        Box::new(FsSpoolLocator::new(&inbox, &spool, None)),
        Box::new(FsReceiptReader::new(&dir.join("receipts"))),
    ))
}

fn up(desk: Desk, limits: ServerLimits) -> Up {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let (d, s) = (Arc::new(desk), stop.clone());
    std::thread::spawn(move || serve(&listener, &d, &s, limits));
    Up { addr, stop }
}

fn raw(addr: &str, bytes: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(bytes);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

fn status(resp: &[u8]) -> u16 {
    String::from_utf8_lossy(resp)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

fn header(resp: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(resp).into_owned();
    let head = text.split("\r\n\r\n").next()?.to_owned();
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
    })
}

fn body(resp: &[u8]) -> String {
    let text = String::from_utf8_lossy(resp).into_owned();
    text.split_once("\r\n\r\n")
        .map_or(String::new(), |(_, b)| b.to_owned())
}

fn owner_post(path: &str, body: &str, extra: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\nContent-Type: application/json\r\nTailscale-User-Login: {OWNER}\r\nSec-Fetch-Site: same-origin\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn default_off_every_post_is_the_existing_405_and_the_page_is_absent() {
    let u = up(base_desk(&[]), ServerLimits::default());
    let owner = raw(
        &u.addr,
        &owner_post("/api/v1/owner/preview", "{\"phrase\":\"x\"}", ""),
    );
    let plain = raw(
        &u.addr,
        b"POST /api/v1/snapshot HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert_eq!(status(&owner), 405);
    assert_eq!(header(&owner, "allow").as_deref(), Some("GET, HEAD"));
    assert_eq!(owner, plain, "the owner route's existence is not revealed");
    let page = raw(&u.addr, b"GET /owner HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(status(&page), 404);
    // Login first: with allow-login lines, an unknown login is 403 before the method gate.
    let u = up(base_desk(&[OWNER]), ServerLimits::default());
    let r = raw(
        &u.addr,
        b"POST /api/v1/owner/preview HTTP/1.1\r\nHost: x\r\nTailscale-User-Login: intruder@example.com\r\n\r\n",
    );
    assert_eq!(status(&r), 403);
    let r = raw(&u.addr, &owner_post("/api/v1/owner/preview", "{}", ""));
    assert_eq!(status(&r), 405);
}

fn policy_of(p: &Value) -> Policy {
    let strs = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect()
    };
    Policy {
        enabled: p["enabled"].as_bool().unwrap(),
        owner_logins: strs(&p["owner_logins"]),
        origin: p["origin"].as_str().unwrap().to_owned(),
        host: p["host"].as_str().unwrap().to_owned(),
        profiles: strs(&p["profiles"]),
        ..Policy::default()
    }
}

/// Section 6.2 and step 5 of the TDD plan: every golden `wire` vector through the real server.
/// A vector whose head passes the gate carries a status read instead of the mirror's `x` phrase
/// (same head, its `Content-Length` adjusted), so the full answer is a 200 as the vector says.
#[test]
fn the_golden_wire_vectors_through_real_bytes() {
    let g: Value = serde_json::from_str(owner_fixture::text()).unwrap();
    let wire = g["wire"].as_array().unwrap();
    assert_eq!(wire.len(), 35);
    for v in wire {
        let name = v["name"].as_str().unwrap();
        let p = policy_of(&v["policy"]);
        let allow: Vec<&str> = v["allow_logins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let dir = scratch("wire");
        let desk = if p.enabled {
            with_owner(base_desk(&allow), p, &dir)
        } else {
            base_desk(&allow)
        };
        let u = up(desk, ServerLimits::default());
        let mut head = v["head"].as_str().unwrap().to_owned();
        let mut payload = v["body"].as_str().unwrap().to_owned();
        let expect = &v["expect"];
        if expect["code"] == "ok" {
            let status_read = "{\"phrase\":\"status t-20261217T120000Z-0a1b2c\"}";
            assert!(head.contains("Content-Length: 14"), "{name}");
            head = head.replace(
                "Content-Length: 14",
                &format!("Content-Length: {}", status_read.len()),
            );
            payload = status_read.to_owned();
        }
        let resp = raw(&u.addr, format!("{head}\r\n\r\n{payload}").as_bytes());
        assert_eq!(
            Value::from(status(&resp)),
            expect["status"],
            "{name}: {}",
            body_of(&resp)
        );
        let code = expect["code"].as_str().unwrap();
        if code != "ok" && code != "legacy" {
            let doc: Value = serde_json::from_str(&body(&resp)).unwrap();
            assert_eq!(doc["error"]["code"], code, "{name}");
        }
        if code == "ok" {
            let doc: Value = serde_json::from_str(&body(&resp)).unwrap();
            assert_eq!(doc["template"], "task-status-v1", "{name}");
        }
    }
}

fn body_of(resp: &[u8]) -> String {
    body(resp)
}

fn on() -> (Up, std::path::PathBuf) {
    let dir = scratch("on");
    let limits = ServerLimits {
        read_timeout: Duration::from_millis(600),
        ..ServerLimits::default()
    };
    (
        up(
            with_owner(base_desk(&[OWNER, OTHER]), policy(), &dir),
            limits,
        ),
        dir,
    )
}

#[test]
fn the_page_runs_only_its_own_script_and_every_other_route_keeps_the_global_policy() {
    let (u, _) = on();
    let page = raw(
        &u.addr,
        format!("GET /owner HTTP/1.1\r\nHost: {HOST}\r\nTailscale-User-Login: {OWNER}\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(status(&page), 200);
    let html = body(&page);
    assert!(!html.contains("<form") && !html.contains("method=\"post\""));
    let script = html
        .split("<script>")
        .nth(1)
        .unwrap()
        .split("</script>")
        .next()
        .unwrap();
    assert_eq!(
        html.matches("<script").count(),
        1,
        "one inline script, nothing else"
    );
    assert!(
        !script.contains("innerHTML")
            && !script.contains("localStorage")
            && !script.contains("document.cookie")
    );
    let digest = endora_desk::owner_page::base64(&Sha256::digest(script.as_bytes()));
    assert_eq!(endora_desk::owner_page::base64(b"hello"), "aGVsbG8=");
    assert_eq!(endora_desk::owner_page::base64(b"hell"), "aGVsbA==");
    let csp = header(&page, "content-security-policy").unwrap();
    assert_eq!(
        csp,
        format!(
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
    );
    assert_eq!(
        page.windows(24)
            .filter(|w| w == b"Content-Security-Policy:")
            .count(),
        1
    );
    for path in [
        "/",
        "/about",
        "/api/v1/snapshot",
        "/api/v1/owner/task/t-20261217T120000Z-0a1b2c",
        "/nope",
    ] {
        let r = raw(
            &u.addr,
            format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nTailscale-User-Login: {OWNER}\r\n\r\n")
                .as_bytes(),
        );
        assert_eq!(
            header(&r, "content-security-policy").as_deref(),
            Some(CSP),
            "{path}"
        );
    }
    let about = raw(
        &u.addr,
        format!("GET /about HTTP/1.1\r\nHost: {HOST}\r\nTailscale-User-Login: {OWNER}\r\n\r\n")
            .as_bytes(),
    );
    assert!(body(&about).contains("Owner requests: on, preview then confirm, queue only"));
}

#[test]
fn the_page_over_the_wire_lists_the_configured_profile_and_says_no_step_up_is_needed() {
    let (u, _) = on();
    let page = raw(
        &u.addr,
        format!("GET /owner HTTP/1.1\r\nHost: {HOST}\r\nTailscale-User-Login: {OWNER}\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(status(&page), 200);
    let html = body(&page);
    assert!(
        html.contains(&format!("data-phrase=\"repair {PROFILE}\"")),
        "{html}"
    );
    assert!(html.contains("width=device-width, initial-scale=1"));
    assert!(html.contains("No step-up secret is needed"));
    assert!(!html.contains("id=\"stepup\""));
}

#[test]
fn the_page_over_the_wire_asks_for_the_step_up_secret_when_the_desk_requires_one() {
    let dir = scratch("stepup-page");
    let mut p = policy();
    p.step_up_sha256 = Some("ab".repeat(32));
    p.validate().unwrap();
    let u = up(
        with_owner(base_desk(&[OWNER, OTHER]), p, &dir),
        ServerLimits {
            read_timeout: Duration::from_millis(600),
            ..ServerLimits::default()
        },
    );
    let page = raw(
        &u.addr,
        format!("GET /owner HTTP/1.1\r\nHost: {HOST}\r\nTailscale-User-Login: {OWNER}\r\n\r\n")
            .as_bytes(),
    );
    let html = body(&page);
    assert!(html.contains("A step-up secret is required"), "{html}");
    assert!(html.contains("id=\"stepup\""));
    assert!(
        !html.contains(&"ab".repeat(32)),
        "the digest is never on the page"
    );
}

#[test]
fn preview_then_confirm_end_to_end_lands_one_file_in_the_inbox() {
    let (u, dir) = on();
    let r = raw(
        &u.addr,
        &owner_post(
            "/api/v1/owner/preview",
            "{\"phrase\":\"repair sandbox-roster/py-unittest\"}",
            "",
        ),
    );
    assert_eq!(status(&r), 200, "{}", body(&r));
    let doc: Value = serde_json::from_str(&body(&r)).unwrap();
    let (token, csrf) = (
        doc["token"].as_str().unwrap(),
        doc["csrf"].as_str().unwrap(),
    );
    assert!(
        std::fs::read_dir(dir.join("inbox"))
            .unwrap()
            .next()
            .is_none(),
        "a preview writes nothing"
    );
    let confirm = format!("{{\"token\":\"{token}\"}}");
    let r = raw(
        &u.addr,
        &owner_post(
            "/api/v1/owner/confirm",
            &confirm,
            &format!("X-Desk-Csrf: {csrf}\r\n"),
        ),
    );
    assert_eq!(status(&r), 200, "{}", body(&r));
    let doc: Value = serde_json::from_str(&body(&r)).unwrap();
    let tid = doc["task_id"].as_str().unwrap();
    let file = std::fs::read(dir.join("inbox").join(format!("{tid}.json"))).unwrap();
    let req: Value = serde_json::from_slice(&file).unwrap();
    assert_eq!(
        (req["via"].as_str(), req["profile"].as_str()),
        (Some("gate"), Some(PROFILE))
    );
    let r = raw(
        &u.addr,
        format!("GET /api/v1/owner/task/{tid} HTTP/1.1\r\nHost: {HOST}\r\nTailscale-User-Login: {OWNER}\r\n\r\n").as_bytes(),
    );
    let doc: Value = serde_json::from_str(&body(&r)).unwrap();
    assert_eq!(
        (
            doc["task"]["state"].as_str(),
            doc["task"]["reason"].as_str()
        ),
        (Some("queued"), Some("waiting"))
    );
    // The same token again: spent, still one file.
    let r = raw(
        &u.addr,
        &owner_post(
            "/api/v1/owner/confirm",
            &confirm,
            &format!("X-Desk-Csrf: {csrf}\r\n"),
        ),
    );
    assert_eq!(status(&r), 409);
    assert_eq!(std::fs::read_dir(dir.join("inbox")).unwrap().count(), 1);
}

#[test]
fn the_body_is_read_only_after_the_head_gate_and_exactly_as_declared() {
    let (u, _) = on();
    // Over the cap: refused from the head alone, before any body byte.
    let r = raw(
        &u.addr,
        format!("POST /api/v1/owner/preview HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\nContent-Type: application/json\r\nTailscale-User-Login: {OWNER}\r\nContent-Length: 999999\r\n\r\n").as_bytes(),
    );
    assert_eq!(status(&r), 413);
    // An unauthenticated head is refused before its body is waited for.
    let started = std::time::Instant::now();
    let r = raw(
        &u.addr,
        format!("POST /api/v1/owner/preview HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\nContent-Type: application/json\r\nTailscale-User-Login: {OTHER}x\r\nContent-Length: 50\r\n\r\n").as_bytes(),
    );
    assert_eq!(status(&r), 403);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "no body wait"
    );
    // More bytes than declared.
    let mut bytes = owner_post("/api/v1/owner/preview", "{\"phrase\":\"x\"}", "");
    bytes.extend_from_slice(b"extra");
    let r = raw(&u.addr, &bytes);
    assert_eq!(status(&r), 400);
    let doc: Value = serde_json::from_str(&body(&r)).unwrap();
    assert_eq!(doc["error"]["code"], "bad_request");
    // Fewer bytes than declared, then silence: 408 within the one deadline.
    let mut s = TcpStream::connect(&u.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(
        format!("POST /api/v1/owner/preview HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\nContent-Type: application/json\r\nTailscale-User-Login: {OWNER}\r\nContent-Length: 40\r\n\r\n{{\"phr").as_bytes(),
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert_eq!(status(&out), 408);
    // A preflight is the method gate's 405, and no CORS header is ever sent.
    let r = raw(
        &u.addr,
        format!("OPTIONS /api/v1/owner/preview HTTP/1.1\r\nHost: {HOST}\r\nOrigin: https://evil.example\r\nTailscale-User-Login: {OWNER}\r\n\r\n").as_bytes(),
    );
    assert_eq!(status(&r), 405);
    assert!(
        !String::from_utf8_lossy(&r)
            .to_ascii_lowercase()
            .contains("access-control")
    );
}
