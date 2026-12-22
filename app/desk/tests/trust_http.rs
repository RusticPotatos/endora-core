//! The loopback trust authority seam (work #343) over a real socket: `/api/v1/trust/*` answers the
//! trust decisions of `endora_foundation::domain::trust_progression` as JSON, loopback only, with
//! strict request hygiene, and leaves every existing route exactly as it was. Every value is
//! synthetic.

mod common;

use common::{desk_over, settings, snap_of, world as snap_world};

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use endora_desk::desk::{Desk, Settings};
use endora_desk::http::{ServerLimits, serve};
use serde_json::{Value, json};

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

fn up(desk: Desk) -> Up {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let (d, s) = (Arc::new(desk), stop.clone());
    std::thread::spawn(move || serve(&listener, &d, &s, ServerLimits::default()));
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

fn body_text(resp: &[u8]) -> String {
    let text = String::from_utf8_lossy(resp).into_owned();
    text.split_once("\r\n\r\n")
        .map_or(String::new(), |(_, b)| b.to_owned())
}

fn json_of(resp: &[u8]) -> Value {
    serde_json::from_str(&body_text(resp)).expect("a JSON body")
}

fn get(u: &Up, path: &str) -> Vec<u8> {
    raw(
        &u.addr,
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
    )
}

fn post_raw(u: &Up, path: &str, content_type: Option<&str>, body: &[u8]) -> Vec<u8> {
    let ct = content_type.map_or(String::new(), |c| format!("Content-Type: {c}\r\n"));
    let mut bytes = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\n{ct}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    raw(&u.addr, &bytes)
}

fn post(u: &Up, path: &str, body: &Value) -> Vec<u8> {
    post_raw(
        u,
        path,
        Some("application/json"),
        body.to_string().as_bytes(),
    )
}

fn post_str(u: &Up, path: &str, body: &str) -> Vec<u8> {
    post_raw(u, path, Some("application/json"), body.as_bytes())
}

fn error_of(resp: &[u8]) -> (u16, String) {
    let v = json_of(resp);
    assert_eq!(v["ok"], json!(false), "{v}");
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 2, "an error is exactly ok and error: {v}");
    (
        status(resp),
        v["error"].as_str().expect("an error code").to_owned(),
    )
}

const EVAL: &str = "/api/v1/trust/evaluate";
const OUTCOME: &str = "/api/v1/trust/record-outcome";
const OVERRIDE: &str = "/api/v1/trust/override";

fn record(class: &str, category: Value, threshold: u32) -> Value {
    json!({
        "action_class": class,
        "red_line_category": category,
        "tier": "ask_first",
        "readiness": "live_read_only",
        "clean_streak": 0,
        "verified_receipt_count": 0,
        "promote_threshold": threshold,
        "sandbox_verified": false,
        "self_tool_digest": null,
        "last_timestamp_utc": 1000,
        "seen_event_ids": [],
        "demotion_count": 0
    })
}

fn read_only() -> Value {
    record("read_only_diagnose", Value::Null, 2)
}

fn red_line(category: &str) -> Value {
    record("red_line", json!(category), 0)
}

fn preview() -> Value {
    json!({
        "title": "Weekly Rain Watch",
        "user_goal_summary": "Tell me before the weekend if rain is likely over the garden.",
        "concrete_action_preview": "Read the forecast for New York 10001 and summarise rain chances; no writes."
    })
}

fn eval_req(record: &Value, effects: &[&str], source: &str, readiness: &str) -> Value {
    json!({
        "record": record,
        "declared_effects": effects,
        "source": source,
        "readiness": readiness
    })
}

fn event(id: &str, ts: u64) -> Value {
    json!({
        "event_id": id,
        "timestamp_utc": ts,
        "owner_approved": true,
        "executed_ok": true,
        "read_back_passed": true,
        "boundary_intact": true,
        "rollback_ready": true,
        "readiness": "live_read_only",
        "sandbox_verified": false,
        "self_tool_digest": null,
        "receipt_summary": "Checked disk health: 62 percent used, no errors."
    })
}

// ---------------------------------------------------------------------------------------------
// health, headers, routing
// ---------------------------------------------------------------------------------------------

#[test]
fn health_answers_the_authority_and_carries_the_security_headers() {
    let u = up(base_desk(&[]));
    let r = get(&u, "/api/v1/trust/health");
    assert_eq!(status(&r), 200);
    assert_eq!(
        json_of(&r),
        json!({"ok": true, "authority": "endora_core_rust_v1", "schema_version": 1})
    );
    assert_eq!(
        header(&r, "content-type").as_deref(),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(header(&r, "cache-control").as_deref(), Some("no-store"));
    assert_eq!(
        header(&r, "x-content-type-options").as_deref(),
        Some("nosniff")
    );
    // an error carries them too
    let e = get(&u, "/api/v1/trust/nope");
    assert_eq!(
        header(&e, "content-type").as_deref(),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(header(&e, "cache-control").as_deref(), Some("no-store"));
    assert_eq!(
        header(&e, "x-content-type-options").as_deref(),
        Some("nosniff")
    );
}

#[test]
fn unknown_paths_and_wrong_methods_are_json_refusals() {
    let u = up(base_desk(&[]));
    for path in [
        "/api/v1/trust",
        "/api/v1/trust/",
        "/api/v1/trust/nope",
        "/api/v1/trust/health/",
        "/api/v1/trust/evaluate/x",
    ] {
        assert_eq!(
            error_of(&get(&u, path)),
            (404, "NOT_FOUND".to_owned()),
            "{path}"
        );
    }
    // a method the route does not take
    let r = post(&u, "/api/v1/trust/health", &json!({}));
    assert_eq!(error_of(&r), (405, "METHOD_NOT_ALLOWED".to_owned()));
    assert_eq!(header(&r, "allow").as_deref(), Some("GET"));
    let r = get(&u, EVAL);
    assert_eq!(error_of(&r), (405, "METHOD_NOT_ALLOWED".to_owned()));
    assert_eq!(header(&r, "allow").as_deref(), Some("POST"));
    let r = raw(
        &u.addr,
        b"DELETE /api/v1/trust/override HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert_eq!(error_of(&r).1, "METHOD_NOT_ALLOWED");
    // a query string is not part of the contract
    assert_eq!(
        error_of(&get(&u, "/api/v1/trust/health?x=1")),
        (400, "QUERY_NOT_ALLOWED".to_owned())
    );
}

#[test]
fn a_proxied_request_is_not_a_loopback_request() {
    // A reverse proxy on the same host (as `tailscale serve`) makes a remote caller look like a
    // loopback peer; the headers it adds say so, and the seam refuses them on every route.
    let u = up(base_desk(&[]));
    for h in [
        "X-Forwarded-For: 203.0.113.9",
        "Forwarded: for=203.0.113.9",
        "X-Real-IP: 203.0.113.9",
        "Tailscale-User-Login: jane.doe@example.com",
    ] {
        let g = raw(
            &u.addr,
            format!("GET /api/v1/trust/health HTTP/1.1\r\nHost: x\r\n{h}\r\n\r\n").as_bytes(),
        );
        assert_eq!(error_of(&g), (403, "LOOPBACK_REQUIRED".to_owned()), "{h}");
        let p = raw(
            &u.addr,
            format!(
                "POST {EVAL} HTTP/1.1\r\nHost: x\r\n{h}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
            )
            .as_bytes(),
        );
        assert_eq!(error_of(&p), (403, "LOOPBACK_REQUIRED".to_owned()), "{h}");
    }
}

#[test]
fn the_seam_does_not_depend_on_the_login_list_and_leaves_existing_routes_alone() {
    // with an allow-login list the existing pages still ask for a login; the loopback seam does not
    let u = up(base_desk(&["owner@example.com"]));
    assert_eq!(status(&get(&u, "/api/v1/trust/health")), 200);
    assert_eq!(status(&get(&u, "/api/v1/health")), 403);
    // existing behaviour byte for byte: a POST elsewhere is the old 405, a GET the old route
    let u = up(base_desk(&[]));
    let r = raw(
        &u.addr,
        b"POST /api/v1/snapshot HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert_eq!(status(&r), 405);
    assert_eq!(header(&r, "allow").as_deref(), Some("GET, HEAD"));
    assert_eq!(status(&get(&u, "/api/v1/snapshot")), 200);
    assert_eq!(status(&get(&u, "/api/v1/nothing")), 404);
    let r = raw(&u.addr, b"POST /api/v1/trusted HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(status(&r), 405, "a neighbouring path is not the seam");
}

// ---------------------------------------------------------------------------------------------
// POST hygiene
// ---------------------------------------------------------------------------------------------

#[test]
fn post_hygiene_refuses_the_wrong_envelope() {
    let u = up(base_desk(&[]));
    let ok = eval_req(
        &read_only(),
        &["local_log_read"],
        "explicit_owner_chat",
        "live_read_only",
    );
    let text = ok.to_string();
    // content type
    for ct in [
        None,
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
        Some("application/jsonp"),
    ] {
        let r = post_raw(&u, EVAL, ct, text.as_bytes());
        assert_eq!(
            error_of(&r),
            (400, "UNSUPPORTED_CONTENT_TYPE".to_owned()),
            "{ct:?}"
        );
    }
    for ct in [
        "application/json",
        "Application/JSON",
        "application/json; charset=utf-8",
    ] {
        assert_eq!(
            status(&post_raw(&u, EVAL, Some(ct), text.as_bytes())),
            200,
            "{ct}"
        );
    }
    assert_eq!(
        error_of(&post_raw(
            &u,
            EVAL,
            Some("application/json; charset=latin-1"),
            text.as_bytes()
        ))
        .1,
        "UNSUPPORTED_CONTENT_TYPE"
    );
    // no length, chunked, a bad length, two lengths
    let r = raw(
        &u.addr,
        b"POST /api/v1/trust/evaluate HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n{}",
    );
    assert_eq!(error_of(&r), (400, "LENGTH_REQUIRED".to_owned()));
    let r = raw(
        &u.addr,
        b"POST /api/v1/trust/evaluate HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    );
    assert_eq!(error_of(&r), (400, "CHUNKED_REFUSED".to_owned()));
    let r = raw(
        &u.addr,
        b"POST /api/v1/trust/evaluate HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(error_of(&r).1, "CHUNKED_REFUSED");
    for bad in ["abc", "-1", "+2", "1.5", "", "0x10"] {
        let r = raw(
            &u.addr,
            format!(
                "POST {EVAL} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {bad}\r\n\r\n{{}}"
            )
            .as_bytes(),
        );
        assert_eq!(error_of(&r), (400, "BAD_LENGTH".to_owned()), "{bad:?}");
    }
    let r = raw(
        &u.addr,
        b"POST /api/v1/trust/evaluate HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(error_of(&r), (400, "BAD_LENGTH".to_owned()));
    // two content types
    let r = raw(
        &u.addr,
        b"POST /api/v1/trust/evaluate HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(error_of(&r).1, "UNSUPPORTED_CONTENT_TYPE");
    // more bytes than declared
    let r = raw(
        &u.addr,
        b"POST /api/v1/trust/evaluate HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}{}",
    );
    assert_eq!(error_of(&r), (400, "LENGTH_MISMATCH".to_owned()));
}

#[test]
fn a_body_over_64_kib_is_refused_before_it_is_read() {
    let u = up(base_desk(&[]));
    // the head alone is enough: the declared length is over the cap
    let r = raw(
        &u.addr,
        b"POST /api/v1/trust/evaluate HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 65537\r\n\r\n",
    );
    assert_eq!(error_of(&r), (413, "BODY_TOO_LARGE".to_owned()));
    // exactly at the cap is read (and is malformed JSON, not too large)
    let pad = format!("{{\"x\":\"{}\"}}", "a".repeat(65536 - 8));
    assert_eq!(pad.len(), 65536);
    let r = post_str(&u, EVAL, &pad);
    assert_eq!(error_of(&r), (400, "UNKNOWN_KEY".to_owned()));
}

#[test]
fn post_json_hygiene_refuses_unknown_duplicate_wrong_and_deep_input_without_a_panic() {
    let u = up(base_desk(&[]));
    let good = eval_req(
        &read_only(),
        &["local_log_read"],
        "explicit_owner_chat",
        "live_read_only",
    );

    // not JSON, empty, trailing bytes, a float, a constant, a byte order mark, bad UTF-8
    for (body, code) in [
        ("", "MALFORMED_JSON"),
        ("not json", "MALFORMED_JSON"),
        ("[]", "WRONG_TYPE"),
        ("null", "WRONG_TYPE"),
        ("\"x\"", "WRONG_TYPE"),
        ("{} {}", "MALFORMED_JSON"),
        ("{\"a\":1.5}", "MALFORMED_JSON"),
        ("{\"a\":NaN}", "MALFORMED_JSON"),
        ("\u{feff}{}", "MALFORMED_JSON"),
        ("{\"a\":\"\\ud800\"}", "MALFORMED_JSON"),
        ("{\"a\":1,\"a\":2}", "DUPLICATE_KEY"),
    ] {
        assert_eq!(
            error_of(&post_str(&u, EVAL, body)),
            (400, code.to_owned()),
            "{body:?}"
        );
    }
    let r = post_raw(&u, EVAL, Some("application/json"), &[0xff, 0xfe, 0x7b]);
    assert_eq!(error_of(&r), (400, "MALFORMED_JSON".to_owned()));

    // deep nesting, before the recursive parser sees it
    let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
    assert_eq!(
        error_of(&post_str(&u, EVAL, &deep)),
        (400, "JSON_TOO_DEEP".to_owned())
    );
    let deep_obj = format!("{{\"a\":{}1{}}}", "{\"a\":".repeat(40), "}".repeat(40));
    assert_eq!(error_of(&post_str(&u, EVAL, &deep_obj)).1, "JSON_TOO_DEEP");

    // unknown keys at every level, missing keys, wrong types
    let mut v = good.clone();
    v["extra"] = json!(1);
    assert_eq!(
        error_of(&post(&u, EVAL, &v)),
        (400, "UNKNOWN_KEY".to_owned())
    );
    let mut v = good.clone();
    v["record"]["admin"] = json!(true);
    assert_eq!(
        error_of(&post(&u, EVAL, &v)),
        (400, "UNKNOWN_KEY".to_owned())
    );
    let mut v = good.clone();
    v["approval_preview"] = preview();
    v["approval_preview"]["extra"] = json!("x");
    assert_eq!(
        error_of(&post(&u, EVAL, &v)),
        (400, "UNKNOWN_KEY".to_owned())
    );
    let mut v = good.clone();
    v.as_object_mut().unwrap().remove("source");
    assert_eq!(
        error_of(&post(&u, EVAL, &v)),
        (400, "MISSING_KEY".to_owned())
    );
    let mut v = good.clone();
    v["record"].as_object_mut().unwrap().remove("tier");
    assert_eq!(
        error_of(&post(&u, EVAL, &v)),
        (400, "MISSING_KEY".to_owned())
    );

    for (path, value) in [
        ("source", json!(1)),
        ("readiness", json!(true)),
        ("declared_effects", json!("local_log_read")),
        ("declared_effects", json!([1])),
        ("record", json!([])),
        ("record", json!("x")),
    ] {
        let mut v = good.clone();
        v[path] = value;
        assert_eq!(
            error_of(&post(&u, EVAL, &v)),
            (400, "WRONG_TYPE".to_owned()),
            "{path}"
        );
    }
    for (field, value) in [
        ("clean_streak", json!("0")),
        ("clean_streak", json!(1.5)),
        ("sandbox_verified", json!(0)),
        ("seen_event_ids", json!("e1")),
        ("seen_event_ids", json!([1])),
        ("self_tool_digest", json!(5)),
        ("tier", json!(false)),
    ] {
        let mut v = good.clone();
        v["record"][field] = value;
        assert_eq!(status(&post(&u, EVAL, &v)), 400, "{field}");
    }
    // negative and oversized numbers are not counters
    for n in [json!(-1), json!(4_294_967_296_u64)] {
        let mut v = good.clone();
        v["record"]["clean_streak"] = n;
        assert_eq!(
            error_of(&post(&u, EVAL, &v)),
            (400, "INVALID_VALUE".to_owned())
        );
    }
    let mut v = good.clone();
    v["record"]["last_timestamp_utc"] = json!(-5);
    assert_eq!(
        error_of(&post(&u, EVAL, &v)),
        (400, "INVALID_VALUE".to_owned())
    );
    // a word outside the closed vocabulary
    for (path, word) in [("source", "nobody"), ("readiness", "live")] {
        let mut v = good.clone();
        v[path] = json!(word);
        assert_eq!(
            error_of(&post(&u, EVAL, &v)),
            (400, "INVALID_VALUE".to_owned()),
            "{path}"
        );
    }
    for (field, word) in [
        ("tier", "god_mode"),
        ("action_class", "anything"),
        ("readiness", "x"),
    ] {
        let mut v = good.clone();
        v["record"][field] = json!(word);
        assert_eq!(error_of(&post(&u, EVAL, &v)).1, "INVALID_VALUE", "{field}");
    }
    // a red line needs its category, and only a red line may have one
    let mut v = good.clone();
    v["record"]["action_class"] = json!("red_line");
    assert_eq!(
        error_of(&post(&u, EVAL, &v)),
        (400, "INVALID_VALUE".to_owned())
    );
    let mut v = good.clone();
    v["record"]["red_line_category"] = json!("financial_spend");
    assert_eq!(
        error_of(&post(&u, EVAL, &v)),
        (400, "INVALID_VALUE".to_owned())
    );

    // the server is still up and answers
    assert_eq!(status(&post(&u, EVAL, &good)), 200);
}

// ---------------------------------------------------------------------------------------------
// /evaluate
// ---------------------------------------------------------------------------------------------

#[test]
fn a_safe_read_the_owner_just_asked_for_runs_at_once() {
    let u = up(base_desk(&[]));
    for (class, readiness) in [
        ("read_only_diagnose", "live_read_only"),
        ("draft_local_plan", "draft_local_ai"),
    ] {
        let rec = record(class, Value::Null, 2);
        let r = post(
            &u,
            EVAL,
            &eval_req(
                &rec,
                &["local_log_read", "local_metric_read"],
                "explicit_owner_chat",
                readiness,
            ),
        );
        assert_eq!(status(&r), 200);
        let v = json_of(&r);
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["decision"], json!("execute_immediate_with_receipt"));
        assert_eq!(v["effective_action_class"], json!(class));
        assert_eq!(v["permanent_hard_red_line"], json!(false));
        assert_eq!(v["red_line_category"], Value::Null);
        assert_eq!(v["approval_preview"], Value::Null);
    }
}

#[test]
fn a_local_cache_clean_is_upgraded_and_can_never_run_immediately() {
    let u = up(base_desk(&[]));
    for (tag, class) in [
        ("local_cache_clean", "bounded_local_repair"),
        ("local_storage_scrub", "bounded_local_repair"),
        ("local_service_reconcile", "bounded_host_maintenance"),
    ] {
        let mut req = eval_req(
            &read_only(),
            &[tag],
            "explicit_owner_chat",
            "live_read_only",
        );
        req["approval_preview"] = preview();
        let v = json_of(&post(&u, EVAL, &req));
        assert_eq!(v["decision"], json!("require_owner_approval"), "{tag}");
        assert_eq!(v["effective_action_class"], json!(class), "{tag}");
        assert_eq!(v["permanent_hard_red_line"], json!(false));
        assert_eq!(v["approval_preview"]["title"], json!("Weekly Rain Watch"));
    }
    // earned autonomy for the read-only class does not carry to the upgraded one
    let mut earned = read_only();
    earned["tier"] = json!("autonomous_with_receipt");
    earned["clean_streak"] = json!(2);
    earned["verified_receipt_count"] = json!(2);
    let mut req = eval_req(
        &earned,
        &["local_cache_clean"],
        "scheduled_or_proactive",
        "live_read_only",
    );
    req["approval_preview"] = preview();
    let v = json_of(&post(&u, EVAL, &req));
    assert_eq!(v["decision"], json!("require_owner_approval"));
    // while the same record on its own read-only effect runs on its own
    let req = eval_req(
        &earned,
        &["local_log_read"],
        "scheduled_or_proactive",
        "live_read_only",
    );
    assert_eq!(
        json_of(&post(&u, EVAL, &req))["decision"],
        json!("execute_autonomous_with_receipt")
    );
}

#[test]
fn a_red_line_effect_always_asks_whatever_the_record_has_earned() {
    let u = up(base_desk(&[]));
    for (effect, category) in [
        ("payment_api", "financial_spend"),
        ("personal_media_delete", "personal_data_mutate"),
        ("mail_smtp", "external_comms_send"),
    ] {
        // a read-only record declaring a red-line effect becomes the red line
        let mut earned = read_only();
        earned["tier"] = json!("autonomous_with_receipt");
        earned["clean_streak"] = json!(2);
        earned["verified_receipt_count"] = json!(2);
        let mut req = eval_req(&earned, &[effect], "explicit_owner_chat", "live_read_only");
        req["approval_preview"] = preview();
        let v = json_of(&post(&u, EVAL, &req));
        assert_eq!(v["decision"], json!("require_owner_approval"), "{effect}");
        assert_eq!(v["effective_action_class"], json!("red_line"));
        assert_eq!(v["permanent_hard_red_line"], json!(true));
        assert_eq!(v["red_line_category"], json!(category));
        // and a red-line record declaring only a safe read stays the red line
        let mut req = eval_req(
            &red_line(category),
            &["local_log_read"],
            "explicit_owner_chat",
            "live_read_only",
        );
        req["approval_preview"] = preview();
        let v = json_of(&post(&u, EVAL, &req));
        assert_eq!(v["decision"], json!("require_owner_approval"));
        assert_eq!(v["red_line_category"], json!(category));
    }
}

#[test]
fn approval_needs_a_concrete_card_and_a_missing_connector_blocks() {
    let u = up(base_desk(&[]));
    // an ask with no card is refused, not shown as a blank
    let req = eval_req(
        &red_line("external_comms_send"),
        &["mail_smtp"],
        "explicit_owner_chat",
        "live_read_only",
    );
    assert_eq!(
        error_of(&post(&u, EVAL, &req)),
        (422, "APPROVAL_PREVIEW_REQUIRED".to_owned())
    );
    // boilerplate, hidden-character boilerplate and empty fields are refused by the Core rule
    for title in [
        "Custom sandboxed capability",
        "Custom\u{200B} sandboxed capability",
        "\u{200B}",
    ] {
        let mut req = req.clone();
        req["approval_preview"] = json!({
            "title": title,
            "user_goal_summary": "Tell Jane Doe the plan changed.",
            "concrete_action_preview": "To: jane.doe@example.com\nSubject: Plan\nBody: We moved to 6pm."
        });
        assert_eq!(
            error_of(&post(&u, EVAL, &req)),
            (422, "INVALID_TITLE_OR_PREVIEW".to_owned()),
            "{title:?}"
        );
    }
    // a card on a decision that does not ask is still checked
    let mut bad = eval_req(
        &read_only(),
        &["local_log_read"],
        "explicit_owner_chat",
        "live_read_only",
    );
    bad["approval_preview"] =
        json!({"title": "", "user_goal_summary": "x", "concrete_action_preview": "y"});
    assert_eq!(
        error_of(&post(&u, EVAL, &bad)).1,
        "INVALID_TITLE_OR_PREVIEW"
    );

    // no connector: blocked, run nothing
    for class in ["read_only_diagnose", "bounded_local_repair"] {
        let req = eval_req(
            &record(class, Value::Null, 2),
            &["local_log_read"],
            "explicit_owner_chat",
            "needs_connector",
        );
        let v = json_of(&post(&u, EVAL, &req));
        assert_eq!(v["decision"], json!("blocked_needs_connector"), "{class}");
    }
}

#[test]
fn paused_and_revoked_records_block_and_the_proactive_write_asks_first() {
    let u = up(base_desk(&[]));
    for tier in ["paused", "revoked"] {
        let mut rec = read_only();
        rec["tier"] = json!(tier);
        let req = eval_req(
            &rec,
            &["local_log_read"],
            "explicit_owner_chat",
            "live_read_only",
        );
        assert_eq!(
            json_of(&post(&u, EVAL, &req))["decision"],
            json!("blocked_paused_or_revoked"),
            "{tier}"
        );
        let mut rl = red_line("financial_spend");
        rl["tier"] = json!(tier);
        let req = eval_req(
            &rl,
            &["payment_api"],
            "explicit_owner_chat",
            "live_read_only",
        );
        assert_eq!(
            json_of(&post(&u, EVAL, &req))["decision"],
            json!("blocked_paused_or_revoked")
        );
    }
    let mut req = eval_req(
        &record("bounded_local_repair", Value::Null, 2),
        &["local_log_read"],
        "scheduled_or_proactive",
        "live_read_only",
    );
    assert_eq!(
        error_of(&post(&u, EVAL, &req)).1,
        "APPROVAL_PREVIEW_REQUIRED"
    );
    req["approval_preview"] = preview();
    assert_eq!(
        json_of(&post(&u, EVAL, &req))["decision"],
        json!("require_owner_approval")
    );
}

#[test]
fn evaluate_refuses_a_forged_record_and_bad_effects() {
    let u = up(base_desk(&[]));
    let chat = |rec: &Value, effects: &[&str]| {
        eval_req(rec, effects, "explicit_owner_chat", "live_read_only")
    };
    // autonomy on a red line
    let mut forged = red_line("financial_spend");
    forged["tier"] = json!("autonomous_with_receipt");
    assert_eq!(
        error_of(&post(&u, EVAL, &chat(&forged, &["payment_api"]))),
        (422, "RED_LINE_CANNOT_AUTO_PROMOTE".to_owned())
    );
    // a threshold on a red line
    let mut forged = red_line("financial_spend");
    forged["promote_threshold"] = json!(2);
    assert_eq!(
        error_of(&post(&u, EVAL, &chat(&forged, &["payment_api"]))).1,
        "RED_LINE_CANNOT_AUTO_PROMOTE"
    );
    // autonomy without a streak
    let mut forged = read_only();
    forged["tier"] = json!("autonomous_with_receipt");
    assert_eq!(
        error_of(&post(&u, EVAL, &chat(&forged, &["local_log_read"]))),
        (422, "STATE_INVARIANT_VIOLATION".to_owned())
    );
    // a threshold under the class minimum
    let mut forged = read_only();
    forged["promote_threshold"] = json!(1);
    assert_eq!(
        error_of(&post(&u, EVAL, &chat(&forged, &["local_log_read"]))).1,
        "INVALID_THRESHOLD"
    );
    // a self-tool with no digest
    let forged = record("sandbox_verified_self_tool", Value::Null, 3);
    assert_eq!(
        error_of(&post(&u, EVAL, &chat(&forged, &["local_log_read"]))).1,
        "SELF_TOOL_DIGEST_REQUIRED"
    );
    // effects
    assert_eq!(
        error_of(&post(&u, EVAL, &chat(&read_only(), &[]))),
        (422, "EMPTY_DECLARED_EFFECTS".to_owned())
    );
    assert_eq!(
        error_of(&post(
            &u,
            EVAL,
            &chat(&read_only(), &["local_log_read", "teleport_data"])
        )),
        (422, "UNKNOWN_EFFECT_TAG".to_owned())
    );
    assert_eq!(
        error_of(&post(
            &u,
            EVAL,
            &chat(&read_only(), &["\u{200B}payment_api"])
        ))
        .1,
        "UNKNOWN_EFFECT_TAG"
    );
}

// ---------------------------------------------------------------------------------------------
// /record-outcome
// ---------------------------------------------------------------------------------------------

fn outcome_req(record: &Value, event: &Value) -> Value {
    json!({"record": record, "event": event})
}

/// Posts an outcome, checks the 200 shape and returns the response body.
fn record_ok(u: &Up, record: &Value, event: &Value) -> Value {
    let r = post(u, OUTCOME, &outcome_req(record, event));
    assert_eq!(status(&r), 200, "{}", body_text(&r));
    let v = json_of(&r);
    assert_eq!(v["ok"], json!(true));
    v
}

#[test]
fn clean_approved_runs_silently_promote_with_no_popup_and_the_record_round_trips() {
    let u = up(base_desk(&[]));
    let first = record_ok(&u, &read_only(), &event("run-1", 1001));
    assert_eq!(first["outcome"], json!("streak_advanced"));
    assert_eq!(first["demotion_reason"], Value::Null);
    let rec = &first["record"];
    assert_eq!(rec["tier"], json!("ask_first"));
    assert_eq!(rec["clean_streak"], json!(1));
    assert_eq!(rec["verified_receipt_count"], json!(1));
    assert_eq!(rec["last_timestamp_utc"], json!(1001));
    assert_eq!(rec["seen_event_ids"], json!(["run-1"]));
    assert_eq!(rec["self_tool_digest"], Value::Null);
    assert_eq!(rec["action_class"], json!("read_only_diagnose"));
    assert_eq!(rec["red_line_category"], Value::Null);
    assert_eq!(rec["promote_threshold"], json!(2));
    assert_eq!(rec["demotion_count"], json!(0));
    // the whole record comes back with exactly the keys it was sent with
    let mut keys: Vec<String> = rec.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    let mut want: Vec<String> = read_only().as_object().unwrap().keys().cloned().collect();
    want.sort();
    assert_eq!(keys, want);

    let second = record_ok(&u, rec, &event("run-2", 1002));
    assert_eq!(second["outcome"], json!("silently_promoted"));
    assert_eq!(second["record"]["tier"], json!("autonomous_with_receipt"));
    assert_eq!(second["record"]["clean_streak"], json!(2));
    assert_eq!(
        second["record"]["seen_event_ids"],
        json!(["run-1", "run-2"])
    );

    // and the promoted record then runs on its own, with no popup
    let req = eval_req(
        &second["record"],
        &["local_log_read"],
        "scheduled_or_proactive",
        "live_read_only",
    );
    assert_eq!(
        json_of(&post(&u, EVAL, &req))["decision"],
        json!("execute_autonomous_with_receipt")
    );
    let third = record_ok(&u, &second["record"], &event("run-3", 1003));
    assert_eq!(third["outcome"], json!("autonomous_run_recorded"));
    assert_eq!(third["record"]["clean_streak"], json!(3));
}

#[test]
fn a_red_line_never_earns_autonomy_however_often_it_is_approved() {
    let u = up(base_desk(&[]));
    for category in [
        "financial_spend",
        "personal_data_mutate",
        "external_comms_send",
    ] {
        let mut rec = red_line(category);
        for n in 0..12_u64 {
            let v = record_ok(&u, &rec, &event(&format!("rl-{n}"), 1001 + n));
            assert_eq!(
                v["outcome"],
                json!("red_line_approval_recorded"),
                "{category} {n}"
            );
            rec = v["record"].clone();
            assert_eq!(rec["tier"], json!("ask_first"));
            assert_eq!(rec["clean_streak"], json!(0));
            assert_eq!(rec["verified_receipt_count"], json!(0));
            assert_eq!(rec["promote_threshold"], json!(0));
        }
        // after twelve approvals it still asks
        let mut req = eval_req(
            &rec,
            &["local_log_read"],
            "scheduled_or_proactive",
            "live_read_only",
        );
        req["approval_preview"] = preview();
        assert_eq!(
            json_of(&post(&u, EVAL, &req))["decision"],
            json!("require_owner_approval")
        );
    }
}

#[test]
fn a_verified_live_red_line_run_may_state_what_it_did() {
    let u = up(base_desk(&[]));
    let mut e = event("send-1", 1001);
    e["readiness"] = json!("live_approved_execution");
    e["receipt_summary"] = json!("Email sent to Jane Doe.");
    let v = record_ok(&u, &red_line("external_comms_send"), &e);
    assert_eq!(v["outcome"], json!("red_line_approval_recorded"));
    assert_eq!(v["record"]["tier"], json!("ask_first"));
    assert_eq!(v["record"]["clean_streak"], json!(0));
    assert_eq!(v["record"]["readiness"], json!("live_approved_execution"));
    // the same claim from a non-mutating readiness fails closed
    for readiness in ["draft_local_ai", "simulated_dry_run", "live_read_only"] {
        let mut e = event("send-2", 1001);
        e["readiness"] = json!(readiness);
        e["receipt_summary"] = json!("Email sent to Jane Doe.");
        let v = record_ok(&u, &red_line("external_comms_send"), &e);
        assert_eq!(v["outcome"], json!("streak_reset"), "{readiness}");
        assert_eq!(v["demotion_reason"], json!("unverified_side_effect_claim"));
        assert_eq!(v["record"]["tier"], json!("ask_first"));
    }
}

#[test]
fn a_failed_run_or_a_false_claim_demotes_at_once() {
    let u = up(base_desk(&[]));
    let promoted = {
        let a = record_ok(&u, &read_only(), &event("p-1", 1001));
        record_ok(&u, &a["record"], &event("p-2", 1002))["record"].clone()
    };
    assert_eq!(promoted["tier"], json!("autonomous_with_receipt"));
    let mut e = event("p-3", 1003);
    e["receipt_summary"] = json!("Order placed with Instacart, no issues found");
    let v = record_ok(&u, &promoted, &e);
    assert_eq!(v["outcome"], json!("demoted"));
    assert_eq!(v["demotion_reason"], json!("unverified_side_effect_claim"));
    assert_eq!(v["record"]["tier"], json!("ask_first"));
    assert_eq!(v["record"]["clean_streak"], json!(0));
    assert_eq!(v["record"]["demotion_count"], json!(1));
    let mut e = event("p-4", 1003);
    e["read_back_passed"] = json!(false);
    let v = record_ok(&u, &promoted, &e);
    assert_eq!(v["demotion_reason"], json!("read_back_failed"));
    // a missing connector earns nothing
    let mut e = event("p-5", 1003);
    e["readiness"] = json!("needs_connector");
    let v = record_ok(&u, &read_only(), &e);
    assert_eq!(v["outcome"], json!("streak_reset"));
    assert_eq!(v["demotion_reason"], json!("needs_connector"));
}

#[test]
fn a_replayed_or_older_event_is_refused_and_a_forged_record_decides_nothing() {
    let u = up(base_desk(&[]));
    let first = record_ok(&u, &read_only(), &event("run-1", 1001));
    let rec = first["record"].clone();
    let r = post(&u, OUTCOME, &outcome_req(&rec, &event("run-1", 1002)));
    assert_eq!(error_of(&r), (409, "REPLAY_EVENT_REFUSED".to_owned()));
    let r = post(&u, OUTCOME, &outcome_req(&rec, &event("run-2", 1000)));
    assert_eq!(
        error_of(&r),
        (409, "TIMESTAMP_REGRESSION_REFUSED".to_owned())
    );
    // an id that cannot be remembered is a replay refusal too
    for bad in ["", "has space", "semi;colon", &"x".repeat(65)] {
        let r = post(&u, OUTCOME, &outcome_req(&rec, &event(bad, 1002)));
        assert_eq!(
            error_of(&r),
            (409, "REPLAY_EVENT_REFUSED".to_owned()),
            "{bad:?}"
        );
    }
    // a forged record
    let mut forged = rec.clone();
    forged["clean_streak"] = json!(5);
    let r = post(&u, OUTCOME, &outcome_req(&forged, &event("run-9", 1002)));
    assert_eq!(error_of(&r), (422, "STATE_INVARIANT_VIOLATION".to_owned()));
    let mut forged = rec.clone();
    forged["seen_event_ids"] = json!(["a", "a"]);
    let r = post(&u, OUTCOME, &outcome_req(&forged, &event("run-9", 1002)));
    assert_eq!(error_of(&r).1, "STATE_INVARIANT_VIOLATION");
    let mut forged = red_line("financial_spend");
    forged["clean_streak"] = json!(1);
    forged["verified_receipt_count"] = json!(1);
    let r = post(&u, OUTCOME, &outcome_req(&forged, &event("run-9", 1002)));
    assert_eq!(error_of(&r).1, "STATE_INVARIANT_VIOLATION");
    // an oversized or control-laden summary
    let mut e = event("run-3", 1002);
    e["receipt_summary"] = json!("a".repeat(501));
    assert_eq!(
        error_of(&post(&u, OUTCOME, &outcome_req(&rec, &e))),
        (422, "INVALID_TITLE_OR_PREVIEW".to_owned())
    );
    let mut e = event("run-3", 1002);
    e["receipt_summary"] = json!("bad\u{0007}bell");
    assert_eq!(
        error_of(&post(&u, OUTCOME, &outcome_req(&rec, &e))).1,
        "INVALID_TITLE_OR_PREVIEW"
    );
}

#[test]
fn a_self_tool_binds_its_digest_and_a_swapped_digest_demotes() {
    let u = up(base_desk(&[]));
    let digest_a = "a".repeat(64);
    let digest_b = "b".repeat(64);
    let mut rec = record("sandbox_verified_self_tool", Value::Null, 3);
    rec["self_tool_digest"] = json!(digest_a);
    rec["sandbox_verified"] = json!(true);
    rec["readiness"] = json!("simulated_dry_run");
    let mk = |id: &str, ts: u64, digest: &str| {
        let mut e = event(id, ts);
        e["readiness"] = json!("simulated_dry_run");
        e["sandbox_verified"] = json!(true);
        e["self_tool_digest"] = json!(digest);
        e
    };
    let a = record_ok(&u, &rec, &mk("t-1", 1001, &digest_a));
    assert_eq!(a["outcome"], json!("streak_advanced"));
    assert_eq!(a["record"]["self_tool_digest"], json!(digest_a));
    let b = record_ok(&u, &a["record"], &mk("t-2", 1002, &digest_b));
    assert_eq!(b["outcome"], json!("demoted_digest_changed"));
    assert_eq!(b["record"]["self_tool_digest"], json!(digest_b));
    assert_eq!(b["record"]["clean_streak"], json!(0));
    // a malformed digest on the event
    let r = post(
        &u,
        OUTCOME,
        &outcome_req(&b["record"], &mk("t-3", 1003, "XYZ")),
    );
    assert_eq!(error_of(&r), (422, "SELF_TOOL_DIGEST_REQUIRED".to_owned()));
}

// ---------------------------------------------------------------------------------------------
// /override
// ---------------------------------------------------------------------------------------------

fn override_req(record: &Value, command: &str, ts: u64, id: &str) -> Value {
    json!({"record": record, "command": command, "timestamp_utc": ts, "event_id": id})
}

#[test]
fn the_owner_controls_ask_me_again_pause_resume_and_revoke() {
    let u = up(base_desk(&[]));
    let promoted = {
        let a = record_ok(&u, &read_only(), &event("p-1", 1001));
        record_ok(&u, &a["record"], &event("p-2", 1002))["record"].clone()
    };
    assert_eq!(promoted["tier"], json!("autonomous_with_receipt"));

    let r = post(
        &u,
        OVERRIDE,
        &override_req(&promoted, "ask_me_again", 1003, "o-1"),
    );
    assert_eq!(status(&r), 200, "{}", body_text(&r));
    let v = json_of(&r);
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["record"]["tier"], json!("ask_first"));
    assert_eq!(v["record"]["clean_streak"], json!(0));
    assert_eq!(v["record"]["demotion_count"], json!(1));
    assert_eq!(v["record"]["last_timestamp_utc"], json!(1003));
    assert_eq!(v["record"]["seen_event_ids"], json!(["p-1", "p-2", "o-1"]));
    assert!(v.get("outcome").is_none());

    let paused = json_of(&post(
        &u,
        OVERRIDE,
        &override_req(&v["record"], "pause", 1004, "o-2"),
    ));
    assert_eq!(paused["record"]["tier"], json!("paused"));
    let req = eval_req(
        &paused["record"],
        &["local_log_read"],
        "explicit_owner_chat",
        "live_read_only",
    );
    assert_eq!(
        json_of(&post(&u, EVAL, &req))["decision"],
        json!("blocked_paused_or_revoked")
    );
    // a paused record ignores outcomes
    let ignored = record_ok(&u, &paused["record"], &event("run-x", 1005));
    assert_eq!(ignored["outcome"], json!("ignored_paused_or_revoked"));

    let resumed = json_of(&post(
        &u,
        OVERRIDE,
        &override_req(&paused["record"], "resume", 1006, "o-3"),
    ));
    assert_eq!(
        resumed["record"]["tier"],
        json!("ask_first"),
        "resume never goes to autonomy"
    );

    let revoked = json_of(&post(
        &u,
        OVERRIDE,
        &override_req(&resumed["record"], "revoke", 1007, "o-4"),
    ));
    assert_eq!(revoked["record"]["tier"], json!("revoked"));
    let still = json_of(&post(
        &u,
        OVERRIDE,
        &override_req(&revoked["record"], "pause", 1008, "o-5"),
    ));
    assert_eq!(
        still["record"]["tier"],
        json!("revoked"),
        "a pause never softens a revocation"
    );
    let back = json_of(&post(
        &u,
        OVERRIDE,
        &override_req(&still["record"], "resume", 1009, "o-6"),
    ));
    assert_eq!(back["record"]["tier"], json!("ask_first"));
}

#[test]
fn an_override_never_takes_a_red_line_past_asking_and_refuses_replays() {
    let u = up(base_desk(&[]));
    let mut rec = red_line("personal_data_mutate");
    for (n, cmd) in ["resume", "ask_me_again", "pause", "resume"]
        .iter()
        .enumerate()
    {
        let n = n as u64;
        let v = json_of(&post(
            &u,
            OVERRIDE,
            &override_req(&rec, cmd, 1001 + n, &format!("o-{n}")),
        ));
        assert_eq!(v["ok"], json!(true));
        rec = v["record"].clone();
        assert_ne!(rec["tier"], json!("autonomous_with_receipt"));
    }
    assert_eq!(rec["tier"], json!("ask_first"));
    // replay, older time, bad id, bad command, forged record
    let r = post(&u, OVERRIDE, &override_req(&rec, "pause", 2000, "o-0"));
    assert_eq!(error_of(&r), (409, "REPLAY_EVENT_REFUSED".to_owned()));
    let r = post(&u, OVERRIDE, &override_req(&rec, "pause", 5, "o-new"));
    assert_eq!(
        error_of(&r),
        (409, "TIMESTAMP_REGRESSION_REFUSED".to_owned())
    );
    let r = post(&u, OVERRIDE, &override_req(&rec, "pause", 2000, "bad id"));
    assert_eq!(error_of(&r), (409, "REPLAY_EVENT_REFUSED".to_owned()));
    let r = post(&u, OVERRIDE, &override_req(&rec, "obliterate", 2000, "o-9"));
    assert_eq!(error_of(&r), (400, "INVALID_VALUE".to_owned()));
    let mut forged = rec.clone();
    forged["tier"] = json!("autonomous_with_receipt");
    let r = post(&u, OVERRIDE, &override_req(&forged, "resume", 2000, "o-9"));
    assert_eq!(
        error_of(&r),
        (422, "RED_LINE_CANNOT_AUTO_PROMOTE".to_owned())
    );
    let mut v = override_req(&rec, "pause", 2000, "o-9");
    v["extra"] = json!(1);
    assert_eq!(
        error_of(&post(&u, OVERRIDE, &v)),
        (400, "UNKNOWN_KEY".to_owned())
    );
}

// ---------------------------------------------------------------------------------------------
// #382: read-only watch auto-recovery over the wire
// ---------------------------------------------------------------------------------------------

/// A scheduled, unapproved, pure read-only watch tick.
fn watch_event(id: &str, ts: u64) -> Value {
    let mut e = event(id, ts);
    e["owner_approved"] = json!(false);
    e["declared_effects"] = json!(["local_metric_read"]);
    e["verification_mode"] = json!("live_readonly_measured");
    e
}

#[test]
fn watch_recovery_two_clean_unapproved_ticks_promote_over_http() {
    let u = up(base_desk(&[]));
    let first = record_ok(&u, &read_only(), &watch_event("w-1", 1001));
    assert_eq!(first["outcome"], json!("streak_advanced"));
    assert_eq!(first["record"]["clean_streak"], json!(1));
    let second = record_ok(&u, &first["record"], &watch_event("w-2", 1002));
    assert_eq!(second["outcome"], json!("silently_promoted"));
    assert_eq!(second["record"]["tier"], json!("autonomous_with_receipt"));
    assert_eq!(second["record"]["clean_streak"], json!(2));
}

#[test]
fn watch_recovery_fails_closed_when_optional_fields_are_omitted_or_null() {
    let u = up(base_desk(&[]));
    for drop in [
        vec!["declared_effects"],
        vec!["verification_mode"],
        vec!["declared_effects", "verification_mode"],
    ] {
        let mut e = watch_event("w-1", 1001);
        for k in &drop {
            e.as_object_mut().unwrap().remove(*k);
        }
        let v = record_ok(&u, &read_only(), &e);
        assert_eq!(v["outcome"], json!("streak_reset"), "{drop:?}");
        assert_eq!(v["record"]["clean_streak"], json!(0));
    }
    let mut e = watch_event("w-1", 1001);
    e["declared_effects"] = Value::Null;
    assert_eq!(
        record_ok(&u, &read_only(), &e)["outcome"],
        json!("streak_reset")
    );
}

#[test]
fn watch_recovery_stays_blocked_for_every_unsafe_shape_over_http() {
    let u = up(base_desk(&[]));
    let mut cases: Vec<(&str, Value, Value)> = Vec::new();
    for class in [
        "draft_local_plan",
        "bounded_local_repair",
        "bounded_host_maintenance",
    ] {
        cases.push((class, record(class, Value::Null, 3), watch_event("x", 1001)));
    }
    for cat in [
        "financial_spend",
        "personal_data_mutate",
        "external_comms_send",
    ] {
        cases.push((cat, red_line(cat), watch_event("x", 1001)));
    }
    let tweaks: [(&str, &str, Value); 8] = [
        (
            "effects",
            "declared_effects",
            json!(["local_receipt_write"]),
        ),
        (
            "effects",
            "declared_effects",
            json!(["external_http_write"]),
        ),
        (
            "effects",
            "declared_effects",
            json!(["local_metric_read", "local_cache_clean"]),
        ),
        ("mode", "verification_mode", json!("simulated_dry_run")),
        ("readiness", "readiness", json!("simulated_dry_run")),
        ("readiness", "readiness", json!("needs_connector")),
        ("canary", "canary_failed", json!(true)),
        ("exec", "executed_ok", json!(false)),
    ];
    for (name, key, val) in tweaks {
        let mut e = watch_event("x", 1001);
        e[key] = val;
        cases.push((name, read_only(), e));
    }
    let mut e = watch_event("x", 1001);
    e["read_back_passed"] = json!(false);
    cases.push(("readback", read_only(), e));
    for (name, rec, ev) in cases {
        let v = record_ok(&u, &rec, &ev);
        assert_ne!(v["outcome"], json!("streak_advanced"), "{name}");
        assert_ne!(v["outcome"], json!("silently_promoted"), "{name}");
        assert_eq!(v["record"]["clean_streak"], json!(0), "{name}");
        assert_eq!(v["record"]["tier"], json!("ask_first"), "{name}");
    }
}

#[test]
fn watch_recovery_failed_readback_still_demotes_autonomy_and_paused_stays_paused() {
    let u = up(base_desk(&[]));
    let mut auto = read_only();
    auto["tier"] = json!("autonomous_with_receipt");
    auto["clean_streak"] = json!(2);
    auto["verified_receipt_count"] = json!(2);
    let mut bad = watch_event("w-1", 1001);
    bad["read_back_passed"] = json!(false);
    let v = record_ok(&u, &auto, &bad);
    assert_eq!(v["outcome"], json!("demoted"));
    assert_eq!(v["demotion_reason"], json!("read_back_failed"));
    assert_eq!(v["record"]["tier"], json!("ask_first"));
    assert_eq!(v["record"]["clean_streak"], json!(0));

    let mut paused = read_only();
    paused["tier"] = json!("paused");
    let v = record_ok(&u, &paused, &watch_event("w-2", 1002));
    assert_eq!(v["outcome"], json!("ignored_paused_or_revoked"));
    assert_eq!(v["record"]["tier"], json!("paused"));
}

#[test]
fn watch_recovery_wire_refuses_malformed_optional_fields() {
    let u = up(base_desk(&[]));
    for (key, val) in [
        ("declared_effects", json!("local_metric_read")),
        ("declared_effects", json!([1])),
        ("verification_mode", json!("bogus")),
        ("verification_mode", json!(7)),
        ("canary_failed", json!("no")),
    ] {
        let mut e = watch_event("w-1", 1001);
        e[key] = val;
        let r = post(&u, OUTCOME, &outcome_req(&read_only(), &e));
        assert!(
            status(&r) >= 400 && status(&r) < 500,
            "{key}: {}",
            body_text(&r)
        );
    }
}
