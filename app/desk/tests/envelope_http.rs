//! Host health (work #247) over a real socket: the login gate before the method gate before the
//! route, with zero reader calls on every refused request; 200 or 503 by status; the busy gate; the
//! JSON key set; privacy with hostile values built at run time; and the page and home chip.

mod common;
mod envelope_support;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{desk_clock, settings, snap_of, world};
use endora_desk::desk::{Desk, Settings};
use endora_desk::envelopes::{self as env, Input};
use endora_desk::http::{ServerLimits, serve};
use endora_desk::ports::{EnvelopeReader, ReadError};
use endora_desk::reader_envelope::FileEnvelopeReader;
use envelope_support as sup;
use serde_json::Value;

const OWNER: &str = "jane.doe@example.com";

/// A reader that hands back a fixed input and counts its calls.
struct Counting {
    calls: Arc<AtomicUsize>,
    input: Input,
}
impl EnvelopeReader for Counting {
    fn read(&self) -> Input {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.input.clone()
    }
}

/// A reader that says it has entered, then waits to be released: it holds the Desk's gate.
struct Blocking {
    calls: Arc<AtomicUsize>,
    entered: Mutex<Sender<()>>,
    release: Mutex<Receiver<()>>,
    input: Input,
}
impl EnvelopeReader for Blocking {
    fn read(&self) -> Input {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.entered.lock().unwrap().send(());
        let _ = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(30));
        self.input.clone()
    }
}

fn input_of(v: &Value) -> Input {
    Input::Files {
        history: Ok(sup::history_bytes(v)),
        meta: Ok(sup::meta_bytes(v)),
    }
}

fn owner_settings() -> Settings {
    Settings {
        allow_logins: vec![OWNER.to_owned()],
        ..settings()
    }
}

fn snapshot() -> endora_desk::view::Snapshot {
    let w = world(&[("web", "all good", true)]);
    w.pass(common::MIN);
    snap_of(&w)
}

/// A Desk over a healthy snapshot with its clock at `now_s`, optionally with a reader.
fn desk(
    snap: Result<endora_desk::view::Snapshot, ReadError>,
    s: Settings,
    now_s: i64,
    reader: Option<Box<dyn EnvelopeReader>>,
) -> Desk {
    let (d, clock) = desk_clock(snap, s);
    *clock.0.lock().unwrap() = now_s * 1000;
    match reader {
        Some(r) => d.with_envelopes(r),
        None => d,
    }
}

fn counting(v: &Value) -> (Box<dyn EnvelopeReader>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    (
        Box::new(Counting {
            calls: calls.clone(),
            input: input_of(v),
        }),
        calls,
    )
}

struct Up {
    addr: String,
    stop: Arc<AtomicBool>,
    desk: Arc<Desk>,
}
impl Drop for Up {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn up(d: Desk) -> Up {
    let desk = Arc::new(d);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let (d2, s2) = (desk.clone(), stop.clone());
    std::thread::spawn(move || serve(&listener, &d2, &s2, ServerLimits::default()));
    Up { addr, stop, desk }
}

fn raw(addr: &str, bytes: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(bytes);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn request(addr: &str, method: &str, path: &str, login: Option<&str>) -> String {
    let extra = login.map_or(String::new(), |l| format!("Tailscale-User-Login: {l}\r\n"));
    raw(
        addr,
        format!("{method} {path} HTTP/1.1\r\nHost: x\r\n{extra}Connection: close\r\n\r\n")
            .as_bytes(),
    )
}

fn get(addr: &str, path: &str) -> String {
    request(addr, "GET", path, Some(OWNER))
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

const ROUTES: [&str; 2] = ["/envelopes", "/api/v1/envelopes"];

// ---- the gates -----------------------------------------------------------------------------------

#[test]
fn anonymous_and_unlisted_logins_are_refused_before_any_read() {
    let v = sup::vector("sum_all_ok_full_history");
    let (reader, calls) = counting(v);
    let u = up(desk(
        Ok(snapshot()),
        owner_settings(),
        sup::now_s(v),
        Some(reader),
    ));
    for path in ROUTES.iter().chain(["/"].iter()) {
        for login in [None, Some("john.doe@example.com"), Some("")] {
            let r = request(&u.addr, "GET", path, login);
            assert_eq!(status(&r), 403, "{path} {login:?}");
            assert!(!r.contains("hosts:"), "{path}");
        }
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no read on a refused request"
    );
    assert_eq!(status(&get(&u.addr, "/api/v1/envelopes")), 200);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn every_other_method_is_405_before_any_read() {
    let v = sup::vector("sum_all_ok_full_history");
    let (reader, calls) = counting(v);
    let u = up(desk(
        Ok(snapshot()),
        owner_settings(),
        sup::now_s(v),
        Some(reader),
    ));
    for path in ROUTES {
        for m in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
            let r = request(&u.addr, m, path, Some(OWNER));
            assert_eq!(status(&r), 405, "{m} {path}");
            assert_eq!(header(&r, "Allow"), Some("GET, HEAD"));
        }
        // The login gate comes first even for a method that would be refused.
        assert_eq!(status(&request(&u.addr, "POST", path, None)), 403);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn with_no_owner_list_the_pages_answer_as_documented() {
    let v = sup::vector("sum_all_ok_full_history");
    let (reader, calls) = counting(v);
    let u = up(desk(
        Ok(snapshot()),
        settings(),
        sup::now_s(v),
        Some(reader),
    ));
    for path in ROUTES {
        assert_eq!(status(&request(&u.addr, "GET", path, None)), 200, "{path}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

// ---- status codes and documents ------------------------------------------------------------------

#[test]
fn the_status_code_is_200_or_503_by_overall_status_on_both_routes() {
    for (id, want_status, code) in [
        ("sum_all_ok_full_history", "ok", 200),
        ("sum_warn_only", "warn", 200),
        ("sum_alert_beats_warn", "alert", 200),
        ("sum_stale_36h_plus_1s", "stale", 503),
        ("sum_source_failed_is_error", "error", 503),
        ("io_unconfigured", "unconfigured", 200),
    ] {
        let v = sup::vector(id);
        let reader = (id != "io_unconfigured").then(|| counting(v).0);
        let u = up(desk(
            Ok(snapshot()),
            owner_settings(),
            sup::now_s(v),
            reader,
        ));
        let api = get(&u.addr, "/api/v1/envelopes");
        assert_eq!(status(&api), code, "{id}");
        assert_eq!(header(&api, "Content-Type"), Some("application/json"));
        assert!(
            sup::same_json(body(&api), &v["expect"]["api"]),
            "{id}: {}",
            body(&api)
        );
        let doc: Value = serde_json::from_str(body(&api)).unwrap();
        assert_eq!(doc["overall_status"], want_status);
        let page = get(&u.addr, "/envelopes");
        assert_eq!(status(&page), code, "{id} page");
        assert!(
            body(&page).contains(&endora_desk::pages::escape(
                v["expect"]["html"]["banner_text"].as_str().unwrap()
            )),
            "{id}"
        );
    }
}

#[test]
fn the_json_has_exactly_the_twenty_specified_keys() {
    let v = sup::vector("sum_all_ok_full_history");
    let u = up(desk(
        Ok(snapshot()),
        owner_settings(),
        sup::now_s(v),
        Some(counting(v).0),
    ));
    let doc: Value = serde_json::from_str(body(&get(&u.addr, "/api/v1/envelopes"))).unwrap();
    let mut keys: Vec<&str> = doc
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "age_hours",
            "as_of_ms",
            "configured",
            "counts",
            "failed_sources",
            "freshness_coverage",
            "issues",
            "latest_collected_at_utc",
            "overall_status",
            "r11_not_observable",
            "r2_floors",
            "rules",
            "rules_evaluated",
            "rules_not_evaluated",
            "sample_count",
            "sample_max_age_hours",
            "schema",
            "scope",
            "stale_sources",
            "warming_up"
        ]
    );
    for rule in doc["rules"].as_array().unwrap() {
        let mut k: Vec<&str> = rule
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        k.sort_unstable();
        assert_eq!(
            k,
            [
                "floor_gib",
                "free_pct",
                "id",
                "reason_code",
                "size_gib",
                "status",
                "unit",
                "value",
                "volume"
            ]
        );
    }
}

#[test]
fn head_has_the_headers_and_no_body_and_query_or_trailing_slash_change_nothing() {
    let v = sup::vector("sum_all_ok_full_history");
    let u = up(desk(
        Ok(snapshot()),
        owner_settings(),
        sup::now_s(v),
        Some(counting(v).0),
    ));
    for path in ROUTES {
        let g = get(&u.addr, path);
        let h = request(&u.addr, "HEAD", path, Some(OWNER));
        assert_eq!(status(&h), 200);
        assert_eq!(header(&h, "Content-Length"), header(&g, "Content-Length"));
        assert_eq!(body(&h), "", "{path}");
        for variant in [
            format!("{path}/"),
            format!("{path}?x=1"),
            format!("{path}/?x=1#y"),
        ] {
            let r = get(&u.addr, &variant);
            assert_eq!(status(&r), 200, "{variant}");
            assert_eq!(body(&r), body(&g), "{variant}");
        }
        assert_eq!(header(&g, "Cache-Control"), Some("no-store"));
        assert_eq!(
            header(&g, "Content-Security-Policy"),
            Some(endora_desk::http::CSP)
        );
        assert_eq!(header(&g, "X-Content-Type-Options"), Some("nosniff"));
    }
    assert_eq!(status(&get(&u.addr, "/envelopes/extra")), 404);
}

#[test]
fn both_routes_answer_when_cores_snapshot_is_missing() {
    let v = sup::vector("sum_all_ok_full_history");
    let u = up(desk(
        Err(ReadError::Missing),
        owner_settings(),
        sup::now_s(v),
        Some(counting(v).0),
    ));
    for path in ROUTES {
        assert_eq!(status(&get(&u.addr, path)), 200, "{path}");
    }
    assert!(sup::same_json(
        body(&get(&u.addr, "/api/v1/envelopes")),
        &v["expect"]["api"]
    ));
    assert_eq!(status(&get(&u.addr, "/")), 503, "home still needs Core");
}

// ---- the busy gate -------------------------------------------------------------------------------

#[test]
fn a_held_gate_answers_reader_busy_at_once_everywhere_without_reading() {
    let v = sup::vector("io_reader_busy");
    assert_eq!(sup::fs(v).unwrap()["gate"], "held");
    let calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = channel();
    let (release_tx, release_rx) = channel();
    let healthy = sup::vector("sum_all_ok_full_history");
    let reader = Blocking {
        calls: calls.clone(),
        entered: Mutex::new(entered_tx),
        release: Mutex::new(release_rx),
        input: input_of(healthy),
    };
    let u = up(desk(
        Ok(snapshot()),
        owner_settings(),
        sup::now_s(v),
        Some(Box::new(reader)),
    ));
    // One request holds the gate inside the reader.
    let holder = {
        let addr = u.addr.clone();
        std::thread::spawn(move || get(&addr, "/api/v1/envelopes"))
    };
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the first read entered the reader");
    let started = Instant::now();
    let api = get(&u.addr, "/api/v1/envelopes");
    let page = get(&u.addr, "/envelopes");
    let home = get(&u.addr, "/");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "busy answers do not wait"
    );
    assert_eq!(status(&api), 503);
    assert!(
        sup::same_json(body(&api), &v["expect"]["api"]),
        "{}",
        body(&api)
    );
    assert_eq!(status(&page), 503);
    assert!(body(&page).contains(env::issue_sentence("reader_busy")));
    assert_eq!(status(&home), 200);
    let chip = v["expect"]["html"]["chip_text"].as_str().unwrap();
    assert!(
        body(&home).contains(&endora_desk::pages::escape(chip)),
        "{}",
        body(&home)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "only the holder read");
    release_tx.send(()).unwrap();
    let first = holder.join().unwrap();
    assert_eq!(status(&first), 200);
    // The double waits on every read; let the next one through at once.
    release_tx.send(()).unwrap();
    assert_eq!(
        status(&get(&u.addr, "/api/v1/envelopes")),
        200,
        "the gate is free again"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn an_unconfigured_desk_reads_nothing_and_shows_no_chip() {
    let v = sup::vector("io_unconfigured");
    assert_eq!(sup::fs(v).unwrap()["config"], "unset");
    let u = up(desk(Ok(snapshot()), owner_settings(), sup::now_s(v), None));
    assert!(!u.desk.has_envelopes());
    let api = get(&u.addr, "/api/v1/envelopes");
    assert_eq!(status(&api), 200);
    assert!(
        sup::same_json(body(&api), &v["expect"]["api"]),
        "{}",
        body(&api)
    );
    let home = get(&u.addr, "/");
    assert!(!body(&home).contains("hosts:"));
    assert!(body(&home).contains("<a href=\"/envelopes\">Hosts</a>"));
    let page = get(&u.addr, "/envelopes");
    assert!(body(&page).contains(&endora_desk::pages::escape(
        v["expect"]["html"]["banner_text"].as_str().unwrap()
    )));
}

// ---- the home chip and the page --------------------------------------------------------------------

#[test]
fn the_chip_sits_once_before_needs_you_and_changes_nothing_else() {
    let v = sup::vector("sum_single_row_warming_up_is_ok");
    let u = up(desk(
        Ok(snapshot()),
        owner_settings(),
        sup::now_s(v),
        Some(counting(v).0),
    ));
    let home = body(&get(&u.addr, "/")).to_owned();
    let chip = format!(
        "<p><a class=\"chip\" href=\"/envelopes\">{}</a></p>",
        endora_desk::pages::escape(v["expect"]["html"]["chip_text"].as_str().unwrap())
    );
    assert_eq!(home.matches(&chip).count(), 1);
    assert_eq!(home.matches("<h2>Needs you</h2>").count(), 1);
    assert!(home.find(&chip).unwrap() < home.find("<h2>Needs you</h2>").unwrap());
    let view = u.desk.view().unwrap();
    assert_eq!(home.replacen(&chip, "", 1), endora_desk::pages::home(&view));
    assert_eq!(
        endora_desk::pages::home(&view)
            .matches("<h2>Needs you</h2>")
            .count(),
        1,
        "the insertion point is unique"
    );
}

#[test]
fn every_page_has_the_hosts_link_and_the_envelopes_page_has_no_active_content() {
    let v = sup::vector("sum_all_ok_full_history");
    let u = up(desk(
        Ok(snapshot()),
        owner_settings(),
        sup::now_s(v),
        Some(counting(v).0),
    ));
    for path in [
        "/",
        "/goals",
        "/routines",
        "/episodes",
        "/about",
        "/envelopes",
    ] {
        let b = get(&u.addr, path);
        assert!(
            body(&b).contains(
                "<a href=\"/episodes\">Failures</a><a href=\"/envelopes\">Hosts</a><a href=\"/about\">About</a>"
            ),
            "{path}"
        );
    }
    let page = body(&get(&u.addr, "/envelopes")).to_owned();
    for banned in [
        "<script",
        "<form",
        "<button",
        "<input",
        "javascript:",
        " on",
    ] {
        let hit = if banned == " on" {
            // An inline event handler: ` on` plus letters plus `=`.
            page.match_indices(" on").any(|(i, _)| {
                let rest = &page.as_bytes()[i + 3..];
                let name = rest.iter().take_while(|b| b.is_ascii_alphabetic()).count();
                name > 0 && rest.get(name) == Some(&b'=')
            })
        } else {
            page.contains(banned)
        };
        assert!(!hit, "the page contains `{banned}`");
    }
    for s in [
        env::COVERAGE_SENTENCE,
        env::FLOORS_SENTENCE,
        env::LABELS_SENTENCE,
    ] {
        assert!(page.contains(&endora_desk::pages::escape(s)), "{s}");
    }
    assert!(page.contains("<h2>Volumes</h2>") && page.contains("<h2>Memory</h2>"));
    assert!(page.contains("<a href=\"/\">"), "a link back to Home");
}

#[test]
fn the_renderer_escapes_even_a_forced_hostile_string() {
    let v = sup::vector("sum_all_ok_full_history");
    let mut r = env::evaluate(&input_of(v), sup::now_s(v));
    let hostile = "<script>alert(1)</script>\"'&";
    r.rules[0].volume = Some(hostile.to_owned());
    r.failed_sources = vec![hostile.to_owned()];
    let page = endora_desk::pages::envelopes(&r);
    assert!(!page.contains("<script>"));
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;"));
}

// ---- privacy: hostile values built at run time never leave the Desk ------------------------------

fn hostile_markers() -> Vec<String> {
    vec![
        // path-shaped, IPv4-shaped and UUID-shaped, never stored as literals
        format!("/{}/{}/{}", "srv", ["priv", "path"].concat(), "state"),
        format!("{}.{}.{}.{}", 10, 77, 31, 209),
        format!(
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            0x1a2b_3c4d_u32, 0x5e6f, 0x4a1b, 0x8c2d, 0x3e4f_5a6b_7c8d_u64
        ),
        ["MARK", "PRIV", "247"].concat(),
    ]
}

fn row(stamp: &str, host: &str, boot: &str, err: &str, label: &str) -> String {
    serde_json::json!({
        "schema_version": 1, "collected_at_utc": stamp, "utc_date": &stamp[..10], "host": host,
        "boot_id": boot, "page_size": 4096,
        "mounts": {"root": {"size_bytes": 1u64 << 40, "avail_bytes": 1u64 << 39, "dev": 1},
                   label: {"size_bytes": 1u64 << 40, "avail_bytes": 1u64 << 39, "dev": 2},
                   "scratch": null},
        "sources": {"root": {"ok": true, "error": null}, label: {"ok": true, "error": null},
                    "scratch": {"ok": false, "error": err}, "mem": {"ok": true, "error": null}},
        "mem": {"mem_available_bytes": 1u64 << 34, "swap_total_bytes": 0, "swap_free_bytes": 0,
                "pswpout_pages": 0, "psi_full_avg300": 0.1},
    })
    .to_string()
}

#[test]
fn hostile_host_boot_error_label_meta_key_and_path_values_never_appear_in_any_answer() {
    let m = hostile_markers();
    let base = sup::scratch(&format!("privacy-{}", m[2]));
    let dir = base.join(format!("{}-{}", m[3], m[1]));
    std::fs::create_dir_all(&dir).unwrap();
    let host = format!("{}<script>x\u{0}{}", m[0], m[1]);
    let boot = format!("{} {}", m[2], m[3]);
    let err = format!("{} {} <b>x</b>", m[0], m[1]);
    let label = format!("hostmark{}", 247);
    let now = sup::stamp_s("2026-12-16T12:30:00Z");
    let hist = format!(
        "{}\n{}\n",
        row("2026-12-15T12:00:00Z", &host, &boot, &err, &label),
        row("2026-12-16T12:00:00Z", &host, &boot, &err, &label)
    );
    std::fs::write(dir.join("envelope.jsonl"), hist).unwrap();
    let mut answers = Vec::new();
    for meta_key in [None, Some(format!("{}/{}", m[3], m[0]))] {
        let mut stamps = serde_json::Map::new();
        stamps.insert("root".into(), "2026-12-16T12:00:00Z".into());
        if let Some(k) = &meta_key {
            stamps.insert(k.clone(), "2026-12-16T12:00:00Z".into());
        }
        let meta = serde_json::json!({"schema_version": 1, "corrupt_lines_seen": 0, "last_success_utc": stamps});
        std::fs::write(dir.join("envelope-meta.json"), meta.to_string()).unwrap();
        let u = up(desk(
            Ok(snapshot()),
            owner_settings(),
            now,
            Some(Box::new(FileEnvelopeReader::new(&dir))),
        ));
        let api = get(&u.addr, "/api/v1/envelopes");
        let doc: Value = serde_json::from_str(body(&api)).unwrap();
        if meta_key.is_some() {
            assert_eq!(doc["issues"][0]["code"], "meta_source_label_rejected");
        } else {
            assert_eq!(doc["failed_sources"], serde_json::json!(["scratch"]));
            assert!(doc["rules"].to_string().contains("other_1"));
        }
        answers.push(api);
        answers.push(get(&u.addr, "/envelopes"));
        answers.push(get(&u.addr, "/"));
        answers.push(request(&u.addr, "HEAD", "/envelopes", Some(OWNER)));
    }
    let dir_text = dir.to_string_lossy().into_owned();
    for a in &answers {
        for mk in m.iter().chain([&label, &dir_text, &host, &boot]) {
            assert!(!a.contains(mk.as_str()), "an answer holds `{mk}`");
        }
        assert!(!a.contains("<script"), "an answer holds <script");
        assert!(!a.contains("<b>x"), "an answer holds the error markup");
    }
    let _ = std::fs::remove_dir_all(&base);
}
