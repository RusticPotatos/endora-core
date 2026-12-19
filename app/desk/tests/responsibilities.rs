//! The Desk's responsibilities view (ADR 0158): a pure reading of one optional snapshot key.
//! Absent, the Desk says so and every other answer is what it was; present, it is typed and
//! shown escaped; malformed, that section alone is unreadable. GET and HEAD only, as everywhere.

mod common;
use common::{desk_over, settings, world};

use endora_desk::http::{Request, respond};
use endora_desk::responsibilities::{self, Section};
use endora_desk::view::parse_snapshot;
use endora_foundation::application::{OccurrenceEvent, SnapshotLimits};
use endora_foundation::domain::responsibility::{Node, Raw, RecordKind, Responsibility};
use serde_json::Value;

const FIRST_S: i64 = 1_000;

fn record(id: &str, channel: &str) -> Responsibility {
    Responsibility::validate(&Raw::map(vec![
        ("responsibility_id", Raw::text(id)),
        ("owner_node", Raw::text("node-primary")),
        ("watchdog_node", Raw::text("node-watchdog")),
        ("first_epoch_utc", Raw::Int(FIRST_S)),
        ("cadence_s", Raw::Int(60)),
        ("window_s", Raw::Int(30)),
        ("effect_class", Raw::text("idempotent_informational")),
        ("max_fault_duplicate_bound", Raw::Int(1)),
        ("takeover_allowed", Raw::Bool(true)),
        ("revoked", Raw::Bool(false)),
        (
            "slo_target",
            Raw::map(vec![
                ("coverage_permille", Raw::Int(1000)),
                ("freshness_max_s", Raw::Int(120)),
                ("missed_run_budget", Raw::Int(0)),
            ]),
        ),
        (
            "params",
            Raw::map(vec![
                ("source", Raw::text("feed")),
                ("channel", Raw::text(channel)),
            ]),
        ),
    ]))
    .unwrap()
}

/// The snapshot text of a real Core holding one responsibility with a closed occurrence.
fn snapshot_with(channel: &str) -> String {
    let w = world(&[("web", "ok", true)]);
    let p = w.core.authenticate_owner(common::TOKEN).unwrap();
    w.core
        .add_responsibility(&p, record("desk-a", channel))
        .unwrap();
    // The common world's clock reads the first slot; five minutes on, five windows have ended.
    w.clock.advance(300_000);
    w.core
        .record_occurrence_event(
            Node::Primary,
            OccurrenceEvent {
                responsibility: None,
                scheduled_epoch_s: None,
                kind: RecordKind::Heartbeat,
                state: None,
                reason: None,
                dedupe_key: None,
                fence_token: None,
                detail: std::collections::BTreeMap::new(),
            },
        )
        .unwrap();
    w.core.reconcile_responsibilities().unwrap();
    w.core.desk_snapshot(SnapshotLimits::default()).unwrap()
}

fn get(desk: &endora_desk::desk::Desk, method: &str, target: &str) -> endora_desk::http::Response {
    respond(
        desk,
        &Request {
            method: method.into(),
            target: target.into(),
            headers: Vec::new(),
        },
    )
}

fn body(r: &endora_desk::http::Response) -> String {
    String::from_utf8(r.body.clone()).unwrap()
}

#[test]
fn an_absent_key_is_unconfigured_and_changes_no_other_answer() {
    let w = world(&[("web", "ok", true)]);
    let text = w.snapshot();
    assert!(!text.contains("responsibilities"));
    let snap = parse_snapshot(&text).unwrap();
    assert_eq!(snap.responsibilities, Section::Unconfigured);
    assert!(
        snap.to_json().get("responsibilities").is_none(),
        "the snapshot answer has no key"
    );
    let desk = desk_over(Ok(snap), settings());
    let api = get(&desk, "GET", "/api/v1/responsibilities");
    assert_eq!(api.status, 200);
    let v: Value = serde_json::from_str(&body(&api)).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"schema": "desk-v1", "status": "unconfigured", "responsibilities": []})
    );
    let page = get(&desk, "GET", "/responsibilities");
    assert_eq!(page.status, 200);
    assert!(
        body(&page)
            .contains("No responsibility is recorded (the feature is off, or none was added).")
    );
    let snap_api: Value =
        serde_json::from_str(&body(&get(&desk, "GET", "/api/v1/snapshot"))).unwrap();
    assert!(snap_api.get("responsibilities").is_none());
}

#[test]
fn a_present_key_is_typed_and_round_trips() {
    let text = snapshot_with("chat");
    let snap = parse_snapshot(&text).unwrap();
    let Section::Ok(list) = &snap.responsibilities else {
        panic!("expected Ok, got {:?}", snap.responsibilities);
    };
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "desk-a");
    assert!(!list[0].occurrences.is_empty());
    let again = parse_snapshot(&snap.to_json().to_string()).unwrap();
    assert_eq!(
        again.responsibilities, snap.responsibilities,
        "typed round trip"
    );
    let raw: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        responsibilities::parse(raw.get("responsibilities")),
        snap.responsibilities
    );
    let desk = desk_over(Ok(snap), settings());
    let v: Value =
        serde_json::from_str(&body(&get(&desk, "GET", "/api/v1/responsibilities"))).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["responsibilities"][0]["id"], "desk-a");
    assert_eq!(
        v["responsibilities"][0]["effect_class"],
        "idempotent_informational"
    );
    let page = body(&get(&desk, "GET", "/responsibilities"));
    assert!(page.contains("desk-a"));
    assert!(page.contains("every 60 s, window 30 s"));
}

#[test]
fn a_malformed_section_is_unreadable_and_every_other_page_still_answers() {
    let text = snapshot_with("chat");
    let base: Value = serde_json::from_str(&text).unwrap();
    let edits: Vec<fn(&mut Value)> = vec![
        |v| v["responsibilities"][0]["effect_class"] = "other".into(),
        |v| v["responsibilities"][0]["owner_node"] = "node-third".into(),
        |v| v["responsibilities"][0]["occurrences"][0]["state"] = "bogus".into(),
        |v| v["responsibilities"][0]["occurrences"][0]["reason"] = "bogus".into(),
        // Each word is in its closed list, but the pair is not one of the 20 closure pairs.
        |v| {
            v["responsibilities"][0]["occurrences"][0]["state"] = "done".into();
            v["responsibilities"][0]["occurrences"][0]["reason"] = "revoked".into();
        },
        // A closure state with no reason, and a reason with no state.
        |v| {
            v["responsibilities"][0]["occurrences"][0]["state"] = "done".into();
            v["responsibilities"][0]["occurrences"][0]["reason"] = Value::Null;
        },
        |v| {
            v["responsibilities"][0]["occurrences"][0]["state"] = Value::Null;
            v["responsibilities"][0]["occurrences"][0]["reason"] = "confirmed".into();
        },
        // The owner and the watchdog are two different nodes.
        |v| {
            let owner = v["responsibilities"][0]["owner_node"].clone();
            v["responsibilities"][0]["watchdog_node"] = owner;
        },
        |v| v["responsibilities"][0]["cadence_ms"] = "hourly".into(),
        |v| v["responsibilities"][0]["params"]["extra"] = "x".into(),
        |v| v["responsibilities"] = serde_json::json!({"not": "a list"}),
        |v| {
            let one = v["responsibilities"][0].clone();
            v["responsibilities"] = Value::Array(vec![one; 51]);
        },
        |v| {
            let one = v["responsibilities"][0]["occurrences"][0].clone();
            v["responsibilities"][0]["occurrences"] = Value::Array(vec![one; 21]);
        },
    ];
    for (n, edit) in edits.iter().enumerate() {
        let mut v = base.clone();
        edit(&mut v);
        let snap = parse_snapshot(&v.to_string()).unwrap();
        assert_eq!(snap.responsibilities, Section::Unreadable, "edit {n}");
        let desk = desk_over(Ok(snap), settings());
        let api: Value =
            serde_json::from_str(&body(&get(&desk, "GET", "/api/v1/responsibilities"))).unwrap();
        assert_eq!(api["status"], "unreadable", "edit {n}");
        assert!(
            body(&get(&desk, "GET", "/responsibilities"))
                .contains("The responsibilities section of the snapshot could not be read.")
        );
        for other in [
            "/",
            "/goals",
            "/routines",
            "/api/v1/snapshot",
            "/api/v1/health",
        ] {
            assert_eq!(get(&desk, "GET", other).status, 200, "edit {n}: {other}");
        }
    }
}

#[test]
fn a_tag_in_a_parameter_is_shown_escaped() {
    let text = snapshot_with("<script>alert(1)</script>");
    let desk = desk_over(Ok(parse_snapshot(&text).unwrap()), settings());
    let page = body(&get(&desk, "GET", "/responsibilities"));
    assert!(!page.contains("<script>alert"));
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[test]
fn head_has_no_body_and_any_other_method_is_refused() {
    let desk = desk_over(
        Ok(parse_snapshot(&snapshot_with("chat")).unwrap()),
        settings(),
    );
    for target in ["/responsibilities", "/api/v1/responsibilities"] {
        let get_r = get(&desk, "GET", target);
        let head = get(&desk, "HEAD", target);
        assert_eq!(
            (head.status, head.content_type),
            (get_r.status, get_r.content_type)
        );
        let bytes = head.to_bytes(true);
        assert!(
            String::from_utf8_lossy(&bytes).ends_with("\r\n\r\n"),
            "headers only"
        );
        for method in ["POST", "PUT", "DELETE", "PATCH"] {
            let r = get(&desk, method, target);
            assert_eq!(r.status, 405, "{method} {target}");
            assert!(
                r.extra
                    .iter()
                    .any(|(k, v)| *k == "Allow" && v == "GET, HEAD")
            );
        }
    }
}
