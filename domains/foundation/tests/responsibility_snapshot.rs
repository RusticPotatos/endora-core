//! The optional `responsibilities` key of `desk-v1` (ADR 0158). Absent while Core holds no
//! responsibility, so an empty store writes the document it wrote before (apart from
//! `core.store_schema`, pinned by the golden below); present, it carries each record, its SLO
//! report and its newest occurrences, bounded, with parameter text scrubbed.

mod responsibility_support;
use std::sync::Arc;

use endora_foundation::application::{Core, SnapshotLimits};
use endora_foundation::domain::responsibility::{Raw, Responsibility};
use endora_foundation::infrastructure::ManualClock;
use serde_json::Value;

use responsibility_support::{
    Lab, PRIMARY, START_MS, WINDOW_S, heartbeat, record, record_raw, set, slot,
};

/// The empty-store golden: captured from the snapshot module before this slice changed it, on
/// a fresh schema-13 store whose clock reads [`START_MS`].
const EMPTY: &str = include_str!("fixtures/responsibility/snapshot_empty.json");

fn snapshot(core: &Core) -> Value {
    serde_json::from_str(&core.desk_snapshot(SnapshotLimits::default()).unwrap()).unwrap()
}

#[test]
fn an_empty_store_writes_the_golden_document_without_the_key() {
    let core = Core::open(":memory:", Arc::new(ManualClock::new(START_MS))).unwrap();
    let text = core.desk_snapshot(SnapshotLimits::default()).unwrap();
    let golden = EMPTY.trim_end_matches('\n').replace(
        "\"version\":\"VERSION\"",
        &format!("\"version\":\"{}\"", env!("CARGO_PKG_VERSION")),
    );
    assert_eq!(text, golden);
    assert!(!text.contains("responsibilities"));
}

#[test]
fn one_responsibility_adds_the_key_with_the_exact_field_set() {
    let lab = Lab::new("snap-one");
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("snap-a")).unwrap();
    lab.at((slot(0) + WINDOW_S + 60) * 1000);
    lab.core
        .record_occurrence_event(PRIMARY, heartbeat())
        .unwrap();
    lab.core.reconcile_responsibilities().unwrap();
    let doc = snapshot(&lab.core);
    let list = doc["responsibilities"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    let r = list[0].as_object().unwrap();
    let keys: Vec<&str> = r.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "cadence_ms",
            "created_ms",
            "effect_class",
            "first_epoch_ms",
            "id",
            "max_fault_duplicate_bound",
            "occurrences",
            "owner_node",
            "params",
            "report",
            "revoked_ms",
            "slo",
            "takeover_allowed",
            "watchdog_node",
            "window_ms",
        ]
    );
    assert_eq!(r["id"], "snap-a");
    assert_eq!(r["cadence_ms"], 3_600_000);
    assert_eq!(r["window_ms"], 600_000);
    assert_eq!(r["first_epoch_ms"], slot(0) * 1000);
    assert_eq!(r["created_ms"], START_MS);
    assert_eq!(r["revoked_ms"], Value::Null);
    assert_eq!(
        r["params"],
        serde_json::json!({"channel": "chat", "source": "feed"})
    );
    assert_eq!(
        r["slo"],
        serde_json::json!({"coverage_permille": 1000, "freshness_max_ms": 7_200_000, "missed_run_budget": 0})
    );
    let report = r["report"].as_object().unwrap();
    let rkeys: Vec<&str> = report.keys().map(String::as_str).collect();
    assert_eq!(
        rkeys,
        [
            "confirmed_deliveries",
            "coverage_permille",
            "done",
            "duplicates",
            "expected",
            "freshness_age_ms",
            "missed_and_reported",
            "missed_run_budget_remaining",
            "pending_or_unknown",
            "skipped",
            "targets_met",
            "unclosed",
            "unknown_escalations",
        ]
    );
    assert_eq!(report["expected"], 1);
    assert_eq!(report["missed_and_reported"], 1);
    assert_eq!(report["coverage_permille"], 0);
    assert_eq!(report["freshness_age_ms"], Value::Null);
    assert_eq!(report["missed_run_budget_remaining"], -1);
    assert_eq!(
        report["targets_met"],
        serde_json::json!({"coverage": false, "freshness": false, "missed_run_budget": false})
    );
    let occ = r["occurrences"].as_array().unwrap();
    assert_eq!(occ.len(), 1);
    assert_eq!(
        occ[0],
        serde_json::json!({
            "occurrence_id": format!("snap-a@{}", slot(0)),
            "scheduled_ms": slot(0) * 1000,
            "state": "missed_and_reported",
            "reason": "owner_healthy_no_intent",
            "closed_by": "node-watchdog",
            "closed_ms": (slot(0) + WINDOW_S + 60) * 1000,
            "escalated": false,
        })
    );
    assert!(!doc.to_string().contains("dedupe"));
    assert!(!doc.to_string().contains("detail"));
}

#[test]
fn a_secret_shaped_parameter_is_scrubbed() {
    let lab = Lab::new("snap-secret");
    // Built at run time, so no secret-shaped literal sits in the tree.
    let value = format!("x{}", "7".repeat(12));
    let channel = format!("db_{}={value}", "password");
    let r = Responsibility::validate(&record_raw("snap-s", |r| {
        set(
            r,
            "params",
            Raw::map(vec![
                ("source", Raw::text("feed")),
                ("channel", Raw::text(&channel)),
                ("lookahead_s", Raw::Int(3600)),
            ]),
        );
    }))
    .unwrap();
    lab.core.add_responsibility(&lab.proof(), r).unwrap();
    let doc = snapshot(&lab.core);
    let params = &doc["responsibilities"][0]["params"];
    assert!(!doc.to_string().contains(&value), "the secret is gone");
    assert!(
        params["channel"]
            .as_str()
            .unwrap()
            .starts_with("db_password=")
    );
    assert_eq!(params["lookahead_s"], 3600, "integers pass unchanged");
}

#[test]
fn the_key_is_bounded_to_the_newest_fifty_and_twenty_occurrences_each() {
    let lab = Lab::new("snap-bounds");
    let p = lab.proof();
    for n in 0..51 {
        lab.at(START_MS + n);
        lab.core
            .add_responsibility(&p, record(&format!("snap-{n:02}")))
            .unwrap();
    }
    let doc = snapshot(&lab.core);
    let list = doc["responsibilities"].as_array().unwrap();
    assert_eq!(list.len(), 50);
    assert!(
        list.iter().all(|r| r["id"] != "snap-00"),
        "the oldest is left out"
    );
    assert_eq!(list[0]["id"], "snap-01");

    let lab = Lab::new("snap-occ");
    lab.core
        .add_responsibility(&lab.proof(), record("snap-o"))
        .unwrap();
    lab.at((slot(24) + WINDOW_S + 60) * 1000);
    lab.core.reconcile_responsibilities().unwrap();
    let doc = snapshot(&lab.core);
    let occ = doc["responsibilities"][0]["occurrences"]
        .as_array()
        .unwrap();
    assert_eq!(occ.len(), 20);
    assert_eq!(occ[0]["scheduled_ms"], slot(24) * 1000, "newest first");
    assert_eq!(occ[19]["scheduled_ms"], slot(5) * 1000);
    assert_eq!(doc["responsibilities"][0]["report"]["expected"], 25);
}
