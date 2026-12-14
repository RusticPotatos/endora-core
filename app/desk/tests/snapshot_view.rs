//! The Desk's reading of Core's real `desk-v1` snapshot: typed, fail-closed, additive-tolerant.

mod common;
use common::{World, world};
use endora_desk::view::{SnapshotError, parse_snapshot};

const SAID: &str = "pull access denied: image is not present locally";

fn failing() -> World {
    let w = world(&[("web", SAID, false), ("db", "all fine", true)]);
    w.fail_for_a_while();
    w
}

#[test]
fn a_real_snapshot_is_read_into_goals_routines_items_notices_and_evidence() {
    let w = failing();
    let s = parse_snapshot(&w.snapshot()).unwrap();
    assert_eq!(s.goals.len(), 2);
    assert_eq!(s.goals[0].title, "watch web");
    assert_eq!(s.routines.len(), 2);
    assert_eq!(s.routines[0].title, "web");
    assert!(s.routines[0].consecutive_failures >= 3);
    assert_eq!(s.routines[1].consecutive_failures, 0);
    assert!(!s.stop_switch);
    assert!(s.generated_at_ms >= 1_000_000);
    let failed = s.items.iter().find(|i| i.state == "failed").unwrap();
    let rows = &s.evidence[&failed.id];
    assert!(rows.iter().any(|r| r.output.contains(SAID)));
    assert!(
        s.notices
            .iter()
            .any(|n| n.state == "failing" && n.routine == s.routines[0].id)
    );
    assert!(s.notices.iter().all(|n| n.routine != s.routines[1].id));
}

#[test]
fn text_that_is_not_json_or_not_desk_v1_is_refused_not_guessed_at() {
    assert!(matches!(parse_snapshot(""), Err(SnapshotError::Corrupt(_))));
    assert!(matches!(
        parse_snapshot("{not json"),
        Err(SnapshotError::Corrupt(_))
    ));
    assert!(matches!(
        parse_snapshot("[1,2]"),
        Err(SnapshotError::Corrupt(_))
    ));
    let v2 = r#"{"schema":"desk-v2","goals":[]}"#;
    match parse_snapshot(v2) {
        Err(SnapshotError::UnknownSchema(s)) => assert_eq!(s, "desk-v2"),
        other => panic!("{other:?}"),
    }
    // desk-v1 with a required part missing or of the wrong type.
    let w = failing();
    let mut v: serde_json::Value = serde_json::from_str(&w.snapshot()).unwrap();
    v["routines"] = serde_json::json!("not a list");
    assert!(matches!(
        parse_snapshot(&v.to_string()),
        Err(SnapshotError::Corrupt(_))
    ));
    let mut v: serde_json::Value = serde_json::from_str(&w.snapshot()).unwrap();
    v.as_object_mut().unwrap().remove("goals");
    assert!(matches!(
        parse_snapshot(&v.to_string()),
        Err(SnapshotError::Corrupt(_))
    ));
}

#[test]
fn an_added_field_inside_desk_v1_is_ignored_and_not_passed_on() {
    let w = failing();
    let mut v: serde_json::Value = serde_json::from_str(&w.snapshot()).unwrap();
    v["future_thing"] = serde_json::json!("x");
    v["goals"][0]["extra"] = serde_json::json!({"deep": 1});
    let s = parse_snapshot(&v.to_string()).unwrap();
    let out = s.to_json().to_string();
    assert!(!out.contains("future_thing") && !out.contains("deep"));
    // And what is passed on parses back to the same thing.
    assert_eq!(parse_snapshot(&out).unwrap(), s);
}

#[test]
fn an_oversized_snapshot_is_refused_before_it_is_parsed() {
    let big = format!(
        r#"{{"schema":"desk-v1","pad":"{}"}}"#,
        "x".repeat(20 * 1024 * 1024)
    );
    assert!(
        matches!(parse_snapshot(&big), Err(SnapshotError::Corrupt(m)) if m.contains("too large"))
    );
}
