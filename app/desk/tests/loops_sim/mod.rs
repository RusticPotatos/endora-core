//! A test-only model of how Core clips its `desk-v1` snapshot (the real limits and rules of
//! `snapshot_json`: items per goal, evidence rows per item and per document, characters per row),
//! so the loop detector is tested on what the Desk would really be shown, as a parsed document.
//! Shared by `tests/loops.rs` and `examples/loops_replay.rs`. Not mirrored: secret scrubbing
//! (it only rewrites secret-shaped text).
#![allow(dead_code)]

use std::collections::BTreeMap;

use endora_desk::view::{Snapshot, parse_snapshot};
use serde_json::{Map, Value, json};

/// Core's `SnapshotLimits` that matter to the detector.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub items_per_goal: usize,
    pub evidence_for_newest: usize,
    pub evidence_rows_per_item: usize,
    pub evidence_rows_total: usize,
    pub evidence_chars_per_row: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            items_per_goal: 20,
            evidence_for_newest: 5,
            evidence_rows_per_item: 60,
            evidence_rows_total: 600,
            evidence_chars_per_row: 2_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimRoutine {
    pub id: i64,
    pub goal: i64,
    pub title: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct SimItem {
    pub id: i64,
    pub goal: i64,
    pub routine: Option<i64>,
    pub state: String,
    pub title: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SimRow {
    pub id: i64,
    pub call: String,
    pub output: String,
    pub kind: String,
}

/// At most `max` characters, with the marker Core appends when it cut.
pub fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let kept: String = text.chars().take(max).collect();
    format!("{kept}\n[truncated: kept {max} characters]")
}

/// Core's `trim_evidence`: the newest `max_rows` rows, but a task row that would be dropped
/// replaces the first kept row.
pub fn trim_evidence(rows: &[SimRow], max_rows: usize) -> Vec<SimRow> {
    if rows.len() <= max_rows {
        return rows.to_vec();
    }
    if max_rows == 0 {
        return Vec::new();
    }
    let keep = rows.len() - max_rows;
    let (head, tail) = rows.split_at(keep);
    let dropped_receipt = if tail.iter().any(|r| r.call == "task.receipt") {
        None
    } else {
        head.iter().rev().find(|r| r.call == "task.receipt")
    };
    let dropped_task = dropped_receipt.or_else(|| {
        if tail.iter().any(|r| r.call.starts_with("task.")) {
            None
        } else {
            head.iter().rev().find(|r| r.call.starts_with("task."))
        }
    });
    let mut kept = tail.to_vec();
    if let Some(t) = dropped_task {
        kept[0] = t.clone();
    }
    kept
}

fn row_json(r: &SimRow, limits: &Limits) -> Value {
    json!({
        "id": r.id, "call": r.call, "actor": "core", "band": "observe", "allowed": true,
        "kind": r.kind, "output": clip(&r.output, limits.evidence_chars_per_row), "at_ms": 0,
    })
}

/// The `desk-v1` document Core would write for these goals, routines, items (sorted by id) and
/// evidence rows (by item id, oldest first), as JSON.
pub fn build_json(
    goal_ids: &[i64],
    routines: &[SimRoutine],
    items: &[SimItem],
    evidence_of: &BTreeMap<i64, Vec<SimRow>>,
    now_ms: i64,
    limits: Limits,
) -> Value {
    let mut listed: Vec<&SimItem> = Vec::new();
    let mut evidence_for: Vec<i64> = Vec::new();
    for g in goal_ids {
        let mine: Vec<&SimItem> = items.iter().filter(|i| i.goal == *g).collect();
        let keep = mine.len().saturating_sub(limits.items_per_goal);
        let newest = &mine[keep..];
        for (n, i) in newest.iter().rev().enumerate() {
            if n < limits.evidence_for_newest
                || matches!(i.state.as_str(), "failed" | "blocked" | "running")
            {
                evidence_for.push(i.id);
            }
        }
        listed.extend(newest.iter().copied());
    }
    evidence_for.sort_unstable_by(|a, b| b.cmp(a));
    evidence_for.dedup();
    let mut evidence = Map::new();
    let mut budget = limits.evidence_rows_total;
    for id in evidence_for {
        if budget == 0 {
            break;
        }
        let empty = Vec::new();
        let rows = trim_evidence(
            evidence_of.get(&id).unwrap_or(&empty),
            limits.evidence_rows_per_item.min(budget),
        );
        budget -= rows.len();
        evidence.insert(
            id.to_string(),
            Value::Array(rows.iter().map(|r| row_json(r, &limits)).collect()),
        );
    }
    listed.sort_by_key(|i| i.id);
    json!({
        "schema": "desk-v1",
        "generated_at_ms": now_ms,
        "core": {"version": "0.0.0", "store_schema": 12},
        "stop_switch": false,
        "goals": goal_ids.iter().map(|g| json!({
            "id": g, "title": format!("goal {g}"), "why": "why", "criteria": [], "scope": [],
            "tier": "internal", "acceptance": "auto-observe", "stopped": false,
            "items_total": 0, "items_by_state": {},
        })).collect::<Vec<_>>(),
        "routines": routines.iter().map(|r| json!({
            "id": r.id, "goal": r.goal, "title": r.title, "every_ms": 900_000,
            "next_due_ms": 0, "max_failures": 5, "consecutive_failures": 0, "status": r.status,
        })).collect::<Vec<_>>(),
        "items": listed.iter().map(|i| json!({
            "id": i.id, "goal": i.goal, "routine": i.routine, "title": i.title,
            "state": i.state, "attempts": 1, "due_ms": null, "reason": i.reason,
            "accepted_by": null,
        })).collect::<Vec<_>>(),
        "evidence": evidence,
        "needs_owner": [],
        "notices": [],
        "diagnoses": [],
    })
}

/// The same, parsed the way the Desk parses Core's file.
pub fn parse(doc: &Value) -> Snapshot {
    parse_snapshot(&doc.to_string()).expect("a desk-v1 document")
}
