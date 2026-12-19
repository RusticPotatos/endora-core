//! The `desk-v1` snapshot: one bounded, read-only JSON document of what Core holds, for a viewer
//! in another process (work #233). It is built from the store's own reads, so it has no schema
//! of its own to migrate and no write path. It never reads the owner's credential, the owner
//! token file, a capability secret, or a stored hash of either: the list of fields below is the
//! whole of it. Every free-text field it exports (goal, criterion, routine, item and notice
//! titles, reasons, evidence output and its confinement profile, diagnosis answers and faults, responsibility parameters) goes through
//! [`endora_kernel::secrets::scrub_secrets`] first, and evidence and answers through a length cap
//! too. That scrubber recognizes credentials by shape and by the name they are given
//! (`DB_PASSWORD=...`, `Bearer ...`, a private key block); it cannot recognize an arbitrary
//! secret written as plain prose, so the guarantee is "known shapes are removed", not "no secret
//! can ever appear". Protocol ids, timestamps and enum names pass through unchanged.

use serde_json::{Map, Value, json};

use endora_kernel::AppError;
use endora_kernel::secrets::scrub_secrets;

use super::responsibility::{ResponsibilityReport, report_of};
use crate::domain::{Evidence, GoalId, ItemId, ItemState, Notice, Routine, WorkItem};
use crate::infrastructure::{SCHEMA_VERSION, Store, responsibility_params_json};

type Res<T> = Result<T, AppError>;

/// Most responsibilities listed (the newest by `created_ms`).
const RESPONSIBILITIES_MAX: usize = 50;
/// Most occurrences listed per responsibility (the newest).
const OCCURRENCES_PER_RESPONSIBILITY: usize = 20;

/// The name and version of the document's shape. Additive changes only inside `desk-v1`.
pub const SNAPSHOT_SCHEMA: &str = "desk-v1";

/// How much the snapshot holds. Older history stays reachable through the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotLimits {
    /// Most items listed per goal (the newest).
    pub items_per_goal: usize,
    /// Items per goal (the newest) whose evidence is always included, besides every listed item
    /// that failed, is blocked or is running.
    pub evidence_for_newest: usize,
    /// Most evidence rows kept for one item (the newest of its rows).
    pub evidence_rows_per_item: usize,
    /// Most evidence rows in the whole document.
    pub evidence_rows_total: usize,
    /// Most characters of one row's text.
    pub evidence_chars_per_row: usize,
    /// Most notices listed (the newest).
    pub notices: usize,
    /// Most Core-side diagnoses listed (the newest).
    pub diagnoses: usize,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            items_per_goal: 20,
            evidence_for_newest: 5,
            evidence_rows_per_item: 60,
            evidence_rows_total: 600,
            evidence_chars_per_row: 2_000,
            notices: 200,
            diagnoses: 50,
        }
    }
}

/// The snapshot of `store` at `now_ms`, as compact JSON text.
///
/// # Errors
/// [`AppError::Repository`] when the store cannot be read.
pub fn snapshot_json(store: &Store, now_ms: i64, limits: SnapshotLimits) -> Res<String> {
    let goals = store.goals()?;
    let routines = store.routines()?;
    let items = store.items()?;
    let mut goal_rows = Vec::new();
    let mut listed: Vec<&WorkItem> = Vec::new();
    let mut evidence_for: Vec<ItemId> = Vec::new();
    for g in &goals {
        let mine: Vec<&WorkItem> = items.iter().filter(|i| i.goal == g.id).collect();
        let count = |s: ItemState| mine.iter().filter(|i| i.state == s).count();
        let keep = mine.len().saturating_sub(limits.items_per_goal);
        let newest = &mine[keep..];
        for (n, i) in newest.iter().rev().enumerate() {
            let wants = n < limits.evidence_for_newest
                || matches!(
                    i.state,
                    ItemState::Failed | ItemState::Blocked | ItemState::Running
                );
            if wants {
                evidence_for.push(i.id);
            }
        }
        listed.extend(newest.iter().copied());
        goal_rows.push(json!({
            "id": g.id.0,
            "title": scrub_secrets(&g.title),
            "why": scrub_secrets(&g.why),
            "criteria": g.criteria.iter().map(|c| json!({
                "text": scrub_secrets(&c.text),
                "has_check": c.check.is_some(),
            })).collect::<Vec<_>>(),
            "scope": g.scope.iter().map(|c| scrub_secrets(c)).collect::<Vec<_>>(),
            "tier": g.tier.said(),
            "spend_cap_micros": g.spend_cap_micros,
            "acceptance": g.acceptance.name(),
            "stopped": store.control(&goal_stop_key(g.id))? != 0,
            "items_total": mine.len(),
            "items_by_state": {
                "open": count(ItemState::Open),
                "running": count(ItemState::Running),
                "blocked": count(ItemState::Blocked),
                "failed": count(ItemState::Failed),
                "done": count(ItemState::Done),
            },
        }));
    }
    // Newest first, so a total cap keeps the newest evidence.
    listed.sort_by_key(|i| std::cmp::Reverse(i.id.0));
    evidence_for.sort_by_key(|i| std::cmp::Reverse(i.0));
    evidence_for.dedup();

    let mut evidence = Map::new();
    let mut budget = limits.evidence_rows_total;
    for id in evidence_for {
        if budget == 0 {
            break;
        }
        let rows = trim_evidence(
            store.evidence_for(id)?,
            limits.evidence_rows_per_item.min(budget),
        );
        budget -= rows.len();
        evidence.insert(
            id.0.to_string(),
            Value::Array(rows.iter().map(|e| evidence_row(e, limits)).collect()),
        );
    }

    let mut needs_owner = Vec::new();
    for i in items.iter().filter(|i| i.state == ItemState::Running) {
        let c = store.criteria(i.id)?;
        let met = c.iter().filter(|k| k.met_by.is_some()).count();
        needs_owner.push(json!({
            "kind": if met == c.len() { "accept" } else { "confirm" },
            "item": i.id.0,
            "goal": i.goal.0,
            "title": scrub_secrets(&i.title),
            "criteria_met": met,
            "criteria_total": c.len(),
        }));
    }
    for g in goal_rows.iter().filter(|g| g["stopped"] == true) {
        needs_owner.push(json!({ "kind": "resume-goal", "goal": g["id"] }));
    }

    let notices = store.notices(true)?;
    let skip = notices.len().saturating_sub(limits.notices);
    let diagnoses = store.diagnoses()?;
    let skip_d = diagnoses.len().saturating_sub(limits.diagnoses);

    let mut doc = json!({
        "schema": SNAPSHOT_SCHEMA,
        "generated_at_ms": now_ms,
        "core": {
            "version": env!("CARGO_PKG_VERSION"),
            "store_schema": SCHEMA_VERSION,
        },
        "stop_switch": store.control("stop")? != 0,
        "goals": goal_rows,
        "routines": routines.iter().map(routine_row).collect::<Vec<_>>(),
        "items": listed.iter().map(|i| item_row(i)).collect::<Vec<_>>(),
        "evidence": evidence,
        "needs_owner": needs_owner,
        "notices": notices[skip..].iter().map(notice_row).collect::<Vec<_>>(),
        "diagnoses": diagnoses[skip_d..].iter().map(|d| json!({
            "item": d.item.0,
            "outcome": d.outcome.name(),
            "answer": d.answer.as_deref().map(|a| clip(&scrub_secrets(a), limits.evidence_chars_per_row)),
            "faults": d.faults.iter().map(|f| scrub_secrets(f)).collect::<Vec<_>>(),
            "at_ms": d.at_ms,
        })).collect::<Vec<_>>(),
    });
    if store.responsibility_count()? > 0 {
        let rows = responsibility_rows(store, now_ms)?;
        if let Some(root) = doc.as_object_mut() {
            root.insert("responsibilities".to_owned(), Value::Array(rows));
        }
    }
    Ok(doc.to_string())
}

/// The newest [`RESPONSIBILITIES_MAX`] responsibilities (by `created_ms`), in the order they
/// were added, each with its report at `now_ms` and its newest occurrences. `detail` and dedupe
/// keys are never exported; parameter text goes through `scrub_secrets`.
fn responsibility_rows(store: &Store, now_ms: i64) -> Res<Vec<Value>> {
    let all = store.responsibilities()?;
    let mut newest: Vec<usize> = (0..all.len()).collect();
    newest.sort_by_key(|&i| std::cmp::Reverse((all[i].created_ms, i)));
    newest.truncate(RESPONSIBILITIES_MAX);
    newest.sort_unstable();
    newest
        .into_iter()
        .map(|i| {
            let stored = &all[i];
            let rows = store.responsibility_log(stored.record.id.as_str())?;
            let report = report_of(stored, &rows, now_ms, OCCURRENCES_PER_RESPONSIBILITY)?;
            Ok(responsibility_row(&report))
        })
        .collect()
}

fn responsibility_row(report: &ResponsibilityReport) -> Value {
    let stored = &report.responsibility;
    let r = &stored.record;
    let mut params: Value =
        serde_json::from_str(&responsibility_params_json(&r.params)).unwrap_or(Value::Null);
    if let Some(m) = params.as_object_mut() {
        for v in m.values_mut() {
            if let Some(text) = v.as_str() {
                *v = Value::String(scrub_secrets(text));
            }
        }
    }
    let s = &report.slo;
    json!({
        "id": r.id.as_str(),
        "owner_node": r.owner.name(),
        "watchdog_node": r.watchdog.name(),
        "first_epoch_ms": r.first_epoch_utc.saturating_mul(1000),
        "cadence_ms": r.cadence_s.saturating_mul(1000),
        "window_ms": r.window_s.saturating_mul(1000),
        "effect_class": r.effect_class.name(),
        "max_fault_duplicate_bound": r.max_fault_duplicate_bound,
        "takeover_allowed": r.takeover_allowed,
        "slo": {
            "coverage_permille": r.slo.coverage_permille,
            "freshness_max_ms": r.slo.freshness_max_s.saturating_mul(1000),
            "missed_run_budget": r.slo.missed_run_budget,
        },
        "params": params,
        "created_ms": stored.created_ms,
        "revoked_ms": stored.revoked_ms,
        "report": {
            "expected": s.expected,
            "done": s.done,
            "skipped": s.skipped,
            "missed_and_reported": s.missed_and_reported,
            "pending_or_unknown": s.pending_or_unknown,
            "unclosed": report.unclosed,
            "coverage_permille": s.coverage_permille,
            "freshness_age_ms": s.freshness_age_s.map(|a| a.saturating_mul(1000)),
            "missed_run_budget_remaining": s.missed_run_budget_remaining,
            "confirmed_deliveries": s.confirmed_deliveries,
            "duplicates": s.duplicates,
            "unknown_escalations": s.unknown_escalations,
            "targets_met": {
                "coverage": s.targets_met.coverage,
                "freshness": s.targets_met.freshness,
                "missed_run_budget": s.targets_met.missed_run_budget,
            },
        },
        "occurrences": report.occurrences.iter().map(|o| json!({
            "occurrence_id": o.occurrence_id,
            "scheduled_ms": o.scheduled_ms,
            "state": o.state.map(|x| x.name()),
            "reason": o.reason.map(|x| x.name()),
            "closed_by": o.closed_by.map(|x| x.name()),
            "closed_ms": o.closed_ms,
            "escalated": o.escalated,
        })).collect::<Vec<_>>(),
    })
}

fn goal_stop_key(goal: GoalId) -> String {
    format!("goal_stop_{}", goal.0)
}

fn routine_row(r: &Routine) -> Value {
    let status = if r.retired {
        "retired"
    } else if r.paused && r.consecutive_failures >= r.max_failures {
        "paused_failures"
    } else if r.paused {
        "paused_owner"
    } else {
        "running"
    };
    json!({
        "id": r.id.0,
        "goal": r.goal.0,
        "title": scrub_secrets(&r.title),
        "every_ms": r.every_ms,
        "next_due_ms": r.next_due_ms,
        "auto_accept": r.auto_accept,
        "max_failures": r.max_failures,
        "consecutive_failures": r.consecutive_failures,
        "paused": r.paused,
        "retired": r.retired,
        "status": status,
    })
}

fn item_row(i: &WorkItem) -> Value {
    json!({
        "id": i.id.0,
        "goal": i.goal.0,
        "routine": i.routine.map(|r| r.0),
        "title": scrub_secrets(&i.title),
        "state": i.state.name(),
        "attempts": i.attempts,
        "due_ms": i.due_ms,
        "missed": i.missed,
        "reason": i.reason.as_deref().map(scrub_secrets),
        "accepted_by": i.accepted_by.as_deref().map(scrub_secrets),
    })
}

fn notice_row(n: &Notice) -> Value {
    json!({
        "id": n.id,
        "key": n.key,
        "routine": n.routine.0,
        "routine_title": scrub_secrets(&n.routine_title),
        "state": n.state.name(),
        "at_ms": n.at_ms,
        "delivered_ms": n.delivered_ms,
        "acked_ms": n.acked_ms,
    })
}

fn evidence_row(e: &Evidence, limits: SnapshotLimits) -> Value {
    json!({
        "id": e.id,
        "item": e.item.map(|i| i.0),
        "call": scrub_secrets(&e.call),
        "actor": scrub_secrets(&e.actor),
        "actor_kind": e.actor_kind.name(),
        "band": e.band.name(),
        "allowed": e.allowed,
        "kind": e.kind.name(),
        "intent_id": e.intent_id,
        "output": clip(&scrub_secrets(&e.output), limits.evidence_chars_per_row),
        "at_ms": e.at_ms,
        "cost_micros": e.cost_micros,
        "profile": e.profile.as_deref().map(scrub_secrets),
    })
}

/// Keep at most `max_rows` newest evidence rows for one item. If trimming would drop every
/// `task.receipt` row on that item, retain the newest dropped `task.receipt` row in slot 0
/// (chronological order) even if a later `task.*` row exists; otherwise, if trimming would drop
/// every `task.*` row, retain the newest dropped `task.*` row in slot 0 so the Desk's task cards
/// and shadow-mode provenance check never lose sight of it (work #235, B1).
fn trim_evidence(mut rows: Vec<Evidence>, max_rows: usize) -> Vec<Evidence> {
    if rows.len() <= max_rows {
        return rows;
    }
    if max_rows == 0 {
        return Vec::new();
    }
    let keep = rows.len() - max_rows;
    let dropped_receipt = (!rows[keep..].iter().any(|e| e.call == "task.receipt"))
        .then(|| {
            rows[..keep]
                .iter()
                .rev()
                .find(|e| e.call == "task.receipt")
                .cloned()
        })
        .flatten();
    let dropped_task = dropped_receipt.or_else(|| {
        (!rows[keep..].iter().any(|e| e.call.starts_with("task.")))
            .then(|| {
                rows[..keep]
                    .iter()
                    .rev()
                    .find(|e| e.call.starts_with("task."))
                    .cloned()
            })
            .flatten()
    });
    let mut kept = rows.split_off(keep);
    if let Some(task_row) = dropped_task {
        kept[0] = task_row;
    }
    kept
}

/// At most `max` characters of `text`, with a marker saying that it was cut. The marker holds
/// only the cap, never the length of the part that is not shown (work #240: that length is a
/// number the producer of the text chose).
fn clip(text: &str, max: usize) -> String {
    let n = text.chars().count();
    if n <= max {
        return text.to_owned();
    }
    let kept: String = text.chars().take(max).collect();
    format!("{kept}\n[truncated: kept {max} characters]")
}

#[cfg(test)]
mod tests {
    use endora_kernel::Reversibility;

    use super::*;
    use crate::domain::{ActorKind, Kind};

    fn ev(id: i64, call: &str) -> Evidence {
        Evidence {
            id,
            item: Some(ItemId(1)),
            call: call.into(),
            actor: "core".into(),
            actor_kind: ActorKind::Core,
            band: Reversibility::Observe,
            allowed: true,
            kind: Kind::Result,
            intent_id: None,
            inputs_hash: String::new(),
            output: format!("out-{id}"),
            at_ms: id * 100,
            cost_micros: 0,
            profile: None,
        }
    }

    #[test]
    fn trim_evidence_keeps_dropped_task_receipt_even_if_later_task_other_row_exists() {
        let rows = vec![
            ev(1, "task.receipt"),
            ev(2, "probe.run"),
            ev(3, "task.other"),
            ev(4, "probe.run"),
            ev(5, "probe.run"),
        ];
        let trimmed = trim_evidence(rows, 3);
        assert_eq!(trimmed.len(), 3);
        assert_eq!(trimmed[0].id, 1);
        assert_eq!(trimmed[0].call, "task.receipt");
        assert_eq!(trimmed[1].id, 4);
        assert_eq!(trimmed[2].id, 5);

        let one = trim_evidence(vec![ev(1, "task.receipt"), ev(2, "probe.run")], 1);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].call, "task.receipt");

        assert!(trim_evidence(vec![ev(1, "task.receipt")], 0).is_empty());
    }
}
