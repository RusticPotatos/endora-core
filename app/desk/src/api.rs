//! The `desk-v1` JSON: the same data the pages show, for a thin client. Additive changes only.

use serde_json::{Value, json};

use crate::config::AdvisorMode;
use crate::desk::View;
use crate::episode::fan_out_line;
use crate::loops::Severity;
use crate::ports::ReadError;
use crate::proposal::{self, Shown};
use crate::store::Advisory;
use crate::task_receipt;

/// The schema every document names.
pub const SCHEMA: &str = "desk-v1";

fn mode_word(m: AdvisorMode) -> &'static str {
    match m {
        AdvisorMode::Shadow => "shadow",
        AdvisorMode::Visible => "visible",
    }
}

fn kind(e: &ReadError) -> &'static str {
    match e {
        ReadError::Missing => "missing",
        ReadError::Unreadable(_) => "unreadable",
        ReadError::Corrupt(_) => "corrupt",
        ReadError::UnknownSchema(_) => "unknown_schema",
    }
}

/// The body for a snapshot that cannot be had (served with 503).
#[must_use]
pub fn error(e: &ReadError) -> Value {
    json!({"schema": SCHEMA, "error": {"kind": kind(e), "message": e.said()}})
}

/// `/api/v1/health` when there is no snapshot to read (served with 503). It has the same
/// `status`, `ok` and `stale` fields as a healthy answer: `status` is the kind of failure,
/// `ok` is false, and `stale` is true, because there is no fresh data.
#[must_use]
pub fn health_unavailable(e: &ReadError) -> Value {
    json!({
        "schema": SCHEMA,
        "status": kind(e),
        "ok": false,
        "stale": true,
        "error": {"kind": kind(e), "message": e.said()},
    })
}

/// `/api/v1/snapshot`: Core's snapshot as read, plus a `desk` object about the reading.
#[must_use]
pub fn snapshot(v: &View) -> Value {
    let mut doc = v.snapshot.to_json();
    doc["desk"] = json!({
        "as_of_ms": v.snapshot.generated_at_ms,
        "age_ms": v.age_ms,
        "stale": v.stale,
        "advisor_mode": mode_word(v.mode),
        "models": v.models,
    });
    doc
}

/// `/api/v1/health` for a snapshot that was read. `ok` is true only when it is fresh; the
/// server answers 200 for `ok` and 503 otherwise, so a monitor that reads only the status code
/// is never told a stale Core is healthy.
#[must_use]
pub fn health(v: &View) -> Value {
    let failing = v
        .episodes
        .iter()
        .filter(|e| e.state == crate::episode::EpisodeState::Failing)
        .count();
    json!({
        "schema": SCHEMA,
        "status": if v.stale { "stale" } else { "ok" },
        "ok": !v.stale,
        "stale": v.stale,
        "as_of_ms": v.snapshot.generated_at_ms,
        "age_ms": v.age_ms,
        "core_version": v.snapshot.core_version,
        "store_schema": v.snapshot.store_schema,
        "stop_switch": v.snapshot.stop_switch,
        "episodes_failing": failing,
        "loops_stuck": v.loops.iter().filter(|f| f.severity == Severity::Stuck).count(),
        "loops_repeating": v.loops.iter().filter(|f| f.severity == Severity::Repeating).count(),
        "needs_owner": v.snapshot.needs_owner.len(),
        "advisor": {"mode": mode_word(v.mode), "models": v.models, "validated": v.validated},
    })
}

/// `/api/v1/episodes`.
#[must_use]
pub fn episodes(v: &View) -> Value {
    let list: Vec<Value> = v
        .episodes
        .iter()
        .map(|e| {
            let adv = v.advisory_for(e);
            json!({
                "key": e.key,
                "routine": e.routine,
                "routine_title": e.routine_title,
                "state": e.state.name(),
                "since_ms": e.since_ms,
                "notified_ms": e.notified_ms,
                "recovered_ms": e.recovered_ms,
                "failures": e.failures,
                "max_failures": e.max_failures,
                "item": e.item,
                "signature": e.signature,
                "fan_out": fan_out_line(e),
                "shared_with": e.shared_with,
                "advisory_outcome": adv.map(|a| a.outcome.clone()),
                "advisory_shadow": adv.map(|a| !v.is_cleared(a)),
                // Additive (work #246): the repeat-failure finding of the latest unrecovered
                // episode of this routine, or null. Four keys, all closed words or ids.
                "loop": v.loop_for(e).map(|f| json!({
                    "class": f.class.word(),
                    "severity": f.severity.word(),
                    "count": f.count,
                    "since_item": f.since_item,
                })),
            })
        })
        .collect();
    json!({"schema": SCHEMA, "episodes": list})
}

/// `/api/v1/loops`: the repeated-failure findings of the snapshot (work #246), `stuck` first.
/// Additive inside `desk-v1`. Every field is a closed word, a Core id or count, the owner's own
/// routine title, or the `signature` digest the episodes already carry (null for a changing
/// cause); no evidence text, item title or reason is read into it.
#[must_use]
pub fn loops(v: &View) -> Value {
    let list: Vec<Value> = v
        .loops
        .iter()
        .map(|f| {
            json!({
                "routine": f.routine,
                "routine_title": f.routine_title,
                "class": f.class.word(),
                "severity": f.severity.word(),
                "count": f.count,
                "since_item": f.since_item,
                "item": f.item,
                "signature": f.signature,
                "paused": f.paused,
            })
        })
        .collect();
    json!({
        "schema": SCHEMA,
        "as_of_ms": v.snapshot.generated_at_ms,
        "stale": v.stale,
        "loops": list,
    })
}

fn diagnosis(v: &View, a: &Advisory) -> Value {
    json!({
        "id": a.id,
        "episode_key": a.episode_key,
        "leader_key": a.leader_key,
        "signature": a.signature,
        "item": a.item,
        "model": a.model,
        "outcome": a.outcome,
        // A refused answer is never kept; only a verified one carries words.
        "answer": a.answer,
        "citations": a.citations.iter().map(|(d, q)| json!({"doc": d, "quote": q})).collect::<Vec<_>>(),
        "faults": a.faults,
        "shadow": !v.is_cleared(a),
        "wall_ms": a.wall_ms,
        "tokens": {"prompt": a.prompt_tokens, "completion": a.completion_tokens},
        "at_ms": a.at_ms,
        "advisory": true,
    })
}

/// `/api/v1/diagnoses`: the Desk's advisories, each marked `shadow` unless cleared.
#[must_use]
pub fn diagnoses(v: &View) -> Value {
    json!({
        "schema": SCHEMA,
        "advisor_mode": mode_word(v.mode),
        "diagnoses": v.advisories.iter().map(|a| diagnosis(v, a)).collect::<Vec<_>>(),
    })
}

fn shown(s: Option<&Shown>) -> Value {
    s.map_or(Value::Null, |s| json!({"tag": s.tag, "digest": s.digest}))
}

/// `/api/v1/proposals`: the image-pin cards Core's `registry.pin` wrote, newest first. Additive
/// inside `desk-v1`; nothing here is a model's words.
#[must_use]
pub fn proposals(v: &View) -> Value {
    let list: Vec<Value> = proposal::cards(&v.snapshot)
        .iter()
        .map(|c| {
            json!({
                "item": c.item,
                "evidence_id": c.evidence_id,
                "at_ms": c.at_ms,
                "image": c.image,
                "pin": c.pin,
                "state": c.state.word(),
                "reason": c.reason,
                "current": shown(c.current.as_ref()),
                "effective": shown(c.effective.as_ref()),
                "candidate": shown(c.candidate.as_ref()),
                "note": c.note,
                "ignored": c.ignored,
                "tags_read": c.tags_read,
                "host": c.host,
                "detail": c.detail,
            })
        })
        .collect();
    json!({"schema": SCHEMA, "proposals": list})
}

/// `/api/v1/tasks`: the bounded-task cards Core's `task.receipt` wrote, newest first. Additive
/// inside `desk-v1`; every field is either a closed word, a digest, a count or escaped-on-render
/// text. No patch text is carried: the patch stays on the host.
#[must_use]
pub fn tasks(v: &View) -> Value {
    let list: Vec<Value> = task_receipt::cards(&v.snapshot)
        .iter()
        .map(|c| {
            json!({
                "item": c.item,
                "evidence_id": c.evidence_id,
                "at_ms": c.at_ms,
                "profile": {"workdir_label": c.workdir_label, "verifier_id": c.verifier_id},
                "task_id": c.task_id,
                "state": c.state.word(),
                "model": c.model,
                "submitted_at": c.submitted_at,
                "finished_at": c.finished_at,
                "elapsed_ms": c.elapsed_ms,
                "guard_ok": c.guard_ok,
                "stop_reason": c.stop_reason,
                "recheck": c.recheck,
                "edits": c.edits,
                "diff": {"sha256": c.diff_sha256, "bytes": c.diff_bytes},
                "tool_sha256": c.tool_sha256,
                "receipt_sha256": c.receipt_sha256,
                "withheld": c.withheld,
                "shown": {"out": c.out_shown, "out_of": c.out_total},
                "output_lines": c.output_lines,
                "detail": c.detail,
            })
        })
        .collect();
    json!({"schema": SCHEMA, "tasks": list})
}

/// `GET /api/v1/envelopes` (work #247): host health from the envelope check's two recorded files.
/// Exactly twenty keys, every one always present; every string is from a closed vocabulary or the
/// re-formatted sample stamp.
#[must_use]
pub fn envelopes(r: &crate::envelopes::Report) -> Value {
    let rules: Vec<Value> = r
        .rules
        .iter()
        .map(|x| {
            // The swap-out rate is a whole number of MiB per day; every other value is a decimal.
            let value = match (x.id, x.value) {
                (crate::envelopes::RuleId::R7a, Some(v)) => json!(v as i64),
                (_, v) => json!(v),
            };
            json!({
                "id": x.id.word(),
                "volume": x.volume,
                "status": x.status.word(),
                "value": value,
                "unit": x.id.unit(),
                "floor_gib": x.floor_gib,
                "free_pct": x.free_pct,
                "size_gib": x.size_gib,
                "reason_code": x.reason.map(crate::envelopes::Reason::word),
            })
        })
        .collect();
    let issues: Vec<Value> = r
        .issues
        .iter()
        .map(|(code, count)| json!({"code": code, "count": count}))
        .collect();
    json!({
        "schema": SCHEMA,
        "configured": r.configured,
        "scope": "last_recorded_sample",
        "overall_status": r.status.word(),
        "warming_up": r.warming_up,
        "as_of_ms": r.as_of_ms,
        "latest_collected_at_utc": r.latest_collected_at_utc(),
        "age_hours": r.age_hours,
        "sample_count": r.sample_count,
        "sample_max_age_hours": crate::envelopes::STALE_SECONDS / 3600,
        "counts": {
            "checked": r.counts.checked,
            "skipped": r.counts.skipped,
            "errors": r.counts.errors,
            "findings": r.counts.findings,
        },
        "rules_evaluated": if r.configured { vec!["R1", "R2", "R7", "R11"] } else { Vec::new() },
        "rules_not_evaluated": ["R9"],
        "r11_not_observable": crate::envelopes::R11_NOT_OBSERVABLE,
        "r2_floors": "default",
        "freshness_coverage": r.freshness.word(),
        "rules": rules,
        "issues": issues,
        "failed_sources": r.failed_sources,
        "stale_sources": r.stale_sources,
    })
}

/// `/api/v1/responsibilities`: the snapshot's responsibilities section (ADR 0158), typed fields
/// only, with its status (`unconfigured`, `ok` or `unreadable`).
#[must_use]
pub fn responsibilities(v: &View) -> Value {
    crate::responsibilities::to_json(&v.snapshot.responsibilities)
}
