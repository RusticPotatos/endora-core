//! Responsibilities (ADR 0158): a pure, typed reading of the snapshot's optional
//! `responsibilities` key. It imports nothing from the rest of the Desk, opens nothing, reads no
//! clock and keeps nothing between calls.
//!
//! Absent, the section is [`Section::Unconfigured`] and every other answer of the Desk is what it
//! was. Present, each entry must be well formed: closed words from the closed lists below (effect
//! class, node, closure state, closure reason), whole numbers where numbers belong, the closed
//! parameter keys, at most [`MAX_RESPONSIBILITIES`] entries and [`MAX_OCCURRENCES`] occurrences in
//! one. Anything else makes this section alone [`Section::Unreadable`]; the rest of the snapshot
//! is still served. Text is kept as text here; escaping belongs to the pages.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

/// The most responsibilities a snapshot lists (Core's own bound).
pub const MAX_RESPONSIBILITIES: usize = 50;
/// The most occurrences one responsibility lists (Core's own bound).
pub const MAX_OCCURRENCES: usize = 20;

const SCHEMA: &str = "desk-v1";
const EFFECT_CLASSES: [&str; 2] = ["idempotent_informational", "fenced_consequential"];
const NODES: [&str; 2] = ["node-primary", "node-watchdog"];
/// The 20 closure pairs `(state, reason)` of the certified contract (the same pairs Core's
/// schema accepts). A closed occurrence carries one of them; an open one carries neither.
const CLOSURES: [(&str, &str); 20] = [
    ("done", "confirmed"),
    ("done", "takeover_late"),
    ("done", "fresh_check"),
    ("done", "reconciled_applied"),
    ("skipped_with_reason", "revoked"),
    ("skipped_with_reason", "fenced_out"),
    ("missed_and_reported", "never_started_past_window"),
    ("missed_and_reported", "owner_healthy_no_intent"),
    ("missed_and_reported", "no_attempt_past_window"),
    ("pending_or_unknown", "revoked_in_flight"),
    ("pending_or_unknown", "owner_unobserved"),
    ("pending_or_unknown", "started_unconfirmed"),
    ("pending_or_unknown", "source_unreachable"),
    ("pending_or_unknown", "source_schema_drift"),
    ("pending_or_unknown", "source_stale"),
    ("pending_or_unknown", "source_unknown"),
    ("pending_or_unknown", "delivery_failed"),
    ("pending_or_unknown", "delivery_unconfirmed"),
    ("pending_or_unknown", "rejected_unapplied"),
    ("pending_or_unknown", "target_unreachable"),
];
const PARAM_TEXT_KEYS: [&str; 6] = [
    "channel",
    "city",
    "fallback_channel",
    "source",
    "target",
    "venue",
];
const PARAM_INT_KEY: &str = "lookahead_s";

/// One parameter value: text (already scrubbed by Core) or a whole number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Param {
    /// A text parameter.
    Text(String),
    /// A whole-number parameter (`lookahead_s`).
    Int(i64),
}

/// The SLO targets of one responsibility, in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slo {
    /// Done per thousand expected that is the target.
    pub coverage_permille: i64,
    /// The oldest the last done occurrence may be.
    pub freshness_max_ms: i64,
    /// Misses allowed.
    pub missed_run_budget: i64,
}

/// Whether each target is met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetsMet {
    /// Coverage.
    pub coverage: bool,
    /// Freshness.
    pub freshness: bool,
    /// The miss budget.
    pub missed_run_budget: bool,
}

/// The SLO report of one responsibility at the snapshot's time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Occurrences whose window has ended.
    pub expected: i64,
    /// Done among them.
    pub done: i64,
    /// Skipped with a reason.
    pub skipped: i64,
    /// Missed and reported.
    pub missed_and_reported: i64,
    /// Pending or unknown.
    pub pending_or_unknown: i64,
    /// Expected occurrences with no closure.
    pub unclosed: i64,
    /// Done per thousand expected.
    pub coverage_permille: i64,
    /// Age of the last done occurrence; `None` with no done.
    pub freshness_age_ms: Option<i64>,
    /// The miss budget minus the misses.
    pub missed_run_budget_remaining: i64,
    /// Keys with a confirmed delivery.
    pub confirmed_deliveries: i64,
    /// Extra deliveries of those keys.
    pub duplicates: i64,
    /// Escalations of this responsibility.
    pub unknown_escalations: i64,
    /// Whether each target is met.
    pub targets_met: TargetsMet,
}

/// One occurrence as Core's log shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occurrence {
    /// `id@seconds`.
    pub occurrence_id: String,
    /// Its slot.
    pub scheduled_ms: i64,
    /// The closure state; `None`: open.
    pub state: Option<String>,
    /// The closure reason.
    pub reason: Option<String>,
    /// The node that closed it.
    pub closed_by: Option<String>,
    /// When it was closed.
    pub closed_ms: Option<i64>,
    /// Whether an escalation names it.
    pub escalated: bool,
}

/// One responsibility, its report and its newest occurrences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Responsibility {
    /// Its id.
    pub id: String,
    /// The node that runs it.
    pub owner: String,
    /// The node that watches it.
    pub watchdog: String,
    /// Its first slot.
    pub first_epoch_ms: i64,
    /// Time between slots.
    pub cadence_ms: i64,
    /// How long a slot may take.
    pub window_ms: i64,
    /// Its effect class.
    pub effect_class: String,
    /// Extra deliveries a fault may cause.
    pub max_fault_duplicate_bound: i64,
    /// Whether the watchdog may take over.
    pub takeover_allowed: bool,
    /// Its targets.
    pub slo: Slo,
    /// Its parameters (closed keys).
    pub params: BTreeMap<String, Param>,
    /// When it was added.
    pub created_ms: i64,
    /// When it was revoked, if it was.
    pub revoked_ms: Option<i64>,
    /// Its report.
    pub report: Report,
    /// Its newest occurrences, newest first.
    pub occurrences: Vec<Occurrence>,
}

/// The responsibilities section of a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Section {
    /// No key: Core holds none, or the feature is off.
    Unconfigured,
    /// Well formed.
    Ok(Vec<Responsibility>),
    /// Present but not well formed.
    Unreadable,
}

impl Section {
    /// The status word of the API.
    #[must_use]
    pub const fn status(&self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::Ok(_) => "ok",
            Self::Unreadable => "unreadable",
        }
    }
}

fn get<'a>(o: &'a Map<String, Value>, k: &str) -> Option<&'a Value> {
    o.get(k)
}
fn int(o: &Map<String, Value>, k: &str) -> Option<i64> {
    get(o, k)?.as_i64()
}
fn opt_int(o: &Map<String, Value>, k: &str) -> Option<Option<i64>> {
    match get(o, k)? {
        Value::Null => Some(None),
        v => v.as_i64().map(Some),
    }
}
fn flag(o: &Map<String, Value>, k: &str) -> Option<bool> {
    get(o, k)?.as_bool()
}
fn text(o: &Map<String, Value>, k: &str) -> Option<String> {
    get(o, k)?.as_str().map(str::to_owned)
}
fn word(o: &Map<String, Value>, k: &str, closed: &[&str]) -> Option<String> {
    text(o, k).filter(|w| closed.contains(&w.as_str()))
}
/// The `(state, reason)` of an occurrence: both null (open), or one of the 20 closure pairs.
fn closure(o: &Map<String, Value>) -> Option<(Option<String>, Option<String>)> {
    let pick = |k: &str| match get(o, k)? {
        Value::Null => Some(None),
        Value::String(w) => Some(Some(w.clone())),
        _ => None,
    };
    let (state, reason) = (pick("state")?, pick("reason")?);
    let ok = match (&state, &reason) {
        (None, None) => true,
        (Some(s), Some(r)) => CLOSURES.contains(&(s.as_str(), r.as_str())),
        _ => false,
    };
    ok.then_some((state, reason))
}
fn opt_word(o: &Map<String, Value>, k: &str, closed: &[&str]) -> Option<Option<String>> {
    match get(o, k)? {
        Value::Null => Some(None),
        Value::String(w) if closed.contains(&w.as_str()) => Some(Some(w.clone())),
        _ => None,
    }
}

fn params(v: &Value) -> Option<BTreeMap<String, Param>> {
    let mut out = BTreeMap::new();
    for (k, v) in v.as_object()? {
        let p = if k == PARAM_INT_KEY {
            Param::Int(v.as_i64()?)
        } else if PARAM_TEXT_KEYS.contains(&k.as_str()) {
            Param::Text(v.as_str()?.to_owned())
        } else {
            return None;
        };
        out.insert(k.clone(), p);
    }
    Some(out)
}

fn report(v: &Value) -> Option<Report> {
    let o = v.as_object()?;
    let t = get(o, "targets_met")?.as_object()?;
    Some(Report {
        expected: int(o, "expected")?,
        done: int(o, "done")?,
        skipped: int(o, "skipped")?,
        missed_and_reported: int(o, "missed_and_reported")?,
        pending_or_unknown: int(o, "pending_or_unknown")?,
        unclosed: int(o, "unclosed")?,
        coverage_permille: int(o, "coverage_permille")?,
        freshness_age_ms: opt_int(o, "freshness_age_ms")?,
        missed_run_budget_remaining: int(o, "missed_run_budget_remaining")?,
        confirmed_deliveries: int(o, "confirmed_deliveries")?,
        duplicates: int(o, "duplicates")?,
        unknown_escalations: int(o, "unknown_escalations")?,
        targets_met: TargetsMet {
            coverage: flag(t, "coverage")?,
            freshness: flag(t, "freshness")?,
            missed_run_budget: flag(t, "missed_run_budget")?,
        },
    })
}

fn occurrence(v: &Value) -> Option<Occurrence> {
    let o = v.as_object()?;
    let (state, reason) = closure(o)?;
    Some(Occurrence {
        occurrence_id: text(o, "occurrence_id")?,
        scheduled_ms: int(o, "scheduled_ms")?,
        state,
        reason,
        closed_by: opt_word(o, "closed_by", &NODES)?,
        closed_ms: opt_int(o, "closed_ms")?,
        escalated: flag(o, "escalated")?,
    })
}

fn responsibility(v: &Value) -> Option<Responsibility> {
    let o = v.as_object()?;
    let slo = get(o, "slo")?.as_object()?;
    let occurrences = get(o, "occurrences")?.as_array()?;
    if occurrences.len() > MAX_OCCURRENCES {
        return None;
    }
    let owner = word(o, "owner_node", &NODES)?;
    let watchdog = word(o, "watchdog_node", &NODES)?;
    if owner == watchdog {
        return None;
    }
    Some(Responsibility {
        id: text(o, "id")?,
        owner,
        watchdog,
        first_epoch_ms: int(o, "first_epoch_ms")?,
        cadence_ms: int(o, "cadence_ms")?,
        window_ms: int(o, "window_ms")?,
        effect_class: word(o, "effect_class", &EFFECT_CLASSES)?,
        max_fault_duplicate_bound: int(o, "max_fault_duplicate_bound")?,
        takeover_allowed: flag(o, "takeover_allowed")?,
        slo: Slo {
            coverage_permille: int(slo, "coverage_permille")?,
            freshness_max_ms: int(slo, "freshness_max_ms")?,
            missed_run_budget: int(slo, "missed_run_budget")?,
        },
        params: params(get(o, "params")?)?,
        created_ms: int(o, "created_ms")?,
        revoked_ms: opt_int(o, "revoked_ms")?,
        report: report(get(o, "report")?)?,
        occurrences: occurrences
            .iter()
            .map(occurrence)
            .collect::<Option<Vec<_>>>()?,
    })
}

/// The section of the snapshot's `responsibilities` value (`None`: the key is absent).
#[must_use]
pub fn parse(v: Option<&Value>) -> Section {
    let Some(v) = v else {
        return Section::Unconfigured;
    };
    let Some(list) = v.as_array() else {
        return Section::Unreadable;
    };
    if list.len() > MAX_RESPONSIBILITIES {
        return Section::Unreadable;
    }
    list.iter()
        .map(responsibility)
        .collect::<Option<Vec<_>>>()
        .map_or(Section::Unreadable, Section::Ok)
}

fn param_json(p: &Param) -> Value {
    match p {
        Param::Text(t) => Value::from(t.as_str()),
        Param::Int(n) => Value::from(*n),
    }
}

/// One responsibility as the snapshot's JSON again (typed fields only).
#[must_use]
pub fn entry_json(r: &Responsibility) -> Value {
    let t = &r.report;
    json!({
        "id": r.id,
        "owner_node": r.owner,
        "watchdog_node": r.watchdog,
        "first_epoch_ms": r.first_epoch_ms,
        "cadence_ms": r.cadence_ms,
        "window_ms": r.window_ms,
        "effect_class": r.effect_class,
        "max_fault_duplicate_bound": r.max_fault_duplicate_bound,
        "takeover_allowed": r.takeover_allowed,
        "slo": {
            "coverage_permille": r.slo.coverage_permille,
            "freshness_max_ms": r.slo.freshness_max_ms,
            "missed_run_budget": r.slo.missed_run_budget,
        },
        "params": r.params.iter().map(|(k, p)| (k.clone(), param_json(p))).collect::<Map<_, _>>(),
        "created_ms": r.created_ms,
        "revoked_ms": r.revoked_ms,
        "report": {
            "expected": t.expected,
            "done": t.done,
            "skipped": t.skipped,
            "missed_and_reported": t.missed_and_reported,
            "pending_or_unknown": t.pending_or_unknown,
            "unclosed": t.unclosed,
            "coverage_permille": t.coverage_permille,
            "freshness_age_ms": t.freshness_age_ms,
            "missed_run_budget_remaining": t.missed_run_budget_remaining,
            "confirmed_deliveries": t.confirmed_deliveries,
            "duplicates": t.duplicates,
            "unknown_escalations": t.unknown_escalations,
            "targets_met": {
                "coverage": t.targets_met.coverage,
                "freshness": t.targets_met.freshness,
                "missed_run_budget": t.targets_met.missed_run_budget,
            },
        },
        "occurrences": r.occurrences.iter().map(|o| json!({
            "occurrence_id": o.occurrence_id,
            "scheduled_ms": o.scheduled_ms,
            "state": o.state,
            "reason": o.reason,
            "closed_by": o.closed_by,
            "closed_ms": o.closed_ms,
            "escalated": o.escalated,
        })).collect::<Vec<_>>(),
    })
}

/// The snapshot value of a section: `None` for [`Section::Unconfigured`] (the key stays out),
/// `null` for [`Section::Unreadable`].
#[must_use]
pub fn snapshot_value(s: &Section) -> Option<Value> {
    match s {
        Section::Unconfigured => None,
        Section::Unreadable => Some(Value::Null),
        Section::Ok(list) => Some(Value::Array(list.iter().map(entry_json).collect())),
    }
}

/// The API answer: `{"schema":"desk-v1","status":...,"responsibilities":[...]}`.
#[must_use]
pub fn to_json(s: &Section) -> Value {
    let list = match s {
        Section::Ok(list) => list.iter().map(entry_json).collect(),
        Section::Unconfigured | Section::Unreadable => Vec::new(),
    };
    json!({
        "schema": SCHEMA,
        "status": s.status(),
        "responsibilities": list,
    })
}

/// The parameters as `key value` text pairs for a page (unescaped; the page escapes them).
#[must_use]
pub fn param_rows(r: &Responsibility) -> Vec<(String, String)> {
    r.params
        .iter()
        .map(|(k, p)| {
            let v = match p {
                Param::Text(t) => t.clone(),
                Param::Int(n) => n.to_string(),
            };
            (k.clone(), v)
        })
        .collect()
}
