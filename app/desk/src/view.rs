//! The read models: what Core's `desk-v1` snapshot says, parsed into typed values. Pure: text in,
//! values out. Anything that is not `desk-v1`, or lacks a required part, is refused (never
//! guessed at); a field added later inside `desk-v1` is ignored and is not passed on.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

/// The only schema this reads.
pub const SCHEMA: &str = "desk-v1";

/// Most bytes of snapshot text that is parsed at all.
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

/// Why a snapshot was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    /// Not JSON, not an object, too large, or a required part is missing or of the wrong type.
    Corrupt(String),
    /// A well-formed document of a schema this Desk does not read.
    UnknownSchema(String),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Corrupt(m) => write!(f, "the snapshot is damaged: {m}"),
            Self::UnknownSchema(s) => write!(f, "the snapshot is schema `{s}`, not `{SCHEMA}`"),
        }
    }
}

/// One goal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Goal {
    /// Core's id.
    pub id: i64,
    /// What is wanted.
    pub title: String,
    /// Why.
    pub why: String,
    /// What done means, one line each.
    pub criteria: Vec<String>,
    /// The calls it may make.
    pub scope: Vec<String>,
    /// Data tier word.
    pub tier: String,
    /// `owner` or `auto-observe`.
    pub acceptance: String,
    /// Stopped after a cost violation.
    pub stopped: bool,
    /// All of its items ever.
    pub items_total: u64,
    /// Items by state word.
    pub items_by_state: BTreeMap<String, u64>,
}

/// One routine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routine {
    /// Core's id.
    pub id: i64,
    /// Its goal.
    pub goal: i64,
    /// Its title.
    pub title: String,
    /// Rhythm.
    pub every_ms: i64,
    /// Next slot.
    pub next_due_ms: i64,
    /// Failures that pause it.
    pub max_failures: u32,
    /// Failed items in a row.
    pub consecutive_failures: u32,
    /// `running`, `paused_failures`, `paused_owner` or `retired`.
    pub status: String,
}

/// One work item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Core's id.
    pub id: i64,
    /// Its goal.
    pub goal: i64,
    /// The routine that fired it.
    pub routine: Option<i64>,
    /// Its title.
    pub title: String,
    /// State word.
    pub state: String,
    /// Starts so far.
    pub attempts: u32,
    /// Its slot.
    pub due_ms: Option<i64>,
    /// Why it is blocked or failed.
    pub reason: Option<String>,
    /// Who accepted it.
    pub accepted_by: Option<String>,
}

/// One evidence row, verbatim (scrubbed and capped by Core).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRow {
    /// Core's row id.
    pub id: i64,
    /// The call or control act.
    pub call: String,
    /// Who asked.
    pub actor: String,
    /// What it printed or why it was refused.
    pub output: String,
    /// When.
    pub at_ms: i64,
    /// `intent`, `result`, `refusal` or `control`.
    pub kind: String,
    /// The band word.
    pub band: String,
    /// Allowed or denied.
    pub allowed: bool,
}

/// One owner notice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Core's row id.
    pub id: i64,
    /// The idempotent key: `rN-failing-<ms>` or `rN-recovered-<ms>`.
    pub key: String,
    /// The routine.
    pub routine: i64,
    /// Its title when said.
    pub routine_title: String,
    /// `failing` or `recovered`.
    pub state: String,
    /// When.
    pub at_ms: i64,
    /// When a sink took it.
    pub delivered_ms: Option<i64>,
    /// When the owner acknowledged it.
    pub acked_ms: Option<i64>,
}

/// Something that waits for the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeedsOwner {
    /// `accept`, `confirm` or `resume-goal`.
    pub kind: String,
    /// The item, if it is about one.
    pub item: Option<i64>,
    /// The goal.
    pub goal: Option<i64>,
    /// Its title.
    pub title: String,
    /// Criteria met.
    pub criteria_met: u64,
    /// Criteria in all.
    pub criteria_total: u64,
}

/// A diagnosis Core itself made (only if its owner enabled a model there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreDiagnosis {
    /// The failed item.
    pub item: i64,
    /// Outcome word.
    pub outcome: String,
    /// The verified answer.
    pub answer: Option<String>,
    /// Why refused.
    pub faults: Vec<String>,
    /// When.
    pub at_ms: i64,
}

/// The parsed snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// When Core wrote it.
    pub generated_at_ms: i64,
    /// Core's version.
    pub core_version: String,
    /// Core's store schema.
    pub store_schema: i64,
    /// The owner's stop switch.
    pub stop_switch: bool,
    /// Goals.
    pub goals: Vec<Goal>,
    /// Routines.
    pub routines: Vec<Routine>,
    /// The newest items per goal, newest first.
    pub items: Vec<Item>,
    /// Evidence rows by item id, oldest first.
    pub evidence: BTreeMap<i64, Vec<EvidenceRow>>,
    /// What waits for the owner.
    pub needs_owner: Vec<NeedsOwner>,
    /// Notices, oldest first.
    pub notices: Vec<Notice>,
    /// Core-side diagnoses.
    pub diagnoses: Vec<CoreDiagnosis>,
    /// The optional `responsibilities` key (ADR 0158).
    pub responsibilities: crate::responsibilities::Section,
}

fn bad<T>(what: &str) -> Result<T, SnapshotError> {
    Err(SnapshotError::Corrupt(what.to_owned()))
}

fn field<'a>(o: &'a Map<String, Value>, k: &str) -> Result<&'a Value, SnapshotError> {
    o.get(k)
        .ok_or_else(|| SnapshotError::Corrupt(format!("`{k}` is missing")))
}
fn int(o: &Map<String, Value>, k: &str) -> Result<i64, SnapshotError> {
    field(o, k)?
        .as_i64()
        .ok_or_else(|| SnapshotError::Corrupt(format!("`{k}` is not a whole number")))
}
fn uint(o: &Map<String, Value>, k: &str) -> Result<u64, SnapshotError> {
    field(o, k)?
        .as_u64()
        .ok_or_else(|| SnapshotError::Corrupt(format!("`{k}` is not a count")))
}
fn text(o: &Map<String, Value>, k: &str) -> Result<String, SnapshotError> {
    field(o, k)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| SnapshotError::Corrupt(format!("`{k}` is not text")))
}
fn flag(o: &Map<String, Value>, k: &str) -> Result<bool, SnapshotError> {
    field(o, k)?
        .as_bool()
        .ok_or_else(|| SnapshotError::Corrupt(format!("`{k}` is not true or false")))
}
fn opt_int(o: &Map<String, Value>, k: &str) -> Result<Option<i64>, SnapshotError> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| SnapshotError::Corrupt(format!("`{k}` is not a whole number"))),
    }
}
fn opt_text(o: &Map<String, Value>, k: &str) -> Result<Option<String>, SnapshotError> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => bad(&format!("`{k}` is not text")),
    }
}
fn list<'a>(o: &'a Map<String, Value>, k: &str) -> Result<&'a Vec<Value>, SnapshotError> {
    field(o, k)?
        .as_array()
        .ok_or_else(|| SnapshotError::Corrupt(format!("`{k}` is not a list")))
}
fn object(v: &Value) -> Result<&Map<String, Value>, SnapshotError> {
    v.as_object()
        .ok_or_else(|| SnapshotError::Corrupt("a list entry is not an object".into()))
}
fn strings(o: &Map<String, Value>, k: &str) -> Result<Vec<String>, SnapshotError> {
    list(o, k)?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| SnapshotError::Corrupt(format!("`{k}` holds a non-text entry")))
        })
        .collect()
}

/// Reads snapshot text.
///
/// # Errors
/// [`SnapshotError::Corrupt`] for text that is too large, not JSON, not an object or lacks a
/// required part; [`SnapshotError::UnknownSchema`] for another schema.
pub fn parse_snapshot(text_in: &str) -> Result<Snapshot, SnapshotError> {
    if text_in.len() > MAX_SNAPSHOT_BYTES {
        return bad("the file is too large to read");
    }
    let v: Value = serde_json::from_str(text_in)
        .map_err(|e| SnapshotError::Corrupt(format!("not JSON ({})", e.classify_name())))?;
    let Some(root) = v.as_object() else {
        return bad("not a JSON object");
    };
    match root.get("schema").and_then(Value::as_str) {
        Some(SCHEMA) => {}
        Some(other) => {
            return Err(SnapshotError::UnknownSchema(
                other.chars().take(40).collect(),
            ));
        }
        None => return bad("`schema` is missing"),
    }
    let core = object(field(root, "core")?)?;
    let mut s = Snapshot {
        generated_at_ms: int(root, "generated_at_ms")?,
        core_version: text(core, "version")?,
        store_schema: int(core, "store_schema")?,
        stop_switch: flag(root, "stop_switch")?,
        goals: Vec::new(),
        routines: Vec::new(),
        items: Vec::new(),
        evidence: BTreeMap::new(),
        needs_owner: Vec::new(),
        notices: Vec::new(),
        diagnoses: Vec::new(),
        responsibilities: crate::responsibilities::parse(root.get("responsibilities")),
    };
    for g in list(root, "goals")? {
        let g = object(g)?;
        let by = object(field(g, "items_by_state")?)?;
        s.goals.push(Goal {
            id: int(g, "id")?,
            title: text(g, "title")?,
            why: text(g, "why")?,
            criteria: list(g, "criteria")?
                .iter()
                .map(|c| text(object(c)?, "text"))
                .collect::<Result<_, _>>()?,
            scope: strings(g, "scope")?,
            tier: text(g, "tier")?,
            acceptance: text(g, "acceptance")?,
            stopped: flag(g, "stopped")?,
            items_total: uint(g, "items_total")?,
            items_by_state: by
                .keys()
                .map(|k| Ok((k.clone(), uint(by, k)?)))
                .collect::<Result<_, SnapshotError>>()?,
        });
    }
    for r in list(root, "routines")? {
        let r = object(r)?;
        s.routines.push(Routine {
            id: int(r, "id")?,
            goal: int(r, "goal")?,
            title: text(r, "title")?,
            every_ms: int(r, "every_ms")?,
            next_due_ms: int(r, "next_due_ms")?,
            max_failures: u32::try_from(uint(r, "max_failures")?)
                .map_err(|_| SnapshotError::Corrupt("`max_failures` is too large".into()))?,
            consecutive_failures: u32::try_from(uint(r, "consecutive_failures")?).map_err(
                |_| SnapshotError::Corrupt("`consecutive_failures` is too large".into()),
            )?,
            status: text(r, "status")?,
        });
    }
    for i in list(root, "items")? {
        let i = object(i)?;
        s.items.push(Item {
            id: int(i, "id")?,
            goal: int(i, "goal")?,
            routine: opt_int(i, "routine")?,
            title: text(i, "title")?,
            state: text(i, "state")?,
            attempts: u32::try_from(uint(i, "attempts")?)
                .map_err(|_| SnapshotError::Corrupt("`attempts` is too large".into()))?,
            due_ms: opt_int(i, "due_ms")?,
            reason: opt_text(i, "reason")?,
            accepted_by: opt_text(i, "accepted_by")?,
        });
    }
    let ev = object(field(root, "evidence")?)?;
    for (k, rows) in ev {
        let id: i64 = k
            .parse()
            .map_err(|_| SnapshotError::Corrupt("an evidence key is not an item id".into()))?;
        let rows = rows
            .as_array()
            .ok_or_else(|| SnapshotError::Corrupt("an evidence entry is not a list".into()))?;
        let mut out = Vec::new();
        for r in rows {
            let r = object(r)?;
            out.push(EvidenceRow {
                id: int(r, "id")?,
                call: text(r, "call")?,
                actor: text(r, "actor")?,
                output: text(r, "output")?,
                at_ms: int(r, "at_ms")?,
                kind: text(r, "kind")?,
                band: text(r, "band")?,
                allowed: flag(r, "allowed")?,
            });
        }
        s.evidence.insert(id, out);
    }
    for n in list(root, "needs_owner")? {
        let n = object(n)?;
        s.needs_owner.push(NeedsOwner {
            kind: text(n, "kind")?,
            item: opt_int(n, "item")?,
            goal: opt_int(n, "goal")?,
            title: opt_text(n, "title")?.unwrap_or_default(),
            criteria_met: n.get("criteria_met").and_then(Value::as_u64).unwrap_or(0),
            criteria_total: n.get("criteria_total").and_then(Value::as_u64).unwrap_or(0),
        });
    }
    for n in list(root, "notices")? {
        let n = object(n)?;
        s.notices.push(Notice {
            id: int(n, "id")?,
            key: text(n, "key")?,
            routine: int(n, "routine")?,
            routine_title: text(n, "routine_title")?,
            state: text(n, "state")?,
            at_ms: int(n, "at_ms")?,
            delivered_ms: opt_int(n, "delivered_ms")?,
            acked_ms: opt_int(n, "acked_ms")?,
        });
    }
    for d in list(root, "diagnoses")? {
        let d = object(d)?;
        s.diagnoses.push(CoreDiagnosis {
            item: int(d, "item")?,
            outcome: text(d, "outcome")?,
            answer: opt_text(d, "answer")?,
            faults: strings(d, "faults")?,
            at_ms: int(d, "at_ms")?,
        });
    }
    Ok(s)
}

trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}
impl ClassifyName for serde_json::Error {
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "unreadable",
            serde_json::error::Category::Syntax => "syntax",
            serde_json::error::Category::Data => "data",
            serde_json::error::Category::Eof => "ends early",
        }
    }
}

impl Snapshot {
    /// The snapshot as JSON again, built from the typed values only (so nothing unknown passes
    /// through). Parsing this gives back the same snapshot.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let evidence: Map<String, Value> = self
            .evidence
            .iter()
            .map(|(k, rows)| {
                (
                    k.to_string(),
                    Value::Array(
                        rows.iter()
                            .map(|r| {
                                json!({
                                    "id": r.id, "call": r.call, "actor": r.actor,
                                    "output": r.output, "at_ms": r.at_ms, "kind": r.kind,
                                    "band": r.band, "allowed": r.allowed,
                                })
                            })
                            .collect(),
                    ),
                )
            })
            .collect();
        let mut doc = json!({
            "schema": SCHEMA,
            "generated_at_ms": self.generated_at_ms,
            "core": {"version": self.core_version, "store_schema": self.store_schema},
            "stop_switch": self.stop_switch,
            "goals": self.goals.iter().map(|g| json!({
                "id": g.id, "title": g.title, "why": g.why,
                "criteria": g.criteria.iter().map(|c| json!({"text": c})).collect::<Vec<_>>(),
                "scope": g.scope, "tier": g.tier, "acceptance": g.acceptance,
                "stopped": g.stopped, "items_total": g.items_total,
                "items_by_state": g.items_by_state,
            })).collect::<Vec<_>>(),
            "routines": self.routines.iter().map(|r| json!({
                "id": r.id, "goal": r.goal, "title": r.title, "every_ms": r.every_ms,
                "next_due_ms": r.next_due_ms, "max_failures": r.max_failures,
                "consecutive_failures": r.consecutive_failures, "status": r.status,
            })).collect::<Vec<_>>(),
            "items": self.items.iter().map(|i| json!({
                "id": i.id, "goal": i.goal, "routine": i.routine, "title": i.title,
                "state": i.state, "attempts": i.attempts, "due_ms": i.due_ms,
                "reason": i.reason, "accepted_by": i.accepted_by,
            })).collect::<Vec<_>>(),
            "evidence": evidence,
            "needs_owner": self.needs_owner.iter().map(|n| json!({
                "kind": n.kind, "item": n.item, "goal": n.goal, "title": n.title,
                "criteria_met": n.criteria_met, "criteria_total": n.criteria_total,
            })).collect::<Vec<_>>(),
            "notices": self.notices.iter().map(|n| json!({
                "id": n.id, "key": n.key, "routine": n.routine,
                "routine_title": n.routine_title, "state": n.state, "at_ms": n.at_ms,
                "delivered_ms": n.delivered_ms, "acked_ms": n.acked_ms,
            })).collect::<Vec<_>>(),
            "diagnoses": self.diagnoses.iter().map(|d| json!({
                "item": d.item, "outcome": d.outcome, "answer": d.answer,
                "faults": d.faults, "at_ms": d.at_ms,
            })).collect::<Vec<_>>(),
        });
        if let (Some(value), Some(root)) = (
            crate::responsibilities::snapshot_value(&self.responsibilities),
            doc.as_object_mut(),
        ) {
            root.insert("responsibilities".to_owned(), value);
        }
        doc
    }
}
