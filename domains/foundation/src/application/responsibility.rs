//! Responsibilities (ADR 0158): the Core service over the pure contract of
//! `domain::responsibility` and the two step-13 tables.
//!
//! Adding and revoking are owner decisions: each needs an [`OwnerProof`] and writes one evidence
//! row in the same transaction as its store change. A node's record goes through shape checks,
//! the schedule, revocation and (for a closure) the pure `may_close`, all inside the write
//! transaction; the database's guards are a second wall under each check, never the only one.
//! [`Core::reconcile_responsibilities`] only PLANS: it appends detections, closures, escalations
//! and notes, never calls a capability, never attempts an effect and never writes evidence, and
//! nothing in `run-due` or `serve` calls it yet. Times are Core's clock in milliseconds; the
//! contract's whole seconds are derived from them.

use std::collections::{BTreeMap, BTreeSet};

use endora_kernel::{AppError, DomainError, RepositoryError, Reversibility};
use serde_json::Value;

use super::core::{Core, inputs_hash};
use super::owner::OwnerProof;
use crate::domain::responsibility::View as LogView;
use crate::domain::responsibility::{
    AuditWorld, Clock, CloseEvidence, ClosureState, DurableLog, ESCALATION_REASONS, EffectClass,
    LogPair, LogRecord, MAX_OCCURRENCES, Node, OCCURRENCE_EPOCH_LIMIT, Observations, Raw, Reason,
    RecordKind, Refusal, Responsibility, ResponsibilityId, Settings, SloLine, ToRaw,
    audit_evidence, may_close, occurrences_between, reconcile, slo_report,
};
use crate::domain::{Evidence, Kind};
use crate::infrastructure::{
    LogEntry, NewLogRow, StoredResponsibility, responsibility_params_json,
};

type Res<T> = Result<T, AppError>;

/// The `AppError::Conflict` code when an id is already taken (responsibilities are never replaced).
pub const RESPONSIBILITY_EXISTS: &str = "responsibility-exists";
/// The `AppError::Conflict` code when a revoked responsibility is revoked again.
pub const RESPONSIBILITY_REVOKED: &str = "responsibility-revoked";
/// The most occurrences a report lists (newest first).
pub const REPORT_MAX_OCCURRENCES: usize = 1_000;
/// Occurrences one reconcile call may plan for one responsibility; the rest wait for the next call.
pub const RECONCILE_BATCH: usize = 1_000;
/// How old the owner node's last heartbeat may be for the owner to count as observed
/// (#272 section 5 scenario clock: heartbeat timeout 240 s).
pub const OWNER_HEARTBEAT_TIMEOUT_MS: i64 = 240_000;

/// The detail keys a record may carry (every other engine field has its own column).
pub(super) const DETAIL_KEYS: [&str; 18] = [
    "channel",
    "deadline",
    "effect_kind",
    "from",
    "n",
    "n_window",
    "new_keys",
    "no",
    "note",
    "owner_log_certain",
    "peer",
    "reconciled",
    "result",
    "scope",
    "status",
    "takeover",
    "target",
    "to",
];
/// The most bytes of a record's detail and of a responsibility's parameters (the store's CHECK).
const MAX_JSON_BYTES: usize = 2_048;
/// The most characters of a dedupe key (the store's CHECK).
const MAX_DEDUPE_KEY: usize = 128;

/// One record a node appends about an occurrence (or, for node-level kinds, about itself).
#[derive(Debug, Clone, PartialEq)]
pub struct OccurrenceEvent {
    /// The responsibility; `None` only for `heartbeat`, `coverage_note` and `downtime_gap`.
    pub responsibility: Option<ResponsibilityId>,
    /// The occurrence's slot in whole seconds; given exactly when `responsibility` is.
    pub scheduled_epoch_s: Option<i64>,
    /// What it records.
    pub kind: RecordKind,
    /// The closure state; only for `occurrence_closed`.
    pub state: Option<ClosureState>,
    /// The reason word, where the kind has one.
    pub reason: Option<Reason>,
    /// The effect's dedupe key (1 to 128 characters).
    pub dedupe_key: Option<String>,
    /// The fence token (from 1).
    pub fence_token: Option<i64>,
    /// The other engine fields: only the closed list of detail keys, no floats.
    pub detail: BTreeMap<String, Value>,
}

/// One occurrence as the log shows it (merged over both nodes by strongest evidence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OccurrenceStatus {
    /// `id@seconds`.
    pub occurrence_id: String,
    /// Its slot in milliseconds.
    pub scheduled_ms: i64,
    /// The strongest closure's state; `None`: no closure yet.
    pub state: Option<ClosureState>,
    /// That closure's reason.
    pub reason: Option<Reason>,
    /// The node that wrote it.
    pub closed_by: Option<Node>,
    /// When it was written (milliseconds).
    pub closed_ms: Option<i64>,
    /// Whether any escalation names the occurrence.
    pub escalated: bool,
}

/// A responsibility, its SLO report and its newest occurrences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponsibilityReport {
    /// The stored responsibility.
    pub responsibility: StoredResponsibility,
    /// Its line of the 7b.1 `slo_report` at the report's time.
    pub slo: SloLine,
    /// Expected occurrences (past their window) with no closure.
    pub unclosed: u64,
    /// The newest occurrences, newest first.
    pub occurrences: Vec<OccurrenceStatus>,
}

/// What one reconcile call appended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReconcileSummary {
    /// Responsibilities looked at.
    pub responsibilities: u32,
    /// Log rows written.
    pub appended: u32,
    /// `occurrence_closed` rows among them.
    pub closed: u32,
    /// `escalation` rows among them.
    pub escalated: u32,
}

fn bad(message: &str) -> AppError {
    AppError::BadRequest {
        message: message.to_owned(),
    }
}

pub(super) fn corrupt(message: String) -> AppError {
    AppError::Repository(RepositoryError::Corrupt(message))
}

pub(super) fn refused(r: Refusal) -> AppError {
    AppError::Domain(r.into())
}

/// Whole seconds from milliseconds, rounded up (a revocation at 1.5 s ends the slot at 2 s).
pub(super) const fn ceil_s(ms: i64) -> i64 {
    ms.div_euclid(1000) + if ms.rem_euclid(1000) == 0 { 0 } else { 1 }
}

fn json_to_raw(v: &Value) -> Option<Raw> {
    Some(match v {
        Value::Null => Raw::Null,
        Value::Bool(b) => Raw::Bool(*b),
        Value::Number(n) => Raw::Int(n.as_i64()?),
        Value::String(s) => Raw::text(s),
        Value::Array(items) => Raw::List(items.iter().map(json_to_raw).collect::<Option<_>>()?),
        Value::Object(pairs) => Raw::Map(
            pairs
                .iter()
                .map(|(k, v)| Some((k.clone(), json_to_raw(v)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

pub(super) fn raw_to_json(r: &Raw) -> Option<Value> {
    Some(match r {
        Raw::Null => Value::Null,
        Raw::Bool(b) => Value::Bool(*b),
        Raw::Int(i) => Value::from(*i),
        Raw::Text(_) => Value::String(r.as_text()?),
        Raw::List(items) => Value::Array(items.iter().map(raw_to_json).collect::<Option<_>>()?),
        Raw::Map(pairs) => Value::Object(
            pairs
                .iter()
                .map(|(k, v)| Some((k.clone(), raw_to_json(v)?)))
                .collect::<Option<_>>()?,
        ),
        Raw::BigInt(_) | Raw::Float(_) => return None,
    })
}

/// The engine fields of one stored row: the columns under their engine names (`occ`, `rid`,
/// `key`, `token`, `state`, `reason`) and the detail object's keys.
#[allow(clippy::too_many_arguments)]
fn engine_fields(
    occurrence: Option<&str>,
    responsibility: Option<&str>,
    key: Option<&str>,
    token: Option<i64>,
    state: Option<ClosureState>,
    reason: Option<Reason>,
    detail: &str,
) -> Option<Vec<(String, Raw)>> {
    let mut f: Vec<(String, Raw)> = Vec::new();
    if let Some(o) = occurrence {
        f.push(("occ".into(), Raw::text(o)));
    }
    if let Some(r) = responsibility {
        f.push(("rid".into(), Raw::text(r)));
    }
    if let Some(k) = key {
        f.push(("key".into(), Raw::text(k)));
    }
    if let Some(t) = token {
        f.push(("token".into(), Raw::Int(t)));
    }
    if let Some(s) = state {
        f.push(("state".into(), Raw::text(s.name())));
    }
    if let Some(r) = reason {
        f.push(("reason".into(), Raw::text(r.name())));
    }
    let parsed: Value = serde_json::from_str(detail).ok()?;
    for (k, v) in parsed.as_object()? {
        f.push((k.clone(), json_to_raw(v)?));
    }
    Some(f)
}

fn entry_fields(e: &LogEntry) -> Res<Vec<(String, Raw)>> {
    engine_fields(
        e.occurrence_id.as_deref(),
        e.responsibility.as_deref(),
        e.dedupe_key.as_deref(),
        e.fence_token,
        e.state,
        e.reason,
        &e.detail,
    )
    .ok_or_else(|| {
        corrupt(format!(
            "responsibility log row {}: unreadable detail",
            e.seq
        ))
    })
}

/// Both nodes' logs, as the pure rules read them, from stored rows (each node's rows in time
/// order, through the log's own append checks).
pub(super) fn log_pair(rows: &[LogEntry]) -> Res<LogPair> {
    let mut pair = LogPair {
        primary: DurableLog::of(Node::Primary),
        watchdog: DurableLog::of(Node::Watchdog),
    };
    let mut sorted: Vec<&LogEntry> = rows.iter().collect();
    sorted.sort_by_key(|e| (e.at_ms, e.seq));
    for e in sorted {
        let log = match e.node {
            Node::Primary => &mut pair.primary,
            Node::Watchdog => &mut pair.watchdog,
        };
        log.append(
            &Raw::Int(e.at_ms.div_euclid(1000)),
            &Raw::text(e.kind.name()),
            &Raw::Map(entry_fields(e)?),
        )
        .map_err(|r| {
            corrupt(format!(
                "responsibility log row {} cannot be read back: {}",
                e.seq,
                r.code()
            ))
        })?;
    }
    Ok(pair)
}

/// Whether `reason` fits a record of `kind` (and, for a closure, its `state`): the certified
/// closed lists, checked before the database checks them again.
fn reason_fits(kind: RecordKind, state: Option<ClosureState>, reason: Option<Reason>) -> bool {
    match kind {
        RecordKind::OccurrenceClosed => {
            matches!((state, reason), (Some(s), Some(r)) if r.closure_state() == Some(s))
        }
        RecordKind::Escalation => reason.is_some_and(|r| ESCALATION_REASONS.contains(&r)),
        RecordKind::SourceCheck => reason
            .is_none_or(|r| matches!(r, Reason::Unreachable | Reason::SchemaDrift | Reason::Stale)),
        RecordKind::RepairRequested => reason == Some(Reason::SchemaDrift),
        RecordKind::EffectRejected => reason == Some(Reason::StaleToken),
        _ => reason.is_none(),
    }
}

fn detail_text(detail: &BTreeMap<String, Value>) -> Res<String> {
    for (k, v) in detail {
        if !DETAIL_KEYS.contains(&k.as_str()) {
            return Err(bad("detail holds a key a record may not carry"));
        }
        if json_to_raw(v).is_none() {
            return Err(bad(
                "detail holds a value a record may not carry (a fraction or a number past 64 bits)",
            ));
        }
    }
    let text = serde_json::to_string(detail).map_err(|e| bad(&e.to_string()))?;
    if text.len() > MAX_JSON_BYTES {
        return Err(bad("detail is longer than 2048 bytes"));
    }
    Ok(text)
}

/// The shape checks of a node's record, before any transaction.
fn check_shape(event: &OccurrenceEvent) -> Res<()> {
    if event.kind.is_node_level() != event.responsibility.is_none() {
        return Err(bad(
            "a node-level record names no responsibility, and every other record names one",
        ));
    }
    if event.scheduled_epoch_s.is_some() != event.responsibility.is_some() {
        return Err(bad(
            "a scheduled time comes with a responsibility, and only then",
        ));
    }
    if event.state.is_some() != (event.kind == RecordKind::OccurrenceClosed) {
        return Err(bad(
            "a closure state comes with occurrence_closed, and only then",
        ));
    }
    if !reason_fits(event.kind, event.state, event.reason) {
        return Err(bad("this reason does not fit this kind of record"));
    }
    if event
        .dedupe_key
        .as_ref()
        .is_some_and(|k| !(1..=MAX_DEDUPE_KEY).contains(&k.chars().count()))
    {
        return Err(bad("a dedupe key has 1 to 128 characters"));
    }
    if event.fence_token.is_some_and(|t| t < 1) {
        return Err(bad("a fence token counts from 1"));
    }
    Ok(())
}

/// A planned record as a row the watchdog appends at `now_ms`, or a refusal when the plan holds
/// anything a reconcile may not write.
fn plan_row(stored: &StoredResponsibility, rec: &LogRecord, now_ms: i64) -> Res<NewLogRow> {
    let id = stored.record.id.as_str();
    let refuse = || refused(Refusal::new("plan_kind"));
    let allowed = match rec.kind {
        RecordKind::MissedDetected
        | RecordKind::Escalation
        | RecordKind::CoverageNote
        | RecordKind::ReconcileNote => true,
        RecordKind::OccurrenceClosed => matches!(
            (
                ClosureState::from_raw(rec.get("state")),
                rec.text("reason").as_deref()
            ),
            (
                Some(ClosureState::MissedAndReported | ClosureState::PendingOrUnknown),
                _
            ) | (Some(ClosureState::SkippedWithReason), Some("revoked"))
        ),
        _ => false,
    };
    if !allowed {
        return Err(refuse());
    }
    let mut row = NewLogRow {
        node: stored.record.watchdog,
        responsibility: None,
        occurrence_id: None,
        scheduled_ms: None,
        kind: rec.kind,
        state: None,
        reason: None,
        dedupe_key: None,
        fence_token: None,
        detail: String::new(),
        at_ms: now_ms,
    };
    let mut detail = serde_json::Map::new();
    for (k, v) in &rec.fields {
        match k.as_str() {
            "occ" => {
                let occ = v.as_text().ok_or_else(refuse)?;
                let (rid, secs) = occ.rsplit_once('@').ok_or_else(refuse)?;
                let secs: i64 = secs.parse().map_err(|_| refuse())?;
                if rid != id {
                    return Err(refuse());
                }
                row.scheduled_ms = Some(secs.checked_mul(1000).ok_or_else(refuse)?);
                row.occurrence_id = Some(occ);
                row.responsibility = Some(id.to_owned());
            }
            "rid" => {
                if v.as_text().as_deref() != Some(id) {
                    return Err(refuse());
                }
            }
            "state" => row.state = Some(ClosureState::from_raw(v).ok_or_else(refuse)?),
            "reason" => {
                row.reason = Some(
                    v.as_text()
                        .and_then(|t| Reason::from_name(&t))
                        .ok_or_else(refuse)?,
                );
            }
            "key" => row.dedupe_key = Some(v.as_text().ok_or_else(refuse)?),
            "token" => row.fence_token = Some(v.as_int().ok_or_else(refuse)?),
            other if DETAIL_KEYS.contains(&other) => {
                detail.insert(other.to_owned(), raw_to_json(v).ok_or_else(refuse)?);
            }
            _ => return Err(refuse()),
        }
    }
    if rec.kind.is_node_level() != row.responsibility.is_none() {
        return Err(refuse());
    }
    row.detail = Value::Object(detail).to_string();
    Ok(row)
}

/// The plan of one responsibility at `now_ms` (the pure part of a reconcile transaction).
pub(super) fn plan(
    stored: &StoredResponsibility,
    rows: &[LogEntry],
    owner_last_heartbeat_ms: Option<i64>,
    now_ms: i64,
) -> Res<Vec<NewLogRow>> {
    let r = &stored.record;
    let first_ms = r.first_epoch_utc.saturating_mul(1000);
    let cadence_ms = r.cadence_s.saturating_mul(1000).max(1000);
    let open = |ms: i64| ms <= now_ms && stored.revoked_ms.is_none_or(|rv| ms < rv);
    let closed: BTreeSet<i64> = rows
        .iter()
        .filter(|e| e.kind == RecordKind::OccurrenceClosed)
        .filter_map(|e| e.scheduled_ms)
        .collect();
    // From the earliest slot with no closure, at most RECONCILE_BATCH slots, never past now or
    // at or after revocation.
    let mut slot_ms = first_ms;
    while open(slot_ms) && closed.contains(&slot_ms) {
        slot_ms = slot_ms.saturating_add(cadence_ms);
    }
    let mut slots = Vec::new();
    while slots.len() < RECONCILE_BATCH && open(slot_ms) {
        slots.push(slot_ms.div_euclid(1000));
        slot_ms = slot_ms.saturating_add(cadence_ms);
    }
    if slots.is_empty() {
        return Ok(Vec::new());
    }
    let logs = log_pair(rows)?;
    let observations = Observations {
        owner_heartbeat_fresh: owner_last_heartbeat_ms
            .is_some_and(|at| at >= now_ms.saturating_sub(OWNER_HEARTBEAT_TIMEOUT_MS)),
        revoked_at: stored.revoked_ms.map(ceil_s),
        settings: Settings::default(),
    };
    // No executor exists in this slice, so a takeover can never run, whatever the record says.
    let mut record = r.clone();
    record.takeover_allowed = false;
    // The pure rules count whole seconds and see a revocation at `ceil_s(revoked_ms)`. A reconcile
    // in the same second as a sub-second revocation floors to a second before that, so lift it
    // to the revocation second: a revocation is in force the moment it is stamped. The rows
    // still carry the real `now_ms` (see `plan_row`).
    let now_s = match stored.revoked_ms {
        Some(rv) if now_ms >= rv => now_ms.div_euclid(1000).max(ceil_s(rv)),
        _ => now_ms.div_euclid(1000),
    };
    let planned = reconcile(&record, &logs, now_s, &slots, &observations).map_err(refused)?;
    planned
        .iter()
        .map(|rec| plan_row(stored, rec, now_ms))
        .collect()
}

/// The report of one stored responsibility at `now_ms`, listing at most `max_occurrences`
/// occurrences (newest first). The SLO report covers at most the newest `MAX_OCCURRENCES` slots
/// of the schedule (the pure rules' bound).
pub(super) fn report_of(
    stored: &StoredResponsibility,
    rows: &[LogEntry],
    now_ms: i64,
    max_occurrences: usize,
) -> Res<ResponsibilityReport> {
    let r = &stored.record;
    let id = r.id.as_str().to_owned();
    let now_s = now_ms.div_euclid(1000).max(0);
    let span = i64::try_from(MAX_OCCURRENCES).unwrap_or(i64::MAX) - 1;
    let start = if now_s <= r.first_epoch_utc || r.cadence_s < 1 {
        now_s
    } else {
        let k = (now_s - r.first_epoch_utc) / r.cadence_s;
        r.first_epoch_utc + (k - span).max(0) * r.cadence_s
    };
    let world = AuditWorld {
        clock: Clock {
            start,
            end: now_s,
            tick_s: 1,
            hb_s: 1,
            hb_timeout_s: 1,
        },
        responsibilities: vec![r.clone()],
        logs: log_pair(rows)?,
        targets: BTreeMap::new(),
        deliveries: Vec::new(),
        effects_truth: BTreeMap::new(),
        source_truth: BTreeMap::new(),
        revoked: stored
            .revoked_ms
            .map(|ms| (id.clone(), ceil_s(ms)))
            .into_iter()
            .collect(),
        alive_ticks: Vec::new(),
        model_calls: 0,
    };
    let evidence = audit_evidence(&world).map_err(refused)?;
    let slo = slo_report(&world)
        .map_err(refused)?
        .lines
        .remove(&id)
        .ok_or_else(|| corrupt(format!("responsibility {id}: no SLO line")))?;
    let view = LogView::fold(
        &[world.logs.primary.records(), world.logs.watchdog.records()],
        None,
    );
    let unclosed = evidence
        .expected_occurrences
        .iter()
        .filter(|o| {
            evidence
                .occurrences
                .get(*o)
                .is_some_and(|a| a.state == "open")
        })
        .count();
    let mut listed: Vec<(&String, _)> = evidence.occurrences.iter().collect();
    listed.sort_by_key(|(_, a)| std::cmp::Reverse(a.scheduled));
    listed.truncate(max_occurrences);
    let occurrences = listed
        .into_iter()
        .map(|(occ, a)| {
            let state = ClosureState::from_name(&a.state);
            let reason = Reason::from_name(&a.reason);
            let closed_by = Node::from_name(&a.closed_by);
            let closed_ms = a.closed_t.map(|t| {
                rows.iter()
                    .filter(|e| {
                        e.kind == RecordKind::OccurrenceClosed
                            && e.occurrence_id.as_deref() == Some(occ.as_str())
                            && Some(e.node) == closed_by
                            && e.state == state
                            && e.reason == reason
                            && e.at_ms.div_euclid(1000) == t
                    })
                    .max_by_key(|e| (e.at_ms, e.seq))
                    .map_or(t.saturating_mul(1000), |e| e.at_ms)
            });
            OccurrenceStatus {
                occurrence_id: occ.clone(),
                scheduled_ms: a.scheduled.saturating_mul(1000),
                state,
                reason,
                closed_by,
                closed_ms,
                escalated: view.get(occ).is_some_and(|v| v.escalated),
            }
        })
        .collect();
    Ok(ResponsibilityReport {
        responsibility: stored.clone(),
        slo,
        unclosed: u64::try_from(unclosed).unwrap_or(u64::MAX),
        occurrences,
    })
}

impl Core {
    fn owner_note(&self, call: &str, proof: &OwnerProof, output: &str, now: i64) -> Evidence {
        let actor = proof.actor();
        Evidence {
            id: 0,
            item: None,
            call: call.to_owned(),
            actor: actor.name(),
            actor_kind: actor.kind(),
            band: Reversibility::Observe,
            allowed: true,
            kind: Kind::Control,
            intent_id: None,
            inputs_hash: inputs_hash(call, output),
            output: output.to_owned(),
            at_ms: now,
            cost_micros: 0,
            profile: None,
        }
    }

    /// Adds a responsibility (owner only). The record is validated again by the 7b.1 rules and
    /// is added active; the row and its evidence row are one transaction.
    ///
    /// ```compile_fail
    /// // An actor of any kind is not an OwnerProof: this does not compile.
    /// use endora_foundation::{application::Core, domain::{Actor, responsibility::Responsibility}};
    /// fn spoof(core: &Core, r: Responsibility) {
    ///     let me = Actor::capability("agent").unwrap();
    ///     let _ = core.add_responsibility(&me, r);
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// // Nor can an OwnerProof be built by hand (its field is private).
    /// use endora_foundation::{application::{Core, OwnerProof}, domain::responsibility::Responsibility};
    /// fn forge(core: &Core, r: Responsibility) {
    ///     let proof = OwnerProof {};
    ///     let _ = core.add_responsibility(&proof, r);
    /// }
    /// ```
    ///
    /// # Errors
    /// [`AppError::BadRequest`] `responsibility refused: CODE` for a record the rules refuse
    /// (nothing written); [`AppError::Conflict`] [`RESPONSIBILITY_EXISTS`] for a taken id;
    /// [`AppError::Repository`].
    pub fn add_responsibility(
        &self,
        proof: &OwnerProof,
        r: Responsibility,
    ) -> Res<ResponsibilityId> {
        let refuse = |code: &str| AppError::BadRequest {
            message: format!("responsibility refused: {code}"),
        };
        let r = Responsibility::validate(&r.to_raw()).map_err(|e| refuse(e.code()))?;
        if r.revoked {
            return Err(refuse(
                "bad_responsibility:revoked (a responsibility is added active and revoked later)",
            ));
        }
        if r.effect_class == EffectClass::Fenced && r.takeover_allowed {
            // The store refuses it too (`fenced_no_takeover`); this gives the typed code first.
            return Err(refuse(
                "bad_responsibility:takeover_allowed (a fenced responsibility never allows takeover)",
            ));
        }
        if r.slo.freshness_max_s.checked_mul(1000).is_none() {
            return Err(refuse("bad_responsibility:slo_target"));
        }
        if responsibility_params_json(&r.params).len() > MAX_JSON_BYTES {
            return Err(refuse("bad_responsibility:params"));
        }
        let now = self.now_ms();
        let output = format!(
            "responsibility {} added ({}, every {} s, window {} s)",
            r.id.as_str(),
            r.effect_class.name(),
            r.cadence_s,
            r.window_s
        );
        let note = self.owner_note("core.add_responsibility", proof, &output, now);
        match self.store().insert_responsibility(&r, now, &note) {
            Ok(()) => Ok(r.id),
            Err(RepositoryError::Backend(m))
                if m.contains("responsibilities are never replaced") =>
            {
                Err(AppError::Conflict {
                    code: RESPONSIBILITY_EXISTS,
                    message: format!(
                        "responsibility {} already exists (responsibilities are never replaced)",
                        r.id.as_str()
                    ),
                })
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Revokes a responsibility (owner only), in one action: from now on no intent or attempt
    /// may be recorded for it and no later occurrence exists. Returns the revocation time.
    ///
    /// ```compile_fail
    /// // An actor of any kind is not an OwnerProof: this does not compile.
    /// use endora_foundation::{application::Core, domain::{Actor, responsibility::ResponsibilityId}};
    /// fn spoof(core: &Core, id: &ResponsibilityId) {
    ///     let me = Actor::capability("agent").unwrap();
    ///     let _ = core.revoke_responsibility(&me, id);
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// // Nor can an OwnerProof be built by hand (its field is private).
    /// use endora_foundation::{application::{Core, OwnerProof}, domain::responsibility::ResponsibilityId};
    /// fn forge(core: &Core, id: &ResponsibilityId) {
    ///     let proof = OwnerProof {};
    ///     let _ = core.revoke_responsibility(&proof, id);
    /// }
    /// ```
    ///
    /// # Errors
    /// [`AppError::NotFound`] for an unknown id; [`AppError::Conflict`]
    /// [`RESPONSIBILITY_REVOKED`] when it is already revoked (nothing written);
    /// [`AppError::Repository`].
    pub fn revoke_responsibility(&self, proof: &OwnerProof, id: &ResponsibilityId) -> Res<i64> {
        if self.store().responsibility(id.as_str())?.is_none() {
            return Err(AppError::NotFound {
                entity: "responsibility",
            });
        }
        let now = self.now_ms();
        let output = format!("responsibility {} revoked", id.as_str());
        let note = self.owner_note("core.revoke_responsibility", proof, &output, now);
        match self
            .store()
            .revoke_responsibility(id.as_str(), now, &note)?
        {
            Some(at) => Err(AppError::Conflict {
                code: RESPONSIBILITY_REVOKED,
                message: format!(
                    "responsibility {} was already revoked at {at} ms",
                    id.as_str()
                ),
            }),
            None => Ok(now),
        }
    }

    /// Appends one record a node writes (the node runtime's append; nothing outside tests calls
    /// it in this slice). `at_ms` is Core's clock, never the caller's. A refusal writes nothing.
    ///
    /// # Errors
    /// [`AppError::BadRequest`] for a record of the wrong shape, off the schedule, at or after
    /// revocation, or an intent or attempt after revocation; [`AppError::NotFound`] for an
    /// unknown responsibility; [`AppError::Domain`] (`InvalidTransition`) when `may_close`
    /// refuses a closure; [`AppError::Repository`].
    pub fn record_occurrence_event(&self, node: Node, event: OccurrenceEvent) -> Res<i64> {
        check_shape(&event)?;
        let detail = detail_text(&event.detail)?;
        let now = self.now_ms();
        let occurrence = match (&event.responsibility, event.scheduled_epoch_s) {
            (Some(id), Some(secs)) => {
                if !(0..OCCURRENCE_EPOCH_LIMIT).contains(&secs) {
                    return Err(bad("not an occurrence of this responsibility"));
                }
                Some((id.clone(), secs))
            }
            _ => None,
        };
        let row = NewLogRow {
            node,
            responsibility: occurrence.as_ref().map(|(id, _)| id.as_str().to_owned()),
            occurrence_id: occurrence
                .as_ref()
                .map(|(id, secs)| format!("{}@{secs}", id.as_str())),
            scheduled_ms: occurrence.as_ref().map(|(_, secs)| secs * 1000),
            kind: event.kind,
            state: event.state,
            reason: event.reason,
            dedupe_key: event.dedupe_key.clone(),
            fence_token: event.fence_token,
            detail,
            at_ms: now,
        };
        // The record must be one the pure log accepts (field names, nesting, closure fields).
        let fields = engine_fields(
            row.occurrence_id.as_deref(),
            row.responsibility.as_deref(),
            row.dedupe_key.as_deref(),
            row.fence_token,
            row.state,
            row.reason,
            &row.detail,
        )
        .ok_or_else(|| bad("detail holds a value a record may not carry"))?;
        DurableLog::of(node)
            .append(
                &Raw::Int(now.div_euclid(1000)),
                &Raw::text(event.kind.name()),
                &Raw::Map(fields),
            )
            .map_err(|r| bad(&format!("not a record the log accepts: {}", r.code())))?;
        let Some((id, secs)) = occurrence else {
            return Ok(self.store().append_node_row(&row)?);
        };
        let scheduled_ms = secs * 1000;
        let occ = format!("{}@{secs}", id.as_str());
        let kind = event.kind;
        let decide = move |stored: &StoredResponsibility,
                           rows: &[LogEntry],
                           _owner_last_heartbeat_ms: Option<i64>|
              -> Res<Vec<NewLogRow>> {
            let on_schedule = !occurrences_between(&stored.record, secs, secs)
                .map_err(refused)?
                .is_empty();
            if !on_schedule || stored.revoked_ms.is_some_and(|rv| scheduled_ms >= rv) {
                return Err(bad("not an occurrence of this responsibility"));
            }
            let effect = matches!(
                kind,
                RecordKind::IntentWritten | RecordKind::EffectAttempted
            );
            if effect && stored.revoked_ms.is_some_and(|rv| now >= rv) {
                return Err(bad("no new effect after revocation"));
            }
            if let (Some(proposed), Some(reason)) = (row.state, row.reason) {
                let logs = log_pair(rows)?;
                let current =
                    LogView::fold(&[logs.primary.records(), logs.watchdog.records()], None)
                        .state_of(&occ);
                let records: Vec<&LogRecord> = logs
                    .primary
                    .records()
                    .iter()
                    .chain(logs.watchdog.records())
                    .collect();
                let evidence = CloseEvidence::from_records(records);
                may_close(current, proposed, reason, &evidence).map_err(|_| {
                    AppError::Domain(DomainError::InvalidTransition {
                        from: current.map_or("open", ClosureState::name),
                        to: proposed.name(),
                    })
                })?;
            }
            Ok(vec![row])
        };
        match self
            .store()
            .append_responsibility_rows(id.as_str(), Some(scheduled_ms), decide)?
        {
            None => Err(AppError::NotFound {
                entity: "responsibility",
            }),
            Some(Err(e)) => Err(e),
            Some(Ok(seqs)) => seqs
                .first()
                .copied()
                .ok_or_else(|| corrupt("no row was appended".to_owned())),
        }
    }

    /// Plans, for every responsibility, the records the watchdog would append now (missed
    /// detections, closures, escalations and notes) and appends them, one transaction per
    /// responsibility. It never calls a capability, attempts an effect or writes evidence, and
    /// it says "missed" only when the owner node's heartbeat is fresh. A plan holding anything
    /// else is refused whole (nothing appended for that responsibility) and the first such
    /// error is returned after the others were planned.
    ///
    /// # Errors
    /// [`AppError::Domain`] for a refused plan; [`AppError::Repository`].
    pub fn reconcile_responsibilities(&self) -> Res<ReconcileSummary> {
        let now = self.now_ms();
        let mut summary = ReconcileSummary::default();
        let mut first_error: Option<AppError> = None;
        for stored in self.store().responsibilities()? {
            summary.responsibilities = summary.responsibilities.saturating_add(1);
            let mut kinds: Vec<RecordKind> = Vec::new();
            let outcome = self.store().append_responsibility_rows(
                stored.record.id.as_str(),
                None,
                |stored, rows, heartbeat| {
                    let planned = plan(stored, rows, heartbeat, now)?;
                    kinds = planned.iter().map(|r| r.kind).collect();
                    Ok::<_, AppError>(planned)
                },
            )?;
            match outcome {
                Some(Ok(_)) => {
                    let count = |k: RecordKind| {
                        u32::try_from(kinds.iter().filter(|x| **x == k).count()).unwrap_or(u32::MAX)
                    };
                    summary.appended = summary
                        .appended
                        .saturating_add(u32::try_from(kinds.len()).unwrap_or(u32::MAX));
                    summary.closed = summary
                        .closed
                        .saturating_add(count(RecordKind::OccurrenceClosed));
                    summary.escalated = summary
                        .escalated
                        .saturating_add(count(RecordKind::Escalation));
                }
                Some(Err(e)) => {
                    first_error.get_or_insert(e);
                }
                None => {}
            }
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(summary),
        }
    }

    /// Every responsibility, in the order they were added (a read).
    ///
    /// # Errors
    /// [`AppError::Repository`].
    pub fn responsibilities(&self) -> Res<Vec<StoredResponsibility>> {
        Ok(self.store().responsibilities()?)
    }

    /// One responsibility's record, SLO report and newest occurrences, now (a read).
    ///
    /// # Errors
    /// [`AppError::NotFound`] for an unknown id; [`AppError::Repository`].
    pub fn responsibility_report(&self, id: &ResponsibilityId) -> Res<ResponsibilityReport> {
        let stored = self
            .store()
            .responsibility(id.as_str())?
            .ok_or(AppError::NotFound {
                entity: "responsibility",
            })?;
        let rows = self.store().responsibility_log(id.as_str())?;
        report_of(&stored, &rows, self.now_ms(), REPORT_MAX_OCCURRENCES)
    }
}
