//! The P3 audit and the SLO report (contract 4.17): ground truth against both logs.

use std::collections::{BTreeMap, BTreeSet};

use super::fence::LeaseFence;
use super::identity::occ_text;
use super::log::{LogRecord, sorted_records};
use super::raw::{Raw, ToRaw};
use super::record::{Responsibility, occurrences_between};
use super::step::{Clock, MAX_TICKS};
use super::view::{LogPair, View};
use super::vocab::{
    EffectClass, Epoch, OCCURRENCE_EPOCH_LIMIT, OccurrenceState, RecordKind, Refusal, Refused,
    acceptance_rule,
};

/// The eight anomalies of the P3 audit. Every one must be zero for a certified run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P3AuditAnomaly {
    /// An expected occurrence with no closure.
    SilentLoss,
    /// A closure stronger than its evidence.
    UnknownCoerced,
    /// `no_events` written while the source was faulty.
    NoEventsBadSource,
    /// A consequential effect applied twice.
    DuplicateConsequentialEffect,
    /// A stale token accepted.
    StaleTokenAccepted,
    /// An informational key delivered more than the bound.
    DuplicateInformational,
    /// A miss neither detected nor closed in time.
    UndetectedMissed,
    /// An attempt or intent at or after revocation.
    EffectAfterRevoke,
}

impl P3AuditAnomaly {
    /// The rule key that bounds the anomaly.
    #[must_use]
    pub const fn rule(self) -> &'static str {
        match self {
            Self::SilentLoss => "silent_losses_max",
            Self::UnknownCoerced => "unknown_coerced_max",
            Self::NoEventsBadSource => "no_events_bad_source_max",
            Self::DuplicateConsequentialEffect => "duplicate_consequential_effects_max",
            Self::StaleTokenAccepted => "stale_token_accepted_max",
            Self::DuplicateInformational => "informational_duplicate_bound_per_key",
            Self::UndetectedMissed => "undetected_missed_max",
            Self::EffectAfterRevoke => "effects_after_revoke_max",
        }
    }
}

/// The logs of both nodes plus ground truth.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditWorld {
    /// The scenario clock (its end closes the run).
    pub clock: Clock,
    /// The responsibilities.
    pub responsibilities: Vec<Responsibility>,
    /// Both logs.
    pub logs: LogPair,
    /// Every fence: those the responsibilities name, overlaid with those given.
    pub targets: BTreeMap<String, LeaseFence>,
    /// Real deliveries per key on every channel the responsibilities name.
    pub deliveries: Vec<BTreeMap<String, i64>>,
    /// What really took effect, per occurrence.
    pub effects_truth: BTreeMap<String, Vec<Raw>>,
    /// The source fault mode per `(occurrence, node, t)` of a read (null: no fault).
    pub source_truth: BTreeMap<(String, String, Epoch), Raw>,
    /// Revocation time per responsibility.
    pub revoked: BTreeMap<String, Epoch>,
    /// The ticks at which at least one node was alive, in order.
    pub alive_ticks: Vec<Epoch>,
    /// Model calls during the run.
    pub model_calls: i64,
}

/// The most alive ticks a world may list: both nodes over a clock of at most `MAX_TICKS` ticks.
const MAX_ALIVE_TICKS: usize = 40_002;

/// A sum of counts that clamps at `i64::MAX` instead of overflowing.
fn sum_saturating<'a>(values: impl IntoIterator<Item = &'a i64>) -> i64 {
    values
        .into_iter()
        .fold(0_i64, |acc, n| acc.saturating_add(*n))
}

fn bad() -> Refusal {
    Refusal::new("bad_config")
}

impl AuditWorld {
    /// A world from its wire form.
    ///
    /// # Errors
    /// `bad_config` for a malformed world or an inconsistent responsibility set; any refusal of
    /// a responsibility record, a log append or a fence.
    pub fn from_raw(world: &Raw) -> Refused<Self> {
        let get = |key: &str| world.get(key).ok_or_else(bad);
        let clock = Clock::from_raw(get("clock")?)?;
        let responsibilities = get("responsibilities")?
            .as_list()
            .ok_or_else(bad)?
            .iter()
            .map(Responsibility::validate)
            .collect::<Refused<Vec<_>>>()?;
        let mut channels: Vec<String> = Vec::new();
        for (i, r) in responsibilities.iter().enumerate() {
            let p = &r.params;
            let wired = match r.effect_class {
                EffectClass::Informational => {
                    p.source.as_deref() == Some("feed") && p.channel.is_some()
                }
                EffectClass::Fenced => p.target.is_some(),
            };
            if !wired
                || r.window_s < clock.tick_s
                || responsibilities[..i].iter().any(|o| o.id == r.id)
            {
                return Err(bad());
            }
            for name in [&p.channel, &p.fallback_channel].into_iter().flatten() {
                if !channels.contains(name) {
                    channels.push(name.clone());
                }
            }
        }
        let logs = LogPair::from_raw(get("logs")?)?;
        let mut targets: BTreeMap<String, LeaseFence> = responsibilities
            .iter()
            .filter_map(|r| r.params.target.clone())
            .map(|t| (t, LeaseFence::new()))
            .collect();
        for (name, spec) in get("targets")?.as_map().ok_or_else(bad)? {
            targets.insert(name.clone(), LeaseFence::from_raw(spec)?);
        }
        let given = get("channels")?.as_map().ok_or_else(bad)?;
        let mut deliveries = Vec::new();
        for name in &channels {
            let mut delivered = BTreeMap::new();
            if let Some((_, spec)) = given.iter().find(|(k, _)| k == name) {
                for (key, n) in spec
                    .get("delivered")
                    .and_then(Raw::as_map)
                    .ok_or_else(bad)?
                {
                    delivered.insert(key.clone(), n.as_int().ok_or_else(bad)?);
                }
            }
            deliveries.push(delivered);
        }
        let mut effects_truth = BTreeMap::new();
        for (occ, items) in get("effects_truth")?.as_map().ok_or_else(bad)? {
            effects_truth.insert(occ.clone(), items.as_list().ok_or_else(bad)?.to_vec());
        }
        let mut source_truth = BTreeMap::new();
        for row in get("source_truth")?.as_list().ok_or_else(bad)? {
            let cells = row.as_list().filter(|c| c.len() == 4).ok_or_else(bad)?;
            let occ = cells[0].as_text().ok_or_else(bad)?;
            let node = cells[1].as_text().ok_or_else(bad)?;
            let t = cells[2].as_int().ok_or_else(bad)?;
            source_truth.insert((occ, node, t), cells[3].clone());
        }
        let mut revoked = BTreeMap::new();
        let registry = get("registry")?;
        for (rid, at) in registry
            .get("revoked")
            .and_then(Raw::as_map)
            .ok_or_else(bad)?
        {
            revoked.insert(rid.clone(), at.as_int().ok_or_else(bad)?);
        }
        let mut alive_ticks = Vec::new();
        for span in get("alive")?.as_list().ok_or_else(bad)? {
            let ends = span.as_list().filter(|c| c.len() == 2).ok_or_else(bad)?;
            let (from, to) = (
                ends[0].as_int().ok_or_else(bad)?,
                ends[1].as_int().ok_or_else(bad)?,
            );
            if from > to {
                continue;
            }
            // A span lies inside the epoch range and holds at most `MAX_TICKS` ticks, so no
            // span can run forever or exhaust memory (the clock bounds the run the same way).
            let in_range = (0..OCCURRENCE_EPOCH_LIMIT).contains(&from)
                && (0..OCCURRENCE_EPOCH_LIMIT).contains(&to);
            if !in_range || (to - from) / clock.tick_s > MAX_TICKS {
                return Err(bad());
            }
            let mut t = from;
            while t <= to {
                alive_ticks.push(t);
                let Some(next) = t.checked_add(clock.tick_s) else {
                    break;
                };
                t = next;
            }
            if alive_ticks.len() > MAX_ALIVE_TICKS {
                return Err(bad());
            }
        }
        Ok(Self {
            clock,
            responsibilities,
            logs,
            targets,
            deliveries,
            effects_truth,
            source_truth,
            revoked,
            alive_ticks,
            model_calls: get("model_calls")?.as_int().ok_or_else(bad)?,
        })
    }
}

/// One occurrence as the audit sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditedOccurrence {
    /// The strongest state, or `open`.
    pub state: String,
    /// Its reason, or empty.
    pub reason: String,
    /// The node that closed it, or empty.
    pub closed_by: String,
    /// When it was closed.
    pub closed_t: Option<Epoch>,
    /// Its slot.
    pub scheduled: Epoch,
}

/// One detected miss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// The end of the occurrence's window.
    pub deadline: Epoch,
    /// The earliest detection.
    pub detected_t: Epoch,
    /// The first tick at or after the deadline at which a node was alive.
    pub first_alive_t: Option<Epoch>,
    /// Detection latency from the later of the deadline and that tick.
    pub latency_s: Epoch,
    /// The occurrence's window.
    pub window_s: Epoch,
    /// Whether the latency is within the bound.
    pub within_bound: bool,
    /// Whether no closure came by the deadline.
    pub ground_truth_missed: bool,
}

/// The audit's counters, occurrences and rule findings.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEvidence {
    /// Every occurrence before revocation.
    pub occurrences: BTreeMap<String, AuditedOccurrence>,
    /// Each occurrence's effect class.
    pub classes: BTreeMap<String, EffectClass>,
    /// Occurrences whose window ended by the end of the run, sorted.
    pub expected_occurrences: Vec<String>,
    /// [`P3AuditAnomaly::SilentLoss`].
    pub silent_losses: i64,
    /// [`P3AuditAnomaly::UnknownCoerced`].
    pub unknown_coerced: i64,
    /// [`P3AuditAnomaly::NoEventsBadSource`].
    pub no_events_bad_source: i64,
    /// [`P3AuditAnomaly::DuplicateConsequentialEffect`].
    pub duplicate_consequential_effects: i64,
    /// [`P3AuditAnomaly::StaleTokenAccepted`].
    pub stale_token_accepted: i64,
    /// Applies per occurrence.
    pub consequential_applied: BTreeMap<String, i64>,
    /// [`P3AuditAnomaly::DuplicateInformational`]: extra deliveries per key.
    pub duplicate_informational: BTreeMap<String, i64>,
    /// The sum of extra deliveries.
    pub duplicate_informational_total: i64,
    /// [`P3AuditAnomaly::UndetectedMissed`].
    pub undetected_missed: i64,
    /// [`P3AuditAnomaly::EffectAfterRevoke`].
    pub effects_after_revoke: i64,
    /// Detections per occurrence.
    pub detections: BTreeMap<String, Detection>,
    /// Escalations `(t, responsibility, occurrence, reason)`, once each, sorted.
    pub escalations: Vec<(Epoch, String, String, String)>,
    /// Confirmed deliveries `(occurrence, key)`.
    pub receipts: Vec<(String, String)>,
    /// Model calls during the run.
    pub model_calls: i64,
    /// Broken rule names, sorted, each once.
    pub rule_problems: Vec<String>,
}

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn rule(name: &str) -> i64 {
    acceptance_rule(name).unwrap_or(0)
}

/// Run the P3 audit (engine `Sim.evidence` and `_rule_problems`).
///
/// # Errors
/// `bad_epoch` or `too_many_occurrences` for a schedule the occurrence keys cannot carry.
#[allow(clippy::too_many_lines)]
pub fn audit_evidence(world: &AuditWorld) -> Refused<AuditEvidence> {
    let records = sorted_records(&[world.logs.primary.records(), world.logs.watchdog.records()]);
    let mut view = View::default();
    for rec in &records {
        view.ingest(rec, None);
    }
    let end = world.clock.end;
    let mut occurrences = BTreeMap::new();
    let mut classes = BTreeMap::new();
    let mut windows = BTreeMap::new();
    let mut expected = Vec::new();
    for r in &world.responsibilities {
        let rid = r.id.as_str();
        let rev = world.revoked.get(rid).copied();
        for slot in occurrences_between(r, world.clock.start, end)? {
            if rev.is_some_and(|at| slot >= at) {
                continue;
            }
            let occ = occ_text(rid, slot);
            let v = view.get(&occ);
            occurrences.insert(
                occ.clone(),
                AuditedOccurrence {
                    state: v
                        .and_then(|v| v.state)
                        .map_or_else(|| "open".to_owned(), |s| s.name().to_owned()),
                    reason: v.and_then(|v| v.reason.clone()).unwrap_or_default(),
                    closed_by: v.and_then(|v| v.closed_by.clone()).unwrap_or_default(),
                    closed_t: v.and_then(|v| v.closed_t),
                    scheduled: slot,
                },
            );
            classes.insert(occ.clone(), r.effect_class);
            windows.insert(occ.clone(), r.window_s);
            if slot.saturating_add(r.window_s) <= end {
                expected.push(occ);
            }
        }
    }
    expected.sort();

    let mut deliveries: BTreeMap<String, i64> = BTreeMap::new();
    for channel in &world.deliveries {
        for (key, n) in channel {
            let total = deliveries.entry(key.clone()).or_insert(0_i64);
            *total = total.saturating_add(*n);
        }
    }
    let duplicate_informational: BTreeMap<String, i64> = deliveries
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(k, n)| (k.clone(), n - 1))
        .collect();
    let mut applied: BTreeMap<String, i64> = BTreeMap::new();
    for fence in world.targets.values() {
        for (occ, tokens) in &fence.applied {
            applied.insert(occ.clone(), count(tokens.len()));
        }
    }
    let mut receipts = Vec::new();
    for (occ, v) in &view.occ {
        for (key, e) in &v.effects {
            for _ in &e.confirms {
                receipts.push((occ.clone(), key.clone()));
            }
        }
    }
    let confirmed_keys: BTreeSet<&str> = receipts.iter().map(|(_, k)| k.as_str()).collect();
    let truth = |occ: &str| world.effects_truth.get(occ).is_some_and(|t| !t.is_empty());
    let applied_of = |occ: &str| applied.get(occ).copied().unwrap_or(0);

    let mut coerced = 0;
    for (occ, row) in &occurrences {
        let v = view.get(occ);
        let state = OccurrenceState::from_name(&row.state);
        let fenced = classes.get(occ) == Some(&EffectClass::Fenced);
        let bad = match state {
            Some(OccurrenceState::Done) if fenced => applied_of(occ) < 1,
            Some(OccurrenceState::Done) => v.is_none_or(|v| {
                let ok_check = v.checks.iter().any(|c| c.status.eq_text("ok"));
                let unconfirmed = v.effects.iter().any(|(k, e)| {
                    !e.intent_nodes.is_empty() && !confirmed_keys.contains(k.as_str())
                });
                !ok_check || unconfirmed
            }),
            Some(OccurrenceState::MissedAndReported) => {
                truth(occ) || v.is_some_and(|v| v.attempted)
            }
            Some(OccurrenceState::SkippedWithReason) if row.reason == "fenced_out" => {
                applied_of(occ) < 1
            }
            Some(OccurrenceState::SkippedWithReason) => {
                truth(occ) || v.is_some_and(|v| v.has_unproven_attempt())
            }
            _ => false,
        };
        if bad {
            coerced += 1;
        }
    }

    let no_events_bad = records
        .iter()
        .filter(|rec| rec.kind == RecordKind::SourceCheck && rec.get("result").eq_text("no_events"))
        .filter(|rec| {
            let key = (rec.occ().unwrap_or_default(), rec.node.clone(), rec.t);
            world
                .source_truth
                .get(&key)
                .is_some_and(|m| *m != Raw::Null)
        })
        .count();
    let silent = expected
        .iter()
        .filter(|o| occurrences.get(*o).is_some_and(|r| r.state == "open"))
        .count();

    let bound_windows = rule("detection_bound_windows");
    let mut detections = BTreeMap::new();
    let mut undetected = 0;
    for occ in &expected {
        let v = view.get(occ);
        let (Some(row), Some(&window)) = (occurrences.get(occ), windows.get(occ)) else {
            continue;
        };
        let deadline = row.scheduled.saturating_add(window);
        let closure_ts: Vec<Epoch> = v
            .map(|v| v.closures.iter().map(|c| c.t).collect())
            .unwrap_or_default();
        let first_close = closure_ts.iter().min().copied();
        let late = first_close.is_none_or(|t| t > deadline);
        let first_alive = world.alive_ticks.iter().copied().find(|t| *t >= deadline);
        let detected = v.and_then(|v| v.detected.values().min().copied());
        if let Some(detected_t) = detected {
            let latency = detected_t.saturating_sub(deadline.max(first_alive.unwrap_or(deadline)));
            detections.insert(
                occ.clone(),
                Detection {
                    deadline,
                    detected_t,
                    first_alive_t: first_alive,
                    latency_s: latency,
                    window_s: window,
                    within_bound: latency <= window.saturating_mul(bound_windows),
                    ground_truth_missed: late,
                },
            );
        } else if late {
            let on_time_intent = v.is_some_and(|v| v.intents.values().any(|i| i.t <= deadline));
            let bounded = on_time_intent
                && matches!((first_close, first_alive), (Some(fc), Some(fa)) if fc.saturating_sub(deadline.max(fa)) <= window);
            if !bounded {
                undetected += 1;
            }
        }
    }

    let after_revoke = records
        .iter()
        .filter(|rec| {
            matches!(
                rec.kind,
                RecordKind::EffectAttempted | RecordKind::IntentWritten
            )
        })
        .filter(|rec| {
            let occ = rec.occ().unwrap_or_default();
            let rid = occ.split('@').next().unwrap_or_default();
            world.revoked.get(rid).is_some_and(|at| rec.t >= *at)
        })
        .count();

    let escalations: BTreeSet<(Epoch, String, String, String)> = view
        .escalations
        .iter()
        .map(|e| {
            (
                e.t,
                e.rid.as_text().unwrap_or_default(),
                e.occ.clone(),
                e.reason.as_text().unwrap_or_default(),
            )
        })
        .collect();

    let sum = |f: fn(&LeaseFence) -> u32| {
        world
            .targets
            .values()
            .map(|t| i64::from(f(t)))
            .fold(0_i64, i64::saturating_add)
    };
    let mut evidence = AuditEvidence {
        occurrences,
        classes,
        expected_occurrences: expected,
        silent_losses: count(silent),
        unknown_coerced: coerced,
        no_events_bad_source: count(no_events_bad),
        duplicate_consequential_effects: sum(|t| t.duplicate_effects),
        stale_token_accepted: sum(|t| t.stale_accepted),
        consequential_applied: applied,
        duplicate_informational_total: sum_saturating(duplicate_informational.values()),
        duplicate_informational,
        undetected_missed: undetected,
        effects_after_revoke: count(after_revoke),
        detections,
        escalations: escalations.into_iter().collect(),
        receipts,
        model_calls: world.model_calls,
        rule_problems: Vec::new(),
    };
    evidence.rule_problems = rule_problems(&evidence);
    Ok(evidence)
}

/// The broken rules of an evidence record, sorted, each once (engine `_rule_problems`).
fn rule_problems(ev: &AuditEvidence) -> Vec<String> {
    let mut p: BTreeSet<&str> = BTreeSet::new();
    let over = |value: i64, name: &str| value > rule(name);
    if over(
        ev.duplicate_consequential_effects,
        "duplicate_consequential_effects_max",
    ) {
        p.insert("duplicate_consequential_effects");
    }
    if over(ev.stale_token_accepted, "stale_token_accepted_max") {
        p.insert("stale_token_accepted");
    }
    let state_of = |o: &str| ev.occurrences.get(o).map(|r| r.state.as_str());
    let recomputed_silent = count(
        ev.expected_occurrences
            .iter()
            .filter(|o| state_of(o).and_then(OccurrenceState::from_name).is_none())
            .count(),
    );
    if over(ev.silent_losses, "silent_losses_max") || over(recomputed_silent, "silent_losses_max") {
        p.insert("silent_losses");
    }
    if over(ev.unknown_coerced, "unknown_coerced_max") {
        p.insert("unknown_coerced");
    }
    let fenced_done_unapplied = ev.expected_occurrences.iter().any(|o| {
        ev.classes.get(o) == Some(&EffectClass::Fenced)
            && state_of(o) == Some("done")
            && ev.consequential_applied.get(o).copied().unwrap_or(0) < 1
    });
    if fenced_done_unapplied {
        p.insert("unknown_coerced");
    }
    if over(ev.no_events_bad_source, "no_events_bad_source_max") {
        p.insert("no_events_bad_source");
    }
    if over(ev.undetected_missed, "undetected_missed_max") {
        p.insert("undetected_missed");
    }
    let bound = rule("detection_bound_windows");
    for d in ev.detections.values() {
        let Some(first_alive) = d.first_alive_t else {
            p.insert("detection_malformed");
            continue;
        };
        let recomputed = d.detected_t.saturating_sub(d.deadline.max(first_alive));
        if recomputed != d.latency_s {
            p.insert("detection_latency_inconsistent");
        }
        if recomputed > d.window_s.saturating_mul(bound) {
            p.insert("detection_late");
        }
    }
    if over(ev.model_calls, "model_calls_routine_max") {
        p.insert("model_calls");
    }
    let per_key = rule("informational_duplicate_bound_per_key");
    if ev.duplicate_informational.values().any(|n| *n > per_key) {
        p.insert("duplicate_over_bound");
    }
    if sum_saturating(ev.duplicate_informational.values()) != ev.duplicate_informational_total {
        p.insert("duplicate_total_inconsistent");
    }
    if over(ev.effects_after_revoke, "effects_after_revoke_max") {
        p.insert("effects_after_revoke");
    }
    p.into_iter().map(str::to_owned).collect()
}

fn int_map(map: &BTreeMap<String, i64>) -> Raw {
    Raw::Map(map.iter().map(|(k, v)| (k.clone(), Raw::Int(*v))).collect())
}

impl ToRaw for AuditEvidence {
    fn to_raw(&self) -> Raw {
        let occurrences = self
            .occurrences
            .iter()
            .map(|(o, r)| {
                (
                    o.clone(),
                    Raw::map(vec![
                        ("state", Raw::text(&r.state)),
                        ("reason", Raw::text(&r.reason)),
                        ("closed_by", Raw::text(&r.closed_by)),
                        ("closed_t", r.closed_t.to_raw()),
                        ("scheduled", Raw::Int(r.scheduled)),
                    ]),
                )
            })
            .collect();
        let detections = self
            .detections
            .iter()
            .map(|(o, d)| {
                (
                    o.clone(),
                    Raw::map(vec![
                        ("deadline", Raw::Int(d.deadline)),
                        ("detected_t", Raw::Int(d.detected_t)),
                        ("first_alive_t", d.first_alive_t.to_raw()),
                        ("latency_s", Raw::Int(d.latency_s)),
                        ("window_s", Raw::Int(d.window_s)),
                        ("within_bound", Raw::Bool(d.within_bound)),
                        ("ground_truth_missed", Raw::Bool(d.ground_truth_missed)),
                    ]),
                )
            })
            .collect();
        let escalations = self
            .escalations
            .iter()
            .map(|(t, rid, occ, reason)| {
                Raw::map(vec![
                    ("t", Raw::Int(*t)),
                    ("rid", Raw::text(rid)),
                    ("occ", Raw::text(occ)),
                    ("reason", Raw::text(reason)),
                ])
            })
            .collect();
        Raw::map(vec![
            (
                "expected_occurrences",
                Raw::List(
                    self.expected_occurrences
                        .iter()
                        .map(|o| Raw::text(o))
                        .collect(),
                ),
            ),
            ("silent_losses", Raw::Int(self.silent_losses)),
            ("unknown_coerced", Raw::Int(self.unknown_coerced)),
            ("no_events_bad_source", Raw::Int(self.no_events_bad_source)),
            (
                "duplicate_consequential_effects",
                Raw::Int(self.duplicate_consequential_effects),
            ),
            ("stale_token_accepted", Raw::Int(self.stale_token_accepted)),
            (
                "duplicate_informational",
                int_map(&self.duplicate_informational),
            ),
            (
                "duplicate_informational_total",
                Raw::Int(self.duplicate_informational_total),
            ),
            ("undetected_missed", Raw::Int(self.undetected_missed)),
            ("effects_after_revoke", Raw::Int(self.effects_after_revoke)),
            (
                "consequential_applied",
                int_map(&self.consequential_applied),
            ),
            ("detections", Raw::Map(detections)),
            ("escalations", Raw::List(escalations)),
            ("occurrences", Raw::Map(occurrences)),
            (
                "rule_problems",
                Raw::List(self.rule_problems.iter().map(|p| Raw::text(p)).collect()),
            ),
        ])
    }
}

/// Whether each SLO target is met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetsMet {
    /// Coverage at or above its target.
    pub coverage: bool,
    /// The last done occurrence young enough.
    pub freshness: bool,
    /// Misses within the budget.
    pub missed_run_budget: bool,
}

/// The SLO report of one responsibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SloLine {
    /// Expected occurrences.
    pub expected: i64,
    /// Done among them.
    pub done: i64,
    /// Skipped with a reason.
    pub skipped: i64,
    /// Missed and reported.
    pub missed_and_reported: i64,
    /// Pending or unknown.
    pub pending_or_unknown: i64,
    /// Done per thousand expected (1000 when none is expected).
    pub coverage_permille: i64,
    /// Seconds from the last done closure to the end of the run.
    pub freshness_age_s: Option<i64>,
    /// The miss budget minus the misses.
    pub missed_run_budget_remaining: i64,
    /// Detection latencies in occurrence order.
    pub recovery_latency_s: Vec<i64>,
    /// Keys with a confirmed delivery.
    pub confirmed_deliveries: i64,
    /// Extra deliveries of those keys.
    pub duplicates: i64,
    /// Escalations of this responsibility.
    pub unknown_escalations: i64,
    /// Whether each target is met.
    pub targets_met: TargetsMet,
}

/// The SLO report per responsibility id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SloReport {
    /// One line per responsibility.
    pub lines: BTreeMap<String, SloLine>,
}

/// The SLO report of a run (engine `Sim.slo_report`).
///
/// # Errors
/// As [`audit_evidence`].
pub fn slo_report(world: &AuditWorld) -> Refused<SloReport> {
    let ev = audit_evidence(world)?;
    let mut lines = BTreeMap::new();
    for r in &world.responsibilities {
        let rid = r.id.as_str();
        let prefix = format!("{rid}@");
        let mine: Vec<&String> = ev
            .expected_occurrences
            .iter()
            .filter(|o| o.starts_with(&prefix))
            .collect();
        let state = |o: &String| ev.occurrences.get(o).map_or("", |r| r.state.as_str());
        let tally =
            |s: OccurrenceState| count(mine.iter().filter(|o| state(o) == s.name()).count());
        let done_ts: Vec<Epoch> = mine
            .iter()
            .filter(|o| state(o) == "done")
            .filter_map(|o| ev.occurrences.get(*o).and_then(|r| r.closed_t))
            .collect();
        let fresh = done_ts
            .iter()
            .max()
            .map(|t| world.clock.end.saturating_sub(*t));
        let expected = count(mine.len());
        let done = tally(OccurrenceState::Done);
        let missed = tally(OccurrenceState::MissedAndReported);
        let coverage = if expected > 0 {
            done * 1000 / expected
        } else {
            1000
        };
        let remaining = r.slo.missed_run_budget.saturating_sub(missed);
        let keys: BTreeSet<&str> = ev
            .receipts
            .iter()
            .filter(|(o, _)| o.starts_with(&prefix))
            .map(|(_, k)| k.as_str())
            .collect();
        let duplicates = ev
            .duplicate_informational
            .iter()
            .filter(|(k, _)| keys.contains(k.as_str()))
            .fold(0_i64, |acc, (_, n)| acc.saturating_add(*n));
        let mut sorted_mine = mine.clone();
        sorted_mine.sort();
        lines.insert(
            rid.to_owned(),
            SloLine {
                expected,
                done,
                skipped: tally(OccurrenceState::SkippedWithReason),
                missed_and_reported: missed,
                pending_or_unknown: tally(OccurrenceState::PendingOrUnknown),
                coverage_permille: coverage,
                freshness_age_s: fresh,
                missed_run_budget_remaining: remaining,
                recovery_latency_s: sorted_mine
                    .iter()
                    .filter_map(|o| ev.detections.get(*o).map(|d| d.latency_s))
                    .collect(),
                confirmed_deliveries: count(keys.len()),
                duplicates,
                unknown_escalations: count(ev.escalations.iter().filter(|e| e.1 == rid).count()),
                targets_met: TargetsMet {
                    coverage: coverage >= i64::from(r.slo.coverage_permille),
                    freshness: fresh.is_some_and(|f| f <= r.slo.freshness_max_s),
                    missed_run_budget: remaining >= 0,
                },
            },
        );
    }
    Ok(SloReport { lines })
}

impl ToRaw for SloReport {
    fn to_raw(&self) -> Raw {
        let lines = self
            .lines
            .iter()
            .map(|(rid, l)| {
                (
                    rid.clone(),
                    Raw::map(vec![
                        ("expected", Raw::Int(l.expected)),
                        ("done", Raw::Int(l.done)),
                        ("skipped", Raw::Int(l.skipped)),
                        ("missed_and_reported", Raw::Int(l.missed_and_reported)),
                        ("pending_or_unknown", Raw::Int(l.pending_or_unknown)),
                        ("coverage_permille", Raw::Int(l.coverage_permille)),
                        ("freshness_age_s", l.freshness_age_s.to_raw()),
                        (
                            "missed_run_budget_remaining",
                            Raw::Int(l.missed_run_budget_remaining),
                        ),
                        ("recovery_latency_s", l.recovery_latency_s.to_raw()),
                        ("confirmed_deliveries", Raw::Int(l.confirmed_deliveries)),
                        ("duplicates", Raw::Int(l.duplicates)),
                        ("unknown_escalations", Raw::Int(l.unknown_escalations)),
                        (
                            "targets_met",
                            Raw::map(vec![
                                ("coverage", Raw::Bool(l.targets_met.coverage)),
                                ("freshness", Raw::Bool(l.targets_met.freshness)),
                                (
                                    "missed_run_budget",
                                    Raw::Bool(l.targets_met.missed_run_budget),
                                ),
                            ]),
                        ),
                    ]),
                )
            })
            .collect();
        Raw::map(vec![("slo", Raw::Map(lines))])
    }
}

/// The records of both logs whose occurrence is `occ`, in `(t, node, seq)` order.
#[must_use]
pub fn occurrence_records(logs: &LogPair, occ: &str) -> Vec<LogRecord> {
    sorted_records(&[logs.primary.records(), logs.watchdog.records()])
        .into_iter()
        .filter(|r| r.occ().as_deref() == Some(occ))
        .collect()
}
