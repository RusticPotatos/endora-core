//! One decision of one node (contract 4.12, with B1, B2 and B3), and the plan-only watchdog
//! reconcile the persistence slice runs.
//!
//! The environment never answers inside a step: sends are captured, not delivered. Every time
//! is an argument; nothing here reads a clock.

use std::collections::BTreeMap;

use super::fence::LeaseFence;
use super::identity::occ_text;
use super::log::{DurableLog, LogRecord};
use super::raw::{Raw, ToRaw};
use super::record::{Responsibility, occurrences_between};
use super::source::{EventVersioner, SourceCheck, check_source, event_compact, event_key};
use super::view::{LogPair, Response, View};
use super::vocab::{
    DEFAULT_LOOKAHEAD_S, EffectClass, Epoch, Lease, NodeId, OCCURRENCE_EPOCH_LIMIT,
    OccurrenceState, ReasonCode, RecordKind, Refusal, Refused, Seconds, Settings,
};

/// The most ticks a clock may span.
pub const MAX_TICKS: i64 = 20_000;

/// The scenario clock a node runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    /// The first tick.
    pub start: Epoch,
    /// The last tick.
    pub end: Epoch,
    /// The gap between ticks.
    pub tick_s: Seconds,
    /// The gap between heartbeats.
    pub hb_s: Seconds,
    /// How old a peer heartbeat may be before the peer counts as down.
    pub hb_timeout_s: Seconds,
}

fn small_int(value: Option<&Raw>) -> Refused<i64> {
    value
        .and_then(Raw::as_int)
        .filter(|v| (0..OCCURRENCE_EPOCH_LIMIT).contains(v))
        .ok_or(Refusal::new("bad_config"))
}

impl Clock {
    /// A clock from its wire form.
    ///
    /// # Errors
    /// `bad_config` unless every value is an integer in `0 .. 10^12`, `end >= start`, every
    /// period is at least 1 and the clock spans at most [`MAX_TICKS`] ticks.
    pub fn from_raw(value: &Raw) -> Refused<Self> {
        let clock = Self {
            start: small_int(value.get("start"))?,
            end: small_int(value.get("end"))?,
            tick_s: small_int(value.get("tick_s"))?,
            hb_s: small_int(value.get("hb_s"))?,
            hb_timeout_s: small_int(value.get("hb_timeout_s"))?,
        };
        let ok = clock.end >= clock.start
            && clock.tick_s >= 1
            && clock.hb_s >= 1
            && clock.hb_timeout_s >= 1
            && (clock.end - clock.start) / clock.tick_s <= MAX_TICKS;
        if !ok {
            return Err(Refusal::new("bad_config"));
        }
        Ok(clock)
    }
}

/// The record store outside both nodes: it carries revocation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Registry {
    /// Whether it can be read. An unreadable registry stops every new effect.
    pub reachable: bool,
    /// Revocation time per responsibility id.
    pub revoked: BTreeMap<String, Epoch>,
}

impl Registry {
    /// A registry from its wire form.
    ///
    /// # Errors
    /// `bad_config` for any other shape.
    pub fn from_raw(value: &Raw) -> Refused<Self> {
        let bad = || Refusal::new("bad_config");
        let reachable = match value.get("reachable") {
            Some(Raw::Bool(flag)) => *flag,
            None => true,
            _ => return Err(bad()),
        };
        let mut revoked = BTreeMap::new();
        for (rid, at) in value.get("revoked").and_then(Raw::as_map).ok_or_else(bad)? {
            revoked.insert(rid.clone(), at.as_int().ok_or_else(bad)?);
        }
        Ok(Self { reachable, revoked })
    }

    /// When `rid` was revoked.
    ///
    /// # Errors
    /// `registry_unreachable` when the registry cannot be read: no new effect without a read.
    pub fn revoked_at(&self, rid: &str) -> Refused<Option<Epoch>> {
        if self.reachable {
            Ok(self.revoked.get(rid).copied())
        } else {
            Err(Refusal::new("registry_unreachable"))
        }
    }
}

/// What one source answered at the step's instant.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceFeed {
    /// The schema word it must carry.
    pub schema: String,
    /// The oldest a fresh document may be.
    pub max_age_s: Seconds,
    /// The raw document (null: unreachable).
    pub raw: Raw,
}

/// Everything one node step sees.
#[derive(Debug, Clone, PartialEq)]
pub struct StepWorld {
    /// The node that steps.
    pub node: NodeId,
    /// The instant of the step.
    pub now: Epoch,
    /// Whether the node rebuilds its view from both logs first (after a restart).
    pub restart: bool,
    /// The scenario clock.
    pub clock: Clock,
    /// The timing settings.
    pub settings: Settings,
    /// The responsibilities.
    pub responsibilities: Vec<Responsibility>,
    /// The node's own log.
    pub own_log: DurableLog,
    /// The peer's log as replicated to this node.
    pub peer_log: DurableLog,
    /// The registry.
    pub registry: Registry,
    /// The sources by name.
    pub sources: BTreeMap<String, SourceFeed>,
    /// The fenced targets by name.
    pub targets: BTreeMap<String, LeaseFence>,
}

impl StepWorld {
    /// A world from its wire form (contract 4.12).
    ///
    /// # Errors
    /// `bad_config` for a malformed world, any refusal of a responsibility record, or the
    /// first refused append of either log.
    pub fn from_raw(world: &Raw) -> Refused<Self> {
        let bad = || Refusal::new("bad_config");
        let get = |key: &str| world.get(key).ok_or_else(bad);
        let node = NodeId::from_raw(get("node")?).ok_or_else(bad)?;
        let now = small_int(world.get("now"))?;
        let restart = match get("restart")? {
            Raw::Bool(flag) => *flag,
            _ => return Err(bad()),
        };
        let clock = Clock::from_raw(get("clock")?)?;
        let settings = Settings::from_raw(get("settings")?)?;
        let responsibilities = get("responsibilities")?
            .as_list()
            .ok_or_else(bad)?
            .iter()
            .map(Responsibility::validate)
            .collect::<Refused<Vec<_>>>()?;
        let mut own_log = DurableLog::of(node);
        for rec in get("own_log")?.as_list().ok_or_else(bad)? {
            own_log.append_wire(rec)?;
        }
        let mut peer_log = DurableLog::of(node.peer());
        for rec in get("peer_log")?.as_list().ok_or_else(bad)? {
            peer_log.append_wire(rec)?;
        }
        let registry = Registry::from_raw(get("registry")?)?;
        let mut sources = BTreeMap::new();
        for (name, spec) in get("sources")?.as_map().ok_or_else(bad)? {
            let schema = spec.get("schema").and_then(Raw::as_text).ok_or_else(bad)?;
            let max_age_s = spec
                .get("max_age_s")
                .and_then(Raw::as_int)
                .ok_or_else(bad)?;
            let raw = spec.get("raw").cloned().unwrap_or(Raw::Null);
            sources.insert(
                name.clone(),
                SourceFeed {
                    schema,
                    max_age_s,
                    raw,
                },
            );
        }
        let mut targets = BTreeMap::new();
        for (name, spec) in get("targets")?.as_map().ok_or_else(bad)? {
            targets.insert(name.clone(), LeaseFence::from_raw(spec)?);
        }
        Ok(Self {
            node,
            now,
            restart,
            clock,
            settings,
            responsibilities,
            own_log,
            peer_log,
            registry,
            sources,
            targets,
        })
    }
}

/// A request a node sent; the environment answers it later (`arrive`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Send {
    /// A notification attempt.
    Notify {
        /// The sending node.
        sender: NodeId,
        /// The occurrence.
        occ: String,
        /// The effect key.
        key: String,
        /// The channel.
        channel: String,
        /// The attempt number.
        no: i64,
        /// When it arrives.
        arrive: Epoch,
    },
    /// A fenced apply.
    Apply {
        /// The sending node.
        sender: NodeId,
        /// The occurrence.
        occ: String,
        /// The token.
        token: Lease,
        /// The target.
        target: String,
        /// When it arrives.
        arrive: Epoch,
    },
}

impl ToRaw for Send {
    fn to_raw(&self) -> Raw {
        match self {
            Self::Notify {
                sender,
                occ,
                key,
                channel,
                no,
                arrive,
            } => Raw::map(vec![
                ("kind", Raw::text("notify")),
                ("sender", Raw::text(sender.name())),
                ("occ", Raw::text(occ)),
                ("key", Raw::text(key)),
                ("channel", Raw::text(channel)),
                ("no", Raw::Int(*no)),
                ("arrive", Raw::Int(*arrive)),
            ]),
            Self::Apply {
                sender,
                occ,
                token,
                target,
                arrive,
            } => Raw::map(vec![
                ("kind", Raw::text("apply")),
                ("sender", Raw::text(sender.name())),
                ("occ", Raw::text(occ)),
                ("token", Raw::Int(*token)),
                ("target", Raw::text(target)),
                ("arrive", Raw::Int(*arrive)),
            ]),
        }
    }
}

/// How one closed occurrence stands after a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureSummary {
    /// The strongest state.
    pub state: OccurrenceState,
    /// Its reason word.
    pub reason: String,
    /// The node that wrote it.
    pub closed_by: String,
    /// When.
    pub closed_t: Epoch,
}

/// The result of one node step.
#[derive(Debug, Clone, PartialEq)]
pub struct StepOutcome {
    /// The records the step wrote, in order.
    pub appended: Vec<LogRecord>,
    /// The requests it sent.
    pub sends: Vec<Send>,
    /// Every fence after the step.
    pub targets_after: BTreeMap<String, LeaseFence>,
    /// Every closed occurrence after the step.
    pub occurrences_after: BTreeMap<String, ClosureSummary>,
}

impl ToRaw for StepOutcome {
    fn to_raw(&self) -> Raw {
        let targets = self
            .targets_after
            .iter()
            .map(|(n, t)| (n.clone(), t.to_raw()))
            .collect();
        let after = self
            .occurrences_after
            .iter()
            .map(|(o, c)| {
                (
                    o.clone(),
                    Raw::map(vec![
                        ("state", Raw::text(c.state.name())),
                        ("reason", Raw::text(&c.reason)),
                        ("closed_by", Raw::text(&c.closed_by)),
                        ("closed_t", Raw::Int(c.closed_t)),
                    ]),
                )
            })
            .collect();
        Raw::map(vec![
            ("appended", self.appended.to_raw()),
            ("sends", self.sends.to_raw()),
            ("targets_after", Raw::Map(targets)),
            ("occurrences_after", Raw::Map(after)),
        ])
    }
}

/// What the plan-only reconcile is told about the world.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observations {
    /// Whether the owner's last heartbeat is recent enough for the owner to count as observed.
    pub owner_heartbeat_fresh: bool,
    /// When the responsibility was revoked, if it was.
    pub revoked_at: Option<Epoch>,
    /// The timing settings (only the reconcile and escalation ones are used).
    pub settings: Settings,
}

/// Whether the step only plans (the watchdog's reconcile): no effect, no read, no takeover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Step,
    Plan { owner_fresh: bool },
}

struct Stepper<'a> {
    me: NodeId,
    mode: Mode,
    log: DurableLog,
    replica: Vec<LogRecord>,
    view: View,
    rebuilt: bool,
    last_hb: Option<Epoch>,
    clock: Clock,
    settings: Settings,
    resps: &'a [Responsibility],
    registry: Registry,
    sources: Option<&'a BTreeMap<String, SourceFeed>>,
    targets: BTreeMap<String, LeaseFence>,
    versions: Option<&'a dyn EventVersioner>,
    sends: Vec<Send>,
}

fn occ_of(r: &Responsibility, slot: Epoch) -> Refused<String> {
    if (0..OCCURRENCE_EPOCH_LIMIT).contains(&slot) {
        Ok(occ_text(r.id.as_str(), slot))
    } else {
        Err(Refusal::new("bad_epoch"))
    }
}

fn len_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl<'a> Stepper<'a> {
    fn me_name(&self) -> &'static str {
        self.me.name()
    }

    fn append(&mut self, t: Epoch, kind: RecordKind, fields: Vec<(&str, Raw)>) -> Refused<()> {
        let rec = self.log.write(t, kind, fields)?;
        self.view.ingest(&rec, Some(self.me_name()));
        Ok(())
    }

    fn rebuild(&mut self, now: Epoch) -> Refused<()> {
        let own = self.log.records().to_vec();
        self.view = View::fold(&[&own, &self.replica], Some(self.me_name()));
        self.rebuilt = true;
        self.last_hb = own
            .iter()
            .filter(|r| r.kind == RecordKind::Heartbeat)
            .map(|r| r.t)
            .next_back();
        if let Some(last) = own.last() {
            if now.saturating_sub(last.t) > self.clock.hb_s.saturating_mul(2) {
                self.append(
                    now,
                    RecordKind::DowntimeGap,
                    vec![("from", Raw::Int(last.t)), ("to", Raw::Int(now))],
                )?;
            }
        }
        Ok(())
    }

    fn step(&mut self, now: Epoch, sched: &[Vec<Epoch>]) -> Refused<()> {
        if !self.rebuilt {
            self.rebuild(now)?;
        }
        if self
            .last_hb
            .is_none_or(|hb| now.saturating_sub(hb) >= self.clock.hb_s)
        {
            self.append(now, RecordKind::Heartbeat, Vec::new())?;
            self.last_hb = Some(now);
        }
        self.coverage(now)?;
        let resps = self.resps;
        for (r, slots) in resps.iter().zip(sched) {
            if self.me != r.owner && self.me != r.watchdog {
                continue;
            }
            let Ok(rev) = self.registry.revoked_at(r.id.as_str()) else {
                continue;
            };
            for &slot in slots {
                if slot > now {
                    break;
                }
                self.drive(r, slot, now, rev)?;
            }
        }
        Ok(())
    }

    fn coverage(&mut self, now: Epoch) -> Refused<()> {
        let peer = self.me.peer().name();
        let last = self
            .view
            .peer_hb
            .get(peer)
            .copied()
            .unwrap_or(self.clock.start);
        let stale = now.saturating_sub(last) > self.clock.hb_timeout_s;
        let reduced = self
            .view
            .cov
            .as_ref()
            .is_some_and(|c| c.eq_text("coverage_reduced"));
        let note = match (stale, reduced) {
            (true, false) => "coverage_reduced",
            (false, true) => "coverage_restored",
            _ => return Ok(()),
        };
        self.append(
            now,
            RecordKind::CoverageNote,
            vec![("note", Raw::text(note)), ("peer", Raw::text(peer))],
        )
    }

    // ------------------------------------------------------------ occurrence driver
    fn drive(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        rev: Option<Epoch>,
    ) -> Refused<()> {
        let occ = occ_of(r, slot)?;
        let exists = self.view.get(&occ).is_some();
        let state = self.view.state_of(&occ);
        if rev.is_some_and(|at| slot >= at) {
            return Ok(());
        }
        if matches!(
            state,
            Some(
                OccurrenceState::Done
                    | OccurrenceState::SkippedWithReason
                    | OccurrenceState::MissedAndReported
            )
        ) {
            return Ok(());
        }
        if rev.is_some_and(|at| now >= at) && state.is_none() {
            let unproven = self
                .view
                .get(&occ)
                .is_some_and(|v| v.has_unproven_attempt());
            return if exists && unproven {
                self.settle_revoked(r, slot, now, &occ)
            } else {
                self.close(r, slot, now, OccurrenceState::SkippedWithReason, "revoked")
            };
        }
        if self.me == r.owner {
            self.drive_owner(r, slot, &occ, state, now)
        } else {
            self.drive_watchdog(r, slot, &occ, state, now)
        }
    }

    fn settle_revoked(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        occ: &str,
    ) -> Refused<()> {
        if self.revoked_effects_confirmed(r, occ) {
            if matches!(self.mode, Mode::Plan { .. }) {
                return Ok(());
            }
            let takeover = self
                .view
                .get(occ)
                .is_some_and(|v| v.takeover_of(self.me_name()));
            let reason = if takeover {
                "takeover_late"
            } else {
                "confirmed"
            };
            return self.close(r, slot, now, OccurrenceState::Done, reason);
        }
        self.close_pending(r, slot, now, "revoked_in_flight")?;
        self.escalate(r, slot, now, "revoked_in_flight")
    }

    fn revoked_effects_confirmed(&self, r: &Responsibility, occ: &str) -> bool {
        let me = self.me_name();
        let Some(v) = self.view.get(occ) else {
            return false;
        };
        if r.effect_class == EffectClass::Fenced {
            return v
                .tokens
                .iter()
                .any(|t| t.node == me && t.resp == Some(Response::Confirmed));
        }
        let mine: Vec<_> = v
            .effects
            .values()
            .filter(|e| e.intent_nodes.iter().any(|n| n == me))
            .collect();
        !mine.is_empty() && mine.iter().all(|e| e.confirmed)
    }

    fn revoked_now(&self, r: &Responsibility, now: Epoch) -> bool {
        match self.registry.revoked_at(r.id.as_str()) {
            Err(_) => true,
            Ok(rev) => rev.is_some_and(|at| now >= at),
        }
    }

    fn close(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        state: OccurrenceState,
        reason: &str,
    ) -> Refused<()> {
        let occ = occ_of(r, slot)?;
        let me = self.me_name();
        let same = self.view.get(&occ).is_some_and(|v| {
            v.state == Some(state)
                && v.reason.as_deref() == Some(reason)
                && v.closed_by.as_deref() == Some(me)
        });
        if same {
            return Ok(());
        }
        self.append(
            now,
            RecordKind::OccurrenceClosed,
            vec![
                ("occ", Raw::text(&occ)),
                ("rid", Raw::text(r.id.as_str())),
                ("state", Raw::text(state.name())),
                ("reason", Raw::text(reason)),
            ],
        )
    }

    fn detect(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        certain: bool,
    ) -> Refused<()> {
        let occ = occ_of(r, slot)?;
        if self
            .view
            .get(&occ)
            .is_some_and(|v| v.detected.contains_key(self.me_name()))
        {
            return Ok(());
        }
        self.append(
            now,
            RecordKind::MissedDetected,
            vec![
                ("occ", Raw::text(&occ)),
                ("rid", Raw::text(r.id.as_str())),
                ("deadline", Raw::Int(slot.saturating_add(r.window_s))),
                ("owner_log_certain", Raw::Bool(certain)),
            ],
        )
    }

    fn close_missed(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        reason: &str,
    ) -> Refused<()> {
        self.detect(r, slot, now, true)?;
        self.close(r, slot, now, OccurrenceState::MissedAndReported, reason)
    }

    fn escalate(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        reason: &str,
    ) -> Refused<()> {
        let occ = occ_of(r, slot)?;
        if self.view.get(&occ).is_some_and(|v| v.escalated) {
            return Ok(());
        }
        self.append(
            now,
            RecordKind::Escalation,
            vec![
                ("occ", Raw::text(&occ)),
                ("rid", Raw::text(r.id.as_str())),
                ("reason", Raw::text(reason)),
            ],
        )
    }

    fn close_pending(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        reason: &str,
    ) -> Refused<()> {
        self.close(r, slot, now, OccurrenceState::PendingOrUnknown, reason)?;
        if !reason.starts_with("source_") {
            return Ok(());
        }
        let mut streak: i64 = 1;
        let mut k: i64 = 1;
        loop {
            // A hand-built record with a cadence below 1 has no earlier slot to count.
            if r.cadence_s < 1 {
                break;
            }
            let prior = slot.saturating_sub(k.saturating_mul(r.cadence_s));
            if prior < r.first_epoch_utc {
                break;
            }
            let pv = self.view.get(&occ_of(r, prior)?);
            let source_pending = pv.is_some_and(|pv| {
                pv.state == Some(OccurrenceState::PendingOrUnknown)
                    && pv
                        .reason
                        .as_deref()
                        .is_some_and(|x| x.starts_with("source_"))
            });
            if !source_pending {
                break;
            }
            streak += 1;
            k += 1;
        }
        if streak == self.settings.escalate_after {
            self.escalate(r, slot, now, "source_unknown_streak")?;
        }
        Ok(())
    }

    fn drive_owner(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        occ: &str,
        state: Option<OccurrenceState>,
        now: Epoch,
    ) -> Refused<()> {
        let no_intents = self.view.get(occ).is_none_or(|v| v.intents.is_empty());
        if no_intents {
            return if now <= slot.saturating_add(r.window_s) {
                self.execute(r, slot, now, false)
            } else {
                self.close_missed(r, slot, now, "never_started_past_window")
            };
        }
        if !self
            .view
            .get(occ)
            .is_some_and(|v| v.intents.contains_key(self.me_name()))
        {
            return Ok(());
        }
        if state.is_none() {
            self.advance(r, slot, now)
        } else {
            self.reconcile(r, slot, now, occ)
        }
    }

    fn owner_unresponsive(&self, r: &Responsibility, now: Epoch) -> bool {
        if let Mode::Plan { owner_fresh } = self.mode {
            return !owner_fresh;
        }
        let last = self
            .view
            .peer_hb
            .get(r.owner.name())
            .copied()
            .unwrap_or(self.clock.start);
        now.saturating_sub(last) > self.clock.hb_timeout_s
    }

    fn drive_watchdog(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        occ: &str,
        state: Option<OccurrenceState>,
        now: Epoch,
    ) -> Refused<()> {
        if now <= slot.saturating_add(r.window_s) {
            return Ok(());
        }
        let me = self.me_name();
        let (no_intents, mine) = self.view.get(occ).map_or((true, false), |v| {
            (v.intents.is_empty(), v.intents.contains_key(me))
        });
        if no_intents {
            self.detect(r, slot, now, false)?;
            if self.owner_unresponsive(r, now) {
                let takeover = r.takeover_allowed && self.mode == Mode::Step;
                if takeover {
                    return self.execute(r, slot, now, true);
                }
                return if state.is_none() {
                    self.close_pending(r, slot, now, "owner_unobserved")
                } else {
                    self.reconcile(r, slot, now, occ)
                };
            }
            if state.is_none() {
                return self.close_missed(r, slot, now, "owner_healthy_no_intent");
            }
            return Ok(());
        }
        if mine {
            return if state.is_none() {
                self.advance(r, slot, now)
            } else {
                self.reconcile(r, slot, now, occ)
            };
        }
        if state.is_none() {
            self.close_pending(r, slot, now, "started_unconfirmed")
        } else if self.owner_unresponsive(r, now) {
            self.reconcile(r, slot, now, occ)
        } else {
            Ok(())
        }
    }

    // ------------------------------------------------------------ execution
    fn execute(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        takeover: bool,
    ) -> Refused<()> {
        if self.mode != Mode::Step {
            return Ok(());
        }
        let occ = occ_of(r, slot)?;
        self.append(
            now,
            RecordKind::IntentWritten,
            vec![
                ("occ", Raw::text(&occ)),
                ("rid", Raw::text(r.id.as_str())),
                ("scope", Raw::text("occurrence")),
                ("takeover", Raw::Bool(takeover)),
            ],
        )?;
        self.advance(r, slot, now)
    }

    fn advance(&mut self, r: &Responsibility, slot: Epoch, now: Epoch) -> Refused<()> {
        if self.mode != Mode::Step {
            return Ok(());
        }
        match r.effect_class {
            EffectClass::Informational => self.advance_info(r, slot, now),
            EffectClass::Fenced => self.advance_fenced(r, slot, now, false),
        }
    }

    fn reconcile(&mut self, r: &Responsibility, slot: Epoch, now: Epoch, occ: &str) -> Refused<()> {
        let me = self.me_name();
        let (reason, mine) = self.view.get(occ).map_or((String::new(), false), |v| {
            (
                v.reason.clone().unwrap_or_default(),
                v.intents.contains_key(me),
            )
        });
        if reason.starts_with("source_") {
            return Ok(());
        }
        if r.effect_class == EffectClass::Fenced {
            if mine {
                if self.mode != Mode::Step {
                    return Ok(());
                }
                return self.advance_fenced(r, slot, now, false);
            }
            return self.count_reconcile(r, slot, now, occ);
        }
        if reason == "delivery_failed" {
            return Ok(());
        }
        if mine {
            if self.mode != Mode::Step {
                return Ok(());
            }
            self.advance_info(r, slot, now)
        } else {
            self.count_reconcile(r, slot, now, occ)
        }
    }

    /// The reconcile notes of this node for `occ`: `(n, last, existed)`.
    fn reconcile_count(&self, occ: &str) -> (i64, Option<Epoch>, bool) {
        self.view
            .get(occ)
            .and_then(|v| v.reconcile.get(self.me_name()))
            .map_or((0, None, false), |rc| (rc.n, rc.last, true))
    }

    /// The count the engine tests after writing a note: its local record is the live one when
    /// it already existed (so it moved), and a fresh zero when it did not.
    const fn count_after_note(n: i64, existed: bool) -> i64 {
        if existed { n.saturating_add(1) } else { n }
    }

    fn count_reconcile(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        occ: &str,
    ) -> Refused<()> {
        let (n, last, existed) = self.reconcile_count(occ);
        if n >= self.settings.reconcile_max {
            return self.escalate(r, slot, now, "reconcile_exhausted");
        }
        if last.is_some_and(|l| now < l.saturating_add(self.settings.reconcile_interval_s)) {
            return Ok(());
        }
        self.append(
            now,
            RecordKind::ReconcileNote,
            vec![
                ("occ", Raw::text(occ)),
                ("rid", Raw::text(r.id.as_str())),
                ("n", Raw::Int(n.saturating_add(1))),
            ],
        )?;
        if Self::count_after_note(n, existed).saturating_add(1) >= self.settings.reconcile_max {
            self.escalate(r, slot, now, "reconcile_exhausted")?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ informational procedure
    fn read_source(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
    ) -> Refused<Result<String, String>> {
        let occ = occ_of(r, slot)?;
        let rid = r.id.as_str();
        let bad = || Refusal::new("bad_config");
        let name = r.params.source.as_deref().ok_or_else(bad)?;
        let src = self.sources.and_then(|s| s.get(name)).ok_or_else(bad)?;
        let events = match check_source(&src.raw, now, src.max_age_s, &src.schema) {
            SourceCheck::Unknown(reason) => {
                self.append(
                    now,
                    RecordKind::SourceCheck,
                    vec![
                        ("occ", Raw::text(&occ)),
                        ("rid", Raw::text(rid)),
                        ("status", Raw::text("unknown")),
                        ("reason", Raw::text(reason.name())),
                    ],
                )?;
                let repaired = self.view.get(&occ).is_some_and(|v| v.repair);
                if reason == ReasonCode::SchemaDrift && !repaired {
                    self.append(
                        now,
                        RecordKind::RepairRequested,
                        vec![
                            ("occ", Raw::text(&occ)),
                            ("rid", Raw::text(rid)),
                            ("reason", Raw::text("schema_drift")),
                        ],
                    )?;
                }
                return Ok(Err(reason.name().to_owned()));
            }
            SourceCheck::Ok(events) => events,
        };
        let p = &r.params;
        let matches = |e: &Raw, key: &str, want: Option<&String>| {
            want.is_none_or(|w| e.get(key).is_some_and(|v| v.eq_text(w)))
        };
        let lookahead = i128::from(p.lookahead_s.unwrap_or(DEFAULT_LOOKAHEAD_S));
        let wide_now = i128::from(now);
        let mut in_window: Vec<&Raw> = events
            .iter()
            .filter(|e| {
                matches(e, "venue", p.venue.as_ref()) && matches(e, "city", p.city.as_ref())
            })
            .filter(|e| {
                e.get("start_epoch")
                    .and_then(Raw::as_wide_int)
                    .is_some_and(|s| wide_now <= s && s <= wide_now + lookahead)
            })
            .collect();
        let id_of = |e: &Raw| e.get("event_id").and_then(Raw::as_text).unwrap_or_default();
        let planned: Vec<String> = self
            .view
            .planned
            .keys()
            .filter(|(prid, _)| prid == rid)
            .map(|(_, k)| k.clone())
            .collect();
        let n_window = len_i64(in_window.len());
        let active = in_window
            .iter()
            .filter(|e| !e.get("status").is_some_and(|s| s.eq_text("cancelled")))
            .count();
        in_window.sort_by_key(|e| id_of(e));
        let versions = self.versions.ok_or_else(bad)?;
        let mut new: Vec<(String, &str)> = Vec::new();
        for e in in_window {
            let id = id_of(e);
            let key = event_key(&id, &versions.version(&event_compact(e)?));
            if planned.contains(&key) || new.iter().any(|(k, _)| *k == key) {
                continue;
            }
            let prefix = format!("{id}:");
            let prior = planned.iter().any(|k| k.starts_with(&prefix))
                || new.iter().any(|(k, _)| k.starts_with(&prefix));
            let cancelled = e.get("status").is_some_and(|s| s.eq_text("cancelled"));
            if cancelled && !prior {
                continue;
            }
            new.push((key, if prior { "update" } else { "new" }));
        }
        let result = if !new.is_empty() {
            "notify"
        } else if active == 0 {
            "no_events"
        } else {
            "no_changes"
        };
        self.append(
            now,
            RecordKind::SourceCheck,
            vec![
                ("occ", Raw::text(&occ)),
                ("rid", Raw::text(rid)),
                ("status", Raw::text("ok")),
                ("result", Raw::text(result)),
                ("n_window", Raw::Int(n_window)),
                (
                    "new_keys",
                    Raw::List(new.iter().map(|(k, _)| Raw::text(k)).collect()),
                ),
            ],
        )?;
        for (key, kind) in &new {
            self.append(
                now,
                RecordKind::IntentWritten,
                vec![
                    ("occ", Raw::text(&occ)),
                    ("rid", Raw::text(rid)),
                    ("scope", Raw::text("effect")),
                    ("key", Raw::text(key)),
                    ("effect_kind", Raw::text(kind)),
                ],
            )?;
        }
        Ok(Ok(result.to_owned()))
    }

    fn advance_info(&mut self, r: &Responsibility, slot: Epoch, now: Epoch) -> Refused<()> {
        let occ = occ_of(r, slot)?;
        let me = self.me_name();
        let deadline = slot.saturating_add(r.window_s);
        let mine: Vec<_> = self
            .view
            .get(&occ)
            .map(|v| v.checks.iter().filter(|c| c.node == me).cloned().collect())
            .unwrap_or_default();
        if !mine.iter().any(|c| c.status.eq_text("ok")) {
            if let Some(last) = mine.last() {
                if self.view.state_of(&occ).is_some() {
                    return Ok(());
                }
                let why = last.reason.as_text().filter(|t| !t.is_empty());
                let reason = format!("source_{}", why.as_deref().unwrap_or("unknown"));
                if len_i64(mine.len()) > self.settings.source_retries {
                    return self.close_pending(r, slot, now, &reason);
                }
                if now < last.t.saturating_add(self.settings.source_retry_s) {
                    if now > deadline {
                        self.close_pending(r, slot, now, &reason)?;
                    }
                    return Ok(());
                }
            }
            if let Err(info) = self.read_source(r, slot, now)? {
                let n_checks = len_i64(mine.len()).saturating_add(1);
                if n_checks > self.settings.source_retries
                    || now.saturating_add(self.settings.source_retry_s) > deadline
                {
                    self.close_pending(r, slot, now, &format!("source_{info}"))?;
                }
                return Ok(());
            }
        }
        self.advance_effects(r, slot, now)
    }

    fn advance_effects(&mut self, r: &Responsibility, slot: Epoch, now: Epoch) -> Refused<()> {
        let occ = occ_of(r, slot)?;
        let me = self.me_name();
        let p = &r.params;
        let deadline = slot.saturating_add(r.window_s);
        let takeover = self.view.get(&occ).is_some_and(|v| v.takeover_of(me));
        let done_reason = if takeover {
            "takeover_late"
        } else {
            "confirmed"
        };
        let keys: Vec<String> = self
            .view
            .get(&occ)
            .map(|v| {
                v.effects
                    .iter()
                    .filter(|(_, e)| e.intent_nodes.iter().any(|n| n == me))
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        if keys.is_empty() {
            let reason = if takeover {
                "takeover_late"
            } else {
                "fresh_check"
            };
            return self.close(r, slot, now, OccurrenceState::Done, reason);
        }
        let fallback = p.fallback_channel.clone();
        let s = self.settings;
        let max_total = s.primary_attempts.saturating_add(if fallback.is_some() {
            s.fallback_attempts
        } else {
            0
        });
        let revoked_now = self
            .registry
            .revoked_at(r.id.as_str())
            .ok()
            .flatten()
            .is_some_and(|at| now >= at);
        let mut exhausted = false;
        let mut unfinished = false;
        for key in &keys {
            let Some(e) = self.view.get(&occ).and_then(|v| v.effects.get(key)) else {
                continue;
            };
            if e.confirmed {
                continue;
            }
            let my: Vec<_> = e.attempts.iter().filter(|a| a.node == me).collect();
            let n = len_i64(my.len());
            let ready = match my.last() {
                None => true,
                Some(a) if a.resp == Some(Response::Failed) => {
                    now >= a.t.saturating_add(s.retry_backoff_s)
                }
                Some(a) if a.resp.is_none() => now >= a.t.saturating_add(s.ack_timeout_s),
                Some(_) => false,
            };
            if n >= max_total {
                if ready {
                    exhausted = true;
                }
                continue;
            }
            unfinished = true;
            if ready && !revoked_now {
                let channel = match &fallback {
                    Some(fb) if n >= s.primary_attempts => fb.clone(),
                    _ => p.channel.clone().ok_or(Refusal::new("bad_config"))?,
                };
                self.send_notify(&occ, key, &channel, n.saturating_add(1), now)?;
            }
        }
        let Some(v) = self.view.get(&occ) else {
            return Ok(());
        };
        let left: Vec<&String> = keys
            .iter()
            .filter(|k| !v.effects.get(*k).is_some_and(|e| e.confirmed))
            .collect();
        let open = v.state.is_none();
        if left.is_empty() {
            return self.close(r, slot, now, OccurrenceState::Done, done_reason);
        }
        if exhausted && !unfinished {
            let failed = left.iter().all(|k| {
                v.effects
                    .get(*k)
                    .and_then(|e| e.attempts.last())
                    .is_some_and(|a| a.resp == Some(Response::Failed))
            });
            if open {
                let reason = if failed {
                    "delivery_failed"
                } else {
                    "delivery_unconfirmed"
                };
                self.close_pending(r, slot, now, reason)?;
            }
            return self.escalate(r, slot, now, "delivery_exhausted");
        }
        if now > deadline && open {
            return self.close_pending(r, slot, now, "delivery_unconfirmed");
        }
        Ok(())
    }

    fn send_notify(
        &mut self,
        occ: &str,
        key: &str,
        channel: &str,
        no: i64,
        now: Epoch,
    ) -> Refused<()> {
        self.append(
            now,
            RecordKind::EffectAttempted,
            vec![
                ("occ", Raw::text(occ)),
                ("key", Raw::text(key)),
                ("channel", Raw::text(channel)),
                ("no", Raw::Int(no)),
            ],
        )?;
        self.sends.push(Send::Notify {
            sender: self.me,
            occ: occ.to_owned(),
            key: key.to_owned(),
            channel: channel.to_owned(),
            no,
            arrive: now,
        });
        Ok(())
    }

    // ------------------------------------------------------------ fenced procedure
    fn target_name(r: &Responsibility) -> Refused<String> {
        r.params.target.clone().ok_or(Refusal::new("bad_config"))
    }

    fn fence(&mut self, name: &str) -> &mut LeaseFence {
        self.targets.entry(name.to_owned()).or_default()
    }

    fn advance_fenced(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        again: bool,
    ) -> Refused<()> {
        let occ = occ_of(r, slot)?;
        let me = self.me_name();
        let target = Self::target_name(r)?;
        let deadline = slot.saturating_add(r.window_s);
        let (takeover, attempted, last) = self.view.get(&occ).map_or((false, false, None), |v| {
            (
                v.takeover_of(me),
                v.attempted,
                v.tokens
                    .iter()
                    .filter(|t| t.node == me)
                    .next_back()
                    .cloned(),
            )
        });
        let Some(last) = last else {
            if attempted {
                return Ok(());
            }
            if now > deadline && !takeover {
                return self.close_missed(r, slot, now, "no_attempt_past_window");
            }
            if self.revoked_now(r, now) {
                return Ok(());
            }
            let Ok(token) = self.fence(&target).acquire() else {
                return self.target_unreachable(r, slot, now, &occ, takeover);
            };
            match self.fence(&target).lookup(&occ) {
                super::fence::Lookup::Applied => {
                    self.append(
                        now,
                        RecordKind::EffectConfirmed,
                        vec![
                            ("occ", Raw::text(&occ)),
                            ("token", Raw::Int(token)),
                            ("reconciled", Raw::Bool(true)),
                        ],
                    )?;
                    return self.close(r, slot, now, OccurrenceState::Done, "reconciled_applied");
                }
                super::fence::Lookup::Unreachable => return Ok(()),
                super::fence::Lookup::NotApplied => {}
            }
            self.send_apply(&occ, token, &target, now)?;
            if !again {
                self.advance_fenced(r, slot, now, true)?;
            }
            return Ok(());
        };
        match last.resp {
            Some(Response::Confirmed) => {
                let reason = if takeover {
                    "takeover_late"
                } else {
                    "confirmed"
                };
                self.close(r, slot, now, OccurrenceState::Done, reason)
            }
            Some(Response::Rejected) => {
                let parked = self.view.get(&occ).is_some_and(|v| {
                    v.state == Some(OccurrenceState::PendingOrUnknown)
                        && v.reason.as_deref() == Some("rejected_unapplied")
                });
                if parked {
                    return Ok(());
                }
                if self.fence(&target).acquire().is_err() {
                    return self.target_unreachable(r, slot, now, &occ, takeover);
                }
                if self.fence(&target).lookup(&occ) == super::fence::Lookup::Applied {
                    self.close(
                        r,
                        slot,
                        now,
                        OccurrenceState::SkippedWithReason,
                        "fenced_out",
                    )
                } else {
                    self.close_pending(r, slot, now, "rejected_unapplied")?;
                    self.escalate(r, slot, now, "rejected_unapplied")
                }
            }
            _ => {
                if now >= last.t.saturating_add(self.settings.ack_timeout_s) {
                    self.fenced_reconcile(r, slot, now, &occ, &target)?;
                }
                if self.view.state_of(&occ).is_none() && now > deadline {
                    self.close_pending(r, slot, now, "started_unconfirmed")?;
                }
                Ok(())
            }
        }
    }

    fn target_unreachable(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        occ: &str,
        takeover: bool,
    ) -> Refused<()> {
        let mut bound = slot.saturating_add(r.window_s);
        if takeover {
            if let Some(intent) = self
                .view
                .get(occ)
                .and_then(|v| v.intents.get(self.me_name()))
            {
                bound = intent.t.saturating_add(r.window_s);
            }
        }
        if self.view.state_of(occ).is_none() && now > bound {
            self.close_pending(r, slot, now, "target_unreachable")?;
            self.escalate(r, slot, now, "target_unreachable")?;
        }
        Ok(())
    }

    fn fenced_reconcile(
        &mut self,
        r: &Responsibility,
        slot: Epoch,
        now: Epoch,
        occ: &str,
        target: &str,
    ) -> Refused<()> {
        let (n, last, existed) = self.reconcile_count(occ);
        if n >= self.settings.reconcile_max {
            return self.escalate(r, slot, now, "reconcile_exhausted");
        }
        if last.is_some_and(|l| now < l.saturating_add(self.settings.reconcile_interval_s)) {
            return Ok(());
        }
        self.append(
            now,
            RecordKind::ReconcileNote,
            vec![
                ("occ", Raw::text(occ)),
                ("rid", Raw::text(r.id.as_str())),
                ("n", Raw::Int(n.saturating_add(1))),
            ],
        )?;
        let (token, found) = match self.fence(target).acquire() {
            Ok(token) => (Raw::Int(token), self.fence(target).lookup(occ)),
            Err(_) => (Raw::Null, super::fence::Lookup::Unreachable),
        };
        if found == super::fence::Lookup::Applied {
            self.append(
                now,
                RecordKind::EffectConfirmed,
                vec![
                    ("occ", Raw::text(occ)),
                    ("token", token),
                    ("reconciled", Raw::Bool(true)),
                ],
            )?;
            return self.close(r, slot, now, OccurrenceState::Done, "reconciled_applied");
        }
        if Self::count_after_note(n, existed).saturating_add(1) >= self.settings.reconcile_max {
            self.escalate(r, slot, now, "reconcile_exhausted")?;
        }
        Ok(())
    }

    fn send_apply(&mut self, occ: &str, token: Lease, target: &str, now: Epoch) -> Refused<()> {
        self.append(
            now,
            RecordKind::EffectAttempted,
            vec![
                ("occ", Raw::text(occ)),
                ("token", Raw::Int(token)),
                ("target", Raw::text(target)),
            ],
        )?;
        self.sends.push(Send::Apply {
            sender: self.me,
            occ: occ.to_owned(),
            token,
            target: target.to_owned(),
            arrive: now,
        });
        Ok(())
    }
}

/// One decision of one node at `world.now` (engine `Node.step` with its callees).
///
/// # Errors
/// `bad_config` for an inconsistent world (duplicate ids, a window shorter than a tick, an
/// informational responsibility without its source or channel, a fenced one without a target),
/// `too_many_occurrences` for a schedule past the limit, and any refusal of a log append the
/// step makes (for example `log_time_backwards` when a log runs past `now`).
pub fn node_step(world: &StepWorld, versions: &dyn EventVersioner) -> Refused<StepOutcome> {
    let bad = || Refusal::new("bad_config");
    let resps = &world.responsibilities;
    let mut sched = Vec::with_capacity(resps.len());
    for (i, r) in resps.iter().enumerate() {
        if resps[..i].iter().any(|o| o.id == r.id) || r.window_s < world.clock.tick_s {
            return Err(bad());
        }
        let wired = match r.effect_class {
            EffectClass::Informational => {
                r.params
                    .source
                    .as_ref()
                    .is_some_and(|s| world.sources.contains_key(s))
                    && r.params.channel.is_some()
            }
            EffectClass::Fenced => r.params.target.is_some(),
        };
        if !wired {
            return Err(bad());
        }
        sched.push(occurrences_between(r, world.clock.start, world.clock.end)?);
    }
    let mut targets = world.targets.clone();
    for r in resps {
        if let Some(name) = &r.params.target {
            targets.entry(name.clone()).or_default();
        }
    }
    let mut stepper = Stepper {
        me: world.node,
        mode: Mode::Step,
        log: world.own_log.clone(),
        replica: world.peer_log.records().to_vec(),
        view: View::default(),
        rebuilt: false,
        last_hb: None,
        clock: world.clock,
        settings: world.settings,
        resps,
        registry: world.registry.clone(),
        sources: Some(&world.sources),
        targets,
        versions: Some(versions),
        sends: Vec::new(),
    };
    if !world.restart {
        let at = world
            .own_log
            .records()
            .last()
            .map_or(world.clock.start, |r| r.t);
        stepper.rebuild(at)?;
    }
    let before = stepper.log.len();
    stepper.step(world.now, &sched)?;
    let occurrences_after = stepper
        .view
        .occ
        .iter()
        .filter_map(|(occ, v)| {
            Some((
                occ.clone(),
                ClosureSummary {
                    state: v.state?,
                    reason: v.reason.clone()?,
                    closed_by: v.closed_by.clone()?,
                    closed_t: v.closed_t?,
                },
            ))
        })
        .collect();
    Ok(StepOutcome {
        appended: stepper.log.records()[before..].to_vec(),
        sends: stepper.sends,
        targets_after: stepper.targets,
        occurrences_after,
    })
}

/// The record kinds a reconcile plan may hold.
pub const PLAN_KINDS: [RecordKind; 5] = [
    RecordKind::MissedDetected,
    RecordKind::OccurrenceClosed,
    RecordKind::Escalation,
    RecordKind::CoverageNote,
    RecordKind::ReconcileNote,
];

/// The plan-only watchdog reconcile of one responsibility at `now` over `slots`: the records
/// the watchdog would append (detections, closures, escalations, reconcile notes), computed
/// from both logs and never carried out. It is the engine's watchdog drive with every effect,
/// source read and takeover removed: an occurrence with no intent past its window closes
/// `missed_and_reported` / `owner_healthy_no_intent` when the owner was observed and
/// `pending_or_unknown` / `owner_unobserved` when it was not; an owner intent with no closure
/// closes `pending_or_unknown` / `started_unconfirmed`; a revoked open occurrence closes
/// `skipped_with_reason` / `revoked`, or `pending_or_unknown` / `revoked_in_flight` with an
/// escalation when an attempt may have taken effect. Running the plan's records through the
/// log and planning again at the same `now` yields an empty plan.
///
/// # Errors
/// `bad_epoch` for a slot outside the occurrence range, any refusal of the scratch log append
/// (for example `log_time_backwards` when the watchdog's log runs past `now`), and
/// `plan_kind` should a planned record fall outside [`PLAN_KINDS`] (fail closed).
pub fn reconcile(
    resp: &Responsibility,
    logs: &LogPair,
    now: Epoch,
    slots: &[Epoch],
    obs: &Observations,
) -> Refused<Vec<LogRecord>> {
    let me = resp.watchdog;
    let (own, peer) = match me {
        NodeId::Primary => (&logs.primary, &logs.watchdog),
        NodeId::Watchdog => (&logs.watchdog, &logs.primary),
    };
    let one = std::slice::from_ref(resp);
    let mut stepper = Stepper {
        me,
        mode: Mode::Plan {
            owner_fresh: obs.owner_heartbeat_fresh,
        },
        log: own.clone(),
        replica: peer.records().to_vec(),
        view: View::default(),
        rebuilt: true,
        last_hb: None,
        clock: Clock {
            start: 0,
            end: now,
            tick_s: 1,
            hb_s: 1,
            hb_timeout_s: 1,
        },
        settings: obs.settings,
        resps: one,
        registry: Registry {
            reachable: true,
            revoked: obs
                .revoked_at
                .map(|at| (resp.id.as_str().to_owned(), at))
                .into_iter()
                .collect(),
        },
        sources: None,
        targets: BTreeMap::new(),
        versions: None,
        sends: Vec::new(),
    };
    stepper.view = View::fold(&[own.records(), peer.records()], Some(me.name()));
    let before = stepper.log.len();
    for &slot in slots {
        if slot > now {
            break;
        }
        stepper.drive(resp, slot, now, obs.revoked_at)?;
    }
    let plan = stepper.log.records()[before..].to_vec();
    let allowed = plan.iter().all(|rec| {
        PLAN_KINDS.contains(&rec.kind)
            && (rec.kind != RecordKind::OccurrenceClosed || !rec.get("state").eq_text("done"))
    });
    if !allowed || !stepper.sends.is_empty() {
        return Err(Refusal::new("plan_kind"));
    }
    Ok(plan)
}
