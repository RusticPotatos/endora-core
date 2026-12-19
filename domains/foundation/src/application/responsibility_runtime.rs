//! The durable responsibility runtime (Slice 7b.3, ADR 0158): [`Core::tick_responsibilities`].
//!
//! It holds no rule of its own. One tick, in order: read the slot this machine is bound as (none:
//! nothing at all); prefetch and filter the responsibilities (fenced ones and windows below the
//! tick are refused with a word, a revoked one retires once every earlier slot settled) and take
//! at most 16 round robin; run the pure step once as a probe with every source unanswered, to
//! learn which sources are due; fetch each due source once; then run the one authoritative step
//! inside the store's write transaction over freshly read rows (a revoke made during the fetch is
//! seen) and persist what it appended in that same transaction. Only after the commit are the
//! step's sends delivered, at most 32 per tick, and the answers written back in one more
//! transaction. Every key is the domain's effect key, so a retry after a crash or an uncertain
//! answer is the same effect and an idempotent receiver takes it once.
//!
//! The clock is anchored: each responsibility's anchor is its first slot that is not settled, so
//! a slot missed during downtime is driven later and closed by the domain, never dropped. A
//! range wider than the compiled limits is stepped in catch-up batches, apart from the live ones.
//! Times are Core's clock; the contract's whole seconds are the milliseconds floored.

use std::collections::{BTreeMap, BTreeSet};

use endora_kernel::AppError;
use serde_json::Value;

use super::core::Core;
use super::ports::{
    Delivery, DeliveryOutcome, DeliverySink, FetchFault, FetchResult, SlotView, SourceFetcher,
};
use super::responsibility::{
    DETAIL_KEYS, OWNER_HEARTBEAT_TIMEOUT_MS, ceil_s, corrupt, log_pair, plan, raw_to_json,
};
use crate::domain::responsibility::{
    Clock, ClosureState, EffectClass, LogRecord, MAX_OCCURRENCES, MAX_TICKS, NodeId, Raw, Reason,
    RecordKind, Registry, Send, Settings, SourceFeed, StepWorld, View, node_step,
};
use crate::infrastructure::{LogEntry, NewLogRow, Sha256Versioner, StoredResponsibility, TickRows};

type Res<T> = Result<T, AppError>;

/// The most responsibilities one tick steps (round robin over the rest).
pub const MAX_RESPONSIBILITIES_PER_TICK: usize = 16;
/// The most source fetches one tick makes; a due source over it is unreachable for the tick.
pub const MAX_SOURCE_FETCHES_PER_TICK: usize = 8;
/// The most deliveries one tick makes; the rest are retried by the domain under the same key.
pub const MAX_DELIVERIES_PER_TICK: usize = 32;
/// The longest tick when responsibilities are on: three missed ticks stay under the owner
/// heartbeat timeout of 240 s.
pub const MAX_EVERY_S: i64 = 80;

/// How long after its window a `pending_or_unknown` slot may still be retried or reconciled by
/// the domain; past it the slot counts as settled (it stays reported, never dropped).
#[must_use]
pub const fn retry_horizon_s(s: &Settings) -> i64 {
    s.ack_timeout_s * (s.primary_attempts + s.fallback_attempts)
        + 2 * s.retry_backoff_s
        + s.reconcile_interval_s * s.reconcile_max
}

/// One configured source feed: the two values the step needs besides the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceConfig {
    /// The schema word the document must carry.
    pub schema: String,
    /// The oldest a fresh document may be, in seconds.
    pub max_age_s: i64,
}

/// The per-tick caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TickCaps {
    /// Responsibilities stepped per tick.
    pub responsibilities: usize,
    /// Source fetches per tick.
    pub fetches: usize,
    /// Deliveries per tick.
    pub deliveries: usize,
}

impl Default for TickCaps {
    fn default() -> Self {
        Self {
            responsibilities: MAX_RESPONSIBILITIES_PER_TICK,
            fetches: MAX_SOURCE_FETCHES_PER_TICK,
            deliveries: MAX_DELIVERIES_PER_TICK,
        }
    }
}

/// What a tick is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickParams {
    /// Seconds between ticks (`--every`), 1 to [`MAX_EVERY_S`].
    pub every_s: i64,
    /// The configured sources by name.
    pub sources: BTreeMap<String, SourceConfig>,
    /// The caps.
    pub caps: TickCaps,
}

/// What a process keeps between its ticks (a one-shot process starts fresh).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TickState {
    /// True on the first tick of a process.
    pub restart: bool,
    /// The last responsibility id stepped (round robin).
    pub cursor: Option<String>,
    /// Each responsibility's anchor, a cache (whole seconds).
    pub anchors: BTreeMap<String, i64>,
    /// When the catch-up gate closed (milliseconds; `None` while it is not closed).
    pub catch_up_since: Option<i64>,
    /// Frames applied over every cursor when the gate closed.
    pub catch_up_frames: i64,
    /// Whether this process is past the catch-up gate.
    pub caught_up: bool,
}

impl TickState {
    /// The state of a fresh process.
    #[must_use]
    pub fn fresh() -> Self {
        Self {
            restart: true,
            ..Self::default()
        }
    }
}

/// What one tick did (process memory only: nothing here is persisted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickRun {
    /// The node this machine stepped as.
    pub node: NodeId,
    /// Responsibilities stepped and committed, in id order.
    pub stepped: Vec<String>,
    /// Responsibilities not stepped, with their word.
    pub skipped: Vec<(String, &'static str)>,
    /// Responsibilities the step refused this tick, with the refusal code.
    pub refused: Vec<(String, String)>,
    /// Whether a batch's clock ended before now (a catch-up batch).
    pub catch_up: bool,
    /// Each source fetched (or given up at the cap) and its fault, if any.
    pub fetches: Vec<(String, Option<FetchFault>)>,
    /// Each delivery made, by key, and its answer.
    pub deliveries: Vec<(String, DeliveryOutcome)>,
    /// Sends not attempted because of the delivery cap.
    pub deferred: u32,
    /// Sends not attempted because the planning intent named no `new` or `update` kind.
    pub kind_unknown: u32,
    /// Rows the steps appended.
    pub rows: u32,
    /// `effect_confirmed` rows written back.
    pub confirmed_rows: u32,
    /// `effect_failed` rows written back.
    pub failed_rows: u32,
    /// Answers not written: their occurrence is at or after a revocation.
    pub writeback_refused: u32,
    /// The answer write-back failed (`WRITEBACK_FAILED`): nothing was re-sent this tick.
    pub writeback_failed: bool,
}

impl TickRun {
    const fn new(node: NodeId) -> Self {
        Self {
            node,
            stepped: Vec::new(),
            skipped: Vec::new(),
            refused: Vec::new(),
            catch_up: false,
            fetches: Vec::new(),
            deliveries: Vec::new(),
            deferred: 0,
            kind_unknown: 0,
            rows: 0,
            confirmed_rows: 0,
            failed_rows: 0,
            writeback_refused: 0,
            writeback_failed: false,
        }
    }
}

/// The outcome of one tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TickReport {
    /// No live slot binding: nothing was fetched, written or sent.
    Unbound,
    /// The tick ran.
    Ran(TickRun),
}

/// Persisted evidence of one responsibility (`responsibility audit ID`): counts from the stored
/// rows only. What a receiver really got, what the world really held and which ticks a machine
/// really lived are not in any store: [`ResponsibilityAudit::ORACLE_ONLY`] names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponsibilityAudit {
    /// Rows by record kind (this responsibility's rows).
    pub kinds: BTreeMap<String, u64>,
    /// Closures by state.
    pub closures: BTreeMap<String, u64>,
    /// `downtime_gap` rows (node-level, both nodes).
    pub downtime_gaps: u64,
}

impl ResponsibilityAudit {
    /// The simulation ground truth no store holds: always printed `not_observable`.
    pub const ORACLE_ONLY: [&'static str; 4] =
        ["deliveries", "effects_truth", "source_truth", "alive_ticks"];
}

/// One send the step made, ready to deliver after the commit.
struct Pending {
    delivery: Delivery,
    scheduled_ms: i64,
}

enum StepErr {
    Refused(String),
    Missing(Vec<String>),
    App(AppError),
}

/// `rid@seconds` split.
fn occ_parts(occ: &str) -> Option<(&str, i64)> {
    let (rid, secs) = occ.rsplit_once('@')?;
    Some((rid, secs.parse().ok()?))
}

/// A stored row from one record the step appended.
fn record_row(node: NodeId, rec: &LogRecord) -> Res<NewLogRow> {
    let unstorable = |what: &str| corrupt(format!("a stepped record cannot be stored: {what}"));
    let mut row = NewLogRow {
        node,
        responsibility: None,
        occurrence_id: None,
        scheduled_ms: None,
        kind: rec.kind,
        state: None,
        reason: None,
        dedupe_key: None,
        fence_token: None,
        detail: String::new(),
        at_ms: rec.t.checked_mul(1000).ok_or_else(|| unstorable("time"))?,
    };
    let mut rid: Option<String> = None;
    let mut detail = serde_json::Map::new();
    for (k, v) in &rec.fields {
        match k.as_str() {
            "occ" => {
                let occ = v.as_text().ok_or_else(|| unstorable("occ"))?;
                let (r, secs) = occ_parts(&occ).ok_or_else(|| unstorable("occ"))?;
                row.responsibility = Some(r.to_owned());
                row.scheduled_ms = Some(secs.checked_mul(1000).ok_or_else(|| unstorable("occ"))?);
                row.occurrence_id = Some(occ.clone());
            }
            "rid" => rid = Some(v.as_text().ok_or_else(|| unstorable("rid"))?),
            "state" => {
                row.state = Some(ClosureState::from_raw(v).ok_or_else(|| unstorable("state"))?)
            }
            "reason" => {
                row.reason = Some(
                    v.as_text()
                        .and_then(|t| Reason::from_name(&t))
                        .ok_or_else(|| unstorable("reason"))?,
                );
            }
            "key" => row.dedupe_key = Some(v.as_text().ok_or_else(|| unstorable("key"))?),
            "token" => row.fence_token = Some(v.as_int().ok_or_else(|| unstorable("token"))?),
            other if DETAIL_KEYS.contains(&other) => {
                detail.insert(
                    other.to_owned(),
                    raw_to_json(v).ok_or_else(|| unstorable(other))?,
                );
            }
            other => return Err(unstorable(other)),
        }
    }
    if rid.is_some() && rid != row.responsibility {
        return Err(unstorable("rid"));
    }
    row.detail = Value::Object(detail).to_string();
    Ok(row)
}

/// The step world of one batch from a read set.
fn world_of(
    node: NodeId,
    now: i64,
    restart: bool,
    clock: Clock,
    read: &TickRows,
    params: &TickParams,
    fetched: &BTreeMap<String, Raw>,
) -> Res<StepWorld> {
    let logs = log_pair(&read.rows)?;
    let (own_log, peer_log) = match node {
        NodeId::Primary => (logs.primary, logs.watchdog),
        NodeId::Watchdog => (logs.watchdog, logs.primary),
    };
    // The pure rules count whole seconds. Every other reader of a revoke (the schedule trigger,
    // `anchor_of`, `prefetch`, the write-back) sees it at `ceil_s(revoked_ms)`, so a slot inside
    // the revoke's own second is a pre-revoke occurrence that must settle before the
    // responsibility retires: once the tick is at or past that second the domain sees the same
    // `ceil_s`. During the revoke's own second it sees the floor, so the slot of that second is
    // skipped and no effect can be emitted after the revoke (R314 B1).
    let revoked = read
        .responsibilities
        .iter()
        .filter_map(|s| {
            s.revoked_ms.map(|ms| {
                let at = if now >= ceil_s(ms) {
                    ceil_s(ms)
                } else {
                    ms.div_euclid(1000)
                };
                (s.record.id.as_str().to_owned(), at)
            })
        })
        .collect();
    let sources = params
        .sources
        .iter()
        .map(|(name, cfg)| {
            (
                name.clone(),
                SourceFeed {
                    schema: cfg.schema.clone(),
                    max_age_s: cfg.max_age_s,
                    raw: fetched.get(name).cloned().unwrap_or(Raw::Null),
                },
            )
        })
        .collect();
    Ok(StepWorld {
        node,
        now,
        restart,
        clock,
        settings: Settings::DEFAULT,
        responsibilities: read
            .responsibilities
            .iter()
            .map(|s| s.record.clone())
            .collect(),
        own_log,
        peer_log,
        registry: Registry {
            reachable: true,
            revoked,
        },
        sources,
        targets: BTreeMap::new(),
    })
}

/// The sources named by the `source_check` records among `appended`.
fn due_sources(appended: &[LogRecord], read: &TickRows) -> BTreeSet<String> {
    appended
        .iter()
        .filter(|r| r.kind == RecordKind::SourceCheck)
        .filter_map(|r| r.text("rid"))
        .filter_map(|rid| {
            read.responsibilities
                .iter()
                .find(|s| s.record.id.as_str() == rid)
                .and_then(|s| s.record.params.source.clone())
        })
        .collect()
}

/// The first slot of `r` at or after `t`.
fn slot_at_or_after(first: i64, cadence: i64, t: i64) -> i64 {
    if t <= first {
        return first;
    }
    let k = (t - first).div_euclid(cadence) + i64::from((t - first).rem_euclid(cadence) != 0);
    first.saturating_add(k.saturating_mul(cadence))
}

/// The first slot a machine may report for a responsibility: the first at or after
/// `max(first_epoch, created, grant_received)` (whole seconds; Slice 8d section 6, amendment 2).
/// The owner passes `i64::MIN` for the grant.
#[must_use]
pub fn anchor_floor(
    first_epoch_s: i64,
    cadence_s: i64,
    created_s: i64,
    grant_received_s: i64,
) -> i64 {
    let lower = first_epoch_s.max(created_s).max(grant_received_s);
    slot_at_or_after(first_epoch_s, cadence_s.max(1), lower)
}

/// A responsibility's anchor: its first slot at or after creation that is not settled (at most
/// `MAX_OCCURRENCES` slots scanned per call, from the cached anchor).
fn anchor_of(
    stored: &StoredResponsibility,
    grant_s: Option<i64>,
    rows: &[LogEntry],
    cached: Option<i64>,
    now: i64,
    horizon: i64,
) -> i64 {
    let r = &stored.record;
    let cadence = r.cadence_s.max(1);
    let first = anchor_floor(
        r.first_epoch_utc,
        r.cadence_s,
        ceil_s(stored.created_ms),
        grant_s.unwrap_or(i64::MIN),
    );
    let mut slot = cached.map_or(first, |c| c.max(first));
    let mut final_closed: BTreeSet<i64> = BTreeSet::new();
    let mut pending: BTreeSet<i64> = BTreeSet::new();
    for e in rows {
        let Some(s) = e.scheduled_ms.map(|ms| ms.div_euclid(1000)) else {
            continue;
        };
        match (e.kind, e.state) {
            (RecordKind::Escalation, _)
            | (
                RecordKind::OccurrenceClosed,
                Some(
                    ClosureState::Done
                    | ClosureState::SkippedWithReason
                    | ClosureState::MissedAndReported,
                ),
            ) => {
                final_closed.insert(s);
            }
            (RecordKind::OccurrenceClosed, Some(ClosureState::PendingOrUnknown)) => {
                pending.insert(s);
            }
            _ => {}
        }
    }
    let revoked_s = stored.revoked_ms.map(ceil_s);
    for _ in 0..MAX_OCCURRENCES {
        if revoked_s.is_some_and(|rv| slot >= rv) {
            break;
        }
        let settled = final_closed.contains(&slot)
            || (pending.contains(&slot) && now > slot + r.window_s + horizon);
        if !settled {
            break;
        }
        slot = slot.saturating_add(cadence);
    }
    slot
}

/// The anchored clock of a batch: from its earliest anchor to the next tick, cut so that it
/// spans at most `MAX_TICKS` ticks and no responsibility has more than `MAX_OCCURRENCES` slots.
fn plan_clock(batch: &[(StoredResponsibility, i64)], now: i64, every: i64) -> Clock {
    let start = batch
        .iter()
        .map(|(_, a)| *a)
        .min()
        .unwrap_or(now)
        .min(now)
        .max(0);
    let span = i64::try_from(MAX_OCCURRENCES).unwrap_or(i64::MAX) - 1;
    let mut end = now
        .saturating_add(every)
        .min(start.saturating_add((MAX_TICKS - 1).saturating_mul(every)));
    for (s, _) in batch {
        let r = &s.record;
        let first_in = slot_at_or_after(r.first_epoch_utc, r.cadence_s.max(1), start);
        end = end.min(first_in.saturating_add(span.saturating_mul(r.cadence_s.max(1))));
    }
    Clock {
        start,
        end: end.max(start),
        tick_s: every,
        hb_s: every,
        hb_timeout_s: (OWNER_HEARTBEAT_TIMEOUT_MS / 1000).max(every.saturating_mul(3)),
    }
}

fn bad(message: &str) -> AppError {
    AppError::BadRequest {
        message: message.to_owned(),
    }
}

/// The per-tick working set.
struct Tick<'a> {
    node: NodeId,
    now: i64,
    restart: bool,
    params: &'a TickParams,
    fetcher: &'a dyn SourceFetcher,
    fetched: BTreeMap<String, Raw>,
    pending: Vec<Pending>,
    run: TickRun,
}

impl Tick<'_> {
    fn fetch(&mut self, names: impl IntoIterator<Item = String>) {
        for name in names {
            if self.fetched.contains_key(&name) {
                continue;
            }
            let fetches = self
                .run
                .fetches
                .iter()
                .filter(|(_, f)| *f != Some(FetchFault::FetchCap));
            let result = if fetches.count() >= self.params.caps.fetches {
                FetchResult::Unreachable(FetchFault::FetchCap)
            } else {
                self.fetcher.fetch(&name)
            };
            self.run.fetches.push((name.clone(), result.fault()));
            self.fetched.insert(name, result.into_raw());
        }
    }
}

impl Core {
    /// One tick of the responsibility runtime (see the module documentation). It takes no time
    /// argument: Core's clock is read once for the step and once for the answer write-back.
    ///
    /// # Errors
    /// [`AppError::BadRequest`] for an `every_s` outside 1 to [`MAX_EVERY_S`];
    /// [`AppError::Repository`] when the store fails or holds a row the log cannot read back.
    /// A step the domain refuses is reported in [`TickRun::refused`], not returned.
    pub fn tick_responsibilities(
        &self,
        params: &TickParams,
        state: &mut TickState,
        fetcher: &dyn SourceFetcher,
        sink: &dyn DeliverySink,
        slots: &dyn SlotView,
    ) -> Res<TickReport> {
        let Some(node) = slots.bound_slot() else {
            return Ok(TickReport::Unbound);
        };
        if !(1..=MAX_EVERY_S).contains(&params.every_s) {
            return Err(bad(
                "the tick period is 1 to 80 seconds when responsibilities are on",
            ));
        }
        let now = self.now_ms().div_euclid(1000);
        let mut tick = Tick {
            node,
            now,
            restart: state.restart,
            params,
            fetcher,
            fetched: BTreeMap::new(),
            pending: Vec::new(),
            run: TickRun::new(node),
        };
        let eligible = self.prefetch(params, state, node, now, &mut tick.run)?;
        if !eligible.is_empty() && self.catch_up_gated(params, state, node)? {
            for (s, _) in &eligible {
                tick.run
                    .skipped
                    .push((s.record.id.as_str().to_owned(), "catch_up"));
            }
            return Ok(TickReport::Ran(tick.run));
        }
        let start = state.cursor.as_ref().map_or(0, |c| {
            eligible
                .iter()
                .position(|(s, _)| s.record.id.as_str() > c.as_str())
                .unwrap_or(0)
        });
        let take = params.caps.responsibilities.min(eligible.len());
        let mut batch: Vec<(StoredResponsibility, i64)> = eligible
            .iter()
            .cycle()
            .skip(start)
            .take(take)
            .cloned()
            .collect();
        let Some((last, _)) = batch.last() else {
            return Ok(TickReport::Ran(tick.run));
        };
        state.cursor = Some(last.record.id.as_str().to_owned());
        batch.sort_by(|a, b| a.0.record.id.as_str().cmp(b.0.record.id.as_str()));
        // Catch-up responsibilities are stepped apart from live ones, so a lagging one never
        // cuts a healthy sibling's clock short of now.
        let (mut live, mut catch_up): (Vec<_>, Vec<_>) = batch
            .into_iter()
            .partition(|one| plan_clock(std::slice::from_ref(one), now, params.every_s).end >= now);
        // Each one reaches now alone, but a shared clock starts at the oldest anchor, so a slow
        // lagging one can pull the start back until a fast sibling's slot limit cuts the end
        // short of now (R314 N1): peel the oldest anchor off until the live clock reaches now.
        while live.len() > 1 && plan_clock(&live, now, params.every_s).end < now {
            let oldest = live
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, anchor))| *anchor)
                .map_or(0, |(i, _)| i);
            catch_up.push(live.remove(oldest));
        }
        for part in [live, catch_up] {
            if !part.is_empty() {
                self.step_batch(&mut tick, &part)?;
            }
        }
        state.restart = tick.restart;
        self.deliver_and_write_back(&mut tick, sink)?;
        Ok(TickReport::Ran(tick.run))
    }

    /// The catch-up gate (Slice 8d section 6, amendment 3): on the first ticks of a process
    /// whose own log is non-empty, with an active pairing, and whose last own row is at least the
    /// heartbeat timeout old (a downtime the peer could have taken over in), the step waits until
    /// one frame is applied (`frames_in` rises) or the heartbeat timeout, `max(240 s, 3 ticks)`,
    /// has passed. A stored frame proves the owner already caught up only when it arrived in the
    /// takeover window (at or after the own last row plus the timeout) and is itself younger than
    /// the timeout: a normal exchange between two owner ticks, or a stale one, never opens the
    /// gate (work #321 review B1). A closed gate steps nothing and writes nothing.
    fn catch_up_gated(
        &self,
        params: &TickParams,
        state: &mut TickState,
        node: NodeId,
    ) -> Res<bool> {
        if state.caught_up {
            return Ok(false);
        }
        let now_ms = self.now_ms();
        let timeout_ms = OWNER_HEARTBEAT_TIMEOUT_MS.max(params.every_s.saturating_mul(3_000));
        let marks = self.store().catch_up_marks(node)?;
        if let Some(since) = state.catch_up_since {
            if marks.frames_in > state.catch_up_frames || now_ms.saturating_sub(since) >= timeout_ms
            {
                state.catch_up_since = None;
                state.caught_up = true;
                return Ok(false);
            }
            return Ok(true);
        }
        let down = marks.last_own_ms.is_some_and(|own| {
            now_ms.saturating_sub(own) >= timeout_ms
                && marks.last_frame_ms.is_none_or(|frame| {
                    frame < own.saturating_add(timeout_ms)
                        || now_ms.saturating_sub(frame) >= timeout_ms
                })
        });
        if !state.restart || !marks.active_pairing || !down {
            state.caught_up = true;
            return Ok(false);
        }
        state.catch_up_since = Some(now_ms);
        state.catch_up_frames = marks.frames_in;
        Ok(true)
    }

    /// Reads, filters and anchors every responsibility (no lock held), in id order. A
    /// responsibility this machine does not own is acted on only under a live grant of its
    /// class on an active pairing (`ungranted` otherwise), and its anchor starts at the first
    /// slot at or after that grant (Slice 8d section 6, amendments 1 and 2).
    fn prefetch(
        &self,
        params: &TickParams,
        state: &mut TickState,
        node: NodeId,
        now: i64,
        run: &mut TickRun,
    ) -> Res<Vec<(StoredResponsibility, i64)>> {
        let mut all = self.store().responsibilities()?;
        all.sort_by(|a, b| a.record.id.as_str().cmp(b.record.id.as_str()));
        let horizon = retry_horizon_s(&Settings::DEFAULT);
        let granted = self.store().granted_responsibilities(self.now_ms())?;
        let mut eligible = Vec::new();
        for stored in all {
            let r = &stored.record;
            let id = r.id.as_str().to_owned();
            let wired = r
                .params
                .source
                .as_ref()
                .is_some_and(|s| params.sources.contains_key(s))
                && r.params.channel.is_some();
            let skip = if r.effect_class == EffectClass::Fenced {
                Some("fenced_unsupported")
            } else if r.window_s < params.every_s {
                Some("window_below_tick")
            } else if !wired {
                Some("source_unconfigured")
            } else if r.owner != node && !granted.contains_key(&id) {
                Some("ungranted")
            } else {
                None
            };
            if let Some(word) = skip {
                run.skipped.push((id, word));
                continue;
            }
            let rows = self.store().responsibility_log(&id)?;
            let grant_s = if r.owner == node {
                None
            } else {
                granted.get(&id).map(|ms| ceil_s(*ms))
            };
            let anchor = anchor_of(
                &stored,
                grant_s,
                &rows,
                state.anchors.get(&id).copied(),
                now,
                horizon,
            );
            state.anchors.insert(id.clone(), anchor);
            if stored.revoked_ms.is_some_and(|rv| anchor >= ceil_s(rv)) {
                run.skipped.push((id, "retired"));
                continue;
            }
            eligible.push((stored, anchor));
        }
        Ok(eligible)
    }

    /// Steps one batch; a batch the domain refuses whole is stepped one id at a time.
    fn step_batch(&self, tick: &mut Tick<'_>, batch: &[(StoredResponsibility, i64)]) -> Res<()> {
        match self.step_once(tick, batch)? {
            Ok(()) => Ok(()),
            Err(_) if batch.len() > 1 => {
                for one in batch {
                    self.step_batch(tick, std::slice::from_ref(one))?;
                }
                Ok(())
            }
            Err(code) => {
                let id = batch[0].0.record.id.as_str().to_owned();
                tick.run.refused.push((id, code));
                Ok(())
            }
        }
    }

    /// The probe, the fetch and the authoritative step of one batch. `Ok(Err(code))`: the
    /// domain refused it and nothing was written.
    fn step_once(
        &self,
        tick: &mut Tick<'_>,
        batch: &[(StoredResponsibility, i64)],
    ) -> Res<Result<(), String>> {
        let ids: Vec<String> = batch
            .iter()
            .map(|(s, _)| s.record.id.as_str().to_owned())
            .collect();
        let clock = plan_clock(batch, tick.now, tick.params.every_s);
        if clock.end < tick.now {
            tick.run.catch_up = true;
        }
        let versions = Sha256Versioner;
        // The probe: a pure step over a plain read, every source not yet fetched unanswered.
        let read = self.store().responsibility_tick_rows(&ids)?;
        let world = world_of(
            tick.node,
            tick.now,
            tick.restart,
            clock,
            &read,
            tick.params,
            &tick.fetched,
        )?;
        let probe = match node_step(&world, &versions) {
            Ok(out) => out,
            Err(r) => return Ok(Err(r.code().to_owned())),
        };
        tick.fetch(due_sources(&probe.appended, &read));
        for round in 0..2 {
            let node = tick.node;
            let (now, restart, params) = (tick.now, tick.restart, tick.params);
            let fetched = &tick.fetched;
            let outcome = self.store().step_responsibility_tick(&ids, |read| {
                let world = world_of(node, now, restart, clock, read, params, fetched)
                    .map_err(StepErr::App)?;
                let out = node_step(&world, &versions)
                    .map_err(|r| StepErr::Refused(r.code().to_owned()))?;
                let missing: Vec<String> = due_sources(&out.appended, read)
                    .into_iter()
                    .filter(|s| !fetched.contains_key(s))
                    .collect();
                if !missing.is_empty() {
                    return Err(StepErr::Missing(missing));
                }
                let rows = out
                    .appended
                    .iter()
                    .map(|rec| record_row(node, rec))
                    .collect::<Res<Vec<_>>>()
                    .map_err(StepErr::App)?;
                let mine: Vec<LogRecord> = world
                    .own_log
                    .records()
                    .iter()
                    .chain(&out.appended)
                    .cloned()
                    .collect();
                let view = View::fold(
                    &[mine.as_slice(), world.peer_log.records()],
                    Some(node.name()),
                );
                let mut pending = Vec::new();
                for send in &out.sends {
                    let Send::Notify {
                        occ,
                        key,
                        channel,
                        no,
                        ..
                    } = send
                    else {
                        continue;
                    };
                    let Some((rid, secs)) = occ_parts(occ) else {
                        continue;
                    };
                    let kind = view
                        .get(occ)
                        .and_then(|v| v.effects.get(key))
                        .and_then(|e| e.kind.as_text())
                        .filter(|k| k == "new" || k == "update")
                        .unwrap_or_default();
                    pending.push(Pending {
                        delivery: Delivery {
                            responsibility: rid.to_owned(),
                            occurrence: occ.clone(),
                            key: key.clone(),
                            kind,
                            channel: channel.clone(),
                            attempt: *no,
                        },
                        scheduled_ms: secs.saturating_mul(1000),
                    });
                }
                let appended = u32::try_from(rows.len()).unwrap_or(u32::MAX);
                Ok((rows, (pending, appended)))
            })?;
            match outcome {
                Ok((pending, appended)) => {
                    tick.pending.extend(pending);
                    tick.run.rows = tick.run.rows.saturating_add(appended);
                    tick.run.stepped.extend(ids);
                    tick.run.stepped.sort();
                    tick.restart = false;
                    return Ok(Ok(()));
                }
                Err(StepErr::Refused(code)) => return Ok(Err(code)),
                Err(StepErr::App(e)) => return Err(e),
                Err(StepErr::Missing(names)) if round == 0 => tick.fetch(names),
                Err(StepErr::Missing(_)) => {}
            }
        }
        Ok(Err("source_set_changed".to_owned()))
    }

    /// Delivers the tick's sends (after every commit), then writes the answers back.
    fn deliver_and_write_back(&self, tick: &mut Tick<'_>, sink: &dyn DeliverySink) -> Res<()> {
        let mut answers: Vec<NewLogRow> = Vec::new();
        let mut made = 0_usize;
        for p in std::mem::take(&mut tick.pending) {
            if p.delivery.kind.is_empty() {
                tick.run.kind_unknown = tick.run.kind_unknown.saturating_add(1);
                continue;
            }
            if made >= tick.params.caps.deliveries {
                tick.run.deferred = tick.run.deferred.saturating_add(1);
                continue;
            }
            made += 1;
            let outcome = sink.deliver(&p.delivery);
            tick.run.deliveries.push((p.delivery.key.clone(), outcome));
            let kind = match outcome {
                DeliveryOutcome::Delivered | DeliveryOutcome::Duplicate => {
                    RecordKind::EffectConfirmed
                }
                DeliveryOutcome::Refused(_) => RecordKind::EffectFailed,
                DeliveryOutcome::Uncertain(_) => continue,
            };
            let mut detail = serde_json::Map::new();
            detail.insert("channel".into(), p.delivery.channel.clone().into());
            detail.insert("no".into(), p.delivery.attempt.into());
            answers.push(NewLogRow {
                node: tick.node,
                responsibility: Some(p.delivery.responsibility.clone()),
                occurrence_id: Some(p.delivery.occurrence.clone()),
                scheduled_ms: Some(p.scheduled_ms),
                kind,
                state: None,
                reason: None,
                dedupe_key: Some(p.delivery.key.clone()),
                fence_token: None,
                detail: Value::Object(detail).to_string(),
                at_ms: 0,
            });
        }
        if answers.is_empty() {
            return Ok(());
        }
        match self
            .store()
            .append_effect_answers(tick.node, self.now_ms(), &answers)
        {
            Ok(w) => {
                tick.run.confirmed_rows = w.confirmed;
                tick.run.failed_rows = w.failed;
                tick.run.writeback_refused = w.refused;
            }
            Err(_) => tick.run.writeback_failed = true,
        }
        Ok(())
    }

    /// Persisted evidence of one responsibility: counts of its stored rows by kind and of its
    /// closures by state, and the node-level downtime gaps. Nothing is invented: see
    /// [`ResponsibilityAudit::ORACLE_ONLY`].
    ///
    /// # Errors
    /// [`AppError::NotFound`] for an unknown id; [`AppError::Repository`].
    pub fn responsibility_audit(&self, id: &str) -> Res<ResponsibilityAudit> {
        if self.store().responsibility(id)?.is_none() {
            return Err(AppError::NotFound {
                entity: "responsibility",
            });
        }
        let read = self.store().responsibility_tick_rows(&[id.to_owned()])?;
        let mut audit = ResponsibilityAudit {
            kinds: BTreeMap::new(),
            closures: BTreeMap::new(),
            downtime_gaps: 0,
        };
        for e in &read.rows {
            if e.responsibility.is_none() {
                if e.kind == RecordKind::DowntimeGap {
                    audit.downtime_gaps += 1;
                }
                continue;
            }
            *audit.kinds.entry(e.kind.name().to_owned()).or_default() += 1;
            if let Some(s) = e.state {
                *audit.closures.entry(s.name().to_owned()).or_default() += 1;
            }
        }
        Ok(audit)
    }

    /// The watchdog's reconcile plan for one responsibility now, written nowhere
    /// (`responsibility audit ID --reconcile-plan`).
    ///
    /// # Errors
    /// [`AppError::NotFound`] for an unknown id; [`AppError::Domain`] for a refused plan;
    /// [`AppError::Repository`].
    pub fn responsibility_reconcile_plan(&self, id: &str) -> Res<Vec<NewLogRow>> {
        let stored = self.store().responsibility(id)?.ok_or(AppError::NotFound {
            entity: "responsibility",
        })?;
        let rows = self.store().responsibility_log(id)?;
        let owner = stored.record.owner;
        let heartbeat = self
            .store()
            .responsibility_tick_rows(&[id.to_owned()])?
            .rows
            .iter()
            .filter(|e| e.kind == RecordKind::Heartbeat && e.node == owner)
            .map(|e| e.at_ms)
            .max();
        plan(&stored, &rows, heartbeat, self.now_ms())
    }
}
