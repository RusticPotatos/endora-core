//! The fenced consequential effect runtime (Slice 7c, work #300; ADR 0158): one generic state
//! machine for any effect that cannot be undone and must never be repeated. It knows ports, not
//! domains: an artifact scrubber, a world-fact probe, a fenced target, a payload store and a
//! clock. Everything a domain contributes is data ([`FencedPolicy`]).
//!
//! Six stages, the same code for every domain: (1) scrub the artifact, (2) verify the world
//! facts, (3) prepare bounded jobs, (4) an owner preview and a single-use authorization, (5) a
//! fenced submission with reconcile-before-act, (6) read-only observation that reports a
//! monitoring gap and never says clear.
//!
//! What holds by construction (and the store's guards check again):
//! * nothing is sent before a consumed authorization and a durable intent and attempt exist;
//! * a job is submitted at most once; an uncertain answer is reconciled (fence first, then read),
//!   never retried;
//! * the watchdog node reads only: it never takes the fence and never submits;
//! * there is no method that cancels, pauses or changes a safety setting: the port has none.
//!
//! Models propose; this code decides. This module never runs the compiled node step: a fenced
//! responsibility is still skipped by the tick (`fenced_unsupported`), and acts only here.

use std::collections::BTreeMap;

use endora_kernel::Clock;
use serde_json::{Value, json};

pub use super::owner_token::{OsTokenSource, TokenSource};
use super::owner_token::{ack_ok, before_expiry, mint, token_hash};
use super::ports::{
    ArtifactScrubber, FencedTarget, PayloadStore, TargetFault, TargetReply, TargetState,
    TargetStateKind, WorldFactProbe,
};
use crate::domain::egress_scrub::redact_text;
use crate::domain::fenced_policy::{
    FactCheck, FencedPolicy, PolicyCode, RequiredFact, canonical_bytes, classify_facts,
    prepare_jobs,
};
use crate::domain::responsibility::{ClosureState, EffectClass, Node, Raw, Reason, RecordKind};
use crate::infrastructure::{
    FencedAuthorization, FencedPreview, FencedStoreError, FencedTx, LogEntry, NewLogRow, Store,
    sha256_hex,
};

/// The watchdog's closure for a job the owner has not been seen to settle. Never final: the
/// owner's own closure always outranks it.
pub const OWNER_UNOBSERVED: &str = "pending_or_unknown/owner_unobserved";
/// The closure of a job proved never applied (the only one a re-authorization may follow).
pub const REJECTED_UNAPPLIED: &str = "pending_or_unknown/rejected_unapplied";
/// The closure of a state-transition job whose send was skipped because the responsibility was
/// revoked after its intent committed (Slice 7h, gate G12). With its note it proves "not sent".
pub const REVOKED_IN_FLIGHT: &str = "pending_or_unknown/revoked_in_flight";
/// The note of the reconcile row that goes with [`REVOKED_IN_FLIGHT`] (Slice 7h, gate G12).
pub const REVOKED_BEFORE_SEND: &str = "revoked_before_send";
/// The longest fault text read from a target before it is hidden and bounded.
pub const SCAN_TEXT_MAX: usize = 512;
/// The longest fault text kept, in ASCII characters.
pub const DETAIL_TEXT_MAX: usize = 64;
/// How far ahead of the runtime's clock a target's stamp may be and still be trusted (Slice 7e).
pub const FUTURE_SKEW_MS: i64 = 5000;
/// The oldest target reading a state-transition request or submit accepts (Slice 7e).
pub const TARGET_MAX_AGE_MS: i64 = 120_000;

mod transition;
pub(crate) use transition::DurableJob;
pub use transition::{
    TransitionJob, TransitionOutcome, TransitionPorts, TransitionRuntime, TransitionSettings,
};

// ---------------------------------------------------------------------------------- outcomes

/// Why the runtime refused. Each refusal against a known, live slot is also logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FencedRefusal {
    /// Only the owner node acts.
    NotOwnerNode,
    /// Only the watchdog node runs the watchdog tick.
    NotWatchdogNode,
    /// No such preview of this responsibility.
    UnknownPreview,
    /// No authorization matches the token.
    UnknownToken,
    /// The token authorizes another preview.
    WrongJob,
    /// The token is bound to another target.
    WrongTarget,
    /// The authorization's expiry has passed (exclusive, on the raw instant).
    Expired,
    /// The authorization was already spent.
    Replayed,
    /// The payload bytes no longer hash to the previewed hash.
    PayloadSwapped,
    /// The responsibility, or this slot, is revoked.
    Revoked,
    /// The slot has not started.
    BeforeSlot,
    /// The slot's window has passed.
    WindowPassed,
    /// Another submission of this slot is not proved unapplied.
    PriorSubmissionUnresolved,
    /// A required fact is unknown.
    FactUnknown,
    /// A required fact is stale.
    FactStale,
    /// A required fact has the wrong value.
    FactMismatch,
    /// The target could not be reached.
    TargetUnreachable,
    /// The target is not idle.
    TargetNotIdle,
    /// A re-authorization needs the old job proved unapplied first.
    NotProvedUnapplied,
    /// The clock is behind the authorization (or the preview).
    ClockBehind,
    /// A guard of the store refused the write; nothing was written.
    StoreRefused,
    /// The target already holds the wanted value: there is nothing to do (Slice 7e).
    NoChange,
    /// The target's value could not be read, or its stamp is too old or too far ahead.
    TargetStateUnknown,
    /// Recovery found no intent for the job: it was never started, so there is nothing to
    /// reconcile.
    NoIntent,
    /// The preview document would store secret-shaped text (Slice 7h): nothing was written.
    PreviewNotClean,
}

impl FencedRefusal {
    /// The refusal's code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotOwnerNode => "NOT_OWNER_NODE",
            Self::NotWatchdogNode => "NOT_WATCHDOG_NODE",
            Self::UnknownPreview => "UNKNOWN_PREVIEW",
            Self::UnknownToken => "UNKNOWN_TOKEN",
            Self::WrongJob => "WRONG_JOB",
            Self::WrongTarget => "WRONG_TARGET",
            Self::Expired => "EXPIRED",
            Self::Replayed => "REPLAYED",
            Self::PayloadSwapped => "PAYLOAD_SWAPPED",
            Self::Revoked => "REVOKED",
            Self::BeforeSlot => "BEFORE_SLOT",
            Self::WindowPassed => "WINDOW_PASSED",
            Self::PriorSubmissionUnresolved => "PRIOR_SUBMISSION_UNRESOLVED",
            Self::FactUnknown => "FACT_UNKNOWN",
            Self::FactStale => "FACT_STALE",
            Self::FactMismatch => "FACT_MISMATCH",
            Self::TargetUnreachable => "TARGET_UNREACHABLE",
            Self::TargetNotIdle => "TARGET_NOT_IDLE",
            Self::NotProvedUnapplied => "NOT_PROVED_UNAPPLIED",
            Self::ClockBehind => "CLOCK_BEHIND",
            Self::StoreRefused => "STORE_REFUSED",
            Self::NoChange => "NO_CHANGE",
            Self::TargetStateUnknown => "TARGET_STATE_UNKNOWN",
            Self::NoIntent => "NO_INTENT",
            Self::PreviewNotClean => "PREVIEW_NOT_CLEAN",
        }
    }

    const fn of_fact(code: PolicyCode) -> Self {
        match code {
            PolicyCode::FactStale => Self::FactStale,
            PolicyCode::FactMismatch => Self::FactMismatch,
            _ => Self::FactUnknown,
        }
    }
}

/// Where a test may halt the runtime, as a crash there would.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    /// Inside the intent transaction, before COMMIT (everything rolls back).
    BeforeCommit,
    /// After the intent commits, before the send.
    AfterIntent,
    /// After the send, before its answer is recorded.
    AfterSend,
}

impl CrashPoint {
    /// The point's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BeforeCommit => "before_commit",
            Self::AfterIntent => "after_intent",
            Self::AfterSend => "after_send",
        }
    }
}

/// A hook's order to stop where it was called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Halt;

/// What went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FencedError {
    /// A typed refusal.
    Refused(FencedRefusal),
    /// A hook halted the runtime at this point.
    Halted(CrashPoint),
    /// The runtime cannot be built (`UNKNOWN_RESPONSIBILITY`, `NOT_FENCED`,
    /// `TAKEOVER_NOT_ALLOWED`, `NO_TARGET`) or a value has no canonical form.
    Setup(&'static str),
    /// The store failed.
    Store(String),
}

impl FencedError {
    /// The error's code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Refused(r) => r.code(),
            Self::Halted(_) => "HALTED",
            Self::Setup(code) => code,
            Self::Store(_) => "STORE_ERROR",
        }
    }
}

impl core::fmt::Display for FencedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "fenced effect refused: {}", r.code()),
            Self::Halted(p) => write!(f, "fenced runtime halted at {}", p.name()),
            Self::Setup(code) => write!(f, "fenced runtime: {code}"),
            Self::Store(m) => write!(f, "fenced runtime store: {m}"),
        }
    }
}

impl core::error::Error for FencedError {}

impl From<endora_kernel::RepositoryError> for FencedError {
    fn from(e: endora_kernel::RepositoryError) -> Self {
        Self::Store(e.to_string())
    }
}

impl From<FencedStoreError> for FencedError {
    fn from(e: FencedStoreError) -> Self {
        match e {
            FencedStoreError::Refused(_) => Self::Refused(FencedRefusal::StoreRefused),
            FencedStoreError::Backend(e) => Self::Store(e.to_string()),
        }
    }
}

type Res<T> = Result<T, FencedError>;

const fn refused<T>(r: FencedRefusal) -> Res<T> {
    Err(FencedError::Refused(r))
}

/// One stored preview as the runtime reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewView {
    /// `pv-` and 16 hex characters.
    pub preview_id: String,
    /// `id@seconds` of its slot.
    pub occurrence_id: String,
    /// Its slot.
    pub scheduled_ms: i64,
    /// The job's identity.
    pub job_identity: String,
    /// The submission id of this attempt.
    pub submission_id: String,
    /// The bound target.
    pub target_id: String,
    /// SHA-256 of the payload, in hex.
    pub payload_sha256: String,
    /// When its authorization stops being valid (exclusive).
    pub expires_ms: i64,
    /// Its position among the request's jobs.
    pub job_index: i64,
    /// How many jobs the request has.
    pub job_count: i64,
    /// How many items it holds.
    pub item_count: i64,
}

/// What a request came to.
#[derive(Debug, Clone, PartialEq)]
pub enum RequestOutcome {
    /// Refused at `stage` (`scrub` or `prepare`) with these codes.
    Refused {
        /// The stage that refused.
        stage: &'static str,
        /// Its sorted codes.
        codes: Vec<PolicyCode>,
    },
    /// The facts do not hold: ask the owner about these.
    Abstained {
        /// The sorted fact codes.
        codes: Vec<PolicyCode>,
        /// The sorted fact names.
        ask: Vec<String>,
    },
    /// One preview per job, in slot order.
    Preview(Vec<PreviewView>),
}

/// What a re-authorization came to.
#[derive(Debug, Clone, PartialEq)]
pub enum ReauthOutcome {
    /// The facts do not hold.
    Abstained {
        /// The sorted fact codes.
        codes: Vec<PolicyCode>,
        /// The sorted fact names.
        ask: Vec<String>,
    },
    /// A fresh preview of the same job for the same slot, on a new submission id.
    Preview(PreviewView),
}

/// Where one job stands after a submission, a reconcile or a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    /// The target took it (or was proved to have it).
    Confirmed,
    /// Proved never applied.
    Unapplied,
    /// Not known yet; reconcile later.
    Unknown,
    /// Reconciles ran out: escalated, started and unconfirmed.
    Exhausted,
    /// Too soon to reconcile again.
    Wait,
    /// Already settled earlier.
    Settled,
    /// Never started and its window passed.
    Missed,
    /// Started, then read and found not proved applied: closed started and unconfirmed
    /// (Slice 7e; never claimed unapplied).
    Unconfirmed,
}

impl JobStatus {
    /// The status word.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Unapplied => "unapplied",
            Self::Unknown => "unknown",
            Self::Exhausted => "exhausted",
            Self::Wait => "wait",
            Self::Settled => "settled",
            Self::Missed => "missed",
            Self::Unconfirmed => "unconfirmed",
        }
    }
}

/// One job's status and its closure (`state/reason`), if closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobOutcome {
    /// Where it stands.
    pub status: JobStatus,
    /// Its strongest closure.
    pub closure: Option<String>,
}

impl JobOutcome {
    fn new(status: JobStatus, closure: Option<&str>) -> Self {
        Self {
            status,
            closure: closure.map(str::to_owned),
        }
    }
}

/// What an observation says. There is no word for clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationStatus {
    /// The job is running and the observer is fresh.
    InProgress,
    /// The job completed.
    Completed,
    /// The job faulted: the owner must act.
    Faulted,
    /// Something cannot be seen: see the reason.
    MonitoringGap,
}

impl ObservationStatus {
    /// The status word.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Faulted => "faulted",
            Self::MonitoringGap => "monitoring_gap",
        }
    }

    fn of_name(name: &str) -> Option<Self> {
        match name {
            "completed" => Some(Self::Completed),
            "faulted" => Some(Self::Faulted),
            _ => None,
        }
    }
}

/// One read-only observation of a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// The job.
    pub job_identity: String,
    /// What it says.
    pub status: ObservationStatus,
    /// Why there is a gap (`target_unreachable`, `observer_stale`, `observer_unknown`,
    /// `completion_unverified`, `job_not_found`).
    pub reason: Option<&'static str>,
    /// The target's fault text: credential shapes hidden, ASCII, at most 64 characters.
    pub detail: Option<String>,
    /// The owner must act (a fault).
    pub owner_action_required: bool,
    /// The observer fact did not hold.
    pub observer_gap: bool,
    /// The last state known before a gap.
    pub last_known: Option<&'static str>,
    /// Always `false`: an observation never claims clear.
    pub claim_clear: bool,
    /// Whether the target was asked; a finished job is never asked again.
    pub polled: bool,
}

/// What an owner tick did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickOutcome {
    /// One outcome per job it reconciled or closed missed.
    pub results: Vec<JobOutcome>,
}

/// What the watchdog reported about one job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchdogJob {
    /// The job.
    pub job_identity: String,
    /// The closure it wrote, for a slot never started.
    pub closure: Option<String>,
    /// What it observed, for a started job.
    pub observation: Option<&'static str>,
}

/// What a watchdog tick came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogOutcome {
    /// The owner's heartbeat is fresh: nothing to report.
    OwnerFresh,
    /// The owner has not been seen: the watchdog read and reported these jobs.
    OwnerUnobserved(Vec<WatchdogJob>),
}

impl WatchdogOutcome {
    /// The outcome word.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::OwnerFresh => "owner_fresh",
            Self::OwnerUnobserved(_) => "owner_unobserved",
        }
    }
}

// ---------------------------------------------------------------------------------- identities

/// The submission id of one attempt of a slot: `s` and 12 hex characters.
#[must_use]
pub fn make_submission_id(responsibility_id: &str, occurrence_id: &str, attempt_no: u32) -> String {
    let digest = sha256_hex(format!("{responsibility_id}|{occurrence_id}|{attempt_no}").as_bytes());
    format!("s{}", &digest[..12])
}

/// A job's identity: the payload hash's first 24 characters, a dot, the submission id.
#[must_use]
pub fn make_job_identity(payload_sha256: &str, submission_id: &str) -> String {
    let head = payload_sha256.get(..24).unwrap_or(payload_sha256);
    format!("{head}.{submission_id}")
}

/// A preview's id: `pv-` and 16 hex characters.
#[must_use]
pub fn make_preview_id(
    responsibility_id: &str,
    occurrence_id: &str,
    submission_id: &str,
) -> String {
    let digest =
        sha256_hex(format!("{responsibility_id}|{occurrence_id}|{submission_id}").as_bytes());
    format!("pv-{}", &digest[..16])
}

const fn sec(ms: i64) -> i64 {
    ms.div_euclid(1000) * 1000
}

fn detail(pairs: &[(&str, Value)]) -> String {
    let sorted: BTreeMap<&str, &Value> = pairs.iter().map(|(k, v)| (*k, v)).collect();
    serde_json::to_string(&sorted).unwrap_or_else(|_| "{}".to_owned())
}

/// A decoded JSON value as the contract's `Raw`.
fn raw_of(v: &Value) -> Raw {
    match v {
        Value::Null => Raw::Null,
        Value::Bool(b) => Raw::Bool(*b),
        Value::Number(n) => n
            .as_i64()
            .map(Raw::Int)
            .or_else(|| n.as_f64().map(Raw::Float))
            .unwrap_or(Raw::Null),
        Value::String(s) => Raw::text(s),
        Value::Array(a) => Raw::List(a.iter().map(raw_of).collect()),
        Value::Object(o) => Raw::Map(o.iter().map(|(k, v)| (k.clone(), raw_of(v))).collect()),
    }
}

/// A target's own words for a fault, safe to keep: bounded first, every credential shape the
/// kernel knows hidden (and any run of 32 or more hex characters), then ASCII and bounded. The
/// one redaction of the egress walk (work #306 S2), shared with tiered escalation.
fn fault_text(text: &str) -> String {
    redact_text(text, SCAN_TEXT_MAX, DETAIL_TEXT_MAX)
}

// ---------------------------------------------------------------------------------- the runtime

/// The runtime's compiled settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FencedSettings {
    /// The least time between two reconciles of one job, in milliseconds.
    pub reconcile_interval_ms: i64,
    /// How many reconciles before an unknown job is escalated.
    pub reconcile_max: usize,
    /// How long the owner's heartbeat stays fresh for the watchdog, in milliseconds.
    pub heartbeat_timeout_ms: i64,
}

impl Default for FencedSettings {
    fn default() -> Self {
        Self {
            reconcile_interval_ms: 300_000,
            reconcile_max: 2,
            heartbeat_timeout_ms: 240_000,
        }
    }
}

/// The ports a runtime reads and acts through.
#[derive(Clone, Copy)]
pub struct FencedPorts<'a> {
    /// The fenced target (three methods).
    pub target: &'a dyn FencedTarget,
    /// The world-fact probe.
    pub probe: &'a dyn WorldFactProbe,
    /// The content-addressed payload bytes.
    pub payloads: &'a dyn PayloadStore,
}

type Hook<'a> = &'a dyn Fn(CrashPoint) -> Result<(), Halt>;

/// One row to write for a job: kind, closure state, reason, fence token, detail.
type LogLine = (
    RecordKind,
    Option<ClosureState>,
    Option<Reason>,
    Option<i64>,
    String,
);

/// One node's view of one fenced responsibility. The owner node acts; the watchdog node only
/// reads and reports.
pub struct FencedRuntime<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
    ports: FencedPorts<'a>,
    policy: FencedPolicy,
    rid: String,
    node: Node,
    hook: Option<Hook<'a>>,
    settings: FencedSettings,
    scrubber: Option<&'a dyn ArtifactScrubber>,
    owner: Node,
    watchdog: Node,
    first_ms: i64,
    cadence_ms: i64,
    window_ms: i64,
    target_id: String,
}

impl<'a> FencedRuntime<'a> {
    /// The runtime of `node` for the stored responsibility `rid`.
    ///
    /// # Errors
    /// [`FencedError::Setup`] when there is no such responsibility, it is not fenced, it allows
    /// takeover or a duplicate, or names no target; [`FencedError::Store`].
    pub fn new(
        store: &'a Store,
        clock: &'a dyn Clock,
        ports: FencedPorts<'a>,
        policy: FencedPolicy,
        rid: &str,
        node: Node,
    ) -> Res<Self> {
        let stored = store
            .responsibility(rid)?
            .ok_or(FencedError::Setup("UNKNOWN_RESPONSIBILITY"))?;
        let r = stored.record;
        if r.effect_class != EffectClass::Fenced {
            return Err(FencedError::Setup("NOT_FENCED"));
        }
        if r.takeover_allowed || r.max_fault_duplicate_bound != 0 {
            return Err(FencedError::Setup("TAKEOVER_NOT_ALLOWED"));
        }
        let target_id = r
            .params
            .target
            .clone()
            .ok_or(FencedError::Setup("NO_TARGET"))?;
        Ok(Self {
            store,
            clock,
            ports,
            policy,
            rid: rid.to_owned(),
            node,
            hook: None,
            settings: FencedSettings::default(),
            scrubber: None,
            owner: r.owner,
            watchdog: r.watchdog,
            first_ms: r.first_epoch_utc.saturating_mul(1000),
            cadence_ms: r.cadence_s.saturating_mul(1000),
            window_ms: r.window_s.saturating_mul(1000),
            target_id,
        })
    }

    /// The same runtime with a hook called at each [`CrashPoint`].
    #[must_use]
    pub fn with_hook(mut self, hook: &'a dyn Fn(CrashPoint) -> Result<(), Halt>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// The same runtime with other settings.
    #[must_use]
    pub const fn with_settings(mut self, settings: FencedSettings) -> Self {
        self.settings = settings;
        self
    }

    /// The same runtime with another stage 1 scrubber than the policy's.
    #[must_use]
    pub fn with_scrubber(mut self, scrubber: &'a dyn ArtifactScrubber) -> Self {
        self.scrubber = Some(scrubber);
        self
    }

    // ------------------------------------------------------------------------------ helpers

    fn now(&self) -> i64 {
        self.clock.now().unix_millis()
    }

    fn fire(&self, point: CrashPoint) -> Res<()> {
        match self.hook {
            Some(hook) => hook(point).map_err(|Halt| FencedError::Halted(point)),
            None => Ok(()),
        }
    }

    fn only_owner(&self) -> Res<()> {
        if self.node == self.owner {
            Ok(())
        } else {
            refused(FencedRefusal::NotOwnerNode)
        }
    }

    fn revoked_ms(&self) -> Res<Option<i64>> {
        Ok(self
            .store
            .responsibility(&self.rid)?
            .and_then(|r| r.revoked_ms))
    }

    fn revoked(&self) -> Res<bool> {
        let now = self.now();
        Ok(self.revoked_ms()?.is_some_and(|at| now >= at))
    }

    /// A slot at or after the revocation is no occurrence any more: the store refuses a log row
    /// for it, so nothing is written for it.
    fn slot_revoked(&self, pv: &FencedPreview) -> Res<bool> {
        Ok(self.revoked_ms()?.is_some_and(|at| pv.scheduled_ms >= at))
    }

    fn stamp(&self, tx: &FencedTx<'_>) -> Res<i64> {
        Ok(sec(self.now()).max(tx.last_at(self.node)?))
    }

    #[allow(clippy::too_many_arguments)]
    fn row(
        &self,
        kind: RecordKind,
        pv: Option<&FencedPreview>,
        state: Option<ClosureState>,
        reason: Option<Reason>,
        fence: Option<i64>,
        detail: String,
        at_ms: i64,
    ) -> NewLogRow {
        NewLogRow {
            node: self.node,
            responsibility: pv.map(|_| self.rid.clone()),
            occurrence_id: pv.map(|p| p.occurrence_id.clone()),
            scheduled_ms: pv.map(|p| p.scheduled_ms),
            kind,
            state,
            reason,
            dedupe_key: pv.map(|p| p.job_identity.clone()),
            fence_token: fence,
            detail,
            at_ms,
        }
    }

    /// Appends one row in its own transaction, stamped no earlier than this node's last row.
    fn append(
        &self,
        kind: RecordKind,
        pv: Option<&FencedPreview>,
        reason: Option<Reason>,
        detail: String,
    ) -> Res<i64> {
        self.store.fenced_write(|tx| {
            let at = self.stamp(tx)?;
            tx.append(&self.row(kind, pv, None, reason, None, detail, at))?;
            Ok(at)
        })
    }

    /// Writes `rows` (kind, state, reason, fence, detail) at one stamp in one transaction.
    fn append_all(&self, pv: &FencedPreview, rows: &[LogLine]) -> Res<()> {
        self.store.fenced_write(|tx| {
            let at = self.stamp(tx)?;
            for (kind, state, reason, fence, detail) in rows {
                tx.append(&self.row(*kind, Some(pv), *state, *reason, *fence, detail.clone(), at))?;
            }
            Ok(())
        })
    }

    fn close(&self, pv: &FencedPreview, state: ClosureState, reason: Reason) -> Res<()> {
        self.append_all(
            pv,
            &[(
                RecordKind::OccurrenceClosed,
                Some(state),
                Some(reason),
                None,
                "{}".to_owned(),
            )],
        )
    }

    fn preview(&self, preview_id: &str) -> Res<FencedPreview> {
        self.store
            .fenced_preview(&self.rid, preview_id)?
            .ok_or(FencedError::Refused(FencedRefusal::UnknownPreview))
    }

    fn job_rows(&self, job: &str, kind: RecordKind) -> Res<Vec<LogEntry>> {
        Ok(self.store.fenced_job_rows(&self.rid, job, Some(kind))?)
    }

    /// The strongest closure of a job: a higher rank wins, and a later one wins a tie.
    fn closure(&self, job: &str) -> Res<Option<String>> {
        let mut best: Option<((u8, i64), String)> = None;
        for row in self.job_rows(job, RecordKind::OccurrenceClosed)? {
            let Some(state) = row.state else { continue };
            let key = (state.rank(), row.at_ms);
            if best.as_ref().is_none_or(|(b, _)| key >= *b) {
                let reason = row.reason.map_or("", Reason::name);
                best = Some((key, format!("{}/{reason}", state.name())));
            }
        }
        Ok(best.map(|(_, c)| c))
    }

    /// Still the owner's to reconcile: no closure, or only the watchdog's `owner_unobserved`.
    fn open_job(&self, job: &str) -> Res<bool> {
        Ok(self.closure(job)?.is_none_or(|c| c == OWNER_UNOBSERVED))
    }

    fn has_intent(&self, job: &str) -> Res<bool> {
        Ok(!self.job_rows(job, RecordKind::IntentWritten)?.is_empty())
    }

    fn last_observation(&self, job: &str) -> Res<Option<String>> {
        let rows = self.job_rows(job, RecordKind::SourceCheck)?;
        Ok(rows.last().and_then(|r| {
            serde_json::from_str::<Value>(&r.detail)
                .ok()
                .and_then(|d| d.get("status").and_then(Value::as_str).map(str::to_owned))
        }))
    }

    /// The first slot at or after now that is still inside its window.
    fn open_slot(&self) -> i64 {
        let behind = sec(self.now()) - self.first_ms - self.window_ms;
        let steps = if behind < 0 {
            0
        } else {
            behind / self.cadence_ms + 1
        };
        self.first_ms + steps * self.cadence_ms
    }

    fn facts(&self, required: &[RequiredFact]) -> FactCheck {
        let now = self.now();
        classify_facts(required, |name| self.ports.probe.probe(name, now).ok(), now)
    }

    fn preview_doc(
        &self,
        estimates: Raw,
        facts: &FactCheck,
        index: i64,
        count: i64,
        item_count: i64,
    ) -> Res<String> {
        let snapshot = facts
            .snapshot
            .iter()
            .map(|(name, value, observed)| {
                (
                    name.clone(),
                    Raw::map(vec![
                        ("observed_ms", Raw::Int(*observed)),
                        ("value", value.clone()),
                    ]),
                )
            })
            .collect();
        let doc = Raw::map(vec![
            ("estimates", estimates),
            ("facts", Raw::Map(snapshot)),
            ("item_count", Raw::Int(item_count)),
            ("job_count", Raw::Int(count)),
            ("job_index", Raw::Int(index)),
            (
                "risks",
                Raw::List(self.policy.risks.iter().map(|r| Raw::text(r)).collect()),
            ),
        ]);
        let bytes = canonical_bytes(&doc).map_err(|_| FencedError::Setup("CANONICAL_REFUSED"))?;
        String::from_utf8(bytes).map_err(|_| FencedError::Setup("CANONICAL_REFUSED"))
    }

    #[allow(clippy::too_many_arguments)]
    fn new_preview(
        &self,
        payload_sha256: &str,
        scheduled_ms: i64,
        attempt_no: u32,
        doc: String,
        created_ms: i64,
        expires_ms: i64,
    ) -> FencedPreview {
        let occurrence_id = format!("{}@{}", self.rid, scheduled_ms.div_euclid(1000));
        let submission_id = make_submission_id(&self.rid, &occurrence_id, attempt_no);
        FencedPreview {
            preview_id: make_preview_id(&self.rid, &occurrence_id, &submission_id),
            responsibility_id: self.rid.clone(),
            scheduled_ms,
            occurrence_id,
            job_identity: make_job_identity(payload_sha256, &submission_id),
            submission_id,
            target_id: self.target_id.clone(),
            payload_sha256: payload_sha256.to_owned(),
            preview: doc,
            created_ms,
            expires_ms,
        }
    }

    fn view(pv: &FencedPreview) -> PreviewView {
        let doc: Value = serde_json::from_str(&pv.preview).unwrap_or(Value::Null);
        let n = |k: &str| doc.get(k).and_then(Value::as_i64).unwrap_or(0);
        PreviewView {
            preview_id: pv.preview_id.clone(),
            occurrence_id: pv.occurrence_id.clone(),
            scheduled_ms: pv.scheduled_ms,
            job_identity: pv.job_identity.clone(),
            submission_id: pv.submission_id.clone(),
            target_id: pv.target_id.clone(),
            payload_sha256: pv.payload_sha256.clone(),
            expires_ms: pv.expires_ms,
            job_index: n("job_index"),
            job_count: n("job_count"),
            item_count: n("item_count"),
        }
    }

    // ------------------------------------------------------------------------------ stages 1 to 4

    /// Stages 1 to 3, then the stage 4 previews (one per job, in consecutive open slots).
    /// Read only toward the target: no port call.
    ///
    /// # Errors
    /// `NOT_OWNER_NODE`, `REVOKED`, a store refusal or failure.
    pub fn request(&self, artifact: &Raw) -> Res<RequestOutcome> {
        self.only_owner()?;
        let findings = match self.scrubber {
            Some(s) => s.scrub(artifact),
            None => self.policy.scrub.scrub(artifact),
        };
        if !findings.is_empty() {
            return Ok(RequestOutcome::Refused {
                stage: "scrub",
                codes: findings,
            });
        }
        let facts = self.facts(&self.policy.required_facts);
        if !facts.codes.is_empty() {
            return Ok(RequestOutcome::Abstained {
                codes: facts.codes,
                ask: facts.ask,
            });
        }
        let jobs = match prepare_jobs(artifact, &self.policy) {
            Ok(jobs) => jobs,
            Err(codes) => {
                return Ok(RequestOutcome::Refused {
                    stage: "prepare",
                    codes,
                });
            }
        };
        if self.revoked()? {
            return refused(FencedRefusal::Revoked);
        }
        let top = self.store.fenced_top_slot(&self.rid)?;
        let base = self
            .open_slot()
            .max(top.map_or(self.first_ms, |t| t + self.cadence_ms));
        let last_slot = base + (jobs.len() as i64 - 1) * self.cadence_ms;
        if self.revoked_ms()?.is_some_and(|at| last_slot >= at) {
            return refused(FencedRefusal::Revoked);
        }
        let created = sec(self.now());
        let expires = created + self.policy.authorization_ttl_ms;
        let mut made = Vec::with_capacity(jobs.len());
        for job in &jobs {
            let sha = sha256_hex(&job.payload);
            self.ports.payloads.put(&sha, &job.payload);
            let doc = self.preview_doc(
                job.estimates.clone(),
                &facts,
                job.index as i64,
                job.count as i64,
                job.item_count as i64,
            )?;
            let scheduled = base + job.index as i64 * self.cadence_ms;
            made.push(self.new_preview(&sha, scheduled, 0, doc, created, expires));
        }
        self.store.fenced_write(|tx| {
            for pv in &made {
                tx.insert_preview(pv)?;
            }
            Ok::<(), FencedError>(())
        })?;
        Ok(RequestOutcome::Preview(
            made.iter().map(Self::view).collect(),
        ))
    }

    /// A fresh preview of the same job for the same slot, allowed only once the old submission
    /// is proved unapplied (and never after a revocation).
    ///
    /// # Errors
    /// `NOT_OWNER_NODE`, `UNKNOWN_PREVIEW`, `REVOKED`, `NOT_PROVED_UNAPPLIED`, `PAYLOAD_SWAPPED`,
    /// a store refusal or failure.
    pub fn reauthorize_preview(&self, preview_id: &str) -> Res<ReauthOutcome> {
        self.only_owner()?;
        let pv = self.preview(preview_id)?;
        if self.revoked()? || self.slot_revoked(&pv)? {
            return refused(FencedRefusal::Revoked);
        }
        if self.closure(&pv.job_identity)?.as_deref() != Some(REJECTED_UNAPPLIED) {
            return refused(FencedRefusal::NotProvedUnapplied);
        }
        let facts = self.facts(&self.policy.required_facts);
        if !facts.codes.is_empty() {
            return Ok(ReauthOutcome::Abstained {
                codes: facts.codes,
                ask: facts.ask,
            });
        }
        let attempts = self
            .store
            .fenced_occurrence_previews(&self.rid, &pv.occurrence_id)?
            .len();
        let attempt_no =
            u32::try_from(attempts).map_err(|_| FencedError::Setup("TOO_MANY_ATTEMPTS"))?;
        let intact = self
            .ports
            .payloads
            .get(&pv.payload_sha256)
            .is_some_and(|b| sha256_hex(&b) == pv.payload_sha256);
        if !intact {
            return refused(FencedRefusal::PayloadSwapped);
        }
        let old = Self::view(&pv);
        let old_doc: Value = serde_json::from_str(&pv.preview).unwrap_or(Value::Null);
        let estimates = old_doc
            .get("estimates")
            .map_or(Raw::Map(Vec::new()), raw_of);
        let doc = self.preview_doc(
            estimates,
            &facts,
            old.job_index,
            old.job_count,
            old.item_count,
        )?;
        let created = sec(self.now());
        let made = self.new_preview(
            &pv.payload_sha256,
            pv.scheduled_ms,
            attempt_no,
            doc,
            created,
            created + self.policy.authorization_ttl_ms,
        );
        self.store
            .fenced_write(|tx| tx.insert_preview(&made).map_err(FencedError::from))?;
        Ok(ReauthOutcome::Preview(Self::view(&made)))
    }

    // ------------------------------------------------------------------------------ stage 5

    /// Logs a refusal against a known, live slot (reason `stale_token`, the code as its note),
    /// then refuses.
    fn refuse<T>(&self, pv: &FencedPreview, code: FencedRefusal) -> Res<T> {
        if !self.slot_revoked(pv)? {
            self.append(
                RecordKind::EffectRejected,
                Some(pv),
                Some(Reason::StaleToken),
                detail(&[("note", json!(code.code()))]),
            )?;
        }
        refused(code)
    }

    fn prior_submission_blocks(&self, pv: &FencedPreview) -> Res<bool> {
        for other in self
            .store
            .fenced_occurrence_previews(&self.rid, &pv.occurrence_id)?
        {
            if other.job_identity == pv.job_identity {
                continue;
            }
            if self.has_intent(&other.job_identity)?
                && self.closure(&other.job_identity)?.as_deref() != Some(REJECTED_UNAPPLIED)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Stage 5: spends the owner's token on its preview and sends the job once. Every check
    /// comes first; then one transaction spends the token and writes the intent and attempt;
    /// only after it commits is the job sent, outside any transaction. An uncertain answer is
    /// reconciled, never resent.
    ///
    /// # Errors
    /// A typed refusal, a halt, or a store failure.
    pub fn submit(
        &self,
        preview_id: &str,
        token: &str,
        target_id: Option<&str>,
    ) -> Res<JobOutcome> {
        self.only_owner()?;
        let pv = self.preview(preview_id)?;
        let Some(auth) = token_hash(token)
            .map(|h| self.store.fenced_authorization(&h))
            .transpose()?
            .flatten()
        else {
            return refused(FencedRefusal::UnknownToken);
        };
        let presented = target_id.unwrap_or(&pv.target_id);
        let now = self.now();
        if auth.preview_id != preview_id {
            return self.refuse(&pv, FencedRefusal::WrongJob);
        }
        if presented != auth.target_id {
            return self.refuse(&pv, FencedRefusal::WrongTarget);
        }
        if now < auth.issued_ms {
            return self.refuse(&pv, FencedRefusal::ClockBehind);
        }
        if !before_expiry(now, auth.expires_ms) {
            return self.refuse(&pv, FencedRefusal::Expired);
        }
        if auth.consumed_ms.is_some() {
            return self.refuse(&pv, FencedRefusal::Replayed);
        }
        let payload = match self.ports.payloads.get(&pv.payload_sha256) {
            Some(b) if sha256_hex(&b) == pv.payload_sha256 => b,
            _ => return self.refuse(&pv, FencedRefusal::PayloadSwapped),
        };
        if self.revoked()? || self.slot_revoked(&pv)? {
            return self.refuse(&pv, FencedRefusal::Revoked);
        }
        if now < pv.scheduled_ms {
            return self.refuse(&pv, FencedRefusal::BeforeSlot);
        }
        if now >= pv.scheduled_ms + self.window_ms {
            return self.refuse(&pv, FencedRefusal::WindowPassed);
        }
        if self.prior_submission_blocks(&pv)? {
            return self.refuse(&pv, FencedRefusal::PriorSubmissionUnresolved);
        }
        if let Some(code) = self.facts(&self.policy.required_facts).codes.first() {
            return self.refuse(&pv, FencedRefusal::of_fact(*code));
        }
        match self.ports.target.query_state() {
            Err(_) => return self.refuse(&pv, FencedRefusal::TargetUnreachable),
            Ok(state) if state.kind != TargetStateKind::Idle => {
                return self.refuse(&pv, FencedRefusal::TargetNotIdle);
            }
            Ok(_) => {}
        }
        let Ok(lease) = self.ports.target.acquire() else {
            return self.refuse(&pv, FencedRefusal::TargetUnreachable);
        };
        self.write_intent(&pv, &auth, lease)?;
        self.fire(CrashPoint::AfterIntent)?;
        let reply = self
            .ports
            .target
            .submit(&pv.job_identity, &pv.payload_sha256, &payload, lease);
        self.fire(CrashPoint::AfterSend)?;
        match reply {
            Ok(TargetReply::Accepted) => self.confirm(&pv, lease, false),
            Ok(TargetReply::Rejected { stale_token }) => {
                let note = if stale_token {
                    "STALE_FENCE"
                } else {
                    "TARGET_REJECTED"
                };
                self.append(
                    RecordKind::EffectRejected,
                    Some(&pv),
                    Some(Reason::StaleToken),
                    detail(&[("note", json!(note))]),
                )?;
                self.reconcile(&pv, true)
            }
            Ok(TargetReply::Unrecognized) | Err(_) => self.reconcile(&pv, true),
        }
    }

    /// The one transaction before a send: re-checks the clock, the expiry, the revocation and
    /// the window at the stamp, spends the token once, writes the intent and the attempt.
    fn write_intent(&self, pv: &FencedPreview, auth: &FencedAuthorization, lease: i64) -> Res<()> {
        let target = json!(pv.target_id);
        self.store.fenced_write(|tx| {
            // The raw instant too: the stamp is floored to whole seconds (and never goes back),
            // so a sub-second expiry crossed during the target calls would slip past it.
            let raw = self.now();
            if raw < auth.issued_ms {
                return refused(FencedRefusal::ClockBehind);
            }
            if !before_expiry(raw, auth.expires_ms) {
                return refused(FencedRefusal::Expired);
            }
            let at = self.stamp(tx)?;
            if at < auth.issued_ms {
                return refused(FencedRefusal::ClockBehind);
            }
            if !before_expiry(at, auth.expires_ms) {
                return refused(FencedRefusal::Expired);
            }
            if tx
                .revoked_ms(&self.rid)?
                .is_some_and(|r| at >= r || pv.scheduled_ms >= r)
            {
                return refused(FencedRefusal::Revoked);
            }
            if at >= pv.scheduled_ms + self.window_ms {
                return refused(FencedRefusal::WindowPassed);
            }
            if tx.consume(&auth.token_hash, at)? != 1 {
                return refused(FencedRefusal::Replayed);
            }
            let intent = detail(&[
                ("effect_kind", json!("new")),
                ("takeover", json!(false)),
                ("target", target.clone()),
            ]);
            tx.append(&self.row(
                RecordKind::IntentWritten,
                Some(pv),
                None,
                None,
                Some(lease),
                intent,
                at,
            ))?;
            let attempt = detail(&[("target", target.clone())]);
            tx.append(&self.row(
                RecordKind::EffectAttempted,
                Some(pv),
                None,
                None,
                Some(lease),
                attempt,
                at,
            ))?;
            self.fire(CrashPoint::BeforeCommit)
        })
    }

    fn confirm(&self, pv: &FencedPreview, fence: i64, reconciled: bool) -> Res<JobOutcome> {
        let target = json!(pv.target_id);
        let (body, reason) = if reconciled {
            (
                detail(&[("reconciled", json!(true)), ("target", target)]),
                Reason::ReconciledApplied,
            )
        } else {
            (
                detail(&[("result", json!("accepted")), ("target", target)]),
                Reason::Confirmed,
            )
        };
        self.append_all(
            pv,
            &[
                (RecordKind::EffectConfirmed, None, None, Some(fence), body),
                (
                    RecordKind::OccurrenceClosed,
                    Some(ClosureState::Done),
                    Some(reason),
                    None,
                    "{}".to_owned(),
                ),
            ],
        )?;
        let closure = format!("done/{}", reason.name());
        Ok(JobOutcome::new(JobStatus::Confirmed, Some(&closure)))
    }

    // ------------------------------------------------------------------------------ reconcile

    /// Fence first, then read; decide from what the target says. Never submits.
    fn reconcile(&self, pv: &FencedPreview, first: bool) -> Res<JobOutcome> {
        let job = &pv.job_identity;
        if !self.open_job(job)? {
            return Ok(JobOutcome {
                status: JobStatus::Settled,
                closure: self.closure(job)?,
            });
        }
        let notes = self.job_rows(job, RecordKind::ReconcileNote)?;
        let count = notes.len();
        if let Some(last) = notes.last().filter(|_| !first) {
            if sec(self.now()) < last.at_ms + self.settings.reconcile_interval_ms {
                return Ok(JobOutcome::new(JobStatus::Wait, None));
            }
        }
        self.append(
            RecordKind::ReconcileNote,
            Some(pv),
            None,
            detail(&[("n", json!(count + 1)), ("target", json!(pv.target_id))]),
        )?;
        let read = self
            .ports
            .target
            .acquire()
            .and_then(|fence| self.ports.target.query_state().map(|s| (fence, s)));
        let Ok((fence, state)) = read else {
            return self.still_unknown(pv, count + 1);
        };
        let applied = state.job_identity.as_deref() == Some(job.as_str())
            || state.history.iter().any(|h| h == job);
        if applied {
            return self.confirm(pv, fence, true);
        }
        if !self.history_covers(job, &state)? {
            return self.still_unknown(pv, count + 1);
        }
        self.append_all(
            pv,
            &[
                (
                    RecordKind::OccurrenceClosed,
                    Some(ClosureState::PendingOrUnknown),
                    Some(Reason::RejectedUnapplied),
                    None,
                    "{}".to_owned(),
                ),
                (
                    RecordKind::Escalation,
                    None,
                    Some(Reason::RejectedUnapplied),
                    None,
                    "{}".to_owned(),
                ),
            ],
        )?;
        Ok(JobOutcome::new(
            JobStatus::Unapplied,
            Some(REJECTED_UNAPPLIED),
        ))
    }

    /// Whether the target's bounded history provably reaches back to this job's fence, so its
    /// absence there means it was never applied. No floor proves nothing.
    fn history_covers(&self, job: &str, state: &TargetState) -> Res<bool> {
        let lease = self
            .job_rows(job, RecordKind::EffectAttempted)?
            .first()
            .and_then(|r| r.fence_token);
        Ok(matches!((state.history_floor, lease), (Some(floor), Some(lease)) if lease >= floor))
    }

    fn still_unknown(&self, pv: &FencedPreview, polls: usize) -> Res<JobOutcome> {
        if polls < self.settings.reconcile_max {
            return Ok(JobOutcome::new(JobStatus::Unknown, None));
        }
        self.append_all(
            pv,
            &[
                (
                    RecordKind::Escalation,
                    None,
                    Some(Reason::ReconcileExhausted),
                    None,
                    "{}".to_owned(),
                ),
                (
                    RecordKind::OccurrenceClosed,
                    Some(ClosureState::PendingOrUnknown),
                    Some(Reason::StartedUnconfirmed),
                    None,
                    "{}".to_owned(),
                ),
            ],
        )?;
        Ok(JobOutcome::new(
            JobStatus::Exhausted,
            Some("pending_or_unknown/started_unconfirmed"),
        ))
    }

    /// Reconciles one job now (paced: not sooner than the reconcile interval after the last).
    ///
    /// # Errors
    /// `NOT_OWNER_NODE`, `UNKNOWN_PREVIEW`, a store failure.
    pub fn reconcile_once(&self, preview_id: &str) -> Res<JobOutcome> {
        self.only_owner()?;
        let pv = self.preview(preview_id)?;
        self.reconcile(&pv, false)
    }

    /// After a restart: reconciles every job that has an intent and is still open. Never
    /// submits.
    ///
    /// # Errors
    /// `NOT_OWNER_NODE`, a store failure.
    pub fn recover(&self) -> Res<Vec<JobOutcome>> {
        self.only_owner()?;
        let mut out = Vec::new();
        for pv in self.store.fenced_previews(&self.rid)? {
            if self.has_intent(&pv.job_identity)? && self.open_job(&pv.job_identity)? {
                out.push(self.reconcile(&pv, false)?);
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------------ stage 6

    /// Stage 6, read only: in progress, completed, faulted or a monitoring gap, never clear. A
    /// job already seen completed or faulted is reported from the log without asking the target
    /// again and without a new row.
    ///
    /// # Errors
    /// `UNKNOWN_PREVIEW`, a store failure.
    pub fn observe(&self, preview_id: &str) -> Res<Observation> {
        let pv = self.preview(preview_id)?;
        let job = pv.job_identity.clone();
        let mut out = Observation {
            job_identity: job.clone(),
            status: ObservationStatus::MonitoringGap,
            reason: None,
            detail: None,
            owner_action_required: false,
            observer_gap: false,
            last_known: None,
            claim_clear: false,
            polled: false,
        };
        if let Some(done) = self
            .last_observation(&job)?
            .as_deref()
            .and_then(ObservationStatus::of_name)
        {
            out.status = done;
            out.owner_action_required = done == ObservationStatus::Faulted;
            return Ok(out);
        }
        let spec = &self.policy.observer_fact;
        let observer = self.facts(std::slice::from_ref(spec)).codes;
        out.observer_gap = !observer.is_empty();
        out.polled = true;
        let state = self.ports.target.query_state();
        let mine = |s: &TargetState, kind: TargetStateKind| {
            s.job_identity.as_deref() == Some(job.as_str()) && s.kind == kind
        };
        match &state {
            Err(TargetFault::Unreachable | TargetFault::Timeout) => {
                out.reason = Some("target_unreachable");
            }
            Ok(s) if mine(s, TargetStateKind::Completed) => {
                out.status = ObservationStatus::Completed
            }
            Ok(s) if mine(s, TargetStateKind::Faulted) => {
                out.status = ObservationStatus::Faulted;
                out.detail = Some(fault_text(&s.detail));
                out.owner_action_required = true;
            }
            Ok(s) if mine(s, TargetStateKind::Running) => match observer.first() {
                Some(code) => {
                    out.reason = Some(match code {
                        PolicyCode::FactStale => "observer_stale",
                        PolicyCode::FactMismatch => "observer_mismatch",
                        _ => "observer_unknown",
                    });
                    out.last_known = Some("running");
                }
                None => out.status = ObservationStatus::InProgress,
            },
            Ok(s) if s.history.contains(&job) => {
                out.reason = Some("completion_unverified");
            }
            Ok(_) => out.reason = Some("job_not_found"),
        }
        let row_reason = if state.is_err() || observer.first() == Some(&PolicyCode::FactUnknown) {
            Some(Reason::Unreachable)
        } else if observer.is_empty() {
            None
        } else {
            Some(Reason::Stale)
        };
        if !self.slot_revoked(&pv)? {
            self.append(
                RecordKind::SourceCheck,
                Some(&pv),
                row_reason,
                detail(&[
                    ("result", json!(out.reason.unwrap_or("ok"))),
                    ("status", json!(out.status.name())),
                ]),
            )?;
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------------ housekeeping

    /// The owner's heartbeat.
    ///
    /// # Errors
    /// `NOT_OWNER_NODE`, a store failure.
    pub fn heartbeat(&self) -> Res<()> {
        self.only_owner()?;
        self.append(RecordKind::Heartbeat, None, None, "{}".to_owned())?;
        Ok(())
    }

    /// The owner's tick: a heartbeat, a reconcile of every open job that has an intent, and a
    /// missed closure for every slot never started whose window passed (not a revoked one).
    ///
    /// # Errors
    /// `NOT_OWNER_NODE`, a store failure.
    pub fn tick(&self) -> Res<TickOutcome> {
        self.heartbeat()?;
        let mut results = Vec::new();
        for pv in self.store.fenced_previews(&self.rid)? {
            let job = &pv.job_identity;
            if self.has_intent(job)? {
                if self.open_job(job)? {
                    results.push(self.reconcile(&pv, false)?);
                }
                continue;
            }
            if sec(self.now()) >= pv.scheduled_ms + self.window_ms
                && self.closure(job)?.is_none()
                && !self.slot_revoked(&pv)?
            {
                self.close(
                    &pv,
                    ClosureState::MissedAndReported,
                    Reason::NoAttemptPastWindow,
                )?;
                results.push(JobOutcome::new(
                    JobStatus::Missed,
                    Some("missed_and_reported/no_attempt_past_window"),
                ));
            }
        }
        Ok(TickOutcome { results })
    }

    /// The watchdog reads and reports: one downtime gap per gap in the owner's heartbeat, a
    /// missed closure for a slot never started, an observation and `owner_unobserved` (never
    /// final) for a started job the owner has not closed. It never takes the fence and never
    /// submits.
    ///
    /// # Errors
    /// `NOT_WATCHDOG_NODE`, a store failure.
    pub fn watchdog_tick(&self) -> Res<WatchdogOutcome> {
        if self.node != self.watchdog {
            return refused(FencedRefusal::NotWatchdogNode);
        }
        let last = self
            .store
            .fenced_node_rows(self.owner, RecordKind::Heartbeat)?
            .iter()
            .map(|r| r.at_ms)
            .max();
        let now = sec(self.now());
        if last.is_some_and(|l| now - l <= self.settings.heartbeat_timeout_ms) {
            return Ok(WatchdogOutcome::OwnerFresh);
        }
        let since = last.map_or(0, |l| l.div_euclid(1000));
        let known = self
            .store
            .fenced_node_rows(self.node, RecordKind::DowntimeGap)?
            .iter()
            .any(|r| {
                serde_json::from_str::<Value>(&r.detail)
                    .ok()
                    .and_then(|d| d.get("from").and_then(Value::as_i64))
                    == Some(since)
            });
        if !known {
            self.append(
                RecordKind::DowntimeGap,
                None,
                None,
                detail(&[("from", json!(since)), ("to", json!(now.div_euclid(1000)))]),
            )?;
        }
        let mut jobs = Vec::new();
        for pv in self.store.fenced_previews(&self.rid)? {
            let job = pv.job_identity.clone();
            let closure = self.closure(&job)?;
            if !self.has_intent(&job)? {
                if closure.is_none()
                    && now >= pv.scheduled_ms + self.window_ms
                    && !self.slot_revoked(&pv)?
                {
                    self.close(
                        &pv,
                        ClosureState::MissedAndReported,
                        Reason::NeverStartedPastWindow,
                    )?;
                    jobs.push(WatchdogJob {
                        job_identity: job,
                        closure: Some("missed_and_reported/never_started_past_window".to_owned()),
                        observation: None,
                    });
                }
                continue;
            }
            let seen = self.observe(&pv.preview_id)?;
            if closure.is_none() && !self.slot_revoked(&pv)? {
                self.close(&pv, ClosureState::PendingOrUnknown, Reason::OwnerUnobserved)?;
            }
            jobs.push(WatchdogJob {
                job_identity: job,
                closure: None,
                observation: Some(seen.status.name()),
            });
        }
        Ok(WatchdogOutcome::OwnerUnobserved(jobs))
    }

    // ------------------------------------------------------------------------------ Desk cards

    fn approval(&self, pv: &FencedPreview) -> Res<&'static str> {
        Ok(match self.store.fenced_authorization_of(&pv.preview_id)? {
            None => "not_issued",
            Some(a) if a.consumed_ms.is_some() => "consumed",
            Some(_) if !before_expiry(self.now(), pv.expires_ms) => "expired",
            Some(_) => "issued",
        })
    }

    /// One preview as the owner sees it before authorizing: the binding, the risks, the
    /// estimates and the facts it was made on. Never a token or a token hash.
    ///
    /// # Errors
    /// `UNKNOWN_PREVIEW`, a store failure.
    pub fn preview_card(&self, preview_id: &str) -> Res<Value> {
        let pv = self.preview(preview_id)?;
        let doc: Value = serde_json::from_str(&pv.preview).unwrap_or(Value::Null);
        Ok(json!({
            "schema": "fenced-preview-v1",
            "preview_id": pv.preview_id,
            "occurrence_id": pv.occurrence_id,
            "job_identity": pv.job_identity,
            "target_id": pv.target_id,
            "payload_sha256": pv.payload_sha256,
            "expires_ms": pv.expires_ms,
            "approval": self.approval(&pv)?,
            "job_index": doc["job_index"],
            "job_count": doc["job_count"],
            "item_count": doc["item_count"],
            "risks": doc["risks"],
            "estimates": doc["estimates"],
            "facts": doc["facts"],
        }))
    }

    /// Every job of the responsibility: its approval, its submission, its closure and its last
    /// observation, and whether any job has a monitoring gap. Read only.
    ///
    /// # Errors
    /// A store failure.
    pub fn status_card(&self) -> Res<Value> {
        let mut jobs = Vec::new();
        let mut gap = false;
        for pv in self.store.fenced_previews(&self.rid)? {
            let job = &pv.job_identity;
            let closure = self.closure(job)?;
            let submission = if self.has_intent(job)? {
                match closure.as_deref() {
                    None => "unconfirmed",
                    Some(c) if c.starts_with("done/") => "confirmed",
                    Some(c) if c.ends_with("rejected_unapplied") => "unapplied",
                    Some(_) => "unknown",
                }
            } else if closure.as_deref().is_some_and(|c| c.starts_with("missed")) {
                "missed"
            } else {
                "not_started"
            };
            let last = self
                .job_rows(job, RecordKind::SourceCheck)?
                .last()
                .map(|r| {
                    let d: Value = serde_json::from_str(&r.detail).unwrap_or(Value::Null);
                    json!({"status": d["status"], "reason": d["result"], "at_ms": r.at_ms})
                });
            if last
                .as_ref()
                .is_some_and(|l| l["status"] == "monitoring_gap")
            {
                gap = true;
            }
            jobs.push(json!({
                "preview_id": pv.preview_id,
                "occurrence_id": pv.occurrence_id,
                "job_identity": pv.job_identity,
                "payload_sha256": pv.payload_sha256,
                "approval": self.approval(&pv)?,
                "submission": submission,
                "closure": closure,
                "last_observation": last,
            }));
        }
        Ok(json!({
            "schema": "fenced-status-v1",
            "responsibility_id": self.rid,
            "monitoring_gap": gap,
            "jobs": jobs,
        }))
    }
}

// ---------------------------------------------------------------------------------- owner console

/// Why the owner console did not issue a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleRefusal {
    /// The acknowledgement is empty, blank, longer than 64 characters or not ASCII.
    BadOwnerAck,
    /// No such preview.
    UnknownPreview,
    /// The preview's expiry has passed (exclusive, on the raw instant).
    Expired,
    /// The clock is behind the preview.
    ClockBehind,
    /// A token was already issued for this preview.
    AlreadyAuthorized,
    /// A guard of the store refused the authorization.
    StoreRefused,
    /// No token could be drawn.
    TokenUnavailable,
    /// The store failed.
    StoreError,
    /// The responsibility is revoked, or its revocation covers the preview's slot: a token could
    /// never work, so none is issued (work #331, R4).
    Revoked,
}

impl ConsoleRefusal {
    /// The refusal's code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::BadOwnerAck => "BAD_OWNER_ACK",
            Self::UnknownPreview => "UNKNOWN_PREVIEW",
            Self::Expired => "EXPIRED",
            Self::ClockBehind => "CLOCK_BEHIND",
            Self::AlreadyAuthorized => "ALREADY_AUTHORIZED",
            Self::StoreRefused => "STORE_REFUSED",
            Self::TokenUnavailable => "TOKEN_UNAVAILABLE",
            Self::StoreError => "STORE_ERROR",
            Self::Revoked => "REVOKED",
        }
    }
}

/// The owner-reserved issuer of single-use authorizations. The runtime never holds or calls
/// one; the token goes to the owner and only its hash is stored.
pub struct OwnerConsole<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
    tokens: &'a dyn TokenSource,
}

impl<'a> OwnerConsole<'a> {
    /// A console over `store`, drawing tokens from `tokens`.
    #[must_use]
    pub fn new(store: &'a Store, clock: &'a dyn Clock, tokens: &'a dyn TokenSource) -> Self {
        Self {
            store,
            clock,
            tokens,
        }
    }

    /// Issues the one token for `preview_id`, acknowledged by the owner with `owner_ack`.
    ///
    /// # Errors
    /// [`ConsoleRefusal`].
    pub fn authorize(&self, preview_id: &str, owner_ack: &str) -> Result<String, ConsoleRefusal> {
        if !ack_ok(owner_ack) {
            return Err(ConsoleRefusal::BadOwnerAck);
        }
        let pv = self
            .store
            .fenced_preview_by_id(preview_id)
            .map_err(|_| ConsoleRefusal::StoreError)?
            .ok_or(ConsoleRefusal::UnknownPreview)?;
        let raw = self.clock.now().unix_millis();
        if !before_expiry(raw, pv.expires_ms) {
            return Err(ConsoleRefusal::Expired);
        }
        let revoked_ms = self
            .store
            .responsibility(&pv.responsibility_id)
            .map_err(|_| ConsoleRefusal::StoreError)?
            .and_then(|r| r.revoked_ms);
        if revoked_ms.is_some_and(|r| raw >= r || pv.scheduled_ms >= r) {
            return Err(ConsoleRefusal::Revoked);
        }
        let now = sec(raw);
        if now < pv.created_ms {
            return Err(ConsoleRefusal::ClockBehind);
        }
        if self
            .store
            .fenced_authorization_of(preview_id)
            .map_err(|_| ConsoleRefusal::StoreError)?
            .is_some()
        {
            return Err(ConsoleRefusal::AlreadyAuthorized);
        }
        let token = mint(self.tokens).ok_or(ConsoleRefusal::TokenUnavailable)?;
        let hash = token_hash(&token).ok_or(ConsoleRefusal::TokenUnavailable)?;
        self.store
            .fenced_insert_authorization(&FencedAuthorization {
                token_hash: hash,
                preview_id: pv.preview_id,
                responsibility_id: pv.responsibility_id,
                occurrence_id: pv.occurrence_id,
                job_identity: pv.job_identity,
                target_id: pv.target_id,
                payload_sha256: pv.payload_sha256,
                expires_ms: pv.expires_ms,
                owner_ack: owner_ack.to_owned(),
                issued_ms: now,
                consumed_ms: None,
            })
            .map_err(|e| match e {
                FencedStoreError::Refused(_) => ConsoleRefusal::StoreRefused,
                FencedStoreError::Backend(_) => ConsoleRefusal::StoreError,
            })?;
        Ok(token)
    }
}
