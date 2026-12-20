//! The one capability port. A capability DECLARES the calls it offers; Core calls it through
//! [`Capability::call`] and nothing else. A call returns a result plus evidence.

use crate::domain::responsibility::{NodeId, Raw};
use crate::domain::{Budget, CallSpec, Fact, Notice};

/// What a finished call returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallOutput {
    /// What the call actually cost, in micro-USD (1 USD = 1,000,000). It must not exceed the call's declared maximum
    /// ([`CallSpec::max_cost_micros`]); Core records it, and a call that exceeds it is a violation.
    pub cost_micros: u64,
    /// What a check reads: facts the capability itself observed (an exit code, a status). Never
    /// built from text an agent or a remote service wrote (see [`FactValue`]).
    pub facts: Vec<Fact>,
    /// The call's result as text for people. No check reads it.
    pub result: String,
    /// What the capability observed while making it (kept in the evidence record).
    pub evidence: String,
    /// The confinement profile the call ran under, when it ran confined (a structured column of
    /// the evidence record, covered by the hash chain). `None` for a call that ran in no profile.
    pub profile: Option<String>,
}

impl CallOutput {
    /// A free result with no facts, no cost and no evidence text.
    #[must_use]
    pub fn text(result: &str) -> Self {
        Self {
            cost_micros: 0,
            facts: Vec::new(),
            result: result.to_owned(),
            evidence: String::new(),
            profile: None,
        }
    }
}

/// A call that ran and failed. It can still report what it cost and what it observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallFailure {
    /// Why it failed, in words.
    pub reason: String,
    /// What it actually cost, in micro-USD (1 USD = 1,000,000); `None` when unknown (Core then charges the declared
    /// maximum, as the worst case).
    pub cost_micros: Option<u64>,
    /// Facts it observed before failing; checked against the declaration like a result's.
    pub facts: Vec<Fact>,
    /// The confinement profile it ran under, if any (see [`CallOutput::profile`]).
    pub profile: Option<String>,
}

impl CallFailure {
    /// A failure with a reason only: cost unknown, no facts.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            cost_micros: None,
            facts: Vec::new(),
            profile: None,
        }
    }
}

/// A thing Core can call. Implemented outside this crate; Core never knows which.
pub trait Capability: Send + Sync {
    /// The calls offered, each with its declared band, input, output and data tier.
    fn offers(&self) -> Vec<CallSpec>;

    /// Makes the call. Core has already decided it is allowed; the capability must still do
    /// only what the declaration says.
    ///
    /// # Errors
    /// [`CallFailure`] when the call ran and did not succeed.
    fn call(&self, call: &str, input: &str) -> Result<CallOutput, CallFailure>;

    /// Makes the call under the budget Core granted. Core always calls this one. A capability
    /// whose calls all declare a maximum cost of zero may leave the default (it forwards to
    /// [`Capability::call`]); a capability that declares `BudgetMode::Enforced` must override
    /// it and stop itself at the budget in its executor.
    ///
    /// # Errors
    /// [`CallFailure`] when the call ran and did not succeed.
    fn call_budgeted(
        &self,
        call: &str,
        input: &str,
        budget: &Budget,
    ) -> Result<CallOutput, CallFailure> {
        let _ = budget;
        self.call(call, input)
    }
}

/// Where an owner notice is delivered: the seam for a notice channel (ADR 0152).
///
/// Core hands each notice that no sink has taken to [`NoticeSink::deliver`], oldest first, once
/// per tick, and marks it taken only when the sink says `Ok`; an `Err` leaves it for the next tick.
/// A sink must therefore be idempotent on [`Notice::key`] (asked twice, it says it once).
///
/// Only LOCAL sinks exist: the append-only file (`infrastructure::FileSink`) and the `notices`
/// command's own listing. An outward sink (ntfy or any other network send) is not built: its
/// credential and its first send are the owner's to authorise, and the decide path still refuses
/// outward calls. A future one is a new implementation of this trait in the composition root.
pub trait NoticeSink {
    /// Takes one notice.
    ///
    /// # Errors
    /// A short reason; the notice is then retried on the next tick.
    fn deliver(&self, notice: &Notice) -> Result<(), String>;
}

/// The one port to a model for advisory diagnosis (ADR 0153): a prompt in, a reply out.
///
/// It is NOT a capability: it is never offered, never decided, and its reply is never acted on.
/// Core asks it only to write advice beside a failed watch item, then checks the reply itself
/// (`domain::diagnosis`). Only a LOCAL implementation is built: the composition root wires one
/// when the owner's config line names it, and without that line there is none. A model that is
/// not on this machine is a new outward capability and is the owner's to authorise.
pub trait DiagnosisModel {
    /// Sends the prompt and returns the model's reply text.
    ///
    /// # Errors
    /// A short reason when the model could not be reached or did not answer.
    fn ask(&self, prompt: &str) -> Result<String, String>;
}

// ---- the responsibility runtime's ports (Slice 7b.3, ADR 0158) --------------------------------

/// Why a source gave no document: one of 17 fixed words. It goes to the tick report, never to a
/// log row, and never carries server text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FetchFault {
    /// The configured URL was refused by the source URL rules or the address scope check.
    UrlRefused,
    /// No connection could be opened.
    Connect,
    /// No complete answer within the timeout.
    Timeout,
    /// The connection broke or the answer could not be read.
    Transport,
    /// An answer other than 200.
    Status,
    /// A 3xx answer: its target is never contacted.
    RedirectRefused,
    /// The body passed the cap while it was read.
    TooLarge,
    /// The body is not `application/json`.
    ContentType,
    /// Not JSON.
    JsonSyntax,
    /// An object repeats a key.
    JsonDuplicateKey,
    /// NaN, an infinity, or a number too large for a float.
    JsonNonFinite,
    /// A `\u` escape names half a surrogate pair.
    JsonLoneSurrogate,
    /// The bytes are not UTF-8.
    JsonInvalidUtf8,
    /// Nested deeper than the decoder allows.
    JsonTooDeep,
    /// The document is JSON but not one object.
    DocumentNotObject,
    /// No such configured source (or no document written for it).
    NotConfigured,
    /// Over the per-tick fetch cap: not fetched, so unreachable for this tick.
    FetchCap,
}

impl FetchFault {
    /// Every fault, in declaration order.
    pub const ALL: [Self; 17] = [
        Self::UrlRefused,
        Self::Connect,
        Self::Timeout,
        Self::Transport,
        Self::Status,
        Self::RedirectRefused,
        Self::TooLarge,
        Self::ContentType,
        Self::JsonSyntax,
        Self::JsonDuplicateKey,
        Self::JsonNonFinite,
        Self::JsonLoneSurrogate,
        Self::JsonInvalidUtf8,
        Self::JsonTooDeep,
        Self::DocumentNotObject,
        Self::NotConfigured,
        Self::FetchCap,
    ];

    /// The fixed word.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UrlRefused => "FETCH_URL_REFUSED",
            Self::Connect => "FETCH_CONNECT",
            Self::Timeout => "FETCH_TIMEOUT",
            Self::Transport => "FETCH_TRANSPORT",
            Self::Status => "FETCH_STATUS",
            Self::RedirectRefused => "FETCH_REDIRECT_REFUSED",
            Self::TooLarge => "FETCH_TOO_LARGE",
            Self::ContentType => "FETCH_CONTENT_TYPE",
            Self::JsonSyntax => "JSON_SYNTAX",
            Self::JsonDuplicateKey => "JSON_DUPLICATE_KEY",
            Self::JsonNonFinite => "JSON_NON_FINITE",
            Self::JsonLoneSurrogate => "JSON_LONE_SURROGATE",
            Self::JsonInvalidUtf8 => "JSON_INVALID_UTF8",
            Self::JsonTooDeep => "JSON_TOO_DEEP",
            Self::DocumentNotObject => "DOCUMENT_NOT_OBJECT",
            Self::NotConfigured => "SOURCE_NOT_CONFIGURED",
            Self::FetchCap => "FETCH_CAP_REACHED",
        }
    }
}

/// What one fetch of one configured source answered.
#[derive(Debug, Clone, PartialEq)]
pub enum FetchResult {
    /// One strict JSON object, decoded.
    Document(Raw),
    /// A complete answer that is not one strict JSON object: schema drift, never "no events".
    Malformed(FetchFault),
    /// No complete answer: the source is unreachable for this tick.
    Unreachable(FetchFault),
}

impl FetchResult {
    /// The document the pure source check reads: the object; an empty list for a malformed
    /// body (closed `source_schema_drift`); null when unreachable (`source_unreachable`).
    #[must_use]
    pub fn into_raw(self) -> Raw {
        match self {
            Self::Document(raw) => raw,
            Self::Malformed(_) => Raw::List(Vec::new()),
            Self::Unreachable(_) => Raw::Null,
        }
    }

    /// The fault, if there is one.
    #[must_use]
    pub const fn fault(&self) -> Option<FetchFault> {
        match self {
            Self::Document(_) => None,
            Self::Malformed(f) | Self::Unreachable(f) => Some(*f),
        }
    }
}

/// Where a responsibility's source document comes from: one document per source per tick.
pub trait SourceFetcher: Send + Sync {
    /// One document for a configured source, or a fault word. Never panics, never retries inside.
    fn fetch(&self, source: &str) -> FetchResult;
}

/// One effect to deliver once. `key` is the domain's effect key: the same on every retry and on
/// the fallback channel, so a receiver dedupes on it alone. Kept module-qualified
/// (`application::ports::Delivery`): `application::Delivery` is Core's notice delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// The responsibility id.
    pub responsibility: String,
    /// `id@seconds` of the occurrence.
    pub occurrence: String,
    /// The effect key.
    pub key: String,
    /// `new` or `update`, from the planning intent.
    pub kind: String,
    /// The channel name.
    pub channel: String,
    /// The attempt number (from 1).
    pub attempt: i64,
}

/// Why a delivery was refused or is uncertain: fixed words, no receiver text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryFault {
    /// The key is outside 1 to 128 printable ASCII characters.
    KeyRefused,
    /// The spool could not be written.
    Io,
    /// The URL was refused (source URL rules or address scope).
    UrlRefused,
    /// No connection was opened: nothing was sent.
    Connect,
    /// No answer in time after the request may have been sent.
    Timeout,
    /// The connection broke after the request may have been sent.
    Transport,
    /// The receiver answered a status that is neither a confirmation nor a refusal.
    Status,
    /// The receiver said no.
    Refused,
    /// The answer could not be read.
    Unreadable,
}

impl DeliveryFault {
    /// The fixed word.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::KeyRefused => "OUTBOX_KEY_REFUSED",
            Self::Io => "OUTBOX_IO",
            Self::UrlRefused => "SINK_URL_REFUSED",
            Self::Connect => "SINK_CONNECT",
            Self::Timeout => "SINK_TIMEOUT",
            Self::Transport => "SINK_TRANSPORT",
            Self::Status => "SINK_STATUS",
            Self::Refused => "SINK_REFUSED",
            Self::Unreadable => "SINK_UNREADABLE",
        }
    }
}

/// What a receiver answered for one delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// Taken now.
    Delivered,
    /// An earlier attempt with the same key already landed.
    Duplicate,
    /// An explicit no: nothing was taken.
    Refused(DeliveryFault),
    /// It may have been taken; no answer came. Never treated as success.
    Uncertain(DeliveryFault),
}

impl DeliveryOutcome {
    /// The report word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Duplicate => "duplicate",
            Self::Refused(_) => "refused",
            Self::Uncertain(_) => "uncertain",
        }
    }
}

/// Where a responsibility effect is delivered.
pub trait DeliverySink: Send + Sync {
    /// Delivers one effect once (idempotent on [`Delivery::key`]).
    fn deliver(&self, d: &Delivery) -> DeliveryOutcome;
}

/// Which slot this machine holds a live binding for: it acts only as that node, and with none it
/// does nothing at all.
pub trait SlotView {
    /// The node this machine is bound as, or `None`.
    fn bound_slot(&self) -> Option<NodeId>;
}

// ---------------------------------------------------------------------------------- fenced effects

/// Why a fenced target call did not answer (Slice 7c, work #300).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetFault {
    /// The target could not be reached.
    Unreachable,
    /// No answer came in time: the call may or may not have taken effect.
    Timeout,
}

/// What a fenced target said to a `submit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetReply {
    /// It took the job.
    Accepted,
    /// It refused the job; `stale_token` when the lease was older than its high-water mark.
    Rejected {
        /// The refusal was for a stale lease.
        stale_token: bool,
    },
    /// An answer the runtime does not recognize: treated as uncertain and reconciled.
    Unrecognized,
}

/// What a fenced target is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetStateKind {
    /// Nothing is running.
    Idle,
    /// A job is running.
    Running,
    /// The last job completed.
    Completed,
    /// The last job faulted.
    Faulted,
}

/// A fenced target's state, read only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetState {
    /// What it is doing.
    pub kind: TargetStateKind,
    /// The job it holds, if any.
    pub job_identity: Option<String>,
    /// Its own words about the job (untrusted: hidden, bounded and made ASCII before use).
    pub detail: String,
    /// The jobs it remembers applying, oldest first.
    pub history: Vec<String>,
    /// The lowest lease its history provably covers, when it can say; `None` means it cannot,
    /// so the absence of a job from the history never proves the job unapplied.
    pub history_floor: Option<i64>,
}

/// A fenced target: three methods and no more. There is deliberately no cancel, pause or safety
/// setter for any caller to reach.
pub trait FencedTarget {
    /// Takes a new lease (fence token), higher than every earlier one.
    ///
    /// # Errors
    /// [`TargetFault`].
    fn acquire(&self) -> Result<i64, TargetFault>;
    /// Sends one job under a lease. Never retried by the runtime: an uncertain answer is
    /// reconciled.
    ///
    /// # Errors
    /// [`TargetFault`].
    fn submit(
        &self,
        job_identity: &str,
        payload_sha256: &str,
        payload: &[u8],
        lease: i64,
    ) -> Result<TargetReply, TargetFault>;
    /// Reads the target's state.
    ///
    /// # Errors
    /// [`TargetFault`].
    fn query_state(&self) -> Result<TargetState, TargetFault>;
}

// ---------------------------------------------------------------------------------- state transitions

/// A lease number a state-transition target issued (Slice 7e, work #305). Such a target holds
/// no lease of its own, so this is a local, strictly increasing number: it orders the runtime's
/// own jobs and proves nothing about the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Lease(pub i64);

/// A target's change marker: exactly 16 lowercase hex characters, the first 16 of the SHA-256 of
/// the target's own change id. A different marker means the target recorded a change; the same
/// marker means it did not. The target's id itself is never kept.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Marker(String);

impl Marker {
    /// The marker spelled `text`, if it is exactly 16 lowercase hex characters.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let ok = text.len() == 16 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        ok.then(|| Self(text.to_owned()))
    }

    /// The marker of a target's change id.
    #[must_use]
    pub fn of_id(id: &str) -> Self {
        let digest = crate::infrastructure::sha256_hex(id.as_bytes());
        Self(digest[..16].to_owned())
    }

    /// The 16 characters.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a state-transition target holds now: a typed value, its change marker and when the
/// target stamped it (milliseconds, the target's clock).
#[derive(Debug, Clone, PartialEq)]
pub struct ObservedState {
    /// The value (typed: `21` and `21.0` differ).
    pub value: Raw,
    /// The change marker.
    pub marker: Marker,
    /// The target's own stamp of the value.
    pub observed_ms: i64,
}

/// What a state-transition target said to a `submit`.
#[derive(Debug, Clone, PartialEq)]
pub enum TransitionReply {
    /// It reported a change: its marker and the value it now holds. Confirmation still needs a
    /// new marker and the expected value.
    Accepted {
        /// The marker after the call.
        marker: Marker,
        /// The value after the call.
        value: Raw,
    },
    /// No usable answer: the call may or may not have taken effect. Reconciled, never resent.
    Uncertain {
        /// A fixed word for why.
        detail: &'static str,
    },
}

/// Why a state-transition target call did not answer: one fixed word, never target text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionFault(pub &'static str);

/// A fenced target that stores a value, not a job ledger (Slice 7e, work #305 section 7.1). It
/// can show a change (a new marker and the wanted value) but can never prove a call unapplied,
/// so the runtime never closes `rejected_unapplied` for it. Three required methods and no more;
/// `ready` (Slice 7h, gate G11) is a provided preflight that sends nothing.
pub trait StateTransitionTarget {
    /// A preflight before the owner's token is spent: whatever the send path needs (a readable
    /// credential file, say) is checked here, without a socket. The default is ready.
    ///
    /// # Errors
    /// [`TransitionFault`]: the send path is not usable; nothing was spent or sent.
    fn ready(&self) -> Result<(), TransitionFault> {
        Ok(())
    }
    /// Issues a lease above `floor` and above every lease it issued before.
    ///
    /// # Errors
    /// [`TransitionFault`].
    fn acquire(&self, floor: i64) -> Result<Lease, TransitionFault>;
    /// Sends one job under a lease. Never retried by the runtime.
    ///
    /// # Errors
    /// [`TransitionFault`]: treated as uncertain and reconciled.
    fn submit(
        &self,
        job_identity: &str,
        payload_sha256: &str,
        payload: &[u8],
        lease: Lease,
    ) -> Result<TransitionReply, TransitionFault>;
    /// Reads the value, its marker and its stamp.
    ///
    /// # Errors
    /// [`TransitionFault`]: the state is unknown.
    fn read_state(&self) -> Result<ObservedState, TransitionFault>;
}

/// How the runtime settles an uncertain call of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileStrategy {
    /// From the target's job ledger and its history floor (Slice 7c).
    Ledger,
    /// From a changed marker, the expected value and a trusted stamp (Slice 7e).
    Transition,
}

/// A fenced target of either kind. The ledger port keeps its three methods unchanged.
pub enum TargetPort {
    /// A target with a job ledger.
    Ledger(Box<dyn FencedTarget>),
    /// A target that holds a value.
    Transition(Box<dyn StateTransitionTarget>),
}

impl TargetPort {
    /// How an uncertain call of this target is settled.
    #[must_use]
    pub const fn strategy(&self) -> ReconcileStrategy {
        match self {
            Self::Ledger(_) => ReconcileStrategy::Ledger,
            Self::Transition(_) => ReconcileStrategy::Transition,
        }
    }

    /// The ledger target, if this is one.
    #[must_use]
    pub fn ledger(&self) -> Option<&dyn FencedTarget> {
        match self {
            Self::Ledger(t) => Some(t.as_ref()),
            Self::Transition(_) => None,
        }
    }

    /// The state-transition target, if this is one.
    #[must_use]
    pub fn transition(&self) -> Option<&dyn StateTransitionTarget> {
        match self {
            Self::Transition(t) => Some(t.as_ref()),
            Self::Ledger(_) => None,
        }
    }
}

/// What one `submit` of either kind answered.
#[derive(Debug, Clone, PartialEq)]
pub enum StepReply {
    /// A ledger target's answer.
    Ledger(TargetReply),
    /// A state-transition target's answer.
    Transition(TransitionReply),
}

/// Why a world-fact probe gave no status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeFault(pub String);

/// Reads one named world fact, typed. Read only.
pub trait WorldFactProbe {
    /// The fact's status at `now_ms`.
    ///
    /// # Errors
    /// [`ProbeFault`]: the fact counts as unknown.
    fn probe(
        &self,
        name: &str,
        now_ms: i64,
    ) -> Result<crate::domain::fenced_policy::FactStatus, ProbeFault>;
}

/// Content-addressed bytes of each prepared payload, keyed by their SHA-256.
pub trait PayloadStore {
    /// The bytes stored under `sha256`, if any.
    fn get(&self, sha256: &str) -> Option<Vec<u8>>;
    /// Stores `data` under `sha256`.
    fn put(&self, sha256: &str, data: &[u8]);
}

/// Stage 1 of a fenced effect: the sorted finding codes for an artifact; empty means clean.
pub trait ArtifactScrubber {
    /// The findings for `artifact`.
    fn scrub(&self, artifact: &Raw) -> Vec<crate::domain::fenced_policy::PolicyCode>;
}

impl ArtifactScrubber for crate::domain::fenced_policy::PolicyScrubber {
    fn scrub(&self, artifact: &Raw) -> Vec<crate::domain::fenced_policy::PolicyCode> {
        Self::scrub(self, artifact)
    }
}

// ---------------------------------------------------------------------------------- tiered escalation

/// A model port gave no answer (a timeout, a refusal to run, a transport fault). The runtime
/// fails closed on it; nothing about the fault is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelUnavailable;

/// What the local tier is asked: the class, the vectors (never the held-out ones), the attempt
/// number and, on a retry, the field the sealed gate refused last time.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalRequest {
    /// The failure class signature.
    pub class_sig: String,
    /// The test vectors, as a list of `{input, expected}`.
    pub vectors: Raw,
    /// 1 for the first try.
    pub attempt: u32,
    /// The field the gate named on the previous attempt.
    pub failing_field: Option<&'static str>,
}

/// Tier 1: one local model. It proposes data; the runtime gates it.
pub trait LocalModelPort {
    /// A proposal from the local profile `profile`.
    ///
    /// # Errors
    /// [`ModelUnavailable`].
    fn propose(&self, profile: &str, req: &LocalRequest) -> Result<Raw, ModelUnavailable>;
}

/// Tier 2: the frontier model, called once per consumed owner authorization, outside any
/// transaction, with the scrubbed packet and the authorized cap.
pub trait FrontierPort {
    /// A proposal and the cloud units it used.
    ///
    /// # Errors
    /// [`ModelUnavailable`].
    fn propose(&self, packet: &Raw, cap_units: i64) -> Result<Raw, ModelUnavailable>;
}

/// The cross-family verifier of a frontier proposal.
pub trait VerifierPort {
    /// A verdict on `proposal` for the packet `packet_sha256`.
    ///
    /// # Errors
    /// [`ModelUnavailable`].
    fn verify(
        &self,
        profile: &str,
        proposal: &Raw,
        packet_sha256: &str,
    ) -> Result<Raw, ModelUnavailable>;
}

/// A fenced call may or may not have taken effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandoffUncertain;

/// What a query found about one handed-off job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffJobState {
    /// The job took effect.
    Applied,
    /// The job is proved never applied.
    Unapplied,
    /// Not known.
    Unknown,
    /// Not settled yet: the job may still be proved either way by a later read (a paced or
    /// unreadable reconcile). The tier row stays open; `recover_handoffs` settles it later.
    Pending,
}

/// Why the fenced side will not take a job: no authorization, or the adapter's binding (gate
/// G8 of Slice 7h). Each refusal is checked before anything is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffRefusal {
    /// No grant, an unknown or spent token, another preview, or an expired authorization.
    NotAuthorized,
    /// The adapter's service is denied or not allowlisted.
    ServiceNotAllowlisted,
    /// The adapter's entity is not allowlisted.
    EntityNotAllowlisted,
    /// The adapter is bound to another target than the preview's.
    WrongTarget,
}

impl HandoffRefusal {
    /// The refusal's code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotAuthorized => "FENCED_NOT_AUTHORIZED",
            Self::ServiceNotAllowlisted => "SERVICE_NOT_ALLOWLISTED",
            Self::EntityNotAllowlisted => "ENTITY_NOT_ALLOWLISTED",
            Self::WrongTarget => "WRONG_TARGET",
        }
    }
}

/// The fenced handoff: a deterministic action handed to the fenced runtime of Slice 7c (the
/// production adapter is `application::tiered::FencedRuntimeHandoff`). A model never reaches it.
pub trait FencedHandoffPort {
    /// Whether the owner authorized `job_id` on the fenced side.
    fn authorized(&self, job_id: &str) -> bool;
    /// Submits `job_id` once.
    ///
    /// # Errors
    /// [`HandoffUncertain`] when it may or may not have taken effect.
    fn submit(&self, job_id: &str) -> Result<(), HandoffUncertain>;
    /// What became of `job_id`.
    ///
    /// # Errors
    /// [`HandoffUncertain`] when the query itself failed.
    fn query(&self, job_id: &str) -> Result<HandoffJobState, HandoffUncertain>;
    /// Whether the fenced side takes `job_id`, with the reason when it does not (gates G7 and
    /// G8). The default reads [`FencedHandoffPort::authorized`].
    ///
    /// # Errors
    /// The [`HandoffRefusal`].
    fn check(&self, job_id: &str) -> Result<(), HandoffRefusal> {
        if self.authorized(job_id) {
            Ok(())
        } else {
            Err(HandoffRefusal::NotAuthorized)
        }
    }
    /// The fixed code the fenced side gave for the last submit of `job_id` (a refusal, a store
    /// refusal after the send, `REVOKED_IN_FLIGHT`), if any. The default has none.
    fn last_code(&self, _job_id: &str) -> Option<&'static str> {
        None
    }
    /// What became of `job_id` after a crash, from durable state only: reads, never sends,
    /// needs no grant. The default is [`FencedHandoffPort::query`].
    ///
    /// # Errors
    /// [`HandoffUncertain`] when the query itself failed.
    fn recover(&self, job_id: &str) -> Result<HandoffJobState, HandoffUncertain> {
        self.query(job_id)
    }
}
