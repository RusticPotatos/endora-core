//! RESPONSIBILITY: the pure contract of a durable, watched, recurring duty.
//!
//! A responsibility is owned by one node and watched by the other. Each scheduled slot is an
//! occurrence that ends in exactly one evidenced closure state: `done`, `skipped_with_reason`,
//! `missed_and_reported` or `pending_or_unknown`. Nothing is ever coerced: an unknown source
//! never becomes "no events", an attempt that may have taken effect is never reported as not
//! run, and the strongest evidence always wins a merge.
//!
//! Everything here is a pure function of its arguments: no clock, file, socket, process,
//! environment, model or randomness. Time is always an argument (whole seconds since the
//! epoch). The domain computes no hash: an event's version comes through [`EventVersioner`].
//!
//! The functions replay the certified golden vectors one to one. They take loosely typed
//! [`Raw`] input at the edge, so that type refusals (a bool is not an integer, NaN is not an
//! epoch, a lone surrogate is not text) are part of the contract, and every result has a wire
//! form through [`ToRaw`]. The open state of an occurrence (no closure yet) is `None` in an
//! `Option<OccurrenceState>`.
//!
//! The persistence slice consumes [`Responsibility::validate`], [`occurrences_between`],
//! [`OccurrenceState::merge_rank`], [`RecordKind`], [`ReasonCode`] (also named [`Reason`]),
//! [`NodeId`] (also named [`Node`]), [`may_close`], the plan-only [`reconcile`] and
//! [`slo_report`].

mod arrive;
mod audit;
mod close;
mod fence;
mod identity;
mod log;
mod raw;
mod record;
mod source;
mod step;
mod view;
mod vocab;

pub use arrive::{ArriveOutcome, ArriveWorld, arrive};
pub use audit::{
    AuditEvidence, AuditWorld, AuditedOccurrence, Detection, P3AuditAnomaly, SloLine, SloReport,
    TargetsMet, audit_evidence, occurrence_records, slo_report,
};
pub use close::{CloseEvidence, may_close};
pub use fence::{
    Channel, ChannelOutcome, ChannelRun, FenceApply, FenceResult, FenceRun, LeaseFence, Lookup,
    channel_attempts, fenced_target,
};
pub use identity::{
    MAX_ID_LEN, OccurrenceId, OccurrenceKey, ResponsibilityId, format_utc, is_id,
    occurrence_key_format, occurrence_key_parse, parse_utc, responsibility_id_check,
};
pub use log::{
    DurableLog, LogRecord, LogRun, MAX_VALUE_DEPTH, RESERVED_FIELDS, durable_log, sorted_records,
};
pub use raw::{CodePoint, Raw, ToRaw};
pub use record::{
    MAX_CADENCE_S, MAX_FIRST_EPOCH, MAX_LOOKAHEAD_S, MAX_PARAM_LEN, Params, RESPONSIBILITY_FIELDS,
    Responsibility, SloTarget, merge_state, occurrences_between, schedule_slots,
    validate_responsibility,
};
pub use source::{
    EVENT_KEYS, EventVersioner, MAX_EVENT_TEXT, SourceCheck, check_source, event_compact,
    event_key, valid_event,
};
pub use step::{
    Clock, ClosureSummary, MAX_TICKS, Observations, PLAN_KINDS, Registry, Send, SourceFeed,
    StepOutcome, StepWorld, node_step, reconcile,
};
pub use view::{
    Attempt, Check, Closure, Confirm, Effect, EscalationEvent, Intent, LogPair, OccurrenceView,
    ReconcileCount, Response, TokenAttempt, View, ViewDigest, has_unproven_attempt, view_fold,
};
pub use vocab::{
    ACCEPTANCE_RULES, CHANNEL_OUTCOMES, CLOSURE_REASONS, Constants, Count, DEFAULT_LOOKAHEAD_S,
    ESCALATION_REASONS, EffectClass, Epoch, Lease, MAX_EPOCH, MAX_EVENTS, MAX_OCCURRENCES,
    MAX_SOURCE_EVENTS, MAX_VERSIONS, NodeId, OCCURRENCE_EPOCH_LIMIT, OccurrenceState,
    RECORD_REASONS, ReasonCode, RecordKind, Refusal, Refused, SOURCE_MODES, Seconds, Settings,
    acceptance_rule, constants,
};

/// The persistence slice's name for a closure state.
pub type ClosureState = OccurrenceState;
/// The persistence slice's name for a reason word.
pub type Reason = ReasonCode;
/// The persistence slice's name for a node.
pub type Node = NodeId;
