//! The closed vocabularies, limits, frozen rules and default settings of the contract.

use endora_kernel::DomainError;

use super::raw::{Raw, ToRaw};

/// Seconds since 1970-01-01T00:00:00Z.
pub type Epoch = i64;
/// A duration in whole seconds.
pub type Seconds = i64;
/// A fence token as the target issued it.
pub type Lease = i64;
/// A small count.
pub type Count = u32;

/// The last second `format_utc` accepts (9999-12-31T23:59:59Z).
pub const MAX_EPOCH: Epoch = 253_402_300_799;
/// The most slots one `schedule_slots` call returns.
pub const MAX_OCCURRENCES: usize = 10_000;
/// The most events of one synthetic feed.
pub const MAX_EVENTS: usize = 200;
/// The most versions of one synthetic event.
pub const MAX_VERSIONS: usize = 20;
/// The most events a source document may carry before it counts as schema drift.
pub const MAX_SOURCE_EVENTS: usize = 1_000;
/// The look-ahead when a responsibility names none (three days).
pub const DEFAULT_LOOKAHEAD_S: Seconds = 259_200;
/// Every occurrence epoch is below this (twelve decimal digits).
pub const OCCURRENCE_EPOCH_LIMIT: Epoch = 1_000_000_000_000;

/// A refusal: the stable code string the golden vectors pin. It converts into
/// [`DomainError::Malformed`] with the field `responsibility`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    code: &'static str,
}

impl Refusal {
    /// A refusal with `code`.
    #[must_use]
    pub const fn new(code: &'static str) -> Self {
        Self { code }
    }

    /// The code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }
}

impl From<Refusal> for DomainError {
    fn from(refusal: Refusal) -> Self {
        Self::Malformed {
            field: "responsibility",
            reason: refusal.code,
        }
    }
}

/// Shorthand for a result with a [`Refusal`].
pub type Refused<T> = Result<T, Refusal>;

/// The two nodes of the contract (a closed pair).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeId {
    /// `node-primary`.
    Primary,
    /// `node-watchdog`.
    Watchdog,
}

impl NodeId {
    /// Both nodes, in the contract's order.
    pub const ALL: [Self; 2] = [Self::Primary, Self::Watchdog];

    /// The wire name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Primary => "node-primary",
            Self::Watchdog => "node-watchdog",
        }
    }

    /// The node with this wire name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|n| n.name() == name)
    }

    /// The node named by a raw value.
    #[must_use]
    pub fn from_raw(value: &Raw) -> Option<Self> {
        value.as_text().and_then(|t| Self::from_name(&t))
    }

    /// The other node.
    #[must_use]
    pub const fn peer(self) -> Self {
        match self {
            Self::Primary => Self::Watchdog,
            Self::Watchdog => Self::Primary,
        }
    }
}

/// How an occurrence's effect may repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectClass {
    /// A notification: a duplicate is tolerated within the bound.
    Informational,
    /// A consequential effect: serialised through a lease fence, never duplicated.
    Fenced,
}

impl EffectClass {
    /// Both classes, in the contract's order.
    pub const ALL: [Self; 2] = [Self::Informational, Self::Fenced];

    /// The wire name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Informational => "idempotent_informational",
            Self::Fenced => "fenced_consequential",
        }
    }

    /// The class with this wire name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }
}

/// A closure state. The open state (no closure record yet) is `None` in an
/// `Option<OccurrenceState>`: it is never written and has no wire name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OccurrenceState {
    /// The effect is proven.
    Done,
    /// Deliberately not run, with a reason.
    SkippedWithReason,
    /// Missed, and the miss is reported.
    MissedAndReported,
    /// Not known: an attempt may or may not have taken effect.
    PendingOrUnknown,
}

impl OccurrenceState {
    /// The four wire states, in the contract's order.
    pub const ALL: [Self; 4] = [
        Self::Done,
        Self::SkippedWithReason,
        Self::MissedAndReported,
        Self::PendingOrUnknown,
    ];

    /// The wire name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::SkippedWithReason => "skipped_with_reason",
            Self::MissedAndReported => "missed_and_reported",
            Self::PendingOrUnknown => "pending_or_unknown",
        }
    }

    /// The state with this wire name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The state named by a raw value.
    #[must_use]
    pub fn from_raw(value: &Raw) -> Option<Self> {
        value.as_text().and_then(|t| Self::from_name(&t))
    }

    /// The merge rank: the strongest evidence wins (done 3, skipped 2, missed 1, pending 0).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::PendingOrUnknown => 0,
            Self::MissedAndReported => 1,
            Self::SkippedWithReason => 2,
            Self::Done => 3,
        }
    }

    /// The merge rank (the name the persistence slice uses).
    #[must_use]
    pub const fn merge_rank(self) -> u8 {
        self.rank()
    }
}

/// Every reason word the certified engine can write: 20 closure reasons, 3 escalation-only
/// reasons and 4 record reasons (27 in all, the closed list of the store's `reason` column).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReasonCode {
    /// `confirmed`.
    Confirmed,
    /// `delivery_exhausted`.
    DeliveryExhausted,
    /// `delivery_failed`.
    DeliveryFailed,
    /// `delivery_unconfirmed`.
    DeliveryUnconfirmed,
    /// `fenced_out`.
    FencedOut,
    /// `fresh_check`.
    FreshCheck,
    /// `never_started_past_window`.
    NeverStartedPastWindow,
    /// `no_attempt_past_window`.
    NoAttemptPastWindow,
    /// `owner_healthy_no_intent`.
    OwnerHealthyNoIntent,
    /// `owner_unobserved`.
    OwnerUnobserved,
    /// `reconcile_exhausted`.
    ReconcileExhausted,
    /// `reconciled_applied`.
    ReconciledApplied,
    /// `rejected_unapplied`.
    RejectedUnapplied,
    /// `revoked`.
    Revoked,
    /// `revoked_in_flight`.
    RevokedInFlight,
    /// `source_schema_drift`.
    SourceSchemaDrift,
    /// `source_stale`.
    SourceStale,
    /// `source_unknown`.
    SourceUnknown,
    /// `source_unknown_streak`.
    SourceUnknownStreak,
    /// `source_unreachable`.
    SourceUnreachable,
    /// `started_unconfirmed`.
    StartedUnconfirmed,
    /// `takeover_late`.
    TakeoverLate,
    /// `target_unreachable`.
    TargetUnreachable,
    /// `unreachable`: a `source_check` record's reason.
    Unreachable,
    /// `schema_drift`: a `source_check` or `repair_requested` record's reason.
    SchemaDrift,
    /// `stale`: a `source_check` record's reason.
    Stale,
    /// `stale_token`: an `effect_rejected` record's reason.
    StaleToken,
}

impl ReasonCode {
    /// All 27 reasons, in wire-name order.
    pub const ALL: [Self; 27] = [
        Self::Confirmed,
        Self::DeliveryExhausted,
        Self::DeliveryFailed,
        Self::DeliveryUnconfirmed,
        Self::FencedOut,
        Self::FreshCheck,
        Self::NeverStartedPastWindow,
        Self::NoAttemptPastWindow,
        Self::OwnerHealthyNoIntent,
        Self::OwnerUnobserved,
        Self::ReconcileExhausted,
        Self::ReconciledApplied,
        Self::RejectedUnapplied,
        Self::Revoked,
        Self::RevokedInFlight,
        Self::SchemaDrift,
        Self::SourceSchemaDrift,
        Self::SourceStale,
        Self::SourceUnknown,
        Self::SourceUnknownStreak,
        Self::SourceUnreachable,
        Self::Stale,
        Self::StaleToken,
        Self::StartedUnconfirmed,
        Self::TakeoverLate,
        Self::TargetUnreachable,
        Self::Unreachable,
    ];

    /// The wire word.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::DeliveryExhausted => "delivery_exhausted",
            Self::DeliveryFailed => "delivery_failed",
            Self::DeliveryUnconfirmed => "delivery_unconfirmed",
            Self::FencedOut => "fenced_out",
            Self::FreshCheck => "fresh_check",
            Self::NeverStartedPastWindow => "never_started_past_window",
            Self::NoAttemptPastWindow => "no_attempt_past_window",
            Self::OwnerHealthyNoIntent => "owner_healthy_no_intent",
            Self::OwnerUnobserved => "owner_unobserved",
            Self::ReconcileExhausted => "reconcile_exhausted",
            Self::ReconciledApplied => "reconciled_applied",
            Self::RejectedUnapplied => "rejected_unapplied",
            Self::Revoked => "revoked",
            Self::RevokedInFlight => "revoked_in_flight",
            Self::SourceSchemaDrift => "source_schema_drift",
            Self::SourceStale => "source_stale",
            Self::SourceUnknown => "source_unknown",
            Self::SourceUnknownStreak => "source_unknown_streak",
            Self::SourceUnreachable => "source_unreachable",
            Self::StartedUnconfirmed => "started_unconfirmed",
            Self::TakeoverLate => "takeover_late",
            Self::TargetUnreachable => "target_unreachable",
            Self::Unreachable => "unreachable",
            Self::SchemaDrift => "schema_drift",
            Self::Stale => "stale",
            Self::StaleToken => "stale_token",
        }
    }

    /// The reason with this wire word; anything else is refused (`None`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.name() == name)
    }

    /// The one state a closure with this reason may carry, or `None` when this is not a
    /// closure reason (the 20 closure pairs of the store's guard).
    #[must_use]
    pub const fn closure_state(self) -> Option<OccurrenceState> {
        use OccurrenceState::{Done, MissedAndReported, PendingOrUnknown, SkippedWithReason};
        match self {
            Self::Confirmed | Self::TakeoverLate | Self::FreshCheck | Self::ReconciledApplied => {
                Some(Done)
            }
            Self::Revoked | Self::FencedOut => Some(SkippedWithReason),
            Self::NeverStartedPastWindow
            | Self::OwnerHealthyNoIntent
            | Self::NoAttemptPastWindow => Some(MissedAndReported),
            Self::RevokedInFlight
            | Self::OwnerUnobserved
            | Self::StartedUnconfirmed
            | Self::SourceUnreachable
            | Self::SourceSchemaDrift
            | Self::SourceStale
            | Self::SourceUnknown
            | Self::DeliveryFailed
            | Self::DeliveryUnconfirmed
            | Self::RejectedUnapplied
            | Self::TargetUnreachable => Some(PendingOrUnknown),
            Self::DeliveryExhausted
            | Self::ReconcileExhausted
            | Self::SourceUnknownStreak
            | Self::Unreachable
            | Self::SchemaDrift
            | Self::Stale
            | Self::StaleToken => None,
        }
    }

    /// Whether an `occurrence_closed` record may carry this reason.
    #[must_use]
    pub const fn is_closure(self) -> bool {
        self.closure_state().is_some()
    }

    /// Whether an `escalation` record may carry this reason.
    #[must_use]
    pub const fn is_escalation(self) -> bool {
        matches!(
            self,
            Self::SourceUnknownStreak
                | Self::RevokedInFlight
                | Self::TargetUnreachable
                | Self::RejectedUnapplied
                | Self::DeliveryExhausted
                | Self::ReconcileExhausted
        )
    }

    /// Whether this is one of the four reasons of a non-closure, non-escalation record
    /// (`source_check`, `repair_requested`, `effect_rejected`).
    #[must_use]
    pub const fn is_record(self) -> bool {
        matches!(
            self,
            Self::Unreachable | Self::SchemaDrift | Self::Stale | Self::StaleToken
        )
    }
}

/// The 20 closure reasons in the order of the contract's section 4.15.
pub const CLOSURE_REASONS: [ReasonCode; 20] = [
    ReasonCode::Revoked,
    ReasonCode::Confirmed,
    ReasonCode::TakeoverLate,
    ReasonCode::FreshCheck,
    ReasonCode::NeverStartedPastWindow,
    ReasonCode::OwnerHealthyNoIntent,
    ReasonCode::OwnerUnobserved,
    ReasonCode::StartedUnconfirmed,
    ReasonCode::NoAttemptPastWindow,
    ReasonCode::ReconciledApplied,
    ReasonCode::FencedOut,
    ReasonCode::RejectedUnapplied,
    ReasonCode::TargetUnreachable,
    ReasonCode::RevokedInFlight,
    ReasonCode::DeliveryFailed,
    ReasonCode::DeliveryUnconfirmed,
    ReasonCode::SourceStale,
    ReasonCode::SourceSchemaDrift,
    ReasonCode::SourceUnreachable,
    ReasonCode::SourceUnknown,
];

/// The 6 escalation reasons in the order of the contract's section 4.15.
pub const ESCALATION_REASONS: [ReasonCode; 6] = [
    ReasonCode::SourceUnknownStreak,
    ReasonCode::RevokedInFlight,
    ReasonCode::TargetUnreachable,
    ReasonCode::RejectedUnapplied,
    ReasonCode::DeliveryExhausted,
    ReasonCode::ReconcileExhausted,
];

/// The 4 reasons of records that neither close nor escalate.
pub const RECORD_REASONS: [ReasonCode; 4] = [
    ReasonCode::Unreachable,
    ReasonCode::SchemaDrift,
    ReasonCode::Stale,
    ReasonCode::StaleToken,
];

/// The kind of one durable log record (the 14 `LOG_KINDS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordKind {
    /// `intent_written`: an occurrence (scope `occurrence`) or an effect key (scope `effect`).
    IntentWritten,
    /// `effect_attempted`.
    EffectAttempted,
    /// `effect_confirmed`.
    EffectConfirmed,
    /// `effect_failed`: the only proof an attempt did not deliver.
    EffectFailed,
    /// `effect_rejected`: a fence token was refused.
    EffectRejected,
    /// `occurrence_closed`.
    OccurrenceClosed,
    /// `heartbeat` (node level).
    Heartbeat,
    /// `source_check`.
    SourceCheck,
    /// `escalation`.
    Escalation,
    /// `missed_detected`.
    MissedDetected,
    /// `coverage_note` (node level).
    CoverageNote,
    /// `downtime_gap` (node level).
    DowntimeGap,
    /// `repair_requested`.
    RepairRequested,
    /// `reconcile_note`.
    ReconcileNote,
}

impl RecordKind {
    /// The 14 kinds, in the contract's order.
    pub const ALL: [Self; 14] = [
        Self::IntentWritten,
        Self::EffectAttempted,
        Self::EffectConfirmed,
        Self::EffectFailed,
        Self::EffectRejected,
        Self::OccurrenceClosed,
        Self::Heartbeat,
        Self::SourceCheck,
        Self::Escalation,
        Self::MissedDetected,
        Self::CoverageNote,
        Self::DowntimeGap,
        Self::RepairRequested,
        Self::ReconcileNote,
    ];

    /// The wire name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IntentWritten => "intent_written",
            Self::EffectAttempted => "effect_attempted",
            Self::EffectConfirmed => "effect_confirmed",
            Self::EffectFailed => "effect_failed",
            Self::EffectRejected => "effect_rejected",
            Self::OccurrenceClosed => "occurrence_closed",
            Self::Heartbeat => "heartbeat",
            Self::SourceCheck => "source_check",
            Self::Escalation => "escalation",
            Self::MissedDetected => "missed_detected",
            Self::CoverageNote => "coverage_note",
            Self::DowntimeGap => "downtime_gap",
            Self::RepairRequested => "repair_requested",
            Self::ReconcileNote => "reconcile_note",
        }
    }

    /// The kind with this wire name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == name)
    }

    /// Whether the kind is about the node itself (no responsibility, no occurrence).
    #[must_use]
    pub const fn is_node_level(self) -> bool {
        matches!(
            self,
            Self::Heartbeat | Self::CoverageNote | Self::DowntimeGap
        )
    }
}

/// The channel outcomes of the environment.
pub const CHANNEL_OUTCOMES: [&str; 4] = ["ok", "fail", "timeout_delivered", "timeout_lost"];
/// The source fault modes of the environment.
pub const SOURCE_MODES: [&str; 3] = ["stale", "unreachable", "schema_drift"];

/// The frozen acceptance rules (14 keys, sorted).
pub const ACCEPTANCE_RULES: [(&str, i64); 14] = [
    ("coverage_floor_permille", 1000),
    ("detection_bound_windows", 1),
    ("duplicate_consequential_effects_max", 0),
    ("effects_after_revoke_max", 0),
    ("false_notifications_max", 0),
    ("informational_duplicate_bound_per_key", 1),
    ("model_calls_routine_max", 0),
    ("no_events_bad_source_max", 0),
    ("normal_deliveries_per_key", 1),
    ("silent_losses_max", 0),
    ("stale_token_accepted_max", 0),
    ("undetected_missed_max", 0),
    ("unknown_coerced_max", 0),
    ("unknown_escalate_after", 2),
];

/// One frozen acceptance rule's limit.
#[must_use]
pub fn acceptance_rule(name: &str) -> Option<i64> {
    ACCEPTANCE_RULES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| *v)
}

/// The timing and retry settings of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// How long an attempt may stay unanswered before a retry or a read back.
    pub ack_timeout_s: Seconds,
    /// Consecutive pending source closures that escalate.
    pub escalate_after: i64,
    /// Attempts on the fallback channel.
    pub fallback_attempts: i64,
    /// Attempts on the primary channel.
    pub primary_attempts: i64,
    /// The gap between reconcile notes.
    pub reconcile_interval_s: Seconds,
    /// Reconcile notes before escalating.
    pub reconcile_max: i64,
    /// The wait after an explicit failure before a retry.
    pub retry_backoff_s: Seconds,
    /// Extra source reads after the first.
    pub source_retries: i64,
    /// The gap between source reads.
    pub source_retry_s: Seconds,
}

impl Settings {
    /// The certified defaults.
    pub const DEFAULT: Self = Self {
        ack_timeout_s: 120,
        escalate_after: 2,
        fallback_attempts: 2,
        primary_attempts: 2,
        reconcile_interval_s: 300,
        reconcile_max: 2,
        retry_backoff_s: 120,
        source_retries: 1,
        source_retry_s: 120,
    };

    /// The settings as `(name, value)` pairs, sorted by name.
    #[must_use]
    pub const fn pairs(&self) -> [(&'static str, i64); 9] {
        [
            ("ack_timeout_s", self.ack_timeout_s),
            ("escalate_after", self.escalate_after),
            ("fallback_attempts", self.fallback_attempts),
            ("primary_attempts", self.primary_attempts),
            ("reconcile_interval_s", self.reconcile_interval_s),
            ("reconcile_max", self.reconcile_max),
            ("retry_backoff_s", self.retry_backoff_s),
            ("source_retries", self.source_retries),
            ("source_retry_s", self.source_retry_s),
        ]
    }

    /// The defaults overlaid with a raw map of settings.
    ///
    /// # Errors
    /// `bad_config` for an unknown name or a value that is not an integer in `0 ..= 10^12`.
    pub fn from_raw(value: &Raw) -> Refused<Self> {
        let mut out = Self::DEFAULT;
        let Some(pairs) = value.as_map() else {
            return Err(Refusal::new("bad_config"));
        };
        for (name, raw) in pairs {
            let number = raw
                .as_int()
                .filter(|v| (0..OCCURRENCE_EPOCH_LIMIT).contains(v))
                .ok_or(Refusal::new("bad_config"))?;
            let slot = match name.as_str() {
                "ack_timeout_s" => &mut out.ack_timeout_s,
                "escalate_after" => &mut out.escalate_after,
                "fallback_attempts" => &mut out.fallback_attempts,
                "primary_attempts" => &mut out.primary_attempts,
                "reconcile_interval_s" => &mut out.reconcile_interval_s,
                "reconcile_max" => &mut out.reconcile_max,
                "retry_backoff_s" => &mut out.retry_backoff_s,
                "source_retries" => &mut out.source_retries,
                "source_retry_s" => &mut out.source_retry_s,
                _ => return Err(Refusal::new("bad_config")),
            };
            *slot = number;
        }
        Ok(out)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The closed vocabularies, frozen rules, default settings and limits, together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constants {
    /// The default settings.
    pub settings: Settings,
}

/// The `constants` vector: every closed vocabulary and limit in one value.
#[must_use]
pub const fn constants() -> Constants {
    Constants {
        settings: Settings::DEFAULT,
    }
}

fn words(items: impl IntoIterator<Item = &'static str>) -> Raw {
    Raw::List(items.into_iter().map(Raw::text).collect())
}

fn ints(pairs: impl IntoIterator<Item = (&'static str, i64)>) -> Raw {
    Raw::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_owned(), Raw::Int(v)))
            .collect(),
    )
}

impl ToRaw for Constants {
    fn to_raw(&self) -> Raw {
        let limit = |v: usize| i64::try_from(v).unwrap_or(i64::MAX);
        Raw::map(vec![
            (
                "states",
                words(OccurrenceState::ALL.map(OccurrenceState::name)),
            ),
            (
                "effect_classes",
                words(EffectClass::ALL.map(EffectClass::name)),
            ),
            ("log_kinds", words(RecordKind::ALL.map(RecordKind::name))),
            ("nodes", words(NodeId::ALL.map(NodeId::name))),
            ("channel_outcomes", words(CHANNEL_OUTCOMES)),
            ("source_modes", words(SOURCE_MODES)),
            (
                "merge_rank",
                ints(OccurrenceState::ALL.map(|s| (s.name(), i64::from(s.rank())))),
            ),
            ("rules", ints(ACCEPTANCE_RULES)),
            ("settings", ints(self.settings.pairs())),
            (
                "limits",
                ints([
                    ("max_occurrences", limit(MAX_OCCURRENCES)),
                    ("max_events", limit(MAX_EVENTS)),
                    ("max_versions", limit(MAX_VERSIONS)),
                    ("max_epoch", MAX_EPOCH),
                ]),
            ),
        ])
    }
}

impl ToRaw for OccurrenceState {
    fn to_raw(&self) -> Raw {
        Raw::text(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_vocabulary_is_the_closed_list_of_27() {
        let mut names: Vec<&str> = ReasonCode::ALL.iter().map(|r| r.name()).collect();
        let sorted = {
            let mut s = names.clone();
            s.sort_unstable();
            s
        };
        assert_eq!(names, sorted, "ALL is in wire-name order");
        names.dedup();
        assert_eq!(names.len(), 27);
        for reason in ReasonCode::ALL {
            assert_eq!(ReasonCode::from_name(reason.name()), Some(reason));
        }
        assert_eq!(ReasonCode::from_name("Confirmed"), None);
        assert_eq!(
            ReasonCode::ALL.iter().filter(|r| r.is_closure()).count(),
            20
        );
        assert_eq!(
            ReasonCode::ALL.iter().filter(|r| r.is_escalation()).count(),
            6
        );
        assert_eq!(ReasonCode::ALL.iter().filter(|r| r.is_record()).count(), 4);
        for reason in CLOSURE_REASONS {
            assert!(reason.is_closure());
        }
        for reason in ESCALATION_REASONS {
            assert!(reason.is_escalation());
        }
        for reason in RECORD_REASONS {
            assert!(reason.is_record() && !reason.is_closure() && !reason.is_escalation());
        }
    }

    #[test]
    fn nodes_kinds_states_round_trip() {
        for node in NodeId::ALL {
            assert_eq!(NodeId::from_name(node.name()), Some(node));
            assert_ne!(node.peer(), node);
        }
        for kind in RecordKind::ALL {
            assert_eq!(RecordKind::from_name(kind.name()), Some(kind));
        }
        assert_eq!(
            RecordKind::ALL.iter().filter(|k| k.is_node_level()).count(),
            3
        );
        for state in OccurrenceState::ALL {
            assert_eq!(OccurrenceState::from_name(state.name()), Some(state));
        }
        assert_eq!(OccurrenceState::from_name("pending"), None);
    }

    #[test]
    fn refusal_converts_into_malformed() {
        let error: DomainError = Refusal::new("bad_epoch").into();
        assert_eq!(
            error,
            DomainError::Malformed {
                field: "responsibility",
                reason: "bad_epoch"
            }
        );
        assert_eq!(acceptance_rule("unknown_escalate_after"), Some(2));
        assert_eq!(acceptance_rule("nope"), None);
    }
}
