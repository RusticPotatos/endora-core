//! Tiered escalation and intelligence amortization (Slice 7d, work #304 certified rev 2; ADR 0158
//! "Tiered escalation"). One generic state machine decides who handles a failure: deterministic
//! guards first (Tier 0, no model call), one local model second (Tier 1: a sealed schema gate,
//! one calibrated retry naming the failing field, bounds and a deterministic vector gate), and an
//! owner-authorized, capped frontier call last (Tier 2). Every adopted fix becomes a closed-kind
//! deterministic guard after a replay that resolves at Tier 0 with no model call, so the same
//! failure class never needs a model again.
//!
//! What holds by construction (the step 15 triggers hold it again in the file):
//! * a frontier call needs a single-use owner authorization bound to (responsibility, packet
//!   digest, cap, expiry), consumed in the same `BEGIN IMMEDIATE` transaction that re-reads the
//!   spend limits and writes the durable intent row; the call is made after the commit, outside
//!   any transaction;
//! * the packet is scrubbed (every key and every value, `domain::egress_scrub`) before it is
//!   hashed, shown or sent, and re-read and re-scrubbed before the call; held-out vectors never
//!   leave;
//! * a proposal is never trusted: it passes the gates and, from the frontier, an independent
//!   verifier of another family; a model never proposes a report rule;
//! * a model never actuates: a fenced handoff takes a deterministic origin only and goes through
//!   the Slice 7c [`FencedRuntime`] (adapter [`FencedRuntimeHandoff`]), never a second fenced path;
//! * a revoked responsibility gets no new frontier call and no new handoff from its revocation
//!   instant on (`now >= revoked_ms`).
//!
//! Library only: no provider client, no key, no command, no interface wiring (work #306 2.4).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use endora_kernel::Clock;
use endora_kernel::secrets::BUDGET_MAX_TOKENS;
use serde_json::{Value, json};

use super::fenced::{FencedError, FencedRuntime, JobStatus, REJECTED_UNAPPLIED};
use super::owner_token::{TIER_OWNER_ACK, TokenSource, mint, not_after_expiry, token_hash};
use super::ports::{
    FencedHandoffPort, FrontierPort, HandoffJobState, HandoffRefusal, HandoffUncertain,
    LocalModelPort, LocalRequest, PayloadStore, VerifierPort,
};
use crate::domain::egress_scrub::EgressScrubber;
use crate::domain::fenced_policy::canonical_bytes;
use crate::domain::responsibility::{EffectClass, Node, Raw};
use crate::domain::tiered_policy::{
    ChainState, GuardRule, INT_LIMIT, Incident, IncidentRefusal, PACKET_MAX_BYTES, TIER1_TIERS,
    TieredPolicy, chain, escalation_predicate, family_key, gate_proposal, gate_vectors, id_ok,
    record_to_raw,
};
use crate::infrastructure::{
    FencedStoreError, NewTierCall, NewTierGuard, NewTierOutcome, Store, TieredTx, decode_document,
    sha256_hex,
};

mod transition_handoff;
pub use transition_handoff::{
    HandoffTarget, REVOKED_IN_FLIGHT_CODE, TransitionRuntimeHandoff, closure_to_tier,
};

/// The latest instant the runtime accepts from its clock, in milliseconds.
const CLOCK_LIMIT: i64 = 100_000_000_000_000;

// ---------------------------------------------------------------------------------- errors

/// A typed refusal. Its code never holds input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TieredRefusal {
    /// The incident or request is not valid.
    IncidentInvalid,
    /// An outcome for the incident exists, or it is pending.
    DuplicateIncident,
    /// The packet has a scrubber finding.
    PacketScrubFinding,
    /// The packet is larger than its limit.
    PacketTooLarge,
    /// A budget is not an integer within its bound.
    BudgetInvalid,
    /// The period's cloud units would be exceeded.
    BudgetExhausted,
    /// The class has had its frontier calls for this period.
    ClassLoopBound,
    /// No escalation predicate holds.
    EscalationNotJustified,
    /// Only the owner node may authorize.
    NotOwnerNode,
    /// No pending packet has that digest.
    UnknownPacket,
    /// No pending incident has that id.
    UnknownIncident,
    /// No authorization matches the token.
    UnknownToken,
    /// The authorization belongs to another responsibility.
    WrongResponsibility,
    /// The authorization is for another packet.
    PacketMismatch,
    /// The stored packet is not the one the owner saw.
    PayloadSwapped,
    /// A time to live is not an integer within its bound.
    TtlInvalid,
    /// The authorization expired.
    Expired,
    /// The authorization was spent.
    Replayed,
    /// The clock is before the authorization's issue.
    ClockBehind,
    /// The model profile may not be used here.
    ModelNotAllowed,
    /// A rule is not of a closed kind.
    RuleInvalid,
    /// A fenced handoff's facts are not valid.
    FactsInvalid,
    /// The fenced side did not authorize the job.
    FencedNotAuthorized,
    /// A model may never actuate.
    ModelActuationRefused,
    /// The job was handed off before.
    AlreadySubmitted,
    /// The responsibility is not fenced.
    NotFenced,
    /// The responsibility is revoked.
    Revoked,
    /// A guard of the store refused the write.
    StoreRefused,
    /// No token could be drawn.
    TokenUnavailable,
    /// The clock is out of range.
    ClockInvalid,
    /// The fenced adapter's service is denied or not allowlisted (Slice 7h, gate G8).
    ServiceNotAllowlisted,
    /// The fenced adapter's entity is not allowlisted (Slice 7h, gate G8).
    EntityNotAllowlisted,
    /// The fenced adapter is bound to another target than the preview's (Slice 7h, gate G8).
    WrongTarget,
}

impl TieredRefusal {
    /// The refusal's code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::IncidentInvalid => "INCIDENT_INVALID",
            Self::DuplicateIncident => "DUPLICATE_INCIDENT",
            Self::PacketScrubFinding => "PACKET_SCRUB_FINDING",
            Self::PacketTooLarge => "PACKET_TOO_LARGE",
            Self::BudgetInvalid => "BUDGET_INVALID",
            Self::BudgetExhausted => "BUDGET_EXHAUSTED",
            Self::ClassLoopBound => "CLASS_LOOP_BOUND",
            Self::EscalationNotJustified => "ESCALATION_NOT_JUSTIFIED",
            Self::NotOwnerNode => "NOT_OWNER_NODE",
            Self::UnknownPacket => "UNKNOWN_PACKET",
            Self::UnknownIncident => "UNKNOWN_INCIDENT",
            Self::UnknownToken => "UNKNOWN_TOKEN",
            Self::WrongResponsibility => "WRONG_RESPONSIBILITY",
            Self::PacketMismatch => "PACKET_MISMATCH",
            Self::PayloadSwapped => "PAYLOAD_SWAPPED",
            Self::TtlInvalid => "TTL_INVALID",
            Self::Expired => "EXPIRED",
            Self::Replayed => "REPLAYED",
            Self::ClockBehind => "CLOCK_BEHIND",
            Self::ModelNotAllowed => "MODEL_NOT_ALLOWED",
            Self::RuleInvalid => "RULE_INVALID",
            Self::FactsInvalid => "FACTS_INVALID",
            Self::FencedNotAuthorized => "FENCED_NOT_AUTHORIZED",
            Self::ModelActuationRefused => "MODEL_ACTUATION_REFUSED",
            Self::AlreadySubmitted => "ALREADY_SUBMITTED",
            Self::NotFenced => "NOT_FENCED",
            Self::Revoked => "REVOKED",
            Self::StoreRefused => "STORE_REFUSED",
            Self::TokenUnavailable => "TOKEN_UNAVAILABLE",
            Self::ClockInvalid => "CLOCK_INVALID",
            Self::ServiceNotAllowlisted => "SERVICE_NOT_ALLOWLISTED",
            Self::EntityNotAllowlisted => "ENTITY_NOT_ALLOWLISTED",
            Self::WrongTarget => "WRONG_TARGET",
        }
    }

    /// The tier's refusal for a fenced side's refusal (gates G7 and G8).
    #[must_use]
    pub const fn of_handoff(r: HandoffRefusal) -> Self {
        match r {
            HandoffRefusal::NotAuthorized => Self::FencedNotAuthorized,
            HandoffRefusal::ServiceNotAllowlisted => Self::ServiceNotAllowlisted,
            HandoffRefusal::EntityNotAllowlisted => Self::EntityNotAllowlisted,
            HandoffRefusal::WrongTarget => Self::WrongTarget,
        }
    }
}

/// What went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TieredError {
    /// A typed refusal: nothing was spent.
    Refused(TieredRefusal),
    /// The store failed.
    Store(String),
}

impl TieredError {
    /// The error's code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Refused(r) => r.code(),
            Self::Store(_) => "STORE_ERROR",
        }
    }
}

impl core::fmt::Display for TieredError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "tiered escalation refused: {}", r.code()),
            Self::Store(m) => write!(f, "tiered escalation store: {m}"),
        }
    }
}

impl std::error::Error for TieredError {}

impl From<FencedStoreError> for TieredError {
    fn from(e: FencedStoreError) -> Self {
        match e {
            FencedStoreError::Refused(_) => Self::Refused(TieredRefusal::StoreRefused),
            FencedStoreError::Backend(e) => Self::Store(e.to_string()),
        }
    }
}

impl From<endora_kernel::RepositoryError> for TieredError {
    fn from(e: endora_kernel::RepositoryError) -> Self {
        Self::Store(e.to_string())
    }
}

type Res<T> = Result<T, TieredError>;

const fn refused<T>(r: TieredRefusal) -> Res<T> {
    Err(TieredError::Refused(r))
}

// ---------------------------------------------------------------------------------- results

/// How one incident or request ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TieredOutcome {
    /// The incident.
    pub incident_id: String,
    /// `resolved`, `reported`, `adopted`, `fail_closed`, `abstained`, `handed_off` or
    /// `awaiting_owner`.
    pub status: &'static str,
    /// The tier that decided (2 while awaiting the owner).
    pub tier: i64,
    /// Why, as a closed word.
    pub reason: String,
    /// Model calls it took.
    pub model_calls: i64,
    /// Cloud units it cost.
    pub cloud_units: i64,
    /// The guard an adoption registered.
    pub guard_id: Option<String>,
    /// The packet digest the owner must authorize (awaiting the owner only).
    pub packet_sha256: Option<String>,
    /// A handoff's closure (`None` while its row stays open).
    pub closure: Option<&'static str>,
    /// A handoff's fixed code from the fenced side (a refusal, a store refusal after the send,
    /// `REVOKED_IN_FLIGHT`), if any (Slice 7h).
    pub code: Option<&'static str>,
}

/// One issued authorization: the token goes to the owner and only its hash is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// The single-use token.
    pub token: String,
    /// Its expiry (inclusive).
    pub expires_ms: i64,
    /// Its cap, in cloud units.
    pub max_cloud_units: i64,
}

/// The outcome metrics of one responsibility (abstentions and handoffs not counted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TieredMetrics {
    /// Incidents counted.
    pub incidents: i64,
    /// Incidents per resolving tier.
    pub tiers: [i64; 3],
    /// Model calls in all.
    pub model_calls: i64,
    /// Cloud units in all.
    pub cloud_units: i64,
    /// Verified outcomes.
    pub verified_outcomes: i64,
    /// Verified outcomes per thousand cloud units (`None` with no units).
    pub verified_per_cloud_unit_milli: Option<i64>,
    /// Fail-closed outcomes.
    pub fail_closed: i64,
    /// Outcomes of a class that had an adoption before.
    pub recurrences: i64,
    /// Those resolved at Tier 0.
    pub recurrences_at_tier0: i64,
    /// Those that still needed a model.
    pub recurrences_needing_model: i64,
    /// The share of recurrences that needed a model, per thousand (`None` with none).
    pub recurrence_rate_milli: Option<i64>,
    /// Active guard entries.
    pub complexity_active: i64,
    /// The sum of every outcome's change in guard entries.
    pub complexity_delta_total: i64,
}

/// The ports a runtime reads and acts through.
#[derive(Clone, Copy)]
pub struct TieredPorts<'a> {
    /// Tier 1.
    pub tier1: &'a dyn LocalModelPort,
    /// Tier 2.
    pub frontier: &'a dyn FrontierPort,
    /// The cross-family verifier.
    pub verifier: &'a dyn VerifierPort,
    /// The fenced handoff (in production, [`FencedRuntimeHandoff`]).
    pub fenced: &'a dyn FencedHandoffPort,
    /// Where the bytes of each pending packet are kept, by digest.
    pub payloads: &'a dyn PayloadStore,
}

struct Pending {
    incident_id: String,
    inc: Incident,
    sig: String,
    sha: String,
}

struct Plan {
    rule: GuardRule,
    retire: Vec<String>,
    delta: i64,
}

/// One close of an incident.
struct Close<'s> {
    incident_id: &'s str,
    sig: &'s str,
    tier: i64,
    status: &'static str,
    reason: &'s str,
    calls: i64,
    units: i64,
    verified: bool,
}

// ---------------------------------------------------------------------------------- the runtime

/// The tiered runtime of one responsibility.
pub struct TieredRuntime<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
    policy: TieredPolicy,
    ports: TieredPorts<'a>,
    tokens: &'a dyn TokenSource,
    scrubber: EgressScrubber,
    pending: RefCell<Vec<Pending>>,
    node: Option<Node>,
}

fn hash_of(value: &Raw) -> Option<String> {
    canonical_bytes(value).ok().map(|b| sha256_hex(&b))
}

fn short(prefix: &str, digest: &str) -> String {
    format!("{prefix}{}", &digest[..20])
}

fn vectors_raw(
    vectors: &[(
        crate::domain::tiered_policy::Record,
        crate::domain::tiered_policy::Record,
    )],
) -> Raw {
    Raw::List(
        vectors
            .iter()
            .map(|(input, expected)| {
                Raw::Map(vec![
                    ("input".to_owned(), record_to_raw(input)),
                    ("expected".to_owned(), record_to_raw(expected)),
                ])
            })
            .collect(),
    )
}

fn texts(list: &[String]) -> Raw {
    Raw::List(list.iter().map(|t| Raw::text(t)).collect())
}

impl<'a> TieredRuntime<'a> {
    /// A runtime over `store` for the policy's responsibility.
    #[must_use]
    pub fn new(
        store: &'a Store,
        clock: &'a dyn Clock,
        policy: TieredPolicy,
        ports: TieredPorts<'a>,
        tokens: &'a dyn TokenSource,
    ) -> Self {
        let scrubber = EgressScrubber::new(&policy.denylist, &[BUDGET_MAX_TOKENS]);
        Self {
            store,
            clock,
            policy,
            ports,
            tokens,
            scrubber,
            pending: RefCell::new(Vec::new()),
            node: None,
        }
    }

    /// The same runtime, told which node it runs on: a fenced handoff on a node that does not
    /// own the responsibility is refused before any claim row (Slice 7h, gate G3).
    #[must_use]
    pub const fn with_node(mut self, node: Node) -> Self {
        self.node = Some(node);
        self
    }

    fn rid(&self) -> &str {
        &self.policy.responsibility_id
    }

    fn now(&self) -> Res<i64> {
        let now = self.clock.now().unix_millis();
        if !(0..=CLOCK_LIMIT).contains(&now) {
            return refused(TieredRefusal::ClockInvalid);
        }
        Ok(now)
    }

    /// Whether `id` is already held: a packet awaiting the owner, a recorded outcome, or an open
    /// handoff row (Slice 7h, N2), so `handle`, `prepare_escalation` and `handoff_fenced` all refuse
    /// the same duplicates and no two paths write the same `tier_outcomes` key.
    fn known_incident(&self, id: &str) -> Res<bool> {
        if self.pending.borrow().iter().any(|p| p.incident_id == id) {
            return Ok(true);
        }
        Ok(
            self.store.tier_outcome_exists(id)?
                || self.store.tier_fenced_job_incident_exists(id)?,
        )
    }

    fn validate(&self, raw: &Raw) -> Res<Incident> {
        Incident::from_raw(raw, &self.policy).map_err(|e| {
            TieredError::Refused(match e {
                IncidentRefusal::Invalid => TieredRefusal::IncidentInvalid,
                IncidentRefusal::BudgetInvalid => TieredRefusal::BudgetInvalid,
            })
        })
    }

    fn class_sig(inc: &Incident) -> Res<String> {
        hash_of(&inc.class_key).ok_or(TieredError::Refused(TieredRefusal::IncidentInvalid))
    }

    fn active_guards(&self, sig: &str) -> Res<Vec<(String, GuardRule, i64)>> {
        self.store
            .tier_active_guards(self.rid(), sig)?
            .into_iter()
            .map(|g| {
                let rule = decode_document(g.rule.as_bytes())
                    .ok()
                    .and_then(|r| GuardRule::from_raw(&r).ok())
                    .ok_or_else(|| {
                        TieredError::Store(format!("guard {} is unreadable", g.guard_id))
                    })?;
                Ok((g.guard_id, rule, g.entries))
            })
            .collect()
    }

    fn tier0(&self, inc: &Incident, sig: &str) -> Res<ChainState> {
        let guards = self.active_guards(sig)?;
        if guards.is_empty() {
            return Ok(ChainState::Fail);
        }
        let rules: Vec<GuardRule> = guards.into_iter().map(|g| g.1).collect();
        let (state, out) = chain(&rules, &inc.observed);
        if state == ChainState::Ok && inc.expected.as_ref().is_some_and(|e| *e != out) {
            return Ok(ChainState::Fail);
        }
        Ok(state)
    }

    fn outcome(c: &Close<'_>) -> TieredOutcome {
        TieredOutcome {
            incident_id: c.incident_id.to_owned(),
            status: c.status,
            tier: c.tier,
            reason: c.reason.to_owned(),
            model_calls: c.calls,
            cloud_units: c.units,
            guard_id: None,
            packet_sha256: None,
            closure: None,
            code: None,
        }
    }

    fn close(&self, c: &Close<'_>) -> Res<TieredOutcome> {
        let recurrence = self.store.tier_adopted_before(self.rid(), c.sig)?;
        let now = self.now()?;
        self.store.tiered_write(|tx| {
            tx.insert_outcome(&NewTierOutcome {
                incident_id: c.incident_id,
                responsibility_id: self.rid(),
                class_sig: c.sig,
                resolved_tier: c.tier,
                status: c.status,
                reason: c.reason,
                model_calls: c.calls,
                cloud_units: c.units,
                verified: c.verified,
                recurrence,
                complexity_delta: 0,
                guard_id: None,
                at_ms: now,
            })
            .map_err(TieredError::from)
        })?;
        Ok(Self::outcome(c))
    }

    /// Registers a Tier 0 guard that came from configuration, not from a model.
    ///
    /// # Errors
    /// `RULE_INVALID`, `STORE_REFUSED` or a store failure.
    pub fn seed_guard(&self, class_key: &Raw, rule: &Raw) -> Res<String> {
        let rule = GuardRule::from_raw(rule)
            .map_err(|_| TieredError::Refused(TieredRefusal::RuleInvalid))?;
        let sig = hash_of(class_key).ok_or(TieredError::Refused(TieredRefusal::RuleInvalid))?;
        let rule_bytes = canonical_bytes(&rule.to_raw())
            .map_err(|_| TieredError::Refused(TieredRefusal::RuleInvalid))?;
        let mut seed = sig.clone().into_bytes();
        seed.extend_from_slice(&rule_bytes);
        let gid = short("s-", &sha256_hex(&seed));
        let rule_text = String::from_utf8_lossy(&rule_bytes).into_owned();
        let now = self.now()?;
        self.store.tiered_write(|tx| {
            tx.insert_guard(&NewTierGuard {
                guard_id: &gid,
                responsibility_id: self.rid(),
                class_sig: &sig,
                kind: rule.kind(),
                rule: &rule_text,
                entries: i64::try_from(rule.entries()).unwrap_or(i64::MAX),
                source_tier: 0,
                packet_sha256: None,
                registered_ms: now,
            })
            .map_err(TieredError::from)
        })?;
        Ok(gid)
    }

    /// Decides one incident: Tier 0, then the local tier, or a packet awaiting the owner.
    ///
    /// # Errors
    /// A [`TieredRefusal`] (nothing is spent) or a store failure.
    pub fn handle(&self, raw: &Raw, model_profile: Option<&str>) -> Res<TieredOutcome> {
        let inc = self.validate(raw)?;
        if self.known_incident(&inc.incident_id)? {
            return refused(TieredRefusal::DuplicateIncident);
        }
        let sig = Self::class_sig(&inc)?;
        let base = |status, reason| Close {
            incident_id: &inc.incident_id,
            sig: &sig,
            tier: 0,
            status,
            reason,
            calls: 0,
            units: 0,
            verified: true,
        };
        match self.tier0(&inc, &sig)? {
            ChainState::Ok => return self.close(&base("resolved", "guard_ok")),
            ChainState::Report => return self.close(&base("reported", "guard_report")),
            ChainState::Fail => {}
        }
        if inc.expected.is_none() || inc.vectors.is_empty() || inc.holdout.is_empty() {
            return refused(TieredRefusal::IncidentInvalid);
        }
        let failclosed = self.store.tier_local_failclosed(self.rid(), &sig)?;
        if let Some(reason) = escalation_predicate(&inc, &self.policy, failclosed) {
            return self.prepare(inc, sig, reason.name());
        }
        self.tier1(&inc, &sig, model_profile)
    }

    /// Prepares a packet for the owner without trying the local tier; refused unless an
    /// escalation predicate holds.
    ///
    /// # Errors
    /// A [`TieredRefusal`] or a store failure.
    pub fn prepare_escalation(&self, raw: &Raw) -> Res<TieredOutcome> {
        let inc = self.validate(raw)?;
        if self.known_incident(&inc.incident_id)? {
            return refused(TieredRefusal::DuplicateIncident);
        }
        let sig = Self::class_sig(&inc)?;
        let failclosed = self.store.tier_local_failclosed(self.rid(), &sig)?;
        let Some(reason) = escalation_predicate(&inc, &self.policy, failclosed) else {
            return refused(TieredRefusal::EscalationNotJustified);
        };
        if inc.expected.is_none() || inc.vectors.is_empty() || inc.holdout.is_empty() {
            return refused(TieredRefusal::IncidentInvalid);
        }
        self.prepare(inc, sig, reason.name())
    }

    // ------------------------------------------------------------------------------ tier 1

    fn profile(&self, name: &str, inc: &Incident) -> Res<(String, String)> {
        let Some(model) = self.policy.model(name) else {
            return refused(TieredRefusal::ModelNotAllowed);
        };
        if !TIER1_TIERS.contains(&model.tier.as_str()) {
            return refused(TieredRefusal::ModelNotAllowed);
        }
        if model.tier == "nas9b" && (!inc.input_trusted || inc.open_reasoning) {
            return refused(TieredRefusal::ModelNotAllowed);
        }
        Ok((name.to_owned(), model.family.clone()))
    }

    #[allow(clippy::too_many_arguments)]
    fn open_call(
        &self,
        inc: &Incident,
        sig: &str,
        tier: i64,
        profile: &str,
        family: &str,
        nonce: &str,
    ) -> Res<String> {
        let call_id = short(
            "c-",
            &sha256_hex(format!("{}|{tier}|{nonce}", inc.incident_id).as_bytes()),
        );
        let now = self.now()?;
        self.store.tiered_write(|tx| {
            tx.insert_call(&NewTierCall {
                call_id: &call_id,
                responsibility_id: self.rid(),
                incident_id: &inc.incident_id,
                class_sig: sig,
                tier,
                model_profile: profile,
                family,
                token_hash: None,
                packet_sha256: None,
                cap_units: 0,
                intent_ms: now,
            })
            .map_err(TieredError::from)
        })?;
        Ok(call_id)
    }

    fn finish_call(&self, call_id: &str, outcome: &str, units: i64) -> Res<()> {
        let now = self.now()?;
        self.store.tiered_write(|tx| {
            tx.finish_call(call_id, now, units, outcome)
                .map_err(TieredError::from)
        })
    }

    fn tier1(&self, inc: &Incident, sig: &str, model_profile: Option<&str>) -> Res<TieredOutcome> {
        let name = model_profile.unwrap_or(&self.policy.tier1_default_profile);
        let (profile, family) = self.profile(name, inc)?;
        let fail = |reason: &str, calls: i64| {
            self.close(&Close {
                incident_id: &inc.incident_id,
                sig,
                tier: 1,
                status: "fail_closed",
                reason,
                calls,
                units: 0,
                verified: false,
            })
        };
        let mut failing: Option<&'static str> = None;
        let mut calls = 0;
        for attempt in 1..=self.policy.tier1_max_calls {
            let call_id = self.open_call(inc, sig, 1, &profile, &family, &attempt.to_string())?;
            calls += 1;
            let request = LocalRequest {
                class_sig: sig.to_owned(),
                vectors: vectors_raw(&inc.vectors),
                attempt: u32::try_from(attempt).unwrap_or(u32::MAX),
                failing_field: failing,
            };
            let Ok(reply) = self.ports.tier1.propose(&profile, &request) else {
                self.finish_call(&call_id, "unavailable", 0)?;
                return fail("tier1_unavailable", calls);
            };
            let prop = match gate_proposal(reply.get("proposal")) {
                Ok(p) => p,
                Err(field) => {
                    self.finish_call(&call_id, "schema_failed", 0)?;
                    failing = Some(field);
                    continue;
                }
            };
            let entries = i64::try_from(prop.rule.entries()).unwrap_or(i64::MAX);
            if prop.files > self.policy.tier1_max_files || entries > self.policy.tier1_max_entries {
                self.finish_call(&call_id, "rejected", 0)?;
                return fail("bounds_exceeded", calls);
            }
            if !gate_vectors(&prop.rule, inc) {
                self.finish_call(&call_id, "rejected", 0)?;
                return fail("gate_failed", calls);
            }
            let plan = match self.plan(inc, sig, prop.rule)? {
                Ok(plan) => plan,
                Err(reason) => {
                    self.finish_call(&call_id, "rejected", 0)?;
                    return fail(reason, calls);
                }
            };
            return self.adopt(inc, sig, 1, &plan, (calls, 0), (&call_id, 0), None);
        }
        fail("schema_failed", calls)
    }

    // ------------------------------------------------------------------------------ adoption

    /// Decides an adoption without writing: what it retires, what it costs, and whether Tier 0
    /// alone replays the failure and every vector with no model call.
    fn plan(&self, inc: &Incident, sig: &str, rule: GuardRule) -> Res<Result<Plan, &'static str>> {
        let active = self.active_guards(sig)?;
        let retire: Vec<&(String, GuardRule, i64)> =
            active.iter().filter(|g| rule.subsumes(&g.1)).collect();
        let entries = i64::try_from(rule.entries()).unwrap_or(i64::MAX);
        let delta = entries - retire.iter().map(|g| g.2).sum::<i64>();
        let total = self.store.tier_active_entries(self.rid())?;
        if total + delta > self.policy.max_guard_complexity {
            return Ok(Err("complexity_budget"));
        }
        let retired: BTreeSet<&str> = retire.iter().map(|g| g.0.as_str()).collect();
        let mut after: Vec<GuardRule> = active
            .iter()
            .filter(|g| !retired.contains(g.0.as_str()))
            .map(|g| g.1.clone())
            .collect();
        after.push(rule.clone());
        let replays = |input, want: &crate::domain::tiered_policy::Record| {
            let (state, out) = chain(&after, input);
            state == ChainState::Ok && out == *want
        };
        let ok = inc
            .expected
            .as_ref()
            .is_some_and(|want| replays(&inc.observed, want))
            && inc
                .vectors
                .iter()
                .chain(&inc.holdout)
                .all(|(input, want)| replays(input, want));
        if !ok {
            return Ok(Err("amortization_unverified"));
        }
        Ok(Ok(Plan {
            rule,
            retire: retired.into_iter().map(str::to_owned).collect(),
            delta,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn adopt(
        &self,
        inc: &Incident,
        sig: &str,
        tier: i64,
        plan: &Plan,
        (calls, units): (i64, i64),
        (call_id, call_units): (&str, i64),
        packet_sha: Option<&str>,
    ) -> Res<TieredOutcome> {
        let rule_raw = plan.rule.to_raw();
        let rule_bytes = canonical_bytes(&rule_raw)
            .map_err(|_| TieredError::Refused(TieredRefusal::RuleInvalid))?;
        let rule_text = String::from_utf8_lossy(&rule_bytes).into_owned();
        let id_doc = Raw::List(vec![
            Raw::text(sig),
            rule_raw,
            Raw::text(&inc.incident_id),
            Raw::Int(tier),
        ]);
        let gid = short(
            "g-",
            &hash_of(&id_doc).ok_or(TieredError::Refused(TieredRefusal::RuleInvalid))?,
        );
        let recurrence = self.store.tier_adopted_before(self.rid(), sig)?;
        let now = self.now()?;
        self.store.tiered_write(|tx| {
            tx.finish_call(call_id, now, call_units, "accepted")?;
            tx.insert_guard(&NewTierGuard {
                guard_id: &gid,
                responsibility_id: self.rid(),
                class_sig: sig,
                kind: plan.rule.kind(),
                rule: &rule_text,
                entries: i64::try_from(plan.rule.entries()).unwrap_or(i64::MAX),
                source_tier: tier,
                packet_sha256: packet_sha,
                registered_ms: now,
            })?;
            for old in &plan.retire {
                tx.retire_guard(old, now, &gid)?;
            }
            tx.insert_outcome(&NewTierOutcome {
                incident_id: &inc.incident_id,
                responsibility_id: self.rid(),
                class_sig: sig,
                resolved_tier: tier,
                status: "adopted",
                reason: "adopted",
                model_calls: calls,
                cloud_units: units,
                verified: true,
                recurrence,
                complexity_delta: plan.delta,
                guard_id: Some(&gid),
                at_ms: now,
            })
            .map_err(TieredError::from)
        })?;
        let mut out = Self::outcome(&Close {
            incident_id: &inc.incident_id,
            sig,
            tier,
            status: "adopted",
            reason: "adopted",
            calls,
            units,
            verified: true,
        });
        out.guard_id = Some(gid);
        Ok(out)
    }

    // ------------------------------------------------------------------------------ tier 2: packet

    fn check_spend(&self, tx: &TieredTx<'_>, sig: &str, units: i64, now: i64) -> Res<()> {
        let since = now - self.policy.period_ms;
        if tx.class_frontier_calls(self.rid(), sig, since)? >= self.policy.max_tier2_per_class {
            return refused(TieredRefusal::ClassLoopBound);
        }
        if tx.period_spent(self.rid(), since)? + units > self.policy.period_cap_units {
            return refused(TieredRefusal::BudgetExhausted);
        }
        Ok(())
    }

    fn packet(&self, inc: &Incident, sig: &str) -> Raw {
        Raw::Map(vec![
            ("schema".to_owned(), Raw::text("escalation-packet-v1")),
            ("responsibility_id".to_owned(), Raw::text(self.rid())),
            ("class_sig".to_owned(), Raw::text(sig)),
            ("repro".to_owned(), record_to_raw(&inc.repro)),
            ("vectors".to_owned(), vectors_raw(&inc.vectors)),
            ("contract_diff".to_owned(), texts(&inc.contract_diff)),
            ("evidence_ids".to_owned(), texts(&inc.evidence_ids)),
            (
                "budget".to_owned(),
                Raw::Map(vec![
                    ("max_cloud_units".to_owned(), Raw::Int(inc.budget_units)),
                    ("max_tokens".to_owned(), Raw::Int(self.policy.max_tokens)),
                    ("max_wall_ms".to_owned(), Raw::Int(self.policy.max_wall_ms)),
                ]),
            ),
        ])
    }

    fn prepare(&self, inc: Incident, sig: String, reason: &str) -> Res<TieredOutcome> {
        let now = self.now()?;
        self.store
            .tiered_write(|tx| self.check_spend(tx, &sig, inc.budget_units, now))?;
        let packet = self.packet(&inc, &sig);
        if !self.scrubber.is_clean(&packet) {
            return refused(TieredRefusal::PacketScrubFinding);
        }
        let bytes = canonical_bytes(&packet)
            .map_err(|_| TieredError::Refused(TieredRefusal::PacketScrubFinding))?;
        if bytes.len() > PACKET_MAX_BYTES {
            return refused(TieredRefusal::PacketTooLarge);
        }
        let sha = sha256_hex(&bytes);
        self.ports.payloads.put(&sha, &bytes);
        let mut out = Self::outcome(&Close {
            incident_id: &inc.incident_id,
            sig: &sig,
            tier: 2,
            status: "awaiting_owner",
            reason,
            calls: 0,
            units: 0,
            verified: false,
        });
        out.packet_sha256 = Some(sha.clone());
        self.pending.borrow_mut().push(Pending {
            incident_id: inc.incident_id.clone(),
            inc,
            sig,
            sha,
        });
        Ok(out)
    }

    fn stored_packet(&self, sha: &str) -> Option<Raw> {
        self.ports
            .payloads
            .get(sha)
            .and_then(|bytes| decode_document(&bytes).ok())
    }

    /// The packet awaiting the owner for `incident_id`, as stored.
    #[must_use]
    pub fn pending_packet(&self, incident_id: &str) -> Option<Raw> {
        let sha = self
            .pending
            .borrow()
            .iter()
            .find(|p| p.incident_id == incident_id)
            .map(|p| p.sha.clone())?;
        self.stored_packet(&sha)
    }

    /// Every packet awaiting the owner: (incident, digest), oldest first.
    #[must_use]
    pub fn pending_packets(&self) -> Vec<(String, String)> {
        self.pending
            .borrow()
            .iter()
            .map(|p| (p.incident_id.clone(), p.sha.clone()))
            .collect()
    }

    // ------------------------------------------------------------------------------ tier 2: authorization

    /// Issues the single-use token for one pending packet. Owner node only; the cap is at most the
    /// packet's budget and the time to live at most the policy's.
    ///
    /// # Errors
    /// `NOT_OWNER_NODE`, `UNKNOWN_PACKET`, `BUDGET_INVALID`, `TTL_INVALID`, `TOKEN_UNAVAILABLE`,
    /// `STORE_REFUSED` or a store failure.
    pub fn issue_authorization(
        &self,
        node: &str,
        packet_sha256: &str,
        max_cloud_units: &Raw,
        ttl_ms: &Raw,
    ) -> Res<Issued> {
        if node != self.policy.owner_node {
            return refused(TieredRefusal::NotOwnerNode);
        }
        let budget = self
            .pending
            .borrow()
            .iter()
            .find(|p| p.sha == packet_sha256)
            .map(|p| p.inc.budget_units);
        let Some(budget) = budget else {
            return refused(TieredRefusal::UnknownPacket);
        };
        let Some(units) = max_cloud_units
            .as_int()
            .filter(|u| (1..=budget).contains(u))
        else {
            return refused(TieredRefusal::BudgetInvalid);
        };
        let Some(ttl) = ttl_ms
            .as_int()
            .filter(|t| (1..=self.policy.auth_ttl_max_ms).contains(t))
        else {
            return refused(TieredRefusal::TtlInvalid);
        };
        let now = self.now()?;
        let Some((token, hash)) = mint(self.tokens).and_then(|t| token_hash(&t).map(|h| (t, h)))
        else {
            return refused(TieredRefusal::TokenUnavailable);
        };
        self.store.tiered_write(|tx| {
            tx.insert_authorization(
                &hash,
                self.rid(),
                packet_sha256,
                units,
                now + ttl,
                now,
                TIER_OWNER_ACK,
            )
            .map_err(TieredError::from)
        })?;
        Ok(Issued {
            token,
            expires_ms: now + ttl,
            max_cloud_units: units,
        })
    }

    fn revoked_at(&self, now: i64) -> Res<bool> {
        let revoked = self
            .store
            .responsibility(self.rid())?
            .and_then(|r| r.revoked_ms);
        Ok(revoked.is_some_and(|r| now >= r))
    }

    // ------------------------------------------------------------------------------ tier 2: the call

    /// Spends one owner authorization on one frontier call for a pending incident: every check
    /// first (each refusal costs nothing), then one transaction that re-reads the limits,
    /// consumes the token and writes the intent, then the call outside it, then the gates, the
    /// verifier and the adoption.
    ///
    /// # Errors
    /// A [`TieredRefusal`] (nothing spent) or a store failure.
    #[allow(clippy::too_many_lines)]
    pub fn escalate(&self, incident_id: &str, token: &str) -> Res<TieredOutcome> {
        let (inc, sig, sha) = {
            let pending = self.pending.borrow();
            let Some(p) = pending.iter().find(|p| p.incident_id == incident_id) else {
                return refused(TieredRefusal::UnknownIncident);
            };
            (p.inc.clone(), p.sig.clone(), p.sha.clone())
        };
        if token.is_empty() {
            return refused(TieredRefusal::UnknownToken);
        }
        let packet = self.stored_packet(&sha);
        if let Some(p) = &packet {
            if !self.scrubber.is_clean(p) {
                return refused(TieredRefusal::PacketScrubFinding);
            }
        }
        let Some(hash) = token_hash(token) else {
            return refused(TieredRefusal::UnknownToken);
        };
        let Some(auth) = self.store.tier_authorization(&hash)? else {
            return refused(TieredRefusal::UnknownToken);
        };
        if auth.responsibility_id != self.rid() {
            return refused(TieredRefusal::WrongResponsibility);
        }
        if auth.packet_sha256 != sha {
            return refused(TieredRefusal::PacketMismatch);
        }
        let Some(packet) =
            packet.filter(|p| hash_of(p).as_deref() == Some(auth.packet_sha256.as_str()))
        else {
            return refused(TieredRefusal::PayloadSwapped);
        };
        let now = self.now()?;
        if now < auth.issued_ms {
            return refused(TieredRefusal::ClockBehind);
        }
        if !not_after_expiry(now, auth.expires_ms) {
            return refused(TieredRefusal::Expired);
        }
        if auth.consumed_ms.is_some() {
            return refused(TieredRefusal::Replayed);
        }
        if self.revoked_at(now)? {
            return refused(TieredRefusal::Revoked);
        }
        let cap = auth.max_cloud_units;
        let family = self
            .policy
            .model("frontier")
            .map(|m| m.family.clone())
            .unwrap_or_default();
        let call_id = short(
            "c-",
            &sha256_hex(format!("{incident_id}|2|{hash}").as_bytes()),
        );
        self.store.tiered_write(|tx| {
            // The instant is read again inside the write lock, as `FencedRuntime::write_intent`
            // does: a token that lapses or a revocation that arrives between the pre-checks and
            // the lock is refused here, before the token is spent and before any model is called.
            let now = self.now()?;
            if now < auth.issued_ms {
                return refused(TieredRefusal::ClockBehind);
            }
            if !not_after_expiry(now, auth.expires_ms) {
                return refused(TieredRefusal::Expired);
            }
            if tx.revoked_ms(self.rid())?.is_some_and(|r| now >= r) {
                return refused(TieredRefusal::Revoked);
            }
            self.check_spend(tx, &sig, cap, now)?;
            if tx.consume_authorization(&hash, now)? != 1 {
                return refused(TieredRefusal::Replayed);
            }
            tx.insert_call(&NewTierCall {
                call_id: &call_id,
                responsibility_id: self.rid(),
                incident_id,
                class_sig: &sig,
                tier: 2,
                model_profile: "frontier",
                family: &family,
                token_hash: Some(&hash),
                packet_sha256: Some(&sha),
                cap_units: cap,
                intent_ms: now,
            })
            .map_err(TieredError::from)
        })?;
        self.pending
            .borrow_mut()
            .retain(|p| p.incident_id != incident_id);
        let fail2 = |outcome: &str, used: i64, reason: &str, calls: i64| -> Res<TieredOutcome> {
            self.finish_call(&call_id, outcome, used)?;
            self.close(&Close {
                incident_id,
                sig: &sig,
                tier: 2,
                status: "fail_closed",
                reason,
                calls,
                units: used,
                verified: false,
            })
        };
        let Ok(reply) = self.ports.frontier.propose(&packet, cap) else {
            return fail2("unavailable", cap, "tier2_unavailable", 1);
        };
        let Some(units) = reply
            .get("units")
            .and_then(Raw::as_int)
            .filter(|u| (0..=INT_LIMIT).contains(u))
        else {
            return fail2("rejected", cap, "units_invalid", 1);
        };
        if units > cap {
            return fail2("over_budget", units, "over_budget", 1);
        }
        let raw_proposal = reply.get("proposal");
        let Ok(prop) = gate_proposal(raw_proposal) else {
            return fail2("schema_failed", units, "schema_failed", 1);
        };
        if !gate_vectors(&prop.rule, &inc) {
            return fail2("rejected", units, "gate_failed", 1);
        }
        let proposal_raw = raw_proposal.cloned().unwrap_or(Raw::Null);
        if let Some(reason) = self.cross_family(&inc, &sig, &proposal_raw, &sha)? {
            let calls = if reason == "family_not_independent" {
                1
            } else {
                2
            };
            return fail2("rejected", units, reason, calls);
        }
        let plan = match self.plan(&inc, &sig, prop.rule)? {
            Ok(plan) => plan,
            Err(reason) => return fail2("rejected", units, reason, 2),
        };
        self.adopt(
            &inc,
            &sig,
            2,
            &plan,
            (2, units),
            (&call_id, units),
            Some(&sha),
        )
    }

    /// Independent verification of a frontier proposal by another model family; `None` means
    /// approved.
    fn cross_family(
        &self,
        inc: &Incident,
        sig: &str,
        proposal_raw: &Raw,
        packet_sha: &str,
    ) -> Res<Option<&'static str>> {
        let frontier = self.policy.model("frontier").map(|m| family_key(&m.family));
        let verifier_family = self
            .policy
            .model("verifier")
            .map(|m| m.family.clone())
            .unwrap_or_default();
        if frontier.as_deref() == Some(family_key(&verifier_family).as_str()) {
            return Ok(Some("family_not_independent"));
        }
        let call_id = self.open_call(inc, sig, 1, "verifier", &verifier_family, "verify")?;
        let Ok(verdict) = self
            .ports
            .verifier
            .verify("verifier", proposal_raw, packet_sha)
        else {
            self.finish_call(&call_id, "unavailable", 0)?;
            return Ok(Some("verifier_rejected"));
        };
        if !verdict.get("verdict").is_some_and(|v| v.eq_text("approve")) {
            self.finish_call(&call_id, "rejected", 0)?;
            return Ok(Some("verifier_rejected"));
        }
        let cited: Option<Vec<String>> = verdict
            .get("evidence_ids")
            .and_then(Raw::as_list)
            .filter(|l| !l.is_empty())
            .and_then(|l| l.iter().map(Raw::as_text).collect());
        let known: BTreeSet<&str> = inc.evidence_ids.iter().map(String::as_str).collect();
        if !cited.is_some_and(|c| c.iter().all(|e| known.contains(e.as_str()))) {
            self.finish_call(&call_id, "rejected", 0)?;
            return Ok(Some("evidence_missing"));
        }
        self.finish_call(&call_id, "accepted", 0)?;
        Ok(None)
    }

    // ------------------------------------------------------------------------------ fenced handoff

    /// Hands a deterministic action to the fenced runtime. A model can never be the origin.
    ///
    /// # Errors
    /// A [`TieredRefusal`] (the target is never touched) or a store failure.
    pub fn handoff_fenced(&self, request: &Raw) -> Res<TieredOutcome> {
        let keys = ["incident_id", "job_id", "origin", "facts"];
        let shape_ok = request.as_map().is_some_and(|pairs| {
            pairs.len() == keys.len()
                && keys
                    .iter()
                    .all(|k| pairs.iter().filter(|(pk, _)| pk == k).count() == 1)
        });
        if !shape_ok {
            return refused(TieredRefusal::IncidentInvalid);
        }
        let field = |k: &str| request.get(k).unwrap_or(&Raw::Null);
        let origin = field("origin").as_text();
        if matches!(origin.as_deref(), Some("model" | "tier1" | "tier2")) {
            return refused(TieredRefusal::ModelActuationRefused);
        }
        if origin.as_deref() != Some("deterministic") {
            return refused(TieredRefusal::IncidentInvalid);
        }
        let (Some(iid), Some(job)) = (field("incident_id").as_text(), field("job_id").as_text())
        else {
            return refused(TieredRefusal::IncidentInvalid);
        };
        if !id_ok(&iid) || !id_ok(&job) {
            return refused(TieredRefusal::IncidentInvalid);
        }
        let facts = field("facts");
        let facts_shape = facts.as_map().is_some_and(|pairs| {
            pairs.len() == 2 && facts.get("age_ms").is_some() && facts.get("state").is_some()
        });
        let state = facts.get("state").and_then(Raw::as_text);
        let age = facts
            .get("age_ms")
            .and_then(Raw::as_int)
            .filter(|a| (0..=INT_LIMIT).contains(a));
        let (true, Some(state), Some(age)) = (facts_shape, state, age) else {
            return refused(TieredRefusal::FactsInvalid);
        };
        if state != "known" && state != "unknown" {
            return refused(TieredRefusal::FactsInvalid);
        }
        let stored = self.store.responsibility(self.rid())?;
        let fenced = stored
            .as_ref()
            .is_some_and(|r| r.record.effect_class == EffectClass::Fenced);
        if !fenced {
            return refused(TieredRefusal::NotFenced);
        }
        // G3 (Slice 7h, review R3): a node that does not own the responsibility writes no claim.
        let owner = stored.map(|r| r.record.owner);
        if self.node.is_some_and(|n| Some(n) != owner) {
            return refused(TieredRefusal::NotOwnerNode);
        }
        let now = self.now()?;
        if self.revoked_at(now)? {
            return refused(TieredRefusal::Revoked);
        }
        // G5 (F4): an open handoff row makes its incident known to every handle.
        if self.known_incident(&iid)? {
            return refused(TieredRefusal::DuplicateIncident);
        }
        if self.store.tier_fenced_job_exists(&job)? {
            return refused(TieredRefusal::AlreadySubmitted);
        }
        let sig = Self::handoff_sig()?;
        let abstain = |reason: &str| {
            self.close(&Close {
                incident_id: &iid,
                sig: &sig,
                tier: 0,
                status: "abstained",
                reason,
                calls: 0,
                units: 0,
                verified: false,
            })
        };
        if state != "known" {
            return abstain("facts_unknown");
        }
        if age > self.policy.facts_max_age_ms {
            return abstain("facts_stale");
        }
        // G7 and G8 (review R2): the fenced side's own reason, never a generic one.
        if let Err(r) = self.ports.fenced.check(&job) {
            return refused(TieredRefusal::of_handoff(r));
        }
        // G9: the claim, one transaction; the incident is read again inside it.
        self.store.tiered_write(|tx| {
            if tx.tier_outcome_exists(&iid)? || tx.tier_fenced_job_incident_exists(&iid)? {
                return refused(TieredRefusal::DuplicateIncident);
            }
            tx.insert_fenced_job(&job, self.rid(), &iid, now)
                .map_err(TieredError::from)
        })?;
        let (closure, code) = match self.ports.fenced.submit(&job) {
            Ok(()) => (Some("confirmed"), None),
            Err(HandoffUncertain) => {
                let code = self.ports.fenced.last_code(&job);
                let state = self.ports.fenced.query(&job);
                (Self::tier_closure(state), code)
            }
        };
        let mut out = Self::outcome(&Close {
            incident_id: &iid,
            sig: &sig,
            tier: 0,
            status: "handed_off",
            reason: closure.unwrap_or("open"),
            calls: 0,
            units: 0,
            verified: false,
        });
        out.code = code;
        // Not settled yet: the row stays open for `recover_handoffs`.
        let Some(closure) = closure else {
            return Ok(out);
        };
        match self.close_handoff(&job, &iid, &sig, closure, now) {
            Ok(()) => out.closure = Some(closure),
            Err(TieredError::Refused(TieredRefusal::StoreRefused)) => {
                out.code = Some(TieredRefusal::StoreRefused.code());
            }
            Err(e) => return Err(e),
        }
        Ok(out)
    }

    fn handoff_sig() -> Res<String> {
        hash_of(&Raw::map(vec![("fenced_handoff", Raw::Bool(true))]))
            .ok_or(TieredError::Refused(TieredRefusal::IncidentInvalid))
    }

    /// The tier closure of a fenced side's answer (`None`: not settled, the row stays open).
    const fn tier_closure(
        state: Result<HandoffJobState, HandoffUncertain>,
    ) -> Option<&'static str> {
        match state {
            Ok(HandoffJobState::Applied) => Some("confirmed"),
            Ok(HandoffJobState::Unapplied) => Some("unapplied"),
            Ok(HandoffJobState::Unknown) | Err(HandoffUncertain) => Some("started_unconfirmed"),
            Ok(HandoffJobState::Pending) => None,
        }
    }

    /// Closes one handoff row and writes its outcome, one transaction. The close instant is
    /// never before the claim (review R4: a clock stepped back cannot wedge the row open).
    fn close_handoff(
        &self,
        job: &str,
        iid: &str,
        sig: &str,
        closure: &str,
        intent_ms: i64,
    ) -> Res<()> {
        let closed = self.now()?.max(intent_ms);
        self.store.tiered_write(|tx| {
            tx.close_fenced_job(job, closure, closed)?;
            tx.insert_outcome(&NewTierOutcome {
                incident_id: iid,
                responsibility_id: self.rid(),
                class_sig: sig,
                resolved_tier: 0,
                status: "handed_off",
                reason: closure,
                model_calls: 0,
                cloud_units: 0,
                verified: false,
                recurrence: false,
                complexity_delta: 0,
                guard_id: None,
                at_ms: closed,
            })
            .map_err(TieredError::from)
        })
    }

    /// Settles every open handoff of this responsibility after a crash, in claim order: reads
    /// only (a paced reconcile at most), never sends, needs no owner token, idempotent. Each row
    /// whose durable state gives a closure is closed with its outcome in one transaction; the
    /// others stay open. Returns each open job id with the closure it got (`None`: still open).
    /// Runs at start-up under the process-lifetime holder lock.
    ///
    /// # Errors
    /// `NOT_OWNER_NODE` on a node that does not own the responsibility (nothing is closed), a
    /// store failure or refusal.
    pub fn recover_handoffs(&self) -> Res<Vec<(String, Option<&'static str>)>> {
        // N4: the same owner-node check as G3, so a node that does not own the responsibility
        // closes no row (a row with no intent here, a row in flight in the arm's own check).
        let owner = self
            .store
            .responsibility(self.rid())?
            .map(|r| r.record.owner);
        if self.node.is_some_and(|n| Some(n) != owner) {
            return refused(TieredRefusal::NotOwnerNode);
        }
        let sig = Self::handoff_sig()?;
        let mut out = Vec::new();
        for row in self.store.open_tier_fenced_jobs(self.rid())? {
            let closure = Self::tier_closure(self.ports.fenced.recover(&row.job_id));
            if let Some(c) = closure {
                self.close_handoff(&row.job_id, &row.incident_id, &sig, c, row.intent_ms)?;
            }
            out.push((row.job_id, closure));
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------------ metrics and card

    /// The outcome metrics, from persisted facts only.
    ///
    /// # Errors
    /// A store failure.
    pub fn metrics(&self) -> Res<TieredMetrics> {
        let rows = self.store.tier_outcome_rows(self.rid())?;
        let mut tiers = [0i64; 3];
        for r in &rows {
            if let Some(slot) = usize::try_from(r.resolved_tier)
                .ok()
                .and_then(|t| tiers.get_mut(t))
            {
                *slot += 1;
            }
        }
        let count = |f: &dyn Fn(&crate::infrastructure::TierOutcomeRow) -> bool| {
            i64::try_from(rows.iter().filter(|r| f(r)).count()).unwrap_or(i64::MAX)
        };
        let units: i64 = rows.iter().map(|r| r.cloud_units).sum();
        let verified = count(&|r| r.verified);
        let recurrences = count(&|r| r.recurrence);
        let at0 = count(&|r| r.recurrence && r.resolved_tier == 0);
        let needing = recurrences - at0;
        Ok(TieredMetrics {
            incidents: i64::try_from(rows.len()).unwrap_or(i64::MAX),
            tiers,
            model_calls: rows.iter().map(|r| r.model_calls).sum(),
            cloud_units: units,
            verified_outcomes: verified,
            verified_per_cloud_unit_milli: (units > 0).then(|| verified * 1000 / units),
            fail_closed: count(&|r| r.fail_closed),
            recurrences,
            recurrences_at_tier0: at0,
            recurrences_needing_model: needing,
            recurrence_rate_milli: (recurrences > 0).then(|| needing * 1000 / recurrences),
            complexity_active: self.store.tier_active_entries(self.rid())?,
            complexity_delta_total: rows.iter().map(|r| r.complexity_delta).sum(),
        })
    }

    /// The read-only Core snapshot key: persisted facts and counts only. No token, digest or
    /// endpoint.
    ///
    /// # Errors
    /// A store failure.
    pub fn card(&self) -> Res<Value> {
        let m = self.metrics()?;
        let now = self.now()?;
        let spent = self
            .store
            .tier_period_spent(self.rid(), now - self.policy.period_ms)?;
        let (active, retired) = self.store.tier_guard_counts(self.rid())?;
        let pending = self.store.tier_pending_authorizations(self.rid(), now)?;
        Ok(json!({
            "budget": {
                "per_call_cap": self.policy.per_call_cap_units,
                "period_cap": self.policy.period_cap_units,
                "remaining": (self.policy.period_cap_units - spent).max(0),
                "spent": spent,
            },
            "guards": {"active": active, "complexity": m.complexity_active, "retired": retired},
            "metrics": {
                "complexity_delta_total": m.complexity_delta_total,
                "recurrence_rate_milli": m.recurrence_rate_milli,
                "verified_outcomes": m.verified_outcomes,
                "verified_per_cloud_unit_milli": m.verified_per_cloud_unit_milli,
            },
            "pending_authorizations": pending,
            "responsibility_id": self.rid(),
            "schema": "tiered-card-v1",
            "tiers": {
                "fail_closed": m.fail_closed,
                "tier0": m.tiers[0],
                "tier1": m.tiers[1],
                "tier2": m.tiers[2],
            },
        }))
    }
}

// ---------------------------------------------------------------------------------- the fenced handoff

/// The handoff row's job id for a Slice 7c job identity (`<24 hex>.s<12 hex>`): the one `.`
/// becomes `-`, because the step 15 table admits only lower case letters, digits and `-`. On
/// that domain the mapping is one to one, so `tier_fenced_jobs.job_id =
/// replace(fenced_previews.job_identity, '.', '-')` joins a handoff to its preview with one
/// equality (work #306 CF14). `None` when the result is not a valid id.
#[must_use]
pub fn tier_job_id(job_identity: &str) -> Option<String> {
    let id = job_identity.replace('.', "-");
    id_ok(&id).then_some(id)
}

/// The production [`FencedHandoffPort`]: the Slice 7c [`FencedRuntime`] itself, so a tiered
/// handoff is never a second fenced path. The owner previews and authorizes the job there; the
/// grant tells this adapter which preview and token stand behind a job id. A submission goes
/// through [`FencedRuntime::submit`] once; a refusal by the fenced runtime happens before
/// anything is sent, so it reads as never applied, and anything else uncertain is reconciled
/// through [`FencedRuntime::reconcile_once`].
pub struct FencedRuntimeHandoff<'a, 'r> {
    store: &'a Store,
    fenced: &'a FencedRuntime<'r>,
    grants: RefCell<BTreeMap<String, (String, String)>>,
    refused_before_send: RefCell<BTreeSet<String>>,
}

impl<'a, 'r> FencedRuntimeHandoff<'a, 'r> {
    /// An adapter over `fenced` (the owner node's runtime of a fenced responsibility).
    #[must_use]
    pub fn new(store: &'a Store, fenced: &'a FencedRuntime<'r>) -> Self {
        Self {
            store,
            fenced,
            grants: RefCell::new(BTreeMap::new()),
            refused_before_send: RefCell::new(BTreeSet::new()),
        }
    }

    /// Records that the owner's `token` for `preview_id` stands behind its job: the job id the
    /// tiered handoff will name.
    ///
    /// # Errors
    /// `FENCED_NOT_AUTHORIZED` when there is no such preview, `INCIDENT_INVALID` when its job
    /// has no valid id, or a store failure.
    pub fn grant(&self, preview_id: &str, token: &str) -> Res<String> {
        let Some(pv) = self.store.fenced_preview_by_id(preview_id)? else {
            return refused(TieredRefusal::FencedNotAuthorized);
        };
        let Some(job) = tier_job_id(&pv.job_identity) else {
            return refused(TieredRefusal::IncidentInvalid);
        };
        self.grants
            .borrow_mut()
            .insert(job.clone(), (preview_id.to_owned(), token.to_owned()));
        Ok(job)
    }

    fn grant_of(&self, job_id: &str) -> Option<(String, String)> {
        self.grants.borrow().get(job_id).cloned()
    }
}

impl FencedHandoffPort for FencedRuntimeHandoff<'_, '_> {
    fn authorized(&self, job_id: &str) -> bool {
        let Some((preview_id, token)) = self.grant_of(job_id) else {
            return false;
        };
        token_hash(&token)
            .and_then(|h| self.store.fenced_authorization(&h).ok().flatten())
            .is_some_and(|a| a.preview_id == preview_id && a.consumed_ms.is_none())
    }

    fn submit(&self, job_id: &str) -> Result<(), HandoffUncertain> {
        let Some((preview_id, token)) = self.grant_of(job_id) else {
            return Err(HandoffUncertain);
        };
        match self.fenced.submit(&preview_id, &token, None) {
            Ok(outcome) if outcome.status == JobStatus::Confirmed => Ok(()),
            Ok(_) => Err(HandoffUncertain),
            Err(FencedError::Refused(_)) => {
                self.refused_before_send
                    .borrow_mut()
                    .insert(job_id.to_owned());
                Err(HandoffUncertain)
            }
            Err(_) => Err(HandoffUncertain),
        }
    }

    fn query(&self, job_id: &str) -> Result<HandoffJobState, HandoffUncertain> {
        if self.refused_before_send.borrow().contains(job_id) {
            return Ok(HandoffJobState::Unapplied);
        }
        let Some((preview_id, _)) = self.grant_of(job_id) else {
            return Err(HandoffUncertain);
        };
        match self.fenced.reconcile_once(&preview_id) {
            Ok(o) => Ok(match o.status {
                JobStatus::Confirmed => HandoffJobState::Applied,
                JobStatus::Unapplied => HandoffJobState::Unapplied,
                // `submit` already proved the job unapplied and closed it, so the reconcile only
                // reads the closure back. Only a closure that says so is believed; any other
                // closure stays uncertain.
                JobStatus::Settled => match o.closure.as_deref() {
                    Some(c) if c == REJECTED_UNAPPLIED || c == "unapplied" => {
                        HandoffJobState::Unapplied
                    }
                    Some(c) if c.starts_with("done/") => HandoffJobState::Applied,
                    _ => HandoffJobState::Unknown,
                },
                _ => HandoffJobState::Unknown,
            }),
            Err(_) => Err(HandoffUncertain),
        }
    }
}
