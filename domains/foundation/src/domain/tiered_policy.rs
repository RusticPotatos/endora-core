//! The pure rules of tiered escalation (Slice 7d, work #304 certified rev 2; ADR 0158 "Tiered
//! escalation"): the closed guard kinds a fix may take (data only, no pattern engine, no code, no
//! effect), how a guard is applied, chained and subsumed, the sealed schema gate a proposal must
//! pass, the deterministic vector gate, the escalation predicates, and the validation of a policy
//! and an incident. Models propose; these rules decide. Nothing here reads a clock, a file, a
//! socket or a model, and nothing here knows a domain: a domain contributes only data.

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::responsibility::Raw;

/// The closed guard kinds.
pub const RULE_KINDS: [&str; 4] = [
    "required_fields",
    "bounded_range",
    "field_rename_map",
    "value_map",
];
/// The most entries one rule may hold.
pub const MAX_ENTRIES: usize = 64;
/// The longest name (a field, a key, a label), in characters.
pub const NAME_MAX: usize = 40;
/// The longest free text value, in characters.
pub const TEXT_MAX: usize = 200;
/// The bound of every integer a rule, record or policy may hold.
pub const INT_LIMIT: i64 = 1_000_000_000_000;
/// The largest packet, in canonical bytes.
pub const PACKET_MAX_BYTES: usize = 16_384;
/// The local model tiers.
pub const TIER1_TIERS: [&str; 2] = ["local35b", "nas9b"];

fn name_ok(text: &str, limit: usize) -> bool {
    let n = text.chars().count();
    (1..=limit).contains(&n)
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn text_name(raw: &Raw, limit: usize) -> Option<String> {
    raw.as_text().filter(|t| name_ok(t, limit))
}

fn int_in(raw: &Raw, low: i64, high: i64) -> Option<i64> {
    raw.as_int().filter(|n| (low..=high).contains(n))
}

/// A map's pairs, or `None` when it is not a map or a key repeats.
fn unique_map(raw: &Raw) -> Option<&[(String, Raw)]> {
    let pairs = raw.as_map()?;
    let mut seen = BTreeSet::new();
    pairs
        .iter()
        .all(|(k, _)| seen.insert(k.as_str()))
        .then_some(pairs)
}

// ---------------------------------------------------------------------------------- records

/// One value of a flat record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scalar {
    /// `null`.
    Null,
    /// A boolean (never an integer).
    Bool(bool),
    /// An integer within [`INT_LIMIT`].
    Int(i64),
    /// Text of at most [`TEXT_MAX`] characters.
    Text(String),
}

impl Scalar {
    fn of(raw: &Raw) -> Option<Self> {
        match raw {
            Raw::Null => Some(Self::Null),
            Raw::Bool(b) => Some(Self::Bool(*b)),
            Raw::Int(n) if (-INT_LIMIT..=INT_LIMIT).contains(n) => Some(Self::Int(*n)),
            Raw::Text(_) => raw
                .as_text()
                .filter(|t| t.chars().count() <= TEXT_MAX)
                .map(Self::Text),
            _ => None,
        }
    }

    fn to_raw(&self) -> Raw {
        match self {
            Self::Null => Raw::Null,
            Self::Bool(b) => Raw::Bool(*b),
            Self::Int(n) => Raw::Int(*n),
            Self::Text(t) => Raw::text(t),
        }
    }
}

/// A flat record: at most 32 named scalars.
pub type Record = BTreeMap<String, Scalar>;

/// A flat record read from `raw` (empty allowed), or `None` when it is not one.
#[must_use]
pub fn record_from_raw(raw: &Raw) -> Option<Record> {
    let pairs = unique_map(raw)?;
    if pairs.len() > 32 {
        return None;
    }
    pairs
        .iter()
        .map(|(k, v)| {
            let n = k.chars().count();
            if !(1..=NAME_MAX).contains(&n) {
                return None;
            }
            Scalar::of(v).map(|s| (k.clone(), s))
        })
        .collect()
}

fn non_empty_record(raw: &Raw) -> Option<Record> {
    record_from_raw(raw).filter(|r| !r.is_empty())
}

/// A record as the contract's value.
#[must_use]
pub fn record_to_raw(record: &Record) -> Raw {
    Raw::Map(
        record
            .iter()
            .map(|(k, v)| (k.clone(), v.to_raw()))
            .collect(),
    )
}

// ---------------------------------------------------------------------------------- rules

/// What a failing guard does: escalate (the default) or report (a configured watch only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnFail {
    /// The failure goes up the tiers.
    Escalate,
    /// The failure is reported and closed at Tier 0.
    Report,
}

impl OnFail {
    /// The word the rule carries.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Escalate => "escalate",
            Self::Report => "report",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Body {
    Required(Vec<String>),
    Range {
        field: String,
        low: i64,
        high: i64,
    },
    Rename(Vec<(String, String)>),
    ValueMap {
        field: String,
        map: Vec<(String, String)>,
    },
}

/// One deterministic guard of a closed kind, as given (an explicit `on_fail` is kept).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardRule {
    body: Body,
    on_fail: Option<OnFail>,
}

/// A rule that is not one of the closed kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleInvalid;

fn flat_names(raw: Option<&Raw>) -> Result<Vec<(String, String)>, RuleInvalid> {
    let pairs = raw.and_then(unique_map).ok_or(RuleInvalid)?;
    if !(1..=MAX_ENTRIES).contains(&pairs.len()) {
        return Err(RuleInvalid);
    }
    pairs
        .iter()
        .map(|(k, v)| {
            let value = text_name(v, NAME_MAX).ok_or(RuleInvalid)?;
            name_ok(k, NAME_MAX)
                .then(|| (k.clone(), value))
                .ok_or(RuleInvalid)
        })
        .collect()
}

impl GuardRule {
    /// Reads a rule of one of the closed kinds.
    ///
    /// # Errors
    /// [`RuleInvalid`] for anything else: another kind, an unknown key, an empty, repeated or
    /// oversized list, a bad name, a bound that is not an integer within [`INT_LIMIT`], a rename
    /// that merges or chains, or an `on_fail` other than `escalate` or `report`.
    pub fn from_raw(raw: &Raw) -> Result<Self, RuleInvalid> {
        let pairs = unique_map(raw).ok_or(RuleInvalid)?;
        let kind = raw.get("kind").and_then(Raw::as_text).ok_or(RuleInvalid)?;
        let allowed: &[&str] = match kind.as_str() {
            "required_fields" => &["kind", "fields", "on_fail"],
            "bounded_range" => &["kind", "field", "low", "high", "on_fail"],
            "field_rename_map" => &["kind", "map", "on_fail"],
            "value_map" => &["kind", "field", "map", "on_fail"],
            _ => return Err(RuleInvalid),
        };
        if pairs.iter().any(|(k, _)| !allowed.contains(&k.as_str())) {
            return Err(RuleInvalid);
        }
        let on_fail = match raw.get("on_fail") {
            None => None,
            Some(v) if v.eq_text("escalate") => Some(OnFail::Escalate),
            Some(v) if v.eq_text("report") => Some(OnFail::Report),
            Some(_) => return Err(RuleInvalid),
        };
        let field = || raw.get("field").and_then(|f| text_name(f, NAME_MAX));
        let body = match kind.as_str() {
            "required_fields" => {
                let list = raw
                    .get("fields")
                    .and_then(Raw::as_list)
                    .ok_or(RuleInvalid)?;
                if !(1..=MAX_ENTRIES).contains(&list.len()) {
                    return Err(RuleInvalid);
                }
                let fields: Vec<String> = list
                    .iter()
                    .map(|f| text_name(f, NAME_MAX).ok_or(RuleInvalid))
                    .collect::<Result<_, _>>()?;
                if fields.iter().collect::<BTreeSet<_>>().len() != fields.len() {
                    return Err(RuleInvalid);
                }
                Body::Required(fields)
            }
            "bounded_range" => {
                let field = field().ok_or(RuleInvalid)?;
                let bound = |k: &str| {
                    raw.get(k)
                        .and_then(|v| int_in(v, -INT_LIMIT, INT_LIMIT))
                        .ok_or(RuleInvalid)
                };
                let (low, high) = (bound("low")?, bound("high")?);
                if low > high {
                    return Err(RuleInvalid);
                }
                Body::Range { field, low, high }
            }
            "field_rename_map" => {
                let map = flat_names(raw.get("map"))?;
                let targets: BTreeSet<&str> = map.iter().map(|(_, t)| t.as_str()).collect();
                if targets.len() != map.len()
                    || map.iter().any(|(k, _)| targets.contains(k.as_str()))
                {
                    return Err(RuleInvalid);
                }
                Body::Rename(map)
            }
            _ => {
                let field = field().ok_or(RuleInvalid)?;
                Body::ValueMap {
                    field,
                    map: flat_names(raw.get("map"))?,
                }
            }
        };
        Ok(Self { body, on_fail })
    }

    /// The rule as the contract's value (the stored rule is the rule as given).
    #[must_use]
    pub fn to_raw(&self) -> Raw {
        let names = |m: &[(String, String)]| {
            Raw::Map(m.iter().map(|(k, v)| (k.clone(), Raw::text(v))).collect())
        };
        let mut pairs = vec![("kind".to_owned(), Raw::text(self.kind()))];
        match &self.body {
            Body::Required(fields) => pairs.push((
                "fields".to_owned(),
                Raw::List(fields.iter().map(|f| Raw::text(f)).collect()),
            )),
            Body::Range { field, low, high } => {
                pairs.push(("field".to_owned(), Raw::text(field)));
                pairs.push(("low".to_owned(), Raw::Int(*low)));
                pairs.push(("high".to_owned(), Raw::Int(*high)));
            }
            Body::Rename(map) => pairs.push(("map".to_owned(), names(map))),
            Body::ValueMap { field, map } => {
                pairs.push(("field".to_owned(), Raw::text(field)));
                pairs.push(("map".to_owned(), names(map)));
            }
        }
        if let Some(on_fail) = self.on_fail {
            pairs.push(("on_fail".to_owned(), Raw::text(on_fail.name())));
        }
        Raw::Map(pairs)
    }

    /// The rule's kind.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self.body {
            Body::Required(_) => "required_fields",
            Body::Range { .. } => "bounded_range",
            Body::Rename(_) => "field_rename_map",
            Body::ValueMap { .. } => "value_map",
        }
    }

    /// What a failure does (escalate unless the rule says report).
    #[must_use]
    pub fn on_fail(&self) -> OnFail {
        self.on_fail.unwrap_or(OnFail::Escalate)
    }

    /// The rule's size: its fields, its map entries, or 1 for a range.
    #[must_use]
    pub fn entries(&self) -> usize {
        match &self.body {
            Body::Required(fields) => fields.len(),
            Body::Range { .. } => 1,
            Body::Rename(map) | Body::ValueMap { map, .. } => map.len(),
        }
    }

    /// Applies the rule to `record`: whether it holds, and the record as the rule leaves it.
    /// Pure: `record` is never changed.
    #[must_use]
    pub fn apply(&self, record: &Record) -> (bool, Record) {
        let out = record.clone();
        match &self.body {
            Body::Required(fields) => (fields.iter().all(|f| record.contains_key(f)), out),
            Body::Range { field, low, high } => {
                let ok =
                    matches!(record.get(field), Some(Scalar::Int(n)) if (*low..=*high).contains(n));
                (ok, out)
            }
            Body::Rename(map) => {
                let mut result = Record::new();
                for (key, value) in record {
                    match map.iter().find(|(from, _)| from == key) {
                        Some((_, target)) => {
                            if record.contains_key(target) {
                                return (false, out);
                            }
                            result.insert(target.clone(), value.clone());
                        }
                        None => {
                            result.insert(key.clone(), value.clone());
                        }
                    }
                }
                (true, result)
            }
            Body::ValueMap { field, map } => {
                let Some(value) = record.get(field) else {
                    return (false, out);
                };
                let Scalar::Text(text) = value else {
                    return (false, out);
                };
                if let Some((_, to)) = map.iter().find(|(from, _)| from == text) {
                    let mut mapped = out;
                    mapped.insert(field.clone(), Scalar::Text(to.clone()));
                    return (true, mapped);
                }
                (map.iter().any(|(_, to)| to == text), out)
            }
        }
    }

    /// Whether this rule does everything `old` did, so `old` may be retired.
    #[must_use]
    pub fn subsumes(&self, old: &Self) -> bool {
        if self.kind() != old.kind() || self.on_fail() != old.on_fail() {
            return false;
        }
        let covers = |new: &[(String, String)], old: &[(String, String)]| {
            old.iter()
                .all(|(k, v)| new.iter().any(|(nk, nv)| nk == k && nv == v))
        };
        match (&self.body, &old.body) {
            (Body::Required(new), Body::Required(old)) => old.iter().all(|f| new.contains(f)),
            (
                Body::Range { field, low, high },
                Body::Range {
                    field: of,
                    low: ol,
                    high: oh,
                },
            ) => field == of && low >= ol && high <= oh,
            (Body::Rename(new), Body::Rename(old)) => covers(new, old),
            (Body::ValueMap { field, map }, Body::ValueMap { field: of, map: om }) => {
                field == of && covers(map, om)
            }
            _ => false,
        }
    }
}

/// Where a chain of guards ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainState {
    /// Every guard held.
    Ok,
    /// A report guard failed.
    Report,
    /// An escalate guard failed.
    Fail,
}

/// Applies every guard in order; the first that fails decides.
#[must_use]
pub fn chain(rules: &[GuardRule], record: &Record) -> (ChainState, Record) {
    let mut current = record.clone();
    for rule in rules {
        let (ok, next) = rule.apply(&current);
        current = next;
        if !ok {
            let state = match rule.on_fail() {
                OnFail::Report => ChainState::Report,
                OnFail::Escalate => ChainState::Fail,
            };
            return (state, current);
        }
    }
    (ChainState::Ok, current)
}

// ---------------------------------------------------------------------------------- gates

/// A proposal that passed the sealed schema gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// The rule (never a report rule).
    pub rule: GuardRule,
    /// The evidence it cites (1 to 8 names).
    pub evidence_ids: Vec<String>,
    /// How many files it claims to touch (1 to 16).
    pub files: i64,
}

/// The sealed schema gate: the proposal, or the name of the first failing field.
///
/// # Errors
/// `proposal` (not a map, or an unknown key), `rule`, `evidence_ids` or `files`, in that order.
pub fn gate_proposal(raw: Option<&Raw>) -> Result<Proposal, &'static str> {
    let Some(raw) = raw else {
        return Err("proposal");
    };
    let Some(pairs) = unique_map(raw) else {
        return Err("proposal");
    };
    for name in ["rule", "evidence_ids", "files"] {
        if raw.get(name).is_none() {
            return Err(name);
        }
    }
    if pairs
        .iter()
        .any(|(k, _)| !matches!(k.as_str(), "rule" | "evidence_ids" | "files"))
    {
        return Err("proposal");
    }
    let rule = raw
        .get("rule")
        .and_then(|r| GuardRule::from_raw(r).ok())
        .filter(|r| r.on_fail() == OnFail::Escalate)
        .ok_or("rule")?;
    let evidence_ids: Vec<String> = raw
        .get("evidence_ids")
        .and_then(Raw::as_list)
        .filter(|l| (1..=8).contains(&l.len()))
        .and_then(|l| l.iter().map(|e| text_name(e, 24)).collect())
        .ok_or("evidence_ids")?;
    let files = raw
        .get("files")
        .and_then(|f| int_in(f, 1, 16))
        .ok_or("files")?;
    Ok(Proposal {
        rule,
        evidence_ids,
        files,
    })
}

/// The deterministic test gate: the rule alone gives the expected output on every vector and
/// every held-out vector (and there is at least one of each).
#[must_use]
pub fn gate_vectors(rule: &GuardRule, inc: &Incident) -> bool {
    if inc.vectors.is_empty() || inc.holdout.is_empty() {
        return false;
    }
    inc.vectors.iter().chain(&inc.holdout).all(|(input, want)| {
        let (ok, out) = rule.apply(input);
        ok && out == *want
    })
}

// ---------------------------------------------------------------------------------- policy

/// One labelled model of the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelLabel {
    /// Its family (compared as [`family_key`]).
    pub family: String,
    /// Its tier label.
    pub tier: String,
}

/// The form in which two family labels are compared: trimmed and lower case.
#[must_use]
pub fn family_key(label: &str) -> String {
    label.trim().to_lowercase()
}

/// A responsibility's tiered policy. Every number is a positive integer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TieredPolicy {
    /// The responsibility it governs.
    pub responsibility_id: String,
    /// The only node that may authorize a frontier call.
    pub owner_node: String,
    /// The local profile used when none is named.
    pub tier1_default_profile: String,
    /// Above this many touched files an incident goes to the frontier.
    pub tier1_max_files: i64,
    /// The largest rule the local tier may propose.
    pub tier1_max_entries: i64,
    /// Local calls per incident (1 to 4: one first try and its calibrated retries).
    pub tier1_max_calls: i64,
    /// Local fail-closed outcomes in a class after which it goes to the frontier.
    pub escalate_after_failclosed: i64,
    /// The cap of one frontier call, in cloud units.
    pub per_call_cap_units: i64,
    /// The cap of one period, in cloud units.
    pub period_cap_units: i64,
    /// The period, in milliseconds.
    pub period_ms: i64,
    /// Frontier calls per class in one period.
    pub max_tier2_per_class: i64,
    /// The longest authorization time to live, in milliseconds.
    pub auth_ttl_max_ms: i64,
    /// The most guard entries active at once.
    pub max_guard_complexity: i64,
    /// The oldest fact a fenced handoff may act on, in milliseconds.
    pub facts_max_age_ms: i64,
    /// The packet's token budget for the frontier model.
    pub max_tokens: i64,
    /// The packet's wall-time budget for the frontier model, in milliseconds.
    pub max_wall_ms: i64,
    /// Terms that must never leave (compared in any letter case).
    pub denylist: Vec<String>,
    /// The labelled models (at least `local35b`, `nas9b`, `frontier`, `verifier`).
    pub models: BTreeMap<String, ModelLabel>,
}

/// A policy that cannot govern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyInvalid;

impl TieredPolicy {
    /// Reads and checks a policy.
    ///
    /// # Errors
    /// [`PolicyInvalid`].
    pub fn from_raw(raw: &Raw) -> Result<Self, PolicyInvalid> {
        unique_map(raw).ok_or(PolicyInvalid)?;
        let name = |k: &str| {
            raw.get(k)
                .and_then(|v| text_name(v, NAME_MAX))
                .ok_or(PolicyInvalid)
        };
        let int = |k: &str| {
            raw.get(k)
                .and_then(|v| int_in(v, 1, INT_LIMIT))
                .ok_or(PolicyInvalid)
        };
        let label = |v: Option<&Raw>| {
            v.and_then(Raw::as_text)
                .filter(|t| (1..=NAME_MAX).contains(&t.chars().count()) && !t.trim().is_empty())
                .ok_or(PolicyInvalid)
        };
        let models_raw = raw
            .get("models")
            .and_then(unique_map)
            .ok_or(PolicyInvalid)?;
        let mut models = BTreeMap::new();
        for (name, model) in models_raw {
            unique_map(model).ok_or(PolicyInvalid)?;
            models.insert(
                name.clone(),
                ModelLabel {
                    family: label(model.get("family"))?,
                    tier: label(model.get("tier"))?,
                },
            );
        }
        if ["local35b", "nas9b", "frontier", "verifier"]
            .iter()
            .any(|m| !models.contains_key(*m))
        {
            return Err(PolicyInvalid);
        }
        let denylist = raw
            .get("denylist")
            .and_then(Raw::as_list)
            .ok_or(PolicyInvalid)?
            .iter()
            .map(|t| t.as_text().filter(|t| !t.is_empty()).ok_or(PolicyInvalid))
            .collect::<Result<Vec<_>, _>>()?;
        let tier1_default_profile = raw
            .get("tier1_default_profile")
            .and_then(Raw::as_text)
            .filter(|p| TIER1_TIERS.contains(&p.as_str()))
            .ok_or(PolicyInvalid)?;
        let policy = Self {
            responsibility_id: name("responsibility_id")?,
            owner_node: name("owner_node")?,
            tier1_default_profile,
            tier1_max_files: int("tier1_max_files")?,
            tier1_max_entries: int("tier1_max_entries")?,
            tier1_max_calls: int("tier1_max_calls")?,
            escalate_after_failclosed: int("escalate_after_failclosed")?,
            per_call_cap_units: int("per_call_cap_units")?,
            period_cap_units: int("period_cap_units")?,
            period_ms: int("period_ms")?,
            max_tier2_per_class: int("max_tier2_per_class")?,
            auth_ttl_max_ms: int("auth_ttl_max_ms")?,
            max_guard_complexity: int("max_guard_complexity")?,
            facts_max_age_ms: int("facts_max_age_ms")?,
            max_tokens: int("max_tokens")?,
            max_wall_ms: int("max_wall_ms")?,
            denylist,
            models,
        };
        if policy.tier1_max_calls > 4 || policy.per_call_cap_units > policy.period_cap_units {
            return Err(PolicyInvalid);
        }
        Ok(policy)
    }

    /// The model labelled `name`.
    #[must_use]
    pub fn model(&self, name: &str) -> Option<&ModelLabel> {
        self.models.get(name)
    }
}

// ---------------------------------------------------------------------------------- incidents

/// Why an incident was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncidentRefusal {
    /// It is not a valid incident (`INCIDENT_INVALID`).
    Invalid,
    /// Its budget is not an integer from 1 to the per-call cap (`BUDGET_INVALID`).
    BudgetInvalid,
}

/// A checked incident: the facts of one failure, as data.
#[derive(Debug, Clone, PartialEq)]
pub struct Incident {
    /// Its id (lower case letters, digits and `-`, at most 64).
    pub incident_id: String,
    /// The failure class key (1 to 8 scalars), as given.
    pub class_key: Raw,
    /// Whether the input is trusted.
    pub input_trusted: bool,
    /// Whether the task needs open reasoning.
    pub open_reasoning: bool,
    /// How many files a fix would touch.
    pub files_touched: i64,
    /// Whether the upstream contract drifted.
    pub upstream_drift: bool,
    /// What was observed.
    pub observed: Record,
    /// What was expected, if known.
    pub expected: Option<Record>,
    /// The test vectors (input, expected), at most 8.
    pub vectors: Vec<(Record, Record)>,
    /// The held-out vectors (never sent), at most 8.
    pub holdout: Vec<(Record, Record)>,
    /// The minimal reproduction.
    pub repro: Record,
    /// What differs from the contract (at most 8 short texts).
    pub contract_diff: Vec<String>,
    /// The evidence it cites (at most 8 names).
    pub evidence_ids: Vec<String>,
    /// The cloud units it may cost (defaults to the per-call cap).
    pub budget_units: i64,
}

const INCIDENT_REQUIRED: [&str; 7] = [
    "incident_id",
    "class_key",
    "input_trust",
    "open_reasoning",
    "files_touched",
    "upstream_drift",
    "observed",
];
const INCIDENT_OPTIONAL: [&str; 7] = [
    "expected",
    "vectors",
    "holdout",
    "repro",
    "contract_diff",
    "evidence_ids",
    "budget_units",
];

/// Whether `id` has the shape of an id: 1 to 64 lower case letters, digits and `-`.
#[must_use]
pub fn id_ok(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn vectors_of(raw: Option<&Raw>) -> Option<Vec<(Record, Record)>> {
    let Some(raw) = raw else {
        return Some(Vec::new());
    };
    let list = raw.as_list().filter(|l| l.len() <= 8)?;
    list.iter()
        .map(|v| {
            let pairs = unique_map(v)?;
            if pairs.len() != 2 {
                return None;
            }
            Some((
                non_empty_record(v.get("input")?)?,
                non_empty_record(v.get("expected")?)?,
            ))
        })
        .collect()
}

fn texts_of(raw: Option<&Raw>, limit: usize, ok: impl Fn(&str) -> bool) -> Option<Vec<String>> {
    let Some(raw) = raw else {
        return Some(Vec::new());
    };
    raw.as_list()
        .filter(|l| l.len() <= limit)?
        .iter()
        .map(|t| t.as_text().filter(|t| ok(t)))
        .collect()
}

impl Incident {
    /// Reads and checks an incident under `policy`.
    ///
    /// # Errors
    /// [`IncidentRefusal`].
    pub fn from_raw(raw: &Raw, policy: &TieredPolicy) -> Result<Self, IncidentRefusal> {
        let invalid = IncidentRefusal::Invalid;
        let pairs = unique_map(raw).ok_or(invalid)?;
        if INCIDENT_REQUIRED.iter().any(|k| raw.get(k).is_none())
            || pairs.iter().any(|(k, _)| {
                !INCIDENT_REQUIRED.contains(&k.as_str()) && !INCIDENT_OPTIONAL.contains(&k.as_str())
            })
        {
            return Err(invalid);
        }
        let field = |k: &str| raw.get(k).ok_or(invalid);
        let incident_id = field("incident_id")?
            .as_text()
            .filter(|t| id_ok(t))
            .ok_or(invalid)?;
        let class_key = field("class_key")?.clone();
        let key_pairs = unique_map(&class_key).ok_or(invalid)?;
        let key_ok = (1..=8).contains(&key_pairs.len())
            && key_pairs.iter().all(|(k, v)| {
                (1..=NAME_MAX).contains(&k.chars().count())
                    && (int_in(v, -INT_LIMIT, INT_LIMIT).is_some()
                        || v.as_text().is_some_and(|t| t.chars().count() <= NAME_MAX))
            });
        if !key_ok {
            return Err(invalid);
        }
        let trust = field("input_trust")?;
        let input_trusted = if trust.eq_text("trusted") {
            true
        } else if trust.eq_text("untrusted") {
            false
        } else {
            return Err(invalid);
        };
        let flag = |k: &str| match raw.get(k) {
            Some(Raw::Bool(b)) => Ok(*b),
            _ => Err(invalid),
        };
        let open_reasoning = flag("open_reasoning")?;
        let files_touched = int_in(field("files_touched")?, 0, 1000).ok_or(invalid)?;
        let upstream_drift = flag("upstream_drift")?;
        let observed = record_from_raw(field("observed")?).ok_or(invalid)?;
        let expected = match raw.get("expected") {
            None | Some(Raw::Null) => None,
            Some(e) => Some(record_from_raw(e).ok_or(invalid)?),
        };
        let vectors = vectors_of(raw.get("vectors")).ok_or(invalid)?;
        let holdout = vectors_of(raw.get("holdout")).ok_or(invalid)?;
        let repro = match raw.get("repro") {
            None => Record::new(),
            Some(r) => record_from_raw(r).ok_or(invalid)?,
        };
        let contract_diff = texts_of(raw.get("contract_diff"), 8, |t| {
            t.chars().count() <= TEXT_MAX
        })
        .ok_or(invalid)?;
        let evidence_ids =
            texts_of(raw.get("evidence_ids"), 8, |t| name_ok(t, 24)).ok_or(invalid)?;
        let budget_units = match raw.get("budget_units") {
            None => policy.per_call_cap_units,
            Some(b) => {
                int_in(b, 1, policy.per_call_cap_units).ok_or(IncidentRefusal::BudgetInvalid)?
            }
        };
        Ok(Self {
            incident_id,
            class_key,
            input_trusted,
            open_reasoning,
            files_touched,
            upstream_drift,
            observed,
            expected,
            vectors,
            holdout,
            repro,
            contract_diff,
            evidence_ids,
            budget_units,
        })
    }
}

/// Why an incident goes straight to the frontier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Predicate {
    /// It touches more files than the local tier may.
    ExceedsTier1Bounds,
    /// The upstream contract drifted.
    UpstreamDrift,
    /// The local tier failed closed on this class too often.
    RepeatTier1Failclosed,
}

impl Predicate {
    /// The predicate's name (the outcome's reason).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExceedsTier1Bounds => "exceeds_tier1_bounds",
            Self::UpstreamDrift => "upstream_drift",
            Self::RepeatTier1Failclosed => "repeat_tier1_failclosed",
        }
    }
}

/// The deterministic escalation predicates, in the certified order. `tier1_failclosed` is how
/// many local fail-closed outcomes the class has. A model reply is never an input here.
#[must_use]
pub fn escalation_predicate(
    inc: &Incident,
    policy: &TieredPolicy,
    tier1_failclosed: i64,
) -> Option<Predicate> {
    if inc.files_touched > policy.tier1_max_files {
        return Some(Predicate::ExceedsTier1Bounds);
    }
    if inc.upstream_drift {
        return Some(Predicate::UpstreamDrift);
    }
    (tier1_failclosed >= policy.escalate_after_failclosed)
        .then_some(Predicate::RepeatTier1Failclosed)
}
