//! The lease fence of a consequential effect and the dedupe rule of a channel (contract 4.7,
//! 4.8). Both are pure state machines: the environment that answers is the caller's.

use std::collections::BTreeMap;

use super::identity::need_id;
use super::raw::{Raw, ToRaw};
use super::vocab::{CHANNEL_OUTCOMES, Count, Lease, Refusal, Refused};

/// The single serialization point of a consequential effect (engine `FencedTarget`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaseFence {
    /// The highest token issued (wire name `max_token`).
    pub high_water: Lease,
    /// Occurrence text to the tokens applied, in order.
    pub applied: BTreeMap<String, Vec<Lease>>,
    /// Whether the target answers at all.
    pub reachable: bool,
    /// Tokens refused as stale.
    pub stale_rejections: Count,
    /// Stale tokens accepted (an audit counter: stays 0 while the guard holds).
    pub stale_accepted: Count,
    /// Second and later applies of one occurrence.
    pub duplicate_effects: Count,
}

/// What an apply did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceApply {
    /// The effect took place.
    Applied,
    /// The token was below the high water mark: refused and counted.
    StaleTokenRejected,
}

impl FenceApply {
    /// The wire name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::StaleTokenRejected => "stale_token_rejected",
        }
    }
}

/// A read back: wire `true`, `false` or `null`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// The occurrence was applied.
    Applied,
    /// It was not.
    NotApplied,
    /// The target did not answer.
    Unreachable,
}

impl ToRaw for Lookup {
    fn to_raw(&self) -> Raw {
        match self {
            Self::Applied => Raw::Bool(true),
            Self::NotApplied => Raw::Bool(false),
            Self::Unreachable => Raw::Null,
        }
    }
}

fn count(raw: Option<&Raw>) -> Refused<Count> {
    match raw {
        None => Ok(0),
        Some(value) => value
            .as_int()
            .and_then(|v| Count::try_from(v).ok())
            .ok_or(Refusal::new("bad_target")),
    }
}

impl LeaseFence {
    /// A fresh, reachable fence.
    #[must_use]
    pub fn new() -> Self {
        Self {
            reachable: true,
            ..Self::default()
        }
    }

    /// A fence from its wire form: `max_token`, `applied`, `reachable` and, optionally, the
    /// three counters.
    ///
    /// # Errors
    /// `bad_target` for any other shape.
    pub fn from_raw(value: &Raw) -> Refused<Self> {
        let bad = || Refusal::new("bad_target");
        let high_water = value
            .get("max_token")
            .and_then(Raw::as_int)
            .ok_or_else(bad)?;
        let reachable = match value.get("reachable") {
            Some(Raw::Bool(flag)) => *flag,
            _ => return Err(bad()),
        };
        let mut applied = BTreeMap::new();
        for (occ, tokens) in value.get("applied").and_then(Raw::as_map).ok_or_else(bad)? {
            let tokens = tokens
                .as_list()
                .ok_or_else(bad)?
                .iter()
                .map(|t| t.as_int().ok_or_else(bad))
                .collect::<Refused<Vec<Lease>>>()?;
            applied.insert(occ.clone(), tokens);
        }
        Ok(Self {
            high_water,
            applied,
            reachable,
            stale_rejections: count(value.get("stale_rejections"))?,
            stale_accepted: count(value.get("stale_accepted"))?,
            duplicate_effects: count(value.get("duplicate_effects"))?,
        })
    }

    /// Issue the next token.
    ///
    /// # Errors
    /// `target_unreachable` when the target does not answer.
    pub fn acquire(&mut self) -> Refused<Lease> {
        if !self.reachable {
            return Err(Refusal::new("target_unreachable"));
        }
        self.high_water = self.high_water.saturating_add(1);
        Ok(self.high_water)
    }

    /// Apply `occ` with `token`. A token below the high water mark is refused and counted; an
    /// equal or higher one is accepted (a higher one does not raise the mark); a second apply
    /// of one occurrence is applied and counted as a duplicate effect.
    ///
    /// # Errors
    /// `bad_apply` unless the token is a 64 bit integer (never a bool) and `occ` is text;
    /// `target_unreachable` when the target does not answer.
    pub fn apply(&mut self, occ: &Raw, token: &Raw) -> Refused<FenceApply> {
        let (Some(token), Some(occ)) = (token.as_int(), occ.as_text()) else {
            return Err(Refusal::new("bad_apply"));
        };
        if !self.reachable {
            return Err(Refusal::new("target_unreachable"));
        }
        if token < self.high_water {
            self.stale_rejections = self.stale_rejections.saturating_add(1);
            return Ok(FenceApply::StaleTokenRejected);
        }
        let done = self.applied.entry(occ).or_default();
        if !done.is_empty() {
            self.duplicate_effects = self.duplicate_effects.saturating_add(1);
        }
        done.push(token);
        Ok(FenceApply::Applied)
    }

    /// Read back whether `occ` was applied.
    #[must_use]
    pub fn lookup(&self, occ: &str) -> Lookup {
        if !self.reachable {
            return Lookup::Unreachable;
        }
        if self.applied.get(occ).is_some_and(|t| !t.is_empty()) {
            Lookup::Applied
        } else {
            Lookup::NotApplied
        }
    }

    fn lookup_raw(&self, occ: &Raw) -> Lookup {
        match occ.as_text() {
            Some(text) => self.lookup(&text),
            None if self.reachable => Lookup::NotApplied,
            None => Lookup::Unreachable,
        }
    }
}

impl ToRaw for LeaseFence {
    fn to_raw(&self) -> Raw {
        Raw::map(vec![
            ("max_token", Raw::Int(self.high_water)),
            (
                "applied",
                Raw::Map(
                    self.applied
                        .iter()
                        .map(|(occ, tokens)| (occ.clone(), tokens.to_raw()))
                        .collect(),
                ),
            ),
            ("reachable", Raw::Bool(self.reachable)),
            (
                "stale_rejections",
                Raw::Int(i64::from(self.stale_rejections)),
            ),
            ("stale_accepted", Raw::Int(i64::from(self.stale_accepted))),
            (
                "duplicate_effects",
                Raw::Int(i64::from(self.duplicate_effects)),
            ),
        ])
    }
}

/// The answer to one fence operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FenceResult {
    /// `acquire` issued a token.
    Token(Lease),
    /// `apply` answered.
    Applied(FenceApply),
    /// `lookup` answered.
    Lookup(Lookup),
    /// The operation was refused; the run continues.
    Error(&'static str),
}

impl ToRaw for FenceResult {
    fn to_raw(&self) -> Raw {
        match self {
            Self::Token(token) => Raw::map(vec![("token", Raw::Int(*token))]),
            Self::Applied(result) => Raw::map(vec![("result", Raw::text(result.name()))]),
            Self::Lookup(found) => Raw::map(vec![("lookup", found.to_raw())]),
            Self::Error(code) => Raw::map(vec![("error", Raw::text(code))]),
        }
    }
}

/// A run of fence operations and the fence after them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceRun {
    /// One answer per operation.
    pub results: Vec<FenceResult>,
    /// The fence after the run.
    pub final_state: LeaseFence,
}

impl ToRaw for FenceRun {
    fn to_raw(&self) -> Raw {
        Raw::map(vec![
            ("results", self.results.to_raw()),
            ("final", self.final_state.to_raw()),
        ])
    }
}

/// Replay `ops` (`{op: acquire}`, `{op: apply, occ, token}`, anything else a lookup of `occ`)
/// over a copy of `init`. A refused operation is recorded and the run continues.
///
/// # Errors
/// `bad_op` for an operation that is not a map with an `op`.
pub fn fenced_target(init: &LeaseFence, ops: &[Raw]) -> Refused<FenceRun> {
    let mut fence = init.clone();
    let mut results = Vec::with_capacity(ops.len());
    for op in ops {
        let kind = op.get("op").ok_or(Refusal::new("bad_op"))?;
        let occ = op.get("occ").unwrap_or(&Raw::Null);
        let answer = if kind.eq_text("acquire") {
            fence.acquire().map(FenceResult::Token)
        } else if kind.eq_text("apply") {
            let token = op.get("token").unwrap_or(&Raw::Null);
            fence.apply(occ, token).map(FenceResult::Applied)
        } else {
            Ok(FenceResult::Lookup(fence.lookup_raw(occ)))
        };
        results.push(answer.unwrap_or_else(|r| FenceResult::Error(r.code())));
    }
    Ok(FenceRun {
        results,
        final_state: fence,
    })
}

/// One channel outcome of the environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelOutcome {
    /// Delivered and acknowledged.
    Ok,
    /// Explicitly failed: nothing delivered.
    Fail,
    /// Delivered, but the answer timed out.
    TimeoutDelivered,
    /// Not delivered, and the answer timed out.
    TimeoutLost,
}

impl ChannelOutcome {
    /// The four outcomes, in the contract's order.
    pub const ALL: [Self; 4] = [
        Self::Ok,
        Self::Fail,
        Self::TimeoutDelivered,
        Self::TimeoutLost,
    ];

    /// The wire name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ok => CHANNEL_OUTCOMES[0],
            Self::Fail => CHANNEL_OUTCOMES[1],
            Self::TimeoutDelivered => CHANNEL_OUTCOMES[2],
            Self::TimeoutLost => CHANNEL_OUTCOMES[3],
        }
    }

    /// The outcome named by a raw value.
    #[must_use]
    pub fn from_raw(value: &Raw) -> Option<Self> {
        Self::ALL.into_iter().find(|o| value.eq_text(o.name()))
    }

    /// Whether the outcome delivers.
    #[must_use]
    pub const fn delivers(self) -> bool {
        matches!(self, Self::Ok | Self::TimeoutDelivered)
    }
}

/// A notification channel with scripted outcomes (engine `Channel`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Channel {
    /// The channel's name (an id).
    pub name: String,
    /// Whether the channel suppresses a key it already delivered.
    pub dedupe_supported: bool,
    /// The next outcomes, in order.
    pub script: Vec<ChannelOutcome>,
    /// The outcome once the script runs out.
    pub default: ChannelOutcome,
    /// Real deliveries per key.
    pub delivered: BTreeMap<String, i64>,
    /// Attempts suppressed by dedupe.
    pub suppressed: Count,
    cursor: usize,
}

impl Channel {
    /// A channel.
    ///
    /// # Errors
    /// `bad_channel` unless `name` is an id; then `bad_channel_outcome` for any scripted or
    /// default outcome outside the four.
    pub fn new(name: &Raw, dedupe_supported: bool, script: &Raw, default: &Raw) -> Refused<Self> {
        let name = need_id(name, "bad_channel")?;
        let outcome =
            |raw: &Raw| ChannelOutcome::from_raw(raw).ok_or(Refusal::new("bad_channel_outcome"));
        let script = script
            .as_list()
            .ok_or(Refusal::new("bad_channel_outcome"))?
            .iter()
            .map(outcome)
            .collect::<Refused<Vec<_>>>()?;
        let default = outcome(default)?;
        Ok(Self {
            name,
            dedupe_supported,
            script,
            default,
            delivered: BTreeMap::new(),
            suppressed: 0,
            cursor: 0,
        })
    }

    /// One attempt of `key`: the wire answer (`ok`, `fail`, `timeout_delivered`,
    /// `timeout_lost` or `suppressed`).
    pub fn attempt(&mut self, key: &str) -> &'static str {
        let outcome = self
            .script
            .get(self.cursor)
            .copied()
            .unwrap_or(self.default);
        self.cursor = self.cursor.saturating_add(1);
        if outcome.delivers() {
            let seen = self.delivered.get(key).copied().unwrap_or(0);
            if self.dedupe_supported && seen >= 1 {
                self.suppressed = self.suppressed.saturating_add(1);
                return "suppressed";
            }
            self.delivered
                .insert(key.to_owned(), seen.saturating_add(1));
        }
        outcome.name()
    }

    /// The delivered counters in wire form.
    #[must_use]
    pub fn delivered_raw(&self) -> Raw {
        Raw::Map(
            self.delivered
                .iter()
                .map(|(k, n)| (k.clone(), Raw::Int(*n)))
                .collect(),
        )
    }
}

/// The answers to a run of attempts and the channel's counters after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelRun {
    /// One answer per key.
    pub outcomes: Vec<&'static str>,
    /// Real deliveries per key.
    pub delivered: BTreeMap<String, i64>,
    /// Attempts suppressed by dedupe.
    pub suppressed: Count,
}

impl ToRaw for ChannelRun {
    fn to_raw(&self) -> Raw {
        Raw::map(vec![
            (
                "outcomes",
                Raw::List(self.outcomes.iter().map(|o| Raw::text(o)).collect()),
            ),
            (
                "delivered",
                Raw::Map(
                    self.delivered
                        .iter()
                        .map(|(k, n)| (k.clone(), Raw::Int(*n)))
                        .collect(),
                ),
            ),
            ("suppressed", Raw::Int(i64::from(self.suppressed))),
        ])
    }
}

/// Attempt each key in turn on a channel built from `spec` (`name`, `dedupe_supported`,
/// `script`, `default`).
///
/// # Errors
/// As [`Channel::new`]; `bad_channel_key` for a key that is not text.
pub fn channel_attempts(spec: &Raw, keys: &[Raw]) -> Refused<ChannelRun> {
    let null = Raw::Null;
    let mut channel = Channel::new(
        spec.get("name").unwrap_or(&null),
        spec.get("dedupe_supported").is_some_and(Raw::truthy),
        spec.get("script").unwrap_or(&Raw::List(Vec::new())),
        spec.get("default").unwrap_or(&Raw::text("ok")),
    )?;
    let mut outcomes = Vec::with_capacity(keys.len());
    for key in keys {
        let key = key.as_text().ok_or(Refusal::new("bad_channel_key"))?;
        outcomes.push(channel.attempt(&key));
    }
    Ok(ChannelRun {
        outcomes,
        delivered: channel.delivered,
        suppressed: channel.suppressed,
    })
}
