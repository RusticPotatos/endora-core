//! The responsibility record, its schedule and the closure merge (contract 4.3, 4.4, 4.5).

use super::identity::{ResponsibilityId, need_id};
use super::raw::{Raw, ToRaw};
use super::vocab::{
    Count, EffectClass, Epoch, MAX_OCCURRENCES, NodeId, OccurrenceState, Refusal, Refused, Seconds,
};

/// The twelve fields of a responsibility record.
pub const RESPONSIBILITY_FIELDS: [&str; 12] = [
    "responsibility_id",
    "owner_node",
    "watchdog_node",
    "first_epoch_utc",
    "cadence_s",
    "window_s",
    "effect_class",
    "max_fault_duplicate_bound",
    "takeover_allowed",
    "revoked",
    "slo_target",
    "params",
];

/// The certified bound of `first_epoch_utc` (10^11 s).
pub const MAX_FIRST_EPOCH: Epoch = 100_000_000_000;
/// The certified bound of `cadence_s` and `window_s` (10^7 s).
pub const MAX_CADENCE_S: Seconds = 10_000_000;
/// The certified bound of `params.lookahead_s` (10^8 s).
pub const MAX_LOOKAHEAD_S: Seconds = 100_000_000;
/// The most characters of a text parameter.
pub const MAX_PARAM_LEN: usize = 80;

/// The service level a responsibility promises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SloTarget {
    /// Done occurrences per thousand expected, `0 ..= 1000`.
    pub coverage_permille: Count,
    /// The oldest the last done occurrence may be, at least 1 s.
    pub freshness_max_s: Seconds,
    /// Missed occurrences tolerated, at least 0.
    pub missed_run_budget: i64,
}

/// The optional parameters of a responsibility.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params {
    /// The source an informational responsibility reads.
    pub source: Option<String>,
    /// The primary channel.
    pub channel: Option<String>,
    /// The fallback channel.
    pub fallback_channel: Option<String>,
    /// How far ahead an event may start and still count, `1 ..= 10^8` s.
    pub lookahead_s: Option<Seconds>,
    /// The venue an event must be at.
    pub venue: Option<String>,
    /// The city an event must be in.
    pub city: Option<String>,
    /// The fenced target a consequential responsibility applies to.
    pub target: Option<String>,
}

/// A validated responsibility record (the engine's `validate_responsibility` output).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Responsibility {
    /// Its id.
    pub id: ResponsibilityId,
    /// The node that runs it.
    pub owner: NodeId,
    /// The node that watches it (never the owner).
    pub watchdog: NodeId,
    /// The first scheduled second, `0 ..= 10^11`.
    pub first_epoch_utc: Epoch,
    /// The gap between occurrences, `1 ..= 10^7` s.
    pub cadence_s: Seconds,
    /// How long after its slot an occurrence may still run, `1 ..= cadence_s`.
    pub window_s: Seconds,
    /// Its effect class.
    pub effect_class: EffectClass,
    /// Duplicates tolerated under faults, `0 ..= 100`, and 0 for a fenced class.
    pub max_fault_duplicate_bound: Count,
    /// Whether the watchdog may take over.
    pub takeover_allowed: bool,
    /// The initial revoked flag of the record.
    pub revoked: bool,
    /// Its service level.
    pub slo: SloTarget,
    /// Its parameters.
    pub params: Params,
}

fn int_in(value: &Raw, low: i64, high: i64, code: &'static str) -> Refused<i64> {
    value
        .as_int()
        .filter(|v| (low..=high).contains(v))
        .ok_or(Refusal::new(code))
}

fn field<'a>(record: &'a Raw, name: &str) -> &'a Raw {
    record.get(name).unwrap_or(&Raw::Null)
}

impl Responsibility {
    /// Validate a raw record.
    ///
    /// # Errors
    /// `bad_responsibility` for a non map, `bad_responsibility:fields` for a wrong key set, then
    /// the first failing field in contract order (`bad_responsibility:FIELD`).
    pub fn validate(record: &Raw) -> Refused<Self> {
        let Some(pairs) = record.as_map() else {
            return Err(Refusal::new("bad_responsibility"));
        };
        let mut keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        keys.dedup();
        let mut want = RESPONSIBILITY_FIELDS;
        want.sort_unstable();
        if keys != want {
            return Err(Refusal::new("bad_responsibility:fields"));
        }
        let id = need_id(field(record, "responsibility_id"), "bad_responsibility:id")?;
        let owner = NodeId::from_raw(field(record, "owner_node"))
            .ok_or(Refusal::new("bad_responsibility:owner_node"))?;
        let watchdog = NodeId::from_raw(field(record, "watchdog_node"))
            .filter(|w| *w != owner)
            .ok_or(Refusal::new("bad_responsibility:watchdog_node"))?;
        let first_epoch_utc = int_in(
            field(record, "first_epoch_utc"),
            0,
            MAX_FIRST_EPOCH,
            "bad_responsibility:first_epoch_utc",
        )?;
        let cadence_s = int_in(
            field(record, "cadence_s"),
            1,
            MAX_CADENCE_S,
            "bad_responsibility:cadence_s",
        )?;
        let window_s = int_in(
            field(record, "window_s"),
            1,
            MAX_CADENCE_S,
            "bad_responsibility:window_s",
        )?;
        if window_s > cadence_s {
            return Err(Refusal::new("bad_responsibility:window_s"));
        }
        let effect_class = field(record, "effect_class")
            .as_text()
            .and_then(|t| EffectClass::from_name(&t))
            .ok_or(Refusal::new("bad_responsibility:effect_class"))?;
        let bound = int_in(
            field(record, "max_fault_duplicate_bound"),
            0,
            100,
            "bad_responsibility:max_fault_duplicate_bound",
        )?;
        if effect_class == EffectClass::Fenced && bound != 0 {
            return Err(Refusal::new("bad_responsibility:max_fault_duplicate_bound"));
        }
        let flag = |name: &str, code: &'static str| match field(record, name) {
            Raw::Bool(value) => Ok(*value),
            _ => Err(Refusal::new(code)),
        };
        let takeover_allowed = flag("takeover_allowed", "bad_responsibility:takeover_allowed")?;
        let revoked = flag("revoked", "bad_responsibility:revoked")?;
        let slo = validate_slo(field(record, "slo_target"))?;
        let params = validate_params(field(record, "params"))?;
        Ok(Self {
            id: ResponsibilityId::from_text(&id)?,
            owner,
            watchdog,
            first_epoch_utc,
            cadence_s,
            window_s,
            effect_class,
            max_fault_duplicate_bound: Count::try_from(bound)
                .map_err(|_| Refusal::new("bad_responsibility:max_fault_duplicate_bound"))?,
            takeover_allowed,
            revoked,
            slo,
            params,
        })
    }
}

fn validate_slo(slo: &Raw) -> Refused<SloTarget> {
    let bad = || Refusal::new("bad_responsibility:slo_target");
    let pairs = slo.as_map().ok_or_else(bad)?;
    let mut keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
    keys.sort_unstable();
    keys.dedup();
    if keys != ["coverage_permille", "freshness_max_s", "missed_run_budget"] {
        return Err(bad());
    }
    let coverage = int_in(
        field(slo, "coverage_permille"),
        0,
        1000,
        "bad_responsibility:slo_target",
    )?;
    let freshness = int_in(
        field(slo, "freshness_max_s"),
        1,
        i64::MAX,
        "bad_responsibility:slo_target",
    )?;
    let budget = int_in(
        field(slo, "missed_run_budget"),
        0,
        i64::MAX,
        "bad_responsibility:slo_target",
    )?;
    Ok(SloTarget {
        coverage_permille: Count::try_from(coverage).map_err(|_| bad())?,
        freshness_max_s: freshness,
        missed_run_budget: budget,
    })
}

fn validate_params(params: &Raw) -> Refused<Params> {
    let bad = || Refusal::new("bad_responsibility:params");
    let pairs = params.as_map().ok_or_else(bad)?;
    let mut out = Params::default();
    for (key, value) in pairs {
        if key == "lookahead_s" {
            out.lookahead_s = Some(int_in(
                value,
                1,
                MAX_LOOKAHEAD_S,
                "bad_responsibility:params",
            )?);
            continue;
        }
        let slot = match key.as_str() {
            "source" => &mut out.source,
            "channel" => &mut out.channel,
            "fallback_channel" => &mut out.fallback_channel,
            "venue" => &mut out.venue,
            "city" => &mut out.city,
            "target" => &mut out.target,
            _ => return Err(bad()),
        };
        let text = value
            .as_text()
            .filter(|t| (1..=MAX_PARAM_LEN).contains(&t.chars().count()))
            .ok_or_else(bad)?;
        *slot = Some(text);
    }
    Ok(out)
}

/// Validate a raw responsibility record (`validate_responsibility` of the engine).
///
/// # Errors
/// As [`Responsibility::validate`].
pub fn validate_responsibility(record: &Raw) -> Refused<Responsibility> {
    Responsibility::validate(record)
}

impl ToRaw for Params {
    fn to_raw(&self) -> Raw {
        let mut pairs = Vec::new();
        let texts = [
            ("source", &self.source),
            ("channel", &self.channel),
            ("fallback_channel", &self.fallback_channel),
            ("venue", &self.venue),
            ("city", &self.city),
            ("target", &self.target),
        ];
        for (name, value) in texts {
            if let Some(text) = value {
                pairs.push((name.to_owned(), Raw::text(text)));
            }
        }
        if let Some(lookahead) = self.lookahead_s {
            pairs.push(("lookahead_s".to_owned(), Raw::Int(lookahead)));
        }
        Raw::Map(pairs)
    }
}

impl ToRaw for Responsibility {
    fn to_raw(&self) -> Raw {
        Raw::map(vec![
            ("responsibility_id", self.id.to_raw()),
            ("owner_node", Raw::text(self.owner.name())),
            ("watchdog_node", Raw::text(self.watchdog.name())),
            ("first_epoch_utc", Raw::Int(self.first_epoch_utc)),
            ("cadence_s", Raw::Int(self.cadence_s)),
            ("window_s", Raw::Int(self.window_s)),
            ("effect_class", Raw::text(self.effect_class.name())),
            (
                "max_fault_duplicate_bound",
                Raw::Int(i64::from(self.max_fault_duplicate_bound)),
            ),
            ("takeover_allowed", Raw::Bool(self.takeover_allowed)),
            ("revoked", Raw::Bool(self.revoked)),
            (
                "slo_target",
                Raw::map(vec![
                    (
                        "coverage_permille",
                        Raw::Int(i64::from(self.slo.coverage_permille)),
                    ),
                    ("freshness_max_s", Raw::Int(self.slo.freshness_max_s)),
                    ("missed_run_budget", Raw::Int(self.slo.missed_run_budget)),
                ]),
            ),
            ("params", self.params.to_raw()),
        ])
    }
}

/// The slots `first + k * cadence` (`k >= 0`) with `start <= slot <= end`, ascending.
///
/// Distances are taken as `u128` (`abs_diff`, exact for any two `i128`) and every product and
/// sum is checked, so no bound can overflow, wrap or divide by zero.
fn slots(first: i128, cadence: i128, start: i128, end: i128) -> Refused<Vec<Epoch>> {
    let Some(step) = u128::try_from(cadence).ok().filter(|c| *c >= 1) else {
        return Err(Refusal::new("bad_responsibility"));
    };
    if start < 0 || end < start {
        return Err(Refusal::new("bad_range"));
    }
    if end < first {
        return Ok(Vec::new());
    }
    let k_hi = end.abs_diff(first) / step;
    let k_lo = if start <= first {
        0
    } else {
        start.abs_diff(first).div_ceil(step)
    };
    if k_hi < k_lo {
        return Ok(Vec::new());
    }
    let limit = u128::try_from(MAX_OCCURRENCES).unwrap_or(u128::MAX);
    if k_hi - k_lo >= limit {
        return Err(Refusal::new("too_many_occurrences"));
    }
    let too_far = || Refusal::new("bad_range");
    let mut out = Vec::new();
    for k in k_lo..=k_hi {
        let offset = k.checked_mul(step).ok_or_else(too_far)?;
        let offset = i128::try_from(offset).map_err(|_| too_far())?;
        let slot = first.checked_add(offset).ok_or_else(too_far)?;
        out.push(Epoch::try_from(slot).map_err(|_| too_far())?);
    }
    Ok(out)
}

/// The scheduled slots of a validated responsibility between `start` and `end` inclusive.
///
/// # Errors
/// `bad_range` unless `0 <= start <= end`; `too_many_occurrences` past [`MAX_OCCURRENCES`];
/// `bad_responsibility` for a hand-built record whose cadence is below 1.
pub fn occurrences_between(resp: &Responsibility, start: Epoch, end: Epoch) -> Refused<Vec<Epoch>> {
    slots(
        i128::from(resp.first_epoch_utc),
        i128::from(resp.cadence_s),
        i128::from(start),
        i128::from(end),
    )
}

/// The engine's `schedule` over raw input: `resp` needs only `first_epoch_utc` and `cadence_s`.
///
/// # Errors
/// `bad_range` unless both bounds are integers (never bools) with `0 <= start <= end`, or when
/// a slot would not fit an `i64`; `too_many_occurrences` past [`MAX_OCCURRENCES`] (an end
/// beyond the 64 bit range is counted, not overflowed); `bad_responsibility` when `resp` has no
/// integer `first_epoch_utc` or positive integer `cadence_s`.
pub fn schedule_slots(resp: &Raw, start: &Raw, end: &Raw) -> Refused<Vec<Epoch>> {
    let (Some(start), Some(end)) = (start.as_wide_int(), end.as_wide_int()) else {
        return Err(Refusal::new("bad_range"));
    };
    let first = field(resp, "first_epoch_utc")
        .as_int()
        .ok_or(Refusal::new("bad_responsibility"))?;
    let cadence = field(resp, "cadence_s")
        .as_int()
        .filter(|c| *c >= 1)
        .ok_or(Refusal::new("bad_responsibility"))?;
    slots(i128::from(first), i128::from(cadence), start, end)
}

/// The strongest state among closure states; `None` when there is none (null entries skip).
///
/// # Errors
/// `bad_state` for a non list or any entry that is neither null nor a wire state.
pub fn merge_state(states: &Raw) -> Refused<Option<OccurrenceState>> {
    let items = states.as_list().ok_or(Refusal::new("bad_state"))?;
    let mut best: Option<OccurrenceState> = None;
    for item in items {
        if *item == Raw::Null {
            continue;
        }
        let state = OccurrenceState::from_raw(item).ok_or(Refusal::new("bad_state"))?;
        if best.is_none_or(|b| state.rank() > b.rank()) {
            best = Some(state);
        }
    }
    Ok(best)
}
