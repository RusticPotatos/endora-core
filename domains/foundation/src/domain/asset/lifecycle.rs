//! Readings and the lifecycle assessment: the age clock, live readings and the wear-rate projection.

use std::collections::BTreeSet;

use super::spec::Policy;
use super::{AssetProbe, MS_LIMIT, Raw, int_in, texts};

/// The trusted range of a known metric; any other metric is `0 ..= 10^9`.
fn metric_range(metric: &str) -> (i64, i64) {
    match metric {
        "battery_pct" => (0, 100),
        "health_flag" => (0, 1),
        "wear_pct" => (0, 200),
        _ => (0, 1_000_000_000),
    }
}

/// Which reading state names the telemetry of an asset when several metrics differ.
const STATE_PRIORITY: [&str; 6] = [
    "offline",
    "invalid",
    "skewed",
    "stale",
    "pre_install",
    "fresh",
];

fn reading(state: &str, value: Option<i64>, observed: Option<i64>) -> Raw {
    Raw::map(vec![
        ("state", Raw::text(state)),
        ("value", Raw::opt(value, Raw::Int)),
        ("observed_ms", Raw::opt(observed, Raw::Int)),
    ])
}

/// One probe answer as a reading with a state: `fresh`, `stale` (older than `max_age_ms`),
/// `offline` (no known answer), `invalid` (out of the metric's range or malformed), `skewed`
/// (observed in the future beyond `skew_ms`) or `pre_install` (observed before the current install,
/// so it describes the old part).
#[must_use]
pub fn resolve_reading(
    resp: &Raw,
    now_ms: i64,
    max_age_ms: i64,
    skew_ms: i64,
    install_ms: Option<i64>,
    metric: &str,
) -> Raw {
    if !resp.get("status").is_some_and(|s| s.eq_text("known")) {
        return reading("offline", None, None);
    }
    let (low, high) = metric_range(metric);
    let value = resp.get("value").and_then(|v| int_in(v, low, high));
    let observed = resp.get("observed_ms").and_then(|v| int_in(v, 0, MS_LIMIT));
    let (Some(value), Some(observed)) = (value, observed) else {
        return reading("invalid", None, None);
    };
    let (now, observed_w) = (i128::from(now_ms), i128::from(observed));
    let state = if observed_w > now + i128::from(skew_ms) {
        "skewed"
    } else if install_ms.is_some_and(|i| observed < i) {
        "pre_install"
    } else if now - observed_w > i128::from(max_age_ms) {
        "stale"
    } else {
        "fresh"
    };
    reading(state, Some(value), Some(observed))
}

/// Reads `<asset_id>/<metric>` through the probe: a probe that fails is an offline sensor, never a
/// crash and never a clear.
#[must_use]
pub fn probe_reading(
    probe: &dyn AssetProbe,
    asset_id: &str,
    metric: &str,
    now_ms: i64,
    max_age_ms: i64,
    skew_ms: i64,
    install_ms: Option<i64>,
) -> Raw {
    let resp = probe
        .probe(&format!("{asset_id}/{metric}"), now_ms)
        .unwrap_or(Raw::Null);
    resolve_reading(&resp, now_ms, max_age_ms, skew_ms, install_ms, metric)
}

fn tier_name(tier: u8) -> &'static str {
    match tier {
        1 => "SOON",
        2 => "DUE",
        _ => "URGENT",
    }
}

/// One asset's status from the age clock and its readings (`metric -> reading`):
/// `{"asset_id", "status", "reasons", "telemetry_state", "needs_confirmation", "install_ms",
/// "age_ms"}`. The status is the highest tier of its triggers (`SOON < DUE < URGENT`), else `OK`, or
/// `UNKNOWN` with `needs_confirmation` when no install time is known (the owner confirms one; it is
/// never guessed). A stale low battery, raised health flag or high wear stays sticky as
/// `LAST_KNOWN`; a stale healthy reading never fires; stale wear is not projected; offline telemetry
/// falls back to the age clock (`TELEMETRY_SILENT`); a reading from before the install or from the
/// future is ignored.
#[must_use]
pub fn assess_asset(
    asset: &Raw,
    install_ms: Option<i64>,
    readings: &Raw,
    now_ms: i64,
    policy: &Policy,
) -> Raw {
    let field = |k: &str| asset.get(k).and_then(Raw::as_int).unwrap_or(0);
    let (life, warn, low) = (
        field("service_life_ms"),
        field("aging_warning_ms"),
        field("low_threshold_pct"),
    );
    let mut reasons: BTreeSet<&'static str> = BTreeSet::new();
    let mut tier = 0u8;
    let mut needs_confirmation = false;
    let mut age: Option<i64> = None;
    match install_ms {
        None => {
            reasons.insert("INSTALL_UNKNOWN");
            needs_confirmation = true;
        }
        Some(i) if i128::from(i) > i128::from(now_ms) + i128::from(policy.skew_ms) => {
            reasons.insert("INSTALL_IN_FUTURE");
            needs_confirmation = true;
        }
        Some(i) => {
            let a = now_ms.saturating_sub(i).max(0);
            age = Some(a);
            if a >= life {
                tier = tier.max(2);
                reasons.insert("AGE_EXCEEDED");
            } else if a >= life - warn {
                tier = tier.max(1);
                reasons.insert("AGE_WARNING");
            }
        }
    }
    let mut states: Vec<String> = Vec::new();
    let mut metrics: Vec<(&String, &Raw)> = readings
        .as_map()
        .map(|m| m.iter().map(|(k, v)| (k, v)).collect())
        .unwrap_or_default();
    metrics.sort_by(|a, b| a.0.cmp(b.0));
    for (metric, r) in metrics {
        let state = r.get("state").and_then(Raw::as_text).unwrap_or_default();
        let value = r.get("value").and_then(Raw::as_int);
        match state.as_str() {
            "stale" | "offline" => {
                reasons.insert("TELEMETRY_SILENT");
            }
            "pre_install" => {
                reasons.insert("READING_BEFORE_INSTALL");
            }
            "skewed" => {
                reasons.insert("READING_FROM_FUTURE");
            }
            _ => {}
        }
        states.push(state.clone());
        let (fresh, stale) = (state == "fresh", state == "stale");
        let Some(value) = value.filter(|_| fresh || stale) else {
            continue;
        };
        let mut sticky = stale;
        let hit: Option<(u8, &'static str)> = match metric.as_str() {
            "battery_pct" if value <= low => Some((3, "LOW_BATTERY")),
            "health_flag" if value == 1 => Some((3, "HEALTH_FLAG")),
            "wear_pct" if value >= policy.wear_urgent_pct => Some((3, "WEAR_CRITICAL")),
            "wear_pct" if value >= policy.wear_due_pct => Some((2, "WEAR_HIGH")),
            "wear_pct" => match age {
                // Integer milliseconds: age * (100 - wear) / wear left at the same rate.
                Some(a) if fresh && value > 0 && a > 0 => {
                    let remaining =
                        (i128::from(a) * i128::from(100 - value)).div_euclid(i128::from(value));
                    sticky = false;
                    (remaining <= i128::from(warn)).then_some((1, "WEAR_PROJECTED"))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some((t, why)) = hit {
            tier = tier.max(t);
            reasons.insert(why);
            if sticky {
                reasons.insert("LAST_KNOWN");
            }
        }
    }
    let status = match (tier, needs_confirmation) {
        (0, true) => "UNKNOWN",
        (0, false) => "OK",
        (t, _) => tier_name(t),
    };
    let telemetry_state = STATE_PRIORITY
        .iter()
        .find(|s| states.iter().any(|x| x == *s))
        .copied()
        .unwrap_or("none");
    let reasons: Vec<&str> = reasons.into_iter().collect();
    Raw::map(vec![
        (
            "asset_id",
            asset.get("asset_id").cloned().unwrap_or(Raw::Null),
        ),
        ("status", Raw::text(status)),
        ("reasons", texts(&reasons)),
        ("telemetry_state", Raw::text(telemetry_state)),
        ("needs_confirmation", Raw::Bool(needs_confirmation)),
        ("install_ms", Raw::opt(age.and(install_ms), Raw::Int)),
        ("age_ms", Raw::opt(age, Raw::Int)),
    ])
}
