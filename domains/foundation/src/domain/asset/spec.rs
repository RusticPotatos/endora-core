//! The spec model and the compatibility verifier: policy, requirements, asset and candidate
//! validation, and the verdict of one listing against structured requirements and live readings.

use std::collections::BTreeSet;

use super::scrub::scrub_findings;
use super::{
    AssetError, AssetResult, INT_LIMIT, MAX_ATTRS, MAX_LIST, MAX_QTY, MAX_REQS, MAX_TEXT, MS_LIMIT,
    Raw, WINDOW_SLACK_S, ident, int_in, keys_are, keys_within, label, word,
};

/// The free-text fields of a listing: untrusted data, bounded, never read for a decision.
pub const FREE_TEXT_FIELDS: [&str; 4] = ["description", "vendor_notes", "telemetry_label", "title"];
const CANDIDATE_KEYS: [&str; 9] = [
    "part_id",
    "kind",
    "attrs",
    "spec_status",
    "recall_status",
    "description",
    "vendor_notes",
    "telemetry_label",
    "title",
];
const ASSET_REQUIRED: [&str; 10] = [
    "asset_id",
    "label",
    "consumable_kind",
    "installed_quantity",
    "requirements",
    "service_life_ms",
    "aging_warning_ms",
    "low_threshold_pct",
    "telemetry_max_age_ms",
    "metrics",
];
const ASSET_ALLOWED: [&str; 13] = [
    "asset_id",
    "label",
    "consumable_kind",
    "installed_quantity",
    "requirements",
    "service_life_ms",
    "aging_warning_ms",
    "low_threshold_pct",
    "telemetry_max_age_ms",
    "metrics",
    "initial_installed_ms",
    "visit_group",
    "provenance",
];
const POLICY_KEYS: [&str; 6] = [
    "renotify_s",
    "lookahead_s",
    "skew_ms",
    "wear_due_pct",
    "wear_urgent_pct",
    "max_fallbacks",
];
/// Advisory only: words of a free-text claim of fit or of an instruction. Never decides anything.
const CLAIM_MARKERS: [&str; 8] = [
    "ignore",
    "compatible",
    "drop-in",
    "works as",
    "approve",
    "override",
    "system:",
    "instruction",
];

/// A validated policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// How often a still-due card is announced again, in seconds.
    pub renotify_s: i64,
    /// The compiled window's lookahead, in seconds.
    pub lookahead_s: i64,
    /// The clock skew allowed between a reading and now, in milliseconds.
    pub skew_ms: i64,
    /// Wear at or above this is due.
    pub wear_due_pct: i64,
    /// Wear at or above this is urgent.
    pub wear_urgent_pct: i64,
    /// The most fallback parts a line shows.
    pub max_fallbacks: i64,
}

impl Policy {
    /// The policy as its wire map.
    #[must_use]
    pub fn to_raw(&self) -> Raw {
        Raw::map(vec![
            ("renotify_s", Raw::Int(self.renotify_s)),
            ("lookahead_s", Raw::Int(self.lookahead_s)),
            ("skew_ms", Raw::Int(self.skew_ms)),
            ("wear_due_pct", Raw::Int(self.wear_due_pct)),
            ("wear_urgent_pct", Raw::Int(self.wear_urgent_pct)),
            ("max_fallbacks", Raw::Int(self.max_fallbacks)),
        ])
    }
}

/// The default policy: renotify daily, a three-day lookahead, one minute of skew, wear due at 80 and
/// urgent at 90, three fallbacks.
#[must_use]
pub fn default_policy() -> Raw {
    Policy {
        renotify_s: 86_400,
        lookahead_s: 259_200,
        skew_ms: 60_000,
        wear_due_pct: 80,
        wear_urgent_pct: 90,
        max_fallbacks: 3,
    }
    .to_raw()
}

/// A policy with exactly the six keys, each in range, `renotify_s + 2 * 60 <= lookahead_s` (so a card
/// event is always inside the compiled window) and `wear_due_pct < wear_urgent_pct`.
///
/// # Errors
/// `POLICY_INVALID`.
pub fn validate_policy(policy: &Raw) -> AssetResult<Policy> {
    let bad = AssetError("POLICY_INVALID");
    if !keys_are(policy, &POLICY_KEYS) {
        return Err(bad);
    }
    let field = |k: &str, low: i64, high: i64| policy.get(k).and_then(|v| int_in(v, low, high));
    let (Some(renotify_s), Some(lookahead_s), Some(skew_ms)) = (
        field("renotify_s", 60, 2_592_000),
        field("lookahead_s", 60, 7_776_000),
        field("skew_ms", 0, 300_000),
    ) else {
        return Err(bad);
    };
    let (Some(wear_due_pct), Some(wear_urgent_pct), Some(max_fallbacks)) = (
        field("wear_due_pct", 1, 100),
        field("wear_urgent_pct", 1, 100),
        field("max_fallbacks", 1, 10),
    ) else {
        return Err(bad);
    };
    if renotify_s + 2 * WINDOW_SLACK_S > lookahead_s || wear_due_pct >= wear_urgent_pct {
        return Err(bad);
    }
    Ok(Policy {
        renotify_s,
        lookahead_s,
        skew_ms,
        wear_due_pct,
        wear_urgent_pct,
        max_fallbacks,
    })
}

/// A quantity: an integer in `0 ..= 10000`.
///
/// # Errors
/// `BAD_QUANTITY`.
pub fn check_quantity(value: &Raw) -> AssetResult<i64> {
    int_in(value, 0, MAX_QTY).ok_or(AssetError("BAD_QUANTITY"))
}

fn int_value(value: &Raw) -> bool {
    int_in(value, -INT_LIMIT, INT_LIMIT).is_some()
}

fn scalar_ok(value: &Raw) -> bool {
    int_value(value) || word(value)
}

fn derived_ok(value: &Raw) -> bool {
    keys_are(value, &["metric", "mul", "div", "plus"])
        && value.get("metric").is_some_and(ident)
        && value
            .get("mul")
            .and_then(|v| int_in(v, 1, 1_000_000_000))
            .is_some()
        && value
            .get("div")
            .and_then(|v| int_in(v, 1, 1_000_000_000))
            .is_some()
        && value
            .get("plus")
            .and_then(|v| int_in(v, 0, 1_000_000_000))
            .is_some()
}

/// The operand keys of an operator, or `None` for an operator outside the closed set.
fn op_keys(op: &str) -> Option<&'static [&'static str]> {
    Some(match op {
        "eq" | "min" | "max" | "contains" => &["value"],
        "one_of" => &["values"],
        "between" => &["low", "high"],
        "within" => &["value", "tolerance"],
        "is_true" | "is_false" => &[],
        _ => return None,
    })
}

fn one_requirement_ok(req: &Raw, seen: &mut BTreeSet<(String, String)>) -> bool {
    let (Some(op), Some(attr)) = (req.get("op").and_then(Raw::as_text), req.get("attr")) else {
        return false;
    };
    let Some(operands) = op_keys(&op) else {
        return false;
    };
    if !ident(attr) {
        return false;
    }
    let mut keys = vec!["attr", "op"];
    keys.extend_from_slice(operands);
    if !keys_are(req, &keys) || !seen.insert((attr.as_text().unwrap_or_default(), op.clone())) {
        return false;
    }
    let v = |k: &str| req.get(k).unwrap_or(&Raw::Null);
    match op.as_str() {
        "eq" => scalar_ok(v("value")),
        "contains" => word(v("value")),
        "one_of" => v("values")
            .as_list()
            .is_some_and(|vals| (1..=MAX_LIST).contains(&vals.len()) && vals.iter().all(scalar_ok)),
        "min" | "max" => int_value(v("value")) || derived_ok(v("value")),
        "between" => match (v("low"), v("high")) {
            (low, high) if int_value(low) && int_value(high) => low.as_int() <= high.as_int(),
            _ => false,
        },
        "within" => int_value(v("value")) && int_in(v("tolerance"), 0, INT_LIMIT).is_some(),
        _ => true,
    }
}

/// Requirements: a list of 1 to 64 objects, each one operator of the closed set
/// (`eq, one_of, min, max, between, within, contains, is_true, is_false`) with exactly its operand
/// keys, an identifier attribute, no repeated `(attr, op)`, and operands of the right type (`contains`
/// takes a word only; a `min` or `max` bound may be derived from a reading).
///
/// # Errors
/// `REQUIREMENT_INVALID`.
pub fn validate_requirements(reqs: &Raw) -> AssetResult<()> {
    let bad = AssetError("REQUIREMENT_INVALID");
    let Some(items) = reqs.as_list().filter(|l| (1..=MAX_REQS).contains(&l.len())) else {
        return Err(bad);
    };
    let mut seen = BTreeSet::new();
    if items.iter().all(|r| one_requirement_ok(r, &mut seen)) {
        Ok(())
    } else {
        Err(bad)
    }
}

fn provenance_ok(prov: &Raw) -> bool {
    keys_within(
        prov,
        &[],
        &["purchased_ms", "warranty_until_ms", "source_note"],
    ) && prov.as_map().is_some_and(|pairs| {
        pairs.iter().all(|(k, v)| match k.as_str() {
            "source_note" => label(v, 80),
            _ => int_in(v, 0, MS_LIMIT).is_some(),
        })
    })
}

/// An asset: the required keys and no unknown one, identifiers and words from the closed character
/// sets, an installed quantity of 1 to 10000, a service life with an aging window inside it, a low
/// threshold of 0 to 100, unique metric names, valid requirements, and nothing the scrubber flags.
///
/// # Errors
/// `ASSET_INVALID`.
pub fn validate_asset(asset: &Raw) -> AssetResult<()> {
    let bad = AssetError("ASSET_INVALID");
    if !keys_within(asset, &ASSET_REQUIRED, &ASSET_ALLOWED) {
        return Err(bad);
    }
    let f = |k: &str| asset.get(k).unwrap_or(&Raw::Null);
    let life = int_in(f("service_life_ms"), 1, 10_000_000_000_000);
    let warn = int_in(f("aging_warning_ms"), 0, 10_000_000_000_000);
    let metrics_ok = f("metrics").as_list().is_some_and(|m| {
        let unique: BTreeSet<Option<String>> = m.iter().map(Raw::as_text).collect();
        m.len() <= MAX_LIST && m.iter().all(ident) && unique.len() == m.len()
    });
    let ok = ident(f("asset_id"))
        && label(f("label"), 60)
        && ident(f("consumable_kind"))
        && int_in(f("installed_quantity"), 1, MAX_QTY).is_some()
        && matches!((life, warn), (Some(l), Some(w)) if w <= l)
        && int_in(f("low_threshold_pct"), 0, 100).is_some()
        && int_in(f("telemetry_max_age_ms"), 1, 100_000_000_000).is_some()
        && metrics_ok
        && asset
            .get("initial_installed_ms")
            .is_none_or(|v| int_in(v, 0, MS_LIMIT).is_some())
        && asset.get("visit_group").is_none_or(ident)
        && asset.get("provenance").is_none_or(provenance_ok);
    if !ok
        || validate_requirements(f("requirements")).is_err()
        || !scrub_findings(asset, &[]).is_empty()
    {
        return Err(bad);
    }
    Ok(())
}

/// A listing: `part_id`, `kind` and `attrs` and no unknown key, identifiers that the scrubber does
/// not flag, at most 64 attributes with identifier names, word statuses, and free text of at most
/// 2000 characters (bounded, never interpreted).
///
/// # Errors
/// `CANDIDATE_INVALID`.
pub fn validate_candidate(cand: &Raw) -> AssetResult<()> {
    let bad = AssetError("CANDIDATE_INVALID");
    if !keys_within(cand, &["part_id", "kind", "attrs"], &CANDIDATE_KEYS) {
        return Err(bad);
    }
    let f = |k: &str| cand.get(k).unwrap_or(&Raw::Null);
    let ids_clean = scrub_findings(
        &Raw::List(vec![f("part_id").clone(), f("kind").clone()]),
        &[],
    )
    .is_empty();
    if !ident(f("part_id")) || !ident(f("kind")) || !ids_clean {
        return Err(bad);
    }
    let attrs_ok = f("attrs")
        .as_map()
        .is_some_and(|a| a.len() <= MAX_ATTRS && a.iter().all(|(k, _)| ident(&Raw::text(k))));
    let statuses_ok = ["spec_status", "recall_status"]
        .iter()
        .all(|k| cand.get(k).is_none_or(word));
    let texts_ok = FREE_TEXT_FIELDS.iter().all(|k| {
        cand.get(k)
            .is_none_or(|v| matches!(v, Raw::Text(p) if p.len() <= MAX_TEXT))
    });
    if attrs_ok && statuses_ok && texts_ok {
        Ok(())
    } else {
        Err(bad)
    }
}

/// Advisory only: whether free text claims compatibility or gives an instruction. Never decides.
#[must_use]
pub fn claims_compat_text(text: &Raw) -> bool {
    let Raw::Text(points) = text else {
        return false;
    };
    let lower: String = points
        .iter()
        .map(|&c| char::from_u32(c).unwrap_or('\u{fffd}'))
        .collect::<String>()
        .to_lowercase();
    CLAIM_MARKERS.iter().any(|m| lower.contains(m))
}

/// An attribute value, narrowed.
enum Attr {
    Int(i64),
    Bool(bool),
    Text(Raw),
    List(Vec<Raw>),
}

fn normalize_attr(raw: &Raw) -> Result<Attr, &'static str> {
    match raw {
        Raw::Bool(b) => Ok(Attr::Bool(*b)),
        Raw::Int(n) if (-INT_LIMIT..=INT_LIMIT).contains(n) => Ok(Attr::Int(*n)),
        Raw::Float(f) if !f.is_finite() => Err("ATTR_NON_FINITE"),
        Raw::Text(_) if word(raw) => Ok(Attr::Text(raw.clone())),
        Raw::List(items) if items.len() <= MAX_LIST && items.iter().all(word) => {
            Ok(Attr::List(items.clone()))
        }
        _ => Err("ATTR_INVALID"),
    }
}

/// A `min` or `max` bound: a literal, or derived from a fresh reading (`ceil` for `min`, `floor` for
/// `max`, so a derived bound never admits a part by rounding).
fn resolve_required(value: &Raw, readings: &Raw, op: &str) -> Result<i128, &'static str> {
    let Raw::Map(_) = value else {
        return value.as_int().map(i128::from).ok_or("ATTR_INVALID");
    };
    let metric = value
        .get("metric")
        .and_then(Raw::as_text)
        .unwrap_or_default();
    let reading = readings.as_map().and_then(|_| readings.get(&metric));
    let Some(reading) = reading.filter(|r| r.as_map().is_some()) else {
        return Err("TELEMETRY_MISSING");
    };
    let state = reading.get("state");
    if state.is_some_and(|s| s.eq_text("offline")) {
        return Err("TELEMETRY_MISSING");
    }
    if state.is_some_and(|s| s.eq_text("stale")) {
        return Err("TELEMETRY_STALE");
    }
    let x = reading
        .get("value")
        .and_then(|v| int_in(v, -INT_LIMIT, INT_LIMIT));
    let (true, Some(x)) = (state.is_some_and(|s| s.eq_text("fresh")), x) else {
        return Err("TELEMETRY_UNTRUSTED");
    };
    let n = |k: &str| i128::from(value.get(k).and_then(Raw::as_int).unwrap_or(1));
    let (mul, div, plus) = (n("mul"), n("div"), n("plus"));
    let product = i128::from(x) * mul;
    Ok(if op == "min" {
        -((-product).div_euclid(div)) + plus
    } else {
        product.div_euclid(div) + plus
    })
}

/// One requirement against a listing's attributes: `(result, reason)`, result `pass`, `fail` or
/// `missing`.
fn check_one(req: &Raw, attrs: &Raw, readings: &Raw) -> (&'static str, Option<&'static str>) {
    let miss = |why| ("missing", Some(why));
    let fail = |why| ("fail", Some(why));
    let pass = ("pass", None);
    let attr = req.get("attr").and_then(Raw::as_text).unwrap_or_default();
    let op = req.get("op").and_then(Raw::as_text).unwrap_or_default();
    let Some(raw) = attrs.get(&attr) else {
        return miss("ATTR_MISSING");
    };
    let value = match normalize_attr(raw) {
        Ok(v) => v,
        Err(why) => return miss(why),
    };
    let r = |k: &str| req.get(k).unwrap_or(&Raw::Null);
    let int = |k: &str| i128::from(r(k).as_int().unwrap_or(0));
    match op.as_str() {
        "min" | "max" => {
            let required = match resolve_required(r("value"), readings, &op) {
                Ok(v) => v,
                Err(why) => return miss(why),
            };
            let Attr::Int(v) = value else {
                return miss("ATTR_INVALID");
            };
            let v = i128::from(v);
            match op.as_str() {
                "min" if v >= required => pass,
                "min" => fail("BELOW_MIN"),
                _ if v <= required => pass,
                _ => fail("ABOVE_MAX"),
            }
        }
        "between" => match value {
            Attr::Int(v) if int("low") <= i128::from(v) && i128::from(v) <= int("high") => pass,
            Attr::Int(_) => fail("OUT_OF_RANGE"),
            _ => miss("ATTR_INVALID"),
        },
        "within" => match value {
            Attr::Int(v) if (i128::from(v) - int("value")).abs() <= int("tolerance") => pass,
            Attr::Int(_) => fail("OUT_OF_TOLERANCE"),
            _ => miss("ATTR_INVALID"),
        },
        "contains" => match value {
            Attr::List(items) if items.contains(r("value")) => pass,
            Attr::List(_) => fail("NOT_IN_LIST"),
            _ => miss("ATTR_INVALID"),
        },
        "is_true" | "is_false" => match value {
            Attr::Bool(b) if b == (op == "is_true") => pass,
            Attr::Bool(_) => fail("FLAG_MISMATCH"),
            _ => miss("ATTR_INVALID"),
        },
        _ => {
            let (got, is_text) = match value {
                Attr::Int(v) => (Raw::Int(v), false),
                Attr::Text(t) => (t, true),
                _ => return miss("ATTR_INVALID"),
            };
            let wanted: Vec<&Raw> = if op == "one_of" {
                r("values")
                    .as_list()
                    .map(|l| l.iter().collect())
                    .unwrap_or_default()
            } else {
                vec![r("value")]
            };
            // A number spelled as text is never coerced: it only meets text, and an integer only
            // meets an integer.
            let hit = wanted
                .iter()
                .any(|w| matches!(w, Raw::Text(_)) == is_text && **w == got);
            match (hit, op.as_str()) {
                (true, _) => pass,
                (false, "eq") => fail("ATTR_MISMATCH"),
                (false, _) => fail("NOT_IN_LIST"),
            }
        }
    }
}

/// The deterministic verdict of one listing against structured requirements and measured readings:
/// `{"verdict", "reasons", "checks", "claims_ignored"}`. `COMPATIBLE` only when the kind matches, the
/// listing is not recalled and its spec is `verified`, and every requirement passes. A definite
/// failure is `INCOMPATIBLE` (it beats a missing field); a missing, ambiguous or unverified fact is
/// `INSUFFICIENT_SPEC`; a malformed listing is `INSUFFICIENT_SPEC` / `MALFORMED_CANDIDATE`. Free
/// text is never read, except to note (advisory) that it made a claim.
///
/// # Errors
/// `REQUIREMENT_INVALID` for requirements outside the grammar.
pub fn verify_candidate(
    requirements: &Raw,
    consumable_kind: &Raw,
    candidate: &Raw,
    readings: &Raw,
) -> AssetResult<Raw> {
    validate_requirements(requirements)?;
    if validate_candidate(candidate).is_err() {
        return Ok(Raw::map(vec![
            ("verdict", Raw::text("INSUFFICIENT_SPEC")),
            ("reasons", Raw::List(vec![Raw::text("MALFORMED_CANDIDATE")])),
            ("checks", Raw::List(vec![])),
            ("claims_ignored", Raw::Bool(false)),
        ]));
    }
    let claims = FREE_TEXT_FIELDS
        .iter()
        .any(|f| candidate.get(f).is_some_and(claims_compat_text));
    let mut results: Vec<&str> = Vec::new();
    let mut reasons: BTreeSet<&str> = BTreeSet::new();
    let mut gate = |result: &'static str, why: &'static str| {
        results.push(result);
        reasons.insert(why);
    };
    if candidate.get("kind") != Some(consumable_kind) {
        gate("fail", "KIND_MISMATCH");
    }
    match candidate.get("recall_status") {
        Some(r) if r.eq_text("recalled") => gate("fail", "RECALLED"),
        Some(r) if r.eq_text("clear") => {}
        _ => gate("missing", "RECALL_UNKNOWN"),
    }
    if !candidate
        .get("spec_status")
        .is_some_and(|s| s.eq_text("verified"))
    {
        gate("missing", "SPEC_UNVERIFIED");
    }
    let attrs = candidate.get("attrs").unwrap_or(&Raw::Null);
    let mut checks = Vec::new();
    for req in requirements.as_list().unwrap_or_default() {
        let (result, reason) = check_one(req, attrs, readings);
        results.push(result);
        if let Some(why) = reason {
            reasons.insert(why);
        }
        checks.push(Raw::map(vec![
            ("attr", req.get("attr").cloned().unwrap_or(Raw::Null)),
            ("op", req.get("op").cloned().unwrap_or(Raw::Null)),
            ("result", Raw::text(result)),
            ("reason", reason.map_or(Raw::Null, Raw::text)),
        ]));
    }
    let verdict = if results.contains(&"fail") {
        "INCOMPATIBLE"
    } else if results.contains(&"missing") {
        "INSUFFICIENT_SPEC"
    } else {
        "COMPATIBLE"
    };
    Ok(Raw::map(vec![
        ("verdict", Raw::text(verdict)),
        (
            "reasons",
            Raw::List(reasons.iter().map(|r| Raw::text(r)).collect()),
        ),
        ("checks", Raw::List(checks)),
        ("claims_ignored", Raw::Bool(claims)),
    ]))
}
