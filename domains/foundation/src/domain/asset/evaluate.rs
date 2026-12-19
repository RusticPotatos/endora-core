//! One poll: every asset assessed, due assets batched by exact part spec and by maintenance visit,
//! one shared spare pool, one preview card per batch and one compiled-window event per card.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use super::book::{current_install_ms, verify_book};
use super::lifecycle::{assess_asset, probe_reading};
use super::scrub::render_guard;
use super::spec::{Policy, default_policy, validate_policy, verify_candidate};
use super::{
    AssetError, AssetHasher, AssetProbe, AssetResult, CARD_SCHEMA, EFFECT_CLASS, EVENT_CITY,
    EVENT_STATUS, EVENT_VENUE, MAX_CATALOG, NOTICE, Raw, WINDOW_SLACK_S, canonical, check_ms,
    ident, sha12, texts, without,
};

/// The inputs of one poll besides the book, catalog and probe. `policy` `None` (or `Null`) is the
/// default policy; `revoked_ms` `Null` is not revoked; `registry_reachable` must be exactly
/// `true`, anything else refuses.
#[derive(Debug, Clone, Copy)]
pub struct Poll<'a> {
    /// Now, in milliseconds.
    pub now_ms: &'a Raw,
    /// The policy, or `None` for the default.
    pub policy: Option<&'a Raw>,
    /// When the responsibility was revoked, in milliseconds, or `Null`.
    pub revoked_ms: &'a Raw,
    /// Whether the registry answered: only `true` lets the poll run.
    pub registry_reachable: &'a Raw,
}

fn rank(status: &str) -> u8 {
    match status {
        "SOON" | "soon" => 1,
        "DUE" | "due" => 2,
        "URGENT" | "urgent" => 3,
        _ => 0,
    }
}

fn urgency_name(rank: u8) -> &'static str {
    match rank {
        1 => "soon",
        2 => "due",
        _ => "urgent",
    }
}

fn text_of(raw: Option<&Raw>) -> String {
    raw.and_then(Raw::as_text).unwrap_or_default()
}

fn int_of(raw: Option<&Raw>) -> i64 {
    raw.and_then(Raw::as_int).unwrap_or(0)
}

/// The requirements in their canonical order for the spec hash: sorted by `(attr, op)`, and the
/// values of a `one_of` sorted by their canonical bytes (#308 R4), so the same requirements in any
/// order are the same spec.
fn canonical_requirements(requirements: &Raw) -> Raw {
    let mut reqs: Vec<Raw> = requirements.as_list().unwrap_or_default().to_vec();
    reqs.sort_by_key(|r| (text_of(r.get("attr")), text_of(r.get("op"))));
    for req in &mut reqs {
        if !req.get("op").is_some_and(|o| o.eq_text("one_of")) {
            continue;
        }
        if let Raw::Map(pairs) = req {
            for (k, v) in pairs.iter_mut() {
                if let (true, Raw::List(values)) = (k == "values", v) {
                    values.sort_by_key(|x| canonical(x).unwrap_or_default());
                }
            }
        }
    }
    Raw::List(reqs)
}

/// The spec id of a consumable kind and its requirements: `sp-` and 12 hex digits of the digest of
/// `{kind, requirements}` in canonical order.
///
/// # Errors
/// `CANONICAL_REFUSED`.
pub fn spec_id(kind: &Raw, requirements: &Raw, hasher: &dyn AssetHasher) -> AssetResult<String> {
    let body = Raw::map(vec![
        ("kind", kind.clone()),
        ("requirements", canonical_requirements(requirements)),
    ]);
    Ok(format!("sp-{}", sha12(&body, hasher)?))
}

/// A probe that counts its calls.
struct Counted<'a> {
    inner: &'a dyn AssetProbe,
    calls: Cell<i64>,
}

impl AssetProbe for Counted<'_> {
    fn probe(&self, name: &str, now_ms: i64) -> Option<Raw> {
        self.calls.set(self.calls.get() + 1);
        self.inner.probe(name, now_ms)
    }
}

fn empty_result() -> Vec<(&'static str, Raw)> {
    vec![
        ("revoked", Raw::Bool(false)),
        ("refused", Raw::Null),
        ("n_evaluated", Raw::Int(0)),
        ("probe_calls", Raw::Int(0)),
        ("assessments", Raw::List(vec![])),
        ("cards", Raw::List(vec![])),
        ("events", Raw::List(vec![])),
        ("needs_confirmation", Raw::List(vec![])),
        ("claim_texts_seen", Raw::Int(0)),
    ]
}

fn put(result: &mut [(&'static str, Raw)], key: &str, value: Raw) {
    if let Some(slot) = result.iter_mut().find(|(k, _)| *k == key) {
        slot.1 = value;
    }
}

fn combine(verdicts: &[String]) -> &'static str {
    if verdicts.iter().any(|v| v == "INCOMPATIBLE") {
        "INCOMPATIBLE"
    } else if verdicts.iter().any(|v| v == "INSUFFICIENT_SPEC") {
        "INSUFFICIENT_SPEC"
    } else {
        "COMPATIBLE"
    }
}

/// A due asset with its assessment and readings.
struct Due<'a> {
    asset: &'a Raw,
    found: Raw,
    readings: Raw,
}

impl Due<'_> {
    fn id(&self) -> String {
        text_of(self.asset.get("asset_id"))
    }

    fn qty(&self) -> i64 {
        int_of(self.asset.get("installed_quantity"))
    }

    fn status(&self) -> String {
        text_of(self.found.get("status"))
    }
}

/// One listing of a line: part id, combined verdict, and per-asset proof.
type Row = (String, &'static str, Raw);

/// The verdict of every listing of one kind against every due asset of a line, sorted by part id,
/// with the part ids whose free text made a claim. A part id listed twice is refused whole.
fn line_candidates(
    catalog: &[Raw],
    kind: &str,
    due: &[&Due<'_>],
) -> AssetResult<(Vec<Row>, BTreeSet<String>)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for item in catalog {
        if item.as_map().is_some() && item.get("part_id").is_some_and(ident) {
            *counts.entry(text_of(item.get("part_id"))).or_default() += 1;
        }
    }
    let kind_raw = Raw::text(kind);
    let mut rows = Vec::new();
    let mut claims = BTreeSet::new();
    for item in catalog {
        if item.as_map().is_none()
            || !item.get("kind").is_some_and(|k| k.eq_text(kind))
            || !item.get("part_id").is_some_and(ident)
        {
            continue;
        }
        let part_id = text_of(item.get("part_id"));
        if counts.get(&part_id).copied().unwrap_or(0) > 1 {
            rows.push((part_id, "INSUFFICIENT_SPEC", Raw::Map(vec![])));
            continue;
        }
        let mut verdicts = Vec::new();
        let mut proof = Vec::new();
        for d in due {
            let reqs = d.asset.get("requirements").unwrap_or(&Raw::Null);
            let v = verify_candidate(reqs, &kind_raw, item, &d.readings)?;
            verdicts.push(text_of(v.get("verdict")));
            let checks: Vec<String> = v
                .get("checks")
                .and_then(Raw::as_list)
                .unwrap_or_default()
                .iter()
                .map(|c| {
                    format!(
                        "{}:{}:{}",
                        text_of(c.get("attr")),
                        text_of(c.get("op")),
                        text_of(c.get("result"))
                    )
                })
                .collect();
            proof.push((d.id(), texts(&checks)));
            if v.get("claims_ignored") == Some(&Raw::Bool(true)) {
                claims.insert(part_id.clone());
            }
        }
        rows.push((part_id, combine(&verdicts), Raw::Map(proof)));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((rows, claims))
}

/// The part ids of every spare in stock verified compatible with EVERY due asset of one line.
fn compatible_spares(book: &Raw, kind: &str, due: &[&Due<'_>]) -> AssetResult<Vec<String>> {
    let kind_raw = Raw::text(kind);
    let mut found = Vec::new();
    for spare in book
        .get("spares")
        .and_then(Raw::as_list)
        .unwrap_or_default()
    {
        if !spare.get("kind").is_some_and(|k| k.eq_text(kind)) {
            continue;
        }
        let body = without(spare, "count");
        let mut verdicts = Vec::new();
        for d in due {
            let reqs = d.asset.get("requirements").unwrap_or(&Raw::Null);
            let v = verify_candidate(reqs, &kind_raw, &body, &d.readings)?;
            verdicts.push(text_of(v.get("verdict")));
        }
        if combine(&verdicts) == "COMPATIBLE" {
            found.push(text_of(spare.get("part_id")));
        }
    }
    Ok(found)
}

/// One line's share of the stock.
struct SpecNeed {
    kind: String,
    needed: i64,
    urgency: u8,
    compat: Vec<String>,
}

/// Shares the physical stock between ALL lines of one poll, so one spare is never counted for two
/// needs. Lines are served most urgent first, then by kind and spec id; a line takes the spares that
/// fit the fewest other lines first (a flexible spare is left for a line with no other choice), then
/// by part id. A line never gets more than it needs and the lines never get more than the stock; in a
/// contrived mix a line may get less than an optimal matching would, which only ever means buying one
/// more, never one too few.
fn allocate_spares(book: &Raw, specs: &BTreeMap<String, SpecNeed>) -> BTreeMap<String, i64> {
    let mut pool: BTreeMap<String, i64> = BTreeMap::new();
    for s in book
        .get("spares")
        .and_then(Raw::as_list)
        .unwrap_or_default()
    {
        pool.insert(text_of(s.get("part_id")), int_of(s.get("count")));
    }
    let mut flex: BTreeMap<&str, usize> = BTreeMap::new();
    for need in specs.values() {
        for part in &need.compat {
            *flex.entry(part.as_str()).or_default() += 1;
        }
    }
    let mut order: Vec<&String> = specs.keys().collect();
    order.sort_by_key(|sid| {
        (
            std::cmp::Reverse(specs[*sid].urgency),
            specs[*sid].kind.clone(),
            (*sid).clone(),
        )
    });
    let mut got = BTreeMap::new();
    for sid in order {
        let need = &specs[sid];
        let mut parts: Vec<&String> = need.compat.iter().collect();
        parts.sort_by_key(|p| (flex.get(p.as_str()).copied().unwrap_or(0), (*p).clone()));
        let mut taken = 0;
        for part in parts {
            let held = pool.entry(part.clone()).or_insert(0);
            let take = (need.needed - taken).min(*held);
            *held -= take;
            taken += take;
        }
        got.insert(sid.clone(), taken);
    }
    got
}

/// The spec ids merged by maintenance visit: one component per card, each sorted.
fn components(spec_ids: &[String], links: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let mut parent: BTreeMap<String, String> =
        spec_ids.iter().map(|s| (s.clone(), s.clone())).collect();
    fn find(parent: &mut BTreeMap<String, String>, x: &str) -> String {
        let mut x = x.to_owned();
        while parent[&x] != x {
            let up = parent[&parent[&x]].clone();
            parent.insert(x.clone(), up.clone());
            x = up;
        }
        x
    }
    for group in links.values() {
        let members: Vec<&String> = group.iter().collect();
        if let Some((first, rest)) = members.split_first() {
            for other in rest {
                let (a, b) = (find(&mut parent, other), find(&mut parent, first));
                parent.insert(a, b);
            }
        }
    }
    let mut comps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for s in spec_ids {
        let root = find(&mut parent, s);
        comps.entry(root).or_default().push(s.clone());
    }
    comps
        .into_values()
        .map(|mut v| {
            v.sort();
            v
        })
        .collect()
}

/// The compiled-window event of one card. Only an install anchor at or before now counts (an install
/// still ahead inside the clock skew would push the start past the window), and the start is the
/// anchor plus the fewest whole `renotify_s` periods that land at or after `now + 60 s`: always
/// inside `[now + 60, now + 60 + renotify_s - 1]`, which the policy keeps inside the lookahead. The
/// urgency is the title's prefix, so an escalation is a new version; the status is `scheduled`.
fn event_for(card: &Raw, anchors: &[i64], now_ms: i64, policy: &Policy) -> Raw {
    let now_s = now_ms.div_euclid(1000);
    let anchor = anchors
        .iter()
        .copied()
        .filter(|a| *a <= now_s)
        .min()
        .unwrap_or(0);
    let renotify = policy.renotify_s;
    let k = (-(anchor - (now_s + WINDOW_SLACK_S)).div_euclid(renotify)).max(0);
    let lines = card.get("lines").and_then(Raw::as_list).unwrap_or_default();
    let assets = card
        .get("affected_assets")
        .and_then(Raw::as_list)
        .unwrap_or_default();
    let net: i64 = lines.iter().map(|l| int_of(l.get("net_quantity"))).sum();
    let title = format!(
        "{}: buy prep {} assets {} parts net {net}",
        text_of(card.get("urgency")),
        assets.len(),
        lines.len()
    );
    Raw::map(vec![
        (
            "event_id",
            card.get("card_id").cloned().unwrap_or(Raw::Null),
        ),
        ("title", Raw::text(&title)),
        ("venue", Raw::text(EVENT_VENUE)),
        ("city", Raw::text(EVENT_CITY)),
        ("start_epoch", Raw::Int(anchor + k * renotify)),
        ("status", Raw::text(EVENT_STATUS)),
    ])
}

/// One line of a card.
fn build_line(
    catalog: &[Raw],
    kind: &str,
    sid: &str,
    due: &[&Due<'_>],
    policy: &Policy,
    spares: i64,
) -> AssetResult<(Raw, usize)> {
    let (rows, claims) = line_candidates(catalog, kind, due)?;
    let good: Vec<&Row> = rows.iter().filter(|r| r.1 == "COMPATIBLE").collect();
    let count =
        |v: &str| i64::try_from(rows.iter().filter(|r| r.1 == v).count()).unwrap_or(i64::MAX);
    let needed: i64 = due.iter().map(|d| d.qty()).sum();
    let net = (needed - spares).max(0);
    let recommended = good.first().map_or(Raw::Null, |g| {
        Raw::map(vec![("part_id", Raw::text(&g.0)), ("proof", g.2.clone())])
    });
    let status = if net == 0 {
        "COVERED_BY_SPARES"
    } else if good.is_empty() {
        "NO_VERIFIED_PART"
    } else {
        "READY"
    };
    let mut assets: Vec<String> = due.iter().map(|d| d.id()).collect();
    assets.sort();
    let fallbacks: Vec<&str> = good
        .iter()
        .skip(1)
        .take(usize::try_from(policy.max_fallbacks).unwrap_or(0))
        .map(|g| g.0.as_str())
        .collect();
    let line = Raw::map(vec![
        ("spec_id", Raw::text(sid)),
        ("consumable_kind", Raw::text(kind)),
        ("assets", texts(&assets)),
        ("needed", Raw::Int(needed)),
        ("spares_verified", Raw::Int(spares)),
        ("net_quantity", Raw::Int(net)),
        ("status", Raw::text(status)),
        ("recommended", recommended),
        ("fallbacks", texts(&fallbacks)),
        (
            "rejected",
            Raw::map(vec![
                ("INCOMPATIBLE", Raw::Int(count("INCOMPATIBLE"))),
                ("INSUFFICIENT_SPEC", Raw::Int(count("INSUFFICIENT_SPEC"))),
            ]),
        ),
    ]);
    Ok((line, claims.len()))
}

/// One poll. Revocation (`revoked_ms <= now_ms`) and an unreachable registry are decided FIRST, with
/// zero probe calls, zero assessments and zero cards. Otherwise every asset is assessed from its live
/// readings and the age clock, due assets are batched by exact spec and by visit, and each batch is
/// ONE preview card (effect class `idempotent_informational`) with its compiled-window event:
/// `{"revoked", "refused", "n_evaluated", "probe_calls", "assessments", "cards", "events",
/// "needs_confirmation", "claim_texts_seen"}`. The result passes [`render_guard`].
///
/// # Errors
/// `NOW_INVALID`, `POLICY_INVALID`, `REVOCATION_INVALID`, the book's refusals, `CATALOG_INVALID`, and
/// `SCRUB_FINDING` should the rendered result carry a finding.
pub fn evaluate(
    book: &Raw,
    catalog: &Raw,
    probe: &dyn AssetProbe,
    poll: &Poll<'_>,
    hasher: &dyn AssetHasher,
) -> AssetResult<Raw> {
    let now_ms = check_ms(poll.now_ms, "NOW_INVALID")?;
    let default = default_policy();
    let policy = validate_policy(poll.policy.filter(|p| **p != Raw::Null).unwrap_or(&default))?;
    let revoked = match poll.revoked_ms {
        Raw::Null => None,
        r => Some(check_ms(r, "REVOCATION_INVALID")?),
    };
    let mut result = empty_result();
    if *poll.registry_reachable != Raw::Bool(true) {
        put(&mut result, "refused", Raw::text("registry_unreachable"));
        return Ok(Raw::map(result));
    }
    if revoked.is_some_and(|r| r <= now_ms) {
        put(&mut result, "revoked", Raw::Bool(true));
        return Ok(Raw::map(result));
    }
    verify_book(book, hasher)?;
    let catalog = catalog
        .as_list()
        .filter(|c| c.len() <= MAX_CATALOG)
        .ok_or(AssetError("CATALOG_INVALID"))?;
    let counted = Counted {
        inner: probe,
        calls: Cell::new(0),
    };
    let mut assets: Vec<&Raw> = book
        .get("assets")
        .and_then(Raw::as_list)
        .unwrap_or_default()
        .iter()
        .collect();
    assets.sort_by_key(|a| text_of(a.get("asset_id")));
    let mut all: Vec<Due<'_>> = Vec::new();
    for asset in assets {
        let id = text_of(asset.get("asset_id"));
        let current = current_install_ms(book, asset);
        let install =
            current.filter(|i| i128::from(*i) <= i128::from(now_ms) + i128::from(policy.skew_ms));
        let max_age = int_of(asset.get("telemetry_max_age_ms"));
        let readings: Vec<(String, Raw)> = asset
            .get("metrics")
            .and_then(Raw::as_list)
            .unwrap_or_default()
            .iter()
            .map(|m| {
                let m = text_of(Some(m));
                let r = probe_reading(&counted, &id, &m, now_ms, max_age, policy.skew_ms, install);
                (m, r)
            })
            .collect();
        let readings = Raw::Map(readings);
        let found = assess_asset(asset, current, &readings, now_ms, &policy);
        all.push(Due {
            asset,
            found,
            readings,
        });
    }
    let assessments: Vec<Raw> = all.iter().map(|d| d.found.clone()).collect();
    let mut confirm: Vec<String> = all
        .iter()
        .filter(|d| d.found.get("needs_confirmation") == Some(&Raw::Bool(true)))
        .map(Due::id)
        .collect();
    confirm.sort();
    let due: Vec<&Due<'_>> = all.iter().filter(|d| rank(&d.status()) > 0).collect();
    let mut groups: BTreeMap<String, Vec<&Due<'_>>> = BTreeMap::new();
    let mut links: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for d in &due {
        let kind = d.asset.get("consumable_kind").unwrap_or(&Raw::Null);
        let sid = spec_id(
            kind,
            d.asset.get("requirements").unwrap_or(&Raw::Null),
            hasher,
        )?;
        if let Some(visit) = d.asset.get("visit_group").and_then(Raw::as_text) {
            links.entry(visit).or_default().insert(sid.clone());
        }
        groups.entry(sid).or_default().push(d);
    }
    let mut specs: BTreeMap<String, SpecNeed> = BTreeMap::new();
    for (sid, members) in &groups {
        let kind = text_of(members[0].asset.get("consumable_kind"));
        specs.insert(
            sid.clone(),
            SpecNeed {
                compat: compatible_spares(book, &kind, members)?,
                kind,
                needed: members.iter().map(|d| d.qty()).sum(),
                urgency: members.iter().map(|d| rank(&d.status())).max().unwrap_or(0),
            },
        );
    }
    let shared = allocate_spares(book, &specs);
    let ids: Vec<String> = groups.keys().cloned().collect();
    let mut cards: Vec<(u8, String, Raw, Raw)> = Vec::new();
    let mut claims_total = 0usize;
    for comp in components(&ids, &links) {
        let mut lines = Vec::new();
        let mut affected = Vec::new();
        let mut visits = BTreeSet::new();
        let mut anchors = Vec::new();
        let mut urgency = 0u8;
        for sid in &comp {
            let members = &groups[sid];
            let kind = text_of(members[0].asset.get("consumable_kind"));
            let spares = shared.get(sid).copied().unwrap_or(0);
            let (line, claims) = build_line(catalog, &kind, sid, members, &policy, spares)?;
            lines.push(line);
            claims_total += claims;
            for d in members {
                let status = d.status();
                urgency = urgency.max(rank(&status));
                affected.push(Raw::map(vec![
                    ("asset_id", Raw::text(&d.id())),
                    ("urgency", Raw::text(&status.to_lowercase())),
                    (
                        "reasons",
                        d.found.get("reasons").cloned().unwrap_or(Raw::Null),
                    ),
                    (
                        "telemetry_state",
                        d.found.get("telemetry_state").cloned().unwrap_or(Raw::Null),
                    ),
                    ("quantity", Raw::Int(d.qty())),
                ]));
                if let Some(visit) = d.asset.get("visit_group").and_then(Raw::as_text) {
                    visits.insert(visit);
                }
                if let Some(at) = d.found.get("install_ms").and_then(Raw::as_int) {
                    anchors.push(at.div_euclid(1000));
                }
            }
        }
        lines.sort_by_key(|l| (text_of(l.get("consumable_kind")), text_of(l.get("spec_id"))));
        affected.sort_by_key(|a| text_of(a.get("asset_id")));
        let card_id = format!("bp-{}", sha12(&texts(&comp), hasher)?);
        let visits: Vec<String> = visits.into_iter().collect();
        let card = Raw::map(vec![
            ("schema", Raw::text(CARD_SCHEMA)),
            ("card_id", Raw::text(&card_id)),
            ("effect_class", Raw::text(EFFECT_CLASS)),
            ("urgency", Raw::text(urgency_name(urgency))),
            ("lines", Raw::List(lines)),
            ("affected_assets", Raw::List(affected)),
            ("visit_groups", texts(&visits)),
            ("notice", Raw::text(NOTICE)),
        ]);
        let event = event_for(&card, &anchors, now_ms, &policy);
        cards.push((urgency, card_id, card, event));
    }
    cards.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    put(
        &mut result,
        "n_evaluated",
        Raw::Int(i64::try_from(assessments.len()).unwrap_or(i64::MAX)),
    );
    put(&mut result, "probe_calls", Raw::Int(counted.calls.get()));
    put(&mut result, "assessments", Raw::List(assessments));
    put(
        &mut result,
        "cards",
        Raw::List(cards.iter().map(|c| c.2.clone()).collect()),
    );
    put(
        &mut result,
        "events",
        Raw::List(cards.iter().map(|c| c.3.clone()).collect()),
    );
    put(&mut result, "needs_confirmation", texts(&confirm));
    put(
        &mut result,
        "claim_texts_seen",
        Raw::Int(i64::try_from(claims_total).unwrap_or(i64::MAX)),
    );
    let result = Raw::map(result);
    render_guard(&result)?;
    Ok(result)
}
