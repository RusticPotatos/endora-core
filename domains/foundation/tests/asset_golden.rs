//! Slice 7g (work #322): the 352 certified scenarios of the #308 oracle (`APPROVE_SLICE7G_SPEC`),
//! replayed against the Rust port.
//!
//! Every call the oracle's scenario bank made into its public API (1008 calls, recorded with their
//! arguments, the probe calls they made and their answer or refusal) is replayed here and must give
//! the same answer, compared as JSON, and the same probe calls. A scenario's expectation was computed
//! by the bank from those answers alone, so it holds in Rust by construction. The 34 scenarios no call
//! covers (source scans, file hardening, the schema decision, the alignment facts) have native checks
//! in `asset_native.rs`; this file proves the split is exact.

mod asset_support;

use std::collections::{BTreeMap, BTreeSet};

use asset_support::{NATIVE_IDS, Replay, golden, matches};

#[test]
fn the_golden_file_holds_the_352_certified_scenarios_and_their_criteria() {
    let g = golden();
    assert_eq!(g.scenarios.len(), 352);
    let ids: BTreeSet<&str> = g.scenarios.iter().map(|s| s.0.as_str()).collect();
    assert_eq!(ids.len(), 352, "scenario ids are unique");
    let mut per: BTreeMap<String, i64> = BTreeMap::new();
    for (_, group, crit) in &g.scenarios {
        *per.entry(crit.clone()).or_default() += 1;
        assert!(["domain_a", "domain_b", "adversarial"].contains(&group.as_str()));
    }
    let certified: BTreeMap<String, i64> = [
        ("C1", 84),
        ("C2", 15),
        ("C3", 50),
        ("C4", 33),
        ("C5", 39),
        ("C6", 20),
        ("C7", 11),
        ("C8", 48),
        ("C9", 29),
        ("C10", 23),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), *v))
    .collect();
    assert_eq!(per, certified);
    assert_eq!(g.criteria, certified);
    assert_eq!(g.calls.len(), 1008);
}

#[test]
fn every_scenario_is_replayed_or_checked_natively_and_never_both_missing() {
    let g = golden();
    let traced: BTreeSet<&str> = g.calls.iter().filter_map(|c| c.sid.as_deref()).collect();
    let native: BTreeSet<&str> = NATIVE_IDS.iter().copied().collect();
    let all: BTreeSet<&str> = g.scenarios.iter().map(|s| s.0.as_str()).collect();
    let uncovered: Vec<&&str> = all
        .iter()
        .filter(|id| !traced.contains(*id) && !native.contains(*id))
        .collect();
    assert!(uncovered.is_empty(), "no check for {uncovered:?}");
    assert!(
        native.iter().all(|id| all.contains(id)),
        "a native id is not certified"
    );
    // `i:file_hardening` is both: its book bytes are replayed and its file probe is native.
    let both: Vec<&&str> = native.iter().filter(|id| traced.contains(*id)).collect();
    assert_eq!(both, [&"i:file_hardening"]);
    assert_eq!(traced.len() + native.len() - both.len(), 352);
}

#[test]
fn every_recorded_oracle_call_gives_the_same_answer_and_probe_calls_in_rust() {
    let g = golden();
    let mut replay = Replay::default();
    let mut failures: Vec<String> = Vec::new();
    let mut per_fn: BTreeMap<String, usize> = BTreeMap::new();
    for (i, c) in g.calls.iter().enumerate() {
        let got = replay.run(c);
        *per_fn.entry(c.fun.clone()).or_default() += 1;
        let sid = c.sid.as_deref().unwrap_or("(bank setup)");
        if !matches(c, &got) {
            failures.push(format!(
                "call {i} {} in {sid}: got {got:?}, want out={:?} raised={:?}",
                c.fun, c.out, c.raised
            ));
            continue;
        }
        let probes = replay.probe_calls(c);
        if probes != c.probe_calls {
            failures.push(format!(
                "call {i} {} in {sid}: probe calls {probes:?}, want {:?}",
                c.fun, c.probe_calls
            ));
        }
    }
    let shown: Vec<String> = failures
        .iter()
        .take(12)
        .map(|f| f.chars().take(1200).collect())
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} calls differ:\n{}",
        failures.len(),
        g.calls.len(),
        shown.join("\n")
    );
    assert_eq!(per_fn.values().sum::<usize>(), 1008);
    assert_eq!(per_fn.get("verify_candidate"), Some(&199));
    assert_eq!(per_fn.get("evaluate"), Some(&108));
    assert_eq!(per_fn.get("AssetSource.fetch"), Some(&129));
}
