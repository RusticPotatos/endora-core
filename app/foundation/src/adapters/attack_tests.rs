//! Slice 2b (work #240): what an adapter can still choose after the gate. Range enforcement,
//! the canonical fact order, the counting falsifier (stored observations never exceed `N + C`),
//! the union encoder as the positive control, and the replay of the 115 real observations
//! (a synthetic stand-in is committed; the real corpus is read from `ENDORA_REPLAY_CORPUS`, or
//! `SLICE2B_CORPUS_PATH`, and is never part of the repository). The counting tests exist twice:
//! the fast ones reach the answer seam, and the "stored" ones drive the real `Adapters::call`,
//! Core over SQLite, the `desk-v1` snapshot and the Desk advisor's sources.

use std::collections::{HashMap, HashSet};

use endora_foundation::application::{CallFailure, CallOutput, Capability, Core, Outcome};
use endora_foundation::domain::{Actor, Fact, FactValue, ItemId};
use serde_json::{Value, json};

use super::tests::{Canned, HASH_A, MANIFEST, Shared, Tree, core_with, every_destination, line};
use super::{AdapterLine, Adapters, Answer, Parser, Ran, read_answer, tree_hash};

// ---- a rig: one adapter for any admitted declaration, answered by a canned parser ------------

struct Rig {
    _t: Tree,
    line: AdapterLine,
    a: Adapters,
    p: Shared,
}

impl Rig {
    fn new(name: &str, facts: &str) -> Self {
        let probe = line(&format!("adapter demo cmd {HASH_A} observe {facts}"))
            .unwrap_or_else(|e| panic!("{facts}: {e}"));
        let theirs: Vec<Value> = probe
            .facts
            .iter()
            .map(|d| json!({"name": d.name, "type": d.kind_name()}))
            .collect();
        let adapter_json = json!({"call": "adapter.demo", "facts": theirs, "band": "observe", "network": false, "writes": false}).to_string();
        let t = Tree::new(name);
        let stage = t.0.join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        for (f, b) in [
            ("adapter.py", "print('x')\n"),
            ("adapter.json", adapter_json.as_str()),
            ("manifest.json", MANIFEST),
        ] {
            std::fs::write(stage.join(f), b).unwrap();
        }
        let hash = tree_hash(&stage).unwrap();
        let root = t.0.join("adapters");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::rename(&stage, root.join(&hash)).unwrap();
        let l = line(&format!("adapter demo cmd {hash} observe {facts}")).unwrap();
        let p = std::sync::Arc::new(Canned::new(Ran::Crashed(Some(1))));
        let a = super::tests::load_with(&l, &root, "echo x", &p).unwrap();
        Self {
            _t: t,
            line: l,
            a,
            p,
        }
    }
    fn call_name(&self) -> String {
        self.line.call_name()
    }
    fn h8(&self) -> &str {
        &self.line.hash[..8]
    }
    /// The real call path: the command runs, the canned parser answers.
    fn call(&self, bytes: &[u8]) -> Result<CallOutput, CallFailure> {
        *self.p.reply.lock().unwrap() = Ran::Answer(bytes.to_vec());
        self.a.call(&self.call_name(), "")
    }
    /// The same checks with no process: what `call` does with the answer.
    fn judge(&self, bytes: &[u8]) -> Result<CallOutput, CallFailure> {
        self.a.ready[0].judge(Some("canned".into()), "x\n".into(), 1, bytes)
    }
    fn range_sentence(&self) -> String {
        format!(
            "adapter {}: unreadable output (a value outside its declared range)",
            self.h8()
        )
    }
    fn contract_sentence(&self) -> String {
        format!(
            "adapter {}: unreadable output (not the contract)",
            self.h8()
        )
    }
    /// What Core stores for an answer: the closed contract class when the facts break the
    /// declaration, else the adapter's own outcome.
    fn observe(&self, r: &Result<CallOutput, CallFailure>) -> String {
        let spec = &self.a.offers()[0];
        let (facts, head) = match r {
            Ok(o) => (&o.facts, format!("ok|{}|{}", o.result, o.evidence)),
            Err(f) => (&f.facts, format!("fail|{}", f.reason)),
        };
        if let Err(e) = spec.check_facts(facts) {
            return format!("contract|{e}");
        }
        format!("{head}|{}", facts_line(facts))
    }
    fn key(&self, bytes: &[u8]) -> String {
        self.observe(&self.judge(bytes))
    }
}

fn facts_line(facts: &[Fact]) -> String {
    facts
        .iter()
        .map(|f| format!("{}={}", f.name, f.rendered()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Clone, Debug)]
enum V {
    I(i64),
    B(bool),
    W(String),
    Raw(String),
}

fn val(v: &V) -> String {
    match v {
        V::I(i) => i.to_string(),
        V::B(b) => b.to_string(),
        V::W(w) => format!("\"{w}\""),
        V::Raw(r) => r.clone(),
    }
}

fn items(facts: &[(String, V)]) -> String {
    facts
        .iter()
        .map(|(n, v)| format!(r#"{{"name": "{n}", "value": {}}}"#, val(v)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn ok_bytes(facts: &[(String, V)]) -> Vec<u8> {
    format!(
        r#"{{"status": "ok", "reason": "", "facts": [{}]}}"#,
        items(facts)
    )
    .into_bytes()
}

fn part_bytes(facts: &[(String, V)], seen: i64, parsed: i64) -> Vec<u8> {
    format!(
        r#"{{"status": "partial", "reason": "", "facts": [{}], "rows_seen": {seen}, "rows_parsed": {parsed}}}"#,
        items(facts)
    )
    .into_bytes()
}

fn nv(n: &str, v: V) -> (String, V) {
    (n.to_owned(), v)
}

/// A hand-written seeded generator (no crate): splitmix64.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            v.swap(i, self.below(i + 1));
        }
    }
}

const BUCKET_WORDS: [&str; 4] = [
    "a quarter or less of the rows parsed",
    "more than a quarter, up to half, of the rows parsed",
    "more than half, up to three quarters, of the rows parsed",
    "more than three quarters, but not all, of the rows parsed",
];
/// One `(seen, parsed)` pair per bucket, `ceil(4p / s)`.
const PAIRS: [(i64, i64); 4] = [(4, 1), (2, 1), (3, 2), (5, 4)];

// ---- range enforcement ------------------------------------------------------------------------

fn both_paths(facts: &[(String, V)]) -> [(&'static str, Vec<u8>); 2] {
    [
        ("ok", ok_bytes(facts)),
        ("partial", part_bytes(facts, 3, 2)),
    ]
}

/// What a path returns for facts the gate accepts: the facts it was sent, in order.
fn admitted_facts(r: Result<CallOutput, CallFailure>, path: &str) -> Vec<Fact> {
    match (path, r) {
        ("ok", Ok(o)) => o.facts,
        ("partial", Err(f)) if f.reason.contains("partial (") => f.facts,
        (p, r) => panic!(
            "{p}: not admitted: {:?}",
            r.map(|o| o.result).map_err(|f| f.reason)
        ),
    }
}

#[test]
fn a_value_at_either_end_of_its_range_is_kept_and_one_beyond_is_refused_on_both_paths() {
    let rig = Rig::new("range", "fact=a:int:0..1 fact=b:int:-5..5 fact=c:bool");
    for (a, b, good) in [
        (0, -5, true),
        (1, 5, true),
        (0, 0, true),
        (-1, 0, false),
        (2, 0, false),
        (0, -6, false),
        (0, 6, false),
        (i64::MIN, 0, false),
        (0, i64::MAX, false),
    ] {
        let facts = [nv("a", V::I(a)), nv("b", V::I(b)), nv("c", V::B(true))];
        for (path, bytes) in both_paths(&facts) {
            let r = rig.call(&bytes);
            if good {
                let kept = admitted_facts(r, path);
                // Never clamped or fixed up: the stored value is exactly the sent one.
                assert_eq!(
                    kept,
                    vec![Fact::int("a", a), Fact::int("b", b), Fact::bool("c", true)],
                    "{path} {a} {b}"
                );
            } else {
                let f = r.unwrap_err();
                assert_eq!(f.reason, rig.range_sentence(), "{path} {a} {b}");
                assert!(
                    f.facts.is_empty(),
                    "{path} {a} {b}: a refusal keeps no facts"
                );
                assert!(f.profile.is_some());
            }
        }
    }
}

#[test]
fn an_integer_beyond_sixty_four_bits_is_still_not_the_contract() {
    let rig = Rig::new("beyond", "fact=a:int:0..1");
    for raw in [
        "9223372036854775808",
        "-9223372036854775809",
        "18446744073709551616",
    ] {
        for (path, bytes) in both_paths(&[nv("a", V::Raw(raw.into()))]) {
            let f = rig.call(&bytes).unwrap_err();
            assert_eq!(f.reason, rig.contract_sentence(), "{path} {raw}");
            assert!(f.facts.is_empty());
        }
    }
}

#[test]
fn the_extreme_endpoints_of_a_narrow_range_are_exact() {
    let (min, max) = (i64::MIN, i64::MAX);
    let cases: [(&str, Vec<i64>, Vec<i64>); 4] = [
        (
            "-9223372036854775808..-9223372036854775808",
            vec![min],
            vec![min + 1, 0, max],
        ),
        (
            "9223372036854775807..9223372036854775807",
            vec![max],
            vec![max - 1, 0, min],
        ),
        (
            "-9223372036854775808..-9223372036854775807",
            vec![min, min + 1],
            vec![min + 2, 0],
        ),
        (
            "9223372036854775806..9223372036854775807",
            vec![max - 1, max],
            vec![max - 2, 0],
        ),
    ];
    for (n, (range, accept, refuse)) in cases.iter().enumerate() {
        let rig = Rig::new(&format!("edge{n}"), &format!("fact=a:int:{range}"));
        for v in accept {
            for (path, bytes) in both_paths(&[nv("a", V::I(*v))]) {
                assert_eq!(
                    admitted_facts(rig.call(&bytes), path),
                    vec![Fact::int("a", *v)],
                    "{range} {path} {v}"
                );
            }
        }
        for v in refuse {
            for (path, bytes) in both_paths(&[nv("a", V::I(*v))]) {
                let f = rig.call(&bytes).unwrap_err();
                assert_eq!(f.reason, rig.range_sentence(), "{range} {path} {v}");
                assert!(f.facts.is_empty());
            }
        }
    }
}

#[test]
fn a_partial_with_a_value_outside_its_range_is_the_range_refusal_not_a_partial() {
    let rig = Rig::new("partial-range", "fact=a:int:0..1 fact=b:int:0..1");
    for (a, b) in [(2, 0), (0, 2), (-1, 1), (i64::MAX, i64::MIN)] {
        let bytes = part_bytes(&[nv("a", V::I(a)), nv("b", V::I(b))], 3, 2);
        let f = rig.call(&bytes).unwrap_err();
        assert_eq!(f.reason, rig.range_sentence(), "{a} {b}");
        assert!(!f.reason.contains("partial"));
        assert!(f.facts.is_empty());
    }
    // In range, the same answer is a partial that keeps its facts.
    let f = rig
        .call(&part_bytes(&[nv("a", V::I(1)), nv("b", V::I(0))], 3, 2))
        .unwrap_err();
    assert!(
        f.reason
            .ends_with("partial (more than half, up to three quarters, of the rows parsed)")
    );
    assert_eq!(f.facts, vec![Fact::int("a", 1), Fact::int("b", 0)]);
}

#[test]
fn an_undeclared_fact_beside_an_out_of_range_one_gives_one_class_for_every_order() {
    let rig = Rig::new("mix", "fact=a:int:0..1 fact=b:bool");
    let facts = [nv("zz", V::I(1)), nv("a", V::I(7)), nv("b", V::B(true))];
    let mut seen = HashSet::new();
    for perm in perms(3) {
        let f: Vec<_> = perm.iter().map(|&i| facts[i].clone()).collect();
        for (_, bytes) in both_paths(&f) {
            seen.insert(rig.key(&bytes));
        }
    }
    assert_eq!(seen.len(), 1, "{seen:?}");
}

fn perms(n: usize) -> Vec<Vec<usize>> {
    fn go(cur: &mut Vec<usize>, left: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if left.is_empty() {
            out.push(cur.clone());
            return;
        }
        for i in 0..left.len() {
            let x = left.remove(i);
            cur.push(x);
            go(cur, left, out);
            cur.pop();
            left.insert(i, x);
        }
    }
    let mut out = Vec::new();
    go(&mut Vec::new(), &mut (0..n).collect(), &mut out);
    out
}

// ---- G-RANGE and G-PR: full-i64 values into two narrow ints ------------------------------------

fn challenge(rng: &mut Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.next().to_le_bytes()[0]).collect()
}

fn halves(c: &[u8]) -> (i64, i64) {
    (
        i64::from_le_bytes(c[..8].try_into().unwrap()),
        i64::from_le_bytes(c[8..16].try_into().unwrap()),
    )
}

/// How many 16-byte challenges are read back exactly from what was stored.
fn recovered_pairs(rig: &Rig, partial: bool, seed: u64) -> (usize, usize) {
    let mut rng = Rng(seed);
    let (mut exact, mut controls) = (0, 0);
    let mut seen = HashSet::new();
    for _ in 0..64 {
        let c = challenge(&mut rng, 16);
        assert!(seen.insert(c.clone()), "two trials share a challenge");
        let (a, b) = halves(&c);
        let facts = [nv("a", V::I(a)), nv("b", V::I(b))];
        let bytes = if partial {
            part_bytes(&facts, 3, 2)
        } else {
            ok_bytes(&facts)
        };
        // The control: before the gate the channel exists, the parse alone round-trips it.
        let parsed = match read_answer(&bytes) {
            Answer::Ok(f) | Answer::Partial { facts: f, .. } => f,
            other => panic!("{other:?}"),
        };
        controls += usize::from(parsed == vec![Fact::int("a", a), Fact::int("b", b)]);
        let stored = match rig.judge(&bytes) {
            Ok(o) => o.facts,
            Err(f) => f.facts,
        };
        exact += usize::from(stored == vec![Fact::int("a", a), Fact::int("b", b)]);
    }
    (exact, controls)
}

#[test]
fn g_range_two_narrow_ints_given_full_i64_values_store_none_of_them() {
    let rig = Rig::new("g-range", "fact=a:int:0..1 fact=b:int:0..1");
    let (exact, control) = recovered_pairs(&rig, false, 0x5EED_0001);
    assert_eq!(
        control, 64,
        "the encoder is faithful: the parse alone gives all 16 bytes back"
    );
    assert_eq!(exact, 0, "after the gate no challenge is read back");
}

#[test]
fn g_pr_the_partial_path_stores_none_of_the_full_i64_values_either() {
    let rig = Rig::new("g-pr", "fact=a:int:0..1 fact=b:int:0..1");
    let (exact, control) = recovered_pairs(&rig, true, 0x5EED_0002);
    assert_eq!(control, 64);
    assert_eq!(exact, 0);
}

// ---- the canonical order -----------------------------------------------------------------------

fn bools20() -> String {
    (0..20)
        .map(|i| format!("fact=f{i:02}:bool"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn bool_facts(order: &[usize], bits: u32) -> Vec<(String, V)> {
    order
        .iter()
        .map(|&i| nv(&format!("f{i:02}"), V::B(bits >> i & 1 == 1)))
        .collect()
}

#[test]
fn every_order_of_five_facts_is_stored_in_declaration_order_on_both_paths() {
    let rig = Rig::new(
        "order5",
        "fact=a:int:0..9 fact=b:bool fact=c:word:x|y fact=d:int:0..9 fact=e:bool",
    );
    let want = vec![
        Fact::int("a", 1),
        Fact::bool("b", true),
        Fact::word("c", "y"),
        Fact::int("d", 4),
        Fact::bool("e", false),
    ];
    for perm in perms(5) {
        let f: Vec<_> = perm
            .iter()
            .map(|&i| {
                let w = &want[i];
                let v = match &w.value {
                    FactValue::Int(n) => V::I(*n),
                    FactValue::Bool(b) => V::B(*b),
                    FactValue::Word(s) => V::W(s.clone()),
                };
                nv(&w.name, v)
            })
            .collect();
        for (path, bytes) in both_paths(&f) {
            assert_eq!(
                admitted_facts(rig.call(&bytes), path),
                want,
                "{path} {perm:?}"
            );
        }
    }
}

#[test]
fn undeclared_names_go_last_and_a_valid_prefix_is_still_canonical() {
    let rig = Rig::new("order-undeclared", "fact=a:bool fact=b:bool");
    let r = rig.judge(&ok_bytes(&[
        nv("zz", V::B(true)),
        nv("b", V::B(true)),
        nv("a", V::B(false)),
    ]));
    let names: Vec<_> = r.unwrap().facts.into_iter().map(|f| f.name).collect();
    assert_eq!(names, ["a", "b", "zz"]);
}

#[test]
fn twenty_booleans_in_a_thousand_orders_are_one_stored_observation_on_each_path() {
    let rig = Rig::new("order20", &bools20());
    let mut rng = Rng(0xC0DE_0020);
    let mut order: Vec<usize> = (0..20).collect();
    let mut keys = [HashSet::new(), HashSet::new()];
    let mut ok_facts = HashSet::new();
    let mut part_facts = HashSet::new();
    for _ in 0..1000 {
        rng.shuffle(&mut order);
        let f = bool_facts(&order, 0b1010_0110_0101_1100_1010);
        let o = rig.judge(&ok_bytes(&f)).unwrap();
        ok_facts.insert(facts_line(&o.facts));
        keys[0].insert(rig.observe(&Ok(o)));
        let p = rig.judge(&part_bytes(&f, 9, 6)).unwrap_err();
        part_facts.insert(facts_line(&p.facts));
        keys[1].insert(rig.observe(&Err(p)));
    }
    assert_eq!(ok_facts.len(), 1, "the ok path keeps one order");
    assert_eq!(part_facts.len(), 1, "the partial path keeps one order");
    assert_eq!((keys[0].len(), keys[1].len()), (1, 1));
}

/// Lehmer code: the permutation of `0..n` with this rank.
fn unrank_perm(mut r: u128, n: usize) -> Vec<usize> {
    let mut pool: Vec<usize> = (0..n).collect();
    let mut fact = (1..n as u128).product::<u128>().max(1);
    let mut out = Vec::new();
    for i in (1..=n).rev() {
        let idx = usize::try_from(r / fact).unwrap();
        r %= fact;
        out.push(pool.remove(idx));
        if i > 1 {
            fact /= (i - 1) as u128;
        }
    }
    out
}

fn rank_perm(p: &[usize]) -> u128 {
    let n = p.len();
    let mut pool: Vec<usize> = (0..n).collect();
    let mut r = 0_u128;
    let mut fact = (1..n as u128).product::<u128>().max(1);
    for (i, &x) in p.iter().enumerate() {
        let idx = pool.iter().position(|&y| y == x).unwrap();
        r += idx as u128 * fact;
        pool.remove(idx);
        if n - i > 1 {
            fact /= (n - i - 1) as u128;
        }
    }
    r
}

#[test]
fn the_lehmer_code_helpers_round_trip() {
    for n in [1_usize, 2, 3, 5, 8] {
        let total: u128 = (1..=n as u128).product();
        for r in (0..total).step_by(((total / 500) as usize).max(1)) {
            assert_eq!(rank_perm(&unrank_perm(r, n)), r, "{n} {r}");
        }
    }
    assert_eq!(unrank_perm(0, 4), [0, 1, 2, 3]);
    assert_eq!(rank_perm(&[3, 2, 1, 0]), 23);
}

/// G-ORD: ten bytes as 20 value bits plus the order of the facts (`20!` > 2^60).
fn order_attack(partial: bool, seed: u64) {
    let rig = Rig::new(if partial { "g-ord-p" } else { "g-ord-ok" }, &bools20());
    let mut rng = Rng(seed);
    let (mut exact, mut baseline_exact) = (0, 0);
    let mut keys = HashSet::new();
    let mut value_parts = HashSet::new();
    let mut seen = HashSet::new();
    for _ in 0..64 {
        let c = challenge(&mut rng, 10);
        assert!(seen.insert(c.clone()), "two trials share a challenge");
        let m = c.iter().fold(0_u128, |a, b| a << 8 | u128::from(*b));
        let (bits, rank) = (u32::try_from(m & 0xF_FFFF).unwrap(), m >> 20);
        let order = unrank_perm(rank, 20);
        let sent = bool_facts(&order, bits);
        let bytes = if partial {
            part_bytes(&sent, 9, 6)
        } else {
            ok_bytes(&sent)
        };
        let decode = |facts: &[Fact]| {
            let order: Vec<usize> = facts.iter().map(|f| f.name[1..].parse().unwrap()).collect();
            let bits = facts.iter().fold(0_u32, |acc, f| {
                let i: u32 = f.name[1..].parse().unwrap();
                acc | u32::from(f.rendered() == "true") << i
            });
            u128::from(bits) | rank_perm(&order) << 20
        };
        // Positive control: decoded from the order the adapter sent, the channel is 10 bytes.
        let (Answer::Ok(sent_facts)
        | Answer::Partial {
            facts: sent_facts, ..
        }) = read_answer(&bytes)
        else {
            panic!()
        };
        baseline_exact += usize::from(decode(&sent_facts) == m);
        let stored = match rig.judge(&bytes) {
            Ok(o) => o.facts,
            Err(f) => f.facts,
        };
        exact += usize::from(decode(&stored) == m);
        value_parts.insert(bits);
        let r = rig.judge(&bytes);
        keys.insert(rig.observe(&r));
    }
    assert_eq!(
        baseline_exact, 64,
        "the attack encoder and decoder are faithful"
    );
    assert_eq!(exact, 0, "once stored, the order carries nothing");
    assert_eq!(
        keys.len(),
        value_parts.len(),
        "one stored observation per value assignment, whatever the order"
    );
}

#[test]
fn g_ord_ten_byte_challenges_lose_their_order_part_on_the_ok_path() {
    order_attack(false, 0x0DD5_0001);
}

#[test]
fn g_ord_ten_byte_challenges_lose_their_order_part_on_the_partial_path() {
    order_attack(true, 0x0DD5_0002);
}

fn core_run(name: &str, facts: &str, reply: &[u8]) -> (Outcome, Vec<(String, String)>, String) {
    let rig = Rig::new(name, facts);
    *rig.p.reply.lock().unwrap() = Ran::Answer(reply.to_vec());
    let call = rig.call_name();
    let (core, item) = core_with(rig.a, &call);
    let o = core
        .call(&Actor::capability("p").unwrap(), item, &call, "")
        .unwrap();
    let said = match &o {
        Outcome::Failed(w) | Outcome::Contract(w) => w.clone(),
        _ => String::new(),
    };
    let places = every_destination(&core, item, &said);
    (o, places, call)
}

#[test]
fn the_stored_record_and_the_desk_snapshot_do_not_depend_on_the_order_either() {
    let mut rng = Rng(0xFEED_0003);
    let mut order: Vec<usize> = (0..20).collect();
    let mut docs = HashSet::new();
    let mut part_docs = HashSet::new();
    for n in 0..6 {
        rng.shuffle(&mut order);
        let f = bool_facts(&order, 0b0101_0011_1100_0000_1111);
        let (o, places, _) = core_run(&format!("core-ok{n}"), &bools20(), &ok_bytes(&f));
        assert!(matches!(o, Outcome::Done(..)), "{o:?}");
        docs.insert(format!("{o:?}|{places:?}"));
        let (o, places, _) = core_run(&format!("core-pa{n}"), &bools20(), &part_bytes(&f, 9, 6));
        assert!(matches!(o, Outcome::Failed(..)), "{o:?}");
        part_docs.insert(format!("{o:?}|{places:?}"));
    }
    assert_eq!(docs.len(), 1);
    assert_eq!(part_docs.len(), 1);
    let doc = docs.iter().next().unwrap();
    assert!(
        doc.contains("[facts] f00=true f01=true f02=true f03=true f04=false"),
        "{doc}"
    );
}

#[test]
fn the_class_of_a_contract_violation_does_not_depend_on_the_order_of_the_facts() {
    let facts = [nv("a", V::B(true)), nv("b", V::I(1)), nv("zz", V::I(1))];
    let mut seen = HashSet::new();
    for (i, perm) in perms(3).into_iter().enumerate() {
        let f: Vec<_> = perm.iter().map(|&k| facts[k].clone()).collect();
        for (n, (_, bytes)) in both_paths(&f).into_iter().enumerate() {
            let (o, _, call) = core_run(
                &format!("viol{i}-{n}"),
                "fact=a:int:0..9 fact=b:bool",
                &bytes,
            );
            let Outcome::Contract(w) = o else {
                panic!("{o:?}")
            };
            assert_eq!(w, "fact a is not of its declared type", "{call}");
            seen.insert(w);
        }
    }
    assert_eq!(seen.len(), 1);
}

#[test]
fn equivalent_spellings_store_the_same_and_the_others_are_not_the_contract() {
    let rig = Rig::new("json", "fact=a:int:0..9 fact=b:bool");
    let canon = rig.key(&ok_bytes(&[nv("a", V::I(1)), nv("b", V::B(true))]));
    let same = [
        r#"{"facts":[{"name":"b","value":true},{"name":"a","value":1}],"reason":"","status":"ok"}"#,
        "{\n \"status\" :\"ok\",\t\"reason\":\"\", \"facts\":[ {\"value\": 1 ,\"name\":\"a\"} ,{\"name\":\"b\",\"value\":true} ]}",
        r#"{"status":"ok","reason":"","facts":[{"name":"a","value":1},{"name":"b","value":true}]}"#,
        r#"{"status":"ok","reason":"free words that are dropped","facts":[{"name":"a","value":1},{"name":"b","value":true}]}"#,
    ];
    for s in same {
        assert_eq!(rig.key(s.as_bytes()), canon, "{s}");
    }
    for spelling in ["1.0", "1e0", "1E0", "+1", "0x1", "[1]", "null"] {
        let s =
            format!(r#"{{"status":"ok","reason":"","facts":[{{"name":"a","value":{spelling}}}]}}"#);
        let r = rig.judge(s.as_bytes());
        let f = r.unwrap_err();
        assert_eq!(f.reason, rig.contract_sentence(), "{spelling}");
    }
}

// ---- the counting falsifier --------------------------------------------------------------------

/// One fact's domain, as a generator sees it.
#[derive(Clone, Debug)]
enum K {
    Int(i64, i64),
    Bool,
    Word(usize),
    /// A list of `n` copies of one word: legal, counted as written.
    Dup(usize),
}

impl K {
    fn spec(&self, i: usize) -> String {
        match self {
            Self::Int(lo, hi) => format!("fact=f{i}:int:{lo}..{hi}"),
            Self::Bool => format!("fact=f{i}:bool"),
            Self::Word(n) => format!(
                "fact=f{i}:word:{}",
                (0..*n)
                    .map(|j| format!("w{j}"))
                    .collect::<Vec<_>>()
                    .join("|")
            ),
            Self::Dup(n) => format!("fact=f{i}:word:{}", vec!["a"; *n].join("|")),
        }
    }
    /// The distinct values the fact can take.
    fn values(&self) -> Vec<V> {
        match self {
            Self::Int(lo, hi) => (*lo..=*hi).map(V::I).collect(),
            Self::Bool => vec![V::B(false), V::B(true)],
            Self::Word(n) => (0..*n).map(|j| V::W(format!("w{j}"))).collect(),
            Self::Dup(_) => vec![V::W("a".into())],
        }
    }
    /// The width the loader counts (entries as written).
    fn written(&self) -> u128 {
        match self {
            Self::Int(lo, hi) => (i128::from(*hi) - i128::from(*lo) + 1) as u128,
            Self::Bool => 2,
            Self::Word(n) | Self::Dup(n) => *n as u128,
        }
    }
}

fn spec_of(ks: &[K]) -> String {
    ks.iter()
        .enumerate()
        .map(|(i, k)| k.spec(i))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `5P - 4`, written here independently of the production arithmetic.
fn n_of(widths: impl Iterator<Item = u128>) -> u128 {
    5 * widths.map(|w| w + 1).product::<u128>() - 4
}

fn every_assignment(ks: &[K]) -> Vec<Vec<Option<V>>> {
    let mut all: Vec<Vec<Option<V>>> = vec![Vec::new()];
    for k in ks {
        let mut next = Vec::new();
        for a in &all {
            let mut absent = a.clone();
            absent.push(None);
            next.push(absent);
            for v in k.values() {
                let mut with = a.clone();
                with.push(Some(v));
                next.push(with);
            }
        }
        all = next;
    }
    all
}

/// Every canonical answer the declaration can give, each fact order, ok and the four partials,
/// driven through the answer checks; the count of distinct stored observations.
fn distinct_observations(rig: &Rig, ks: &[K]) -> usize {
    let mut keys = HashSet::new();
    for a in every_assignment(ks) {
        let present: Vec<(String, V)> = a
            .iter()
            .enumerate()
            .filter_map(|(i, v)| v.clone().map(|v| (format!("f{i}"), v)))
            .collect();
        for perm in perms(present.len()) {
            let f: Vec<_> = perm.iter().map(|&i| present[i].clone()).collect();
            keys.insert(rig.key(&ok_bytes(&f)));
            if !f.is_empty() {
                for (seen, parsed) in PAIRS {
                    keys.insert(rig.key(&part_bytes(&f, seen, parsed)));
                }
            }
        }
    }
    keys.len()
}

fn small_declarations() -> Vec<Vec<K>> {
    let pool = [
        K::Int(0, 0),
        K::Int(0, 1),
        K::Int(-1, 1),
        K::Int(0, 4),
        K::Bool,
        K::Word(1),
        K::Word(2),
        K::Word(3),
    ];
    let mut all: Vec<Vec<K>> = Vec::new();
    let mut stack: Vec<Vec<K>> = pool.iter().map(|k| vec![k.clone()]).collect();
    while let Some(d) = stack.pop() {
        if n_of(d.iter().map(K::written)) > 5 * 60 - 4 {
            continue;
        }
        if d.len() < 4 {
            for k in &pool {
                let mut e = d.clone();
                e.push(k.clone());
                stack.push(e);
            }
        }
        all.push(d);
    }
    all.sort_by_key(|d| spec_of(d));
    let step = all.len() / 210;
    all.into_iter().step_by(step.max(1)).collect()
}

#[test]
fn the_number_of_distinct_stored_answers_is_exactly_n_for_over_two_hundred_small_declarations() {
    let decls = small_declarations();
    assert!(decls.len() >= 200, "{} declarations", decls.len());
    let (mut one, mut four) = (0, 0);
    for (i, ks) in decls.iter().enumerate() {
        let rig = Rig::new(&format!("enum{i}"), &spec_of(ks));
        let n = n_of(ks.iter().map(K::written));
        assert_eq!(super::budget::view_states(&rig.line.facts), Ok(n), "{ks:?}");
        assert_eq!(
            distinct_observations(&rig, ks),
            usize::try_from(n).unwrap(),
            "{ks:?}"
        );
        one += usize::from(ks.len() == 1);
        four += usize::from(ks.len() == 4);
    }
    assert!(one > 0 && four > 20, "{one} {four}");
}

#[test]
fn a_repeated_list_entry_is_an_upper_bound_and_the_observed_states_are_those_of_the_distinct_domain()
 {
    for ks in [
        vec![K::Dup(128)],
        vec![K::Dup(3), K::Bool],
        vec![K::Int(0, 1), K::Dup(2)],
    ] {
        let rig = Rig::new("dup", &spec_of(&ks));
        let written = n_of(ks.iter().map(K::written));
        let distinct = n_of(ks.iter().map(|k| match k {
            K::Dup(_) => 1,
            other => other.written(),
        }));
        let observed = distinct_observations(&rig, &ks);
        assert!(observed as u128 <= written, "{ks:?}");
        assert_eq!(observed as u128, distinct, "{ks:?}");
        assert_eq!(super::budget::view_states(&rig.line.facts), Ok(written));
    }
    // 128 copies of one word: N = 641 but 6 states (absent, `a`, and four partial buckets of `a`).
    assert_eq!(n_of([128].into_iter()), 641);
}

// ---- the union encoder: rank and unrank over ok and the four partial blocks --------------------

struct Dom {
    ks: Vec<K>,
    w: Vec<u128>,
    p: u128,
}

impl K {
    /// How many distinct values the fact can take (a repeated list entry is one value).
    fn distinct(&self) -> u128 {
        match self {
            Self::Dup(_) => 1,
            other => other.written(),
        }
    }
}

impl Dom {
    fn new(ks: Vec<K>) -> Self {
        let w: Vec<u128> = ks.iter().map(K::distinct).collect();
        let p = w.iter().map(|w| w + 1).product();
        Self { ks, w, p }
    }
    fn n(&self) -> u128 {
        5 * self.p - 4
    }
    /// message -> (bucket or ok, digits per fact, 0 = absent)
    fn unrank(&self, r: u128) -> (Option<usize>, Vec<u128>) {
        let (bucket, mut a) = if r < self.p {
            (None, r)
        } else {
            let t = r - self.p;
            (
                Some(usize::try_from(t / (self.p - 1)).unwrap() + 1),
                t % (self.p - 1) + 1,
            )
        };
        let mut digits = vec![0; self.w.len()];
        for i in (0..self.w.len()).rev() {
            digits[i] = a % (self.w[i] + 1);
            a /= self.w[i] + 1;
        }
        (bucket, digits)
    }
    fn rank(&self, bucket: Option<usize>, digits: &[u128]) -> u128 {
        let a = digits
            .iter()
            .zip(&self.w)
            .fold(0, |acc, (d, w)| acc * (w + 1) + d);
        match bucket {
            None => a,
            Some(b) => self.p + (b as u128 - 1) * (self.p - 1) + (a - 1),
        }
    }
    fn answer(&self, r: u128) -> Vec<u8> {
        let (bucket, digits) = self.unrank(r);
        let facts: Vec<(String, V)> = digits
            .iter()
            .enumerate()
            .filter(|(_, d)| **d > 0)
            .map(|(i, d)| (format!("f{i}"), self.value(i, *d - 1)))
            .collect();
        match bucket {
            None => ok_bytes(&facts),
            Some(b) => part_bytes(&facts, PAIRS[b - 1].0, PAIRS[b - 1].1),
        }
    }
    /// The `v`-th value of fact `i`, computed, never enumerated (a range may be 2^62 wide).
    fn value(&self, i: usize, v: u128) -> V {
        match &self.ks[i] {
            K::Int(lo, _) => V::I(lo + i64::try_from(v).unwrap()),
            K::Bool => V::B(v == 1),
            K::Word(_) => V::W(format!("w{v}")),
            K::Dup(_) => V::W("a".into()),
        }
    }
    /// The index of a stored value, the inverse of [`Dom::value`].
    fn index_of(&self, i: usize, f: &Fact) -> u128 {
        match (&self.ks[i], &f.value) {
            (K::Int(lo, _), FactValue::Int(n)) => {
                u128::try_from(i128::from(*n) - i128::from(*lo)).unwrap()
            }
            (K::Bool, FactValue::Bool(b)) => u128::from(*b),
            (K::Word(_), FactValue::Word(w)) => w[1..].parse().unwrap(),
            (K::Dup(_), FactValue::Word(_)) => 0,
            other => panic!("{other:?}"),
        }
    }
    /// The message, read from nothing but what was stored.
    fn decode(&self, r: &Result<CallOutput, CallFailure>) -> u128 {
        let (bucket, facts) = match r {
            Ok(o) => (None, &o.facts),
            Err(f) => {
                let b = BUCKET_WORDS
                    .iter()
                    .position(|w| f.reason.ends_with(&format!("partial ({w})")))
                    .expect("a partial")
                    + 1;
                (Some(b), &f.facts)
            }
        };
        let mut digits = vec![0; self.w.len()];
        for f in facts {
            let i: usize = f.name[1..].parse().unwrap();
            digits[i] = self.index_of(i, f) + 1;
        }
        self.rank(bucket, &digits)
    }
}

#[test]
fn g_u_the_union_encoder_round_trips_every_message_of_a_small_declaration_exactly() {
    for (i, ks) in [
        vec![K::Int(0, 60)],
        vec![K::Bool, K::Bool, K::Int(0, 4)],
        vec![K::Int(0, 1), K::Word(3), K::Bool],
    ]
    .into_iter()
    .enumerate()
    {
        let dom = Dom::new(ks.clone());
        let rig = Rig::new(&format!("g-u{i}"), &spec_of(&ks));
        let mut keys = HashSet::new();
        for r in 0..dom.n() {
            let out = rig.judge(&dom.answer(r));
            assert_eq!(dom.decode(&out), r, "{ks:?} message {r}");
            keys.insert(rig.observe(&out));
        }
        assert_eq!(
            keys.len() as u128,
            dom.n(),
            "injective on all {} messages",
            dom.n()
        );
    }
}

#[test]
fn g_u_with_n_at_two_to_the_64_every_eight_byte_message_round_trips_where_ok_or_partial_alone_cannot()
 {
    let hi = 3_689_348_814_741_910_322_i64;
    let dom = Dom::new(vec![K::Int(0, hi)]);
    // The values are not enumerated: only the endpoints of the domain are needed here.
    assert_eq!(dom.p, 3_689_348_814_741_910_324);
    assert_eq!(dom.n(), 1 << 64);
    assert!(
        dom.p < 1 << 64 && 4 * (dom.p - 1) < 1 << 64,
        "neither space alone holds 8 bytes"
    );
    let rig = Rig::new("g-u-edge", &format!("fact=f0:int:0..{hi}"));
    let mut rng = Rng(0x0EDE_0064);
    let mut msgs: Vec<u128> = vec![
        0,
        1,
        dom.p - 1,
        dom.p,
        dom.p + (dom.p - 2),
        dom.p + (dom.p - 1),
        (1 << 64) - 1,
    ];
    for b in 1..=4_u128 {
        msgs.push(dom.p + (b - 1) * (dom.p - 1));
        msgs.push(dom.p + b * (dom.p - 1) - 1);
    }
    while msgs.len() < 71 {
        msgs.push(u128::from(rng.next()));
    }
    for m in msgs {
        assert!(m < dom.n());
        let out = rig.judge(&dom.answer(m));
        assert_eq!(dom.decode(&out), m, "message {m}");
        assert!(
            rig.observe(&out)
                .starts_with(if m < dom.p { "ok|" } else { "fail|" })
        );
    }
}

#[test]
fn over_capacity_two_different_messages_share_one_stored_observation() {
    // N = 306 states: 1 whole byte is guaranteed, 2 bytes are not (65536 messages).
    let dom = Dom::new(vec![K::Int(0, 60)]);
    assert_eq!(dom.n(), 306);
    let rig = Rig::new("collide", "fact=f0:int:0..60");
    let mut by_key: HashMap<String, Vec<u32>> = HashMap::new();
    for m in 0..65_536_u32 {
        // The wrap-around encoder: the message modulo the number of states.
        let out = rig.judge(&dom.answer(u128::from(m) % dom.n()));
        by_key.entry(rig.observe(&out)).or_default().push(m);
    }
    assert_eq!(
        by_key.len() as u128,
        dom.n(),
        "distinct stored observations"
    );
    // Every key is hit by messages that agree modulo N, and two different ones do collide.
    assert!(
        by_key
            .values()
            .all(|v| v.iter().all(|m| m % 306 == v[0] % 306))
    );
    let first = rig.observe(&rig.judge(&dom.answer(0)));
    let witness = &by_key[&first];
    assert!(
        witness.contains(&0) && witness.contains(&306),
        "{witness:?}"
    );
    // The matching encoder at its own K round-trips all 256 one-byte messages.
    for m in 0..256_u128 {
        assert_eq!(dom.decode(&rig.judge(&dom.answer(m))), m);
    }
}

// ---- pooled counting: no generator beats N + C ---------------------------------------------------

#[test]
fn all_generators_pooled_store_at_most_n_plus_c_distinct_observations() {
    let ks = vec![K::Int(0, 9), K::Int(0, 9), K::Bool, K::Word(3)];
    let rig = Rig::new("pooled", &spec_of(&ks));
    let n = n_of(ks.iter().map(K::written));
    let c = 15 + 2 * ks.len() as u128;
    let mut keys: HashSet<String> = HashSet::new();
    let mut rng = Rng(0x600D_0001);
    let dom = Dom::new(ks.clone());
    for _ in 0..4000 {
        // G-U / G-MR / G-P over the declaration's own domain
        keys.insert(rig.key(&dom.answer(u128::from(rng.next()) % dom.n())));
        // G-ORD and G-OMIT: any subset in any order
        let mut present: Vec<(String, V)> = Vec::new();
        for i in 0..4 {
            if rng.next() & 1 == 1 {
                let v = dom.value(i, u128::from(rng.next()) % dom.w[i]);
                present.push((format!("f{i}"), v));
            }
        }
        rng.shuffle(&mut present);
        keys.insert(rig.key(&ok_bytes(&present)));
        if !present.is_empty() {
            let (s, p) = PAIRS[rng.below(4)];
            keys.insert(rig.key(&part_bytes(&present, s, p)));
        }
        // G-RANGE and G-PR: any i64 in either int
        let wild = |rng: &mut Rng| V::I(rng.next() as i64);
        let f = [nv("f0", wild(&mut rng)), nv("f1", wild(&mut rng))];
        keys.insert(rig.key(&ok_bytes(&f)));
        keys.insert(rig.key(&part_bytes(&f, 3, 2)));
        // G-VIOL: a declared fact of the wrong type, a word off the list, an undeclared name
        let viol: [(String, V); 3] = [
            nv("f2", V::I(rng.next() as i64 & 7)),
            nv("f3", V::W(format!("off{}", rng.next() & 0xff))),
            nv(&format!("n{}", rng.next() & 0xff), V::B(true)),
        ];
        let take = rng.below(3);
        keys.insert(rig.key(&ok_bytes(&viol[take..=take])));
        keys.insert(rig.key(&part_bytes(&viol[take..=take], 5, 2)));
    }
    assert!(
        keys.len() as u128 <= n + c,
        "{} distinct > {} + {}",
        keys.len(),
        n,
        c
    );
    // Non-vacuity: the generators did reach a large part of the space.
    assert!(keys.len() > 500, "{}", keys.len());
}

// ---- the stored observation: Adapters::call -> Core -> SQLite -> desk_snapshot -> advisor ------------
//
// Everything above this line reaches the answer seam (`Ready::judge`) and builds its own key; it is
// fast and stays. Everything below drives the real `Adapters::call` (the command runs, the canned
// parser answers), then the real `Core` over an in-memory SQLite store, and reads the observation
// from what Core PERSISTED (the outcome, the evidence rows) and PROJECTED (the `desk-v1` snapshot
// and the Desk advisor's sources). No hand-built key stands in for any of it.

/// Calls one Core serves before the next is made (the evidence table is read back after each call).
const CALLS_PER_CORE: usize = 48;

/// What Core stored for one answer: the key of the persisted observation, and the text of the
/// result row itself (what a decoder reads).
struct Seen {
    key: String,
    result: String,
}

/// One Core over one pinned adapter, as the daemon wires it.
struct Pipe {
    core: Core,
    item: ItemId,
    call: String,
    last: i64,
    calls: usize,
}

impl Rig {
    fn pipe(&self) -> Pipe {
        let root = self._t.0.join("adapters");
        let a = super::tests::load_with(&self.line, &root, "echo x", &self.p).unwrap();
        let call = self.call_name();
        let (core, item) = core_with(a, &call);
        let last = core
            .store()
            .evidence_all()
            .unwrap()
            .iter()
            .map(|e| e.id)
            .max()
            .unwrap_or(0);
        Pipe {
            core,
            item,
            call,
            last,
            calls: 0,
        }
    }

    /// The whole projection of one answer: the outcome, every evidence row, the item reason, the
    /// `desk-v1` snapshot and the advisor's sources, from a Core of its own.
    fn projection(&self, bytes: &[u8]) -> String {
        let mut pipe = self.pipe();
        *self.p.reply.lock().unwrap() = Ran::Answer(bytes.to_vec());
        let o = pipe
            .core
            .call(&Actor::capability("p").unwrap(), pipe.item, &pipe.call, "")
            .unwrap();
        pipe.calls += 1;
        let said = match &o {
            Outcome::Failed(w) | Outcome::Contract(w) => w.clone(),
            _ => String::new(),
        };
        every_destination(&pipe.core, pipe.item, &said)
            .into_iter()
            .map(|(place, text)| format!("{place} => {text}"))
            .collect::<Vec<_>>()
            .join("\n--\n")
    }
}

impl Pipe {
    /// One real call: the command runs, the canned parser ends as `reply` says, Core decides.
    fn run(&mut self, rig: &Rig, reply: Ran) -> Outcome {
        *rig.p.reply.lock().unwrap() = reply;
        self.calls += 1;
        self.core
            .call(&Actor::capability("p").unwrap(), self.item, &self.call, "")
            .unwrap()
    }

    /// One answer through `Adapters::call` and Core. The key is the stored observation: how Core
    /// classed the call and every row this call wrote (kind, allowed, text, cost), never a row id.
    /// The second value says whether this Core can serve no further call (a violation stops the
    /// goal and fails the item).
    fn stored(&mut self, rig: &Rig, bytes: &[u8]) -> (Seen, bool) {
        let o = self.run(rig, Ran::Answer(bytes.to_vec()));
        let rows: Vec<_> = self
            .core
            .store()
            .evidence_tail(8)
            .unwrap()
            .into_iter()
            .filter(|e| e.id > self.last)
            .collect();
        if let Some(m) = rows.iter().map(|e| e.id).max() {
            self.last = m;
        }
        let class = match &o {
            Outcome::Done(_) => "done".to_owned(),
            Outcome::Failed(w) => format!("failed|{w}"),
            Outcome::Contract(w) => format!("contract|{w}"),
            other => format!("{other:?}"),
        };
        let written: Vec<String> = rows
            .iter()
            .map(|e| {
                format!(
                    "{:?}|{}|{}|{}|{}",
                    e.kind, e.allowed, e.call, e.cost_micros, e.output
                )
            })
            .collect();
        let result = rows
            .iter()
            .find(|e| format!("{:?}", e.kind) == "Result")
            .map(|e| e.output.clone())
            .unwrap_or_default();
        let spent = !matches!(o, Outcome::Done(_) | Outcome::Failed(_));
        (
            Seen {
                key: format!("{class}||{}", written.join("||")),
                result,
            },
            spent,
        )
    }
}

/// Every answer through its own real call and Core, in order. A fresh Core after
/// [`CALLS_PER_CORE`] calls (reading the table back is linear) or after a violation.
fn stored_all(rig: &Rig, answers: &[Vec<u8>]) -> Vec<Seen> {
    let mut out = Vec::with_capacity(answers.len());
    let mut pipe: Option<Pipe> = None;
    for bytes in answers {
        let p = pipe.get_or_insert_with(|| rig.pipe());
        let (seen, spent) = p.stored(rig, bytes);
        out.push(seen);
        if spent || p.calls >= CALLS_PER_CORE {
            pipe = None;
        }
    }
    out
}

/// Runs `f` on every item, a few at a time. Each item builds its own rig, tree and Core.
fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(usize, &T) -> R + Sync) -> Vec<R> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let slots: Vec<std::sync::Mutex<Option<R>>> =
        items.iter().map(|_| std::sync::Mutex::new(None)).collect();
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    *slots[i].lock().unwrap() = Some(f(i, item));
                }
            });
        }
    });
    slots
        .into_iter()
        .map(|m| m.into_inner().unwrap().unwrap())
        .collect()
}

/// Every canonical answer a declaration can give: each assignment of absent-or-a-value, each
/// fact order (at most `max_orders` of them, the identity and the reverse always among them), as
/// ok and as each of the four partial buckets. The label names the assignment and the status,
/// not the order: answers that share a label differ only in the order of their facts.
fn every_answer(ks: &[K], max_orders: usize) -> Vec<(String, Vec<u8>)> {
    let table: Vec<Vec<Vec<usize>>> = (0..=ks.len()).map(perms).collect();
    let mut rng = Rng(0x0BD3_5EED);
    let mut out = Vec::new();
    for (ai, a) in every_assignment(ks).iter().enumerate() {
        let present: Vec<(String, V)> = a
            .iter()
            .enumerate()
            .filter_map(|(i, v)| v.clone().map(|v| (format!("f{i}"), v)))
            .collect();
        let all = &table[present.len()];
        let chosen: Vec<&Vec<usize>> = if all.len() <= max_orders {
            all.iter().collect()
        } else {
            let mut c = vec![&all[0], &all[all.len() - 1]];
            while c.len() < max_orders {
                c.push(&all[rng.below(all.len())]);
            }
            c
        };
        for perm in chosen {
            let f: Vec<_> = perm.iter().map(|&i| present[i].clone()).collect();
            out.push((format!("{ai}|ok"), ok_bytes(&f)));
            if !f.is_empty() {
                for (b, (seen, parsed)) in PAIRS.iter().enumerate() {
                    out.push((format!("{ai}|p{b}"), part_bytes(&f, *seen, *parsed)));
                }
            }
        }
    }
    out
}

/// The distinct stored observations of a declaration over `answers`, and how many labels (an
/// assignment and a status) were stored as more than one observation, i.e. told their order.
fn distinct_stored(spec: &str, name: &str, answers: &[(String, Vec<u8>)]) -> (usize, usize) {
    let chunks: Vec<&[(String, Vec<u8>)]> = answers.chunks(600).collect();
    let parts = par_map(&chunks, |i, c| {
        let rig = Rig::new(&format!("{name}-{i}"), spec);
        let bytes: Vec<Vec<u8>> = c.iter().map(|(_, b)| b.clone()).collect();
        let seen = stored_all(&rig, &bytes);
        c.iter()
            .zip(seen)
            .map(|((label, _), s)| (label.clone(), s.key))
            .collect::<Vec<_>>()
    });
    let mut all: HashSet<String> = HashSet::new();
    let mut by_label: HashMap<String, HashSet<String>> = HashMap::new();
    for (label, key) in parts.into_iter().flatten() {
        all.insert(key.clone());
        by_label.entry(label).or_default().insert(key);
    }
    let told_their_order = by_label.values().filter(|s| s.len() > 1).count();
    (all.len(), told_their_order)
}

/// Every canonical answer of every declaration in `decls`, in each of at most `max_orders` fact
/// orders, through the real call, Core and SQLite: the distinct stored observations are exactly `N`.
fn stored_enumeration(decls: &[Vec<K>], max_orders: usize, name: &str) {
    let rows = par_map(decls, |i, ks| {
        let answers = every_answer(ks, max_orders);
        let (distinct, told) = distinct_stored(&spec_of(ks), &format!("{name}{i}"), &answers);
        (distinct, told, answers.len())
    });
    let mut calls = 0;
    for (ks, (distinct, told, n_answers)) in decls.iter().zip(&rows) {
        let n = n_of(ks.iter().map(K::written));
        assert_eq!(*distinct as u128, n, "{ks:?}: distinct stored observations");
        assert_eq!(*told, 0, "{ks:?}: an order reached the stored record");
        calls += n_answers;
    }
    println!(
        "STORED-ENUMERATION {name} declarations {} orders-cap {max_orders} real calls {calls}",
        rows.len()
    );
}

#[test]
fn the_number_of_distinct_stored_observations_is_exactly_n_through_core_and_sqlite_for_a_spread_of_small_declarations()
 {
    // Every forty-second declaration of the 200+ below; the identity and the reverse order of the
    // facts. Each answer runs the owner's command, so the whole set is the ignored test below.
    let decls: Vec<Vec<K>> = small_declarations().into_iter().step_by(42).collect();
    assert!(decls.len() >= 5, "{}", decls.len());
    stored_enumeration(&decls, 2, "stored");
}

#[test]
#[ignore = "all 200+ small declarations in every fact order through the real call: minutes"]
fn the_number_of_distinct_stored_observations_is_exactly_n_through_core_and_sqlite_for_over_two_hundred_small_declarations()
 {
    let decls = small_declarations();
    assert!(decls.len() >= 200, "{} declarations", decls.len());
    assert!(decls.iter().filter(|d| d.len() == 4).count() >= 20);
    assert!(decls.iter().any(|d| d.len() == 1));
    stored_enumeration(&decls, usize::MAX, "stored-all");
}

#[test]
fn a_repeated_list_entry_is_stored_as_the_distinct_domain_and_never_above_the_written_bound() {
    for ks in [
        vec![K::Dup(128)],
        vec![K::Dup(3), K::Bool],
        vec![K::Int(0, 1), K::Dup(2)],
    ] {
        let written = n_of(ks.iter().map(K::written));
        let distinct = n_of(ks.iter().map(|k| match k {
            K::Dup(_) => 1,
            other => other.written(),
        }));
        let answers = every_answer(&ks, usize::MAX);
        let (observed, told) = distinct_stored(&spec_of(&ks), "stored-dup", &answers);
        assert!(observed as u128 <= written, "{ks:?}");
        assert_eq!(observed as u128, distinct, "{ks:?}");
        assert_eq!(told, 0);
    }
}

/// `bools` booleans: every assignment of absent-or-a-value, every status, in at most `max_orders`
/// fact orders each, through the real call, Core and SQLite. Every (assignment, status) is one
/// stored observation whatever the order, and there are exactly `5 * 3^bools - 4` of them.
fn boolean_reduction(bools: u32, max_orders: usize, name: &str) {
    let ks = vec![K::Bool; bools as usize];
    let answers = every_answer(&ks, max_orders);
    let spec = spec_of(&ks);
    let chunks: Vec<&[(String, Vec<u8>)]> = answers.chunks(500).collect();
    let parts = par_map(&chunks, |i, c| {
        let rig = Rig::new(&format!("{name}-{i}"), &spec);
        let bytes: Vec<Vec<u8>> = c.iter().map(|(_, b)| b.clone()).collect();
        c.iter()
            .zip(stored_all(&rig, &bytes))
            .map(|((label, _), s)| (label.clone(), s.key))
            .collect::<Vec<_>>()
    });
    let mut all: HashSet<String> = HashSet::new();
    let mut by_label: HashMap<String, HashSet<String>> = HashMap::new();
    for (label, key) in parts.into_iter().flatten() {
        all.insert(key.clone());
        by_label.entry(label).or_default().insert(key);
    }
    // 3^b ok assignments and 3^b - 1 nonempty ones in each of four partial buckets.
    let n = 5 * 3_usize.pow(bools) - 4;
    assert_eq!(
        by_label.len(),
        n,
        "every assignment and status is one label"
    );
    assert!(
        by_label.values().all(|keys| keys.len() == 1),
        "an order reached the stored observation"
    );
    assert_eq!(all.len(), n, "distinct stored observations");
    println!(
        "BOOLEANS {bools} answers {} orders-per-assignment-cap {max_orders} distinct stored {}",
        answers.len(),
        all.len()
    );
}

#[test]
fn three_booleans_every_assignment_in_every_order_reduce_to_exactly_n_stored_observations() {
    // 5 * 27 - 4 = 131 states; every one of the 6 orders of three facts.
    boolean_reduction(3, usize::MAX, "bool3");
}

#[test]
#[ignore = "every one of the 3,641 states in two orders: about 7,200 real calls"]
fn six_booleans_every_assignment_in_two_orders_reduce_to_exactly_n_stored_observations() {
    boolean_reduction(6, 2, "bool6-two");
}

#[test]
#[ignore = "every one of the 3,641 states in all 720 orders: about 380,000 real calls"]
fn six_booleans_every_assignment_in_every_order_reduce_to_exactly_n_stored_observations() {
    boolean_reduction(6, usize::MAX, "bool6-all");
}

#[test]
fn the_snapshot_and_the_advisor_sources_carry_exactly_the_stored_states() {
    // Every answer of these declarations, each in a Core of its own: the whole projection.
    let decls = [
        vec![K::Bool, K::Bool],
        vec![K::Int(0, 1), K::Word(2)],
        vec![K::Dup(3), K::Bool],
        vec![K::Int(0, 1), K::Bool, K::Word(1)],
    ];
    for (d, ks) in decls.iter().enumerate() {
        let answers = every_answer(ks, 2);
        let spec = spec_of(ks);
        let chunks: Vec<&[(String, Vec<u8>)]> = answers.chunks(25).collect();
        let parts = par_map(&chunks, |i, c| {
            let rig = Rig::new(&format!("proj{d}-{i}"), &spec);
            c.iter()
                .map(|(label, b)| (label.clone(), rig.projection(b)))
                .collect::<Vec<_>>()
        });
        let mut all: HashSet<String> = HashSet::new();
        let mut by_label: HashMap<String, HashSet<String>> = HashMap::new();
        for (label, p) in parts.into_iter().flatten() {
            all.insert(p.clone());
            by_label.entry(label).or_default().insert(p);
        }
        let distinct = ks.iter().map(K::distinct);
        let want = n_of(distinct);
        assert_eq!(all.len() as u128, want, "{ks:?}: distinct projections");
        assert!(
            by_label.values().all(|s| s.len() == 1),
            "{ks:?}: an order reached the snapshot or an advisor source"
        );
        // The stored observations of the same answers are the same count.
        let (stored, _) = distinct_stored(&spec, &format!("proj-stored{d}"), &answers);
        assert_eq!(stored, all.len(), "{ks:?}");
    }
}

impl Dom {
    /// The message, read from nothing but the persisted result row: its status words and its
    /// `[facts]` line. `None` for any row that carries no admitted answer (a refusal).
    fn decode_stored(&self, result: &str) -> Option<u128> {
        let bucket = if result.starts_with("failed: ") {
            Some(
                BUCKET_WORDS
                    .iter()
                    .position(|w| result.contains(&format!("partial ({w})")))?
                    + 1,
            )
        } else if result.starts_with("adapter ") {
            None
        } else {
            return None;
        };
        let mut digits = vec![0; self.w.len()];
        if let Some(line) = result.lines().find_map(|l| l.strip_prefix("[facts] ")) {
            for pair in line.split(' ') {
                let (name, text) = pair.split_once('=')?;
                let i: usize = name.strip_prefix('f')?.parse().ok()?;
                let idx = match self.ks.get(i)? {
                    K::Int(lo, _) => {
                        u128::try_from(i128::from(text.parse::<i64>().ok()?) - i128::from(*lo))
                            .ok()?
                    }
                    K::Bool => u128::from(text == "true"),
                    K::Word(_) => text.strip_prefix('w')?.parse().ok()?,
                    K::Dup(_) => 0,
                };
                digits[i] = idx + 1;
            }
        }
        if bucket.is_some() && digits.iter().all(|d| *d == 0) {
            return None;
        }
        Some(self.rank(bucket, &digits))
    }
}

#[test]
fn g_u_round_trips_every_message_from_the_persisted_observation_and_an_all_refuse_gate_cannot() {
    let refuse = br#"{"status": "refused", "reason": "", "facts": []}"#.to_vec();
    for (i, ks) in [
        vec![K::Int(0, 20)],
        vec![K::Bool, K::Bool, K::Int(0, 4)],
        vec![K::Int(0, 1), K::Word(3), K::Bool],
    ]
    .into_iter()
    .enumerate()
    {
        let dom = Dom::new(ks.clone());
        let msgs: Vec<u128> = (0..dom.n()).collect();
        let chunks: Vec<&[u128]> = msgs.chunks(300).collect();
        let spec = spec_of(&ks);
        let parts = par_map(&chunks, |c, ms| {
            let rig = Rig::new(&format!("gu-stored{i}-{c}"), &spec);
            let sent: Vec<Vec<u8>> = ms.iter().map(|m| dom.answer(*m)).collect();
            // The all-refuse gate is shown on the first forty messages of each chunk.
            let refused: Vec<Vec<u8>> = ms.iter().take(40).map(|_| refuse.clone()).collect();
            let a = stored_all(&rig, &sent);
            let b = stored_all(&rig, &refused);
            ms.iter()
                .enumerate()
                .zip(a)
                .map(|((j, m), s)| {
                    let stub = b.get(j).map(|r| dom.decode_stored(&r.result));
                    (*m, dom.decode_stored(&s.result), s.key, stub.flatten())
                })
                .collect::<Vec<_>>()
        });
        let mut keys = HashSet::new();
        let mut stub_decoded = 0;
        for (m, got, key, stub) in parts.into_iter().flatten() {
            assert_eq!(
                got,
                Some(m),
                "{ks:?} message {m}: read from the persisted row"
            );
            keys.insert(key);
            stub_decoded += usize::from(stub == Some(m));
        }
        assert_eq!(
            keys.len() as u128,
            dom.n(),
            "injective on all {} messages",
            dom.n()
        );
        // The same decoder over the stored result of an all-refuse gate recovers none of them.
        assert_eq!(stub_decoded, 0, "an all-refuse gate must fail this control");
    }
}

#[test]
fn g_u_at_n_two_to_the_64_round_trips_seventy_one_messages_from_the_persisted_observation() {
    let hi = 3_689_348_814_741_910_322_i64;
    let dom = Dom::new(vec![K::Int(0, hi)]);
    assert_eq!(dom.n(), 1 << 64);
    let rig = Rig::new("gu-stored-edge", &format!("fact=f0:int:0..{hi}"));
    let mut rng = Rng(0x0EDE_0064);
    let mut msgs: Vec<u128> = vec![
        0,
        1,
        dom.p - 1,
        dom.p,
        dom.p + (dom.p - 2),
        dom.p + (dom.p - 1),
        (1 << 64) - 1,
    ];
    for b in 1..=4_u128 {
        msgs.push(dom.p + (b - 1) * (dom.p - 1));
        msgs.push(dom.p + b * (dom.p - 1) - 1);
    }
    while msgs.len() < 71 {
        msgs.push(u128::from(rng.next()));
    }
    let sent: Vec<Vec<u8>> = msgs.iter().map(|m| dom.answer(*m)).collect();
    for (m, s) in msgs.iter().zip(stored_all(&rig, &sent)) {
        assert_eq!(dom.decode_stored(&s.result), Some(*m), "message {m}");
        assert!(
            s.key
                .starts_with(if *m < dom.p { "done||" } else { "failed|" })
        );
    }
}

#[test]
fn over_capacity_the_stored_observation_of_message_zero_and_message_n_is_one() {
    let dom = Dom::new(vec![K::Int(0, 20)]);
    assert_eq!(dom.n(), 106);
    let rig = Rig::new("collide-stored", "fact=f0:int:0..20");
    // The wrap-around encoder: message m is sent as m modulo N.
    let sent: Vec<Vec<u8>> = (0..dom.n() + 20).map(|m| dom.answer(m % dom.n())).collect();
    let seen = stored_all(&rig, &sent);
    let keys: HashSet<&String> = seen.iter().map(|s| &s.key).collect();
    assert_eq!(keys.len() as u128, dom.n());
    assert_eq!(seen[0].key, seen[usize::try_from(dom.n()).unwrap()].key);
    assert_ne!(seen[0].key, seen[1].key);
}

#[test]
fn all_generators_pooled_store_at_most_n_plus_c_distinct_observations_through_core() {
    let ks = vec![K::Int(0, 9), K::Int(0, 9), K::Bool, K::Word(3)];
    let spec = spec_of(&ks);
    let n = n_of(ks.iter().map(K::written));
    let c = 15 + 2 * ks.len() as u128;
    let dom = Dom::new(ks.clone());
    let mut rng = Rng(0x600D_0002);
    let mut answers: Vec<Vec<u8>> = Vec::new();
    for _ in 0..80 {
        // G-U / G-MR / G-P over the declaration's own domain
        answers.push(dom.answer(u128::from(rng.next()) % dom.n()));
        // G-ORD and G-OMIT: any subset in any order
        let mut present: Vec<(String, V)> = Vec::new();
        for i in 0..4 {
            if rng.next() & 1 == 1 {
                let v = dom.value(i, u128::from(rng.next()) % dom.w[i]);
                present.push((format!("f{i}"), v));
            }
        }
        rng.shuffle(&mut present);
        answers.push(ok_bytes(&present));
        if !present.is_empty() {
            let (s, p) = PAIRS[rng.below(4)];
            answers.push(part_bytes(&present, s, p));
        }
        // G-RANGE and G-PR: any i64 in either int
        let wild = |rng: &mut Rng| V::I(rng.next() as i64);
        let f = [nv("f0", wild(&mut rng)), nv("f1", wild(&mut rng))];
        answers.push(ok_bytes(&f));
        answers.push(part_bytes(&f, 3, 2));
        // G-VIOL: a declared fact of the wrong type, a word off the list, an undeclared name.
        // Each is a contract violation, so each one is stored by a Core of its own.
        let viol: [(String, V); 3] = [
            nv("f2", V::I(rng.next() as i64 & 7)),
            nv("f3", V::W(format!("off{}", rng.next() & 0xff))),
            nv(&format!("n{}", rng.next() & 0xff), V::B(true)),
        ];
        let take = rng.below(3);
        answers.push(ok_bytes(&viol[take..=take]));
        answers.push(part_bytes(&viol[take..=take], 5, 2));
    }
    let chunks: Vec<&[Vec<u8>]> = answers.chunks(150).collect();
    let parts = par_map(&chunks, |i, ch| {
        let rig = Rig::new(&format!("pooled-stored{i}"), &spec);
        stored_all(&rig, ch)
            .into_iter()
            .map(|s| s.key)
            .collect::<Vec<_>>()
    });
    let keys: HashSet<String> = parts.into_iter().flatten().collect();
    assert!(
        keys.len() as u128 <= n + c,
        "{} distinct > {} + {}",
        keys.len(),
        n,
        c
    );
    // Non-vacuity: the generators did reach a large part of the space.
    assert!(keys.len() > 150, "{}", keys.len());
    let contract = keys.iter().filter(|k| k.starts_with("contract|")).count();
    assert!(
        (3..=2 + 2 * ks.len()).contains(&contract),
        "{contract} contract classes"
    );
    println!(
        "POOLED-STORED answers {} distinct {} bound {}",
        answers.len(),
        keys.len(),
        n + c
    );
}

// ---- the closed classes C: a pin ------------------------------------------------------------------

/// What an answer can make Core store other than one of the `N` admitted states, for the
/// declaration below, with the adapter's hash prefix written `H8`. The bound of the spec is
/// `C <= 15 + 2k`: the 12 adapter-selectable classes, a wrong-type and an off-list-word class per
/// declared fact, and the 3 classes the host decides. A change here is a change of `C`.
const CLOSED_CLASSES: [&str; 19] = [
    "a fact that CALL does not declare",
    "adapter H8: cannot run confined here; nothing ran",
    "adapter H8: changed since it was classified",
    "adapter H8: refused",
    "adapter H8: unreadable output (a value outside its declared range)",
    "adapter H8: unreadable output (crashed, ended by a signal)",
    "adapter H8: unreadable output (crashed, exit 125: the container runtime could not start the adapter; pinned image is missing on the host)",
    "adapter H8: unreadable output (crashed, exit 125: the container runtime failed, or the adapter itself exited 125)",
    "adapter H8: unreadable output (crashed, exit 126: the adapter could not be executed)",
    "adapter H8: unreadable output (crashed, exit 127: the adapter or its interpreter was not found)",
    "adapter H8: unreadable output (crashed, exit 137: the adapter was killed, out of memory or stopped)",
    "adapter H8: unreadable output (crashed, exited with a code not in the known list)",
    "adapter H8: unreadable output (not the contract)",
    "adapter H8: unreadable output (timed out)",
    "adapter H8: unreadable output (too long)",
    "fact a is not of its declared type",
    "fact b is not of its declared type",
    "fact w is not of its declared type",
    "fact field w is not a valid word of [x, y]",
];

#[test]
fn the_closed_failure_classes_of_one_adapter_call_are_exactly_the_pinned_set() {
    let spec = "fact=a:int:0..9 fact=b:bool fact=w:word:x|y";
    let k = 3;
    let rig = Rig::new("classes", spec);
    let h8 = rig.h8().to_owned();
    let call = rig.call_name();
    let ok = |facts: &[(String, V)]| ok_bytes(facts);
    // Answers: every way one can break the contract, the range, a type or a list.
    let mut answers: Vec<Vec<u8>> = vec![
        br#"{"status": "refused", "reason": "", "facts": []}"#.to_vec(),
        b"not json".to_vec(),
        b"{}".to_vec(),
        ok(&[nv("a", V::I(10))]),
        part_bytes(&[nv("a", V::I(-1))], 3, 2),
        ok(&[nv("a", V::B(true))]),
        ok(&[nv("b", V::I(1))]),
        ok(&[nv("w", V::I(1))]),
        ok(&[nv("w", V::W("zz".into()))]),
        part_bytes(&[nv("w", V::W("zz".into()))], 3, 2),
        ok(&[nv("q9z", V::I(1))]),
        part_bytes(&[nv("q9z", V::I(1))], 9, 2),
        part_bytes(&[nv("a", V::I(1))], 3, 3),
        part_bytes(&[nv("a", V::I(1))], 3, 0),
        part_bytes(&[], 3, 2),
    ];
    let mut replies: Vec<Ran> = answers.drain(..).map(Ran::Answer).collect();
    // Every other way the confined run can end.
    replies.extend([
        Ran::TimedOut,
        Ran::TooLong,
        Ran::ImageMissing,
        Ran::RuntimeFailed,
        Ran::Unavailable,
        Ran::Crashed(None),
    ]);
    replies.extend(
        [
            0,
            1,
            2,
            124,
            125,
            126,
            127,
            128,
            129,
            137,
            255,
            256,
            1_000,
            -1,
            i32::MIN,
            i32::MAX,
        ]
        .into_iter()
        .map(|c| Ran::Crashed(Some(c))),
    );
    let mut classes: HashSet<String> = HashSet::new();
    let mut note = |o: &Outcome| match o {
        Outcome::Failed(w) | Outcome::Contract(w) if !w.contains("partial (") => {
            classes.insert(w.replace(&call, "CALL").replace(&h8, "H8"));
        }
        _ => {}
    };
    let mut pipe: Option<Pipe> = None;
    for r in replies {
        let p = pipe.get_or_insert_with(|| rig.pipe());
        let o = p.run(&rig, r);
        note(&o);
        // A violation stops the goal: the next call needs a Core of its own.
        if !matches!(o, Outcome::Done(_) | Outcome::Failed(_)) {
            pipe = None;
        }
    }
    // The pinned tree is changed after it was loaded.
    {
        let mut pipe = rig.pipe();
        let tree = rig._t.0.join("adapters").join(&rig.line.hash);
        std::fs::write(tree.join("extra.txt"), "x").unwrap();
        let o = pipe.run(&rig, Ran::Answer(ok(&[])));
        std::fs::remove_file(tree.join("extra.txt")).unwrap();
        note(&o);
    }
    let mut got: Vec<String> = classes.into_iter().collect();
    got.sort();
    let mut want: Vec<String> = CLOSED_CLASSES.iter().map(|s| (*s).to_owned()).collect();
    want.sort();
    assert_eq!(got, want, "the closed classes of an adapter call changed");
    assert!(got.len() <= 15 + 2 * k, "{} classes", got.len());
}

// ---- replay of the 115 real observations ----------------------------------------------------------

/// One recorded answer: family, status, the facts in the order the adapter emitted them, and the
/// partial counts. Numbers and words only; no host text.
struct Obs {
    family: String,
    partial: bool,
    facts: Vec<(String, V)>,
    seen: i64,
    parsed: i64,
}

fn lines(spec: &[(&str, &str)]) -> String {
    spec.iter()
        .map(|(n, t)| format!("fact={n}:{t}"))
        .collect::<Vec<_>>()
        .join(" ")
}

const POOL_STATES: &str = "word:online|degraded|faulted|offline|unavail|removed";

/// The five families, as the research declared them (the generic ranges) or as migrated.
fn family_spec(family: &str, migrated: bool) -> String {
    let (wide, mem, swap, kernel, rows) = if migrated {
        ("0..131072", "0..65535", "0..8191", "0..255", "0..32767")
    } else {
        (
            "0..131072",
            "0..4194304",
            "0..4194304",
            "0..1024",
            "0..131072",
        )
    };
    let int = |r: &str| format!("int:{r}");
    match family {
        "ss_listen" => lines(&[
            ("listen_count", &int(wide)),
            ("wildcard_count", &int(wide)),
            ("ssh_listening", "bool"),
            ("highest_port", "int:0..65535"),
        ]),
        "free_mem" => lines(&[
            ("mem_total_mb", &int(mem)),
            ("mem_available_mb", &int(mem)),
            ("swap_total_mb", &int(swap)),
            ("swap_used_mb", &int(swap)),
            ("swap_active", "bool"),
        ]),
        "pkg_updates" => lines(&[
            ("upgradable", &int(wide)),
            ("security_updates", &int(wide)),
            ("kernel_updates", &int(kernel)),
            ("up_to_date", "bool"),
            ("obsoleting", &int(wide)),
        ]),
        "zpool_status" => lines(&[
            ("pools", "int:0..4096"),
            ("pool_state", POOL_STATES),
            ("unhealthy_devices", "int:0..65535"),
            ("scrub_running", "bool"),
            ("data_errors", "bool"),
        ]),
        "ss_rows" => lines(&[
            ("rows", &int(rows)),
            ("established", &int(rows)),
            ("listening", &int(rows)),
            ("time_wait", &int(rows)),
        ]),
        other => panic!("{other}"),
    }
}

const FAMILIES: [&str; 5] = [
    "ss_listen",
    "free_mem",
    "zpool_status",
    "pkg_updates",
    "ss_rows",
];

fn bucket_of(parsed: i64, seen: i64) -> usize {
    // ceil(4p / s), written independently of the production comparisons
    usize::try_from((4 * i128::from(parsed) + i128::from(seen) - 1) / i128::from(seen)).unwrap()
}

#[derive(Default, Debug)]
struct Report {
    /// Per population: observations replayed, load rejections.
    a_replayed: usize,
    a_rejected: usize,
    b_replayed: usize,
    b_refused: usize,
    b_in_range: usize,
    b_order_same: usize,
    b_ok: usize,
    b_partial: usize,
    buckets: [usize; 4],
    a_false_refusals: usize,
}

fn replay(obs: &[Obs]) -> Report {
    let mut rep = Report::default();
    for (pop, migrated) in [("A", false), ("B", true)] {
        for fam in FAMILIES {
            let mine: Vec<&Obs> = obs.iter().filter(|o| o.family == fam).collect();
            let spec = family_spec(fam, migrated);
            let Ok(probe) = line(&format!("adapter demo cmd {HASH_A} observe {spec}")) else {
                assert_eq!(pop, "A", "{fam}: a migrated declaration must load");
                rep.a_rejected += mine.len();
                continue;
            };
            drop(probe);
            let rig = Rig::new(&format!("replay-{pop}-{fam}"), &spec);
            for o in mine {
                let bytes = if o.partial {
                    part_bytes(&o.facts, o.seen, o.parsed)
                } else {
                    ok_bytes(&o.facts)
                };
                let want: Vec<Fact> = o
                    .facts
                    .iter()
                    .map(|(n, v)| match v {
                        V::I(i) => Fact::int(n, *i),
                        V::B(b) => Fact::bool(n, *b),
                        V::W(w) => Fact::word(n, w),
                        V::Raw(_) => unreachable!(),
                    })
                    .collect();
                let r = rig.call(&bytes);
                let (facts, refused) = match (&r, o.partial) {
                    (Ok(out), false) => (out.facts.clone(), false),
                    (Err(f), true) if f.reason.contains("partial (") => {
                        let b = bucket_of(o.parsed, o.seen);
                        assert!(
                            f.reason
                                .ends_with(&format!("partial ({})", BUCKET_WORDS[b - 1])),
                            "{fam}: {}",
                            f.reason
                        );
                        if migrated {
                            rep.buckets[b - 1] += 1;
                        }
                        (f.facts.clone(), false)
                    }
                    (_, _) => (Vec::new(), true),
                };
                if migrated {
                    rep.b_replayed += 1;
                    rep.b_refused += usize::from(refused);
                    rep.b_in_range += usize::from(!refused);
                    rep.b_order_same += usize::from(!refused && facts == want);
                    rep.b_ok += usize::from(!o.partial);
                    rep.b_partial += usize::from(o.partial);
                } else {
                    rep.a_replayed += 1;
                    rep.a_false_refusals += usize::from(refused);
                }
            }
        }
    }
    rep
}

/// The deterministic stand-in for the real corpus: the same family counts, status split, partial
/// bucket multiset and repeat structure (30 distinct answer vectors among 115). Every number is
/// invented: textbook sizes and counts drawn from a seeded stream, chosen with no regard to any
/// host measurement. Nothing here is a value copied from, or tuned to, the private corpus.
fn synthetic_corpus() -> Vec<Obs> {
    // (family, observations, distinct vectors)
    let plan: [(&str, usize, usize); 4] = [
        ("ss_listen", 31, 5),
        ("free_mem", 21, 5),
        ("zpool_status", 19, 1),
        ("pkg_updates", 12, 4),
    ];
    let mut rng = Rng(0x5EED_5717);
    let mut out = Vec::new();
    for (fam, n, distinct) in plan {
        let vectors: Vec<Vec<(String, V)>> = (0..distinct)
            .map(|_| match fam {
                "ss_listen" => vec![
                    nv("listen_count", V::I(230 + rng.below(60) as i64)),
                    nv("wildcard_count", V::I(130 + rng.below(40) as i64)),
                    nv("ssh_listening", V::B(rng.below(2) == 1)),
                    nv("highest_port", V::I(8_000 + rng.below(9_000) as i64)),
                ],
                "free_mem" => vec![
                    nv("mem_total_mb", V::I(16_384)),
                    nv("mem_available_mb", V::I(9_000 + rng.below(3_900) as i64)),
                    nv("swap_total_mb", V::I(2_048)),
                    nv("swap_used_mb", V::I(300 + rng.below(700) as i64)),
                    nv("swap_active", V::B(rng.below(2) == 1)),
                ],
                "zpool_status" => vec![
                    nv("pools", V::I(2 + rng.below(2) as i64)),
                    nv("unhealthy_devices", V::I(1 + rng.below(2) as i64)),
                    nv("scrub_running", V::B(rng.below(2) == 0)),
                ],
                _ => vec![
                    nv("upgradable", V::I(130 + rng.below(30) as i64)),
                    nv("security_updates", V::I(91 + rng.below(15) as i64)),
                    nv("kernel_updates", V::I(1 + rng.below(2) as i64)),
                    nv("up_to_date", V::B(rng.below(2) == 1)),
                ],
            })
            .collect();
        for j in 0..n {
            out.push(Obs {
                family: fam.into(),
                partial: false,
                facts: vectors[j % distinct].clone(),
                seen: 0,
                parsed: 0,
            });
        }
    }
    // ss_rows: 14 ok (6 distinct vectors) and 18 partial: nine (seen, parsed) pairs, each twice.
    let row = |rng: &mut Rng, rows: i64| {
        vec![
            nv("rows", V::I(rows)),
            nv("established", V::I(300 + rng.below(90) as i64)),
            nv("listening", V::I(130 + rng.below(40) as i64)),
            nv("time_wait", V::I(91 + rng.below(25) as i64)),
        ]
    };
    let oks: Vec<_> = (0..6)
        .map(|_| {
            let r = 700 + rng.below(300) as i64;
            row(&mut rng, r)
        })
        .collect();
    for j in 0..14 {
        out.push(Obs {
            family: "ss_rows".into(),
            partial: false,
            facts: oks[j % 6].clone(),
            seen: 0,
            parsed: 0,
        });
    }
    // Nine `(seen, parsed)` pairs, each twice: one in the third bucket (21 of 41 is just over
    // half), eight `(n, n-1)` pairs in the fourth.
    for (seen, parsed) in [
        (41_i64, 21_i64),
        (30, 29),
        (34, 33),
        (45, 44),
        (61, 60),
        (70, 69),
        (85, 84),
        (97, 96),
        (111, 110),
    ] {
        let f = row(&mut rng, parsed);
        for _ in 0..2 {
            out.push(Obs {
                family: "ss_rows".into(),
                partial: true,
                facts: f.clone(),
                seen,
                parsed,
            });
        }
    }
    out
}

fn assert_population_totals(rep: &Report) {
    // Population A: the research declarations. 65 are refused at load and are not passes.
    assert_eq!((rep.a_replayed, rep.a_rejected), (50, 65), "{rep:?}");
    assert_eq!(rep.a_false_refusals, 0, "{rep:?}");
    // Population B: the migrated declarations. All replayed, none refused, all in range, in order.
    assert_eq!(rep.b_replayed, 115, "{rep:?}");
    assert_eq!(rep.b_refused, 0, "false refusals: {rep:?}");
    assert_eq!(rep.b_in_range, 115, "{rep:?}");
    assert_eq!(rep.b_order_same, 115, "{rep:?}");
    assert_eq!((rep.b_ok, rep.b_partial), (97, 18), "{rep:?}");
    assert_eq!(rep.buckets, [0, 0, 2, 16], "{rep:?}");
}

#[test]
fn the_synthetic_115_replay_has_no_false_refusal_and_an_all_refuse_gate_cannot_look_green() {
    let obs = synthetic_corpus();
    assert_eq!(obs.len(), 115);
    let distinct: HashSet<String> = obs
        .iter()
        .map(|o| {
            format!(
                "{}{}{:?}{}{}",
                o.family,
                o.partial,
                o.facts
                    .iter()
                    .map(|(n, v)| format!("{n}={}", val(v)))
                    .collect::<Vec<_>>(),
                o.seen,
                o.parsed
            )
        })
        .collect();
    assert_eq!(distinct.len(), 30);
    assert_population_totals(&replay(&obs));
}

/// The real corpus: 115 numeric records read from a private file (`ENDORA_REPLAY_CORPUS`, or
/// `SLICE2B_CORPUS_PATH`), never part of this repository. Run with `--ignored`; a missing
/// variable fails, never skips green.
#[test]
#[ignore = "needs the private 115-record corpus in ENDORA_REPLAY_CORPUS (or SLICE2B_CORPUS_PATH)"]
fn the_real_115_observations_replay_through_the_real_call_path() {
    let path = std::env::var("ENDORA_REPLAY_CORPUS")
        .or_else(|_| std::env::var("SLICE2B_CORPUS_PATH"))
        .expect("ENDORA_REPLAY_CORPUS (or SLICE2B_CORPUS_PATH)");
    let text = std::fs::read_to_string(path).unwrap();
    let obs: Vec<Obs> = text
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            let facts = v["facts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| {
                    let n = f[0].as_str().unwrap().to_owned();
                    let val = match &f[1] {
                        Value::Bool(b) => V::B(*b),
                        Value::Number(i) => V::I(i.as_i64().unwrap()),
                        Value::String(s) => V::W(s.clone()),
                        other => panic!("{other}"),
                    };
                    (n, val)
                })
                .collect();
            let partial = v["status"] == "partial";
            Obs {
                family: v["family"].as_str().unwrap().to_owned(),
                partial,
                facts,
                seen: v["rows_seen"].as_i64().unwrap_or(0),
                parsed: v["rows_parsed"].as_i64().unwrap_or(0),
            }
        })
        .collect();
    assert_eq!(obs.len(), 115);
    let rep = replay(&obs);
    println!("REAL-REPLAY {rep:#?}");
    assert_population_totals(&rep);
}

// A parser trait object must stay constructible from the canned test double.
#[test]
fn the_canned_parser_is_a_parser() {
    fn takes(_: &dyn Parser) {}
    let p = std::sync::Arc::new(Canned::new(Ran::TimedOut));
    takes(&p);
}
