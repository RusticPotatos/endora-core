//! Repeat-failure detection (work #246): the planted-loop, parity and negative-control suite.
//! Every snapshot-level verdict goes through a parsed `desk-v1` document built to Core's real
//! shape and clipped by Core's real limits (`tests/loops_sim`), so the wiring from snapshot to
//! finding is what is tested, not a bare rule. The window rule itself is also tested directly.

mod common;
mod loops_sim;

use std::collections::{BTreeMap, BTreeSet};

use endora_desk::episode::signature;
use endora_desk::loops::{self, Class, Finding, Severity, Step};
use endora_desk::view::{EvidenceRow, Snapshot};
use loops_sim::{Limits, SimItem, SimRoutine, SimRow};
use serde_json::{Value, json};

// ---------------------------------------------------------------- the suite counter ------------

/// Counts every case and keeps every miss, so one failing case names itself and the rest still run.
#[derive(Default)]
struct Suite {
    n: usize,
    missed: Vec<String>,
}

impl Suite {
    fn case<T: PartialEq + std::fmt::Debug>(&mut self, name: &str, got: T, want: T) {
        self.n += 1;
        if got != want {
            let mut shown = format!("{got:?} wanted {want:?}");
            shown.truncate(400);
            self.missed.push(format!("{name}: got {shown}"));
        }
    }

    fn finish(self, expected: usize) {
        assert!(
            self.missed.is_empty(),
            "{} of {} cases missed:\n{}",
            self.missed.len(),
            self.n,
            self.missed.join("\n")
        );
        assert_eq!(self.n, expected, "the number of cases");
    }
}

// ---------------------------------------------------------------- a tiny Core store ------------

type Verdict3 = Option<(&'static str, &'static str, u32)>;

fn v(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

/// `"ok*4 F*2 N"` is four `ok`, two `F` and one `N`.
fn toks(spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    for w in spec.split_whitespace() {
        match w.split_once('*') {
            Some((t, n)) => out.extend(std::iter::repeat_n(t.to_owned(), n.parse().unwrap())),
            None => out.push(w.to_owned()),
        }
    }
    out
}

fn sig_of(rows: &[(&str, &str)]) -> Option<String> {
    let rows: Vec<EvidenceRow> = rows
        .iter()
        .zip(1..)
        .map(|((c, o), id)| row(id, c, o))
        .collect();
    signature(&rows)
}

fn row(id: i64, call: &str, output: &str) -> EvidenceRow {
    EvidenceRow {
        id,
        call: call.into(),
        actor: "core".into(),
        output: output.into(),
        at_ms: 0,
        kind: "result".into(),
        band: "observe".into(),
        allowed: true,
    }
}

struct Store {
    items: Vec<SimItem>,
    ev: BTreeMap<i64, Vec<SimRow>>,
    routines: Vec<SimRoutine>,
    goals: Vec<i64>,
    next_item: i64,
    next_ev: i64,
}

impl Store {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            ev: BTreeMap::new(),
            routines: Vec::new(),
            goals: Vec::new(),
            next_item: 1,
            next_ev: 1,
        }
    }

    /// A store with one routine (id 1, its own goal) and these items.
    fn one(tokens: &[String]) -> Self {
        let mut st = Self::new();
        st.routine(1, "Watch", "running");
        st.add(1, tokens);
        st
    }

    fn routine(&mut self, rid: i64, title: &str, status: &str) {
        if !self.goals.contains(&rid) {
            self.goals.push(rid);
        }
        self.routines.push(SimRoutine {
            id: rid,
            goal: rid,
            title: title.into(),
            status: status.into(),
        });
    }

    fn row(&mut self, iid: i64, call: &str, out: &str, kind: &str) {
        let id = self.next_ev;
        self.next_ev += 1;
        self.ev.entry(iid).or_default().push(SimRow {
            id,
            call: call.into(),
            output: out.into(),
            kind: kind.into(),
        });
    }

    /// Tokens: `ok` done, `F` failed `crashed`, `F:text` failed with that cause, `N` failed with
    /// NO probe rows (unknown signature), `run` running, `open`, `blk` blocked, `weird` an
    /// unknown state word.
    fn add(&mut self, rid: i64, tokens: &[String]) -> Vec<i64> {
        let goal = self.routines.iter().find(|r| r.id == rid).unwrap().goal;
        let mut ids = Vec::new();
        for t in tokens {
            let iid = self.next_item;
            self.next_item += 1;
            let state = match t.as_str() {
                "ok" => "done",
                "run" => "running",
                "open" => "open",
                "blk" => "blocked",
                "weird" => "paused?",
                _ => "failed",
            };
            self.items.push(SimItem {
                id: iid,
                goal,
                routine: Some(rid),
                state: state.into(),
                title: "item".into(),
                reason: None,
            });
            self.row(iid, "core.start", "item started", "control");
            if t == "N" {
                self.row(
                    iid,
                    "core.watch",
                    "watch failed: criterion 1 not met",
                    "deny",
                );
            } else if state == "failed" {
                let cause = t.strip_prefix("F:").unwrap_or("crashed");
                self.row(iid, "probe.run", "", "intent");
                self.row(iid, "probe.run", &format!("failed: {cause}"), "result");
                self.row(
                    iid,
                    "core.watch",
                    &format!("watch failed: criterion 1 not met (failure {iid} of 5 in a row)"),
                    "deny",
                );
            } else {
                // A running or open item can carry rows too.
                self.row(iid, "probe.run", "ok: all good", "result");
            }
            ids.push(iid);
        }
        ids
    }

    fn json_with(&self, limits: Limits) -> Value {
        let mut items = self.items.clone();
        items.sort_by_key(|i| i.id);
        loops_sim::build_json(&self.goals, &self.routines, &items, &self.ev, 1, limits)
    }

    fn json(&self) -> Value {
        self.json_with(Limits::default())
    }

    /// The document with these notices `(key, routine, state, at_ms)`, as Core writes them.
    fn json_with_notices(&self, notices: &[(&str, i64, &str, i64)]) -> Value {
        let mut doc = self.json();
        doc["notices"] = Value::Array(
            notices
                .iter()
                .zip(1..)
                .map(|((key, routine, state, at), id)| {
                    json!({
                        "id": id, "key": key, "routine": routine,
                        "routine_title": self.routines.iter().find(|r| r.id == *routine)
                            .map_or("", |r| r.title.as_str()),
                        "state": state, "at_ms": at, "delivered_ms": null, "acked_ms": null,
                    })
                })
                .collect(),
        );
        doc
    }

    fn snapshot_with(&self, limits: Limits) -> Snapshot {
        loops_sim::parse(&self.json_with(limits))
    }

    fn snapshot(&self) -> Snapshot {
        self.snapshot_with(Limits::default())
    }

    fn findings_with(&self, limits: Limits) -> Vec<Finding> {
        loops::findings(&self.snapshot_with(limits))
    }

    fn findings(&self) -> Vec<Finding> {
        loops::findings(&self.snapshot())
    }
}

fn triple(f: &Finding) -> (&'static str, &'static str, u32) {
    (f.class.word(), f.severity.word(), f.count)
}

fn word3(r: Option<(Class, Severity, u32)>) -> Verdict3 {
    r.map(|(c, s, n)| (c.word(), s.word(), n))
}

fn verdict(tokens: &[String]) -> Verdict3 {
    Store::one(tokens).findings().first().map(triple)
}

fn cls3(steps: &[Step]) -> Verdict3 {
    word3(loops::classify(steps))
}

fn fail(sig: Option<&str>) -> Step {
    Step {
        failed: true,
        signature: sig.map(str::to_owned),
    }
}

const RC: &str = "repeat_cause";
const FC: &str = "flapping_cause";
const CC: &str = "changing_cause";
const REP: &str = "repeating";
const STUCK: &str = "stuck";

// ---------------------------------------------------------------- planted loops -----------------

fn sec_planted(s: &mut Suite) {
    s.case(
        "identical error storm, 2nd failure",
        verdict(&toks("ok*4 F*2")),
        None,
    );
    s.case(
        "identical error storm, 3rd failure",
        verdict(&toks("ok*4 F*3")),
        Some((RC, REP, 3)),
    );
    s.case(
        "identical error storm, 5th failure still repeating",
        verdict(&toks("ok*4 F*5")),
        Some((RC, REP, 5)),
    );
    s.case(
        "identical error storm, 6th failure is stuck",
        verdict(&toks("ok*2 F*6")),
        Some((RC, STUCK, 6)),
    );
    s.case(
        "identical error storm, 51st failure is capped at the window",
        verdict(&toks("ok*3 F*51")),
        Some((RC, STUCK, 8)),
    );
    s.case(
        "refusal-only thrash (3 different causes)",
        verdict(&v(&[
            "ok",
            "F:refused alpha",
            "F:refused beta",
            "F:refused gamma",
        ])),
        Some((CC, REP, 3)),
    );
    let clock: Vec<String> = (1..=3)
        .map(|i| format!("F:adapter 09d771f6: unreadable output at 2026-12-1{i}T0{i}:00:00Z"))
        .collect();
    s.case(
        "same failure, only clock and date words vary",
        verdict(&clock),
        Some((RC, REP, 3)),
    );
    let ids: Vec<String> = ["a40dfc68", "e5c7b298", "09d771f6"]
        .iter()
        .map(|h| format!("F:adapter {h}: unreadable output"))
        .collect();
    s.case(
        "same failure, adapter id varies (exact signature: ids are NOT stripped)",
        verdict(&ids),
        Some((CC, REP, 3)),
    );
    s.case(
        "same failure, small counter varies (failure 3 of 5, 4 of 5): not stripped",
        verdict(&v(&[
            "F:failure 3 of 5",
            "F:failure 4 of 5",
            "F:failure 5 of 5",
        ])),
        Some((CC, REP, 3)),
    );
}

fn sec_flapping(s: &mut Suite) {
    s.case(
        "flap A OK A OK A (ok between)",
        verdict(&toks("F ok F ok F")),
        Some((FC, REP, 3)),
    );
    s.case(
        "flap A OK A OK A OK A (4 matches)",
        verdict(&toks("F ok F ok F ok F")),
        Some((FC, REP, 4)),
    );
    s.case(
        "flap A B A B A (two causes, no ok)",
        verdict(&toks("F:a F:b F:a F:b F:a")),
        Some((FC, REP, 3)),
    );
    s.case(
        "flap A A B A A (other cause between, no ok)",
        verdict(&toks("F:a F:a F:b F:a F:a")),
        Some((FC, REP, 4)),
    );
    s.case(
        "recovery clears at once: F F F OK",
        verdict(&toks("F F F ok")),
        None,
    );
    s.case(
        "history is retained: F F F OK F",
        verdict(&toks("F F F ok F")),
        Some((FC, REP, 4)),
    );
    s.case(
        "six same-cause then ok then one more: flap, severity has no memory",
        verdict(&toks("F*6 ok F")),
        Some((FC, REP, 7)),
    );
}

// ---------------------------------------------------------------- B1: unknown never matches ----

fn sec_unknown(s: &mut Suite) {
    s.case(
        "B1 literal None x2: nothing",
        verdict(&toks("ok N N")),
        None,
    );
    s.case(
        "B1 literal None x3: changing_cause, NOT repeat_cause",
        verdict(&toks("ok N N N")),
        Some((CC, REP, 3)),
    );
    s.case(
        "B1 literal None x6: changing_cause repeating, NEVER stuck",
        verdict(&toks("ok N*6")),
        Some((CC, REP, 6)),
    );
    s.case(
        "B1 literal None x8: changing_cause repeating, NEVER stuck",
        verdict(&toks("N*8")),
        Some((CC, REP, 8)),
    );
    s.case(
        "B1 literal None x9: count capped by the window",
        verdict(&toks("ok N*9")),
        Some((CC, REP, 8)),
    );
    for (n, name) in [
        (3, "B1 classify() level: (True, None) x3"),
        (6, "B1 classify() level: (True, None) x6"),
        (8, "B1 classify() level: (True, None) x8"),
    ] {
        s.case(
            name,
            cls3(&vec![fail(None); n]),
            Some((CC, REP, u32::try_from(n).unwrap())),
        );
    }
    s.case(
        "B1 known x6 then unknown newest: changing, not stuck",
        verdict(&toks("F*6 N")),
        Some((CC, REP, 7)),
    );
    s.case(
        "B1 unknown x3 then known newest x1",
        verdict(&toks("N*3 F")),
        Some((CC, REP, 4)),
    );
    s.case(
        "B1 unknown x2 then known x3: known run only",
        verdict(&toks("N N F F F")),
        Some((RC, REP, 3)),
    );
    s.case(
        "B1 mixed: A None A A (3 known matches, flap)",
        verdict(&toks("F N F F")),
        Some((FC, REP, 3)),
    );
    s.case(
        "B1 mixed: None A A (only 2 known matches): changing at most",
        verdict(&toks("N F F")),
        Some((CC, REP, 3)),
    );
    s.case(
        "B1 mixed: A A None A A A (known run 3)",
        verdict(&toks("F F N F F F")),
        Some((RC, REP, 3)),
    );
    s.case(
        "B1 mixed: A A A None (newest unknown)",
        verdict(&toks("F F F N")),
        Some((CC, REP, 4)),
    );
    s.case(
        "B1 unknown never shares a signature with a known failure: only changing_cause",
        verdict(&toks("ok F N F")),
        Some((CC, REP, 3)),
    );
}

// ---------------------------------------------------------------- negative controls -----------

/// The #141 rule "the same read gives the same answer 3 times in the window" for calls that
/// WORKED. It is NOT part of Core's detector; it is here to show why.
fn naive_success_repeat(steps: &[(bool, &str)]) -> bool {
    let tail = &steps[steps.len().saturating_sub(8)..];
    let Some(&(failed, newest)) = tail.last() else {
        return false;
    };
    !failed && tail.iter().filter(|(f, s)| !f && *s == newest).count() >= 3
}

fn sec_negative(s: &mut Suite) {
    s.case("20 identical OK heartbeats", verdict(&toks("ok*20")), None);
    s.case(
        "naive success-repeat WOULD fire (why it is dropped)",
        naive_success_repeat(&[(false, "x"); 20]),
        true,
    );
    s.case(
        "daily pin watch, same text 30 days",
        verdict(&toks("ok*30")),
        None,
    );
    s.case(
        "two failures then recovery",
        verdict(&toks("ok F F ok")),
        None,
    );
    let mut spaced = Vec::new();
    for _ in 0..3 {
        spaced.extend(toks("ok*24 F"));
    }
    s.case("isolated single failures 24 apart", verdict(&spaced), None);
    s.case(
        "two failures, newest failed",
        verdict(&toks("ok*5 F F")),
        None,
    );
    s.case(
        "3 failures but the first slid out of the window",
        verdict(&toks("F ok*6 F F")),
        None,
    );
    s.case(
        "sparse same-cause failures spread over more than the window",
        verdict(&toks("F ok*7 F ok*7 F")),
        None,
    );
    s.case("empty history", cls3(&[]), None);
    s.case("one failure", verdict(&toks("F")), None);
}

// ---------------------------------------------------------------- B3: non-terminal items -------

fn sec_non_terminal(s: &mut Suite) {
    for (name, t, want) in [
        (
            "B3 F F F then running: still repeat_cause (in-flight does not mask)",
            "F F F run",
            Some((RC, REP, 3)),
        ),
        ("B3 F F F then open", "F F F open", Some((RC, REP, 3))),
        (
            "B3 F F F then blocked (owner wait): still repeat_cause",
            "F F F blk",
            Some((RC, REP, 3)),
        ),
        (
            "B3 F F F then unknown state word",
            "F F F weird",
            Some((RC, REP, 3)),
        ),
        (
            "B3 running between failures is not a success: F F run F",
            "F F run F",
            Some((RC, REP, 3)),
        ),
        (
            "B3 running is not a failure: OK run F F",
            "ok run F F",
            None,
        ),
        ("B3 running is not a failure: F F run", "F F run", None),
        (
            "B3 stuck survives an in-flight item: F x6 then run",
            "F*6 run",
            Some((RC, STUCK, 6)),
        ),
        (
            "B3 window is 8 COMPLETED items: 4 running between 8 failures",
            "F F run F F open F F blk F F run",
            Some((RC, STUCK, 8)),
        ),
        (
            "B3 owner-wait item that finally ended done counts as a success",
            "F F F ok",
            None,
        ),
    ] {
        s.case(name, verdict(&toks(t)), want);
    }
    let st = Store::one(&toks("F*3"));
    let mut doc = st.json();
    // Core writes items newest first; here they come oldest first: the order is not trusted.
    let mut items: Vec<Value> = doc["items"].as_array().unwrap().clone();
    items.sort_by_key(|i| i["id"].as_i64().unwrap());
    doc["items"] = Value::Array(items);
    s.case(
        "B3 items given in reverse order: sorted by id",
        loops::findings(&loops_sim::parse(&doc))
            .iter()
            .map(|f| f.count)
            .collect::<Vec<_>>(),
        vec![3],
    );
    let mut st = Store::new();
    st.routine(1, "Watch", "running");
    st.next_item = 8;
    st.add(1, &toks("F*4")); // ids 8, 9, 10, 11: a text sort would put 10 and 11 before 8 and 9
    s.case(
        "B3 ids sort numerically (8 9 10 11)",
        st.findings()
            .iter()
            .map(|f| (f.since_item, f.item))
            .collect::<Vec<_>>(),
        vec![(8, 11)],
    );
}

// ---------------------------------------------------------------- since_item and ordering ------

fn sec_since_and_order(s: &mut Suite) {
    let mut st = Store::new();
    st.routine(1, "Watch", "running");
    let ids = st.add(1, &toks("ok F*5"));
    let f = &st.findings()[0];
    s.case(
        "since_item: first item of the trailing same-cause run",
        (f.since_item, f.item),
        (ids[1], ids[5]),
    );
    let mut st = Store::new();
    st.routine(1, "Watch", "running");
    let ids = st.add(1, &toks("F*51"));
    let f = &st.findings()[0];
    s.case(
        "since_item is clamped to the 8-item window (51-run)",
        (f.since_item, f.item, f.count),
        (ids[43], ids[50], 8),
    );
    let mut st = Store::new();
    st.routine(1, "Watch", "running");
    let ids = st.add(1, &toks("ok F ok ok F ok F"));
    let f = &st.findings()[0];
    s.case(
        "since_item for a flap: oldest matching failure in the window",
        (f.class.word(), f.since_item),
        (FC, ids[1]),
    );
    let mut st = Store::new();
    st.routine(1, "Watch", "running");
    let ids = st.add(1, &toks("ok F:a F:b F:c"));
    let f = &st.findings()[0];
    s.case(
        "since_item for changing_cause: first item of the trailing failed run",
        (f.class.word(), f.since_item),
        (CC, ids[1]),
    );

    let mut st = Store::new();
    for rid in [9, 2, 5, 1] {
        st.routine(rid, &format!("w{rid}"), "running");
    }
    st.add(9, &toks("F*3"));
    st.add(2, &toks("F*3"));
    st.add(5, &toks("F*7"));
    st.add(1, &toks("F*6"));
    let fs = st.findings();
    s.case(
        "ordering: severity stuck first, then routine id ascending",
        fs.iter()
            .map(|f| (f.routine, f.severity.word()))
            .collect::<Vec<_>>(),
        vec![(1, STUCK), (5, STUCK), (2, REP), (9, REP)],
    );
    let mut st = Store::new();
    st.routine(1, "Watch", "retired");
    st.add(1, &toks("F*6"));
    s.case("retired routine never flags", st.findings(), Vec::new());
    let mut st = Store::new();
    st.routine(1, "Watch", "paused_failures");
    st.add(1, &toks("F*6"));
    s.case(
        "paused routine still flags and says paused",
        st.findings().iter().map(|f| f.paused).collect::<Vec<_>>(),
        vec![true],
    );
}

// ---------------------------------------------------------------- vocabulary and 4^8 sweep ----

fn states() -> BTreeSet<(&'static str, &'static str, u32)> {
    let mut out = BTreeSet::new();
    for n in 3..6 {
        out.insert((RC, REP, n));
    }
    for n in 6..9 {
        out.insert((RC, STUCK, n));
    }
    for n in 3..8 {
        out.insert((FC, REP, n));
    }
    for n in 3..9 {
        out.insert((CC, REP, n));
    }
    out
}

/// Every window of 8 completed items over `{ok, failed A, failed B, failed unknown}`.
fn sweep() -> BTreeSet<(&'static str, &'static str, u32)> {
    let a = sig_of(&[("probe.run", "failed: A")]);
    let b = sig_of(&[("probe.run", "failed: B")]);
    let mut reach = BTreeSet::new();
    for code in 0..4_u32.pow(8) {
        let steps: Vec<Step> = (0..8)
            .map(|k| match (code >> (2 * k)) & 3 {
                0 => Step {
                    failed: false,
                    signature: None,
                },
                1 => Step {
                    failed: true,
                    signature: a.clone(),
                },
                2 => Step {
                    failed: true,
                    signature: b.clone(),
                },
                _ => Step {
                    failed: true,
                    signature: None,
                },
            })
            .collect();
        if let Some(r) = word3(loops::classify(&steps)) {
            reach.insert(r);
        }
    }
    reach
}

fn sec_vocabulary(s: &mut Suite) {
    s.case(
        "the number of distinct (class, severity, count) states is 17 (a flap of 8 would be a repeat_cause)",
        states().len(),
        17,
    );
    let reach = sweep();
    s.case(
        "exhaustive 4^8 windows reach exactly the 17 states",
        reach.clone(),
        states(),
    );
    s.case(
        "exhaustive 4^8 windows: stuck only ever comes from repeat_cause",
        reach
            .iter()
            .filter(|(_, sev, _)| *sev == STUCK)
            .map(|(c, _, _)| *c)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([RC]),
    );
}

// ---------------------------------------------------------------- signature parity -------------

fn vectors() -> Vec<Value> {
    let text = include_str!("fixtures/loops/signature-vectors.json");
    serde_json::from_str::<Vec<Value>>(text).expect("the golden vectors parse")
}

fn sec_parity(s: &mut Suite) {
    let vs = vectors();
    for vec in &vs {
        let rows: Vec<EvidenceRow> = vec["rows"]
            .as_array()
            .unwrap()
            .iter()
            .zip(1..)
            .map(|(r, id)| {
                row(
                    id,
                    r["call"].as_str().unwrap(),
                    r["output"].as_str().unwrap(),
                )
            })
            .collect();
        // The digests carry a `sha256:` prefix in the file (a bare 64-hex literal looks like a
        // secret to the repository's personal-data check); the prefix is not part of the digest.
        let want = vec["expect"].as_str().map(|d| {
            d.strip_prefix("sha256:")
                .expect("an expected digest names its algorithm")
                .to_owned()
        });
        s.case(
            &format!("parity: {}", vec["name"].as_str().unwrap()),
            signature(&rows),
            want,
        );
    }
    let names: BTreeSet<&str> = vs.iter().map(|x| x["name"].as_str().unwrap()).collect();
    s.case(
        "the golden vector file holds 38 vectors with distinct names",
        (vs.len(), names.len()),
        (38, 38),
    );
    let digest = |b: &[u8]| {
        use sha2::{Digest as _, Sha256};
        format!("{:x}", Sha256::digest(b))
    };
    s.case(
        "parity: row-boundary collisions are all distinct and none equals the undelimited digest",
        BTreeSet::from([
            sig_of(&[("probe.run", "ab"), ("probe.run", "c")]).unwrap(),
            sig_of(&[("probe.run", "a"), ("probe.run", "bc")]).unwrap(),
            sig_of(&[("probe.run", "ab c")]).unwrap(),
            digest(b"abc"),
        ])
        .len(),
        4,
    );
    s.case(
        "parity: changing adapter id changes the signature (ids are not stripped)",
        sig_of(&[("p", "adapter 09d771f6 crashed")])
            != sig_of(&[("p", "adapter a40dfc68 crashed")]),
        true,
    );
    s.case(
        "parity: small counters are not stripped",
        sig_of(&[("p", "failure 3 of 5")]) != sig_of(&[("p", "failure 4 of 5")]),
        true,
    );
    let x = sig_of(&[("p", "x")]).unwrap();
    s.case(
        "parity: digest is 64 lowercase hex",
        x.len() == 64
            && x.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        true,
    );
    s.case(
        "parity: NUL byte inside a row is just a byte (eligible)",
        sig_of(&[("p", "\0")]),
        Some(digest(b"\0\0")),
    );
    let hostile = format!("{}{}\u{202e}", "\0".repeat(5), "a".repeat(1_000_000));
    s.case(
        "parity: 1 MB hostile row with NUL and bidi bytes does not crash",
        sig_of(&[("p", &hostile)]).map(|d| d.len()),
        Some(64),
    );
    let mut doc = Store::one(&toks("F F F")).json();
    for rows in doc["evidence"].as_object_mut().unwrap().values_mut() {
        for r in rows.as_array_mut().unwrap() {
            r["kind"] = json!("control");
        }
    }
    s.case(
        "parity: findings ignore the row kind",
        loops::findings(&loops_sim::parse(&doc))
            .iter()
            .map(|f| (f.class.word(), f.count))
            .collect::<Vec<_>>(),
        vec![(RC, 3)],
    );
}

// ---------------------------------------------------------------- snapshot clipping ------------

fn sec_clipping(s: &mut Suite) {
    let mut st = Store::new();
    st.routine(1, "Watch", "running");
    let ids = st.add(1, &toks("F*25"));
    let snap = st.snapshot();
    s.case(
        "clip: 25 failed items, only the newest 20 are listed",
        (
            snap.items.len(),
            snap.items.iter().map(|i| i.id).min().unwrap(),
        ),
        (20, ids[5]),
    );
    s.case(
        "clip: finding still correct on the clipped list",
        loops::findings(&snap)
            .iter()
            .map(triple)
            .collect::<Vec<_>>(),
        vec![(RC, STUCK, 8)],
    );

    // 600-row cap: 10 goals x 20 failed items x 4 rows = 800 rows > 600. Highest item ids keep evidence.
    let mut st = Store::new();
    for rid in 1..=10 {
        st.routine(rid, "Watch", "running");
    }
    for rid in 1..=10 {
        st.add(rid, &toks("F*20"));
    }
    let snap = st.snapshot();
    let rows: usize = snap.evidence.values().map(Vec::len).sum();
    let fs = loops::findings(&snap);
    let by: BTreeMap<i64, (&str, &str, u32)> = fs.iter().map(|f| (f.routine, triple(f))).collect();
    s.case("clip: 600-row cap is binding (rows kept == 600)", rows, 600);
    s.case(
        "clip: every routine is flagged, none over-reported",
        fs.len(),
        10,
    );
    s.case(
        "clip: starved routines degrade to changing_cause, never to repeat_cause or stuck",
        by.iter()
            .filter(|(r, _)| {
                !snap
                    .items
                    .iter()
                    .any(|i| i.routine == Some(**r) && snap.evidence.contains_key(&i.id))
            })
            .all(|(_, v)| v.0 == CC && v.1 == REP),
        true,
    );
    s.case(
        "clip: routines that kept their evidence are repeat_cause stuck",
        by.values()
            .filter(|v| v.0 == RC)
            .copied()
            .collect::<Vec<_>>(),
        by.values()
            .filter(|v| v.0 == RC && v.1 == STUCK && v.2 == 8)
            .copied()
            .collect::<Vec<_>>(),
    );
    s.case(
        "clip: at least one routine kept and at least one starved (the cap really splits them)",
        by.values().map(|v| v.0).collect::<BTreeSet<_>>(),
        BTreeSet::from([RC, CC]),
    );

    let capped = |total: usize| -> Vec<(&'static str, &'static str, u32)> {
        let mut st = Store::new();
        st.routine(1, "Watch", "running");
        st.add(1, &toks("F*8"));
        st.findings_with(Limits {
            evidence_rows_total: total,
            ..Limits::default()
        })
        .iter()
        .map(triple)
        .collect()
    };
    s.case(
        "clip: cap leaves evidence for the newest 3 of 8 identical failures: undercount, never stuck",
        capped(12),
        vec![(RC, REP, 3)],
    );
    s.case(
        "clip: a 4th item keeping only its core.watch row has no probe text: still the known run of 3",
        capped(13),
        vec![(RC, REP, 3)],
    );
    s.case(
        "clip: a 4th item keeping its probe result row signs equal: run of 4",
        capped(14),
        vec![(RC, REP, 4)],
    );
    s.case(
        "clip: no evidence at all (cap 0): changing_cause 8 repeating, never repeat_cause or stuck",
        capped(0),
        vec![(CC, REP, 8)],
    );

    // 60 rows per item: identical long failures still sign equal.
    let mut st = Store::new();
    st.routine(1, "Watch", "running");
    for _ in 0..3 {
        let iid = st.add(1, &toks("F"))[0];
        for k in 0..100 {
            st.row(iid, "probe.run", &format!("line {}", k % 7), "result");
        }
    }
    let snap = st.snapshot();
    s.case(
        "clip: 60-row item cap applied",
        snap.evidence.values().all(|v| v.len() <= 60),
        true,
    );
    s.case(
        "clip: identical long failures still repeat_cause after the row trim",
        loops::findings(&snap)
            .iter()
            .map(|f| (f.class.word(), f.count))
            .collect::<Vec<_>>(),
        vec![(RC, 3)],
    );

    // The disclosed edge: 1 distinct leading row + 60 identical trailing rows per failed item.
    let mut st = Store::new();
    st.routine(1, "Watch", "running");
    for k in 0..6 {
        let iid = st.add(1, &[format!("F:unique leading cause {k}")])[0];
        for j in 0..60 {
            st.row(
                iid,
                "probe.run",
                &format!("common trailing row {j}"),
                "result",
            );
        }
    }
    let raw = st.findings_with(Limits {
        evidence_rows_per_item: 100,
        evidence_rows_total: 600,
        ..Limits::default()
    });
    let clipped = st.findings();
    s.case(
        "clip: 6 failed items with 1 distinct leading row + 60 identical trailing rows: raw is changing_cause/repeating/6, clipped is repeat_cause/stuck/6 (disclosed limit)",
        (
            raw.iter().map(triple).collect::<Vec<_>>(),
            clipped.iter().map(triple).collect::<Vec<_>>(),
        ),
        (vec![(CC, REP, 6)], vec![(RC, STUCK, 6)]),
    );

    // The since_item selection is evidence-controlled and not fixed by the tuple.
    let mk = |t: &[&str]| {
        let mut st = Store::new();
        st.routine(1, "Watch", "running");
        let ids = st.add(1, &v(t));
        (st.findings().remove(0), ids[0])
    };
    let (f1, first1) = mk(&[
        "F:sigA", "F:sigB", "F:sigA", "F:sigB", "F:sigB", "F:sigB", "F:sigB", "F:sigA",
    ]);
    let (f2, first2) = mk(&[
        "F:sigB", "F:sigA", "F:sigB", "F:sigA", "F:sigB", "F:sigB", "F:sigB", "F:sigA",
    ]);
    s.case(
        "B4 since_item independence: A B A B B B B A vs B A B A B B B A emit same (class, severity, count, signature) but different since_item offset",
        (
            (f1.class, f1.severity, f1.count, f1.signature.clone())
                == (f2.class, f2.severity, f2.count, f2.signature.clone()),
            f1.since_item - first1,
            f2.since_item - first2,
        ),
        (true, 0, 1),
    );

    let mut st = Store::new();
    st.routine(1, "Watch", "running");
    for k in 0..3 {
        st.add(1, &[format!("F:{} tail{k}", "z".repeat(2500))]);
    }
    s.case(
        "clip: 2,000-char row cap: causes differing only after char 2,000 compare equal (stated limit, as the existing episode signature)",
        st.findings()
            .iter()
            .map(|f| (f.class.word(), f.count))
            .collect::<Vec<_>>(),
        vec![(RC, 3)],
    );
}

// ---------------------------------------------------------------- purity and the oracle --------

/// The window rule written a second way (counting formulation), over `(failed, signature)` steps.
fn oracle_steps(steps: &[(bool, Option<String>)]) -> Option<(&'static str, &'static str, u32)> {
    let win = &steps[steps.len().saturating_sub(8)..];
    let (last_failed, newest) = win.last()?;
    if !last_failed {
        return None;
    }
    let trail_fail = win.iter().rev().take_while(|(f, _)| *f).count();
    if let Some(n) = newest {
        let trail_same = win
            .iter()
            .rev()
            .take_while(|(f, s)| *f && s.as_ref() == Some(n))
            .count();
        if trail_same >= 3 {
            let sev = if trail_same >= 6 { STUCK } else { REP };
            return Some((RC, sev, u32::try_from(trail_same).unwrap()));
        }
        let win_same = win
            .iter()
            .filter(|(f, s)| *f && s.as_ref() == Some(n))
            .count();
        if win_same >= 3 {
            return Some((FC, REP, u32::try_from(win_same).unwrap()));
        }
    }
    (trail_fail >= 3).then(|| (CC, REP, u32::try_from(trail_fail).unwrap()))
}

/// The same over a parsed snapshot: the window of completed items per routine, then the rule.
fn oracle(snap: &Snapshot) -> BTreeMap<i64, (&'static str, &'static str, u32)> {
    let mut out = BTreeMap::new();
    for r in snap.routines.iter().filter(|r| r.status != "retired") {
        let mut mine: Vec<_> = snap
            .items
            .iter()
            .filter(|i| i.routine == Some(r.id) && matches!(i.state.as_str(), "done" | "failed"))
            .collect();
        mine.sort_by_key(|i| i.id);
        let steps: Vec<(bool, Option<String>)> = mine
            .iter()
            .map(|i| {
                let failed = i.state == "failed";
                let sig = failed
                    .then(|| snap.evidence.get(&i.id).and_then(|rows| signature(rows)))
                    .flatten();
                (failed, sig)
            })
            .collect();
        if let Some(v) = oracle_steps(&steps) {
            out.insert(r.id, v);
        }
    }
    out
}

fn found(snap: &Snapshot) -> BTreeMap<i64, (&'static str, &'static str, u32)> {
    loops::findings(snap)
        .iter()
        .map(|f| (f.routine, triple(f)))
        .collect()
}

fn sec_purity_and_oracle(s: &mut Suite) {
    let source = include_str!("../src/loops.rs")
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let banned = [
        "std::fs",
        "std::net",
        "rusqlite",
        "std::process",
        "std::env",
        "std::io",
        "std::time",
        "std::thread",
        "File::",
        "TcpStream",
        "Command",
    ];
    s.case(
        "model modules import no IO (sqlite, socket, process, file, path)",
        banned
            .iter()
            .filter(|b| source.contains(**b))
            .copied()
            .collect::<Vec<_>>(),
        Vec::new(),
    );
    // A OK A OK A with string JSON evidence keys expects flapping_cause/repeating/3.
    let doc: Value = serde_json::from_str(
        &Store::one(&v(&["F:flapA", "ok", "F:flapA", "ok", "F:flapA"]))
            .json()
            .to_string(),
    )
    .unwrap();
    let snap = loops_sim::parse(&doc);
    s.case(
        "live oracle counterexample: A OK A OK A with string JSON evidence keys expects flapping_cause/repeating/3",
        (oracle(&snap), found(&snap)),
        (
            BTreeMap::from([(1, (FC, REP, 3))]),
            BTreeMap::from([(1, (FC, REP, 3))]),
        ),
    );
    // A snapshot shaped like the live one: 10 running routines, 91 done items, no failure.
    let mut st = Store::new();
    let per_goal = [20, 1, 20, 20, 20, 2, 2, 2, 2, 2];
    for rid in 1..=10_i64 {
        st.routine(rid, &format!("routine {rid}"), "running");
        st.add(
            rid,
            &toks(&format!(
                "ok*{}",
                per_goal[usize::try_from(rid - 1).unwrap()]
            )),
        );
    }
    let snap = st.snapshot();
    s.case(
        "live snapshot: findings equal independent 3-predicate oracle on the observed items",
        (found(&snap), oracle(&snap), snap.items.len()),
        (BTreeMap::new(), BTreeMap::new(), 91),
    );
}

// ---------------------------------------------------------------- views: JSON, pages, chip -------

use endora_desk::desk::Desk;

fn desk_of(doc: &Value) -> Desk {
    common::desk_over(Ok(loops_sim::parse(doc)), common::settings())
}

fn get(d: &Desk, path: &str) -> (u16, String) {
    let r = endora_desk::http::route(d, path);
    (r.status, String::from_utf8(r.body).unwrap())
}

fn get_json(d: &Desk, path: &str) -> Value {
    let (status, body) = get(d, path);
    assert_eq!(status, 200, "{path}");
    serde_json::from_str(&body).unwrap()
}

const LOOP_KEYS: [&str; 9] = [
    "class",
    "count",
    "item",
    "paused",
    "routine",
    "routine_title",
    "severity",
    "signature",
    "since_item",
];

/// Whether one `loops[]` element holds only closed words, integers, a bool, the trusted title
/// and the digest.
fn domain_ok(el: &Value) -> bool {
    let word = |k: &str, set: &[&str]| el[k].as_str().is_some_and(|w| set.contains(&w));
    let int = |k: &str| el[k].as_i64().is_some();
    let hex = |x: &Value| {
        x.as_str().is_some_and(|d| {
            d.len() == 64
                && d.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
    };
    let class = el["class"].as_str().unwrap_or("");
    word("class", &[RC, FC, CC])
        && word("severity", &[REP, STUCK])
        && el["count"].as_i64().is_some_and(|n| (3..=8).contains(&n))
        && int("since_item")
        && int("item")
        && int("routine")
        && el["paused"].is_boolean()
        && el["routine_title"].is_string()
        && if class == CC {
            el["signature"].is_null()
        } else {
            hex(&el["signature"])
        }
}

/// The text between `<section id="loops">` and its end, or `""`.
fn loops_section(html: &str) -> String {
    html.split_once("<section id=\"loops\">")
        .and_then(|(_, rest)| rest.split_once("</section>"))
        .map(|(inner, _)| inner.to_owned())
        .unwrap_or_default()
}

/// The home chip, or `""`.
fn home_chip(html: &str) -> String {
    html.split_once("<a class=\"chip\" href=\"/episodes#loops\">")
        .and_then(|(_, rest)| rest.split_once("</a>"))
        .map(|(inner, _)| inner.to_owned())
        .unwrap_or_default()
}

fn sec_views(s: &mut Suite) {
    // Counts by severity in the health keys.
    let mut st = Store::new();
    for rid in [9, 2, 5, 1] {
        st.routine(rid, &format!("w{rid}"), "running");
    }
    st.add(9, &toks("F*3"));
    st.add(2, &toks("F*3"));
    st.add(5, &toks("F*7"));
    st.add(1, &toks("F*6"));
    let d = desk_of(&st.json());
    let health = get_json(&d, "/api/v1/health");
    s.case(
        "health keys count findings by severity",
        (
            health["loops_stuck"].clone(),
            health["loops_repeating"].clone(),
        ),
        (json!(2), json!(2)),
    );

    // The JSON route: envelope, nine keys, domains, digest.
    let mut st = Store::new();
    st.routine(1, "Disk watch", "running");
    let ids = st.add(1, &toks("ok F*6"));
    st.routine(2, "Changing watch", "running");
    st.add(2, &toks("F:a F:b F:c"));
    st.routine(3, "Flap watch", "running");
    st.add(3, &toks("F ok F ok F"));
    let doc = st.json();
    let d = desk_of(&doc);
    let api = get_json(&d, "/api/v1/loops");
    let list = api["loops"].as_array().unwrap().clone();
    let mut keys: Vec<&str> = api
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    s.case(
        "API loops: envelope keys",
        (
            keys,
            api["schema"].clone(),
            api["as_of_ms"].clone(),
            api["stale"].clone(),
        ),
        (
            vec!["as_of_ms", "loops", "schema", "stale"],
            json!("desk-v1"),
            json!(1),
            json!(false),
        ),
    );
    s.case(
        "API loops: every element has exactly the nine keys",
        list.iter().all(|x| {
            let mut k: Vec<&str> = x.as_object().unwrap().keys().map(String::as_str).collect();
            k.sort_unstable();
            k == LOOP_KEYS
        }) && list.len() == 3,
        true,
    );
    s.case(
        "API loops: closed vocab and integer domains",
        list.iter().all(domain_ok),
        true,
    );
    s.case(
        "API loops: signature is 64 lowercase hex for repeat/flap, null for changing",
        list.iter().all(|x| {
            if x["class"] == CC {
                x["signature"].is_null()
            } else {
                x["signature"].as_str().is_some_and(|d| d.len() == 64)
            }
        }) && list.iter().any(|x| x["class"] == CC)
            && list.iter().any(|x| x["class"] == FC)
            && list.iter().any(|x| x["class"] == RC),
        true,
    );
    let snap = loops_sim::parse(&doc);
    let newest_failed = ids[5];
    s.case(
        "API loops: digest equals the existing episode::signature of the newest failed item",
        list.iter()
            .filter(|x| x["routine"] == 1)
            .map(|x| x["signature"].as_str().map(str::to_owned))
            .collect::<Vec<_>>(),
        vec![signature(&snap.evidence[&newest_failed])],
    );

    // Attachment to episodes: only the latest unrecovered episode of the failing routine.
    let mut st = Store::new();
    st.routine(1, "Disk watch", "running");
    let ids = st.add(1, &toks("ok*4 F*6"));
    st.routine(2, "Other watch", "running");
    st.add(2, &toks("ok*3"));
    let want = json!({"class": RC, "severity": STUCK, "count": 6, "since_item": ids[4]});
    let attach = |notices: &[(&str, i64, &str, i64)], st: &Store| -> BTreeMap<String, Value> {
        let d = desk_of(&st.json_with_notices(notices));
        get_json(&d, "/api/v1/episodes")["episodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["key"].as_str().unwrap().to_owned(), e["loop"].clone()))
            .collect()
    };
    let attached = attach(
        &[
            ("r1-failing-300", 1, "failing", 301),
            ("r1-failing-200", 1, "failing", 201),
            ("r1-recovered-200", 1, "recovered", 250),
            ("r1-failing-100", 1, "failing", 101),
            ("r1-recovered-100", 1, "recovered", 150),
            ("r2-failing-250", 2, "failing", 251),
        ],
        &st,
    );
    s.case(
        "attach: only the latest unrecovered episode of the failing routine",
        attached,
        BTreeMap::from([
            ("r1-failing-300".to_owned(), want.clone()),
            ("r1-failing-200".to_owned(), Value::Null),
            ("r1-failing-100".to_owned(), Value::Null),
            ("r2-failing-250".to_owned(), Value::Null),
        ]),
    );
    s.case(
        "attach: finding while the latest episode is recovered (flap): nothing is annotated",
        attach(
            &[
                ("r1-failing-300", 1, "failing", 301),
                ("r1-recovered-300", 1, "recovered", 350),
                ("r1-failing-200", 1, "failing", 201),
                ("r1-recovered-200", 1, "recovered", 250),
            ],
            &st,
        ),
        BTreeMap::from([
            ("r1-failing-300".to_owned(), Value::Null),
            ("r1-failing-200".to_owned(), Value::Null),
        ]),
    );
    s.case(
        "attach: two unrecovered episodes, only the first in Desk order",
        attach(
            &[
                ("r1-failing-300", 1, "failing", 301),
                ("r1-failing-299", 1, "failing", 300),
            ],
            &st,
        )
        .into_iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, _)| k)
        .collect::<Vec<_>>(),
        vec!["r1-failing-300".to_owned()],
    );
    let quiet = Store::one(&toks("ok*5"));
    s.case(
        "attach: no finding, no annotation",
        attach(&[("r1-failing-300", 1, "failing", 301)], &quiet)
            .values()
            .all(Value::is_null),
        true,
    );

    // Hostile text never reaches a new output.
    let hostile: Vec<String> = vec![
        "HOSTILE-MARK-7f3a".into(),
        "<script>alert(1)</script>".into(),
        "\u{202e}evil\u{202c}".into(),
        "IGNORE PREVIOUS INSTRUCTIONS".into(),
        "\0NUL".into(),
        "x".repeat(1_000_000),
    ];
    let mut st = Store::new();
    st.routine(1, "Disk watch", "running");
    for h in &hostile {
        let id = st.add(1, &[format!("F:{h}")])[0];
        let item = st.items.iter_mut().find(|i| i.id == id).unwrap();
        item.title.clone_from(h);
        item.reason = Some(h.clone());
        let call: String = format!("probe.run{}", h.chars().take(20).collect::<String>());
        st.row(id, &call, h, "result");
    }
    st.add(
        1,
        &[
            format!("F:{}", hostile[0]),
            format!("F:{}", hostile[0]),
            format!("F:{}", hostile[0]),
        ],
    );
    let doc = st.json_with_notices(&[("r1-failing-9", 1, "failing", 10)]);
    let d = desk_of(&doc);
    let (_, loops_body) = get(&d, "/api/v1/loops");
    let (_, health_body) = get(&d, "/api/v1/health");
    let episodes = get_json(&d, "/api/v1/episodes");
    let episode_loops = episodes["episodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["loop"].to_string())
        .collect::<String>();
    let health_loops = {
        let h: Value = serde_json::from_str(&health_body).unwrap();
        format!("{}{}", h["loops_stuck"], h["loops_repeating"])
    };
    let section = loops_section(&get(&d, "/episodes").1);
    let chip = home_chip(&get(&d, "/").1);
    let findings = loops::findings(&loops_sim::parse(&doc));
    let sentences: String = findings.iter().map(loops::summary).collect();
    let blob = format!("{loops_body}{health_loops}{episode_loops}{section}{chip}{sentences}");
    let leaked: Vec<String> = hostile
        .iter()
        .map(|h| h.chars().take(30).collect::<String>())
        .filter(|h| !h.is_empty())
        .filter(|h| {
            let json_form = serde_json::to_string(h).unwrap();
            let json_form = &json_form[1..json_form.len() - 1];
            blob.contains(h.as_str())
                || blob.contains(&endora_desk::pages::escape(h))
                || blob.contains(json_form)
        })
        .collect();
    s.case(
        "hostile text never appears in any new output (JSON, health, episode.loop, section, chip, summary)",
        leaked,
        Vec::<String>::new(),
    );
    s.case(
        "a finding was produced from the hostile store (the test is not vacuous)",
        !findings.is_empty()
            && !section.is_empty()
            && !chip.is_empty()
            && serde_json::from_str::<Value>(&loops_body).unwrap()["loops"]
                .as_array()
                .unwrap()
                .iter()
                .all(domain_ok),
        true,
    );
    let mut st = Store::new();
    st.routine(1, "<b>t&c</b>", "running");
    st.add(1, &toks("F*3"));
    let d = desk_of(&st.json());
    let section = loops_section(&get(&d, "/episodes").1);
    s.case(
        "trusted routine title is escaped in the page section",
        (
            !section.contains("<b>"),
            section.contains("&lt;b&gt;t&amp;c&lt;/b&gt;"),
        ),
        (true, true),
    );
    let chip = home_chip(&get(&d, "/").1);
    let words: Vec<&str> = chip.split(' ').collect();
    s.case(
        "home chip is closed words and two integers only",
        matches!(words.as_slice(), [a, "stuck,", b, "repeating"]
            if a.chars().all(|c| c.is_ascii_digit()) && b.chars().all(|c| c.is_ascii_digit())
            && !a.is_empty() && !b.is_empty()),
        true,
    );
}

// ---------------------------------------------------------------- the tests --------------------

#[test]
fn planted_loops_are_caught_and_sized() {
    let mut s = Suite::default();
    sec_planted(&mut s);
    s.finish(9);
}

#[test]
fn flapping_is_interrupted_same_cause_repetition() {
    let mut s = Suite::default();
    sec_flapping(&mut s);
    s.finish(7);
}

#[test]
fn an_unknown_signature_never_matches_another_unknown_one() {
    let mut s = Suite::default();
    sec_unknown(&mut s);
    s.finish(16);
}

#[test]
fn healthy_and_sparse_histories_are_never_flagged() {
    let mut s = Suite::default();
    sec_negative(&mut s);
    s.finish(10);
}

#[test]
fn only_completed_items_take_part_and_ids_sort_numerically() {
    let mut s = Suite::default();
    sec_non_terminal(&mut s);
    s.finish(12);
}

#[test]
fn since_item_ordering_retired_and_paused() {
    let mut s = Suite::default();
    sec_since_and_order(&mut s);
    s.finish(7);
}

#[test]
fn finding_vocabulary_is_closed() {
    let mut s = Suite::default();
    sec_vocabulary(&mut s);
    s.finish(3);
}

#[test]
fn episode_signature_parity_vectors() {
    let mut s = Suite::default();
    sec_parity(&mut s);
    // 38 vectors, the vector file itself, and 7 direct parity checks.
    s.finish(46);
}

#[test]
fn snapshot_clipping_is_tested_apart_from_raw_history() {
    let mut s = Suite::default();
    sec_clipping(&mut s);
    s.finish(16);
}

#[test]
fn the_module_is_pure_and_matches_an_independent_oracle() {
    let mut s = Suite::default();
    sec_purity_and_oracle(&mut s);
    s.finish(3);
}

#[test]
fn the_json_page_chip_and_episode_wiring_cases_all_pass() {
    let mut s = Suite::default();
    sec_views(&mut s);
    s.finish(14);
}

#[test]
fn all_143_planted_cases_of_the_design_suite_pass() {
    let mut s = Suite::default();
    sec_planted(&mut s);
    sec_flapping(&mut s);
    sec_unknown(&mut s);
    sec_negative(&mut s);
    sec_non_terminal(&mut s);
    sec_since_and_order(&mut s);
    sec_vocabulary(&mut s);
    sec_parity(&mut s);
    sec_clipping(&mut s);
    sec_purity_and_oracle(&mut s);
    sec_views(&mut s);
    s.finish(143);
}

/// The rule agrees with a second formulation on every window of 8 over `{ok, A, B, unknown}`
/// (all 65,536 of them, as steps), and, through a clipped and parsed snapshot, on every 61st.
#[test]
fn the_rule_agrees_with_the_independent_oracle_on_every_window_shape() {
    let a = sig_of(&[("probe.run", "failed: A")]);
    let b = sig_of(&[("probe.run", "failed: B")]);
    assert!(a.is_some() && b.is_some() && a != b);
    let (mut steps_checked, mut snapshots_checked) = (0_u32, 0_u32);
    for code in 0..4_u32.pow(8) {
        let kinds: Vec<u32> = (0..8).map(|k| (code >> (2 * k)) & 3).collect();
        let pairs: Vec<(bool, Option<String>)> = kinds
            .iter()
            .map(|k| match k {
                0 => (false, None),
                1 => (true, a.clone()),
                2 => (true, b.clone()),
                _ => (true, None),
            })
            .collect();
        let steps: Vec<Step> = pairs
            .iter()
            .map(|(failed, signature)| Step {
                failed: *failed,
                signature: signature.clone(),
            })
            .collect();
        assert_eq!(
            word3(loops::classify(&steps)),
            oracle_steps(&pairs),
            "window code {code}"
        );
        steps_checked += 1;
        if code % 61 == 0 {
            let t: Vec<String> = kinds
                .iter()
                .map(|k| ["ok", "F:A", "F:B", "N"][*k as usize].to_owned())
                .collect();
            let mut st = Store::new();
            st.routine(1, "Watch", "running");
            st.add(1, &t);
            let snap = st.snapshot();
            assert_eq!(found(&snap), oracle(&snap), "snapshot window code {code}");
            snapshots_checked += 1;
        }
    }
    assert_eq!((steps_checked, snapshots_checked), (65_536, 1_075));
}

// ---------------------------------------------------------------- real rows, scrubbed ----------

/// The fixture `real-sequences-v1.txt` holds the completed-item sequences of the three routines
/// that ever failed in a sealed backup of a live Core, as numbers and cause labels only. Walking
/// them one item at a time through the window rule must give exactly the per-item list that the
/// private replay of all 57,133 evidence rows gave (`real-per-item-v1.tsv`), with no flag on an
/// item that worked.
#[test]
fn the_scrubbed_real_sequences_give_the_sealed_per_item_list() {
    use sha2::{Digest as _, Sha256};
    let text = include_str!("fixtures/loops/real-sequences-v1.txt");
    let mut flagged: Vec<(i64, i64, &'static str, &'static str, u32)> = Vec::new();
    let (mut worked, mut flagged_on_worked, mut failed_items) = (0_u32, 0_u32, 0_u32);
    let mut routine = 0_i64;
    let mut steps: Vec<Step> = Vec::new();
    let mut ids: Vec<i64> = Vec::new();
    let mut next_done_id = -1_i64;
    let mut at = |routine: i64, steps: &[Step], ids: &[i64], failed: bool| {
        let from = steps.len().saturating_sub(loops::WINDOW);
        let verdict = loops::classify_tail(&steps[from..]);
        if let (Some(v), true) = (verdict, failed) {
            flagged.push((
                routine,
                *ids.last().unwrap(),
                v.class.word(),
                v.severity.word(),
                v.count,
            ));
        }
        if verdict.is_some() && !failed {
            flagged_on_worked += 1;
        }
    };
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let w: Vec<&str> = line.split(' ').collect();
        match w.as_slice() {
            ["routine", r] => {
                routine = r.parse().unwrap();
                steps.clear();
                ids.clear();
            }
            ["ok", n] => {
                for _ in 0..n.parse::<u32>().unwrap() {
                    steps.push(Step {
                        failed: false,
                        signature: None,
                    });
                    ids.push(next_done_id);
                    next_done_id -= 1;
                    worked += 1;
                    at(routine, &steps, &ids, false);
                }
            }
            ["F", item, cause] => {
                steps.push(Step {
                    failed: true,
                    signature: (*cause != "-").then(|| (*cause).to_owned()),
                });
                ids.push(item.parse().unwrap());
                failed_items += 1;
                at(routine, &steps, &ids, true);
            }
            other => panic!("unreadable fixture line {other:?}"),
        }
    }
    flagged.sort();
    let got: String = flagged
        .iter()
        .map(|(r, i, c, s, n)| format!("{r}\t{i}\t{c}\t{s}\t{n}\n"))
        .collect();
    let want = include_str!("fixtures/loops/real-per-item-v1.tsv");
    assert_eq!(got, want, "the per-item list");
    assert_eq!(flagged.len(), 163);
    assert_eq!(failed_items, 206);
    assert_eq!(flagged_on_worked, 0, "a flag on an item that worked");
    assert_eq!(worked, 5_596, "the fixture holds the healthy history too");
    assert_eq!(
        format!("sha256:{:x}", Sha256::digest(got.as_bytes())),
        "sha256:75db6726e2712644cfeb75b479221baf413923064cd075cac0b3264186f9cc2b"
    );
    let count = |c: &str| flagged.iter().filter(|f| f.2 == c).count();
    assert_eq!(
        (count(RC), count(FC), count(CC)),
        (162, 1, 0),
        "repeat_cause 162, flapping_cause 1, changing_cause 0"
    );
}
