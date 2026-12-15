//! Work #240, Slice 2a: a contract refusal is a function of its closed class only. An adapter (or
//! any capability) chooses fact names, word values and failure facts; none of those bytes may reach
//! the refusal text, the evidence row, the failed item's reason, the `desk-v1` snapshot, or the
//! text the Desk advisor is asked about. The retained checked facts of an accepted or failed answer
//! are a different, deliberate channel and are not part of this projection.

mod common;
use common::{actor_named, owner};
use std::sync::{Arc, Mutex};

use endora_foundation::application::{
    CallFailure, CallOutput, Capability, Core, NewGoal, Outcome, SnapshotLimits,
};
use endora_foundation::domain::{CallSpec, Criterion, Fact, Field, ItemId, ItemState, PolicyRow};
use endora_foundation::infrastructure::ManualClock;
use endora_kernel::{Reversibility, Tier};
use serde_json::Value;

struct Stub {
    spec: CallSpec,
    next: Mutex<Result<CallOutput, CallFailure>>,
}
impl Capability for Stub {
    fn offers(&self) -> Vec<CallSpec> {
        vec![self.spec.clone()]
    }
    fn call(&self, _call: &str, _input: &str) -> Result<CallOutput, CallFailure> {
        self.next.lock().unwrap().clone()
    }
}

fn declared() -> CallSpec {
    let mut s = CallSpec::new("x.run", Reversibility::Observe);
    s.facts = vec![
        Field::int("exit"),
        Field::bool("up"),
        Field::word("tests", &["pass", "fail"]),
    ];
    s
}

fn setup(next: Result<CallOutput, CallFailure>) -> (Core, ItemId) {
    let stub = Arc::new(Stub {
        spec: declared(),
        next: Mutex::new(next),
    });
    let mut core = Core::in_memory(Arc::new(ManualClock::new(1))).unwrap();
    core.register(stub).unwrap();
    core.set_overall_cap(&owner(&core), 100).unwrap();
    let g = core
        .add_goal(
            &owner(&core),
            NewGoal {
                title: "t".into(),
                why: "w".into(),
                criteria: vec![Criterion {
                    text: "c".into(),
                    check: None,
                }],
                scope: vec!["x.run".into()],
                tier: Tier::Internal,
                spend_cap_micros: 100,
            },
        )
        .unwrap();
    core.grant(
        &owner(&core),
        PolicyRow {
            actor: "p".into(),
            call: "x.run".into(),
            band: Reversibility::Observe,
            tier: Tier::Internal,
            max_uses_per_item: None,
        },
    )
    .unwrap();
    let item = core.add_item(g, "i").unwrap();
    core.start(&actor_named("runner"), item).unwrap();
    (core, item)
}

fn ok_with(facts: Vec<Fact>) -> Result<CallOutput, CallFailure> {
    let mut o = CallOutput::text("ok");
    o.facts = facts;
    Ok(o)
}

fn failing_with(facts: Vec<Fact>) -> Result<CallOutput, CallFailure> {
    Err(CallFailure {
        profile: None,
        reason: "adapter 00000000: partial".into(),
        cost_micros: None,
        facts,
    })
}

/// A deterministic corpus of plain tokens (the adapter gate admits `[a-z0-9_]` names and
/// `[a-z0-9_-]` words up to 32 characters). At least 12 characters, so a payload can never be a
/// substring of the trusted words of a refusal by accident.
fn tokens(n: usize, alphabet: &str) -> Vec<String> {
    let a: Vec<char> = alphabet.chars().collect();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    (0..n)
        .map(|_| {
            let len = 12 + (next() % 21) as usize;
            (0..len)
                .map(|_| a[(next() % a.len() as u64) as usize])
                .collect()
        })
        .collect()
}

const NAME_ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz0123456789_";
const WORD_ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz0123456789_-";

const UNDECLARED: &str = "a fact that x.run does not declare";
const OFF_LIST: &str = "fact field tests is not a valid word of [pass, fail]";

// ---- the pure contract check: 1000 payloads per path ----------------------------------------

#[test]
fn l1_an_undeclared_fact_name_is_never_printed() {
    let spec = declared();
    for name in tokens(1000, NAME_ALPHABET) {
        for fact in [
            Fact::int(&name, 1),
            Fact::bool(&name, true),
            Fact::word(&name, "pass"),
        ] {
            let e = spec.check_facts(&[fact]).unwrap_err();
            assert_eq!(e, UNDECLARED, "{name}");
        }
    }
}

#[test]
fn l2_an_off_list_word_value_is_never_printed() {
    let spec = declared();
    for word in tokens(1000, WORD_ALPHABET) {
        let e = spec.check_facts(&[Fact::word("tests", &word)]).unwrap_err();
        assert_eq!(e, OFF_LIST, "{word}");
    }
}

#[test]
fn a_word_with_stray_whitespace_stays_its_own_closed_class() {
    let spec = declared();
    for w in [" pass", "pass ", "\tfail"] {
        let e = spec.check_facts(&[Fact::word("tests", w)]).unwrap_err();
        assert_eq!(e, "fact tests is not on its declared list", "{w:?}");
    }
}

#[test]
fn the_wrong_type_of_a_declared_fact_names_only_the_declared_field() {
    let spec = declared();
    let e = spec.check_facts(&[Fact::word("exit", "zero")]).unwrap_err();
    assert_eq!(e, "fact exit is not of its declared type");
}

// ---- the whole pipeline: Core, SQLite, the desk-v1 snapshot ----------------------------------

/// Every place the refusal can land, as one text per place.
fn destinations(core: &Core, item: ItemId, outcome: &Outcome) -> Vec<(String, String)> {
    let mut places = Vec::new();
    if let Outcome::Contract(why) = outcome {
        places.push(("outcome".to_owned(), why.clone()));
    }
    for e in core.store().evidence_tail(50).unwrap() {
        places.push((format!("evidence {} {}", e.id, e.call), e.output));
    }
    let item_row = core.store().item(item).unwrap();
    places.push((
        "item reason".to_owned(),
        item_row.reason.clone().unwrap_or_default(),
    ));
    places.push((
        "snapshot".to_owned(),
        core.desk_snapshot(SnapshotLimits::default()).unwrap(),
    ));
    places
}

fn assert_no_payload(core: &Core, item: ItemId, outcome: &Outcome, payload: &str) {
    for (place, text) in destinations(core, item, outcome) {
        assert!(!text.contains(payload), "{payload} reached {place}: {text}");
    }
}

#[test]
fn an_undeclared_name_in_an_ok_answer_is_a_closed_contract_refusal_end_to_end() {
    for name in tokens(12, NAME_ALPHABET) {
        let (core, item) = setup(ok_with(vec![Fact::int(&name, 1)]));
        let o = core.call(&actor_named("p"), item, "x.run", "").unwrap();
        assert!(
            matches!(&o, Outcome::Contract(w) if w == UNDECLARED),
            "{o:?}"
        );
        assert_eq!(core.store().item(item).unwrap().state, ItemState::Failed);
        assert_no_payload(&core, item, &o, &name);
    }
}

#[test]
fn an_undeclared_name_in_a_fact_bearing_failure_is_a_closed_contract_refusal_end_to_end() {
    for name in tokens(12, NAME_ALPHABET) {
        let (core, item) = setup(failing_with(vec![Fact::int(&name, 1)]));
        let o = core.call(&actor_named("p"), item, "x.run", "").unwrap();
        assert!(
            matches!(&o, Outcome::Contract(w) if w == UNDECLARED),
            "{o:?}"
        );
        assert_no_payload(&core, item, &o, &name);
    }
}

#[test]
fn an_off_list_word_in_an_ok_answer_is_a_closed_contract_refusal_end_to_end() {
    for word in tokens(12, WORD_ALPHABET) {
        let (core, item) = setup(ok_with(vec![Fact::word("tests", &word)]));
        let o = core.call(&actor_named("p"), item, "x.run", "").unwrap();
        assert!(matches!(&o, Outcome::Contract(w) if w == OFF_LIST), "{o:?}");
        assert_no_payload(&core, item, &o, &word);
    }
}

#[test]
fn an_off_list_word_in_a_fact_bearing_failure_is_a_closed_contract_refusal_end_to_end() {
    for word in tokens(12, WORD_ALPHABET) {
        let (core, item) = setup(failing_with(vec![Fact::word("tests", &word)]));
        let o = core.call(&actor_named("p"), item, "x.run", "").unwrap();
        assert!(matches!(&o, Outcome::Contract(w) if w == OFF_LIST), "{o:?}");
        assert_no_payload(&core, item, &o, &word);
    }
}

#[test]
fn a_valid_fact_bearing_failure_still_keeps_its_checked_facts() {
    let (core, item) = setup(failing_with(vec![Fact::word("tests", "pass")]));
    let o = core.call(&actor_named("p"), item, "x.run", "").unwrap();
    assert!(matches!(o, Outcome::Failed(_)), "{o:?}");
    let rows = core.store().evidence_tail(10).unwrap();
    assert!(
        rows.iter().any(|e| e.output.contains("[facts] tests=pass")),
        "{rows:?}"
    );
}

// ---- the clip marker --------------------------------------------------------------------------

#[test]
fn a_clipped_row_says_what_was_kept_and_never_how_long_the_rest_was() {
    let long = "a".repeat(3_000);
    let mut out = CallOutput::text(&long);
    out.facts = vec![];
    let (core, item) = setup(Ok(out));
    let o = core.call(&actor_named("p"), item, "x.run", "").unwrap();
    assert!(matches!(o, Outcome::Done(_)), "{o:?}");
    let limits = SnapshotLimits {
        evidence_chars_per_row: 100,
        ..SnapshotLimits::default()
    };
    let snap: Value = serde_json::from_str(&core.desk_snapshot(limits).unwrap()).unwrap();
    assert_eq!(snap["schema"], "desk-v1");
    let rows = snap["evidence"][item.0.to_string()].as_array().unwrap();
    let clipped: Vec<&str> = rows
        .iter()
        .filter_map(|r| r["output"].as_str())
        .filter(|t| t.contains("[truncated"))
        .collect();
    assert_eq!(clipped.len(), 1, "{rows:?}");
    let expected = format!("{}\n[truncated: kept 100 characters]", "a".repeat(100));
    assert_eq!(clipped[0], expected);
    assert!(!clipped[0].contains("3000"), "{}", clipped[0]);
}
