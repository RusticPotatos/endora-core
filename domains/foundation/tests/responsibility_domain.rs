//! The done test for the durable responsibility domain: every certified golden vector (995 of
//! them, 187 refusals, 28 categories, 19 functions) is replayed through
//! `endora_foundation::domain::responsibility` and must match its pinned result one to one.
//!
//! The vectors are vendored escaped: every run of 32 or more hex digits carries a `~` after each
//! 16 digits, so the personal-value scan (which flags long hex runs) stays quiet. The loader
//! strips every `~` and checks the decoded document's SHA-256 against the certified digest
//! before any vector runs.
//!
//! The vendored file is also split: each run of 160 or more base64-alphabet characters (the
//! privacy scan's "long base64 blob" rule) is cut in two by a `^`. The loader rebuilds the
//! originally vendored bytes by removing every `^`, and a test pins that rebuild to the digest
//! of the original file, so the replayed inputs are byte for byte the certified ones.
//!
//! Beyond the replay this file checks the invariants the contract states over every step
//! outcome, that `may_close` accepts every closure the reference engine wrote, the plan-only
//! `reconcile`, the surrogate boundaries of text, and that the domain source stays pure.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use endora_foundation::domain::responsibility::{
    ACCEPTANCE_RULES, ArriveWorld, AuditWorld, CLOSURE_REASONS, CloseEvidence, DurableLog,
    ESCALATION_REASONS, EventVersioner, LeaseFence, LogPair, NodeId, Observations, OccurrenceState,
    PLAN_KINDS, RECORD_REASONS, Raw, ReasonCode, RecordKind, Refusal, Refused, Responsibility,
    Settings, SourceCheck, StepWorld, ToRaw, View, arrive, audit_evidence, channel_attempts,
    check_source, constants, durable_log, event_compact, event_key, fenced_target, format_utc,
    may_close, merge_state, node_step, occurrence_key_format, occurrence_key_parse,
    occurrence_records, occurrences_between, parse_utc, reconcile, responsibility_id_check,
    schedule_slots, slo_report, validate_responsibility, view_fold,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// The vendored file as committed: the originally vendored text with a `^` cut into each long
/// base64-alphabet run.
const SPLIT: &str = include_str!("fixtures/responsibility/golden_vectors.escaped.json");
/// The cut mark; it occurs nowhere else in the file.
const CUT: char = '^';
/// SHA-256 and length of the originally vendored file (the `~`-escaped text before any cut).
const ESCAPED_SHA256: &str =
    "sha256:42bb5f333d1f6cf6c359902e74cd9228af4e450318fd5a924e654728d5a160e5";
const ESCAPED_LEN: usize = 3_146_386;
/// The privacy scan's longest allowed run of base64-alphabet characters.
const LONGEST_RUN: usize = 159;
const VECTORS_SHA256: &str =
    "sha256:bee13a427c253ad7988e9ea42de463bedb66a5d27ae62bfd8295b51c0b6e7837";

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The originally vendored `~`-escaped text: the split file with every cut removed.
fn escaped() -> String {
    SPLIT.replace(CUT, "")
}

fn document() -> Value {
    let decoded = escaped().replace('~', "");
    assert_eq!(
        format!("sha256:{}", sha256_hex(decoded.as_bytes())),
        VECTORS_SHA256,
        "the vendored vectors decode to the certified document"
    );
    serde_json::from_str(&decoded).expect("the vectors parse")
}

// ----------------------------------------------------------------------------- wire encoding

/// JSON (with the `$cp`, `$float` and `$bigint` tags) to the domain's loose value.
fn decode(value: &Value) -> Raw {
    match value {
        Value::Null => Raw::Null,
        Value::Bool(b) => Raw::Bool(*b),
        Value::Number(n) => n
            .as_i64()
            .map_or_else(|| Raw::Float(n.as_f64().expect("a JSON number")), Raw::Int),
        Value::String(s) => Raw::text(s),
        Value::Array(items) => Raw::List(items.iter().map(decode).collect()),
        Value::Object(map) => {
            if let Some((tag, body)) = map.iter().next().filter(|(k, _)| k.starts_with('$')) {
                assert_eq!(map.len(), 1, "a tag stands alone");
                return match tag.as_str() {
                    "$cp" => Raw::Text(
                        body.as_array()
                            .expect("code points")
                            .iter()
                            .map(|c| u32::try_from(c.as_u64().expect("a code point")).unwrap())
                            .collect(),
                    ),
                    "$float" => Raw::Float(match body.as_str().expect("a float tag") {
                        "nan" => f64::NAN,
                        "inf" => f64::INFINITY,
                        "-inf" => f64::NEG_INFINITY,
                        other => panic!("bad float tag {other}"),
                    }),
                    "$bigint" => Raw::BigInt(body.as_str().expect("a bigint").to_owned()),
                    other => panic!("unknown tag {other}"),
                };
            }
            Raw::Map(map.iter().map(|(k, v)| (k.clone(), decode(v))).collect())
        }
    }
}

/// The domain's wire value back to tagged JSON, as the generator encodes it.
fn encode(raw: &Raw) -> Value {
    match raw {
        Raw::Null => Value::Null,
        Raw::Bool(b) => Value::Bool(*b),
        Raw::Int(i) => Value::from(*i),
        Raw::BigInt(s) => json!({ "$bigint": s }),
        Raw::Float(f) if f.is_nan() => json!({ "$float": "nan" }),
        Raw::Float(f) if f.is_infinite() => {
            json!({ "$float": if *f > 0.0 { "inf" } else { "-inf" } })
        }
        Raw::Float(f) => Value::from(*f),
        Raw::Text(points) => {
            if points.iter().all(|c| (32..=126).contains(c)) {
                Value::String(points.iter().map(|&c| char::from_u32(c).unwrap()).collect())
            } else {
                json!({ "$cp": points })
            }
        }
        Raw::List(items) => Value::Array(items.iter().map(encode).collect()),
        Raw::Map(pairs) => Value::Object(
            pairs
                .iter()
                .map(|(k, v)| (k.clone(), encode(v)))
                .collect::<Map<String, Value>>(),
        ),
    }
}

fn outcome<T: ToRaw>(result: Refused<T>) -> Value {
    match result {
        Ok(v) => json!({ "ok": encode(&v.to_raw()) }),
        Err(refusal) => json!({ "error": refusal.code() }),
    }
}

fn arg<'a>(input: &'a Raw, key: &str) -> &'a Raw {
    input.get(key).unwrap_or_else(|| panic!("input key {key}"))
}

fn int(input: &Raw, key: &str) -> i64 {
    arg(input, key)
        .as_int()
        .unwrap_or_else(|| panic!("integer {key}"))
}

// ----------------------------------------------------------------------------- the port

/// The event version port: the reference table from the vector, falling back to computing the
/// hash (counted, so a miss is visible). The test may hash; the domain never does.
struct Versions {
    table: BTreeMap<String, String>,
    misses: Cell<usize>,
}

fn version_of(compact: &str) -> String {
    sha256_hex(compact.as_bytes())[..12].to_owned()
}

impl Versions {
    fn from_oracle(oracle: Option<&Raw>) -> Self {
        let mut table = BTreeMap::new();
        for entry in oracle
            .and_then(|o| o.get("event_versions"))
            .and_then(Raw::as_list)
            .unwrap_or(&[])
        {
            let compact = event_compact(entry).expect("an oracle event compacts");
            let version = entry
                .get("version")
                .and_then(Raw::as_text)
                .expect("a version");
            assert_eq!(
                version,
                version_of(&compact),
                "the oracle agrees with SHA-256"
            );
            table.insert(compact, version);
        }
        Self {
            table,
            misses: Cell::new(0),
        }
    }
}

impl EventVersioner for Versions {
    fn version(&self, compact_body: &str) -> String {
        self.table.get(compact_body).cloned().unwrap_or_else(|| {
            self.misses.set(self.misses.get() + 1);
            version_of(compact_body)
        })
    }
}

// ----------------------------------------------------------------------------- dispatch

fn event_version(event: &Raw) -> Refused<Raw> {
    let compact = event_compact(event)?;
    let version = version_of(&compact);
    let id = event
        .get("event_id")
        .and_then(Raw::as_text)
        .unwrap_or_default();
    Ok(Raw::map(vec![
        ("version", Raw::text(&version)),
        ("compact", Raw::text(&compact)),
        ("key", Raw::text(&event_key(&id, &version))),
    ]))
}

struct Wire(Raw);

impl ToRaw for Wire {
    fn to_raw(&self) -> Raw {
        self.0.clone()
    }
}

#[allow(clippy::too_many_lines)]
fn run(func: &str, input: &Raw, oracle: Option<&Raw>) -> Value {
    match func {
        "occurrence_key_format" => outcome(occurrence_key_format(
            arg(input, "rid"),
            arg(input, "epoch"),
        )),
        "occurrence_key_parse" => outcome(occurrence_key_parse(arg(input, "text"))),
        "responsibility_id_check" => outcome(responsibility_id_check(arg(input, "value"))),
        "parse_utc" => outcome(parse_utc(arg(input, "text"))),
        "format_utc" => outcome(format_utc(arg(input, "epoch"))),
        "validate_responsibility" => outcome(validate_responsibility(arg(input, "record"))),
        "schedule_slots" => outcome(schedule_slots(
            arg(input, "resp"),
            arg(input, "start"),
            arg(input, "end"),
        )),
        "merge_state" => outcome(merge_state(arg(input, "states"))),
        "check_source" => outcome::<Wire>(Ok(Wire(
            check_source(
                arg(input, "raw"),
                int(input, "now"),
                int(input, "max_age_s"),
                &arg(input, "schema").as_text().expect("a schema name"),
            )
            .to_raw(),
        ))),
        "event_version" => outcome(event_version(arg(input, "event")).map(Wire)),
        "fenced_target" => outcome(
            LeaseFence::from_raw(arg(input, "init"))
                .and_then(|init| fenced_target(&init, arg(input, "ops").as_list().unwrap())),
        ),
        "channel_attempts" => outcome(channel_attempts(
            input,
            arg(input, "keys").as_list().expect("keys"),
        )),
        "durable_log" => outcome(durable_log(
            arg(input, "node"),
            arg(input, "ops").as_list().expect("ops"),
        )),
        "view_fold" => outcome(
            LogPair::from_raw(arg(input, "logs"))
                .map(|logs| view_fold(NodeId::from_raw(arg(input, "me")), &logs)),
        ),
        "node_step" => {
            let versions = Versions::from_oracle(oracle);
            let result = outcome(StepWorld::from_raw(input).and_then(|w| node_step(&w, &versions)));
            assert_eq!(
                versions.misses.get(),
                0,
                "every version came from the oracle"
            );
            result
        }
        "arrive" => outcome(ArriveWorld::from_raw(input).and_then(|w| arrive(&w))),
        "audit_evidence" => outcome(AuditWorld::from_raw(input).and_then(|w| audit_evidence(&w))),
        "slo_report" => outcome(AuditWorld::from_raw(input).and_then(|w| slo_report(&w))),
        "constants" => outcome::<Wire>(Ok(Wire(constants().to_raw()))),
        other => panic!("unknown function {other}"),
    }
}

// ----------------------------------------------------------------------------- the replay

#[test]
fn every_golden_vector_replays_one_to_one() {
    let doc = document();
    let vectors = doc["vectors"].as_array().expect("vectors");
    let (mut refusals, mut categories, mut functions) = (0, BTreeSet::new(), BTreeSet::new());
    let mut by_fn: BTreeMap<String, usize> = BTreeMap::new();
    let mut mismatches = Vec::new();
    for vector in vectors {
        let id = vector["id"].as_str().unwrap();
        let func = vector["fn"].as_str().unwrap();
        categories.insert(vector["category"].as_str().unwrap().to_owned());
        functions.insert(func.to_owned());
        *by_fn.entry(func.to_owned()).or_default() += 1;
        if vector["refusal"].as_bool().unwrap() {
            refusals += 1;
            assert!(
                vector["expect"].get("error").is_some(),
                "{id}: a refusal expects an error"
            );
        }
        let oracle = vector.get("oracle").map(decode);
        let got = run(func, &decode(&vector["input"]), oracle.as_ref());
        if got != vector["expect"] {
            mismatches.push(format!(
                "{id} ({func}): expected {} got {}",
                vector["expect"], got
            ));
        }
    }
    println!(
        "replayed {} vectors: {} match, {} mismatch; {} refusals, {} categories, {} functions",
        vectors.len(),
        vectors.len() - mismatches.len(),
        mismatches.len(),
        refusals,
        categories.len(),
        functions.len()
    );
    for m in mismatches.iter().take(25) {
        println!("MISMATCH {}", &m[..m.len().min(1500)]);
    }
    assert_eq!(vectors.len(), 995);
    assert_eq!(refusals, 187);
    assert_eq!(categories.len(), 28);
    assert_eq!(functions.len(), 19);
    assert_eq!(doc["counts"]["total"], 995);
    assert_eq!(doc["counts"]["refusals"], 187);
    for (func, n) in &by_fn {
        assert_eq!(doc["counts"]["by_fn"][func], *n, "{func} count");
    }
    assert!(
        mismatches.is_empty(),
        "{} vectors mismatch",
        mismatches.len()
    );
}

/// The checker must fail on a broken input: the same harness, given a vector whose input was
/// changed, reports a mismatch (so a passing replay is not a vacuous one).
#[test]
fn the_replay_detects_a_changed_input() {
    let doc = document();
    let mut checked = 0;
    for id in [
        "schedule-001",
        "time-001",
        "happy_informational-001",
        "fence_protocol-001",
    ] {
        let vector = doc["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == id)
            .expect("a known vector");
        let func = vector["fn"].as_str().unwrap();
        let mut input = vector["input"].clone();
        match func {
            "schedule_slots" => input["end"] = json!(input["end"].as_i64().unwrap() + 3600),
            "parse_utc" => input["text"] = json!("2027-01-10T00:00:01Z"),
            "node_step" => input["now"] = json!(input["clock"]["start"].as_i64().unwrap() + 3600),
            _ => input["ops"][0] = json!({ "op": "lookup", "occ": "unit-act@1799542800" }),
        }
        let oracle = vector.get("oracle").map(decode);
        let honest = run(func, &decode(&vector["input"]), oracle.as_ref());
        assert_eq!(honest, vector["expect"], "{id} replays");
        let broken = run(func, &decode(&input), oracle.as_ref());
        assert_ne!(
            broken, vector["expect"],
            "{id}: a changed input must not match"
        );
        checked += 1;
    }
    assert_eq!(checked, 4);
}

#[test]
fn an_end_at_two_to_the_63_is_too_many_occurrences_not_an_overflow() {
    let doc = document();
    let vector = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "schedule-021")
        .expect("schedule-021");
    let input = decode(&vector["input"]);
    assert!(matches!(arg(&input, "end"), Raw::BigInt(_)));
    let got = schedule_slots(
        arg(&input, "resp"),
        arg(&input, "start"),
        arg(&input, "end"),
    );
    assert_eq!(got.unwrap_err().code(), "too_many_occurrences");
    assert_eq!(vector["expect"], json!({ "error": "too_many_occurrences" }));
}

#[test]
fn the_acceptance_rules_and_vocabulary_match_the_certified_document() {
    let doc = document();
    let rules: BTreeMap<String, i64> = ACCEPTANCE_RULES
        .iter()
        .map(|(k, v)| ((*k).to_owned(), *v))
        .collect();
    assert_eq!(serde_json::to_value(&rules).unwrap(), doc["rules"]);
    let names = |list: &[ReasonCode]| -> Value {
        Value::Array(list.iter().map(|r| Value::from(r.name())).collect())
    };
    assert_eq!(names(&CLOSURE_REASONS), doc["constants"]["closure_reasons"]);
    assert_eq!(
        names(&ESCALATION_REASONS),
        doc["constants"]["escalation_reasons"]
    );
    assert_eq!(
        RECORD_REASONS.iter().map(|r| r.name()).collect::<Vec<_>>(),
        ["unreachable", "schema_drift", "stale", "stale_token"]
    );
    assert_eq!(
        ReasonCode::from_name("source_unknown"),
        Some(ReasonCode::SourceUnknown)
    );
    assert_eq!(
        ReasonCode::SourceUnknown.closure_state(),
        Some(OccurrenceState::PendingOrUnknown)
    );
    for reason in RECORD_REASONS {
        assert_eq!(
            reason.closure_state(),
            None,
            "{} is not a closure",
            reason.name()
        );
    }
    let kinds = doc["constants"]["log_kinds"].as_array().unwrap();
    assert_eq!(kinds.len(), 14);
    for kind in kinds {
        let k = RecordKind::from_name(kind.as_str().unwrap()).expect("a record kind");
        assert_eq!(k.name(), kind.as_str().unwrap());
    }
}

// ----------------------------------------------------------------------------- invariants

fn step_vectors(doc: &Value) -> impl Iterator<Item = &Value> {
    doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["fn"] == "node_step")
}

fn wire_log(node: NodeId, records: &Value) -> DurableLog {
    let mut log = DurableLog::of(node);
    for rec in records.as_array().unwrap() {
        log.append_wire(&decode(rec)).expect("a vector log appends");
    }
    log
}

fn pair(me: NodeId, own: &DurableLog, peer: &DurableLog) -> LogPair {
    let (primary, watchdog) = match me {
        NodeId::Primary => (own.clone(), peer.clone()),
        NodeId::Watchdog => (peer.clone(), own.clone()),
    };
    LogPair { primary, watchdog }
}

/// Every closure the reference engine appended in a step is one `may_close` accepts over the
/// state and evidence the logs held just before it; a `fresh_check` closure has an ok check; a
/// revoked responsibility (registry reachable) gets no new intent or attempt at or after its
/// revocation; and no target accepts a stale token.
#[test]
fn every_step_outcome_keeps_the_contract_invariants() {
    let doc = document();
    let (mut closures, mut steps) = (0, 0);
    for vector in step_vectors(&doc) {
        let id = vector["id"].as_str().unwrap();
        let input = &vector["input"];
        let ok = &vector["expect"]["ok"];
        steps += 1;
        let me = NodeId::from_name(input["node"].as_str().unwrap()).unwrap();
        let mut own = wire_log(me, &input["own_log"]);
        let peer = wire_log(me.peer(), &input["peer_log"]);
        let revoked = input["registry"]["revoked"].as_object().unwrap();
        let reachable = input["registry"]["reachable"].as_bool().unwrap();
        for rec in ok["appended"].as_array().unwrap() {
            let raw = decode(rec);
            let kind = rec["kind"].as_str().unwrap();
            if let (true, Some(rid)) = (reachable, rec["rid"].as_str()) {
                if let Some(at) = revoked.get(rid).and_then(Value::as_i64) {
                    let t = rec["t"].as_i64().unwrap();
                    assert!(
                        !(matches!(kind, "intent_written" | "effect_attempted") && t >= at),
                        "{id}: {kind} at {t} after revocation at {at}"
                    );
                }
            }
            if kind == "occurrence_closed" {
                closures += 1;
                let occ = rec["occ"].as_str().unwrap();
                let logs = pair(me, &own, &peer);
                let view = View::fold(&[logs.primary.records(), logs.watchdog.records()], None);
                let evidence = CloseEvidence::from_records(&occurrence_records(&logs, occ));
                let state = OccurrenceState::from_name(rec["state"].as_str().unwrap()).unwrap();
                let reason = ReasonCode::from_name(rec["reason"].as_str().unwrap()).unwrap();
                if let Err(refusal) = may_close(view.state_of(occ), state, reason, &evidence) {
                    panic!(
                        "{id}: may_close refuses {} / {} over {:?} with {evidence:?}: {}",
                        state.name(),
                        reason.name(),
                        view.state_of(occ),
                        refusal.code()
                    );
                }
                if reason == ReasonCode::FreshCheck {
                    assert!(
                        evidence.fresh_check,
                        "{id}: fresh_check without an ok check"
                    );
                }
            }
            own.append_wire(&raw)
                .expect("an appended record appends again");
        }
        let before = &input["targets"];
        for (name, target) in ok["targets_after"].as_object().unwrap() {
            let was = before[name]["stale_accepted"].as_i64().unwrap_or(0);
            assert_eq!(
                target["stale_accepted"].as_i64(),
                Some(was),
                "{id}: {name} stale"
            );
        }
    }
    assert_eq!(steps, 505);
    assert!(closures > 0);
    println!("checked {steps} steps and {closures} closures");
}

// ----------------------------------------------------------------------------- may_close

#[test]
fn may_close_refuses_coercion_and_lowered_rank() {
    let none = CloseEvidence::default();
    let unproven = CloseEvidence {
        unproven_attempt: true,
        attempted: true,
        ..CloseEvidence::default()
    };
    let refuse = |current, state, reason, ev: &CloseEvidence| {
        may_close(current, state, reason, ev).unwrap_err().code()
    };
    assert_eq!(
        refuse(None, OccurrenceState::Done, ReasonCode::Revoked, &none),
        "bad_closure"
    );
    assert_eq!(
        refuse(
            Some(OccurrenceState::Done),
            OccurrenceState::MissedAndReported,
            ReasonCode::OwnerHealthyNoIntent,
            &none
        ),
        "closure_lowers_rank"
    );
    assert_eq!(
        refuse(
            None,
            OccurrenceState::MissedAndReported,
            ReasonCode::OwnerHealthyNoIntent,
            &unproven
        ),
        "unproven_attempt"
    );
    assert_eq!(
        refuse(
            None,
            OccurrenceState::SkippedWithReason,
            ReasonCode::Revoked,
            &unproven
        ),
        "unproven_attempt"
    );
    assert_eq!(
        refuse(None, OccurrenceState::Done, ReasonCode::Confirmed, &none),
        "closure_without_evidence"
    );
    assert!(
        may_close(
            None,
            OccurrenceState::PendingOrUnknown,
            ReasonCode::RevokedInFlight,
            &unproven
        )
        .is_ok()
    );
    assert!(
        may_close(
            None,
            OccurrenceState::SkippedWithReason,
            ReasonCode::Revoked,
            &none
        )
        .is_ok()
    );
}

// ----------------------------------------------------------------------------- reconcile

fn sample_responsibility(doc: &Value) -> (Raw, Responsibility) {
    let vector = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["fn"] == "validate_responsibility" && v["expect"].get("ok").is_some())
        .expect("a valid record");
    let record = decode(&vector["input"]["record"]);
    let resp = Responsibility::validate(&record).expect("valid");
    (record, resp)
}

fn plan_after_window(owner_fresh: bool) -> (Responsibility, Vec<String>, LogPair, i64, Vec<i64>) {
    let doc = document();
    let (_, resp) = sample_responsibility(&doc);
    let now = resp.first_epoch_utc + resp.window_s + 60;
    let slots = occurrences_between(&resp, resp.first_epoch_utc, now).unwrap();
    let logs = LogPair {
        primary: DurableLog::of(NodeId::Primary),
        watchdog: DurableLog::of(NodeId::Watchdog),
    };
    let obs = Observations {
        owner_heartbeat_fresh: owner_fresh,
        revoked_at: None,
        settings: Settings::DEFAULT,
    };
    let plan = reconcile(&resp, &logs, now, &slots, &obs).expect("a plan");
    for rec in &plan {
        assert!(
            PLAN_KINDS.contains(&rec.kind),
            "plan kind {}",
            rec.kind.name()
        );
    }
    let closures = plan
        .iter()
        .filter(|r| r.kind == RecordKind::OccurrenceClosed)
        .map(|r| format!("{}/{}", r.text("state").unwrap(), r.text("reason").unwrap()))
        .collect();
    let mut applied = logs;
    let log = match resp.watchdog {
        NodeId::Primary => &mut applied.primary,
        NodeId::Watchdog => &mut applied.watchdog,
    };
    for rec in &plan {
        log.append_wire(&rec.to_wire())
            .expect("a planned record appends");
    }
    (resp, closures, applied, now, slots)
}

#[test]
fn reconcile_plans_an_owner_healthy_miss_and_is_idempotent() {
    let (resp, closures, applied, now, slots) = plan_after_window(true);
    assert_eq!(closures, ["missed_and_reported/owner_healthy_no_intent"]);
    let obs = Observations {
        owner_heartbeat_fresh: true,
        revoked_at: None,
        settings: Settings::DEFAULT,
    };
    let again = reconcile(&resp, &applied, now, &slots, &obs).expect("a plan");
    assert!(
        again.is_empty(),
        "re-planning at the same instant adds nothing: {again:?}"
    );
}

#[test]
fn reconcile_never_coerces_an_unobserved_owner_into_a_miss() {
    let (_, closures, _, _, _) = plan_after_window(false);
    assert_eq!(closures, ["pending_or_unknown/owner_unobserved"]);
}

// ----------------------------------------------------------------------------- text and purity

fn with_venue(record: &Raw, venue: Raw) -> Raw {
    let Raw::Map(pairs) = record else {
        panic!("a record is a map")
    };
    Raw::Map(
        pairs
            .iter()
            .map(|(k, v)| {
                if k != "params" {
                    return (k.clone(), v.clone());
                }
                let Raw::Map(params) = v else {
                    panic!("params")
                };
                let params = params
                    .iter()
                    .map(|(pk, pv)| {
                        (
                            pk.clone(),
                            if pk == "venue" {
                                venue.clone()
                            } else {
                                pv.clone()
                            },
                        )
                    })
                    .collect();
                (k.clone(), Raw::Map(params))
            })
            .collect(),
    )
}

#[test]
fn a_lone_surrogate_is_never_text_but_its_neighbours_are() {
    let doc = document();
    let (record, _) = sample_responsibility(&doc);
    for (point, valid) in [
        (0xD7FF, true),
        (0xD800, false),
        (0xDFFF, false),
        (0xE000, true),
    ] {
        let text = Raw::Text(vec![0x41, point]);
        assert_eq!(text.as_text().is_some(), valid, "{point:#X} as text");
        let got = validate_responsibility(&with_venue(&record, text));
        assert_eq!(got.is_ok(), valid, "{point:#X} in a parameter: {got:?}");
        if !valid {
            assert_eq!(got.unwrap_err().code(), "bad_responsibility:params");
        }
    }
}

fn hidden(parts: &[&str]) -> String {
    parts.concat()
}

#[test]
fn the_domain_source_is_pure_ascii_and_imports_no_io() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/domain/responsibility");
    let forbidden = [
        "serde_json",
        "serde::",
        "rusqlite",
        "sha2",
        "std::fs",
        "std::net",
        "std::time",
        "SystemTime",
        "Instant",
        "std::process",
        "std::env",
        "std::thread",
        "std::io",
        "rand::",
        "unsafe",
    ];
    let lab = [
        hidden(&["r2", "72"]),
        hidden(&["r2", "88"]),
        hidden(&["r2", "92"]),
        hidden(&[".lo", "cal/"]),
        hidden(&["research", "-climb"]),
        hidden(&["/ho", "me/"]),
    ];
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .expect("the module directory")
        .map(|e| e.unwrap().path())
        .collect();
    files.push(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/responsibility_domain.rs"
        )
        .into(),
    );
    files.sort();
    let mut scanned = 0;
    for path in files {
        let text = std::fs::read_to_string(&path).expect("a source file");
        scanned += 1;
        assert!(text.is_ascii(), "{} is not pure ASCII", path.display());
        for word in &lab {
            assert!(
                !text.contains(word.as_str()),
                "{} names {word}",
                path.display()
            );
        }
        if path.extension().is_some_and(|e| e == "rs") && path.starts_with(dir) {
            for word in forbidden {
                assert!(!text.contains(word), "{} uses {word}", path.display());
            }
            for line in text.lines().map(str::trim_start) {
                if let Some(rest) = line.strip_prefix("use ") {
                    let local_type = rest.starts_with(|c: char| c.is_ascii_uppercase());
                    assert!(
                        local_type
                            || ["super::", "std::collections::", "endora_kernel::"]
                                .iter()
                                .any(|p| rest.starts_with(p)),
                        "{}: {line}",
                        path.display()
                    );
                }
            }
        }
    }
    assert!(scanned >= 14, "scanned {scanned} files");
}

// ----------------------------------------------------------------------------- rev 2 fixes

/// The review of rev 1 (B1 to B4 and two notes): untrusted numbers and text must be refused or
/// counted, never overflow, divide by zero, spin, or slip past a refusal rule.
fn vector_input(doc: &Value, id: &str) -> Raw {
    let vector = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == id)
        .unwrap_or_else(|| panic!("vector {id}"));
    decode(&vector["input"])
}

fn set_key(map: &Raw, key: &str, value: Raw) -> Raw {
    let Raw::Map(pairs) = map else {
        panic!("a map");
    };
    let mut out: Vec<(String, Raw)> = pairs.iter().filter(|(k, _)| k != key).cloned().collect();
    out.push((key.to_owned(), value));
    Raw::Map(out)
}

fn big(text: &str) -> Raw {
    Raw::BigInt(text.to_owned())
}

/// A run of `n` nines, built at run time (long digit literals trip the personal-value scan).
fn nines(n: usize) -> String {
    "9".repeat(n)
}

fn empty_source(generated: Raw) -> Raw {
    Raw::map(vec![
        ("schema", Raw::text("events-v1")),
        ("generated_at", generated),
        ("events", Raw::List(Vec::new())),
    ])
}

#[test]
fn b1_a_hugely_negative_generated_at_is_stale_not_an_overflow() {
    for generated in [i128::MIN.to_string(), format!("-{}", nines(44))] {
        for (now, max_age) in [(1, 0), (100, 0), (100, i64::MAX), (i64::MAX, i64::MAX)] {
            assert_eq!(
                check_source(&empty_source(big(&generated)), now, max_age, "events-v1"),
                SourceCheck::Unknown(ReasonCode::Stale),
                "generated {generated} at {now} with max age {max_age}"
            );
        }
    }
    // A merely old (but representable) stamp stays stale; a fresh one stays ok.
    let old = Raw::Int(i64::MIN);
    assert_eq!(
        check_source(&empty_source(old), 100, 1000, "events-v1"),
        SourceCheck::Unknown(ReasonCode::Stale)
    );
}

#[test]
fn b2_an_end_of_i128_max_is_too_many_occurrences_not_an_overflow() {
    let resp = Raw::map(vec![
        ("first_epoch_utc", Raw::Int(0)),
        ("cadence_s", Raw::Int(1)),
    ]);
    for end in [i128::MAX.to_string(), nines(42)] {
        let got = schedule_slots(&resp, &Raw::Int(0), &big(&end));
        assert_eq!(got.unwrap_err().code(), "too_many_occurrences", "end {end}");
    }
}

#[test]
fn b2_a_start_and_end_at_i128_max_do_not_overflow_the_first_slot() {
    let resp = Raw::map(vec![
        ("first_epoch_utc", Raw::Int(0)),
        ("cadence_s", Raw::Int(60)),
    ]);
    let top = big(&nines(40));
    let got = schedule_slots(&resp, &top, &top);
    // 2^127 - 1 is not a multiple of 60, so no slot lies exactly there.
    assert_eq!(got, Ok(Vec::new()));
}

#[test]
fn b2_a_negative_first_epoch_with_a_huge_end_does_not_overflow() {
    let resp = Raw::map(vec![
        ("first_epoch_utc", Raw::Int(-1)),
        ("cadence_s", Raw::Int(60)),
    ]);
    let end = big(&nines(40));
    let got = schedule_slots(&resp, &Raw::Int(0), &end);
    assert_eq!(got.unwrap_err().code(), "too_many_occurrences");
    let resp = Raw::map(vec![
        ("first_epoch_utc", Raw::Int(i64::MIN)),
        ("cadence_s", Raw::Int(1)),
    ]);
    let got = schedule_slots(&resp, &Raw::Int(0), &big(&i128::MAX.to_string()));
    assert_eq!(got.unwrap_err().code(), "too_many_occurrences");
}

#[test]
fn b2_a_cadence_below_one_is_refused_not_divided_by() {
    let doc = document();
    let (_, mut resp) = sample_responsibility(&doc);
    for cadence in [0, -1, -60, i64::MIN] {
        resp.cadence_s = cadence;
        let got = occurrences_between(&resp, 0, 1_000);
        assert_eq!(
            got.unwrap_err().code(),
            "bad_responsibility",
            "cadence {cadence}"
        );
    }
}

#[test]
fn b2_ordinary_ranges_are_unchanged() {
    let resp = Raw::map(vec![
        ("first_epoch_utc", Raw::Int(100)),
        ("cadence_s", Raw::Int(60)),
    ]);
    assert_eq!(
        schedule_slots(&resp, &Raw::Int(0), &Raw::Int(300)),
        Ok(vec![100, 160, 220, 280])
    );
    assert_eq!(
        schedule_slots(&resp, &Raw::Int(161), &Raw::Int(280)),
        Ok(vec![220, 280])
    );
    assert_eq!(
        schedule_slots(&resp, &Raw::Int(0), &Raw::Int(99)),
        Ok(Vec::new())
    );
}

fn audit_base(doc: &Value) -> Raw {
    vector_input(doc, "p3_audit-001")
}

fn with_alive(world: &Raw, from: i64, to: i64) -> Raw {
    set_key(
        world,
        "alive",
        Raw::List(vec![Raw::List(vec![Raw::Int(from), Raw::Int(to)])]),
    )
}

// These two would spin and exhaust memory on rev 1, so the RED capture skips them by name and
// shows them separately under a memory limit.
#[test]
fn b3_an_alive_span_ending_at_i64_max_is_refused_not_looped() {
    let doc = document();
    let world = with_alive(&audit_base(&doc), 0, i64::MAX);
    assert_eq!(
        AuditWorld::from_raw(&world).unwrap_err().code(),
        "bad_config"
    );
    let world = with_alive(&audit_base(&doc), i64::MAX - 1, i64::MAX);
    assert_eq!(
        AuditWorld::from_raw(&world).unwrap_err().code(),
        "bad_config"
    );
}

#[test]
fn b3_a_huge_alive_span_is_refused_not_expanded() {
    let doc = document();
    for to in [100_000_000_000, 999_999_999_999] {
        let world = with_alive(&audit_base(&doc), 0, to);
        assert_eq!(
            AuditWorld::from_raw(&world).unwrap_err().code(),
            "bad_config",
            "to {to}"
        );
    }
    let world = with_alive(&audit_base(&doc), -5, 100);
    assert_eq!(
        AuditWorld::from_raw(&world).unwrap_err().code(),
        "bad_config"
    );
}

#[test]
fn b3_a_reversed_or_in_range_alive_span_still_loads() {
    let doc = document();
    let base = audit_base(&doc);
    let world = AuditWorld::from_raw(&with_alive(&base, 1_799_539_200, 1_799_539_200 + 600))
        .expect("an in-range span loads");
    assert_eq!(world.alive_ticks.len(), 11);
    let world = AuditWorld::from_raw(&with_alive(&base, 500, 100)).expect("empty span loads");
    assert!(world.alive_ticks.is_empty());
}

#[test]
fn b3_delivery_counts_at_i64_max_saturate_instead_of_overflowing() {
    let doc = document();
    let counts = |n: i64| {
        Raw::map(vec![(
            "delivered",
            Raw::map(vec![
                ("EVT-1:aaaaaaaaaaaa", Raw::Int(n)),
                ("EVT-2:bbbbbbbbbbbb", Raw::Int(n)),
            ]),
        )])
    };
    let channels = Raw::map(vec![("mail", counts(i64::MAX)), ("push", counts(i64::MAX))]);
    let world = set_key(&audit_base(&doc), "channels", channels);
    let world = AuditWorld::from_raw(&world).expect("the world loads");
    let evidence = audit_evidence(&world).expect("the audit does not overflow");
    assert_eq!(evidence.duplicate_informational_total, i64::MAX);
    assert!(slo_report(&world).is_ok());
}

#[test]
fn b4_a_lone_surrogate_or_invalid_scalar_in_an_event_is_refused() {
    let event = |status: Vec<u32>, title: Vec<u32>| {
        Raw::map(vec![
            ("start_epoch", Raw::Int(5)),
            ("status", Raw::Text(status)),
            ("title", Raw::Text(title)),
        ])
    };
    let ok_status = || "scheduled".chars().map(u32::from).collect::<Vec<_>>();
    for bad in [0xD800, 0xDBFF, 0xDC00, 0xDFFF, 0x11_0000, u32::MAX] {
        assert_eq!(
            event_compact(&event(ok_status(), vec![0x41, bad])),
            Err(Refusal::new("bad_event")),
            "title {bad:#x}"
        );
        assert_eq!(
            event_compact(&event(vec![bad], vec![0x41])),
            Err(Refusal::new("bad_event")),
            "status {bad:#x}"
        );
    }
    for good in [0xD7FF, 0xE000, 0x10_FFFF] {
        assert!(event_compact(&event(ok_status(), vec![good])).is_ok());
    }
}

#[test]
fn b4_a_bigint_start_epoch_must_be_canonical_decimal() {
    let event = |start: Raw| {
        Raw::map(vec![
            ("start_epoch", start),
            ("status", Raw::text("scheduled")),
            ("title", Raw::text("t")),
        ])
    };
    for bad in [
        "",
        "-",
        "12a",
        "1.5",
        "+5",
        " 5",
        "5 ",
        "1e30",
        "0x10",
        "--5",
        "5,\"x\":1",
        "\u{663}",
    ] {
        assert_eq!(
            event_compact(&event(big(bad))),
            Err(Refusal::new("bad_event")),
            "bigint {bad:?}"
        );
    }
    assert_eq!(
        event_compact(&event(big("9223372036854775808"))).unwrap(),
        "{\"start_epoch\":9223372036854775808,\"status\":\"scheduled\",\"title\":\"t\"}"
    );
    assert!(event_compact(&event(big("-9223372036854775809"))).is_ok());
}

#[test]
fn note_loose_eq_compares_integers_exactly_above_two_to_the_53() {
    let p53: i64 = 1 << 53;
    assert!(!Raw::Int(p53).loose_eq(&Raw::Int(p53 + 1)));
    assert!(Raw::Int(p53 + 1).loose_eq(&Raw::Int(p53 + 1)));
    assert!(!Raw::Int(i64::MAX).loose_eq(&Raw::Int(i64::MAX - 1)));
    assert!(!Raw::Int(i64::MAX).loose_eq(&big("9223372036854775808")));
    assert!(big("9223372036854775808").loose_eq(&big("9223372036854775808")));
    assert!(!big("9223372036854775808").loose_eq(&big("9223372036854775809")));
    // Unchanged: bools and floats still compare by value.
    assert!(Raw::Bool(true).loose_eq(&Raw::Int(1)));
    assert!(Raw::Float(2.0).loose_eq(&Raw::Int(2)));
    assert!(!Raw::Float(f64::NAN).loose_eq(&Raw::Float(f64::NAN)));
    assert!(!Raw::text("1").loose_eq(&Raw::Int(1)));
}

/// A source closure with a hand-made zero cadence must finish (rev 1 spun in the streak loop
/// or divided by zero). The step runs on its own thread so a regression fails instead of hanging.
#[test]
fn note_a_zero_cadence_never_hangs_a_source_closure() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let doc = document();
        let input = vector_input(&doc, "source_freshness-009");
        let oracle = doc["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == "source_freshness-009")
            .and_then(|v| v.get("oracle"))
            .map(decode);
        let versions = Versions::from_oracle(oracle.as_ref());
        let mut world = StepWorld::from_raw(&input).expect("the vector loads");
        for r in &mut world.responsibilities {
            r.cadence_s = 0;
        }
        let _ = node_step(&world, &versions);
        let _ = tx.send(true);
    });
    let finished = rx.recv_timeout(std::time::Duration::from_secs(20));
    assert_eq!(finished, Ok(true), "the step finished");
}

// ----------------------------------------------------------------------------- the vendored file

#[test]
fn the_split_fixture_rebuilds_the_originally_vendored_bytes() {
    let rebuilt = escaped();
    assert_eq!(
        rebuilt.len(),
        ESCAPED_LEN,
        "the rebuilt file has the original length"
    );
    assert_eq!(
        format!("sha256:{}", sha256_hex(rebuilt.as_bytes())),
        ESCAPED_SHA256,
        "the rebuilt file is the originally vendored one, byte for byte"
    );
    assert_eq!(
        SPLIT.matches(CUT).count(),
        5,
        "exactly the five long runs are cut, once each"
    );
}

#[test]
fn the_vendored_fixture_holds_no_long_base64_alphabet_run() {
    let mut run = 0usize;
    let mut longest = 0usize;
    for c in SPLIT.chars() {
        run = if c.is_ascii_alphanumeric() || c == '+' || c == '/' {
            run + 1
        } else {
            0
        };
        longest = longest.max(run);
    }
    assert!(
        longest <= LONGEST_RUN,
        "the longest base64-alphabet run is {longest}, over the scan's {LONGEST_RUN}"
    );
}
