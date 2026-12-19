//! Slice 7c acceptance (work #300): the SAME unchanged `FencedRuntime` runs every scenario of the
//! two certified, unrelated synthetic domains of the offline proof (45 plus 19), on the real
//! store, and the target's own ground truth is checked after every scenario:
//!
//! * F1, F2: every `submit` the target received was preceded by a durable intent and attempt and a
//!   consumed authorization bound to that job, target and payload, as seen by a SEPARATE
//!   connection at the instant of the call (a send inside a transaction or before the commit is
//!   invisible there and fails);
//! * F3: no job was applied twice and no job was submitted twice;
//! * F7: the watchdog node never acquired the fence and never submitted; no stale lease was
//!   accepted;
//! * F8: no owner token is stored anywhere in the file in plain text.

mod fenced_support;

use std::collections::BTreeMap;

use endora_foundation::application::fenced::{
    CrashPoint, FencedError, JobOutcome, ReauthOutcome, RequestOutcome, make_job_identity,
    make_preview_id, make_submission_id,
};
use endora_foundation::domain::responsibility::Node;
use fenced_support::{Rig, Script, fixture, raw, with_nan};
use serde_json::{Value, json};

/// One previewed job as the driver remembers it.
#[derive(Debug, Clone)]
struct Job {
    preview_id: String,
    scheduled_ms: i64,
    expires_ms: i64,
    payload_sha256: String,
}

fn job_of(p: &endora_foundation::application::fenced::PreviewView) -> Job {
    Job {
        preview_id: p.preview_id.clone(),
        scheduled_ms: p.scheduled_ms,
        expires_ms: p.expires_ms,
        payload_sha256: p.payload_sha256.clone(),
    }
}

fn codes(c: &[endora_foundation::domain::fenced_policy::PolicyCode]) -> Value {
    Value::from(c.iter().map(|c| c.code()).collect::<Vec<_>>())
}

fn job_result(o: &JobOutcome) -> Value {
    json!({"status": o.status.name(), "closure": o.closure})
}

fn error_result(e: &FencedError) -> Value {
    match e {
        FencedError::Refused(r) => json!({"status": "refused", "code": r.code()}),
        FencedError::Halted(p) => json!({"status": "crashed", "point": p.name()}),
        other => json!({"status": "error", "code": other.code()}),
    }
}

fn crash_point(name: &str) -> CrashPoint {
    match name {
        "before_commit" => CrashPoint::BeforeCommit,
        "after_intent" => CrashPoint::AfterIntent,
        "after_send" => CrashPoint::AfterSend,
        other => panic!("unknown crash point {other}"),
    }
}

/// Fault injection: another console (or a restored backup) mints a second preview for a slot
/// WITHOUT the proof `reauthorize_preview` demands. The runtime has no such path, so it is a
/// direct INSERT on a separate connection, computed with the runtime's own identity rules.
fn second_preview(rig: &Rig, first: &Job) -> Job {
    let c = rig.raw_conn();
    let (occurrence, preview_doc, created_attempts): (String, String, i64) = c
        .query_row(
            "SELECT occurrence_id, preview, (SELECT COUNT(*) FROM fenced_previews q WHERE q.occurrence_id = p.occurrence_id) FROM fenced_previews p WHERE preview_id = ?1",
            [&first.preview_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let attempt = u32::try_from(created_attempts).unwrap();
    let submission = make_submission_id(&rig.rid, &occurrence, attempt);
    let identity = make_job_identity(&first.payload_sha256, &submission);
    let preview_id = make_preview_id(&rig.rid, &occurrence, &submission);
    let created = rig.now() / 1000 * 1000;
    let expires = created + rig.policy.authorization_ttl_ms;
    c.execute(
        "INSERT INTO fenced_previews (preview_id, responsibility_id, scheduled_ms, occurrence_id, job_identity, submission_id, target_id, payload_sha256, preview, created_ms, expires_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        rusqlite::params![
            preview_id,
            rig.rid,
            first.scheduled_ms,
            occurrence,
            identity,
            submission,
            rig.target_id,
            first.payload_sha256,
            preview_doc,
            created,
            expires
        ],
    )
    .unwrap();
    Job {
        preview_id,
        scheduled_ms: first.scheduled_ms,
        expires_ms: expires,
        payload_sha256: first.payload_sha256.clone(),
    }
}

struct Driver<'a> {
    rig: &'a Rig,
    doc: &'a Value,
    reqs: BTreeMap<String, Vec<Job>>,
    tokens: BTreeMap<String, String>,
}

impl Driver<'_> {
    fn slot(&self, step: &Value) -> Job {
        self.reqs[step["req"].as_str().unwrap()]
            [usize::try_from(step["job"].as_u64().unwrap()).unwrap()]
        .clone()
    }

    fn token(&self, step: &Value) -> String {
        step.get("token_literal").map_or_else(
            || self.tokens[step["token"].as_str().unwrap()].clone(),
            |t| t.as_str().unwrap().to_owned(),
        )
    }

    fn run(&mut self, step: &Value) -> Value {
        let rig = self.rig;
        let op = step["op"].as_str().unwrap();
        match op {
            "world" => {
                rig.probe.set_all(&step["set"]);
                json!({"status": "set"})
            }
            "request" => {
                let mut artifact = raw(&self.doc["artifacts"][step["artifact"].as_str().unwrap()]);
                if let Some(path) = step.get("nonfinite_at") {
                    let path: Vec<String> = path
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|p| p.as_str().unwrap().to_owned())
                        .collect();
                    artifact = with_nan(&artifact, &path);
                }
                match rig.primary(|rt| rt.request(&artifact)) {
                    Err(e) => error_result(&e),
                    Ok(RequestOutcome::Refused { stage, codes: c }) => {
                        json!({"status": "refused", "stage": stage, "codes": codes(&c)})
                    }
                    Ok(RequestOutcome::Abstained { codes: c, ask }) => {
                        json!({"status": "abstained", "stage": "verify", "codes": codes(&c), "ask": ask})
                    }
                    Ok(RequestOutcome::Preview(previews)) => {
                        for p in &previews {
                            let bytes = rig.payloads.data.borrow().get(&p.payload_sha256).cloned();
                            assert_eq!(
                                bytes.map(|b| endora_foundation::infrastructure::sha256_hex(&b)),
                                Some(p.payload_sha256.clone()),
                                "the payload store holds the previewed bytes"
                            );
                        }
                        let n = previews.len();
                        self.reqs.insert(
                            step["var"].as_str().unwrap().to_owned(),
                            previews.iter().map(job_of).collect(),
                        );
                        json!({"status": "preview", "count": n})
                    }
                }
            }
            "authorize" => {
                let pv = self.slot(step);
                match rig.authorize(&pv.preview_id) {
                    Ok(t) => {
                        self.tokens
                            .insert(step["token"].as_str().unwrap().to_owned(), t);
                        json!({"status": "issued"})
                    }
                    Err(code) => json!({"status": "error", "code": code}),
                }
            }
            "submit" => {
                let pv = self.slot(step);
                if let Some(f) = step.get("fault").and_then(Value::as_str) {
                    rig.target.script(match f {
                        "lost" => Script::Lost,
                        "delayed" => {
                            Script::Delayed(step["fault_kw"]["delay_ms"].as_i64().unwrap_or(60_000))
                        }
                        "accept_timeout" => Script::AcceptTimeout,
                        "garbled" => Script::Garbled,
                        "bump_lease" => Script::BumpLease,
                        other => panic!("unknown fault {other}"),
                    });
                }
                if step.get("unreachable_after").and_then(Value::as_bool) == Some(true) {
                    rig.target.unreachable_after_next_submit();
                }
                if let Some(c) = step.get("crash").and_then(Value::as_str) {
                    rig.arm(crash_point(c));
                }
                let node = if step.get("node").and_then(Value::as_str) == Some("node-watchdog") {
                    Node::Watchdog
                } else {
                    Node::Primary
                };
                let token = self.token(step);
                let target = step.get("target").and_then(Value::as_str);
                match rig.with_runtime(node, |rt| rt.submit(&pv.preview_id, &token, target)) {
                    Ok(o) => job_result(&o),
                    Err(e) => error_result(&e),
                }
            }
            "reauthorize" => {
                let pv = self.slot(step);
                match rig.primary(|rt| rt.reauthorize_preview(&pv.preview_id)) {
                    Ok(ReauthOutcome::Abstained { codes: c, ask }) => {
                        json!({"status": "abstained", "codes": codes(&c), "ask": ask})
                    }
                    Ok(ReauthOutcome::Preview(p)) => {
                        self.reqs
                            .insert(step["var"].as_str().unwrap().to_owned(), vec![job_of(&p)]);
                        json!({"status": "preview"})
                    }
                    Err(e) => error_result(&e),
                }
            }
            "second_preview" => {
                let made = second_preview(rig, &self.slot(step));
                self.reqs
                    .insert(step["var"].as_str().unwrap().to_owned(), vec![made]);
                json!({"status": "preview"})
            }
            "revoke" => {
                let rid = endora_foundation::domain::responsibility::ResponsibilityId::from_text(
                    &rig.rid,
                )
                .unwrap();
                rig.core.revoke_responsibility(&rig.proof(), &rid).unwrap();
                json!({"status": "revoked"})
            }
            "restart" => json!({"status": "restarted"}),
            "recover" => match rig.primary(|rt| rt.recover()) {
                Ok(out) => {
                    json!({"status": "recovered", "statuses": out.iter().map(|o| o.status.name()).collect::<Vec<_>>()})
                }
                Err(e) => error_result(&e),
            },
            "reconcile" => {
                let pv = self.slot(step);
                match rig.primary(|rt| rt.reconcile_once(&pv.preview_id)) {
                    Ok(o) => job_result(&o),
                    Err(e) => error_result(&e),
                }
            }
            "advance" => {
                rig.advance(step["ms"].as_i64().unwrap());
                json!({"status": "advanced"})
            }
            "advance_to" | "advance_to_expiry" => {
                let pv = self.slot(step);
                let base = if op == "advance_to" {
                    pv.scheduled_ms
                } else {
                    pv.expires_ms
                };
                let goal = base + step.get("offset_ms").and_then(Value::as_i64).unwrap_or(0);
                if goal > rig.now() {
                    rig.set_clock(goal);
                } else {
                    rig.target.tick();
                }
                json!({"status": "advanced"})
            }
            "target" => {
                match step["action"].as_str().unwrap() {
                    "foreign_job" => rig.target.foreign_job(step["job"].as_str().unwrap()),
                    "fault" => rig
                        .target
                        .fault(step.get("detail").and_then(Value::as_str).unwrap_or("")),
                    "unreachable" => rig.target.set_reachable(false),
                    "reachable" => rig.target.set_reachable(true),
                    "complete" => rig.target.complete(),
                    "clear" | "vanish" => rig.target.clear(),
                    other => panic!("unknown target action {other}"),
                }
                json!({"status": "done"})
            }
            "observe" => {
                let pv = self.slot(step);
                match rig.primary(|rt| rt.observe(&pv.preview_id)) {
                    Ok(o) => {
                        assert!(!o.claim_clear, "observation never claims clear");
                        json!({"status": o.status.name(), "reason": o.reason, "detail": o.detail,
                               "owner_action_required": o.owner_action_required,
                               "observer_gap": o.observer_gap})
                    }
                    Err(e) => error_result(&e),
                }
            }
            "heartbeat" => match rig.primary(|rt| rt.heartbeat()) {
                Ok(()) => json!({"status": "beat"}),
                Err(e) => error_result(&e),
            },
            "tick" => match rig.primary(|rt| rt.tick()) {
                Ok(_) => json!({"status": "ticked"}),
                Err(e) => error_result(&e),
            },
            "watchdog_tick" => match rig.watchdog(|rt| rt.watchdog_tick()) {
                Ok(o) => json!({"status": o.name()}),
                Err(e) => error_result(&e),
            },
            "tamper_payload" => {
                let pv = self.slot(step);
                rig.payloads
                    .tamper(&pv.payload_sha256, br#"{"items":[],"params":{}}"#);
                json!({"status": "tampered"})
            }
            "status_card" => {
                let card = rig.primary(|rt| rt.status_card()).unwrap();
                let subs: Vec<Value> = card["jobs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|j| j["submission"].clone())
                    .collect();
                json!({"status": "card", "submissions": subs, "monitoring_gap": card["monitoring_gap"]})
            }
            other => panic!("unknown op {other}"),
        }
    }
}

/// Every invariant the target's ground truth and the file can show, after one scenario.
fn ground_truth(rig: &Rig, id: &str) -> usize {
    let mut checks = 0;
    for c in rig.target.calls.borrow().iter() {
        if c.node == Node::Watchdog {
            assert!(
                c.kind == "query_state",
                "{id}: the watchdog called {} (it reads only)",
                c.kind
            );
            checks += 1;
        }
        if c.kind != "submit" {
            continue;
        }
        let w = c.witness.unwrap();
        assert!(w.intent_durable, "{id}: send before a durable intent");
        assert!(w.attempt_durable, "{id}: send before a durable attempt");
        assert!(
            w.consumed_auth,
            "{id}: send without a consumed authorization"
        );
        assert!(w.binding_ok, "{id}: send outside its binding");
        assert_eq!(
            c.sent_sha256, c.claimed_sha256,
            "{id}: the bytes sent are the bytes previewed"
        );
        assert_eq!(c.node, Node::Primary, "{id}: only the owner node submits");
        checks += 6;
    }
    for (job, n) in rig.target.applies.borrow().iter() {
        if job.starts_with("foreign") {
            continue;
        }
        assert!(*n <= 1, "{id}: job {job} applied {n} times");
        assert!(
            rig.target.submits_of(job) <= 1,
            "{id}: job {job} submitted twice"
        );
        checks += 2;
    }
    assert_eq!(
        rig.target.stale_accepted.get(),
        0,
        "{id}: a stale lease was accepted"
    );
    let text = rig.all_text();
    for token in rig.issued.borrow().iter() {
        assert!(
            !text.contains(token.as_str()),
            "{id}: a plain token is stored"
        );
        checks += 1;
    }
    checks + 1
}

fn run_domain(file: &str) -> (usize, usize, usize) {
    let doc = fixture(file);
    assert_eq!(doc["schema"], "fenced-fixture-v1");
    let mut steps = 0;
    let mut checks = 0;
    let scenarios = doc["scenarios"].as_array().unwrap();
    for (n, scenario) in scenarios.iter().enumerate() {
        let id = scenario["id"].as_str().unwrap();
        let rig = Rig::from_fixture(&format!("{}-{n}", &id[..3]), &doc);
        let mut d = Driver {
            rig: &rig,
            doc: &doc,
            reqs: BTreeMap::new(),
            tokens: BTreeMap::new(),
        };
        for (k, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            let got = d.run(step);
            steps += 1;
            if let Some(expect) = step.get("expect").and_then(Value::as_object) {
                for (key, want) in expect {
                    assert_eq!(
                        got.get(key),
                        Some(want),
                        "{id} step {k} ({}): {key} expected {want}, got {got}",
                        step["op"]
                    );
                }
            }
        }
        checks += ground_truth(&rig, id);
    }
    (scenarios.len(), steps, checks)
}

#[test]
fn domain_a_batch_fabrication_runs_all_45_scenarios() {
    let (scenarios, steps, checks) = run_domain("domain_a_fixture.json");
    assert_eq!(scenarios, 45);
    assert!(steps >= 200, "{steps} steps");
    assert!(checks >= 100, "{checks} ground-truth checks");
}

#[test]
fn domain_b_bounded_apply_runs_all_19_scenarios() {
    let (scenarios, steps, checks) = run_domain("domain_b_fixture.json");
    assert_eq!(scenarios, 19);
    assert!(steps >= 70, "{steps} steps");
    assert!(checks >= 40, "{checks} ground-truth checks");
}

#[test]
fn the_fixtures_are_the_certified_bytes() {
    use endora_foundation::infrastructure::sha256_hex;
    for (file, pin) in [
        (
            "domain_a_fixture.json",
            "sha256:b78d83c154ab9525b4611689c0ea583fce14c2ce2eca3c18fa1339f2b3e6706c",
        ),
        (
            "domain_b_fixture.json",
            "sha256:0d583ea04ea3f24f719cd57c1a9e0e49ea360e296341b95fc5c49b65d9edf485",
        ),
    ] {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/fenced")
            .join(file);
        assert_eq!(
            format!("sha256:{}", sha256_hex(&std::fs::read(path).unwrap())),
            pin
        );
    }
}

/// The two domains share no noun: every fact name, bound, executable field and target differs.
#[test]
fn the_two_domains_share_no_policy_noun() {
    let a = fixture("domain_a_fixture.json");
    let b = fixture("domain_b_fixture.json");
    let names = |d: &Value| -> Vec<String> {
        let p = &d["policy"];
        let mut out: Vec<String> = p["required_facts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap().to_owned())
            .collect();
        out.extend(p["bounds"].as_object().unwrap().keys().cloned());
        out.extend(
            p["scrub"]["executable_fields"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f.as_str().unwrap().to_owned()),
        );
        out.push(d["target_id"].as_str().unwrap().to_owned());
        out.push(d["responsibility"]["id"].as_str().unwrap().to_owned());
        out
    };
    let (na, nb) = (names(&a), names(&b));
    assert!(na.iter().all(|n| !nb.contains(n)), "{na:?} vs {nb:?}");
}
