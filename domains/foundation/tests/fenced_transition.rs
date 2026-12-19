//! The state-transition arm of the fenced runtime (Slice 7e, work #305 section 7.4): a target
//! that stores no job ledger, only a value, a change marker and a stamp. It is driven here by a
//! simulated target with its own ground truth; the loopback adapter proof lives in
//! `app/foundation/tests/ha_loopback.rs`. Every value is synthetic.
//!
//! The certified fixes are named: B2 (an additive port beside `FencedTarget`, no schema step),
//! B3 (revocation by time and by slot in `request` and `submit`, before any port call) and B4
//! (reconcile refuses a reading stamped later than `now + FUTURE_SKEW_MS`).

mod fenced_support;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::application::fenced::{
    CrashPoint, FUTURE_SKEW_MS, FencedError, FencedRefusal, Halt, JobStatus, OwnerConsole,
    TransitionJob, TransitionOutcome, TransitionPorts, TransitionRuntime, TransitionSettings,
};
use endora_foundation::application::ports::{
    FencedTarget, Lease, Marker, ObservedState, ReconcileStrategy, StateTransitionTarget,
    StepReply, TargetFault, TargetPort, TargetReply, TargetState, TargetStateKind, TransitionFault,
    TransitionReply,
};
use endora_foundation::domain::fenced_policy::RequiredFact;
use endora_foundation::domain::responsibility::{Node, Raw};
use endora_foundation::infrastructure::{ManualClock, sha256_hex};

use fenced_support::{DetTokens, MemoryPayloads, OWNER_TOKEN, SimProbe, fenced_record};

const T0_MS: i64 = 1_797_120_000_000;
const SLOT_MS: i64 = 3_600_000;
const RID: &str = "fenced-transition";
const TARGET: &str = "unit-a";

// ---------------------------------------------------------------------------------- the target

/// What a separate connection saw at the instant of a `submit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Witness {
    intent: i64,
    attempt: i64,
    consumed: i64,
    write_locked: bool,
}

/// How the next `submit` behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Script {
    /// Applies and answers with the new marker and value.
    Apply,
    /// Applies, then the answer is lost.
    ApplyLost,
    /// Does not apply; the answer is lost.
    Lost,
    /// Someone else's value lands instead; the answer is lost.
    Other,
}

/// One scripted read after a submit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    Unreadable,
    /// The true state, stamped `delta` ms from now.
    Stamped(i64),
}

struct SimTarget {
    clock: Arc<ManualClock>,
    db: PathBuf,
    value: RefCell<Raw>,
    marker_no: Cell<u32>,
    observed_ms: Cell<i64>,
    last_lease: Cell<i64>,
    script: Cell<Script>,
    reads_after: RefCell<VecDeque<Read>>,
    submitted: Cell<bool>,
    applied: Cell<u32>,
    submits: Cell<u32>,
    reads: Cell<u32>,
    witnesses: RefCell<Vec<Witness>>,
    /// The clock jumps here when the lease is asked for (a deadline crossed during a call).
    clock_on_acquire: Cell<Option<i64>>,
}

impl SimTarget {
    fn new(clock: Arc<ManualClock>, db: PathBuf, value: Raw) -> Self {
        let now = now(&clock);
        Self {
            clock,
            db,
            value: RefCell::new(value),
            marker_no: Cell::new(1),
            observed_ms: Cell::new(now - 1000),
            last_lease: Cell::new(0),
            script: Cell::new(Script::Apply),
            reads_after: RefCell::new(VecDeque::new()),
            submitted: Cell::new(false),
            applied: Cell::new(0),
            submits: Cell::new(0),
            reads: Cell::new(0),
            witnesses: RefCell::new(Vec::new()),
            clock_on_acquire: Cell::new(None),
        }
    }

    fn marker(&self) -> Marker {
        Marker::of_id(&format!("sim-change-{}", self.marker_no.get()))
    }

    fn set(&self, value: Raw) {
        *self.value.borrow_mut() = value;
        self.marker_no.set(self.marker_no.get() + 1);
        self.observed_ms.set(now(&self.clock));
    }

    fn witness(&self, job: &str) -> Witness {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        let count = |sql: &str| -> i64 { c.query_row(sql, [job], |r| r.get(0)).unwrap() };
        let intent = count(
            "SELECT COUNT(*) FROM responsibility_log WHERE kind = 'intent_written' AND dedupe_key = ?1",
        );
        let attempt = count(
            "SELECT COUNT(*) FROM responsibility_log WHERE kind = 'effect_attempted' AND dedupe_key = ?1",
        );
        let consumed = count(
            "SELECT COUNT(*) FROM fenced_authorizations WHERE job_identity = ?1 AND consumed_ms IS NOT NULL",
        );
        c.busy_timeout(std::time::Duration::from_millis(0)).unwrap();
        let write_locked = c.execute_batch("BEGIN IMMEDIATE").is_err();
        if !write_locked {
            c.execute_batch("ROLLBACK").unwrap();
        }
        Witness {
            intent,
            attempt,
            consumed,
            write_locked,
        }
    }
}

fn now(clock: &ManualClock) -> i64 {
    use endora_kernel::Clock as _;
    clock.now().unix_millis()
}

impl StateTransitionTarget for SimTarget {
    fn acquire(&self, floor: i64) -> Result<Lease, TransitionFault> {
        if let Some(at) = self.clock_on_acquire.take() {
            self.clock.set(at);
        }
        let next = self.last_lease.get().max(floor) + 1;
        self.last_lease.set(next);
        Ok(Lease(next))
    }

    fn submit(
        &self,
        job_identity: &str,
        payload_sha256: &str,
        payload: &[u8],
        _lease: Lease,
    ) -> Result<TransitionReply, TransitionFault> {
        self.submits.set(self.submits.get() + 1);
        self.witnesses.borrow_mut().push(self.witness(job_identity));
        assert_eq!(sha256_hex(payload), payload_sha256);
        self.submitted.set(true);
        let wanted: serde_json::Value = serde_json::from_slice(payload).unwrap();
        let wanted = Raw::text(wanted["want"].as_str().unwrap());
        match self.script.get() {
            Script::Apply => {
                self.set(wanted);
                self.applied.set(self.applied.get() + 1);
                Ok(TransitionReply::Accepted {
                    marker: self.marker(),
                    value: self.value.borrow().clone(),
                })
            }
            Script::ApplyLost => {
                self.set(wanted);
                self.applied.set(self.applied.get() + 1);
                Ok(TransitionReply::Uncertain {
                    detail: "SIM_TIMEOUT",
                })
            }
            Script::Lost => Ok(TransitionReply::Uncertain {
                detail: "SIM_TIMEOUT",
            }),
            Script::Other => {
                self.set(Raw::text("someone-else"));
                Ok(TransitionReply::Uncertain {
                    detail: "SIM_TIMEOUT",
                })
            }
        }
    }

    fn read_state(&self) -> Result<ObservedState, TransitionFault> {
        self.reads.set(self.reads.get() + 1);
        let scripted = if self.submitted.get() {
            self.reads_after.borrow_mut().pop_front()
        } else {
            None
        };
        let observed_ms = match scripted {
            Some(Read::Unreadable) => return Err(TransitionFault("state_unavailable")),
            Some(Read::Stamped(delta)) => now(&self.clock) + delta,
            None => self.observed_ms.get(),
        };
        Ok(ObservedState {
            value: self.value.borrow().clone(),
            marker: self.marker(),
            observed_ms,
        })
    }
}

// ---------------------------------------------------------------------------------- the rig

struct Rig {
    core: Core,
    clock: Arc<ManualClock>,
    dir: PathBuf,
    db: PathBuf,
    target: SimTarget,
    probe: SimProbe,
    payloads: MemoryPayloads,
    tokens: DetTokens,
    settings: Cell<TransitionSettings>,
    crash: Cell<Option<CrashPoint>>,
    acks: Cell<u32>,
}

impl Rig {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("transition-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let clock = Arc::new(ManualClock::new(T0_MS + 5000));
        let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
        core.enroll_owner(OWNER_TOKEN).unwrap();
        let proof = core.authenticate_owner(OWNER_TOKEN).unwrap();
        core.add_responsibility(&proof, fenced_record(RID, T0_MS, SLOT_MS, SLOT_MS, TARGET))
            .unwrap();
        let probe = SimProbe::default();
        probe.set("ready", Raw::text("yes"), 1000);
        Self {
            target: SimTarget::new(clock.clone(), db.clone(), Raw::text("open")),
            core,
            clock,
            dir,
            db,
            probe,
            payloads: MemoryPayloads::default(),
            tokens: DetTokens::new(name),
            settings: Cell::new(TransitionSettings {
                reconcile_interval_ms: 0,
                ..TransitionSettings::default()
            }),
            crash: Cell::new(None),
            acks: Cell::new(0),
        }
    }

    fn now(&self) -> i64 {
        now(&self.clock)
    }

    fn hook(&self) -> impl Fn(CrashPoint) -> Result<(), Halt> + '_ {
        move |p| {
            if self.crash.get() == Some(p) {
                self.crash.set(None);
                return Err(Halt);
            }
            Ok(())
        }
    }

    fn run<T>(&self, f: impl FnOnce(&TransitionRuntime<'_>) -> T) -> T {
        let hook = self.hook();
        let rt = TransitionRuntime::new(
            self.core.store(),
            self.clock.as_ref(),
            TransitionPorts {
                target: &self.target,
                probe: &self.probe,
                payloads: &self.payloads,
            },
            RID,
            Node::Primary,
        )
        .unwrap()
        .with_settings(self.settings.get())
        .with_hook(&hook);
        f(&rt)
    }

    fn job(&self, want: &str) -> TransitionJob {
        let payload = format!("{{\"target\":\"{TARGET}\",\"want\":\"{want}\"}}").into_bytes();
        TransitionJob::new(
            "set_unit",
            TARGET,
            payload,
            Raw::text(want),
            Raw::map(vec![("want", Raw::text(want))]),
            vec![RequiredFact {
                name: "ready".to_owned(),
                expect: Raw::text("yes"),
                max_age_ms: 120_000,
            }],
        )
    }

    fn authorize(&self, preview_id: &str) -> String {
        let n = self.acks.get();
        self.acks.set(n + 1);
        OwnerConsole::new(self.core.store(), self.clock.as_ref(), &self.tokens)
            .authorize(preview_id, &format!("ack-{n}"))
            .unwrap()
    }

    /// A preview of `want` in slot `slot` and its token.
    fn prepare(&self, want: &str, slot: i64) -> (String, String) {
        let pv = self.run(|rt| rt.request(&self.job(want), slot)).unwrap();
        let token = self.authorize(&pv.preview_id);
        (pv.preview_id, token)
    }

    fn revoke_at(&self, at_ms: i64) {
        self.raw()
            .execute(
                "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = ?2",
                rusqlite::params![at_ms, RID],
            )
            .unwrap();
    }

    fn raw(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        c
    }

    fn count(&self, sql: &str) -> i64 {
        self.raw().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn reasons(&self, kind: &str) -> Vec<String> {
        let c = self.raw();
        let mut st = c
            .prepare(
                "SELECT COALESCE(reason, '') FROM responsibility_log WHERE kind = ?1 ORDER BY seq",
            )
            .unwrap();
        st.query_map([kind], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn notes(&self) -> Vec<String> {
        let c = self.raw();
        let mut st = c
            .prepare(
                "SELECT detail FROM responsibility_log WHERE kind = 'reconcile_note' ORDER BY seq",
            )
            .unwrap();
        st.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|d| {
                let v: serde_json::Value = serde_json::from_str(&d.unwrap()).unwrap();
                v["note"].as_str().unwrap_or_default().to_owned()
            })
            .collect()
    }

    fn calls(&self) -> u32 {
        self.target.reads.get() + self.target.submits.get() + self.probe_calls()
    }

    fn probe_calls(&self) -> u32 {
        self.probe.calls.get()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn code(e: &FencedError) -> &'static str {
    e.code()
}

fn closure(out: &TransitionOutcome) -> &str {
    out.closure.as_deref().unwrap_or("")
}

// ---------------------------------------------------------------------------------- B2: the port

#[test]
fn the_transition_port_is_additive_and_the_ledger_port_keeps_its_three_methods() {
    struct Ledger;
    impl FencedTarget for Ledger {
        fn acquire(&self) -> Result<i64, TargetFault> {
            Ok(1)
        }
        fn submit(&self, _: &str, _: &str, _: &[u8], _: i64) -> Result<TargetReply, TargetFault> {
            Ok(TargetReply::Accepted)
        }
        fn query_state(&self) -> Result<TargetState, TargetFault> {
            Ok(TargetState {
                kind: TargetStateKind::Idle,
                job_identity: None,
                detail: String::new(),
                history: Vec::new(),
                history_floor: None,
            })
        }
    }
    struct Unit;
    impl StateTransitionTarget for Unit {
        fn acquire(&self, floor: i64) -> Result<Lease, TransitionFault> {
            Ok(Lease(floor + 1))
        }
        fn submit(
            &self,
            _: &str,
            _: &str,
            _: &[u8],
            _: Lease,
        ) -> Result<TransitionReply, TransitionFault> {
            Ok(TransitionReply::Uncertain { detail: "X" })
        }
        fn read_state(&self) -> Result<ObservedState, TransitionFault> {
            Err(TransitionFault("state_unknown"))
        }
    }
    let ledger = TargetPort::Ledger(Box::new(Ledger));
    let unit = TargetPort::Transition(Box::new(Unit));
    assert_eq!(ledger.strategy(), ReconcileStrategy::Ledger);
    assert_eq!(unit.strategy(), ReconcileStrategy::Transition);
    assert!(ledger.transition().is_none() && ledger.ledger().is_some());
    assert!(unit.ledger().is_none());
    assert_eq!(unit.transition().unwrap().acquire(7).unwrap(), Lease(8));
    let reply = StepReply::Ledger(TargetReply::Accepted);
    assert!(matches!(reply, StepReply::Ledger(_)));
}

#[test]
fn a_marker_is_sixteen_lower_case_hex_and_is_never_built_from_other_text() {
    let m = Marker::of_id("any server id");
    assert_eq!(m.as_str().len(), 16);
    assert_eq!(m.as_str(), &sha256_hex(b"any server id")[..16]);
    assert!(Marker::new(m.as_str()).is_some());
    for bad in [
        "",
        "abc",
        "ABCDEF0123456789",
        "0123456789abcdeg",
        "0123456789abcdef0",
    ] {
        assert!(Marker::new(bad).is_none(), "{bad}");
    }
}

#[test]
fn the_runtime_refuses_a_responsibility_that_is_not_fenced_or_names_another_target() {
    let rig = Rig::new("setup");
    let err = rig
        .run(|rt| {
            rt.request(
                &TransitionJob {
                    target_id: "unit-b".to_owned(),
                    ..rig.job("closed")
                },
                0,
            )
        })
        .unwrap_err();
    assert_eq!(code(&err), "WRONG_TARGET");
    assert_eq!(
        rig.calls(),
        0,
        "a wrong binding is refused before any port call"
    );
    let bad = TransitionRuntime::new(
        rig.core.store(),
        rig.clock.as_ref(),
        TransitionPorts {
            target: &rig.target,
            probe: &rig.probe,
            payloads: &rig.payloads,
        },
        "no-such-responsibility",
        Node::Primary,
    );
    assert_eq!(bad.err().map(|e| e.code()), Some("UNKNOWN_RESPONSIBILITY"));
}

// ---------------------------------------------------------------------------------- the happy path

#[test]
fn a_confirmed_transition_is_sent_once_after_a_durable_intent_and_a_spent_token() {
    let rig = Rig::new("happy");
    let (pv, token) = rig.prepare("closed", 0);
    let preview: String = rig
        .raw()
        .query_row(
            "SELECT preview FROM fenced_previews WHERE preview_id = ?1",
            [&pv],
            |r| r.get(0),
        )
        .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&preview).unwrap();
    assert_eq!(doc["expect"], "closed");
    assert_eq!(doc["was"], "open");
    assert_eq!(doc["params"]["want"], "closed");
    let out = rig.run(|rt| rt.submit(&pv, &token)).unwrap();
    assert_eq!(out.status, JobStatus::Confirmed);
    assert_eq!(closure(&out), "done/confirmed");
    assert_eq!(out.posts, 1);
    assert!(matches!(
        out.reply,
        Some(StepReply::Transition(TransitionReply::Accepted { .. }))
    ));
    assert_eq!(rig.target.submits.get(), 1);
    assert_eq!(
        rig.target.witnesses.borrow().as_slice(),
        &[Witness {
            intent: 1,
            attempt: 1,
            consumed: 1,
            write_locked: false
        }],
        "the send saw a committed intent, attempt and spent token, outside any transaction"
    );
    let note: String = rig
        .raw()
        .query_row(
            "SELECT json_extract(detail, '$.note') FROM responsibility_log WHERE kind = 'intent_written'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        note,
        format!("pre:{}", Marker::of_id("sim-change-1").as_str())
    );
    let again = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    assert_eq!(code(&again), "REPLAYED");
    assert_eq!(rig.target.submits.get(), 1);
}

#[test]
fn a_second_job_of_a_slot_takes_a_higher_fence_once_the_first_is_closed() {
    let rig = Rig::new("second");
    let (pv1, t1) = rig.prepare("closed", 0);
    assert_eq!(
        closure(&rig.run(|rt| rt.submit(&pv1, &t1)).unwrap()),
        "done/confirmed"
    );
    let (pv2, t2) = rig.prepare("open", 0);
    assert_eq!(
        closure(&rig.run(|rt| rt.submit(&pv2, &t2)).unwrap()),
        "done/confirmed"
    );
    let c = rig.raw();
    let mut st = c
        .prepare(
            "SELECT fence_token FROM responsibility_log WHERE kind = 'intent_written' ORDER BY seq",
        )
        .unwrap();
    let fences: Vec<i64> = st
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(fences, vec![1, 2]);
}

#[test]
fn an_unresolved_earlier_job_of_the_slot_blocks_the_next_one() {
    let rig = Rig::new("prior");
    let (pv1, t1) = rig.prepare("closed", 0);
    rig.crash.set(Some(CrashPoint::AfterIntent));
    let halted = rig.run(|rt| rt.submit(&pv1, &t1)).unwrap_err();
    assert_eq!(halted, FencedError::Halted(CrashPoint::AfterIntent));
    let (pv2, t2) = rig.prepare("half", 0);
    let err = rig.run(|rt| rt.submit(&pv2, &t2)).unwrap_err();
    assert_eq!(code(&err), "PRIOR_SUBMISSION_UNRESOLVED");
    assert_eq!(rig.target.submits.get(), 0);
}

// ---------------------------------------------------------------------------------- refusals

#[test]
fn a_value_that_already_holds_is_no_change_at_request_and_at_submit() {
    let rig = Rig::new("nochange");
    rig.target.set(Raw::text("closed"));
    let err = rig.run(|rt| rt.request(&rig.job("closed"), 0)).unwrap_err();
    assert_eq!(code(&err), "NO_CHANGE");
    assert_eq!(rig.count("SELECT COUNT(*) FROM fenced_previews"), 0);
    rig.target.set(Raw::text("open"));
    let (pv, token) = rig.prepare("closed", 0);
    rig.target.set(Raw::text("closed"));
    let err = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    assert_eq!(code(&err), "NO_CHANGE");
    assert_eq!(rig.target.submits.get(), 0);
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM fenced_authorizations WHERE consumed_ms IS NOT NULL"),
        0,
        "a refusal never spends the token"
    );
}

#[test]
fn typed_equality_keeps_a_number_apart_from_text_and_a_float_apart_from_an_integer() {
    let rig = Rig::new("typed");
    rig.target.set(Raw::Float(21.0));
    let mut job = rig.job("x");
    job.expect = Raw::Int(21);
    assert!(rig.run(|rt| rt.request(&job, 0)).is_ok(), "21 is not 21.0");
    job.expect = Raw::text("21.0");
    assert!(
        rig.run(|rt| rt.request(&job, 0)).is_ok(),
        "text is not a number"
    );
    job.expect = Raw::Float(21.0);
    assert_eq!(
        code(&rig.run(|rt| rt.request(&job, 0)).unwrap_err()),
        "NO_CHANGE"
    );
}

#[test]
fn an_unreadable_stale_or_future_target_is_refused_at_request() {
    for (age_ms, readable) in [(0, false), (120_001, true), (-5001, true)] {
        let rig = Rig::new(&format!("target-{age_ms}"));
        if readable {
            rig.target.observed_ms.set(rig.now() - age_ms);
        } else {
            rig.target.submitted.set(true);
            rig.target
                .reads_after
                .borrow_mut()
                .push_back(Read::Unreadable);
        }
        let err = rig.run(|rt| rt.request(&rig.job("closed"), 0)).unwrap_err();
        assert_eq!(code(&err), "TARGET_STATE_UNKNOWN", "age {age_ms}");
    }
}

#[test]
fn doubt_about_a_fact_abstains_and_leaves_the_token_for_a_later_try() {
    let rig = Rig::new("facts");
    let (pv, token) = rig.prepare("closed", 0);
    rig.probe.unknown("ready");
    let err = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    assert_eq!(code(&err), "FACT_UNKNOWN");
    assert_eq!(rig.target.submits.get(), 0);
    rig.probe.set("ready", Raw::text("yes"), 1000);
    let out = rig.run(|rt| rt.submit(&pv, &token)).unwrap();
    assert_eq!(closure(&out), "done/confirmed");
    rig.probe.set("ready", Raw::text("no"), 1000);
    let err = rig.run(|rt| rt.request(&rig.job("open"), 0)).unwrap_err();
    assert_eq!(code(&err), "FACT_MISMATCH");
    rig.probe.set("ready", Raw::text("yes"), 120_001);
    let err = rig.run(|rt| rt.request(&rig.job("open"), 0)).unwrap_err();
    assert_eq!(code(&err), "FACT_STALE");
}

#[test]
fn a_swapped_payload_is_refused_with_zero_target_calls() {
    let rig = Rig::new("swap");
    let job = rig.job("closed");
    let (pv, token) = rig.prepare("closed", 0);
    rig.payloads.tamper(
        &job.payload_sha256,
        br#"{"target":"unit-a","want":"other"}"#,
    );
    let before = rig.target.reads.get();
    let err = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    assert_eq!(code(&err), "PAYLOAD_SWAPPED");
    assert_eq!(rig.target.submits.get(), 0);
    assert_eq!(rig.target.reads.get(), before);
}

#[test]
fn expiry_wrong_job_unknown_token_and_before_slot_are_refused_without_a_send() {
    let rig = Rig::new("tokens");
    let (pv, token) = rig.prepare("closed", 0);
    assert_eq!(
        code(
            &rig.run(|rt| rt.submit(&pv, "0".repeat(32).as_str()))
                .unwrap_err()
        ),
        "UNKNOWN_TOKEN"
    );
    let (pv_next, t_next) = rig.prepare("half", 1);
    assert_eq!(
        code(&rig.run(|rt| rt.submit(&pv, &t_next)).unwrap_err()),
        "WRONG_JOB"
    );
    assert_eq!(
        code(&rig.run(|rt| rt.submit(&pv_next, &t_next)).unwrap_err()),
        "BEFORE_SLOT"
    );
    rig.clock
        .advance(TransitionSettings::default().authorization_ttl_ms + 1);
    assert_eq!(
        code(&rig.run(|rt| rt.submit(&pv, &token)).unwrap_err()),
        "EXPIRED"
    );
    assert_eq!(rig.target.submits.get(), 0);
}

// ---------------------------------------------------------------------------------- B3: revocation

#[test]
fn b3_a_revoked_responsibility_is_refused_at_request_before_any_port_call() {
    let rig = Rig::new("b3-request");
    // The store keeps revoked_ms at or after created_ms, so the revocation is now.
    rig.revoke_at(rig.now());
    let err = rig.run(|rt| rt.request(&rig.job("closed"), 0)).unwrap_err();
    assert_eq!(err, FencedError::Refused(FencedRefusal::Revoked));
    assert_eq!(rig.calls(), 0, "no probe, no read, no send");
    assert_eq!(rig.count("SELECT COUNT(*) FROM fenced_previews"), 0);
}

#[test]
fn b3_a_slot_at_or_after_the_revocation_is_refused_while_an_earlier_slot_still_works() {
    let rig = Rig::new("b3-slot");
    rig.revoke_at(T0_MS + SLOT_MS);
    let err = rig.run(|rt| rt.request(&rig.job("closed"), 1)).unwrap_err();
    assert_eq!(code(&err), "REVOKED");
    assert_eq!(rig.calls(), 0);
    let pv = rig.run(|rt| rt.request(&rig.job("closed"), 0)).unwrap();
    assert_eq!(pv.scheduled_ms, T0_MS);
}

#[test]
fn b3_a_mid_slot_revocation_refuses_the_submit_before_any_call_and_spends_nothing() {
    let rig = Rig::new("b3-mid");
    let (pv, token) = rig.prepare("closed", 0);
    rig.clock.advance(10_000);
    rig.revoke_at(T0_MS + 10_000);
    let before = rig.calls();
    let err = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    assert_eq!(code(&err), "REVOKED");
    assert_eq!(
        rig.calls(),
        before,
        "no probe, read or send after the revocation"
    );
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM fenced_authorizations WHERE consumed_ms IS NOT NULL"),
        0
    );
    assert_eq!(rig.count("SELECT COUNT(*) FROM responsibility_log WHERE kind IN ('intent_written', 'effect_attempted')"), 0);
    // M1 of the recheck: the slot itself is not revoked, so the audit refusal row is kept.
    assert_eq!(
        rig.reasons("effect_rejected"),
        vec!["stale_token".to_owned()]
    );
}

#[test]
fn b3_a_revoked_slot_is_refused_before_the_slot_check_with_zero_writes() {
    let rig = Rig::new("b3-revoked-slot");
    let (pv, token) = rig.prepare("closed", 1);
    rig.revoke_at(T0_MS + SLOT_MS);
    let rows = rig.count("SELECT COUNT(*) FROM responsibility_log");
    let before = rig.calls();
    let err = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    assert_eq!(
        code(&err),
        "REVOKED",
        "not BEFORE_SLOT: revocation is checked first"
    );
    assert_eq!(rig.calls(), before);
    assert_eq!(rig.count("SELECT COUNT(*) FROM responsibility_log"), rows);
}

#[test]
fn b3_a_future_revocation_allows_work_until_its_instant_then_refuses() {
    let rig = Rig::new("b3-future");
    let at = T0_MS + 300_000;
    rig.revoke_at(at);
    let (pv1, t1) = rig.prepare("closed", 0);
    assert_eq!(
        closure(&rig.run(|rt| rt.submit(&pv1, &t1)).unwrap()),
        "done/confirmed"
    );
    let (pv2, t2) = rig.prepare("open", 0);
    rig.clock.set(at - 1);
    // Fresh readings just before the instant (the earlier ones are minutes old by now).
    rig.probe.set("ready", Raw::text("yes"), 1000);
    rig.target.set(Raw::text("closed"));
    let (pv3, t3) = rig.prepare("half", 0);
    let _ = pv3;
    rig.clock.set(at);
    let before = rig.calls();
    assert_eq!(
        code(&rig.run(|rt| rt.submit(&pv2, &t2)).unwrap_err()),
        "REVOKED"
    );
    assert_eq!(
        code(&rig.run(|rt| rt.request(&rig.job("open"), 0)).unwrap_err()),
        "REVOKED"
    );
    assert_eq!(rig.calls(), before);
    assert_eq!(rig.target.submits.get(), 1);
    let _ = t3;
}

// ---------------------------------------------------------------------------------- R320 N2: raw instants

fn consumed(rig: &Rig) -> i64 {
    rig.count("SELECT COUNT(*) FROM fenced_authorizations WHERE consumed_ms IS NOT NULL")
}

fn intents(rig: &Rig) -> i64 {
    rig.count(
        "SELECT COUNT(*) FROM responsibility_log WHERE kind IN ('intent_written', 'effect_attempted')",
    )
}

/// Review R320 N2: the clock crosses the token's sub-second expiry while the target is asked for
/// a lease (after the entry check). The intent transaction must judge the raw instant, not the
/// stamp floored to whole seconds, so nothing is spent and nothing is sent.
#[test]
fn n2_a_sub_second_expiry_crossed_during_the_target_calls_spends_nothing() {
    let rig = Rig::new("n2-expiry");
    rig.settings.set(TransitionSettings {
        authorization_ttl_ms: 500,
        reconcile_interval_ms: 0,
        ..TransitionSettings::default()
    });
    let (pv, token) = rig.prepare("closed", 0);
    rig.clock.advance(499);
    rig.target.clock_on_acquire.set(Some(rig.now() + 2));
    let err = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    assert_eq!(code(&err), "EXPIRED");
    assert_eq!(consumed(&rig), 0);
    assert_eq!(intents(&rig), 0);
    assert_eq!(rig.target.submits.get(), 0);
}

/// Review R320 N2: the same for a revocation that falls inside a second: it is crossed during the
/// lease call, after the entry check, and the floored stamp is still before it.
#[test]
fn n2_a_sub_second_revocation_crossed_during_the_target_calls_spends_nothing() {
    let rig = Rig::new("n2-revoke");
    let (pv, token) = rig.prepare("closed", 0);
    let at = rig.now() + 500;
    rig.revoke_at(at);
    rig.clock.advance(499);
    rig.target.clock_on_acquire.set(Some(at + 1));
    let err = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    assert_eq!(code(&err), "REVOKED");
    assert_eq!(consumed(&rig), 0);
    assert_eq!(intents(&rig), 0);
    assert_eq!(rig.target.submits.get(), 0);
}

/// Review R320 N2 guards (green before and after): one millisecond inside the expiry and inside
/// the revocation still sends once; a clock that goes behind the token during the lease call is
/// refused with nothing spent.
#[test]
fn n2_one_millisecond_inside_the_expiry_and_the_revocation_still_sends_once() {
    let rig = Rig::new("n2-inside");
    rig.settings.set(TransitionSettings {
        authorization_ttl_ms: 500,
        reconcile_interval_ms: 0,
        ..TransitionSettings::default()
    });
    let (pv, token) = rig.prepare("closed", 0);
    rig.revoke_at(rig.now() + 501);
    rig.clock.advance(498);
    rig.target.clock_on_acquire.set(Some(rig.now() + 1));
    let out = rig.run(|rt| rt.submit(&pv, &token)).unwrap();
    assert_eq!(closure(&out), "done/confirmed");
    assert_eq!(consumed(&rig), 1);
    assert_eq!(rig.target.submits.get(), 1);
}

#[test]
fn n2_a_clock_behind_the_token_during_the_target_calls_spends_nothing() {
    let rig = Rig::new("n2-behind");
    rig.clock.advance(1_500);
    let (pv, token) = rig.prepare("closed", 0);
    rig.clock.advance(1_000);
    rig.target.clock_on_acquire.set(Some(rig.now() - 2_500));
    let err = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    assert_eq!(code(&err), "CLOCK_BEHIND");
    assert_eq!(consumed(&rig), 0);
    assert_eq!(rig.target.submits.get(), 0);
}

// ---------------------------------------------------------------------------------- B4: reconcile bounds

fn lost_then(rig: &Rig, script: Script, reads: &[Read]) -> TransitionOutcome {
    let (pv, token) = rig.prepare("closed", 0);
    rig.target.script.set(script);
    rig.target
        .reads_after
        .borrow_mut()
        .extend(reads.iter().copied());
    rig.run(|rt| rt.submit(&pv, &token)).unwrap()
}

#[test]
fn b4_a_reading_exactly_at_the_skew_limit_is_proof_of_an_applied_call() {
    let rig = Rig::new("b4-limit");
    let out = lost_then(&rig, Script::ApplyLost, &[Read::Stamped(FUTURE_SKEW_MS)]);
    assert_eq!(closure(&out), "done/reconciled_applied");
    assert_eq!(out.posts, 1);
}

#[test]
fn b4_a_reading_past_the_skew_limit_is_never_proof_and_exhausts_into_started_unconfirmed() {
    for delta in [FUTURE_SKEW_MS + 1, 600_000] {
        let rig = Rig::new(&format!("b4-past-{delta}"));
        let out = lost_then(
            &rig,
            Script::ApplyLost,
            &[Read::Stamped(delta), Read::Stamped(delta)],
        );
        assert_eq!(
            closure(&out),
            "pending_or_unknown/started_unconfirmed",
            "delta {delta}"
        );
        assert_eq!(rig.notes(), vec!["future_stamp", "future_stamp"]);
        assert_eq!(rig.reasons("escalation"), vec!["reconcile_exhausted"]);
        assert_eq!(rig.target.submits.get(), 1);
    }
}

#[test]
fn b4_a_transient_future_stamp_then_a_valid_reading_reconciles_applied() {
    let rig = Rig::new("b4-transient");
    let out = lost_then(
        &rig,
        Script::ApplyLost,
        &[Read::Stamped(600_000), Read::Stamped(0)],
    );
    assert_eq!(closure(&out), "done/reconciled_applied");
    assert_eq!(rig.notes(), vec!["future_stamp"]);
}

#[test]
fn a_reading_stamped_before_the_intent_is_not_proof() {
    let rig = Rig::new("pre-intent");
    let out = lost_then(&rig, Script::ApplyLost, &[Read::Stamped(-2000)]);
    assert_eq!(closure(&out), "pending_or_unknown/started_unconfirmed");
}

#[test]
fn an_unchanged_marker_or_a_foreign_value_is_started_unconfirmed_never_rejected_unapplied() {
    for (script, note) in [
        (Script::Lost, "unchanged"),
        (Script::Other, "changed_elsewhere"),
    ] {
        let rig = Rig::new(&format!("unconfirmed-{note}"));
        let out = lost_then(&rig, script, &[]);
        assert_eq!(out.status, JobStatus::Unconfirmed);
        assert_eq!(closure(&out), "pending_or_unknown/started_unconfirmed");
        assert_eq!(rig.notes(), vec![note]);
        assert!(
            !rig.reasons("occurrence_closed")
                .contains(&"rejected_unapplied".to_owned())
        );
        assert!(
            !rig.reasons("escalation")
                .contains(&"rejected_unapplied".to_owned())
        );
        assert_eq!(rig.target.submits.get(), 1, "never a second send");
    }
}

#[test]
fn an_unreadable_target_on_every_poll_escalates_once_and_is_started_unconfirmed() {
    let rig = Rig::new("exhausted");
    let out = lost_then(
        &rig,
        Script::ApplyLost,
        &[Read::Unreadable, Read::Unreadable],
    );
    assert_eq!(out.status, JobStatus::Exhausted);
    assert_eq!(closure(&out), "pending_or_unknown/started_unconfirmed");
    assert_eq!(rig.notes(), vec!["unreadable", "unreadable"]);
    assert_eq!(rig.reasons("escalation"), vec!["reconcile_exhausted"]);
}

#[test]
fn reconcile_is_paced_by_its_interval_and_reads_only() {
    let rig = Rig::new("paced");
    rig.settings.set(TransitionSettings::default());
    let (pv, token) = rig.prepare("closed", 0);
    rig.target.script.set(Script::ApplyLost);
    rig.target
        .reads_after
        .borrow_mut()
        .extend([Read::Unreadable, Read::Stamped(0)]);
    let first = rig.run(|rt| rt.submit(&pv, &token)).unwrap();
    assert_eq!(first.status, JobStatus::Unknown);
    assert_eq!(first.closure, None);
    assert_eq!(
        rig.run(|rt| rt.reconcile_once(&pv)).unwrap().status,
        JobStatus::Wait
    );
    rig.clock
        .advance(TransitionSettings::default().reconcile_interval_ms);
    let done = rig.run(|rt| rt.reconcile_once(&pv)).unwrap();
    assert_eq!(closure(&done), "done/reconciled_applied");
    assert_eq!(done.posts, 0);
    assert_eq!(
        rig.run(|rt| rt.reconcile_once(&pv)).unwrap().status,
        JobStatus::Settled
    );
    assert_eq!(rig.target.submits.get(), 1);
}

// ---------------------------------------------------------------------------------- crash points

#[test]
fn a_crash_before_the_commit_loses_nothing_and_the_token_works_once() {
    let rig = Rig::new("crash-commit");
    let (pv, token) = rig.prepare("closed", 0);
    rig.crash.set(Some(CrashPoint::BeforeCommit));
    assert_eq!(
        rig.run(|rt| rt.submit(&pv, &token)).unwrap_err(),
        FencedError::Halted(CrashPoint::BeforeCommit)
    );
    assert_eq!(rig.target.submits.get(), 0);
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM fenced_authorizations WHERE consumed_ms IS NOT NULL"),
        0
    );
    let out = rig.run(|rt| rt.submit(&pv, &token)).unwrap();
    assert_eq!(closure(&out), "done/confirmed");
    assert_eq!(rig.target.submits.get(), 1);
}

#[test]
fn a_crash_after_the_intent_recovers_by_reading_only() {
    let rig = Rig::new("crash-intent");
    let (pv, token) = rig.prepare("closed", 0);
    rig.crash.set(Some(CrashPoint::AfterIntent));
    let _ = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    let out = rig.run(|rt| rt.recover(&pv)).unwrap();
    assert_eq!(closure(&out), "pending_or_unknown/started_unconfirmed");
    assert_eq!(out.posts, 0);
    assert_eq!(rig.target.submits.get(), 0);
}

#[test]
fn a_crash_after_the_send_recovers_to_applied_with_no_second_send() {
    let rig = Rig::new("crash-send");
    let (pv, token) = rig.prepare("closed", 0);
    rig.crash.set(Some(CrashPoint::AfterSend));
    let _ = rig.run(|rt| rt.submit(&pv, &token)).unwrap_err();
    let first = rig.run(|rt| rt.recover(&pv)).unwrap();
    let again = rig.run(|rt| rt.recover(&pv)).unwrap();
    assert_eq!(closure(&first), "done/reconciled_applied");
    assert_eq!(closure(&again), "done/reconciled_applied");
    assert_eq!(again.posts, 0);
    assert_eq!(rig.target.submits.get(), 1);
    assert_eq!(rig.target.applied.get(), 1);
}

#[test]
fn recover_without_an_intent_is_refused_and_never_sends() {
    let rig = Rig::new("no-intent");
    let (pv, _token) = rig.prepare("closed", 0);
    assert_eq!(
        code(&rig.run(|rt| rt.recover(&pv)).unwrap_err()),
        "NO_INTENT"
    );
    assert_eq!(rig.target.submits.get(), 0);
}

#[test]
fn only_the_owner_node_acts_on_the_transition_arm() {
    let rig = Rig::new("watchdog");
    let rt = TransitionRuntime::new(
        rig.core.store(),
        rig.clock.as_ref(),
        TransitionPorts {
            target: &rig.target,
            probe: &rig.probe,
            payloads: &rig.payloads,
        },
        RID,
        Node::Watchdog,
    )
    .unwrap();
    assert_eq!(
        code(&rt.request(&rig.job("closed"), 0).unwrap_err()),
        "NOT_OWNER_NODE"
    );
    assert_eq!(rig.calls(), 0);
}

// ---------------------------------------------------------------------------------- boundaries

/// The words of one particular protocol that must never reach the domain or the application.
const PROTOCOL_WORDS: [&str; 9] = [
    "home",
    "assistant",
    "binary_sensor",
    "climate",
    "valve",
    "/api/states",
    "/api/services",
    "bearer",
    "context",
];

#[test]
fn the_fenced_runtime_and_its_ports_hold_no_word_of_any_device_protocol() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for file in [
        "application/ports.rs",
        "application/fenced.rs",
        "application/fenced/transition.rs",
        "domain/fenced_policy.rs",
    ] {
        let text = std::fs::read_to_string(root.join(file))
            .unwrap()
            .to_lowercase();
        for word in PROTOCOL_WORDS {
            assert!(!text.contains(word), "{file} names {word}");
        }
        for import in ["ureq", "std::net", "tcpstream"] {
            assert!(!text.contains(import), "{file} reaches a socket ({import})");
        }
    }
}
