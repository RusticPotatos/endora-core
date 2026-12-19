//! The Core service of a responsibility (ADR 0158): adding and revoking need an `OwnerProof` and
//! write one evidence row in the same transaction; a node's record is shape-checked, schedule-
//! checked and (for a closure) judged by the pure `may_close` inside the write transaction; the
//! reconcile only plans records (no capability call, no evidence, no effect) and never reports a
//! miss for an owner it cannot see.

mod responsibility_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use endora_foundation::application::{
    CallFailure, CallOutput, Capability, OWNER_HEARTBEAT_TIMEOUT_MS, RESPONSIBILITY_EXISTS,
    RESPONSIBILITY_REVOKED,
};
use endora_foundation::domain::CallSpec;
use endora_foundation::domain::responsibility::{ClosureState, Node, Reason, RecordKind};
use endora_kernel::{AppError, DomainError, Reversibility};

use responsibility_support::{
    FIRST_S, Lab, PRIMARY, START_MS, WATCHDOG, WINDOW_S, closure, effect, event, heartbeat,
    occurrence_intent, record, record_raw, rid, set, slot,
};

use endora_foundation::domain::responsibility::{Raw, Responsibility};

fn evidence_rows(lab: &Lab) -> i64 {
    lab.count("SELECT COUNT(*) FROM evidence")
}
fn log_rows(lab: &Lab) -> i64 {
    lab.count("SELECT COUNT(*) FROM responsibility_log")
}

#[test]
fn adding_and_revoking_write_one_evidence_row_each() {
    let lab = Lab::new("core-add");
    let p = lab.proof();
    let before = evidence_rows(&lab);
    let id = lab.core.add_responsibility(&p, record("core-a")).unwrap();
    assert_eq!(id.as_str(), "core-a");
    assert_eq!(evidence_rows(&lab), before + 1);
    let last = lab.core.store().evidence_tail(1).unwrap().pop().unwrap();
    assert_eq!(last.call, "core.add_responsibility");
    assert_eq!(last.actor, "owner");
    assert_eq!(
        last.output,
        "responsibility core-a added (idempotent_informational, every 3600 s, window 600 s)"
    );
    lab.at(START_MS + 42);
    let at = lab.core.revoke_responsibility(&p, &rid("core-a")).unwrap();
    assert_eq!(at, START_MS + 42);
    assert_eq!(evidence_rows(&lab), before + 2);
    let last = lab.core.store().evidence_tail(1).unwrap().pop().unwrap();
    assert_eq!(last.call, "core.revoke_responsibility");
    assert_eq!(last.output, "responsibility core-a revoked");
    let stored = lab.core.store().responsibility("core-a").unwrap().unwrap();
    assert_eq!(stored.revoked_ms, Some(START_MS + 42));
    assert!(lab.core.verify_evidence().unwrap().broken.is_none());
}

#[test]
fn a_refused_record_writes_nothing_and_names_its_code() {
    let lab = Lab::new("core-refuse");
    let p = lab.proof();
    let before = evidence_rows(&lab);
    let mut wide = record("core-wide");
    wide.window_s = wide.cadence_s + 1;
    let e = lab.core.add_responsibility(&p, wide).unwrap_err();
    assert_eq!(
        e,
        AppError::BadRequest {
            message: "responsibility refused: bad_responsibility:window_s".into()
        }
    );
    let revoked = Responsibility::validate(&record_raw("core-born-revoked", |r| {
        set(r, "revoked", Raw::Bool(true));
    }))
    .unwrap();
    let e = lab.core.add_responsibility(&p, revoked).unwrap_err();
    assert!(
        matches!(&e, AppError::BadRequest { message } if message.starts_with("responsibility refused: bad_responsibility:revoked")),
        "{e:?}"
    );
    let mut fresh = record("core-fresh");
    fresh.slo.freshness_max_s = i64::MAX;
    assert!(matches!(
        lab.core.add_responsibility(&p, fresh).unwrap_err(),
        AppError::BadRequest { .. }
    ));
    assert_eq!(lab.core.store().responsibility_count().unwrap(), 0);
    assert_eq!(evidence_rows(&lab), before);
}

#[test]
fn an_id_is_taken_once_and_a_revocation_happens_once() {
    let lab = Lab::new("core-once");
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("core-a")).unwrap();
    let before = evidence_rows(&lab);
    let e = lab
        .core
        .add_responsibility(&p, record("core-a"))
        .unwrap_err();
    assert!(
        matches!(e, AppError::Conflict { code, .. } if code == RESPONSIBILITY_EXISTS),
        "{e:?}"
    );
    assert_eq!(
        lab.core
            .revoke_responsibility(&p, &rid("core-none"))
            .unwrap_err(),
        AppError::NotFound {
            entity: "responsibility"
        }
    );
    assert_eq!(evidence_rows(&lab), before);
    lab.core.revoke_responsibility(&p, &rid("core-a")).unwrap();
    let after_first = evidence_rows(&lab);
    let e = lab
        .core
        .revoke_responsibility(&p, &rid("core-a"))
        .unwrap_err();
    assert!(
        matches!(e, AppError::Conflict { code, .. } if code == RESPONSIBILITY_REVOKED),
        "{e:?}"
    );
    assert_eq!(evidence_rows(&lab), after_first, "nothing written");
}

#[test]
fn the_row_and_its_evidence_are_one_transaction() {
    let lab = Lab::new("core-atomic");
    let p = lab.proof();
    let c = lab.raw();
    c.execute_batch(
        "CREATE TRIGGER forced BEFORE INSERT ON evidence BEGIN SELECT RAISE(ABORT, 'forced'); END;",
    )
    .unwrap();
    assert!(lab.core.add_responsibility(&p, record("core-a")).is_err());
    assert_eq!(
        lab.core.store().responsibility_count().unwrap(),
        0,
        "no row without evidence"
    );
    c.execute_batch("DROP TRIGGER forced").unwrap();
    lab.core.add_responsibility(&p, record("core-a")).unwrap();
    c.execute_batch(
        "CREATE TRIGGER forced BEFORE INSERT ON evidence BEGIN SELECT RAISE(ABORT, 'forced'); END;",
    )
    .unwrap();
    assert!(lab.core.revoke_responsibility(&p, &rid("core-a")).is_err());
    let stored = lab.core.store().responsibility("core-a").unwrap().unwrap();
    assert_eq!(stored.revoked_ms, None, "no revocation without evidence");
}

fn bad(e: AppError) -> String {
    match e {
        AppError::BadRequest { message } => message,
        other => panic!("expected BadRequest, got {other:?}"),
    }
}

#[test]
fn a_record_of_the_wrong_shape_is_refused_before_any_transaction() {
    let lab = Lab::new("core-shape");
    lab.core
        .add_responsibility(&lab.proof(), record("core-a"))
        .unwrap();
    lab.at(slot(0) * 1000 + 1_000);
    let mut hb_with_resp = heartbeat();
    hb_with_resp.responsibility = Some(rid("core-a"));
    hb_with_resp.scheduled_epoch_s = Some(slot(0));
    let mut intent_without = event("core-a", 0, RecordKind::IntentWritten);
    intent_without.responsibility = None;
    intent_without.scheduled_epoch_s = None;
    let mut no_slot = event("core-a", 0, RecordKind::IntentWritten);
    no_slot.scheduled_epoch_s = None;
    let mut state_on_intent = event("core-a", 0, RecordKind::IntentWritten);
    state_on_intent.state = Some(ClosureState::Done);
    let mut closed_without_state = closure("core-a", 0, ClosureState::Done, Reason::Confirmed);
    closed_without_state.state = None;
    let mut bad_key = event("core-a", 0, RecordKind::IntentWritten);
    bad_key
        .detail
        .insert("token_text".into(), serde_json::Value::from("x"));
    let mut float = event("core-a", 0, RecordKind::IntentWritten);
    float.detail.insert("n".into(), serde_json::json!(1.5));
    let mut wrong_reason = event("core-a", 0, RecordKind::Escalation);
    wrong_reason.reason = Some(Reason::Confirmed);
    let mut no_reason = event("core-a", 0, RecordKind::EffectRejected);
    no_reason.reason = None;
    let mut empty_key = event("core-a", 0, RecordKind::IntentWritten);
    empty_key.dedupe_key = Some(String::new());
    let mut zero_token = event("core-a", 0, RecordKind::EffectAttempted);
    zero_token.fence_token = Some(0);
    for e in [
        hb_with_resp,
        intent_without,
        no_slot,
        state_on_intent,
        closed_without_state,
        bad_key,
        float,
        wrong_reason,
        no_reason,
        empty_key,
        zero_token,
    ] {
        let msg = bad(lab.core.record_occurrence_event(PRIMARY, e).unwrap_err());
        assert!(!msg.is_empty());
    }
    assert_eq!(log_rows(&lab), 0);
    let e = lab
        .core
        .record_occurrence_event(PRIMARY, event("core-none", 0, RecordKind::IntentWritten))
        .unwrap_err();
    assert_eq!(
        e,
        AppError::NotFound {
            entity: "responsibility"
        }
    );
}

#[test]
fn a_record_must_name_an_occurrence_on_the_schedule() {
    let lab = Lab::new("core-schedule");
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("core-a")).unwrap();
    lab.at(slot(3) * 1000);
    let mut between = event("core-a", 0, RecordKind::MissedDetected);
    between.scheduled_epoch_s = Some(FIRST_S + 1);
    let mut before = event("core-a", 0, RecordKind::MissedDetected);
    before.scheduled_epoch_s = Some(FIRST_S - 3600);
    for e in [between, before] {
        assert_eq!(
            bad(lab.core.record_occurrence_event(WATCHDOG, e).unwrap_err()),
            "not an occurrence of this responsibility"
        );
    }
    let seq = lab
        .core
        .record_occurrence_event(WATCHDOG, event("core-a", 1, RecordKind::MissedDetected))
        .unwrap();
    let row = lab
        .core
        .store()
        .responsibility_log("core-a")
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(
        (row.seq, row.at_ms),
        (seq, slot(3) * 1000),
        "Core's clock, not the caller's"
    );
}

#[test]
fn after_revocation_no_new_intent_or_attempt_but_a_confirmation_still_lands() {
    let lab = Lab::new("core-revoked");
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("core-a")).unwrap();
    lab.at(slot(0) * 1000 + 1_000);
    lab.core
        .record_occurrence_event(
            PRIMARY,
            effect("core-a", 0, RecordKind::IntentWritten, "k-0"),
        )
        .unwrap();
    lab.core
        .record_occurrence_event(
            PRIMARY,
            effect("core-a", 0, RecordKind::EffectAttempted, "k-0"),
        )
        .unwrap();
    lab.at(slot(0) * 1000 + 2_000);
    lab.core.revoke_responsibility(&p, &rid("core-a")).unwrap();
    let rows = log_rows(&lab);
    for kind in [RecordKind::IntentWritten, RecordKind::EffectAttempted] {
        assert_eq!(
            bad(lab
                .core
                .record_occurrence_event(PRIMARY, effect("core-a", 0, kind, "k-0"))
                .unwrap_err()),
            "no new effect after revocation"
        );
    }
    assert_eq!(
        bad(lab
            .core
            .record_occurrence_event(WATCHDOG, event("core-a", 1, RecordKind::MissedDetected))
            .unwrap_err()),
        "not an occurrence of this responsibility",
        "a slot at or after revocation"
    );
    assert_eq!(log_rows(&lab), rows);
    lab.core
        .record_occurrence_event(
            PRIMARY,
            effect("core-a", 0, RecordKind::EffectConfirmed, "k-0"),
        )
        .unwrap();
    lab.core
        .record_occurrence_event(
            PRIMARY,
            closure("core-a", 0, ClosureState::Done, Reason::Confirmed),
        )
        .unwrap();
}

#[test]
fn may_close_judges_every_closure_inside_the_transaction() {
    let lab = Lab::new("core-close");
    lab.core
        .add_responsibility(&lab.proof(), record("core-a"))
        .unwrap();
    lab.at(slot(0) * 1000 + 1_000);
    let refused = |e: AppError, from: &str, to: &str| match e {
        AppError::Domain(DomainError::InvalidTransition { from: f, to: t }) => {
            assert_eq!((f, t), (from, to));
        }
        other => panic!("expected InvalidTransition, got {other:?}"),
    };
    // Done needs a confirmed effect.
    let rows = log_rows(&lab);
    refused(
        lab.core
            .record_occurrence_event(
                PRIMARY,
                closure("core-a", 0, ClosureState::Done, Reason::Confirmed),
            )
            .unwrap_err(),
        "open",
        "done",
    );
    assert_eq!(log_rows(&lab), rows, "a refusal writes nothing");
    // Started, not confirmed: the honest closure is pending.
    for e in [
        occurrence_intent("core-a", 0),
        effect("core-a", 0, RecordKind::IntentWritten, "k-0"),
        effect("core-a", 0, RecordKind::EffectAttempted, "k-0"),
        closure(
            "core-a",
            0,
            ClosureState::PendingOrUnknown,
            Reason::StartedUnconfirmed,
        ),
    ] {
        lab.core.record_occurrence_event(PRIMARY, e).unwrap();
    }
    // Pending is never rewritten without new positive evidence.
    refused(
        lab.core
            .record_occurrence_event(
                WATCHDOG,
                closure(
                    "core-a",
                    0,
                    ClosureState::MissedAndReported,
                    Reason::OwnerHealthyNoIntent,
                ),
            )
            .unwrap_err(),
        "pending_or_unknown",
        "missed_and_reported",
    );
    refused(
        lab.core
            .record_occurrence_event(
                PRIMARY,
                closure("core-a", 0, ClosureState::Done, Reason::Confirmed),
            )
            .unwrap_err(),
        "pending_or_unknown",
        "done",
    );
    // The confirmation arrives: now done may stand, and nothing lowers it again.
    lab.core
        .record_occurrence_event(
            PRIMARY,
            effect("core-a", 0, RecordKind::EffectConfirmed, "k-0"),
        )
        .unwrap();
    lab.core
        .record_occurrence_event(
            PRIMARY,
            closure("core-a", 0, ClosureState::Done, Reason::Confirmed),
        )
        .unwrap();
    refused(
        lab.core
            .record_occurrence_event(
                WATCHDOG,
                closure(
                    "core-a",
                    0,
                    ClosureState::PendingOrUnknown,
                    Reason::OwnerUnobserved,
                ),
            )
            .unwrap_err(),
        "done",
        "pending_or_unknown",
    );
}

/// A capability that counts every call made to it.
struct Recording(AtomicUsize);
impl Capability for Recording {
    fn offers(&self) -> Vec<CallSpec> {
        vec![CallSpec::new("rec.call", Reversibility::Observe)]
    }
    fn call(&self, _call: &str, _input: &str) -> Result<CallOutput, CallFailure> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(CallOutput::text("called"))
    }
}

fn closures(lab: &Lab, id: &str) -> Vec<(i64, String, String, Node)> {
    lab.core
        .store()
        .responsibility_log(id)
        .unwrap()
        .into_iter()
        .filter(|r| r.kind == RecordKind::OccurrenceClosed)
        .map(|r| {
            (
                r.scheduled_ms.unwrap() / 1000,
                r.state.unwrap().name().to_owned(),
                r.reason.unwrap().name().to_owned(),
                r.node,
            )
        })
        .collect()
}

#[test]
fn reconcile_only_plans_records_and_is_idempotent() {
    let mut lab = Lab::new("core-plan");
    let rec = Arc::new(Recording(AtomicUsize::new(0)));
    lab.core.register(rec.clone()).unwrap();
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("core-a")).unwrap();
    let evidence_before = evidence_rows(&lab);
    let head = lab.core.verify_evidence().unwrap().head;
    let dump_before = lab.core.store().dump_hash().unwrap();
    // Slot 0's window ends at slot0 + 600 s; reconcile after it with a fresh owner heartbeat.
    let now = (slot(0) + WINDOW_S + 60) * 1000;
    lab.at(now - 30_000);
    lab.core
        .record_occurrence_event(PRIMARY, heartbeat())
        .unwrap();
    lab.at(now);
    let s = lab.core.reconcile_responsibilities().unwrap();
    assert_eq!(rec.0.load(Ordering::SeqCst), 0, "no capability is called");
    assert_eq!(
        evidence_rows(&lab),
        evidence_before,
        "no evidence is written"
    );
    assert_eq!(lab.core.verify_evidence().unwrap().head, head);
    assert_eq!(s.responsibilities, 1);
    assert_eq!((s.closed, s.escalated), (1, 0));
    assert_eq!(
        closures(&lab, "core-a"),
        [(
            slot(0),
            "missed_and_reported".into(),
            "owner_healthy_no_intent".into(),
            WATCHDOG
        )]
    );
    let planned = lab.core.store().responsibility_log("core-a").unwrap();
    assert_eq!(planned.len(), s.appended as usize);
    assert!(planned.iter().any(|r| r.kind == RecordKind::MissedDetected));
    for r in &planned {
        assert_eq!((r.node, r.at_ms), (WATCHDOG, now));
        assert!(!matches!(
            r.kind,
            RecordKind::IntentWritten
                | RecordKind::EffectAttempted
                | RecordKind::EffectConfirmed
                | RecordKind::EffectFailed
                | RecordKind::EffectRejected
        ));
    }
    let again = lab.core.reconcile_responsibilities().unwrap();
    assert_eq!(
        again.appended, 0,
        "a second call at the same clock appends nothing"
    );
    assert_ne!(lab.core.store().dump_hash().unwrap(), dump_before);
}

#[test]
fn reconcile_never_says_missed_for_an_owner_it_cannot_see() {
    let lab = Lab::new("core-unseen");
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("core-a")).unwrap();
    let now = (slot(0) + WINDOW_S + 60) * 1000;
    // A heartbeat one millisecond too old: the owner is not observed.
    lab.at(now - OWNER_HEARTBEAT_TIMEOUT_MS - 1);
    lab.core
        .record_occurrence_event(PRIMARY, heartbeat())
        .unwrap();
    lab.at(now);
    lab.core.reconcile_responsibilities().unwrap();
    assert_eq!(
        closures(&lab, "core-a"),
        [(
            slot(0),
            "pending_or_unknown".into(),
            "owner_unobserved".into(),
            WATCHDOG
        )]
    );
}

#[test]
fn a_heartbeat_exactly_at_the_timeout_still_counts_as_fresh() {
    let lab = Lab::new("core-edge");
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("core-a")).unwrap();
    let now = (slot(0) + WINDOW_S + 60) * 1000;
    lab.at(now - OWNER_HEARTBEAT_TIMEOUT_MS);
    lab.core
        .record_occurrence_event(PRIMARY, heartbeat())
        .unwrap();
    // The watchdog's own heartbeat does not make the owner observed.
    lab.at(now - 1);
    lab.core
        .record_occurrence_event(WATCHDOG, heartbeat())
        .unwrap();
    lab.at(now);
    lab.core.reconcile_responsibilities().unwrap();
    assert_eq!(closures(&lab, "core-a")[0].1, "missed_and_reported");
}

#[test]
fn an_owner_intent_without_a_closure_reconciles_to_started_unconfirmed() {
    let lab = Lab::new("core-started");
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("core-a")).unwrap();
    lab.at(slot(0) * 1000 + 1_000);
    lab.core
        .record_occurrence_event(PRIMARY, occurrence_intent("core-a", 0))
        .unwrap();
    lab.at((slot(0) + WINDOW_S + 60) * 1000);
    lab.core
        .record_occurrence_event(PRIMARY, heartbeat())
        .unwrap();
    lab.core.reconcile_responsibilities().unwrap();
    assert_eq!(
        closures(&lab, "core-a"),
        [(
            slot(0),
            "pending_or_unknown".into(),
            "started_unconfirmed".into(),
            WATCHDOG
        )]
    );
}

#[test]
fn a_revoked_responsibility_closes_in_flight_work_honestly_and_plans_nothing_after() {
    let lab = Lab::new("core-revoke-plan");
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("core-a")).unwrap();
    lab.core.add_responsibility(&p, record("core-b")).unwrap();
    lab.at(slot(0) * 1000 + 1_000);
    for e in [
        occurrence_intent("core-a", 0),
        effect("core-a", 0, RecordKind::IntentWritten, "k-0"),
        effect("core-a", 0, RecordKind::EffectAttempted, "k-0"),
    ] {
        lab.core.record_occurrence_event(PRIMARY, e).unwrap();
    }
    lab.at(slot(0) * 1000 + 2_000);
    lab.core.revoke_responsibility(&p, &rid("core-a")).unwrap();
    lab.core.revoke_responsibility(&p, &rid("core-b")).unwrap();
    lab.at(slot(4) * 1000);
    lab.core
        .record_occurrence_event(PRIMARY, heartbeat())
        .unwrap();
    let s = lab.core.reconcile_responsibilities().unwrap();
    assert_eq!(s.responsibilities, 2);
    assert_eq!(
        closures(&lab, "core-a"),
        [(
            slot(0),
            "pending_or_unknown".into(),
            "revoked_in_flight".into(),
            WATCHDOG
        )],
        "an attempt that may have taken effect is never called skipped"
    );
    let a = lab.core.store().responsibility_log("core-a").unwrap();
    assert!(
        a.iter()
            .any(|r| r.kind == RecordKind::Escalation && r.reason == Some(Reason::RevokedInFlight))
    );
    assert_eq!(
        closures(&lab, "core-b"),
        [(
            slot(0),
            "skipped_with_reason".into(),
            "revoked".into(),
            WATCHDOG
        )]
    );
    let revoked_ms = slot(0) * 1000 + 2_000;
    for id in ["core-a", "core-b"] {
        assert!(
            lab.core
                .store()
                .responsibility_log(id)
                .unwrap()
                .iter()
                .all(|r| r.scheduled_ms.is_none_or(|s| s < revoked_ms)),
            "nothing planned at or after revocation"
        );
    }
    assert_eq!(lab.core.reconcile_responsibilities().unwrap().appended, 0);
}

/// Review R312 B2: a revocation stamped at a non-whole second (what the system clock gives
/// almost always) must already count as a revocation when a reconcile runs later in that same
/// second, so the in-flight attempt is escalated and the unstarted slot is skipped, not missed.
#[test]
fn a_sub_second_revocation_is_honoured_by_a_reconcile_in_the_same_second() {
    let revoke_ms = (slot(0) + WINDOW_S + 60) * 1000 + 200;
    // 0 ms: at the revocation instant; 500 and 799 ms: later in the same second (it ends at
    // +800 ms); 10_000 ms: a later second, the case that already worked.
    for after_ms in [0, 500, 799, 10_000] {
        let lab = Lab::new(&format!("core-revoke-subsecond-{after_ms}"));
        let p = lab.proof();
        lab.core.add_responsibility(&p, record("rev-a")).unwrap();
        lab.core.add_responsibility(&p, record("rev-b")).unwrap();
        lab.at(slot(0) * 1000 + 1_000);
        for e in [
            occurrence_intent("rev-a", 0),
            effect("rev-a", 0, RecordKind::IntentWritten, "k-0"),
            effect("rev-a", 0, RecordKind::EffectAttempted, "k-0"),
        ] {
            lab.core.record_occurrence_event(PRIMARY, e).unwrap();
        }
        lab.at(revoke_ms - 100);
        lab.core
            .record_occurrence_event(PRIMARY, heartbeat())
            .unwrap();
        lab.at(revoke_ms);
        lab.core.revoke_responsibility(&p, &rid("rev-a")).unwrap();
        lab.core.revoke_responsibility(&p, &rid("rev-b")).unwrap();
        assert_ne!(
            revoke_ms % 1000,
            0,
            "the fixture must be a sub-second stamp"
        );
        lab.at(revoke_ms + after_ms);
        lab.core.reconcile_responsibilities().unwrap();
        assert_eq!(
            closures(&lab, "rev-a"),
            [(
                slot(0),
                "pending_or_unknown".into(),
                "revoked_in_flight".into(),
                WATCHDOG
            )],
            "after {after_ms} ms: an attempt that may have taken effect is never called skipped"
        );
        assert!(
            lab.core
                .store()
                .responsibility_log("rev-a")
                .unwrap()
                .iter()
                .any(|r| r.kind == RecordKind::Escalation
                    && r.reason == Some(Reason::RevokedInFlight)),
            "after {after_ms} ms: the revoked in-flight attempt is escalated"
        );
        assert_eq!(
            closures(&lab, "rev-b"),
            [(
                slot(0),
                "skipped_with_reason".into(),
                "revoked".into(),
                WATCHDOG
            )],
            "after {after_ms} ms: an unstarted past-window slot is skipped, not missed"
        );
        assert_eq!(lab.core.reconcile_responsibilities().unwrap().appended, 0);
    }
}

#[test]
fn reads_change_nothing_and_the_report_counts_what_the_log_says() {
    let lab = Lab::new("core-report");
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("core-a")).unwrap();
    lab.at(slot(0) * 1000 + 1_000);
    for e in [
        occurrence_intent("core-a", 0),
        effect("core-a", 0, RecordKind::IntentWritten, "k-0"),
        effect("core-a", 0, RecordKind::EffectAttempted, "k-0"),
        effect("core-a", 0, RecordKind::EffectConfirmed, "k-0"),
        closure("core-a", 0, ClosureState::Done, Reason::Confirmed),
    ] {
        lab.core.record_occurrence_event(PRIMARY, e).unwrap();
    }
    lab.at((slot(1) + WINDOW_S + 60) * 1000);
    lab.core
        .record_occurrence_event(PRIMARY, heartbeat())
        .unwrap();
    lab.core.reconcile_responsibilities().unwrap();
    let dump = lab.core.store().dump_hash().unwrap();
    let all = lab.core.responsibilities().unwrap();
    assert_eq!(all.len(), 1);
    let r = lab.core.responsibility_report(&rid("core-a")).unwrap();
    assert_eq!(
        lab.core.store().dump_hash().unwrap(),
        dump,
        "reads write nothing"
    );
    assert_eq!(r.responsibility.record.id.as_str(), "core-a");
    assert_eq!(
        (r.slo.expected, r.slo.done, r.slo.missed_and_reported),
        (2, 1, 1)
    );
    assert_eq!(r.slo.coverage_permille, 500);
    assert_eq!(r.unclosed, 0);
    assert!(!r.slo.targets_met.coverage);
    let occ: Vec<(String, Option<&str>)> = r
        .occurrences
        .iter()
        .map(|o| (o.occurrence_id.clone(), o.state.map(|s| s.name())))
        .collect();
    assert_eq!(
        occ,
        [
            (format!("core-a@{}", slot(1)), Some("missed_and_reported")),
            (format!("core-a@{}", slot(0)), Some("done")),
        ],
        "newest first"
    );
    assert_eq!(r.occurrences[1].closed_by, Some(PRIMARY));
    assert_eq!(r.occurrences[1].closed_ms, Some(slot(0) * 1000 + 1_000));
    assert_eq!(
        lab.core
            .responsibility_report(&rid("core-none"))
            .unwrap_err(),
        AppError::NotFound {
            entity: "responsibility"
        }
    );
}
