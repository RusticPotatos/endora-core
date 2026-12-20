//! The fenced runtime's edges (Slice 7c, work #300, review B5 and notes RN2, RN4): typed
//! refusals for revocation, a clock that went back, a store refusal and sub-second expiry; the
//! owner console's single-use tokens; observation that never re-polls a finished job; credential
//! text from a device hidden before it is stored; a watchdog that never takes the fence; and the
//! runtime's source boundaries. Every value is synthetic; credential shapes are built at runtime.

mod fenced_support;

use endora_foundation::application::fenced::{
    FencedError, FencedPorts, FencedRuntime, JobStatus, ObservationStatus, RequestOutcome,
    WatchdogOutcome,
};
use endora_foundation::domain::fenced_policy::FencedPolicy;
use endora_foundation::domain::responsibility::{Node, Raw, ResponsibilityId};
use endora_kernel::secrets::names_a_secret_key;
use fenced_support::{
    GENERIC_START_MS, NodeView, Rig, Script, generic_artifact, generic_policy, generic_rig, raw,
};
use serde_json::Value;

const HOUR: i64 = 3_600_000;
const DAY: i64 = 86_400_000;

/// Requests `n` items on `rig` and returns the preview ids in slot order.
fn request(rig: &Rig, n: usize) -> Vec<String> {
    match rig.primary(|rt| rt.request(&generic_artifact(n))).unwrap() {
        RequestOutcome::Preview(p) => p.into_iter().map(|p| p.preview_id).collect(),
        other => panic!("expected previews, got {other:?}"),
    }
}

fn refused(r: Result<impl std::fmt::Debug, FencedError>) -> &'static str {
    match r {
        Err(FencedError::Refused(code)) => code.code(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn submit(rig: &Rig, preview: &str, token: &str) -> Result<JobStatus, FencedError> {
    rig.primary(|rt| rt.submit(preview, token, None))
        .map(|o| o.status)
}

fn consumed(rig: &Rig) -> i64 {
    rig.count("SELECT COUNT(*) FROM fenced_authorizations WHERE consumed_ms IS NOT NULL")
}

// ---------------------------------------------------------------------------- the owner console

#[test]
fn the_console_refuses_a_bad_ack_and_takes_one_of_64_ascii_characters() {
    let rig = generic_rig("ack", DAY);
    let p = request(&rig, 1);
    let console = rig.console();
    // Slice 7h: 64 hex characters are the shape of a minted token, refused like any secret.
    for bad in ["", "   ", "\u{e9}", &"o".repeat(65), &"a".repeat(64)] {
        assert_eq!(
            console.authorize(&p[0], bad).unwrap_err().code(),
            "BAD_OWNER_ACK",
            "{bad:?}"
        );
    }
    assert_eq!(rig.count("SELECT COUNT(*) FROM fenced_authorizations"), 0);
    let token = console.authorize(&p[0], &"o".repeat(64)).unwrap();
    assert_eq!(token.len(), 64);
    assert_eq!(
        console.authorize(&p[0], "again").unwrap_err().code(),
        "ALREADY_AUTHORIZED"
    );
    assert_eq!(
        console.authorize("pv-unknown", "ack").unwrap_err().code(),
        "UNKNOWN_PREVIEW"
    );
    // Only the hash is stored, bound to the preview.
    let text = rig.all_text();
    assert!(!text.contains(token.as_str()));
    assert!(
        text.contains(endora_foundation::infrastructure::sha256_hex(token.as_bytes()).as_str())
    );
}

/// Review B5: a sub-second TTL can never issue a token at or past its expiry (judged on the raw
/// instant), and one millisecond before it is still in time.
#[test]
fn a_sub_second_ttl_is_judged_on_the_raw_instant() {
    for (ttl, ok_at, late_at) in [(500, 499, 500), (1500, 1499, 1500)] {
        let rig = generic_rig(&format!("ttl-ok-{ttl}"), ttl);
        let p = request(&rig, 1);
        rig.set_clock(GENERIC_START_MS + ok_at);
        assert!(rig.authorize(&p[0]).is_ok(), "ttl {ttl} at +{ok_at}");
        let rig = generic_rig(&format!("ttl-late-{ttl}"), ttl);
        let p = request(&rig, 1);
        rig.set_clock(GENERIC_START_MS + late_at);
        assert_eq!(
            rig.authorize(&p[0]).unwrap_err(),
            "EXPIRED",
            "ttl {ttl} at +{late_at}"
        );
    }
}

/// Review N1: the clock can cross a token's expiry while the target is being asked (`acquire`),
/// after the entry check. The re-check inside the intent transaction must judge the raw instant,
/// not the stamp floored to whole seconds, so the token is not spent.
#[test]
fn a_sub_second_expiry_crossed_during_the_target_calls_spends_nothing() {
    let rig = generic_rig("expiry-mid-call", 500);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    rig.set_clock(GENERIC_START_MS + 499);
    rig.target
        .set_clock_on_acquire
        .set(Some(GENERIC_START_MS + 501));
    assert_eq!(refused(submit(&rig, &p[0], &t)), "EXPIRED");
    assert_eq!(consumed(&rig), 0);
    assert_eq!(rig.target.submits_of(&rig.job_of(&p[0])), 0);
}

/// Review N1 guard: a clock that goes behind the token during the target calls is also refused
/// with nothing spent (green before and after the fix: the floored stamp already caught it).
#[test]
fn a_clock_behind_the_token_during_the_target_calls_spends_nothing() {
    let rig = generic_rig("behind-mid-call", DAY);
    let p = request(&rig, 1);
    rig.set_clock(GENERIC_START_MS + 5_500);
    let t = rig.authorize(&p[0]).unwrap();
    rig.set_clock(GENERIC_START_MS + 6_000);
    rig.target
        .set_clock_on_acquire
        .set(Some(GENERIC_START_MS + 4_000));
    assert_eq!(refused(submit(&rig, &p[0], &t)), "CLOCK_BEHIND");
    assert_eq!(consumed(&rig), 0);
    assert_eq!(rig.target.submits_of(&rig.job_of(&p[0])), 0);
}

#[test]
fn a_clock_behind_the_preview_cannot_issue_a_token() {
    let rig = generic_rig("console-behind", DAY);
    rig.set_clock(GENERIC_START_MS + 10_000);
    let p = request(&rig, 1);
    rig.clock.set(GENERIC_START_MS + 5_000);
    assert_eq!(rig.authorize(&p[0]).unwrap_err(), "CLOCK_BEHIND");
}

#[test]
fn a_clock_behind_the_token_refuses_the_submit_and_spends_nothing() {
    let rig = generic_rig("submit-behind", DAY);
    let p = request(&rig, 1);
    rig.set_clock(GENERIC_START_MS + 5_000);
    let t = rig.authorize(&p[0]).unwrap();
    rig.clock.set(GENERIC_START_MS + 2_000);
    assert_eq!(refused(submit(&rig, &p[0], &t)), "CLOCK_BEHIND");
    assert_eq!(consumed(&rig), 0);
    assert_eq!(rig.target.submits_of(&rig.job_of(&p[0])), 0);
    rig.set_clock(GENERIC_START_MS + 6_000);
    assert_eq!(submit(&rig, &p[0], &t).unwrap(), JobStatus::Confirmed);
    assert_eq!(consumed(&rig), 1);
}

#[test]
fn a_token_is_spent_once_and_its_expiry_is_exact() {
    let rig = generic_rig("expiry", HOUR / 2);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    rig.set_clock(GENERIC_START_MS + HOUR / 2);
    assert_eq!(refused(submit(&rig, &p[0], &t)), "EXPIRED");
    let rig = generic_rig("expiry-ok", HOUR / 2);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    rig.set_clock(GENERIC_START_MS + HOUR / 2 - 1);
    assert_eq!(submit(&rig, &p[0], &t).unwrap(), JobStatus::Confirmed);
    rig.target.complete();
    rig.target.clear();
    assert_eq!(refused(submit(&rig, &p[0], &t)), "REPLAYED");
    assert_eq!(refused(submit(&rig, &p[0], "forged")), "UNKNOWN_TOKEN");
    assert_eq!(refused(submit(&rig, "pv-none", &t)), "UNKNOWN_PREVIEW");
}

// ---------------------------------------------------------------------------- revocation

#[test]
fn reauthorize_after_a_revocation_is_refused_before_anything_else() {
    let rig = generic_rig("reauth-revoked", DAY);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    rig.target.script(Script::Lost);
    let out = rig.primary(|rt| rt.submit(&p[0], &t, None)).unwrap();
    assert_eq!(out.status, JobStatus::Unapplied);
    rig.core
        .revoke_responsibility(
            &rig.proof(),
            &ResponsibilityId::from_text(&rig.rid).unwrap(),
        )
        .unwrap();
    assert_eq!(
        refused(rig.primary(|rt| rt.reauthorize_preview(&p[0]))),
        "REVOKED"
    );
    assert_eq!(rig.count("SELECT COUNT(*) FROM fenced_previews"), 1);
}

#[test]
fn a_revoked_slot_is_judged_by_its_slot_time_even_after_the_clock_goes_back() {
    let rig = generic_rig("slot-revoked", DAY);
    let p = request(&rig, 4);
    assert_eq!(p.len(), 2, "two items per job");
    let t1 = rig.authorize(&p[1]).unwrap();
    rig.set_clock(GENERIC_START_MS + HOUR / 2);
    rig.core
        .revoke_responsibility(
            &rig.proof(),
            &ResponsibilityId::from_text(&rig.rid).unwrap(),
        )
        .unwrap();
    // Back before the revocation instant: the slot itself is at or after it.
    rig.clock.set(GENERIC_START_MS + 600_000);
    assert_eq!(refused(submit(&rig, &p[1], &t1)), "REVOKED");
    assert_eq!(consumed(&rig), 0);
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM responsibility_log WHERE kind = 'intent_written'"),
        0
    );
    // Ticks and the watchdog never write for the revoked slot and never fail on it.
    rig.set_clock(GENERIC_START_MS + 3 * DAY);
    rig.primary(|rt| rt.tick()).unwrap();
    rig.watchdog(|rt| rt.watchdog_tick()).unwrap();
    assert_eq!(
        rig.count(&format!(
            "SELECT COUNT(*) FROM responsibility_log WHERE scheduled_ms = {}",
            GENERIC_START_MS + HOUR
        )),
        0
    );
}

// ---------------------------------------------------------------------------- store refusals

#[test]
fn a_store_refusal_inside_the_transaction_is_typed_and_rolls_everything_back() {
    let rig = generic_rig("store-refused", DAY);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    rig.raw_conn()
        .execute_batch("CREATE TRIGGER test_refuse_intent BEFORE INSERT ON responsibility_log WHEN NEW.kind = 'intent_written' BEGIN SELECT RAISE(ABORT, 'refused for the test'); END;")
        .unwrap();
    assert_eq!(refused(submit(&rig, &p[0], &t)), "STORE_REFUSED");
    assert_eq!(consumed(&rig), 0, "the consume rolled back");
    assert_eq!(rig.count("SELECT COUNT(*) FROM responsibility_log WHERE kind IN ('intent_written','effect_attempted')"), 0);
    assert!(rig.target.calls.borrow().iter().all(|c| c.kind != "submit"));
    rig.raw_conn()
        .execute_batch("DROP TRIGGER test_refuse_intent;")
        .unwrap();
    assert_eq!(submit(&rig, &p[0], &t).unwrap(), JobStatus::Confirmed);
}

#[test]
fn an_unreachable_or_busy_target_is_refused_and_logged_without_spending_the_token() {
    let rig = generic_rig("unreachable", DAY);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    rig.target.set_reachable(false);
    assert_eq!(refused(submit(&rig, &p[0], &t)), "TARGET_UNREACHABLE");
    rig.target.set_reachable(true);
    rig.target.foreign_job("foreign-x");
    assert_eq!(refused(submit(&rig, &p[0], &t)), "TARGET_NOT_IDLE");
    assert_eq!(consumed(&rig), 0);
    let notes: Vec<String> = rig
        .raw_conn()
        .prepare("SELECT json_extract(detail, '$.note') FROM responsibility_log WHERE kind = 'effect_rejected' ORDER BY seq")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(notes, ["TARGET_UNREACHABLE", "TARGET_NOT_IDLE"]);
}

// ---------------------------------------------------------------------------- reconcile

#[test]
fn a_target_without_a_history_floor_never_proves_a_job_unapplied() {
    let rig = generic_rig("no-floor", DAY);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    rig.target.no_floor.set(true);
    rig.target.script(Script::Lost);
    let out = rig.primary(|rt| rt.submit(&p[0], &t, None)).unwrap();
    assert_eq!(out.status, JobStatus::Unknown);
    rig.advance(300_000);
    let out = rig.primary(|rt| rt.reconcile_once(&p[0])).unwrap();
    assert_eq!(out.status, JobStatus::Exhausted);
    assert_eq!(
        out.closure.as_deref(),
        Some("pending_or_unknown/started_unconfirmed")
    );
    assert_eq!(
        refused(rig.primary(|rt| rt.reauthorize_preview(&p[0]))),
        "NOT_PROVED_UNAPPLIED"
    );
}

#[test]
fn a_garbled_reply_is_reconciled_never_resent() {
    let rig = generic_rig("garbled", DAY);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    rig.target.script(Script::Garbled);
    let out = rig.primary(|rt| rt.submit(&p[0], &t, None)).unwrap();
    assert_eq!(out.closure.as_deref(), Some("done/reconciled_applied"));
    let job = rig.job_of(&p[0]);
    assert_eq!(rig.target.submits_of(&job), 1);
    assert_eq!(rig.target.applies.borrow()[&job], 1);
}

#[test]
fn the_owner_upgrades_a_watchdog_owner_unobserved_closure_to_done() {
    let rig = generic_rig("upgrade", DAY);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    rig.primary(|rt| rt.heartbeat()).unwrap();
    rig.arm(endora_foundation::application::fenced::CrashPoint::AfterSend);
    assert!(matches!(
        rig.primary(|rt| rt.submit(&p[0], &t, None)),
        Err(FencedError::Halted(_))
    ));
    rig.advance(300_000);
    assert_eq!(
        rig.watchdog(|rt| rt.watchdog_tick()).unwrap().name(),
        "owner_unobserved"
    );
    let tick = rig.primary(|rt| rt.tick()).unwrap();
    assert_eq!(tick.results.len(), 1);
    assert_eq!(
        tick.results[0].closure.as_deref(),
        Some("done/reconciled_applied")
    );
    let card = rig.primary(|rt| rt.status_card()).unwrap();
    assert_eq!(card["jobs"][0]["closure"], "done/reconciled_applied");
    assert_eq!(card["jobs"][0]["submission"], "confirmed");
}

#[test]
fn a_slot_never_started_closes_missed_once_its_window_passed() {
    let rig = generic_rig("missed", DAY);
    let _ = request(&rig, 1);
    rig.set_clock(GENERIC_START_MS + HOUR + 1_000);
    let tick = rig.primary(|rt| rt.tick()).unwrap();
    assert_eq!(tick.results[0].status, JobStatus::Missed);
    assert_eq!(
        tick.results[0].closure.as_deref(),
        Some("missed_and_reported/no_attempt_past_window")
    );
    assert!(
        rig.primary(|rt| rt.tick()).unwrap().results.is_empty(),
        "closed once"
    );
}

// ---------------------------------------------------------------------------- observation

/// Review note RN2, carry-forward CF3: the rule lives in the observation itself, so a direct
/// caller never re-polls a finished job either.
#[test]
fn a_finished_job_is_never_polled_again() {
    for finish in ["completed", "faulted"] {
        let rig = generic_rig(&format!("no-repoll-{finish}"), DAY);
        let p = request(&rig, 1);
        let t = rig.authorize(&p[0]).unwrap();
        submit(&rig, &p[0], &t).unwrap();
        if finish == "completed" {
            rig.target.complete();
        } else {
            rig.target.fault("fault-1");
        }
        let first = rig.primary(|rt| rt.observe(&p[0])).unwrap();
        assert_eq!(first.status.name(), finish);
        assert!(first.polled);
        rig.target.clear();
        let polls = rig.target.calls.borrow().len();
        let rows = rig.count("SELECT COUNT(*) FROM responsibility_log WHERE kind = 'source_check'");
        let again = rig.primary(|rt| rt.observe(&p[0])).unwrap();
        assert_eq!(again.status.name(), finish);
        assert!(!again.polled);
        assert!(!again.claim_clear);
        assert_eq!(rig.target.calls.borrow().len(), polls, "no port call");
        assert_eq!(
            rig.count("SELECT COUNT(*) FROM responsibility_log WHERE kind = 'source_check'"),
            rows,
            "no row"
        );
    }
}

/// Review note RN4, carry-forward CF5: a credential the device echoes in its fault text is hidden
/// before the text is stored or shown, and the text is bounded and ASCII.
#[test]
fn credential_shapes_in_a_fault_text_are_hidden_bounded_and_ascii() {
    let rig = generic_rig("fault-text", DAY);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    submit(&rig, &p[0], &t).unwrap();
    let gh = ["gh", "p_", &"A".repeat(36)].concat();
    let hex = "ab".repeat(20);
    let pass = format!("hunt{}", "er2x");
    rig.target.fault(&format!(
        "fault 7 key={gh} id {hex} password={pass} \u{e9}tat {}",
        "z".repeat(80)
    ));
    let o = rig.primary(|rt| rt.observe(&p[0])).unwrap();
    assert_eq!(o.status, ObservationStatus::Faulted);
    assert!(o.owner_action_required);
    let detail = o.detail.unwrap();
    assert!(detail.len() <= 64, "{detail}");
    assert!(detail.is_ascii());
    assert!(
        detail.starts_with("fault 7 key=[redacted] id [redacted]"),
        "{detail}"
    );
    for secret in [gh.as_str(), hex.as_str(), pass.as_str()] {
        assert!(!detail.contains(secret));
        assert!(!rig.all_text().contains(secret), "stored nowhere");
    }
}

#[test]
fn stale_or_unknown_telemetry_and_an_unreachable_target_are_gaps_never_clear() {
    let rig = generic_rig("gaps", DAY);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    submit(&rig, &p[0], &t).unwrap();
    assert_eq!(
        rig.primary(|rt| rt.observe(&p[0])).unwrap().status,
        ObservationStatus::InProgress
    );
    rig.probe.set("observer", Raw::text("alive"), 999_999_999);
    let o = rig.primary(|rt| rt.observe(&p[0])).unwrap();
    assert_eq!(
        (o.status, o.reason),
        (ObservationStatus::MonitoringGap, Some("observer_stale"))
    );
    assert_eq!(o.last_known, Some("running"));
    rig.probe.unknown("observer");
    let o = rig.primary(|rt| rt.observe(&p[0])).unwrap();
    assert_eq!(o.reason, Some("observer_unknown"));
    rig.target.set_reachable(false);
    let o = rig.primary(|rt| rt.observe(&p[0])).unwrap();
    assert_eq!(
        (o.status, o.reason),
        (ObservationStatus::MonitoringGap, Some("target_unreachable"))
    );
    let card = rig.primary(|rt| rt.status_card()).unwrap();
    assert_eq!(card["monitoring_gap"], true);
    let reasons: Vec<Option<String>> = rig
        .raw_conn()
        .prepare("SELECT reason FROM responsibility_log WHERE kind = 'source_check' ORDER BY seq")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        reasons,
        [
            None,
            Some("stale".to_owned()),
            Some("unreachable".to_owned()),
            Some("unreachable".to_owned())
        ]
    );
}

// ---------------------------------------------------------------------------- nodes

#[test]
fn only_the_owner_acts_and_only_the_watchdog_runs_the_watchdog_tick() {
    let rig = generic_rig("nodes", DAY);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    assert_eq!(
        refused(rig.watchdog(|rt| rt.request(&generic_artifact(1)))),
        "NOT_OWNER_NODE"
    );
    assert_eq!(
        refused(rig.watchdog(|rt| rt.submit(&p[0], &t, None))),
        "NOT_OWNER_NODE"
    );
    assert_eq!(
        refused(rig.watchdog(|rt| rt.reauthorize_preview(&p[0]))),
        "NOT_OWNER_NODE"
    );
    assert_eq!(
        refused(rig.watchdog(|rt| rt.reconcile_once(&p[0]))),
        "NOT_OWNER_NODE"
    );
    assert_eq!(refused(rig.watchdog(|rt| rt.recover())), "NOT_OWNER_NODE");
    assert_eq!(refused(rig.watchdog(|rt| rt.tick())), "NOT_OWNER_NODE");
    assert_eq!(refused(rig.watchdog(|rt| rt.heartbeat())), "NOT_OWNER_NODE");
    assert_eq!(
        refused(rig.primary(|rt| rt.watchdog_tick())),
        "NOT_WATCHDOG_NODE"
    );
    assert_eq!(consumed(&rig), 0);
}

#[test]
fn the_watchdog_reads_only_and_is_quiet_while_the_owner_is_fresh() {
    let rig = generic_rig("watchdog", DAY);
    let p = request(&rig, 4);
    assert_eq!(p.len(), 2, "two items per job");
    let t = rig.authorize(&p[0]).unwrap();
    rig.primary(|rt| rt.heartbeat()).unwrap();
    submit(&rig, &p[0], &t).unwrap();
    rig.advance(240_000);
    assert!(matches!(
        rig.watchdog(|rt| rt.watchdog_tick()).unwrap(),
        WatchdogOutcome::OwnerFresh
    ));
    rig.advance(1_000);
    let out = rig.watchdog(|rt| rt.watchdog_tick()).unwrap();
    assert_eq!(out.name(), "owner_unobserved");
    rig.set_clock(GENERIC_START_MS + 3 * HOUR);
    rig.watchdog(|rt| rt.watchdog_tick()).unwrap();
    let watchdog_calls: Vec<&'static str> = rig
        .target
        .calls
        .borrow()
        .iter()
        .filter(|c| c.node == Node::Watchdog)
        .map(|c| c.kind)
        .collect();
    assert!(!watchdog_calls.is_empty());
    assert!(
        watchdog_calls.iter().all(|k| *k == "query_state"),
        "{watchdog_calls:?}"
    );
    // One downtime gap per gap, and the never-started slot closed missed once.
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM responsibility_log WHERE kind = 'downtime_gap'"),
        1
    );
    assert_eq!(
        rig.count(
            "SELECT COUNT(*) FROM responsibility_log WHERE reason = 'never_started_past_window'"
        ),
        1
    );
    // A job the owner already closed is reported, never reopened as owner_unobserved.
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM responsibility_log WHERE reason = 'owner_unobserved'"),
        0
    );
}

// ---------------------------------------------------------------------------- construction

#[test]
fn only_a_stored_fenced_responsibility_gets_a_runtime() {
    let rig = generic_rig("construct", DAY);
    let view = NodeView {
        target: &rig.target,
        node: Node::Primary,
    };
    let make = |rid: &str| {
        FencedRuntime::new(
            rig.core.store(),
            rig.clock.as_ref(),
            FencedPorts {
                target: &view,
                probe: &rig.probe,
                payloads: &rig.payloads,
            },
            rig.policy.clone(),
            rid,
            Node::Primary,
        )
        .map(|_| ())
        .map_err(|e| e.code())
    };
    assert_eq!(make("fenced-none"), Err("UNKNOWN_RESPONSIBILITY"));
    let info = fenced_support::fenced_record("info-x", GENERIC_START_MS, HOUR, HOUR, "t");
    let mut raw_info = endora_foundation::domain::responsibility::ToRaw::to_raw(&info);
    if let Raw::Map(pairs) = &mut raw_info {
        for (k, v) in pairs.iter_mut() {
            if k == "effect_class" {
                *v = Raw::text("idempotent_informational");
            }
        }
    }
    let info =
        endora_foundation::domain::responsibility::Responsibility::validate(&raw_info).unwrap();
    rig.core.add_responsibility(&rig.proof(), info).unwrap();
    assert_eq!(make("info-x"), Err("NOT_FENCED"));
    assert_eq!(make(&rig.rid), Ok(()));
}

#[test]
fn core_refuses_a_fenced_responsibility_that_allows_takeover_with_a_typed_code() {
    let rig = generic_rig("takeover", DAY);
    let r = fenced_support::fenced_record("fenced-take", GENERIC_START_MS, HOUR, HOUR, "t");
    let mut doc = endora_foundation::domain::responsibility::ToRaw::to_raw(&r);
    if let Raw::Map(pairs) = &mut doc {
        for (k, v) in pairs.iter_mut() {
            if k == "takeover_allowed" {
                *v = Raw::Bool(true);
            }
        }
    }
    let r = endora_foundation::domain::responsibility::Responsibility::validate(&doc).unwrap();
    let err = rig
        .core
        .add_responsibility(&rig.proof(), r)
        .unwrap_err()
        .to_string();
    assert!(err.contains("bad_responsibility:takeover_allowed"), "{err}");
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM responsibilities WHERE id = 'fenced-take'"),
        0
    );
}

#[test]
fn a_policy_is_parsed_strictly() {
    let mut p = generic_policy(DAY);
    p["capacity_per_job"] = Value::from(0);
    assert!(FencedPolicy::from_raw(&raw(&p)).is_err());
    let mut p = generic_policy(DAY);
    p["authorization_ttl_ms"] = Value::from(0);
    assert!(FencedPolicy::from_raw(&raw(&p)).is_err());
    let mut p = generic_policy(DAY);
    p.as_object_mut().unwrap().remove("observer_fact");
    assert!(FencedPolicy::from_raw(&raw(&p)).is_err());
    assert!(FencedPolicy::from_raw(&raw(&generic_policy(DAY))).is_ok());
}

// ---------------------------------------------------------------------------- the cards

fn keys(v: &Value, path: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                out.push(p.clone());
                keys(v, &p, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| keys(v, path, out)),
        _ => {}
    }
}

#[test]
fn the_cards_carry_persisted_facts_and_no_secret_key_or_token() {
    let rig = generic_rig("cards", HOUR);
    let p = request(&rig, 4);
    assert_eq!(p.len(), 2, "two items per job");
    let card = rig.primary(|rt| rt.preview_card(&p[0])).unwrap();
    assert_eq!(card["schema"], "fenced-preview-v1");
    assert_eq!(card["approval"], "not_issued");
    assert_eq!(card["risks"][0], "cannot be undone by this runtime");
    let t = rig.authorize(&p[0]).unwrap();
    assert_eq!(
        rig.primary(|rt| rt.preview_card(&p[0])).unwrap()["approval"],
        "issued"
    );
    submit(&rig, &p[0], &t).unwrap();
    let _ = rig.authorize(&p[1]).unwrap();
    rig.set_clock(GENERIC_START_MS + HOUR);
    let status = rig.primary(|rt| rt.status_card()).unwrap();
    assert_eq!(status["schema"], "fenced-status-v1");
    assert_eq!(status["jobs"][0]["approval"], "consumed");
    assert_eq!(status["jobs"][1]["approval"], "expired");
    assert_eq!(status["jobs"][0]["submission"], "confirmed");
    assert_eq!(status["jobs"][1]["submission"], "not_started");
    for doc in [&card, &status] {
        let mut all = Vec::new();
        keys(doc, "", &mut all);
        assert!(all.len() > 10);
        for k in &all {
            assert!(
                !names_a_secret_key(k, &[]),
                "the card key {k} names a secret"
            );
        }
        let text = doc.to_string();
        for token in rig.issued.borrow().iter() {
            assert!(!text.contains(token.as_str()));
            assert!(!text.contains(
                endora_foundation::infrastructure::sha256_hex(token.as_bytes()).as_str()
            ));
        }
    }
}

#[test]
fn a_request_makes_no_outbound_call_and_stores_a_bounded_preview() {
    let rig = generic_rig("request", DAY);
    let p = request(&rig, 3);
    assert_eq!(p.len(), 2);
    assert!(rig.target.calls.borrow().is_empty());
    let longest: i64 = rig.count("SELECT MAX(length(preview)) FROM fenced_previews");
    assert!(longest <= 8192);
    // A second request continues after the last slot of the first.
    let q = request(&rig, 1);
    let slots: Vec<i64> = rig
        .raw_conn()
        .prepare("SELECT scheduled_ms FROM fenced_previews ORDER BY scheduled_ms")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        slots,
        [
            GENERIC_START_MS,
            GENERIC_START_MS + HOUR,
            GENERIC_START_MS + 2 * HOUR
        ]
    );
    assert_eq!(q.len(), 1);
}

// ---------------------------------------------------------------------------- source boundaries

fn hidden(parts: &[&str]) -> String {
    parts.concat()
}

#[test]
fn the_runtime_is_domain_free_never_steps_the_node_and_opens_no_network() {
    let root = env!("CARGO_MANIFEST_DIR");
    let runtime = std::fs::read_to_string(format!("{root}/src/application/fenced.rs")).unwrap();
    let store =
        std::fs::read_to_string(format!("{root}/src/infrastructure/store/fenced.rs")).unwrap();
    let sql =
        std::fs::read_to_string(format!("{root}/src/infrastructure/fenced_schema.sql")).unwrap();
    let policy = std::fs::read_to_string(format!("{root}/src/domain/fenced_policy.rs")).unwrap();
    for word in [
        "node_step",
        "Send::Apply",
        "std::net",
        "std::process",
        "SystemTime",
        "Instant",
        "std::time",
        "thread::sleep",
        "rand::",
        "regex",
        "ureq",
        "unsafe",
    ] {
        assert!(!runtime.contains(word), "the runtime uses {word}");
    }
    let domain_words = [
        "printer",
        "nozzle",
        "filament",
        "extruder",
        "gcode",
        "g-code",
        "thermostat",
        "furnace",
        "heater",
        "valve",
        "garage",
        "elephant",
        "bed_c",
        "hot_end",
        "max_conn",
        "sonarr",
    ];
    for (name, text) in [
        ("runtime", &runtime),
        ("store", &store),
        ("sql", &sql),
        ("policy", &policy),
    ] {
        assert!(text.is_ascii(), "{name} is ASCII");
        let lower = text.to_ascii_lowercase();
        for word in domain_words {
            assert!(!lower.contains(word), "{name} names {word}");
        }
        for word in [
            hidden(&["/ho", "me/"]),
            hidden(&[".lo", "cal/"]),
            hidden(&["research", "-climb"]),
        ] {
            assert!(!text.contains(word.as_str()), "{name} names a lab path");
        }
    }
    // The port has three methods: no cancel, pause or safety setter exists to call.
    let ports = std::fs::read_to_string(format!("{root}/src/application/ports.rs")).unwrap();
    let start = ports.find("pub trait FencedTarget").unwrap();
    let body = &ports[start..start + ports[start..].find("\n}\n").unwrap()];
    let methods: Vec<&str> = body
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("fn "))
        .map(|l| l.split('(').next().unwrap())
        .collect();
    assert_eq!(methods, ["acquire", "submit", "query_state"]);
    // The compiled tick still skips a fenced responsibility (no adapter is configured).
    let tick = std::fs::read_to_string(format!("{root}/src/application/responsibility_runtime.rs"))
        .unwrap();
    assert!(tick.contains("fenced_unsupported"));
}
