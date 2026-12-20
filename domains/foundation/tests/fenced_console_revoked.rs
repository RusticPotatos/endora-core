//! `REVOKED` at issuance (work #331, the #307 recheck advisory R4 and spec section 9): the owner
//! console never hands out a token that can no longer work. A responsibility whose revocation has
//! taken effect (now at or past it), or whose revocation covers the preview's slot, gets the typed
//! `REVOKED` and no authorization row; a revocation still in the future that leaves the slot inside
//! the live span issues a token as before, and that token still works. Every value is synthetic.

mod fenced_support;

use endora_foundation::application::fenced::{ConsoleRefusal, JobStatus, RequestOutcome};
use endora_foundation::domain::responsibility::ResponsibilityId;
use fenced_support::{GENERIC_START_MS, Rig, generic_artifact, generic_rig};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 86_400_000;

fn request(rig: &Rig, n: usize) -> Vec<String> {
    match rig.primary(|rt| rt.request(&generic_artifact(n))).unwrap() {
        RequestOutcome::Preview(p) => p.into_iter().map(|p| p.preview_id).collect(),
        other => panic!("expected previews, got {other:?}"),
    }
}

fn revoke_now(rig: &Rig) {
    rig.core
        .revoke_responsibility(
            &rig.proof(),
            &ResponsibilityId::from_text(&rig.rid).unwrap(),
        )
        .unwrap();
}

/// Revokes at `at_ms` (a whole second), then puts the clock back where it was: a revocation the
/// owner scheduled for later, as the r307 simulation wrote it.
fn revoke_at(rig: &Rig, at_ms: i64) {
    let now = rig.now();
    rig.clock.set(at_ms);
    revoke_now(rig);
    rig.clock.set(now);
}

fn authorizations(rig: &Rig) -> i64 {
    rig.count("SELECT COUNT(*) FROM fenced_authorizations")
}

#[test]
fn a_revoked_responsibility_gets_revoked_at_issuance_and_no_token_row() {
    let rig = generic_rig("console-revoked-now", DAY);
    let p = request(&rig, 1);
    revoke_now(&rig);
    let refused = rig.console().authorize(&p[0], "ack-revoked").unwrap_err();
    assert_eq!(refused, ConsoleRefusal::Revoked);
    assert_eq!(refused.code(), "REVOKED");
    assert_eq!(authorizations(&rig), 0, "no token is stored or issued");
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM responsibility_log WHERE kind = 'intent_written'"),
        0
    );
}

#[test]
fn a_revocation_reached_while_the_preview_waits_is_refused_on_the_raw_instant() {
    let rig = generic_rig("console-revoked-reached", DAY);
    let p = request(&rig, 1);
    let at = GENERIC_START_MS + HOUR;
    revoke_at(&rig, at);
    rig.clock.set(at);
    assert_eq!(
        rig.console().authorize(&p[0], "ack-reached").unwrap_err(),
        ConsoleRefusal::Revoked
    );
    assert_eq!(authorizations(&rig), 0);
}

#[test]
fn a_future_revocation_covering_the_slot_is_refused_at_issuance() {
    let rig = generic_rig("console-revoked-slot", DAY);
    let p = request(&rig, 4);
    assert_eq!(p.len(), 2, "two items per job, two slots");
    // Revoked from the second slot on, effective later: the second slot can never run.
    revoke_at(&rig, GENERIC_START_MS + HOUR);
    assert_eq!(
        rig.console().authorize(&p[1], "ack-slot").unwrap_err(),
        ConsoleRefusal::Revoked
    );
    assert_eq!(authorizations(&rig), 0);
    // The first slot is before the revocation and now is before it too: its token works.
    let t = rig.authorize(&p[0]).unwrap();
    assert_eq!(authorizations(&rig), 1);
    let out = rig.primary(|rt| rt.submit(&p[0], &t, None)).unwrap();
    assert_eq!(out.status, JobStatus::Confirmed);
}

#[test]
fn a_live_responsibility_still_gets_its_one_token() {
    let rig = generic_rig("console-live", DAY);
    let p = request(&rig, 1);
    let t = rig.authorize(&p[0]).unwrap();
    assert_eq!(authorizations(&rig), 1);
    assert!(!rig.all_text().contains(&t), "only the hash is stored");
    assert_eq!(
        rig.console().authorize(&p[0], "ack-again").unwrap_err(),
        ConsoleRefusal::AlreadyAuthorized
    );
}

#[test]
fn the_store_lists_every_fenced_preview_in_the_file() {
    let rig = generic_rig("all-previews", DAY);
    let p = request(&rig, 4);
    let all = rig.core.store().fenced_all_previews().unwrap();
    let ids: Vec<&str> = all.iter().map(|v| v.preview_id.as_str()).collect();
    assert_eq!(ids, p.iter().map(String::as_str).collect::<Vec<_>>());
}
