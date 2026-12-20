//! The tiered escalation runtime (Slice 7d, work #304; ADR 0158 "Tiered escalation") on the real
//! store with deterministic in-memory ports: Tier 0 guards with no model call, the local tier's
//! sealed gate and calibrated retry, the owner-authorized and capped frontier call with its typed
//! refusals (each free of cost), the cross-family verifier, mandatory amortization, the
//! time-aware revocation checks of `escalate` and `handoff_fenced` (work #306 section 4), the spend
//! limits read inside the transaction that consumes the token, and the fenced handoff wired to the
//! Slice 7c `FencedRuntime` (never a second fenced path; work #306 CF14).

mod fenced_support;
mod tiered_support;

use endora_foundation::application::fenced::RequestOutcome;
use endora_foundation::application::tiered::{
    FencedRuntimeHandoff, TieredError, TieredPorts, TieredRuntime, tier_job_id,
};
use endora_foundation::domain::responsibility::Raw;
use endora_foundation::domain::tiered_policy::TieredPolicy;
use endora_foundation::infrastructure::{ManualClock, sha256_hex};
use endora_kernel::{Clock, Timestamp};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use tiered_support::{
    DetTokens, Env, OWNER_NODE, default_policy, expand, incident, merge_policy, proposal,
    rename_rule, script_frontier, script_local, script_verifier,
};

fn code<T: std::fmt::Debug>(r: Result<T, TieredError>) -> String {
    match r {
        Err(e) => e.code().to_owned(),
        Ok(v) => panic!("expected a refusal, got {v:?}"),
    }
}

fn units(n: i64) -> Raw {
    Raw::Int(n)
}

fn seed_items(env: &Env, rt: &TieredRuntime<'_>) {
    let _ = env;
    rt.seed_guard(
        &expand(&json!({"area": "items"})),
        &expand(&json!({"kind": "required_fields", "fields": ["title"]})),
    )
    .unwrap();
}

// ---------------------------------------------------------------------------- tier 0 and 1

#[test]
fn a_routine_run_resolves_at_tier_0_with_no_model_call() {
    let env = Env::simple("t0", false, json!({}));
    let rt = env.runtime();
    seed_items(&env, &rt);
    rt.seed_guard(
        &expand(&json!({"area": "age"})),
        &expand(&json!({"kind": "bounded_range", "field": "age", "low": 0, "high": 60, "on_fail": "report"})),
    )
    .unwrap();
    let ok = rt
        .handle(
            &incident(json!({"incident_id": "g1", "class_key": {"area": "items"}, "observed": {"title": "t"}, "expected": {"title": "t"}})),
            None,
        )
        .unwrap();
    assert_eq!((ok.status, ok.tier, ok.model_calls), ("resolved", 0, 0));
    let watch = rt
        .handle(
            &incident(json!({"incident_id": "w1", "class_key": {"area": "age"}, "observed": {"age": 999}, "expected": null})),
            None,
        )
        .unwrap();
    assert_eq!(
        (watch.status, watch.reason.as_str()),
        ("reported", "guard_report")
    );
    assert_eq!(env.world.counts.total(), 0);
    assert_eq!(
        code(rt.handle(&incident(json!({"incident_id": "g1"})), None)),
        "DUPLICATE_INCIDENT"
    );
}

#[test]
fn a_local_fix_is_gated_adopted_and_then_resolves_at_tier_0() {
    let env = Env::simple("t1", false, json!({}));
    let rt = env.runtime();
    script_local(&env, &[proposal(rename_rule())]);
    let out = rt
        .handle(&incident(json!({"incident_id": "p1"})), None)
        .unwrap();
    assert_eq!(
        (out.status, out.tier, out.model_calls, out.cloud_units),
        ("adopted", 1, 1, 0)
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_guards WHERE source_tier = 1 AND replay_ok = 1 AND replay_model_calls = 0"), 1);
    let again = rt
        .handle(&incident(json!({"incident_id": "p2"})), None)
        .unwrap();
    assert_eq!(
        (again.status, again.tier, again.model_calls),
        ("resolved", 0, 0)
    );
    assert_eq!(env.world.counts.tier1.get(), 1, "the repeat made no call");
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_calls WHERE tier = 1 AND token_hash IS NULL AND cap_units = 0"), 1);
}

#[test]
fn a_retry_names_the_failing_field_and_two_schema_failures_fail_closed() {
    let env = Env::simple("retry", false, json!({}));
    let rt = env.runtime();
    script_local(
        &env,
        &[
            json!({"proposal": {"rule": rename_rule(), "files": 1}}),
            proposal(rename_rule()),
        ],
    );
    let out = rt
        .handle(&incident(json!({"incident_id": "r1"})), None)
        .unwrap();
    assert_eq!(out.status, "adopted");
    let seen = env.world.local_requests.borrow().clone();
    assert_eq!(seen[0].failing_field, None);
    assert_eq!(seen[1].failing_field.as_deref(), Some("evidence_ids"));

    let env = Env::simple("retry2", false, json!({}));
    let rt = env.runtime();
    script_local(
        &env,
        &[
            json!({"proposal": "x"}),
            json!({"proposal": {"rule": {"kind": "shell"}, "evidence_ids": ["e1"], "files": 1}}),
        ],
    );
    let out = rt
        .handle(&incident(json!({"incident_id": "r2"})), None)
        .unwrap();
    assert_eq!(
        (out.status, out.reason.as_str(), out.model_calls),
        ("fail_closed", "schema_failed", 2)
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_guards"), 0);
}

#[test]
fn a_model_never_proposes_a_report_rule_at_either_tier() {
    let report =
        json!({"kind": "field_rename_map", "map": {"pub_date": "published"}, "on_fail": "report"});
    let env = Env::simple("report1", false, json!({}));
    let rt = env.runtime();
    script_local(&env, &[proposal(report.clone()), proposal(report.clone())]);
    let out = rt
        .handle(&incident(json!({"incident_id": "m1"})), None)
        .unwrap();
    assert_eq!(
        (out.status, out.reason.as_str()),
        ("fail_closed", "schema_failed")
    );

    let env = Env::simple("report2", false, json!({}));
    let rt = env.runtime();
    let sha = rt
        .handle(
            &incident(json!({"incident_id": "m2", "files_touched": 3})),
            None,
        )
        .unwrap()
        .packet_sha256
        .unwrap();
    let t = rt
        .issue_authorization(OWNER_NODE, &sha, &units(30), &units(60_000))
        .unwrap();
    let mut reply = proposal(report);
    reply["units"] = json!(12);
    script_frontier(&env, Some(reply));
    script_verifier(
        &env,
        Some(json!({"verdict": "approve", "evidence_ids": ["e1"]})),
    );
    let out = rt.escalate("m2", &t.token).unwrap();
    assert_eq!(
        (out.status, out.reason.as_str(), out.cloud_units),
        ("fail_closed", "schema_failed", 12)
    );
    assert_eq!(env.world.counts.verifier.get(), 0);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM tier_guards WHERE source_tier > 0"),
        0
    );
}

#[test]
fn the_small_local_model_is_never_used_on_untrusted_input_or_open_reasoning() {
    let env = Env::simple("nas", false, json!({}));
    let rt = env.runtime();
    for (n, over) in [
        json!({"input_trust": "untrusted"}),
        json!({"open_reasoning": true}),
    ]
    .into_iter()
    .enumerate()
    {
        let mut doc = over;
        doc["incident_id"] = json!(format!("n{n}"));
        assert_eq!(
            code(rt.handle(&incident(doc), Some("nas9b"))),
            "MODEL_NOT_ALLOWED"
        );
    }
    assert_eq!(
        code(rt.handle(&incident(json!({"incident_id": "f1"})), Some("frontier"))),
        "MODEL_NOT_ALLOWED"
    );
    assert_eq!(
        code(rt.handle(&incident(json!({"incident_id": "f2"})), Some("nope"))),
        "MODEL_NOT_ALLOWED"
    );
    assert_eq!(env.world.counts.total(), 0);
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_calls"), 0);
}

// ---------------------------------------------------------------------------- tier 2

fn escalated(env: &Env, rt: &TieredRuntime<'_>, id: &str) -> String {
    let out = rt
        .handle(
            &incident(json!({"incident_id": id, "files_touched": 3})),
            None,
        )
        .unwrap();
    assert_eq!(
        (out.status, out.reason.as_str()),
        ("awaiting_owner", "exceeds_tier1_bounds")
    );
    assert_eq!(
        env.world.counts.frontier.get(),
        0,
        "nothing leaves before the owner"
    );
    out.packet_sha256.unwrap()
}

fn good_frontier(env: &Env, n: i64) {
    let mut reply = proposal(rename_rule());
    reply["units"] = json!(n);
    script_frontier(env, Some(reply));
    script_verifier(
        env,
        Some(json!({"verdict": "approve", "evidence_ids": ["e1"]})),
    );
}

#[test]
fn escalation_needs_a_predicate_and_the_packet_is_scrubbed_before_it_is_hashed() {
    let env = Env::simple("pkt", false, json!({}));
    let rt = env.runtime();
    assert_eq!(
        code(rt.prepare_escalation(&incident(json!({"incident_id": "x0"})))),
        "ESCALATION_NOT_JUSTIFIED"
    );
    let sha = escalated(&env, &rt, "x1");
    let packet = rt.pending_packet("x1").unwrap();
    let bytes = endora_foundation::domain::fenced_policy::canonical_bytes(&packet).unwrap();
    assert_eq!(sha256_hex(&bytes), sha);
    let text = String::from_utf8(bytes).unwrap();
    assert!(!text.contains("2026-02-03"), "held-out vectors never leave");
    assert!(text.contains("\"max_tokens\":4000"));
    assert_eq!(rt.pending_packets(), vec![("x1".to_owned(), sha)]);
    for (n, repro) in [
        json!({"api_token": "v"}),
        json!({"refresh_token": "v"}),
        json!({"client_secret_id": "v"}),
        json!({"k": "@@AWS_KEY@@"}),
        json!({"k": "@@PEM_LOWER@@"}),
        json!({"k": "a jane-doe-canary b"}),
    ]
    .into_iter()
    .enumerate()
    {
        let doc =
            incident(json!({"incident_id": format!("s{n}"), "files_touched": 3, "repro": repro}));
        assert_eq!(code(rt.handle(&doc, None)), "PACKET_SCRUB_FINDING");
    }
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_authorizations"), 0);
}

#[test]
fn authorization_is_owner_only_bounded_and_stored_as_a_hash() {
    let env = Env::simple("auth", false, json!({}));
    let rt = env.runtime();
    let sha = escalated(&env, &rt, "a1");
    assert_eq!(
        code(rt.issue_authorization("node-watchdog", &sha, &units(20), &units(60_000))),
        "NOT_OWNER_NODE"
    );
    assert_eq!(
        code(rt.issue_authorization(OWNER_NODE, &"0".repeat(64), &units(20), &units(60_000))),
        "UNKNOWN_PACKET"
    );
    for bad in [
        Raw::Float(f64::NAN),
        Raw::Float(f64::INFINITY),
        Raw::Int(0),
        Raw::Int(51),
        Raw::Bool(true),
        Raw::text("20"),
    ] {
        assert_eq!(
            code(rt.issue_authorization(OWNER_NODE, &sha, &bad, &units(60_000))),
            "BUDGET_INVALID"
        );
    }
    for bad in [Raw::Float(f64::NAN), Raw::Int(0), Raw::Int(3_600_001)] {
        assert_eq!(
            code(rt.issue_authorization(OWNER_NODE, &sha, &units(20), &bad)),
            "TTL_INVALID"
        );
    }
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_authorizations"), 0);
    let issued = rt
        .issue_authorization(OWNER_NODE, &sha, &units(20), &units(60_000))
        .unwrap();
    assert_eq!(issued.max_cloud_units, 20);
    let c = env.world.outside.conn();
    let (hash, ack): (String, String) = c
        .query_row(
            "SELECT token_hash, owner_ack FROM tier_authorizations",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(hash, sha256_hex(issued.token.as_bytes()));
    assert_ne!(hash, issued.token);
    assert!(ack.len() <= 40 && !ack.trim().is_empty());
}

#[test]
fn a_full_frontier_repair_is_authorized_capped_verified_and_amortized() {
    let env = Env::simple("full", false, json!({}));
    let rt = env.runtime();
    let sha = escalated(&env, &rt, "u1");
    let t = rt
        .issue_authorization(OWNER_NODE, &sha, &units(30), &units(60_000))
        .unwrap();
    good_frontier(&env, 10);
    let out = rt.escalate("u1", &t.token).unwrap();
    assert_eq!(
        (out.status, out.tier, out.model_calls, out.cloud_units),
        ("adopted", 2, 2, 10)
    );
    let rec = env.world.oracle.borrow()[0].clone();
    assert!(rec.auth_consumed && rec.intent_durable && rec.binding_ok);
    assert!(
        !rec.txn_open,
        "the frontier is called outside any transaction"
    );
    assert_eq!(rec.cap, 30, "the authorized cap, not the policy cap");
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM tier_guards WHERE source_tier = 2 AND packet_sha256 IS NOT NULL"
        ),
        1
    );
    assert_eq!(code(rt.escalate("u1", &t.token)), "UNKNOWN_INCIDENT");
    let again = rt
        .handle(
            &incident(json!({"incident_id": "u2", "files_touched": 3})),
            None,
        )
        .unwrap();
    assert_eq!((again.status, again.tier), ("resolved", 0), "amortized");
    let m = rt.metrics().unwrap();
    assert_eq!((m.cloud_units, m.verified_outcomes), (10, 2));
    assert_eq!(m.verified_per_cloud_unit_milli, Some(200));
    assert_eq!(
        (
            m.recurrences,
            m.recurrences_at_tier0,
            m.recurrence_rate_milli
        ),
        (1, 1, Some(0))
    );
}

#[test]
fn every_token_refusal_is_typed_and_costs_nothing() {
    let env = Env::simple("refuse", false, json!({}));
    let rt = env.runtime();
    let sha1 = escalated(&env, &rt, "k1");
    // A packet carries no incident id, so the second incident differs in its reproduction.
    let sha2 = rt
        .handle(
            &incident(json!({"incident_id": "k2", "files_touched": 3, "repro": {"case": "other"}})),
            None,
        )
        .unwrap()
        .packet_sha256
        .unwrap();
    assert_ne!(sha1, sha2);
    let t1 = rt
        .issue_authorization(OWNER_NODE, &sha1, &units(30), &units(10_000))
        .unwrap();
    let t2 = rt
        .issue_authorization(OWNER_NODE, &sha2, &units(30), &units(10_000))
        .unwrap();
    assert_eq!(code(rt.escalate("k1", "")), "UNKNOWN_TOKEN");
    assert_eq!(code(rt.escalate("k1", "bogus-token-0001")), "UNKNOWN_TOKEN");
    assert_eq!(code(rt.escalate("k1", &t2.token)), "PACKET_MISMATCH");
    assert_eq!(code(rt.escalate("nope", &t1.token)), "UNKNOWN_INCIDENT");
    env.advance(-100);
    assert_eq!(code(rt.escalate("k1", &t1.token)), "CLOCK_BEHIND");
    env.advance(100 + 10_000);
    good_frontier(&env, 5);
    // Expiry is inclusive for this table (work #306 N4): the expiry instant itself is still valid.
    let out = rt.escalate("k1", &t1.token).unwrap();
    assert_eq!(out.status, "adopted");
    env.advance(1);
    assert_eq!(code(rt.escalate("k2", &t2.token)), "EXPIRED");
    assert_eq!(env.world.counts.frontier.get(), 1);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM tier_authorizations WHERE consumed_ms IS NOT NULL"),
        1
    );
}

#[test]
fn a_swapped_payload_and_a_foreign_token_are_refused() {
    let env = Env::simple("swap", false, json!({}));
    let rt = env.runtime();
    let sha = escalated(&env, &rt, "w1");
    let t = rt
        .issue_authorization(OWNER_NODE, &sha, &units(30), &units(60_000))
        .unwrap();
    let mut doc = tiered_support::json_of(&rt.pending_packet("w1").unwrap());
    doc["repro"] = json!({"swapped": 1});
    let bytes = endora_foundation::domain::fenced_policy::canonical_bytes(&expand(&doc)).unwrap();
    assert!(env.world.tamper(&sha, bytes));
    assert_eq!(code(rt.escalate("w1", &t.token)), "PAYLOAD_SWAPPED");
    doc["repro"] = json!({"k": "@@AWS_KEY@@"});
    let bytes = endora_foundation::domain::fenced_policy::canonical_bytes(&expand(&doc)).unwrap();
    assert!(env.world.tamper(&sha, bytes));
    assert_eq!(code(rt.escalate("w1", &t.token)), "PACKET_SCRUB_FINDING");

    let env = Env::simple("foreign", false, json!({}));
    let rt = env.runtime();
    let sha = escalated(&env, &rt, "o1");
    env.add_responsibility("other-resp", false);
    let token = "f".repeat(32);
    env.world
        .outside
        .conn()
        .execute(
            "INSERT INTO tier_authorizations (token_hash, responsibility_id, packet_sha256, max_cloud_units, expires_ms, issued_ms, owner_ack) VALUES (?1,'other-resp',?2,30,?3,?4,'owner')",
            rusqlite::params![sha256_hex(token.as_bytes()), sha, env.world.now_ms() + 60_000, env.world.now_ms()],
        )
        .unwrap();
    assert_eq!(code(rt.escalate("o1", &token)), "WRONG_RESPONSIBILITY");
    assert_eq!(env.world.counts.frontier.get(), 0);
}

#[test]
fn escalate_refuses_a_revoked_responsibility_time_aware_and_spends_nothing() {
    let env = Env::simple("revoked", false, json!({}));
    let rt = env.runtime();
    let sha = escalated(&env, &rt, "v1");
    let t = rt
        .issue_authorization(OWNER_NODE, &sha, &units(30), &units(600_000))
        .unwrap();
    env.revoke("resp-a");
    good_frontier(&env, 5);
    assert_eq!(code(rt.escalate("v1", &t.token)), "REVOKED");
    assert_eq!(env.world.counts.frontier.get(), 0);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM tier_authorizations WHERE consumed_ms IS NOT NULL"),
        0
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_calls"), 0);

    // A revocation set for the future does not block yet (`now >= revoked_ms`, as in step 13).
    let env = Env::simple("revoked-later", false, json!({}));
    let rt = env.runtime();
    let sha = escalated(&env, &rt, "v2");
    let t = rt
        .issue_authorization(OWNER_NODE, &sha, &units(30), &units(600_000))
        .unwrap();
    env.world
        .outside
        .conn()
        .execute(
            "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = 'resp-a'",
            [env.world.now_ms() + 1000],
        )
        .unwrap();
    good_frontier(&env, 5);
    assert_eq!(rt.escalate("v2", &t.token).unwrap().status, "adopted");
}

#[test]
fn the_spend_limits_are_reread_inside_the_transaction_that_consumes_the_token() {
    let env = Env::simple(
        "race",
        false,
        json!({"period_cap_units": 80, "max_tier2_per_class": 9}),
    );
    let rt = env.runtime();
    let s1 = escalated(&env, &rt, "q1");
    let s2 = escalated(&env, &rt, "q2");
    let t1 = rt
        .issue_authorization(OWNER_NODE, &s1, &units(50), &units(60_000))
        .unwrap();
    let t2 = rt
        .issue_authorization(OWNER_NODE, &s2, &units(50), &units(60_000))
        .unwrap();
    script_frontier(&env, Some(json!({"raise": "timeout"})));
    let out = rt.escalate("q1", &t1.token).unwrap();
    assert_eq!(
        (out.reason.as_str(), out.cloud_units),
        ("tier2_unavailable", 50),
        "an unanswered call is charged the cap"
    );
    assert_eq!(code(rt.escalate("q2", &t2.token)), "BUDGET_EXHAUSTED");
    let unspent = env.world.outside.count(
        "SELECT COUNT(*) FROM tier_authorizations WHERE token_hash = ?1 AND consumed_ms IS NULL",
        [&sha256_hex(t2.token.as_bytes())],
    );
    assert_eq!(unspent, 1, "a spend refusal leaves the token unconsumed");
    assert_eq!(env.world.counts.frontier.get(), 1);
}

/// A clock that follows the world's clock until armed, then answers the next read as it was and
/// every read after it with `jump_to`: the instant moves between a pre-check and the write lock.
struct StepClock {
    inner: Arc<ManualClock>,
    calls: AtomicUsize,
    jump_at: AtomicUsize,
    jump_to: AtomicI64,
}

impl StepClock {
    fn new(inner: Arc<ManualClock>) -> Self {
        Self {
            inner,
            calls: AtomicUsize::new(0),
            jump_at: AtomicUsize::new(usize::MAX),
            jump_to: AtomicI64::new(0),
        }
    }

    /// The very next read is true; the one after it, and all later, read `jump_to`.
    fn arm(&self, jump_to: i64) {
        self.jump_to.store(jump_to, Ordering::SeqCst);
        self.jump_at
            .store(self.calls.load(Ordering::SeqCst) + 1, Ordering::SeqCst);
    }
}

impl Clock for StepClock {
    fn now(&self) -> Timestamp {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n >= self.jump_at.load(Ordering::SeqCst) {
            Timestamp::from_unix_millis(self.jump_to.load(Ordering::SeqCst))
        } else {
            self.inner.now()
        }
    }
}

fn stepping_runtime<'a>(env: &'a Env, clock: &'a StepClock) -> TieredRuntime<'a> {
    TieredRuntime::new(
        env.core.store(),
        clock,
        env.policy.clone(),
        TieredPorts {
            tier1: &env.world,
            frontier: &env.world,
            verifier: &env.world,
            fenced: &env.world,
            payloads: &env.world,
        },
        &env.tokens,
    )
}

/// Review N5 (REVIEW-NEON-R317): expiry and revocation are judged again on the instant read inside
/// the write lock, as `FencedRuntime::write_intent` does, so a token that lapses or a revocation
/// that arrives between the pre-check and the lock is refused there: no frontier call, no intent
/// row, the token unspent.
#[test]
fn the_clock_is_reread_inside_the_write_lock_for_expiry_and_revocation() {
    for (tag, expect) in [("expires", "EXPIRED"), ("revokes", "REVOKED")] {
        let env = Env::simple(&format!("step-{tag}"), false, json!({}));
        let clock = StepClock::new(env.world.clock.clone());
        let rt = stepping_runtime(&env, &clock);
        let sha = escalated(&env, &rt, "s1");
        let t = rt
            .issue_authorization(OWNER_NODE, &sha, &units(30), &units(60_000))
            .unwrap();
        let now = env.world.now_ms();
        let jump = if expect == "EXPIRED" {
            now + 60_001
        } else {
            env.world
                .outside
                .conn()
                .execute(
                    "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = 'resp-a'",
                    [now + 1000],
                )
                .unwrap();
            now + 2000
        };
        good_frontier(&env, 5);
        clock.arm(jump);
        assert_eq!(code(rt.escalate("s1", &t.token)), expect, "{tag}");
        assert_eq!(env.world.counts.frontier.get(), 0, "{tag}: nothing left");
        assert_eq!(
            env.count("SELECT COUNT(*) FROM tier_authorizations WHERE consumed_ms IS NOT NULL"),
            0,
            "{tag}: the token is unspent"
        );
        assert_eq!(env.count("SELECT COUNT(*) FROM tier_calls"), 0, "{tag}");
    }
}

#[test]
fn reported_units_are_integers_within_the_cap_or_charged() {
    for (n, (reply_units, reason, charged)) in [
        (Raw::Float(f64::NAN), "units_invalid", 30),
        (Raw::Int(-5), "units_invalid", 30),
        (Raw::text("10"), "units_invalid", 30),
        (Raw::Int(90), "over_budget", 90),
    ]
    .into_iter()
    .enumerate()
    {
        let env = Env::simple(&format!("units{n}"), false, json!({}));
        let rt = env.runtime();
        let sha = escalated(&env, &rt, "z1");
        let t = rt
            .issue_authorization(OWNER_NODE, &sha, &units(30), &units(60_000))
            .unwrap();
        let mut reply = expand(&proposal(rename_rule()));
        if let Raw::Map(pairs) = &mut reply {
            pairs.push(("units".to_owned(), reply_units));
        }
        *env.world.frontier_resp.borrow_mut() = Some(reply);
        let out = rt.escalate("z1", &t.token).unwrap();
        assert_eq!(
            (out.status, out.reason.as_str(), out.cloud_units),
            ("fail_closed", reason, charged)
        );
        assert_eq!(env.count("SELECT COUNT(*) FROM tier_guards"), 0);
    }
}

#[test]
fn a_verifier_of_the_same_family_in_any_case_or_spacing_is_not_independent() {
    for (n, fam) in ["fam-frontier", "  FAM-Frontier ", "Fam-Frontier"]
        .into_iter()
        .enumerate()
    {
        let env = Env::simple(
            &format!("fam{n}"),
            false,
            json!({"models": {"verifier": {"family": fam}}}),
        );
        let rt = env.runtime();
        let sha = escalated(&env, &rt, "y1");
        let t = rt
            .issue_authorization(OWNER_NODE, &sha, &units(30), &units(60_000))
            .unwrap();
        good_frontier(&env, 9);
        let out = rt.escalate("y1", &t.token).unwrap();
        assert_eq!(
            (out.status, out.reason.as_str(), out.model_calls),
            ("fail_closed", "family_not_independent", 1)
        );
        assert_eq!(env.world.counts.verifier.get(), 0);
    }
    let env = Env::simple("evid", false, json!({}));
    let rt = env.runtime();
    let sha = escalated(&env, &rt, "y2");
    let t = rt
        .issue_authorization(OWNER_NODE, &sha, &units(30), &units(60_000))
        .unwrap();
    good_frontier(&env, 9);
    script_verifier(
        &env,
        Some(json!({"verdict": "approve", "evidence_ids": ["zzz"]})),
    );
    let out = rt.escalate("y2", &t.token).unwrap();
    assert_eq!(
        (out.reason.as_str(), out.model_calls),
        ("evidence_missing", 2)
    );
}

#[test]
fn the_card_is_read_only_counts_only_and_names_no_secret() {
    let env = Env::simple("card", false, json!({}));
    let rt = env.runtime();
    seed_items(&env, &rt);
    let sha = escalated(&env, &rt, "c1");
    rt.issue_authorization(OWNER_NODE, &sha, &units(20), &units(60_000))
        .unwrap();
    let before = env.core.store().dump_hash().unwrap();
    let card = rt.card().unwrap();
    assert_eq!(env.core.store().dump_hash().unwrap(), before);
    assert_eq!(card["schema"], json!("tiered-card-v1"));
    assert_eq!(card["pending_authorizations"], json!(1));
    assert_eq!(card["budget"]["remaining"], json!(200));
    let text = card.to_string();
    assert!(!text.contains(&sha));
    for banned in ["token", "sha", "url", "packet", "secret", "hash"] {
        assert!(!text.contains(&format!("\"{banned}")), "{banned}");
    }
}

// ---------------------------------------------------------------------------- fenced handoff

fn handoff(id: &str, job: &str, origin: &str, state: &str, age: i64) -> Raw {
    expand(
        &json!({"incident_id": id, "job_id": job, "origin": origin, "facts": {"state": state, "age_ms": age}}),
    )
}

#[test]
fn the_fenced_handoff_takes_a_deterministic_origin_and_submits_at_most_once() {
    let env = Env::simple("hand", true, json!({}));
    let rt = env.runtime();
    env.world
        .authorized_jobs
        .borrow_mut()
        .insert("job-1".into());
    let out = rt
        .handoff_fenced(&handoff("h1", "job-1", "deterministic", "known", 1000))
        .unwrap();
    assert_eq!((out.status, out.closure), ("handed_off", Some("confirmed")));
    assert_eq!(
        code(rt.handoff_fenced(&handoff("h2", "job-1", "deterministic", "known", 1000))),
        "ALREADY_SUBMITTED"
    );
    for origin in ["model", "tier1", "tier2"] {
        assert_eq!(
            code(rt.handoff_fenced(&handoff("h3", "job-3", origin, "known", 1000))),
            "MODEL_ACTUATION_REFUSED"
        );
    }
    assert_eq!(
        rt.handoff_fenced(&handoff("h4", "job-4", "deterministic", "unknown", 0))
            .unwrap()
            .reason,
        "facts_unknown"
    );
    assert_eq!(
        rt.handoff_fenced(&handoff(
            "h5",
            "job-5",
            "deterministic",
            "known",
            999_999_999
        ))
        .unwrap()
        .reason,
        "facts_stale"
    );
    assert_eq!(
        code(rt.handoff_fenced(&handoff("h6", "job-6", "deterministic", "known", 1000))),
        "FENCED_NOT_AUTHORIZED"
    );
    assert_eq!(code(rt.handoff_fenced(&expand(&json!({"incident_id": "h7", "job_id": "job-7", "origin": "deterministic", "facts": {"state": "known", "age_ms": "@@NAN@@"}})))), "FACTS_INVALID");
    assert_eq!(env.world.submits.borrow().as_slice(), ["job-1"]);
    assert_eq!(env.world.seen_intent.borrow().as_slice(), [true]);
    assert_eq!(env.world.seen_txn.borrow().as_slice(), [false]);
    for (n, mode, want) in [
        (1, "timeout_applied", "confirmed"),
        (2, "timeout_unapplied", "unapplied"),
        (3, "timeout_unknown", "started_unconfirmed"),
        (4, "timeout_query_fails", "started_unconfirmed"),
    ] {
        let job = format!("job-t{n}");
        env.world.authorized_jobs.borrow_mut().insert(job.clone());
        *env.world.fenced_mode.borrow_mut() = mode.to_owned();
        let out = rt
            .handoff_fenced(&handoff(
                &format!("t{n}"),
                &job,
                "deterministic",
                "known",
                1,
            ))
            .unwrap();
        assert_eq!(out.closure, Some(want), "{mode}");
    }
    assert_eq!(env.world.submits.borrow().len(), 5, "0 blind retries");
}

#[test]
fn the_fenced_handoff_refuses_informational_and_revoked_responsibilities_time_aware() {
    let env = Env::simple("hand-info", false, json!({}));
    let rt = env.runtime();
    env.world
        .authorized_jobs
        .borrow_mut()
        .insert("job-1".into());
    assert_eq!(
        code(rt.handoff_fenced(&handoff("h1", "job-1", "deterministic", "known", 1000))),
        "NOT_FENCED"
    );

    let env = Env::simple("hand-later", true, json!({}));
    let rt = env.runtime();
    env.world
        .authorized_jobs
        .borrow_mut()
        .insert("job-1".into());
    env.world
        .outside
        .conn()
        .execute(
            "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = 'resp-a'",
            [env.world.now_ms() + 1000],
        )
        .unwrap();
    assert_eq!(
        rt.handoff_fenced(&handoff("h1", "job-1", "deterministic", "known", 1000))
            .unwrap()
            .status,
        "handed_off"
    );
    env.advance(1000);
    env.world
        .authorized_jobs
        .borrow_mut()
        .insert("job-2".into());
    assert_eq!(
        code(rt.handoff_fenced(&handoff("h2", "job-2", "deterministic", "known", 1000))),
        "REVOKED"
    );
    assert_eq!(env.world.submits.borrow().len(), 1);
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_fenced_jobs"), 1);
}

/// The handoff is wired to the Slice 7c fenced runtime itself: the owner previews and authorizes
/// the job there, the tiered handoff submits it through `FencedRuntime::submit` exactly once, and
/// the handoff row joins the preview with one equality on the job (work #306 CF14).
#[test]
fn the_handoff_port_is_the_slice_7c_fenced_runtime() {
    let rig = fenced_support::generic_rig("tiered-handoff", 86_400_000);
    let previews: Vec<String> = match rig
        .primary(|rt| rt.request(&fenced_support::generic_artifact(2)))
        .unwrap()
    {
        RequestOutcome::Preview(p) => p.into_iter().map(|p| p.preview_id).collect(),
        other => panic!("{other:?}"),
    };
    let token = rig.authorize(&previews[0]).unwrap();
    let job_identity = rig.job_of(&previews[0]);
    let job_id = tier_job_id(&job_identity).unwrap();
    assert!(
        job_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    );

    let mut doc = merge_policy(&default_policy(&rig.rid), &json!({}));
    doc["facts_max_age_ms"] = json!(300_000);
    let policy = TieredPolicy::from_raw(&expand(&doc)).unwrap();
    let tokens = DetTokens::new("handoff");
    let world = tiered_support::Env::simple("handoff-ports", false, json!({}));
    rig.primary(|fenced_rt| {
        let port = FencedRuntimeHandoff::new(rig.core.store(), fenced_rt);
        port.grant(&previews[0], &token).unwrap();
        let rt = TieredRuntime::new(
            rig.core.store(),
            rig.clock.as_ref(),
            policy.clone(),
            TieredPorts {
                tier1: &world.world,
                frontier: &world.world,
                verifier: &world.world,
                fenced: &port,
                payloads: &world.world,
            },
            &tokens,
        );
        let unknown = handoff("h0", "job-unknown", "deterministic", "known", 1000);
        assert_eq!(code(rt.handoff_fenced(&unknown)), "FENCED_NOT_AUTHORIZED");
        let out = rt
            .handoff_fenced(&handoff("h1", &job_id, "deterministic", "known", 1000))
            .unwrap();
        assert_eq!((out.status, out.closure), ("handed_off", Some("confirmed")));
        assert_eq!(
            code(rt.handoff_fenced(&handoff("h2", &job_id, "deterministic", "known", 1000))),
            "ALREADY_SUBMITTED"
        );
    });
    assert_eq!(
        rig.target.submits_of(&job_identity),
        1,
        "one command reached the target"
    );
    let joined = rig.count(
        "SELECT COUNT(*) FROM tier_fenced_jobs t JOIN fenced_previews p ON t.job_id = replace(p.job_identity, '.', '-') WHERE t.closure = 'confirmed'",
    );
    assert_eq!(joined, 1);
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM fenced_authorizations WHERE consumed_ms IS NOT NULL"),
        1
    );

    // Review N2 (REVIEW-NEON-R317): the target drops the first job and `FencedRuntime::submit`
    // proves at once that it never applied (`rejected_unapplied`, status `Unapplied`). The handoff
    // row must close `unapplied`, in step with the fenced log, not stay `started_unconfirmed`.
    let lost = fenced_support::generic_rig("tiered-handoff-lost", 86_400_000);
    let preview = match lost
        .primary(|rt| rt.request(&fenced_support::generic_artifact(2)))
        .unwrap()
    {
        RequestOutcome::Preview(p) => p[0].preview_id.clone(),
        other => panic!("{other:?}"),
    };
    let lost_token = lost.authorize(&preview).unwrap();
    let lost_identity = lost.job_of(&preview);
    let lost_job = tier_job_id(&lost_identity).unwrap();
    lost.target.script(fenced_support::Script::Lost);
    let mut lost_doc = merge_policy(&default_policy(&lost.rid), &json!({}));
    lost_doc["facts_max_age_ms"] = json!(300_000);
    let lost_policy = TieredPolicy::from_raw(&expand(&lost_doc)).unwrap();
    let lost_tokens = DetTokens::new("handoff-lost");
    let lost_world = tiered_support::Env::simple("handoff-lost-ports", false, json!({}));
    lost.primary(|fenced_rt| {
        let port = FencedRuntimeHandoff::new(lost.core.store(), fenced_rt);
        port.grant(&preview, &lost_token).unwrap();
        let rt = TieredRuntime::new(
            lost.core.store(),
            lost.clock.as_ref(),
            lost_policy.clone(),
            TieredPorts {
                tier1: &lost_world.world,
                frontier: &lost_world.world,
                verifier: &lost_world.world,
                fenced: &port,
                payloads: &lost_world.world,
            },
            &lost_tokens,
        );
        let out = rt
            .handoff_fenced(&handoff("h3", &lost_job, "deterministic", "known", 1000))
            .unwrap();
        assert_eq!(
            (out.status, out.closure),
            ("handed_off", Some("unapplied")),
            "an immediate unapplied reads as unapplied"
        );
    });
    assert_eq!(
        lost.count("SELECT COUNT(*) FROM tier_fenced_jobs WHERE closure = 'unapplied'"),
        1
    );
    assert_eq!(
        lost.count("SELECT COUNT(*) FROM tier_fenced_jobs WHERE closure = 'started_unconfirmed'"),
        0
    );
    assert_eq!(
        lost.count(
            "SELECT COUNT(*) FROM responsibility_log WHERE kind = 'occurrence_closed' AND state = 'pending_or_unknown' AND reason = 'rejected_unapplied'"
        ),
        1,
        "the fenced log and the handoff row agree"
    );
}

// ---------------------------------------------------------------------------- ROCA

#[test]
fn the_application_module_holds_no_sql_network_process_or_clock_and_one_fenced_path() {
    let text = include_str!("../src/application/tiered.rs");
    for word in [
        "rusqlite",
        "Connection",
        "SELECT ",
        "INSERT ",
        "UPDATE ",
        "std::net",
        "std::process",
        "SystemTime",
        "Instant::now",
        "ureq",
        "TcpStream",
    ] {
        assert!(!text.contains(word), "tiered.rs names {word}");
    }
    assert!(
        text.contains("FencedRuntime"),
        "the handoff port is the fenced runtime"
    );
    let ports = include_str!("../src/application/ports.rs");
    for port in [
        "trait LocalModelPort",
        "trait FrontierPort",
        "trait VerifierPort",
        "trait FencedHandoffPort",
    ] {
        assert!(ports.contains(port), "{port}");
    }
}

// ------------------------------------------------------------ Slice 7h rev 2 (work #328, N2, N4)

/// One open handoff row (a claim whose close never ran), written outside the runtime.
fn open_handoff_row(env: &Env, job: &str, incident: &str) {
    env.world
        .outside
        .conn()
        .execute(
            "INSERT INTO tier_fenced_jobs (job_id, responsibility_id, incident_id, intent_ms) VALUES (?1, 'resp-a', ?2, ?3)",
            rusqlite::params![job, incident, env.world.now_ms()],
        )
        .unwrap();
}

/// N2: an incident that holds an open handoff row is known to `handle` and `prepare_escalation`
/// too, so a Slice 7d escalation cannot collide with a Slice 7h claim on `tier_outcomes`.
#[test]
fn n2_an_open_handoff_row_makes_its_incident_known_to_handle_and_prepare_escalation() {
    let env = Env::simple("n2-known", true, json!({}));
    let rt = env.runtime();
    open_handoff_row(&env, "job-n2", "inc-n2");
    assert_eq!(
        code(rt.handle(
            &incident(json!({"incident_id": "inc-n2", "files_touched": 3})),
            None
        )),
        "DUPLICATE_INCIDENT"
    );
    assert_eq!(
        code(rt.prepare_escalation(&incident(
            json!({"incident_id": "inc-n2", "files_touched": 3})
        ))),
        "DUPLICATE_INCIDENT"
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_outcomes"), 0);
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_authorizations"), 0);
    // Control: another incident is not a duplicate.
    let out = rt
        .prepare_escalation(&incident(
            json!({"incident_id": "inc-n2-b", "files_touched": 3}),
        ))
        .unwrap();
    assert_eq!(out.status, "awaiting_owner");
}

/// N4: recovery on a node that does not own the responsibility fails closed for a row with no
/// intent, as it does for one in flight; the owner's node then settles it.
#[test]
fn n4_a_non_owner_node_closes_no_handoff_row_on_recovery() {
    use endora_foundation::domain::responsibility::NodeId;
    let env = Env::simple("n4-owner", true, json!({}));
    open_handoff_row(&env, "job-n4", "inc-n4");
    let open = "SELECT COUNT(*) FROM tier_fenced_jobs WHERE closure IS NULL";
    let watchdog = env.runtime().with_node(NodeId::Watchdog);
    assert_eq!(code(watchdog.recover_handoffs()), "NOT_OWNER_NODE");
    assert_eq!(env.count(open), 1, "the row stays open");
    assert_eq!(env.count("SELECT COUNT(*) FROM tier_outcomes"), 0);
    // Control: the owner's node settles the same row.
    let owner = env.runtime().with_node(NodeId::Primary);
    let list = owner.recover_handoffs().unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].1.is_some(), "{list:?}");
    assert_eq!(env.count(open), 0);
}
