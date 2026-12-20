//! Cross-slice end-to-end proof of the unified schema steps 13 to 17 (work #325, over the #306
//! stack: #295, #312, #313, #314, #315, #316, #317, #320, #321). Every slice has its own tests;
//! this file proves they COMPOSE on ONE real schema-17 SQLite store:
//!
//! 1. one store carries an informational responsibility stepped by the compiled tick (#312, #314:
//!    the fenced one is skipped `fenced_unsupported`), the tiered runtime's Tier 0, Tier 1 and
//!    Tier 2 (with the egress scrubber refusing secret, personal, nested-list and dotted-key
//!    packets at zero frontier calls, #317), and the production tiered-to-fenced handoff
//!    (`FencedRuntimeHandoff` over the Slice 7c `FencedRuntime`, #316): confirmed once, an
//!    uncertain send reconciled with zero duplicate commands, an immediate unapplied closing the
//!    handoff row `unapplied` in step with the fenced log (#317 N2), and a sub-second revocation
//!    refusing escalation and handoff at `now >= revoked_ms` while the in-flight attempt from
//!    before it still settles honestly (#312 B2, #314 B1);
//! 2. a store populated THROUGH THE RUNTIMES in all five families of the unified stack
//!    (responsibilities and their log, pairings and grants with a revoked peer key and slot
//!    bindings, replicated peer cursors, fenced previews and authorizations, the five tier
//!    tables) restores from a `VACUUM INTO` page copy with the same 25-table `dump_hash`, the
//!    same `sqlite_sequence`, a clean integrity and foreign key check and schema 17, and every
//!    REPLACE and DELETE attack on every family is refused at once with the hash unchanged.
//!
//! Every key, id, address and time is synthetic; tokens are built at run time; no network.

#![cfg(unix)]

mod fenced_support;
mod peer_log_support;
mod tiered_support;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use endora_foundation::application::fenced::{
    FencedPorts, FencedRuntime, JobStatus, OwnerConsole, RequestOutcome,
};
use endora_foundation::application::ports::{FetchResult, SlotView, SourceFetcher};
use endora_foundation::application::tiered::{
    FencedRuntimeHandoff, TieredError, TieredPorts, TieredRuntime, tier_job_id,
};
use endora_foundation::application::{
    Core, PairingLoop, SourceConfig, TickCaps, TickParams, TickReport, TickState,
};
use endora_foundation::domain::fenced_policy::FencedPolicy;
use endora_foundation::domain::responsibility::{Node, Raw, Responsibility, ResponsibilityId};
use endora_foundation::domain::tiered_policy::TieredPolicy;
use endora_foundation::infrastructure::{ManualClock, OutboxSink, SCHEMA_VERSION, sha256_hex};
use endora_kernel::Clock as _;
use rusqlite::Connection;
use serde_json::{Value, json};

use fenced_support::{GENERIC_START_MS, NodeView, Script, SimProbe, SimTarget};
use tiered_support::{
    Counts, Outside, World, default_policy, expand, incident, merge_policy, proposal, rename_rule,
};

/// The schema version the unified stack ends at (steps 13 to 17).
const UNIFIED_STEP: i64 = 17;
/// The tables the five families of steps 13 to 17 add, in `DUMPED` order.
const FAMILY_TABLES: [&str; 14] = [
    "responsibilities",
    "responsibility_log",
    "pairings",
    "pairing_grants",
    "revoked_peer_keys",
    "node_slots",
    "peer_log_cursors",
    "fenced_previews",
    "fenced_authorizations",
    "tier_guards",
    "tier_authorizations",
    "tier_calls",
    "tier_outcomes",
    "tier_fenced_jobs",
];
/// The 25 `DUMPED` tables in dump order: the eleven tables of the core before step 13, then the
/// fourteen of steps 13 to 17. The restore proof pins the canonical dump's header lines to this
/// exact list, not just its length.
const DUMPED_TABLES: [&str; 25] = [
    "goals",
    "goal_scope",
    "routines",
    "items",
    "firings",
    "criteria",
    "item_met",
    "policy",
    "repairs",
    "control",
    "evidence",
    "responsibilities",
    "responsibility_log",
    "pairings",
    "pairing_grants",
    "revoked_peer_keys",
    "node_slots",
    "peer_log_cursors",
    "fenced_previews",
    "fenced_authorizations",
    "tier_guards",
    "tier_authorizations",
    "tier_calls",
    "tier_outcomes",
    "tier_fenced_jobs",
];
/// The tables whose rows the attacks target: every one of the 14 the runtimes populate.
const ATTACKED: [&str; 14] = [
    "responsibilities",
    "responsibility_log",
    "pairings",
    "pairing_grants",
    "revoked_peer_keys",
    "node_slots",
    "peer_log_cursors",
    "fenced_previews",
    "fenced_authorizations",
    "tier_guards",
    "tier_authorizations",
    "tier_calls",
    "tier_outcomes",
    "tier_fenced_jobs",
];

// ---------------------------------------------------------------------------------- helpers

fn code<T: std::fmt::Debug>(r: Result<T, TieredError>) -> String {
    match r {
        Err(e) => e.code().to_owned(),
        Ok(v) => panic!("expected a refusal, got {v:?}"),
    }
}

/// The store's own pragmas on an outside connection, asserted.
fn store_conn(db: &Path) -> Connection {
    let c = Connection::open(db).unwrap();
    c.pragma_update(None, "foreign_keys", "ON").unwrap();
    c.pragma_update(None, "recursive_triggers", "OFF").unwrap();
    let fk: i64 = c
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    let rec: i64 = c
        .query_row("PRAGMA recursive_triggers", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        (fk, rec),
        (1, 0),
        "foreign_keys = ON, recursive_triggers = 0"
    );
    c
}

fn count(db: &Path, sql: &str) -> i64 {
    store_conn(db).query_row(sql, [], |r| r.get(0)).unwrap()
}

/// `(integrity_check, foreign_key_check rows, user_version)`.
fn checks(db: &Path) -> (String, i64, i64) {
    let c = store_conn(db);
    let integrity: String = c
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    let fk: i64 = c
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .unwrap();
    let version: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    (integrity, fk, version)
}

fn sequences(db: &Path) -> Vec<(String, i64)> {
    store_conn(db)
        .prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// The tiered ports' scripted world over an EXISTING store file (the shared store).
fn world_on(db: &Path, clock: Arc<ManualClock>, rid: &str) -> World {
    World {
        outside: Outside { db: db.to_owned() },
        clock,
        responsibility_id: rid.to_owned(),
        counts: Counts::default(),
        local_script: RefCell::new(VecDeque::new()),
        local_requests: RefCell::new(Vec::new()),
        local_replies: RefCell::new(Vec::new()),
        frontier_resp: RefCell::new(None),
        verifier_resp: RefCell::new(None),
        verifier_families: RefCell::new(Vec::new()),
        verifier_family: RefCell::new("fam-verify".to_owned()),
        oracle: RefCell::new(Vec::new()),
        fenced_mode: RefCell::new("ok".to_owned()),
        authorized_jobs: RefCell::new(BTreeSet::new()),
        submits: RefCell::new(Vec::new()),
        queries: RefCell::new(Vec::new()),
        seen_intent: RefCell::new(Vec::new()),
        seen_txn: RefCell::new(Vec::new()),
        payloads: RefCell::new(BTreeMap::new()),
    }
}

fn tiered_policy(rid: &str) -> TieredPolicy {
    let doc = merge_policy(&default_policy(rid), &json!({"max_tier2_per_class": 9}));
    TieredPolicy::from_raw(&expand(&doc)).unwrap()
}

fn script_local(w: &World, replies: &[Value]) {
    *w.local_script.borrow_mut() = replies.iter().map(expand).collect();
}

/// A frontier fix of `units` and an approving verifier of another family.
fn good_frontier(w: &World, units: i64) {
    let mut reply = proposal(rename_rule());
    reply["units"] = json!(units);
    *w.frontier_resp.borrow_mut() = Some(expand(&reply));
    *w.verifier_resp.borrow_mut() = Some(expand(
        &json!({"verdict": "approve", "evidence_ids": ["e1"]}),
    ));
}

fn handoff(id: &str, job: &str, origin: &str) -> Raw {
    expand(
        &json!({"incident_id": id, "job_id": job, "origin": origin, "facts": {"state": "known", "age_ms": 1000}}),
    )
}

/// One preview of a two-item request (one job, in the next open slot).
fn preview_of(rt: &FencedRuntime<'_>) -> String {
    match rt.request(&fenced_support::generic_artifact(2)).unwrap() {
        RequestOutcome::Preview(p) => {
            assert_eq!(p.len(), 1, "one job");
            p[0].preview_id.clone()
        }
        other => panic!("{other:?}"),
    }
}

/// An informational responsibility of the compiled tick (`feed` source, `chat` channel).
fn info_record(rid: &str, first_s: i64) -> Responsibility {
    Responsibility::validate(&Raw::map(vec![
        ("responsibility_id", Raw::text(rid)),
        ("owner_node", Raw::text("node-primary")),
        ("watchdog_node", Raw::text("node-watchdog")),
        ("first_epoch_utc", Raw::Int(first_s)),
        ("cadence_s", Raw::Int(3600)),
        ("window_s", Raw::Int(600)),
        ("effect_class", Raw::text("idempotent_informational")),
        ("max_fault_duplicate_bound", Raw::Int(1)),
        ("takeover_allowed", Raw::Bool(true)),
        ("revoked", Raw::Bool(false)),
        (
            "slo_target",
            Raw::map(vec![
                ("coverage_permille", Raw::Int(1000)),
                ("freshness_max_s", Raw::Int(7200)),
                ("missed_run_budget", Raw::Int(0)),
            ]),
        ),
        (
            "params",
            Raw::map(vec![
                ("source", Raw::text("feed")),
                ("channel", Raw::text("chat")),
            ]),
        ),
    ]))
    .unwrap()
}

/// A source that answers one fresh event at the given clock.
struct Feed<'a>(&'a ManualClock);
impl SourceFetcher for Feed<'_> {
    fn fetch(&self, _: &str) -> FetchResult {
        let now_s = self.0.now().unix_millis() / 1000;
        FetchResult::Document(Raw::map(vec![
            ("schema", Raw::text("feed-v1")),
            ("generated_at", Raw::Int(now_s - 5)),
            (
                "events",
                Raw::List(vec![Raw::map(vec![
                    ("event_id", Raw::text("e1")),
                    ("title", Raw::text("Opening")),
                    ("venue", Raw::text("Main Hall")),
                    ("city", Raw::text("New York")),
                    ("start_epoch", Raw::Int(now_s + 3000)),
                    ("status", Raw::text("scheduled")),
                ])]),
            ),
        ]))
    }
}

struct Bound(Node);
impl SlotView for Bound {
    fn bound_slot(&self) -> Option<Node> {
        Some(self.0)
    }
}

fn tick_params() -> TickParams {
    let mut sources = BTreeMap::new();
    sources.insert(
        "feed".to_owned(),
        SourceConfig {
            schema: "feed-v1".to_owned(),
            max_age_s: 3600,
        },
    );
    TickParams {
        every_s: 60,
        sources,
        caps: TickCaps::default(),
    }
}

fn ran(r: TickReport) -> endora_foundation::application::TickRun {
    match r {
        TickReport::Ran(run) => run,
        TickReport::Unbound => panic!("bound"),
    }
}

// ---------------------------------------------------------------------------------- suite 1

/// Suite 1: the full unified lifecycle on ONE schema-17 store.
#[test]
#[allow(clippy::too_many_lines)]
fn full_stack_unified_lifecycle_on_one_schema_17_store() {
    let rig = fenced_support::generic_rig("e2e-life", 86_400_000);
    assert_eq!(SCHEMA_VERSION, UNIFIED_STEP);
    assert_eq!(checks(&rig.db), ("ok".to_owned(), 0, UNIFIED_STEP));

    // ---- #312 + #314: an informational responsibility beside the fenced one; the compiled
    // tick steps it to the local spool and skips the fenced one.
    rig.core
        .add_responsibility(
            &rig.proof(),
            info_record("info-feed", GENERIC_START_MS / 1000),
        )
        .unwrap();
    rig.set_clock(GENERIC_START_MS + 30_000);
    let sink = OutboxSink::beside(rig.db.to_str().unwrap()).unwrap();
    let feed = Feed(rig.clock.as_ref());
    let mut state = TickState::fresh();
    let mut deliveries = 0;
    let mut stepped = BTreeSet::new();
    for _ in 0..3 {
        let run = ran(rig
            .core
            .tick_responsibilities(
                &tick_params(),
                &mut state,
                &feed,
                &sink,
                &Bound(Node::Primary),
            )
            .unwrap());
        assert!(
            run.skipped
                .iter()
                .any(|(id, w)| id == "fenced-one" && *w == "fenced_unsupported"),
            "the compiled tick never steps a fenced responsibility: {:?}",
            run.skipped
        );
        assert!(run.refused.is_empty(), "{:?}", run.refused);
        stepped.extend(run.stepped.iter().cloned());
        deliveries += run.deliveries.len();
        rig.advance(60_000);
    }
    assert!(stepped.contains("info-feed"), "{stepped:?}");
    assert_eq!(deliveries, 1, "one delivery for the slot, never two");
    assert_eq!(sink.file_count(), 1, "one spool file");
    assert_eq!(
        count(
            &rig.db,
            "SELECT COUNT(*) FROM responsibility_log WHERE responsibility_id = 'info-feed' AND kind = 'effect_confirmed'"
        ),
        1
    );

    // ---- #317 + #316: one tiered runtime of the fenced responsibility whose handoff port is
    // the production adapter over the Slice 7c fenced runtime, all on the same store.
    let world = world_on(&rig.db, rig.clock.clone(), &rig.rid);
    let tier_tokens = tiered_support::DetTokens::new("e2e-life-tier");
    let mut issued: Vec<String> = Vec::new();
    rig.primary(|frt| {
        let port = FencedRuntimeHandoff::new(rig.core.store(), frt);
        let rt = TieredRuntime::new(
            rig.core.store(),
            rig.clock.as_ref(),
            tiered_policy(&rig.rid),
            TieredPorts {
                tier1: &world,
                frontier: &world,
                verifier: &world,
                fenced: &port,
                payloads: &world,
            },
            &tier_tokens,
        );

        // Tier 0: a configured guard resolves with no model call.
        rt.seed_guard(
            &expand(&json!({"area": "items"})),
            &expand(&json!({"kind": "required_fields", "fields": ["title"]})),
        )
        .unwrap();
        let t0 = rt
            .handle(
                &incident(json!({"incident_id": "g1", "class_key": {"area": "items"}, "observed": {"title": "t"}, "expected": {"title": "t"}})),
                None,
            )
            .unwrap();
        assert_eq!((t0.status, t0.tier, t0.model_calls), ("resolved", 0, 0));
        assert_eq!(world.counts.total(), 0);

        // Tier 1: one local fix, gated and adopted; the replay resolves at Tier 0 with no call.
        script_local(&world, &[proposal(rename_rule())]);
        let t1 = rt
            .handle(&incident(json!({"incident_id": "p1"})), None)
            .unwrap();
        assert_eq!((t1.status, t1.tier, t1.model_calls), ("adopted", 1, 1));
        let again = rt
            .handle(&incident(json!({"incident_id": "p2"})), None)
            .unwrap();
        assert_eq!((again.status, again.tier, again.model_calls), ("resolved", 0, 0));
        assert_eq!(world.counts.tier1.get(), 1, "the replay made no call");

        // Tier 2 traps: the egress scrubber refuses each packet before it is hashed, shown or
        // sent; nothing is authorized or called.
        // A reproduction is a flat record, so a nested container there is refused at the
        // incident gate before any packet exists; a secret inside the packet's list of vectors
        // (a list level, then a map) and a dotted key reach the scrubber and are refused there.
        let scrub = "PACKET_SCRUB_FINDING";
        let gate = "INCIDENT_INVALID";
        let vector_trap = json!([{"input": {"pub_date": "2026-01-02", "title": "alpha", "client_secret": "v"},
                                  "expected": {"published": "2026-01-02", "title": "alpha"}}]);
        for (n, (field, value, want)) in [
            ("repro", json!({"api_token": "v"}), scrub),
            ("repro", json!({"k": "a jane-doe-canary b"}), scrub),
            ("repro", json!({"k": "@@IPV4@@"}), scrub),
            ("repro", json!({"k": "@@AWS_KEY@@"}), scrub),
            ("repro", json!({"budget.max_tokens": "opaque"}), scrub),
            ("vectors", vector_trap, scrub),
            ("repro", json!({"k": [{"client_secret": "v"}]}), gate),
            ("repro", json!({"budget": {"max.tokens": 500}}), gate),
            ("repro", json!({"k": [[{"client_secret": "v"}]]}), gate),
        ]
        .into_iter()
        .enumerate()
        {
            let mut over = json!({"incident_id": format!("trap{n}"), "files_touched": 3, "class_key": {"area": "dates"}});
            over[field] = value;
            assert_eq!(code(rt.handle(&incident(over), None)), want, "{n}");
        }
        assert_eq!(world.counts.frontier.get(), 0, "0 frontier calls on any trap");
        assert_eq!(count(&rig.db, "SELECT COUNT(*) FROM tier_authorizations"), 0);

        // Tier 2: owner-authorized, capped, verified, adopted; the recurrence costs nothing.
        let up = rt
            .handle(
                &incident(json!({"incident_id": "e1", "files_touched": 3, "class_key": {"area": "dates"}})),
                None,
            )
            .unwrap();
        assert_eq!(up.status, "awaiting_owner");
        let sha = up.packet_sha256.unwrap();
        let t = rt
            .issue_authorization("node-primary", &sha, &Raw::Int(30), &Raw::Int(600_000))
            .unwrap();
        issued.push(t.token.clone());
        good_frontier(&world, 10);
        let t2 = rt.escalate("e1", &t.token).unwrap();
        assert_eq!(
            (t2.status, t2.tier, t2.model_calls, t2.cloud_units),
            ("adopted", 2, 2, 10)
        );
        let rec = world.oracle.borrow()[0].clone();
        assert!(rec.auth_consumed && rec.intent_durable && rec.binding_ok, "{rec:?}");
        assert!(!rec.txn_open, "the frontier is called outside any transaction");
        assert_eq!(code(rt.escalate("e1", &t.token)), "UNKNOWN_INCIDENT");
        let replay = rt
            .handle(
                &incident(json!({"incident_id": "e2", "files_touched": 3, "class_key": {"area": "dates"}})),
                None,
            )
            .unwrap();
        assert_eq!((replay.status, replay.tier, replay.model_calls), ("resolved", 0, 0));
        assert_eq!(world.counts.frontier.get(), 1, "the guard replays at Tier 0 with 0 calls");

        // (a) Preview, single-use owner token, durable intent, confirmed once.
        let pv_a = preview_of(frt);
        let tok_a = rig.authorize(&pv_a).unwrap();
        let ident_a = rig.job_of(&pv_a);
        let job_a = tier_job_id(&ident_a).unwrap();
        assert_eq!(port.grant(&pv_a, &tok_a).unwrap(), job_a);
        assert_eq!(
            code(rt.handoff_fenced(&handoff("m-a", &job_a, "model"))),
            "MODEL_ACTUATION_REFUSED"
        );
        let a = rt.handoff_fenced(&handoff("h-a", &job_a, "deterministic")).unwrap();
        assert_eq!((a.status, a.closure), ("handed_off", Some("confirmed")));
        assert_eq!(rig.target.submits_of(&ident_a), 1);
        let w = rig
            .target
            .calls
            .borrow()
            .iter()
            .rev()
            .find(|c| c.kind == "submit")
            .and_then(|c| c.witness)
            .unwrap();
        assert!(
            w.intent_durable && w.consumed_auth && w.binding_ok,
            "the intent and the spent token were durable before the send: {w:?}"
        );
        assert_eq!(
            code(rt.handoff_fenced(&handoff("h-a2", &job_a, "deterministic"))),
            "ALREADY_SUBMITTED"
        );
        assert!(frt.submit(&pv_a, &tok_a, None).is_err(), "the token is single-use");
        assert_eq!(rig.target.submits_of(&ident_a), 1, "one command");
        rig.target.complete();
        rig.target.clear();

        // (b) An uncertain send (the target applied it, the answer was lost) is never resent:
        // the handoff settles from a read, and the fenced reconcile proves it applied.
        rig.advance(3_600_000);
        let pv_b = preview_of(frt);
        let tok_b = rig.authorize(&pv_b).unwrap();
        let ident_b = rig.job_of(&pv_b);
        let job_b = tier_job_id(&ident_b).unwrap();
        port.grant(&pv_b, &tok_b).unwrap();
        rig.target.script(Script::AcceptTimeout);
        let b = rt.handoff_fenced(&handoff("h-b", &job_b, "deterministic")).unwrap();
        assert_eq!(
            (b.status, b.closure),
            ("handed_off", Some("confirmed")),
            "the read proved the lost answer applied"
        );
        rig.advance(300_000);
        let settled = frt.reconcile_once(&pv_b).unwrap();
        assert_eq!(
            (settled.status, settled.closure.as_deref()),
            (JobStatus::Settled, Some("done/reconciled_applied"))
        );
        assert_eq!(rig.target.submits_of(&ident_b), 1, "max_fault_duplicate_bound = 0");
        assert_eq!(rig.target.applies.borrow().get(&ident_b).copied(), Some(1));
        rig.target.complete();
        rig.target.clear();

        // (c) The target drops the job and the fenced runtime proves at once it never applied:
        // the handoff row closes `unapplied`, in step with the fenced log (#317 N2 with #316).
        rig.advance(3_600_000);
        let pv_c = preview_of(frt);
        let tok_c = rig.authorize(&pv_c).unwrap();
        let ident_c = rig.job_of(&pv_c);
        let job_c = tier_job_id(&ident_c).unwrap();
        port.grant(&pv_c, &tok_c).unwrap();
        rig.target.script(Script::Lost);
        let c = rt.handoff_fenced(&handoff("h-c", &job_c, "deterministic")).unwrap();
        assert_eq!((c.status, c.closure), ("handed_off", Some("unapplied")));
        assert_eq!(rig.target.applies.borrow().get(&ident_c).copied(), None);
        assert_eq!(rig.target.submits_of(&ident_c), 1);

        // (d) A sub-second revocation: an attempt made one millisecond before it is in flight;
        // from `revoked_ms` on, no escalation and no handoff, and the in-flight one settles.
        rig.advance(3_600_000);
        let pv_d = preview_of(frt);
        let pv_e = preview_of(frt);
        let tok_d = rig.authorize(&pv_d).unwrap();
        let tok_e = rig.authorize(&pv_e).unwrap();
        let ident_d = rig.job_of(&pv_d);
        let ident_e = rig.job_of(&pv_e);
        let job_d = tier_job_id(&ident_d).unwrap();
        let job_e = tier_job_id(&ident_e).unwrap();
        port.grant(&pv_d, &tok_d).unwrap();
        port.grant(&pv_e, &tok_e).unwrap();
        let late = rt
            .handle(
                &incident(json!({"incident_id": "late1", "files_touched": 3, "class_key": {"area": "late"}})),
                None,
            )
            .unwrap();
        let late_t = rt
            .issue_authorization(
                "node-primary",
                &late.packet_sha256.unwrap(),
                &Raw::Int(30),
                &Raw::Int(3_600_000),
            )
            .unwrap();
        issued.push(late_t.token.clone());
        let revoke_at = (rig.now() / 1000 + 1) * 1000 + 250;
        assert_eq!(revoke_at % 1000, 250, "a sub-second instant");
        rig.set_clock(revoke_at - 1);
        rig.target.script(Script::Delayed(10_000));
        let d = rt.handoff_fenced(&handoff("h-d", &job_d, "deterministic")).unwrap();
        // The certified ledger arm (fixture a13): a delivery that has not landed is proved
        // unapplied at once and fenced out by the lease, so the handoff row closes `unapplied`.
        assert_eq!(
            (d.status, d.closure),
            ("handed_off", Some("unapplied")),
            "one millisecond before the revocation"
        );
        let stale_before = rig.target.stale_rejections.get();
        rig.set_clock(revoke_at);
        let at = rig
            .core
            .revoke_responsibility(&rig.proof(), &ResponsibilityId::from_text(&rig.rid).unwrap())
            .unwrap();
        assert_eq!(at, revoke_at, "revoked_ms is the sub-second instant");
        good_frontier(&world, 5);
        assert_eq!(code(rt.escalate("late1", &late_t.token)), "REVOKED");
        assert_eq!(
            code(rt.handoff_fenced(&handoff("h-e", &job_e, "deterministic"))),
            "REVOKED"
        );
        assert!(frt.submit(&pv_e, &tok_e, None).is_err(), "the fenced side refuses too");
        assert!(frt.request(&fenced_support::generic_artifact(2)).is_err());
        assert_eq!(world.counts.frontier.get(), 1, "no frontier call after the revocation");
        assert_eq!(rig.target.submits_of(&ident_e), 0, "no command after the revocation");
        assert_eq!(
            count(
                &rig.db,
                &format!(
                    "SELECT COUNT(*) FROM tier_authorizations WHERE token_hash = '{}' AND consumed_ms IS NULL",
                    sha256_hex(late_t.token.as_bytes())
                )
            ),
            1,
            "the refused escalation spent nothing"
        );
        // The pre-revocation attempt lands late, after the revocation: it is fenced out (stale
        // lease), applies nothing, is never resent, and its settlement still says unapplied, so
        // the handoff row, the fenced log and the target's ground truth agree.
        rig.advance(10_000);
        assert_eq!(rig.target.stale_rejections.get(), stale_before + 1, "fenced out");
        assert_eq!(rig.target.applies.borrow().get(&ident_d).copied(), None);
        rig.advance(300_000);
        let settled = frt.reconcile_once(&pv_d).unwrap();
        assert_eq!(
            (settled.status, settled.closure.as_deref()),
            (JobStatus::Settled, Some("pending_or_unknown/rejected_unapplied"))
        );
        assert_eq!(rig.target.submits_of(&ident_d), 1, "never resent");
        issued.extend([tok_a, tok_b, tok_c, tok_d, tok_e]);
    });

    // The handoff rows join their previews with one equality, closures as proved.
    let closures: Vec<(String, String)> = store_conn(&rig.db)
        .prepare("SELECT t.job_id, t.closure FROM tier_fenced_jobs t JOIN fenced_previews p ON t.job_id = replace(p.job_identity, '.', '-') ORDER BY t.rowid")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let words: Vec<&str> = closures.iter().map(|(_, c)| c.as_str()).collect();
    assert_eq!(words, ["confirmed", "confirmed", "unapplied", "unapplied"]);
    assert_eq!(
        count(
            &rig.db,
            "SELECT COUNT(*) FROM responsibility_log WHERE kind = 'occurrence_closed' AND reason = 'rejected_unapplied'"
        ),
        count(
            &rig.db,
            "SELECT COUNT(*) FROM tier_fenced_jobs WHERE closure = 'unapplied'"
        ),
        "the fenced log and the handoff rows agree"
    );
    // No owner token is stored in clear anywhere in the file.
    let text = rig.all_text();
    for token in &issued {
        assert!(!text.contains(token.as_str()), "a token is stored in clear");
    }
    assert_eq!(checks(&rig.db), ("ok".to_owned(), 0, UNIFIED_STEP));
}

// ---------------------------------------------------------------------------------- suite 3

/// The fenced runtime of `rid` on `core`'s store with the simulated environment.
struct FencedEnv {
    target: SimTarget,
    probe: SimProbe,
    payloads: fenced_support::MemoryPayloads,
    tokens: fenced_support::DetTokens,
    policy: FencedPolicy,
}

impl FencedEnv {
    fn new(db: &Path, clock: Arc<ManualClock>, tag: &str) -> Self {
        let probe = SimProbe::default();
        probe.set_all(&fenced_support::generic_facts());
        Self {
            target: SimTarget::new("target-one", clock, db.to_owned()),
            probe,
            payloads: fenced_support::MemoryPayloads::default(),
            tokens: fenced_support::DetTokens::new(tag),
            policy: FencedPolicy::from_raw(&fenced_support::raw(&fenced_support::generic_policy(
                86_400_000,
            )))
            .unwrap(),
        }
    }
}

/// One machine of the restore proof, populated through the runtimes in every family.
struct Populated {
    a: peer_log_support::Side,
    _peers: (peer_log_support::Side, peer_log_support::Side),
    spent_tier_token: String,
}

#[allow(clippy::too_many_lines)]
fn populated_everywhere(tag: &str) -> Populated {
    use peer_log_support::{
        Side, Wire, advance, grant, heartbeat_row, hold_both, linked, source_row, tick,
    };
    let a = Side::new(&format!("{tag}-a"));
    let b = Side::new(&format!("{tag}-b"));
    let c = Side::new(&format!("{tag}-c"));
    // A first pairing, revoked: its peer key is remembered for ever.
    {
        let wire = Wire::new(&a);
        let mut lp = PairingLoop::new();
        let (_, c_id) = linked(&a, &c, &wire, &mut lp);
        a.core
            .pair_revoke(&a.proof(), &a.crypto(), c.own_id(c_id))
            .unwrap();
    }
    advance(&[&a], 120_000);
    advance(&[&b], a.now_ms() - b.now_ms());
    // The live pairing: a grant delivered, rows replicated both ways, cursors born.
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    grant(&a, b.own_id(b_id), "match-alerts");
    for _ in 0..2 {
        tick(&b, &wire, &mut lp);
        advance(&[&a, &b], 1_000);
    }
    assert_eq!(b.received_grants(), 1);
    heartbeat_row(&b, "node-watchdog");
    source_row(&b, "node-watchdog", "match-alerts", 0, 20);
    heartbeat_row(&a, "node-primary");
    tick(&b, &wire, &mut lp);
    advance(&[&a, &b], 1_000);
    tick(&b, &wire, &mut lp);
    assert_eq!(
        a.rows_of("node-watchdog"),
        2,
        "the joiner's rows replicated once"
    );
    assert_eq!(
        b.rows_of("node-primary"),
        1,
        "the issuer's row replicated once"
    );
    assert!(a.core.store().peer_log_cursor(a_id).unwrap().is_some());

    // The fenced and tiered families on the SAME store (the issuer's).
    let first_s = a.now_ms() / 1000 + 1;
    advance(&[&a, &b], first_s * 1000 - a.now_ms());
    a.core
        .add_responsibility(
            &a.proof(),
            fenced_support::fenced_record(
                "fenced-one",
                first_s * 1000,
                3_600_000,
                3_600_000,
                "target-one",
            ),
        )
        .unwrap();
    // A second responsibility, informational and then revoked through the production
    // `Core::revoke_responsibility`: the restore must carry a NON-NULL `revoked_ms` and the
    // one-shot trigger must still refuse to clear or move it afterwards.
    a.core
        .add_responsibility(&a.proof(), info_record("retired-feed", first_s))
        .unwrap();
    a.core
        .revoke_responsibility(
            &a.proof(),
            &ResponsibilityId::from_text("retired-feed").unwrap(),
        )
        .unwrap();
    let fe = FencedEnv::new(&a.db, a.clock.clone(), tag);
    let world = world_on(&a.db, a.clock.clone(), "fenced-one");
    let tier_tokens = tiered_support::DetTokens::new(&format!("{tag}-tier"));
    let view = NodeView {
        target: &fe.target,
        node: Node::Primary,
    };
    let frt = FencedRuntime::new(
        a.core.store(),
        a.clock.as_ref(),
        FencedPorts {
            target: &view,
            probe: &fe.probe,
            payloads: &fe.payloads,
        },
        fe.policy.clone(),
        "fenced-one",
        Node::Primary,
    )
    .unwrap();
    let console = OwnerConsole::new(a.core.store(), a.clock.as_ref(), &fe.tokens);
    let port = FencedRuntimeHandoff::new(a.core.store(), &frt);
    let rt = TieredRuntime::new(
        a.core.store(),
        a.clock.as_ref(),
        tiered_policy("fenced-one"),
        TieredPorts {
            tier1: &world,
            frontier: &world,
            verifier: &world,
            fenced: &port,
            payloads: &world,
        },
        &tier_tokens,
    );
    rt.seed_guard(
        &expand(&json!({"area": "items"})),
        &expand(&json!({"kind": "required_fields", "fields": ["title"]})),
    )
    .unwrap();
    script_local(&world, &[proposal(rename_rule())]);
    assert_eq!(
        rt.handle(&incident(json!({"incident_id": "l1"})), None)
            .unwrap()
            .status,
        "adopted"
    );
    let sha = rt
        .handle(
            &incident(
                json!({"incident_id": "f1", "files_touched": 3, "class_key": {"area": "dates"}}),
            ),
            None,
        )
        .unwrap()
        .packet_sha256
        .unwrap();
    let spent = rt
        .issue_authorization("node-primary", &sha, &Raw::Int(30), &Raw::Int(600_000))
        .unwrap()
        .token;
    good_frontier(&world, 7);
    assert_eq!(rt.escalate("f1", &spent).unwrap().status, "adopted");
    let sha2 = rt
        .handle(
            &incident(
                json!({"incident_id": "f2", "files_touched": 3, "class_key": {"area": "spare"}}),
            ),
            None,
        )
        .unwrap()
        .packet_sha256
        .unwrap();
    rt.issue_authorization("node-primary", &sha2, &Raw::Int(20), &Raw::Int(600_000))
        .unwrap();
    // A confirmed handoff through the production adapter, and one authorization left unspent.
    let pv = preview_of(&frt);
    let token = console.authorize(&pv, "ack-restore-0001").unwrap();
    let ident: String = store_conn(&a.db)
        .query_row(
            "SELECT job_identity FROM fenced_previews WHERE preview_id = ?1",
            [&pv],
            |r| r.get(0),
        )
        .unwrap();
    let job = port.grant(&pv, &token).unwrap();
    assert_eq!(job, tier_job_id(&ident).unwrap());
    let out = rt
        .handoff_fenced(&handoff("h1", &job, "deterministic"))
        .unwrap();
    assert_eq!(out.closure, Some("confirmed"));
    let pv2 = preview_of(&frt);
    console.authorize(&pv2, "ack-restore-0002").unwrap();
    drop(rt);
    drop(port);
    drop(frt);
    Populated {
        a,
        _peers: (b, c),
        spent_tier_token: spent,
    }
}

/// Every attack on every family, each on its own and then all at once in one transaction:
/// each is refused and nothing changes.
fn attacks(db: &Path, spent_hash: &str) -> Vec<String> {
    let mut sql = Vec::new();
    for t in ATTACKED {
        sql.push(format!("DELETE FROM {t}"));
        sql.push(format!(
            "INSERT OR REPLACE INTO {t} SELECT * FROM {t} LIMIT 1"
        ));
        sql.push(format!("REPLACE INTO {t} SELECT * FROM {t} LIMIT 1"));
    }
    sql.push(format!(
        "UPDATE tier_authorizations SET consumed_ms = NULL WHERE token_hash = '{spent_hash}'"
    ));
    sql.push(
        "UPDATE fenced_authorizations SET consumed_ms = NULL WHERE consumed_ms IS NOT NULL"
            .to_owned(),
    );
    sql.push("UPDATE tier_fenced_jobs SET closure = 'unapplied'".to_owned());
    sql.push("UPDATE responsibilities SET revoked_ms = NULL".to_owned());
    // A revoked responsibility stays revoked: it can neither be cleared nor re-dated.
    sql.push(
        "UPDATE responsibilities SET revoked_ms = NULL WHERE revoked_ms IS NOT NULL".to_owned(),
    );
    sql.push(
        "UPDATE responsibilities SET revoked_ms = revoked_ms + 1 WHERE revoked_ms IS NOT NULL"
            .to_owned(),
    );
    // A revoked peer key is revoked for ever (pairing_schema.sql `revoked_peer_keys_no_change`).
    sql.push("UPDATE revoked_peer_keys SET revoked_ms = revoked_ms + 1".to_owned());
    sql.push(
        "UPDATE revoked_peer_keys SET origin = CASE origin WHEN 'local_owner' THEN 'peer_notice' \
         ELSE 'local_owner' END"
            .to_owned(),
    );
    // A slot binding changes once, `unbound_ms` only (`node_slots_unbind_once`): not its slot,
    // its pairing, or when it was bound.
    sql.push(
        "UPDATE node_slots SET slot = CASE slot WHEN 'node-primary' THEN 'node-watchdog' \
         ELSE 'node-primary' END"
            .to_owned(),
    );
    sql.push("UPDATE node_slots SET bound_ms = bound_ms + 1".to_owned());
    sql.push("UPDATE node_slots SET pairing_id = NULL".to_owned());
    sql.push("UPDATE peer_log_cursors SET through_seq = through_seq - 1".to_owned());
    sql.push("UPDATE pairing_grants SET not_after_ms = not_after_ms + 1".to_owned());
    let c = store_conn(db);
    let mut let_through = Vec::new();
    for s in &sql {
        if c.execute(s, []).is_ok() {
            let_through.push(s.clone());
        }
    }
    // All at once: one transaction with every attack; it must fail and leave nothing behind.
    let batch = format!("BEGIN IMMEDIATE; {}; COMMIT;", sql.join("; "));
    assert!(
        c.execute_batch(&batch).is_err(),
        "the combined attack is refused"
    );
    let _ = c.execute_batch("ROLLBACK");
    // The batch stops at its first refusal, so also run every attack inside ONE open transaction,
    // statement by statement: an ABORT undoes only its own statement, so each later attack is
    // still attempted after the earlier ones were refused, and the commit changes nothing.
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    for s in &sql {
        if c.execute(s, []).is_ok() {
            let_through.push(format!("(inside one transaction) {s}"));
        }
    }
    c.execute_batch("COMMIT").unwrap();
    let_through
}

/// Suite 3: the 25-table page-copy restore and the simultaneous adversarial guard proof.
#[test]
fn twenty_five_table_vacuum_into_restore_with_every_family_guard_refusing() {
    let p = populated_everywhere("e2e25");
    let db = p.a.db.clone();
    for t in FAMILY_TABLES {
        let n = count(&db, &format!("SELECT COUNT(*) FROM {t}"));
        assert!(n > 0, "{t} is populated through the runtimes ({n} rows)");
    }
    assert!(count(&db, "SELECT COUNT(*) FROM pairings WHERE state = 'revoked'") >= 1);
    assert!(count(&db, "SELECT COUNT(*) FROM pairings WHERE state = 'active'") >= 1);
    let want = p.a.core.store().dump_hash().unwrap();
    let dump = p.a.core.store().canonical_dump().unwrap();
    let headers: Vec<&str> = dump.lines().filter(|l| l.starts_with("# ")).collect();
    let expected: Vec<String> = DUMPED_TABLES.iter().map(|t| format!("# {t}")).collect();
    assert_eq!(
        headers, expected,
        "the 25 DUMPED tables, by name and in order"
    );
    assert_eq!(
        &DUMPED_TABLES[11..],
        &FAMILY_TABLES[..],
        "the steps 13 to 17 tables are the last 14 of the dump"
    );
    assert_eq!(ATTACKED, FAMILY_TABLES, "every populated table is attacked");
    assert!(
        count(
            &db,
            "SELECT COUNT(*) FROM responsibilities WHERE revoked_ms IS NOT NULL"
        ) >= 1,
        "a revoked responsibility rides the restore"
    );
    assert!(
        count(
            &db,
            "SELECT COUNT(*) FROM responsibilities WHERE revoked_ms IS NULL"
        ) >= 1,
        "and an active one"
    );
    let seq = sequences(&db);
    assert!(!seq.is_empty());

    let snap: PathBuf = p.a.dir.join("e2e-snap.db");
    endora_persistence::snapshot(&db, &snap).unwrap();
    assert_eq!(checks(&snap), ("ok".to_owned(), 0, UNIFIED_STEP));
    assert_eq!(sequences(&snap), seq, "every sqlite_sequence row");
    let now = p.a.now_ms();
    let restored = Core::open(snap.to_str().unwrap(), Arc::new(ManualClock::new(now))).unwrap();
    assert_eq!(
        restored.store().dump_hash().unwrap(),
        want,
        "the same decided state"
    );
    assert_eq!(restored.store().canonical_dump().unwrap(), dump);
    drop(restored);

    let spent_hash = sha256_hex(p.spent_tier_token.as_bytes());
    let through = attacks(&snap, &spent_hash);
    assert!(through.is_empty(), "attacks let through: {through:#?}");
    let restored = Core::open(snap.to_str().unwrap(), Arc::new(ManualClock::new(now))).unwrap();
    assert_eq!(
        restored.store().dump_hash().unwrap(),
        want,
        "the refusals changed nothing"
    );
    drop(restored);
    assert_eq!(sequences(&snap), seq);
    assert_eq!(checks(&snap), ("ok".to_owned(), 0, UNIFIED_STEP));
    // And the live file is untouched by the restore proof.
    assert_eq!(p.a.core.store().dump_hash().unwrap(), want);
}
