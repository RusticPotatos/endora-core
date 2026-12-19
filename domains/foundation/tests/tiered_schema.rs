//! Schema step 17 on this stack (`migrate_tiered_escalation`, Slice 7d, work #317 on the certified
//! #304; unified step 17 after #313, #321 and #316 per work #306 CF10): five STRICT tables, three indexes and 28
//! triggers, added to step 13 and nothing else. The DDL is the certified `schema16.sql` byte for
//! byte (its SHA-256 is pinned here). The store itself refuses what the tiered contract forbids,
//! on a direct write as well as through the runtime, under `foreign_keys = ON` and
//! `recursive_triggers = 0`: every one of the 28 triggers is shown refusing with its own words, and
//! every REPLACE, removal, cross-responsibility adoption, over-cap use, frontier guard without an
//! accepted call, verified fail-closed outcome and write after a reached revocation is refused
//! with the file left unchanged.
//!
//! This file holds the ONE literal pin of the schema version (work #306, simplification S6):
//! every other test compares with `SCHEMA_VERSION`, so the next step bumps one line here.

mod fenced_support;
mod tiered_support;

use std::path::PathBuf;
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::infrastructure::{ManualClock, SCHEMA_VERSION, sha256_hex};
use fenced_support::fenced_record;
use rusqlite::Connection;
use tiered_support::{OWNER_TOKEN, info_record};

/// The step-17 DDL as compiled into the store.
const STEP: &str = include_str!("../src/infrastructure/tiered_schema.sql");
/// The certified `schema16.sql` of work #304 (`sha256:` prefixed, so no bare digest is in git).
const CERTIFIED: &str = "sha256:c72efdccb3b831d881f6c6acce845deae221a36f432bb6abea5c335dee355ceb";

const F: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;
const RID: &str = "resp-a";
const FENCED: &str = "fenced-s";

#[test]
fn the_schema_version_is_seventeen() {
    // The one literal pin (S6).
    assert_eq!(SCHEMA_VERSION, 17);
}

#[test]
fn the_step_ddl_is_the_certified_artifact_byte_for_byte() {
    assert_eq!(format!("sha256:{}", sha256_hex(STEP.as_bytes())), CERTIFIED);
    assert!(STEP.is_ascii());
    for word in ["DROP ", "ALTER ", "PRAGMA ", "VACUUM"] {
        assert!(!STEP.contains(word), "the step holds no {word}");
    }
}

struct Lab {
    dir: PathBuf,
    db: PathBuf,
    core: Core,
    remove: std::cell::Cell<bool>,
}

impl Lab {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("tiered-schema-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let core = Core::open(db.to_str().unwrap(), Arc::new(ManualClock::new(F))).unwrap();
        core.enroll_owner(OWNER_TOKEN).unwrap();
        let proof = core.authenticate_owner(OWNER_TOKEN).unwrap();
        core.add_responsibility(&proof, info_record(RID, F))
            .unwrap();
        core.add_responsibility(&proof, info_record("resp-b", F))
            .unwrap();
        core.add_responsibility(&proof, fenced_record(FENCED, F, HOUR, HOUR, "target-one"))
            .unwrap();
        Self {
            dir,
            db,
            core,
            remove: std::cell::Cell::new(true),
        }
    }

    fn keep(self) -> (PathBuf, PathBuf) {
        self.remove.set(false);
        (self.dir.clone(), self.db.clone())
    }

    fn raw(&self) -> Connection {
        let c = Connection::open(&self.db).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        c.pragma_update(None, "recursive_triggers", "OFF").unwrap();
        c
    }

    fn dump(&self) -> String {
        self.core.store().dump_hash().unwrap()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        if self.remove.get() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn names(c: &Connection, kind: &str) -> Vec<String> {
    c.prepare(
        "SELECT name FROM sqlite_master WHERE type = ?1 AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .unwrap()
    .query_map([kind], |r| r.get(0))
    .unwrap()
    .collect::<Result<Vec<String>, _>>()
    .unwrap()
}

fn tier(names: Vec<String>) -> Vec<String> {
    names
        .into_iter()
        .filter(|n| n.starts_with("tier_"))
        .collect()
}

const TRIGGERS: [&str; 28] = [
    "tier_authorizations_born_unconsumed",
    "tier_authorizations_consume_once",
    "tier_authorizations_no_removal",
    "tier_authorizations_no_replace",
    "tier_authorizations_not_after_expiry",
    "tier_calls_born_open",
    "tier_calls_complete_once",
    "tier_calls_frontier_needs_authorization",
    "tier_calls_local_costs_nothing",
    "tier_calls_no_removal",
    "tier_calls_no_replace",
    "tier_calls_one_frontier_per_token",
    "tier_fenced_jobs_born_open",
    "tier_fenced_jobs_close_once",
    "tier_fenced_jobs_no_removal",
    "tier_fenced_jobs_no_replace",
    "tier_fenced_jobs_only_fenced",
    "tier_guards_born_active",
    "tier_guards_frontier_needs_accepted_call",
    "tier_guards_frontier_needs_authorization",
    "tier_guards_no_removal",
    "tier_guards_no_replace",
    "tier_guards_retire_once",
    "tier_outcomes_adoption_needs_guard",
    "tier_outcomes_frontier_needs_call",
    "tier_outcomes_no_change",
    "tier_outcomes_no_removal",
    "tier_outcomes_no_replace",
];

const TABLES: [&str; 5] = [
    "tier_authorizations",
    "tier_calls",
    "tier_fenced_jobs",
    "tier_guards",
    "tier_outcomes",
];

#[test]
fn the_step_adds_exactly_five_strict_tables_three_indexes_and_28_triggers() {
    let lab = Lab::new("census");
    let c = lab.raw();
    assert_eq!(tier(names(&c, "table")), TABLES);
    assert_eq!(
        tier(names(&c, "index")),
        [
            "tier_calls_by_class",
            "tier_guards_by_class",
            "tier_outcomes_by_class"
        ]
    );
    assert_eq!(tier(names(&c, "trigger")), TRIGGERS);
    for table in TABLES {
        let sql: String = c
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |r| r.get(0),
            )
            .unwrap();
        assert!(sql.trim_end().ends_with("STRICT"), "{table} is STRICT");
    }
}

#[test]
fn the_dump_covers_the_five_new_tables_after_the_fenced_ones() {
    let lab = Lab::new("dump");
    let dump = lab.core.store().canonical_dump().unwrap();
    let headers: Vec<&str> = dump.lines().filter(|l| l.starts_with("# ")).collect();
    assert_eq!(headers.len(), 25);
    assert_eq!(
        &headers[20..],
        [
            "# tier_guards",
            "# tier_authorizations",
            "# tier_calls",
            "# tier_outcomes",
            "# tier_fenced_jobs",
        ]
    );
}

// ---------------------------------------------------------------------------- the population

fn h(label: &str) -> String {
    sha256_hex(label.as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn guard(
    c: &Connection,
    id: &str,
    rid: &str,
    sig: &str,
    rule: &str,
    tier: i64,
    packet: Option<&str>,
    at: i64,
) -> rusqlite::Result<usize> {
    c.execute(
        "INSERT INTO tier_guards (guard_id, responsibility_id, class_sig, kind, rule, entries, source_tier, packet_sha256, replay_ok, replay_model_calls, registered_ms) VALUES (?1,?2,?3,'required_fields',?4,1,?5,?6,1,0,?7)",
        rusqlite::params![id, rid, h(sig), rule, tier, packet.map(h), at],
    )
}

fn auth(c: &Connection, token: &str, rid: &str, packet: &str, cap: i64) -> rusqlite::Result<usize> {
    c.execute(
        "INSERT INTO tier_authorizations (token_hash, responsibility_id, packet_sha256, max_cloud_units, expires_ms, issued_ms, owner_ack) VALUES (?1,?2,?3,?4,?5,?6,'owner')",
        rusqlite::params![h(token), rid, h(packet), cap, F + HOUR, F],
    )
}

fn consume(c: &Connection, token: &str, at: i64) -> rusqlite::Result<usize> {
    c.execute(
        "UPDATE tier_authorizations SET consumed_ms = ?1 WHERE token_hash = ?2",
        rusqlite::params![at, h(token)],
    )
}

#[allow(clippy::too_many_arguments)]
fn call(
    c: &Connection,
    id: &str,
    inc: &str,
    sig: &str,
    tier: i64,
    token: Option<&str>,
    packet: Option<&str>,
    cap: i64,
    at: i64,
) -> rusqlite::Result<usize> {
    c.execute(
        "INSERT INTO tier_calls (call_id, responsibility_id, incident_id, class_sig, tier, model_profile, family, token_hash, packet_sha256, cap_units, intent_ms) VALUES (?1,?2,?3,?4,?5,'p','fam',?6,?7,?8,?9)",
        rusqlite::params![id, RID, inc, h(sig), tier, token.map(h), packet.map(h), cap, at],
    )
}

fn complete(
    c: &Connection,
    id: &str,
    units: i64,
    outcome: &str,
    at: i64,
) -> rusqlite::Result<usize> {
    c.execute(
        "UPDATE tier_calls SET completed_ms = ?1, units_used = ?2, outcome = ?3 WHERE call_id = ?4",
        rusqlite::params![at, units, outcome, id],
    )
}

#[allow(clippy::too_many_arguments)]
fn outcome(
    c: &Connection,
    inc: &str,
    rid: &str,
    sig: &str,
    tier: i64,
    status: &str,
    calls: i64,
    units: i64,
    verified: i64,
    guard: Option<&str>,
) -> rusqlite::Result<usize> {
    c.execute(
        "INSERT INTO tier_outcomes (incident_id, responsibility_id, class_sig, resolved_tier, status, reason, model_calls, cloud_units, verified, recurrence, complexity_delta, guard_id, at_ms) VALUES (?1,?2,?3,?4,?5,'r',?6,?7,?8,0,0,?9,?10)",
        rusqlite::params![inc, rid, h(sig), tier, status, calls, units, verified, guard, F + 9000],
    )
}

fn job(c: &Connection, id: &str, rid: &str, at: i64) -> rusqlite::Result<usize> {
    c.execute(
        "INSERT INTO tier_fenced_jobs (job_id, responsibility_id, incident_id, intent_ms) VALUES (?1,?2,'h',?3)",
        rusqlite::params![id, rid, at],
    )
}

const RULE: &str = r#"{"fields":["a"],"kind":"required_fields"}"#;

/// Every table populated: a seeded guard retired by a local adoption, a frontier adoption with
/// its consumed authorization and accepted call, an unspent authorization, a rejected frontier
/// call on a third consumed authorization, an open local call, a fail-closed outcome, and one
/// closed and one open fenced job.
fn populated(name: &str) -> Lab {
    let lab = Lab::new(name);
    let c = lab.raw();
    guard(&c, "s-seed", RID, "A", RULE, 0, None, F).unwrap();
    auth(&c, "tok1", RID, "pkt1", 30).unwrap();
    consume(&c, "tok1", F + 1000).unwrap();
    auth(&c, "tok2", RID, "pkt2", 30).unwrap();
    auth(&c, "tok3", RID, "pkt3", 30).unwrap();
    consume(&c, "tok3", F + 1000).unwrap();
    call(&c, "c-local", "inc-1", "A", 1, None, None, 0, F).unwrap();
    complete(&c, "c-local", 0, "accepted", F + 100).unwrap();
    call(
        &c,
        "c-front",
        "inc-2",
        "B",
        2,
        Some("tok1"),
        Some("pkt1"),
        30,
        F + 1000,
    )
    .unwrap();
    complete(&c, "c-front", 20, "accepted", F + 1500).unwrap();
    call(
        &c,
        "c-rej",
        "inc-4",
        "C",
        2,
        Some("tok3"),
        Some("pkt3"),
        30,
        F + 1000,
    )
    .unwrap();
    complete(&c, "c-rej", 7, "rejected", F + 1500).unwrap();
    call(&c, "c-open", "inc-5", "A", 1, None, None, 0, F + 2000).unwrap();
    guard(&c, "g-local", RID, "A", RULE, 1, None, F + 2000).unwrap();
    guard(&c, "g-front", RID, "B", RULE, 2, Some("pkt1"), F + 3000).unwrap();
    c.execute(
        "UPDATE tier_guards SET retired_ms = ?1, retired_by = 'g-local' WHERE guard_id = 's-seed'",
        [F + 2000],
    )
    .unwrap();
    outcome(
        &c,
        "inc-1",
        RID,
        "A",
        1,
        "adopted",
        1,
        0,
        1,
        Some("g-local"),
    )
    .unwrap();
    outcome(
        &c,
        "inc-2",
        RID,
        "B",
        2,
        "adopted",
        2,
        20,
        1,
        Some("g-front"),
    )
    .unwrap();
    outcome(&c, "inc-3", RID, "A", 1, "fail_closed", 1, 0, 0, None).unwrap();
    job(&c, "job-1", FENCED, F + 4000).unwrap();
    c.execute(
        "UPDATE tier_fenced_jobs SET closure = 'confirmed', closed_ms = ?1 WHERE job_id = 'job-1'",
        [F + 5000],
    )
    .unwrap();
    job(&c, "job-2", FENCED, F + 4000).unwrap();
    outcome(&c, "h-1", FENCED, "H", 0, "handed_off", 0, 0, 0, None).unwrap();
    drop(c);
    lab
}

fn err_text(r: rusqlite::Result<usize>) -> String {
    match r {
        Ok(n) => format!("NOT REFUSED ({n} rows)"),
        Err(e) => e.to_string(),
    }
}

type Case = (
    &'static str,
    &'static str,
    fn(&Connection) -> rusqlite::Result<usize>,
);

/// Each of the 28 triggers refuses on its own, with its own words (cases chosen so that no other
/// guard is in the way; where two triggers guard the same write, the other one is dropped inside
/// a transaction that is rolled back, so the file is never changed).
#[test]
fn every_trigger_refuses_with_its_own_words() {
    let lab = populated("each");
    let cases: [Case; 28] = [
        ("tier_guards_no_replace", "guards are never replaced", |c| {
            guard(c, "s-seed", RID, "Z", RULE, 0, None, F)
        }),
        ("tier_guards_born_active", "a guard is born active", |c| {
            c.execute(&format!("INSERT INTO tier_guards (guard_id, responsibility_id, class_sig, kind, rule, entries, source_tier, packet_sha256, replay_ok, replay_model_calls, registered_ms, retired_ms, retired_by) VALUES ('g-new','{RID}','{}','required_fields','{RULE}',1,0,NULL,1,0,{F},{F},'g-local')", h("Z")), [])
        }),
        (
            "tier_guards_frontier_needs_authorization",
            "a frontier guard needs a consumed authorization",
            |c| {
                c.execute_batch("DROP TRIGGER tier_guards_frontier_needs_accepted_call")
                    .unwrap();
                guard(c, "g-new", RID, "B", RULE, 2, Some("pkt2"), F + 9000)
            },
        ),
        (
            "tier_guards_frontier_needs_accepted_call",
            "a frontier guard needs an accepted frontier call",
            |c| guard(c, "g-new", RID, "C", RULE, 2, Some("pkt3"), F + 9000),
        ),
        ("tier_guards_retire_once", "a guard changes once", |c| {
            c.execute("UPDATE tier_guards SET retired_ms = retired_ms + 1, retired_by = 'g-front' WHERE guard_id = 's-seed'", [])
        }),
        ("tier_guards_no_removal", "guards are never removed", |c| {
            c.execute("DELETE FROM tier_guards WHERE guard_id = 'g-local'", [])
        }),
        (
            "tier_authorizations_no_replace",
            "authorizations are never replaced",
            |c| auth(c, "tok2", RID, "pkt2", 30),
        ),
        (
            "tier_authorizations_born_unconsumed",
            "an authorization is born unconsumed",
            |c| {
                c.execute(&format!("INSERT INTO tier_authorizations (token_hash, responsibility_id, packet_sha256, max_cloud_units, expires_ms, issued_ms, owner_ack, consumed_ms) VALUES ('{}','{RID}','{}',5,{},{F},'owner',{F})", h("tok9"), h("pkt9"), F + HOUR), [])
            },
        ),
        (
            "tier_authorizations_consume_once",
            "an authorization changes once",
            |c| consume(c, "tok1", F + 2000),
        ),
        (
            "tier_authorizations_not_after_expiry",
            "an expired authorization is never consumed",
            |c| consume(c, "tok2", F + HOUR + 1),
        ),
        (
            "tier_authorizations_no_removal",
            "authorizations are never removed",
            |c| c.execute("DELETE FROM tier_authorizations", []),
        ),
        ("tier_calls_no_replace", "calls are never replaced", |c| {
            call(c, "c-open", "inc-5", "A", 1, None, None, 0, F + 2000)
        }),
        ("tier_calls_born_open", "a call row is the intent", |c| {
            c.execute(&format!("INSERT INTO tier_calls (call_id, responsibility_id, incident_id, class_sig, tier, model_profile, family, cap_units, intent_ms, completed_ms, units_used, outcome) VALUES ('c-new','{RID}','inc-9','{}',1,'p','fam',0,{F},{F},0,'accepted')", h("A")), [])
        }),
        (
            "tier_calls_frontier_needs_authorization",
            "a frontier call needs a consumed authorization",
            |c| {
                call(
                    c,
                    "c-new",
                    "inc-9",
                    "B",
                    2,
                    Some("tok2"),
                    Some("pkt2"),
                    30,
                    F + 2000,
                )
            },
        ),
        (
            "tier_calls_one_frontier_per_token",
            "one authorization pays for one frontier call",
            |c| {
                call(
                    c,
                    "c-new",
                    "inc-9",
                    "B",
                    2,
                    Some("tok1"),
                    Some("pkt1"),
                    30,
                    F + 2000,
                )
            },
        ),
        ("tier_calls_complete_once", "a call completes once", |c| {
            complete(c, "c-local", 0, "rejected", F + 3000)
        }),
        (
            "tier_calls_local_costs_nothing",
            "a local call costs 0 cloud units",
            |c| complete(c, "c-open", 5, "rejected", F + 3000),
        ),
        ("tier_calls_no_removal", "calls are never removed", |c| {
            c.execute("DELETE FROM tier_calls WHERE call_id = 'c-open'", [])
        }),
        (
            "tier_outcomes_no_replace",
            "outcomes are never replaced",
            |c| outcome(c, "inc-3", RID, "A", 1, "fail_closed", 1, 0, 0, None),
        ),
        (
            "tier_outcomes_frontier_needs_call",
            "a verified frontier outcome needs an accepted frontier call",
            |c| outcome(c, "inc-9", RID, "B", 2, "resolved", 2, 5, 1, None),
        ),
        (
            "tier_outcomes_adoption_needs_guard",
            "an adoption needs a guard",
            |c| outcome(c, "inc-9", RID, "A", 1, "adopted", 1, 0, 1, Some("g-none")),
        ),
        ("tier_outcomes_no_change", "an outcome never changes", |c| {
            c.execute(
                "UPDATE tier_outcomes SET reason = 'x' WHERE incident_id = 'inc-3'",
                [],
            )
        }),
        (
            "tier_outcomes_no_removal",
            "outcomes are never removed",
            |c| c.execute("DELETE FROM tier_outcomes WHERE incident_id = 'inc-3'", []),
        ),
        (
            "tier_fenced_jobs_no_replace",
            "a job is submitted at most once",
            |c| job(c, "job-1", FENCED, F + 6000),
        ),
        (
            "tier_fenced_jobs_only_fenced",
            "a handoff belongs to a fenced responsibility",
            |c| job(c, "job-9", RID, F + 6000),
        ),
        (
            "tier_fenced_jobs_born_open",
            "a job row is the intent",
            |c| {
                c.execute(&format!("INSERT INTO tier_fenced_jobs (job_id, responsibility_id, incident_id, intent_ms, closure, closed_ms) VALUES ('job-9','{FENCED}','h',{F},'confirmed',{F})"), [])
            },
        ),
        ("tier_fenced_jobs_close_once", "a job closes once", |c| {
            c.execute(
                "UPDATE tier_fenced_jobs SET closure = 'unapplied' WHERE job_id = 'job-1'",
                [],
            )
        }),
        (
            "tier_fenced_jobs_no_removal",
            "jobs are never removed",
            |c| c.execute("DELETE FROM tier_fenced_jobs WHERE job_id = 'job-2'", []),
        ),
    ];
    let before = lab.dump();
    let mut seen = Vec::new();
    for (trigger, words, case) in cases {
        let c = lab.raw();
        c.execute_batch("BEGIN").unwrap();
        let text = err_text(case(&c));
        c.execute_batch("ROLLBACK").unwrap();
        assert!(text.contains(words), "{trigger}: {text}");
        seen.push(trigger);
    }
    seen.sort_unstable();
    assert_eq!(seen, TRIGGERS, "one case per trigger");
    assert_eq!(lab.dump(), before);
    assert_eq!(
        tier(names(&lab.raw(), "trigger")).len(),
        28,
        "the dropped trigger came back"
    );
}

/// The certified attacks beyond one trigger each: REPLACE in both spellings on every table,
/// removal, a cross-responsibility or wrong-tier adoption, an accepted call over its cap, a
/// frontier guard without an accepted call, a verified fail-closed outcome, cloud units on a
/// local tier, a local call carrying a token, a packet or a cap, a model guard that reports, a
/// malformed `retired_by`, and a fenced job at or after the revocation instant.
#[test]
fn the_certified_attacks_are_refused_and_change_nothing() {
    let lab = populated("attacks");
    let before = lab.dump();
    let c = lab.raw();
    let attacks: Vec<String> = vec![
        "INSERT OR REPLACE INTO tier_guards SELECT * FROM tier_guards WHERE guard_id = 's-seed'".into(),
        "REPLACE INTO tier_authorizations SELECT token_hash, responsibility_id, packet_sha256, max_cloud_units, expires_ms, issued_ms, owner_ack, NULL FROM tier_authorizations".into(),
        "INSERT OR REPLACE INTO tier_calls SELECT * FROM tier_calls WHERE call_id = 'c-front'".into(),
        "INSERT OR REPLACE INTO tier_outcomes SELECT * FROM tier_outcomes WHERE incident_id = 'inc-1'".into(),
        "INSERT OR REPLACE INTO tier_fenced_jobs SELECT * FROM tier_fenced_jobs WHERE job_id = 'job-1'".into(),
        "UPDATE OR REPLACE tier_guards SET guard_id = 'g-front' WHERE guard_id = 'g-local'".into(),
        "UPDATE OR REPLACE tier_calls SET call_id = 'c-front' WHERE call_id = 'c-open'".into(),
        "UPDATE OR REPLACE tier_fenced_jobs SET job_id = 'job-1' WHERE job_id = 'job-2'".into(),
        "UPDATE tier_authorizations SET consumed_ms = NULL".into(),
        "DELETE FROM tier_guards".into(),
        "DELETE FROM tier_outcomes".into(),
        "DELETE FROM tier_fenced_jobs".into(),
        format!("INSERT INTO tier_outcomes (incident_id, responsibility_id, class_sig, resolved_tier, status, reason, model_calls, cloud_units, verified, recurrence, complexity_delta, guard_id, at_ms) VALUES ('x1','resp-b','{}',2,'adopted','r',2,20,1,0,0,'g-front',{F})", h("B")),
        format!("INSERT INTO tier_outcomes (incident_id, responsibility_id, class_sig, resolved_tier, status, reason, model_calls, cloud_units, verified, recurrence, complexity_delta, guard_id, at_ms) VALUES ('x2','{RID}','{}',1,'adopted','r',2,0,1,0,0,'g-front',{F})", h("B")),
        format!("INSERT INTO tier_outcomes (incident_id, responsibility_id, class_sig, resolved_tier, status, reason, model_calls, cloud_units, verified, recurrence, complexity_delta, guard_id, at_ms) VALUES ('x3','{RID}','{}',2,'adopted','r',2,20,1,0,0,'g-front',{F})", h("A")),
        format!("INSERT INTO tier_outcomes (incident_id, responsibility_id, class_sig, resolved_tier, status, reason, model_calls, cloud_units, verified, recurrence, complexity_delta, guard_id, at_ms) VALUES ('inc-2b','resp-b','{}',2,'resolved','r',2,20,1,0,0,NULL,{F})", h("B")),
        format!("INSERT INTO tier_outcomes (incident_id, responsibility_id, class_sig, resolved_tier, status, reason, model_calls, cloud_units, verified, recurrence, complexity_delta, guard_id, at_ms) VALUES ('x4','{RID}','{}',1,'fail_closed','r',1,0,1,0,0,NULL,{F})", h("A")),
        format!("INSERT INTO tier_outcomes (incident_id, responsibility_id, class_sig, resolved_tier, status, reason, model_calls, cloud_units, verified, recurrence, complexity_delta, guard_id, at_ms) VALUES ('x5','{RID}','{}',1,'fail_closed','r',1,9,0,0,0,NULL,{F})", h("A")),
        format!("INSERT INTO tier_outcomes (incident_id, responsibility_id, class_sig, resolved_tier, status, reason, model_calls, cloud_units, verified, recurrence, complexity_delta, guard_id, at_ms) VALUES ('x6','{RID}','{}',0,'resolved','r',1,0,1,0,0,NULL,{F})", h("A")),
        format!("INSERT INTO tier_calls (call_id, responsibility_id, incident_id, class_sig, tier, model_profile, family, token_hash, packet_sha256, cap_units, intent_ms) VALUES ('c-x1','{RID}','i','{}',1,'p','fam','{}',NULL,0,{F})", h("A"), h("tok2")),
        format!("INSERT INTO tier_calls (call_id, responsibility_id, incident_id, class_sig, tier, model_profile, family, token_hash, packet_sha256, cap_units, intent_ms) VALUES ('c-x2','{RID}','i','{}',1,'p','fam',NULL,'{}',0,{F})", h("A"), h("pkt2")),
        format!("INSERT INTO tier_calls (call_id, responsibility_id, incident_id, class_sig, tier, model_profile, family, token_hash, packet_sha256, cap_units, intent_ms) VALUES ('c-x3','{RID}','i','{}',1,'p','fam',NULL,NULL,5,{F})", h("A")),
        format!("INSERT INTO tier_guards (guard_id, responsibility_id, class_sig, kind, rule, entries, source_tier, packet_sha256, replay_ok, replay_model_calls, registered_ms) VALUES ('g-rep','{RID}','{}','required_fields','{{\"fields\":[\"a\"],\"kind\":\"required_fields\",\"on_fail\":\"report\"}}',1,1,NULL,1,0,{F})", h("A")),
        format!("INSERT INTO tier_guards (guard_id, responsibility_id, class_sig, kind, rule, entries, source_tier, packet_sha256, replay_ok, replay_model_calls, registered_ms) VALUES ('g-noreplay','{RID}','{}','required_fields','{RULE}',1,1,NULL,0,0,{F})", h("A")),
        format!("INSERT INTO tier_guards (guard_id, responsibility_id, class_sig, kind, rule, entries, source_tier, packet_sha256, replay_ok, replay_model_calls, registered_ms) VALUES ('g-calls','{RID}','{}','required_fields','{RULE}',1,0,NULL,1,1,{F})", h("A")),
        format!("INSERT INTO tier_guards (guard_id, responsibility_id, class_sig, kind, rule, entries, source_tier, packet_sha256, replay_ok, replay_model_calls, registered_ms) VALUES ('g-orphan','{RID}','{}','required_fields','{RULE}',1,2,'{}',1,0,{F})", h("C"), h("pkt3")),
        "UPDATE tier_guards SET retired_ms = registered_ms, retired_by = 'Bad Id!' WHERE guard_id = 'g-front'".into(),
    ];
    for sql in &attacks {
        assert!(c.execute(sql, []).is_err(), "must be refused: {sql}");
    }
    assert!(
        call(&c, "c-x4", "inc-6", "D", 2, None, None, 0, F).is_err(),
        "a frontier call carries a token, a packet and a cap"
    );
    drop(c);
    assert_eq!(lab.dump(), before, "the refusals changed nothing");
    // An accepted call never used more than its cap (an over-budget one records what it used).
    let lab2 = populated("attacks2");
    let c = lab2.raw();
    auth(&c, "tok7", RID, "pkt7", 10).unwrap();
    consume(&c, "tok7", F + 1000).unwrap();
    call(
        &c,
        "c-7",
        "inc-7",
        "E",
        2,
        Some("tok7"),
        Some("pkt7"),
        10,
        F + 1000,
    )
    .unwrap();
    assert!(
        complete(&c, "c-7", 11, "accepted", F + 2000).is_err(),
        "over the cap"
    );
    assert!(complete(&c, "c-7", 11, "over_budget", F + 2000).is_ok());
    drop(c);

    // A fenced job at or after the revocation instant is refused; one before it is allowed.
    let lab3 = populated("revoked");
    let c = lab3.raw();
    c.execute(
        "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = ?2",
        rusqlite::params![F + 10_000, FENCED],
    )
    .unwrap();
    let base = lab3.dump();
    assert!(
        job(&c, "job-late", FENCED, F + 10_000).is_err(),
        "at the instant"
    );
    assert!(
        job(&c, "job-later", FENCED, F + 20_000).is_err(),
        "after it"
    );
    assert_eq!(lab3.dump(), base);
    assert!(job(&c, "job-early", FENCED, F + 9_999).is_ok(), "before it");
}

#[test]
fn a_configured_watch_may_report_and_a_store_connection_keeps_the_pragmas() {
    let lab = populated("watch");
    let c = lab.raw();
    let report = r#"{"field":"age","high":60,"kind":"bounded_range","low":0,"on_fail":"report"}"#;
    assert_eq!(
        guard(&c, "s-watch", RID, "W", report, 0, None, F).unwrap(),
        1
    );
    drop(c);
    let c = lab.core.store().db().lock().unwrap();
    let fk: i64 = c
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    let rec: i64 = c
        .query_row("PRAGMA recursive_triggers", [], |r| r.get(0))
        .unwrap();
    assert_eq!((fk, rec), (1, 0));
}

// ---------------------------------------------------------------------------- migration

fn version(p: &std::path::Path) -> i64 {
    Connection::open(p)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

/// Takes a current file back to a schema-16 shape: the step's objects dropped, version 16.
fn to_schema_16(p: &std::path::Path) {
    let c = Connection::open(p).unwrap();
    for t in tier(names(&c, "trigger")) {
        c.execute_batch(&format!("DROP TRIGGER {t}")).unwrap();
    }
    for i in tier(names(&c, "index")) {
        c.execute_batch(&format!("DROP INDEX {i}")).unwrap();
    }
    for t in TABLES {
        c.execute_batch(&format!("DROP TABLE {t}")).unwrap();
    }
    c.execute_batch("PRAGMA user_version = 16;").unwrap();
}

#[test]
fn a_schema_16_file_gains_the_five_tables_empty_and_keeps_its_state() {
    let lab = Lab::new("v16");
    let rows: i64 = lab
        .raw()
        .query_row("SELECT COUNT(*) FROM responsibilities", [], |r| r.get(0))
        .unwrap();
    let (dir, db) = lab.keep();
    to_schema_16(&db);
    assert_eq!(version(&db), 16);
    assert!(tier(names(&Connection::open(&db).unwrap(), "table")).is_empty());
    let core = Core::open(db.to_str().unwrap(), Arc::new(ManualClock::new(F))).unwrap();
    assert_eq!(version(&db), SCHEMA_VERSION);
    assert!(core.verify_evidence().unwrap().broken.is_none());
    let c = Connection::open(&db).unwrap();
    assert_eq!(tier(names(&c, "table")), TABLES);
    assert_eq!(tier(names(&c, "trigger")).len(), 28);
    assert_eq!(tier(names(&c, "index")).len(), 3);
    let after: i64 = c
        .query_row("SELECT COUNT(*) FROM responsibilities", [], |r| r.get(0))
        .unwrap();
    assert_eq!(after, rows, "no existing row touched");
    for t in TABLES {
        let n: i64 = c
            .query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "{t} starts empty");
    }
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_step_rolls_the_whole_upgrade_back_to_16() {
    let (dir, db) = Lab::new("rollback").keep();
    to_schema_16(&db);
    Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE VIEW tier_guards AS SELECT 1 AS guard_id;")
        .unwrap();
    let opened = Core::open(db.to_str().unwrap(), Arc::new(ManualClock::new(F)));
    assert!(opened.is_err(), "the upgrade fails");
    assert_eq!(version(&db), 16, "nothing of the step stays");
    let c = Connection::open(&db).unwrap();
    assert!(tier(names(&c, "trigger")).is_empty());
    assert!(tier(names(&c, "table")).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn running_the_step_again_on_a_populated_file_changes_nothing() {
    let lab = populated("rerun");
    let before = lab.dump();
    let c = lab.raw();
    let schema = |c: &Connection| -> Vec<(String, String)> {
        c.prepare("SELECT name, coalesce(sql, '') FROM sqlite_master ORDER BY name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let shape = schema(&c);
    let changes = c.total_changes();
    c.execute_batch(STEP).unwrap();
    c.execute_batch(STEP).unwrap();
    assert_eq!(c.total_changes(), changes, "0 row changes");
    assert_eq!(schema(&c), shape, "the same schema");
    drop(c);
    assert_eq!(lab.dump(), before);
}
