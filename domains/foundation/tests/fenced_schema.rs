//! Schema step 16 on this stack (`migrate_fenced_effects`, Slice 7c, work #316 on the certified #300;
//! the unified step 16 after #313's step 14 and #321's step 15, work #306): two STRICT tables, fifteen triggers and one
//! index, added to step 13 and nothing else. The DDL is the certified `schema15.sql` byte for byte
//! (its SHA-256 is pinned here). The store itself refuses what the fenced contract forbids, on a
//! direct INSERT as well as through the runtime: the 22 live adversarial attacks of the
//! certification are each refused here with the file left unchanged, and every one of the fifteen
//! triggers is shown refusing on its own.
//!
//! The ONE literal pin of the schema version (work #306, simplification S6) moved with the next
//! step to `tests/tiered_schema.rs`: every test here compares with `SCHEMA_VERSION`.

mod fenced_support;

use endora_foundation::application::Core;
use endora_foundation::domain::responsibility::{Raw, Responsibility};
use endora_foundation::infrastructure::{ManualClock, SCHEMA_VERSION, sha256_hex};
use fenced_support::{OWNER_TOKEN, fenced_record};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::Arc;

/// The step-16 DDL as compiled into the store.
const STEP: &str = include_str!("../src/infrastructure/fenced_schema.sql");
/// The certified `schema15.sql` of work #300 (`sha256:` prefixed, so no bare digest is in git).
const CERTIFIED: &str = "sha256:d06bdf8940e030b2fd6d83a24093e242e630d841a254ba7ea4ce9c9b378da933";

const F: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;
const DAY: i64 = 86_400_000;
const RID: &str = "fenced-s";

#[test]
fn the_schema_history_includes_step_16() {
    // Not a literal pin (S6: that is `tiered_schema.rs`); step 16 must stay in the history.
    assert!(std::hint::black_box(SCHEMA_VERSION) >= 16);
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
            .join(format!("fenced-schema-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let core = Core::open(db.to_str().unwrap(), Arc::new(ManualClock::new(F))).unwrap();
        core.enroll_owner(OWNER_TOKEN).unwrap();
        let proof = core.authenticate_owner(OWNER_TOKEN).unwrap();
        core.add_responsibility(&proof, fenced_record(RID, F, HOUR, HOUR, "target-one"))
            .unwrap();
        Self {
            dir,
            db,
            core,
            remove: std::cell::Cell::new(true),
        }
    }

    /// Closes the Core and keeps the file: the caller removes the directory.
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

fn fenced(names: Vec<String>) -> Vec<String> {
    names
        .into_iter()
        .filter(|n| n.starts_with("fenced"))
        .collect()
}

#[test]
fn the_step_adds_exactly_two_tables_one_index_and_fifteen_triggers() {
    let lab = Lab::new("census");
    let c = lab.raw();
    assert_eq!(
        fenced(names(&c, "table")),
        ["fenced_authorizations", "fenced_previews"]
    );
    assert_eq!(
        fenced(names(&c, "index")),
        ["fenced_previews_by_occurrence"]
    );
    assert_eq!(
        fenced(names(&c, "trigger")),
        [
            "fenced_acts_need_fence",
            "fenced_acts_owner_only",
            "fenced_attempt_needs_authorization",
            "fenced_attempt_needs_intent",
            "fenced_authorizations_consume_once",
            "fenced_authorizations_match_preview",
            "fenced_authorizations_no_removal",
            "fenced_authorizations_no_replace",
            "fenced_intent_needs_authorization",
            "fenced_no_takeover",
            "fenced_one_attempt_per_job",
            "fenced_previews_no_change",
            "fenced_previews_no_removal",
            "fenced_previews_no_replace",
            "fenced_previews_only_fenced",
        ]
    );
    for table in ["fenced_previews", "fenced_authorizations"] {
        let sql: String = c
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |r| r.get(0),
            )
            .unwrap();
        assert!(sql.trim_end().ends_with("STRICT"), "{table} is STRICT");
    }
    let total = |kind: &str| names(&c, kind).len();
    assert_eq!(
        fenced(names(&c, "table")).len()
            + fenced(names(&c, "index")).len()
            + fenced(names(&c, "trigger")).len(),
        18
    );
    assert!(total("trigger") >= 15 + 8);
}

#[test]
fn the_dump_covers_the_two_new_tables_after_the_log() {
    let lab = Lab::new("dump");
    let dump = lab.core.store().canonical_dump().unwrap();
    let headers: Vec<&str> = dump.lines().filter(|l| l.starts_with("# ")).collect();
    assert_eq!(headers.len(), 25);
    assert_eq!(
        &headers[17..20],
        [
            "# peer_log_cursors",
            "# fenced_previews",
            "# fenced_authorizations",
        ]
    );
}

#[test]
fn a_store_connection_keeps_foreign_keys_on_and_recursive_triggers_off() {
    let lab = Lab::new("pragmas");
    let c = lab.core.store().db().lock().unwrap();
    let fk: i64 = c
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    let rec: i64 = c
        .query_row("PRAGMA recursive_triggers", [], |r| r.get(0))
        .unwrap();
    assert_eq!((fk, rec), (1, 0));
}

// ---------------------------------------------------------------------------- the population

const P1: &str = "pv-one";
const P2: &str = "pv-two";
const P3: &str = "pv-three";
const P4: &str = "pv-four";

fn payload() -> String {
    sha256_hex(b"payload")
}
fn hash(label: &str) -> String {
    sha256_hex(label.as_bytes())
}
fn occ(k: i64) -> String {
    format!("{RID}@{}", (F + k * HOUR) / 1000)
}

fn insert_preview(
    c: &Connection,
    id: &str,
    rid: &str,
    k: i64,
    job: &str,
) -> rusqlite::Result<usize> {
    c.execute(
        "INSERT INTO fenced_previews (preview_id, responsibility_id, scheduled_ms, occurrence_id, job_identity, submission_id, target_id, payload_sha256, preview, created_ms, expires_ms) VALUES (?1,?2,?3,?4,?5,?6,'target-one',?7,'{}',?8,?9)",
        rusqlite::params![
            id,
            rid,
            F + k * HOUR,
            format!("{rid}@{}", (F + k * HOUR) / 1000),
            job,
            format!("s-{id}"),
            payload(),
            F,
            F + DAY
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn insert_auth(
    c: &Connection,
    token: &str,
    preview: &str,
    k: i64,
    job: &str,
    issued: i64,
    expires: i64,
    consumed: Option<i64>,
) -> rusqlite::Result<usize> {
    c.execute(
        "INSERT INTO fenced_authorizations (token_hash, preview_id, responsibility_id, occurrence_id, job_identity, target_id, payload_sha256, expires_ms, owner_ack, issued_ms, consumed_ms) VALUES (?1,?2,?3,?4,?5,'target-one',?6,?7,'ack',?8,?9)",
        rusqlite::params![hash(token), preview, RID, occ(k), job, payload(), expires, issued, consumed],
    )
}

fn consume(c: &Connection, token: &str, at: i64) -> rusqlite::Result<usize> {
    c.execute(
        "UPDATE fenced_authorizations SET consumed_ms = ?1 WHERE token_hash = ?2",
        rusqlite::params![at, hash(token)],
    )
}

#[allow(clippy::too_many_arguments)]
fn act(
    c: &Connection,
    node: &str,
    kind: &str,
    k: i64,
    job: Option<&str>,
    fence: Option<i64>,
    at: i64,
) -> rusqlite::Result<usize> {
    c.execute(
        "INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, dedupe_key, fence_token, detail, at_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,'{}',?8)",
        rusqlite::params![node, RID, occ(k), F + k * HOUR, kind, job, fence, at],
    )
}

const OWNER: &str = "node-primary";
const PEER: &str = "node-watchdog";

/// A store with: job one consumed, intended and attempted; job two authorized, unconsumed; job
/// three previewed only; job four consumed and intended (no attempt yet); and an informational
/// responsibility.
fn populated(name: &str) -> Lab {
    let lab = Lab::new(name);
    let c = lab.raw();
    insert_preview(&c, P1, RID, 0, "job-one").unwrap();
    insert_auth(&c, "t1", P1, 0, "job-one", F + 1000, F + DAY, None).unwrap();
    consume(&c, "t1", F + 1000).unwrap();
    act(
        &c,
        OWNER,
        "intent_written",
        0,
        Some("job-one"),
        Some(1),
        F + 1000,
    )
    .unwrap();
    act(
        &c,
        OWNER,
        "effect_attempted",
        0,
        Some("job-one"),
        Some(1),
        F + 1000,
    )
    .unwrap();
    insert_preview(&c, P2, RID, 1, "job-two").unwrap();
    insert_auth(&c, "t2", P2, 1, "job-two", F + 1000, F + DAY, None).unwrap();
    insert_preview(&c, P3, RID, 2, "job-three").unwrap();
    insert_preview(&c, P4, RID, 3, "job-four").unwrap();
    insert_auth(&c, "t4", P4, 3, "job-four", F + 1000, F + DAY, None).unwrap();
    consume(&c, "t4", F + 2000).unwrap();
    act(
        &c,
        OWNER,
        "intent_written",
        3,
        Some("job-four"),
        Some(2),
        F + 5000,
    )
    .unwrap();
    let proof = lab.core.authenticate_owner(OWNER_TOKEN).unwrap();
    let info = Responsibility::validate(&Raw::map(vec![
        ("responsibility_id", Raw::text("info-s")),
        ("owner_node", Raw::text("node-primary")),
        ("watchdog_node", Raw::text("node-watchdog")),
        ("first_epoch_utc", Raw::Int(F / 1000)),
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
        ("params", Raw::map(vec![("channel", Raw::text("chat"))])),
    ]))
    .unwrap();
    lab.core.add_responsibility(&proof, info).unwrap();
    drop(c);
    lab
}

fn err_text(r: rusqlite::Result<usize>) -> String {
    match r {
        Ok(n) => panic!("expected a refusal, {n} rows changed"),
        Err(e) => e.to_string(),
    }
}

type Attack = (&'static str, fn(&Connection) -> rusqlite::Result<usize>);

/// The 22 live adversarial attacks of the certification (REVIEW-NEON-R300-RECHECK B1, B2).
fn attacks() -> Vec<Attack> {
    vec![
        // B1: REPLACE and UPSERT on both tables.
        ("preview_insert_or_replace_on_preview_id", |c| {
            c.execute("INSERT OR REPLACE INTO fenced_previews (preview_id, responsibility_id, scheduled_ms, occurrence_id, job_identity, submission_id, target_id, payload_sha256, preview, created_ms, expires_ms) SELECT preview_id, responsibility_id, scheduled_ms, occurrence_id, 'job-evil', submission_id, 'target-evil', payload_sha256, preview, created_ms, expires_ms FROM fenced_previews WHERE preview_id = 'pv-one'", [])
        }),
        ("preview_insert_or_replace_on_job_identity", |c| {
            c.execute("INSERT OR REPLACE INTO fenced_previews (preview_id, responsibility_id, scheduled_ms, occurrence_id, job_identity, submission_id, target_id, payload_sha256, preview, created_ms, expires_ms) SELECT 'pv-evil', responsibility_id, scheduled_ms, occurrence_id, job_identity, submission_id, 'target-evil', payload_sha256, preview, created_ms, expires_ms FROM fenced_previews WHERE preview_id = 'pv-one'", [])
        }),
        ("preview_upsert", |c| {
            c.execute("INSERT INTO fenced_previews (preview_id, responsibility_id, scheduled_ms, occurrence_id, job_identity, submission_id, target_id, payload_sha256, preview, created_ms, expires_ms) SELECT preview_id, responsibility_id, scheduled_ms, occurrence_id, job_identity, submission_id, target_id, payload_sha256, preview, created_ms, expires_ms FROM fenced_previews WHERE preview_id = 'pv-one' ON CONFLICT(preview_id) DO UPDATE SET target_id = 'target-evil'", [])
        }),
        ("preview_update_or_replace", |c| {
            c.execute("UPDATE OR REPLACE fenced_previews SET job_identity = 'job-two' WHERE preview_id = 'pv-one'", [])
        }),
        (
            "authorization_insert_or_replace_unconsumes_by_token_hash",
            |c| {
                c.execute("INSERT OR REPLACE INTO fenced_authorizations SELECT token_hash, preview_id, responsibility_id, occurrence_id, job_identity, target_id, payload_sha256, expires_ms, owner_ack, issued_ms, NULL FROM fenced_authorizations WHERE preview_id = 'pv-one'", [])
            },
        ),
        (
            "authorization_insert_or_replace_swaps_token_on_preview",
            |c| {
                c.execute(&format!("INSERT OR REPLACE INTO fenced_authorizations SELECT '{}', preview_id, responsibility_id, occurrence_id, job_identity, target_id, payload_sha256, expires_ms, owner_ack, issued_ms, NULL FROM fenced_authorizations WHERE preview_id = 'pv-one'", sha256_hex(b"attacker")), [])
            },
        ),
        ("authorization_upsert_unconsumes", |c| {
            c.execute("INSERT INTO fenced_authorizations SELECT token_hash, preview_id, responsibility_id, occurrence_id, job_identity, target_id, payload_sha256, expires_ms, owner_ack, issued_ms, consumed_ms FROM fenced_authorizations WHERE preview_id = 'pv-one' ON CONFLICT(token_hash) DO UPDATE SET consumed_ms = NULL", [])
        }),
        ("authorization_update_or_replace_unconsumes", |c| {
            c.execute("UPDATE OR REPLACE fenced_authorizations SET consumed_ms = NULL WHERE preview_id = 'pv-one'", [])
        }),
        // B2: an authorization born consumed, backdated, at or past its expiry.
        ("authorization_born_consumed", |c| {
            insert_auth(
                c,
                "t3",
                P3,
                2,
                "job-three",
                F + 1000,
                F + DAY,
                Some(F + 1000),
            )
        }),
        ("authorization_backdated", |c| {
            insert_auth(c, "t3", P3, 2, "job-three", F - 1000, F + DAY, None)
        }),
        ("authorization_issued_at_expiry", |c| {
            insert_auth(c, "t3", P3, 2, "job-three", F + DAY, F + DAY, None)
        }),
        ("authorization_issued_past_expiry", |c| {
            insert_auth(c, "t3", P3, 2, "job-three", F + DAY + 1000, F + DAY, None)
        }),
        // B2: an intent or attempt with no fence token.
        ("intent_without_fence_token", |c| {
            act(
                c,
                OWNER,
                "intent_written",
                0,
                Some("job-one"),
                None,
                F + 2000,
            )
        }),
        ("attempt_without_fence_token", |c| {
            act(
                c,
                OWNER,
                "effect_attempted",
                3,
                Some("job-four"),
                None,
                F + 6000,
            )
        }),
        // B2: an intent with no consumed authorization in its window.
        ("intent_orphaned", |c| {
            act(
                c,
                OWNER,
                "intent_written",
                2,
                Some("job-none"),
                Some(3),
                F + 2000,
            )
        }),
        ("intent_with_unconsumed_authorization", |c| {
            act(
                c,
                OWNER,
                "intent_written",
                1,
                Some("job-two"),
                Some(3),
                F + 2000,
            )
        }),
        ("intent_before_the_consume", |c| {
            act(c, OWNER, "intent_written", 0, Some("job-one"), Some(1), F)
        }),
        ("intent_at_the_expiry", |c| {
            act(
                c,
                OWNER,
                "intent_written",
                0,
                Some("job-one"),
                Some(1),
                F + DAY,
            )
        }),
        ("intent_with_null_dedupe_key", |c| {
            act(c, OWNER, "intent_written", 0, None, Some(1), F + 2000)
        }),
        // B2: a preview of an informational responsibility.
        ("preview_of_an_informational_responsibility", |c| {
            insert_preview(c, "pv-info", "info-s", 0, "job-info")
        }),
        // B2: an attempt before its intent, and a second attempt of one job.
        ("attempt_before_its_intent", |c| {
            act(
                c,
                OWNER,
                "effect_attempted",
                3,
                Some("job-four"),
                Some(2),
                F + 3000,
            )
        }),
        ("second_attempt_of_one_job", |c| {
            act(
                c,
                OWNER,
                "effect_attempted",
                0,
                Some("job-one"),
                Some(1),
                F + 2000,
            )
        }),
    ]
}

#[test]
fn all_22_adversarial_attacks_are_refused_and_change_nothing() {
    let lab = populated("attacks");
    let list = attacks();
    assert_eq!(list.len(), 22);
    let before = lab.core.store().dump_hash().unwrap();
    for (name, attack) in list {
        let c = lab.raw();
        let text = err_text(attack(&c));
        assert!(!text.is_empty(), "{name}");
        drop(c);
        assert_eq!(
            lab.core.store().dump_hash().unwrap(),
            before,
            "{name} changed the store"
        );
    }
}

/// Each of the fifteen triggers refuses on its own, with its own words (cases chosen so that no
/// other guard is in the way).
#[test]
fn every_trigger_refuses_with_its_own_words() {
    let lab = populated("each");
    type Case = (
        &'static str,
        &'static str,
        fn(&Connection) -> rusqlite::Result<usize>,
    );
    let cases: [Case; 15] = [
        (
            "fenced_previews_no_replace",
            "previews are never replaced",
            |c| insert_preview(c, P1, RID, 4, "job-new"),
        ),
        (
            "fenced_previews_only_fenced",
            "a preview belongs to a fenced responsibility",
            |c| insert_preview(c, "pv-info", "info-s", 0, "job-info"),
        ),
        (
            "fenced_previews_no_change",
            "a preview never changes",
            |c| {
                c.execute("UPDATE fenced_previews SET preview = '{\"x\":1}' WHERE preview_id = 'pv-three'", [])
            },
        ),
        (
            "fenced_previews_no_removal",
            "a preview is never removed",
            |c| {
                c.execute(
                    "DELETE FROM fenced_previews WHERE preview_id = 'pv-three'",
                    [],
                )
            },
        ),
        (
            "fenced_authorizations_no_replace",
            "authorizations are never replaced",
            |c| insert_auth(c, "t2", P3, 2, "job-three", F + 1000, F + DAY, None),
        ),
        (
            "fenced_authorizations_match_preview",
            "an authorization binds exactly its preview",
            |c| {
                c.execute(&format!("INSERT INTO fenced_authorizations (token_hash, preview_id, responsibility_id, occurrence_id, job_identity, target_id, payload_sha256, expires_ms, owner_ack, issued_ms) VALUES ('{}','pv-three','{RID}','{}','job-three','target-evil','{}',{},'ack',{})", hash("t3"), occ(2), payload(), F + DAY, F + 1000), [])
            },
        ),
        (
            "fenced_authorizations_consume_once",
            "an authorization is consumed once",
            |c| consume(c, "t1", F + 3000),
        ),
        (
            "fenced_authorizations_no_removal",
            "an authorization is never removed",
            |c| {
                c.execute(
                    "DELETE FROM fenced_authorizations WHERE preview_id = 'pv-two'",
                    [],
                )
            },
        ),
        (
            "fenced_no_takeover",
            "a fenced responsibility never allows takeover",
            |c| {
                c.execute(&format!("INSERT INTO responsibilities (id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, slo_coverage_permille, slo_freshness_max_ms, slo_missed_run_budget, params, created_ms) VALUES ('fenced-t','node-primary','node-watchdog',{F},3600000,600000,'fenced_consequential',0,1,1000,7200000,0,'{{}}',{F})"), [])
            },
        ),
        ("fenced_acts_owner_only", "only the owner node acts", |c| {
            act(
                c,
                PEER,
                "intent_written",
                0,
                Some("job-one"),
                Some(1),
                F + 2000,
            )
        }),
        ("fenced_acts_need_fence", "carries its fence token", |c| {
            act(
                c,
                OWNER,
                "intent_written",
                0,
                Some("job-one"),
                None,
                F + 2000,
            )
        }),
        (
            "fenced_intent_needs_authorization",
            "a fenced intent needs the consumed authorization",
            |c| {
                act(
                    c,
                    OWNER,
                    "intent_written",
                    1,
                    Some("job-two"),
                    Some(3),
                    F + 2000,
                )
            },
        ),
        (
            "fenced_attempt_needs_authorization",
            "a fenced attempt needs a consumed authorization",
            |c| {
                act(
                    c,
                    OWNER,
                    "effect_attempted",
                    3,
                    Some("job-four"),
                    Some(2),
                    F + DAY,
                )
            },
        ),
        (
            "fenced_attempt_needs_intent",
            "a fenced attempt needs its intent first",
            |c| {
                act(
                    c,
                    OWNER,
                    "effect_attempted",
                    3,
                    Some("job-four"),
                    Some(2),
                    F + 3000,
                )
            },
        ),
        (
            "fenced_one_attempt_per_job",
            "a fenced job is attempted once",
            |c| {
                act(
                    c,
                    OWNER,
                    "effect_attempted",
                    0,
                    Some("job-one"),
                    Some(1),
                    F + 2000,
                )
            },
        ),
    ];
    let before = lab.core.store().dump_hash().unwrap();
    for (trigger, words, case) in cases {
        let c = lab.raw();
        let text = err_text(case(&c));
        assert!(text.contains(words), "{trigger}: {text}");
    }
    assert_eq!(lab.core.store().dump_hash().unwrap(), before);
}

#[test]
fn the_remaining_writes_the_contract_forbids_are_refused_too() {
    let lab = populated("more");
    let before = lab.core.store().dump_hash().unwrap();
    let c = lab.raw();
    for sql in [
        "REPLACE INTO fenced_previews SELECT * FROM fenced_previews WHERE preview_id = 'pv-one'",
        "REPLACE INTO fenced_authorizations SELECT * FROM fenced_authorizations WHERE preview_id = 'pv-one'",
        "UPDATE fenced_authorizations SET consumed_ms = NULL WHERE preview_id = 'pv-one'",
        "UPDATE fenced_authorizations SET owner_ack = 'other', consumed_ms = 1800000003000 WHERE preview_id = 'pv-two'",
        "UPDATE fenced_authorizations SET target_id = 'target-evil' WHERE preview_id = 'pv-two'",
        "DELETE FROM fenced_previews",
        "DELETE FROM fenced_authorizations",
    ] {
        assert!(c.execute(sql, []).is_err(), "must be refused: {sql}");
    }
    // A consume at or after the expiry is refused; one just before it is the only allowed change.
    assert!(consume(&c, "t2", F + DAY).is_err());
    drop(c);
    assert_eq!(lab.core.store().dump_hash().unwrap(), before);
    let c = lab.raw();
    assert_eq!(consume(&c, "t2", F + DAY - 1).unwrap(), 1);
    assert!(consume(&c, "t2", F + DAY - 1).is_err(), "a second consume");
}

#[test]
fn an_informational_responsibility_may_still_allow_takeover_and_step_13_checks_stay() {
    let lab = populated("info");
    let c = lab.raw();
    let takeover: i64 = c
        .query_row(
            "SELECT takeover_allowed FROM responsibilities WHERE id = 'info-s'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(takeover, 1);
    // Step 13's own CHECK still refuses a fenced responsibility with a duplicate bound.
    let bound = c.execute(&format!("INSERT INTO responsibilities (id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, slo_coverage_permille, slo_freshness_max_ms, slo_missed_run_budget, params, created_ms) VALUES ('fenced-b','node-primary','node-watchdog',{F},3600000,600000,'fenced_consequential',1,0,1000,7200000,0,'{{}}',{F})"), []);
    assert!(bound.is_err());
    // An informational effect is not touched by the fenced guards (no preview, no fence needed).
    let ok = c.execute(&format!("INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, dedupe_key, detail, at_ms) VALUES ('node-primary','info-s','info-s@{}',{F},'intent_written','k-1','{{}}',{})", F / 1000, F + 1000), []);
    assert_eq!(ok.unwrap(), 1);
}

// ---------------------------------------------------------------------------- migration

fn version(p: &std::path::Path) -> i64 {
    Connection::open(p)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

/// Takes a current file back to a schema-15 shape: the step's objects dropped, version 15.
fn to_schema_15(p: &std::path::Path) {
    let c = Connection::open(p).unwrap();
    for t in fenced(names(&c, "trigger")) {
        c.execute_batch(&format!("DROP TRIGGER {t}")).unwrap();
    }
    c.execute_batch(
        "DROP INDEX fenced_previews_by_occurrence; DROP TABLE fenced_authorizations; DROP TABLE fenced_previews; PRAGMA user_version = 15;",
    )
    .unwrap();
}

#[test]
fn a_schema_15_file_gains_both_tables_empty_and_keeps_its_state() {
    let lab = Lab::new("v15");
    let before_rows: i64 = lab
        .raw()
        .query_row("SELECT COUNT(*) FROM responsibilities", [], |r| r.get(0))
        .unwrap();
    let evidence: i64 = lab
        .raw()
        .query_row("SELECT COUNT(*) FROM evidence", [], |r| r.get(0))
        .unwrap();
    assert!(before_rows == 1 && evidence > 0, "the file holds rows");
    let (dir, db) = lab.keep();
    to_schema_15(&db);
    assert_eq!(version(&db), 15);
    assert!(fenced(names(&Connection::open(&db).unwrap(), "table")).is_empty());
    let core = Core::open(db.to_str().unwrap(), Arc::new(ManualClock::new(F))).unwrap();
    assert_eq!(version(&db), SCHEMA_VERSION);
    assert!(core.verify_evidence().unwrap().broken.is_none());
    let c = Connection::open(&db).unwrap();
    assert_eq!(fenced(names(&c, "table")).len(), 2);
    assert_eq!(fenced(names(&c, "trigger")).len(), 15);
    let rows: i64 = c
        .query_row("SELECT COUNT(*) FROM responsibilities", [], |r| r.get(0))
        .unwrap();
    let ev: i64 = c
        .query_row("SELECT COUNT(*) FROM evidence", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        (rows, ev),
        (before_rows, evidence),
        "no existing row touched"
    );
    for t in ["fenced_previews", "fenced_authorizations"] {
        let n: i64 = c
            .query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "{t} starts empty");
    }
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_step_rolls_the_whole_upgrade_back_to_15() {
    let (dir, db) = Lab::new("rollback").keep();
    to_schema_15(&db);
    // A view in the way: the table statement is skipped and the first trigger on it fails.
    Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE VIEW fenced_previews AS SELECT 1 AS preview_id;")
        .unwrap();
    let opened = Core::open(db.to_str().unwrap(), Arc::new(ManualClock::new(F)));
    assert!(opened.is_err(), "the upgrade fails");
    assert_eq!(version(&db), 15, "nothing of the step stays");
    let c = Connection::open(&db).unwrap();
    assert!(fenced(names(&c, "trigger")).is_empty());
    assert!(fenced(names(&c, "table")).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn running_the_step_again_on_a_populated_file_changes_nothing() {
    let lab = populated("rerun");
    let before = lab.core.store().dump_hash().unwrap();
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
    assert_eq!(lab.core.store().dump_hash().unwrap(), before);
}
