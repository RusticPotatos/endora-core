//! Schema 13 is additive (ADR 0158): a real schema-12 file gains the `responsibilities` and
//! `responsibility_log` tables, empty, and keeps everything it had. The step's DDL is a byte copy
//! of the certified research artifact (its SHA-256 is pinned here), it adds exactly two tables,
//! one index and eight triggers, and it is safe to run again on a populated file.
//!
//! The ONE literal pin of the schema version lives in `pairing_schema.rs` since step 14 (work
//! #306, simplification S6); this file only checks that step 13 is part of the history.

mod responsibility_support;
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::infrastructure::{ManualClock, SCHEMA_VERSION, sha256_hex};
use rusqlite::Connection;

use responsibility_support::{Lab, PRIMARY, WATCHDOG, closure, effect, record, slot};

use endora_foundation::domain::responsibility::{ClosureState, Reason, RecordKind};

/// The step-13 DDL as compiled into the store.
const STEP13: &str = include_str!("../src/infrastructure/responsibility_schema.sql");

/// The certified `schema13.sql` of work #292 (`sha256:` prefixed, so no bare digest is in git).
const CERTIFIED: &str = "sha256:443fe3886030f662613b9ecd181c3fd43fbe82de8fea0af4738999a853baa42a";

fn version(p: &std::path::Path) -> i64 {
    Connection::open(p)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn the_schema_history_includes_step_13() {
    // Not a literal pin (S6: that is `pairing_schema.rs`); step 13 must stay in the history.
    assert!(std::hint::black_box(SCHEMA_VERSION) >= 13);
}

#[test]
fn the_step_13_ddl_is_the_certified_artifact_byte_for_byte() {
    assert_eq!(
        format!("sha256:{}", sha256_hex(STEP13.as_bytes())),
        CERTIFIED
    );
}

fn names(c: &Connection, kind: &str) -> Vec<String> {
    let mut s = c
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = ?1 AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .unwrap();
    s.query_map([kind], |r| r.get(0))
        .unwrap()
        .collect::<Result<Vec<String>, _>>()
        .unwrap()
}

#[test]
fn a_schema_12_file_gains_both_tables_empty_and_keeps_its_state() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("resp-v12-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("v12.db");
    let c = Connection::open(&p).unwrap();
    c.execute_batch(include_str!("fixtures/schema_v12.sql"))
        .unwrap();
    c.execute_batch("PRAGMA user_version = 12").unwrap();
    let tables_before = names(&c, "table");
    assert!(!tables_before.iter().any(|t| t.starts_with("responsibilit")));
    let counts = |c: &Connection, tables: &[String]| -> Vec<(String, i64)> {
        tables
            .iter()
            .map(|t| {
                let n: i64 = c
                    .query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
                    .unwrap();
                (t.clone(), n)
            })
            .collect()
    };
    let before = counts(&c, &tables_before);
    assert!(before.iter().any(|(_, n)| *n > 0), "the fixture holds rows");
    drop(c);
    assert_eq!(version(&p), 12);

    let core = Core::open(
        p.to_str().unwrap(),
        Arc::new(ManualClock::new(1_795_583_300_000)),
    )
    .unwrap();
    assert_eq!(version(&p), SCHEMA_VERSION);
    assert!(core.verify_evidence().unwrap().broken.is_none());
    let dump = core.store().canonical_dump().unwrap();
    let headers: Vec<&str> = dump.lines().filter(|l| l.starts_with("# ")).collect();
    assert_eq!(
        headers[..13],
        [
            "# goals",
            "# goal_scope",
            "# routines",
            "# items",
            "# firings",
            "# criteria",
            "# item_met",
            "# policy",
            "# repairs",
            "# control",
            "# evidence",
            "# responsibilities",
            "# responsibility_log",
        ],
        "the first 13 tables in DUMPED order"
    );
    assert!(dump.contains("\n# responsibilities\n# responsibility_log\n"));
    drop(core);

    let c = Connection::open(&p).unwrap();
    assert_eq!(
        counts(&c, &tables_before),
        before,
        "no existing row touched"
    );
    for t in ["responsibilities", "responsibility_log"] {
        let n: i64 = c
            .query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "{t} starts empty");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn step_13_adds_exactly_two_tables_one_index_and_eight_triggers() {
    let lab = Lab::new("census");
    let c = lab.raw();
    let tables: Vec<String> = names(&c, "table")
        .into_iter()
        .filter(|t| t.starts_with("responsibilit"))
        .collect();
    assert_eq!(tables, ["responsibilities", "responsibility_log"]);
    let indexes: Vec<String> = names(&c, "index")
        .into_iter()
        .filter(|t| t.starts_with("responsibilit"))
        .collect();
    assert_eq!(indexes, ["responsibility_log_by_occurrence"]);
    let triggers: Vec<String> = names(&c, "trigger")
        .into_iter()
        .filter(|t| t.starts_with("responsibilit"))
        .collect();
    assert_eq!(
        triggers,
        [
            "responsibilities_no_removal",
            "responsibilities_no_replace",
            "responsibilities_revoke_once",
            "responsibility_log_no_change",
            "responsibility_log_no_effect_after_revoke",
            "responsibility_log_no_removal",
            "responsibility_log_no_replace",
            "responsibility_log_on_schedule",
        ]
    );
}

#[test]
fn a_store_connection_enforces_foreign_keys_and_no_recursive_triggers() {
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

#[test]
fn running_step_13_again_on_a_populated_file_changes_nothing() {
    let lab = Lab::new("idempotent");
    let p = lab.proof();
    lab.core.add_responsibility(&p, record("rerun-a")).unwrap();
    lab.core.add_responsibility(&p, record("rerun-b")).unwrap();
    lab.at(slot(0) * 1000 + 1000);
    for e in [
        effect("rerun-a", 0, RecordKind::IntentWritten, "k-0"),
        effect("rerun-a", 0, RecordKind::EffectAttempted, "k-0"),
        effect("rerun-a", 0, RecordKind::EffectConfirmed, "k-0"),
        closure("rerun-a", 0, ClosureState::Done, Reason::Confirmed),
    ] {
        lab.core.record_occurrence_event(PRIMARY, e).unwrap();
    }
    lab.core
        .revoke_responsibility(&p, &responsibility_support::rid("rerun-b"))
        .unwrap();
    let _ = WATCHDOG;
    let before = lab.core.store().dump_hash().unwrap();
    let c = lab.raw();
    let changes = c.total_changes();
    c.execute_batch(STEP13).unwrap();
    assert_eq!(c.total_changes(), changes, "0 row changes");
    let seq: Vec<(String, i64)> = c
        .prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    c.execute_batch(STEP13).unwrap();
    let seq_after: Vec<(String, i64)> = c
        .prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(seq, seq_after);
    drop(c);
    assert_eq!(lab.core.store().dump_hash().unwrap(), before);
}
