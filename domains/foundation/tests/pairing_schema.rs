//! Schema 14 is additive (ADR 0159, Slice 8b): a real schema-13 file gains the `pairings`,
//! `pairing_grants`, `revoked_peer_keys` and `node_slots` tables, empty, and keeps everything it
//! had. The step's DDL is a byte copy of the certified research artifact (its SHA-256 is pinned
//! here); it adds exactly four tables, three indexes and 25 triggers; it is safe to run again on
//! a populated file; a failing step 14 rolls the whole upgrade back to 13.
//!
//! The ONE literal pin of the schema version (work #306, simplification S6) moved to
//! `tests/peer_log_schema.rs` with step 15 (work #299): this file compares with `SCHEMA_VERSION`.

mod pairing_support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::infrastructure::{ManualClock, SCHEMA_VERSION, sha256_hex};
use rusqlite::Connection;

use pairing_support::{Lab, T0, bind, insert_pairing, issuer_row, revoke_plain, world};

/// The step-14 DDL as compiled into the store.
const STEP14: &str = include_str!("../src/infrastructure/pairing_schema.sql");
const STEP13: &str = include_str!("../src/infrastructure/responsibility_schema.sql");

/// The certified `schema14.sql` of work #296 (`sha256:` prefixed, so no bare digest is in git).
const CERTIFIED: &str = "sha256:f538fdfe3e2e030cef61065fc157159bafcb78b8ee02bb75e7dfdef3e1b8d935";

const NEW_TABLES: [&str; 4] = [
    "node_slots",
    "pairing_grants",
    "pairings",
    "revoked_peer_keys",
];

fn version(p: &Path) -> i64 {
    Connection::open(p)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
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

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("pair-schema-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A real schema-13 file: the real schema-12 fixture plus the certified step-13 DDL, with a
/// responsibility and a log row.
fn schema_13_file(dir: &Path) -> PathBuf {
    let p = dir.join("v13.db");
    let c = Connection::open(&p).unwrap();
    c.execute_batch(include_str!("fixtures/schema_v12.sql"))
        .unwrap();
    c.execute_batch(STEP13).unwrap();
    c.execute(
        "INSERT INTO responsibilities (id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, slo_coverage_permille, slo_freshness_max_ms, slo_missed_run_budget, params, created_ms) VALUES ('kept-one', 'node-primary', 'node-watchdog', ?1, 3600000, 600000, 'idempotent_informational', 1, 1, 990, 7200000, 1, '{}', ?1)",
        [T0],
    )
    .unwrap();
    c.execute(
        "INSERT INTO responsibility_log (node, kind, at_ms) VALUES ('node-watchdog', 'heartbeat', ?1)",
        [T0 + 1000],
    )
    .unwrap();
    c.execute_batch("PRAGMA user_version = 13").unwrap();
    p
}

#[test]
fn the_step_14_ddl_is_the_certified_artifact_byte_for_byte() {
    assert_eq!(
        format!("sha256:{}", sha256_hex(STEP14.as_bytes())),
        CERTIFIED
    );
}

#[test]
fn a_schema_13_file_gains_the_four_tables_empty_and_keeps_its_state() {
    let dir = scratch("v13");
    let p = schema_13_file(&dir);
    let c = Connection::open(&p).unwrap();
    let tables_before = names(&c, "table");
    assert!(
        !tables_before
            .iter()
            .any(|t| NEW_TABLES.contains(&t.as_str()))
    );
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
    assert!(
        before
            .iter()
            .any(|(t, n)| t == "responsibilities" && *n == 1)
    );
    drop(c);
    assert_eq!(version(&p), 13);

    let core = Core::open(p.to_str().unwrap(), Arc::new(ManualClock::new(T0 + 5000))).unwrap();
    assert_eq!(version(&p), SCHEMA_VERSION);
    assert!(core.verify_evidence().unwrap().broken.is_none());
    let dump = core.store().canonical_dump().unwrap();
    let headers: Vec<&str> = dump.lines().filter(|l| l.starts_with("# ")).collect();
    assert_eq!(
        headers,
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
            "# pairings",
            "# pairing_grants",
            "# revoked_peer_keys",
            "# node_slots",
            "# peer_log_cursors",
            "# fenced_previews",
            "# fenced_authorizations",
            "# tier_guards",
            "# tier_authorizations",
            "# tier_calls",
            "# tier_outcomes",
            "# tier_fenced_jobs",
        ],
        "25 tables in DUMPED order (step 16 adds the fenced two, step 17 the five tier tables)"
    );
    assert!(dump.ends_with(
        "# pairings\n# pairing_grants\n# revoked_peer_keys\n# node_slots\n# peer_log_cursors\n# fenced_previews\n# fenced_authorizations\n# tier_guards\n# tier_authorizations\n# tier_calls\n# tier_outcomes\n# tier_fenced_jobs\n"
    ));
    drop(core);

    let c = Connection::open(&p).unwrap();
    assert_eq!(
        counts(&c, &tables_before),
        before,
        "no existing row touched"
    );
    for t in NEW_TABLES {
        let n: i64 = c
            .query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "{t} starts empty");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn step_14_adds_exactly_four_tables_three_indexes_and_25_triggers() {
    let lab = Lab::new("census");
    let c = lab.raw();
    let in_step = |name: &String| {
        ["pairing", "revoked_peer_keys", "node_slots"]
            .iter()
            .any(|p| name.starts_with(p))
    };
    let tables: Vec<String> = names(&c, "table").into_iter().filter(in_step).collect();
    assert_eq!(tables, NEW_TABLES);
    let indexes: Vec<String> = names(&c, "index").into_iter().filter(in_step).collect();
    assert_eq!(
        indexes,
        [
            "node_slots_one_live",
            "node_slots_one_live_per_node",
            "pairings_peer_key_once"
        ]
    );
    let triggers: Vec<String> = names(&c, "trigger").into_iter().filter(in_step).collect();
    assert_eq!(triggers.len(), 25, "{triggers:?}");
}

#[test]
fn a_store_connection_enforces_foreign_keys_and_no_recursive_triggers() {
    let lab = Lab::new("pragmas");
    let core = Core::open(lab.db.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
    let c = core.store().db().lock().unwrap();
    let fk: i64 = c
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    let rec: i64 = c
        .query_row("PRAGMA recursive_triggers", [], |r| r.get(0))
        .unwrap();
    assert_eq!((fk, rec), (1, 0));
}

#[test]
fn running_step_14_again_on_a_populated_file_changes_nothing() {
    let lab = Lab::new("idempotent");
    let c = lab.raw();
    let w = world(&c);
    bind(&c, "node-watchdog", Some(w.a), T0 + 9000, "INSERT").unwrap();
    pairing_support::grant(&c, w.b, "INSERT", &[]).unwrap();
    let r = insert_pairing(&c, &issuer_row("gone")).unwrap();
    pairing_support::pin(
        &c,
        r,
        &pairing_support::public("peer/gone"),
        T0 + 1000,
        None,
    );
    revoke_plain(&c, r, T0 + 20_000);
    drop(c);
    let core = Core::open(lab.db.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
    let before = core.store().dump_hash().unwrap();
    drop(core);
    let c = lab.raw();
    let seq = |c: &Connection| -> Vec<(String, i64)> {
        c.prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let schema = |c: &Connection| -> Vec<String> {
        c.prepare("SELECT type || name || ifnull(sql, '') FROM sqlite_master ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let (seq_before, schema_before) = (seq(&c), schema(&c));
    let changes = c.total_changes();
    c.execute_batch(STEP14).unwrap();
    assert_eq!(c.total_changes(), changes, "0 row changes");
    assert_eq!(seq(&c), seq_before);
    assert_eq!(schema(&c), schema_before);
    drop(c);
    let core = Core::open(lab.db.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
    assert_eq!(core.store().dump_hash().unwrap(), before);
}

#[test]
fn a_failing_step_14_rolls_the_whole_upgrade_back_to_13() {
    let dir = scratch("rollback");
    let p = schema_13_file(&dir);
    // A table squatting on the name, without the column the step's index needs: step 14 fails.
    Connection::open(&p)
        .unwrap()
        .execute_batch("CREATE TABLE pairings (squatter INTEGER)")
        .unwrap();
    let before = names(&Connection::open(&p).unwrap(), "table");
    assert!(Core::open(p.to_str().unwrap(), Arc::new(ManualClock::new(T0))).is_err());
    assert_eq!(version(&p), 13, "failed_step_rolls_back_to_13");
    assert_eq!(names(&Connection::open(&p).unwrap(), "table"), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_one_step_newer_is_refused_and_left_untouched() {
    let dir = scratch("newer");
    let p = schema_13_file(&dir);
    Connection::open(&p)
        .unwrap()
        .execute_batch(&format!("PRAGMA user_version = {}", SCHEMA_VERSION + 1))
        .unwrap();
    let bytes = std::fs::read(&p).unwrap();
    assert!(Core::open(p.to_str().unwrap(), Arc::new(ManualClock::new(T0))).is_err());
    assert_eq!(std::fs::read(&p).unwrap(), bytes);
    let _ = std::fs::remove_dir_all(&dir);
}
