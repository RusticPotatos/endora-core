//! Schema 15 (ADR 0159, Slice 8d, work #299 section 4): one STRICT table, `peer_log_cursors`,
//! and six triggers, nothing else. The step's DDL is a byte copy of the certified research
//! artifact (its SHA-256 is pinned here); step 15 needs step 14 first (#306 CF13: SQLite would
//! accept the DDL without it, so the migration refuses); a rerun is a no-op; the six guards and
//! fourteen adversarial attacks run under the store's own pragmas (`foreign_keys = ON`,
//! `recursive_triggers = 0`); and a `VACUUM INTO` snapshot and an idle file copy both restore the
//! 25-table dump with every guard still refusing.
//!
//! The ONE literal pin of the schema version (work #306, simplification S6) moved to
//! `tests/tiered_schema.rs` with step 17 (work #317): this file compares with `SCHEMA_VERSION`.

#![cfg(unix)]

mod pairing_support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::infrastructure::{ManualClock, SCHEMA_VERSION, sha256_hex};
use rusqlite::Connection;
use rusqlite::types::Value;

use pairing_support::{
    Lab, NULL, T0, World, bind, count, i, insert_pairing, issuer_row, ok, refused, revoke_plain, t,
    world,
};

/// The step-15 DDL as compiled into the store.
const STEP15: &str = include_str!("../src/infrastructure/peer_log_schema.sql");
const STEP14: &str = include_str!("../src/infrastructure/pairing_schema.sql");
const STEP13: &str = include_str!("../src/infrastructure/responsibility_schema.sql");

/// The certified `schema15.sql` of work #299 (`sha256:` prefixed, so no bare digest is in git).
const CERTIFIED: &str = "sha256:0192ef3b1733a3e209c41b37acfb54de44476aa371b9974d8135a8e98c513752";

const TRIGGERS: [&str; 6] = [
    "peer_log_cursors_born_live",
    "peer_log_cursors_born_zero",
    "peer_log_cursors_forward_only",
    "peer_log_cursors_live_only",
    "peer_log_cursors_no_removal",
    "peer_log_cursors_no_replace",
];

const INSERT: &str = "INSERT INTO peer_log_cursors (pairing_id, origin_node, through_seq, rows_in, frames_in, updated_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)";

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

fn master(c: &Connection) -> Vec<String> {
    c.prepare("SELECT type || '|' || name || '|' || ifnull(sql, '') FROM sqlite_master ORDER BY type, name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn sequences(c: &Connection) -> Vec<(String, i64)> {
    c.prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("peer-log-schema-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The store's own pragmas on a raw connection.
fn store_pragmas(c: &Connection) {
    c.pragma_update(None, "foreign_keys", "ON").unwrap();
    c.pragma_update(None, "recursive_triggers", "OFF").unwrap();
    let fk: i64 = c
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    let rec: i64 = c
        .query_row("PRAGMA recursive_triggers", [], |r| r.get(0))
        .unwrap();
    assert_eq!((fk, rec), (1, 0));
}

fn cursor(pid: i64, slot: &str, through: i64, rows: i64, frames: i64, at: i64) -> Vec<Value> {
    vec![i(pid), t(slot), i(through), i(rows), i(frames), i(at)]
}

/// Issuer A active with the joiner's `node-watchdog` slot bound to it, and A's cursor born.
fn live_cursor(lab: &Lab) -> (Connection, World) {
    let c = lab.raw();
    store_pragmas(&c);
    let w = world(&c);
    bind(&c, "node-watchdog", Some(w.a), T0 + 9000, "INSERT").unwrap();
    assert!(ok(
        &c,
        INSERT,
        &cursor(w.a, "node-watchdog", 0, 0, 0, T0 + 9000)
    ));
    (c, w)
}

fn advance_sql() -> &'static str {
    "UPDATE peer_log_cursors SET through_seq = ?2, rows_in = ?3, frames_in = ?4, updated_ms = ?5 WHERE pairing_id = ?1"
}

#[test]
fn the_schema_history_includes_step_15() {
    // Not a literal pin (S6: that is `tiered_schema.rs`); step 15 must stay in the history.
    assert!(std::hint::black_box(SCHEMA_VERSION) >= 15);
}

#[test]
fn the_step_15_ddl_is_the_certified_artifact_byte_for_byte() {
    assert_eq!(
        format!("sha256:{}", sha256_hex(STEP15.as_bytes())),
        CERTIFIED
    );
}

#[test]
fn step_15_adds_one_table_and_six_triggers_and_names_nothing_else() {
    let lab = Lab::new("census15");
    let c = lab.raw();
    let mine = |n: &String| n.starts_with("peer_log_cursors");
    assert_eq!(
        names(&c, "table")
            .into_iter()
            .filter(mine)
            .collect::<Vec<_>>(),
        ["peer_log_cursors"]
    );
    assert!(names(&c, "index").into_iter().all(|n| !mine(&n)));
    assert_eq!(
        names(&c, "trigger")
            .into_iter()
            .filter(mine)
            .collect::<Vec<_>>(),
        TRIGGERS
    );
    // Seven statements, each creating one object of its own name: no table, column, index,
    // trigger or row of steps 1 to 14 is touched.
    let creates: Vec<&str> = STEP15
        .split(';')
        .map(str::trim)
        .filter(|s| s.contains("CREATE"))
        .collect();
    assert_eq!(creates.len(), 7);
    for s in &creates {
        assert!(
            s.contains("IF NOT EXISTS peer_log_cursors"),
            "every object is a peer_log_cursors object"
        );
        for verb in [
            "ALTER",
            "DROP",
            "DELETE FROM",
            "UPDATE pairings",
            "INSERT INTO",
        ] {
            assert!(!s.contains(verb), "step 15 never runs {verb}");
        }
    }
    // The store's dump reads this table after the first 17 (step 16 appends the fenced two, step 17 the five tier tables): 25 tables.
    let core = Core::open(lab.db.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
    let dump = core.store().canonical_dump().unwrap();
    let headers: Vec<&str> = dump.lines().filter(|l| l.starts_with("# ")).collect();
    assert_eq!(headers.len(), 25, "25 tables in DUMPED order");
    assert!(dump.contains(
        "# node_slots\n# peer_log_cursors\n# fenced_previews\n# fenced_authorizations\n"
    ));
}

#[test]
fn step_15_runs_only_after_step_14_cf13() {
    // CF13 (#306): SQLite accepts the step-15 DDL on a file without the step-14 tables (the
    // REFERENCES clause is not checked at CREATE time), so the migration itself refuses it.
    let dir = scratch("cf13");
    let p = dir.join("v14-without-14.db");
    let c = Connection::open(&p).unwrap();
    c.execute_batch(include_str!("fixtures/schema_v12.sql"))
        .unwrap();
    c.execute_batch(STEP13).unwrap();
    let probe = Connection::open_in_memory().unwrap();
    probe.execute_batch(STEP15).unwrap();
    drop(probe);
    // A file that claims version 14 but lacks the step-14 tables: step 15 refuses, nothing moves.
    c.execute_batch("PRAGMA user_version = 14").unwrap();
    drop(c);
    let before = master(&Connection::open(&p).unwrap());
    assert!(Core::open(p.to_str().unwrap(), Arc::new(ManualClock::new(T0))).is_err());
    assert_eq!(version(&p), 14);
    assert_eq!(master(&Connection::open(&p).unwrap()), before);
    // With step 14 in place, the same file takes step 15 (14 before 15).
    Connection::open(&p).unwrap().execute_batch(STEP14).unwrap();
    let core = Core::open(p.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
    drop(core);
    assert_eq!(version(&p), SCHEMA_VERSION);
    let c = Connection::open(&p).unwrap();
    assert!(names(&c, "table").contains(&"peer_log_cursors".to_owned()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn running_step_15_again_on_a_populated_file_changes_nothing() {
    let lab = Lab::new("idempotent15");
    let (c, w) = live_cursor(&lab);
    assert!(ok(
        &c,
        advance_sql(),
        &[i(w.a), i(3), i(2), i(1), i(T0 + 9500)]
    ));
    drop(c);
    let core = Core::open(lab.db.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
    let before = core.store().dump_hash().unwrap();
    drop(core);
    let c = lab.raw();
    let (seq_before, schema_before) = (sequences(&c), master(&c));
    let changes = c.total_changes();
    c.execute_batch(STEP15).unwrap();
    assert_eq!(c.total_changes(), changes, "0 row changes");
    assert_eq!(sequences(&c), seq_before);
    assert_eq!(master(&c), schema_before);
    drop(c);
    let core = Core::open(lab.db.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
    assert_eq!(core.store().dump_hash().unwrap(), before);
}

#[test]
fn the_six_guards_and_the_check_each_refuse_and_a_valid_advance_passes() {
    let lab = Lab::new("guards15");
    let (c, w) = live_cursor(&lab);
    // born_zero: an active pairing with its own slot bound, so only the zero rule refuses.
    let other = insert_pairing(&c, &issuer_row("z")).unwrap();
    pairing_support::pin(
        &c,
        other,
        &pairing_support::public("peer/z"),
        T0 + 1000,
        None,
    );
    pairing_support::activate(&c, other, T0 + 2000);
    bind(&c, "node-primary", Some(other), T0 + 9000, "INSERT").unwrap();
    assert!(refused(
        &c,
        INSERT,
        &cursor(other, "node-primary", 1, 0, 0, T0 + 9000),
        Some("a cursor is born at zero")
    ));
    // born_live: the C pairing is only code_issued.
    assert!(refused(
        &c,
        INSERT,
        &cursor(w.c, "node-watchdog", 0, 0, 0, T0),
        Some("a cursor is born on an active pairing")
    ));
    // no_replace
    assert!(refused(
        &c,
        &INSERT.replace("INSERT", "INSERT OR REPLACE"),
        &cursor(w.a, "node-watchdog", 0, 0, 0, T0 + 9000),
        Some("never replaced")
    ));
    // forward_only
    assert!(refused(
        &c,
        "UPDATE peer_log_cursors SET origin_node = 'node-primary' WHERE pairing_id = ?1",
        &[i(w.a)],
        Some("only moves forward")
    ));
    // CHECK rows_in <= through_seq
    assert!(refused(
        &c,
        advance_sql(),
        &[i(w.a), i(1), i(2), i(1), i(T0 + 9500)],
        None
    ));
    // a valid advance
    assert!(ok(
        &c,
        advance_sql(),
        &[i(w.a), i(5), i(4), i(1), i(T0 + 9500)]
    ));
    // no_removal
    assert!(refused(
        &c,
        "DELETE FROM peer_log_cursors WHERE pairing_id = ?1",
        &[i(w.a)],
        Some("never removed")
    ));
    // live_only: the pairing revoked (its slots unbound by the step-14 trigger).
    revoke_plain(&c, w.a, T0 + 20_000);
    assert!(refused(
        &c,
        advance_sql(),
        &[i(w.a), i(6), i(4), i(2), i(T0 + 21_000)],
        Some("moves only while its pairing is active")
    ));
    assert_eq!(
        count(
            &c,
            "SELECT through_seq FROM peer_log_cursors WHERE pairing_id = ?1",
            &[i(w.a)]
        ),
        5
    );
}

/// Fourteen hostile writes, each refused by the schema with the store's pragmas on, and each
/// leaving the cursor table as it was.
#[test]
fn fourteen_adversarial_attacks_are_each_refused_with_zero_writes() {
    let lab = Lab::new("attacks15");
    let (c, w) = live_cursor(&lab);
    assert!(ok(
        &c,
        advance_sql(),
        &[i(w.a), i(10), i(7), i(3), i(T0 + 9500)]
    ));
    let dump = |c: &Connection| pairing_support::dump(c, &["peer_log_cursors", "node_slots"]);
    let before = dump(&c);
    // A second active issuer pairing with no slot bound, and a third whose peer key is revoked.
    let unbound = insert_pairing(&c, &issuer_row("u")).unwrap();
    pairing_support::pin(
        &c,
        unbound,
        &pairing_support::public("peer/u"),
        T0 + 1000,
        None,
    );
    pairing_support::activate(&c, unbound, T0 + 2000);
    let attacks: Vec<(&str, String, Vec<Value>)> = vec![
        (
            "born on a key_pinned pairing",
            INSERT.to_owned(),
            cursor(w.b, "node-watchdog", 0, 0, 0, T0),
        ),
        (
            "born on an active pairing whose slot is not bound",
            INSERT.to_owned(),
            cursor(unbound, "node-watchdog", 0, 0, 0, T0),
        ),
        (
            "born under the other slot",
            INSERT.to_owned(),
            cursor(unbound, "node-primary", 0, 0, 0, T0),
        ),
        (
            "born on a pairing that does not exist",
            INSERT.to_owned(),
            cursor(9_999, "node-watchdog", 0, 0, 0, T0),
        ),
        (
            "born with rows already counted",
            INSERT.to_owned(),
            cursor(unbound, "node-watchdog", 0, 0, 1, T0),
        ),
        (
            "a second cursor for the same pairing",
            INSERT.to_owned(),
            cursor(w.a, "node-watchdog", 0, 0, 0, T0 + 9000),
        ),
        (
            "REPLACE over the live cursor",
            INSERT.replace("INSERT", "REPLACE"),
            cursor(w.a, "node-watchdog", 0, 0, 0, T0 + 9000),
        ),
        (
            "the cursor moved backwards",
            advance_sql().to_owned(),
            vec![i(w.a), i(9), i(7), i(3), i(T0 + 9600)],
        ),
        (
            "rows_in lowered",
            advance_sql().to_owned(),
            vec![i(w.a), i(10), i(6), i(3), i(T0 + 9600)],
        ),
        (
            "frames_in lowered",
            advance_sql().to_owned(),
            vec![i(w.a), i(10), i(7), i(2), i(T0 + 9600)],
        ),
        (
            "updated_ms lowered",
            advance_sql().to_owned(),
            vec![i(w.a), i(10), i(7), i(3), i(T0 + 9000)],
        ),
        (
            "the cursor moved to another pairing",
            "UPDATE peer_log_cursors SET pairing_id = ?2 WHERE pairing_id = ?1".to_owned(),
            vec![i(w.a), i(unbound)],
        ),
        (
            "a counter past 2^53",
            advance_sql().to_owned(),
            vec![i(w.a), i(9_007_199_254_740_993), i(7), i(3), i(T0 + 9600)],
        ),
        (
            "the cursor deleted",
            "DELETE FROM peer_log_cursors".to_owned(),
            vec![],
        ),
    ];
    assert_eq!(attacks.len(), 14);
    for (what, sql, args) in &attacks {
        assert!(refused(&c, sql, args, None), "{what} must be refused");
    }
    assert_eq!(dump(&c), before, "0 writes from 14 attacks");
    // The control: NULL is never a counter, and the same advance done right passes.
    assert!(refused(
        &c,
        advance_sql(),
        &[i(w.a), NULL, i(7), i(3), i(T0 + 9600)],
        None
    ));
    assert!(ok(
        &c,
        advance_sql(),
        &[i(w.a), i(11), i(8), i(4), i(T0 + 9600)]
    ));
}

#[test]
fn vacuum_into_and_an_idle_copy_restore_the_18_table_dump_with_every_guard() {
    let lab = Lab::new("restore15");
    let (c, w) = live_cursor(&lab);
    assert!(ok(
        &c,
        advance_sql(),
        &[i(w.a), i(4), i(3), i(2), i(T0 + 9500)]
    ));
    drop(c);
    let core = Core::open(lab.db.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
    let want = core.store().dump_hash().unwrap();
    let headers: Vec<String> = core
        .store()
        .canonical_dump()
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("# "))
        .map(str::to_owned)
        .collect();
    assert_eq!(headers.len(), 25);
    assert_eq!(headers[17], "# peer_log_cursors");
    let snap = lab.dir.join("snap.db");
    endora_persistence::snapshot(&lab.db, &snap).unwrap();
    drop(core);
    let copy = lab.dir.join("copy.db");
    std::fs::copy(&lab.db, &copy).unwrap();
    let live_seq = sequences(&lab.raw());
    for restored in [&snap, &copy] {
        let c = Connection::open(restored).unwrap();
        store_pragmas(&c);
        let ok_text: String = c
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok_text, "ok");
        assert_eq!(
            count(&c, "SELECT COUNT(*) FROM pragma_foreign_key_check", &[]),
            0
        );
        assert_eq!(sequences(&c), live_seq, "every sqlite_sequence row");
        drop(c);
        let core = Core::open(restored.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
        assert_eq!(core.store().dump_hash().unwrap(), want);
        drop(core);
        assert_eq!(version(restored), SCHEMA_VERSION);
        // The guards still hold after the restore, and refusing changes nothing.
        let c = Connection::open(restored).unwrap();
        store_pragmas(&c);
        assert!(refused(&c, "DELETE FROM peer_log_cursors", &[], None));
        assert!(refused(
            &c,
            advance_sql(),
            &[i(w.a), i(1), i(1), i(2), i(T0 + 9500)],
            None
        ));
        assert!(refused(
            &c,
            INSERT,
            &cursor(w.a, "node-watchdog", 0, 0, 0, T0),
            None
        ));
        drop(c);
        let again = Core::open(restored.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
        assert_eq!(again.store().dump_hash().unwrap(), want);
    }
}
