//! Backup and restore of a fenced store (work #306 simplification S1). Restore is a PAGE copy
//! (`endora_persistence::snapshot`, `VACUUM INTO`, or an idle file copy), never a row replay: a
//! page copy re-inserts no row, so no trigger fires and no restore order exists or is needed. A
//! fully populated store (a confirmed job, a proved-unapplied job and its re-authorized retry, an
//! authorization still unspent, a preview never authorized) restores with the same `dump_hash`,
//! the same `sqlite_sequence`, a clean integrity and foreign key check, the current version, and
//! every fenced guard still refusing afterwards.

mod fenced_support;

use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::application::fenced::{
    FencedError, JobStatus, ReauthOutcome, RequestOutcome,
};
use endora_foundation::infrastructure::{ManualClock, SCHEMA_VERSION, sha256_hex};
use fenced_support::{GENERIC_START_MS, Rig, Script, generic_artifact, generic_rig};
use rusqlite::Connection;

const HOUR: i64 = 3_600_000;
const DAY: i64 = 86_400_000;

struct Populated {
    rig: Rig,
    previews: Vec<String>,
    spent: String,
    unspent: String,
}

fn populated(name: &str) -> Populated {
    let rig = generic_rig(name, DAY);
    let previews: Vec<String> = match rig.primary(|rt| rt.request(&generic_artifact(8))).unwrap() {
        RequestOutcome::Preview(p) => p.into_iter().map(|p| p.preview_id).collect(),
        other => panic!("{other:?}"),
    };
    assert_eq!(previews.len(), 4);
    // Job 0: confirmed, observed completed.
    let spent = rig.authorize(&previews[0]).unwrap();
    let out = rig
        .primary(|rt| rt.submit(&previews[0], &spent, None))
        .unwrap();
    assert_eq!(out.status, JobStatus::Confirmed);
    rig.target.complete();
    rig.primary(|rt| rt.observe(&previews[0])).unwrap();
    rig.target.clear();
    // Job 1: lost, proved unapplied, re-authorized and confirmed on a new submission id.
    rig.set_clock(GENERIC_START_MS + HOUR);
    let t1 = rig.authorize(&previews[1]).unwrap();
    rig.target.script(Script::Lost);
    let out = rig
        .primary(|rt| rt.submit(&previews[1], &t1, None))
        .unwrap();
    assert_eq!(out.status, JobStatus::Unapplied);
    let retry = match rig
        .primary(|rt| rt.reauthorize_preview(&previews[1]))
        .unwrap()
    {
        ReauthOutcome::Preview(p) => p.preview_id,
        other => panic!("{other:?}"),
    };
    let t1b = rig.authorize(&retry).unwrap();
    let out = rig.primary(|rt| rt.submit(&retry, &t1b, None)).unwrap();
    assert_eq!(out.status, JobStatus::Confirmed);
    rig.target.complete();
    rig.target.clear();
    // Job 2: authorized, not spent. Job 3: previewed only.
    let unspent = rig.authorize(&previews[2]).unwrap();
    rig.primary(|rt| rt.heartbeat()).unwrap();
    Populated {
        rig,
        previews,
        spent,
        unspent,
    }
}

fn sequence(c: &Connection) -> Vec<(String, i64)> {
    c.prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn checks(path: &std::path::Path) -> (String, i64, i64) {
    let c = Connection::open(path).unwrap();
    let integrity: String = c
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    let fk: i64 = c
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .query_map([], |_| Ok(()))
        .unwrap()
        .count()
        .try_into()
        .unwrap();
    let version: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    (integrity, fk, version)
}

/// The guards still refuse on the restored file, and refusing changes nothing.
fn guards_hold(path: &std::path::Path, spent_hash: &str) {
    let c = Connection::open(path).unwrap();
    c.pragma_update(None, "foreign_keys", "ON").unwrap();
    for sql in [
        format!(
            "INSERT OR REPLACE INTO fenced_authorizations SELECT token_hash, preview_id, responsibility_id, occurrence_id, job_identity, target_id, payload_sha256, expires_ms, owner_ack, issued_ms, NULL FROM fenced_authorizations WHERE token_hash = '{spent_hash}'"
        ),
        format!(
            "UPDATE fenced_authorizations SET consumed_ms = NULL WHERE token_hash = '{spent_hash}'"
        ),
        format!(
            "UPDATE fenced_authorizations SET consumed_ms = consumed_ms + 1000 WHERE token_hash = '{spent_hash}'"
        ),
        "DELETE FROM fenced_authorizations".to_owned(),
        "DELETE FROM fenced_previews".to_owned(),
        "UPDATE fenced_previews SET target_id = 'target-evil'".to_owned(),
        "INSERT OR REPLACE INTO fenced_previews SELECT * FROM fenced_previews LIMIT 1".to_owned(),
    ] {
        assert!(c.execute(&sql, []).is_err(), "must still be refused: {sql}");
    }
}

#[test]
fn a_vacuum_into_page_copy_restores_the_fenced_store_exactly_and_its_guards_still_refuse() {
    let p = populated("restore");
    let want = p.rig.core.store().dump_hash().unwrap();
    let dump = p.rig.core.store().canonical_dump().unwrap();
    for table in ["# fenced_previews", "# fenced_authorizations"] {
        let rows = dump
            .split(table)
            .nth(1)
            .unwrap()
            .split("\n# ")
            .next()
            .unwrap()
            .lines()
            .filter(|l| !l.is_empty())
            .count();
        assert!(rows >= 4, "{table} holds {rows} rows");
    }
    let seq = sequence(&p.rig.raw_conn());
    assert!(
        seq.iter()
            .any(|(t, n)| t == "responsibility_log" && *n > 10),
        "{seq:?}"
    );

    let snap = p.rig.dir.join("snap.db");
    endora_persistence::snapshot(&p.rig.db, &snap).unwrap();
    assert_eq!(checks(&snap), ("ok".to_owned(), 0, SCHEMA_VERSION));
    assert_eq!(sequence(&Connection::open(&snap).unwrap()), seq);
    let restored = Core::open(
        snap.to_str().unwrap(),
        Arc::new(ManualClock::new(p.rig.now())),
    )
    .unwrap();
    assert_eq!(
        restored.store().dump_hash().unwrap(),
        want,
        "the same decided state"
    );
    drop(restored);

    guards_hold(&snap, &sha256_hex(p.spent.as_bytes()));
    let restored = Core::open(
        snap.to_str().unwrap(),
        Arc::new(ManualClock::new(p.rig.now())),
    )
    .unwrap();
    assert_eq!(
        restored.store().dump_hash().unwrap(),
        want,
        "refusals changed nothing"
    );
    assert_eq!(checks(&snap), ("ok".to_owned(), 0, SCHEMA_VERSION));
    let _ = &p.previews;
}

#[test]
fn an_idle_file_copy_restores_the_same_and_the_runtime_keeps_its_promises_on_it() {
    let p = populated("copy");
    let want = p.rig.core.store().dump_hash().unwrap();
    let seq = sequence(&p.rig.raw_conn());
    let now = p.rig.now();
    let live = p.rig.db.clone();
    let copy_dir = p.rig.dir.join("elsewhere");
    std::fs::create_dir_all(&copy_dir).unwrap();
    let copy = copy_dir.join("core.db");
    std::fs::copy(&live, &copy).unwrap();
    assert_eq!(checks(&copy), ("ok".to_owned(), 0, SCHEMA_VERSION));
    assert_eq!(sequence(&Connection::open(&copy).unwrap()), seq);
    let restored = Core::open(copy.to_str().unwrap(), Arc::new(ManualClock::new(now))).unwrap();
    assert_eq!(restored.store().dump_hash().unwrap(), want);
    drop(restored);

    // The live store: the spent token stays spent, the unspent one starts its job once.
    let rig = &p.rig;
    match rig.primary(|rt| rt.submit(&p.previews[0], &p.spent, None)) {
        Err(FencedError::Refused(r)) => assert_eq!(r.code(), "REPLAYED"),
        other => panic!("{other:?}"),
    }
    rig.set_clock(GENERIC_START_MS + 2 * HOUR);
    let out = rig
        .primary(|rt| rt.submit(&p.previews[2], &p.unspent, None))
        .unwrap();
    assert_eq!(out.status, JobStatus::Confirmed);
}

#[test]
fn the_store_has_no_row_replay_restore_and_no_restore_order_constant() {
    let store = include_str!("../src/infrastructure/store.rs");
    let fenced = include_str!("../src/infrastructure/store/fenced.rs");
    for text in [store, fenced] {
        for word in [
            "RESTORE_ORDER",
            "restore_order",
            "fn restore",
            "LIFECYCLE_PLAN",
        ] {
            assert!(!text.contains(word), "{word}");
        }
    }
}
