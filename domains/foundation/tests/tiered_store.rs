//! Backup and restore of a tiered store (work #306 simplification S1 and CF11). Restore is a PAGE
//! copy (`endora_persistence::snapshot`, `VACUUM INTO`, or an idle file copy), never a row replay:
//! no row is re-inserted, so no trigger fires and no restore order exists or is needed. A store
//! fully populated THROUGH THE RUNTIME (seeded guards, a local adoption, a frontier adoption that
//! retires a guard, a fail-closed frontier call, an unspent authorization, a confirmed and an
//! unconfirmed fenced handoff) restores with the same `dump_hash`, the same `sqlite_sequence`, a
//! clean integrity and foreign key check, the current version, and every tiered guard still
//! refusing afterwards.

mod tiered_support;

use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::domain::responsibility::Raw;
use endora_foundation::infrastructure::{ManualClock, SCHEMA_VERSION, sha256_hex};
use rusqlite::Connection;
use serde_json::json;
use tiered_support::{
    Env, OWNER_NODE, expand, incident, proposal, rename_rule, script_frontier, script_local,
    script_verifier,
};

struct Populated {
    ctx: Env,
    spent: String,
    unspent: String,
}

fn populated(name: &str) -> Populated {
    let env = Env::simple(name, true, json!({"max_tier2_per_class": 9}));
    let spent;
    let unspent;
    {
        let rt = env.runtime();
        rt.seed_guard(
            &expand(&json!({"area": "items"})),
            &expand(&json!({"kind": "required_fields", "fields": ["title"]})),
        )
        .unwrap();
        rt.seed_guard(
            &expand(&json!({"area": "parse"})),
            &expand(&json!({"kind": "field_rename_map", "map": {"x": "y"}})),
        )
        .unwrap();
        // Tier 0 and a local adoption on another class.
        rt.handle(
            &incident(json!({"incident_id": "g1", "class_key": {"area": "items"}, "observed": {"title": "t"}, "expected": {"title": "t"}})),
            None,
        )
        .unwrap();
        script_local(&env, &[proposal(rename_rule())]);
        let local = rt
            .handle(
                &incident(json!({"incident_id": "l1", "class_key": {"area": "dates"}})),
                None,
            )
            .unwrap();
        assert_eq!(local.status, "adopted");
        // A frontier adoption whose wider rename map retires the seeded one of its class.
        let wide = json!({"kind": "field_rename_map", "map": {"x": "y", "pub_date": "published"}});
        let sha = rt
            .handle(
                &incident(json!({"incident_id": "f1", "files_touched": 3})),
                None,
            )
            .unwrap()
            .packet_sha256
            .unwrap();
        let t = rt
            .issue_authorization(OWNER_NODE, &sha, &Raw::Int(30), &Raw::Int(600_000))
            .unwrap();
        let mut reply = proposal(wide);
        reply["units"] = json!(12);
        script_frontier(&env, Some(reply));
        script_verifier(
            &env,
            Some(json!({"verdict": "approve", "evidence_ids": ["e1"]})),
        );
        let out = rt.escalate("f1", &t.token).unwrap();
        assert_eq!(out.status, "adopted");
        spent = t.token;
        // A fail-closed frontier call (no answer: charged the cap) and an unspent authorization.
        let sha2 = rt
            .handle(
                &incident(
                    json!({"incident_id": "f2", "files_touched": 3, "class_key": {"area": "x"}}),
                ),
                None,
            )
            .unwrap()
            .packet_sha256
            .unwrap();
        let t2 = rt
            .issue_authorization(OWNER_NODE, &sha2, &Raw::Int(20), &Raw::Int(600_000))
            .unwrap();
        script_frontier(&env, Some(json!({"raise": "timeout"})));
        assert_eq!(rt.escalate("f2", &t2.token).unwrap().status, "fail_closed");
        let sha3 = rt
            .handle(
                &incident(
                    json!({"incident_id": "f3", "files_touched": 3, "class_key": {"area": "y"}}),
                ),
                None,
            )
            .unwrap()
            .packet_sha256
            .unwrap();
        unspent = rt
            .issue_authorization(OWNER_NODE, &sha3, &Raw::Int(20), &Raw::Int(600_000))
            .unwrap()
            .token;
        // Two fenced handoffs: confirmed, and started but unconfirmed.
        env.world
            .authorized_jobs
            .borrow_mut()
            .insert("job-1".into());
        env.world
            .authorized_jobs
            .borrow_mut()
            .insert("job-2".into());
        let req = |id: &str, job: &str| {
            expand(
                &json!({"incident_id": id, "job_id": job, "origin": "deterministic", "facts": {"state": "known", "age_ms": 1}}),
            )
        };
        rt.handoff_fenced(&req("h1", "job-1")).unwrap();
        *env.world.fenced_mode.borrow_mut() = "timeout_unknown".into();
        rt.handoff_fenced(&req("h2", "job-2")).unwrap();
    }
    for (table, at_least) in [
        ("tier_guards", 4),
        ("tier_authorizations", 3),
        ("tier_calls", 4),
        ("tier_outcomes", 6),
        ("tier_fenced_jobs", 2),
    ] {
        let n = env.count(&format!("SELECT COUNT(*) FROM {table}"));
        assert!(n >= at_least, "{table} holds {n} rows");
    }
    assert!(env.count("SELECT COUNT(*) FROM tier_guards WHERE retired_ms IS NOT NULL") >= 1);
    Populated {
        ctx: env,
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
    let fk = c
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .query_map([], |_| Ok(()))
        .unwrap()
        .count() as i64;
    let version: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    (integrity, fk, version)
}

/// The guards still refuse on the restored file.
fn guards_hold(path: &std::path::Path, spent_hash: &str) {
    let c = Connection::open(path).unwrap();
    c.pragma_update(None, "foreign_keys", "ON").unwrap();
    c.pragma_update(None, "recursive_triggers", "OFF").unwrap();
    for sql in [
        format!(
            "INSERT OR REPLACE INTO tier_authorizations SELECT token_hash, responsibility_id, packet_sha256, max_cloud_units, expires_ms, issued_ms, owner_ack, NULL FROM tier_authorizations WHERE token_hash = '{spent_hash}'"
        ),
        format!(
            "UPDATE tier_authorizations SET consumed_ms = NULL WHERE token_hash = '{spent_hash}'"
        ),
        "INSERT OR REPLACE INTO tier_guards SELECT * FROM tier_guards LIMIT 1".to_owned(),
        "UPDATE tier_guards SET rule = '{}' WHERE retired_ms IS NULL".to_owned(),
        "DELETE FROM tier_guards".to_owned(),
        "UPDATE tier_calls SET units_used = 0 WHERE tier = 2".to_owned(),
        "DELETE FROM tier_calls".to_owned(),
        "UPDATE tier_outcomes SET verified = 1".to_owned(),
        "DELETE FROM tier_outcomes".to_owned(),
        "INSERT OR REPLACE INTO tier_fenced_jobs SELECT * FROM tier_fenced_jobs LIMIT 1".to_owned(),
        "UPDATE tier_fenced_jobs SET closure = 'confirmed' WHERE closure = 'started_unconfirmed'"
            .to_owned(),
    ] {
        assert!(c.execute(&sql, []).is_err(), "must still be refused: {sql}");
    }
}

#[test]
fn a_vacuum_into_page_copy_restores_the_tiered_store_exactly_and_its_guards_still_refuse() {
    let p = populated("restore");
    let want = p.ctx.core.store().dump_hash().unwrap();
    let seq = sequence(&p.ctx.world.outside.conn());
    assert!(!seq.is_empty(), "{seq:?}");
    let snap = p.ctx.dir.join("snap.db");
    endora_persistence::snapshot(&p.ctx.world.outside.db, &snap).unwrap();
    assert_eq!(checks(&snap), ("ok".to_owned(), 0, SCHEMA_VERSION));
    assert_eq!(sequence(&Connection::open(&snap).unwrap()), seq);
    let now = p.ctx.world.now_ms();
    let restored = Core::open(snap.to_str().unwrap(), Arc::new(ManualClock::new(now))).unwrap();
    assert_eq!(
        restored.store().dump_hash().unwrap(),
        want,
        "the same decided state"
    );
    drop(restored);
    guards_hold(&snap, &sha256_hex(p.spent.as_bytes()));
    let restored = Core::open(snap.to_str().unwrap(), Arc::new(ManualClock::new(now))).unwrap();
    assert_eq!(
        restored.store().dump_hash().unwrap(),
        want,
        "refusals changed nothing"
    );
    assert_eq!(checks(&snap), ("ok".to_owned(), 0, SCHEMA_VERSION));
}

#[test]
fn an_idle_file_copy_restores_the_same_and_the_runtime_keeps_its_promises_on_it() {
    let p = populated("copy");
    let want = p.ctx.core.store().dump_hash().unwrap();
    let seq = sequence(&p.ctx.world.outside.conn());
    let now = p.ctx.world.now_ms();
    let copy_dir = p.ctx.dir.join("elsewhere");
    std::fs::create_dir_all(&copy_dir).unwrap();
    let copy = copy_dir.join("core.db");
    std::fs::copy(&p.ctx.world.outside.db, &copy).unwrap();
    assert_eq!(checks(&copy), ("ok".to_owned(), 0, SCHEMA_VERSION));
    assert_eq!(sequence(&Connection::open(&copy).unwrap()), seq);
    let restored = Core::open(copy.to_str().unwrap(), Arc::new(ManualClock::new(now))).unwrap();
    assert_eq!(restored.store().dump_hash().unwrap(), want);
    drop(restored);
    guards_hold(&copy, &sha256_hex(p.spent.as_bytes()));
    // On the restored copy the spent token is still spent and the unspent one still unspent.
    let c = Connection::open(&copy).unwrap();
    let state = |t: &str| -> Option<i64> {
        c.query_row(
            "SELECT consumed_ms FROM tier_authorizations WHERE token_hash = ?1",
            [sha256_hex(t.as_bytes())],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert!(state(&p.spent).is_some());
    assert!(state(&p.unspent).is_none());
}

#[test]
fn the_store_has_no_row_replay_restore_and_no_restore_order_constant() {
    let store = include_str!("../src/infrastructure/store.rs");
    let tiered = include_str!("../src/infrastructure/store/tiered.rs");
    for text in [store, tiered] {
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
