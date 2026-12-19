//! The database is the second wall (ADR 0158): the Rust mirror of the certified
//! `verify_schema13.py`. Every closed list of the work #272 contract is a CHECK, a responsibility
//! changes exactly once (its revocation), rows are never removed or replaced, the log is
//! append-only, records must sit on the schedule, and no effect is recorded after revocation.
//! Each attack runs as raw SQL against a real file store, the way a same-user process could.
//! The last tests prove the page-copy restore (work #306, S1) and the store's own reads.

mod responsibility_support;

use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::domain::responsibility::{
    ClosureState, ESCALATION_REASONS, OccurrenceState, Reason, ReasonCode, RecordKind,
};
use endora_foundation::infrastructure::{ManualClock, SCHEMA_VERSION};
use rusqlite::{Connection, params};

use responsibility_support::{
    CADENCE_S, FIRST_S, Lab, PRIMARY, START_MS, TOKEN, WATCHDOG, closure, effect, event, heartbeat,
    occurrence_intent, record, rid, slot,
};

const RID: &str = "resp-a";

/// A valid row of `responsibilities`, with `id` and an optional raw SQL override `col = value`.
fn insert_resp(c: &Connection, id: &str, set: Option<(&str, &str)>) -> rusqlite::Result<usize> {
    let mut cols = vec![
        ("id", format!("'{id}'")),
        ("owner_node", "'node-primary'".to_owned()),
        ("watchdog_node", "'node-watchdog'".to_owned()),
        ("first_epoch_ms", (FIRST_S * 1000).to_string()),
        ("cadence_ms", (CADENCE_S * 1000).to_string()),
        ("window_ms", "600000".to_owned()),
        ("effect_class", "'idempotent_informational'".to_owned()),
        ("max_fault_duplicate_bound", "1".to_owned()),
        ("takeover_allowed", "1".to_owned()),
        ("slo_coverage_permille", "1000".to_owned()),
        ("slo_freshness_max_ms", "7200000".to_owned()),
        ("slo_missed_run_budget", "0".to_owned()),
        ("params", "'{}'".to_owned()),
        ("created_ms", START_MS.to_string()),
        ("revoked_ms", "NULL".to_owned()),
    ];
    if let Some((col, value)) = set {
        let slot = cols
            .iter_mut()
            .find(|(k, _)| *k == col)
            .unwrap_or_else(|| panic!("no column {col}"));
        slot.1 = value.to_owned();
    }
    let names: Vec<&str> = cols.iter().map(|(k, _)| *k).collect();
    let values: Vec<&str> = cols.iter().map(|(_, v)| v.as_str()).collect();
    c.execute(
        &format!(
            "INSERT INTO responsibilities ({}) VALUES ({})",
            names.join(","),
            values.join(",")
        ),
        [],
    )
}

/// One log row. `rid` and `sched_s` together, or neither (node level).
#[allow(clippy::too_many_arguments)]
fn log(
    c: &Connection,
    node: &str,
    rid: Option<&str>,
    sched_s: Option<i64>,
    kind: &str,
    state: Option<&str>,
    reason: Option<&str>,
    at_ms: i64,
) -> rusqlite::Result<usize> {
    let occ = rid.zip(sched_s).map(|(r, s)| format!("{r}@{s}"));
    c.execute(
        "INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, state, reason, at_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![node, rid, occ, sched_s.map(|s| s * 1000), kind, state, reason, at_ms],
    )
}

fn lab_with_row(name: &str) -> (Lab, Connection) {
    let lab = Lab::new(name);
    let c = lab.raw();
    insert_resp(&c, RID, None).unwrap();
    (lab, c)
}

fn err_text(r: rusqlite::Result<usize>) -> String {
    match r {
        Ok(n) => panic!("expected a refusal, got {n} row(s) changed"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn exactly_the_twenty_certified_closure_pairs_are_accepted() {
    let (_lab, c) = lab_with_row("pairs");
    let mut accepted = Vec::new();
    for state in OccurrenceState::ALL {
        for reason in ReasonCode::ALL.iter().map(|r| Some(r.name())).chain([None]) {
            let ok = log(
                &c,
                "node-primary",
                Some(RID),
                Some(FIRST_S),
                "occurrence_closed",
                Some(state.name()),
                reason,
                START_MS,
            )
            .is_ok();
            if ok {
                accepted.push((state.name(), reason.unwrap_or("")));
            }
        }
    }
    let want: Vec<(&str, &str)> = OccurrenceState::ALL
        .iter()
        .flat_map(|s| {
            ReasonCode::ALL
                .iter()
                .filter(move |r| r.closure_state() == Some(*s))
                .map(move |r| (s.name(), r.name()))
        })
        .collect();
    assert_eq!(want.len(), 20);
    assert_eq!(accepted, want);
    // A state never rides on another kind, and a closure always has one.
    assert!(
        log(
            &c,
            "node-primary",
            Some(RID),
            Some(FIRST_S),
            "escalation",
            Some("done"),
            Some("confirmed"),
            START_MS
        )
        .is_err()
    );
    assert!(
        log(
            &c,
            "node-primary",
            Some(RID),
            Some(FIRST_S),
            "occurrence_closed",
            None,
            Some("confirmed"),
            START_MS
        )
        .is_err()
    );
}

#[test]
fn each_kind_accepts_exactly_its_certified_reasons() {
    let (_lab, c) = lab_with_row("kinds");
    for kind in RecordKind::ALL {
        if kind == RecordKind::OccurrenceClosed {
            continue;
        }
        let (r, s) = if kind.is_node_level() {
            (None, None)
        } else {
            (Some(RID), Some(FIRST_S))
        };
        let mut accepted: Vec<Option<&str>> = Vec::new();
        for reason in [None]
            .into_iter()
            .chain(ReasonCode::ALL.iter().map(|x| Some(x.name())))
        {
            if log(
                &c,
                "node-watchdog",
                r,
                s,
                kind.name(),
                None,
                reason,
                START_MS,
            )
            .is_ok()
            {
                accepted.push(reason);
            }
        }
        let want: Vec<Option<&str>> = match kind {
            RecordKind::Escalation => {
                let mut v: Vec<Option<&str>> =
                    ESCALATION_REASONS.iter().map(|x| Some(x.name())).collect();
                v.sort_unstable();
                v
            }
            RecordKind::SourceCheck => vec![
                None,
                Some("schema_drift"),
                Some("stale"),
                Some("unreachable"),
            ],
            RecordKind::RepairRequested => vec![Some("schema_drift")],
            RecordKind::EffectRejected => vec![Some("stale_token")],
            _ => vec![None],
        };
        let mut got = accepted.clone();
        got.sort_unstable();
        assert_eq!(got, want, "{}", kind.name());
    }
}

#[test]
fn kinds_nodes_and_node_level_shape_are_closed() {
    let (_lab, c) = lab_with_row("shape");
    assert!(
        log(
            &c,
            "node-primary",
            None,
            None,
            "bogus",
            None,
            None,
            START_MS
        )
        .is_err()
    );
    assert!(
        log(
            &c,
            "node-third",
            None,
            None,
            "heartbeat",
            None,
            None,
            START_MS
        )
        .is_err()
    );
    // A node-level kind names no responsibility; every other kind names one.
    assert!(
        log(
            &c,
            "node-primary",
            Some(RID),
            Some(FIRST_S),
            "heartbeat",
            None,
            None,
            START_MS
        )
        .is_err()
    );
    assert!(
        log(
            &c,
            "node-primary",
            None,
            None,
            "intent_written",
            None,
            None,
            START_MS
        )
        .is_err()
    );
    assert!(
        log(
            &c,
            "node-primary",
            None,
            None,
            "heartbeat",
            None,
            None,
            START_MS
        )
        .is_ok()
    );
    // An occurrence id that is not `id@seconds` of its own slot.
    let bad_occ = c.execute(
        "INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, at_ms) VALUES ('node-primary', ?1, ?2, ?3, 'intent_written', 0)",
        params![RID, format!("{RID}@0{FIRST_S}"), FIRST_S * 1000],
    );
    assert!(bad_occ.is_err());
    for (col, value) in [
        ("scheduled_ms", format!("{}", FIRST_S * 1000 + 1)),
        ("detail", "'[]'".to_owned()),
        ("detail", "'not json'".to_owned()),
        ("dedupe_key", "''".to_owned()),
        ("dedupe_key", format!("'{}'", "k".repeat(129))),
        ("fence_token", "0".to_owned()),
        ("at_ms", "-1".to_owned()),
        ("at_ms", "'soon'".to_owned()),
    ] {
        let mut cols = vec![
            ("node", "'node-primary'".to_owned()),
            ("responsibility_id", format!("'{RID}'")),
            ("occurrence_id", format!("'{RID}@{FIRST_S}'")),
            ("scheduled_ms", (FIRST_S * 1000).to_string()),
            ("kind", "'intent_written'".to_owned()),
            ("dedupe_key", "NULL".to_owned()),
            ("fence_token", "NULL".to_owned()),
            ("detail", "'{}'".to_owned()),
            ("at_ms", "0".to_owned()),
        ];
        for slot in cols.iter_mut().filter(|(k, _)| *k == col) {
            slot.1.clone_from(&value);
        }
        let names: Vec<&str> = cols.iter().map(|(k, _)| *k).collect();
        let values: Vec<&str> = cols.iter().map(|(_, v)| v.as_str()).collect();
        let r = c.execute(
            &format!(
                "INSERT INTO responsibility_log ({}) VALUES ({})",
                names.join(","),
                values.join(",")
            ),
            [],
        );
        assert!(r.is_err(), "{col} = {value} must be refused");
    }
}

#[test]
fn the_record_bounds_and_identity_are_checks() {
    let lab = Lab::new("bounds");
    let c = lab.raw();
    for (n, (col, value)) in [
        ("id", "'Upper'"),
        ("id", "'9starts-with-digit'"),
        ("id", "'has_underscore'"),
        ("id", "''"),
        ("owner_node", "'node-third'"),
        ("watchdog_node", "'node-primary'"),
        ("first_epoch_ms", "1500"),
        ("first_epoch_ms", "100000000001000"),
        ("cadence_ms", "999"),
        ("cadence_ms", "10000001000"),
        ("window_ms", "3601000"),
        ("window_ms", "1500"),
        ("effect_class", "'other'"),
        ("max_fault_duplicate_bound", "101"),
        ("takeover_allowed", "2"),
        ("slo_coverage_permille", "1001"),
        ("slo_freshness_max_ms", "999"),
        ("slo_missed_run_budget", "-1"),
        ("params", "'[]'"),
        ("params", "'{'"),
        ("created_ms", "-1"),
        ("revoked_ms", "1"),
        ("cadence_ms", "'hourly'"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = if col == "id" {
            "x".to_owned()
        } else {
            format!("b-{n}")
        };
        let r = insert_resp(&c, &id, Some((col, value)));
        assert!(r.is_err(), "{col} = {value} must be refused");
    }
    // 41 characters is one too many; 40 is fine.
    assert!(insert_resp(&c, &format!("a{}", "b".repeat(40)), None).is_err());
    assert!(insert_resp(&c, &format!("a{}", "b".repeat(39)), None).is_ok());
    // A fenced class tolerates no duplicate.
    let fenced = c.execute(
        &format!(
            "INSERT INTO responsibilities (id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, slo_coverage_permille, slo_freshness_max_ms, slo_missed_run_budget, params, created_ms) VALUES ('fenced-a','node-primary','node-watchdog',{},3600000,600000,'fenced_consequential',1,0,1000,7200000,0,'{{}}',0)",
            FIRST_S * 1000
        ),
        [],
    );
    assert!(fenced.is_err());
}

const COLUMNS: [(&str, &str); 14] = [
    ("id", "'other-id'"),
    ("owner_node", "'node-watchdog'"),
    ("watchdog_node", "'node-primary'"),
    ("first_epoch_ms", "0"),
    ("cadence_ms", "7200000"),
    ("window_ms", "1000"),
    ("effect_class", "'fenced_consequential'"),
    ("max_fault_duplicate_bound", "0"),
    ("takeover_allowed", "0"),
    ("slo_coverage_permille", "1"),
    ("slo_freshness_max_ms", "1000"),
    ("slo_missed_run_budget", "5"),
    ("params", "'{\"channel\":\"other\"}'"),
    ("created_ms", "0"),
];

#[test]
fn a_responsibility_changes_once_revoked_ms_from_null_and_nothing_else() {
    let (_lab, c) = lab_with_row("once");
    for (col, value) in COLUMNS {
        let alone = c.execute(&format!("UPDATE responsibilities SET {col} = {value}"), []);
        assert!(
            err_text(alone).contains("changes once"),
            "{col} alone is refused by the one-shot trigger"
        );
        let with = c.execute(
            &format!("UPDATE responsibilities SET {col} = {value}, revoked_ms = {START_MS}"),
            [],
        );
        assert!(
            err_text(with).contains("changes once"),
            "{col} with a revocation is refused"
        );
    }
    let noop = c.execute("UPDATE responsibilities SET id = id", []);
    assert!(err_text(noop).contains("changes once"));
    let upsert = c.execute(
        &format!(
            "INSERT INTO responsibilities (id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, slo_coverage_permille, slo_freshness_max_ms, slo_missed_run_budget, params, created_ms) VALUES ('{RID}','node-primary','node-watchdog',{},3600000,600000,'idempotent_informational',1,1,1000,7200000,0,'{{}}',0) ON CONFLICT(id) DO UPDATE SET slo_missed_run_budget = 9",
            FIRST_S * 1000
        ),
        [],
    );
    assert!(upsert.is_err(), "an upsert is refused");
    assert_eq!(
        c.execute(
            &format!("UPDATE responsibilities SET revoked_ms = {START_MS}"),
            []
        )
        .unwrap(),
        1,
        "the one allowed change"
    );
    let again = c.execute(
        &format!("UPDATE responsibilities SET revoked_ms = {}", START_MS + 1),
        [],
    );
    assert!(
        err_text(again).contains("changes once"),
        "a second revocation"
    );
    let undo = c.execute("UPDATE responsibilities SET revoked_ms = NULL", []);
    assert!(err_text(undo).contains("changes once"), "an un-revocation");
}

#[test]
fn responsibilities_are_never_removed_or_replaced() {
    let (_lab, c) = lab_with_row("replace");
    assert!(err_text(c.execute("DELETE FROM responsibilities", [])).contains("never removed"));
    let all = "(id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, slo_coverage_permille, slo_freshness_max_ms, slo_missed_run_budget, params, created_ms)";
    let values = format!(
        "VALUES ('{RID}','node-primary','node-watchdog',{},3600000,600000,'idempotent_informational',0,0,1,1000,0,'{{}}',0)",
        FIRST_S * 1000
    );
    for verb in [
        "INSERT OR REPLACE INTO",
        "REPLACE INTO",
        "INSERT OR IGNORE INTO",
        "INSERT INTO",
    ] {
        let r = c.execute(&format!("{verb} responsibilities {all} {values}"), []);
        assert!(err_text(r).contains("never replaced"), "{verb}");
    }
    let n: i64 = c
        .query_row(
            "SELECT max_fault_duplicate_bound FROM responsibilities",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 1, "the stored row is unchanged");
}

#[test]
fn the_log_is_append_only() {
    let (_lab, c) = lab_with_row("append");
    log(
        &c,
        "node-primary",
        Some(RID),
        Some(FIRST_S),
        "intent_written",
        None,
        None,
        START_MS,
    )
    .unwrap();
    assert!(
        err_text(c.execute("UPDATE responsibility_log SET at_ms = 5", [])).contains("append-only")
    );
    assert!(err_text(c.execute("DELETE FROM responsibility_log", [])).contains("append-only"));
    let over = c.execute(
        &format!(
            "INSERT OR REPLACE INTO responsibility_log (seq, node, kind, at_ms) VALUES (1, 'node-primary', 'heartbeat', {START_MS})"
        ),
        [],
    );
    assert!(err_text(over).contains("append-only"));
    // A fresh append, even spelled INSERT OR REPLACE, still works.
    c.execute(
        &format!(
            "INSERT OR REPLACE INTO responsibility_log (node, kind, at_ms) VALUES ('node-primary', 'heartbeat', {START_MS})"
        ),
        [],
    )
    .unwrap();
    let n: i64 = c
        .query_row("SELECT COUNT(*) FROM responsibility_log", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2);
}

#[test]
fn records_must_sit_on_the_schedule_and_before_revocation() {
    let (_lab, c) = lab_with_row("schedule");
    let try_at = |s: i64| {
        log(
            &c,
            "node-primary",
            Some(RID),
            Some(s),
            "missed_detected",
            None,
            None,
            START_MS,
        )
    };
    assert!(
        err_text(try_at(FIRST_S - CADENCE_S)).contains("schedule"),
        "before the first slot"
    );
    assert!(
        err_text(try_at(FIRST_S + 1)).contains("schedule"),
        "between slots"
    );
    try_at(FIRST_S + CADENCE_S).unwrap();
    let revoked_ms = (FIRST_S + 2 * CADENCE_S) * 1000;
    c.execute("UPDATE responsibilities SET revoked_ms = ?1", [revoked_ms])
        .unwrap();
    assert!(
        err_text(try_at(FIRST_S + 2 * CADENCE_S)).contains("schedule"),
        "at revocation"
    );
    assert!(
        err_text(try_at(FIRST_S + 3 * CADENCE_S)).contains("schedule"),
        "after revocation"
    );
    try_at(FIRST_S).unwrap();
}

#[test]
fn no_intent_or_attempt_after_revocation_but_a_confirmation_may_still_close_it() {
    let (_lab, c) = lab_with_row("after-revoke");
    let revoked_ms = FIRST_S * 1000 + 5_000;
    c.execute("UPDATE responsibilities SET revoked_ms = ?1", [revoked_ms])
        .unwrap();
    for kind in ["intent_written", "effect_attempted"] {
        let r = log(
            &c,
            "node-primary",
            Some(RID),
            Some(FIRST_S),
            kind,
            None,
            None,
            revoked_ms,
        );
        assert!(err_text(r).contains("after revocation"), "{kind}");
        log(
            &c,
            "node-primary",
            Some(RID),
            Some(FIRST_S),
            kind,
            None,
            None,
            revoked_ms - 1,
        )
        .unwrap();
    }
    log(
        &c,
        "node-primary",
        Some(RID),
        Some(FIRST_S),
        "effect_confirmed",
        None,
        None,
        revoked_ms + 10,
    )
    .unwrap();
    log(
        &c,
        "node-watchdog",
        Some(RID),
        Some(FIRST_S),
        "occurrence_closed",
        Some("pending_or_unknown"),
        Some("revoked_in_flight"),
        revoked_ms + 20,
    )
    .unwrap();
}

#[test]
fn a_log_row_never_loses_its_responsibility_even_without_the_removal_trigger() {
    let lab = Lab::new("restrict");
    let c = lab.raw();
    insert_resp(&c, RID, None).unwrap();
    log(
        &c,
        "node-primary",
        Some(RID),
        Some(FIRST_S),
        "intent_written",
        None,
        None,
        START_MS,
    )
    .unwrap();
    drop(c);
    let copy = lab.dir.join("copy.db");
    endora_persistence::snapshot(&lab.db, &copy).unwrap();
    let c = Connection::open(&copy).unwrap();
    c.pragma_update(None, "foreign_keys", "ON").unwrap();
    c.execute_batch("DROP TRIGGER responsibilities_no_removal")
        .unwrap();
    let r = c.execute("DELETE FROM responsibilities", []);
    assert!(err_text(r).contains("FOREIGN KEY"));
    // An orphan record is refused as well.
    let orphan = log(
        &c,
        "node-primary",
        Some("no-such"),
        Some(FIRST_S),
        "intent_written",
        None,
        None,
        START_MS,
    );
    assert!(err_text(orphan).contains("FOREIGN KEY"));
}

/// A store with two responsibilities, one revoked, and log rows of several kinds.
fn populated(dir: &std::path::Path) -> (Core, std::path::PathBuf) {
    let db = dir.join("live.db");
    let clock = Arc::new(ManualClock::new(START_MS));
    let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
    core.enroll_owner(TOKEN).unwrap();
    let p = core.authenticate_owner(TOKEN).unwrap();
    core.add_responsibility(&p, record("keep-a")).unwrap();
    core.add_responsibility(&p, record("gone-b")).unwrap();
    clock.set(slot(0) * 1000 + 1_000);
    core.record_occurrence_event(PRIMARY, heartbeat()).unwrap();
    for e in [
        occurrence_intent("keep-a", 0),
        effect("keep-a", 0, RecordKind::IntentWritten, "k-a-0"),
        effect("keep-a", 0, RecordKind::EffectAttempted, "k-a-0"),
        effect("keep-a", 0, RecordKind::EffectConfirmed, "k-a-0"),
        closure("keep-a", 0, ClosureState::Done, Reason::Confirmed),
        occurrence_intent("gone-b", 0),
    ] {
        core.record_occurrence_event(PRIMARY, e).unwrap();
    }
    clock.set(slot(0) * 1000 + 2_000);
    core.revoke_responsibility(&p, &rid("gone-b")).unwrap();
    clock.set(slot(1) * 1000 + 700_000);
    core.reconcile_responsibilities().unwrap();
    (core, db)
}

fn sequences(c: &Connection) -> Vec<(String, i64)> {
    c.prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn a_page_copy_restores_the_same_dump_and_the_guards_still_hold() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("resp-restore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (core, live) = populated(&dir);
    let want = core.store().dump_hash().unwrap();
    assert!(core.store().responsibility_log("gone-b").unwrap().len() >= 2);
    // VACUUM INTO while running (the `backup` command's way).
    let snap = dir.join("snap.db");
    endora_persistence::snapshot(&live, &snap).unwrap();
    drop(core);
    // And an idle file copy.
    let copy = dir.join("copy.db");
    std::fs::copy(&live, &copy).unwrap();
    let live_seq = sequences(&Connection::open(&live).unwrap());
    for restored in [&snap, &copy] {
        let c = Connection::open(restored).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        let ok: String = c
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok, "ok");
        let fk: i64 = c
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(fk, 0);
        assert_eq!(sequences(&c), live_seq, "every sqlite_sequence row");
        drop(c);
        let core = Core::open(
            restored.to_str().unwrap(),
            Arc::new(ManualClock::new(START_MS)),
        )
        .unwrap();
        assert_eq!(core.store().dump_hash().unwrap(), want);
        let v: i64 = core
            .store()
            .db()
            .lock()
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        drop(core);
        // The guards hold on the restored file, and refusing changes nothing.
        let c = Connection::open(restored).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        assert!(
            c.execute(
                "UPDATE responsibilities SET revoked_ms = NULL WHERE id = 'gone-b'",
                []
            )
            .is_err()
        );
        assert!(c.execute("DELETE FROM responsibilities", []).is_err());
        assert!(
            c.execute("UPDATE responsibility_log SET at_ms = 0", [])
                .is_err()
        );
        assert!(
            c.execute(
                "INSERT OR REPLACE INTO responsibility_log (seq, node, kind, at_ms) VALUES (1, 'node-primary', 'heartbeat', 0)",
                []
            )
            .is_err()
        );
        drop(c);
        let again = Core::open(
            restored.to_str().unwrap(),
            Arc::new(ManualClock::new(START_MS)),
        )
        .unwrap();
        assert_eq!(again.store().dump_hash().unwrap(), want);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_store_reads_back_what_core_wrote() {
    let lab = Lab::new("reads");
    let p = lab.proof();
    assert_eq!(lab.core.store().responsibility_count().unwrap(), 0);
    lab.core.add_responsibility(&p, record("read-a")).unwrap();
    lab.at(START_MS + 5);
    lab.core.add_responsibility(&p, record("read-b")).unwrap();
    assert_eq!(lab.core.store().responsibility_count().unwrap(), 2);
    let all = lab.core.store().responsibilities().unwrap();
    let ids: Vec<&str> = all.iter().map(|s| s.record.id.as_str()).collect();
    assert_eq!(ids, ["read-a", "read-b"], "rowid order");
    assert_eq!(all[0].record, record("read-a"));
    assert_eq!((all[0].created_ms, all[0].revoked_ms), (START_MS, None));
    assert_eq!(all[1].created_ms, START_MS + 5);
    assert!(lab.core.store().responsibility("nope").unwrap().is_none());
    lab.at(slot(0) * 1000 + 1_000);
    let seq = lab
        .core
        .record_occurrence_event(
            WATCHDOG,
            effect("read-a", 0, RecordKind::IntentWritten, "k-1"),
        )
        .unwrap();
    let rows = lab.core.store().responsibility_log("read-a").unwrap();
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r.seq, seq);
    assert_eq!(r.node, WATCHDOG);
    assert_eq!(r.responsibility.as_deref(), Some("read-a"));
    assert_eq!(
        r.occurrence_id.as_deref(),
        Some(format!("read-a@{}", slot(0)).as_str())
    );
    assert_eq!(r.scheduled_ms, Some(slot(0) * 1000));
    assert_eq!(r.kind, RecordKind::IntentWritten);
    assert_eq!((r.state, r.reason), (None, None));
    assert_eq!(r.dedupe_key.as_deref(), Some("k-1"));
    assert_eq!(r.detail, r#"{"scope":"effect"}"#);
    assert_eq!(r.at_ms, slot(0) * 1000 + 1_000);
    assert!(
        lab.core
            .store()
            .responsibility_log("read-b")
            .unwrap()
            .is_empty()
    );
    let _ = event;
}
