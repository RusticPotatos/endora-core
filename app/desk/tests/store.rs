//! The Desk's own database: advisories only, never Core's data.

use endora_desk::store::{Advisory, DeskStore};

fn adv(leader: &str, sig: &str, outcome: &str, at: i64) -> Advisory {
    Advisory {
        id: 0,
        leader_key: leader.into(),
        episode_key: leader.into(),
        signature: sig.into(),
        item: 7,
        model: "arm".into(),
        outcome: outcome.into(),
        answer: (outcome == "verified").then(|| "the image is gone".to_owned()),
        citations: vec![("evidence-3".into(), "image not present".into())],
        faults: if outcome == "refused" {
            vec!["a fault".into()]
        } else {
            vec![]
        },
        wall_ms: 1234,
        prompt_tokens: 100,
        completion_tokens: 20,
        at_ms: at,
    }
}

#[test]
fn an_advisory_round_trips_and_one_decision_is_kept_per_episode_and_cause() {
    let s = DeskStore::open_memory().unwrap();
    s.insert(&adv("r1-failing-1", "sig", "verified", 1000))
        .unwrap();
    let got = s.find("r1-failing-1", "sig").unwrap().unwrap();
    assert_eq!(got.outcome, "verified");
    assert_eq!(got.answer.as_deref(), Some("the image is gone"));
    assert_eq!(
        got.citations,
        vec![("evidence-3".to_owned(), "image not present".to_owned())]
    );
    assert_eq!(
        (got.wall_ms, got.prompt_tokens, got.completion_tokens),
        (1234, 100, 20)
    );
    assert!(got.id > 0);
    // The same episode and cause cannot be decided twice.
    assert!(
        s.insert(&adv("r1-failing-1", "sig", "refused", 2000))
            .is_err()
    );
    // A changed cause is a new row; another episode is a new row.
    s.insert(&adv("r1-failing-1", "other", "not_found", 3000))
        .unwrap();
    s.insert(&adv("r2-failing-9", "sig", "refused", 4000))
        .unwrap();
    assert_eq!(
        s.latest_for_leader("r1-failing-1")
            .unwrap()
            .unwrap()
            .signature,
        "other"
    );
    assert_eq!(s.recent(10).unwrap().len(), 3);
    assert_eq!(s.recent(2).unwrap().len(), 2);
}

#[test]
fn unavailable_may_be_retried_and_is_counted_and_never_blocks_a_real_decision() {
    let s = DeskStore::open_memory().unwrap();
    for t in [1000, 2000, 3000] {
        s.insert(&adv("k", "sig", "unavailable", t)).unwrap();
    }
    assert_eq!(s.unavailable_attempts("k", "sig").unwrap(), (3, Some(3000)));
    assert!(
        s.find("k", "sig").unwrap().is_none(),
        "unavailable is not a decision"
    );
    s.insert(&adv("k", "sig", "verified", 4000)).unwrap();
    assert_eq!(s.find("k", "sig").unwrap().unwrap().outcome, "verified");
    assert_eq!(s.count_since(2500).unwrap(), 2);
}

#[test]
fn the_file_is_private_and_holds_only_advisories() {
    let dir = std::env::temp_dir().join(format!("endora-desk-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("desk.db");
    let s = DeskStore::open(&p).unwrap();
    s.insert(&adv("k", "sig", "verified", 1)).unwrap();
    drop(s);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let c = rusqlite::Connection::open(&p).unwrap();
    let tables: Vec<String> = c
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(tables, vec!["advisories".to_owned(), "meta".to_owned()]);
    // Reopening keeps the data and a file of a newer schema is refused, not touched.
    let s = DeskStore::open(&p).unwrap();
    assert_eq!(s.recent(5).unwrap().len(), 1);
    drop(s);
    c.execute("UPDATE meta SET value='99' WHERE key='schema'", [])
        .unwrap();
    drop(c);
    assert!(DeskStore::open(&p).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A synthetic database with only a `meta` table that says `value` for its schema.
fn only_meta(name: &str, value: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("desk-store-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("desk.db");
    let c = rusqlite::Connection::open(&p).unwrap();
    c.execute_batch("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);")
        .unwrap();
    c.execute("INSERT INTO meta(key,value) VALUES('schema',?1)", [value])
        .unwrap();
    p
}

fn master_names(p: &std::path::Path) -> Vec<String> {
    let c = rusqlite::Connection::open(p).unwrap();
    c.prepare("SELECT type || ':' || name FROM sqlite_master ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn table_count(p: &std::path::Path) -> i64 {
    rusqlite::Connection::open(p)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn a_newer_or_malformed_database_is_refused_before_any_table_is_made() {
    for (name, value) in [("newer", "99"), ("garbled", "not-a-number")] {
        let p = only_meta(name, value);
        let before = std::fs::read(&p).unwrap();
        let schema_before = master_names(&p);
        assert_eq!(table_count(&p), 1);
        let err = DeskStore::open(&p).err().unwrap_or_else(|| {
            panic!("{name}: a database of schema `{value}` was opened");
        });
        assert!(err.contains("nothing was changed"), "{name}: {err}");
        // Not one table or index was added, and the file's bytes are as they were.
        assert_eq!(table_count(&p), 1, "{name}: a table was made");
        assert_eq!(
            master_names(&p),
            schema_before,
            "{name}: the schema changed"
        );
        assert_eq!(std::fs::read(&p).unwrap(), before, "{name}: bytes changed");
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }
}
