//! Shared raw-SQL fixtures for the schema step 14 tests (ADR 0159, Slice 8b): the Rust port of
//! the certified `verify_schema14.py` helpers. Every key, id, digest and time is synthetic and is
//! derived at run time from a label by SHA-256, so no long literal of that shape is in the repository.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::infrastructure::{ManualClock, base64url_encode, sha256_hex};
use rusqlite::Connection;
use rusqlite::types::Value;
use sha2::{Digest, Sha256};

/// A whole second (2025-12-06 UTC), the fixture's time zero.
pub const T0: i64 = 1_765_000_000_000;
/// A live responsibility every grant may name.
pub const RID: &str = "match-alerts";
/// A revoked responsibility no grant may name.
pub const RID_REVOKED: &str = "old-feed";

fn digest(tag: &str) -> [u8; 32] {
    Sha256::digest(format!("r296/{tag}").as_bytes()).into()
}

/// A 43-character base64url public key (32 synthetic bytes, canonical spelling).
pub fn public(tag: &str) -> String {
    base64url_encode(&digest(&format!("pub/{tag}")))
}

/// The peer id of a key text: the first 16 bytes of SHA-256 over its raw bytes, as hex.
pub fn fingerprint(key: &str) -> String {
    let raw = endora_foundation::infrastructure::base64url_decode(key).expect("canonical key");
    sha256_hex(&raw)[..32].to_owned()
}

/// A 22-character base64url id or nonce.
pub fn b22(tag: &str) -> String {
    base64url_encode(&digest(&format!("id/{tag}"))[..16])
}

/// A 64-character lowercase hex value.
pub fn hex64(tag: &str) -> String {
    sha256_hex(format!("r296/hex/{tag}").as_bytes())
}

/// A file-backed store at schema 14 with two responsibilities (one revoked), opened through Core
/// so the real migration made it.
pub struct Lab {
    pub dir: PathBuf,
    pub db: PathBuf,
}

impl Lab {
    pub fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("pair-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        drop(Core::open(db.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap());
        let lab = Self { dir, db };
        let c = lab.raw();
        for (id, revoked) in [(RID, false), (RID_REVOKED, true)] {
            c.execute(
                "INSERT INTO responsibilities (id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, slo_coverage_permille, slo_freshness_max_ms, slo_missed_run_budget, params, created_ms) VALUES (?1, 'node-primary', 'node-watchdog', ?2, 3600000, 600000, 'idempotent_informational', 1, 1, 990, 7200000, 1, '{}', ?2)",
                rusqlite::params![id, T0],
            )
            .unwrap();
            if revoked {
                c.execute(
                    "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = ?2",
                    rusqlite::params![T0 + 1000, id],
                )
                .unwrap();
            }
        }
        drop(c);
        lab
    }

    /// A raw connection with foreign keys on, as every store connection has them.
    pub fn raw(&self) -> Connection {
        let c = Connection::open(&self.db).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        c
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// True when the statement runs.
pub fn ok(c: &Connection, sql: &str, args: &[Value]) -> bool {
    c.execute(sql, rusqlite::params_from_iter(args.iter()))
        .is_ok()
}

/// True when the statement is refused (and, with a needle, the message names it).
pub fn refused(c: &Connection, sql: &str, args: &[Value], needle: Option<&str>) -> bool {
    match c.execute(sql, rusqlite::params_from_iter(args.iter())) {
        Ok(_) => false,
        Err(e) => needle.is_none_or(|n| e.to_string().contains(n)),
    }
}

pub fn count(c: &Connection, sql: &str, args: &[Value]) -> i64 {
    c.query_row(sql, rusqlite::params_from_iter(args.iter()), |r| r.get(0))
        .unwrap()
}

pub fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}
pub fn i(n: i64) -> Value {
    Value::Integer(n)
}
pub const NULL: Value = Value::Null;

/// One `pairings` row as column/value pairs, in the verifier's column order.
#[derive(Clone)]
pub struct Row(pub Vec<(&'static str, Value)>);

impl Row {
    pub fn set(mut self, col: &'static str, v: Value) -> Self {
        match self.0.iter_mut().find(|(k, _)| *k == col) {
            Some(slot) => slot.1 = v,
            None => self.0.push((col, v)),
        }
        self
    }
    pub fn get(&self, col: &str) -> Value {
        self.0
            .iter()
            .find(|(k, _)| *k == col)
            .map(|(_, v)| v.clone())
            .unwrap_or(Value::Null)
    }
}

pub fn issuer_row(tag: &str) -> Row {
    let own = public(&format!("own/{tag}"));
    Row(vec![
        ("role", t("issuer")),
        ("state", t("code_issued")),
        ("own_id", t(&fingerprint(&own))),
        ("own_pub", t(&own)),
        ("own_nonce", NULL),
        ("offer_id", t(&b22(&format!("offer/{tag}")))),
        ("issuer_pub", t(&own)),
        ("code_sha256", t(&hex64(&format!("code/{tag}")))),
        ("expires_ms", i(T0 + 600_000)),
        ("consumed", i(0)),
        ("failed_attempts", i(0)),
        ("peer_id", NULL),
        ("peer_pub", NULL),
        ("peer_label", NULL),
        ("endpoint", NULL),
        ("last_counter", i(0)),
        ("last_seq", i(0)),
        ("created_ms", i(T0)),
        ("pinned_ms", NULL),
        ("activated_ms", NULL),
        ("ended_ms", NULL),
        ("revoked_ms", NULL),
        ("revoke_origin", NULL),
    ])
}

pub fn joiner_row(tag: &str, issuer_public: &str) -> Row {
    issuer_row(tag)
        .set("role", t("joiner"))
        .set("own_nonce", t(&b22(&format!("nonce/{tag}"))))
        .set("issuer_pub", t(issuer_public))
        .set("endpoint", t("https://[fd00::1]:8443"))
}

pub fn insert_pairing_verb(c: &Connection, row: &Row, verb: &str) -> rusqlite::Result<i64> {
    let cols: Vec<&str> = row.0.iter().map(|(k, _)| *k).collect();
    let marks: Vec<String> = (1..=cols.len()).map(|n| format!("?{n}")).collect();
    let values: Vec<Value> = row.0.iter().map(|(_, v)| v.clone()).collect();
    c.execute(
        &format!(
            "{verb} INTO pairings ({}) VALUES ({})",
            cols.join(", "),
            marks.join(", ")
        ),
        rusqlite::params_from_iter(values.iter()),
    )?;
    c.query_row(
        "SELECT id FROM pairings WHERE own_id = ?1",
        rusqlite::params_from_iter([row.get("own_id")].iter()),
        |r| r.get(0),
    )
}

pub fn insert_pairing(c: &Connection, row: &Row) -> rusqlite::Result<i64> {
    insert_pairing_verb(c, row, "INSERT")
}

pub fn pin(c: &Connection, pid: i64, peer_public: &str, at: i64, label: Option<&str>) {
    let role: String = c
        .query_row("SELECT role FROM pairings WHERE id = ?1", [pid], |r| {
            r.get(0)
        })
        .unwrap();
    c.execute(
        "UPDATE pairings SET state = 'key_pinned', consumed = ?1, peer_id = ?2, peer_pub = ?3, peer_label = ?4, pinned_ms = ?5 WHERE id = ?6",
        rusqlite::params![
            i64::from(role == "issuer"),
            fingerprint(peer_public),
            peer_public,
            label,
            at,
            pid
        ],
    )
    .unwrap();
}

pub fn activate(c: &Connection, pid: i64, at: i64) {
    c.execute(
        "UPDATE pairings SET state = 'active', activated_ms = ?1, last_counter = 1 WHERE id = ?2",
        [at, pid],
    )
    .unwrap();
}

pub fn expire(c: &Connection, pid: i64, at: i64) -> rusqlite::Result<usize> {
    c.execute(
        "UPDATE pairings SET state = 'expired', ended_ms = ?1 WHERE id = ?2",
        [at, pid],
    )
}

/// The mirror of `Store::revoke_pairing`: one savepoint that records the key, ends the pairing
/// (the trigger drops its grants and unbinds its slots) and, when asked, appends one evidence
/// row (`fail_evidence` makes that row break a CHECK, so everything rolls back).
pub fn revoke(
    c: &Connection,
    pid: i64,
    at: i64,
    origin: &str,
    evidence: bool,
    fail_evidence: bool,
) -> rusqlite::Result<()> {
    c.execute_batch("SAVEPOINT revoke_tx")?;
    let done = (|| -> rusqlite::Result<()> {
        let (peer_id, peer_pub): (Option<String>, Option<String>) = c.query_row(
            "SELECT peer_id, peer_pub FROM pairings WHERE id = ?1",
            [pid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        c.execute(
            "INSERT INTO revoked_peer_keys (peer_id, peer_pub, pairing_id, revoked_ms, origin) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![peer_id, peer_pub, pid, at, origin],
        )?;
        c.execute(
            "UPDATE pairings SET state = 'revoked', ended_ms = ?1, revoked_ms = ?1, revoke_origin = ?2 WHERE id = ?3 AND state IN ('key_pinned','active')",
            rusqlite::params![at, origin, pid],
        )?;
        if evidence {
            c.execute(
                "INSERT INTO evidence (call, actor, band, decision, kind, inputs_hash, output, at_ms) VALUES ('core.pair_revoke', 'owner', 'observe', ?1, 'control', 'h', 'revoked', ?2)",
                rusqlite::params![if fail_evidence { "maybe" } else { "allow" }, at],
            )?;
        }
        Ok(())
    })();
    match done {
        Ok(()) => c.execute_batch("RELEASE revoke_tx"),
        Err(e) => {
            c.execute_batch("ROLLBACK TO revoke_tx; RELEASE revoke_tx")?;
            Err(e)
        }
    }
}

pub fn revoke_plain(c: &Connection, pid: i64, at: i64) {
    revoke(c, pid, at, "local_owner", true, false).unwrap();
}

/// One `pairing_grants` row with overrides.
pub fn grant(
    c: &Connection,
    pid: i64,
    verb: &str,
    over: &[(&'static str, Value)],
) -> rusqlite::Result<usize> {
    let mut row = Row(vec![
        ("pairing_id", i(pid)),
        ("direction", t("received")),
        ("grant_id", t(&b22(&format!("grant/{pid}")))),
        ("responsibility_id", t(RID)),
        ("effect_class", t("read_only")),
        ("not_after_ms", i(T0 + 86_400_000)),
        ("seq", i(1)),
        ("owner_proof_ref", t(&hex64("proof"))),
        ("created_ms", i(T0 + 5000)),
    ]);
    for (k, v) in over {
        row = row.set(k, v.clone());
    }
    let cols: Vec<&str> = row.0.iter().map(|(k, _)| *k).collect();
    let marks: Vec<String> = (1..=cols.len()).map(|n| format!("?{n}")).collect();
    let values: Vec<Value> = row.0.iter().map(|(_, v)| v.clone()).collect();
    c.execute(
        &format!(
            "{verb} INTO pairing_grants ({}) VALUES ({})",
            cols.join(", "),
            marks.join(", ")
        ),
        rusqlite::params_from_iter(values.iter()),
    )
}

pub fn bind(
    c: &Connection,
    slot: &str,
    pid: Option<i64>,
    at: i64,
    verb: &str,
) -> rusqlite::Result<usize> {
    c.execute(
        &format!("{verb} INTO node_slots (slot, pairing_id, bound_ms, unbound_ms) VALUES (?1, ?2, ?3, NULL)"),
        rusqlite::params![slot, pid, at],
    )
}

/// Issuer A (active, peer KA), joiner B (key_pinned to issuer key KB), issuer C (code_issued).
pub struct World {
    pub a: i64,
    pub b: i64,
    pub c: i64,
    pub ka: String,
    pub kb: String,
}

pub fn world(c: &Connection) -> World {
    let (ka, kb) = (public("peer/a"), public("peer/b"));
    let a = insert_pairing(c, &issuer_row("a")).unwrap();
    pin(c, a, &ka, T0 + 1000, Some("box-b"));
    activate(c, a, T0 + 2000);
    let b = insert_pairing(c, &joiner_row("b", &kb)).unwrap();
    pin(c, b, &kb, T0 + 1000, None);
    let cc = insert_pairing(c, &issuer_row("c")).unwrap();
    World {
        a,
        b,
        c: cc,
        ka,
        kb,
    }
}

/// The four step-14 tables, in dump order.
pub const STEP14_TABLES: [&str; 4] = [
    "pairings",
    "pairing_grants",
    "revoked_peer_keys",
    "node_slots",
];

/// A typed dump of the given tables (the shape of `Store::canonical_dump`).
pub fn dump(c: &Connection, tables: &[&str]) -> String {
    let mut out = String::new();
    for table in tables {
        out.push_str(&format!("# {table}\n"));
        let mut stmt = c
            .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
            .unwrap();
        let n = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            for k in 0..n {
                let v: Value = r.get(k).unwrap();
                out.push_str(&format!("{v:?}|"));
            }
            out.push('\n');
        }
    }
    out
}
