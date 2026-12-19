//! Schema step 14 guards (ADR 0159, Slice 8b), on real SQLite: the Rust mirror of the certified
//! `verify_schema14.py` world checks of the closed-list, lifecycle, revocation, grant and slot
//! groups, by the same names. Every check passes on the migrated store; each of the 25 triggers,
//! removed alone from the step-14 DDL, makes its named check fail; each of the 10 layered second
//! walls is masked alone and caught together with its twin. Then the revoke transaction and its
//! rollback, and the page-copy restore proof of the full dump (25 tables since step 17).

mod pairing_support;

use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::infrastructure::{ManualClock, SCHEMA_VERSION};
use rusqlite::Connection;
use rusqlite::types::Value;

use pairing_support::{
    Lab, NULL, RID, RID_REVOKED, Row, STEP14_TABLES, T0, World, activate, b22, bind, count, dump,
    expire, fingerprint, grant, hex64, i, insert_pairing, insert_pairing_verb, issuer_row,
    joiner_row, ok, pin, public, refused, revoke, revoke_plain, t, world,
};

/// The step-14 DDL as compiled into the store.
const STEP14: &str = include_str!("../src/infrastructure/pairing_schema.sql");
const STEP12_FIXTURE: &str = include_str!("fixtures/schema_v12.sql");
const STEP13: &str = include_str!("../src/infrastructure/responsibility_schema.sql");

const STATES: [&str; 5] = ["code_issued", "key_pinned", "active", "revoked", "expired"];
const ALLOWED_MOVES: [(&str, &str); 9] = [
    ("code_issued", "code_issued"),
    ("code_issued", "key_pinned"),
    ("code_issued", "expired"),
    ("key_pinned", "key_pinned"),
    ("key_pinned", "active"),
    ("key_pinned", "revoked"),
    ("key_pinned", "expired"),
    ("active", "active"),
    ("active", "revoked"),
];

type Check = fn(&Connection) -> bool;

fn accepts_each<V: Clone>(
    c: &Connection,
    values: &[V],
    make: impl Fn(&Connection, usize, V) -> rusqlite::Result<()>,
) -> bool {
    for (n, v) in values.iter().cloned().enumerate() {
        c.execute_batch("SAVEPOINT each").unwrap();
        if make(c, n, v).is_err() {
            c.execute_batch("ROLLBACK TO each; RELEASE each").unwrap();
            return false;
        }
        c.execute_batch("RELEASE each").unwrap();
    }
    true
}

fn refuses_each<V: Clone>(
    c: &Connection,
    values: &[V],
    make: impl Fn(&Connection, usize, V) -> rusqlite::Result<()>,
) -> bool {
    values
        .iter()
        .cloned()
        .enumerate()
        .all(|(n, v)| make(c, n, v).is_err())
}

fn ins(c: &Connection, row: &Row) -> rusqlite::Result<()> {
    insert_pairing(c, row).map(|_| ())
}

fn g(c: &Connection, pid: i64, over: &[(&'static str, Value)]) -> rusqlite::Result<()> {
    grant(c, pid, "INSERT", over).map(|_| ())
}

fn revoked_key_row(c: &Connection, key: &str, pid: i64, at: i64, origin: &str) {
    c.execute(
        "INSERT INTO revoked_peer_keys (peer_id, peer_pub, pairing_id, revoked_ms, origin) VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![fingerprint(key), key, pid, at, origin],
    )
    .unwrap();
}

// ------------------------------------------------------------------ closed lists

fn role_closed(c: &Connection) -> bool {
    accepts_each(c, &["issuer"], |c, n, v| {
        ins(c, &issuer_row(&format!("r{n}")).set("role", t(v)))
    }) && accepts_each(c, &["joiner"], |c, n, _| {
        ins(c, &joiner_row(&format!("j{n}"), &public("x")))
    }) && refuses_each(
        c,
        &["Issuer", "owner", "watch", "", " issuer"],
        |c, n, v| ins(c, &issuer_row(&format!("q{n}")).set("role", t(v))),
    )
}

fn state_closed_unpaired_never_stored(c: &Connection) -> bool {
    let a = insert_pairing(c, &issuer_row("s")).unwrap();
    refuses_each(
        c,
        &["unpaired", "Active", "pinned", "", "revoked "],
        |c, _, v| {
            c.execute(
                "UPDATE pairings SET state = ?1 WHERE id = ?2",
                rusqlite::params![v, a],
            )
            .map(|_| ())
        },
    )
}

fn grant_effect_class_closed_fenced_refused(c: &Connection) -> bool {
    let w = world(c);
    accepts_each(c, &["read_only", "idempotent_informational"], |c, _, v| {
        g(c, w.b, &[("effect_class", t(v))])
    }) && refuses_each(
        c,
        &["fenced_consequential", "READ_ONLY", "write", ""],
        |c, n, v| {
            g(
                c,
                w.b,
                &[
                    ("effect_class", t(v)),
                    ("grant_id", t(&b22(&format!("g{n}")))),
                ],
            )
        },
    )
}

fn grant_direction_closed(c: &Connection) -> bool {
    let w = world(c);
    refuses_each(c, &["sent", "Issued", ""], |c, _, v| {
        g(c, w.a, &[("direction", t(v))])
    })
}

fn slot_closed(c: &Connection) -> bool {
    let w = world(c);
    refuses_each(
        c,
        &["node-third", "Node-primary", "primary", ""],
        |c, n, v| bind(c, v, None, T0 + 10 + n as i64, "INSERT").map(|_| ()),
    ) && accepts_each(c, &["node-primary", "node-watchdog"], |c, n, v| {
        bind(c, v, [None, Some(w.a)][n], T0 + 9000, "INSERT").map(|_| ())
    })
}

fn revoke_origin_closed(c: &Connection) -> bool {
    let w = world(c);
    let bad_key = refuses_each(c, &["owner", "peer", "LOCAL_OWNER", ""], |c, _, v| {
        c.execute(
            "INSERT INTO revoked_peer_keys (peer_id, peer_pub, pairing_id, revoked_ms, origin) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![fingerprint(&w.ka), w.ka, w.a, T0 + 50_000, v],
        )
        .map(|_| ())
    });
    if !bad_key {
        return false;
    }
    revoked_key_row(c, &w.ka, w.a, T0 + 50_000, "local_owner");
    refuses_each(c, &["owner", "Local_owner"], |c, _, v| {
        c.execute(
            "UPDATE pairings SET state = 'revoked', ended_ms = ?1, revoked_ms = ?1, revoke_origin = ?2 WHERE id = ?3",
            rusqlite::params![T0 + 50_000, v, w.a],
        )
        .map(|_| ())
    })
}

// ------------------------------------------------------------------ lifecycle

fn born_with_an_open_offer_only(c: &Connection) -> bool {
    let p = public("peer/born");
    let rows = [
        issuer_row("b1")
            .set("state", t("key_pinned"))
            .set("consumed", i(1))
            .set("peer_id", t(&fingerprint(&p)))
            .set("peer_pub", t(&p))
            .set("pinned_ms", i(T0)),
        issuer_row("b2").set("consumed", i(1)),
        issuer_row("b3").set("failed_attempts", i(1)),
        issuer_row("b4").set("last_counter", i(1)),
        issuer_row("b5").set("last_seq", i(1)),
    ];
    refuses_each(c, &rows, |c, _, row| ins(c, &row))
}

fn never_replaced_or_removed(c: &Connection) -> bool {
    let a = insert_pairing(c, &issuer_row("rp")).unwrap();
    let row = issuer_row("rp");
    let z = public("own/z");
    for verb in ["INSERT", "INSERT OR REPLACE", "REPLACE", "INSERT OR IGNORE"] {
        let sql = format!(
            "{verb} INTO pairings (id, role, state, own_id, own_pub, offer_id, issuer_pub, code_sha256, expires_ms, created_ms) VALUES (?1, 'issuer', 'code_issued', ?2, ?3, ?4, ?3, ?5, ?6, ?7)"
        );
        let args = [
            i(a),
            t(&fingerprint(&z)),
            t(&z),
            t(&b22("o/z")),
            t(&hex64("z")),
            i(T0 + 600_000),
            i(T0),
        ];
        if !refused(c, &sql, &args, Some("never replaced")) {
            return false;
        }
    }
    let replace_own = refused(
        c,
        "INSERT OR REPLACE INTO pairings (role, state, own_id, own_pub, offer_id, issuer_pub, code_sha256, expires_ms, created_ms) VALUES ('issuer', 'code_issued', ?1, ?2, ?3, ?2, ?4, ?5, ?6)",
        &[
            row.get("own_id"),
            row.get("own_pub"),
            t(&b22("o/q")),
            t(&hex64("q")),
            i(T0 + 600_000),
            i(T0),
        ],
        Some("never replaced"),
    );
    let other = issuer_row("other");
    let replace_offer = refused(
        c,
        "INSERT OR REPLACE INTO pairings (role, state, own_id, own_pub, offer_id, issuer_pub, code_sha256, expires_ms, created_ms) VALUES ('issuer', 'code_issued', ?1, ?2, ?3, ?2, ?4, ?5, ?6)",
        &[
            other.get("own_id"),
            other.get("own_pub"),
            row.get("offer_id"),
            other.get("code_sha256"),
            i(T0 + 600_000),
            i(T0),
        ],
        Some("never replaced"),
    );
    replace_own
        && replace_offer
        && refused(
            c,
            "DELETE FROM pairings WHERE id = ?1",
            &[i(a)],
            Some("never removed"),
        )
        && count(
            c,
            "SELECT COUNT(*) FROM pairings WHERE id = ?1 AND own_id = ?2",
            &[i(a), row.get("own_id")],
        ) == 1
}

fn identity_and_offer_fixed(c: &Connection) -> bool {
    let a = insert_pairing(c, &issuer_row("idf")).unwrap();
    let changes = [
        ("offer_id", t(&b22("x"))),
        ("code_sha256", t(&hex64("x"))),
        ("expires_ms", i(T0 + 300_000)),
        ("created_ms", i(T0 + 1)),
        ("id", i(999)),
    ];
    for (col, v) in changes {
        if !refused(
            c,
            &format!("UPDATE pairings SET {col} = ?1 WHERE id = ?2"),
            &[v, i(a)],
            Some("identity"),
        ) {
            return false;
        }
    }
    let other = public("own/other");
    refused(
        c,
        "UPDATE pairings SET own_pub = ?1, issuer_pub = ?1, own_id = ?2 WHERE id = ?3",
        &[t(&other), t(&fingerprint(&other)), i(a)],
        Some("identity"),
    )
}

fn record_in(c: &Connection, state: &str, tag: &str) -> i64 {
    let pid = insert_pairing(c, &issuer_row(tag)).unwrap();
    match state {
        "code_issued" => return pid,
        "expired" => {
            expire(c, pid, T0 + 500).unwrap();
            return pid;
        }
        _ => {}
    }
    pin(
        c,
        pid,
        &public(&format!("peer/{tag}")),
        T0 + 1000,
        Some("box-b"),
    );
    if state == "active" {
        activate(c, pid, T0 + 2000);
    }
    if state == "revoked" {
        revoke(c, pid, T0 + 3000, "local_owner", false, false).unwrap();
    }
    pid
}

/// The smallest update that makes the row valid in `to`, so only the trigger can refuse.
fn move_to(c: &Connection, pid: i64, frm: &str, to: &str) -> bool {
    let peer = public(&format!("peer/move/{pid}"));
    let mut sets: Vec<(&str, Value)> = vec![("state", t(to))];
    let mut put = |k: &'static str, v: Value| match sets.iter_mut().find(|(n, _)| *n == k) {
        Some(slot) => slot.1 = v,
        None => sets.push((k, v)),
    };
    let pin_cols = |put: &mut dyn FnMut(&'static str, Value)| {
        put("consumed", i(1));
        put("peer_id", t(&fingerprint(&peer)));
        put("peer_pub", t(&peer));
        put("pinned_ms", i(T0 + 1000));
    };
    if frm == "code_issued" && ["key_pinned", "active", "revoked"].contains(&to) {
        pin_cols(&mut put);
    }
    if to == "active" && frm != "active" {
        put("activated_ms", i(T0 + 2000));
    }
    if ["key_pinned", "code_issued"].contains(&to)
        && ["active", "revoked", "expired"].contains(&frm)
    {
        put("activated_ms", NULL);
        put("ended_ms", NULL);
        put("revoked_ms", NULL);
        put("revoke_origin", NULL);
    }
    if to == "code_issued" && frm != "code_issued" {
        put("peer_id", NULL);
        put("peer_pub", NULL);
        put("peer_label", NULL);
        put("pinned_ms", NULL);
        put("consumed", i(0));
    }
    if to == "expired" && frm != "expired" {
        put("ended_ms", i(T0 + 4000));
        put("activated_ms", NULL);
        put("revoked_ms", NULL);
        put("revoke_origin", NULL);
    }
    if to == "revoked" && frm != "revoked" {
        let (peer_id, peer_pub, state): (Option<String>, Option<String>, String) = c
            .query_row(
                "SELECT peer_id, peer_pub, state FROM pairings WHERE id = ?1",
                [pid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        let (peer_id, peer_pub) = match peer_id {
            Some(id) => (id, peer_pub.unwrap()),
            None => (fingerprint(&peer), peer.clone()),
        };
        if ["key_pinned", "active"].contains(&state.as_str()) {
            c.execute(
                "INSERT INTO revoked_peer_keys (peer_id, peer_pub, pairing_id, revoked_ms, origin) VALUES (?1, ?2, ?3, ?4, 'local_owner')",
                rusqlite::params![peer_id, peer_pub, pid, T0 + 4000],
            )
            .unwrap();
        }
        put("ended_ms", i(T0 + 4000));
        put("revoked_ms", i(T0 + 4000));
        put("revoke_origin", t("local_owner"));
    }
    if to == "active" && ["revoked", "expired"].contains(&frm) {
        put("ended_ms", NULL);
        put("revoked_ms", NULL);
        put("revoke_origin", NULL);
        put("activated_ms", i(T0 + 2000));
        if frm == "expired" {
            pin_cols(&mut put);
        }
    }
    if frm == "expired" && ["revoked", "key_pinned"].contains(&to) {
        pin_cols(&mut put);
    }
    sets.sort_by(|x, y| x.0.cmp(y.0));
    let assign: Vec<String> = sets
        .iter()
        .enumerate()
        .map(|(n, (k, _))| format!("{k} = ?{}", n + 1))
        .collect();
    let mut args: Vec<Value> = sets.into_iter().map(|(_, v)| v).collect();
    args.push(i(pid));
    ok(
        c,
        &format!(
            "UPDATE pairings SET {} WHERE id = ?{}",
            assign.join(", "),
            args.len()
        ),
        &args,
    )
}

fn forward_only_matrix(c: &Connection) -> bool {
    for frm in STATES {
        for to in STATES {
            c.execute_batch("SAVEPOINT mv").unwrap();
            let pid = record_in(c, frm, &format!("{frm}-{to}"));
            let moved = move_to(c, pid, frm, to);
            c.execute_batch("ROLLBACK TO mv; RELEASE mv").unwrap();
            if moved != ALLOWED_MOVES.contains(&(frm, to)) {
                return false;
            }
        }
    }
    true
}

fn ended_pairing_never_changes(c: &Connection) -> bool {
    let w = world(c);
    revoke_plain(c, w.a, T0 + 9000);
    expire(c, w.c, T0 + 9000).unwrap();
    [
        (
            "UPDATE pairings SET endpoint = 'https://[fd00::2]:8443' WHERE id = ?1",
            w.a,
        ),
        (
            "UPDATE pairings SET last_seq = last_seq + 1 WHERE id = ?1",
            w.a,
        ),
        (
            "UPDATE pairings SET endpoint = 'https://[fd00::2]:8443' WHERE id = ?1",
            w.c,
        ),
    ]
    .iter()
    .all(|(sql, pid)| refused(c, sql, &[i(*pid)], Some("only forward")))
}

fn pin_once_by_the_pin_step(c: &Connection) -> bool {
    let w = world(c);
    let other = public("peer/other");
    refused(
        c,
        "UPDATE pairings SET peer_label = 'renamed' WHERE id = ?1",
        &[i(w.a)],
        Some("pinned once"),
    ) && refused(
        c,
        "UPDATE pairings SET pinned_ms = pinned_ms + 1 WHERE id = ?1",
        &[i(w.a)],
        Some("pinned once"),
    ) && refused(
        c,
        "UPDATE pairings SET activated_ms = activated_ms + 1 WHERE id = ?1",
        &[i(w.a)],
        Some("pinned once"),
    ) && refused(
        c,
        "UPDATE pairings SET state = 'expired', ended_ms = ?1, peer_id = ?2, peer_pub = ?3, pinned_ms = ?4 WHERE id = ?5",
        &[
            i(T0 + 5000),
            t(&fingerprint(&other)),
            t(&other),
            i(T0 + 4000),
            i(w.c),
        ],
        Some("pinned once"),
    )
}

fn offer_use_and_counters_only_rise(c: &Connection) -> bool {
    let w = world(c);
    c.execute(
        "UPDATE pairings SET failed_attempts = 2, consumed = 1 WHERE id = ?1",
        [w.c],
    )
    .unwrap();
    c.execute(
        "UPDATE pairings SET last_seq = 7, last_counter = 9 WHERE id = ?1",
        [w.a],
    )
    .unwrap();
    [
        ("UPDATE pairings SET failed_attempts = 1 WHERE id = ?1", w.c),
        ("UPDATE pairings SET consumed = 0 WHERE id = ?1", w.c),
        ("UPDATE pairings SET last_seq = 6 WHERE id = ?1", w.a),
        ("UPDATE pairings SET last_counter = 8 WHERE id = ?1", w.a),
    ]
    .iter()
    .all(|(sql, pid)| refused(c, sql, &[i(*pid)], Some("only rise")))
}

fn a_key_is_pinned_once_even_after_expiry(c: &Connection) -> bool {
    let a = insert_pairing(c, &issuer_row("ko1")).unwrap();
    let k = public("peer/ko");
    pin(c, a, &k, T0 + 1000, Some("box-b"));
    expire(c, a, T0 + 700_000).unwrap();
    let b = insert_pairing(c, &issuer_row("ko2")).unwrap();
    let args = [t(&fingerprint(&k)), t(&k), i(T0 + 800_000), i(b)];
    refused(
        c,
        "UPDATE pairings SET state = 'key_pinned', consumed = 1, peer_id = ?1, peer_pub = ?2, pinned_ms = ?3 WHERE id = ?4",
        &args,
        None,
    ) && refused(
        c,
        "UPDATE OR REPLACE pairings SET state = 'key_pinned', consumed = 1, peer_id = ?1, peer_pub = ?2, pinned_ms = ?3 WHERE id = ?4",
        &args,
        None,
    ) && count(
        c,
        "SELECT COUNT(*) FROM pairings WHERE id = ?1 AND state = 'expired'",
        &[i(a)],
    ) == 1
}

// ------------------------------------------------------------------ revocation

fn revoke_transaction_records_drops_unbinds_and_notes(c: &Connection) -> bool {
    let w = world(c);
    g(c, w.b, &[]).unwrap();
    c.execute(
        "UPDATE pairings SET state = 'active', activated_ms = ?1, last_counter = 1 WHERE id = ?2",
        [T0 + 2000, w.b],
    )
    .unwrap();
    bind(c, "node-watchdog", Some(w.a), T0 + 9000, "INSERT").unwrap();
    bind(c, "node-primary", None, T0 + 9000, "INSERT").unwrap();
    let ev = count(c, "SELECT COUNT(*) FROM evidence", &[]);
    revoke_plain(c, w.a, T0 + 60_000);
    revoke(c, w.b, T0 + 61_000, "peer_notice", true, false).unwrap();
    let a_row: (String, i64, i64, String) = c
        .query_row(
            "SELECT state, revoked_ms, ended_ms, revoke_origin FROM pairings WHERE id = ?1",
            [w.a],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    count(c, "SELECT COUNT(*) FROM revoked_peer_keys", &[]) == 2
        && count(c, "SELECT COUNT(*) FROM pairing_grants", &[]) == 0
        && count(
            c,
            "SELECT COUNT(*) FROM node_slots WHERE pairing_id = ?1 AND unbound_ms = ?2",
            &[i(w.a), i(T0 + 60_000)],
        ) == 1
        && count(
            c,
            "SELECT COUNT(*) FROM node_slots WHERE pairing_id IS NULL AND unbound_ms IS NULL",
            &[],
        ) == 1
        && count(c, "SELECT COUNT(*) FROM evidence", &[]) == ev + 2
        && a_row
            == (
                "revoked".to_owned(),
                T0 + 60_000,
                T0 + 60_000,
                "local_owner".to_owned(),
            )
}

fn failed_evidence_rolls_the_whole_revoke_back(c: &Connection) -> bool {
    let w = world(c);
    g(c, w.b, &[]).unwrap();
    bind(c, "node-watchdog", Some(w.a), T0 + 9000, "INSERT").unwrap();
    let before = dump(c, &STEP14_TABLES);
    revoke(c, w.a, T0 + 60_000, "local_owner", true, true).is_err()
        && dump(c, &STEP14_TABLES) == before
}

fn slot_unbind_survives_a_clock_behind_the_binding(c: &Connection) -> bool {
    let w = world(c);
    bind(c, "node-watchdog", Some(w.a), T0 + 90_000, "INSERT").unwrap();
    revoke_plain(c, w.a, T0 + 80_000);
    count(
        c,
        "SELECT COUNT(*) FROM node_slots WHERE pairing_id = ?1 AND unbound_ms = ?2",
        &[i(w.a), i(T0 + 90_000)],
    ) == 1
}

fn expiry_also_drops_grants(c: &Connection) -> bool {
    let w = world(c);
    g(c, w.b, &[]).unwrap();
    expire(c, w.b, T0 + 700_000).unwrap();
    count(c, "SELECT COUNT(*) FROM pairing_grants", &[]) == 0
}

fn revoke_needs_the_key_record_first(c: &Connection) -> bool {
    let w = world(c);
    refused(
        c,
        "UPDATE pairings SET state = 'revoked', ended_ms = ?1, revoked_ms = ?1, revoke_origin = 'local_owner' WHERE id = ?2",
        &[i(T0 + 9000), i(w.a)],
        Some("recorded"),
    )
}

fn revoke_record_must_match_time_and_origin(c: &Connection) -> bool {
    let w = world(c);
    revoked_key_row(c, &w.ka, w.a, T0 + 9000, "peer_notice");
    refused(
        c,
        "UPDATE pairings SET state = 'revoked', ended_ms = ?1, revoked_ms = ?1, revoke_origin = 'local_owner' WHERE id = ?2",
        &[i(T0 + 9000), i(w.a)],
        Some("recorded"),
    ) && refused(
        c,
        "UPDATE pairings SET state = 'revoked', ended_ms = ?1, revoked_ms = ?1, revoke_origin = 'peer_notice' WHERE id = ?2",
        &[i(T0 + 9001), i(w.a)],
        Some("recorded"),
    )
}

fn revoked_key_names_its_live_pinned_pairing(c: &Connection) -> bool {
    let w = world(c);
    let never = public("never");
    let sql = "INSERT INTO revoked_peer_keys (peer_id, peer_pub, pairing_id, revoked_ms, origin) VALUES (?1, ?2, ?3, ?4, 'local_owner')";
    [
        (fingerprint(&w.ka), w.ka.clone(), w.c),
        (fingerprint(&w.kb), w.kb.clone(), w.a),
        (fingerprint(&w.ka), w.kb.clone(), w.a),
        (fingerprint(&never), never.clone(), 999),
    ]
    .iter()
    .all(|(id, key, pid)| {
        refused(
            c,
            sql,
            &[t(id), t(key), i(*pid), i(T0 + 9000)],
            Some("names its pinned pairing"),
        )
    })
}

fn revoked_keys_never_change_or_go(c: &Connection) -> bool {
    let w = world(c);
    revoke_plain(c, w.a, T0 + 9000);
    let pid = fingerprint(&w.ka);
    let z = public("z");
    let updates = [
        ("peer_id", t(&fingerprint(&z))),
        ("peer_pub", t(&z)),
        ("pairing_id", i(3)),
        ("revoked_ms", i(T0 + 9001)),
        ("origin", t("peer_notice")),
    ];
    for (col, v) in updates {
        if !refused(
            c,
            &format!("UPDATE revoked_peer_keys SET {col} = ?1 WHERE peer_id = ?2"),
            &[v, t(&pid)],
            Some("forever"),
        ) {
            return false;
        }
    }
    if !refused(
        c,
        "UPDATE revoked_peer_keys SET origin = origin WHERE peer_id = ?1",
        &[t(&pid)],
        Some("forever"),
    ) || !refused(
        c,
        "DELETE FROM revoked_peer_keys WHERE peer_id = ?1",
        &[t(&pid)],
        Some("forever"),
    ) {
        return false;
    }
    for verb in ["INSERT", "INSERT OR REPLACE", "REPLACE", "INSERT OR IGNORE"] {
        if !refused(
            c,
            &format!(
                "{verb} INTO revoked_peer_keys (peer_id, peer_pub, pairing_id, revoked_ms, origin) VALUES (?1, ?2, ?3, ?4, 'peer_notice')"
            ),
            &[t(&pid), t(&w.ka), i(w.a), i(T0 + 9500)],
            None,
        ) {
            return false;
        }
    }
    if !refused(
        c,
        "INSERT INTO revoked_peer_keys (peer_id, peer_pub, pairing_id, revoked_ms, origin) VALUES (?1, ?2, ?3, ?4, 'local_owner') ON CONFLICT (peer_id) DO UPDATE SET origin = excluded.origin",
        &[t(&pid), t(&w.ka), i(w.a), i(T0 + 9500)],
        None,
    ) {
        return false;
    }
    let row: (String, i64, i64, String) = c
        .query_row(
            "SELECT peer_pub, pairing_id, revoked_ms, origin FROM revoked_peer_keys WHERE peer_id = ?1",
            [&pid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    row == (w.ka.clone(), w.a, T0 + 9000, "local_owner".to_owned())
}

fn replace_refused_while_the_pairing_is_still_live(c: &Connection) -> bool {
    let w = world(c);
    revoked_key_row(c, &w.ka, w.a, T0 + 9000, "local_owner");
    refused(
        c,
        "INSERT OR REPLACE INTO revoked_peer_keys (peer_id, peer_pub, pairing_id, revoked_ms, origin) VALUES (?1, ?2, ?3, ?4, 'peer_notice')",
        &[t(&fingerprint(&w.ka)), t(&w.ka), i(w.a), i(T0 + 9900)],
        Some("forever"),
    ) && count(
        c,
        "SELECT COUNT(*) FROM revoked_peer_keys WHERE origin = 'local_owner' AND revoked_ms = ?1",
        &[i(T0 + 9000)],
    ) == 1
        && count(c, "SELECT COUNT(*) FROM revoked_peer_keys", &[]) == 1
}

fn a_revoked_key_is_never_pinned_again(c: &Connection) -> bool {
    let w = world(c);
    revoke_plain(c, w.a, T0 + 9000);
    let fresh = insert_pairing(c, &issuer_row("again")).unwrap();
    // The same key text under another id: only the revoked-key guard can see it.
    refused(
        c,
        "UPDATE pairings SET state = 'key_pinned', consumed = 1, peer_id = ?1, peer_pub = ?2, pinned_ms = ?3 WHERE id = ?4",
        &[
            t(&fingerprint(&public("decoy"))),
            t(&w.ka),
            i(T0 + 9500),
            i(fresh),
        ],
        Some("never pinned again"),
    ) && refused(
        c,
        "UPDATE pairings SET state = 'key_pinned', consumed = 1, peer_id = ?1, peer_pub = ?2, pinned_ms = ?3 WHERE id = ?4",
        &[t(&fingerprint(&w.ka)), t(&w.ka), i(T0 + 9500), i(fresh)],
        None,
    )
}

fn a_joiner_record_for_a_revoked_issuer_key_is_refused(c: &Connection) -> bool {
    let w = world(c);
    revoke_plain(c, w.b, T0 + 9000);
    refuses_each(c, &[joiner_row("rejoin", &w.kb)], |c, _, row| ins(c, &row))
        && accepts_each(
            c,
            &[joiner_row("other-issuer", &public("issuer/new"))],
            |c, _, row| ins(c, &row),
        )
}

// ------------------------------------------------------------------ grants

fn received_grant_on_live_joiner_pairing_accepted(c: &Connection) -> bool {
    let w = world(c);
    g(c, w.b, &[]).is_ok()
        && g(c, w.b, &[("effect_class", t("idempotent_informational"))]).is_ok()
        && count(c, "SELECT COUNT(*) FROM pairing_grants", &[]) == 2
}

fn grant_needs_live_unrevoked_pairing_on_its_side(c: &Connection) -> bool {
    let w = world(c);
    if !refuses_each(c, &[w.c], |c, _, pid| g(c, pid, &[]))
        || !refuses_each(c, &[w.a], |c, _, pid| g(c, pid, &[]))
        || !refuses_each(c, &[w.b], |c, _, pid| {
            g(c, pid, &[("direction", t("issued"))])
        })
    {
        return false;
    }
    revoked_key_row(c, &w.kb, w.b, T0 + 9000, "peer_notice");
    if !refuses_each(c, &[w.b], |c, _, pid| {
        g(c, pid, &[("grant_id", t(&b22("mid-revoke")))])
    }) {
        return false;
    }
    c.execute(
        "UPDATE pairings SET state = 'revoked', ended_ms = ?1, revoked_ms = ?1, revoke_origin = 'peer_notice' WHERE id = ?2",
        [T0 + 9000, w.b],
    )
    .unwrap();
    expire(c, w.c, T0 + 9000).unwrap();
    refuses_each(c, &[w.b, w.c], |c, n, pid| {
        g(c, pid, &[("grant_id", t(&b22(&format!("late{n}"))))])
    }) && refuses_each(c, &[999], |c, _, pid| g(c, pid, &[]))
}

fn issued_grant_on_live_issuer_pairing_accepted(c: &Connection) -> bool {
    let w = world(c);
    g(c, w.a, &[("direction", t("issued"))]).is_ok()
        && count(
            c,
            "SELECT COUNT(*) FROM pairing_grants WHERE direction = 'issued'",
            &[],
        ) == 1
}

fn grant_names_an_existing_live_responsibility(c: &Connection) -> bool {
    let w = world(c);
    refuses_each(
        c,
        &["no-such-thing", "Match-alerts", "match-alerts "],
        |c, n, v| {
            g(
                c,
                w.b,
                &[
                    ("responsibility_id", t(v)),
                    ("grant_id", t(&b22(&format!("r{n}")))),
                ],
            )
        },
    ) && refuses_each(c, &[RID_REVOKED], |c, _, v| {
        g(c, w.b, &[("responsibility_id", t(v))])
    })
}

fn grants_never_change_or_get_replaced(c: &Connection) -> bool {
    let w = world(c);
    g(c, w.b, &[]).unwrap();
    let gid = count(c, "SELECT id FROM pairing_grants", &[]);
    if !refused(
        c,
        "UPDATE pairing_grants SET not_after_ms = not_after_ms + 1000 WHERE id = ?1",
        &[i(gid)],
        Some("never"),
    ) {
        return false;
    }
    for verb in ["INSERT", "INSERT OR REPLACE", "REPLACE", "INSERT OR IGNORE"] {
        match grant(c, w.b, verb, &[("seq", i(2))]) {
            Err(e) if e.to_string().contains("never replaced") => {}
            _ => return false,
        }
    }
    let rows: Vec<(i64, i64)> = c
        .prepare("SELECT id, seq FROM pairing_grants")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    rows == [(gid, 1)]
}

fn a_grant_ends_only_with_its_pairing(c: &Connection) -> bool {
    let w = world(c);
    g(c, w.b, &[]).unwrap();
    refused(
        c,
        "DELETE FROM pairing_grants WHERE pairing_id = ?1",
        &[i(w.b)],
        Some("only with its pairing"),
    ) && count(c, "SELECT COUNT(*) FROM pairing_grants", &[]) == 1
}

// ------------------------------------------------------------------ node slots

fn bind_self_and_an_active_pairing(c: &Connection) -> bool {
    let w = world(c);
    bind(c, "node-primary", None, T0 + 9000, "INSERT").is_ok()
        && bind(c, "node-watchdog", Some(w.a), T0 + 9000, "INSERT").is_ok()
        && count(
            c,
            "SELECT COUNT(*) FROM node_slots WHERE unbound_ms IS NULL",
            &[],
        ) == 2
}

fn bind_refused_unless_active_and_unrevoked(c: &Connection) -> bool {
    let w = world(c);
    let sql =
        "INSERT INTO node_slots (slot, pairing_id, bound_ms) VALUES ('node-watchdog', ?1, ?2)";
    if ![w.b, w.c, 999]
        .iter()
        .all(|pid| refused(c, sql, &[i(*pid), i(T0 + 9000)], Some("active, unrevoked")))
    {
        return false;
    }
    revoked_key_row(c, &w.ka, w.a, T0 + 9000, "local_owner");
    if !refused(c, sql, &[i(w.a), i(T0 + 9000)], Some("active, unrevoked")) {
        return false;
    }
    c.execute(
        "UPDATE pairings SET state = 'revoked', ended_ms = ?1, revoked_ms = ?1, revoke_origin = 'local_owner' WHERE id = ?2",
        [T0 + 9000, w.a],
    )
    .unwrap();
    refused(c, sql, &[i(w.a), i(T0 + 9500)], Some("active, unrevoked"))
}

fn one_live_binding_per_slot_and_per_node(c: &Connection) -> bool {
    let w = world(c);
    bind(c, "node-primary", None, T0 + 9000, "INSERT").unwrap();
    bind(c, "node-watchdog", Some(w.a), T0 + 9000, "INSERT").unwrap();
    let snapshot = |c: &Connection| -> Vec<(i64, String, Option<i64>)> {
        c.prepare("SELECT seq, slot, pairing_id FROM node_slots ORDER BY seq")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let first = snapshot(c);
    for verb in ["INSERT", "INSERT OR REPLACE", "REPLACE", "INSERT OR IGNORE"] {
        for (slot, pid) in [("node-primary", Some(w.a)), ("node-watchdog", None)] {
            match bind(c, slot, pid, T0 + 9000, verb) {
                Err(e) if e.to_string().contains("free slot") => {}
                _ => return false,
            }
        }
    }
    snapshot(c) == first
}

fn a_binding_starts_live(c: &Connection) -> bool {
    refused(
        c,
        "INSERT INTO node_slots (slot, pairing_id, bound_ms, unbound_ms) VALUES ('node-primary', NULL, ?1, ?2)",
        &[i(T0), i(T0 + 1)],
        Some("starts live"),
    )
}

fn unbind_once_and_never_removed(c: &Connection) -> bool {
    let w = world(c);
    bind(c, "node-watchdog", Some(w.a), T0 + 9000, "INSERT").unwrap();
    let seq = count(c, "SELECT seq FROM node_slots", &[]);
    let changes = [
        "UPDATE node_slots SET slot = 'node-primary' WHERE seq = ?1",
        "UPDATE node_slots SET bound_ms = bound_ms + 1 WHERE seq = ?1",
        "UPDATE node_slots SET pairing_id = NULL WHERE seq = ?1",
        "UPDATE node_slots SET unbound_ms = NULL WHERE seq = ?1",
    ];
    if !changes
        .iter()
        .all(|sql| refused(c, sql, &[i(seq)], Some("changes once")))
    {
        return false;
    }
    c.execute(
        "UPDATE node_slots SET unbound_ms = ?1 WHERE seq = ?2",
        [T0 + 9500, seq],
    )
    .unwrap();
    refused(
        c,
        "UPDATE node_slots SET unbound_ms = ?1 WHERE seq = ?2",
        &[i(T0 + 9600), i(seq)],
        Some("changes once"),
    ) && refused(
        c,
        "DELETE FROM node_slots WHERE seq = ?1",
        &[i(seq)],
        Some("never removed"),
    ) && ok(
        c,
        "INSERT INTO node_slots (slot, pairing_id, bound_ms) VALUES ('node-watchdog', NULL, ?1)",
        &[i(T0 + 9700)],
    )
}

fn foreign_keys_hold_everywhere(c: &Connection) -> bool {
    let w = world(c);
    g(c, w.b, &[]).unwrap();
    bind(c, "node-watchdog", Some(w.a), T0 + 9000, "INSERT").unwrap();
    revoke_plain(c, w.a, T0 + 9000);
    count(c, "SELECT COUNT(*) FROM pragma_foreign_key_check", &[]) == 0
}

/// Every world check, by its verifier name.
const CHECKS: [(&str, Check); 41] = [
    ("role_closed", role_closed),
    (
        "state_closed_unpaired_never_stored",
        state_closed_unpaired_never_stored,
    ),
    (
        "grant_effect_class_closed_fenced_refused",
        grant_effect_class_closed_fenced_refused,
    ),
    ("grant_direction_closed", grant_direction_closed),
    ("slot_closed", slot_closed),
    ("revoke_origin_closed", revoke_origin_closed),
    ("born_with_an_open_offer_only", born_with_an_open_offer_only),
    ("never_replaced_or_removed", never_replaced_or_removed),
    ("identity_and_offer_fixed", identity_and_offer_fixed),
    ("forward_only_matrix", forward_only_matrix),
    ("ended_pairing_never_changes", ended_pairing_never_changes),
    ("pin_once_by_the_pin_step", pin_once_by_the_pin_step),
    (
        "offer_use_and_counters_only_rise",
        offer_use_and_counters_only_rise,
    ),
    (
        "a_key_is_pinned_once_even_after_expiry",
        a_key_is_pinned_once_even_after_expiry,
    ),
    (
        "revoke_transaction_records_drops_unbinds_and_notes",
        revoke_transaction_records_drops_unbinds_and_notes,
    ),
    (
        "failed_evidence_rolls_the_whole_revoke_back",
        failed_evidence_rolls_the_whole_revoke_back,
    ),
    (
        "slot_unbind_survives_a_clock_behind_the_binding",
        slot_unbind_survives_a_clock_behind_the_binding,
    ),
    ("expiry_also_drops_grants", expiry_also_drops_grants),
    (
        "revoke_needs_the_key_record_first",
        revoke_needs_the_key_record_first,
    ),
    (
        "revoke_record_must_match_time_and_origin",
        revoke_record_must_match_time_and_origin,
    ),
    (
        "revoked_key_names_its_live_pinned_pairing",
        revoked_key_names_its_live_pinned_pairing,
    ),
    (
        "revoked_keys_never_change_or_go",
        revoked_keys_never_change_or_go,
    ),
    (
        "replace_refused_while_the_pairing_is_still_live",
        replace_refused_while_the_pairing_is_still_live,
    ),
    (
        "a_revoked_key_is_never_pinned_again",
        a_revoked_key_is_never_pinned_again,
    ),
    (
        "a_joiner_record_for_a_revoked_issuer_key_is_refused",
        a_joiner_record_for_a_revoked_issuer_key_is_refused,
    ),
    (
        "received_grant_on_live_joiner_pairing_accepted",
        received_grant_on_live_joiner_pairing_accepted,
    ),
    (
        "grant_needs_live_unrevoked_pairing_on_its_side",
        grant_needs_live_unrevoked_pairing_on_its_side,
    ),
    (
        "issued_grant_on_live_issuer_pairing_accepted",
        issued_grant_on_live_issuer_pairing_accepted,
    ),
    (
        "grant_names_an_existing_live_responsibility",
        grant_names_an_existing_live_responsibility,
    ),
    (
        "grants_never_change_or_get_replaced",
        grants_never_change_or_get_replaced,
    ),
    (
        "a_grant_ends_only_with_its_pairing",
        a_grant_ends_only_with_its_pairing,
    ),
    (
        "bind_self_and_an_active_pairing",
        bind_self_and_an_active_pairing,
    ),
    (
        "bind_refused_unless_active_and_unrevoked",
        bind_refused_unless_active_and_unrevoked,
    ),
    (
        "one_live_binding_per_slot_and_per_node",
        one_live_binding_per_slot_and_per_node,
    ),
    ("a_binding_starts_live", a_binding_starts_live),
    (
        "unbind_once_and_never_removed",
        unbind_once_and_never_removed,
    ),
    ("foreign_keys_hold_everywhere", foreign_keys_hold_everywhere),
    ("issuer_world_is_valid", |c| {
        let w: World = world(c);
        w.a != w.b && w.b != w.c
    }),
    ("joiner_pins_the_issuer_key", |c| {
        let w = world(c);
        count(
            c,
            "SELECT COUNT(*) FROM pairings WHERE id = ?1 AND peer_pub = issuer_pub",
            &[i(w.b)],
        ) == 1
    }),
    ("the_live_responsibility_is_there", |c| {
        count(
            c,
            "SELECT COUNT(*) FROM responsibilities WHERE id = ?1 AND revoked_ms IS NULL",
            &[t(RID)],
        ) == 1
    }),
    ("insert_verbs_reach_the_guard", |c| {
        let row = issuer_row("verb");
        insert_pairing_verb(c, &row, "INSERT").is_ok()
            && insert_pairing_verb(c, &row, "INSERT OR IGNORE").is_err()
    }),
];

fn check(name: &str) -> Check {
    CHECKS
        .iter()
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("no check {name}"))
        .1
}

#[test]
fn every_world_check_passes_on_the_migrated_store() {
    let mut failed = Vec::new();
    for (name, run) in CHECKS {
        let lab = Lab::new(&format!("w-{name}"));
        let c = lab.raw();
        if !run(&c) {
            failed.push(name);
        }
    }
    assert!(failed.is_empty(), "failed world checks: {failed:?}");
}

// ------------------------------------------------------------------ planted defects

/// A fresh in-memory store at step 14 from the real step-12 fixture, the certified step-13 DDL
/// and the given step-14 text, seeded like [`Lab`].
fn store_with(step14: &str) -> Connection {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(STEP12_FIXTURE).unwrap();
    c.execute_batch(STEP13).unwrap();
    c.execute_batch(step14).unwrap();
    // The step-12 dump turns foreign keys off; the store always runs with them on.
    c.pragma_update(None, "foreign_keys", "ON").unwrap();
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
    c
}

/// The step-14 text without one trigger or index (the anchor must match exactly once).
fn drop_object(text: &str, name: &str) -> String {
    let starts = [
        format!("CREATE TRIGGER IF NOT EXISTS {name} "),
        format!("CREATE UNIQUE INDEX IF NOT EXISTS {name} "),
        format!("CREATE INDEX IF NOT EXISTS {name} "),
    ];
    let found: Vec<(usize, &String)> = starts
        .iter()
        .filter_map(|s| text.find(s.as_str()).map(|at| (at, s)))
        .collect();
    assert_eq!(found.len(), 1, "anchor for {name}");
    let (at, start) = found[0];
    assert_eq!(
        text.matches(start.as_str()).count(),
        1,
        "unique anchor for {name}"
    );
    let rest = &text[at..];
    let end = if start.starts_with("CREATE TRIGGER") {
        rest.find("END;\n").expect("trigger end") + "END;\n".len()
    } else {
        rest.find(";\n").expect("index end") + ";\n".len()
    };
    format!("{}{}", &text[..at], &text[at + end..])
}

fn replace_once(text: &str, old: &str, new: &str) -> String {
    assert_eq!(text.matches(old).count(), 1, "anchor: {old}");
    text.replacen(old, new, 1)
}

/// The 25 triggers and the check that proves each (the verifier's `PROVED_BY`).
const TRIGGER_PROOFS: [(&str, &str); 25] = [
    (
        "node_slots_active_pairing",
        "bind_refused_unless_active_and_unrevoked",
    ),
    (
        "node_slots_bind_live",
        "one_live_binding_per_slot_and_per_node",
    ),
    ("node_slots_no_removal", "unbind_once_and_never_removed"),
    ("node_slots_unbind_once", "unbind_once_and_never_removed"),
    (
        "pairing_grants_end_with_pairing",
        "a_grant_ends_only_with_its_pairing",
    ),
    (
        "pairing_grants_live_pairing",
        "grant_needs_live_unrevoked_pairing_on_its_side",
    ),
    (
        "pairing_grants_live_responsibility",
        "grant_names_an_existing_live_responsibility",
    ),
    (
        "pairing_grants_no_change",
        "grants_never_change_or_get_replaced",
    ),
    (
        "pairing_grants_no_replace",
        "grants_never_change_or_get_replaced",
    ),
    ("pairings_born_offered", "born_with_an_open_offer_only"),
    ("pairings_counters_rise", "offer_use_and_counters_only_rise"),
    (
        "pairings_end_drops_authority",
        "revoke_transaction_records_drops_unbinds_and_notes",
    ),
    ("pairings_forward_only", "forward_only_matrix"),
    ("pairings_identity_fixed", "identity_and_offer_fixed"),
    (
        "pairings_joiner_issuer_not_revoked",
        "a_joiner_record_for_a_revoked_issuer_key_is_refused",
    ),
    (
        "pairings_key_pinned_once",
        "a_key_is_pinned_once_even_after_expiry",
    ),
    (
        "pairings_never_pin_revoked",
        "a_revoked_key_is_never_pinned_again",
    ),
    ("pairings_no_removal", "never_replaced_or_removed"),
    ("pairings_no_replace", "never_replaced_or_removed"),
    ("pairings_pin_once", "pin_once_by_the_pin_step"),
    (
        "pairings_revoke_recorded",
        "revoke_needs_the_key_record_first",
    ),
    (
        "revoked_peer_keys_names_live_pin",
        "revoked_key_names_its_live_pinned_pairing",
    ),
    (
        "revoked_peer_keys_no_change",
        "revoked_keys_never_change_or_go",
    ),
    (
        "revoked_peer_keys_no_removal",
        "revoked_keys_never_change_or_go",
    ),
    (
        "revoked_peer_keys_no_replace",
        "replace_refused_while_the_pairing_is_still_live",
    ),
];

#[test]
fn the_intact_ddl_passes_every_named_proof_in_memory_too() {
    for (_, name) in TRIGGER_PROOFS {
        assert!(check(name)(&store_with(STEP14)), "{name} on the intact DDL");
    }
}

#[test]
fn each_of_the_25_triggers_removed_alone_is_caught_by_its_named_check() {
    let triggers: Vec<String> = {
        let c = store_with(STEP14);
        c.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name IN ('pairings','pairing_grants','revoked_peer_keys','node_slots') ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let named: Vec<String> = TRIGGER_PROOFS
        .iter()
        .map(|(t, _)| (*t).to_owned())
        .collect();
    assert_eq!(triggers, named, "the 25 triggers of step 14");
    let mut missed = Vec::new();
    for (trigger, name) in TRIGGER_PROOFS {
        let c = store_with(&drop_object(STEP14, trigger));
        if check(name)(&c) {
            missed.push(format!("{trigger} (by {name})"));
        }
    }
    assert!(missed.is_empty(), "defects not caught: {missed:?}");
}

/// A layered second wall, its twins, and the check that must catch them removed together.
struct Layered {
    wall: &'static str,
    twins: &'static [&'static str],
    proof: &'static str,
}

const ROLE_IN: &str = "CHECK (role IN ('issuer','joiner'))";
const STATE_IN: &str = "CHECK (state IN ('code_issued','key_pinned','active','revoked','expired'))";
const ORIGIN_IN: &str =
    "CHECK (revoke_origin IS NULL OR revoke_origin IN ('local_owner','peer_notice'))";
const STATE_CASE: &str = "  CHECK (CASE state
    WHEN 'code_issued' THEN peer_id IS NULL AND activated_ms IS NULL AND ended_ms IS NULL
    WHEN 'key_pinned' THEN peer_id IS NOT NULL AND activated_ms IS NULL AND ended_ms IS NULL
    WHEN 'active' THEN activated_ms IS NOT NULL AND ended_ms IS NULL
    WHEN 'revoked' THEN peer_id IS NOT NULL AND ended_ms IS NOT NULL
    ELSE activated_ms IS NULL AND ended_ms IS NOT NULL END)) STRICT;";
const ROLE_SHAPE: &str = "  CHECK ((role = 'issuer' AND own_nonce IS NULL AND issuer_pub = own_pub)
    OR (role = 'joiner' AND own_nonce IS NOT NULL AND issuer_pub <> own_pub AND consumed = 0 AND failed_attempts = 0)),
";

fn apply_defect(text: &str, defect: &str) -> String {
    match defect {
        "check_role" => replace_once(text, ROLE_IN, ""),
        "check_role_shape" => replace_once(text, ROLE_SHAPE, ""),
        "check_state" => replace_once(text, STATE_IN, ""),
        "check_state_case" => replace_once(text, STATE_CASE, "  CHECK (1)) STRICT;"),
        "check_revoke_origin" => replace_once(text, ORIGIN_IN, ""),
        "pairing_grants_unique" => replace_once(
            text,
            ",\n  UNIQUE (pairing_id, grant_id, effect_class)) STRICT;",
            ") STRICT;",
        ),
        "fk_slot_pairing" => replace_once(
            text,
            "pairing_id INTEGER REFERENCES pairings(id) ON DELETE RESTRICT,\n  bound_ms",
            "pairing_id INTEGER,\n  bound_ms",
        ),
        "fk_grant_pairing" => replace_once(
            text,
            "pairing_id INTEGER NOT NULL REFERENCES pairings(id) ON DELETE RESTRICT,\n  direction",
            "pairing_id INTEGER NOT NULL,\n  direction",
        ),
        "fk_revoked_pairing" => replace_once(
            text,
            "pairing_id INTEGER NOT NULL REFERENCES pairings(id) ON DELETE RESTRICT,\n  revoked_ms",
            "pairing_id INTEGER NOT NULL,\n  revoked_ms",
        ),
        other => drop_object(text, other),
    }
}

const LAYERED: [Layered; 10] = [
    Layered {
        wall: "check_role",
        twins: &["check_role_shape"],
        proof: "role_closed",
    },
    Layered {
        wall: "check_state",
        twins: &[
            "check_state_case",
            "pairings_forward_only",
            "pairings_born_offered",
        ],
        proof: "state_closed_unpaired_never_stored",
    },
    Layered {
        wall: "pairings_peer_key_once",
        twins: &["pairings_key_pinned_once"],
        proof: "a_key_is_pinned_once_even_after_expiry",
    },
    Layered {
        wall: "node_slots_one_live",
        twins: &["node_slots_bind_live"],
        proof: "one_live_binding_per_slot_and_per_node",
    },
    Layered {
        wall: "node_slots_one_live_per_node",
        twins: &["node_slots_bind_live"],
        proof: "one_live_binding_per_slot_and_per_node",
    },
    Layered {
        wall: "pairing_grants_unique",
        twins: &["pairing_grants_no_replace"],
        proof: "grants_never_change_or_get_replaced",
    },
    Layered {
        wall: "check_revoke_origin",
        twins: &["pairings_revoke_recorded"],
        proof: "revoke_origin_closed",
    },
    Layered {
        wall: "fk_slot_pairing",
        twins: &["node_slots_active_pairing"],
        proof: "bind_refused_unless_active_and_unrevoked",
    },
    Layered {
        wall: "fk_grant_pairing",
        twins: &["pairing_grants_live_pairing"],
        proof: "grant_needs_live_unrevoked_pairing_on_its_side",
    },
    Layered {
        wall: "fk_revoked_pairing",
        twins: &["revoked_peer_keys_names_live_pin"],
        proof: "revoked_key_names_its_live_pinned_pairing",
    },
];

#[test]
fn each_layered_wall_is_masked_alone_and_caught_with_its_twin() {
    let mut wrong = Vec::new();
    for l in &LAYERED {
        let alone = apply_defect(STEP14, l.wall);
        if !check(l.proof)(&store_with(&alone)) {
            wrong.push(format!("{} alone was not masked", l.wall));
        }
        let together = l
            .twins
            .iter()
            .fold(alone, |text, twin| apply_defect(&text, twin));
        if check(l.proof)(&store_with(&together)) {
            wrong.push(format!("{} with its twins was not caught", l.wall));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

// ------------------------------------------------------------------ restore proof

/// A store with an active pairing bound to `node-watchdog`, a joiner pairing holding a grant, an
/// open offer and one revocation (section 1.6).
fn populated(lab: &Lab) {
    let c = lab.raw();
    let w = world(&c);
    bind(&c, "node-watchdog", Some(w.a), T0 + 9000, "INSERT").unwrap();
    g(&c, w.b, &[]).unwrap();
    let r = insert_pairing(&c, &issuer_row("revoked-one")).unwrap();
    pin(&c, r, &public("peer/revoked-one"), T0 + 1000, Some("gone"));
    revoke_plain(&c, r, T0 + 20_000);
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
fn restore_copy_and_vacuum_into_keep_the_full_table_dump() {
    let lab = Lab::new("restore");
    populated(&lab);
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
    assert_eq!(
        headers.len(),
        25,
        "step 16 adds the fenced two after peer_log_cursors, step 17 the five tier tables"
    );
    assert_eq!(
        &headers[13..17],
        [
            "# pairings",
            "# pairing_grants",
            "# revoked_peer_keys",
            "# node_slots"
        ]
    );
    let snap = lab.dir.join("snap.db");
    endora_persistence::snapshot(&lab.db, &snap).unwrap();
    drop(core);
    let copy = lab.dir.join("copy.db");
    std::fs::copy(&lab.db, &copy).unwrap();
    let live_seq = sequences(&lab.raw());
    assert!(
        live_seq.iter().any(|(n, _)| n == "pairing_grants"),
        "the grant sequence is recorded"
    );
    for restored in [&snap, &copy] {
        let c = Connection::open(restored).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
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
        let v: i64 = core
            .store()
            .db()
            .lock()
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        drop(core);
        // The guards still hold after the restore, and refusing changes nothing.
        let c = Connection::open(restored).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        assert!(c.execute("DELETE FROM pairings", []).is_err());
        assert!(c.execute("DELETE FROM revoked_peer_keys", []).is_err());
        assert!(c.execute("UPDATE pairing_grants SET seq = 9", []).is_err());
        assert!(
            c.execute(
                "UPDATE pairings SET state = 'active', ended_ms = NULL, revoked_ms = NULL, revoke_origin = NULL, activated_ms = ?1 WHERE state = 'revoked'",
                [T0 + 30_000],
            )
            .is_err()
        );
        drop(c);
        let again = Core::open(restored.to_str().unwrap(), Arc::new(ManualClock::new(T0))).unwrap();
        assert_eq!(again.store().dump_hash().unwrap(), want);
    }
}
