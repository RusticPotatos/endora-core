//! The store side of owner grants and peer log replication (ADR 0159, Slice 8d, work #299
//! sections 3 and 5): the issued grant rows as the durable outbox, the definition digest, the
//! accept set, the grant filter of the runtime, the sender's scan, and the receiver's checks 4 to
//! 13 with the write in ONE `BEGIN IMMEDIATE` (any refusal rolls back with zero writes).

use std::collections::BTreeMap;

use endora_persistence::backend;
use rusqlite::{Connection, OptionalExtension, params};

use super::{NewGrant, Res, Store, StoredPairing, append_in, col, read_pairing};
use crate::application::{PeerLogCode, PeerLogFrame};
use crate::domain::Evidence;
use crate::domain::pairing::{self, OfferId, PairingState, PeerId, PublicKey, WireValue};
use crate::domain::responsibility::Node;
use crate::infrastructure::{pairing_wire, sha256_hex};

/// One issued grant as the outbox holds it: its rows (one per class) folded into one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedGrant {
    /// The grant's id.
    pub grant_id: OfferId,
    /// The responsibility it is for.
    pub responsibility_id: String,
    /// Its classes, in [`pairing::EffectClass::ALL`] order.
    pub classes: Vec<pairing::EffectClass>,
    /// When it ends (milliseconds).
    pub not_after_ms: i64,
    /// Its sequence number.
    pub seq: i64,
    /// Lowercase hex of the digest of its notice without `sig` and `owner_proof_ref`.
    pub owner_proof_ref: String,
}

/// How far this machine has read the peer's own log, as committed with the replicated rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerLogCursor {
    /// The peer's slot.
    pub origin_node: Node,
    /// The last of the peer's own seqs this machine has read.
    pub through_seq: i64,
    /// Rows inserted from the peer.
    pub rows_in: i64,
    /// Frames applied.
    pub frames_in: i64,
    /// When it last moved (milliseconds).
    pub updated_ms: i64,
}

/// One of this machine's own log rows as the sender's scan reads it (words as stored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerLogRow {
    /// Its position in this machine's log.
    pub seq: i64,
    /// The kind word.
    pub kind: String,
    /// The responsibility.
    pub responsibility_id: Option<String>,
    /// The occurrence id.
    pub occurrence_id: Option<String>,
    /// The slot in milliseconds.
    pub scheduled_ms: Option<i64>,
    /// The closure state word.
    pub state: Option<String>,
    /// The reason word.
    pub reason: Option<String>,
    /// The dedupe key.
    pub dedupe_key: Option<String>,
    /// The fence token.
    pub fence_token: Option<i64>,
    /// The detail object as stored.
    pub detail: String,
    /// When it was written.
    pub at_ms: i64,
}

/// What [`Store::issue_grant`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantIssue<T, E> {
    /// No pairing pinned this peer; nothing written.
    NotFound,
    /// The rule refused; nothing written.
    Refused(E),
    /// The responsibility is not held here, or is revoked; nothing written.
    UnknownResponsibility,
    /// Issued and committed.
    Issued(T),
}

/// What an applied frame did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedFrame {
    /// Rows inserted.
    pub rows_in: i64,
    /// The cursor afterwards.
    pub through_seq: i64,
}

/// What the runtime's catch-up gate reads (Slice 8d section 6, amendment 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatchUpMarks {
    /// Whether any pairing is `active` with an unrevoked peer key.
    pub active_pairing: bool,
    /// When this machine last wrote a row under its slot (milliseconds).
    pub last_own_ms: Option<i64>,
    /// Frames applied over every cursor of an active, unrevoked pairing (a revoked pairing's
    /// cursor stays in the table but never counts).
    pub frames_in: i64,
    /// When such a cursor last moved (milliseconds).
    pub last_frame_ms: Option<i64>,
}

const CURSOR_SELECT: &str =
    "SELECT origin_node, through_seq, rows_in, frames_in, updated_ms FROM peer_log_cursors";

fn cursor_in(c: &Connection, pairing_id: i64) -> Res<Option<PeerLogCursor>> {
    let row = c
        .query_row(
            &format!("{CURSOR_SELECT} WHERE pairing_id = ?1"),
            [pairing_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()
        .map_err(backend)?;
    row.map(|(node, through_seq, rows_in, frames_in, updated_ms)| {
        Node::from_name(&node)
            .map(|origin_node| PeerLogCursor {
                origin_node,
                through_seq,
                rows_in,
                frames_in,
                updated_ms,
            })
            .ok_or_else(|| super::corrupt(format!("cursor {pairing_id} names an unknown slot")))
    })
    .transpose()
}

pub(super) fn max_issued_in(c: &Connection, pairing_id: i64) -> Res<i64> {
    c.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM pairing_grants WHERE pairing_id = ?1 AND direction = 'issued'",
        [pairing_id],
        |r| r.get(0),
    )
    .map_err(backend)
}

fn digest_in(c: &Connection, id: &str) -> Res<Option<String>> {
    let row = c
        .query_row(
            "SELECT id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, params FROM responsibilities WHERE id = ?1",
            [id],
            |r| {
                Ok(vec![
                    WireValue::Str(r.get(0)?),
                    WireValue::Str(r.get(1)?),
                    WireValue::Str(r.get(2)?),
                    WireValue::Int(r.get(3)?),
                    WireValue::Int(r.get(4)?),
                    WireValue::Int(r.get(5)?),
                    WireValue::Str(r.get(6)?),
                    WireValue::Int(r.get(7)?),
                    WireValue::Bool(r.get::<_, i64>(8)? == 1),
                    WireValue::Str(r.get(9)?),
                ])
            },
        )
        .optional()
        .map_err(backend)?;
    Ok(row.map(|list| {
        format!(
            "sha256:{}",
            sha256_hex(&pairing_wire::encode_value(&WireValue::List(list)))
        )
    }))
}

/// The responsibilities this machine accepts rows for on a pairing: a live grant on it of the
/// responsibility's own effect class, and not revoked here; sorted, at most 64.
fn accept_in(c: &Connection, pairing_id: i64, now_ms: i64) -> Res<Vec<(String, String)>> {
    let ids = col(
        c,
        "SELECT r.id FROM responsibilities r WHERE r.revoked_ms IS NULL AND EXISTS (SELECT 1 FROM pairing_grants g WHERE g.pairing_id = ?1 AND g.responsibility_id = r.id AND g.effect_class = r.effect_class AND g.not_after_ms > ?2) ORDER BY r.id LIMIT 64",
        params![pairing_id, now_ms],
        |r| r.get::<_, String>(0),
    )?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(d) = digest_in(c, &id)? {
            out.push((id, d));
        }
    }
    Ok(out)
}

fn live_slot(c: &Connection, pairing_id: Option<i64>) -> Res<Option<Node>> {
    let name: Option<String> = c
        .query_row(
            "SELECT slot FROM node_slots WHERE unbound_ms IS NULL AND ifnull(pairing_id, 0) = ifnull(?1, 0)",
            [pairing_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(backend)?;
    Ok(name.as_deref().and_then(Node::from_name))
}

impl Store {
    /// The cursor of one pairing, if a frame was ever applied on it.
    ///
    /// # Errors
    /// [`endora_kernel::RepositoryError`].
    pub fn peer_log_cursor(&self, pairing_id: i64) -> Res<Option<PeerLogCursor>> {
        let c = self.db.lock()?;
        cursor_in(&c, pairing_id)
    }

    /// The issued grants of one pairing, in `seq` order, one entry per grant.
    ///
    /// # Errors
    /// [`endora_kernel::RepositoryError`].
    pub fn issued_grants(&self, pairing_id: i64) -> Res<Vec<IssuedGrant>> {
        let c = self.db.lock()?;
        let rows = col(
            &c,
            "SELECT grant_id, responsibility_id, effect_class, not_after_ms, seq, owner_proof_ref FROM pairing_grants WHERE pairing_id = ?1 AND direction = 'issued' ORDER BY seq, id",
            [pairing_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                ))
            },
        )?;
        let mut out: Vec<IssuedGrant> = Vec::new();
        for (grant_id, rid, class, not_after_ms, seq, owner_proof_ref) in rows {
            let bad = || super::corrupt(format!("an issued grant of pairing {pairing_id}"));
            let class = pairing::EffectClass::from_wire(&class).ok_or_else(bad)?;
            let grant_id = OfferId::from_wire(&grant_id).ok_or_else(bad)?;
            match out.last_mut() {
                Some(g) if g.grant_id == grant_id => g.classes.push(class),
                _ => out.push(IssuedGrant {
                    grant_id,
                    responsibility_id: rid,
                    classes: vec![class],
                    not_after_ms,
                    seq,
                    owner_proof_ref,
                }),
            }
        }
        for g in &mut out {
            g.classes.sort_by_key(|c| {
                pairing::EffectClass::ALL
                    .iter()
                    .position(|x| x == c)
                    .unwrap_or(usize::MAX)
            });
        }
        Ok(out)
    }

    /// The highest issued `seq` on one pairing (0 when none).
    ///
    /// # Errors
    /// [`endora_kernel::RepositoryError`].
    pub fn max_issued_seq(&self, pairing_id: i64) -> Res<i64> {
        let c = self.db.lock()?;
        max_issued_in(&c, pairing_id)
    }

    /// `sha256:` and the SHA-256 of the canonical definition list of one responsibility (id,
    /// owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class,
    /// max_fault_duplicate_bound, takeover_allowed, params), or `None` when it is not held.
    ///
    /// # Errors
    /// [`endora_kernel::RepositoryError`].
    pub fn definition_digest(&self, id: &str) -> Res<Option<String>> {
        let c = self.db.lock()?;
        digest_in(&c, id)
    }

    /// The accept set this machine sends on one pairing at `now_ms`.
    ///
    /// # Errors
    /// [`endora_kernel::RepositoryError`].
    pub fn peer_log_accept(&self, pairing_id: i64, now_ms: i64) -> Res<Vec<(String, String)>> {
        let c = self.db.lock()?;
        accept_in(&c, pairing_id, now_ms)
    }

    /// The responsibilities this machine may act on as non-owner (the runtime's grant filter):
    /// a live grant of the responsibility's own effect class on an active, unrevoked pairing, in
    /// the direction its role fixes (`issued` on an issuer pairing, `received` on a joiner
    /// pairing). Each with the earliest `created_ms` of those grants.
    ///
    /// # Errors
    /// [`endora_kernel::RepositoryError`].
    pub fn granted_responsibilities(&self, now_ms: i64) -> Res<BTreeMap<String, i64>> {
        let c = self.db.lock()?;
        Ok(col(
            &c,
            "SELECT g.responsibility_id, MIN(g.created_ms) FROM pairing_grants g JOIN pairings p ON p.id = g.pairing_id JOIN responsibilities r ON r.id = g.responsibility_id WHERE p.state = 'active' AND NOT EXISTS (SELECT 1 FROM revoked_peer_keys k WHERE k.peer_id = p.peer_id) AND g.not_after_ms > ?1 AND g.effect_class = r.effect_class AND g.direction = CASE p.role WHEN 'issuer' THEN 'issued' ELSE 'received' END GROUP BY g.responsibility_id",
            [now_ms],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )?
        .into_iter()
        .collect())
    }

    /// The catch-up gate's marks for this machine as `node`.
    ///
    /// # Errors
    /// [`endora_kernel::RepositoryError`].
    pub fn catch_up_marks(&self, node: Node) -> Res<CatchUpMarks> {
        let c = self.db.lock()?;
        let active_pairing = c
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM pairings p WHERE p.state = 'active' AND NOT EXISTS (SELECT 1 FROM revoked_peer_keys k WHERE k.peer_id = p.peer_id))",
                [],
                |r| r.get::<_, bool>(0),
            )
            .map_err(backend)?;
        let last_own_ms = c
            .query_row(
                "SELECT MAX(at_ms) FROM responsibility_log WHERE node = ?1",
                [node.name()],
                |r| r.get::<_, Option<i64>>(0),
            )
            .map_err(backend)?;
        let (frames_in, last_frame_ms) = c
            .query_row(
                "SELECT COALESCE(SUM(c.frames_in), 0), MAX(c.updated_ms) FROM peer_log_cursors c JOIN pairings p ON p.id = c.pairing_id WHERE p.state = 'active' AND NOT EXISTS (SELECT 1 FROM revoked_peer_keys k WHERE k.peer_id = p.peer_id)",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .map_err(backend)?;
        Ok(CatchUpMarks {
            active_pairing,
            last_own_ms,
            frames_in,
            last_frame_ms,
        })
    }

    /// This machine's own rows under `node` after `after`, in `seq` order, at most `limit`.
    ///
    /// # Errors
    /// [`endora_kernel::RepositoryError`].
    pub fn peer_log_scan(&self, node: Node, after: i64, limit: usize) -> Res<Vec<PeerLogRow>> {
        let c = self.db.lock()?;
        col(
            &c,
            "SELECT seq, kind, responsibility_id, occurrence_id, scheduled_ms, state, reason, dedupe_key, fence_token, detail, at_ms FROM responsibility_log WHERE node = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
            params![node.name(), after, i64::try_from(limit).unwrap_or(i64::MAX)],
            |r| {
                Ok(PeerLogRow {
                    seq: r.get(0)?,
                    kind: r.get(1)?,
                    responsibility_id: r.get(2)?,
                    occurrence_id: r.get(3)?,
                    scheduled_ms: r.get(4)?,
                    state: r.get(5)?,
                    reason: r.get(6)?,
                    dedupe_key: r.get(7)?,
                    fence_token: r.get(8)?,
                    detail: r.get(9)?,
                    at_ms: r.get(10)?,
                })
            },
        )
    }

    /// Issues one grant in ONE `BEGIN IMMEDIATE`: `build` sees the pairing that pinned `peer`, as
    /// read inside the transaction, every revoked peer id and the highest issued `seq`, and
    /// returns its result, the rows and the evidence; the responsibility must be held and live.
    /// Any refusal or error rolls back with zero writes.
    ///
    /// # Errors
    /// [`endora_kernel::RepositoryError`] (a database guard refusing a row rolls everything back).
    pub(crate) fn issue_grant<T, E>(
        &self,
        peer: &PeerId,
        build: impl FnOnce(&StoredPairing, &[PeerId], i64) -> Result<(T, Vec<NewGrant>, Evidence), E>,
    ) -> Res<GrantIssue<T, E>> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<GrantIssue<T, E>> {
            let id: Option<i64> = c
                .query_row(
                    "SELECT id FROM pairings WHERE peer_id = ?1",
                    [peer.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(backend)?;
            let Some(stored) = id.map(|id| read_pairing(&c, id)).transpose()?.flatten() else {
                return Ok(GrantIssue::NotFound);
            };
            let revoked = super::revoked_ids_in(&c)?;
            let max_seq = max_issued_in(&c, stored.id)?;
            let (t, rows, note) = match build(&stored, &revoked, max_seq) {
                Ok(v) => v,
                Err(e) => return Ok(GrantIssue::Refused(e)),
            };
            for g in &rows {
                let live: Option<i64> = c
                    .query_row(
                        "SELECT 1 FROM responsibilities WHERE id = ?1 AND revoked_ms IS NULL",
                        [&g.responsibility_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(backend)?;
                if live.is_none() {
                    return Ok(GrantIssue::UnknownResponsibility);
                }
            }
            for g in &rows {
                c.execute(
                    "INSERT INTO pairing_grants (pairing_id, direction, grant_id, responsibility_id, effect_class, not_after_ms, seq, owner_proof_ref, created_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        stored.id,
                        g.direction.as_str(),
                        g.grant_id.as_str(),
                        g.responsibility_id,
                        g.effect_class.as_str(),
                        g.not_after_ms,
                        g.seq,
                        g.owner_proof_ref,
                        g.created_ms
                    ],
                )
                .map_err(backend)?;
            }
            append_in(&c, &note)?;
            Ok(GrantIssue::Issued(t))
        })();
        match done {
            Ok(GrantIssue::Issued(t)) => c
                .execute_batch("COMMIT")
                .map(|()| GrantIssue::Issued(t))
                .map_err(backend),
            Ok(other) => {
                let _ = c.execute_batch("ROLLBACK");
                Ok(other)
            }
            Err(e) => {
                let _ = c.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// The receiver's checks 4 to 13 of a decoded frame and its write, in ONE `BEGIN IMMEDIATE`:
    /// the pairing active and unrevoked, the pinned sender, this node as the receiver, the
    /// signature (`verify` gets the pinned key), a rising counter, the origin slot bound to this
    /// pairing and this node's own slot bound, no gap, every new row in scope, time order, then
    /// the insert. Success creates the cursor at zero if absent, advances it and the counter.
    /// A refusal carries this node's cursor and writes nothing.
    ///
    /// # Errors
    /// [`endora_kernel::RepositoryError`] for a failure other than a refusal.
    pub(crate) fn apply_peer_log(
        &self,
        pairing_id: i64,
        frame: &PeerLogFrame,
        now_ms: i64,
        verify: impl FnOnce(&PublicKey) -> bool,
    ) -> Res<Result<AppliedFrame, (PeerLogCode, i64)>> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = check_and_write(&c, pairing_id, frame, now_ms, verify);
        match done {
            Ok(Ok(applied)) => c
                .execute_batch("COMMIT")
                .map(|()| Ok(applied))
                .map_err(backend),
            Ok(Err(refusal)) => {
                let _ = c.execute_batch("ROLLBACK");
                Ok(Err(refusal))
            }
            Err(e) => {
                let _ = c.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }
}

fn check_and_write(
    c: &Connection,
    pairing_id: i64,
    frame: &PeerLogFrame,
    now_ms: i64,
    verify: impl FnOnce(&PublicKey) -> bool,
) -> Res<Result<AppliedFrame, (PeerLogCode, i64)>> {
    let Some(stored) = read_pairing(c, pairing_id)? else {
        return Ok(Err((PeerLogCode::PairingNotLive, 0)));
    };
    let cursor = cursor_in(c, pairing_id)?;
    let ack = cursor.map_or(0, |k| k.through_seq);
    let refuse = |code| Ok(Err((code, ack)));
    // 4: active and unrevoked.
    let revoked = super::revoked_ids_in(c)?;
    let Some(peer) = stored
        .peer
        .as_ref()
        .filter(|p| stored.state == PairingState::Active && !revoked.contains(&p.peer_id))
    else {
        return refuse(PeerLogCode::PairingNotLive);
    };
    // 5 to 8: the pinned sender, this node, the signature, a rising counter.
    if frame.from_id != peer.peer_id {
        return refuse(PeerLogCode::UnpinnedPeer);
    }
    if frame.to_id != stored.own_id {
        return refuse(PeerLogCode::Misdirected);
    }
    if !verify(&peer.peer_pub) {
        return refuse(PeerLogCode::BadSignature);
    }
    if frame.counter <= stored.last_counter {
        return refuse(PeerLogCode::ReplayRefused);
    }
    // 9: the origin is the slot bound to this pairing; this node's own slot is bound and differs.
    let peer_slot = live_slot(c, Some(pairing_id))?;
    let own_slot = live_slot(c, None)?;
    if peer_slot != Some(frame.origin_node) || own_slot.is_none_or(|s| s == frame.origin_node) {
        return refuse(PeerLogCode::WrongSlot);
    }
    // 10: no gap.
    if frame.after > ack {
        return refuse(PeerLogCode::Gap);
    }
    // 11: every new row in scope.
    let new: Vec<_> = frame.rows.iter().filter(|r| r.seq > ack).collect();
    let accepting = !accept_in(c, pairing_id, now_ms)?.is_empty();
    for row in &new {
        let Some(rid) = &row.rid else {
            if !accepting {
                return refuse(PeerLogCode::Ungranted);
            }
            continue;
        };
        if let Some(code) = scope_refusal(c, pairing_id, rid, frame, now_ms)? {
            return refuse(code);
        }
    }
    // 12: time order within the frame and after the newest row of that label here.
    let newest: i64 = c
        .query_row(
            "SELECT COALESCE(MAX(at_ms), 0) FROM responsibility_log WHERE node = ?1",
            [frame.origin_node.name()],
            |r| r.get(0),
        )
        .map_err(backend)?;
    let ordered = new.windows(2).all(|w| w[0].at <= w[1].at);
    if !ordered || new.first().is_some_and(|r| r.at < newest) {
        return refuse(PeerLogCode::TimeBackwards);
    }
    // 13: the insert (the #292 CHECKs and triggers decide).
    for row in &new {
        let detail = pairing_wire::encode_value(&WireValue::Object(row.detail.clone()));
        let inserted = c.execute(
            "INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, state, reason, dedupe_key, fence_token, detail, at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                frame.origin_node.name(),
                row.rid,
                row.occ,
                row.sched,
                row.kind,
                row.state,
                row.reason,
                row.key,
                row.token,
                String::from_utf8_lossy(&detail),
                row.at
            ],
        );
        if inserted.is_err() {
            return refuse(PeerLogCode::StoreRefused);
        }
    }
    if cursor.is_none() {
        c.execute(
            "INSERT INTO peer_log_cursors (pairing_id, origin_node, through_seq, rows_in, frames_in, updated_ms) VALUES (?1, ?2, 0, 0, 0, ?3)",
            params![pairing_id, frame.origin_node.name(), now_ms],
        )
        .map_err(backend)?;
    }
    let rows_in = i64::try_from(new.len()).unwrap_or(i64::MAX);
    let through = ack.max(frame.through);
    c.execute(
        "UPDATE peer_log_cursors SET through_seq = ?1, rows_in = rows_in + ?2, frames_in = frames_in + 1, updated_ms = max(updated_ms, ?3) WHERE pairing_id = ?4",
        params![through, rows_in, now_ms, pairing_id],
    )
    .map_err(backend)?;
    c.execute(
        "UPDATE pairings SET last_counter = ?1 WHERE id = ?2",
        params![frame.counter, pairing_id],
    )
    .map_err(backend)?;
    Ok(Ok(AppliedFrame {
        rows_in,
        through_seq: through,
    }))
}

/// Check 11 for one row of responsibility `rid`: a grant on this pairing (`UNGRANTED`), a live
/// one (`GRANT_EXPIRED`), the responsibility's class among the live classes
/// (`CLASS_NOT_GRANTED`), not revoked here (`NOT_ACCEPTED`), the same definition
/// (`DEFINITION_MISMATCH`).
fn scope_refusal(
    c: &Connection,
    pairing_id: i64,
    rid: &str,
    frame: &PeerLogFrame,
    now_ms: i64,
) -> Res<Option<PeerLogCode>> {
    let grants = col(
        c,
        "SELECT effect_class, not_after_ms FROM pairing_grants WHERE pairing_id = ?1 AND responsibility_id = ?2",
        params![pairing_id, rid],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
    )?;
    if grants.is_empty() {
        return Ok(Some(PeerLogCode::Ungranted));
    }
    let live: Vec<&String> = grants
        .iter()
        .filter(|(_, until)| *until > now_ms)
        .map(|(class, _)| class)
        .collect();
    if live.is_empty() {
        return Ok(Some(PeerLogCode::GrantExpired));
    }
    let (class, revoked): (String, Option<i64>) = c
        .query_row(
            "SELECT effect_class, revoked_ms FROM responsibilities WHERE id = ?1",
            [rid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(backend)?;
    if !live.contains(&&class) {
        return Ok(Some(PeerLogCode::ClassNotGranted));
    }
    if revoked.is_some() {
        return Ok(Some(PeerLogCode::NotAccepted));
    }
    if frame.defs.get(rid) != digest_in(c, rid)?.as_ref() {
        return Ok(Some(PeerLogCode::DefinitionMismatch));
    }
    Ok(None)
}
