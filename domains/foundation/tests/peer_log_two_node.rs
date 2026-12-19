//! Owner grants and peer log replication between two Cores (ADR 0159, Slice 8d, work #299
//! sections 3.2, 5 and 6) over the deterministic in-memory transport of `peer_log_support`: the
//! probe, then only granted and node-level rows, each once; strict head-of-line grant delivery
//! with its cooldown (B1: one lost response, a later grant never passing an earlier one, a
//! bounded retry, an expired head skipped, a stored grant whose ref does not match never signed);
//! the receiver's checks with zero writes on every refusal; the exact frame budget under bursts
//! of 32 and 64 granted responsibilities (B2); the receiver's own slot checked before any write
//! (B3); and the runtime amendments (grant filter, anchor floor, catch-up gate).

#![cfg(unix)]

mod peer_log_support;

use std::collections::BTreeMap;

use endora_foundation::application::ports::{
    DeliveryOutcome, DeliverySink, FetchFault, FetchResult, SlotView, SourceFetcher,
};
use endora_foundation::application::{
    Core, FrameRow, InboundRoute, OFFER_COOLDOWN_MAX_MS, OFFER_COOLDOWN_MS, PairingCrypto,
    PairingLoop, PeerLogCode, PeerLogFrame, SourceConfig, TickCaps, TickParams, TickReport,
    TickState, anchor_floor, decode_frame, encode_frame, frame_signing_bytes, parse_log_refusal,
};
use endora_foundation::domain::pairing::{EffectClass, PairingState, PeerId, Signature};
use endora_foundation::domain::responsibility::Node;

use peer_log_support::{
    CADENCE_S, FIRST_S, Side, UNTIL_S, Wire, advance, bind_own, bind_peer, grant, grant_event,
    heartbeat_row, hold_both, linked, pair, source_row, tick,
};

const W: &str = "node-watchdog";
const P: &str = "node-primary";

// ---------------------------------------------------------------- helpers

/// The issuer's view of a frame from the joiner: what one inbound call answers.
fn inbound(a: &Side, lp: &mut PairingLoop, a_id: i64, body: &[u8]) -> (u16, Vec<u8>) {
    let out = a
        .core
        .peer_log_inbound(&a.crypto(), lp, InboundRoute::Pairing(a_id), body)
        .unwrap();
    (out.status(), out.body().to_vec())
}

fn code_of(body: &[u8]) -> PeerLogCode {
    parse_log_refusal(body).map_or(PeerLogCode::Applied, |(c, _)| c)
}

fn row(seq: i64, rid: Option<&str>, at: i64) -> FrameRow {
    let (kind, occ, sched) = match rid {
        None => ("heartbeat", None, None),
        Some(r) => (
            "source_check",
            Some(format!("{r}@{FIRST_S}")),
            Some(FIRST_S * 1000),
        ),
    };
    FrameRow {
        seq,
        kind: kind.to_owned(),
        rid: rid.map(str::to_owned),
        occ,
        sched,
        state: None,
        reason: None,
        key: None,
        token: None,
        detail: BTreeMap::new(),
        at,
    }
}

/// A frame from the joiner `b` to the issuer `a`, signed with the joiner's pairing key.
struct Forge<'a> {
    a: &'a Side,
    b: &'a Side,
    a_id: i64,
    b_id: i64,
    counter: i64,
}

impl Forge<'_> {
    fn frame(&mut self, rows: Vec<FrameRow>) -> PeerLogFrame {
        self.counter += 1;
        let cursor = self
            .a
            .core
            .store()
            .peer_log_cursor(self.a_id)
            .unwrap()
            .map_or(0, |c| c.through_seq);
        let mut defs = BTreeMap::new();
        for r in &rows {
            if let Some(rid) = &r.rid {
                if let Some(d) = self.a.core.store().definition_digest(rid).unwrap() {
                    defs.insert(rid.clone(), d);
                }
            }
        }
        PeerLogFrame {
            from_id: self.b.own_id(self.b_id),
            to_id: self.a.own_id(self.a_id),
            origin_node: Node::Watchdog,
            counter: self.counter,
            ack: 0,
            after: cursor,
            through: rows.last().map_or(cursor, |r| r.seq),
            accept: Vec::new(),
            defs,
            grant_ack: self.b.pairing(self.b_id).last_seq,
            grants_pending: 0,
            more: false,
            rows,
            sig: Signature::from_wire(&"A".repeat(86)).unwrap(),
        }
    }
    fn sign(&self, mut f: PeerLogFrame) -> Vec<u8> {
        f.sig = self
            .b
            .crypto()
            .sign(&self.b.own_id(self.b_id), &frame_signing_bytes(&f))
            .unwrap();
        encode_frame(&f)
    }
}

/// Two linked machines holding `ids`, each granted to the joiner and delivered.
fn granted(a: &Side, b: &Side, wire: &Wire<'_>, lp: &mut PairingLoop, ids: &[&str]) -> (i64, i64) {
    let (a_id, b_id) = linked(a, b, wire, lp);
    for id in ids {
        hold_both(a, b, id);
        grant(a, b.own_id(b_id), id);
    }
    for _ in 0..ids.len() {
        tick(b, wire, lp);
        advance(&[a, b], 1_000);
    }
    assert_eq!(b.received_grants(), i64::try_from(ids.len()).unwrap());
    (a_id, b_id)
}

// ---------------------------------------------------------------- replication

#[test]
fn a_probe_comes_first_then_only_granted_and_node_rows_replicate_once() {
    let a = Side::new("rep-a");
    let b = Side::new("rep-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = granted(&a, &b, &wire, &mut lp, &["match-alerts"]);
    // A responsibility both hold but the owner never granted.
    hold_both(&a, &b, "venue-feed");
    heartbeat_row(&b, W);
    source_row(&b, W, "match-alerts", 0, 40);
    source_row(&b, W, "venue-feed", 0, 40);
    heartbeat_row(&b, W);
    heartbeat_row(&a, P);
    let lines = tick(&b, &wire, &mut lp);
    assert!(lines.iter().all(|l| !l.contains("REFUSED")), "{lines:?}");
    // The issuer holds the joiner's granted and node-level rows, never the ungranted one.
    assert_eq!(a.rows_of(W), 3);
    assert_eq!(
        a.count("SELECT COUNT(*) FROM responsibility_log WHERE responsibility_id = 'venue-feed'"),
        0
    );
    // And the joiner holds the issuer's node-level row (the issuer's reply frame).
    advance(&[&a, &b], 1_000);
    tick(&b, &wire, &mut lp);
    assert_eq!(b.rows_of(P), 1);
    assert_eq!(b.log_of(P), a.log_of(P), "the replica is the origin's log");
    // The cursor: through the joiner's last scanned seq, the skipped row included.
    let top = b.count("SELECT MAX(seq) FROM responsibility_log WHERE node = 'node-watchdog'");
    let c = a.core.store().peer_log_cursor(a_id).unwrap().unwrap();
    assert_eq!(c.through_seq, top);
    assert_eq!(c.rows_in, 3);
    assert_eq!(c.origin_node, Node::Watchdog);
    // Redelivery and more ticks never append a row twice.
    for _ in 0..3 {
        advance(&[&a, &b], 60_000);
        tick(&b, &wire, &mut lp);
    }
    assert_eq!(a.rows_of(W), 3);
    assert_eq!(b.rows_of(P), 1);
    // Rows are skipped, never backfilled: a later grant does not replay the older venue row.
    grant(&a, b.own_id(b_id), "venue-feed");
    for _ in 0..3 {
        advance(&[&a, &b], 1_000);
        tick(&b, &wire, &mut lp);
    }
    assert_eq!(
        a.count("SELECT COUNT(*) FROM responsibility_log WHERE responsibility_id = 'venue-feed'"),
        0
    );
    source_row(&b, W, "venue-feed", 1, 0);
    advance(&[&a, &b], 1_000);
    tick(&b, &wire, &mut lp);
    assert_eq!(
        a.count("SELECT COUNT(*) FROM responsibility_log WHERE responsibility_id = 'venue-feed'"),
        1
    );
}

// ---------------------------------------------------------------- head-of-line grants (B1)

#[test]
fn heartbeat_ok_carries_the_head_only_after_the_ack_is_learned() {
    let a = Side::new("hol-ack-a");
    let b = Side::new("hol-ack-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = pair(&a, &b, &wire);
    hold_both(&a, &b, "match-alerts");
    grant(&a, b.own_id(b_id), "match-alerts");
    // key_pinned: the heartbeat activates both sides; serve has learned no ack, so it offers
    // nothing (offered_before_ack 0) and the heartbeat reply is a heartbeat.
    tick(&b, &wire, &mut lp);
    assert_eq!(wire.grant_replies.get(), 0, "0 offers before the ack");
    assert_eq!(b.received_grants(), 0);
    // Slots bound: the first log exchange carries the ack, the head follows.
    peer_log_support::bind_all(&a, &b, a_id, b_id);
    advance(&[&a, &b], 1_000);
    tick(&b, &wire, &mut lp);
    assert_eq!(wire.grant_replies.get(), 1);
    assert_eq!(b.received_grants(), 1);
    assert_eq!(wire.state.borrow().offers(), 1);
}

#[test]
fn one_lost_response_is_retried_after_the_cooldown_never_in_the_same_millisecond() {
    let a = Side::new("hol-drop-a");
    let b = Side::new("hol-drop-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (_, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    grant(&a, b.own_id(b_id), "match-alerts");
    wire.drop_grants.set(1);
    tick(&b, &wire, &mut lp);
    assert_eq!((wire.grant_replies.get(), b.received_grants()), (1, 0));
    // The same millisecond: no retry.
    tick(&b, &wire, &mut lp);
    assert_eq!(wire.grant_replies.get(), 1, "no retry inside the cooldown");
    advance(&[&a, &b], OFFER_COOLDOWN_MS - 1);
    tick(&b, &wire, &mut lp);
    assert_eq!(wire.grant_replies.get(), 1);
    advance(&[&a, &b], 1);
    tick(&b, &wire, &mut lp);
    assert_eq!((wire.grant_replies.get(), b.received_grants()), (2, 1));
    assert_eq!(OFFER_COOLDOWN_MS, 30_000);
    assert_eq!(OFFER_COOLDOWN_MAX_MS, 900_000);
}

#[test]
fn a_later_grant_never_passes_an_unacked_earlier_one_and_a_restart_delivers_both_in_order() {
    let a = Side::new("hol-two-a");
    let b = Side::new("hol-two-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (_, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    hold_both(&a, &b, "venue-feed");
    let g1 = grant(&a, b.own_id(b_id), "match-alerts");
    let g2 = grant(&a, b.own_id(b_id), "venue-feed");
    assert!(g2.seq > g1.seq);
    wire.drop_grants.set(1);
    for _ in 0..5 {
        tick(&b, &wire, &mut lp);
        advance(&[&a, &b], 5_000);
    }
    assert_eq!(b.received_grants(), 0, "G2 is never delivered ahead of G1");
    assert_eq!(wire.grant_replies.get(), 1);
    // serve restarts: nothing to recover; G1 then G2 arrive in seq order.
    wire.restart();
    tick(&b, &wire, &mut lp);
    assert_eq!(b.received_grants(), 2);
    assert_eq!(b.pairing(b_id).last_seq, g2.seq);
    let order: Vec<String> = b
        .core
        .store()
        .pairing_grants(b_id)
        .unwrap()
        .into_iter()
        .map(|g| g.responsibility_id)
        .collect();
    assert_eq!(order, ["match-alerts", "venue-feed"]);
    // A redelivered notice is REPLAY_REFUSED by the joiner's unchanged 8a check: 0 writes, and
    // serve offers nothing more after another restart.
    wire.restart();
    advance(&[&a, &b], 1_000);
    tick(&b, &wire, &mut lp);
    assert_eq!(
        wire.grant_replies.get(),
        3,
        "offered_after_second_restart 0"
    );
    assert_eq!(b.received_grants(), 2);
}

#[test]
fn a_silent_joiner_is_offered_the_head_at_most_about_five_times_in_ten_minutes() {
    let a = Side::new("hol-bound-a");
    let b = Side::new("hol-bound-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (_, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    grant(&a, b.own_id(b_id), "match-alerts");
    wire.drop_grants.set(usize::MAX);
    let mut times = Vec::new();
    let start = a.now_ms();
    for _ in 0..60 {
        let before = wire.grant_replies.get();
        tick(&b, &wire, &mut lp);
        if wire.grant_replies.get() > before {
            times.push((a.now_ms() - start) / 1000);
        }
        advance(&[&a, &b], 10_000);
    }
    assert_eq!(
        times,
        [0, 30, 90, 210, 450],
        "30 s doubling, never a hot loop"
    );
    assert!(times.len() <= 7);
    wire.drop_grants.set(0);
    for _ in 0..100 {
        tick(&b, &wire, &mut lp);
        advance(&[&a, &b], 10_000);
    }
    assert_eq!(
        b.received_grants(),
        1,
        "delivered once the replies get through"
    );
}

#[test]
fn an_expired_head_is_skipped_and_the_next_grant_follows() {
    let a = Side::new("hol-exp-a");
    let b = Side::new("hol-exp-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (_, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    hold_both(&a, &b, "venue-feed");
    let peer = b.own_id(b_id);
    let soon = a.now_ms() / 1000 + 60;
    a.core
        .pair_grant(
            &a.proof(),
            &a.crypto(),
            peer,
            grant_event(
                peer,
                "match-alerts",
                &[EffectClass::IdempotentInformational],
                soon,
            ),
        )
        .unwrap();
    let g2 = grant(&a, peer, "venue-feed");
    wire.drop_grants.set(1);
    tick(&b, &wire, &mut lp);
    advance(&[&a, &b], 29_000);
    tick(&b, &wire, &mut lp);
    assert_eq!(b.received_grants(), 0, "G2 held back while G1 lives");
    advance(&[&a, &b], 31_000);
    tick(&b, &wire, &mut lp);
    assert_eq!(b.received_grants(), 1);
    assert_eq!(
        b.pairing(b_id).last_seq,
        g2.seq,
        "the expired head was skipped"
    );
}

#[test]
fn a_stored_grant_whose_ref_does_not_match_is_never_signed_or_offered() {
    let a = Side::new("hol-ref-a");
    let b = Side::new("hol-ref-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    // A store fault: an issued row whose owner_proof_ref is not the digest of its notice.
    let wrong = "0".repeat(64);
    a.raw()
        .execute(
            "INSERT INTO pairing_grants (pairing_id, direction, grant_id, responsibility_id, effect_class, not_after_ms, seq, owner_proof_ref, created_ms) VALUES (?1, 'issued', ?2, 'match-alerts', 'idempotent_informational', ?3, ?4, ?5, ?4)",
            rusqlite::params![a_id, "A".repeat(22), UNTIL_S * 1000, a.now_ms(), wrong],
        )
        .unwrap();
    for _ in 0..3 {
        let lines = tick(&b, &wire, &mut lp);
        assert!(
            lines.iter().all(|l| !l.contains("store-error")),
            "{lines:?}"
        );
        advance(&[&a, &b], 60_000);
    }
    assert_eq!(wire.grant_replies.get(), 0, "0 offers");
    assert_eq!(b.received_grants(), 0);
    assert_eq!(
        a.evidence_calls("core.grant_ref_mismatch"),
        1,
        "said once, never dropped silently"
    );
    assert!(
        wire.log_statuses.borrow().iter().all(|s| *s == 200),
        "serve keeps answering"
    );
    let _ = b_id;
}

// ---------------------------------------------------------------- receiver checks

#[test]
fn every_receiver_refusal_writes_nothing_and_a_valid_control_applies() {
    let a = Side::new("recv-a");
    let b = Side::new("recv-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = granted(&a, &b, &wire, &mut lp, &["match-alerts"]);
    hold_both(&a, &b, "venue-feed");
    hold_both(&a, &b, "read-only-feed");
    let peer = b.own_id(b_id);
    a.core
        .pair_grant(
            &a.proof(),
            &a.crypto(),
            peer,
            grant_event(peer, "read-only-feed", &[EffectClass::ReadOnly], UNTIL_S),
        )
        .unwrap();
    let now = a.now_ms();
    let mut lp_a = PairingLoop::new();
    let mut f = Forge {
        a: &a,
        b: &b,
        a_id,
        b_id,
        counter: b
            .pairing(b_id)
            .last_counter
            .max(a.pairing(a_id).last_counter)
            + 1_000_000,
    };
    let refuse = |want: PeerLogCode, status: u16, body: Vec<u8>, lp_a: &mut PairingLoop| {
        let before = a.dump();
        let (got_status, got_body) = inbound(&a, lp_a, a_id, &body);
        assert_eq!((got_status, code_of(&got_body)), (status, want));
        assert_eq!(a.dump(), before, "{want:?}: 0 writes");
    };
    // The valid control first.
    let ok = f.frame(vec![row(10, Some("match-alerts"), now), row(11, None, now)]);
    let ok = f.sign(ok);
    let (status, _) = inbound(&a, &mut lp_a, a_id, &ok);
    assert_eq!(status, 200);
    // Replay of the same frame.
    refuse(PeerLogCode::ReplayRefused, 403, ok.clone(), &mut lp_a);
    // Size, shape, row count.
    refuse(PeerLogCode::TooLarge, 413, vec![b' '; 65_537], &mut lp_a);
    refuse(PeerLogCode::SchemaRefused, 400, b"{}".to_vec(), &mut lp_a);
    let many: Vec<FrameRow> = (20..149).map(|s| row(s, None, now)).collect();
    let fr = f.frame(many);
    refuse(PeerLogCode::BatchTooLarge, 400, f.sign(fr), &mut lp_a);
    // Identity: a stranger, a misdirected frame, a tampered signature, a forged slot.
    let mut fr = f.frame(vec![row(20, None, now)]);
    fr.from_id = PeerId([7; 16]);
    refuse(PeerLogCode::UnpinnedPeer, 403, f.sign(fr), &mut lp_a);
    let mut fr = f.frame(vec![row(20, None, now)]);
    fr.to_id = PeerId([7; 16]);
    refuse(PeerLogCode::Misdirected, 403, f.sign(fr), &mut lp_a);
    let fr = f.frame(vec![row(20, None, now)]);
    let mut bad = decode_frame(&f.sign(fr)).unwrap();
    bad.rows[0].at += 1;
    refuse(
        PeerLogCode::BadSignature,
        403,
        encode_frame(&bad),
        &mut lp_a,
    );
    let mut fr = f.frame(vec![row(20, None, now)]);
    fr.origin_node = Node::Primary;
    refuse(PeerLogCode::WrongSlot, 403, f.sign(fr), &mut lp_a);
    // A gap: rows after a cursor the receiver never reached.
    let mut fr = f.frame(vec![row(30, None, now)]);
    fr.after = 25;
    let before = a.dump();
    let (status, body) = inbound(&a, &mut lp_a, a_id, &f.sign(fr));
    assert_eq!(status, 409);
    assert_eq!(
        parse_log_refusal(&body),
        Some((PeerLogCode::Gap, 11)),
        "with the ack"
    );
    assert_eq!(a.dump(), before);
    // Scope: ungranted, class not granted, definition mismatch.
    let fr = f.frame(vec![row(20, Some("venue-feed"), now)]);
    refuse(PeerLogCode::Ungranted, 403, f.sign(fr), &mut lp_a);
    let fr = f.frame(vec![row(20, Some("read-only-feed"), now)]);
    refuse(PeerLogCode::ClassNotGranted, 403, f.sign(fr), &mut lp_a);
    let mut fr = f.frame(vec![row(20, Some("match-alerts"), now)]);
    fr.defs.insert(
        "match-alerts".to_owned(),
        format!("sha256:{}", "0".repeat(64)),
    );
    refuse(PeerLogCode::DefinitionMismatch, 403, f.sign(fr), &mut lp_a);
    // Time order: a row before the newest row of that label here.
    let fr = f.frame(vec![row(20, None, now - 1)]);
    refuse(PeerLogCode::TimeBackwards, 403, f.sign(fr), &mut lp_a);
    // A row that passes every scope check and fails the #292 CHECK.
    let mut r = row(20, Some("match-alerts"), now);
    r.reason = Some("confirmed".to_owned());
    let fr = f.frame(vec![r]);
    refuse(PeerLogCode::StoreRefused, 409, f.sign(fr), &mut lp_a);
    // Expiry, then a responsibility retired on the receiver.
    advance(&[&a, &b], (UNTIL_S * 1000) - a.now_ms() + 1_000);
    let later = a.now_ms();
    let fr = f.frame(vec![row(20, Some("match-alerts"), later)]);
    refuse(PeerLogCode::GrantExpired, 403, f.sign(fr), &mut lp_a);
    let c = Side::new("recv-c");
    let d = Side::new("recv-d");
    let wire2 = Wire::new(&c);
    let mut lp2 = PairingLoop::new();
    let (c_id, d_id) = granted(&c, &d, &wire2, &mut lp2, &["match-alerts"]);
    let rid =
        endora_foundation::domain::responsibility::ResponsibilityId::from_text("match-alerts")
            .unwrap();
    c.core.revoke_responsibility(&c.proof(), &rid).unwrap();
    let mut g = Forge {
        a: &c,
        b: &d,
        a_id: c_id,
        b_id: d_id,
        counter: c.now_ms() + 1_000_000,
    };
    let fr = g.frame(vec![row(20, Some("match-alerts"), c.now_ms())]);
    let before = c.dump();
    let (status, body) = inbound(&c, &mut PairingLoop::new(), c_id, &g.sign(fr));
    assert_eq!((status, code_of(&body)), (403, PeerLogCode::NotAccepted));
    assert_eq!(c.dump(), before);
}

#[test]
fn a_frame_before_the_receivers_own_slot_is_bound_is_wrong_slot_with_zero_writes() {
    let a = Side::new("slot-a");
    let b = Side::new("slot-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = pair(&a, &b, &wire);
    tick(&b, &wire, &mut lp);
    // The issuer binds the peer's slot first; its own is not bound yet (a reachable state).
    bind_peer(&a, Node::Watchdog, b.own_id(b_id));
    bind_own(&b, Node::Watchdog);
    bind_peer(&b, Node::Primary, a.own_id(a_id));
    heartbeat_row(&b, W);
    let before = a.dump();
    let counter = a.pairing(a_id).last_counter;
    let lines = tick(&b, &wire, &mut lp);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("PEER_LOG_WRONG_SLOT (403)")),
        "{lines:?}"
    );
    assert_eq!(a.dump(), before, "0 writes");
    assert_eq!(a.pairing(a_id).last_counter, counter);
    assert!(a.core.store().peer_log_cursor(a_id).unwrap().is_none());
    // Once its own slot is bound, the same rows apply.
    bind_own(&a, Node::Primary);
    advance(&[&a, &b], 1_000);
    tick(&b, &wire, &mut lp);
    let lines = tick(&b, &wire, &mut lp);
    assert!(lines.iter().all(|l| !l.contains("WRONG_SLOT")), "{lines:?}");
    assert!(a.core.store().peer_log_cursor(a_id).unwrap().is_some());
}

// ---------------------------------------------------------------- frame budget (B2)

fn burst(n: usize, rows: usize) {
    let a = Side::new(&format!("burst{n}-a"));
    let b = Side::new(&format!("burst{n}-b"));
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let ids: Vec<String> = (0..n)
        .map(|k| format!("duty-{k:02}-{}", "x".repeat(30)))
        .collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let (a_id, b_id) = linked(&a, &b, &wire, &mut lp);
    for id in &refs {
        hold_both(&a, &b, id);
        grant(&a, b.own_id(b_id), id);
    }
    for _ in 0..(n / 4 + 2) {
        tick(&b, &wire, &mut lp);
        advance(&[&a, &b], 1_000);
    }
    assert_eq!(b.received_grants(), i64::try_from(n).unwrap());
    for k in 0..rows {
        source_row(&b, W, refs[k % n], 0, 1_750);
    }
    wire.log_sizes.borrow_mut().clear();
    wire.log_statuses.borrow_mut().clear();
    let frames = |a: &Side| {
        a.core
            .store()
            .peer_log_cursor(a_id)
            .unwrap()
            .map_or(0, |c| c.frames_in)
    };
    let before = frames(&a);
    for _ in 0..4 {
        advance(&[&a, &b], 1_000);
        tick(&b, &wire, &mut lp);
    }
    let sizes = wire.log_sizes.borrow().clone();
    assert!(sizes.iter().all(|s| *s <= 65_536), "{sizes:?}");
    assert!(wire.log_statuses.borrow().iter().all(|s| *s == 200));
    assert_eq!(
        a.rows_of(W),
        i64::try_from(rows).unwrap(),
        "every row replicated"
    );
    assert!(
        frames(&a) - before >= 2,
        "rows in bounded chunks: {sizes:?}"
    );
    assert!(
        sizes.iter().any(|s| *s > 50_000),
        "a frame packed near the cap: {sizes:?}"
    );
}

#[test]
fn thirty_two_granted_responsibilities_with_35_large_rows_stay_under_the_cap() {
    burst(32, 35);
}

#[test]
fn sixty_four_granted_responsibilities_with_70_large_rows_stay_under_the_cap() {
    burst(64, 70);
}

// ---------------------------------------------------------------- runtime amendments

struct Quiet;
impl SourceFetcher for Quiet {
    fn fetch(&self, _: &str) -> FetchResult {
        FetchResult::Unreachable(FetchFault::Connect)
    }
}
struct Taken;
impl DeliverySink for Taken {
    fn deliver(&self, _: &endora_foundation::application::ports::Delivery) -> DeliveryOutcome {
        DeliveryOutcome::Delivered
    }
}
struct Slot(Node);
impl SlotView for Slot {
    fn bound_slot(&self) -> Option<Node> {
        Some(self.0)
    }
}

fn params() -> TickParams {
    let mut sources = BTreeMap::new();
    sources.insert(
        "feed".to_owned(),
        SourceConfig {
            schema: "feed-v1".to_owned(),
            max_age_s: 3600,
        },
    );
    TickParams {
        every_s: 60,
        sources,
        caps: TickCaps::default(),
    }
}

fn skipped(core: &Core, node: Node, state: &mut TickState) -> Vec<(String, &'static str)> {
    match core
        .tick_responsibilities(&params(), state, &Quiet, &Taken, &Slot(node))
        .unwrap()
    {
        TickReport::Ran(run) => run.skipped,
        TickReport::Unbound => panic!("bound"),
    }
}

#[test]
fn a_non_owner_acts_only_under_a_live_grant_of_the_class_on_an_active_pairing() {
    let a = Side::new("filter-a");
    let b = Side::new("filter-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    let word = |s: &[(String, &'static str)]| {
        s.iter()
            .find(|(id, _)| id == "match-alerts")
            .map(|(_, w)| *w)
    };
    // The joiner as the watchdog: no received grant, so `ungranted` and no row.
    let mut st = TickState::fresh();
    assert_eq!(
        word(&skipped(&b.core, Node::Watchdog, &mut st)),
        Some("ungranted")
    );
    assert_eq!(b.rows_of(W), 0);
    // The owner on its own node needs no grant.
    let mut sa = TickState::fresh();
    assert_eq!(word(&skipped(&a.core, Node::Primary, &mut sa)), None);
    // An issued grant on the issuer is not a received one on the joiner.
    grant(&a, b.own_id(b_id), "match-alerts");
    assert_eq!(
        word(&skipped(&b.core, Node::Watchdog, &mut st)),
        Some("ungranted")
    );
    // Delivered: the joiner now acts as the watchdog.
    tick(&b, &wire, &mut lp);
    assert_eq!(b.received_grants(), 1);
    assert_eq!(word(&skipped(&b.core, Node::Watchdog, &mut st)), None);
    // Revoked: only `ungranted` again.
    b.core
        .pair_revoke(&b.proof(), &b.crypto(), a.own_id(a_id))
        .unwrap();
    assert_eq!(b.state(b_id), PairingState::Revoked);
    assert_eq!(
        word(&skipped(&b.core, Node::Watchdog, &mut st)),
        Some("ungranted")
    );
}

#[test]
fn the_anchor_floor_is_the_first_slot_at_or_after_the_grant() {
    let first = FIRST_S;
    // A grant before the first slot: the first slot.
    assert_eq!(
        anchor_floor(first, CADENCE_S, first - 100, first - 50),
        first
    );
    // A grant exactly on a slot: that slot.
    assert_eq!(
        anchor_floor(first, CADENCE_S, first - 100, first + 2 * CADENCE_S),
        first + 2 * CADENCE_S
    );
    // A grant between slots: the next slot, never one before the grant.
    assert_eq!(
        anchor_floor(first, CADENCE_S, first, first + 2 * CADENCE_S + 1),
        first + 3 * CADENCE_S
    );
    // Creation later than the grant floors it too.
    assert_eq!(
        anchor_floor(first, CADENCE_S, first + CADENCE_S + 5, first),
        first + 2 * CADENCE_S
    );
}

#[test]
fn a_restarted_owner_waits_for_one_applied_frame_or_the_heartbeat_timeout() {
    let a = Side::new("gate-a");
    let b = Side::new("gate-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    granted(&a, &b, &wire, &mut lp, &["match-alerts"]);
    // The owner wrote its own rows, then was down for an hour.
    heartbeat_row(&a, P);
    advance(&[&a, &b], 3_600_000);
    let gate = |s: &[(String, &'static str)]| s.iter().any(|(_, w)| *w == "catch_up");
    let mut st = TickState::fresh();
    assert!(
        gate(&skipped(&a.core, Node::Primary, &mut st)),
        "1 catch-up tick"
    );
    assert!(
        st.restart,
        "the restart is still owed to the first real step"
    );
    let rows = a.rows_of(P);
    assert!(gate(&skipped(&a.core, Node::Primary, &mut st)));
    assert_eq!(a.rows_of(P), rows, "a closed gate writes nothing");
    // One applied frame from the watchdog opens it, for this process and the next.
    heartbeat_row(&b, W);
    tick(&b, &wire, &mut lp);
    assert!(!gate(&skipped(&a.core, Node::Primary, &mut st)));
    let mut fresh = TickState::fresh();
    assert!(!gate(&skipped(&a.core, Node::Primary, &mut fresh)));
    // Without any frame, the heartbeat timeout opens it.
    let c = Side::new("gate-c");
    let d = Side::new("gate-d");
    let wire2 = Wire::new(&c);
    let mut lp2 = PairingLoop::new();
    granted(&c, &d, &wire2, &mut lp2, &["match-alerts"]);
    heartbeat_row(&c, P);
    advance(&[&c, &d], 3_600_000);
    let mut st = TickState::fresh();
    assert!(gate(&skipped(&c.core, Node::Primary, &mut st)));
    advance(&[&c, &d], 239_000);
    assert!(gate(&skipped(&c.core, Node::Primary, &mut st)));
    advance(&[&c, &d], 1_000);
    assert!(!gate(&skipped(&c.core, Node::Primary, &mut st)));
}

/// B1 (REVIEW-NEON-R321): in steady state the watchdog's normal exchange lands AFTER the owner's
/// last own row (between two owner ticks), so `last_frame_ms > last_own_ms` holds. An owner that
/// then goes down for at least the heartbeat timeout must still find the gate closed on its first
/// tick, write nothing while it is closed, open on one applied frame, and not re-close on a quick
/// second restart right after that catch-up frame.
#[test]
fn a_steady_state_exchange_after_the_last_own_row_still_closes_the_gate_after_an_outage() {
    for (tag, gap_ms) in [("b1-1s", 1_000), ("b1-50s", 50_000)] {
        let a = Side::new(&format!("{tag}-a"));
        let b = Side::new(&format!("{tag}-b"));
        let wire = Wire::new(&a);
        let mut lp = PairingLoop::new();
        granted(&a, &b, &wire, &mut lp, &["match-alerts"]);
        let gate = |s: &[(String, &'static str)]| s.iter().any(|(_, w)| *w == "catch_up");
        // The owner's last own row, then one normal watchdog exchange after it.
        heartbeat_row(&a, P);
        advance(&[&a, &b], gap_ms);
        tick(&b, &wire, &mut lp);
        let marks = a.core.store().catch_up_marks(Node::Primary).unwrap();
        assert!(
            marks.last_frame_ms > marks.last_own_ms,
            "{tag}: the exchange is newer than the owner's last row: {marks:?}"
        );
        // The owner is down for an hour; the restarted process starts fresh.
        advance(&[&a, &b], 3_600_000);
        let mut st = TickState::fresh();
        assert!(
            gate(&skipped(&a.core, Node::Primary, &mut st)),
            "{tag}: the gate is closed on tick 1"
        );
        let rows = a.rows_of(P);
        assert!(gate(&skipped(&a.core, Node::Primary, &mut st)), "{tag}");
        assert_eq!(a.rows_of(P), rows, "{tag}: a closed gate writes nothing");
        assert_eq!(a.rows_of(W), 0, "{tag}");
        // One applied peer frame opens it, for this process and for a quick second restart.
        heartbeat_row(&b, W);
        tick(&b, &wire, &mut lp);
        assert!(
            !gate(&skipped(&a.core, Node::Primary, &mut st)),
            "{tag}: opened"
        );
        let mut again = TickState::fresh();
        assert!(
            !gate(&skipped(&a.core, Node::Primary, &mut again)),
            "{tag}: no re-arm right after a fresh catch-up frame"
        );
    }
}

/// N1: a cursor kept from a revoked pairing (cursors are never removed) is not a catch-up mark of
/// the live pairing that replaced it.
#[test]
fn a_revoked_pairings_cursor_is_not_a_catch_up_mark_of_a_live_pairing() {
    let a = Side::new("n1-a");
    let b = Side::new("n1-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (_, b_id) = granted(&a, &b, &wire, &mut lp, &["match-alerts"]);
    let old = a.core.store().catch_up_marks(Node::Primary).unwrap();
    assert!(old.frames_in > 0 && old.last_frame_ms.is_some(), "{old:?}");
    a.core
        .pair_revoke(&a.proof(), &a.crypto(), b.own_id(b_id))
        .unwrap();
    // The revoked pairing's cursor stays in the table but counts for nothing.
    let none = a.core.store().catch_up_marks(Node::Primary).unwrap();
    assert!(!none.active_pairing);
    assert_eq!(none.frames_in, 0, "{none:?}");
    assert_eq!(none.last_frame_ms, None, "{none:?}");
    // A new pairing: only its own cursor is read.
    advance(&[&a], 120_000);
    let c = Side::new("n1-c");
    advance(&[&c], a.now_ms() - c.now_ms());
    let wire2 = Wire::new(&a);
    let mut lp2 = PairingLoop::new();
    let (a2, _) = linked(&a, &c, &wire2, &mut lp2);
    let marks = a.core.store().catch_up_marks(Node::Primary).unwrap();
    assert!(marks.active_pairing);
    let cur = a.core.store().peer_log_cursor(a2).unwrap();
    assert_eq!(marks.frames_in, cur.map_or(0, |x| x.frames_in), "{marks:?}");
    assert_eq!(marks.last_frame_ms, cur.map(|x| x.updated_ms), "{marks:?}");
}

/// N2: the revoke's `Revoke.seq` floor is read inside the store's `BEGIN IMMEDIATE`, never by the
/// application before it (a grant committed by another process between the two reads would
/// otherwise tie the joiner's `last_seq`).
#[test]
fn the_revoke_floor_is_read_inside_the_revoke_transaction() {
    let src = include_str!("../src/application/pairing.rs");
    let start = src.find("pub fn pair_revoke(").expect("pair_revoke");
    let end = src[start..]
        .find("/// Binds a node slot")
        .expect("next item")
        + start;
    assert!(
        !src[start..end].contains("max_issued_seq("),
        "pair_revoke must not read the floor outside the revoke transaction"
    );
}
