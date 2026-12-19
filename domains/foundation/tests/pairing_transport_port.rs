//! The pairing transport port and the heartbeat loop (ADR 0159, Slice 8c, sections 2, 4.3 and 6),
//! between two Cores on two temporary stores over a deterministic in-memory transport (no socket,
//! no thread): the ceremony of 4.3 over the port, heartbeats both ways with rising counters, the
//! own-slot liveness row and its 120 s throttle, no row under the peer's slot (8c D13(b) is
//! withdrawn by #299 and #306 CF1), the issuer and joiner revoke paths, `PinMismatch` then the
//! notice, an unpinned 410 that carries anything but a `revoke` writes nothing and never stops the
//! other pairings, the joiner's notice retries and the 7-day rule on `ended_ms`, `pairing_inbound`
//! for every row of 2.2, the SAS mismatch lifecycle, a restart, and nothing at all with no pairing.

#![cfg(unix)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use endora_foundation::application::{
    Ceremony, Core, InboundOutcome, InboundRoute, NOTICE_LIFETIME_MS, OfferHello, OwnerProof,
    PairingCode, PairingCrypto, PairingLoop, PairingNoticeStore, PairingTransport, Reply, Route,
    RouteTable, SlotTarget, TickLine, TransportError,
};
use endora_foundation::domain::pairing::endpoint::{self, PeerEndpoint, TlsRequirement};
use endora_foundation::domain::pairing::{
    EffectClass, EpochSeconds, Mac, Message, OfferId, PairingState, PeerId, PublicKey,
    ResponsibilityId, RevokeReason, Signature,
};
use endora_foundation::domain::responsibility::Node;
use endora_foundation::infrastructure::{
    FsPairingNoticeStore, ManualClock, RevokeOrigin, RingPairingCrypto, pairing_wire,
};
use endora_kernel::Clock as _;

const T0_MS: i64 = 1_797_508_800_000;
const TOKEN: &str = concat!(
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef"
);

/// One machine: a Core on its own file, its clock and its key directory.
struct Side {
    core: Core,
    clock: Arc<ManualClock>,
    dir: PathBuf,
    db: PathBuf,
    keys: PathBuf,
}

impl Side {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("pair-port-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let clock = Arc::new(ManualClock::new(T0_MS));
        let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
        core.enroll_owner(TOKEN).unwrap();
        let keys = dir.join("core.db.pairing-keys");
        Self {
            core,
            clock,
            dir,
            db,
            keys,
        }
    }
    /// The same machine after a restart: a new Core on the same file and clock.
    fn reopen(&mut self) {
        self.core = Core::open(self.db.to_str().unwrap(), self.clock.clone()).unwrap();
    }
    fn proof(&self) -> OwnerProof {
        self.core.authenticate_owner(TOKEN).unwrap()
    }
    fn crypto(&self) -> RingPairingCrypto {
        RingPairingCrypto::open(self.keys.clone()).unwrap()
    }
    fn notices(&self) -> FsPairingNoticeStore {
        FsPairingNoticeStore::open(self.keys.clone()).unwrap()
    }
    fn now_ms(&self) -> i64 {
        self.clock.now().unix_millis()
    }
    fn raw(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.db).unwrap()
    }
    fn count(&self, sql: &str) -> i64 {
        self.raw().query_row(sql, [], |r| r.get(0)).unwrap()
    }
    fn heartbeat_rows(&self, node: &str) -> i64 {
        self.count(&format!(
            "SELECT COUNT(*) FROM responsibility_log WHERE kind = 'heartbeat' AND responsibility_id IS NULL AND node = '{node}'"
        ))
    }
    /// Every row of every pairing table, the log and the evidence count: equal dumps mean zero
    /// writes.
    fn dump(&self) -> String {
        let c = self.raw();
        let mut out = String::new();
        for table in [
            "pairings",
            "pairing_grants",
            "revoked_peer_keys",
            "node_slots",
            "responsibility_log",
        ] {
            let mut st = c
                .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
                .unwrap();
            let n = st.column_count();
            let rows = st
                .query_map([], |r| {
                    (0..n)
                        .map(|i| r.get::<_, rusqlite::types::Value>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap();
            for row in rows {
                out.push_str(&format!("{table} {:?}\n", row.unwrap()));
            }
        }
        out.push_str(&format!(
            "evidence {}\n",
            self.count("SELECT COUNT(*) FROM evidence")
        ));
        out
    }
    fn pairing(&self, id: i64) -> endora_foundation::infrastructure::StoredPairing {
        self.core.store().pairing(id).unwrap().unwrap()
    }
    fn state(&self, id: i64) -> PairingState {
        self.pairing(id).state
    }
}

impl Drop for Side {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn advance(sides: &[&Side], ms: i64) {
    for s in sides {
        s.clock.set(s.now_ms() + ms);
    }
}

fn ep() -> PeerEndpoint {
    endpoint::parse("https://[fd00::1]:8443", TlsRequirement::Required).unwrap()
}

fn label(text: &str) -> endora_foundation::domain::pairing::Label {
    endora_foundation::domain::pairing::Label::from_wire(text).unwrap()
}

fn none() -> BTreeSet<EffectClass> {
    BTreeSet::new()
}

fn placeholder() -> Signature {
    Signature::from_wire(&"A".repeat(86)).unwrap()
}

/// The canonical bytes of `m` signed by `signer` (a test's own signer, not the Core's).
fn signed(crypto: &dyn PairingCrypto, signer: &PeerId, m: Message) -> Vec<u8> {
    let sig = crypto
        .sign(signer, &pairing_wire::signing_bytes(&m))
        .unwrap();
    let m = match m {
        Message::Heartbeat {
            node_id,
            peer_id,
            counter,
            sent_at,
            software_version,
            schema_version,
            role,
            status,
            ..
        } => Message::Heartbeat {
            node_id,
            peer_id,
            counter,
            sent_at,
            software_version,
            schema_version,
            role,
            status,
            sig,
        },
        Message::Revoke {
            node_id,
            revoked_by,
            reason,
            seq,
            ..
        } => Message::Revoke {
            node_id,
            revoked_by,
            reason,
            seq,
            sig,
        },
        Message::GrantNotice {
            grant_id,
            node_id,
            responsibility_id,
            effect_classes,
            not_after,
            seq,
            owner_proof_ref,
            ..
        } => Message::GrantNotice {
            grant_id,
            node_id,
            responsibility_id,
            effect_classes,
            not_after,
            seq,
            owner_proof_ref,
            sig,
        },
        other => other,
    };
    pairing_wire::encode(&m)
}

/// The issuer machine as the joiner reaches it: the adapter's route rules of 2.2 and 3.1 played
/// over the issuer's real Core, with no socket. `down` makes every call a connect failure;
/// `hostile` serves the given bytes on the unpinned notice route of a pairing (and fails its pin).
struct Wire<'a> {
    a: &'a Side,
    crypto: RingPairingCrypto,
    notices: FsPairingNoticeStore,
    ceremony: RefCell<Option<Ceremony>>,
    offer: Cell<Option<i64>>,
    pin: RefCell<Option<Vec<u8>>>,
    state: RefCell<PairingLoop>,
    down: Cell<bool>,
    hostile: RefCell<BTreeMap<PeerId, Vec<u8>>>,
    calls: Cell<usize>,
    inbound: Cell<usize>,
}

impl<'a> Wire<'a> {
    fn new(a: &'a Side) -> Self {
        Self {
            a,
            crypto: a.crypto(),
            notices: a.notices(),
            ceremony: RefCell::new(None),
            offer: Cell::new(None),
            pin: RefCell::new(None),
            state: RefCell::new(PairingLoop::new()),
            down: Cell::new(false),
            hostile: RefCell::new(BTreeMap::new()),
            calls: Cell::new(0),
            inbound: Cell::new(0),
        }
    }
    fn table(&self) -> RouteTable {
        self.a
            .core
            .pairing_routes(&self.crypto, &self.notices, self.offer.get())
            .unwrap()
    }
    fn enter(&self) -> Result<RouteTable, TransportError> {
        self.calls.set(self.calls.get() + 1);
        if self.down.get() {
            return Err(TransportError::ConnectFailed);
        }
        Ok(self.table())
    }
    fn inbound(&self, route: InboundRoute, body: &[u8]) -> InboundOutcome {
        self.inbound.set(self.inbound.get() + 1);
        let mut ceremony = self.ceremony.borrow_mut();
        self.a
            .core
            .pairing_inbound(
                &self.crypto,
                &self.notices,
                ceremony.as_mut(),
                &mut self.state.borrow_mut(),
                route,
                body,
            )
            .unwrap()
    }
}

impl PairingTransport for Wire<'_> {
    fn hello(&self, _: &PeerEndpoint) -> Result<OfferHello, TransportError> {
        let t = self.enter()?;
        let offer = t.offer.ok_or(TransportError::TlsFailed)?;
        self.a
            .core
            .pairing_offer_hello(offer.pairing_id)
            .unwrap()
            .ok_or(TransportError::StatusRefused)
    }
    fn send(&self, _: &PeerEndpoint, route: &Route, body: &[u8]) -> Result<Reply, TransportError> {
        let t = self.enter()?;
        let outcome = match route {
            Route::Offer { issuer } => {
                let offer = t.offer.ok_or(TransportError::TlsFailed)?;
                if &offer.own_pub != issuer {
                    return Err(TransportError::PinMismatch);
                }
                self.inbound(InboundRoute::Offer, body)
            }
            Route::Pinned { peer, key } => {
                if self.hostile.borrow().contains_key(peer) {
                    return Err(TransportError::PinMismatch);
                }
                let entry = t
                    .pairings
                    .iter()
                    .find(|e| e.own_id == *peer)
                    .ok_or(TransportError::TlsFailed)?;
                if entry.notice_until_ms.is_some() || &entry.own_pub != key {
                    return Err(TransportError::PinMismatch);
                }
                self.inbound(InboundRoute::Pairing(entry.pairing_id), body)
            }
        };
        Ok(Reply {
            status: outcome.status(),
            body: outcome.body().to_vec(),
        })
    }
    fn poll_pin(
        &self,
        _: &PeerEndpoint,
        issuer: &PublicKey,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let t = self.enter()?;
        match t.offer {
            Some(o) if &o.own_pub == issuer => Ok(self.pin.borrow().clone()),
            Some(_) => Err(TransportError::PinMismatch),
            None => Err(TransportError::TlsFailed),
        }
    }
    fn fetch_notice(
        &self,
        _: &PeerEndpoint,
        peer: &PeerId,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let t = self.enter()?;
        if let Some(bytes) = self.hostile.borrow().get(peer) {
            if bytes.len() > 65_536 {
                return Err(TransportError::BodyTooLarge);
            }
            return Ok(Some(bytes.clone()));
        }
        let entry = t
            .pairings
            .iter()
            .find(|e| e.own_id == *peer)
            .ok_or(TransportError::TlsFailed)?;
        if entry.notice_until_ms.is_none() {
            return Ok(None);
        }
        match self.inbound(InboundRoute::Notice(entry.pairing_id), b"") {
            InboundOutcome::RevokedNotice(bytes) => Ok(Some(bytes)),
            _ => Ok(None),
        }
    }
}

/// A finished ceremony over the port: (issuer pairing id, joiner pairing id).
fn pair(a: &Side, b: &Side, wire: &Wire<'_>) -> (i64, i64) {
    let ca = a.crypto();
    let cb = b.crypto();
    let issuer = a
        .core
        .pair_start(&a.proof(), &ca, 600, Some(label("watch-box")))
        .unwrap();
    let a_id = issuer.pairing_id();
    let code = PairingCode::parse(&issuer.code().render()).unwrap();
    *wire.ceremony.borrow_mut() = Some(Ceremony::Issuer(issuer));
    wire.offer.set(Some(a_id));
    let hello = wire.hello(&ep()).unwrap();
    assert_eq!(hello.issuer_pub, a.pairing(a_id).own_pub);
    let (joiner, request) = b
        .core
        .join_begin(&b.proof(), &cb, &ep(), code, &hello, label("node-b"))
        .unwrap();
    let b_id = joiner.pairing_id();
    let mut joiner = Ceremony::Joiner(joiner);
    let route = Route::Offer {
        issuer: hello.issuer_pub.clone(),
    };
    let reply = wire.send(&ep(), &route, &request).unwrap();
    assert_eq!(reply.status, 200, "join_accept");
    let verified = b
        .core
        .process_pairing_message(&cb, Some(&mut joiner), b_id, &none(), &reply.body)
        .unwrap();
    assert_eq!(verified.decision.code(), "JOIN_ACCEPT_VERIFIED");
    assert_eq!(
        wire.poll_pin(&ep(), &hello.issuer_pub).unwrap(),
        None,
        "204 before the owner decides"
    );
    {
        let mut held = wire.ceremony.borrow_mut();
        let Some(Ceremony::Issuer(c)) = held.as_mut() else {
            panic!("the issuer's ceremony")
        };
        assert_eq!(c.sas(), verified.sas, "the same six digits on both screens");
        let done = a.core.pair_confirm(&a.proof(), &ca, c, true).unwrap();
        assert_eq!(done.decision.code(), "KEY_PINNED");
        *wire.pin.borrow_mut() = done.reply;
    }
    let pin = wire
        .poll_pin(&ep(), &hello.issuer_pub)
        .unwrap()
        .expect("pin_confirm");
    let pinned = b
        .core
        .process_pairing_message(&cb, Some(&mut joiner), b_id, &none(), &pin)
        .unwrap();
    assert_eq!(pinned.decision.code(), "KEY_PINNED");
    *wire.ceremony.borrow_mut() = None;
    *wire.pin.borrow_mut() = None;
    wire.offer.set(None);
    (a_id, b_id)
}

fn tick(b: &Side, wire: &Wire<'_>, lp: &mut PairingLoop) -> Vec<String> {
    b.core
        .pairing_tick(&b.crypto(), wire, &b.notices(), lp, &none())
        .unwrap()
        .into_iter()
        .map(|l: TickLine| l.to_string())
        .collect()
}

#[test]
fn the_ceremony_runs_over_the_port_and_heartbeats_flow_both_ways_with_rising_counters() {
    let a = Side::new("hb-a");
    let b = Side::new("hb-b");
    let wire = Wire::new(&a);
    let (a_id, b_id) = pair(&a, &b, &wire);
    assert_eq!(a.state(a_id), PairingState::KeyPinned);
    assert_eq!(b.state(b_id), PairingState::KeyPinned);
    let mut lp = PairingLoop::new();
    assert_eq!(
        tick(&b, &wire, &mut lp),
        [format!("pairing {b_id}: HEARTBEAT_OK (200)")]
    );
    assert_eq!(
        a.state(a_id),
        PairingState::Active,
        "the joiner's heartbeat"
    );
    assert_eq!(
        b.state(b_id),
        PairingState::Active,
        "the issuer's reply heartbeat"
    );
    let (ca1, cb1) = (a.pairing(a_id).last_counter, b.pairing(b_id).last_counter);
    assert!(ca1 > 0 && cb1 > 0);
    advance(&[&a, &b], 60_000);
    assert!(
        tick(&b, &wire, &mut lp).is_empty(),
        "an unchanged outcome prints no new line"
    );
    let (ca2, cb2) = (a.pairing(a_id).last_counter, b.pairing(b_id).last_counter);
    assert!(ca2 > ca1 && cb2 > cb1, "counters rise both ways");
    // Two heartbeats in the same millisecond still rise (max(now, last + 1)).
    tick(&b, &wire, &mut lp);
    assert!(a.pairing(a_id).last_counter > ca2);
    // The evidence: only the ceremony's own rows; heartbeats write none.
    let calls: Vec<String> = a
        .core
        .store()
        .evidence_all()
        .unwrap()
        .into_iter()
        .map(|e| e.call)
        .filter(|c| c.starts_with("core.pair"))
        .collect();
    assert_eq!(calls, ["core.pair_start", "core.pair_confirm"]);
}

#[test]
fn the_own_slot_gets_one_liveness_row_per_120_s_and_the_peer_slot_none() {
    let a = Side::new("live-a");
    let b = Side::new("live-b");
    let wire = Wire::new(&a);
    let (a_id, b_id) = pair(&a, &b, &wire);
    let mut lp = PairingLoop::new();
    tick(&b, &wire, &mut lp);
    let b_peer = b.pairing(b_id).own_id;
    let a_peer = a.pairing(a_id).own_id;
    // Each machine names itself and its peer (slots bind only to an active pairing).
    a.core
        .bind_node_slot(&a.proof(), Node::Primary, SlotTarget::ThisMachine)
        .unwrap();
    a.core
        .bind_node_slot(&a.proof(), Node::Watchdog, SlotTarget::Peer(b_peer))
        .unwrap();
    b.core
        .bind_node_slot(&b.proof(), Node::Watchdog, SlotTarget::ThisMachine)
        .unwrap();
    b.core
        .bind_node_slot(&b.proof(), Node::Primary, SlotTarget::Peer(a_peer))
        .unwrap();
    advance(&[&a, &b], 1_000);
    tick(&b, &wire, &mut lp);
    assert_eq!(
        b.heartbeat_rows("node-watchdog"),
        1,
        "the joiner's own slot"
    );
    // 8c D13(b) is withdrawn (#299 directive, #306 CF1): a verified heartbeat from the peer never
    // writes a row under the peer's slot, on either side.
    assert_eq!(b.heartbeat_rows("node-primary"), 0);
    assert_eq!(a.heartbeat_rows("node-watchdog"), 0);
    // The issuer's own row comes from its own tick (serve), not from the joiner's heartbeat.
    assert_eq!(a.heartbeat_rows("node-primary"), 0);
    let wire_b = Wire::new(&b);
    let mut la = PairingLoop::new();
    assert!(
        tick(&a, &wire_b, &mut la).is_empty(),
        "the issuer pushes nothing"
    );
    assert_eq!(a.heartbeat_rows("node-primary"), 1);
    assert_eq!(wire_b.calls.get(), 0, "an issuer opens no connection");
    // Throttled: none within 120 s, one after.
    advance(&[&a, &b], 119_000);
    tick(&b, &wire, &mut lp);
    tick(&a, &wire_b, &mut la);
    assert_eq!(b.heartbeat_rows("node-watchdog"), 1);
    assert_eq!(a.heartbeat_rows("node-primary"), 1);
    advance(&[&a, &b], 1_000);
    tick(&b, &wire, &mut lp);
    tick(&a, &wire_b, &mut la);
    assert_eq!(b.heartbeat_rows("node-watchdog"), 2);
    assert_eq!(a.heartbeat_rows("node-primary"), 2);
    assert_eq!(b.heartbeat_rows("node-primary"), 0);
    assert_eq!(a.heartbeat_rows("node-watchdog"), 0);
    // The rows are node-level heartbeats, the shape #292 reconcile reads.
    assert_eq!(
        b.count("SELECT COUNT(*) FROM responsibility_log WHERE kind = 'heartbeat' AND scheduled_ms IS NULL AND occurrence_id IS NULL AND detail = '{}'"),
        2
    );
}

#[test]
fn an_issuer_revoke_reaches_the_joiner_through_the_unpinned_notice() {
    let a = Side::new("irv-a");
    let b = Side::new("irv-b");
    let wire = Wire::new(&a);
    let (a_id, b_id) = pair(&a, &b, &wire);
    let mut lp = PairingLoop::new();
    tick(&b, &wire, &mut lp);
    let b_peer = b.pairing(b_id).own_id;
    let a_own = a.pairing(a_id).own_id;
    let ca = a.crypto();
    let done = a.core.pair_revoke(&a.proof(), &ca, b_peer).unwrap();
    let notice = done.notice.expect("signed before the key was forgotten");
    a.notices().put(&a_own, &notice).unwrap();
    assert!(!ca.has_key(&a_own), "the issuer's key is gone");
    // The issuer's route table now serves the notice under the listener's notice key.
    let t = wire.table();
    let entry = t.pairings.iter().find(|e| e.pairing_id == a_id).unwrap();
    assert_eq!(
        entry.notice_until_ms,
        Some(done.ended_ms + NOTICE_LIFETIME_MS)
    );
    // A stale joiner post on the notice channel gets the 410 and the notice; nothing is written.
    let before = a.dump();
    let stale = wire.inbound(InboundRoute::Notice(a_id), b"{}");
    assert_eq!(stale.status(), 410);
    assert_eq!(stale.body(), notice.as_slice());
    assert_eq!(a.dump(), before);
    advance(&[&a, &b], 60_000);
    assert_eq!(
        tick(&b, &wire, &mut lp),
        [format!("pairing {b_id}: REVOKED (410)")]
    );
    let p = b.pairing(b_id);
    assert_eq!(p.state, PairingState::Revoked);
    assert!(matches!(p.revoked, Some((RevokeOrigin::PeerNotice, _))));
    assert!(
        !b.crypto().has_key(&p.own_id),
        "the joiner's key is gone too"
    );
    // Afterwards the joiner sends nothing for the ended pairing.
    let calls = wire.calls.get();
    advance(&[&a, &b], 60_000);
    tick(&b, &wire, &mut lp);
    assert_eq!(wire.calls.get(), calls);
}

#[test]
fn a_joiner_revoke_is_pushed_and_retried_until_the_issuer_hears_it() {
    let a = Side::new("jrv-a");
    let b = Side::new("jrv-b");
    let wire = Wire::new(&a);
    let (a_id, b_id) = pair(&a, &b, &wire);
    let mut lp = PairingLoop::new();
    tick(&b, &wire, &mut lp);
    let a_peer = a.pairing(a_id).own_id;
    let b_own = b.pairing(b_id).own_id;
    let done = b.core.pair_revoke(&b.proof(), &b.crypto(), a_peer).unwrap();
    b.notices().put(&b_own, &done.notice.unwrap()).unwrap();
    assert_eq!(b.state(b_id), PairingState::Revoked, "local first, offline");
    wire.down.set(true);
    assert_eq!(
        tick(&b, &wire, &mut lp),
        [format!(
            "pairing {b_id}: peer unreachable (TRANSPORT_CONNECT_FAILED); the notice waits"
        )]
    );
    assert!(b.notices().get(&b_own).unwrap().is_some(), "kept for retry");
    assert_eq!(a.state(a_id), PairingState::Active);
    wire.down.set(false);
    advance(&[&a, &b], 60_000);
    assert_eq!(
        tick(&b, &wire, &mut lp),
        [format!("pairing {b_id}: peer notified (204)")]
    );
    assert_eq!(b.notices().get(&b_own).unwrap(), None, "removed on 204");
    let p = a.pairing(a_id);
    assert_eq!(p.state, PairingState::Revoked);
    assert!(matches!(p.revoked, Some((RevokeOrigin::PeerNotice, _))));
    assert!(!a.crypto().has_key(&p.own_id), "the issuer forgot its key");
    // A replay never reaches the issuer's Core: the name is unknown now.
    let before = a.dump();
    let inbound = wire.inbound.get();
    let route = Route::Pinned {
        peer: a_peer,
        key: b.pairing(b_id).peer.unwrap().peer_pub,
    };
    assert_eq!(
        wire.send(&ep(), &route, b"{}"),
        Err(TransportError::TlsFailed)
    );
    assert_eq!(wire.inbound.get(), inbound);
    assert_eq!(a.dump(), before);
}

#[test]
fn a_kept_notice_lives_seven_days_from_ended_ms_on_both_sides() {
    let a = Side::new("week-a");
    let b = Side::new("week-b");
    let wire = Wire::new(&a);
    let (a_id, b_id) = pair(&a, &b, &wire);
    let mut lp = PairingLoop::new();
    tick(&b, &wire, &mut lp);
    let a_peer = a.pairing(a_id).own_id;
    let b_peer = b.pairing(b_id).own_id;
    let (a_own, b_own) = (a.pairing(a_id).own_id, b.pairing(b_id).own_id);
    // Both owners revoke while apart; both keep their notice.
    let ra = a.core.pair_revoke(&a.proof(), &a.crypto(), b_peer).unwrap();
    a.notices().put(&a_own, &ra.notice.unwrap()).unwrap();
    let rb = b.core.pair_revoke(&b.proof(), &b.crypto(), a_peer).unwrap();
    b.notices().put(&b_own, &rb.notice.unwrap()).unwrap();
    wire.down.set(true);
    let ended = rb.ended_ms;
    advance(&[&a, &b], ended + NOTICE_LIFETIME_MS - 1_000 - b.now_ms());
    let calls = wire.calls.get();
    let lines = tick(&b, &wire, &mut lp);
    assert_eq!(
        lines,
        [format!(
            "pairing {b_id}: peer unreachable (TRANSPORT_CONNECT_FAILED); the notice waits"
        )]
    );
    assert_eq!(
        wire.calls.get(),
        calls + 1,
        "still tried at 7 days minus 1 s"
    );
    assert!(
        wire.table()
            .pairings
            .iter()
            .any(|e| e.pairing_id == a_id && e.notice_until_ms.is_some()),
        "the issuer still serves its notice"
    );
    advance(&[&a, &b], 1_000);
    let calls = wire.calls.get();
    assert_eq!(
        tick(&b, &wire, &mut lp),
        [format!("pairing {b_id}: notice expired")]
    );
    assert_eq!(wire.calls.get(), calls, "0 connections at 7 days");
    assert_eq!(b.notices().get(&b_own).unwrap(), None);
    assert!(
        !wire.table().pairings.iter().any(|e| e.pairing_id == a_id),
        "the issuer stops serving at the same instant"
    );
    // The issuer's own tick removes its file at that instant too.
    let wire_b = Wire::new(&b);
    let mut la = PairingLoop::new();
    assert_eq!(
        tick(&a, &wire_b, &mut la),
        [format!("pairing {a_id}: notice expired")]
    );
    assert_eq!(a.notices().get(&a_own).unwrap(), None);
}

#[test]
fn the_unpinned_notice_route_counts_only_a_signed_revoke_and_never_stops_the_tick() {
    let a = Side::new("b4-a");
    let b = Side::new("b4-b");
    let wire = Wire::new(&a);
    let (a1, b1) = pair(&a, &b, &wire);
    let (_a2, b2) = pair(&a, &b, &wire);
    let mut lp = PairingLoop::new();
    tick(&b, &wire, &mut lp);
    assert_eq!(b.state(b1), PairingState::Active);
    assert_eq!(b.state(b2), PairingState::Active);
    let ca = a.crypto();
    let a1_own = a.pairing(a1).own_id;
    let b1_own = b.pairing(b1).own_id;
    let now_s = a.now_ms() / 1000;
    let grant = Message::GrantNotice {
        grant_id: OfferId::from_wire(&"g".repeat(22)).unwrap(),
        node_id: b1_own,
        responsibility_id: ResponsibilityId::from_wire("match-alerts").unwrap(),
        effect_classes: vec![EffectClass::ReadOnly],
        not_after: EpochSeconds(now_s + 3_600),
        seq: now_s + 10,
        owner_proof_ref: Mac([3; 32]),
        sig: placeholder(),
    };
    let heartbeat = Message::Heartbeat {
        node_id: a1_own,
        peer_id: b1_own,
        counter: a.now_ms() * 10,
        sent_at: EpochSeconds(now_s),
        software_version: endora_foundation::domain::pairing::Version::from_wire("0.1.0").unwrap(),
        schema_version: 14,
        role: endora_foundation::domain::pairing::HeartbeatRole::Owner,
        status: endora_foundation::domain::pairing::HeartbeatStatus::Ok,
        sig: placeholder(),
    };
    let owner_confirm = format!(
        "{{\"offer_id\":\"{}\",\"owner_proof\":true,\"sas_match\":true,\"type\":\"owner_confirm\",\"v\":1}}",
        a.pairing(a1).offer_id.as_str()
    );
    let stranger = ca.generate_identity().unwrap();
    let forged = signed(
        &ca,
        &stranger.peer_id,
        Message::Revoke {
            node_id: b1_own,
            revoked_by: a1_own,
            reason: RevokeReason::OwnerRevoked,
            seq: now_s + 20,
            sig: placeholder(),
        },
    );
    let hostile: Vec<(&str, Vec<u8>, String)> = vec![
        (
            "signed grant",
            signed(&ca, &a1_own, grant),
            "peer unreachable (TLS_PIN_MISMATCH)".into(),
        ),
        (
            "signed heartbeat",
            signed(&ca, &a1_own, heartbeat),
            "peer unreachable (TLS_PIN_MISMATCH)".into(),
        ),
        (
            "owner_confirm",
            owner_confirm.into_bytes(),
            "peer unreachable (TLS_PIN_MISMATCH)".into(),
        ),
        (
            "garbage",
            b"\x00not json".to_vec(),
            "peer unreachable (TLS_PIN_MISMATCH)".into(),
        ),
        (
            "oversize",
            vec![b'a'; 65_537],
            "peer unreachable (TLS_PIN_MISMATCH)".into(),
        ),
        ("forged revoke", forged, "UNPINNED_PEER (410)".into()),
    ];
    let a1_peer = b.pairing(b1).peer.unwrap().peer_id;
    for (what, bytes, line) in hostile {
        wire.hostile.borrow_mut().insert(a1_peer, bytes);
        let before_b1 = format!("{:?}", b.pairing(b1));
        let grants = b.count("SELECT COUNT(*) FROM pairing_grants");
        let counter_b2 = b.pairing(b2).last_counter;
        advance(&[&a, &b], 60_000);
        let mut fresh = PairingLoop::new();
        let lines = tick(&b, &wire, &mut fresh);
        assert!(
            lines.contains(&format!("pairing {b1}: {line}")),
            "{what}: {lines:?}"
        );
        assert!(
            lines.contains(&format!("pairing {b2}: HEARTBEAT_OK (200)")),
            "{what}: the other pairing still runs: {lines:?}"
        );
        assert_eq!(
            format!("{:?}", b.pairing(b1)),
            before_b1,
            "{what}: 0 writes"
        );
        assert_eq!(
            b.count("SELECT COUNT(*) FROM pairing_grants"),
            grants,
            "{what}"
        );
        assert!(b.pairing(b2).last_counter > counter_b2, "{what}");
    }
    // The genuine signed revoke from the pinned peer still ends the pairing.
    let real = signed(
        &ca,
        &a1_own,
        Message::Revoke {
            node_id: b1_own,
            revoked_by: a1_own,
            reason: RevokeReason::OwnerRevoked,
            seq: now_s + 30,
            sig: placeholder(),
        },
    );
    wire.hostile.borrow_mut().insert(a1_peer, real);
    advance(&[&a, &b], 60_000);
    let lines = tick(&b, &wire, &mut lp);
    assert!(
        lines.contains(&format!("pairing {b1}: REVOKED (410)")),
        "{lines:?}"
    );
    assert_eq!(b.state(b1), PairingState::Revoked);
    assert_eq!(b.state(b2), PairingState::Active);
}

#[test]
fn pairing_inbound_answers_every_row_of_the_route_table() {
    let a = Side::new("in-a");
    let b = Side::new("in-b");
    let wire = Wire::new(&a);
    let ca = a.crypto();
    // Offer route without a ceremony: 404.
    assert_eq!(wire.inbound(InboundRoute::Offer, b"{}").status(), 404);
    let issuer = a.core.pair_start(&a.proof(), &ca, 600, None).unwrap();
    let a_id = issuer.pairing_id();
    *wire.ceremony.borrow_mut() = Some(Ceremony::Issuer(issuer));
    // A parse refusal: 400, the wire refusal, nothing written.
    let before = a.dump();
    let parse = wire.inbound(InboundRoute::Offer, b"[1,2");
    assert_eq!(parse.status(), 400);
    assert!(matches!(parse, InboundOutcome::ParseRefused(_)));
    assert_eq!(
        parse.body(),
        b"{\"code\":\"SCHEMA_REFUSED\",\"ref\":\"message\",\"type\":\"refusal\",\"v\":1}"
    );
    // owner_confirm bytes: 403 OWNER_PROOF_REQUIRED, nothing pinned.
    let offer = a.pairing(a_id).offer_id;
    let oc = format!(
        "{{\"offer_id\":\"{}\",\"owner_proof\":true,\"sas_match\":true,\"type\":\"owner_confirm\",\"v\":1}}",
        offer.as_str()
    );
    let refused = wire.inbound(InboundRoute::Offer, oc.as_bytes());
    assert!(matches!(refused, InboundOutcome::OwnerConfirmRefused(_)));
    assert_eq!(refused.status(), 403);
    assert!(String::from_utf8_lossy(refused.body()).contains("OWNER_PROOF_REQUIRED"));
    assert_eq!(a.dump(), before);
    // A refusal from the peer is noted: 204.
    let noted = wire.inbound(
        InboundRoute::Offer,
        b"{\"code\":\"STATE_REFUSED\",\"ref\":\"x\",\"type\":\"refusal\",\"v\":1}",
    );
    assert_eq!(noted.status(), 204);
    assert!(matches!(noted, InboundOutcome::Accepted));
    assert_eq!(a.dump(), before);
    // A join request with a wrong code: 403 BAD_PROOF, one failed attempt.
    wire.offer.set(Some(a_id));
    let hello = wire.hello(&ep()).unwrap();
    let (_, bad) = b
        .core
        .join_begin(
            &b.proof(),
            &b.crypto(),
            &ep(),
            PairingCode::from_bytes([1; 16]),
            &hello,
            label("thief"),
        )
        .unwrap();
    let refused = wire.inbound(InboundRoute::Offer, &bad);
    assert_eq!(refused.status(), 403);
    assert!(String::from_utf8_lossy(refused.body()).contains("BAD_PROOF"));
    assert_eq!(a.pairing(a_id).failed_attempts, 1);
    // Unknown pairings: 404 on both routes; a live pairing's notice route: 404.
    assert_eq!(
        wire.inbound(InboundRoute::Pairing(999), b"{}").status(),
        404
    );
    assert_eq!(wire.inbound(InboundRoute::Notice(999), b"").status(), 404);
    assert_eq!(wire.inbound(InboundRoute::Notice(a_id), b"").status(), 404);
}

#[test]
fn pair_revoke_notice_signs_a_revoke_and_writes_nothing() {
    let a = Side::new("prn-a");
    let b = Side::new("prn-b");
    let wire = Wire::new(&a);
    let (a_id, b_id) = pair(&a, &b, &wire);
    let ca = a.crypto();
    let b_peer = b.pairing(b_id).own_id;
    let a_own = a.pairing(a_id).own_id;
    let before = a.dump();
    let bytes = a
        .core
        .pair_revoke_notice(&a.proof(), &ca, b_peer)
        .unwrap()
        .expect("a notice while the key exists");
    assert_eq!(a.dump(), before, "writes nothing");
    assert!(ca.has_key(&a_own), "forgets nothing");
    let message =
        endora_foundation::domain::pairing::parse(&pairing_wire::decode(&bytes).unwrap()).unwrap();
    let Message::Revoke {
        node_id,
        revoked_by,
        ref sig,
        ..
    } = message
    else {
        panic!("a revoke")
    };
    assert_eq!((node_id, revoked_by), (b_peer, a_own));
    let own_pub = a.pairing(a_id).own_pub;
    assert_eq!(
        ca.verify(&own_pub, &pairing_wire::signing_bytes(&message), sig),
        endora_foundation::domain::pairing::SigVerdict::Valid
    );
    // An unknown peer is NotFound; an ended pairing is not live.
    assert!(
        a.core
            .pair_revoke_notice(&a.proof(), &ca, PeerId([5; 16]))
            .is_err()
    );
    a.core.pair_revoke(&a.proof(), &ca, b_peer).unwrap();
    assert!(a.core.pair_revoke_notice(&a.proof(), &ca, b_peer).is_err());
}

#[test]
fn a_sas_mismatch_ends_the_issuer_at_once_and_the_joiner_on_its_own_clock() {
    let a = Side::new("sas-a");
    let b = Side::new("sas-b");
    let wire = Wire::new(&a);
    let (ca, cb) = (a.crypto(), b.crypto());
    let issuer = a.core.pair_start(&a.proof(), &ca, 600, None).unwrap();
    let a_id = issuer.pairing_id();
    let code = PairingCode::parse(&issuer.code().render()).unwrap();
    *wire.ceremony.borrow_mut() = Some(Ceremony::Issuer(issuer));
    wire.offer.set(Some(a_id));
    let hello = wire.hello(&ep()).unwrap();
    let (joiner, request) = b
        .core
        .join_begin(&b.proof(), &cb, &ep(), code, &hello, label("node-b"))
        .unwrap();
    let b_id = joiner.pairing_id();
    let mut joiner = Ceremony::Joiner(joiner);
    let route = Route::Offer {
        issuer: hello.issuer_pub.clone(),
    };
    let reply = wire.send(&ep(), &route, &request).unwrap();
    b.core
        .process_pairing_message(&cb, Some(&mut joiner), b_id, &none(), &reply.body)
        .unwrap();
    {
        let mut held = wire.ceremony.borrow_mut();
        let Some(Ceremony::Issuer(c)) = held.as_mut() else {
            panic!()
        };
        let done = a.core.pair_confirm(&a.proof(), &ca, c, false).unwrap();
        assert_eq!(done.decision.code(), "SAS_MISMATCH");
        // What the in-flight poll is woken with.
        *wire.pin.borrow_mut() = Some(endora_foundation::application::refusal_body(
            endora_foundation::domain::pairing::Refusal::SasMismatch,
            "pin",
        ));
    }
    assert_eq!(a.state(a_id), PairingState::Expired);
    assert!(
        !ca.has_key(&a.pairing(a_id).own_id),
        "the offer key is gone"
    );
    let before = b.dump();
    let heard = b
        .core
        .process_pairing_message(
            &cb,
            Some(&mut joiner),
            b_id,
            &none(),
            &wire.pin.borrow().clone().unwrap(),
        )
        .unwrap();
    assert_eq!(heard.decision.code(), "REFUSAL_NOTED");
    assert_eq!(b.dump(), before, "a refusal writes nothing");
    // A new poll finds no offer route: the name is unknown.
    assert_eq!(
        wire.poll_pin(&ep(), &hello.issuer_pub),
        Err(TransportError::TlsFailed)
    );
    assert_eq!(b.state(b_id), PairingState::CodeIssued);
    let b_own = b.pairing(b_id).own_id;
    advance(&[&a, &b], 601_000);
    let mut lp = PairingLoop::new();
    tick(&b, &wire, &mut lp);
    assert_eq!(b.state(b_id), PairingState::Expired, "its own sweep");
    assert!(!cb.has_key(&b_own), "and its key unlinked");
}

#[test]
fn a_restart_keeps_heartbeats_and_kept_notices_working() {
    let a = Side::new("rs-a");
    let mut b = Side::new("rs-b");
    let wire = Wire::new(&a);
    let (a_id, b_id) = pair(&a, &b, &wire);
    let mut lp = PairingLoop::new();
    tick(&b, &wire, &mut lp);
    // The process dies: its loop memory is gone; the clock carries the counter on.
    b.reopen();
    advance(&[&a, &b], 60_000);
    let mut fresh = PairingLoop::new();
    assert_eq!(
        tick(&b, &wire, &mut fresh),
        [format!("pairing {b_id}: HEARTBEAT_OK (200)")]
    );
    // A joiner revoke made while the issuer is down survives a restart and is delivered later.
    let a_peer = a.pairing(a_id).own_id;
    let b_own = b.pairing(b_id).own_id;
    let done = b.core.pair_revoke(&b.proof(), &b.crypto(), a_peer).unwrap();
    b.notices().put(&b_own, &done.notice.unwrap()).unwrap();
    wire.down.set(true);
    tick(&b, &wire, &mut fresh);
    b.reopen();
    wire.down.set(false);
    advance(&[&a, &b], 60_000);
    let mut again = PairingLoop::new();
    assert_eq!(
        tick(&b, &wire, &mut again),
        [format!("pairing {b_id}: peer notified (204)")]
    );
    assert_eq!(a.state(a_id), PairingState::Revoked);
}

#[test]
fn with_no_pairing_the_tick_writes_nothing_and_connects_nowhere() {
    let a = Side::new("off-a");
    let b = Side::new("off-b");
    let wire = Wire::new(&a);
    let before = b.dump();
    let mut lp = PairingLoop::new();
    assert!(tick(&b, &wire, &mut lp).is_empty());
    assert_eq!(b.dump(), before);
    assert_eq!(wire.calls.get(), 0);
    assert!(
        b.core
            .pairing_routes(&b.crypto(), &b.notices(), None)
            .unwrap()
            == RouteTable::default()
    );
}

#[test]
fn transport_codes_carry_no_input() {
    for (e, code) in [
        (TransportError::ResolveFailed, "TRANSPORT_RESOLVE_FAILED"),
        (TransportError::ScopeRefused, "ENDPOINT_SCOPE_REFUSED"),
        (TransportError::ConnectFailed, "TRANSPORT_CONNECT_FAILED"),
        (TransportError::TlsFailed, "TRANSPORT_TLS_FAILED"),
        (TransportError::PinMismatch, "TLS_PIN_MISMATCH"),
        (
            TransportError::RedirectRefused,
            "TRANSPORT_REDIRECT_REFUSED",
        ),
        (TransportError::BodyTooLarge, "TRANSPORT_BODY_TOO_LARGE"),
        (TransportError::BadResponse, "TRANSPORT_BAD_RESPONSE"),
        (TransportError::StatusRefused, "TRANSPORT_STATUS_REFUSED"),
        (TransportError::IoFailed, "TRANSPORT_IO_FAILED"),
    ] {
        assert_eq!(e.code(), code);
    }
    for (o, status) in [
        (InboundOutcome::Reply(vec![1]), 200),
        (InboundOutcome::Accepted, 204),
        (InboundOutcome::ParseRefused(vec![]), 400),
        (InboundOutcome::Refused(vec![]), 403),
        (InboundOutcome::OwnerConfirmRefused(vec![]), 403),
        (InboundOutcome::NotFound, 404),
        (InboundOutcome::Conflict, 409),
        (InboundOutcome::RevokedNotice(vec![]), 410),
    ] {
        assert_eq!(o.status(), status);
    }
}

/// The CLI's one push right after a joiner revoke: exactly one POST on the pinned route, the
/// same words as the tick's step (4), and no heartbeat to any other pairing.
#[test]
fn the_one_push_after_a_joiner_revoke_sends_the_notice_once() {
    let a = Side::new("push-a");
    let b = Side::new("push-b");
    let wire = Wire::new(&a);
    let (a_id, b_id) = pair(&a, &b, &wire);
    let mut lp = PairingLoop::new();
    tick(&b, &wire, &mut lp);
    let a_peer = a.pairing(a_id).own_id;
    let b_own = b.pairing(b_id).own_id;
    let done = b.core.pair_revoke(&b.proof(), &b.crypto(), a_peer).unwrap();
    b.notices().put(&b_own, &done.notice.unwrap()).unwrap();
    wire.down.set(true);
    assert_eq!(
        b.core
            .pairing_push_notice(&wire, &b.notices(), b_id)
            .unwrap()
            .as_deref(),
        Some("peer unreachable (TRANSPORT_CONNECT_FAILED); the notice waits")
    );
    wire.down.set(false);
    let before = wire.inbound.get();
    assert_eq!(
        b.core
            .pairing_push_notice(&wire, &b.notices(), b_id)
            .unwrap()
            .as_deref(),
        Some("peer notified (204)")
    );
    assert_eq!(wire.inbound.get(), before + 1, "one request");
    assert_eq!(a.state(a_id), PairingState::Revoked);
    assert_eq!(b.notices().get(&b_own).unwrap(), None);
    // Nothing more to push; an unknown pairing is nothing too.
    assert_eq!(
        b.core
            .pairing_push_notice(&wire, &b.notices(), b_id)
            .unwrap(),
        None
    );
    assert_eq!(
        b.core
            .pairing_push_notice(&wire, &b.notices(), 999)
            .unwrap(),
        None
    );
}
