//! Shared two-machine fixtures for the Slice 8d tests (ADR 0159, work #299): two Cores on two
//! temporary stores, the issuer reached through a deterministic in-memory transport that plays
//! the adapter's route rules of 8c section 2.2 plus the log route over the issuer's real Core (no
//! socket, no thread), the ceremony, the four slot bindings and one responsibility both sides
//! hold. Every key, id and time is synthetic; the owner token is built at run time.
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use endora_foundation::application::{
    Ceremony, Core, GrantReceipt, InboundOutcome, InboundRoute, OfferHello, OwnerProof,
    PairingCode, PairingLoop, PairingTransport, Reply, Route, RouteTable, SlotTarget, TickLine,
    TransportError,
};
use endora_foundation::domain::pairing::endpoint::{self, PeerEndpoint, TlsRequirement};
use endora_foundation::domain::pairing::{
    EffectClass, EpochSeconds, GrantEvent, Message, PairingState, PeerId, PublicKey,
    ResponsibilityId,
};
use endora_foundation::domain::responsibility::{Node, Raw, Responsibility};
use endora_foundation::infrastructure::{
    FsPairingNoticeStore, ManualClock, RingPairingCrypto, StoredPairing, pairing_wire,
};
use endora_kernel::Clock as _;

/// The first slot of every fixture responsibility, in whole seconds.
pub const FIRST_S: i64 = 1_799_539_200;
/// One hour between slots.
pub const CADENCE_S: i64 = 3600;
/// Ten minutes of window.
pub const WINDOW_S: i64 = 600;
/// The fixture clock starts two hours before the first slot.
pub const T0_MS: i64 = (FIRST_S - 7200) * 1000;
/// A grant end one week after the first slot (whole seconds).
pub const UNTIL_S: i64 = FIRST_S + 7 * 86_400;

pub fn token() -> String {
    ["0123456789abcdef"; 4].concat()
}

/// One machine: a Core on its own file, its clock and its key directory.
pub struct Side {
    pub core: Core,
    pub clock: Arc<ManualClock>,
    pub dir: PathBuf,
    pub db: PathBuf,
    pub keys: PathBuf,
}

impl Side {
    pub fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("peer-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let clock = Arc::new(ManualClock::new(T0_MS));
        let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
        core.enroll_owner(&token()).unwrap();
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
    pub fn reopen(&mut self) {
        self.core = Core::open(self.db.to_str().unwrap(), self.clock.clone()).unwrap();
    }
    /// A second process on the same file (its own connection, its own memory).
    pub fn process(&self) -> Core {
        Core::open(self.db.to_str().unwrap(), self.clock.clone()).unwrap()
    }
    /// A second process on the same file with its own clock (a clock that stepped).
    pub fn process_at(&self, ms: i64) -> Core {
        Core::open(self.db.to_str().unwrap(), Arc::new(ManualClock::new(ms))).unwrap()
    }
    pub fn proof(&self) -> OwnerProof {
        self.core.authenticate_owner(&token()).unwrap()
    }
    pub fn crypto(&self) -> RingPairingCrypto {
        RingPairingCrypto::open(self.keys.clone()).unwrap()
    }
    pub fn notices(&self) -> FsPairingNoticeStore {
        FsPairingNoticeStore::open(self.keys.clone()).unwrap()
    }
    pub fn now_ms(&self) -> i64 {
        self.clock.now().unix_millis()
    }
    pub fn raw(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        c
    }
    pub fn count(&self, sql: &str) -> i64 {
        self.raw().query_row(sql, [], |r| r.get(0)).unwrap()
    }
    /// Rows of the log written under `node` on this machine.
    pub fn rows_of(&self, node: &str) -> i64 {
        self.count(&format!(
            "SELECT COUNT(*) FROM responsibility_log WHERE node = '{node}'"
        ))
    }
    /// Every column of the rows under `node` except `seq`, in `seq` order: equal on both machines
    /// means the replica is the origin's log.
    pub fn log_of(&self, node: &str) -> Vec<String> {
        let c = self.raw();
        let mut st = c
            .prepare(
                "SELECT responsibility_id, occurrence_id, scheduled_ms, kind, state, reason, dedupe_key, fence_token, detail, at_ms FROM responsibility_log WHERE node = ?1 ORDER BY seq",
            )
            .unwrap();
        st.query_map([node], |r| {
            let mut out = String::new();
            for i in 0..10 {
                out.push_str(&format!("{:?}|", r.get::<_, rusqlite::types::Value>(i)?));
            }
            Ok(out)
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }
    /// Every row of every pairing table, the cursors, the log and the evidence count: equal dumps
    /// mean zero writes.
    pub fn dump(&self) -> String {
        let c = self.raw();
        let mut out = String::new();
        for table in [
            "pairings",
            "pairing_grants",
            "revoked_peer_keys",
            "node_slots",
            "peer_log_cursors",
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
    pub fn pairing(&self, id: i64) -> StoredPairing {
        self.core.store().pairing(id).unwrap().unwrap()
    }
    pub fn state(&self, id: i64) -> PairingState {
        self.pairing(id).state
    }
    pub fn own_id(&self, id: i64) -> PeerId {
        self.pairing(id).own_id
    }
    pub fn received_grants(&self) -> i64 {
        self.count("SELECT COUNT(*) FROM pairing_grants WHERE direction = 'received'")
    }
    pub fn evidence_calls(&self, call: &str) -> usize {
        self.core
            .store()
            .evidence_all()
            .unwrap()
            .into_iter()
            .filter(|e| e.call == call)
            .count()
    }
}

impl Drop for Side {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn advance(sides: &[&Side], ms: i64) {
    for s in sides {
        s.clock.set(s.now_ms() + ms);
    }
}

pub fn ep() -> PeerEndpoint {
    endpoint::parse("https://[fd00::1]:8443", TlsRequirement::Required).unwrap()
}

pub fn label(text: &str) -> endora_foundation::domain::pairing::Label {
    endora_foundation::domain::pairing::Label::from_wire(text).unwrap()
}

/// What a joiner running `serve` declares: the two classes wire version 1 can grant.
pub fn declared() -> BTreeSet<EffectClass> {
    [EffectClass::ReadOnly, EffectClass::IdempotentInformational]
        .into_iter()
        .collect()
}

pub fn none() -> BTreeSet<EffectClass> {
    BTreeSet::new()
}

/// True when the bytes are a `grant_notice`.
pub fn is_grant_notice(bytes: &[u8]) -> bool {
    matches!(
        pairing_wire::decode(bytes).and_then(|w| endora_foundation::domain::pairing::parse(&w)),
        Ok(Message::GrantNotice { .. })
    )
}

/// The issuer machine as the joiner reaches it: the adapter's route rules of 8c 2.2 and 3.1 and
/// the log route, played over the issuer's real Core with no socket. `down` makes every call a
/// connect failure; `drop_grants` loses the response of that many replies that carry a grant
/// notice (the issuer processed the request; the joiner never hears the answer).
pub struct Wire<'a> {
    pub a: &'a Side,
    pub crypto: RingPairingCrypto,
    pub notices: FsPairingNoticeStore,
    pub ceremony: RefCell<Option<Ceremony>>,
    pub offer: Cell<Option<i64>>,
    pub pin: RefCell<Option<Vec<u8>>>,
    pub state: RefCell<PairingLoop>,
    pub down: Cell<bool>,
    pub drop_grants: Cell<usize>,
    pub grant_replies: Cell<usize>,
    pub log_calls: Cell<usize>,
    pub log_sizes: RefCell<Vec<usize>>,
    pub log_statuses: RefCell<Vec<u16>>,
    pub calls: Cell<usize>,
}

impl<'a> Wire<'a> {
    pub fn new(a: &'a Side) -> Self {
        Self {
            a,
            crypto: a.crypto(),
            notices: a.notices(),
            ceremony: RefCell::new(None),
            offer: Cell::new(None),
            pin: RefCell::new(None),
            state: RefCell::new(PairingLoop::new()),
            down: Cell::new(false),
            drop_grants: Cell::new(0),
            grant_replies: Cell::new(0),
            log_calls: Cell::new(0),
            log_sizes: RefCell::new(Vec::new()),
            log_statuses: RefCell::new(Vec::new()),
            calls: Cell::new(0),
        }
    }
    /// `serve` restarted on the issuer: its loop memory is gone.
    pub fn restart(&self) {
        *self.state.borrow_mut() = PairingLoop::new();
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
    fn pinned(&self, t: &RouteTable, route: &Route) -> Result<i64, TransportError> {
        let Route::Pinned { peer, key } = route else {
            return Err(TransportError::TlsFailed);
        };
        let entry = t
            .pairings
            .iter()
            .find(|e| e.own_id == *peer)
            .ok_or(TransportError::TlsFailed)?;
        if entry.notice_until_ms.is_some() || &entry.own_pub != key {
            return Err(TransportError::PinMismatch);
        }
        Ok(entry.pairing_id)
    }
    fn inbound(&self, route: InboundRoute, body: &[u8]) -> InboundOutcome {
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
            Route::Pinned { .. } => {
                let id = self.pinned(&t, route)?;
                self.inbound(InboundRoute::Pairing(id), body)
            }
        };
        let reply = Reply {
            status: outcome.status(),
            body: outcome.body().to_vec(),
        };
        if reply.status == 200 && is_grant_notice(&reply.body) {
            self.grant_replies.set(self.grant_replies.get() + 1);
            if self.drop_grants.get() > 0 {
                self.drop_grants.set(self.drop_grants.get() - 1);
                return Err(TransportError::IoFailed);
            }
        }
        Ok(reply)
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
    fn send_log(
        &self,
        _: &PeerEndpoint,
        route: &Route,
        body: &[u8],
    ) -> Result<Reply, TransportError> {
        if body.len() > 65_536 {
            return Err(TransportError::BodyTooLarge);
        }
        let t = self.enter()?;
        let id = self.pinned(&t, route)?;
        self.log_calls.set(self.log_calls.get() + 1);
        self.log_sizes.borrow_mut().push(body.len());
        let outcome = self
            .a
            .core
            .peer_log_inbound(
                &self.crypto,
                &mut self.state.borrow_mut(),
                InboundRoute::Pairing(id),
                body,
            )
            .unwrap();
        self.log_statuses.borrow_mut().push(outcome.status());
        if outcome.body().len() > 65_536 {
            return Err(TransportError::BodyTooLarge);
        }
        if outcome.status() == 200 {
            self.log_sizes.borrow_mut().push(outcome.body().len());
        }
        Ok(Reply {
            status: outcome.status(),
            body: outcome.body().to_vec(),
        })
    }
}

/// A finished ceremony over the port: (issuer pairing id, joiner pairing id), both `key_pinned`.
pub fn pair(a: &Side, b: &Side, wire: &Wire<'_>) -> (i64, i64) {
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
    {
        let mut held = wire.ceremony.borrow_mut();
        let Some(Ceremony::Issuer(c)) = held.as_mut() else {
            panic!("the issuer's ceremony")
        };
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

/// One joiner tick (the declared classes of a `serve` joiner); the changed lines.
pub fn tick(b: &Side, wire: &Wire<'_>, lp: &mut PairingLoop) -> Vec<String> {
    b.core
        .pairing_tick(&b.crypto(), wire, &b.notices(), lp, &declared())
        .unwrap()
        .into_iter()
        .map(|l: TickLine| l.to_string())
        .collect()
}

/// Binds the issuer as `node-primary` with the joiner as its `node-watchdog`, and the joiner the
/// other way round.
pub fn bind_all(a: &Side, b: &Side, a_id: i64, b_id: i64) {
    bind_own(a, Node::Primary);
    bind_peer(a, Node::Watchdog, b.own_id(b_id));
    bind_own(b, Node::Watchdog);
    bind_peer(b, Node::Primary, a.own_id(a_id));
}

pub fn bind_own(s: &Side, node: Node) {
    s.core
        .bind_node_slot(&s.proof(), node, SlotTarget::ThisMachine)
        .unwrap();
}

pub fn bind_peer(s: &Side, node: Node, peer: PeerId) {
    s.core
        .bind_node_slot(&s.proof(), node, SlotTarget::Peer(peer))
        .unwrap();
}

/// A ceremony, the first heartbeat (both `active`) and every slot bound: (issuer id, joiner id).
pub fn linked(a: &Side, b: &Side, wire: &Wire<'_>, lp: &mut PairingLoop) -> (i64, i64) {
    let (a_id, b_id) = pair(a, b, wire);
    tick(b, wire, lp);
    assert_eq!(a.state(a_id), PairingState::Active);
    assert_eq!(b.state(b_id), PairingState::Active);
    bind_all(a, b, a_id, b_id);
    (a_id, b_id)
}

/// A fixture responsibility record: owner `node-primary`, watchdog `node-watchdog`.
pub fn record(id: &str) -> Responsibility {
    record_with(id, CADENCE_S, WINDOW_S)
}

pub fn record_with(id: &str, cadence_s: i64, window_s: i64) -> Responsibility {
    let raw = Raw::Map(vec![
        ("responsibility_id".into(), Raw::text(id)),
        ("owner_node".into(), Raw::text("node-primary")),
        ("watchdog_node".into(), Raw::text("node-watchdog")),
        ("first_epoch_utc".into(), Raw::Int(FIRST_S)),
        ("cadence_s".into(), Raw::Int(cadence_s)),
        ("window_s".into(), Raw::Int(window_s)),
        ("effect_class".into(), Raw::text("idempotent_informational")),
        ("max_fault_duplicate_bound".into(), Raw::Int(1)),
        ("takeover_allowed".into(), Raw::Bool(true)),
        ("revoked".into(), Raw::Bool(false)),
        (
            "slo_target".into(),
            Raw::map(vec![
                ("coverage_permille", Raw::Int(1000)),
                ("freshness_max_s", Raw::Int(7200)),
                ("missed_run_budget", Raw::Int(0)),
            ]),
        ),
        (
            "params".into(),
            Raw::map(vec![
                ("source", Raw::text("feed")),
                ("channel", Raw::text("chat")),
            ]),
        ),
    ]);
    Responsibility::validate(&raw).unwrap()
}

/// The same responsibility on both machines (a grant names a responsibility both hold, D14).
pub fn hold_both(a: &Side, b: &Side, id: &str) {
    a.core.add_responsibility(&a.proof(), record(id)).unwrap();
    b.core.add_responsibility(&b.proof(), record(id)).unwrap();
}

pub fn pairing_rid(id: &str) -> ResponsibilityId {
    ResponsibilityId::from_wire(id).unwrap()
}

/// The owner's `pair grant` on the issuer for the joiner `peer`.
pub fn grant_event(peer: PeerId, id: &str, classes: &[EffectClass], until_s: i64) -> GrantEvent {
    GrantEvent {
        owner_proof: true,
        peer_id: peer,
        responsibility_id: pairing_rid(id),
        effect_classes: classes.to_vec(),
        not_after: EpochSeconds(until_s),
    }
}

pub fn grant(a: &Side, peer: PeerId, id: &str) -> GrantReceipt {
    a.core
        .pair_grant(
            &a.proof(),
            &a.crypto(),
            peer,
            grant_event(peer, id, &[EffectClass::IdempotentInformational], UNTIL_S),
        )
        .unwrap()
}

/// Appends one node-level heartbeat row for `node` at the side's clock (a runtime's own row).
pub fn heartbeat_row(s: &Side, node: &str) {
    let now = s.now_ms();
    s.raw()
        .execute(
            "INSERT INTO responsibility_log (node, kind, at_ms) VALUES (?1, 'heartbeat', ?2)",
            rusqlite::params![node, now],
        )
        .unwrap();
}

/// Appends one `source_check` row of responsibility `id` at slot `k` for `node`, with a `note`
/// detail of `pad` characters split into strings of at most 200 (each detail string is at most
/// 256 characters on the wire).
pub fn source_row(s: &Side, node: &str, id: &str, k: i64, pad: usize) {
    let sched_s = FIRST_S + k * CADENCE_S;
    let detail = note_detail(pad);
    let now = s.now_ms();
    s.raw()
        .execute(
            "INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, detail, at_ms) VALUES (?1, ?2, ?3, ?4, 'source_check', ?5, ?6)",
            rusqlite::params![node, id, format!("{id}@{sched_s}"), sched_s * 1000, detail, now],
        )
        .unwrap();
}

/// `{"note":[...]}` with `pad` characters of `x` in strings of at most 200, or `{}` for 0.
pub fn note_detail(pad: usize) -> String {
    if pad == 0 {
        return "{}".to_owned();
    }
    let mut parts = Vec::new();
    let mut left = pad;
    while left > 0 {
        let n = left.min(200);
        parts.push(format!("\"{}\"", "x".repeat(n)));
        left -= n;
    }
    format!("{{\"note\":[{}]}}", parts.join(","))
}
