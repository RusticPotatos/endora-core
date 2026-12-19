//! Owner grants and peer log replication between two machines over the real HTTPS pairing
//! adapter (ADR 0159, Slice 8d, work #299 section 7, scenarios X01 to X16): two Cores on two
//! SQLite files, rustls TLS 1.3 with RFC 7250 raw public keys on the IPv4 loopback address and
//! ephemeral ports only. A cross-process grant delivered head of line (X01, X13), the banks of
//! granted rows replicated once in both directions with a leak scan of every byte on the wire
//! (X02, X03, X09, X10), a restarted owner's catch-up after a takeover (X04), a partition (X05),
//! revocation online and offline (X06, X07), every adversarial frame over the wire with zero
//! writes and the ceremony route answering 404 (X08), the exact frame budget (X14), the
//! receiver's own slot checked before any write (X15) and the revoke floor (X16). The schema
//! (X12) is `peer_log_schema.rs`; the lock file (X11) is the gate. Counters are compared as
//! invariants, not as the oracle's exact numbers (the Rust engine is not the Python model).
//! Every key, id and time is synthetic; the owner token is built at run time.

#![cfg(unix)]

#[allow(dead_code)]
#[path = "../src/pairing_http.rs"]
mod pairing_http;

#[path = "../../../domains/foundation/tests/peer_log_support/mod.rs"]
mod peer_log_support;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::ops::Deref;
use std::sync::mpsc::{Receiver, sync_channel};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use endora_foundation::application::ports::{
    DeliveryOutcome, DeliverySink, FetchResult, SlotView, SourceFetcher,
};
use endora_foundation::application::{
    Ceremony, FrameRow, OfferHello, PairingCode, PairingCrypto, PairingLoop, PairingNoticeStore,
    PairingTransport, PeerLogCode, PeerLogFrame, Reply, Route, RouteTable, SourceConfig, TickCaps,
    TickParams, TickReport, TickState, TransportError, decode_frame, encode_frame,
    frame_signing_bytes, parse_log_refusal,
};
use endora_foundation::domain::pairing::endpoint::{self, PeerEndpoint, TlsRequirement};
use endora_foundation::domain::pairing::{
    EffectClass, Mac, Message, PairingState, PeerId, PublicKey, Signature, parse,
};
use endora_foundation::domain::responsibility::Node as Slot;
use endora_foundation::infrastructure::{
    FsPairingNoticeStore, RingPairingCrypto, base64url_encode, pairing_wire, sha256_hex,
};
use endora_kernel::Clock as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

use pairing_http::{
    HttpPairingClient, HttpPairingServer, Inbound, InboundPath, Listener, Outbound, PinSlot,
};
use peer_log_support::{
    FIRST_S, Side, UNTIL_S, advance, bind_all, bind_own, bind_peer, declared, grant, grant_event,
    heartbeat_row, hold_both, is_grant_notice, label, none, source_row, token,
};

const W: &str = "node-watchdog";
const P: &str = "node-primary";

// ---------------------------------------------------------------- one machine on the wire

/// One machine: a `Side` (Core, clock, SQLite file, key directory) and, when listening, its
/// HTTPS server with the route table the loop thread keeps fresh.
struct Machine {
    side: Side,
    ring: Arc<RingPairingCrypto>,
    notices: FsPairingNoticeStore,
    routes: Arc<RwLock<RouteTable>>,
    pin: Arc<PinSlot>,
    rx: Option<Receiver<Inbound>>,
    server: Option<HttpPairingServer>,
    offer: Cell<Option<i64>>,
    /// Unreachable: the route table is empty, so every handshake aborts (a real TLS failure).
    down: Cell<bool>,
}

impl Deref for Machine {
    type Target = Side;
    fn deref(&self) -> &Side {
        &self.side
    }
}

impl Machine {
    fn new(name: &str) -> Self {
        let side = Side::new(&format!("tls-{name}"));
        let ring = Arc::new(side.crypto());
        let notices = side.notices();
        Self {
            side,
            ring,
            notices,
            routes: Arc::new(RwLock::new(RouteTable::default())),
            pin: Arc::new(PinSlot::new()),
            rx: None,
            server: None,
            offer: Cell::new(None),
            down: Cell::new(false),
        }
    }
    fn listen(&mut self) {
        let (tx, rx) = sync_channel(8);
        let clock = Arc::clone(&self.side.clock);
        let server = HttpPairingServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            Listener {
                crypto: Arc::clone(&self.ring),
                key_dir: self.side.keys.clone(),
                routes: Arc::clone(&self.routes),
                inbox: tx,
                pin: Some(Arc::clone(&self.pin)),
                pin_wait: Duration::from_millis(300),
                now_ms: Arc::new(move || clock.now().unix_millis()),
            },
        )
        .unwrap();
        self.server = Some(server);
        self.rx = Some(rx);
        self.refresh();
    }
    fn addr(&self) -> SocketAddr {
        self.server.as_ref().unwrap().local_addr()
    }
    fn endpoint(&self) -> PeerEndpoint {
        endpoint::parse(
            &format!("https://127.0.0.1:{}", self.addr().port()),
            TlsRequirement::Required,
        )
        .unwrap()
    }
    fn refresh(&self) {
        let table = if self.down.get() {
            RouteTable::default()
        } else {
            self.side
                .core
                .pairing_routes(&*self.ring, &self.notices, self.offer.get())
                .unwrap()
        };
        *self.routes.write().unwrap() = table;
    }
    fn set_down(&self, down: bool) {
        self.down.set(down);
        self.refresh();
    }
    fn cursor(&self, id: i64) -> (i64, i64) {
        self.side
            .core
            .store()
            .peer_log_cursor(id)
            .unwrap()
            .map_or((0, 0), |c| (c.through_seq, c.frames_in))
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        if let Some(s) = self.server.take() {
            s.stop();
        }
    }
}

/// The listening machine's loop thread, played on the test thread: each transport call runs on a
/// scoped worker while this thread answers the inbox with the machine's Core (D19). Every body
/// both ways is kept for the leak scan; `drop_grants` loses that many answers that carry a grant
/// notice after the issuer processed them (503 instead); `forge` rewrites a grant notice answer.
/// A frame rewriter the test installs on the route.
type Forger<'a> = Box<dyn Fn(&[u8]) -> Vec<u8> + 'a>;

struct Served<'a> {
    node: &'a Machine,
    client: HttpPairingClient,
    ceremony: RefCell<Option<Ceremony>>,
    state: RefCell<PairingLoop>,
    drop_grants: Cell<usize>,
    grant_replies: Cell<usize>,
    last_grant: RefCell<Vec<u8>>,
    forge: RefCell<Option<Forger<'a>>>,
    log_statuses: RefCell<Vec<u16>>,
    log_sizes: RefCell<Vec<usize>>,
    bodies: RefCell<Vec<Vec<u8>>>,
    errors: Cell<usize>,
}

impl<'a> Served<'a> {
    fn new(node: &'a Machine) -> Self {
        Self {
            node,
            client: HttpPairingClient::new().unwrap(),
            ceremony: RefCell::new(None),
            state: RefCell::new(PairingLoop::new()),
            drop_grants: Cell::new(0),
            grant_replies: Cell::new(0),
            last_grant: RefCell::new(Vec::new()),
            forge: RefCell::new(None),
            log_statuses: RefCell::new(Vec::new()),
            log_sizes: RefCell::new(Vec::new()),
            bodies: RefCell::new(Vec::new()),
            errors: Cell::new(0),
        }
    }
    /// `serve` restarted on the issuer: its loop memory is gone.
    fn restart(&self) {
        *self.state.borrow_mut() = PairingLoop::new();
    }
    fn serve(&self, inbound: Inbound) {
        let is_log = inbound.path == InboundPath::Log;
        let asked = inbound.body.len();
        self.bodies.borrow_mut().push(inbound.body.clone());
        let reply = inbound.reply.clone();
        let (tx, rx) = sync_channel(1);
        pairing_http::serve_one(
            &self.node.core,
            &*self.node.ring,
            &self.node.notices,
            self.ceremony.borrow_mut().as_mut(),
            &mut self.state.borrow_mut(),
            Inbound {
                reply: tx,
                ..inbound
            },
        );
        self.node.refresh();
        let mut out = rx.recv().unwrap_or(Outbound {
            status: 503,
            body: Vec::new(),
        });
        if out.status == 503 {
            self.errors.set(self.errors.get() + 1);
        }
        if is_grant_notice(&out.body) {
            self.grant_replies.set(self.grant_replies.get() + 1);
            *self.last_grant.borrow_mut() = out.body.clone();
            if let Some(f) = self.forge.borrow().as_ref() {
                out.body = f(&out.body);
            }
            if self.drop_grants.get() > 0 {
                self.drop_grants.set(self.drop_grants.get() - 1);
                out = Outbound {
                    status: 503,
                    body: Vec::new(),
                };
            }
        }
        if is_log {
            self.log_statuses.borrow_mut().push(out.status);
            self.log_sizes.borrow_mut().push(asked);
            self.log_sizes.borrow_mut().push(out.body.len());
        }
        self.bodies.borrow_mut().push(out.body.clone());
        let _ = reply.send(out);
    }
    fn pump<T: Send>(&self, work: impl FnOnce(&HttpPairingClient) -> T + Send) -> T {
        let rx = self.node.rx.as_ref().unwrap();
        let client = &self.client;
        std::thread::scope(|s| {
            let job = s.spawn(move || work(client));
            while !job.is_finished() {
                if let Ok(inbound) = rx.recv_timeout(Duration::from_millis(5)) {
                    self.serve(inbound);
                }
            }
            job.join().unwrap()
        })
    }
}

impl PairingTransport for Served<'_> {
    fn hello(&self, e: &PeerEndpoint) -> Result<OfferHello, TransportError> {
        self.pump(|c| c.hello(e))
    }
    fn send(&self, e: &PeerEndpoint, r: &Route, body: &[u8]) -> Result<Reply, TransportError> {
        self.pump(|c| c.send(e, r, body))
    }
    fn poll_pin(
        &self,
        e: &PeerEndpoint,
        issuer: &PublicKey,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.pump(|c| c.poll_pin(e, issuer))
    }
    fn fetch_notice(
        &self,
        e: &PeerEndpoint,
        peer: &PeerId,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.pump(|c| c.fetch_notice(e, peer))
    }
    fn send_log(&self, e: &PeerEndpoint, r: &Route, body: &[u8]) -> Result<Reply, TransportError> {
        self.pump(|c| c.send_log(e, r, body))
    }
}

// ---------------------------------------------------------------- ceremony and links

/// The full ceremony of 8c 4.3 over real TLS: (issuer id, joiner id), both `key_pinned`.
fn ceremony(a: &Machine, b: &Machine, served: &Served<'_>) -> (i64, i64) {
    let issuer = a
        .core
        .pair_start(&a.proof(), &*a.ring, 600, Some(label("watch-box")))
        .unwrap();
    let a_id = issuer.pairing_id();
    let code = PairingCode::parse(&issuer.code().render()).unwrap();
    *served.ceremony.borrow_mut() = Some(Ceremony::Issuer(issuer));
    a.offer.set(Some(a_id));
    a.refresh();
    let ep = a.endpoint();
    let hello = served.hello(&ep).unwrap();
    let (joiner, request) = b
        .core
        .join_begin(&b.proof(), &*b.ring, &ep, code, &hello, label("node-b"))
        .unwrap();
    let b_id = joiner.pairing_id();
    let mut joiner = Ceremony::Joiner(joiner);
    let route = Route::Offer {
        issuer: hello.issuer_pub.clone(),
    };
    let reply = served.send(&ep, &route, &request).unwrap();
    assert_eq!(reply.status, 200);
    let verified = b
        .core
        .process_pairing_message(&*b.ring, Some(&mut joiner), b_id, &none(), &reply.body)
        .unwrap();
    assert_eq!(verified.decision.code(), "JOIN_ACCEPT_VERIFIED");
    {
        let mut held = served.ceremony.borrow_mut();
        let Some(Ceremony::Issuer(c)) = held.as_mut() else {
            panic!("the issuer's ceremony")
        };
        let done = a.core.pair_confirm(&a.proof(), &*a.ring, c, true).unwrap();
        a.pin.set(done.reply.unwrap());
    }
    a.refresh();
    let pin = served
        .poll_pin(&ep, &hello.issuer_pub)
        .unwrap()
        .expect("pin_confirm");
    let pinned = b
        .core
        .process_pairing_message(&*b.ring, Some(&mut joiner), b_id, &none(), &pin)
        .unwrap();
    assert_eq!(pinned.decision.code(), "KEY_PINNED");
    *served.ceremony.borrow_mut() = None;
    a.offer.set(None);
    a.refresh();
    (a_id, b_id)
}

/// One joiner tick over the wire (the declared classes of a `serve` joiner): the lines.
fn tick(b: &Machine, served: &Served<'_>, lp: &mut PairingLoop) -> Vec<String> {
    b.core
        .pairing_tick(&*b.ring, served, &b.notices, lp, &declared())
        .unwrap()
        .into_iter()
        .map(|l| l.to_string())
        .collect()
}

/// A ceremony, the first heartbeat (both `active`) and the four slots bound.
fn linked(a: &Machine, b: &Machine, served: &Served<'_>, lp: &mut PairingLoop) -> (i64, i64) {
    let (a_id, b_id) = ceremony(a, b, served);
    tick(b, served, lp);
    assert_eq!(a.state(a_id), PairingState::Active);
    assert_eq!(b.state(b_id), PairingState::Active);
    bind_all(a, b, a_id, b_id);
    a.refresh();
    (a_id, b_id)
}

/// Linked, holding `ids` on both machines, each granted to the joiner and delivered over TLS.
fn granted(
    a: &Machine,
    b: &Machine,
    served: &Served<'_>,
    lp: &mut PairingLoop,
    ids: &[&str],
) -> (i64, i64) {
    let (a_id, b_id) = linked(a, b, served, lp);
    for id in ids {
        hold_both(a, b, id);
        grant(a, b.own_id(b_id), id);
    }
    for _ in 0..=ids.len() {
        tick(b, served, lp);
        step(a, b, 1_000);
    }
    assert_eq!(b.received_grants(), i64::try_from(ids.len()).unwrap());
    (a_id, b_id)
}

/// The joiner's pinned route to the issuer.
fn route_to(b: &Machine, b_id: i64) -> Route {
    let peer = b.pairing(b_id).peer.unwrap();
    Route::Pinned {
        peer: peer.peer_id,
        key: peer.peer_pub,
    }
}

/// Moves both clocks on by `ms`.
fn step(a: &Side, b: &Side, ms: i64) {
    advance(&[a, b], ms);
}

fn code_of(body: &[u8]) -> PeerLogCode {
    parse_log_refusal(body).map_or(PeerLogCode::Applied, |(c, _)| c)
}

fn applied(lines: &[String]) -> usize {
    lines
        .iter()
        .filter(|l| l.contains("PEER_LOG_APPLIED (200)"))
        .count()
}

/// Inserts one row with a dedupe key (an action of `node` on `id` at slot 0).
fn keyed_row(s: &Side, node: &str, id: &str, key: &str) {
    let now = s.now_ms();
    s.raw()
        .execute(
            "INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, dedupe_key, at_ms) VALUES (?1, ?2, ?3, ?4, 'effect_confirmed', ?5, ?6)",
            rusqlite::params![node, id, format!("{id}@{FIRST_S}"), FIRST_S * 1000, key, now],
        )
        .unwrap();
}

/// True when every row of `node` here has a time at or after the one before it.
fn time_ordered(s: &Side, node: &str) -> bool {
    let c = s.raw();
    let mut st = c
        .prepare("SELECT at_ms FROM responsibility_log WHERE node = ?1 ORDER BY seq")
        .unwrap();
    let at: Vec<i64> = st
        .query_map([node], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    at.windows(2).all(|w| w[0] <= w[1])
}

// ---------------------------------------------------------------- a frame from the joiner

/// A frame from the joiner `b` to the issuer `a`, signed with the joiner's pairing key and sent
/// over the joiner's pinned TLS route.
struct Forge<'a> {
    a: &'a Machine,
    b: &'a Machine,
    a_id: i64,
    b_id: i64,
    counter: i64,
}

impl Forge<'_> {
    fn frame(&mut self, rows: Vec<FrameRow>) -> PeerLogFrame {
        self.counter += 1;
        let (cursor, _) = self.a.cursor(self.a_id);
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
            origin_node: Slot::Watchdog,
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
    fn send(&self, served: &Served<'_>, body: &[u8]) -> (u16, Vec<u8>) {
        match served.send_log(&self.a.endpoint(), &route_to(self.b, self.b_id), body) {
            Ok(r) => (r.status, r.body),
            Err(e) => panic!("transport: {e:?}"),
        }
    }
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

// ---------------------------------------------------------------- hostile raw requests

#[derive(Debug)]
struct AnyKey {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AnyKey {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature_with_raw_key(
            m,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Any bytes on a TLS 1.3 raw-key connection to `sni`: the status and the body.
fn raw_request(addr: SocketAddr, sni: &str, request: &[u8]) -> Option<(u16, Vec<u8>)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyKey { provider }))
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).ok()?;
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let name = ServerName::try_from(sni.to_owned()).ok()?;
    let conn = ClientConnection::new(Arc::new(config), name).ok()?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).ok()?;
    }
    s.write_all(request).ok()?;
    s.flush().ok()?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text.get(9..12)?.parse().ok()?;
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.as_bytes().to_vec())?;
    Some((status, body))
}

fn post(path: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!("POST {path} HTTP/1.1\r\nHost: peer\r\n{headers}\r\n").into_bytes();
    r.extend_from_slice(body);
    r
}

// ---------------------------------------------------------------- runtime stubs (X04)

/// A sink that counts every delivery request it is asked for (the owner's re-executions).
#[derive(Default)]
struct Taken {
    seen: std::sync::Mutex<Vec<String>>,
}
impl Taken {
    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
    fn occurrences(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}
impl DeliverySink for Taken {
    fn deliver(&self, d: &endora_foundation::application::ports::Delivery) -> DeliveryOutcome {
        self.seen.lock().unwrap().push(d.occurrence.clone());
        DeliveryOutcome::Delivered
    }
}
/// A source that always answers one fresh event, so an owner that steps has something to deliver.
struct Feed(i64);
impl SourceFetcher for Feed {
    fn fetch(&self, _: &str) -> FetchResult {
        use endora_foundation::domain::responsibility::Raw;
        FetchResult::Document(Raw::map(vec![
            ("schema", Raw::text("feed-v1")),
            ("generated_at", Raw::Int(self.0)),
            (
                "events",
                Raw::List(vec![Raw::map(vec![
                    ("event_id", Raw::text("e1")),
                    ("title", Raw::text("Opening")),
                    ("venue", Raw::text("Main Hall")),
                    ("city", Raw::text("New York")),
                    ("start_epoch", Raw::Int(self.0 + 3600)),
                    ("status", Raw::text("scheduled")),
                ])]),
            ),
        ]))
    }
}
struct Bound(Slot);
impl SlotView for Bound {
    fn bound_slot(&self) -> Option<Slot> {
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

fn catching_up(side: &Side, slot: Slot, state: &mut TickState, sink: &Taken) -> bool {
    let fresh = Feed(side.now_ms() / 1000);
    match side
        .core
        .tick_responsibilities(&params(), state, &fresh, sink, &Bound(slot))
        .unwrap()
    {
        TickReport::Ran(run) => run.skipped.iter().any(|(_, w)| *w == "catch_up"),
        TickReport::Unbound => panic!("bound"),
    }
}

// ================================================================ X01

#[test]
fn x01_a_grant_from_another_process_is_delivered_once_over_tls13_and_fenced_is_refused() {
    let mut a = Machine::new("x01-a");
    let b = Machine::new("x01-b");
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = linked(&a, &b, &served, &mut lp);
    let peer = b.own_id(b_id);
    hold_both(&a, &b, "match-alerts");
    hold_both(&a, &b, "venue-feed");
    // The `pair grant` process: its own Core on its own connection while serve runs.
    let cli = a.process();
    let got = cli
        .pair_grant(
            &cli.authenticate_owner(&token()).unwrap(),
            &*a.ring,
            peer,
            grant_event(
                peer,
                "match-alerts",
                &[EffectClass::IdempotentInformational],
                UNTIL_S,
            ),
        )
        .unwrap();
    drop(cli);
    assert_eq!(a.core.store().issued_grants(a_id).unwrap().len(), 1);
    // serve restarts before delivery; nothing is offered before the joiner's ack is learned.
    // (A restarted process's counter series starts again at the clock; a real restart takes
    // longer than the counters it sent in one millisecond.)
    served.restart();
    step(&a, &b, 1_000);
    assert_eq!(served.grant_replies.get(), 0, "offered_before_ack 0");
    let lines = tick(&b, &served, &mut lp);
    assert!(
        lines.iter().any(|l| l.contains("GRANT_RECORDED")),
        "{lines:?}"
    );
    assert_eq!(b.received_grants(), 1);
    assert_eq!(served.grant_replies.get(), 1, "one delivery");
    assert_eq!(
        *served.last_grant.borrow(),
        got.notice,
        "the bytes serve signed equal the bytes the grant process signed"
    );
    // Redelivery is a replay with 0 writes.
    let before = b.dump();
    let again = b
        .core
        .process_pairing_message(&*b.ring, None, b_id, &declared(), &got.notice)
        .unwrap();
    assert_eq!(again.decision.code(), "REPLAY_REFUSED");
    assert_eq!(b.dump(), before);
    // A second restart offers nothing more.
    served.restart();
    for _ in 0..3 {
        step(&a, &b, 31_000);
        tick(&b, &served, &mut lp);
    }
    assert_eq!(
        served.grant_replies.get(),
        1,
        "offered_after_second_restart 0"
    );
    // Two grant processes in the same millisecond: seq rises.
    let p1 = a.process();
    let p2 = a.process();
    let s1 = p1
        .pair_grant(
            &p1.authenticate_owner(&token()).unwrap(),
            &*a.ring,
            peer,
            grant_event(peer, "venue-feed", &[EffectClass::ReadOnly], UNTIL_S),
        )
        .unwrap()
        .seq;
    let s2 = p2
        .pair_grant(
            &p2.authenticate_owner(&token()).unwrap(),
            &*a.ring,
            peer,
            grant_event(
                peer,
                "venue-feed",
                &[EffectClass::IdempotentInformational],
                UNTIL_S,
            ),
        )
        .unwrap()
        .seq;
    assert!(s2 > s1 && s1 > got.seq, "{} {s1} {s2}", got.seq);
    // Fenced is refused locally with 0 writes.
    let before = a.dump();
    let fenced = a.core.pair_grant(
        &a.proof(),
        &*a.ring,
        peer,
        grant_event(
            peer,
            "venue-feed",
            &[EffectClass::FencedConsequential],
            UNTIL_S,
        ),
    );
    assert!(fenced.is_err());
    assert_eq!(a.dump(), before, "fenced_local 0 writes");
    // A forged fenced notice offered over the real TLS channel: refused by the joiner.
    let key_dir = a.ring.clone();
    let a_own = a.own_id(a_id);
    *served.forge.borrow_mut() = Some(Box::new(move |real: &[u8]| {
        let Ok(Message::GrantNotice {
            grant_id,
            node_id,
            responsibility_id,
            not_after,
            seq,
            ..
        }) = parse(&pairing_wire::decode(real).unwrap())
        else {
            panic!("a grant notice")
        };
        let mut m = Message::GrantNotice {
            grant_id,
            node_id,
            responsibility_id,
            effect_classes: vec![EffectClass::FencedConsequential],
            not_after,
            seq,
            owner_proof_ref: Mac::from_hex(&"0".repeat(64)).unwrap(),
            sig: Signature::from_wire(&"A".repeat(86)).unwrap(),
        };
        let digest = sha256_hex(&pairing_wire::grant_ref_bytes(&m));
        if let Message::GrantNotice {
            owner_proof_ref, ..
        } = &mut m
        {
            *owner_proof_ref = Mac::from_hex(&digest).unwrap();
        }
        let sig = key_dir
            .sign(&a_own, &pairing_wire::signing_bytes(&m))
            .unwrap();
        if let Message::GrantNotice { sig: s, .. } = &mut m {
            *s = sig;
        }
        pairing_wire::encode(&m)
    }));
    let received = b.received_grants();
    let mut seen = Vec::new();
    for _ in 0..3 {
        step(&a, &b, 31_000);
        seen.extend(tick(&b, &served, &mut lp));
    }
    assert!(
        seen.iter()
            .any(|l| l.contains("GRANT_CLASS_NOT_SUPPORTED_V1")),
        "fenced_forged_notice over TLS: {seen:?}"
    );
    assert_eq!(b.received_grants(), received, "0 writes");
    *served.forge.borrow_mut() = None;
    // Revoked before delivery: never offered.
    let offers = served.grant_replies.get();
    let done = a.core.pair_revoke(&a.proof(), &*a.ring, peer).unwrap();
    a.notices.put(&a_own, &done.notice.unwrap()).unwrap();
    a.refresh();
    for _ in 0..3 {
        step(&a, &b, 31_000);
        tick(&b, &served, &mut lp);
    }
    assert_eq!(
        served.grant_replies.get(),
        offers,
        "revoked_before_delivery 0 offers"
    );
    assert_eq!(b.state(b_id), PairingState::Revoked);
    assert_eq!(b.received_grants(), 0);
    assert_eq!(served.errors.get(), 0, "0 server errors");
}

// ================================================================ X02, X03, X09, X10

/// A bank: `n` granted responsibilities, `to_owner` rows written by the joiner (the watchdog)
/// and `to_watchdog` rows written by the issuer (the owner), replicated over TLS.
fn bank(name: &str, n: usize, to_owner: usize, to_watchdog: usize) {
    let mut a = Machine::new(&format!("{name}-a"));
    let b = Machine::new(&format!("{name}-b"));
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let ids: Vec<String> = (0..n).map(|k| format!("{name}-duty-{k}")).collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let (a_id, _) = granted(&a, &b, &served, &mut lp, &refs);
    for k in 0..to_owner.max(to_watchdog) {
        if k < to_owner {
            source_row(&b, W, refs[k % n], i64::try_from(k / n).unwrap(), 40);
        }
        if k < to_watchdog {
            source_row(&a, P, refs[k % n], i64::try_from(k / n).unwrap(), 40);
        }
        step(&a, &b, 1_000);
    }
    for _ in 0..4 {
        tick(&b, &served, &mut lp);
        step(&a, &b, 1_000);
    }
    // 0 losses, 0 duplicates, the replica is the origin's log, time ordered, one author a label.
    assert_eq!(a.rows_of(W), i64::try_from(to_owner).unwrap());
    assert_eq!(b.rows_of(P), i64::try_from(to_watchdog).unwrap());
    assert_eq!(
        a.log_of(W),
        b.log_of(W),
        "the owner's copy of the watchdog's rows"
    );
    assert_eq!(
        b.log_of(P),
        a.log_of(P),
        "the watchdog's copy of the owner's rows"
    );
    for s in [&a.side, &b.side] {
        assert!(time_ordered(s, W) && time_ordered(s, P));
    }
    // One delivery: more ticks add nothing.
    let (through, frames) = a.cursor(a_id);
    for _ in 0..3 {
        tick(&b, &served, &mut lp);
        step(&a, &b, 1_000);
    }
    assert_eq!(a.rows_of(W), i64::try_from(to_owner).unwrap());
    assert_eq!(b.rows_of(P), i64::try_from(to_watchdog).unwrap());
    assert_eq!(a.cursor(a_id).0, through);
    assert!(a.cursor(a_id).1 >= frames);
    assert!(served.log_statuses.borrow().iter().all(|s| *s == 200));
    // X10: no secret in any row, frame, notice, cursor or line. The needles: the owner token,
    // every key file under both key directories (base64url and hex), each in windows of 24.
    let mut needles = vec![token()];
    for s in [&a.side, &b.side] {
        for entry in std::fs::read_dir(&s.keys).unwrap() {
            let path = entry.unwrap().path();
            if !path.is_file() {
                continue;
            }
            let all = std::fs::read(path).unwrap();
            let bytes = &all[..all.len().min(48)];
            for text in [
                base64url_encode(bytes),
                bytes.iter().map(|b| format!("{b:02x}")).collect(),
            ] {
                let chars: Vec<char> = text.chars().collect();
                for w in chars.chunks(24).filter(|w| w.len() == 24) {
                    needles.push(w.iter().collect());
                }
            }
        }
    }
    let mut haystacks: Vec<String> = served
        .bodies
        .borrow()
        .iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect();
    haystacks.push(a.dump());
    haystacks.push(b.dump());
    let hits = |hay: &[String]| {
        needles
            .iter()
            .filter(|n| hay.iter().any(|h| h.contains(n.as_str())))
            .count()
    };
    assert!(needles.len() > 10, "{} needles", needles.len());
    assert!(haystacks.len() > 10, "{} haystacks", haystacks.len());
    assert_eq!(hits(&haystacks), 0, "0 hits");
    let mut planted = haystacks.clone();
    planted.push(format!("x{}x", token()));
    assert_eq!(hits(&planted), 1, "the planted control is found");
}

#[test]
fn x02_x09_x10_the_venue_bank_replicates_once_both_ways_with_no_secret_on_the_wire() {
    bank("venue", 5, 45, 39);
}

#[test]
fn x03_the_certificate_bank_replicates_once_and_the_runtime_names_no_domain() {
    bank("cert", 3, 27, 21);
    let runtime =
        include_str!("../../../domains/foundation/src/application/responsibility_runtime.rs");
    let codec = include_str!("../../../domains/foundation/src/application/peer_log.rs");
    for word in ["venue", "certificate", "match_alert"] {
        assert!(!runtime.contains(word) && !codec.contains(word), "{word}");
    }
}

// ================================================================ X04

#[test]
fn x04_a_restarted_owner_holds_the_takeover_rows_after_one_catch_up_tick() {
    let mut a = Machine::new("x04-a");
    let b = Machine::new("x04-b");
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, _) = granted(&a, &b, &served, &mut lp, &["match-alerts"]);
    heartbeat_row(&a, P);
    // Steady state (B1): the watchdog's normal exchange lands AFTER the owner's last own row.
    step(&a, &b, 1_000);
    let before = a.cursor(a_id).1;
    tick(&b, &served, &mut lp);
    assert!(a.cursor(a_id).1 > before, "the normal exchange was applied");
    let marks = a.core.store().catch_up_marks(Slot::Primary).unwrap();
    assert!(marks.last_frame_ms > marks.last_own_ms, "{marks:?}");
    // The owner goes down: every exchange fails at the handshake while the watchdog takes over.
    a.set_down(true);
    let mut failed = 0;
    for k in 0..13 {
        step(&a, &b, 300_000);
        if k == 6 {
            keyed_row(&b, W, "match-alerts", "match-alerts@1");
        }
        let lines = tick(&b, &served, &mut lp);
        failed += usize::from(applied(&lines) == 0);
    }
    assert_eq!(failed, 13, "13 failed exchanges while down");
    // The outage lasts past two due slots of the responsibility.
    step(&a, &b, 2 * 3_600_000);
    // The owner restarts: fresh tick state, its own last row hours old; the gate is closed.
    a.set_down(false);
    let owner_sink = Taken::default();
    let mut st = TickState::fresh();
    assert!(
        catching_up(&a, Slot::Primary, &mut st, &owner_sink),
        "1 catch-up tick"
    );
    assert!(
        catching_up(&a, Slot::Primary, &mut st, &owner_sink),
        "still closed"
    );
    assert_eq!(a.rows_of(W), 0);
    assert_eq!(owner_sink.count(), 0, "a closed gate re-executes nothing");
    let lines = tick(&b, &served, &mut lp);
    assert_eq!(applied(&lines), 1, "{lines:?}");
    assert_eq!(a.rows_of(W), 1, "the owner holds the takeover row");
    assert!(a.cursor(a_id).0 > 0);
    assert!(
        !catching_up(&a, Slot::Primary, &mut st, &owner_sink),
        "the gate opened"
    );
    // The occurrence the watchdog took over is never delivered again by the owner (0 duplicate
    // re-executions); the owner's own later slot, which nobody took over, is its to deliver.
    let taken_over = format!("match-alerts@{FIRST_S}");
    let seen = owner_sink.occurrences();
    assert_eq!(
        seen.iter().filter(|o| **o == taken_over).count(),
        0,
        "0 owner re-executions of the taken-over occurrence: {seen:?}"
    );
}

// ================================================================ X05

#[test]
fn x05_a_partition_gives_at_most_the_duplicate_bound_and_reconverges() {
    let mut a = Machine::new("x05-a");
    let b = Machine::new("x05-b");
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    granted(&a, &b, &served, &mut lp, &["match-alerts"]);
    a.set_down(true);
    // Both machines act on the same key while they cannot see each other.
    keyed_row(&a, P, "match-alerts", "match-alerts@1");
    step(&a, &b, 1_000);
    keyed_row(&b, W, "match-alerts", "match-alerts@1");
    let mut failed = 0;
    for _ in 0..15 {
        step(&a, &b, 60_000);
        failed += usize::from(applied(&tick(&b, &served, &mut lp)) == 0);
    }
    assert_eq!(failed, 15);
    a.set_down(false);
    for _ in 0..3 {
        step(&a, &b, 1_000);
        tick(&b, &served, &mut lp);
    }
    // Reconverged: each holds both rows; one duplicate on the key, within the bound of 1.
    for s in [&a.side, &b.side] {
        let dup = s.count(
            "SELECT COUNT(*) - 1 FROM responsibility_log WHERE dedupe_key = 'match-alerts@1'",
        );
        assert_eq!(dup, 1, "1 duplicate, bound 1: no exactly-once claim");
    }
    assert_eq!(a.log_of(W), b.log_of(W));
    assert_eq!(a.log_of(P), b.log_of(P));
}

// ================================================================ X06, X07

/// The last frame the joiner sent that the issuer applied, kept for a replay after revoke.
fn last_applied_frame(served: &Served<'_>) -> Vec<u8> {
    served
        .bodies
        .borrow()
        .iter()
        .rev()
        .find(|b| {
            decode_frame(b).is_ok_and(|f| f.origin_node == Slot::Watchdog && !f.rows.is_empty())
        })
        .cloned()
        .expect("a captured frame")
}

fn assert_revoked_clean(s: &Side, id: i64) {
    assert_eq!(s.state(id), PairingState::Revoked);
    assert_eq!(
        s.count("SELECT COUNT(*) FROM pairing_grants"),
        0,
        "grants 0"
    );
    assert_eq!(
        s.count(
            "SELECT COUNT(*) FROM node_slots WHERE pairing_id IS NOT NULL AND unbound_ms IS NULL"
        ),
        0,
        "slots 0"
    );
}

#[test]
fn x06_an_online_revoke_stops_replication_and_a_captured_frame_writes_nothing() {
    let mut a = Machine::new("x06-a");
    let b = Machine::new("x06-b");
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = granted(&a, &b, &served, &mut lp, &["match-alerts"]);
    source_row(&b, W, "match-alerts", 0, 10);
    tick(&b, &served, &mut lp);
    assert_eq!(a.rows_of(W), 1);
    let captured = last_applied_frame(&served);
    let a_own = a.own_id(a_id);
    let done = a
        .core
        .pair_revoke(&a.proof(), &*a.ring, b.own_id(b_id))
        .unwrap();
    a.notices.put(&a_own, &done.notice.unwrap()).unwrap();
    a.refresh();
    tick(&b, &served, &mut lp);
    assert_revoked_clean(&a, a_id);
    assert_revoked_clean(&b, b_id);
    // 8 ticks after: 0 replicated rows.
    source_row(&b, W, "match-alerts", 1, 10);
    for _ in 0..8 {
        step(&a, &b, 60_000);
        tick(&b, &served, &mut lp);
    }
    assert_eq!(a.rows_of(W), 1, "0 replicated rows after the revoke");
    // The captured frame is refused with 0 writes, by the Core and on the wire.
    let before = a.dump();
    let out = a
        .core
        .peer_log_inbound(
            &*a.ring,
            &mut served.state.borrow_mut(),
            endora_foundation::application::InboundRoute::Pairing(a_id),
            &captured,
        )
        .unwrap();
    assert_eq!(
        (out.status(), code_of(out.body())),
        (403, PeerLogCode::PairingNotLive)
    );
    let wire = served.send_log(&a.endpoint(), &route_to(&b, b_id), &captured);
    assert!(
        wire.map_or(true, |r| r.status != 200),
        "never applied on the wire"
    );
    assert_eq!(a.dump(), before, "0 writes");
    // The frozen cursor: the schema refuses an update.
    assert!(
        a.raw()
            .execute(
                "UPDATE peer_log_cursors SET through_seq = through_seq + 1, updated_ms = updated_ms + 1",
                [],
            )
            .is_err()
    );
}

#[test]
fn x07_an_offline_revoke_is_pushed_on_reconnect_and_a_captured_frame_writes_nothing() {
    let mut a = Machine::new("x07-a");
    let b = Machine::new("x07-b");
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = granted(&a, &b, &served, &mut lp, &["match-alerts"]);
    source_row(&b, W, "match-alerts", 0, 10);
    tick(&b, &served, &mut lp);
    let captured = last_applied_frame(&served);
    // The issuer is unreachable when the joiner's owner revokes.
    a.set_down(true);
    let b_own = b.own_id(b_id);
    let done = b
        .core
        .pair_revoke(&b.proof(), &*b.ring, a.own_id(a_id))
        .unwrap();
    b.notices.put(&b_own, &done.notice.unwrap()).unwrap();
    assert_revoked_clean(&b, b_id);
    for _ in 0..4 {
        step(&a, &b, 60_000);
        tick(&b, &served, &mut lp);
    }
    assert_eq!(
        a.state(a_id),
        PairingState::Active,
        "active while unreachable"
    );
    a.set_down(false);
    step(&a, &b, 60_000);
    let lines = tick(&b, &served, &mut lp);
    assert_revoked_clean(&a, a_id);
    assert!(
        a.pairing(a_id).revoked.is_some(),
        "revoked by the peer's notice: {lines:?}"
    );
    let before = a.dump();
    let out = a
        .core
        .peer_log_inbound(
            &*a.ring,
            &mut served.state.borrow_mut(),
            endora_foundation::application::InboundRoute::Pairing(a_id),
            &captured,
        )
        .unwrap();
    assert_eq!(code_of(out.body()), PeerLogCode::PairingNotLive);
    assert_eq!(a.dump(), before);
}

// ================================================================ X08

#[test]
fn x08_every_adversarial_frame_over_tls_is_refused_with_zero_writes() {
    let mut a = Machine::new("x08-a");
    let b = Machine::new("x08-b");
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = granted(&a, &b, &served, &mut lp, &["match-alerts"]);
    let peer = b.own_id(b_id);
    hold_both(&a, &b, "venue-feed");
    hold_both(&a, &b, "read-only-feed");
    hold_both(&a, &b, "retired-feed");
    a.core
        .pair_grant(
            &a.proof(),
            &*a.ring,
            peer,
            grant_event(peer, "read-only-feed", &[EffectClass::ReadOnly], UNTIL_S),
        )
        .unwrap();
    grant(&a, peer, "retired-feed");
    let rid =
        endora_foundation::domain::responsibility::ResponsibilityId::from_text("retired-feed")
            .unwrap();
    a.core.revoke_responsibility(&a.proof(), &rid).unwrap();
    let now = a.now_ms();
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
    let mut seen = std::collections::BTreeSet::new();
    let mut refuse = |want: PeerLogCode, status: u16, body: Vec<u8>, f: &Forge<'_>| {
        let before = a.dump();
        let (got_status, got_body) = f.send(&served, &body);
        assert_eq!((got_status, code_of(&got_body)), (status, want));
        assert_eq!(a.dump(), before, "{want:?}: 0 writes");
        seen.insert(want.code());
    };
    // The valid control first, then its replay.
    let ok = f.frame(vec![row(10, Some("match-alerts"), now), row(11, None, now)]);
    let ok = f.sign(ok);
    assert_eq!(f.send(&served, &ok).0, 200, "valid control applied");
    refuse(PeerLogCode::ReplayRefused, 403, ok, &f);
    refuse(PeerLogCode::SchemaRefused, 400, b"{}".to_vec(), &f);
    let many: Vec<FrameRow> = (20..149).map(|s| row(s, None, now)).collect();
    let fr = f.frame(many);
    refuse(PeerLogCode::BatchTooLarge, 400, f.sign(fr), &f);
    let mut fr = f.frame(vec![row(20, None, now)]);
    fr.from_id = PeerId([7; 16]);
    refuse(PeerLogCode::UnpinnedPeer, 403, f.sign(fr), &f);
    let mut fr = f.frame(vec![row(20, None, now)]);
    fr.to_id = PeerId([7; 16]);
    refuse(PeerLogCode::Misdirected, 403, f.sign(fr), &f);
    let fr = f.frame(vec![row(20, None, now)]);
    let mut bad = decode_frame(&f.sign(fr)).unwrap();
    bad.rows[0].at += 1;
    refuse(PeerLogCode::BadSignature, 403, encode_frame(&bad), &f);
    let mut fr = f.frame(vec![row(20, None, now)]);
    fr.origin_node = Slot::Primary;
    refuse(PeerLogCode::WrongSlot, 403, f.sign(fr), &f);
    let mut fr = f.frame(vec![row(30, None, now)]);
    fr.after = 25;
    refuse(PeerLogCode::Gap, 409, f.sign(fr), &f);
    let fr = f.frame(vec![row(20, Some("venue-feed"), now)]);
    refuse(PeerLogCode::Ungranted, 403, f.sign(fr), &f);
    let fr = f.frame(vec![row(20, Some("read-only-feed"), now)]);
    refuse(PeerLogCode::ClassNotGranted, 403, f.sign(fr), &f);
    let fr = f.frame(vec![row(20, Some("retired-feed"), now)]);
    refuse(PeerLogCode::NotAccepted, 403, f.sign(fr), &f);
    let mut fr = f.frame(vec![row(20, Some("match-alerts"), now)]);
    fr.defs.insert(
        "match-alerts".to_owned(),
        format!("sha256:{}", "0".repeat(64)),
    );
    refuse(PeerLogCode::DefinitionMismatch, 403, f.sign(fr), &f);
    let fr = f.frame(vec![row(20, None, now - 1)]);
    refuse(PeerLogCode::TimeBackwards, 403, f.sign(fr), &f);
    let mut r = row(20, Some("match-alerts"), now);
    r.reason = Some("confirmed".to_owned());
    let fr = f.frame(vec![r]);
    refuse(PeerLogCode::StoreRefused, 409, f.sign(fr), &f);
    step(&a, &b, (UNTIL_S * 1000) - a.now_ms() + 1_000);
    let later = a.now_ms();
    let fr = f.frame(vec![row(20, Some("match-alerts"), later)]);
    refuse(PeerLogCode::GrantExpired, 403, f.sign(fr), &f);
    // Oversized: the adapter answers 413 before the loop sees a byte.
    let addr = a.addr();
    let name = pairing_http::pairing_name(&a.own_id(a_id));
    let json = "Content-Type: application/json\r\n";
    let log_before = a.count("SELECT COUNT(*) FROM responsibility_log");
    let big = served.pump(|_| {
        raw_request(
            addr,
            &name,
            &post(
                "/v1/pairing/log",
                &format!("{json}Content-Length: 65537\r\n"),
                &[],
            ),
        )
    });
    assert_eq!(big.map(|(s, _)| s), Some(413), "oversized_body");
    seen.insert(PeerLogCode::TooLarge.code());
    // The ceremony route has no log path.
    *served.ceremony.borrow_mut() = None;
    let issuer = a
        .core
        .pair_start(&a.proof(), &*a.ring, 600, Some(label("second")))
        .unwrap();
    a.offer.set(Some(issuer.pairing_id()));
    a.refresh();
    let offer = served.pump(|_| {
        raw_request(
            addr,
            pairing_http::OFFER_NAME,
            &post(
                "/v1/pairing/log",
                &format!("{json}Content-Length: 2\r\n"),
                b"{}",
            ),
        )
    });
    assert_eq!(
        offer.map(|(s, _)| s),
        Some(404),
        "ceremony_channel_status 404"
    );
    assert_eq!(
        a.count("SELECT COUNT(*) FROM responsibility_log"),
        log_before
    );
    // 16 of the 17 refusal codes (not-live is X06 and X07).
    assert_eq!(seen.len(), 16, "{seen:?}");
    assert_eq!(served.errors.get(), 0);
}

// ================================================================ X13

#[test]
fn x13_grants_go_head_of_line_with_a_cooldown_and_a_mismatched_ref_is_never_offered() {
    let mut a = Machine::new("x13-a");
    let b = Machine::new("x13-b");
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = linked(&a, &b, &served, &mut lp);
    let peer = b.own_id(b_id);
    for id in ["g-one", "g-two", "g-three"] {
        hold_both(&a, &b, id);
    }
    // One grant, one lost response: no retry in the same millisecond, delivered after cooldown.
    grant(&a, peer, "g-one");
    served.drop_grants.set(1);
    tick(&b, &served, &mut lp);
    assert_eq!((served.grant_replies.get(), b.received_grants()), (1, 0));
    tick(&b, &served, &mut lp);
    assert_eq!(
        served.grant_replies.get(),
        1,
        "no retry in the same millisecond"
    );
    step(&a, &b, 30_000);
    tick(&b, &served, &mut lp);
    assert_eq!((served.grant_replies.get(), b.received_grants()), (2, 1));
    // Two grants, the first answer lost: the second never passes it; a restart delivers both.
    grant(&a, peer, "g-two");
    grant(&a, peer, "g-three");
    let g2_seq = a.core.store().max_issued_seq(a_id).unwrap() - 1;
    served.drop_grants.set(1);
    step(&a, &b, 1_000);
    tick(&b, &served, &mut lp);
    tick(&b, &served, &mut lp);
    assert_eq!(b.received_grants(), 1, "0 received before the restart");
    served.restart();
    for _ in 0..3 {
        step(&a, &b, 1_000);
        tick(&b, &served, &mut lp);
    }
    assert_eq!(b.received_grants(), 3, "both arrive in seq order");
    assert!(b.pairing(b_id).last_seq > g2_seq);
    // A stored grant with a wrong ref: never signed or offered; serve keeps answering.
    hold_both(&a, &b, "g-four");
    let bad = {
        let c = a.raw();
        let seq = a.core.store().max_issued_seq(a_id).unwrap() + 1;
        c.execute(
            "INSERT INTO pairing_grants (pairing_id, direction, grant_id, responsibility_id, effect_class, not_after_ms, seq, owner_proof_ref, created_ms) VALUES (?1, 'issued', ?2, 'g-four', 'idempotent_informational', ?3, ?4, ?5, ?6)",
            rusqlite::params![
                a_id,
                "A".repeat(22),
                UNTIL_S * 1000,
                seq,
                "0".repeat(64),
                a.now_ms()
            ],
        )
        .unwrap();
        seq
    };
    let offers = served.grant_replies.get();
    // A tick line is printed only when its text changed, so the issuer's applied answers are
    // counted at the route.
    let answered = || {
        served
            .log_statuses
            .borrow()
            .iter()
            .filter(|s| **s == 200)
            .count()
    };
    for _ in 0..3 {
        step(&a, &b, 31_000);
        let before = answered();
        let lines = tick(&b, &served, &mut lp);
        assert!(answered() > before, "serve keeps answering: {lines:?}");
    }
    assert_eq!(served.grant_replies.get(), offers, "0 offers");
    assert!(b.pairing(b_id).last_seq < bad);
    assert_eq!(a.evidence_calls("core.grant_ref_mismatch"), 1);
    assert_eq!(served.errors.get(), 0, "0 server errors");
}

// ================================================================ X14

fn burst(n: usize, rows: usize) {
    let mut a = Machine::new(&format!("x14-{n}-a"));
    let b = Machine::new(&format!("x14-{n}-b"));
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let ids: Vec<String> = (0..n)
        .map(|k| format!("duty-{k:02}-{}", "x".repeat(30)))
        .collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let (a_id, b_id) = linked(&a, &b, &served, &mut lp);
    for id in &refs {
        hold_both(&a, &b, id);
        grant(&a, b.own_id(b_id), id);
    }
    for _ in 0..(n / 4 + 2) {
        tick(&b, &served, &mut lp);
        step(&a, &b, 1_000);
    }
    assert_eq!(b.received_grants(), i64::try_from(n).unwrap());
    for k in 0..rows {
        source_row(&b, W, refs[k % n], 0, 1_750);
    }
    served.log_sizes.borrow_mut().clear();
    served.log_statuses.borrow_mut().clear();
    let before = a.cursor(a_id).1;
    for _ in 0..4 {
        step(&a, &b, 1_000);
        tick(&b, &served, &mut lp);
    }
    let sizes = served.log_sizes.borrow().clone();
    assert!(sizes.iter().all(|s| *s <= 65_536), "{sizes:?}");
    assert!(
        served.log_statuses.borrow().iter().all(|s| *s == 200),
        "0 HTTP 413, 0 refusals"
    );
    assert_eq!(a.rows_of(W), i64::try_from(rows).unwrap(), "every row");
    assert!(a.cursor(a_id).1 - before >= 2, "in chunks: {sizes:?}");
    assert!(sizes.iter().any(|s| *s > 50_000), "{sizes:?}");
}

#[test]
fn x14_thirty_two_granted_with_35_large_rows_stay_under_the_cap_over_tls() {
    burst(32, 35);
}

#[test]
fn x14_sixty_four_granted_with_70_large_rows_stay_under_the_cap_over_tls() {
    burst(64, 70);
}

// ================================================================ X15

#[test]
fn x15_the_receiver_checks_its_own_slot_before_any_write_and_old_receiver_rows_poison() {
    let mut a = Machine::new("x15-a");
    let b = Machine::new("x15-b");
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = ceremony(&a, &b, &served);
    tick(&b, &served, &mut lp);
    // The joiner's slots and the issuer's peer slot, not its own.
    bind_own(&b, Slot::Watchdog);
    bind_peer(&b, Slot::Primary, a.own_id(a_id));
    bind_peer(&a, Slot::Watchdog, b.own_id(b_id));
    a.refresh();
    hold_both(&a, &b, "match-alerts");
    grant(&a, b.own_id(b_id), "match-alerts");
    heartbeat_row(&b, W);
    let before = a.dump();
    let counter = a.pairing(a_id).last_counter;
    let lines = tick(&b, &served, &mut lp);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("PEER_LOG_WRONG_SLOT (403)")),
        "{lines:?}"
    );
    assert_eq!(a.dump(), before, "0 writes");
    assert_eq!(
        a.pairing(a_id).last_counter,
        counter,
        "last_counter untouched"
    );
    assert!(
        served.log_sizes.borrow().iter().all(|s| *s > 0),
        "never empty"
    );
    assert_eq!(served.errors.get(), 0);
    bind_own(&a, Slot::Primary);
    a.refresh();
    let mut ok = 0;
    for _ in 0..3 {
        step(&a, &b, 1_000);
        ok += applied(&tick(&b, &served, &mut lp));
    }
    assert!(ok >= 1, "applies once the own slot is bound");
    assert_eq!(a.rows_of(W), 1);
    // D13(b) upgrade poison: an older receiver-written row under the peer's label, newer than
    // the peer's own rows, refuses every later frame for good.
    let mut c = Machine::new("x15-c");
    let d = Machine::new("x15-d");
    c.listen();
    let served2 = Served::new(&c);
    let mut lp2 = PairingLoop::new();
    let (c_id, _) = granted(&c, &d, &served2, &mut lp2, &["match-alerts"]);
    c.raw()
        .execute(
            "INSERT INTO responsibility_log (node, kind, at_ms) VALUES ('node-watchdog', 'heartbeat', ?1)",
            [c.now_ms() + 3_600_000],
        )
        .unwrap();
    heartbeat_row(&d, W);
    // Counted at the route: a repeated tick line is not printed again.
    let backwards = PeerLogCode::TimeBackwards.status();
    let mut said = false;
    served2.log_statuses.borrow_mut().clear();
    for _ in 0..3 {
        step(&c, &d, 1_000);
        let lines = tick(&d, &served2, &mut lp2);
        said |= lines.iter().any(|l| l.contains("PEER_LOG_TIME_BACKWARDS"));
    }
    assert!(said, "the refusal is said");
    let statuses = served2.log_statuses.borrow().clone();
    assert_eq!(
        statuses.iter().filter(|s| **s == backwards).count(),
        3,
        "{statuses:?}"
    );
    assert!(statuses.iter().all(|s| *s == backwards), "{statuses:?}");
    assert_eq!(c.cursor(c_id).0, 0, "cursor 0");
}

// ================================================================ X16

#[test]
fn x16_a_fresh_revoke_process_signs_above_every_grant_and_the_joiner_answers_revoked() {
    let mut a = Machine::new("x16-a");
    let b = Machine::new("x16-b");
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = linked(&a, &b, &served, &mut lp);
    let peer = b.own_id(b_id);
    hold_both(&a, &b, "match-alerts");
    let seqs: Vec<i64> = (0..3)
        .map(|_| {
            let p = a.process();
            p.pair_grant(
                &p.authenticate_owner(&token()).unwrap(),
                &*a.ring,
                peer,
                grant_event(
                    peer,
                    "match-alerts",
                    &[EffectClass::IdempotentInformational],
                    UNTIL_S,
                ),
            )
            .unwrap()
            .seq
        })
        .collect();
    for _ in 0..4 {
        tick(&b, &served, &mut lp);
        step(&a, &b, 1_000);
    }
    assert_eq!(b.pairing(b_id).last_seq, seqs[2]);
    let back = a.process_at(seqs[0] - 20_000);
    let done = back.pair_revoke(&a.proof(), &*a.ring, peer).unwrap();
    let notice = done.notice.expect("a signed revoke");
    let Ok(Message::Revoke { seq, .. }) = parse(&pairing_wire::decode(&notice).unwrap()) else {
        panic!("a revoke")
    };
    assert!(
        seq > b.pairing(b_id).last_seq,
        "above the joiner's last_seq"
    );
    a.notices.put(&a.own_id(a_id), &notice).unwrap();
    a.refresh();
    let lines = tick(&b, &served, &mut lp);
    assert_eq!(b.state(b_id), PairingState::Revoked, "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("REVOKED")), "{lines:?}");
}
