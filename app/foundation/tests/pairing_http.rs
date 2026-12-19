//! The HTTPS pairing adapter (ADR 0159, Slice 8c, sections 2 and 3) with real rustls on the IPv4
//! loopback address, ephemeral ports only: TLS 1.3 and RFC 7250 raw public keys (no X.509 on the
//! wire; a TLS 1.2-only or X.509-only client is refused), SNI routing and the unknown-name abort,
//! the pin decided inside the handshake before any HTTP byte (pinned pairing and ceremony POST),
//! a relayed hello, the 65,536-byte cap both ways (413 with 0 body bytes handed on), a lying or
//! missing length and `Transfer-Encoding` refused, 3xx refused with the target untouched, header
//! and connection caps, the notice route (410 only for a revoked pairing with a kept, unexpired
//! notice), a malformed hello is `BadResponse`, a forgotten key serves no new handshake, the
//! signer refuses anything but a TLS 1.3 server CertificateVerify input, the notice key's crash
//! sweep, a clean stop, and the full two-node ceremony and heartbeat over the wire.

#![cfg(unix)]

#[allow(dead_code)]
#[path = "../src/pairing_http.rs"]
mod pairing_http;

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, sync_channel};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use endora_foundation::application::{
    Ceremony, Core, OfferHello, OwnerProof, PairingCode, PairingCrypto, PairingLoop,
    PairingNoticeStore, PairingTransport, Reply, Route, RouteTable, TransportError,
};
use endora_foundation::domain::pairing::endpoint::{self, PeerEndpoint, TlsRequirement};
use endora_foundation::domain::pairing::{EffectClass, PairingState, PeerId, PublicKey};
use endora_foundation::infrastructure::{
    FsPairingNoticeStore, ManualClock, RingPairingCrypto, base64url_decode, base64url_encode,
};
use endora_kernel::Clock as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

use pairing_http::{
    HttpPairingClient, HttpPairingServer, Inbound, InboundPath, Listener, Outbound, PinSlot,
};

const T0_MS: i64 = 1_797_508_800_000;
const TOKEN: &str = concat!(
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef"
);

/// One machine: its Core, clock, key directory, notice store and (when listening) its server.
struct Node {
    core: Core,
    clock: Arc<ManualClock>,
    dir: PathBuf,
    keys: PathBuf,
    crypto: Arc<RingPairingCrypto>,
    notices: FsPairingNoticeStore,
    routes: Arc<RwLock<RouteTable>>,
    pin: Arc<PinSlot>,
    rx: Option<Receiver<Inbound>>,
    server: Option<HttpPairingServer>,
    offer: Cell<Option<i64>>,
}

impl Node {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("pair-http-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let clock = Arc::new(ManualClock::new(T0_MS));
        let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
        core.enroll_owner(TOKEN).unwrap();
        let keys = dir.join("core.db.pairing-keys");
        let crypto = Arc::new(RingPairingCrypto::open(keys.clone()).unwrap());
        let notices = FsPairingNoticeStore::open(keys.clone()).unwrap();
        Self {
            core,
            clock,
            dir,
            keys,
            crypto,
            notices,
            routes: Arc::new(RwLock::new(RouteTable::default())),
            pin: Arc::new(PinSlot::new()),
            rx: None,
            server: None,
            offer: Cell::new(None),
        }
    }
    fn proof(&self) -> OwnerProof {
        self.core.authenticate_owner(TOKEN).unwrap()
    }
    fn listen(&mut self) {
        let (tx, rx) = sync_channel(8);
        let clock = Arc::clone(&self.clock);
        let server = HttpPairingServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            Listener {
                crypto: Arc::clone(&self.crypto),
                key_dir: self.keys.clone(),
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
        *self.routes.write().unwrap() = self
            .core
            .pairing_routes(&*self.crypto, &self.notices, self.offer.get())
            .unwrap();
    }
    fn advance(&self, ms: i64) {
        self.clock.set(self.clock.now().unix_millis() + ms);
    }
    fn state(&self, id: i64) -> PairingState {
        self.core.store().pairing(id).unwrap().unwrap().state
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(s) = self.server.take() {
            s.stop();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

type Override<'a> = Box<dyn FnMut(&Inbound) -> Option<Outbound> + 'a>;

/// The listening node's loop thread, played on the test thread: each transport call runs on a
/// scoped worker while this thread answers the inbox with the node's Core (D19: the listener never
/// touches Core). `answer` may replace an answer (a relay, a redirect, a bad hello).
struct Served<'a> {
    node: &'a Node,
    client: HttpPairingClient,
    ceremony: RefCell<Option<Ceremony>>,
    state: RefCell<PairingLoop>,
    answer: RefCell<Option<Override<'a>>>,
    seen: Cell<usize>,
}

impl<'a> Served<'a> {
    fn new(node: &'a Node) -> Self {
        Self {
            node,
            client: HttpPairingClient::new().unwrap(),
            ceremony: RefCell::new(None),
            state: RefCell::new(PairingLoop::new()),
            answer: RefCell::new(None),
            seen: Cell::new(0),
        }
    }
    fn serve(&self, inbound: Inbound) {
        self.seen.set(self.seen.get() + 1);
        if let Some(f) = self.answer.borrow_mut().as_mut() {
            if let Some(out) = f(&inbound) {
                let _ = inbound.reply.send(out);
                return;
            }
        }
        pairing_http::serve_one(
            &self.node.core,
            &*self.node.crypto,
            &self.node.notices,
            self.ceremony.borrow_mut().as_mut(),
            &mut self.state.borrow_mut(),
            inbound,
        );
        self.node.refresh();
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
}

fn none() -> BTreeSet<EffectClass> {
    BTreeSet::new()
}

fn label(t: &str) -> endora_foundation::domain::pairing::Label {
    endora_foundation::domain::pairing::Label::from_wire(t).unwrap()
}

/// Opens an offer on `a` and serves it.
fn open_offer(a: &Node, served: &Served<'_>) -> (i64, PairingCode) {
    let issuer = a
        .core
        .pair_start(&a.proof(), &*a.crypto, 600, Some(label("watch-box")))
        .unwrap();
    let id = issuer.pairing_id();
    let code = PairingCode::parse(&issuer.code().render()).unwrap();
    *served.ceremony.borrow_mut() = Some(Ceremony::Issuer(issuer));
    a.offer.set(Some(id));
    a.refresh();
    (id, code)
}

/// The full ceremony of 4.3 over real TLS: (issuer id, joiner id).
fn ceremony(a: &Node, b: &Node, served: &Served<'_>) -> (i64, i64) {
    let (a_id, code) = open_offer(a, served);
    let ep = a.endpoint();
    let hello = served.hello(&ep).unwrap();
    let (joiner, request) = b
        .core
        .join_begin(&b.proof(), &*b.crypto, &ep, code, &hello, label("node-b"))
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
        .process_pairing_message(&*b.crypto, Some(&mut joiner), b_id, &none(), &reply.body)
        .unwrap();
    assert_eq!(verified.decision.code(), "JOIN_ACCEPT_VERIFIED");
    assert_eq!(
        served.poll_pin(&ep, &hello.issuer_pub).unwrap(),
        None,
        "204 before the owner decides"
    );
    {
        let mut held = served.ceremony.borrow_mut();
        let Some(Ceremony::Issuer(c)) = held.as_mut() else {
            panic!()
        };
        assert_eq!(c.sas(), verified.sas, "equal SAS on both screens");
        let done = a
            .core
            .pair_confirm(&a.proof(), &*a.crypto, c, true)
            .unwrap();
        a.pin.set(done.reply.unwrap());
    }
    a.refresh();
    let pin = served
        .poll_pin(&ep, &hello.issuer_pub)
        .unwrap()
        .expect("pin_confirm");
    let pinned = b
        .core
        .process_pairing_message(&*b.crypto, Some(&mut joiner), b_id, &none(), &pin)
        .unwrap();
    assert_eq!(pinned.decision.code(), "KEY_PINNED");
    (a_id, b_id)
}

/// A test-only verifier that accepts any well-formed raw key (for hostile raw requests).
#[derive(Debug)]
struct AnyKey {
    provider: Arc<CryptoProvider>,
    raw: bool,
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
        self.raw
    }
}

fn raw_config(versions: &[&'static rustls::SupportedProtocolVersion], raw: bool) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyKey { provider, raw }))
        .with_no_client_auth()
}

/// A finished handshake (or why not) with any client configuration.
fn handshake(
    addr: SocketAddr,
    sni: &str,
    config: ClientConfig,
) -> Result<rustls::StreamOwned<ClientConnection, TcpStream>, String> {
    let tcp = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let name = ServerName::try_from(sni.to_owned()).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).map_err(|e| e.to_string())?;
    }
    Ok(s)
}

/// A hostile request: any bytes, no pin. The status and the body, or `None` when the connection
/// closed without an HTTP answer.
fn raw_request(addr: SocketAddr, sni: &str, request: &[u8], close: bool) -> Option<(u16, Vec<u8>)> {
    let mut s = handshake(addr, sni, raw_config(&[&rustls::version::TLS13], true)).ok()?;
    s.write_all(request).ok()?;
    s.flush().ok()?;
    if close {
        s.conn.send_close_notify();
        let _ = s.conn.complete_io(&mut s.sock);
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => break,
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

/// The listening node's thread, answering in the background so raw requests can run on the
/// test thread. Returns how many requests reached the inbox.
fn background(served: &Served<'_>, work: impl FnOnce() + Send) -> usize {
    let before = served.seen.get();
    served.pump(|_| work());
    served.seen.get() - before
}

#[test]
fn two_nodes_pair_over_tls13_with_raw_public_keys_and_heartbeat() {
    let mut a = Node::new("pair-a");
    let b = Node::new("pair-b");
    a.listen();
    let served = Served::new(&a);
    let (a_id, b_id) = ceremony(&a, &b, &served);
    // The wire: TLS 1.3, and the server's "certificate" is the 44-byte Ed25519 SPKI (RFC 7250).
    let addr = a.addr();
    let name = pairing_http::pairing_name(&a.core.store().pairing(a_id).unwrap().unwrap().own_id);
    let seen = background(&served, || {
        let s = handshake(addr, &name, raw_config(&[&rustls::version::TLS13], true)).unwrap();
        assert_eq!(
            s.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let certs = s.conn.peer_certificates().unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref().len(), 44, "a raw public key, not X.509");
        assert_eq!(&certs[0].as_ref()[..12], &pairing_http::SPKI_PREFIX);
    });
    assert_eq!(seen, 0, "a handshake alone reaches nothing");
    // The first heartbeat over the pinned channel makes both sides active.
    let mut lp = PairingLoop::new();
    let lines: Vec<String> = b
        .core
        .pairing_tick(&*b.crypto, &served, &b.notices, &mut lp, &none())
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(lines, [format!("pairing {b_id}: HEARTBEAT_OK (200)")]);
    assert_eq!(a.state(a_id), PairingState::Active);
    assert_eq!(b.state(b_id), PairingState::Active);
}

#[test]
fn a_tls12_only_or_x509_only_client_is_refused() {
    let mut a = Node::new("v12-a");
    a.listen();
    let served = Served::new(&a);
    open_offer(&a, &served);
    let addr = a.addr();
    let seen = background(&served, || {
        assert!(
            handshake(
                addr,
                pairing_http::OFFER_NAME,
                raw_config(&[&rustls::version::TLS12], true)
            )
            .is_err(),
            "TLS 1.2 only"
        );
        assert!(
            handshake(
                addr,
                pairing_http::OFFER_NAME,
                raw_config(&[&rustls::version::TLS13], false)
            )
            .is_err(),
            "a client that asks for X.509"
        );
        assert!(
            handshake(
                addr,
                pairing_http::OFFER_NAME,
                raw_config(&[&rustls::version::TLS13], true)
            )
            .is_ok(),
            "the positive control"
        );
    });
    assert_eq!(seen, 0);
}

#[test]
fn an_unknown_name_aborts_the_handshake() {
    let mut a = Node::new("sni-a");
    a.listen();
    let served = Served::new(&a);
    let addr = a.addr();
    let ep = a.endpoint();
    // No offer open: even the offer name selects nothing.
    assert_eq!(served.hello(&ep), Err(TransportError::TlsFailed));
    open_offer(&a, &served);
    let seen = background(&served, || {
        for name in [
            concat!("0011223344556677", "8899aabbccddeeff", ".pairing.invalid"),
            "example.com",
            "pairing.invalid",
        ] {
            assert!(
                handshake(addr, name, raw_config(&[&rustls::version::TLS13], true)).is_err(),
                "{name}"
            );
        }
    });
    assert_eq!(seen, 0);
    let stranger = PeerId([0x5a; 16]);
    let key = PublicKey::from_wire(&base64url_encode(&[1u8; 32])).unwrap();
    let route = Route::Pinned {
        peer: stranger,
        key,
    };
    assert_eq!(
        served.send(&ep, &route, b"{}"),
        Err(TransportError::TlsFailed)
    );
}

#[test]
fn a_wrong_pinned_key_fails_inside_the_handshake_before_any_http_byte() {
    let mut a = Node::new("pin-a");
    let b = Node::new("pin-b");
    a.listen();
    let served = Served::new(&a);
    let (a_id, _) = ceremony(&a, &b, &served);
    let ep = a.endpoint();
    let own = a.core.store().pairing(a_id).unwrap().unwrap();
    let wrong = PublicKey::from_wire(&base64url_encode(&[7u8; 32])).unwrap();
    let before = served.seen.get();
    let pinned = Route::Pinned {
        peer: own.own_id,
        key: wrong.clone(),
    };
    assert_eq!(
        served.send(&ep, &pinned, b"{}"),
        Err(TransportError::PinMismatch)
    );
    // A second offer: the ceremony POST pinned to another key never reaches HTTP either.
    open_offer(&a, &served);
    let ceremony_post = Route::Offer { issuer: wrong };
    assert_eq!(
        served.send(&ep, &ceremony_post, b"{}"),
        Err(TransportError::PinMismatch)
    );
    assert_eq!(served.seen.get(), before, "0 requests reached the loop");
}

#[test]
fn a_relayed_hello_with_another_key_is_a_pin_mismatch() {
    let mut a = Node::new("relay-a");
    a.listen();
    let served = Served::new(&a);
    let (id, _) = open_offer(&a, &served);
    let p = a.core.store().pairing(id).unwrap().unwrap();
    let other = base64url_encode(&[9u8; 32]);
    let body = format!(
        "{{\"expires_at\":\"2026-12-20T00:00:00Z\",\"issuer_pub\":\"{other}\",\"offer_id\":\"{}\",\"v\":1}}",
        p.offer_id.as_str()
    );
    *served.answer.borrow_mut() = Some(Box::new(move |i: &Inbound| {
        matches!(i.path, InboundPath::Hello).then(|| Outbound {
            status: 200,
            body: body.clone().into_bytes(),
        })
    }));
    assert_eq!(
        served.hello(&a.endpoint()),
        Err(TransportError::PinMismatch)
    );
}

#[test]
fn a_malformed_hello_is_a_bad_response() {
    let mut a = Node::new("hello-a");
    a.listen();
    let served = Served::new(&a);
    let (id, _) = open_offer(&a, &served);
    let p = a.core.store().pairing(id).unwrap().unwrap();
    let key = p.own_pub.as_str().to_owned();
    // The same key with a spare bit set in its last character: not canonical.
    let mut spare = key.clone();
    let last = spare.pop().unwrap();
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let at = alphabet.find(last).unwrap();
    spare.push(alphabet.as_bytes()[at ^ 1] as char);
    assert!(base64url_decode(&spare).is_none_or(|b| base64url_encode(&b) != spare));
    let offer = p.offer_id.as_str().to_owned();
    for (what, body) in [
        (
            "missing field",
            format!("{{\"issuer_pub\":\"{key}\",\"offer_id\":\"{offer}\",\"v\":1}}"),
        ),
        (
            "unreadable expiry",
            format!(
                "{{\"expires_at\":\"not-a-time\",\"issuer_pub\":\"{key}\",\"offer_id\":\"{offer}\",\"v\":1}}"
            ),
        ),
        ("not json", "hello".to_owned()),
        (
            "spare bits",
            format!(
                "{{\"expires_at\":\"2026-12-20T00:00:00Z\",\"issuer_pub\":\"{spare}\",\"offer_id\":\"{offer}\",\"v\":1}}"
            ),
        ),
    ] {
        *served.answer.borrow_mut() = Some(Box::new(move |i: &Inbound| {
            matches!(i.path, InboundPath::Hello).then(|| Outbound {
                status: 200,
                body: body.clone().into_bytes(),
            })
        }));
        assert_eq!(
            served.hello(&a.endpoint()),
            Err(TransportError::BadResponse),
            "{what}"
        );
    }
    // The positive control: the real hello.
    *served.answer.borrow_mut() = None;
    assert_eq!(served.hello(&a.endpoint()).unwrap().issuer_pub, p.own_pub);
}

#[test]
fn the_server_caps_bodies_headers_lengths_and_types_before_the_loop_sees_anything() {
    let mut a = Node::new("caps-a");
    a.listen();
    let served = Served::new(&a);
    open_offer(&a, &served);
    let addr = a.addr();
    let offer = pairing_http::OFFER_NAME;
    let json = "Content-Type: application/json\r\n";
    let cases: Vec<(&str, Vec<u8>, bool, u16)> = vec![
        (
            "65,537 declared",
            post(
                "/v1/pairing/message",
                &format!("{json}Content-Length: 65537\r\n"),
                &[],
            ),
            false,
            413,
        ),
        (
            "chunked",
            post(
                "/v1/pairing/message",
                &format!("{json}Transfer-Encoding: chunked\r\n"),
                b"0\r\n\r\n",
            ),
            false,
            400,
        ),
        (
            "no length",
            post("/v1/pairing/message", json, b""),
            false,
            411,
        ),
        (
            "eight digits",
            post(
                "/v1/pairing/message",
                &format!("{json}Content-Length: 00000002\r\n"),
                b"{}",
            ),
            false,
            411,
        ),
        (
            "wrong type",
            post(
                "/v1/pairing/message",
                "Content-Type: application/json; charset=utf-8\r\nContent-Length: 2\r\n",
                b"{}",
            ),
            false,
            415,
        ),
        (
            "a lying length",
            post(
                "/v1/pairing/message",
                &format!("{json}Content-Length: 100\r\n"),
                b"{}",
            ),
            true,
            400,
        ),
        (
            "a method",
            b"PUT /v1/pairing/message HTTP/1.1\r\nHost: peer\r\n\r\n".to_vec(),
            false,
            405,
        ),
        (
            "a path",
            b"GET /v1/pairing/other HTTP/1.1\r\nHost: peer\r\n\r\n".to_vec(),
            false,
            404,
        ),
        (
            "a version",
            b"GET /v1/pairing/hello HTTP/1.0\r\nHost: peer\r\n\r\n".to_vec(),
            false,
            400,
        ),
        (
            "8,193 header bytes",
            format!(
                "GET /v1/pairing/hello HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
                "a".repeat(8_200)
            )
            .into_bytes(),
            false,
            400,
        ),
        (
            "33 header lines",
            format!(
                "GET /v1/pairing/hello HTTP/1.1\r\n{}\r\n",
                "X-A: b\r\n".repeat(33)
            )
            .into_bytes(),
            false,
            400,
        ),
    ];
    for (what, request, close, status) in cases {
        let seen = background(&served, || {
            let got = raw_request(addr, offer, &request, close);
            let (code, body) = got.unwrap_or_else(|| panic!("{what}: no answer"));
            assert_eq!(code, status, "{what}");
            assert!(
                String::from_utf8_lossy(&body).contains("\"type\":\"refusal\""),
                "{what}: a wire refusal body"
            );
        });
        assert_eq!(seen, 0, "{what}: nothing reached the loop");
    }
    // Exactly 65,536 body bytes reach the loop (the decoder then refuses them as it should).
    let big = vec![b' '; 65_536];
    let request = post(
        "/v1/pairing/message",
        &format!("{json}Content-Length: 65536\r\n"),
        &big,
    );
    let seen = background(&served, || {
        let (code, _) = raw_request(addr, offer, &request, false).unwrap();
        assert_eq!(code, 400, "the codec passed it on; the decoder refused it");
    });
    assert_eq!(seen, 1);
}

#[test]
fn a_redirect_is_refused_and_its_target_is_never_contacted() {
    let mut a = Node::new("redir-a");
    a.listen();
    let served = Served::new(&a);
    let (id, _) = open_offer(&a, &served);
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let location = format!(
        "https://127.0.0.1:{}/v1/pairing/message",
        target.local_addr().unwrap().port()
    );
    *served.answer.borrow_mut() = Some(Box::new(move |_: &Inbound| {
        Some(Outbound {
            status: 302,
            body: location.clone().into_bytes(),
        })
    }));
    let issuer = a.core.store().pairing(id).unwrap().unwrap().own_pub;
    assert_eq!(
        served.send(&a.endpoint(), &Route::Offer { issuer }, b"{}"),
        Err(TransportError::RedirectRefused)
    );
    assert!(target.accept().is_err(), "the target saw 0 connections");
}

#[test]
fn a_response_over_65536_bytes_is_refused_before_its_body_is_read() {
    let mut a = Node::new("resp-a");
    a.listen();
    let served = Served::new(&a);
    let (id, _) = open_offer(&a, &served);
    *served.answer.borrow_mut() = Some(Box::new(|_: &Inbound| {
        Some(Outbound {
            status: 200,
            body: vec![b'a'; 65_537],
        })
    }));
    let issuer = a.core.store().pairing(id).unwrap().unwrap().own_pub;
    assert_eq!(
        served.send(&a.endpoint(), &Route::Offer { issuer }, b"{}"),
        Err(TransportError::BodyTooLarge)
    );
}

#[test]
fn the_ninth_connection_is_closed_at_once() {
    let mut a = Node::new("conn-a");
    a.listen();
    let served = Served::new(&a);
    open_offer(&a, &served);
    let addr = a.addr();
    let idle: Vec<TcpStream> = (0..8).map(|_| TcpStream::connect(addr).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(300));
    background(&served, || {
        assert!(
            handshake(
                addr,
                pairing_http::OFFER_NAME,
                raw_config(&[&rustls::version::TLS13], true)
            )
            .is_err(),
            "the ninth"
        );
    });
    drop(idle);
    std::thread::sleep(Duration::from_millis(300));
    background(&served, || {
        assert!(
            handshake(
                addr,
                pairing_http::OFFER_NAME,
                raw_config(&[&rustls::version::TLS13], true)
            )
            .is_ok(),
            "served again once the idle ones went"
        );
    });
}

#[test]
fn the_notice_route_serves_410_only_for_a_revoked_pairing_with_a_kept_unexpired_notice() {
    let mut a = Node::new("notice-a");
    let b = Node::new("notice-b");
    a.listen();
    let served = Served::new(&a);
    let (a_id, b_id) = ceremony(&a, &b, &served);
    let ep = a.endpoint();
    let a_own = a.core.store().pairing(a_id).unwrap().unwrap().own_id;
    // Live: the name selects the pairing key; the notice path there is 404.
    assert_eq!(served.fetch_notice(&ep, &a_own), Ok(None));
    let b_peer = b.core.store().pairing(b_id).unwrap().unwrap().own_id;
    let done = a.core.pair_revoke(&a.proof(), &*a.crypto, b_peer).unwrap();
    // Revoked without a kept notice: the name is unknown.
    a.refresh();
    assert_eq!(
        served.fetch_notice(&ep, &a_own),
        Err(TransportError::TlsFailed)
    );
    let notice = done.notice.unwrap();
    a.notices.put(&a_own, &notice).unwrap();
    a.refresh();
    assert_eq!(served.fetch_notice(&ep, &a_own), Ok(Some(notice.clone())));
    // A pinned client fails there: the notice key is not the pairing key.
    let key = a.core.store().pairing(a_id).unwrap().unwrap().own_pub;
    let route = Route::Pinned { peer: a_own, key };
    assert_eq!(
        served.send(&ep, &route, b"{}"),
        Err(TransportError::PinMismatch)
    );
    // Seven days after ended_ms the notice key is no longer selected.
    a.advance(7 * 86_400_000);
    assert_eq!(
        served.fetch_notice(&ep, &a_own),
        Err(TransportError::TlsFailed)
    );
}

#[test]
fn a_forgotten_key_serves_no_new_handshake() {
    let mut a = Node::new("forget-a");
    a.listen();
    let served = Served::new(&a);
    let (id, _) = open_offer(&a, &served);
    let ep = a.endpoint();
    assert!(served.hello(&ep).is_ok(), "the positive control");
    let own = a.core.store().pairing(id).unwrap().unwrap().own_id;
    a.crypto.forget(&own).unwrap();
    // The route table still names the offer: the key file itself is read per handshake.
    assert_eq!(served.hello(&ep), Err(TransportError::TlsFailed));
    assert_eq!(served.hello(&ep), Err(TransportError::TlsFailed));
}

#[test]
fn an_inflight_pin_poll_hears_the_sas_refusal_and_a_later_poll_fails() {
    let mut a = Node::new("sas-a");
    let b = Node::new("sas-b");
    a.listen();
    let served = Served::new(&a);
    let (a_id, code) = open_offer(&a, &served);
    let ep = a.endpoint();
    let hello = served.hello(&ep).unwrap();
    let (joiner, request) = b
        .core
        .join_begin(&b.proof(), &*b.crypto, &ep, code, &hello, label("node-b"))
        .unwrap();
    let b_id = joiner.pairing_id();
    let mut joiner = Ceremony::Joiner(joiner);
    let route = Route::Offer {
        issuer: hello.issuer_pub.clone(),
    };
    let reply = served.send(&ep, &route, &request).unwrap();
    b.core
        .process_pairing_message(&*b.crypto, Some(&mut joiner), b_id, &none(), &reply.body)
        .unwrap();
    // The joiner's poll is open; the owner answers n while it waits.
    let issuer = hello.issuer_pub.clone();
    let heard = std::thread::scope(|s| {
        let client = &served.client;
        let ep = &ep;
        let issuer = &issuer;
        let poll = s.spawn(move || client.poll_pin(ep, issuer));
        std::thread::sleep(Duration::from_millis(100));
        let mut held = served.ceremony.borrow_mut();
        let Some(Ceremony::Issuer(c)) = held.as_mut() else {
            panic!()
        };
        let done = a
            .core
            .pair_confirm(&a.proof(), &*a.crypto, c, false)
            .unwrap();
        assert_eq!(done.decision.code(), "SAS_MISMATCH");
        a.pin.set(endora_foundation::application::refusal_body(
            endora_foundation::domain::pairing::Refusal::SasMismatch,
            "pin",
        ));
        poll.join().unwrap()
    });
    let bytes = heard.unwrap().expect("the refusal");
    let noted = b
        .core
        .process_pairing_message(&*b.crypto, Some(&mut joiner), b_id, &none(), &bytes)
        .unwrap();
    assert_eq!(noted.decision.code(), "REFUSAL_NOTED");
    assert_eq!(a.state(a_id), PairingState::Expired);
    // The key is unlinked: a new poll cannot complete a handshake.
    assert_eq!(
        served.poll_pin(&ep, &hello.issuer_pub),
        Err(TransportError::TlsFailed)
    );
    assert_eq!(b.state(b_id), PairingState::CodeIssued);
}

#[test]
fn the_signer_signs_only_a_tls13_server_certificate_verify_input() {
    let a = Node::new("signer-a");
    let id = a.crypto.generate_identity().unwrap();
    let key = pairing_http::signing_key(Arc::clone(&a.crypto), id.peer_id, &id.public).unwrap();
    assert!(
        key.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .is_none(),
        "Ed25519 only"
    );
    let signer = key.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
    let mut verify_input = vec![0x20u8; 64];
    verify_input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    assert_eq!(verify_input.len(), 98);
    verify_input.extend_from_slice(&[0xab; 32]);
    let sig = signer.sign(&verify_input).unwrap();
    assert_eq!(sig.len(), 64);
    // A pairing message (canonical JSON) is never signed through TLS.
    assert!(signer.sign(b"{\"type\":\"revoke\",\"v\":1}").is_err());
    let mut client_side = vec![0x20u8; 64];
    client_side.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
    assert!(signer.sign(&client_side).is_err());
    assert_eq!(
        key.public_key().unwrap().as_ref().len(),
        44,
        "the SPKI, never a private byte"
    );
}

#[test]
fn the_notice_key_of_a_crashed_listener_is_forgotten_and_a_stop_is_clean() {
    let mut a = Node::new("crash-a");
    // A listener that died left its notice key and notice.id behind.
    let stale = a.crypto.generate_identity().unwrap();
    std::fs::write(a.keys.join("notice.id"), stale.peer_id.to_string()).unwrap();
    assert!(a.crypto.has_key(&stale.peer_id));
    a.listen();
    assert!(!a.crypto.has_key(&stale.peer_id), "the crash sweep");
    let id = std::fs::read_to_string(a.keys.join("notice.id")).unwrap();
    let fresh = PeerId::from_hex(id.trim()).unwrap();
    assert_ne!(fresh, stale.peer_id);
    assert!(a.crypto.has_key(&fresh));
    let addr = a.addr();
    a.server.take().unwrap().stop();
    assert!(!a.crypto.has_key(&fresh), "forgotten at stop");
    assert!(!a.keys.join("notice.id").exists());
    assert!(
        TcpStream::connect(addr).is_err(),
        "nothing listens after stop"
    );
}

#[test]
fn a_hostname_endpoint_resolves_once_and_must_stay_in_scope() {
    let mut a = Node::new("name-a");
    a.listen();
    let served = Served::new(&a);
    open_offer(&a, &served);
    let ep = endpoint::parse(
        &format!("https://localhost:{}", a.addr().port()),
        TlsRequirement::Required,
    )
    .unwrap();
    assert!(served.hello(&ep).is_ok(), "localhost resolves to loopback");
}
