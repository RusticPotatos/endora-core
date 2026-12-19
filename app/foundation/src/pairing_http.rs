//! The HTTPS pairing adapter (ADR 0159, Slice 8c): TLS 1.3 with RFC 7250 raw public keys over
//! blocking `std::net`, the one place in the workspace that opens a pairing socket.
//!
//! Client ([`HttpPairingClient`]): resolves an endpoint once and only to in-scope addresses,
//! decides the pin inside the handshake before any HTTP byte is written, refuses redirects and
//! any body over 65,536 bytes, and returns statuses and bodies to the port. Server
//! ([`HttpPairingServer`]): selects a key per handshake from the route table by SNI
//! (`offer.pairing.invalid` or `OWN_ID.pairing.invalid`; anything else aborts), signs every
//! handshake through `PairingCrypto` (no key is ever held in memory, D25), caps headers, lengths,
//! bodies, connections and time, and hands each request to the loop thread over a bounded inbox
//! (D19: the listener never touches Core). The pin long poll waits on a [`PinSlot`] instead.
//!
//! One request per connection, `Connection: close`, every response with `Content-Length`, every
//! 4xx body a wire `refusal` that echoes nothing. No private byte and no secret is printed here.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use endora_foundation::application::{
    Ceremony, Core, InboundRoute, MAX_BODY_BYTES, OfferHello, PairingCrypto, PairingLoop,
    PairingNoticeStore, PairingTransport, Reply, Route, RouteEntry, RouteTable, TransportError,
    refusal_body,
};
use endora_foundation::domain::pairing::endpoint::{Host, PeerEndpoint, ip_in_scope};
use endora_foundation::domain::pairing::{PeerId, PublicKey, Refusal};
use endora_foundation::infrastructure::{RingPairingCrypto, base64url_decode, pairing_wire};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig,
    ServerConnection, SignatureAlgorithm, SignatureScheme, StreamOwned,
};

/// The SNI of the open offer (RFC 6761 `.invalid`: never resolvable, used only as a name).
pub const OFFER_NAME: &str = "offer.pairing.invalid";
/// The DER prefix of an Ed25519 SubjectPublicKeyInfo; the 32 raw key bytes follow it.
pub const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// The 98 bytes every TLS 1.3 server CertificateVerify input starts with (RFC 8446 4.4.3).
const VERIFY_PREFIX_PAD: usize = 64;
const VERIFY_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";
/// The listener's notice identity, kept between bind and stop (crash sweep at the next bind).
const NOTICE_ID_FILE: &str = "notice.id";

const PATH_HELLO: &str = "/v1/pairing/hello";
const PATH_MESSAGE: &str = "/v1/pairing/message";
const PATH_PIN: &str = "/v1/pairing/pin";
const PATH_NOTICE: &str = "/v1/pairing/notice";
const PATH_LOG: &str = "/v1/pairing/log";
const JSON: &str = "application/json";

const MAX_HEADER_BYTES: usize = 8_192;
const MAX_HEADER_LINES: usize = 32;
const MAX_LENGTH_DIGITS: usize = 7;
const MAX_CONNECTIONS: usize = 8;
const DRAIN_BYTES: usize = 131_074;
const DRAIN_TIME: Duration = Duration::from_secs(1);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
const LOOP_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_PAUSE: Duration = Duration::from_millis(10);

/// The SNI of a pinned pairing: `OWN_ID.pairing.invalid`, where `OWN_ID` is the listener's own
/// id for that pairing (the peer id the client pinned).
#[must_use]
pub fn pairing_name(id: &PeerId) -> String {
    format!("{id}.pairing.invalid")
}

fn the_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn raw_key(key: &PublicKey) -> Option<[u8; 32]> {
    base64url_decode(key.as_str())?.try_into().ok()
}

fn spki_of(raw: &[u8; 32]) -> Vec<u8> {
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(raw);
    spki
}

/// The 32 key bytes of a 44-byte Ed25519 SPKI, or `None` for any other shape.
fn key_of_spki(spki: &[u8]) -> Option<[u8; 32]> {
    let rest = spki.strip_prefix(&SPKI_PREFIX[..])?;
    rest.try_into().ok()
}

// ------------------------------------------------------------------------------------------
// The pin slot (the long poll's rendezvous with the foreground `pair start` thread)
// ------------------------------------------------------------------------------------------

/// The owner's answer for the open offer: the signed `pin_confirm` or the `SAS_MISMATCH` refusal,
/// set once by the thread that asked the owner and read by every pin poll (D19).
#[derive(Debug, Default)]
pub struct PinSlot {
    held: Mutex<Option<Vec<u8>>>,
    ready: Condvar,
}

impl PinSlot {
    /// An empty slot: polls answer 204 until [`PinSlot::set`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores the answer and wakes every waiting poll.
    pub fn set(&self, bytes: Vec<u8>) {
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *held = Some(bytes);
        self.ready.notify_all();
    }

    fn wait(&self, at_most: Duration) -> Option<Vec<u8>> {
        let held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (held, _) = self
            .ready
            .wait_timeout_while(held, at_most, |h| h.is_none())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.clone()
    }
}

// ------------------------------------------------------------------------------------------
// Keys: the signer (no private byte here) and the per-handshake resolver
// ------------------------------------------------------------------------------------------

/// One identity's TLS signing key: the SPKI and a way to sign through `PairingCrypto`, which opens
/// the key file on every call.
struct PairingSigningKey {
    crypto: Arc<RingPairingCrypto>,
    own_id: PeerId,
    spki: Vec<u8>,
}

impl fmt::Debug for PairingSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingSigningKey").finish_non_exhaustive()
    }
}

impl SigningKey for PairingSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ED25519).then(|| {
            Box::new(PairingSigner {
                crypto: Arc::clone(&self.crypto),
                own_id: self.own_id,
            }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

struct PairingSigner {
    crypto: Arc<RingPairingCrypto>,
    own_id: PeerId,
}

impl fmt::Debug for PairingSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingSigner").finish_non_exhaustive()
    }
}

impl Signer for PairingSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let head = VERIFY_PREFIX_PAD + VERIFY_CONTEXT.len();
        let is_server_verify = message.len() > head
            && message[..VERIFY_PREFIX_PAD].iter().all(|b| *b == 0x20)
            && &message[VERIFY_PREFIX_PAD..head] == VERIFY_CONTEXT;
        if !is_server_verify {
            return Err(rustls::Error::General(
                "only a TLS 1.3 server CertificateVerify is signed".into(),
            ));
        }
        let sig = self
            .crypto
            .sign(&self.own_id, message)
            .map_err(|_| rustls::Error::General("the pairing key is unavailable".into()))?;
        base64url_decode(sig.as_str())
            .filter(|b| b.len() == 64)
            .ok_or_else(|| rustls::Error::General("a malformed signature".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// The TLS signing key of identity `own_id` with public key `public`, or `None` when the key is
/// not 32 bytes of canonical base64url.
#[must_use]
pub fn signing_key(
    crypto: Arc<RingPairingCrypto>,
    own_id: PeerId,
    public: &PublicKey,
) -> Option<Arc<dyn SigningKey>> {
    let raw = raw_key(public)?;
    Some(Arc::new(PairingSigningKey {
        crypto,
        own_id,
        spki: spki_of(&raw),
    }))
}

/// The listener's notice identity: the key a revoked pairing's notice channel is served with.
#[derive(Clone)]
struct NoticeKey {
    id: PeerId,
    public: PublicKey,
}

/// What an SNI selects right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Channel {
    Offer,
    Pairing(i64),
    Notice(i64),
}

fn channel_of(routes: &RouteTable, sni: &str, now_ms: i64) -> Option<(Channel, RouteEntry)> {
    if sni == OFFER_NAME {
        return routes.offer.clone().map(|e| (Channel::Offer, e));
    }
    let own = sni.strip_suffix(".pairing.invalid")?;
    let entry = routes
        .pairings
        .iter()
        .find(|e| e.own_id.to_string() == own)?;
    match entry.notice_until_ms {
        None => Some((Channel::Pairing(entry.pairing_id), entry.clone())),
        Some(until) if now_ms < until => Some((Channel::Notice(entry.pairing_id), entry.clone())),
        Some(_) => None,
    }
}

struct PairingKeyResolver {
    routes: Arc<RwLock<RouteTable>>,
    crypto: Arc<RingPairingCrypto>,
    notice: NoticeKey,
    now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl fmt::Debug for PairingKeyResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingKeyResolver").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for PairingKeyResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = hello.server_name()?;
        let (channel, entry) = {
            let routes = self.routes.read().ok()?;
            channel_of(&routes, sni, (self.now_ms)())?
        };
        let (id, public) = match channel {
            Channel::Offer | Channel::Pairing(_) => (entry.own_id, entry.own_pub),
            Channel::Notice(_) => (self.notice.id, self.notice.public.clone()),
        };
        if !self.crypto.has_key(&id) {
            return None;
        }
        let key = signing_key(Arc::clone(&self.crypto), id, &public)?;
        let spki = spki_of(&raw_key(&public)?);
        Some(Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(spki)],
            key,
        )))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

// ------------------------------------------------------------------------------------------
// The client
// ------------------------------------------------------------------------------------------

/// Accepts exactly one well-formed Ed25519 raw public key, equal to `expect` when pinned.
#[derive(Debug)]
struct PinVerifier {
    expect: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let Some(key) = key_of_spki(end_entity.as_ref()).filter(|_| intermediates.is_empty())
        else {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        };
        if self.expect.is_some_and(|e| e != key) {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls13RequiredForQuic,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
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

/// The blocking HTTPS client of the pairing port. Holds no state between calls but the provider.
pub struct HttpPairingClient {
    provider: Arc<CryptoProvider>,
}

/// One answer read off the wire, and the key the server proved in its handshake.
struct Answer {
    status: u16,
    body: Vec<u8>,
    server_key: [u8; 32],
}

impl HttpPairingClient {
    /// A client with the explicit ring provider and TLS 1.3 only.
    ///
    /// # Errors
    /// [`TransportError::TlsFailed`] when the provider refuses TLS 1.3 (never, with ring).
    pub fn new() -> Result<Self, TransportError> {
        let client = Self {
            provider: the_provider(),
        };
        client.config(None)?;
        Ok(client)
    }

    fn config(&self, expect: Option<[u8; 32]>) -> Result<Arc<ClientConfig>, TransportError> {
        let config = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| TransportError::TlsFailed)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier {
                expect,
                provider: Arc::clone(&self.provider),
            }))
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    fn exchange(
        &self,
        endpoint: &PeerEndpoint,
        sni: &str,
        expect: Option<[u8; 32]>,
        request: &[u8],
    ) -> Result<Answer, TransportError> {
        let addrs = resolve(endpoint)?;
        let tcp = connect(&addrs)?;
        tcp.set_read_timeout(Some(CLIENT_IO_TIMEOUT))
            .and_then(|()| tcp.set_write_timeout(Some(CLIENT_IO_TIMEOUT)))
            .map_err(|_| TransportError::IoFailed)?;
        let name = ServerName::try_from(sni.to_owned()).map_err(|_| TransportError::TlsFailed)?;
        let conn = ClientConnection::new(self.config(expect)?, name)
            .map_err(|_| TransportError::TlsFailed)?;
        let mut stream = StreamOwned::new(conn, tcp);
        // The pin is decided here, before any HTTP byte is written.
        while stream.conn.is_handshaking() {
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(|e| handshake_error(&e))?;
        }
        let server_key = stream
            .conn
            .peer_certificates()
            .and_then(|c| c.first())
            .and_then(|c| key_of_spki(c.as_ref()))
            .ok_or(TransportError::TlsFailed)?;
        stream
            .write_all(request)
            .and_then(|()| stream.flush())
            .map_err(|_| TransportError::IoFailed)?;
        let (status, body) = read_response(&mut stream)?;
        Ok(Answer {
            status,
            body,
            server_key,
        })
    }
}

fn handshake_error(e: &io::Error) -> TransportError {
    let tls = e.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>());
    match tls {
        Some(rustls::Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        )) => TransportError::PinMismatch,
        _ => TransportError::TlsFailed,
    }
}

/// The addresses of an endpoint: an IP literal as is; a hostname resolved once, every address in
/// scope or none of them.
fn resolve(endpoint: &PeerEndpoint) -> Result<Vec<SocketAddr>, TransportError> {
    let port = endpoint.port.get();
    let addrs: Vec<SocketAddr> = match &endpoint.host {
        Host::V4(ip) => vec![SocketAddr::new(IpAddr::V4(*ip), port)],
        Host::V6(ip) => vec![SocketAddr::new(IpAddr::V6(*ip), port)],
        Host::Name(name) => (name.as_str(), port)
            .to_socket_addrs()
            .map_err(|_| TransportError::ResolveFailed)?
            .collect(),
    };
    if addrs.is_empty() {
        return Err(TransportError::ResolveFailed);
    }
    if !addrs.iter().all(|a| ip_in_scope(a.ip())) {
        return Err(TransportError::ScopeRefused);
    }
    Ok(addrs)
}

fn connect(addrs: &[SocketAddr]) -> Result<TcpStream, TransportError> {
    addrs
        .iter()
        .find_map(|a| TcpStream::connect_timeout(a, CONNECT_TIMEOUT).ok())
        .ok_or(TransportError::ConnectFailed)
}

fn request_bytes(method: &str, path: &str, body: Option<&[u8]>) -> Vec<u8> {
    let mut r = format!("{method} {path} HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n");
    if let Some(body) = body {
        r.push_str(&format!(
            "Content-Type: {JSON}\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    r.push_str("\r\n");
    let mut out = r.into_bytes();
    out.extend_from_slice(body.unwrap_or_default());
    out
}

fn read_response(stream: &mut impl Read) -> Result<(u16, Vec<u8>), TransportError> {
    let (head, mut rest) = read_head(stream, None).map_err(|e| match e {
        HeadError::Io => TransportError::IoFailed,
        HeadError::TooLarge | HeadError::Bad => TransportError::BadResponse,
    })?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .strip_prefix("HTTP/1.1 ")
        .and_then(|s| s.get(..3))
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..600).contains(s))
        .ok_or(TransportError::BadResponse)?;
    if (300..400).contains(&status) {
        return Err(TransportError::RedirectRefused);
    }
    let headers = Headers::parse(lines).ok_or(TransportError::BadResponse)?;
    if headers.transfer_encoding {
        return Err(TransportError::BadResponse);
    }
    let length = match headers.length {
        Length::Absent | Length::Bad => return Err(TransportError::BadResponse),
        Length::Value(n) => n,
    };
    if length > MAX_BODY_BYTES {
        return Err(TransportError::BodyTooLarge);
    }
    if rest.len() > length {
        return Err(TransportError::BadResponse);
    }
    read_exact_more(stream, &mut rest, length, None).map_err(|e| match e {
        BodyError::Short => TransportError::BadResponse,
        BodyError::Io => TransportError::IoFailed,
    })?;
    Ok((status, rest))
}

impl HttpPairingClient {
    /// One `POST` of `body` to `path` on the channel `route` pins.
    fn post_on(
        &self,
        endpoint: &PeerEndpoint,
        route: &Route,
        path: &str,
        body: &[u8],
    ) -> Result<Reply, TransportError> {
        if body.len() > MAX_BODY_BYTES {
            return Err(TransportError::BodyTooLarge);
        }
        let (sni, key) = match route {
            Route::Offer { issuer } => (OFFER_NAME.to_owned(), issuer),
            Route::Pinned { peer, key } => (pairing_name(peer), key),
        };
        let expect = raw_key(key).ok_or(TransportError::PinMismatch)?;
        let request = request_bytes("POST", path, Some(body));
        let a = self.exchange(endpoint, &sni, Some(expect), &request)?;
        Ok(Reply {
            status: a.status,
            body: a.body,
        })
    }
}

impl PairingTransport for HttpPairingClient {
    fn hello(&self, endpoint: &PeerEndpoint) -> Result<OfferHello, TransportError> {
        let a = self.exchange(
            endpoint,
            OFFER_NAME,
            None,
            &request_bytes("GET", PATH_HELLO, None),
        )?;
        if a.status != 200 {
            return Err(TransportError::StatusRefused);
        }
        let (offer_id, issuer_pub, expires_at) =
            pairing_wire::decode_hello(&a.body).ok_or(TransportError::BadResponse)?;
        if raw_key(&issuer_pub) != Some(a.server_key) {
            return Err(TransportError::PinMismatch);
        }
        Ok(OfferHello {
            offer_id,
            issuer_pub,
            expires_at,
        })
    }

    fn send(
        &self,
        endpoint: &PeerEndpoint,
        route: &Route,
        body: &[u8],
    ) -> Result<Reply, TransportError> {
        self.post_on(endpoint, route, PATH_MESSAGE, body)
    }

    fn send_log(
        &self,
        endpoint: &PeerEndpoint,
        route: &Route,
        body: &[u8],
    ) -> Result<Reply, TransportError> {
        self.post_on(endpoint, route, PATH_LOG, body)
    }

    fn poll_pin(
        &self,
        endpoint: &PeerEndpoint,
        issuer: &PublicKey,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let expect = raw_key(issuer).ok_or(TransportError::PinMismatch)?;
        let request = request_bytes("GET", PATH_PIN, None);
        let a = self.exchange(endpoint, OFFER_NAME, Some(expect), &request)?;
        match a.status {
            200 => Ok(Some(a.body)),
            204 => Ok(None),
            _ => Err(TransportError::StatusRefused),
        }
    }

    fn fetch_notice(
        &self,
        endpoint: &PeerEndpoint,
        peer: &PeerId,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let request = request_bytes("GET", PATH_NOTICE, None);
        let a = self.exchange(endpoint, &pairing_name(peer), None, &request)?;
        match a.status {
            410 => Ok(Some(a.body)),
            404 => Ok(None),
            _ => Err(TransportError::StatusRefused),
        }
    }
}

// ------------------------------------------------------------------------------------------
// The codec shared by both directions
// ------------------------------------------------------------------------------------------

enum HeadError {
    TooLarge,
    Bad,
    Io,
}

enum BodyError {
    Short,
    Io,
}

/// Reads up to the end of the header block (at most 8,192 bytes, ASCII): the block without its
/// final blank line, and any bytes read past it.
fn read_head(
    stream: &mut impl Read,
    deadline: Option<(&TcpStream, Instant)>,
) -> Result<(String, Vec<u8>), HeadError> {
    let mut got: Vec<u8> = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    loop {
        if let Some(end) = find_blank_line(&got) {
            if end + 4 > MAX_HEADER_BYTES {
                return Err(HeadError::TooLarge);
            }
            let rest = got.split_off(end + 4);
            got.truncate(end);
            if !got.is_ascii() {
                return Err(HeadError::Bad);
            }
            let head = String::from_utf8(got).map_err(|_| HeadError::Bad)?;
            return Ok((head, rest));
        }
        if got.len() >= MAX_HEADER_BYTES {
            return Err(HeadError::TooLarge);
        }
        if let Some((sock, until)) = deadline {
            arm(sock, until).map_err(|()| HeadError::Io)?;
        }
        match stream.read(&mut buf) {
            Ok(0) => return Err(HeadError::Io),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(HeadError::Io),
        }
    }
}

fn find_blank_line(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Reads until `got` holds exactly `length` bytes.
fn read_exact_more(
    stream: &mut impl Read,
    got: &mut Vec<u8>,
    length: usize,
    deadline: Option<(&TcpStream, Instant)>,
) -> Result<(), BodyError> {
    let mut buf = [0u8; 8192];
    while got.len() < length {
        if let Some((sock, until)) = deadline {
            arm(sock, until).map_err(|()| BodyError::Io)?;
        }
        let want = (length - got.len()).min(buf.len());
        match stream.read(&mut buf[..want]) {
            Ok(0) => return Err(BodyError::Short),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(BodyError::Short),
            Err(_) => return Err(BodyError::Io),
        }
    }
    Ok(())
}

/// Sets the socket's read timeout to what is left before `until`; `Err` once it has passed.
fn arm(sock: &TcpStream, until: Instant) -> Result<(), ()> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(());
    }
    sock.set_read_timeout(Some(left)).map_err(|_| ())
}

enum Length {
    Absent,
    Bad,
    Value(usize),
}

struct Headers {
    length: Length,
    transfer_encoding: bool,
    content_type: Option<String>,
}

impl Headers {
    /// The headers that matter here, or `None` for a malformed line or more than 32 lines.
    fn parse<'a>(lines: impl Iterator<Item = &'a str>) -> Option<Self> {
        let mut h = Self {
            length: Length::Absent,
            transfer_encoding: false,
            content_type: None,
        };
        for (count, line) in lines.enumerate() {
            if count >= MAX_HEADER_LINES {
                return None;
            }
            let (name, value) = line.split_once(':')?;
            if name.is_empty() || name.bytes().any(|b| b <= b' ' || b == 0x7f) {
                return None;
            }
            let value = value.trim_matches(|c| c == ' ' || c == '\t');
            if name.eq_ignore_ascii_case("content-length") {
                h.length = match h.length {
                    Length::Absent => parse_length(value),
                    _ => Length::Bad,
                };
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                h.transfer_encoding = true;
            } else if name.eq_ignore_ascii_case("content-type") {
                if h.content_type.is_some() {
                    h.content_type = Some(String::new());
                } else {
                    h.content_type = Some(value.to_owned());
                }
            }
        }
        Some(h)
    }
}

fn parse_length(value: &str) -> Length {
    if value.is_empty()
        || value.len() > MAX_LENGTH_DIGITS
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return Length::Bad;
    }
    value.parse().map_or(Length::Bad, Length::Value)
}

// ------------------------------------------------------------------------------------------
// The server
// ------------------------------------------------------------------------------------------

/// Which route path a request named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundPath {
    /// `GET /v1/pairing/hello` on the offer channel.
    Hello,
    /// `POST /v1/pairing/message` on any channel.
    Message,
    /// `GET /v1/pairing/notice` on a notice channel.
    Notice,
    /// `POST /v1/pairing/log` on a pairing channel (Slice 8d).
    Log,
}

/// One checked request for the loop thread, and where to put its answer.
pub struct Inbound {
    /// The route the handshake selected.
    pub route: InboundRoute,
    /// The route path.
    pub path: InboundPath,
    /// The body (at most 65,536 bytes; empty for a `GET`).
    pub body: Vec<u8>,
    /// Where the loop thread answers (the listener waits at most 5 s, then answers 503).
    pub reply: SyncSender<Outbound>,
}

/// The loop thread's answer to one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outbound {
    /// The HTTP status.
    pub status: u16,
    /// The body (empty for none).
    pub body: Vec<u8>,
}

/// What a listener needs: keys, the route table the loop thread keeps current, the inbox to the
/// loop thread, and (for `pair start`) the pin slot.
pub struct Listener {
    /// The pairing key store.
    pub crypto: Arc<RingPairingCrypto>,
    /// The key directory (`DB.pairing-keys`), where the notice identity's id is kept.
    pub key_dir: PathBuf,
    /// The route table, rewritten by the loop thread after every change.
    pub routes: Arc<RwLock<RouteTable>>,
    /// The bounded inbox to the loop thread.
    pub inbox: SyncSender<Inbound>,
    /// The pin slot of the open ceremony; `None` serves no pin poll.
    pub pin: Option<Arc<PinSlot>>,
    /// How long one pin poll waits (at most 8 s, under the client's 10 s).
    pub pin_wait: Duration,
    /// The time, for the notice channel's 7-day end.
    pub now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
}

/// Why a listener did not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindError {
    /// The address is in use.
    Busy,
    /// Anything else (the address, the notice key or its id file).
    Failed,
}

impl BindError {
    /// The fixed code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Busy => "PAIRING_LISTEN_BUSY",
            Self::Failed => "PAIRING_LISTEN_FAILED",
        }
    }
}

/// Everything a connection handler shares.
struct Shared {
    config: Arc<ServerConfig>,
    routes: Arc<RwLock<RouteTable>>,
    inbox: SyncSender<Inbound>,
    pin: Option<Arc<PinSlot>>,
    pin_wait: Duration,
    now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    open: AtomicUsize,
}

/// A running pairing listener: one accept thread and at most 8 connection threads.
pub struct HttpPairingServer {
    addr: SocketAddr,
    stopping: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
    crypto: Arc<RingPairingCrypto>,
    key_dir: PathBuf,
    notice: PeerId,
}

impl HttpPairingServer {
    /// Binds `addr`, sweeps a crashed listener's notice key, makes a fresh notice key and starts
    /// accepting.
    ///
    /// # Errors
    /// [`BindError::Busy`] when the address is in use; [`BindError::Failed`] otherwise.
    pub fn bind(addr: SocketAddr, listener: Listener) -> Result<Self, BindError> {
        let socket = TcpListener::bind(addr).map_err(|e| match e.kind() {
            io::ErrorKind::AddrInUse => BindError::Busy,
            _ => BindError::Failed,
        })?;
        socket
            .set_nonblocking(true)
            .map_err(|_| BindError::Failed)?;
        let addr = socket.local_addr().map_err(|_| BindError::Failed)?;
        let crypto = listener.crypto;
        sweep_notice_key(&crypto, &listener.key_dir);
        let fresh = crypto.generate_identity().map_err(|_| BindError::Failed)?;
        let notice = NoticeKey {
            id: fresh.peer_id,
            public: fresh.public,
        };
        if write_notice_id(&listener.key_dir, &notice.id).is_err() {
            let _ = crypto.forget(&notice.id);
            return Err(BindError::Failed);
        }
        let resolver = PairingKeyResolver {
            routes: Arc::clone(&listener.routes),
            crypto: Arc::clone(&crypto),
            notice: notice.clone(),
            now_ms: Arc::clone(&listener.now_ms),
        };
        let config = ServerConfig::builder_with_provider(the_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| BindError::Failed)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        let shared = Arc::new(Shared {
            config: Arc::new(config),
            routes: listener.routes,
            inbox: listener.inbox,
            pin: listener.pin,
            pin_wait: listener.pin_wait,
            now_ms: listener.now_ms,
            open: AtomicUsize::new(0),
        });
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopping);
        let accept = std::thread::Builder::new()
            .name("pairing-accept".into())
            .spawn(move || accept_loop(&socket, &shared, &stop))
            .map_err(|_| BindError::Failed);
        let accept = match accept {
            Ok(a) => a,
            Err(e) => {
                forget_notice_key(&crypto, &listener.key_dir, &notice.id);
                return Err(e);
            }
        };
        Ok(Self {
            addr,
            stopping,
            accept: Some(accept),
            crypto,
            key_dir: listener.key_dir,
            notice: notice.id,
        })
    }

    /// The bound address (the real port when bound to port 0).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops accepting, waits for open connections, forgets the notice key.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let Some(accept) = self.accept.take() else {
            return;
        };
        self.stopping.store(true, Ordering::SeqCst);
        let _ = accept.join();
        forget_notice_key(&self.crypto, &self.key_dir, &self.notice);
    }
}

impl Drop for HttpPairingServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn sweep_notice_key(crypto: &RingPairingCrypto, key_dir: &std::path::Path) {
    let path = key_dir.join(NOTICE_ID_FILE);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    if let Some(stale) = PeerId::from_hex(text.trim()) {
        let _ = crypto.forget(&stale);
    }
    let _ = std::fs::remove_file(&path);
}

fn forget_notice_key(crypto: &RingPairingCrypto, key_dir: &std::path::Path, id: &PeerId) {
    let _ = crypto.forget(id);
    let _ = std::fs::remove_file(key_dir.join(NOTICE_ID_FILE));
}

fn write_notice_id(key_dir: &std::path::Path, id: &PeerId) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(key_dir.join(NOTICE_ID_FILE))?;
    file.write_all(id.to_string().as_bytes())?;
    file.sync_all()
}

/// Decrements the open-connection count when a handler ends, however it ends.
struct OpenGuard<'a>(&'a AtomicUsize);

impl Drop for OpenGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn accept_loop(socket: &TcpListener, shared: &Arc<Shared>, stopping: &AtomicBool) {
    let mut handlers: Vec<JoinHandle<()>> = Vec::new();
    while !stopping.load(Ordering::SeqCst) {
        handlers.retain(|h| !h.is_finished());
        match socket.accept() {
            Ok((tcp, _)) => {
                if shared.open.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    let _ = tcp.shutdown(Shutdown::Both);
                    continue;
                }
                shared.open.fetch_add(1, Ordering::SeqCst);
                let s = Arc::clone(shared);
                let spawned = std::thread::Builder::new()
                    .name("pairing-conn".into())
                    .spawn(move || {
                        let _guard = OpenGuard(&s.open);
                        handle(tcp, &s);
                    });
                match spawned {
                    Ok(h) => handlers.push(h),
                    Err(_) => {
                        shared.open.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(ACCEPT_PAUSE),
            Err(_) => std::thread::sleep(ACCEPT_PAUSE),
        }
    }
    for h in handlers {
        let _ = h.join();
    }
}

type ServerStream = StreamOwned<ServerConnection, TcpStream>;

/// A refusal decided before the loop thread: status and the wire `ref` word.
struct Early(u16, &'static str);

fn handle(tcp: TcpStream, shared: &Shared) {
    if tcp.set_nonblocking(false).is_err() || tcp.set_write_timeout(Some(BODY_TIMEOUT)).is_err() {
        return;
    }
    let Ok(conn) = ServerConnection::new(Arc::clone(&shared.config)) else {
        return;
    };
    let mut stream = StreamOwned::new(conn, tcp);
    let until = Instant::now() + HANDSHAKE_TIMEOUT;
    while stream.conn.is_handshaking() {
        if arm(&stream.sock, until).is_err() || stream.conn.complete_io(&mut stream.sock).is_err() {
            return;
        }
    }
    let Some(sni) = stream.conn.server_name().map(str::to_owned) else {
        return;
    };
    let answer = match read_request(&mut stream, shared, &sni) {
        Ok(out) => out,
        Err(Early(status, word)) => {
            respond(
                &mut stream,
                status,
                &refusal_body(Refusal::SchemaRefused, word),
            );
            drain(&mut stream);
            return;
        }
    };
    respond(&mut stream, answer.status, &answer.body);
    drain(&mut stream);
}

fn read_request(stream: &mut ServerStream, shared: &Shared, sni: &str) -> Result<Outbound, Early> {
    let until = Instant::now() + HEADER_TIMEOUT;
    let sock = stream.sock.try_clone().map_err(|_| Early(400, "header"))?;
    let (head, mut body) =
        read_head(stream, Some((&sock, until))).map_err(|_| Early(400, "header"))?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Early(400, "request"));
    };
    if method != "GET" && method != "POST" {
        return Err(Early(405, "method"));
    }
    if version != "HTTP/1.1" {
        return Err(Early(400, "version"));
    }
    let headers = Headers::parse(lines).ok_or(Early(400, "header"))?;
    if headers.transfer_encoding {
        return Err(Early(400, "transfer-encoding"));
    }
    let now = (shared.now_ms)();
    let channel = {
        let routes = shared.routes.read().map_err(|_| Early(404, "route"))?;
        channel_of(&routes, sni, now).map(|(c, _)| c)
    };
    let Some(channel) = channel else {
        return Err(Early(404, "route"));
    };
    let (route, path) = match (method, path, channel) {
        ("GET", PATH_HELLO, Channel::Offer) => (InboundRoute::Offer, InboundPath::Hello),
        ("GET", PATH_PIN, Channel::Offer) => return Ok(pin_poll(shared)),
        ("GET", PATH_NOTICE, Channel::Notice(id)) => {
            (InboundRoute::Notice(id), InboundPath::Notice)
        }
        ("POST", PATH_MESSAGE, Channel::Offer) => (InboundRoute::Offer, InboundPath::Message),
        ("POST", PATH_MESSAGE, Channel::Pairing(id)) => {
            (InboundRoute::Pairing(id), InboundPath::Message)
        }
        ("POST", PATH_MESSAGE, Channel::Notice(id)) => {
            (InboundRoute::Notice(id), InboundPath::Message)
        }
        ("POST", PATH_LOG, Channel::Pairing(id)) => (InboundRoute::Pairing(id), InboundPath::Log),
        _ => return Err(Early(404, "route")),
    };
    if method == "POST" {
        let length = match headers.length {
            Length::Value(n) => n,
            Length::Absent | Length::Bad => return Err(Early(411, "length")),
        };
        if length > MAX_BODY_BYTES {
            return Err(Early(413, "body"));
        }
        if headers.content_type.as_deref() != Some(JSON) {
            return Err(Early(415, "content-type"));
        }
        if body.len() > length {
            return Err(Early(400, "body"));
        }
        let until = Instant::now() + BODY_TIMEOUT;
        read_exact_more(stream, &mut body, length, Some((&sock, until)))
            .map_err(|_| Early(400, "body"))?;
    } else {
        body.clear();
    }
    let (tx, rx) = sync_channel(1);
    let inbound = Inbound {
        route,
        path,
        body,
        reply: tx,
    };
    match shared.inbox.try_send(inbound) {
        Ok(()) => {}
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
            return Ok(busy());
        }
    }
    Ok(rx
        .recv_timeout(LOOP_REPLY_TIMEOUT)
        .unwrap_or_else(|_| busy()))
}

fn busy() -> Outbound {
    Outbound {
        status: 503,
        body: refusal_body(Refusal::RateLimited, "loop"),
    }
}

fn pin_poll(shared: &Shared) -> Outbound {
    let Some(slot) = shared.pin.as_ref() else {
        return Outbound {
            status: 404,
            body: Vec::new(),
        };
    };
    match slot.wait(shared.pin_wait) {
        Some(body) => Outbound { status: 200, body },
        None => Outbound {
            status: 204,
            body: Vec::new(),
        },
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Writes one response with `Content-Length` and `Connection: close`, then the TLS close. A 4xx
/// or 5xx without a body gets a wire `refusal` that echoes nothing.
fn respond(stream: &mut ServerStream, status: u16, body: &[u8]) {
    let filled;
    let body = if status >= 400 && body.is_empty() {
        let refusal = match status {
            404 => Refusal::StateRefused,
            409 => Refusal::StateRefused,
            _ => Refusal::SchemaRefused,
        };
        filled = refusal_body(refusal, "route");
        filled.as_slice()
    } else {
        body
    };
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    if !body.is_empty() {
        head.push_str(&format!("Content-Type: {JSON}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    if stream.write_all(&out).is_err() {
        return;
    }
    stream.conn.send_close_notify();
    let _ = stream.flush();
}

/// Reads and drops at most 131,074 bytes within 1 s, so the peer reads the answer before the
/// connection closes; then closes.
fn drain(stream: &mut ServerStream) {
    let until = Instant::now() + DRAIN_TIME;
    let mut seen = 0usize;
    let mut buf = [0u8; 8192];
    while seen < DRAIN_BYTES {
        if arm(&stream.sock, until).is_err() {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => seen += n,
        }
    }
    let _ = stream.sock.shutdown(Shutdown::Both);
}

/// The loop thread's half: answers one inbound request with the node's Core and hands the answer
/// back to the listener. Hello reads the open offer of `ceremony`; message and notice go through
/// [`Core::pairing_inbound`]; the log route goes through [`Core::peer_log_inbound`].
pub fn serve_one(
    core: &Core,
    crypto: &dyn PairingCrypto,
    notices: &dyn PairingNoticeStore,
    ceremony: Option<&mut Ceremony>,
    state: &mut PairingLoop,
    inbound: Inbound,
) {
    let out = match inbound.path {
        InboundPath::Hello => hello_answer(core, ceremony.as_deref()),
        InboundPath::Message | InboundPath::Notice => {
            let body: &[u8] = if inbound.path == InboundPath::Notice {
                &[]
            } else {
                &inbound.body
            };
            match core.pairing_inbound(crypto, notices, ceremony, state, inbound.route, body) {
                Ok(outcome) => Outbound {
                    status: outcome.status(),
                    body: outcome.body().to_vec(),
                },
                Err(_) => busy(),
            }
        }
        InboundPath::Log => {
            match core.peer_log_inbound(crypto, state, inbound.route, &inbound.body) {
                Ok(outcome) => Outbound {
                    status: outcome.status(),
                    body: outcome.body().to_vec(),
                },
                Err(_) => busy(),
            }
        }
    };
    let _ = inbound.reply.send(out);
}

fn hello_answer(core: &Core, ceremony: Option<&Ceremony>) -> Outbound {
    let not_found = Outbound {
        status: 404,
        body: Vec::new(),
    };
    let Some(Ceremony::Issuer(c)) = ceremony else {
        return not_found;
    };
    match core.pairing_offer_hello(c.pairing_id()) {
        Ok(Some(h)) => Outbound {
            status: 200,
            body: pairing_wire::encode_hello(&h.offer_id, &h.issuer_pub, h.expires_at),
        },
        Ok(None) => not_found,
        Err(_) => busy(),
    }
}
