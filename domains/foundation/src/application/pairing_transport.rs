//! Peer pairing transport (ADR 0159, Slice 8c): the ports a transport adapter implements
//! ([`PairingTransport`], [`PairingNoticeStore`]), the route an inbound request took
//! ([`InboundRoute`]), the route table a listener selects keys from ([`RouteTable`]) and the
//! heartbeat loop over them ([`Core::pairing_tick`], [`Core::pairing_inbound`]).
//!
//! Bytes, endpoints and keys only: no socket, no TLS, no thread and no clock of its own here; the
//! adapter owns the wire. The loop sends only signed heartbeats and pushes only signed notices, and
//! it processes only what verifies under the pinned key, through the 8b service. One pairing's
//! failure is one line for that pairing and never stops the others. A message from the unpinned
//! notice route counts only when it is a `revoke`; everything else from there is ignored with zero
//! writes (D18). Slice 8d (work #299): an active joiner pairing runs the peer log exchange of
//! `peer_log_sync` first and heartbeats only while `key_pinned`, after a failed exchange, while its
//! slots are unbound, or to fetch an owed grant. The tick writes no liveness row of its own: 8c
//! D13(a) is subsumed by the runtime's own heartbeat rows, and D13(b) stays withdrawn.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use endora_kernel::AppError;

use super::core::Core;
use super::owner::OwnerProof;
use super::pairing::{
    Ceremony, OfferHello, PairingCrypto, corrupt, live_notice, not_found, not_live,
    placeholder_sig, sign_message,
};
use crate::domain::pairing::endpoint::{self, PeerEndpoint, TlsRequirement};
use crate::domain::pairing::{
    Accepted, EffectClass, EpochSeconds, HeartbeatRole, HeartbeatStatus, MAX_COUNTER, Message,
    PairingState, PeerId, PublicKey, Refusal, Role, Version, parse,
};
use crate::infrastructure::{SCHEMA_VERSION, StoredPairing, pairing_wire};

type Res<T> = Result<T, AppError>;

/// The largest body either side sends or accepts, in bytes (the #296 decode cap, at the door).
pub const MAX_BODY_BYTES: usize = 65_536;
/// How often `serve` runs [`Core::pairing_tick`] (the #287 heartbeat interval).
pub const HEARTBEAT_EVERY_MS: i64 = 60_000;
/// A kept revoke notice lives this long after the pairing's `ended_ms`, on both sides (D18).
pub const NOTICE_LIFETIME_MS: i64 = 7 * 86_400_000;
/// At most this many message exchanges per pairing per tick.
const MAX_EXCHANGES: usize = 4;
/// The `ref` of a refusal the message route sends.
const MESSAGE_REF: &str = "message";

/// Why a transport step failed. Carries no address, key, code or body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// The name did not resolve.
    ResolveFailed,
    /// An address the name resolved to is not in scope.
    ScopeRefused,
    /// No address accepted the connection.
    ConnectFailed,
    /// The handshake was refused: an unknown name, a forgotten key, not TLS 1.3.
    TlsFailed,
    /// The peer's raw public key is not the pinned one.
    PinMismatch,
    /// Any 3xx.
    RedirectRefused,
    /// More than 65,536 bytes, either way.
    BodyTooLarge,
    /// Framing, chunked encoding, the content type, or a malformed hello body.
    BadResponse,
    /// A status the route does not allow.
    StatusRefused,
    /// A timeout, a reset or a short read.
    IoFailed,
}

impl TransportError {
    /// The fixed code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ResolveFailed => "TRANSPORT_RESOLVE_FAILED",
            Self::ScopeRefused => "ENDPOINT_SCOPE_REFUSED",
            Self::ConnectFailed => "TRANSPORT_CONNECT_FAILED",
            Self::TlsFailed => "TRANSPORT_TLS_FAILED",
            Self::PinMismatch => "TLS_PIN_MISMATCH",
            Self::RedirectRefused => "TRANSPORT_REDIRECT_REFUSED",
            Self::BodyTooLarge => "TRANSPORT_BODY_TOO_LARGE",
            Self::BadResponse => "TRANSPORT_BAD_RESPONSE",
            Self::StatusRefused => "TRANSPORT_STATUS_REFUSED",
            Self::IoFailed => "TRANSPORT_IO_FAILED",
        }
    }
}

/// Which key the channel must present. The ceremony POST is pinned too: `issuer` is the hello's
/// `issuer_pub`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// The open offer's channel, pinned to the key the hello named.
    Offer {
        /// The issuer's key from the hello.
        issuer: PublicKey,
    },
    /// A live pairing's channel, pinned to the peer's key.
    Pinned {
        /// The peer (its id names the channel).
        peer: PeerId,
        /// The pinned key.
        key: PublicKey,
    },
}

/// What came back on the message route: the HTTP status and at most 65,536 body bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The status.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
}

/// Which route an inbound request took: fixed by the handshake (the SNI name), never by a path.
/// Declared here because [`Core::pairing_inbound`] takes it; the adapter imports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundRoute {
    /// The open offer's name.
    Offer,
    /// A live pairing's name (its record id).
    Pairing(i64),
    /// A revoked pairing's name while its notice is kept (its record id).
    Notice(i64),
}

/// Why a notice store step failed. Carries no id, path or byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeStoreError {
    /// A notice is already kept for that pairing.
    Exists,
    /// More than 65,536 bytes.
    TooLarge,
    /// A symlink, a loose mode, or a directory that is not private.
    Unsafe,
    /// Any other file error.
    Io,
}

impl NoticeStoreError {
    /// The fixed code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Exists => "NOTICE_EXISTS",
            Self::TooLarge => "NOTICE_TOO_LARGE",
            Self::Unsafe => "NOTICE_UNSAFE",
            Self::Io => "NOTICE_IO",
        }
    }
}

/// Where a signed `revoke` waits between processes: `pair revoke` writes it, `serve` serves or
/// pushes it. Bytes only.
pub trait PairingNoticeStore {
    /// Creates the notice for `own_id`.
    ///
    /// # Errors
    /// `Exists` when one is there, `TooLarge` above 65,536 bytes, `Unsafe` or `Io`.
    fn put(&self, own_id: &PeerId, bytes: &[u8]) -> Result<(), NoticeStoreError>;
    /// The kept bytes, `None` when there is none.
    ///
    /// # Errors
    /// `Unsafe` for a symlink or a loose file mode, `TooLarge` or `Io`.
    fn get(&self, own_id: &PeerId) -> Result<Option<Vec<u8>>, NoticeStoreError>;
    /// Deletes it; absent is not an error.
    ///
    /// # Errors
    /// `Unsafe` or `Io`.
    fn remove(&self, own_id: &PeerId) -> Result<(), NoticeStoreError>;
}

/// The pairing transport: bytes in, bytes out. The adapter owns sockets, TLS and HTTP.
pub trait PairingTransport {
    /// `GET /v1/pairing/hello` on an unpinned channel; `Ok` only when the TLS key equals the
    /// hello's `issuer_pub`.
    ///
    /// # Errors
    /// The step that failed; a malformed hello is `BadResponse`.
    fn hello(&self, endpoint: &PeerEndpoint) -> Result<OfferHello, TransportError>;
    /// `POST /v1/pairing/message` on a channel pinned per `route`.
    ///
    /// # Errors
    /// The step that failed.
    fn send(
        &self,
        endpoint: &PeerEndpoint,
        route: &Route,
        body: &[u8],
    ) -> Result<Reply, TransportError>;
    /// `GET /v1/pairing/pin`, pinned to the offer key: `None` while the owner has not decided.
    ///
    /// # Errors
    /// The step that failed.
    fn poll_pin(
        &self,
        endpoint: &PeerEndpoint,
        issuer: &PublicKey,
    ) -> Result<Option<Vec<u8>>, TransportError>;
    /// `GET /v1/pairing/notice`, unpinned, only after `PinMismatch`: the body of a 410, if any.
    /// The caller accepts it only as a `Message::Revoke`.
    ///
    /// # Errors
    /// The step that failed.
    fn fetch_notice(
        &self,
        endpoint: &PeerEndpoint,
        peer: &PeerId,
    ) -> Result<Option<Vec<u8>>, TransportError>;
    /// `POST /v1/pairing/log` on a channel pinned per `route` (Slice 8d): the joiner's frame
    /// out, the issuer's frame or a refusal back. A transport without the log route refuses.
    ///
    /// # Errors
    /// The step that failed.
    fn send_log(
        &self,
        endpoint: &PeerEndpoint,
        route: &Route,
        body: &[u8],
    ) -> Result<Reply, TransportError> {
        let _ = (endpoint, route, body);
        Err(TransportError::StatusRefused)
    }
}

/// One name a listener answers: the record, its own identity, and, for a revoked pairing, when
/// its kept notice stops being served (the listener then signs with its notice key, never with
/// the forgotten pairing key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    /// The pairing record.
    pub pairing_id: i64,
    /// Its own id (the name is `OWN_ID.pairing.invalid`).
    pub own_id: PeerId,
    /// Its own public key.
    pub own_pub: PublicKey,
    /// `Some(until_ms)` for a revoked pairing whose notice is kept until then.
    pub notice_until_ms: Option<i64>,
}

/// What a listener may answer, refreshed by the loop thread from the store (D19).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteTable {
    /// The open offer of a running `pair start`, if any.
    pub offer: Option<RouteEntry>,
    /// Every live pairing with its key present, and every revoked one with a kept notice.
    pub pairings: Vec<RouteEntry>,
}

/// What [`Core::pairing_inbound`] decided; the adapter maps it to one status (2.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboundOutcome {
    /// 200 with this body (`join_accept`, the issuer's signed heartbeat).
    Reply(Vec<u8>),
    /// 204: accepted, nothing to say.
    Accepted,
    /// 400: the bytes did not parse (the wire refusal).
    ParseRefused(Vec<u8>),
    /// 403: the decision refused (the wire refusal).
    Refused(Vec<u8>),
    /// 410: the pairing is revoked; the signed `revoke` it keeps.
    RevokedNotice(Vec<u8>),
    /// 403: `owner_confirm` bytes (wire `OWNER_PROOF_REQUIRED`).
    OwnerConfirmRefused(Vec<u8>),
    /// 404: no such pairing or offer.
    NotFound,
    /// 409: a store conflict.
    Conflict,
    /// The log route's answer (Slice 8d): 200 with the issuer's frame, or a refusal status with
    /// the unsigned refusal body.
    Log {
        /// The status of the code.
        status: u16,
        /// The frame or the refusal body.
        body: Vec<u8>,
    },
}

impl InboundOutcome {
    /// The HTTP status of 2.2.
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Reply(_) => 200,
            Self::Accepted => 204,
            Self::ParseRefused(_) => 400,
            Self::Refused(_) | Self::OwnerConfirmRefused(_) => 403,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::RevokedNotice(_) => 410,
            Self::Log { status, .. } => *status,
        }
    }

    /// The body to send (empty for 204, 404 and 409).
    #[must_use]
    pub fn body(&self) -> &[u8] {
        match self {
            Self::Reply(b)
            | Self::ParseRefused(b)
            | Self::Refused(b)
            | Self::RevokedNotice(b)
            | Self::OwnerConfirmRefused(b)
            | Self::Log { body: b, .. } => b,
            Self::Accepted | Self::NotFound | Self::Conflict => &[],
        }
    }
}

/// One changed outcome of a tick, for one pairing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TickLine {
    /// The pairing's outcome differs from the one the previous tick printed.
    Changed {
        /// The record.
        pairing_id: i64,
        /// What happened, with a fixed code and no input.
        text: String,
    },
}

impl fmt::Display for TickLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Changed { pairing_id, text } => write!(f, "pairing {pairing_id}: {text}"),
        }
    }
}

/// The loop's memory in one process: the last counter sent per pairing (D12, shared by
/// heartbeats and log frames), the last line printed per pairing, and (Slice 8d) what this side
/// learned of each link and, as issuer, the joiner's grant ack and the head grant's offers. Lost
/// on restart, which is safe: counters follow the clock, links start with a probe, and an
/// unacked grant is offered again from the store.
#[derive(Debug, Default)]
pub struct PairingLoop {
    sent: BTreeMap<i64, i64>,
    last_line: BTreeMap<i64, String>,
    pub(super) learned_ack: BTreeMap<i64, i64>,
    pub(super) offer: BTreeMap<i64, OfferState>,
    pub(super) links: BTreeMap<i64, Link>,
    pub(super) offers: u64,
}

/// The issuer's memory of the head grant of one pairing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum OfferState {
    /// Offered `n` times, the last at `last_ms`.
    Offered {
        /// The grant's id.
        grant_id: String,
        /// Offers so far.
        n: u32,
        /// When it was last offered.
        last_ms: i64,
    },
    /// Its stored reference does not match its notice: never signed or offered.
    Fault {
        /// The grant's id.
        grant_id: String,
    },
}

/// What a sender learned from the last frame of the peer it applied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Link {
    /// The peer's cursor for this side's rows.
    pub(super) after: Option<i64>,
    /// The peer's accept set.
    pub(super) accept: Option<Vec<(String, String)>>,
}

impl PairingLoop {
    /// An empty loop memory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Head grant notices offered by this process (issuer side).
    #[must_use]
    pub const fn offers(&self) -> u64 {
        self.offers
    }

    /// The joiner's grant ack this process learned from an applied frame, if any.
    #[must_use]
    pub fn learned_ack(&self, pairing_id: i64) -> Option<i64> {
        self.learned_ack.get(&pairing_id).copied()
    }

    /// `max(now_ms, last_sent + 1)`, within the wire's counter range (D12).
    pub(super) fn next_counter(&mut self, pairing_id: i64, now_ms: i64) -> i64 {
        let last = self.sent.get(&pairing_id).copied().unwrap_or(0);
        let next = now_ms.max(last.saturating_add(1)).clamp(1, MAX_COUNTER);
        self.sent.insert(pairing_id, next);
        next
    }

    fn changed(&mut self, pairing_id: i64, text: String) -> Option<TickLine> {
        if self.last_line.get(&pairing_id) == Some(&text) {
            return None;
        }
        self.last_line.insert(pairing_id, text.clone());
        Some(TickLine::Changed { pairing_id, text })
    }
}

/// The canonical wire refusal `{"code","ref","type":"refusal","v":1}`; it never echoes input.
#[must_use]
pub fn refusal_body(refusal: Refusal, reference: &str) -> Vec<u8> {
    pairing_wire::encode(&Message::Refusal {
        code: refusal.code().to_owned(),
        reference: reference.to_owned(),
    })
}

/// The refusal code of a wire refusal body, if it is one.
fn refusal_code(body: &[u8]) -> Option<String> {
    match pairing_wire::decode(body).and_then(|w| parse(&w)) {
        Ok(Message::Refusal { code, .. }) => Some(code),
        _ => None,
    }
}

pub(super) fn unreachable_line(e: TransportError) -> String {
    format!("peer unreachable ({})", e.code())
}

pub(super) fn error_line(e: &AppError) -> String {
    let code = match e {
        AppError::Conflict { code, .. } => code,
        AppError::NotFound { .. } => "not-found",
        AppError::BadRequest { .. } => "bad-request",
        _ => "store-error",
    };
    format!("not processed ({code})")
}

/// What an unauthenticated channel said, ignored: authority never arrives there (B4).
const IGNORED: &str = "peer unreachable (TLS_PIN_MISMATCH)";

impl Core {
    /// The table a listener selects keys from: the open offer `offer` (a running `pair start`)
    /// while it has not ended and its key is present; every `key_pinned` or `active` pairing whose
    /// key is present; every revoked pairing whose notice is kept, until 7 days after `ended_ms`.
    ///
    /// # Errors
    /// A store failure.
    pub fn pairing_routes(
        &self,
        crypto: &dyn PairingCrypto,
        notices: &dyn PairingNoticeStore,
        offer: Option<i64>,
    ) -> Res<RouteTable> {
        let now = self.now_ms();
        let mut table = RouteTable::default();
        for p in self.store().pairings()? {
            let entry = |notice_until_ms| RouteEntry {
                pairing_id: p.id,
                own_id: p.own_id,
                own_pub: p.own_pub.clone(),
                notice_until_ms,
            };
            if offer == Some(p.id) && !p.ended() && crypto.has_key(&p.own_id) {
                table.offer = Some(entry(None));
            }
            match p.state {
                PairingState::KeyPinned | PairingState::Active if crypto.has_key(&p.own_id) => {
                    table.pairings.push(entry(None));
                }
                PairingState::Revoked => {
                    let until = p.ended_ms.map(|e| e.saturating_add(NOTICE_LIFETIME_MS));
                    if let Some(until) = until.filter(|u| now < *u) {
                        if matches!(notices.get(&p.own_id), Ok(Some(_))) {
                            table.pairings.push(entry(Some(until)));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(table)
    }

    /// What `GET /v1/pairing/hello` answers for the offer `pairing_id`: its id, key and end,
    /// while the offer is open and its code unused; `None` otherwise (404).
    ///
    /// # Errors
    /// A store failure.
    pub fn pairing_offer_hello(&self, pairing_id: i64) -> Res<Option<OfferHello>> {
        let now = self.now_ms();
        Ok(self.store().pairing(pairing_id)?.and_then(|p| {
            (p.role == Role::Issuer
                && p.state == PairingState::CodeIssued
                && !p.consumed
                && now < p.expires_ms)
                .then(|| OfferHello {
                    offer_id: p.offer_id,
                    issuer_pub: p.issuer_pub,
                    expires_at: EpochSeconds(p.expires_ms.div_euclid(1000)),
                })
        }))
    }

    /// One round (no owner: it sends only signed heartbeats and frames, pushes only signed
    /// notices and processes only what verifies). (1) The 8b sweep; then per pairing, in id
    /// order, each in its own error scope: (2) a joiner pairing that is `key_pinned` sends a
    /// heartbeat on its pinned route and processes the reply, or, on `PinMismatch`, fetches the
    /// notice and counts it only as a verified `revoke`; (3) an `active` joiner pairing runs up to
    /// [`super::MAX_LOG_EXCHANGES`] peer log exchanges (Slice 8d), heartbeating only when its
    /// slots are unbound, after a failed exchange (which also hears a revoke), or to fetch an
    /// owed grant; (4) a revoked pairing's kept notice is pushed (joiner) or dropped 7 days after
    /// `ended_ms` (either side). Returns the lines whose text changed.
    ///
    /// # Errors
    /// Only a failure of step (1); a pairing's own failure is a line.
    pub fn pairing_tick(
        &self,
        crypto: &dyn PairingCrypto,
        transport: &dyn PairingTransport,
        notices: &dyn PairingNoticeStore,
        state: &mut PairingLoop,
        declared: &BTreeSet<EffectClass>,
    ) -> Res<Vec<TickLine>> {
        self.sweep_pairings(Some(crypto))?;
        let mut lines = Vec::new();
        for p in self.store().pairings()? {
            let text = match (p.role, p.state) {
                (Role::Joiner, PairingState::KeyPinned | PairingState::Active)
                    if p.endpoint.is_some() =>
                {
                    Some(self.joiner_round(crypto, transport, state, declared, &p))
                }
                (_, PairingState::Revoked) => self.notice_step(transport, notices, &p),
                _ => None,
            };
            if let Some(line) = text.and_then(|t| state.changed(p.id, t)) {
                lines.push(line);
            }
        }
        Ok(lines)
    }

    /// Up to [`MAX_EXCHANGES`] heartbeats on the pinned route; a reply that carries a grant is
    /// processed and the loop sends again, unless `stop_after_grant` (the log loop then runs its
    /// next exchange, which carries the new grant ack). The line says how it ended; the flag is
    /// whether a grant was recorded.
    pub(super) fn heartbeat_exchange(
        &self,
        crypto: &dyn PairingCrypto,
        transport: &dyn PairingTransport,
        state: &mut PairingLoop,
        declared: &BTreeSet<EffectClass>,
        p: &StoredPairing,
        stop_after_grant: bool,
    ) -> (String, bool) {
        let Some(peer) = p.peer.as_ref() else {
            return ("not pinned".to_owned(), false);
        };
        let Some(ep) = p
            .endpoint
            .as_deref()
            .and_then(|t| endpoint::parse(t, TlsRequirement::Required).ok())
        else {
            return (unreachable_line(TransportError::BadResponse), false);
        };
        let route = Route::Pinned {
            peer: peer.peer_id,
            key: peer.peer_pub.clone(),
        };
        let mut recorded = false;
        for _ in 0..MAX_EXCHANGES {
            let bytes = match self.signed_heartbeat(crypto, state, p, peer.peer_id) {
                Ok(b) => b,
                Err(e) => return (error_line(&e), recorded),
            };
            let reply = match transport.send(&ep, &route, &bytes) {
                Ok(reply) => reply,
                Err(TransportError::PinMismatch) => {
                    let line = match transport.fetch_notice(&ep, &peer.peer_id) {
                        Ok(Some(body)) => self.counted_revoke(crypto, declared, p.id, &body),
                        Ok(None) | Err(_) => IGNORED.to_owned(),
                    };
                    return (line, recorded);
                }
                Err(e) => return (unreachable_line(e), recorded),
            };
            match reply.status {
                200 => {
                    match self.process_pairing_message(crypto, None, p.id, declared, &reply.body) {
                        Ok(done) if done.decision.outcome == Ok(Accepted::GrantRecorded) => {
                            recorded = true;
                            if stop_after_grant {
                                return (format!("{} (200)", done.decision.code()), true);
                            }
                        }
                        Ok(done) => return (format!("{} (200)", done.decision.code()), recorded),
                        Err(e) => return (error_line(&e), recorded),
                    }
                }
                204 => return ("accepted (204)".to_owned(), recorded),
                410 => {
                    return (
                        self.counted_revoke(crypto, declared, p.id, &reply.body),
                        recorded,
                    );
                }
                status => {
                    let code = refusal_code(&reply.body).unwrap_or_else(|| "refused".to_owned());
                    return (format!("{code} ({status})"), recorded);
                }
            }
        }
        ("the exchange limit was reached".to_owned(), recorded)
    }

    /// A 410 body, counted only as a `revoke` that verifies under the pinned key; anything else
    /// is ignored with zero writes (D18, B4).
    fn counted_revoke(
        &self,
        crypto: &dyn PairingCrypto,
        declared: &BTreeSet<EffectClass>,
        pairing_id: i64,
        body: &[u8],
    ) -> String {
        let is_revoke = matches!(
            pairing_wire::decode(body).and_then(|w| parse(&w)),
            Ok(Message::Revoke { .. })
        );
        if !is_revoke {
            return IGNORED.to_owned();
        }
        match self.process_pairing_message(crypto, None, pairing_id, declared, body) {
            Ok(done) => format!("{} (410)", done.decision.code()),
            Err(e) => error_line(&e),
        }
    }

    /// The one push `pair revoke` makes right after a joiner revoke: step (4) of the tick for
    /// this pairing only (one POST on its pinned route, no heartbeat to any other pairing). `None`
    /// when there is nothing to push.
    ///
    /// # Errors
    /// A store failure.
    pub fn pairing_push_notice(
        &self,
        transport: &dyn PairingTransport,
        notices: &dyn PairingNoticeStore,
        pairing_id: i64,
    ) -> Res<Option<String>> {
        Ok(self
            .store()
            .pairing(pairing_id)?
            .filter(|p| p.state == PairingState::Revoked)
            .and_then(|p| self.notice_step(transport, notices, &p)))
    }

    /// Step (4) for one revoked pairing: drop a notice 7 days after `ended_ms`; a joiner pushes
    /// its notice on the pinned route and drops it on 204 or 410.
    fn notice_step(
        &self,
        transport: &dyn PairingTransport,
        notices: &dyn PairingNoticeStore,
        p: &StoredPairing,
    ) -> Option<String> {
        let ended = p.ended_ms?;
        let bytes = match notices.get(&p.own_id) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return None,
            Err(e) => return Some(format!("notice not read ({})", e.code())),
        };
        if self.now_ms() >= ended.saturating_add(NOTICE_LIFETIME_MS) {
            return Some(match notices.remove(&p.own_id) {
                Ok(()) => "notice expired".to_owned(),
                Err(e) => format!("notice not removed ({})", e.code()),
            });
        }
        if p.role != Role::Joiner {
            return None;
        }
        let peer = p.peer.as_ref()?;
        let ep = endpoint::parse(p.endpoint.as_deref()?, TlsRequirement::Required).ok()?;
        let route = Route::Pinned {
            peer: peer.peer_id,
            key: peer.peer_pub.clone(),
        };
        Some(match transport.send(&ep, &route, &bytes) {
            Ok(r) if r.status == 204 || r.status == 410 => {
                let _ = notices.remove(&p.own_id);
                format!("peer notified ({})", r.status)
            }
            Ok(r) => format!("notice refused ({}); it waits", r.status),
            Err(e) => format!("{}; the notice waits", unreachable_line(e)),
        })
    }

    /// This machine's signed heartbeat for one pinned pairing (D12 counter).
    pub(super) fn signed_heartbeat(
        &self,
        crypto: &dyn PairingCrypto,
        state: &mut PairingLoop,
        p: &StoredPairing,
        peer: PeerId,
    ) -> Res<Vec<u8>> {
        let now = self.now_ms();
        let software_version = Version::from_wire(env!("CARGO_PKG_VERSION"))
            .ok_or_else(|| corrupt("the software version"))?;
        let unsigned = Message::Heartbeat {
            node_id: p.own_id,
            peer_id: peer,
            counter: state.next_counter(p.id, now),
            sent_at: EpochSeconds(now.div_euclid(1000)),
            software_version,
            schema_version: SCHEMA_VERSION,
            role: match p.role {
                Role::Issuer => HeartbeatRole::Owner,
                Role::Joiner => HeartbeatRole::Watch,
            },
            status: HeartbeatStatus::Ok,
            sig: placeholder_sig()?,
        };
        sign_message(crypto, &p.own_id, unsigned)
    }

    /// The notice a revoked pairing keeps, while it lives.
    fn kept_notice(&self, notices: &dyn PairingNoticeStore, p: &StoredPairing) -> Option<Vec<u8>> {
        let until = p.ended_ms?.saturating_add(NOTICE_LIFETIME_MS);
        if p.state != PairingState::Revoked || self.now_ms() >= until {
            return None;
        }
        notices.get(&p.own_id).ok().flatten()
    }

    /// The listening side of `POST /v1/pairing/message` (and of the notice route) after the
    /// adapter's checks. The bytes are parsed first (a parse refusal writes nothing);
    /// `owner_confirm` is refused; an ended pairing writes nothing (its kept notice, if any, is
    /// the answer); otherwise the 8b service decides and a `HEARTBEAT_OK` is answered with this
    /// machine's own signed heartbeat. Grants are never declared here: an issuer receives none.
    ///
    /// # Errors
    /// A store or crypto failure other than a refusal, a missing record or a conflict.
    pub fn pairing_inbound(
        &self,
        crypto: &dyn PairingCrypto,
        notices: &dyn PairingNoticeStore,
        ceremony: Option<&mut Ceremony>,
        state: &mut PairingLoop,
        route: InboundRoute,
        bytes: &[u8],
    ) -> Res<InboundOutcome> {
        let (pairing_id, ceremony) = match route {
            InboundRoute::Notice(id) => {
                let kept = self
                    .store()
                    .pairing(id)?
                    .and_then(|p| self.kept_notice(notices, &p));
                return Ok(kept.map_or(InboundOutcome::NotFound, InboundOutcome::RevokedNotice));
            }
            InboundRoute::Pairing(id) => (id, None),
            InboundRoute::Offer => {
                let id = match ceremony.as_deref() {
                    Some(Ceremony::Issuer(c)) => c.pairing_id(),
                    _ => return Ok(InboundOutcome::NotFound),
                };
                (id, ceremony)
            }
        };
        let Some(stored) = self.store().pairing(pairing_id)? else {
            return Ok(InboundOutcome::NotFound);
        };
        let message = match pairing_wire::decode(bytes).and_then(|w| parse(&w)) {
            Ok(m) => m,
            Err(r) => return Ok(InboundOutcome::ParseRefused(refusal_body(r, MESSAGE_REF))),
        };
        if matches!(message, Message::OwnerConfirm { .. }) {
            return Ok(InboundOutcome::OwnerConfirmRefused(refusal_body(
                Refusal::OwnerProofRequired,
                MESSAGE_REF,
            )));
        }
        if stored.ended() && !matches!(message, Message::Refusal { .. }) {
            return Ok(match self.kept_notice(notices, &stored) {
                Some(notice) => InboundOutcome::RevokedNotice(notice),
                None => InboundOutcome::Refused(refusal_body(Refusal::StateRefused, MESSAGE_REF)),
            });
        }
        let done = match self.process_pairing_message(
            crypto,
            ceremony,
            pairing_id,
            &BTreeSet::new(),
            bytes,
        ) {
            Ok(done) => done,
            Err(AppError::NotFound { .. }) => return Ok(InboundOutcome::NotFound),
            Err(AppError::Conflict { .. }) => return Ok(InboundOutcome::Conflict),
            Err(e) => return Err(e),
        };
        Ok(match done.decision.outcome {
            Ok(Accepted::HeartbeatOk) => {
                let peer = stored
                    .peer
                    .as_ref()
                    .map(|x| x.peer_id)
                    .ok_or_else(not_found)?;
                // Slice 8d: an issuer answers with the head grant notice when it is owed and
                // offerable (once per cooldown), instead of its heartbeat.
                if let Some(notice) = self.offer_head(crypto, state, &stored)? {
                    return Ok(InboundOutcome::Reply(notice));
                }
                InboundOutcome::Reply(self.signed_heartbeat(crypto, state, &stored, peer)?)
            }
            Ok(_) => done
                .reply
                .map_or(InboundOutcome::Accepted, InboundOutcome::Reply),
            Err(r) => InboundOutcome::Refused(refusal_body(r, MESSAGE_REF)),
        })
    }

    /// The signed `revoke` for the live pairing with `peer`, made while its key exists so a
    /// transport can deliver it after `pair_revoke` forgets the key (owner only). Writes nothing.
    /// `None` when the key is already gone. `pair_revoke` returns the same notice in
    /// `Revoked::notice`.
    ///
    /// ```compile_fail
    /// // An actor of any kind is not an OwnerProof: this does not compile.
    /// use endora_foundation::{application::{Core, PairingCrypto}, domain::{Actor, pairing::PeerId}};
    /// fn spoof(core: &Core, crypto: &dyn PairingCrypto) {
    ///     let me = Actor::capability("agent").unwrap();
    ///     let _ = core.pair_revoke_notice(&me, crypto, PeerId([0; 16]));
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// // Nor can an OwnerProof be built by hand (its field is private).
    /// use endora_foundation::{application::{Core, OwnerProof, PairingCrypto}, domain::pairing::PeerId};
    /// fn forge(core: &Core, crypto: &dyn PairingCrypto) {
    ///     let proof = OwnerProof {};
    ///     let _ = core.pair_revoke_notice(&proof, crypto, PeerId([0; 16]));
    /// }
    /// ```
    ///
    /// # Errors
    /// `NotFound` for an unknown peer; `Conflict` `PAIRING_NOT_LIVE` for an ended or unpinned
    /// pairing; a store failure.
    pub fn pair_revoke_notice(
        &self,
        proof: &OwnerProof,
        crypto: &dyn PairingCrypto,
        peer: PeerId,
    ) -> Res<Option<Vec<u8>>> {
        let _owner = proof.actor();
        let stored = self.store().pairing_by_peer(&peer)?.ok_or_else(not_found)?;
        if stored.ended() {
            return Err(not_live(format!(
                "that pairing already ended at_ms {}",
                stored.ended_ms.unwrap_or(0)
            )));
        }
        if stored.peer.is_none() {
            return Err(not_live("that pairing is not pinned".to_owned()));
        }
        let floor = self.store().max_issued_seq(stored.id)?;
        Ok(live_notice(crypto, &stored, peer, self.now_ms(), floor))
    }
}
