//! Peer pairing (ADR 0159, Slice 8b): the Core service over the pure rules of
//! `domain::pairing` and the four step-14 tables.
//!
//! Every crypto and randomness step goes through the [`PairingCrypto`] port, passed as an
//! argument so `Core` holds no key and a test can pass a deterministic double. Each decision is
//! applied in ONE store transaction with its evidence row; a decision that changes nothing writes
//! nothing. Opening, confirming, revoking and binding are owner decisions (an [`OwnerProof`]);
//! a message from the network never is, and `owner_confirm` is never accepted from bytes. The
//! transport and the heartbeat loop are Slice 8c (`pairing_transport`): this module opens no
//! socket and sends nothing.

use std::collections::BTreeSet;
use std::fmt;

use endora_kernel::{AppError, RepositoryError, Reversibility};

use super::core::{Core, inputs_hash};
use super::owner::OwnerProof;
use crate::domain::pairing::endpoint::PeerEndpoint;
use crate::domain::pairing::{
    Accepted, Decision, EffectClass, EpochSeconds, GrantEvent, Label, LocalEvent, MAX_COUNTER, Mac,
    Message, NodeSnapshot, Nonce, OfferId, OfferView, PairingRules, PairingState, PeerId,
    PeerNotice, ProofFacts, ProofVerdict, PublicKey, Refusal, RevokeReason, Role, SigVerdict,
    Signature, apply_local, apply_local_grant, decide, parse,
};
use crate::domain::responsibility::Node;
use crate::domain::{Actor, Evidence, Kind};
use crate::infrastructure::{
    ApplyDecisionOutcome, GrantDirection, GrantIssue, NewGrant, NewPairing, PairingWrite,
    PinnedPeer, RevokeOrigin, RevokeStoreOutcome, SlotBinding, StoredPairing, pairing_wire,
    sha256_hex,
};

type Res<T> = Result<T, AppError>;

/// The `AppError::Conflict` code when a pairing is not live (ended, unpinned or not active).
pub const PAIRING_NOT_LIVE: &str = "pairing-not-live";
/// The `AppError::Conflict` code when a grant names a responsibility this node does not hold (D14).
pub const PAIRING_GRANT_UNKNOWN_RESPONSIBILITY: &str = "pairing-grant-unknown-responsibility";
/// The `AppError::Conflict` code when `owner_confirm` arrives as bytes (D9: it is local only).
pub const PAIRING_OWNER_CONFIRM_LOCAL_ONLY: &str = "pairing-owner-confirm-local-only";
/// The actor of evidence written for a decision the peer's message caused.
const PEER_ACTOR: &str = "pairing-peer";

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The one-time code: 16 bytes, in memory only. `Debug` prints `PairingCode(..)` and there is no
/// `Display`; [`PairingCode::render`] is called once, by `pair start`, to show it. The bytes are
/// overwritten when it is dropped.
pub struct PairingCode([u8; 16]);

impl PairingCode {
    /// The code from its 16 bytes (the crypto port draws them from the OS).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The code from the text the owner typed: `-` ignored, case folded, `I` and `L` read as
    /// `1`, `O` as `0`, exactly 26 Crockford symbols and the first at most `7`. `None` for
    /// anything else; the input is never echoed.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut value: u128 = 0;
        let mut count = 0usize;
        for c in text.bytes().filter(|b| *b != b'-') {
            let c = match c.to_ascii_uppercase() {
                b'I' | b'L' => b'1',
                b'O' => b'0',
                other => other,
            };
            let digit = CROCKFORD.iter().position(|a| *a == c)?;
            if count == 0 && digit > 7 {
                return None;
            }
            count += 1;
            if count > 26 {
                return None;
            }
            value = (value << 5) | u128::try_from(digit).ok()?;
        }
        (count == 26).then(|| Self(value.to_be_bytes()))
    }

    /// The code as 26 symbols grouped 2-4-4-4-4-4-4 with `-`.
    #[must_use]
    pub fn render(&self) -> String {
        let value = u128::from_be_bytes(self.0);
        let mut out = String::with_capacity(32);
        for k in 0..26u32 {
            if k == 2 || (k > 2 && (k - 2) % 4 == 0) {
                out.push('-');
            }
            // 130 bits: the top two are zero, so the first symbol holds three bits.
            let shift = 5 * (25 - k);
            let digit = if shift >= 128 {
                0
            } else {
                (value >> shift) & 31
            };
            out.push(char::from(CROCKFORD[usize::try_from(digit).unwrap_or(0)]));
        }
        out
    }

    /// The raw bytes, for the crypto adapter only.
    pub(crate) const fn bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingCode(..)")
    }
}

impl Drop for PairingCode {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// Why a crypto step failed. Carries no key, code, path or input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingCryptoError {
    /// The operating system's random source failed.
    Random,
    /// The key directory is missing, not private, or a symlink.
    KeyDir,
    /// A key file is not private, is a symlink, or could not be written or read.
    KeyFile,
    /// A key file is not an Ed25519 key document.
    KeyFormat,
    /// No key file for that identity.
    KeyMissing,
}

impl fmt::Display for PairingCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random => "the random source failed",
            Self::KeyDir => "the pairing key directory is not private (mode 700, not a link)",
            Self::KeyFile => {
                "a pairing key file is not private (mode 600, not a link) or unreadable"
            }
            Self::KeyFormat => "a pairing key file is not a key",
            Self::KeyMissing => "the pairing key is missing",
        })
    }
}

impl std::error::Error for PairingCryptoError {}

/// The six digits both screens show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sas(u32);

impl Sas {
    /// The SAS for a value (reduced below one million).
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value % 1_000_000)
    }
}

impl fmt::Display for Sas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:06}", self.0)
    }
}

/// A new identity: public values only (the private key stays in its file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewIdentity {
    /// The fingerprint of the key.
    pub peer_id: PeerId,
    /// The public key.
    pub public: PublicKey,
}

/// What the joiner learns from the issuer before it can prove the code (D8). Not a wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferHello {
    /// The offer's id.
    pub offer_id: OfferId,
    /// The issuer's public key.
    pub issuer_pub: PublicKey,
    /// The first second at which the offer is expired.
    pub expires_at: EpochSeconds,
}

/// Every crypto and randomness step, behind one port; the domain sees only its verdicts.
pub trait PairingCrypto {
    /// A new Ed25519 identity, its private key written to its own file.
    ///
    /// # Errors
    /// The step that failed.
    fn generate_identity(&self) -> Result<NewIdentity, PairingCryptoError>;
    /// The fingerprint of a key; `None` when it is not canonical base64url of 32 bytes.
    fn fingerprint(&self, key: &PublicKey) -> Option<PeerId>;
    /// A fresh offer id and one-time code.
    ///
    /// # Errors
    /// [`PairingCryptoError::Random`].
    fn fresh_offer(&self) -> Result<(OfferId, PairingCode), PairingCryptoError>;
    /// A fresh ceremony nonce.
    ///
    /// # Errors
    /// [`PairingCryptoError::Random`].
    fn fresh_nonce(&self) -> Result<Nonce, PairingCryptoError>;
    /// Lowercase hex SHA-256 of the code's bytes.
    fn code_digest(&self, code: &PairingCode) -> String;
    /// The join proof (`endora-join-v1`).
    fn join_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
    ) -> Mac;
    /// The accept proof (`endora-accept-v1`).
    fn accept_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        issuer_nonce: &Nonce,
    ) -> Mac;
    /// Whether a join proof matches, in constant time.
    fn check_join_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        got: &Mac,
    ) -> ProofVerdict;
    /// Whether an accept proof matches, in constant time.
    #[allow(clippy::too_many_arguments)]
    fn check_accept_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        issuer_nonce: &Nonce,
        got: &Mac,
    ) -> ProofVerdict;
    /// The short authentication string both owners compare.
    fn sas(
        &self,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        issuer_nonce: &Nonce,
    ) -> Sas;
    /// Signs `message` with the identity's private key.
    ///
    /// # Errors
    /// The key file's problem.
    fn sign(&self, signer: &PeerId, message: &[u8]) -> Result<Signature, PairingCryptoError>;
    /// Whether `sig` verifies over `message` under `key`.
    fn verify(&self, key: &PublicKey, message: &[u8], sig: &Signature) -> SigVerdict;
    /// Whether the identity's private key file is present and private.
    fn has_key(&self, signer: &PeerId) -> bool;
    /// Unlinks the identity's key file; a missing file is fine.
    ///
    /// # Errors
    /// [`PairingCryptoError::KeyFile`] when it could not be removed.
    fn forget(&self, signer: &PeerId) -> Result<(), PairingCryptoError>;
}

/// A join the issuer verified, waiting for the owner's confirmation.
struct PendingJoin {
    joiner_pub: PublicKey,
    label: Label,
}

/// The issuer's in-memory half of one ceremony: the code, the rate-window attempts and the
/// pending join. Dropping it ends what only memory held; the offer still ends on its own time.
pub struct IssuerCeremony {
    pairing_id: i64,
    offer_id: OfferId,
    code: PairingCode,
    attempt_times: Vec<EpochSeconds>,
    pending: Option<PendingJoin>,
    issuer_nonce: Option<Nonce>,
    label: Option<Label>,
    sas: Option<Sas>,
}

impl IssuerCeremony {
    /// The pairing record's id.
    #[must_use]
    pub const fn pairing_id(&self) -> i64 {
        self.pairing_id
    }

    /// The one-time code, shown once by `pair start`.
    #[must_use]
    pub const fn code(&self) -> &PairingCode {
        &self.code
    }

    /// The SAS, after a valid join request.
    #[must_use]
    pub const fn sas(&self) -> Option<Sas> {
        self.sas
    }
}

/// The joiner's in-memory half of one ceremony.
pub struct JoinerCeremony {
    pairing_id: i64,
    code: PairingCode,
    issuer_nonce: Option<Nonce>,
}

impl JoinerCeremony {
    /// The pairing record's id.
    #[must_use]
    pub const fn pairing_id(&self) -> i64 {
        self.pairing_id
    }
}

/// Either half of a ceremony.
pub enum Ceremony {
    /// The issuer's half.
    Issuer(IssuerCeremony),
    /// The joiner's half.
    Joiner(JoinerCeremony),
}

/// One processed message: the decision, a reply for the transport to send, and the SAS when
/// it is newly known.
#[derive(Debug)]
pub struct Processed {
    /// The domain's decision.
    pub decision: Decision,
    /// Bytes to send back (`join_accept` or `pin_confirm`), if any.
    pub reply: Option<Vec<u8>>,
    /// The SAS, when this message made it known.
    pub sas: Option<Sas>,
}

/// One pairing as `pair list` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingRow {
    /// The stored record.
    pub stored: StoredPairing,
    /// The slot it holds, if any.
    pub slot: Option<Node>,
    /// Whether its own private key file is present and private.
    pub key_present: bool,
    /// Its grants that have not ended.
    pub live_grants: u32,
}

/// What a local revocation did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    /// The record revoked.
    pub pairing_id: i64,
    /// When it ended (milliseconds).
    pub ended_ms: i64,
    /// Grants dropped with it.
    pub grants_dropped: u32,
    /// Slot bindings unbound.
    pub slots_unbound: u32,
    /// Whether the peer should be told (always best effort; 8b sends nothing).
    pub peer_notice: PeerNotice,
    /// Whether the pairing's own key file was removed.
    pub key_forgotten: bool,
    /// The signed `revoke` notice for the transport, made before the key was removed (`None`
    /// when the key was already gone).
    pub notice: Option<Vec<u8>>,
}

/// What `pair grant` issued (Slice 8d): the grant's id, its `seq`, its owner proof reference
/// (lowercase hex) and the signed notice bytes the issuer will offer the joiner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantReceipt {
    /// The grant's id.
    pub grant_id: String,
    /// Its sequence number.
    pub seq: i64,
    /// The digest of the notice without `sig` and `owner_proof_ref`, lowercase hex.
    pub owner_proof_ref: String,
    /// The canonical signed `grant_notice`.
    pub notice: Vec<u8>,
}

/// Where a node slot is bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotTarget {
    /// This machine.
    ThisMachine,
    /// The active pairing with this peer.
    Peer(PeerId),
}

/// A borrowed half, whichever way the caller holds it.
enum Half<'a> {
    None,
    Issuer(&'a mut IssuerCeremony),
    Joiner(&'a mut JoinerCeremony),
}

impl Half<'_> {
    fn issuer(&self) -> Option<&IssuerCeremony> {
        match self {
            Self::Issuer(c) => Some(c),
            _ => None,
        }
    }

    fn joiner(&self) -> Option<&JoinerCeremony> {
        match self {
            Self::Joiner(c) => Some(c),
            _ => None,
        }
    }
}

fn refused(refusal: Refusal) -> AppError {
    AppError::BadRequest {
        message: format!("pairing refused: {}", refusal.code()),
    }
}

pub(super) fn crypto_failed(e: PairingCryptoError) -> AppError {
    AppError::Repository(RepositoryError::Backend(e.to_string()))
}

pub(super) fn corrupt(what: &str) -> AppError {
    AppError::Repository(RepositoryError::Corrupt(what.to_owned()))
}

pub(super) fn not_live(message: String) -> AppError {
    AppError::Conflict {
        code: PAIRING_NOT_LIVE,
        message,
    }
}

pub(super) fn not_found() -> AppError {
    AppError::NotFound { entity: "pairing" }
}

pub(super) fn peer_actor() -> Res<Actor> {
    Actor::capability(PEER_ACTOR).map_err(|_| corrupt("the pairing peer actor"))
}

/// The evidence row of one pairing decision, written in the store transaction of its change.
pub(super) fn note(call: &str, actor: &Actor, output: String, now: i64) -> Evidence {
    Evidence {
        id: 0,
        item: None,
        call: call.to_owned(),
        actor: actor.name(),
        actor_kind: actor.kind(),
        band: Reversibility::Observe,
        allowed: true,
        kind: Kind::Control,
        intent_id: None,
        inputs_hash: inputs_hash(call, &output),
        output,
        at_ms: now,
        cost_micros: 0,
        profile: None,
    }
}

pub(super) fn placeholder_sig() -> Res<Signature> {
    Signature::from_wire(&"A".repeat(86)).ok_or_else(|| corrupt("a placeholder signature"))
}

/// The message with its signature in place.
fn with_sig(message: Message, sig: Signature) -> Message {
    match message {
        Message::PinConfirm {
            offer_id,
            issuer_pub,
            joiner_pub,
            confirmed_at,
            ..
        } => Message::PinConfirm {
            offer_id,
            issuer_pub,
            joiner_pub,
            confirmed_at,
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
    }
}

/// The signed `revoke` of a live pinned pairing, made while its own key exists (`None` once the
/// key is gone). `seq` is `max(now_ms, issued_floor + 1)` within the wire range (Slice 8d, B4):
/// grants and the revoke share the joiner's one `last_seq` floor, so the revoke of a fresh
/// process, or of a clock that stepped back, never falls below an issued grant. The caller
/// reads `issued_floor` (the highest issued `seq`) before the revoke drops the grant rows.
pub(super) fn live_notice(
    crypto: &dyn PairingCrypto,
    stored: &StoredPairing,
    peer: PeerId,
    now_ms: i64,
    issued_floor: i64,
) -> Option<Vec<u8>> {
    if !crypto.has_key(&stored.own_id) {
        return None;
    }
    let unsigned = Message::Revoke {
        node_id: peer,
        revoked_by: stored.own_id,
        reason: RevokeReason::OwnerRevoked,
        seq: now_ms
            .max(issued_floor.saturating_add(1))
            .clamp(1, MAX_COUNTER),
        sig: placeholder_sig().ok()?,
    };
    sign_message(crypto, &stored.own_id, unsigned).ok()
}

/// Signs `unsigned` and returns its canonical bytes.
pub(super) fn sign_message(
    crypto: &dyn PairingCrypto,
    signer: &PeerId,
    unsigned: Message,
) -> Res<Vec<u8>> {
    let sig = crypto
        .sign(signer, &pairing_wire::signing_bytes(&unsigned))
        .map_err(crypto_failed)?;
    Ok(pairing_wire::encode(&with_sig(unsigned, sig)))
}

/// The signature a message carries, if it is a signed type.
fn sig_of(message: &Message) -> Option<&Signature> {
    match message {
        Message::PinConfirm { sig, .. }
        | Message::GrantNotice { sig, .. }
        | Message::Heartbeat { sig, .. }
        | Message::Revoke { sig, .. } => Some(sig),
        Message::CapabilityAdvertisement(c) => Some(&c.sig),
        _ => None,
    }
}

/// The record as the domain sees it (spec 4.4; the one mapping in).
fn snapshot(
    p: &StoredPairing,
    revoked: &[PeerId],
    declared: &BTreeSet<EffectClass>,
    half: &Half<'_>,
) -> NodeSnapshot {
    let issuer = half.issuer();
    NodeSnapshot {
        role: p.role,
        own_id: p.own_id,
        own_pub: p.own_pub.clone(),
        own_nonce: p.own_nonce.clone(),
        state: p.state,
        peer_id: p.peer.as_ref().map(|peer| peer.peer_id),
        offer: OfferView {
            offer_id: p.offer_id.clone(),
            issuer_pub: p.issuer_pub.clone(),
            expires_at: EpochSeconds(p.expires_ms / 1000),
            consumed: p.consumed,
            failed_attempts: p.failed_attempts,
            attempt_times: issuer.map(|c| c.attempt_times.clone()).unwrap_or_default(),
        },
        pending_join: issuer
            .and_then(|c| c.pending.as_ref())
            .map(|j| (j.joiner_pub.clone(), j.label.clone())),
        pinned_at: p
            .peer
            .as_ref()
            .map(|peer| EpochSeconds(peer.pinned_ms / 1000)),
        last_counter: p.last_counter,
        last_seq: p.last_seq,
        declared_effect_classes: declared.clone(),
        revoked_peer_ids: revoked.iter().copied().collect(),
    }
}

/// A snapshot for `pair start`: a record that never left `unpaired` (its other fields are
/// placeholders the rule does not read).
fn unpaired_snapshot() -> Res<NodeSnapshot> {
    let key = PublicKey::from_wire(&"A".repeat(43)).ok_or_else(|| corrupt("a placeholder key"))?;
    let offer = OfferId::from_wire(&"A".repeat(22)).ok_or_else(|| corrupt("a placeholder id"))?;
    Ok(NodeSnapshot {
        role: Role::Issuer,
        own_id: PeerId([0; 16]),
        own_pub: key.clone(),
        own_nonce: None,
        state: PairingState::Unpaired,
        peer_id: None,
        offer: OfferView {
            offer_id: offer,
            issuer_pub: key,
            expires_at: EpochSeconds(0),
            consumed: false,
            failed_attempts: 0,
            attempt_times: Vec::new(),
        },
        pending_join: None,
        pinned_at: None,
        last_counter: 0,
        last_seq: 0,
        declared_effect_classes: BTreeSet::new(),
        revoked_peer_ids: BTreeSet::new(),
    })
}

/// The verified facts for one message, computed through the port. A missing code or key leaves
/// a verdict `None` or `Invalid`, which the domain treats as a failure.
fn facts(
    crypto: &dyn PairingCrypto,
    p: &StoredPairing,
    half: &Half<'_>,
    message: &Message,
) -> ProofFacts {
    let mut f = ProofFacts {
        join_proof: None,
        accept_proof: None,
        joiner_peer_id: None,
        issuer_peer_id: None,
        pending_peer_id: None,
        signature: SigVerdict::Invalid,
    };
    match message {
        Message::JoinRequest {
            joiner_pub,
            joiner_nonce,
            proof,
            ..
        } => {
            f.join_proof = half.issuer().map(|c| {
                crypto.check_join_proof(
                    &c.code,
                    &p.offer_id,
                    &p.issuer_pub,
                    joiner_pub,
                    joiner_nonce,
                    proof,
                )
            });
            f.joiner_peer_id = crypto.fingerprint(joiner_pub);
        }
        Message::JoinAccept {
            issuer_pub,
            issuer_nonce,
            proof,
            ..
        } => {
            f.accept_proof = match (half.joiner(), p.own_nonce.as_ref()) {
                (Some(c), Some(own_nonce)) => Some(crypto.check_accept_proof(
                    &c.code,
                    &p.offer_id,
                    &p.issuer_pub,
                    &p.own_pub,
                    own_nonce,
                    issuer_nonce,
                    proof,
                )),
                _ => None,
            };
            f.issuer_peer_id = crypto.fingerprint(issuer_pub);
        }
        Message::OwnerConfirm { .. } => {
            f.pending_peer_id = half
                .issuer()
                .and_then(|c| c.pending.as_ref())
                .and_then(|j| crypto.fingerprint(&j.joiner_pub));
        }
        Message::PinConfirm {
            issuer_pub, sig, ..
        } => {
            f.signature = crypto.verify(&p.issuer_pub, &pairing_wire::signing_bytes(message), sig);
            f.issuer_peer_id = crypto.fingerprint(issuer_pub);
        }
        Message::Refusal { .. } => {}
        _ => {
            if let (Some(peer), Some(sig)) = (p.peer.as_ref(), sig_of(message)) {
                f.signature =
                    crypto.verify(&peer.peer_pub, &pairing_wire::signing_bytes(message), sig);
            }
        }
    }
    f
}

/// The decision as one store write (spec 4.4; the one mapping out). `None` when nothing stored
/// would change. `owner` is the actor of an owner-confirmed pin.
fn to_write(
    crypto: &dyn PairingCrypto,
    p: &StoredPairing,
    half: &Half<'_>,
    decision: &Decision,
    message: &Message,
    owner: Option<&Actor>,
    now: i64,
) -> Res<Option<PairingWrite>> {
    let state = decision.next_state;
    let mut pin = None;
    let mut evidence = None;
    if let Some(pinned) = decision.pinned_peer_id {
        let (key, label, actor) = match p.role {
            Role::Issuer => {
                let c = half
                    .issuer()
                    .ok_or_else(|| corrupt("a pin without a ceremony"))?;
                let j = c
                    .pending
                    .as_ref()
                    .ok_or_else(|| corrupt("a pin without a join"))?;
                let label = c.label.clone().unwrap_or_else(|| j.label.clone());
                let actor = owner
                    .cloned()
                    .ok_or_else(|| corrupt("a pin without the owner"))?;
                (j.joiner_pub.clone(), Some(label), actor)
            }
            Role::Joiner => (p.issuer_pub.clone(), None, peer_actor()?),
        };
        if crypto.fingerprint(&key) != Some(pinned) {
            return Err(corrupt("a pinned id that is not its key's fingerprint"));
        }
        evidence = Some(note(
            "core.pair_confirm",
            &actor,
            format!("pairing {} pinned peer {pinned}", p.id),
            now,
        ));
        pin = Some(PinnedPeer {
            peer_id: pinned,
            peer_pub: key,
            label,
            pinned_ms: now,
        });
    }
    let accepted = decision.outcome.ok();
    let last_counter = match (accepted, message) {
        (Some(Accepted::HeartbeatOk), Message::Heartbeat { counter, .. }) => *counter,
        _ => p.last_counter,
    };
    let last_seq = match (accepted, message) {
        (Some(Accepted::CapabilityRecorded), Message::CapabilityAdvertisement(c)) => c.seq,
        (Some(Accepted::GrantRecorded), Message::GrantNotice { seq, .. })
        | (Some(Accepted::Revoked), Message::Revoke { seq, .. }) => *seq,
        _ => p.last_seq,
    };
    let mut grants = Vec::new();
    if let Message::GrantNotice {
        grant_id,
        not_after,
        seq,
        owner_proof_ref,
        ..
    } = message
    {
        for g in &decision.granted_authority {
            let classes: BTreeSet<EffectClass> = g.effect_classes.iter().copied().collect();
            for class in classes {
                grants.push(NewGrant {
                    direction: GrantDirection::Received,
                    grant_id: grant_id.clone(),
                    responsibility_id: g.responsibility_id.as_str().to_owned(),
                    effect_class: class,
                    not_after_ms: not_after.0.saturating_mul(1000),
                    seq: *seq,
                    owner_proof_ref: owner_proof_ref.to_string(),
                    created_ms: now,
                });
            }
        }
    }
    let peer = p.peer.as_ref();
    if decision.drops_grants_for.is_some() && decision.drops_grants_for != peer.map(|x| x.peer_id) {
        return Err(corrupt("a revocation for another peer"));
    }
    let revoke = decision.revoked_at.map(|_| RevokeOrigin::PeerNotice);
    if revoke.is_some() {
        let peer = peer.ok_or_else(|| corrupt("a revocation without a peer"))?;
        evidence = Some(note(
            "core.pair_revoke",
            &peer_actor()?,
            format!(
                "pairing {} with {} revoked (peer_notice)",
                p.id, peer.peer_id
            ),
            now,
        ));
    }
    let ends = matches!(state, PairingState::Revoked | PairingState::Expired) && !p.ended();
    let write = PairingWrite {
        state,
        consumed: p.consumed || decision.consumes_code,
        failed_attempts: decision.failed_attempts_after,
        activated_ms: (p.state == PairingState::KeyPinned && state == PairingState::Active)
            .then_some(now),
        ended_ms: ends.then(|| p.end_time(now)),
        pin,
        last_counter,
        last_seq,
        grants,
        revoke,
        note: evidence,
    };
    let unchanged = write.state == p.state
        && write.consumed == p.consumed
        && write.failed_attempts == p.failed_attempts
        && write.pin.is_none()
        && write.last_counter == p.last_counter
        && write.last_seq == p.last_seq
        && write.grants.is_empty()
        && write.note.is_none();
    Ok((!unchanged).then_some(write))
}

impl Core {
    /// The current time in milliseconds and in the domain's whole seconds.
    fn pairing_now(&self) -> (i64, EpochSeconds) {
        let now = self.now_ms();
        (now, EpochSeconds(now.div_euclid(1000)))
    }

    /// Ends every due offer and activation window (D17). With a crypto port it also unlinks,
    /// best effort, the own key of every ended record that still has one (D12): those this sweep
    /// ended, and those a read-only sweep or a failed unlink left behind.
    pub(super) fn sweep_pairings(&self, crypto: Option<&dyn PairingCrypto>) -> Res<()> {
        self.store().expire_due_pairings(self.now_ms())?;
        let Some(crypto) = crypto else {
            return Ok(());
        };
        for p in self.store().pairings()? {
            if p.ended() && crypto.has_key(&p.own_id) {
                let _ = crypto.forget(&p.own_id);
            }
        }
        Ok(())
    }

    /// Opens an offer (owner only): a new identity, a fresh offer id and one-time code, and the
    /// `code_issued` record with its evidence row in one transaction. Returns the ceremony
    /// holding the code; nothing is sent.
    ///
    /// ```compile_fail
    /// // An actor of any kind is not an OwnerProof: this does not compile.
    /// use endora_foundation::{application::{Core, PairingCrypto}, domain::Actor};
    /// fn spoof(core: &Core, crypto: &dyn PairingCrypto) {
    ///     let me = Actor::capability("agent").unwrap();
    ///     let _ = core.pair_start(&me, crypto, 600, None);
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// // Nor can an OwnerProof be built by hand (its field is private).
    /// use endora_foundation::application::{Core, OwnerProof, PairingCrypto};
    /// fn forge(core: &Core, crypto: &dyn PairingCrypto) {
    ///     let proof = OwnerProof {};
    ///     let _ = core.pair_start(&proof, crypto, 600, None);
    /// }
    /// ```
    ///
    /// # Errors
    /// `BadRequest` `pairing refused: SCHEMA_REFUSED` for a lifetime outside 60 to 900 seconds
    /// (nothing made or written); a crypto or store failure (a key file made for a failed insert
    /// is unlinked).
    pub fn pair_start(
        &self,
        proof: &OwnerProof,
        crypto: &dyn PairingCrypto,
        ttl_s: i64,
        label: Option<Label>,
    ) -> Res<IssuerCeremony> {
        self.sweep_pairings(Some(crypto))?;
        let (now, now_s) = self.pairing_now();
        let event = LocalEvent::PairStart {
            owner_proof: true,
            ttl_s,
        };
        let decision = apply_local(&unpaired_snapshot()?, &event, now_s, &PairingRules::V1);
        if let Err(r) = decision.outcome {
            return Err(refused(r));
        }
        let identity = crypto.generate_identity().map_err(crypto_failed)?;
        let opened = (|| -> Res<(i64, OfferId, PairingCode)> {
            let (offer_id, code) = crypto.fresh_offer().map_err(crypto_failed)?;
            let expires_ms = (now_s.0 + ttl_s) * 1000;
            let row = NewPairing {
                role: Role::Issuer,
                own_id: identity.peer_id,
                own_pub: identity.public.clone(),
                own_nonce: None,
                offer_id: offer_id.clone(),
                issuer_pub: identity.public.clone(),
                code_sha256: crypto.code_digest(&code),
                expires_ms,
                endpoint: None,
                created_ms: now,
            };
            let actor = proof.actor();
            let id = self.store().insert_pairing(&row, |id| {
                note(
                    "core.pair_start",
                    &actor,
                    format!("pairing {id} opened; the offer ends at_ms {expires_ms}"),
                    now,
                )
            })?;
            Ok((id, offer_id, code))
        })();
        let (pairing_id, offer_id, code) = match opened {
            Ok(done) => done,
            Err(e) => {
                let _ = crypto.forget(&identity.peer_id);
                return Err(e);
            }
        };
        Ok(IssuerCeremony {
            pairing_id,
            offer_id,
            code,
            attempt_times: Vec::new(),
            pending: None,
            issuer_nonce: None,
            label,
            sas: None,
        })
    }

    /// Answers an offer (owner on the joiner): checks the issuer's key and the offer's time
    /// before making anything, then a new identity and nonce, the joiner's `code_issued` record
    /// and its evidence row in one transaction. Returns the ceremony and the `join_request`
    /// bytes for the transport.
    ///
    /// ```compile_fail
    /// // An actor of any kind is not an OwnerProof: this does not compile.
    /// use endora_foundation::application::{Core, OfferHello, PairingCode, PairingCrypto};
    /// use endora_foundation::domain::{Actor, pairing::{Label, endpoint::PeerEndpoint}};
    /// fn spoof(core: &Core, c: &dyn PairingCrypto, e: &PeerEndpoint, h: &OfferHello, l: Label) {
    ///     let me = Actor::capability("agent").unwrap();
    ///     let _ = core.join_begin(&me, c, e, PairingCode::from_bytes([0; 16]), h, l);
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// // Nor can an OwnerProof be built by hand (its field is private).
    /// use endora_foundation::application::{Core, OfferHello, OwnerProof, PairingCode, PairingCrypto};
    /// use endora_foundation::domain::pairing::{Label, endpoint::PeerEndpoint};
    /// fn forge(core: &Core, c: &dyn PairingCrypto, e: &PeerEndpoint, h: &OfferHello, l: Label) {
    ///     let proof = OwnerProof {};
    ///     let _ = core.join_begin(&proof, c, e, PairingCode::from_bytes([0; 16]), h, l);
    /// }
    /// ```
    ///
    /// # Errors
    /// `BadRequest` `pairing refused: SCHEMA_REFUSED` (a key not in canonical form),
    /// `REVOKED_KEY_REFUSED` (an issuer key revoked here) or `CODE_EXPIRED`, each before any key
    /// or row is made; a crypto or store failure.
    pub fn join_begin(
        &self,
        proof: &OwnerProof,
        crypto: &dyn PairingCrypto,
        endpoint: &PeerEndpoint,
        code: PairingCode,
        hello: &OfferHello,
        label: Label,
    ) -> Res<(JoinerCeremony, Vec<u8>)> {
        self.sweep_pairings(Some(crypto))?;
        let (now, now_s) = self.pairing_now();
        let Some(issuer_id) = crypto.fingerprint(&hello.issuer_pub) else {
            return Err(refused(Refusal::SchemaRefused));
        };
        if self.store().revoked_peer_ids()?.contains(&issuer_id) {
            return Err(refused(Refusal::RevokedKeyRefused));
        }
        if hello.expires_at.0 <= 0 || hello.expires_at <= now_s {
            return Err(refused(Refusal::CodeExpired));
        }
        let identity = crypto.generate_identity().map_err(crypto_failed)?;
        let opened = (|| -> Res<(i64, Vec<u8>)> {
            let nonce = crypto.fresh_nonce().map_err(crypto_failed)?;
            let expires_ms = hello.expires_at.0.min(now_s.0 + PairingRules::V1.ttl_max_s) * 1000;
            let row = NewPairing {
                role: Role::Joiner,
                own_id: identity.peer_id,
                own_pub: identity.public.clone(),
                own_nonce: Some(nonce.clone()),
                offer_id: hello.offer_id.clone(),
                issuer_pub: hello.issuer_pub.clone(),
                code_sha256: crypto.code_digest(&code),
                expires_ms,
                endpoint: Some(endpoint.to_string()),
                created_ms: now,
            };
            let actor = proof.actor();
            let id = self.store().insert_pairing(&row, |id| {
                note(
                    "core.pair_join",
                    &actor,
                    format!("pairing {id} answered an offer; it ends at_ms {expires_ms}"),
                    now,
                )
            })?;
            let request = Message::JoinRequest {
                offer_id: hello.offer_id.clone(),
                joiner_pub: identity.public.clone(),
                joiner_nonce: nonce.clone(),
                joiner_label: label.clone(),
                proof: crypto.join_proof(
                    &code,
                    &hello.offer_id,
                    &hello.issuer_pub,
                    &identity.public,
                    &nonce,
                ),
            };
            Ok((id, pairing_wire::encode(&request)))
        })();
        let (pairing_id, bytes) = match opened {
            Ok(done) => done,
            Err(e) => {
                let _ = crypto.forget(&identity.peer_id);
                return Err(e);
            }
        };
        Ok((
            JoinerCeremony {
                pairing_id,
                code,
                issuer_nonce: None,
            },
            bytes,
        ))
    }

    /// Processes one message from the peer (no owner). Malformed bytes give a refusal decision
    /// with nothing written; `owner_confirm` is refused (D9); otherwise the decision is applied
    /// in one transaction, the ceremony memory is updated after COMMIT and a reply is built
    /// (`join_accept` after a valid join request).
    ///
    /// # Errors
    /// `NotFound` for an unknown pairing; `Conflict` `PAIRING_OWNER_CONFIRM_LOCAL_ONLY` or
    /// `PAIRING_GRANT_UNKNOWN_RESPONSIBILITY` (nothing written); a crypto or store failure.
    pub fn process_pairing_message(
        &self,
        crypto: &dyn PairingCrypto,
        ceremony: Option<&mut Ceremony>,
        pairing_id: i64,
        declared: &BTreeSet<EffectClass>,
        bytes: &[u8],
    ) -> Res<Processed> {
        self.sweep_pairings(Some(crypto))?;
        let mut half = match ceremony {
            None => Half::None,
            Some(Ceremony::Issuer(c)) => Half::Issuer(c),
            Some(Ceremony::Joiner(c)) => Half::Joiner(c),
        };
        let stored = self.store().pairing(pairing_id)?.ok_or_else(not_found)?;
        let message = match pairing_wire::decode(bytes).and_then(|w| parse(&w)) {
            Ok(message) => message,
            Err(r) => {
                let revoked = self.store().revoked_peer_ids()?;
                let node = snapshot(&stored, &revoked, declared, &half);
                return Ok(Processed {
                    decision: Decision::refused(&node, r),
                    reply: None,
                    sas: None,
                });
            }
        };
        if matches!(message, Message::OwnerConfirm { .. }) {
            return Err(AppError::Conflict {
                code: PAIRING_OWNER_CONFIRM_LOCAL_ONLY,
                message: "owner_confirm is given on this node by its owner, never by a peer"
                    .to_owned(),
            });
        }
        // The issuer nonce for a `join_accept`, drawn before the write transaction.
        let issuer_nonce = match (&message, &half) {
            (Message::JoinRequest { .. }, Half::Issuer(_)) => {
                Some(crypto.fresh_nonce().map_err(crypto_failed)?)
            }
            _ => None,
        };
        let (decision, stored) =
            self.apply_pairing(crypto, &half, pairing_id, declared, &message, None)?;
        let (_, now_s) = self.pairing_now();
        let mut reply = None;
        let mut sas = None;
        if let Half::Issuer(c) = &mut half {
            if decision.attempt_recorded {
                c.attempt_times.push(now_s);
            }
        }
        match (decision.outcome, &message, &mut half) {
            (
                Ok(Accepted::JoinAcceptedPendingOwner),
                Message::JoinRequest {
                    joiner_pub,
                    joiner_nonce,
                    joiner_label,
                    ..
                },
                Half::Issuer(c),
            ) => {
                let issuer_nonce = issuer_nonce.ok_or_else(|| corrupt("no issuer nonce"))?;
                let shown = crypto.sas(&stored.issuer_pub, joiner_pub, joiner_nonce, &issuer_nonce);
                let accept = Message::JoinAccept {
                    offer_id: c.offer_id.clone(),
                    issuer_pub: stored.issuer_pub.clone(),
                    issuer_nonce: issuer_nonce.clone(),
                    proof: crypto.accept_proof(
                        &c.code,
                        &c.offer_id,
                        &stored.issuer_pub,
                        joiner_pub,
                        joiner_nonce,
                        &issuer_nonce,
                    ),
                };
                c.pending = Some(PendingJoin {
                    joiner_pub: joiner_pub.clone(),
                    label: joiner_label.clone(),
                });
                c.issuer_nonce = Some(issuer_nonce);
                c.sas = Some(shown);
                sas = Some(shown);
                reply = Some(pairing_wire::encode(&accept));
            }
            (
                Ok(Accepted::JoinAcceptVerified),
                Message::JoinAccept { issuer_nonce, .. },
                Half::Joiner(c),
            ) => {
                let own_nonce = stored
                    .own_nonce
                    .as_ref()
                    .ok_or_else(|| corrupt("a joiner without its nonce"))?;
                sas =
                    Some(crypto.sas(&stored.issuer_pub, &stored.own_pub, own_nonce, issuer_nonce));
                c.issuer_nonce = Some(issuer_nonce.clone());
            }
            _ => {}
        }
        Ok(Processed {
            decision,
            reply,
            sas,
        })
    }

    /// The owner's confirmation on the issuer after comparing the SAS (owner only). A match pins
    /// the pending key with its evidence row and returns the signed `pin_confirm`; a mismatch
    /// ends the offer with no evidence (no trust was given) and unlinks its key.
    ///
    /// ```compile_fail
    /// // An actor of any kind is not an OwnerProof: this does not compile.
    /// use endora_foundation::{application::{Core, IssuerCeremony, PairingCrypto}, domain::Actor};
    /// fn spoof(core: &Core, crypto: &dyn PairingCrypto, c: &mut IssuerCeremony) {
    ///     let me = Actor::capability("agent").unwrap();
    ///     let _ = core.pair_confirm(&me, crypto, c, true);
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// // Nor can an OwnerProof be built by hand (its field is private).
    /// use endora_foundation::application::{Core, IssuerCeremony, OwnerProof, PairingCrypto};
    /// fn forge(core: &Core, crypto: &dyn PairingCrypto, c: &mut IssuerCeremony) {
    ///     let proof = OwnerProof {};
    ///     let _ = core.pair_confirm(&proof, crypto, c, true);
    /// }
    /// ```
    ///
    /// # Errors
    /// `NotFound` for a missing record; a crypto or store failure.
    pub fn pair_confirm(
        &self,
        proof: &OwnerProof,
        crypto: &dyn PairingCrypto,
        ceremony: &mut IssuerCeremony,
        sas_match: bool,
    ) -> Res<Processed> {
        self.sweep_pairings(Some(crypto))?;
        let (_, now_s) = self.pairing_now();
        let stored = self
            .store()
            .pairing(ceremony.pairing_id)?
            .ok_or_else(not_found)?;
        // The `pin_confirm` is signed before the write, so the key is read outside it.
        let pin_reply = match (&ceremony.pending, sas_match) {
            (Some(j), true) if crypto.has_key(&stored.own_id) => Some(sign_message(
                crypto,
                &stored.own_id,
                Message::PinConfirm {
                    offer_id: ceremony.offer_id.clone(),
                    issuer_pub: stored.own_pub.clone(),
                    joiner_pub: j.joiner_pub.clone(),
                    confirmed_at: now_s,
                    sig: placeholder_sig()?,
                },
            )?),
            _ => None,
        };
        let message = Message::OwnerConfirm {
            offer_id: ceremony.offer_id.clone(),
            sas_match,
            owner_proof: true,
        };
        let owner = proof.actor();
        let half = Half::Issuer(ceremony);
        let (decision, _) = self.apply_pairing(
            crypto,
            &half,
            stored.id,
            &BTreeSet::new(),
            &message,
            Some(&owner),
        )?;
        let reply = (decision.outcome == Ok(Accepted::KeyPinned))
            .then_some(pin_reply)
            .flatten();
        Ok(Processed {
            decision,
            reply,
            sas: None,
        })
    }

    /// Decides one message against the stored record and applies the write in ONE transaction;
    /// after COMMIT, unlinks the own key of a record this decision ended (D12). Returns the
    /// decision and the record as it was read in the transaction.
    fn apply_pairing(
        &self,
        crypto: &dyn PairingCrypto,
        half: &Half<'_>,
        pairing_id: i64,
        declared: &BTreeSet<EffectClass>,
        message: &Message,
        owner: Option<&Actor>,
    ) -> Res<(Decision, StoredPairing)> {
        let (now, now_s) = self.pairing_now();
        let outcome = self
            .store()
            .apply_pairing_decision(pairing_id, |stored, revoked| {
                let node = snapshot(stored, revoked, declared, half);
                let f = facts(crypto, stored, half, message);
                let decision = decide(&node, message, now_s, &f, &PairingRules::V1);
                let write = to_write(crypto, stored, half, &decision, message, owner, now)?;
                let ends = write.as_ref().is_some_and(|w| w.ended_ms.is_some());
                Ok::<_, AppError>(((decision, stored.clone(), ends), write))
            })?;
        let (decision, stored, ends) = match outcome {
            ApplyDecisionOutcome::Applied(done) => done,
            ApplyDecisionOutcome::Unchanged((decision, stored, _)) => (decision, stored, false),
            ApplyDecisionOutcome::NotFound => return Err(not_found()),
            ApplyDecisionOutcome::UnknownResponsibility(_) => {
                return Err(AppError::Conflict {
                    code: PAIRING_GRANT_UNKNOWN_RESPONSIBILITY,
                    message: "the grant names a responsibility this node does not hold; nothing was written"
                        .to_owned(),
                });
            }
            ApplyDecisionOutcome::Refused(e) => return Err(e),
        };
        if ends {
            let _ = crypto.forget(&stored.own_id);
        }
        Ok((decision, stored))
    }

    /// The owner's `pair grant` (Slice 8d, section 3): one grant for one responsibility to the
    /// peer this node pinned as issuer, in ONE store transaction that re-reads the pairing. The
    /// rule (LG1 to LG7) decides on the stored record; then `seq = max(now_ms, MAX(issued seq) +
    /// 1)`, a fresh grant id, the signed canonical notice (its `owner_proof_ref` the SHA-256 of
    /// the notice without `sig` and `owner_proof_ref`), one `issued` row per class in
    /// [`EffectClass::ALL`] order and the evidence row `core.pair_grant`. It never sends: the
    /// issuer's loop offers the notice head of line.
    ///
    /// ```compile_fail
    /// // An actor of any kind is not an OwnerProof: this does not compile.
    /// use endora_foundation::{application::{Core, PairingCrypto}, domain::{Actor, pairing::{GrantEvent, PeerId}}};
    /// fn spoof(core: &Core, crypto: &dyn PairingCrypto, e: GrantEvent) {
    ///     let me = Actor::capability("agent").unwrap();
    ///     let _ = core.pair_grant(&me, crypto, PeerId([0; 16]), e);
    /// }
    /// ```
    ///
    /// # Errors
    /// `BadRequest` `pairing refused: CODE` for a refusal of the rule; `Conflict`
    /// `PAIRING_GRANT_UNKNOWN_RESPONSIBILITY` for a responsibility not held or revoked;
    /// `NotFound` for an unknown peer; a crypto or store failure. Every one writes nothing.
    pub fn pair_grant(
        &self,
        proof: &OwnerProof,
        crypto: &dyn PairingCrypto,
        peer: PeerId,
        grant: GrantEvent,
    ) -> Res<GrantReceipt> {
        self.sweep_pairings(Some(crypto))?;
        let (now, now_s) = self.pairing_now();
        let actor = proof.actor();
        let event = GrantEvent {
            owner_proof: true,
            ..grant
        };
        let outcome = self
            .store()
            .issue_grant(&peer, |stored, revoked, max_seq| {
                let node = snapshot(stored, revoked, &BTreeSet::new(), &Half::None);
                let decision = apply_local_grant(&node, &event, now_s, &PairingRules::V1);
                match decision.outcome {
                    Ok(Accepted::GrantIssued) => {}
                    Err(r) => return Err(refused(r)),
                    Ok(_) => return Err(corrupt("a grant that did not issue")),
                }
                let granted = decision
                    .granted_authority
                    .first()
                    .ok_or_else(|| corrupt("an issued grant without its grant"))?;
                let classes: Vec<EffectClass> = EffectClass::ALL
                    .iter()
                    .copied()
                    .filter(|c| granted.effect_classes.contains(c))
                    .collect();
                let seq = now.max(max_seq.saturating_add(1)).clamp(1, MAX_COUNTER);
                let nonce = crypto.fresh_nonce().map_err(crypto_failed)?;
                let grant_id = OfferId::from_wire(nonce.as_str())
                    .ok_or_else(|| corrupt("a fresh grant id"))?;
                let mut unsigned = Message::GrantNotice {
                    grant_id: grant_id.clone(),
                    node_id: peer,
                    responsibility_id: granted.responsibility_id.clone(),
                    effect_classes: classes.clone(),
                    not_after: event.not_after,
                    seq,
                    owner_proof_ref: Mac([0; 32]),
                    sig: placeholder_sig()?,
                };
                let digest = sha256_hex(&pairing_wire::grant_ref_bytes(&unsigned));
                let reference =
                    Mac::from_hex(&digest).ok_or_else(|| corrupt("a grant reference"))?;
                if let Message::GrantNotice {
                    owner_proof_ref, ..
                } = &mut unsigned
                {
                    *owner_proof_ref = reference;
                }
                let notice = sign_message(crypto, &stored.own_id, unsigned)?;
                let rid = granted.responsibility_id.as_str().to_owned();
                let rows = classes
                    .iter()
                    .map(|class| NewGrant {
                        direction: GrantDirection::Issued,
                        grant_id: grant_id.clone(),
                        responsibility_id: rid.clone(),
                        effect_class: *class,
                        not_after_ms: event.not_after.0.saturating_mul(1000),
                        seq,
                        owner_proof_ref: digest.clone(),
                        created_ms: now,
                    })
                    .collect();
                let words: Vec<&str> = classes.iter().map(|c| c.as_str()).collect();
                let evidence = note(
                    "core.pair_grant",
                    &actor,
                    format!(
                        "pairing {} granted {rid} to {peer} ({}) until {} seq {seq}",
                        stored.id,
                        words.join(","),
                        event.not_after.0
                    ),
                    now,
                );
                Ok((
                    GrantReceipt {
                        grant_id: grant_id.as_str().to_owned(),
                        seq,
                        owner_proof_ref: digest.clone(),
                        notice,
                    },
                    rows,
                    evidence,
                ))
            })?;
        match outcome {
            GrantIssue::Issued(receipt) => Ok(receipt),
            GrantIssue::NotFound => Err(not_found()),
            GrantIssue::Refused(e) => Err(e),
            GrantIssue::UnknownResponsibility => Err(AppError::Conflict {
                code: PAIRING_GRANT_UNKNOWN_RESPONSIBILITY,
                message:
                    "the grant names a responsibility this node does not hold; nothing was written"
                        .to_owned(),
            }),
        }
    }

    /// Every pairing with its live slot, key presence and live grant count. Read-only: it sweeps
    /// due records but never unlinks a key or makes the key directory.
    ///
    /// # Errors
    /// A store failure.
    pub fn pair_list(&self, crypto: &dyn PairingCrypto) -> Res<Vec<PairingRow>> {
        self.sweep_pairings(None)?;
        let now = self.now_ms();
        let slots = self.store().node_slots()?;
        self.store()
            .pairings()?
            .into_iter()
            .map(|stored| {
                let slot = slots
                    .iter()
                    .find(|b| b.unbound_ms.is_none() && b.pairing_id == Some(stored.id))
                    .map(|b| b.slot);
                let live = self
                    .store()
                    .pairing_grants(stored.id)?
                    .iter()
                    .filter(|g| g.not_after_ms > now)
                    .count();
                Ok(PairingRow {
                    key_present: crypto.has_key(&stored.own_id),
                    slot,
                    live_grants: u32::try_from(live).unwrap_or(u32::MAX),
                    stored,
                })
            })
            .collect()
    }

    /// Revokes the pairing with `peer` now, on this node, with or without the peer (owner only,
    /// never gated, works offline): one transaction records the revoked key, ends the record,
    /// drops its grants, unbinds its slots and appends the evidence row. A signed `revoke`
    /// notice is made first and returned for the transport; then the own key is unlinked.
    ///
    /// ```compile_fail
    /// // An actor of any kind is not an OwnerProof: this does not compile.
    /// use endora_foundation::{application::{Core, PairingCrypto}, domain::{Actor, pairing::PeerId}};
    /// fn spoof(core: &Core, crypto: &dyn PairingCrypto) {
    ///     let me = Actor::capability("agent").unwrap();
    ///     let _ = core.pair_revoke(&me, crypto, PeerId([0; 16]));
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// // Nor can an OwnerProof be built by hand (its field is private).
    /// use endora_foundation::{application::{Core, OwnerProof, PairingCrypto}, domain::pairing::PeerId};
    /// fn forge(core: &Core, crypto: &dyn PairingCrypto) {
    ///     let proof = OwnerProof {};
    ///     let _ = core.pair_revoke(&proof, crypto, PeerId([0; 16]));
    /// }
    /// ```
    ///
    /// # Errors
    /// `NotFound` for an unknown peer; `Conflict` `PAIRING_NOT_LIVE` for an ended or unpinned
    /// pairing (nothing written); a store failure (everything rolled back, the key kept).
    pub fn pair_revoke(
        &self,
        proof: &OwnerProof,
        crypto: &dyn PairingCrypto,
        peer: PeerId,
    ) -> Res<Revoked> {
        self.sweep_pairings(Some(crypto))?;
        let (now, now_s) = self.pairing_now();
        let stored = self.store().pairing_by_peer(&peer)?.ok_or_else(not_found)?;
        if stored.ended() {
            return Err(not_live(format!(
                "that pairing already ended at_ms {}",
                stored.ended_ms.unwrap_or(0)
            )));
        }
        let revoked = self.store().revoked_peer_ids()?;
        let node = snapshot(&stored, &revoked, &BTreeSet::new(), &Half::None);
        let event = LocalEvent::OwnerRevoke {
            owner_proof: true,
            peer_id: peer,
        };
        let decision = apply_local(&node, &event, now_s, &PairingRules::V1);
        match decision.outcome {
            Ok(Accepted::Revoked) => {}
            Err(Refusal::StateRefused) => {
                return Err(not_live("that pairing is not pinned".to_owned()));
            }
            Err(r) => return Err(refused(r)),
            Ok(_) => return Err(corrupt("an owner revoke that did not revoke")),
        }
        // The notice is signed before the write, from the issued-grant floor the store reads inside
        // its own transaction (a grant committed by another process cannot slip in between); the
        // key is unlinked only after COMMIT (D12).
        let mut notice = None;
        let actor = proof.actor();
        let id = stored.id;
        let outcome = self
            .store()
            .revoke_pairing(id, now, RevokeOrigin::LocalOwner, |counts, floor| {
                notice = live_notice(crypto, &stored, peer, now, floor);
                note(
                    "core.pair_revoke",
                    &actor,
                    format!(
                        "pairing {id} with {peer} revoked (local_owner); {} grants dropped, {} slots unbound",
                        counts.grants_dropped, counts.slots_unbound
                    ),
                    now,
                )
            })?;
        let counts = match outcome {
            RevokeStoreOutcome::Revoked(counts) => counts,
            RevokeStoreOutcome::NotFound => return Err(not_found()),
            RevokeStoreOutcome::AlreadyEnded(at) => {
                return Err(not_live(format!("that pairing already ended at_ms {at}")));
            }
            RevokeStoreOutcome::NotPinned => {
                return Err(not_live("that pairing is not pinned".to_owned()));
            }
        };
        let key_forgotten = crypto.forget(&stored.own_id).is_ok();
        Ok(Revoked {
            pairing_id: id,
            ended_ms: stored.end_time(now),
            grants_dropped: counts.grants_dropped,
            slots_unbound: counts.slots_unbound,
            peer_notice: decision.peer_notice,
            key_forgotten,
            notice,
        })
    }

    /// Binds a node slot to this machine or to an active pairing (owner only), with its evidence
    /// row; the slot's and the node's previous live bindings are unbound in the same transaction.
    /// Returns the new binding's `seq`.
    ///
    /// ```compile_fail
    /// // An actor of any kind is not an OwnerProof: this does not compile.
    /// use endora_foundation::{application::{Core, SlotTarget}, domain::{Actor, responsibility::Node}};
    /// fn spoof(core: &Core) {
    ///     let me = Actor::capability("agent").unwrap();
    ///     let _ = core.bind_node_slot(&me, Node::Watchdog, SlotTarget::ThisMachine);
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// // Nor can an OwnerProof be built by hand (its field is private).
    /// use endora_foundation::{application::{Core, OwnerProof, SlotTarget}, domain::responsibility::Node};
    /// fn forge(core: &Core) {
    ///     let proof = OwnerProof {};
    ///     let _ = core.bind_node_slot(&proof, Node::Watchdog, SlotTarget::ThisMachine);
    /// }
    /// ```
    ///
    /// # Errors
    /// `Conflict` `PAIRING_NOT_LIVE` when the peer has no active, unrevoked pairing; a store
    /// failure.
    pub fn bind_node_slot(&self, proof: &OwnerProof, slot: Node, target: SlotTarget) -> Res<i64> {
        self.sweep_pairings(None)?;
        let now = self.now_ms();
        let (pairing_id, output) = match target {
            SlotTarget::ThisMachine => {
                (None, format!("slot {} bound to this machine", slot.name()))
            }
            SlotTarget::Peer(peer) => {
                let revoked = self.store().revoked_peer_ids()?;
                let live = self
                    .store()
                    .pairing_by_peer(&peer)?
                    .filter(|p| p.state == PairingState::Active && !revoked.contains(&peer));
                let Some(p) = live else {
                    return Err(not_live(
                        "a slot is bound only to an active pairing".to_owned(),
                    ));
                };
                (
                    Some(p.id),
                    format!("slot {} bound to pairing {}", slot.name(), p.id),
                )
            }
        };
        let evidence = note("core.bind_node_slot", &proof.actor(), output, now);
        Ok(self.store().bind_slot(slot, pairing_id, now, &evidence)?)
    }

    /// The whole slot binding history, in `seq` order.
    ///
    /// # Errors
    /// A store failure.
    pub fn node_slots(&self) -> Res<Vec<SlotBinding>> {
        Ok(self.store().node_slots()?)
    }
}
