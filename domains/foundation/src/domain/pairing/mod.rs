//! Peer pairing rules (ADR 0159): the closed messages of wire version 1, the fixed check order,
//! the pairing state machine and the owner's local events, as pure functions.
//!
//! Nothing here reads a clock, a file, a socket, a random source or a key. Bytes enter as a
//! [`WireValue`] that infrastructure decoded, time enters as [`EpochSeconds`], and cryptography
//! enters as verified facts ([`ProofFacts`]) that the application computed before calling
//! [`decide`]. The one-time code never enters this module. A purity test in
//! `tests/pairing_domain.rs` scans every file of this module and refuses any path to IO, a clock,
//! a JSON or crypto crate, or the network.
//!
//! Every refusal is one fixed code chosen by the first failing check, and no refusal carries any
//! part of its input.

use std::collections::BTreeSet;
use std::fmt;

pub mod endpoint;
mod machine;
mod wire;

pub use machine::{apply_local, apply_local_grant, decide};
pub(crate) use wire::epoch_seconds;
pub use wire::{
    Arch, Capability, GpuKind, HeartbeatRole, HeartbeatStatus, Message, NodeRole, Os, Preemption,
    WireValue, parse,
};

/// Most effect classes one `pair grant` may name (Slice 8d, LG5).
pub const MAX_GRANT_CLASSES: usize = 8;
/// Latest grant end `pair grant` accepts, in seconds (10^11, about the year 5138; LG5).
pub const NOT_AFTER_MAX_S: i64 = 100_000_000_000;
/// The one wire version this module speaks. Anything older is a downgrade, anything newer is
/// refused; there is no negotiation.
pub const WIRE_VERSION: i64 = 1;
/// Deepest nesting a message may have; deeper refuses as a forbidden key would (fail closed).
pub const MAX_DEPTH: usize = 64;
/// Largest counter or sequence number on the wire (2 to the 53rd).
pub const MAX_COUNTER: i64 = 1 << 53;
/// Keys that no message may carry at any depth, whatever their value.
pub const FORBIDDEN_KEYS: [&str; 9] = [
    "self_replicate",
    "auto_install",
    "auto_upgrade",
    "remote_exec",
    "push_upgrade",
    "silent_upgrade",
    "lan_scan",
    "install_url",
    "upgrade_url",
];
/// Top-level keys that would open an algorithm or version negotiation.
pub const NEGOTIATION_KEYS: [&str; 7] = [
    "alg",
    "sig_alg",
    "mac_alg",
    "hash_alg",
    "cipher",
    "suite",
    "min_version",
];
/// The nine message types of wire version 1, closed.
pub const MESSAGE_TYPES: [&str; 9] = [
    "join_request",
    "join_accept",
    "owner_confirm",
    "pin_confirm",
    "capability_advertisement",
    "grant_notice",
    "heartbeat",
    "revoke",
    "refusal",
];

/// A closed set of wire words: the enum, its wire string and the reverse lookup.
macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        $name:ident { $($(#[$vmeta:meta])* $variant:ident = $text:literal),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $variant),+
        }

        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// The wire string.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $text),+
                }
            }

            /// The value a wire string names, if any (exact, case-sensitive).
            #[must_use]
            pub fn from_wire(text: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|value| value.as_str() == text)
            }
        }
    };
}
pub(crate) use wire_enum;

wire_enum! {
    /// Where one pairing record stands. `revoked` and `expired` are terminal.
    PairingState {
        /// No offer was ever opened on this record.
        Unpaired = "unpaired",
        /// An offer is open (issuer) or being answered (joiner).
        CodeIssued = "code_issued",
        /// The peer's key is pinned; no heartbeat yet.
        KeyPinned = "key_pinned",
        /// At least one valid heartbeat arrived after pinning.
        Active = "active",
        /// Revoked on this node or by the peer's notice. Terminal.
        Revoked = "revoked",
        /// The offer or the activation window ended. Terminal.
        Expired = "expired",
    }
}

wire_enum! {
    /// Which side of the ceremony this node played.
    Role {
        /// The node that ran `pair start` and owns the offer.
        Issuer = "issuer",
        /// The node that answered the offer with `join`.
        Joiner = "joiner",
    }
}

wire_enum! {
    /// The effect class of a capability or a grant.
    EffectClass {
        /// Reads only.
        ReadOnly = "read_only",
        /// Informational and safe to repeat.
        IdempotentInformational = "idempotent_informational",
        /// Consequential behind a fence; never grantable in wire version 1.
        FencedConsequential = "fenced_consequential",
    }
}

wire_enum! {
    /// Why a peer revoked a pairing (display only; no step acts on it).
    RevokeReason {
        /// The owner revoked it.
        OwnerRevoked = "owner_revoked",
        /// A key is believed compromised.
        KeyCompromise = "key_compromise",
        /// The node is leaving.
        Left = "left",
    }
}

wire_enum! {
    /// A message or local event that was accepted, as its wire code.
    Accepted {
        /// A valid join request; the owner still has to confirm.
        JoinAcceptedPendingOwner = "JOIN_ACCEPTED_PENDING_OWNER",
        /// The joiner verified the issuer's accept proof.
        JoinAcceptVerified = "JOIN_ACCEPT_VERIFIED",
        /// The peer's key is pinned.
        KeyPinned = "KEY_PINNED",
        /// A valid heartbeat from the pinned peer.
        HeartbeatOk = "HEARTBEAT_OK",
        /// A capability declaration was recorded; it grants nothing.
        CapabilityRecorded = "CAPABILITY_RECORDED",
        /// One grant for one responsibility was recorded.
        GrantRecorded = "GRANT_RECORDED",
        /// The pairing is revoked.
        Revoked = "REVOKED",
        /// A refusal from the peer was noted.
        RefusalNoted = "REFUSAL_NOTED",
        /// The local `pair start` opened an offer (never on the wire).
        OfferIssued = "OFFER_ISSUED",
        /// The local `pair grant` issued one grant (never on the wire; Slice 8d).
        GrantIssued = "GRANT_ISSUED",
    }
}

impl Accepted {
    /// The wire code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.as_str()
    }
}

wire_enum! {
    /// Every refusal is one fixed code, chosen by the first failing check. It never carries input.
    Refusal {
        /// Not an object, a missing or extra key, or a field of the wrong shape.
        SchemaRefused = "SCHEMA_REFUSED",
        /// `type` is not one of the nine types.
        UnknownMessageType = "UNKNOWN_MESSAGE_TYPE",
        /// A forbidden key at any depth, or nesting deeper than [`MAX_DEPTH`].
        SelfReplicationRefused = "SELF_REPLICATION_REFUSED",
        /// A negotiation key, or a version below the minimum.
        DowngradeRefused = "DOWNGRADE_REFUSED",
        /// A version above the one this node speaks.
        VersionRefused = "VERSION_REFUSED",
        /// The message does not fit this node's role or state.
        StateRefused = "STATE_REFUSED",
        /// The offer id is not this node's offer.
        UnknownOffer = "UNKNOWN_OFFER",
        /// The one-time code was already used.
        CodeConsumed = "CODE_CONSUMED",
        /// The offer's lifetime ended.
        CodeExpired = "CODE_EXPIRED",
        /// The failed-proof budget is spent; the offer is burned.
        CodeBurned = "CODE_BURNED",
        /// Too many attempts in the rate window.
        RateLimited = "RATE_LIMITED",
        /// The keyed proof does not match.
        BadProof = "BAD_PROOF",
        /// The owner saw different short authentication strings.
        SasMismatch = "SAS_MISMATCH",
        /// The step needs the owner on this node.
        OwnerProofRequired = "OWNER_PROOF_REQUIRED",
        /// Not the pinned peer, or a signature that does not verify under its key.
        UnpinnedPeer = "UNPINNED_PEER",
        /// The message is addressed to another node.
        Misdirected = "MISDIRECTED",
        /// A counter or sequence number that does not rise.
        ReplayRefused = "REPLAY_REFUSED",
        /// No heartbeat within the activation window after pinning.
        ActivationExpired = "ACTIVATION_EXPIRED",
        /// A capability declaration claims authority or grants.
        AuthorityClaimRefused = "AUTHORITY_CLAIM_REFUSED",
        /// A peer tried to grant authority to the owner node.
        GrantFromPeerRefused = "GRANT_FROM_PEER_REFUSED",
        /// A grant for an effect class wire version 1 cannot grant.
        GrantClassNotSupportedV1 = "GRANT_CLASS_NOT_SUPPORTED_V1",
        /// A grant beyond what this node declared.
        GrantExceedsDeclaration = "GRANT_EXCEEDS_DECLARATION",
        /// A grant whose end is not in the future.
        GrantExpired = "GRANT_EXPIRED",
        /// A key revoked on this node is never pinned again.
        RevokedKeyRefused = "REVOKED_KEY_REFUSED",
    }
}

impl Refusal {
    /// The wire code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.as_str()
    }
}

/// Seconds since the Unix epoch, the wire unit. The application passes its millisecond clock
/// divided by 1000.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EpochSeconds(pub i64);

/// Decode `N` bytes from exactly `2 * N` lowercase hex characters.
fn bytes_from_lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let raw = text.as_bytes();
    if raw.len() != N * 2 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(raw.chunks_exact(2)) {
        *slot = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

fn write_lower_hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}

/// A node's identity: the first 16 bytes of SHA-256 over its raw public key (32 lowercase hex
/// characters on the wire). The application computes it; the domain only compares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub [u8; 16]);

impl PeerId {
    /// The id from its 32 lowercase hex characters, or `None` for any other text.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        bytes_from_lower_hex(text).map(Self)
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_lower_hex(&self.0, f)
    }
}

/// A keyed proof or an owner proof reference: 32 bytes, 64 lowercase hex characters on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mac(pub [u8; 32]);

impl Mac {
    /// The value from its 64 lowercase hex characters, or `None` for any other text.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        bytes_from_lower_hex(text).map(Self)
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_lower_hex(&self.0, f)
    }
}

/// A checked wire text of one fixed shape. It keeps the exact characters, so two spellings are
/// never treated as one value (a base64url text of these lengths has spare bits, so decoding
/// would merge spellings; decoding is the application's job).
macro_rules! wire_text {
    ($(#[$meta:meta])* $name:ident, $check:expr) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// The value, if the text has this type's exact shape.
            #[must_use]
            pub fn from_wire(text: &str) -> Option<Self> {
                let check: fn(&str) -> bool = $check;
                check(text).then(|| Self(text.to_owned()))
            }

            /// The exact wire text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

fn is_base64url(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

wire_text!(
    /// An offer or grant id: 16 bytes as 22 base64url characters, no padding.
    OfferId,
    |t| is_base64url(t, 22)
);
wire_text!(
    /// A raw Ed25519 public key: 32 bytes as 43 base64url characters, no padding.
    PublicKey,
    |t| is_base64url(t, 43)
);
wire_text!(
    /// A ceremony nonce: 16 bytes as 22 base64url characters, no padding.
    Nonce,
    |t| is_base64url(t, 22)
);
wire_text!(
    /// An Ed25519 signature: 64 bytes as 86 base64url characters, no padding.
    Signature,
    |t| is_base64url(t, 86)
);
wire_text!(
    /// A node label: 1 to 32 of `a` to `z`, `0` to `9` and `-`.
    Label,
    |t| (1..=32).contains(&t.len())
        && t.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
);
wire_text!(
    /// A responsibility id: a lowercase letter or digit, then up to 63 of those or `-`.
    ResponsibilityId,
    |t| (1..=64).contains(&t.len())
        && t.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && b == b'-')
        })
);
wire_text!(
    /// A software version for display: three dot-separated runs of 1 to 4 digits.
    Version,
    |t| {
        let parts: Vec<&str> = t.split('.').collect();
        parts.len() == 3
            && parts
                .iter()
                .all(|p| (1..=4).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
    }
);

/// What the offer looks like to the domain. The one-time code is NOT here: it lives in the
/// application's memory for the window only, and the database holds its SHA-256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferView {
    /// The offer's id.
    pub offer_id: OfferId,
    /// The issuer's public key the offer was made under.
    pub issuer_pub: PublicKey,
    /// The first second at which the offer is expired.
    pub expires_at: EpochSeconds,
    /// Whether the one-time code was already used.
    pub consumed: bool,
    /// Failed proofs so far.
    pub failed_attempts: u32,
    /// When each attempt arrived (for the rate window).
    pub attempt_times: Vec<EpochSeconds>,
}

/// One pairing record as the domain sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSnapshot {
    /// Which side this node played.
    pub role: Role,
    /// This node's id.
    pub own_id: PeerId,
    /// This node's public key.
    pub own_pub: PublicKey,
    /// The joiner's own ceremony nonce (joiner only).
    pub own_nonce: Option<Nonce>,
    /// Where the record stands.
    pub state: PairingState,
    /// The pinned peer, once pinned.
    pub peer_id: Option<PeerId>,
    /// The offer this record was opened with.
    pub offer: OfferView,
    /// The joiner key and label waiting for the owner's confirmation (issuer only).
    pub pending_join: Option<(PublicKey, Label)>,
    /// When the peer's key was pinned.
    pub pinned_at: Option<EpochSeconds>,
    /// The highest heartbeat counter accepted so far.
    pub last_counter: i64,
    /// The highest sequence number accepted so far.
    pub last_seq: i64,
    /// The effect classes this node declared it can run.
    pub declared_effect_classes: BTreeSet<EffectClass>,
    /// Every peer id ever revoked on this node; such a key is never pinned again.
    pub revoked_peer_ids: BTreeSet<PeerId>,
}

/// Whether a keyed proof matched, as the application computed it in constant time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofVerdict {
    /// The proof matches.
    Matches,
    /// The proof does not match.
    DoesNotMatch,
}

/// Whether a signature verified under the key the message must come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigVerdict {
    /// It verifies.
    Valid,
    /// It does not verify.
    Invalid,
}

/// Verified facts the application computed through its crypto port before calling [`decide`].
/// A missing verdict counts as a failed one; a missing fingerprint fails closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofFacts {
    /// `join_request`: the keyed proof labelled `endora-join-v1`.
    pub join_proof: Option<ProofVerdict>,
    /// `join_accept`: the keyed proof labelled `endora-accept-v1`.
    pub accept_proof: Option<ProofVerdict>,
    /// The fingerprint of `join_request.joiner_pub`.
    pub joiner_peer_id: Option<PeerId>,
    /// The fingerprint of the `issuer_pub` of a `join_accept` or `pin_confirm`.
    pub issuer_peer_id: Option<PeerId>,
    /// The fingerprint of the pending join's key.
    pub pending_peer_id: Option<PeerId>,
    /// The signature verdict under the key the message must come from.
    pub signature: SigVerdict,
}

/// The fixed rules of wire version 1. Not configurable: only [`PairingRules::V1`] exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PairingRules {
    /// Shortest offer lifetime `pair start` accepts.
    pub ttl_min_s: i64,
    /// Longest offer lifetime `pair start` accepts.
    pub ttl_max_s: i64,
    /// The lifetime when none is given.
    pub ttl_default_s: i64,
    /// Failed proofs that burn an offer.
    pub max_failed_attempts: u32,
    /// Attempts allowed in one rate window.
    pub rate_limit_max_attempts: usize,
    /// The rate window.
    pub rate_limit_per_s: i64,
    /// Time after pinning within which the first heartbeat must arrive.
    pub activation_window_s: i64,
    /// The effect classes a wire version 1 grant may carry.
    pub grantable_effect_classes_v1: [EffectClass; 2],
}

impl PairingRules {
    /// The rules of wire version 1.
    pub const V1: PairingRules = PairingRules {
        ttl_min_s: 60,
        ttl_max_s: 900,
        ttl_default_s: 600,
        max_failed_attempts: 3,
        rate_limit_max_attempts: 5,
        rate_limit_per_s: 60,
        activation_window_s: 600,
        grantable_effect_classes_v1: [EffectClass::ReadOnly, EffectClass::IdempotentInformational],
    };
}

/// Whether to tell the peer about a local revoke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerNotice {
    /// Send nothing.
    None,
    /// Send one signed `revoke`, best effort; never awaited, never retried on a schedule.
    BestEffort,
}

/// One grant for one responsibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// The responsibility the grant is for.
    pub responsibility_id: ResponsibilityId,
    /// The effect classes granted, in wire order.
    pub effect_classes: Vec<EffectClass>,
}

/// The whole outcome of one decision. The application applies it in one store transaction; the
/// domain changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// What was accepted, or the one refusal.
    pub outcome: Result<Accepted, Refusal>,
    /// The record's state afterwards.
    pub next_state: PairingState,
    /// Authority granted by this message (at most one grant).
    pub granted_authority: Vec<Grant>,
    /// Whether the one-time code is used up.
    pub consumes_code: bool,
    /// The failed-proof count afterwards.
    pub failed_attempts_after: u32,
    /// The peer id pinned by this decision.
    pub pinned_peer_id: Option<PeerId>,
    /// Whether the application appends `now` to the offer's attempt times.
    pub attempt_recorded: bool,
    /// When the pairing was revoked (stored as milliseconds).
    pub revoked_at: Option<EpochSeconds>,
    /// Every grant naming this peer ends in the same transaction.
    pub drops_grants_for: Option<PeerId>,
    /// Whether to send the peer a best-effort notice.
    pub peer_notice: PeerNotice,
}

impl Decision {
    /// A refusal that changes nothing: the state, the offer counters and every other field stay
    /// as they are. The application also uses it for a refusal from [`parse`].
    #[must_use]
    pub fn refused(node: &NodeSnapshot, refusal: Refusal) -> Self {
        Self::unchanged(node, Err(refusal))
    }

    fn unchanged(node: &NodeSnapshot, outcome: Result<Accepted, Refusal>) -> Self {
        Self {
            outcome,
            next_state: node.state,
            granted_authority: Vec::new(),
            consumes_code: false,
            failed_attempts_after: node.offer.failed_attempts,
            pinned_peer_id: None,
            attempt_recorded: false,
            revoked_at: None,
            drops_grants_for: None,
            peer_notice: PeerNotice::None,
        }
    }

    /// The wire code of the outcome.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self.outcome {
            Ok(accepted) => accepted.code(),
            Err(refusal) => refusal.code(),
        }
    }
}

/// Local owner events: they arrive only through the owner's own command on this node, never from
/// the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalEvent {
    /// `pair start`: open an offer on a fresh record.
    PairStart {
        /// Whether the application holds an authenticated owner proof for this call.
        owner_proof: bool,
        /// The offer lifetime asked for.
        ttl_s: i64,
    },
    /// `pair revoke PEER_ID`: end the pairing now, on this node, with or without the peer.
    OwnerRevoke {
        /// Whether the application holds an authenticated owner proof for this call.
        owner_proof: bool,
        /// The peer the owner named.
        peer_id: PeerId,
    },
}

/// The owner's `pair grant` on the issuer node (Slice 8d): one grant for one responsibility to
/// the pinned peer. Its own event, not a [`LocalEvent`] variant, so that event stays `Copy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantEvent {
    /// Whether the application holds an authenticated owner proof for this call.
    pub owner_proof: bool,
    /// The peer the owner named.
    pub peer_id: PeerId,
    /// The responsibility the grant is for.
    pub responsibility_id: ResponsibilityId,
    /// The effect classes granted, in the owner's order.
    pub effect_classes: Vec<EffectClass>,
    /// When the grant ends.
    pub not_after: EpochSeconds,
}
