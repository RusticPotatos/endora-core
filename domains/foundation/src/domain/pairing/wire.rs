//! Gates 1 to 6 of wire version 1: a decoded value becomes one typed [`Message`], or the first
//! failing gate's refusal. The order is fixed: object, forbidden keys at any depth, known type,
//! negotiation keys, version, then the exact key set and every field's shape.

use std::collections::BTreeMap;

use super::{
    EffectClass, EpochSeconds, FORBIDDEN_KEYS, Label, MAX_COUNTER, MAX_DEPTH, MESSAGE_TYPES, Mac,
    NEGOTIATION_KEYS, Nonce, OfferId, PeerId, PublicKey, Refusal, ResponsibilityId, RevokeReason,
    Signature, Version, WIRE_VERSION, wire_enum,
};

/// A decoded wire value. Infrastructure builds it from bytes and refuses duplicate keys,
/// non-ASCII text and integers outside `i64` before the domain runs (each is `SCHEMA_REFUSED`);
/// a float stays visible as [`WireValue::NonInteger`].
#[derive(Clone, Debug, PartialEq)]
pub enum WireValue {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An integer.
    Int(i64),
    /// Any number that is not an integer.
    NonInteger,
    /// A string.
    Str(String),
    /// A list.
    List(Vec<WireValue>),
    /// An object; keys are unique.
    Object(BTreeMap<String, WireValue>),
}

wire_enum! {
    /// The operating system a node declares.
    Os {
        /// Linux.
        Linux = "linux",
        /// macOS.
        Macos = "macos",
    }
}

wire_enum! {
    /// The processor architecture a node declares.
    Arch {
        /// 64-bit ARM.
        Aarch64 = "aarch64",
        /// 64-bit x86.
        X86_64 = "x86_64",
    }
}

wire_enum! {
    /// The kind of GPU a node declares.
    GpuKind {
        /// No GPU.
        None = "none",
        /// Apple silicon.
        Apple = "apple",
        /// NVIDIA.
        Nvidia = "nvidia",
        /// AMD.
        Amd = "amd",
        /// Anything else.
        Other = "other",
    }
}

wire_enum! {
    /// How a node lets other work preempt its local models.
    Preemption {
        /// No preemption.
        None = "none",
        /// The first fixed preemption policy.
        B12V1 = "b12-v1",
    }
}

wire_enum! {
    /// A role a node may declare it can play.
    NodeRole {
        /// Watches another node.
        Watch = "watch",
        /// Runs work.
        Executor = "executor",
    }
}

wire_enum! {
    /// The role a heartbeat's sender reports.
    HeartbeatRole {
        /// Watches another node.
        Watch = "watch",
        /// Runs work.
        Executor = "executor",
        /// The owner node.
        Owner = "owner",
    }
}

wire_enum! {
    /// The status a heartbeat reports (display only).
    HeartbeatStatus {
        /// Healthy.
        Ok = "ok",
        /// Running with a problem.
        Degraded = "degraded",
    }
}

/// A node's description of itself. It is never authority: `authority` must be `none` and the
/// grants list empty, which the handler checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    /// The declaring node.
    pub node_id: PeerId,
    /// Strictly rising sequence number.
    pub seq: i64,
    /// When the declaration was made.
    pub issued_at: EpochSeconds,
    /// Operating system.
    pub os: Os,
    /// Architecture.
    pub arch: Arch,
    /// Memory in MiB.
    pub ram_mb: i64,
    /// GPU kind.
    pub gpu_kind: GpuKind,
    /// Names of models served on the node's loopback.
    pub loopback_models: Vec<String>,
    /// Preemption policy.
    pub preemption_policy: Preemption,
    /// Roles the node says it can play.
    pub roles: Vec<NodeRole>,
    /// Effect classes the node says it can run.
    pub effect_classes: Vec<EffectClass>,
    /// The authority the node claims; only `none` is accepted.
    pub authority: String,
    /// How many grants the node claims to hold; only zero is accepted.
    pub grants: usize,
    /// The node's signature.
    pub sig: Signature,
}

/// The nine message types of wire version 1, closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Joiner to issuer: answer an offer with a keyed proof.
    JoinRequest {
        /// The offer answered.
        offer_id: OfferId,
        /// The joiner's public key.
        joiner_pub: PublicKey,
        /// The joiner's nonce.
        joiner_nonce: Nonce,
        /// The joiner's label.
        joiner_label: Label,
        /// The keyed proof over both keys and the nonce.
        proof: Mac,
    },
    /// Issuer to joiner: prove the issuer holds the same code.
    JoinAccept {
        /// The offer answered.
        offer_id: OfferId,
        /// The issuer's public key.
        issuer_pub: PublicKey,
        /// The issuer's nonce.
        issuer_nonce: Nonce,
        /// The keyed proof over both keys and both nonces.
        proof: Mac,
    },
    /// The owner's confirmation on the issuer, after comparing the short authentication strings.
    OwnerConfirm {
        /// The offer confirmed.
        offer_id: OfferId,
        /// Whether the owner saw matching strings.
        sas_match: bool,
        /// Whether the owner was authenticated.
        owner_proof: bool,
    },
    /// Issuer to joiner: the issuer pinned the joiner's key.
    PinConfirm {
        /// The offer.
        offer_id: OfferId,
        /// The issuer's public key.
        issuer_pub: PublicKey,
        /// The joiner key the issuer pinned.
        joiner_pub: PublicKey,
        /// When the issuer confirmed.
        confirmed_at: EpochSeconds,
        /// The issuer's signature.
        sig: Signature,
    },
    /// A node's description of itself.
    CapabilityAdvertisement(Box<Capability>),
    /// Owner node to peer: one grant for one responsibility.
    GrantNotice {
        /// The grant's id.
        grant_id: OfferId,
        /// The node the grant is for.
        node_id: PeerId,
        /// The responsibility.
        responsibility_id: ResponsibilityId,
        /// The effect classes granted, in wire order.
        effect_classes: Vec<EffectClass>,
        /// When the grant ends.
        not_after: EpochSeconds,
        /// Strictly rising sequence number.
        seq: i64,
        /// Reference to the owner's proof on the owner node.
        owner_proof_ref: Mac,
        /// The owner node's signature.
        sig: Signature,
    },
    /// A signed liveness message from the pinned peer.
    Heartbeat {
        /// The sender.
        node_id: PeerId,
        /// The receiver.
        peer_id: PeerId,
        /// Strictly rising counter.
        counter: i64,
        /// When it was sent.
        sent_at: EpochSeconds,
        /// The sender's software version (display only).
        software_version: Version,
        /// The sender's store schema version (display only).
        schema_version: i64,
        /// The sender's role.
        role: HeartbeatRole,
        /// The sender's status.
        status: HeartbeatStatus,
        /// The sender's signature.
        sig: Signature,
    },
    /// A peer's signed revocation decision.
    Revoke {
        /// The node revoked.
        node_id: PeerId,
        /// The node that decided.
        revoked_by: PeerId,
        /// Why.
        reason: RevokeReason,
        /// Strictly rising sequence number.
        seq: i64,
        /// The deciding node's signature.
        sig: Signature,
    },
    /// The peer refused something; noted, never acted on.
    Refusal {
        /// The peer's refusal code.
        code: String,
        /// The peer's reference for it.
        reference: String,
    },
}

/// Gates 1 to 6. The typed message, or the first failing gate's refusal.
///
/// # Errors
///
/// The refusal of the first failing gate.
pub fn parse(value: &WireValue) -> Result<Message, Refusal> {
    // G1: an object.
    let WireValue::Object(map) = value else {
        return Err(Refusal::SchemaRefused);
    };
    // G2: no forbidden key at any depth, whatever its value; too deep fails closed.
    if forbidden_or_too_deep(value) {
        return Err(Refusal::SelfReplicationRefused);
    }
    // G3: one of the nine types.
    let kind = match map.get("type") {
        Some(WireValue::Str(kind)) if MESSAGE_TYPES.contains(&kind.as_str()) => kind.as_str(),
        _ => return Err(Refusal::UnknownMessageType),
    };
    // G4: no negotiation.
    if NEGOTIATION_KEYS.iter().any(|key| map.contains_key(*key)) {
        return Err(Refusal::DowngradeRefused);
    }
    // G5: the integer version, exactly this one.
    let Some(WireValue::Int(version)) = map.get("v") else {
        return Err(Refusal::SchemaRefused);
    };
    if *version < WIRE_VERSION {
        return Err(Refusal::DowngradeRefused);
    }
    if *version != WIRE_VERSION {
        return Err(Refusal::VersionRefused);
    }
    // G6: the exact key set, then every field's shape.
    let keys = keys_of(kind);
    let known = |key: &String| key == "v" || key == "type" || keys.contains(&key.as_str());
    if map.len() != keys.len() + 2 || !map.keys().all(known) {
        return Err(Refusal::SchemaRefused);
    }
    typed(kind, &Fields(map)).ok_or(Refusal::SchemaRefused)
}

/// True when a forbidden key appears at any depth, or the value nests deeper than
/// [`MAX_DEPTH`]. Iterative, so a deep value cannot exhaust the stack here.
fn forbidden_or_too_deep(root: &WireValue) -> bool {
    let mut stack = vec![(root, 0usize)];
    while let Some((item, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            return true;
        }
        match item {
            WireValue::Object(map) => {
                for (key, child) in map {
                    if FORBIDDEN_KEYS.contains(&key.as_str()) {
                        return true;
                    }
                    stack.push((child, depth + 1));
                }
            }
            WireValue::List(items) => stack.extend(items.iter().map(|child| (child, depth + 1))),
            _ => {}
        }
    }
    false
}

/// The fields of each type, besides `v` and `type`.
fn keys_of(kind: &str) -> &'static [&'static str] {
    match kind {
        "join_request" => &[
            "offer_id",
            "joiner_pub",
            "joiner_nonce",
            "joiner_label",
            "proof",
        ],
        "join_accept" => &["offer_id", "issuer_pub", "issuer_nonce", "proof"],
        "owner_confirm" => &["offer_id", "sas_match", "owner_proof"],
        "pin_confirm" => &[
            "offer_id",
            "issuer_pub",
            "joiner_pub",
            "confirmed_at",
            "sig",
        ],
        "capability_advertisement" => &[
            "node_id",
            "seq",
            "issued_at",
            "os",
            "arch",
            "ram_mb",
            "gpu_kind",
            "loopback_models",
            "preemption_policy",
            "roles",
            "effect_classes",
            "authority",
            "grants",
            "sig",
        ],
        "grant_notice" => &[
            "grant_id",
            "node_id",
            "responsibility_id",
            "effect_classes",
            "not_after",
            "seq",
            "owner_proof_ref",
            "sig",
        ],
        "heartbeat" => &[
            "node_id",
            "peer_id",
            "counter",
            "sent_at",
            "software_version",
            "schema_version",
            "role",
            "status",
            "sig",
        ],
        "revoke" => &["node_id", "revoked_by", "reason", "seq", "sig"],
        _ => &["code", "ref"],
    }
}

/// The checked fields of one object; every getter is `None` for a wrong shape.
struct Fields<'a>(&'a BTreeMap<String, WireValue>);

impl<'a> Fields<'a> {
    fn text(&self, key: &str) -> Option<&'a str> {
        match self.0.get(key)? {
            WireValue::Str(text) => Some(text),
            _ => None,
        }
    }

    fn wire<T>(&self, key: &str, from: fn(&str) -> Option<T>) -> Option<T> {
        from(self.text(key)?)
    }

    fn int(&self, key: &str, low: i64, high: i64) -> Option<i64> {
        match self.0.get(key)? {
            WireValue::Int(n) if (low..=high).contains(n) => Some(*n),
            _ => None,
        }
    }

    fn boolean(&self, key: &str) -> Option<bool> {
        match self.0.get(key)? {
            WireValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn timestamp(&self, key: &str) -> Option<EpochSeconds> {
        epoch_seconds(self.text(key)?)
    }

    fn list(&self, key: &str, max: usize) -> Option<&'a [WireValue]> {
        match self.0.get(key)? {
            WireValue::List(items) if items.len() <= max => Some(items),
            _ => None,
        }
    }

    /// A list of at most `max` words, each accepted by `from`; empty only when allowed.
    fn words<T>(
        &self,
        key: &str,
        max: usize,
        allow_empty: bool,
        from: fn(&str) -> Option<T>,
    ) -> Option<Vec<T>> {
        let items = self.list(key, max)?;
        if items.is_empty() && !allow_empty {
            return None;
        }
        items
            .iter()
            .map(|item| match item {
                WireValue::Str(text) => from(text),
                _ => None,
            })
            .collect()
    }
}

fn peer_id(text: &str) -> Option<PeerId> {
    PeerId::from_hex(text)
}

fn mac(text: &str) -> Option<Mac> {
    Mac::from_hex(text)
}

fn model_name(text: &str) -> Option<String> {
    let ok = (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    ok.then(|| text.to_owned())
}

fn authority(text: &str) -> Option<String> {
    let ok =
        (1..=16).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    ok.then(|| text.to_owned())
}

fn refusal_code(text: &str) -> Option<String> {
    let ok = (1..=64).contains(&text.len())
        && text
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_uppercase() || (i > 0 && (b.is_ascii_digit() || b == b'_')));
    ok.then(|| text.to_owned())
}

fn refusal_reference(text: &str) -> Option<String> {
    let ok = (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    ok.then(|| text.to_owned())
}

/// The typed message for a known type whose key set is exact, or `None` for any wrong shape.
fn typed(kind: &str, f: &Fields<'_>) -> Option<Message> {
    let counter = |key: &str| f.int(key, 0, MAX_COUNTER);
    Some(match kind {
        "join_request" => Message::JoinRequest {
            offer_id: f.wire("offer_id", OfferId::from_wire)?,
            joiner_pub: f.wire("joiner_pub", PublicKey::from_wire)?,
            joiner_nonce: f.wire("joiner_nonce", Nonce::from_wire)?,
            joiner_label: f.wire("joiner_label", Label::from_wire)?,
            proof: f.wire("proof", mac)?,
        },
        "join_accept" => Message::JoinAccept {
            offer_id: f.wire("offer_id", OfferId::from_wire)?,
            issuer_pub: f.wire("issuer_pub", PublicKey::from_wire)?,
            issuer_nonce: f.wire("issuer_nonce", Nonce::from_wire)?,
            proof: f.wire("proof", mac)?,
        },
        "owner_confirm" => Message::OwnerConfirm {
            offer_id: f.wire("offer_id", OfferId::from_wire)?,
            sas_match: f.boolean("sas_match")?,
            owner_proof: f.boolean("owner_proof")?,
        },
        "pin_confirm" => Message::PinConfirm {
            offer_id: f.wire("offer_id", OfferId::from_wire)?,
            issuer_pub: f.wire("issuer_pub", PublicKey::from_wire)?,
            joiner_pub: f.wire("joiner_pub", PublicKey::from_wire)?,
            confirmed_at: f.timestamp("confirmed_at")?,
            sig: f.wire("sig", Signature::from_wire)?,
        },
        "capability_advertisement" => Message::CapabilityAdvertisement(Box::new(Capability {
            node_id: f.wire("node_id", peer_id)?,
            seq: counter("seq")?,
            issued_at: f.timestamp("issued_at")?,
            os: f.wire("os", Os::from_wire)?,
            arch: f.wire("arch", Arch::from_wire)?,
            ram_mb: f.int("ram_mb", 1, 1 << 20)?,
            gpu_kind: f.wire("gpu_kind", GpuKind::from_wire)?,
            loopback_models: f.words("loopback_models", 16, true, model_name)?,
            preemption_policy: f.wire("preemption_policy", Preemption::from_wire)?,
            roles: f.words("roles", 8, true, NodeRole::from_wire)?,
            effect_classes: f.words("effect_classes", 8, true, EffectClass::from_wire)?,
            authority: f.wire("authority", authority)?,
            grants: f.list("grants", 16)?.len(),
            sig: f.wire("sig", Signature::from_wire)?,
        })),
        "grant_notice" => Message::GrantNotice {
            grant_id: f.wire("grant_id", OfferId::from_wire)?,
            node_id: f.wire("node_id", peer_id)?,
            responsibility_id: f.wire("responsibility_id", ResponsibilityId::from_wire)?,
            effect_classes: f.words("effect_classes", 8, false, EffectClass::from_wire)?,
            not_after: f.timestamp("not_after")?,
            seq: counter("seq")?,
            owner_proof_ref: f.wire("owner_proof_ref", mac)?,
            sig: f.wire("sig", Signature::from_wire)?,
        },
        "heartbeat" => Message::Heartbeat {
            node_id: f.wire("node_id", peer_id)?,
            peer_id: f.wire("peer_id", peer_id)?,
            counter: counter("counter")?,
            sent_at: f.timestamp("sent_at")?,
            software_version: f.wire("software_version", Version::from_wire)?,
            schema_version: f.int("schema_version", 1, 1000)?,
            role: f.wire("role", HeartbeatRole::from_wire)?,
            status: f.wire("status", HeartbeatStatus::from_wire)?,
            sig: f.wire("sig", Signature::from_wire)?,
        },
        "revoke" => Message::Revoke {
            node_id: f.wire("node_id", peer_id)?,
            revoked_by: f.wire("revoked_by", peer_id)?,
            reason: f.wire("reason", RevokeReason::from_wire)?,
            seq: counter("seq")?,
            sig: f.wire("sig", Signature::from_wire)?,
        },
        _ => Message::Refusal {
            code: f.wire("code", refusal_code)?,
            reference: f.wire("ref", refusal_reference)?,
        },
    })
}

/// `YYYY-MM-DDTHH:MM:SSZ` exactly, a real calendar date and time (year 1 to 9999, no leap
/// second), as seconds since the epoch. Pure: a days-from-civil count, no clock.
pub(crate) fn epoch_seconds(text: &str) -> Option<EpochSeconds> {
    let b = text.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<i64> {
        b[from..to].iter().try_fold(0i64, |acc, c| {
            c.is_ascii_digit().then(|| acc * 10 + i64::from(c - b'0'))
        })
    };
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if year < 1 || !(1..=month_days).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Days from 1970-01-01 to the date (proleptic Gregorian), counting years from March.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(EpochSeconds(
        days * 86_400 + hour * 3_600 + minute * 60 + second,
    ))
}
