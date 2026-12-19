//! The Core pairing service (ADR 0159, Slice 8b, section 4): an in-process ceremony between two
//! Cores on two temporary stores, every message carried as `pairing_wire` bytes, with the real
//! `ring` adapter and with a deterministic double over it: start, join, accept, equal SAS on both
//! screens, confirm, pin, one heartbeat each way, both `active`; a slot binding; revocation from
//! either side (local and by notice); no resurrection of a revoked key; refusals write only what
//! their decision says; owner_confirm bytes are refused; a grant for an unknown responsibility
//! writes nothing (D14); the expiry sweep; one evidence row per start, confirm, revoke and bind,
//! in the same transaction as its change; no key byte in the dump, evidence or snapshot.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use endora_foundation::application::{
    Ceremony, IssuerCeremony, NewIdentity, OfferHello, OwnerProof,
    PAIRING_GRANT_UNKNOWN_RESPONSIBILITY, PAIRING_NOT_LIVE, PAIRING_OWNER_CONFIRM_LOCAL_ONLY,
    PairingCode, PairingCrypto, PairingCryptoError, Processed, Sas, SlotTarget, SnapshotLimits,
    snapshot_json,
};
use endora_foundation::domain::pairing::endpoint::{self, TlsRequirement};
use endora_foundation::domain::pairing::{
    EffectClass, EpochSeconds, HeartbeatRole, HeartbeatStatus, Label, Mac, Message, Nonce, OfferId,
    PairingState, PeerId, PeerNotice, ProofVerdict, PublicKey, ResponsibilityId, RevokeReason,
    Role, SigVerdict, Signature, Version,
};
use endora_foundation::domain::responsibility::Node;
use endora_foundation::infrastructure::{
    ManualClock, RingPairingCrypto, base64url_encode, hex, pairing_wire,
};
use endora_kernel::{AppError, Clock as _};

const T0_MS: i64 = 1_797_508_800_000;
const TOKEN: &str = concat!(
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef"
);

/// One machine: a Core on its own file, its clock and its key directory.
struct Side {
    core: endora_foundation::application::Core,
    clock: Arc<ManualClock>,
    dir: PathBuf,
    db: PathBuf,
    keys: PathBuf,
}

impl Side {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("pair-svc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let clock = Arc::new(ManualClock::new(T0_MS));
        let core = endora_foundation::application::Core::open(db.to_str().unwrap(), clock.clone())
            .unwrap();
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
    fn proof(&self) -> OwnerProof {
        self.core.authenticate_owner(TOKEN).unwrap()
    }
    fn crypto(&self) -> RingPairingCrypto {
        RingPairingCrypto::open(self.keys.clone()).unwrap()
    }
    fn advance(&self, ms: i64) {
        let now = self.clock.now().unix_millis();
        self.clock.set(now + ms);
    }
    fn now_s(&self) -> i64 {
        self.clock.now().unix_millis() / 1000
    }
    fn raw(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.db).unwrap()
    }
    fn count(&self, sql: &str) -> i64 {
        self.raw().query_row(sql, [], |r| r.get(0)).unwrap()
    }
    fn evidence_calls(&self) -> Vec<String> {
        self.core
            .store()
            .evidence_all()
            .unwrap()
            .into_iter()
            .map(|e| e.call)
            .filter(|c| c.starts_with("core.pair") || c == "core.bind_node_slot")
            .collect()
    }
    fn key_files(&self) -> usize {
        std::fs::read_dir(&self.keys).map_or(0, |d| d.count())
    }
    fn seed_responsibility(&self, id: &str) {
        self.raw()
            .execute(
                "INSERT INTO responsibilities (id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, slo_coverage_permille, slo_freshness_max_ms, slo_missed_run_budget, params, created_ms) VALUES (?1, 'node-primary', 'node-watchdog', ?2, 3600000, 600000, 'idempotent_informational', 1, 1, 990, 7200000, 1, '{}', ?2)",
                rusqlite::params![id, T0_MS],
            )
            .unwrap();
    }
}

impl Drop for Side {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The deterministic double: the real adapter, with offer ids, codes and nonces from a counter.
struct Det {
    inner: RingPairingCrypto,
    next: Cell<u8>,
}

impl Det {
    fn new(inner: RingPairingCrypto, start: u8) -> Self {
        Self {
            inner,
            next: Cell::new(start),
        }
    }
    fn bytes(&self) -> [u8; 16] {
        let n = self.next.get();
        self.next.set(n.wrapping_add(1));
        [n; 16]
    }
}

impl PairingCrypto for Det {
    fn generate_identity(&self) -> Result<NewIdentity, PairingCryptoError> {
        self.inner.generate_identity()
    }
    fn fingerprint(&self, key: &PublicKey) -> Option<PeerId> {
        self.inner.fingerprint(key)
    }
    fn fresh_offer(&self) -> Result<(OfferId, PairingCode), PairingCryptoError> {
        let id = OfferId::from_wire(&base64url_encode(&self.bytes())).unwrap();
        Ok((id, PairingCode::from_bytes(self.bytes())))
    }
    fn fresh_nonce(&self) -> Result<Nonce, PairingCryptoError> {
        Ok(Nonce::from_wire(&base64url_encode(&self.bytes())).unwrap())
    }
    fn code_digest(&self, code: &PairingCode) -> String {
        self.inner.code_digest(code)
    }
    fn join_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
    ) -> Mac {
        self.inner
            .join_proof(code, offer, issuer, joiner, joiner_nonce)
    }
    fn accept_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        issuer_nonce: &Nonce,
    ) -> Mac {
        self.inner
            .accept_proof(code, offer, issuer, joiner, joiner_nonce, issuer_nonce)
    }
    fn check_join_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        got: &Mac,
    ) -> ProofVerdict {
        self.inner
            .check_join_proof(code, offer, issuer, joiner, joiner_nonce, got)
    }
    fn check_accept_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        issuer_nonce: &Nonce,
        got: &Mac,
    ) -> ProofVerdict {
        self.inner
            .check_accept_proof(code, offer, issuer, joiner, joiner_nonce, issuer_nonce, got)
    }
    fn sas(
        &self,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        issuer_nonce: &Nonce,
    ) -> Sas {
        self.inner.sas(issuer, joiner, joiner_nonce, issuer_nonce)
    }
    fn sign(&self, signer: &PeerId, message: &[u8]) -> Result<Signature, PairingCryptoError> {
        self.inner.sign(signer, message)
    }
    fn verify(&self, key: &PublicKey, message: &[u8], sig: &Signature) -> SigVerdict {
        self.inner.verify(key, message, sig)
    }
    fn has_key(&self, signer: &PeerId) -> bool {
        self.inner.has_key(signer)
    }
    fn forget(&self, signer: &PeerId) -> Result<(), PairingCryptoError> {
        self.inner.forget(signer)
    }
}

fn declared() -> BTreeSet<EffectClass> {
    [EffectClass::ReadOnly].into_iter().collect()
}

fn endpoint() -> endpoint::PeerEndpoint {
    endpoint::parse("https://[fd00::1]:8443", TlsRequirement::Required).unwrap()
}

fn label(text: &str) -> Label {
    Label::from_wire(text).unwrap()
}

fn hello_of(side: &Side, pairing_id: i64) -> OfferHello {
    let p = side.core.store().pairing(pairing_id).unwrap().unwrap();
    OfferHello {
        offer_id: p.offer_id.clone(),
        issuer_pub: p.issuer_pub.clone(),
        expires_at: EpochSeconds(p.expires_ms / 1000),
    }
}

fn typed_code(c: &IssuerCeremony) -> PairingCode {
    // What the owner types on the joiner: the shown text, parsed again.
    PairingCode::parse(&c.code().render()).unwrap()
}

fn state(side: &Side, id: i64) -> PairingState {
    side.core.store().pairing(id).unwrap().unwrap().state
}

/// A post-pin message signed by `from` with the placeholder signature replaced.
fn signed(crypto: &dyn PairingCrypto, signer: &PeerId, unsigned: Message) -> Vec<u8> {
    let sig = crypto
        .sign(signer, &pairing_wire::signing_bytes(&unsigned))
        .unwrap();
    pairing_wire::encode(&with_sig(unsigned, sig))
}

fn placeholder() -> Signature {
    Signature::from_wire(&"A".repeat(86)).unwrap()
}

fn with_sig(m: Message, sig: Signature) -> Message {
    match m {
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
    }
}

fn heartbeat(from: PeerId, to: PeerId, counter: i64, now_s: i64) -> Message {
    Message::Heartbeat {
        node_id: from,
        peer_id: to,
        counter,
        sent_at: EpochSeconds(now_s),
        software_version: Version::from_wire("0.12.0").unwrap(),
        schema_version: 14,
        role: HeartbeatRole::Watch,
        status: HeartbeatStatus::Ok,
        sig: placeholder(),
    }
}

/// Both sides after a full ceremony: (issuer pairing id, joiner pairing id).
struct Paired {
    a: i64,
    b: i64,
    a_id: PeerId,
    b_id: PeerId,
}

fn ceremony(sa: &Side, ca: &dyn PairingCrypto, sb: &Side, cb: &dyn PairingCrypto) -> Paired {
    let issuer = sa
        .core
        .pair_start(&sa.proof(), ca, 600, Some(label("watch-box")))
        .unwrap();
    let a = issuer.pairing_id();
    assert_eq!(state(sa, a), PairingState::CodeIssued);
    assert_eq!(issuer.sas(), None);
    let hello = hello_of(sa, a);
    let (joiner, join_bytes) = sb
        .core
        .join_begin(
            &sb.proof(),
            cb,
            &endpoint(),
            typed_code(&issuer),
            &hello,
            label("node-b"),
        )
        .unwrap();
    let b = joiner.pairing_id();
    let mut issuer = Ceremony::Issuer(issuer);
    let mut joiner = Ceremony::Joiner(joiner);

    let accepted = sa
        .core
        .process_pairing_message(ca, Some(&mut issuer), a, &declared(), &join_bytes)
        .unwrap();
    assert_eq!(accepted.decision.code(), "JOIN_ACCEPTED_PENDING_OWNER");
    let sas_a = accepted.sas.expect("the issuer shows a SAS");
    let accept_bytes = accepted.reply.expect("join_accept");
    assert!(sa.core.store().pairing(a).unwrap().unwrap().consumed);

    let verified = sb
        .core
        .process_pairing_message(cb, Some(&mut joiner), b, &declared(), &accept_bytes)
        .unwrap();
    assert_eq!(verified.decision.code(), "JOIN_ACCEPT_VERIFIED");
    assert_eq!(
        verified.sas,
        Some(sas_a),
        "both screens show the same six digits"
    );
    assert_eq!(sas_a.to_string().len(), 6);
    assert_eq!(state(sb, b), PairingState::CodeIssued);

    let Ceremony::Issuer(issuer_half) = &mut issuer else {
        unreachable!()
    };
    assert_eq!(issuer_half.sas(), Some(sas_a));
    let confirmed = sa
        .core
        .pair_confirm(&sa.proof(), ca, issuer_half, true)
        .unwrap();
    assert_eq!(confirmed.decision.code(), "KEY_PINNED");
    let pin_bytes = confirmed.reply.expect("pin_confirm");
    assert_eq!(state(sa, a), PairingState::KeyPinned);

    let pinned = sb
        .core
        .process_pairing_message(cb, Some(&mut joiner), b, &declared(), &pin_bytes)
        .unwrap();
    assert_eq!(pinned.decision.code(), "KEY_PINNED");
    assert_eq!(state(sb, b), PairingState::KeyPinned);

    let pa = sa.core.store().pairing(a).unwrap().unwrap();
    let pb = sb.core.store().pairing(b).unwrap().unwrap();
    let (a_id, b_id) = (pa.own_id, pb.own_id);
    assert_eq!(pa.peer.as_ref().unwrap().peer_id, b_id);
    assert_eq!(pb.peer.as_ref().unwrap().peer_id, a_id);
    assert_eq!(
        pa.peer.as_ref().unwrap().label.as_ref().map(Label::as_str),
        Some("watch-box")
    );
    // The application invariant the database cannot check: the pinned id is the key's fingerprint.
    assert_eq!(
        ca.fingerprint(&pa.peer.as_ref().unwrap().peer_pub),
        Some(b_id)
    );
    assert_eq!(
        cb.fingerprint(&pb.peer.as_ref().unwrap().peer_pub),
        Some(a_id)
    );

    sa.advance(1000);
    sb.advance(1000);
    let hb = signed(ca, &a_id, heartbeat(a_id, b_id, 1, sa.now_s()));
    let got = sb
        .core
        .process_pairing_message(cb, None, b, &declared(), &hb)
        .unwrap();
    assert_eq!(got.decision.code(), "HEARTBEAT_OK");
    let hb = signed(cb, &b_id, heartbeat(b_id, a_id, 1, sb.now_s()));
    let got = sa
        .core
        .process_pairing_message(ca, None, a, &declared(), &hb)
        .unwrap();
    assert_eq!(got.decision.code(), "HEARTBEAT_OK");
    assert_eq!(state(sa, a), PairingState::Active);
    assert_eq!(state(sb, b), PairingState::Active);
    // A replayed heartbeat is refused and changes nothing.
    let before = sb.core.store().dump_hash().unwrap();
    let again = signed(ca, &a_id, heartbeat(a_id, b_id, 1, sa.now_s()));
    let got = sb
        .core
        .process_pairing_message(cb, None, b, &declared(), &again)
        .unwrap();
    assert_eq!(got.decision.code(), "REPLAY_REFUSED");
    assert_eq!(sb.core.store().dump_hash().unwrap(), before);
    Paired { a, b, a_id, b_id }
}

#[test]
fn a_full_ceremony_with_the_real_adapter_then_bind_and_revoke_from_the_issuer() {
    let (sa, sb) = (Side::new("real-a"), Side::new("real-b"));
    let (ca, cb) = (sa.crypto(), sb.crypto());
    let p = ceremony(&sa, &ca, &sb, &cb);
    assert_eq!(
        sa.evidence_calls(),
        ["core.pair_start", "core.pair_confirm"]
    );
    assert_eq!(sb.evidence_calls(), ["core.pair_join", "core.pair_confirm"]);
    let joiner_actor = sb
        .core
        .store()
        .evidence_all()
        .unwrap()
        .into_iter()
        .find(|e| e.call == "core.pair_confirm")
        .unwrap()
        .actor;
    assert_eq!(joiner_actor, "pairing-peer");

    let seq = sa
        .core
        .bind_node_slot(&sa.proof(), Node::Watchdog, SlotTarget::Peer(p.b_id))
        .unwrap();
    let slots = sa.core.node_slots().unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(
        (slots[0].seq, slots[0].slot, slots[0].pairing_id),
        (seq, Node::Watchdog, Some(p.a))
    );
    let rows = sa.core.pair_list(&ca).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].slot, Some(Node::Watchdog));
    assert!(rows[0].key_present);
    assert_eq!(sa.evidence_calls().last().unwrap(), "core.bind_node_slot");

    // The key bytes appear in no dump, evidence row or snapshot.
    let key_file = sa.keys.join(format!("{}.pk8", p.a_id));
    let secret = std::fs::read(&key_file).unwrap();
    let dump = sa.core.store().canonical_dump().unwrap();
    let snapshot = snapshot_json(sa.core.store(), T0_MS, SnapshotLimits::default()).unwrap();
    for needle in [
        hex(&secret),
        base64url_encode(&secret),
        hex(&secret[secret.len() - 32..]),
    ] {
        assert!(!dump.contains(&needle));
        assert!(!snapshot.contains(&needle));
    }

    let revoked = sa.core.pair_revoke(&sa.proof(), &ca, p.b_id).unwrap();
    assert_eq!(revoked.pairing_id, p.a);
    assert_eq!((revoked.grants_dropped, revoked.slots_unbound), (0, 1));
    assert_eq!(revoked.peer_notice, PeerNotice::BestEffort);
    assert!(revoked.key_forgotten);
    assert!(!key_file.exists(), "the pairing's own key is unlinked");
    assert_eq!(state(&sa, p.a), PairingState::Revoked);
    assert_eq!(sa.core.store().revoked_peer_ids().unwrap(), [p.b_id]);
    assert!(sa.core.node_slots().unwrap()[0].unbound_ms.is_some());
    assert_eq!(sa.evidence_calls().last().unwrap(), "core.pair_revoke");
    // Revoking again is a conflict and writes nothing.
    match sa.core.pair_revoke(&sa.proof(), &ca, p.b_id) {
        Err(AppError::Conflict { code, .. }) => assert_eq!(code, PAIRING_NOT_LIVE),
        other => panic!("{:?}", other.map(|r| r.pairing_id)),
    }
    assert!(matches!(
        sa.core.pair_revoke(&sa.proof(), &ca, PeerId([3; 16])),
        Err(AppError::NotFound { .. })
    ));

    // The signed notice (made before the key was unlinked) reaches the joiner: it revokes too.
    let notice = revoked.notice.clone().expect("a signed revoke notice");
    let got = sb
        .core
        .process_pairing_message(&cb, None, p.b, &declared(), &notice)
        .unwrap();
    assert_eq!(got.decision.code(), "REVOKED");
    let pb = sb.core.store().pairing(p.b).unwrap().unwrap();
    assert_eq!(pb.state, PairingState::Revoked);
    assert_eq!(pb.revoked.map(|(o, _)| o.as_str()), Some("peer_notice"));
    assert_eq!(sb.core.store().revoked_peer_ids().unwrap(), [p.a_id]);
    assert_eq!(sb.key_files(), 0, "the joiner's key is unlinked too");
}

#[test]
fn a_full_ceremony_with_the_deterministic_double_and_revoke_from_the_joiner() {
    let (sa, sb) = (Side::new("det-a"), Side::new("det-b"));
    let (ca, cb) = (Det::new(sa.crypto(), 1), Det::new(sb.crypto(), 101));
    let p = ceremony(&sa, &ca, &sb, &cb);
    // The joiner's owner revokes locally, offline; the issuer learns it by notice.
    let revoked = sb.core.pair_revoke(&sb.proof(), &cb, p.a_id).unwrap();
    assert_eq!(revoked.pairing_id, p.b);
    assert_eq!(state(&sb, p.b), PairingState::Revoked);
    let notice = revoked.notice.clone().expect("a signed revoke notice");
    // A notice signed by any other key is refused and changes nothing.
    let before = sa.core.store().dump_hash().unwrap();
    let forged = signed(
        &ca,
        &p.a_id,
        Message::Revoke {
            node_id: p.a_id,
            revoked_by: p.b_id,
            reason: RevokeReason::Left,
            seq: 5,
            sig: placeholder(),
        },
    );
    let got = sa
        .core
        .process_pairing_message(&ca, None, p.a, &declared(), &forged)
        .unwrap();
    assert_eq!(got.decision.code(), "UNPINNED_PEER");
    assert_eq!(sa.core.store().dump_hash().unwrap(), before);
    let got = sa
        .core
        .process_pairing_message(&ca, None, p.a, &declared(), &notice)
        .unwrap();
    assert_eq!(got.decision.code(), "REVOKED");
    assert_eq!(state(&sa, p.a), PairingState::Revoked);
    assert_eq!(sa.core.store().revoked_peer_ids().unwrap(), [p.b_id]);
    // An ended pairing accepts nothing and changes nothing (a refusal note writes zero rows).
    let before = sa.core.store().dump_hash().unwrap();
    let note = pairing_wire::encode(&Message::Refusal {
        code: "STATE_REFUSED".to_owned(),
        reference: "abc".to_owned(),
    });
    let got = sa
        .core
        .process_pairing_message(&ca, None, p.a, &declared(), &note)
        .unwrap();
    assert_eq!(got.decision.code(), "REFUSAL_NOTED");
    assert_eq!(sa.core.store().dump_hash().unwrap(), before);
}

#[test]
fn no_resurrection_the_old_key_is_refused_and_a_new_key_is_accepted() {
    let (sa, sb) = (Side::new("res-a"), Side::new("res-b"));
    let (ca, cb) = (sa.crypto(), sb.crypto());
    let p = ceremony(&sa, &ca, &sb, &cb);
    let old_b_pub = sb.core.store().pairing(p.b).unwrap().unwrap().own_pub;
    let old_a_pub = sa.core.store().pairing(p.a).unwrap().unwrap().own_pub;
    sa.core.pair_revoke(&sa.proof(), &ca, p.b_id).unwrap();
    sb.core.pair_revoke(&sb.proof(), &cb, p.a_id).unwrap();

    // A new offer; a join request under the revoked joiner key, with a valid code proof.
    let issuer = sa.core.pair_start(&sa.proof(), &ca, 600, None).unwrap();
    let a2 = issuer.pairing_id();
    let hello = hello_of(&sa, a2);
    let nonce = ca.fresh_nonce().unwrap();
    let forged = pairing_wire::encode(&Message::JoinRequest {
        offer_id: hello.offer_id.clone(),
        joiner_pub: old_b_pub.clone(),
        joiner_nonce: nonce.clone(),
        joiner_label: label("node-b"),
        proof: ca.join_proof(
            issuer.code(),
            &hello.offer_id,
            &hello.issuer_pub,
            &old_b_pub,
            &nonce,
        ),
    });
    let mut cer = Ceremony::Issuer(issuer);
    let got = sa
        .core
        .process_pairing_message(&ca, Some(&mut cer), a2, &declared(), &forged)
        .unwrap();
    assert_eq!(got.decision.code(), "REVOKED_KEY_REFUSED");
    assert_eq!(
        state(&sa, a2),
        PairingState::Expired,
        "the offer is used up"
    );
    // The database refuses the pin too, whatever the application says.
    let a2_row = sa.core.store().pairing(a2).unwrap().unwrap();
    let raw = sa.raw();
    raw.pragma_update(None, "foreign_keys", "ON").unwrap();
    let b_hex = p.b_id.to_string();
    let fresh = sa.core.pair_start(&sa.proof(), &ca, 600, None).unwrap();
    assert!(
        raw.execute(
            "UPDATE pairings SET state = 'key_pinned', consumed = 1, peer_id = ?1, peer_pub = ?2, pinned_ms = ?3 WHERE id = ?4",
            rusqlite::params![b_hex, old_b_pub.as_str(), a2_row.created_ms + 1, fresh.pairing_id()],
        )
        .is_err()
    );
    // The joiner refuses to answer an offer under the revoked issuer key (before any key or row).
    let rows_before = sb.count("SELECT COUNT(*) FROM pairings");
    let stale = OfferHello {
        offer_id: hello.offer_id.clone(),
        issuer_pub: old_a_pub,
        expires_at: EpochSeconds(sb.now_s() + 300),
    };
    match sb.core.join_begin(
        &sb.proof(),
        &cb,
        &endpoint(),
        PairingCode::from_bytes([5; 16]),
        &stale,
        label("node-b"),
    ) {
        Err(AppError::BadRequest { message }) => {
            assert_eq!(message, "pairing refused: REVOKED_KEY_REFUSED");
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert_eq!(sb.count("SELECT COUNT(*) FROM pairings"), rows_before);
    // A new key (a fresh join) is accepted.
    let hello = hello_of(&sa, fresh.pairing_id());
    let (_j, bytes) = sb
        .core
        .join_begin(
            &sb.proof(),
            &cb,
            &endpoint(),
            typed_code(&fresh),
            &hello,
            label("node-b"),
        )
        .unwrap();
    let fid = fresh.pairing_id();
    let mut cer = Ceremony::Issuer(fresh);
    let got = sa
        .core
        .process_pairing_message(&ca, Some(&mut cer), fid, &declared(), &bytes)
        .unwrap();
    assert_eq!(got.decision.code(), "JOIN_ACCEPTED_PENDING_OWNER");
}

#[test]
fn refusals_write_only_what_their_decision_says() {
    let (sa, sb) = (Side::new("ref-a"), Side::new("ref-b"));
    let (ca, cb) = (sa.crypto(), sb.crypto());
    let issuer = sa.core.pair_start(&sa.proof(), &ca, 600, None).unwrap();
    let a = issuer.pairing_id();
    let hello = hello_of(&sa, a);
    // The joiner typed a wrong code: the issuer counts a failed attempt and nothing else.
    let (_j, bytes) = sb
        .core
        .join_begin(
            &sb.proof(),
            &cb,
            &endpoint(),
            PairingCode::from_bytes([9; 16]),
            &hello,
            label("node-b"),
        )
        .unwrap();
    let mut cer = Ceremony::Issuer(issuer);
    let ev = sa.evidence_calls().len();
    let got = sa
        .core
        .process_pairing_message(&ca, Some(&mut cer), a, &declared(), &bytes)
        .unwrap();
    assert_eq!(got.decision.code(), "BAD_PROOF");
    assert!(got.reply.is_none() && got.sas.is_none());
    let row = sa.core.store().pairing(a).unwrap().unwrap();
    assert_eq!(
        (row.state, row.failed_attempts, row.consumed),
        (PairingState::CodeIssued, 1, false)
    );
    assert_eq!(sa.evidence_calls().len(), ev, "no evidence for a refusal");
    // Malformed bytes: a refusal decision, nothing written.
    let before = sa.core.store().dump_hash().unwrap();
    let got = sa
        .core
        .process_pairing_message(&ca, Some(&mut cer), a, &declared(), b"{\"type\":1}")
        .unwrap();
    assert_eq!(got.decision.code(), "UNKNOWN_MESSAGE_TYPE");
    assert_eq!(sa.core.store().dump_hash().unwrap(), before);
    // owner_confirm never arrives from bytes (D9).
    let oc = pairing_wire::encode(&Message::OwnerConfirm {
        offer_id: hello.offer_id.clone(),
        sas_match: true,
        owner_proof: true,
    });
    match sa
        .core
        .process_pairing_message(&ca, Some(&mut cer), a, &declared(), &oc)
    {
        Err(AppError::Conflict { code, .. }) => assert_eq!(code, PAIRING_OWNER_CONFIRM_LOCAL_ONLY),
        other => panic!("{:?}", other.map(|p: Processed| p.decision.code())),
    }
    assert_eq!(sa.core.store().dump_hash().unwrap(), before);
    // An unknown pairing id.
    assert!(matches!(
        sa.core
            .process_pairing_message(&ca, None, 999, &declared(), &oc),
        Err(AppError::NotFound { .. } | AppError::Conflict { .. })
    ));
    assert!(matches!(
        sa.core.process_pairing_message(
            &ca,
            None,
            999,
            &declared(),
            &pairing_wire::encode(&Message::Refusal {
                code: "X".to_owned(),
                reference: "y".to_owned()
            })
        ),
        Err(AppError::NotFound { .. })
    ));
}

#[test]
fn a_sas_mismatch_ends_the_offer_without_evidence_and_forgets_the_key() {
    let (sa, sb) = (Side::new("sas-a"), Side::new("sas-b"));
    let (ca, cb) = (sa.crypto(), sb.crypto());
    let issuer = sa.core.pair_start(&sa.proof(), &ca, 600, None).unwrap();
    let a = issuer.pairing_id();
    let hello = hello_of(&sa, a);
    let (_j, bytes) = sb
        .core
        .join_begin(
            &sb.proof(),
            &cb,
            &endpoint(),
            typed_code(&issuer),
            &hello,
            label("node-b"),
        )
        .unwrap();
    let mut cer = Ceremony::Issuer(issuer);
    sa.core
        .process_pairing_message(&ca, Some(&mut cer), a, &declared(), &bytes)
        .unwrap();
    let Ceremony::Issuer(half) = &mut cer else {
        unreachable!()
    };
    assert_eq!(sa.key_files(), 1);
    let got = sa.core.pair_confirm(&sa.proof(), &ca, half, false).unwrap();
    assert_eq!(got.decision.code(), "SAS_MISMATCH");
    assert!(got.reply.is_none());
    assert_eq!(state(&sa, a), PairingState::Expired);
    assert_eq!(sa.evidence_calls(), ["core.pair_start"]);
    assert_eq!(sa.key_files(), 0);
}

#[test]
fn a_grant_for_an_unknown_responsibility_writes_nothing_and_a_known_one_is_recorded() {
    let (sa, sb) = (Side::new("grant-a"), Side::new("grant-b"));
    let (ca, cb) = (sa.crypto(), sb.crypto());
    let p = ceremony(&sa, &ca, &sb, &cb);
    sb.seed_responsibility("watch-feed");
    let notice = |rid: &str, seq: i64| {
        signed(
            &ca,
            &p.a_id,
            Message::GrantNotice {
                grant_id: OfferId::from_wire(&base64url_encode(&[seq as u8; 16])).unwrap(),
                node_id: p.b_id,
                responsibility_id: ResponsibilityId::from_wire(rid).unwrap(),
                effect_classes: vec![EffectClass::ReadOnly],
                not_after: EpochSeconds(sb.now_s() + 86_400),
                seq,
                owner_proof_ref: Mac([seq as u8; 32]),
                sig: placeholder(),
            },
        )
    };
    let before = sb.core.store().dump_hash().unwrap();
    match sb
        .core
        .process_pairing_message(&cb, None, p.b, &declared(), &notice("not-held", 1))
    {
        Err(AppError::Conflict { code, .. }) => {
            assert_eq!(code, PAIRING_GRANT_UNKNOWN_RESPONSIBILITY);
        }
        other => panic!("{:?}", other.map(|p| p.decision.code())),
    }
    assert_eq!(
        sb.core.store().dump_hash().unwrap(),
        before,
        "D14: nothing written"
    );
    let got = sb
        .core
        .process_pairing_message(&cb, None, p.b, &declared(), &notice("watch-feed", 1))
        .unwrap();
    assert_eq!(got.decision.code(), "GRANT_RECORDED");
    let grants = sb.core.store().pairing_grants(p.b).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].responsibility_id, "watch-feed");
    assert_eq!(sb.core.store().pairing(p.b).unwrap().unwrap().last_seq, 1);
    assert_eq!(sb.core.pair_list(&cb).unwrap()[0].live_grants, 1);
    // An issuer is never granted to (GP), and nothing changes.
    let before = sa.core.store().dump_hash().unwrap();
    let back = signed(
        &cb,
        &p.b_id,
        Message::GrantNotice {
            grant_id: OfferId::from_wire(&base64url_encode(&[7; 16])).unwrap(),
            node_id: p.a_id,
            responsibility_id: ResponsibilityId::from_wire("watch-feed").unwrap(),
            effect_classes: vec![EffectClass::ReadOnly],
            not_after: EpochSeconds(sa.now_s() + 86_400),
            seq: 2,
            owner_proof_ref: Mac([7; 32]),
            sig: placeholder(),
        },
    );
    let got = sa
        .core
        .process_pairing_message(&ca, None, p.a, &declared(), &back)
        .unwrap();
    assert_eq!(got.decision.code(), "GRANT_FROM_PEER_REFUSED");
    assert_eq!(sa.core.store().dump_hash().unwrap(), before);
    // Revoking the joiner's pairing drops the grant in the same transaction.
    let revoked = sb.core.pair_revoke(&sb.proof(), &cb, p.a_id).unwrap();
    assert_eq!(revoked.grants_dropped, 1);
    assert!(sb.core.store().pairing_grants(p.b).unwrap().is_empty());
}

#[test]
fn the_expiry_sweep_ends_a_stale_offer_and_forgets_its_key() {
    let sa = Side::new("sweep");
    let ca = sa.crypto();
    let issuer = sa.core.pair_start(&sa.proof(), &ca, 60, None).unwrap();
    let a = issuer.pairing_id();
    drop(issuer);
    assert_eq!(sa.key_files(), 1);
    sa.advance(61_000);
    // A read-only list sweeps the row but never unlinks a key.
    let rows = sa.core.pair_list(&ca).unwrap();
    assert_eq!(rows[0].stored.state, PairingState::Expired);
    assert_eq!(sa.key_files(), 1);
    // The next mutating call that holds the crypto port forgets it.
    let next = sa.core.pair_start(&sa.proof(), &ca, 600, None).unwrap();
    assert_eq!(sa.key_files(), 1, "the old key went, the new one came");
    assert!(!ca.has_key(&sa.core.store().pairing(a).unwrap().unwrap().own_id));
    assert!(
        ca.has_key(
            &sa.core
                .store()
                .pairing(next.pairing_id())
                .unwrap()
                .unwrap()
                .own_id
        )
    );
}

#[test]
fn a_forced_failure_leaves_neither_the_row_nor_its_evidence() {
    let sa = Side::new("forced");
    let ca = sa.crypto();
    sa.raw()
        .execute_batch(
            "CREATE TRIGGER fail_start BEFORE INSERT ON evidence WHEN NEW.call = 'core.pair_start' BEGIN SELECT RAISE(ABORT, 'forced'); END;",
        )
        .unwrap();
    assert!(sa.core.pair_start(&sa.proof(), &ca, 600, None).is_err());
    assert_eq!(sa.count("SELECT COUNT(*) FROM pairings"), 0);
    assert_eq!(sa.key_files(), 0, "the new key file is unlinked");
    sa.raw().execute_batch("DROP TRIGGER fail_start").unwrap();
    // The same for a revoke: the pairing stays live and no key is recorded as revoked.
    let sb = Side::new("forced-b");
    let cb = sb.crypto();
    let p = ceremony(&sa, &ca, &sb, &cb);
    sa.raw()
        .execute_batch(
            "CREATE TRIGGER fail_revoke BEFORE INSERT ON evidence WHEN NEW.call = 'core.pair_revoke' BEGIN SELECT RAISE(ABORT, 'forced'); END;",
        )
        .unwrap();
    assert!(sa.core.pair_revoke(&sa.proof(), &ca, p.b_id).is_err());
    assert_eq!(state(&sa, p.a), PairingState::Active);
    assert_eq!(sa.count("SELECT COUNT(*) FROM revoked_peer_keys"), 0);
}

#[test]
fn start_and_join_refuse_bad_input_before_any_key_or_row() {
    let (sa, sb) = (Side::new("bad-a"), Side::new("bad-b"));
    let (ca, cb) = (sa.crypto(), sb.crypto());
    for ttl in [59, 901, 0, -1] {
        match sa.core.pair_start(&sa.proof(), &ca, ttl, None) {
            Err(AppError::BadRequest { message }) => {
                assert_eq!(message, "pairing refused: SCHEMA_REFUSED");
            }
            other => panic!("{ttl}: {:?}", other.map(|c| c.pairing_id())),
        }
    }
    assert_eq!(sa.key_files(), 0);
    assert_eq!(sa.count("SELECT COUNT(*) FROM pairings"), 0);
    let issuer = sa.core.pair_start(&sa.proof(), &ca, 600, None).unwrap();
    let good = hello_of(&sa, issuer.pairing_id());
    // A key spelled non-canonically, and an expired hello.
    let text = good.issuer_pub.as_str().to_owned();
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = alphabet.find(text.chars().last().unwrap()).unwrap();
    let bent = format!("{}{}", &text[..42], alphabet.chars().nth(last + 1).unwrap());
    let cases = [
        (
            OfferHello {
                issuer_pub: PublicKey::from_wire(&bent).unwrap(),
                ..clone_hello(&good)
            },
            "pairing refused: SCHEMA_REFUSED",
        ),
        (
            OfferHello {
                expires_at: EpochSeconds(sb.now_s()),
                ..clone_hello(&good)
            },
            "pairing refused: CODE_EXPIRED",
        ),
    ];
    for (hello, want) in cases {
        match sb.core.join_begin(
            &sb.proof(),
            &cb,
            &endpoint(),
            PairingCode::from_bytes([1; 16]),
            &hello,
            label("node-b"),
        ) {
            Err(AppError::BadRequest { message }) => assert_eq!(message, want),
            other => panic!("{:?}", other.map(|_| ())),
        }
    }
    assert_eq!(sb.key_files(), 0);
    assert_eq!(sb.count("SELECT COUNT(*) FROM pairings"), 0);
    // Binding a slot to a pairing that is not active is refused.
    match sa.core.bind_node_slot(
        &sa.proof(),
        Node::Primary,
        SlotTarget::Peer(PeerId([4; 16])),
    ) {
        Err(AppError::Conflict { code, .. }) => assert_eq!(code, PAIRING_NOT_LIVE),
        other => panic!("{other:?}"),
    }
    // This machine may take a slot; the binding moves when it is bound again.
    let first = sa
        .core
        .bind_node_slot(&sa.proof(), Node::Primary, SlotTarget::ThisMachine)
        .unwrap();
    let second = sa
        .core
        .bind_node_slot(&sa.proof(), Node::Watchdog, SlotTarget::ThisMachine)
        .unwrap();
    let slots = sa.core.node_slots().unwrap();
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0].seq, first);
    assert!(
        slots[0].unbound_ms.is_some(),
        "this machine holds one slot at a time"
    );
    assert_eq!(slots[1].seq, second);
    assert_eq!(slots[1].unbound_ms, None);
    let _ = Role::Issuer;
}

fn clone_hello(h: &OfferHello) -> OfferHello {
    OfferHello {
        offer_id: h.offer_id.clone(),
        issuer_pub: h.issuer_pub.clone(),
        expires_at: h.expires_at,
    }
}
