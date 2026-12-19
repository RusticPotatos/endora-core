//! Owner grants (ADR 0159, Slice 8d, work #299 sections 2 and 3): the pure `apply_local_grant`
//! with its check order LG1 to LG7 (nine ordered refusals, then the accepted case), and the
//! durable, cross-process `Core::pair_grant`: one BEGIN IMMEDIATE that reads the pairing inside
//! the transaction, a `seq` that rises across processes in the same millisecond, the
//! `not_after` bound of 10^11 seconds, fenced classes refused locally, an unknown responsibility
//! refused, every refusal with zero writes, the notice rebuilt byte for byte by another process,
//! and the revoke notice floor above every issued grant (B4).

#![cfg(unix)]

mod peer_log_support;

use std::collections::BTreeSet;

use endora_foundation::application::{
    PAIRING_GRANT_UNKNOWN_RESPONSIBILITY, PairingCrypto, PairingLoop, PairingNoticeStore,
};
use endora_foundation::domain::pairing::{
    Accepted, Decision, EffectClass, EpochSeconds, GrantEvent, MAX_GRANT_CLASSES, Mac, Message,
    NOT_AFTER_MAX_S, NodeSnapshot, OfferId, OfferView, PairingRules, PairingState, PeerId,
    PublicKey, Refusal, Role, SigVerdict, apply_local_grant, parse,
};
use endora_foundation::infrastructure::{pairing_wire, sha256_hex};
use endora_kernel::AppError;

use peer_log_support::{
    Side, UNTIL_S, Wire, advance, grant, grant_event, hold_both, linked, pairing_rid, tick,
};

// ---------------------------------------------------------------- the pure rule

fn key() -> PublicKey {
    PublicKey::from_wire(&"A".repeat(43)).unwrap()
}

const ME: PeerId = PeerId([1; 16]);
const PEER: PeerId = PeerId([2; 16]);
const NOW: EpochSeconds = EpochSeconds(1_800_000_000);

fn node(role: Role, state: PairingState) -> NodeSnapshot {
    NodeSnapshot {
        role,
        own_id: ME,
        own_pub: key(),
        own_nonce: None,
        state,
        peer_id: Some(PEER),
        offer: OfferView {
            offer_id: OfferId::from_wire(&"A".repeat(22)).unwrap(),
            issuer_pub: key(),
            expires_at: EpochSeconds(0),
            consumed: true,
            failed_attempts: 3,
            attempt_times: Vec::new(),
        },
        pending_join: None,
        pinned_at: Some(EpochSeconds(10)),
        last_counter: 5,
        last_seq: 7,
        declared_effect_classes: BTreeSet::new(),
        revoked_peer_ids: BTreeSet::new(),
    }
}

fn event(classes: &[EffectClass], not_after: i64) -> GrantEvent {
    GrantEvent {
        owner_proof: true,
        peer_id: PEER,
        responsibility_id: pairing_rid("match-alerts"),
        effect_classes: classes.to_vec(),
        not_after: EpochSeconds(not_after),
    }
}

const IO: EffectClass = EffectClass::IdempotentInformational;
const RO: EffectClass = EffectClass::ReadOnly;
const FENCED: EffectClass = EffectClass::FencedConsequential;

#[test]
fn the_grant_rule_checks_lg1_to_lg7_in_order_and_a_refusal_changes_nothing() {
    let rules = PairingRules::V1;
    let good = node(Role::Issuer, PairingState::Active);
    let later = NOW.0 + 3600;
    // Each case breaks its own step and every later one, so only the order decides the code.
    let mut worst = event(&[FENCED, FENCED], NOW.0 - 1);
    worst.owner_proof = false;
    worst.peer_id = ME;
    let cases: Vec<(&str, NodeSnapshot, GrantEvent, Refusal)> = vec![
        (
            "LG1",
            node(Role::Joiner, PairingState::CodeIssued),
            worst.clone(),
            Refusal::OwnerProofRequired,
        ),
        (
            "LG2",
            node(Role::Joiner, PairingState::CodeIssued),
            GrantEvent {
                owner_proof: true,
                ..worst.clone()
            },
            Refusal::GrantFromPeerRefused,
        ),
        (
            "LG3",
            node(Role::Issuer, PairingState::CodeIssued),
            GrantEvent {
                owner_proof: true,
                ..worst.clone()
            },
            Refusal::StateRefused,
        ),
        (
            "LG4",
            node(Role::Issuer, PairingState::KeyPinned),
            GrantEvent {
                owner_proof: true,
                ..worst.clone()
            },
            Refusal::UnpinnedPeer,
        ),
        (
            "LG5 empty",
            good.clone(),
            event(&[], NOW.0 - 1),
            Refusal::SchemaRefused,
        ),
        (
            "LG5 twice",
            good.clone(),
            event(&[FENCED, FENCED], NOW.0 - 1),
            Refusal::SchemaRefused,
        ),
        (
            "LG5 not_after past 10^11",
            good.clone(),
            event(&[FENCED], NOT_AFTER_MAX_S + 1),
            Refusal::SchemaRefused,
        ),
        (
            "LG6",
            good.clone(),
            event(&[RO, FENCED], NOW.0 - 1),
            Refusal::GrantClassNotSupportedV1,
        ),
        (
            "LG7",
            good.clone(),
            event(&[RO, IO], NOW.0),
            Refusal::GrantExpired,
        ),
    ];
    assert_eq!(cases.len(), 9, "one per step, three for LG5");
    for (name, n, e, want) in &cases {
        let d = apply_local_grant(n, e, NOW, &rules);
        assert_eq!(d, Decision::refused(n, *want), "{name}");
    }
    // Nine classes are always a repeat (there are three classes): LG5 at the count bound too.
    let nine = event(&[RO; 9], later);
    assert!(nine.effect_classes.len() > MAX_GRANT_CLASSES);
    assert_eq!(
        apply_local_grant(&good, &nine, NOW, &rules).outcome,
        Err(Refusal::SchemaRefused)
    );
    // Accepted: the state is unchanged, one grant, everything else as a refusal leaves it.
    let ok = apply_local_grant(&good, &event(&[IO, RO], later), NOW, &rules);
    assert_eq!(ok.outcome, Ok(Accepted::GrantIssued));
    assert_eq!(ok.code(), "GRANT_ISSUED");
    assert_eq!(ok.next_state, PairingState::Active);
    assert_eq!(ok.granted_authority.len(), 1);
    assert_eq!(
        ok.granted_authority[0].responsibility_id.as_str(),
        "match-alerts"
    );
    assert_eq!(ok.granted_authority[0].effect_classes, [IO, RO]);
    let mut same = ok.clone();
    same.outcome = Err(Refusal::SchemaRefused);
    same.granted_authority.clear();
    assert_eq!(same, Decision::refused(&good, Refusal::SchemaRefused));
    // Exactly 10^11 is in range; the key_pinned state may grant too.
    let edge = apply_local_grant(
        &node(Role::Issuer, PairingState::KeyPinned),
        &event(&[RO], NOT_AFTER_MAX_S),
        NOW,
        &rules,
    );
    assert_eq!(edge.outcome, Ok(Accepted::GrantIssued));
    assert_eq!(NOT_AFTER_MAX_S, 100_000_000_000);
}

#[test]
fn grant_issued_is_local_only_and_appended_last() {
    assert_eq!(Accepted::ALL.last(), Some(&Accepted::GrantIssued));
    assert_eq!(Accepted::ALL.len(), 10);
    assert!(Accepted::from_wire("GRANT_RECORDED").is_some());
    // Never on the wire: no message type answers with it.
    assert!(!endora_foundation::domain::pairing::MESSAGE_TYPES.contains(&"grant_issued"));
}

// ---------------------------------------------------------------- Core::pair_grant

fn refused_code(e: &AppError) -> String {
    match e {
        AppError::BadRequest { message } => message.clone(),
        AppError::Conflict { code, .. } => (*code).to_owned(),
        other => format!("{other:?}"),
    }
}

#[test]
fn pair_grant_writes_one_issued_row_per_class_with_evidence_and_a_rebuildable_notice() {
    let a = Side::new("g-rows-a");
    let b = Side::new("g-rows-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    let peer = b.own_id(b_id);
    let crypto = a.crypto();
    let got = a
        .core
        .pair_grant(
            &a.proof(),
            &crypto,
            peer,
            grant_event(peer, "match-alerts", &[IO, RO], UNTIL_S),
        )
        .unwrap();
    assert_eq!(got.seq, a.now_ms(), "seq = max(now_ms, MAX(seq) + 1)");
    // One row per class, in EffectClass::ALL order, all with the same grant id, seq and ref.
    let rows = a.core.store().pairing_grants(a_id).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter().map(|g| g.effect_class).collect::<Vec<_>>(),
        [RO, IO]
    );
    assert!(rows.iter().all(|g| g.grant_id.as_str() == got.grant_id
        && g.seq == got.seq
        && g.not_after_ms == UNTIL_S * 1000));
    assert_eq!(a.evidence_calls("core.pair_grant"), 1);
    // The notice: canonical, its ref the digest of the notice without ref and sig, signed by
    // the pairing key over the 8a signing bytes.
    let m = parse(&pairing_wire::decode(&got.notice).unwrap()).unwrap();
    let Message::GrantNotice {
        owner_proof_ref,
        effect_classes,
        node_id,
        seq,
        sig,
        ..
    } = &m
    else {
        panic!("a grant_notice")
    };
    assert_eq!(*node_id, peer);
    assert_eq!(*seq, got.seq);
    assert_eq!(*effect_classes, [RO, IO]);
    let digest = sha256_hex(&pairing_wire::grant_ref_bytes(&m));
    assert_eq!(*owner_proof_ref, Mac::from_hex(&digest).unwrap());
    assert_eq!(owner_proof_ref.to_string(), got.owner_proof_ref);
    let stored = a.core.store().issued_grants(a_id).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].owner_proof_ref, got.owner_proof_ref);
    assert_eq!(
        crypto.verify(
            &a.pairing(a_id).own_pub,
            &pairing_wire::signing_bytes(&m),
            sig
        ),
        SigVerdict::Valid
    );
    assert_eq!(pairing_wire::encode(&m), got.notice, "canonical bytes");
    // The secret never reaches the store or the notice.
    let token = peer_log_support::token();
    assert!(!String::from_utf8_lossy(&got.notice).contains(&token));
    assert!(!a.dump().contains(&token));
}

#[test]
fn seq_rises_across_two_processes_in_the_same_millisecond() {
    let a = Side::new("g-seq-a");
    let b = Side::new("g-seq-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (_, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    let peer = b.own_id(b_id);
    let first = grant(&a, peer, "match-alerts");
    // Another `pair grant` process on the same file, same millisecond: no in-memory counter.
    let other = a.process();
    let second = other
        .pair_grant(
            &a.proof(),
            &a.crypto(),
            peer,
            grant_event(peer, "match-alerts", &[RO], UNTIL_S),
        )
        .unwrap();
    assert_eq!(second.seq, first.seq + 1);
    // A clock 20 s back still rises.
    let back = a.process_at(a.now_ms() - 20_000);
    let third = back
        .pair_grant(
            &a.proof(),
            &a.crypto(),
            peer,
            grant_event(peer, "match-alerts", &[RO], UNTIL_S),
        )
        .unwrap();
    assert_eq!(third.seq, second.seq + 1);
}

#[test]
fn every_refusal_writes_nothing() {
    let a = Side::new("g-refuse-a");
    let b = Side::new("g-refuse-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (_, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    let peer = b.own_id(b_id);
    let crypto = a.crypto();
    let cases: Vec<(&str, GrantEvent, &str)> = vec![
        (
            "fenced",
            grant_event(peer, "match-alerts", &[FENCED], UNTIL_S),
            "pairing refused: GRANT_CLASS_NOT_SUPPORTED_V1",
        ),
        (
            "not_after 10^11 + 1",
            grant_event(peer, "match-alerts", &[IO], NOT_AFTER_MAX_S + 1),
            "pairing refused: SCHEMA_REFUSED",
        ),
        (
            "not_after 10^12",
            grant_event(peer, "match-alerts", &[IO], 1_000_000_000_000),
            "pairing refused: SCHEMA_REFUSED",
        ),
        (
            "expired",
            grant_event(peer, "match-alerts", &[IO], a.now_ms() / 1000),
            "pairing refused: GRANT_EXPIRED",
        ),
        (
            "another peer",
            grant_event(PeerId([9; 16]), "match-alerts", &[IO], UNTIL_S),
            "pairing refused: UNPINNED_PEER",
        ),
        (
            "unknown responsibility",
            grant_event(peer, "not-held", &[IO], UNTIL_S),
            PAIRING_GRANT_UNKNOWN_RESPONSIBILITY,
        ),
    ];
    for (name, e, want) in cases {
        let before = a.dump();
        let err = a.core.pair_grant(&a.proof(), &crypto, peer, e).unwrap_err();
        assert_eq!(refused_code(&err), want, "{name}");
        assert_eq!(a.dump(), before, "{name}: 0 writes");
        // No transaction is left open: a write right after succeeds.
        a.core.store().pairing_grants(1).unwrap();
    }
    // Exactly 10^11 is issued.
    let edge = a
        .core
        .pair_grant(
            &a.proof(),
            &crypto,
            peer,
            grant_event(peer, "match-alerts", &[IO], NOT_AFTER_MAX_S),
        )
        .unwrap();
    assert!(edge.seq > 0);
    // A joiner never grants (GRANT_FROM_PEER_REFUSED), with nothing written.
    let issuer = a.own_id(1);
    let before = b.dump();
    let err = b
        .core
        .pair_grant(
            &b.proof(),
            &b.crypto(),
            issuer,
            grant_event(issuer, "match-alerts", &[IO], UNTIL_S),
        )
        .unwrap_err();
    assert_eq!(
        refused_code(&err),
        "pairing refused: GRANT_FROM_PEER_REFUSED"
    );
    assert_eq!(b.dump(), before);
}

#[test]
fn a_revoke_by_another_process_between_read_and_write_is_state_refused_with_zero_rows() {
    let a = Side::new("g-reread-a");
    let b = Side::new("g-reread-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    let peer = b.own_id(b_id);
    // This process opened (and read the pairing as active) before another process revoked it.
    let stale = a.process();
    assert_eq!(
        stale.store().pairing(a_id).unwrap().unwrap().state,
        PairingState::Active
    );
    a.core.pair_revoke(&a.proof(), &a.crypto(), peer).unwrap();
    let before = a.dump();
    let err = stale
        .pair_grant(
            &a.proof(),
            &a.crypto(),
            peer,
            grant_event(peer, "match-alerts", &[IO], UNTIL_S),
        )
        .unwrap_err();
    assert_eq!(refused_code(&err), "pairing refused: STATE_REFUSED");
    assert_eq!(a.dump(), before, "0 rows, never a trigger failure");
}

#[test]
fn the_revoke_notice_takes_the_issued_seq_floor_and_the_joiner_answers_revoked() {
    let a = Side::new("g-floor-a");
    let b = Side::new("g-floor-b");
    let wire = Wire::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = linked(&a, &b, &wire, &mut lp);
    hold_both(&a, &b, "match-alerts");
    let peer = b.own_id(b_id);
    // Three `pair grant` processes in one millisecond.
    let seqs: Vec<i64> = (0..3)
        .map(|_| {
            a.process()
                .pair_grant(
                    &a.proof(),
                    &a.crypto(),
                    peer,
                    grant_event(peer, "match-alerts", &[IO], UNTIL_S),
                )
                .unwrap()
                .seq
        })
        .collect();
    assert_eq!(seqs[1], seqs[0] + 1);
    assert_eq!(seqs[2], seqs[1] + 1);
    // All three are delivered (head of line, one per ack round trip; the cooldown never bites
    // because each delivery moves the ack).
    for _ in 0..4 {
        tick(&b, &wire, &mut lp);
        advance(&[&a, &b], 1_000);
    }
    assert_eq!(
        b.pairing(b_id).last_seq,
        seqs[2],
        "the joiner holds every grant"
    );
    // The clock steps 20 s back, then a fresh `pair revoke` process signs the notice.
    let back = a.process_at(seqs[0] - 20_000);
    let crypto = a.crypto();
    let done = back.pair_revoke(&a.proof(), &crypto, peer).unwrap();
    let notice = done.notice.expect("a signed revoke");
    let Ok(Message::Revoke { seq, .. }) = parse(&pairing_wire::decode(&notice).unwrap()) else {
        panic!("a revoke")
    };
    assert!(seq > seqs[2], "the revoke seq is above every issued grant");
    a.notices().put(&a.own_id(a_id), &notice).unwrap();
    let lines = tick(&b, &wire, &mut lp);
    assert_eq!(b.state(b_id), PairingState::Revoked, "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("REVOKED")), "{lines:?}");
}
