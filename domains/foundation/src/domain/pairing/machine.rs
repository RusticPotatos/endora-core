//! The pairing state machine: one decision per received message (steps RF to RV3, in check
//! order) and per local owner event (LE1 to LE4). Pure; the first failing check decides.

use super::{
    Accepted, Capability, Decision, EffectClass, EpochSeconds, Grant, GrantEvent, LocalEvent,
    MAX_GRANT_CLASSES, Message, NOT_AFTER_MAX_S, NodeSnapshot, OfferId, PairingRules, PairingState,
    PeerId, PeerNotice, ProofFacts, ProofVerdict, PublicKey, Refusal, ResponsibilityId, Role,
    SigVerdict,
};

/// The state machine for one received, parsed message (steps RF to RV3 of the contract, in
/// check order). Pure, total, never panics.
#[must_use]
pub fn decide(
    node: &NodeSnapshot,
    message: &Message,
    now: EpochSeconds,
    facts: &ProofFacts,
    rules: &PairingRules,
) -> Decision {
    match message {
        // RF: noted in every state; a terminal state accepts nothing else.
        Message::Refusal { .. } => Decision::unchanged(node, Ok(Accepted::RefusalNoted)),
        Message::JoinRequest { offer_id, .. } => join_request(node, offer_id, now, facts, rules),
        Message::OwnerConfirm {
            offer_id,
            sas_match,
            owner_proof,
        } => owner_confirm(node, offer_id, *sas_match, *owner_proof, now, facts),
        Message::JoinAccept {
            offer_id,
            issuer_pub,
            ..
        } => joiner_step(node, offer_id, issuer_pub, None, now, facts),
        Message::PinConfirm {
            offer_id,
            issuer_pub,
            joiner_pub,
            ..
        } => joiner_step(node, offer_id, issuer_pub, Some(joiner_pub), now, facts),
        // GP: a peer never grants to the owner node (before the state gate).
        Message::GrantNotice { .. } if node.role == Role::Issuer => {
            Decision::refused(node, Refusal::GrantFromPeerRefused)
        }
        // ST: every post-pin type needs a pinned or active record.
        _ if !matches!(node.state, PairingState::KeyPinned | PairingState::Active) => {
            Decision::refused(node, Refusal::StateRefused)
        }
        Message::CapabilityAdvertisement(capability) => {
            capability_advertisement(node, capability, facts)
        }
        Message::GrantNotice {
            node_id,
            responsibility_id,
            effect_classes,
            not_after,
            seq,
            ..
        } => grant_notice(
            node,
            node_id,
            responsibility_id,
            effect_classes,
            *not_after,
            *seq,
            now,
            facts,
            rules,
        ),
        Message::Heartbeat {
            node_id,
            peer_id,
            counter,
            ..
        } => heartbeat(node, node_id, peer_id, *counter, now, facts, rules),
        Message::Revoke {
            node_id,
            revoked_by,
            seq,
            ..
        } => revoke(node, node_id, revoked_by, *seq, now, facts),
    }
}

/// A refusal that also moves the record to `expired`.
fn refused_expired(node: &NodeSnapshot, refusal: Refusal) -> Decision {
    Decision {
        next_state: PairingState::Expired,
        ..Decision::refused(node, refusal)
    }
}

/// JR1 to JR8, at the issuer.
fn join_request(
    node: &NodeSnapshot,
    offer_id: &OfferId,
    now: EpochSeconds,
    facts: &ProofFacts,
    rules: &PairingRules,
) -> Decision {
    let offer = &node.offer;
    if node.role != Role::Issuer || node.state != PairingState::CodeIssued {
        return Decision::refused(node, Refusal::StateRefused);
    }
    if *offer_id != offer.offer_id {
        return Decision::refused(node, Refusal::UnknownOffer);
    }
    if offer.consumed {
        return Decision::refused(node, Refusal::CodeConsumed);
    }
    if now >= offer.expires_at {
        return refused_expired(node, Refusal::CodeExpired);
    }
    let window_start = now.0.saturating_sub(rules.rate_limit_per_s);
    let recent = offer
        .attempt_times
        .iter()
        .filter(|at| at.0 > window_start)
        .count();
    if recent >= rules.rate_limit_max_attempts {
        return Decision::refused(node, Refusal::RateLimited);
    }
    // JR6: the proof first, so only a holder of the code learns anything more.
    if facts.join_proof != Some(ProofVerdict::Matches) {
        let failed = offer.failed_attempts.saturating_add(1);
        let burned = failed >= rules.max_failed_attempts;
        let refusal = if burned {
            Refusal::CodeBurned
        } else {
            Refusal::BadProof
        };
        return Decision {
            next_state: if burned {
                PairingState::Expired
            } else {
                node.state
            },
            failed_attempts_after: failed,
            attempt_recorded: true,
            ..Decision::refused(node, refusal)
        };
    }
    let Some(joiner) = facts.joiner_peer_id else {
        return Decision::refused(node, Refusal::StateRefused);
    };
    // JR7: a key revoked here is never pinned again; the offer is used up.
    if node.revoked_peer_ids.contains(&joiner) {
        return Decision {
            consumes_code: true,
            attempt_recorded: true,
            ..refused_expired(node, Refusal::RevokedKeyRefused)
        };
    }
    Decision {
        consumes_code: true,
        attempt_recorded: true,
        ..Decision::unchanged(node, Ok(Accepted::JoinAcceptedPendingOwner))
    }
}

/// OC1 to OC6, at the issuer.
fn owner_confirm(
    node: &NodeSnapshot,
    offer_id: &OfferId,
    sas_match: bool,
    owner_proof: bool,
    now: EpochSeconds,
    facts: &ProofFacts,
) -> Decision {
    let offer = &node.offer;
    if node.role != Role::Issuer
        || node.state != PairingState::CodeIssued
        || !offer.consumed
        || node.pending_join.is_none()
    {
        return Decision::refused(node, Refusal::StateRefused);
    }
    if *offer_id != offer.offer_id {
        return Decision::refused(node, Refusal::UnknownOffer);
    }
    if now >= offer.expires_at {
        return refused_expired(node, Refusal::CodeExpired);
    }
    if !owner_proof {
        return Decision::refused(node, Refusal::OwnerProofRequired);
    }
    if !sas_match {
        return refused_expired(node, Refusal::SasMismatch);
    }
    let Some(pending) = facts.pending_peer_id else {
        return Decision::refused(node, Refusal::StateRefused);
    };
    // Defense in depth: JR7 already refuses a revoked key, but two overlapping ceremonies must
    // still never pin one.
    if node.revoked_peer_ids.contains(&pending) {
        return refused_expired(node, Refusal::RevokedKeyRefused);
    }
    Decision {
        next_state: PairingState::KeyPinned,
        pinned_peer_id: Some(pending),
        ..Decision::unchanged(node, Ok(Accepted::KeyPinned))
    }
}

/// J1 to J8, at the joiner: `join_accept` (no `pinned_joiner`) or `pin_confirm`.
fn joiner_step(
    node: &NodeSnapshot,
    offer_id: &OfferId,
    issuer_pub: &PublicKey,
    pinned_joiner: Option<&PublicKey>,
    now: EpochSeconds,
    facts: &ProofFacts,
) -> Decision {
    let offer = &node.offer;
    if node.role != Role::Joiner || node.state != PairingState::CodeIssued {
        return Decision::refused(node, Refusal::StateRefused);
    }
    if *offer_id != offer.offer_id {
        return Decision::refused(node, Refusal::UnknownOffer);
    }
    if now >= offer.expires_at {
        return refused_expired(node, Refusal::CodeExpired);
    }
    if *issuer_pub != offer.issuer_pub {
        return Decision::refused(node, Refusal::UnpinnedPeer);
    }
    // J5: authenticate before anything about revocation is decided or revealed.
    match pinned_joiner {
        Some(_) if facts.signature != SigVerdict::Valid => {
            return Decision::refused(node, Refusal::UnpinnedPeer);
        }
        None if facts.accept_proof != Some(ProofVerdict::Matches) => {
            return Decision::refused(node, Refusal::BadProof);
        }
        _ => {}
    }
    let Some(issuer) = facts.issuer_peer_id else {
        return Decision::refused(node, Refusal::StateRefused);
    };
    // J6: an issuer key revoked here is never pinned again.
    if node.revoked_peer_ids.contains(&issuer) {
        return refused_expired(node, Refusal::RevokedKeyRefused);
    }
    let Some(joiner_pub) = pinned_joiner else {
        return Decision::unchanged(node, Ok(Accepted::JoinAcceptVerified));
    };
    // J7: the confirmation must pin this node's own key.
    if *joiner_pub != node.own_pub {
        return Decision::refused(node, Refusal::Misdirected);
    }
    Decision {
        next_state: PairingState::KeyPinned,
        pinned_peer_id: Some(issuer),
        ..Decision::unchanged(node, Ok(Accepted::KeyPinned))
    }
}

/// CA1 to CA4: a declaration is recorded and grants nothing.
fn capability_advertisement(
    node: &NodeSnapshot,
    capability: &Capability,
    facts: &ProofFacts,
) -> Decision {
    if Some(capability.node_id) != node.peer_id || facts.signature != SigVerdict::Valid {
        return Decision::refused(node, Refusal::UnpinnedPeer);
    }
    if capability.authority != "none" || capability.grants != 0 {
        return Decision::refused(node, Refusal::AuthorityClaimRefused);
    }
    if capability.seq <= node.last_seq {
        return Decision::refused(node, Refusal::ReplayRefused);
    }
    Decision::unchanged(node, Ok(Accepted::CapabilityRecorded))
}

/// GN1 to GN7, at the joiner: one grant for one responsibility.
#[allow(clippy::too_many_arguments)]
fn grant_notice(
    node: &NodeSnapshot,
    node_id: &PeerId,
    responsibility_id: &ResponsibilityId,
    effect_classes: &[EffectClass],
    not_after: EpochSeconds,
    seq: i64,
    now: EpochSeconds,
    facts: &ProofFacts,
    rules: &PairingRules,
) -> Decision {
    if facts.signature != SigVerdict::Valid {
        return Decision::refused(node, Refusal::UnpinnedPeer);
    }
    if *node_id != node.own_id {
        return Decision::refused(node, Refusal::Misdirected);
    }
    if seq <= node.last_seq {
        return Decision::refused(node, Refusal::ReplayRefused);
    }
    if !effect_classes
        .iter()
        .all(|class| rules.grantable_effect_classes_v1.contains(class))
    {
        return Decision::refused(node, Refusal::GrantClassNotSupportedV1);
    }
    if !effect_classes
        .iter()
        .all(|class| node.declared_effect_classes.contains(class))
    {
        return Decision::refused(node, Refusal::GrantExceedsDeclaration);
    }
    if not_after <= now {
        return Decision::refused(node, Refusal::GrantExpired);
    }
    Decision {
        granted_authority: vec![Grant {
            responsibility_id: responsibility_id.clone(),
            effect_classes: effect_classes.to_vec(),
        }],
        ..Decision::unchanged(node, Ok(Accepted::GrantRecorded))
    }
}

/// HB1 to HB5.
fn heartbeat(
    node: &NodeSnapshot,
    node_id: &PeerId,
    peer_id: &PeerId,
    counter: i64,
    now: EpochSeconds,
    facts: &ProofFacts,
    rules: &PairingRules,
) -> Decision {
    if Some(*node_id) != node.peer_id || facts.signature != SigVerdict::Valid {
        return Decision::refused(node, Refusal::UnpinnedPeer);
    }
    if *peer_id != node.own_id {
        return Decision::refused(node, Refusal::Misdirected);
    }
    if counter <= node.last_counter {
        return Decision::refused(node, Refusal::ReplayRefused);
    }
    if node.state == PairingState::KeyPinned {
        if let Some(pinned_at) = node.pinned_at {
            if now.0 >= pinned_at.0.saturating_add(rules.activation_window_s) {
                return refused_expired(node, Refusal::ActivationExpired);
            }
        }
    }
    Decision {
        next_state: PairingState::Active,
        ..Decision::unchanged(node, Ok(Accepted::HeartbeatOk))
    }
}

/// RV1 to RV3: a notice about the peer, or one naming this node sent by the pinned peer.
fn revoke(
    node: &NodeSnapshot,
    node_id: &PeerId,
    revoked_by: &PeerId,
    seq: i64,
    now: EpochSeconds,
    facts: &ProofFacts,
) -> Decision {
    let about_peer = Some(*node_id) == node.peer_id
        && (*revoked_by == node.own_id || Some(*revoked_by) == node.peer_id);
    let about_me = *node_id == node.own_id && Some(*revoked_by) == node.peer_id;
    if !(about_peer || about_me) || facts.signature != SigVerdict::Valid {
        return Decision::refused(node, Refusal::UnpinnedPeer);
    }
    if seq <= node.last_seq {
        return Decision::refused(node, Refusal::ReplayRefused);
    }
    Decision {
        next_state: PairingState::Revoked,
        revoked_at: Some(now),
        drops_grants_for: node.peer_id,
        ..Decision::unchanged(node, Ok(Accepted::Revoked))
    }
}

/// `pair start` and `pair revoke PEER_ID` (LE1 to LE4). Pure; takes no peer, transport or
/// reachability input, which is what lets a revoke work while partitioned.
#[must_use]
pub fn apply_local(
    node: &NodeSnapshot,
    event: &LocalEvent,
    now: EpochSeconds,
    rules: &PairingRules,
) -> Decision {
    match *event {
        LocalEvent::PairStart { owner_proof, ttl_s } => {
            if !owner_proof {
                return Decision::refused(node, Refusal::OwnerProofRequired);
            }
            // A record that ever left `unpaired` is never reused.
            if node.state != PairingState::Unpaired {
                return Decision::refused(node, Refusal::StateRefused);
            }
            if !(rules.ttl_min_s..=rules.ttl_max_s).contains(&ttl_s) {
                return Decision::refused(node, Refusal::SchemaRefused);
            }
            Decision {
                next_state: PairingState::CodeIssued,
                ..Decision::unchanged(node, Ok(Accepted::OfferIssued))
            }
        }
        LocalEvent::OwnerRevoke {
            owner_proof,
            peer_id,
        } => {
            if !owner_proof {
                return Decision::refused(node, Refusal::OwnerProofRequired);
            }
            if !matches!(node.state, PairingState::KeyPinned | PairingState::Active) {
                return Decision::refused(node, Refusal::StateRefused);
            }
            if Some(peer_id) != node.peer_id {
                return Decision::refused(node, Refusal::UnpinnedPeer);
            }
            Decision {
                next_state: PairingState::Revoked,
                revoked_at: Some(now),
                drops_grants_for: node.peer_id,
                peer_notice: PeerNotice::BestEffort,
                ..Decision::unchanged(node, Ok(Accepted::Revoked))
            }
        }
    }
}

/// The owner's `pair grant` on this node (Slice 8d, steps LG1 to LG7 in check order): owner
/// proof, issuer role, a pinned or active pairing, the pinned peer, one to eight distinct classes
/// with an end at most 10^11, only the classes wire version 1 can grant, an end in the future.
/// Accepted, it carries one grant and changes nothing else. Pure; the first failing check decides.
#[must_use]
pub fn apply_local_grant(
    node: &NodeSnapshot,
    event: &GrantEvent,
    now: EpochSeconds,
    rules: &PairingRules,
) -> Decision {
    if !event.owner_proof {
        return Decision::refused(node, Refusal::OwnerProofRequired);
    }
    if node.role != Role::Issuer {
        return Decision::refused(node, Refusal::GrantFromPeerRefused);
    }
    if !matches!(node.state, PairingState::KeyPinned | PairingState::Active) {
        return Decision::refused(node, Refusal::StateRefused);
    }
    if Some(event.peer_id) != node.peer_id {
        return Decision::refused(node, Refusal::UnpinnedPeer);
    }
    let classes = &event.effect_classes;
    let distinct = classes
        .iter()
        .enumerate()
        .all(|(i, c)| !classes[..i].contains(c));
    if classes.is_empty()
        || classes.len() > MAX_GRANT_CLASSES
        || !distinct
        || event.not_after.0 > NOT_AFTER_MAX_S
    {
        return Decision::refused(node, Refusal::SchemaRefused);
    }
    if classes
        .iter()
        .any(|c| !rules.grantable_effect_classes_v1.contains(c))
    {
        return Decision::refused(node, Refusal::GrantClassNotSupportedV1);
    }
    if event.not_after <= now {
        return Decision::refused(node, Refusal::GrantExpired);
    }
    Decision {
        granted_authority: vec![Grant {
            responsibility_id: event.responsibility_id.clone(),
            effect_classes: classes.clone(),
        }],
        ..Decision::unchanged(node, Ok(Accepted::GrantIssued))
    }
}
