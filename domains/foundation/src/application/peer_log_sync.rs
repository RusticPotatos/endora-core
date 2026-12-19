//! Owner grants and peer log replication in the pairing loop (ADR 0159, Slice 8d, work #299
//! sections 3.2, 5.3 and 5.4): the joiner's round (log exchanges first, a heartbeat only when it
//! is needed), the sender's frame with its exact byte budget, the issuer's side of the log route,
//! and the head-of-line grant handoff (B1).
//!
//! Grants are delivered strictly in `seq` order, one per ack round trip: the issuer offers the
//! head of its outbox (issued grants above the joiner's learned ack, not ended) in the reply to a
//! heartbeat, and offers it again only after a cooldown of `min(30 s * 2^(n-1), 900 s)`. The ack
//! is learned only from an applied frame's `grant_ack`, and a change resets the offer state. A
//! stored grant whose `owner_proof_ref` does not match its rebuilt notice is never signed or
//! offered; the fault is written once as evidence `core.grant_ref_mismatch`.

use std::collections::BTreeMap;

use endora_kernel::AppError;

use super::core::Core;
use super::pairing::{
    PairingCrypto, corrupt, crypto_failed, note, peer_actor, placeholder_sig, sign_message,
};
use super::pairing_transport::{
    InboundOutcome, InboundRoute, MAX_BODY_BYTES, OfferState, PairingLoop, PairingTransport, Route,
    error_line,
};
use super::peer_log::{
    FrameBudget, FrameRow, MAX_LOG_EXCHANGES, MAX_SCAN_ROWS, PeerLogCode, PeerLogFrame,
    decode_frame, detail_ok, encode_frame, frame_signing_bytes, log_refusal_body,
    parse_log_refusal,
};
use crate::domain::pairing::endpoint::{self, TlsRequirement};
use crate::domain::pairing::{
    EffectClass, EpochSeconds, Mac, Message, PairingState, PeerId, ResponsibilityId, Role,
    SigVerdict, WireValue,
};
use crate::domain::responsibility::Node;
use crate::infrastructure::{IssuedGrant, PeerLogRow, StoredPairing, pairing_wire, sha256_hex};

type Res<T> = Result<T, AppError>;

/// The evidence word of a stored grant whose reference does not match its notice.
pub const GRANT_REF_MISMATCH: &str = "GRANT_REF_MISMATCH";
/// The first cooldown before the head grant is offered again.
pub const OFFER_COOLDOWN_MS: i64 = 30_000;
/// The longest cooldown.
pub const OFFER_COOLDOWN_MAX_MS: i64 = 900_000;

/// How one log exchange of the joiner ended.
enum Exchange {
    /// A slot is unbound: no frame is built.
    Skipped,
    /// The transport failed, or the route answered something other than a frame or a refusal.
    Failed,
    /// One side refused the other's frame.
    Refused(PeerLogCode),
    /// Both frames applied.
    Applied {
        /// Grant notices the issuer owes.
        grants_pending: i64,
        /// Whether either side stopped at a cap.
        more: bool,
    },
}

/// The issuer's head grant, when it is owed and may be offered now.
#[derive(Default)]
struct GrantPlan {
    /// Owed grants while the head is offerable, else 0.
    pending: i64,
    /// The head's id and its unsigned notice.
    head: Option<(String, Message)>,
}

fn cooldown_ms(n: u32) -> i64 {
    let shift = n.saturating_sub(1).min(20);
    OFFER_COOLDOWN_MS
        .saturating_mul(1_i64 << shift)
        .min(OFFER_COOLDOWN_MAX_MS)
}

/// The notice an issued grant was signed as, rebuilt from its rows (`None` when a stored field
/// does not parse, which counts as a mismatch).
fn rebuilt_notice(g: &IssuedGrant, peer: PeerId) -> Option<Message> {
    Some(Message::GrantNotice {
        grant_id: g.grant_id.clone(),
        node_id: peer,
        responsibility_id: ResponsibilityId::from_wire(&g.responsibility_id)?,
        effect_classes: g.classes.clone(),
        not_after: EpochSeconds(g.not_after_ms.div_euclid(1000)),
        seq: g.seq,
        owner_proof_ref: Mac::from_hex(&g.owner_proof_ref)?,
        sig: placeholder_sig().ok()?,
    })
}

/// One stored row as a frame row; `None` when its detail is not a plain object of the closed
/// key list (such a row is skipped, never sent).
fn frame_row_of(row: &PeerLogRow) -> Option<FrameRow> {
    let WireValue::Object(detail) = pairing_wire::decode(row.detail.as_bytes()).ok()? else {
        return None;
    };
    if !detail_ok(&detail) {
        return None;
    }
    Some(FrameRow {
        seq: row.seq,
        kind: row.kind.clone(),
        rid: row.responsibility_id.clone(),
        occ: row.occurrence_id.clone(),
        sched: row.scheduled_ms,
        state: row.state.clone(),
        reason: row.reason.clone(),
        key: row.dedupe_key.clone(),
        token: row.fence_token,
        detail,
        at: row.at_ms,
    })
}

impl Core {
    /// This machine's own slot: the live binding to this machine, if any.
    ///
    /// # Errors
    /// A store failure.
    pub fn bound_slot(&self) -> Res<Option<Node>> {
        Ok(self
            .store()
            .node_slots()?
            .into_iter()
            .find(|b| b.unbound_ms.is_none() && b.pairing_id.is_none())
            .map(|b| b.slot))
    }

    /// One round of a joiner pairing that is `key_pinned` or `active`: a heartbeat while
    /// `key_pinned`; then, while `active`, up to [`MAX_LOG_EXCHANGES`] log exchanges. A heartbeat
    /// runs when the slots are unbound (and none ran yet), after a failed exchange (it also hears
    /// a revoke), or when the issuer owes a grant (one more exchange after each recorded grant).
    pub(super) fn joiner_round(
        &self,
        crypto: &dyn PairingCrypto,
        transport: &dyn PairingTransport,
        state: &mut PairingLoop,
        declared: &std::collections::BTreeSet<EffectClass>,
        p: &StoredPairing,
    ) -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut heartbeat_ran = false;
        if p.state == PairingState::KeyPinned {
            parts.push(
                self.heartbeat_exchange(crypto, transport, state, declared, p, false)
                    .0,
            );
            heartbeat_ran = true;
        }
        for _ in 0..MAX_LOG_EXCHANGES {
            let fresh = match self.store().pairing(p.id) {
                Ok(Some(fresh)) if fresh.state == PairingState::Active => fresh,
                Ok(_) => break,
                Err(e) => {
                    parts.push(error_line(&AppError::from(e)));
                    break;
                }
            };
            match self.peer_log_exchange(crypto, transport, state, &fresh) {
                Err(e) => {
                    parts.push(error_line(&e));
                    break;
                }
                Ok(Exchange::Skipped) => {
                    if !heartbeat_ran {
                        parts.push(
                            self.heartbeat_exchange(
                                crypto, transport, state, declared, &fresh, false,
                            )
                            .0,
                        );
                    }
                    break;
                }
                Ok(Exchange::Failed) => {
                    parts.push(
                        self.heartbeat_exchange(crypto, transport, state, declared, &fresh, false)
                            .0,
                    );
                    break;
                }
                Ok(Exchange::Refused(code)) => {
                    parts.push(format!("{} ({})", code.code(), code.status()));
                    break;
                }
                Ok(Exchange::Applied {
                    grants_pending,
                    more,
                }) => {
                    parts.push(format!("{} (200)", PeerLogCode::Applied.code()));
                    if grants_pending > 0 {
                        let (line, recorded) = self
                            .heartbeat_exchange(crypto, transport, state, declared, &fresh, true);
                        parts.push(line);
                        heartbeat_ran = true;
                        if recorded {
                            continue;
                        }
                        break;
                    }
                    if !more {
                        break;
                    }
                }
            }
        }
        parts.join(", ")
    }

    /// One log exchange of the joiner on its pinned route: its frame out, the issuer's frame (or
    /// a refusal hint) back, the issuer's frame applied here with the receiver's checks.
    fn peer_log_exchange(
        &self,
        crypto: &dyn PairingCrypto,
        transport: &dyn PairingTransport,
        state: &mut PairingLoop,
        p: &StoredPairing,
    ) -> Res<Exchange> {
        let (Some(peer), Some(ep)) = (
            p.peer.as_ref(),
            p.endpoint
                .as_deref()
                .and_then(|t| endpoint::parse(t, TlsRequirement::Required).ok()),
        ) else {
            return Ok(Exchange::Failed);
        };
        let Some(frame) = self.build_frame(crypto, state, p, 0)? else {
            return Ok(Exchange::Skipped);
        };
        let route = Route::Pinned {
            peer: peer.peer_id,
            key: peer.peer_pub.clone(),
        };
        let Ok(reply) = transport.send_log(&ep, &route, &encode_frame(&frame)) else {
            return Ok(Exchange::Failed);
        };
        if reply.status != 200 {
            let Some((code, ack)) = parse_log_refusal(&reply.body) else {
                return Ok(Exchange::Failed);
            };
            let link = state.links.entry(p.id).or_default();
            if code == PeerLogCode::Gap {
                link.after = Some(ack);
            }
            if code.is_scope() {
                link.accept = None;
            }
            return Ok(Exchange::Refused(code));
        }
        let theirs = match decode_frame(&reply.body) {
            Ok(f) => f,
            Err(code) => return Ok(Exchange::Refused(code)),
        };
        let now = self.now_ms();
        let signing = frame_signing_bytes(&theirs);
        let applied = self.store().apply_peer_log(p.id, &theirs, now, |key| {
            crypto.verify(key, &signing, &theirs.sig) == SigVerdict::Valid
        })?;
        if let Err((code, _)) = applied {
            return Ok(Exchange::Refused(code));
        }
        let link = state.links.entry(p.id).or_default();
        link.after = Some(theirs.ack);
        link.accept = Some(theirs.accept.clone());
        Ok(Exchange::Applied {
            grants_pending: theirs.grants_pending,
            more: frame.more || theirs.more,
        })
    }

    /// This side's signed frame for one pairing, or `None` while its own slot or the slot bound
    /// to the pairing is unbound. Without a learned link it is a probe (no rows, `after` and
    /// `through` 0). Otherwise it scans its own rows after the peer's cursor (at most 4,096) and
    /// takes a node-level row when the peer accepts any responsibility and a responsibility's
    /// row when both accept sets hold it with the same definition; skipped rows advance
    /// `through` and are never backfilled. Rows are taken while the exact encoded size stays at
    /// most 65,536 bytes and 128 rows (B2); a signed body over the cap is an error, never sent.
    fn build_frame(
        &self,
        crypto: &dyn PairingCrypto,
        state: &mut PairingLoop,
        p: &StoredPairing,
        grants_pending: i64,
    ) -> Res<Option<PeerLogFrame>> {
        let slots = self.store().node_slots()?;
        let live = |pairing: Option<i64>| {
            slots
                .iter()
                .find(|b| b.unbound_ms.is_none() && b.pairing_id == pairing)
                .map(|b| b.slot)
        };
        let (Some(own), Some(_), Some(peer)) = (live(None), live(Some(p.id)), p.peer.as_ref())
        else {
            return Ok(None);
        };
        let now = self.now_ms();
        let accept = self.store().peer_log_accept(p.id, now)?;
        let ack = self
            .store()
            .peer_log_cursor(p.id)?
            .map_or(0, |c| c.through_seq);
        let link = state.links.get(&p.id).cloned().unwrap_or_default();
        let mut frame = PeerLogFrame {
            from_id: p.own_id,
            to_id: peer.peer_id,
            origin_node: own,
            counter: state.next_counter(p.id, now),
            ack,
            after: 0,
            through: 0,
            accept,
            defs: BTreeMap::new(),
            grant_ack: p.last_seq,
            grants_pending,
            more: false,
            rows: Vec::new(),
            sig: placeholder_sig()?,
        };
        if let (Some(after), Some(peer_accept)) = (link.after, link.accept.as_ref()) {
            let scan = self.store().peer_log_scan(own, after, MAX_SCAN_ROWS)?;
            frame.after = after;
            frame.through = scan.last().map_or(after, |r| r.seq);
            let shared: BTreeMap<&str, &str> = frame
                .accept
                .iter()
                .filter(|(id, d)| peer_accept.iter().any(|(pid, pd)| pid == id && pd == d))
                .map(|(id, d)| (id.as_str(), d.as_str()))
                .collect();
            let shared: BTreeMap<String, String> = shared
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            let mut budget = FrameBudget::new(&frame);
            let mut stopped = None;
            for row in &scan {
                let def = match &row.responsibility_id {
                    None if peer_accept.is_empty() => continue,
                    None => None,
                    Some(rid) => match shared.get(rid) {
                        Some(d) => Some((rid.clone(), d.clone())),
                        None => continue,
                    },
                };
                let Some(fr) = frame_row_of(row) else {
                    continue;
                };
                if !budget.try_add(&mut frame, fr, def.as_ref()) {
                    stopped = Some(row.seq);
                    break;
                }
            }
            match stopped {
                Some(seq) => {
                    frame.through = seq - 1;
                    frame.more = true;
                }
                None => frame.more = scan.len() == MAX_SCAN_ROWS,
            }
        }
        frame.sig = crypto
            .sign(&p.own_id, &frame_signing_bytes(&frame))
            .map_err(crypto_failed)?;
        if encode_frame(&frame).len() > MAX_BODY_BYTES {
            return Err(corrupt("a peer log frame over the 65,536-byte cap"));
        }
        Ok(Some(frame))
    }

    /// The issuer's side of `POST /v1/pairing/log` after the adapter's caps: the decode, then the
    /// receiver's checks 4 to 13 and the write in one store transaction; applied, it learns the
    /// joiner's cursor, accept set and grant ack, and answers with its own frame (which carries
    /// its owed grant count). A refusal is the unsigned refusal body with this node's cursor.
    ///
    /// # Errors
    /// A store or crypto failure other than a refusal.
    pub fn peer_log_inbound(
        &self,
        crypto: &dyn PairingCrypto,
        state: &mut PairingLoop,
        route: InboundRoute,
        bytes: &[u8],
    ) -> Res<InboundOutcome> {
        let InboundRoute::Pairing(pairing_id) = route else {
            return Ok(InboundOutcome::NotFound);
        };
        let refusal = |code: PeerLogCode, ack: i64| InboundOutcome::Log {
            status: code.status(),
            body: log_refusal_body(code, ack),
        };
        let frame = match decode_frame(bytes) {
            Ok(f) => f,
            Err(code) => {
                let ack = self
                    .store()
                    .peer_log_cursor(pairing_id)?
                    .map_or(0, |c| c.through_seq);
                return Ok(refusal(code, ack));
            }
        };
        let now = self.now_ms();
        let signing = frame_signing_bytes(&frame);
        let applied = self
            .store()
            .apply_peer_log(pairing_id, &frame, now, |key| {
                crypto.verify(key, &signing, &frame.sig) == SigVerdict::Valid
            })?;
        if let Err((code, ack)) = applied {
            return Ok(refusal(code, ack));
        }
        let link = state.links.entry(pairing_id).or_default();
        link.after = Some(frame.ack);
        link.accept = Some(frame.accept.clone());
        if state.learned_ack.insert(pairing_id, frame.grant_ack) != Some(frame.grant_ack) {
            state.offer.remove(&pairing_id);
        }
        let stored = self
            .store()
            .pairing(pairing_id)?
            .ok_or_else(|| corrupt("an applied frame's pairing"))?;
        let pending = self.grant_plan(state, &stored)?.pending;
        let reply = self
            .build_frame(crypto, state, &stored, pending)?
            .ok_or_else(|| corrupt("an applied frame without both slots"))?;
        Ok(InboundOutcome::Log {
            status: 200,
            body: encode_frame(&reply),
        })
    }

    /// The issuer's head grant for one pairing: owed (above the learned ack, not ended), its
    /// rebuilt notice matching its stored reference, and offerable (a new head, or the same head
    /// past its cooldown).
    fn grant_plan(&self, state: &mut PairingLoop, stored: &StoredPairing) -> Res<GrantPlan> {
        let (Role::Issuer, Some(peer), Some(ack)) = (
            stored.role,
            stored.peer.as_ref(),
            state.learned_ack.get(&stored.id).copied(),
        ) else {
            return Ok(GrantPlan::default());
        };
        let now = self.now_ms();
        let owed: Vec<IssuedGrant> = self
            .store()
            .issued_grants(stored.id)?
            .into_iter()
            .filter(|g| g.seq > ack && g.not_after_ms > now)
            .collect();
        let Some(head) = owed.first() else {
            return Ok(GrantPlan::default());
        };
        let gid = head.grant_id.as_str().to_owned();
        let unsigned = rebuilt_notice(head, peer.peer_id)
            .filter(|m| sha256_hex(&pairing_wire::grant_ref_bytes(m)) == head.owner_proof_ref);
        let Some(unsigned) = unsigned else {
            let said = matches!(
                state.offer.get(&stored.id),
                Some(OfferState::Fault { grant_id }) if *grant_id == gid
            );
            if !said {
                self.store().append_evidence(&note(
                    "core.grant_ref_mismatch",
                    &peer_actor()?,
                    format!(
                        "pairing {}: {GRANT_REF_MISMATCH} for grant {gid}; it is never signed or offered",
                        stored.id
                    ),
                    now,
                ))?;
                state
                    .offer
                    .insert(stored.id, OfferState::Fault { grant_id: gid });
            }
            return Ok(GrantPlan::default());
        };
        let offerable = match state.offer.get(&stored.id) {
            Some(OfferState::Offered {
                grant_id,
                n,
                last_ms,
            }) if *grant_id == gid => now.saturating_sub(*last_ms) >= cooldown_ms(*n),
            Some(OfferState::Fault { grant_id }) if *grant_id == gid => false,
            _ => true,
        };
        if !offerable {
            return Ok(GrantPlan::default());
        }
        Ok(GrantPlan {
            pending: i64::try_from(owed.len()).unwrap_or(i64::MAX),
            head: Some((gid, unsigned)),
        })
    }

    /// The signed head grant notice to answer a heartbeat with, when one is owed and offerable;
    /// the offer is recorded (its count and time) for the cooldown.
    pub(super) fn offer_head(
        &self,
        crypto: &dyn PairingCrypto,
        state: &mut PairingLoop,
        stored: &StoredPairing,
    ) -> Res<Option<Vec<u8>>> {
        let Some((gid, unsigned)) = self.grant_plan(state, stored)?.head else {
            return Ok(None);
        };
        let notice = sign_message(crypto, &stored.own_id, unsigned)?;
        let n = match state.offer.get(&stored.id) {
            Some(OfferState::Offered { grant_id, n, .. }) if *grant_id == gid => n + 1,
            _ => 1,
        };
        state.offer.insert(
            stored.id,
            OfferState::Offered {
                grant_id: gid,
                n,
                last_ms: self.now_ms(),
            },
        );
        state.offers += 1;
        Ok(Some(notice))
    }
}
