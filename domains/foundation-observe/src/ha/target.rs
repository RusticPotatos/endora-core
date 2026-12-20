//! The state-transition target (`StateTransitionTarget`): one entity, one allowlisted service.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use endora_foundation::application::ports::{
    Lease, Marker, ObservedState, StateTransitionTarget, TransitionFault, TransitionReply,
};
use endora_foundation::domain::fenced_policy::canonical_bytes;
use endora_foundation::domain::responsibility::Raw;
use endora_foundation::infrastructure::{decode_document, sha256_hex};

use super::client::HaClient;
use super::grammar::{entity_id_ok, stamp_ms, word_ok};
use super::policy::HaPolicy;
use super::source::{context_id, get_state_doc, read_value};
use super::{HaError, HaResult};

/// A target bound at construction to one entity and one `(domain, service)`. The service has no
/// lease and no history of applied calls, so `acquire` issues a local, strictly increasing
/// number and `read_state` can show a change (a new marker and the wanted value) but never prove
/// a call unapplied.
pub struct EntityServiceTarget {
    client: Arc<HaClient>,
    entity_id: String,
    domain: String,
    service: String,
    observe_attribute: Option<String>,
    last: AtomicI64,
}

impl EntityServiceTarget {
    /// A target of `entity_id` through `domain.service`, reading back `observe_attribute` (or
    /// the state). Refused before any socket exists.
    ///
    /// # Errors
    /// `ENTITY_ID_REFUSED`, `SERVICE_REFUSED`, `SERVICE_NOT_ALLOWLISTED` (a denied domain or an
    /// unlisted service) or `ENTITY_NOT_ALLOWLISTED`.
    pub fn new(
        client: Arc<HaClient>,
        policy: &HaPolicy,
        entity_id: &str,
        domain: &str,
        service: &str,
        observe_attribute: Option<&str>,
    ) -> HaResult<Self> {
        if !entity_id_ok(entity_id) {
            return Err(HaError("ENTITY_ID_REFUSED"));
        }
        if !word_ok(domain) || !word_ok(service) || observe_attribute.is_some_and(|a| !word_ok(a)) {
            return Err(HaError("SERVICE_REFUSED"));
        }
        if !policy.service_allowed(domain, service) {
            return Err(HaError("SERVICE_NOT_ALLOWLISTED"));
        }
        if !policy.readable_entity(entity_id) {
            return Err(HaError("ENTITY_NOT_ALLOWLISTED"));
        }
        Ok(Self {
            client,
            entity_id: entity_id.to_owned(),
            domain: domain.to_owned(),
            service: service.to_owned(),
            observe_attribute: observe_attribute.map(str::to_owned),
            last: AtomicI64::new(0),
        })
    }

    /// The target of a configured action.
    ///
    /// # Errors
    /// `ACTION_UNKNOWN`, then as [`EntityServiceTarget::new`].
    pub fn for_action(client: Arc<HaClient>, policy: &HaPolicy, action: &str) -> HaResult<Self> {
        let cfg = policy.action(action).ok_or(HaError("ACTION_UNKNOWN"))?;
        Self::new(
            client,
            policy,
            &cfg.entity_id,
            &cfg.domain,
            &cfg.service,
            cfg.observe_attribute.as_deref(),
        )
    }

    /// The payload's `data`, if the payload is bound to this entity and service.
    fn bound_data(&self, payload: &[u8]) -> Option<Raw> {
        let obj = decode_document(payload).ok()?;
        let data = obj.get("data")?.clone();
        let same = obj.get("domain").and_then(Raw::as_text).as_deref() == Some(&self.domain)
            && obj.get("service").and_then(Raw::as_text).as_deref() == Some(&self.service)
            && data.get("entity_id").and_then(Raw::as_text).as_deref() == Some(&self.entity_id);
        same.then_some(data)
    }
}

impl StateTransitionTarget for EntityServiceTarget {
    /// The send path's preflight (Slice 7h, gate G11, review N1): the bearer token file is read
    /// and judged before the owner's token is spent. No socket.
    fn ready(&self) -> Result<(), TransitionFault> {
        self.client
            .check_token()
            .map_err(|e| TransitionFault(e.code()))
    }

    fn acquire(&self, floor: i64) -> Result<Lease, TransitionFault> {
        let mut issued = 0;
        self.last
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |last| {
                issued = last.max(floor).saturating_add(1);
                Some(issued)
            })
            .map_err(|_| TransitionFault("LEASE_UNAVAILABLE"))?;
        Ok(Lease(issued))
    }

    fn submit(
        &self,
        _job_identity: &str,
        payload_sha256: &str,
        payload: &[u8],
        _lease: Lease,
    ) -> Result<TransitionReply, TransitionFault> {
        if sha256_hex(payload) != payload_sha256 {
            return Err(TransitionFault("PAYLOAD_HASH_MISMATCH"));
        }
        let data = self
            .bound_data(payload)
            .ok_or(TransitionFault("TARGET_BINDING_MISMATCH"))?;
        let body =
            canonical_bytes(&data).map_err(|_| TransitionFault("TARGET_BINDING_MISMATCH"))?;
        let path = format!("/api/services/{}/{}", self.domain, self.service);
        let uncertain = |detail| Ok(TransitionReply::Uncertain { detail });
        let resp = match self.client.post(&path, &body) {
            Ok(resp) => resp,
            Err(fault) => return uncertain(fault.code()),
        };
        if resp.status != 200 {
            return uncertain("HA_STATUS");
        }
        if !resp.json {
            return uncertain("HA_CONTENT_TYPE");
        }
        // The answer is a list; the strict decoder reads objects, so it is read as the one value
        // of a wrapper object, and anything that is not exactly that one key is refused.
        let mut wrapped = b"{\"v\":".to_vec();
        wrapped.extend_from_slice(&resp.body);
        wrapped.push(b'}');
        let items = match decode_document(&wrapped) {
            Ok(Raw::Map(pairs)) if pairs.len() == 1 => match pairs.into_iter().next() {
                Some((_, Raw::List(items))) => items,
                _ => return uncertain("HA_JSON"),
            },
            _ => return uncertain("HA_JSON"),
        };
        for item in &items {
            if item.get("entity_id").and_then(Raw::as_text).as_deref() != Some(&self.entity_id) {
                continue;
            }
            let value = read_value(item, self.observe_attribute.as_deref());
            if let (Ok(value), Some(id)) = (value, context_id(item)) {
                return Ok(TransitionReply::Accepted {
                    marker: Marker::of_id(&id),
                    value,
                });
            }
        }
        uncertain("HA_NO_CHANGE_REPORTED")
    }

    fn read_state(&self) -> Result<ObservedState, TransitionFault> {
        let obj = get_state_doc(&self.client, &self.entity_id)
            .map_err(|p| TransitionFault(p.reason()))?;
        let value = read_value(&obj, self.observe_attribute.as_deref()).map_err(TransitionFault)?;
        let id = context_id(&obj).ok_or(TransitionFault("context_missing"))?;
        let observed_ms = obj
            .get("last_updated")
            .and_then(Raw::as_text)
            .and_then(|t| stamp_ms(&t).ok())
            .ok_or(TransitionFault("timestamp_unparseable"))?;
        Ok(ObservedState {
            value,
            marker: Marker::of_id(&id),
            observed_ms,
        })
    }
}

impl core::fmt::Debug for EntityServiceTarget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "EntityServiceTarget({}, {}.{})",
            self.entity_id, self.domain, self.service
        )
    }
}
