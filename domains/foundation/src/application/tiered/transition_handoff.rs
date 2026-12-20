//! The production handoff from the tiered runtime to the state-transition arm (Slice 7h, work
//! #328, certified design #326): [`TransitionRuntimeHandoff`] is the [`FencedHandoffPort`] whose
//! one submit is [`TransitionRuntime::submit`], so a tiered handoff to a value-holding target
//! (a home-automation entity) is never a second fenced path.
//!
//! What it adds to the arm:
//! * gates G7 and G8 before the tier writes its claim: the grant, the token's hash naming this
//!   preview of this responsibility, not spent, the raw instant before its expiry (exclusive);
//!   then the adapter's binding (its service and entity allowlisted, its entity the preview's
//!   target), each refusal with its own code ([`HandoffRefusal`]);
//! * the durable tier closure rule ([`closure_to_tier`]): the tier closure is read from the log,
//!   never from an error variant, so a refusal after the send can never read as unapplied (F1),
//!   and an unsettled job stays open ([`HandoffJobState::Pending`]) for
//!   [`TieredRuntime::recover_handoffs`](super::TieredRuntime::recover_handoffs) (F2);
//! * the owner's token is held for one submit and dropped; recovery needs no token.
//!
//! Pure application code: ports only, no transport, no address, no wire format.

use std::cell::RefCell;
use std::collections::BTreeMap;

use endora_kernel::Clock;

use super::super::fenced::{
    CrashPoint, DurableJob, FencedError, Halt, JobStatus, REVOKED_IN_FLIGHT, TransitionPorts,
    TransitionRuntime, TransitionSettings,
};
use super::super::owner_token::{before_expiry, token_hash};
use super::super::ports::{
    FencedHandoffPort, HandoffJobState, HandoffRefusal, HandoffUncertain, Lease, ObservedState,
    PayloadStore, StateTransitionTarget, TransitionFault, TransitionReply, WorldFactProbe,
};
use super::{Res, TieredRefusal, refused, tier_job_id};
use crate::domain::responsibility::Node;
use crate::infrastructure::{FencedPreview, Store};

/// The code a submit reports when gate G12 skipped the send.
pub const REVOKED_IN_FLIGHT_CODE: &str = "REVOKED_IN_FLIGHT";

/// The durable tier closure rule (design #326 section 5.4), total and read from the log only:
/// no intent is `unapplied` (the intent commits before any byte is sent); a `done/` closure is
/// `confirmed`; `revoked_in_flight` with its `revoked_before_send` note is `unapplied`; any other
/// closure is `started_unconfirmed`; an intent with no closure is `started_unconfirmed` when the
/// log is frozen by a revocation at or before its slot, and open (`None`) otherwise.
#[must_use]
pub fn closure_to_tier(
    fenced_closure: Option<&str>,
    has_intent: bool,
    revoked_note: bool,
    frozen: bool,
) -> Option<&'static str> {
    if !has_intent {
        return Some("unapplied");
    }
    let Some(closure) = fenced_closure else {
        return frozen.then_some("started_unconfirmed");
    };
    if closure.starts_with("done/") {
        return Some("confirmed");
    }
    if closure == REVOKED_IN_FLIGHT && revoked_note {
        return Some("unapplied");
    }
    Some("started_unconfirmed")
}

/// The handoff's target: the id it is bound to and its port, or the refusal its construction
/// gave (a denied or unlisted service, an entity not allowlisted), reported at gate G8.
pub struct HandoffTarget<'a> {
    /// The target id the adapter is bound to (an entity id).
    pub target_id: String,
    /// The bound target, or why it could not be built.
    pub port: Result<&'a dyn StateTransitionTarget, HandoffRefusal>,
}

/// A target that answers nothing: the arm recovery builds when the adapter could not be bound.
/// Recovery only reads the log through it; it is never sent to.
struct NoTarget;

impl StateTransitionTarget for NoTarget {
    fn ready(&self) -> Result<(), TransitionFault> {
        Err(TransitionFault("TARGET_UNBOUND"))
    }
    fn acquire(&self, _floor: i64) -> Result<Lease, TransitionFault> {
        Err(TransitionFault("TARGET_UNBOUND"))
    }
    fn submit(
        &self,
        _job_identity: &str,
        _payload_sha256: &str,
        _payload: &[u8],
        _lease: Lease,
    ) -> Result<TransitionReply, TransitionFault> {
        Err(TransitionFault("TARGET_UNBOUND"))
    }
    fn read_state(&self) -> Result<ObservedState, TransitionFault> {
        Err(TransitionFault("TARGET_UNBOUND"))
    }
}

/// The production [`FencedHandoffPort`] of a state-transition target. The owner previews the job
/// with [`TransitionRuntime::request`] and authorizes it with the owner console; the grant tells
/// this adapter which preview and token stand behind a job id.
pub struct TransitionRuntimeHandoff<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
    rid: String,
    node: Node,
    target: HandoffTarget<'a>,
    probe: &'a dyn WorldFactProbe,
    payloads: &'a dyn PayloadStore,
    settings: TransitionSettings,
    hook: Option<&'a dyn Fn(CrashPoint) -> Result<(), Halt>>,
    grants: RefCell<BTreeMap<String, (String, String)>>,
    codes: RefCell<BTreeMap<String, &'static str>>,
}

impl<'a> TransitionRuntimeHandoff<'a> {
    /// An adapter for the stored responsibility `rid` on `node`, bound to `target`.
    #[must_use]
    pub fn new(
        store: &'a Store,
        clock: &'a dyn Clock,
        rid: &str,
        node: Node,
        target: HandoffTarget<'a>,
        probe: &'a dyn WorldFactProbe,
        payloads: &'a dyn PayloadStore,
    ) -> Self {
        Self {
            store,
            clock,
            rid: rid.to_owned(),
            node,
            target,
            probe,
            payloads,
            settings: TransitionSettings::default(),
            hook: None,
            grants: RefCell::new(BTreeMap::new()),
            codes: RefCell::new(BTreeMap::new()),
        }
    }

    /// The same adapter with other arm settings.
    #[must_use]
    pub const fn with_settings(mut self, settings: TransitionSettings) -> Self {
        self.settings = settings;
        self
    }

    /// The same adapter with a hook the arm calls at each [`CrashPoint`].
    #[must_use]
    pub fn with_hook(mut self, hook: &'a dyn Fn(CrashPoint) -> Result<(), Halt>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Records that the owner's `token` for `preview_id` stands behind its job, and returns the
    /// job id the tiered handoff will name. The token is held in memory only, for one submit.
    ///
    /// # Errors
    /// `FENCED_NOT_AUTHORIZED` when this responsibility has no such preview,
    /// `INCIDENT_INVALID` when its job has no valid id, or a store failure.
    pub fn grant(&self, preview_id: &str, token: &str) -> Res<String> {
        let pv = match self.store.fenced_preview_by_id(preview_id)? {
            Some(pv) if pv.responsibility_id == self.rid => pv,
            _ => return refused(TieredRefusal::FencedNotAuthorized),
        };
        let Some(job) = tier_job_id(&pv.job_identity) else {
            return refused(TieredRefusal::IncidentInvalid);
        };
        self.grants
            .borrow_mut()
            .insert(job.clone(), (preview_id.to_owned(), token.to_owned()));
        Ok(job)
    }

    fn now(&self) -> i64 {
        self.clock.now().unix_millis()
    }

    fn arm<T>(
        &self,
        f: impl FnOnce(&TransitionRuntime<'_>) -> Result<T, FencedError>,
    ) -> Result<T, FencedError> {
        let unbound = NoTarget;
        let target: &dyn StateTransitionTarget = match self.target.port {
            Ok(t) => t,
            Err(_) => &unbound,
        };
        let mut rt = TransitionRuntime::new(
            self.store,
            self.clock,
            TransitionPorts {
                target,
                probe: self.probe,
                payloads: self.payloads,
            },
            &self.rid,
            self.node,
        )?
        .with_settings(self.settings);
        if let Some(hook) = self.hook {
            rt = rt.with_hook(hook);
        }
        f(&rt)
    }

    fn preview_of(&self, job_id: &str) -> Result<Option<FencedPreview>, HandoffUncertain> {
        self.store
            .fenced_preview_by_job_id(&self.rid, job_id)
            .map_err(|_| HandoffUncertain)
    }

    fn durable(&self, pv: &FencedPreview) -> Result<DurableJob, HandoffUncertain> {
        self.arm(|rt| rt.durable(pv)).map_err(|_| HandoffUncertain)
    }

    fn state_of(d: &DurableJob) -> HandoffJobState {
        match closure_to_tier(d.closure.as_deref(), d.has_intent, d.revoked_note, d.frozen) {
            Some("confirmed") => HandoffJobState::Applied,
            Some("unapplied") => HandoffJobState::Unapplied,
            Some(_) => HandoffJobState::Unknown,
            None => HandoffJobState::Pending,
        }
    }

    fn record(&self, job_id: &str, code: Option<&'static str>) {
        let mut codes = self.codes.borrow_mut();
        match code {
            Some(c) => codes.insert(job_id.to_owned(), c),
            None => codes.remove(job_id),
        };
    }
}

impl FencedHandoffPort for TransitionRuntimeHandoff<'_> {
    fn authorized(&self, job_id: &str) -> bool {
        self.check(job_id).is_ok()
    }

    fn check(&self, job_id: &str) -> Result<(), HandoffRefusal> {
        // G7: the grant, the token's hash naming this preview of this responsibility, not
        // spent, and the raw instant before its expiry (exclusive).
        let Some((preview_id, token)) = self.grants.borrow().get(job_id).cloned() else {
            return Err(HandoffRefusal::NotAuthorized);
        };
        let auth = token_hash(&token)
            .and_then(|h| self.store.fenced_authorization(&h).ok().flatten())
            .ok_or(HandoffRefusal::NotAuthorized)?;
        let pv = self
            .store
            .fenced_preview_by_id(&preview_id)
            .ok()
            .flatten()
            .filter(|pv| pv.responsibility_id == self.rid)
            .ok_or(HandoffRefusal::NotAuthorized)?;
        let live = auth.preview_id == preview_id
            && auth.consumed_ms.is_none()
            && before_expiry(self.now(), auth.expires_ms);
        if !live {
            return Err(HandoffRefusal::NotAuthorized);
        }
        // G8: the adapter's binding, in the construction order, then the preview's target.
        let _bound = self.target.port?;
        if self.target.target_id != pv.target_id {
            return Err(HandoffRefusal::WrongTarget);
        }
        Ok(())
    }

    fn submit(&self, job_id: &str) -> Result<(), HandoffUncertain> {
        // The token is taken out of the grant: it serves this one submit and is dropped.
        let Some((preview_id, token)) = self.grants.borrow_mut().remove(job_id) else {
            self.record(job_id, None);
            return Err(HandoffUncertain);
        };
        let res = self.arm(|rt| rt.submit(&preview_id, &token));
        drop(token);
        match res {
            Ok(out) if out.status == JobStatus::Confirmed => {
                self.record(job_id, None);
                Ok(())
            }
            Ok(out) => {
                self.record(job_id, (out.posts == 0).then_some(REVOKED_IN_FLIGHT_CODE));
                Err(HandoffUncertain)
            }
            Err(FencedError::Refused(r)) => {
                self.record(job_id, Some(r.code()));
                Err(HandoffUncertain)
            }
            Err(FencedError::Setup(code)) => {
                self.record(job_id, Some(code));
                Err(HandoffUncertain)
            }
            Err(FencedError::Halted(_) | FencedError::Store(_)) => {
                self.record(job_id, None);
                Err(HandoffUncertain)
            }
        }
    }

    fn query(&self, job_id: &str) -> Result<HandoffJobState, HandoffUncertain> {
        // A job with no preview of this responsibility was never started.
        let Some(pv) = self.preview_of(job_id)? else {
            return Ok(HandoffJobState::Unapplied);
        };
        Ok(Self::state_of(&self.durable(&pv)?))
    }

    fn last_code(&self, job_id: &str) -> Option<&'static str> {
        self.codes.borrow().get(job_id).copied()
    }

    fn recover(&self, job_id: &str) -> Result<HandoffJobState, HandoffUncertain> {
        let Some(pv) = self.preview_of(job_id)? else {
            return Ok(HandoffJobState::Unapplied);
        };
        let d = self.durable(&pv)?;
        if d.has_intent && d.closure.is_none() && !d.frozen {
            // Reads only, paced; a refusal or a fault leaves the job as the log has it.
            let _read = self.arm(|rt| rt.reconcile_once(&pv.preview_id));
            return Ok(Self::state_of(&self.durable(&pv)?));
        }
        Ok(Self::state_of(&d))
    }
}

#[cfg(test)]
mod tests {
    use super::closure_to_tier;

    #[test]
    fn the_rule_never_closes_unapplied_once_an_intent_exists_without_the_proof() {
        for closure in [
            Some("pending_or_unknown/started_unconfirmed"),
            Some("missed_and_reported/unconfirmed"),
            Some("pending_or_unknown/revoked_in_flight"),
        ] {
            assert_eq!(
                closure_to_tier(closure, true, false, false),
                Some("started_unconfirmed")
            );
            assert_eq!(
                closure_to_tier(closure, true, false, true),
                Some("started_unconfirmed")
            );
        }
        assert_eq!(closure_to_tier(None, true, true, false), None);
        assert_eq!(closure_to_tier(None, false, false, true), Some("unapplied"));
    }
}
