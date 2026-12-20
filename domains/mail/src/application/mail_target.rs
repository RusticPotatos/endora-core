//! The fenced target for outgoing mail (Slice 7f Part 2, work #331): submit once, then read
//! the Sent folder by `Message-ID`. It never resubmits, and has no cancel or recall: a message
//! that left is not recalled, and a reply that never came is not retried here.

use std::collections::BTreeMap;

use endora_foundation::application::fenced::FUTURE_SKEW_MS;
use endora_foundation::application::ports::{
    FencedTarget, TargetFault, TargetReply, TargetState, TargetStateKind,
};
use endora_foundation::domain::responsibility::RecordKind;
use endora_foundation::infrastructure::{Store, sha256_hex};
use endora_kernel::Clock;
use serde_json::{Value, json};

use super::compose::{build_wire, draft_from_value, payload_draft};
use super::outreach::{DeskPolicy, DeskPorts};
use super::ports::SubmissionFault;
use crate::domain::outreach_scrub::OutreachScrubber;

/// One job as the Sent check sees it: its identity, its `Message-ID` and the first attempt of
/// that `Message-ID` on any errand of the desk.
struct SeenJob {
    job: String,
    message_id: Option<String>,
    first_attempt_ms: Option<i64>,
}

/// The fenced mail target of one errand. The fence is the next number in the durable log, so
/// it only ever rises.
pub struct MailTarget<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
    ports: DeskPorts<'a>,
    scrubber: OutreachScrubber,
    owner_from: String,
    rid: String,
    target_id: String,
}

impl<'a> MailTarget<'a> {
    /// The target of errand `rid`, bound to the mail target `target_id`: every errand on the
    /// same target shares one Sent folder, so its evidence is read across all of them.
    #[must_use]
    pub fn new(
        store: &'a Store,
        clock: &'a dyn Clock,
        ports: DeskPorts<'a>,
        policy: &DeskPolicy,
        rid: &str,
        target_id: &str,
    ) -> Self {
        Self {
            store,
            clock,
            ports,
            scrubber: OutreachScrubber::new(policy.outreach.clone()),
            owner_from: policy.owner_from.clone(),
            rid: rid.to_owned(),
            target_id: target_id.to_owned(),
        }
    }

    fn now(&self) -> i64 {
        self.clock.now().unix_millis()
    }

    /// The `Message-ID` of a stored payload, only when its bytes still hash to `sha`.
    fn message_id_of(&self, sha: &str) -> Option<String> {
        let payload = self.ports.payloads.get(sha)?;
        if sha256_hex(&payload) != sha {
            return None;
        }
        match payload_draft(&payload)?.get("message_id")? {
            Value::String(m) => Some(m.clone()),
            _ => None,
        }
    }

    /// This errand's jobs, and whether every job on the target decoded. A `Message-ID` is one
    /// message wherever it was drafted: its first attempt is the earliest on any errand of the
    /// target, so a delivery made for one errand is evidence for another that drafted the same
    /// text. A job whose payload cannot be read has an unknown `Message-ID`, so absence can
    /// then be proved for nobody.
    fn jobs(&self) -> Result<(Vec<SeenJob>, bool), TargetFault> {
        let previews = self
            .store
            .fenced_all_previews()
            .map_err(|_| TargetFault::Unreachable)?;
        let mut decodable = true;
        let mut decoded = Vec::new();
        for pv in previews.iter().filter(|p| p.target_id == self.target_id) {
            let message_id = self.message_id_of(&pv.payload_sha256);
            decodable &= message_id.is_some();
            let attempt = self
                .store
                .fenced_job_rows(
                    &pv.responsibility_id,
                    &pv.job_identity,
                    Some(RecordKind::EffectAttempted),
                )
                .map_err(|_| TargetFault::Unreachable)?
                .iter()
                .map(|r| r.at_ms)
                .min();
            decoded.push((pv, message_id, attempt));
        }
        let mut first: BTreeMap<&str, i64> = BTreeMap::new();
        for (_, message_id, attempt) in &decoded {
            if let (Some(m), Some(a)) = (message_id, attempt) {
                let slot = first.entry(m.as_str()).or_insert(*a);
                *slot = (*slot).min(*a);
            }
        }
        let jobs = decoded
            .iter()
            .filter(|(pv, _, _)| pv.responsibility_id == self.rid)
            .map(|(pv, message_id, _)| SeenJob {
                job: pv.job_identity.clone(),
                first_attempt_ms: message_id.as_deref().and_then(|m| first.get(m).copied()),
                message_id: message_id.clone(),
            })
            .collect();
        Ok((jobs, decodable))
    }

    /// The highest fence token of this errand's jobs.
    fn top_fence(&self) -> Result<i64, TargetFault> {
        let mut top = 0;
        let previews = self
            .store
            .fenced_previews(&self.rid)
            .map_err(|_| TargetFault::Unreachable)?;
        for pv in previews {
            let rows = self
                .store
                .fenced_job_rows(&self.rid, &pv.job_identity, None)
                .map_err(|_| TargetFault::Unreachable)?;
            top = rows
                .iter()
                .filter_map(|r| r.fence_token)
                .fold(top, i64::max);
        }
        Ok(top)
    }
}

impl FencedTarget for MailTarget<'_> {
    fn acquire(&self) -> Result<i64, TargetFault> {
        Ok(self.top_fence()?.saturating_add(1))
    }

    fn submit(
        &self,
        job_identity: &str,
        payload_sha256: &str,
        payload: &[u8],
        _lease: i64,
    ) -> Result<TargetReply, TargetFault> {
        let refused = Ok(TargetReply::Rejected { stale_token: false });
        if sha256_hex(payload) != payload_sha256 {
            return refused;
        }
        let Some(value) = payload_draft(payload) else {
            return refused;
        };
        if !self
            .scrubber
            .scrub(&json!({"items": [value], "params": {}}))
            .is_empty()
        {
            return refused;
        }
        let Some(draft) = draft_from_value(&value) else {
            return refused;
        };
        // already sent: the Sent folder shows it, so it is never submitted again
        if self
            .query_state()?
            .history
            .iter()
            .any(|j| j == job_identity)
        {
            return refused;
        }
        let Ok(wire) = build_wire(&draft, &self.owner_from, self.now()) else {
            return refused;
        };
        let recipients: Vec<String> = draft.to.iter().chain(&draft.cc).cloned().collect();
        match self
            .ports
            .submission
            .submit_message(&self.owner_from, &recipients, &wire)
        {
            Ok(()) => Ok(TargetReply::Accepted),
            Err(SubmissionFault::Rejected) => refused,
            Err(SubmissionFault::Timeout | SubmissionFault::Unreachable) => {
                Err(TargetFault::Timeout)
            }
        }
    }

    fn query_state(&self) -> Result<TargetState, TargetFault> {
        let now = self.now();
        let look = self
            .ports
            .sent
            .lookup()
            .map_err(|_| TargetFault::Unreachable)?;
        if look.observed_ms > now.saturating_add(FUTURE_SKEW_MS) {
            return Err(TargetFault::Unreachable);
        }
        let mut by_id: BTreeMap<&str, Vec<i64>> = BTreeMap::new();
        for e in &look.entries {
            by_id
                .entry(e.message_id.as_str())
                .or_default()
                .push(e.internal_ms);
        }
        let (jobs, decodable) = self.jobs()?;
        let latest = now.saturating_add(FUTURE_SKEW_MS);
        let history = jobs
            .into_iter()
            .filter(|j| {
                let (Some(m), Some(first)) = (j.message_id.as_deref(), j.first_attempt_ms) else {
                    return false;
                };
                let earliest = first.saturating_sub(FUTURE_SKEW_MS);
                by_id
                    .get(m)
                    .is_some_and(|ts| ts.iter().any(|t| (earliest..=latest).contains(t)))
            })
            .map(|j| j.job)
            .collect();
        Ok(TargetState {
            kind: TargetStateKind::Idle,
            job_identity: None,
            detail: String::new(),
            history,
            history_floor: (look.complete && decodable).then_some(1),
        })
    }
}
