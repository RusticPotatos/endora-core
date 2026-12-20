//! The state-transition arm of the fenced runtime (Slice 7e, work #305 section 7; ADR 0158): the
//! same owner preview, single-use token, durable intent and send-once rules as the ledger arm,
//! for a target that stores a value instead of a job ledger. Such a target can show a change (a
//! new marker and the wanted value, stamped after the intent) but can never prove a call
//! unapplied, so this arm never closes `rejected_unapplied`: doubt closes
//! `pending_or_unknown/started_unconfirmed`.
//!
//! The certified fixes are here: B3 (revocation by time and by slot, in `request` and in
//! `submit`, before any port call) and B4 (a reading stamped later than `now + future_skew_ms`
//! is never proof). It knows ports, not protocols: no device, no address, no wire format.

use endora_kernel::Clock;
use serde_json::{Value, json};

use super::super::owner_token::{before_expiry, token_hash};
use super::super::ports::{
    Lease, Marker, ObservedState, PayloadStore, StateTransitionTarget, StepReply, TransitionReply,
    WorldFactProbe,
};
use super::{
    CrashPoint, FUTURE_SKEW_MS, FencedError, FencedRefusal, FencedRuntime, Halt, Hook, JobStatus,
    LogLine, PreviewView, REVOKED_BEFORE_SEND, REVOKED_IN_FLIGHT, Res, TARGET_MAX_AGE_MS, detail,
    make_job_identity, make_preview_id, make_submission_id, raw_of, refused, sec,
};
use crate::domain::egress_scrub::storable_clean;
use crate::domain::fenced_policy::{
    FactCheck, PolicyCode, RequiredFact, canonical_bytes, classify_facts,
};
use crate::domain::responsibility::{ClosureState, EffectClass, Node, Raw, Reason, RecordKind};
use crate::infrastructure::{
    FencedAuthorization, FencedPreview, FencedTx, LogEntry, NewLogRow, Store, sha256_hex,
};

const UNCONFIRMED: &str = "pending_or_unknown/started_unconfirmed";

/// The arm's compiled settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionSettings {
    /// How long an owner token stays valid after its preview, in milliseconds.
    pub authorization_ttl_ms: i64,
    /// How many reads before an unsettled job is escalated.
    pub reconcile_max: usize,
    /// The least time between two reads of one job, in milliseconds.
    pub reconcile_interval_ms: i64,
    /// The oldest target reading accepted before a send, in milliseconds.
    pub target_max_age_ms: i64,
    /// How far ahead of now a target's stamp may be and still be trusted, in milliseconds.
    pub future_skew_ms: i64,
}

impl Default for TransitionSettings {
    fn default() -> Self {
        Self {
            authorization_ttl_ms: 600_000,
            reconcile_max: 2,
            reconcile_interval_ms: 300_000,
            target_max_age_ms: TARGET_MAX_AGE_MS,
            future_skew_ms: FUTURE_SKEW_MS,
        }
    }
}

/// The ports the arm reads and acts through.
#[derive(Clone, Copy)]
pub struct TransitionPorts<'a> {
    /// The state-transition target (three methods).
    pub target: &'a dyn StateTransitionTarget,
    /// The world-fact probe.
    pub probe: &'a dyn WorldFactProbe,
    /// The content-addressed payload bytes.
    pub payloads: &'a dyn PayloadStore,
}

/// One prepared job: what to send, the value it must leave behind and the facts that must hold.
#[derive(Debug, Clone, PartialEq)]
pub struct TransitionJob {
    /// The configured action's name.
    pub action: String,
    /// The target the job is bound to (the responsibility's `params.target`).
    pub target_id: String,
    /// The exact bytes to send.
    pub payload: Vec<u8>,
    /// SHA-256 of `payload`, in hex.
    pub payload_sha256: String,
    /// The value the target must hold afterwards (typed).
    pub expect: Raw,
    /// The parameters, shown to the owner.
    pub params: Raw,
    /// The facts that must hold at the preview and again at the send.
    pub requires: Vec<RequiredFact>,
}

impl TransitionJob {
    /// A job of these parts; the payload hash is computed here.
    #[must_use]
    pub fn new(
        action: &str,
        target_id: &str,
        payload: Vec<u8>,
        expect: Raw,
        params: Raw,
        requires: Vec<RequiredFact>,
    ) -> Self {
        Self {
            action: action.to_owned(),
            target_id: target_id.to_owned(),
            payload_sha256: sha256_hex(&payload),
            payload,
            expect,
            params,
            requires,
        }
    }
}

/// Where one job stands after a submit, a reconcile or a recovery.
#[derive(Debug, Clone, PartialEq)]
pub struct TransitionOutcome {
    /// Where it stands.
    pub status: JobStatus,
    /// Its strongest closure (`state/reason`), if closed.
    pub closure: Option<String>,
    /// How many sends this call made (0 or 1).
    pub posts: u32,
    /// The target's answer to this call's send, if it answered.
    pub reply: Option<StepReply>,
}

impl TransitionOutcome {
    fn of(status: JobStatus, closure: Option<&str>) -> Self {
        Self {
            status,
            closure: closure.map(str::to_owned),
            posts: 0,
            reply: None,
        }
    }
}

/// What the log durably says about one job: the inputs of the tier closure rule (Slice 7h,
/// design #326 section 5.4). Read only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DurableJob {
    /// Its strongest closure (`state/reason`), if closed.
    pub closure: Option<String>,
    /// Whether its intent was written (it is written before any byte is sent).
    pub has_intent: bool,
    /// Whether a `revoked_before_send` note proves the send was skipped (gate G12).
    pub revoked_note: bool,
    /// Whether its slot is at or after the revocation (no row can be written for it any more).
    pub frozen: bool,
}

/// What a read during reconcile came to.
enum Reading {
    Applied,
    /// Not proof yet: read again (up to the limit).
    Again(&'static str),
    /// Readable and not proof: close started and unconfirmed.
    Settle(&'static str),
}

/// The owner node's view of one fenced responsibility with a state-transition target.
pub struct TransitionRuntime<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
    ports: TransitionPorts<'a>,
    rid: String,
    node: Node,
    owner: Node,
    hook: Option<Hook<'a>>,
    settings: TransitionSettings,
    first_ms: i64,
    cadence_ms: i64,
    window_ms: i64,
    target_id: String,
}

impl<'a> TransitionRuntime<'a> {
    /// The arm of `node` for the stored responsibility `rid`.
    ///
    /// # Errors
    /// [`FencedError::Setup`] when there is no such responsibility, it is not fenced, it allows
    /// takeover or a duplicate, or names no target; [`FencedError::Store`].
    pub fn new(
        store: &'a Store,
        clock: &'a dyn Clock,
        ports: TransitionPorts<'a>,
        rid: &str,
        node: Node,
    ) -> Res<Self> {
        let stored = store
            .responsibility(rid)?
            .ok_or(FencedError::Setup("UNKNOWN_RESPONSIBILITY"))?;
        let r = stored.record;
        if r.effect_class != EffectClass::Fenced {
            return Err(FencedError::Setup("NOT_FENCED"));
        }
        if r.takeover_allowed || r.max_fault_duplicate_bound != 0 {
            return Err(FencedError::Setup("TAKEOVER_NOT_ALLOWED"));
        }
        let target_id = r
            .params
            .target
            .clone()
            .ok_or(FencedError::Setup("NO_TARGET"))?;
        Ok(Self {
            store,
            clock,
            ports,
            rid: rid.to_owned(),
            node,
            owner: r.owner,
            hook: None,
            settings: TransitionSettings::default(),
            first_ms: r.first_epoch_utc.saturating_mul(1000),
            cadence_ms: r.cadence_s.saturating_mul(1000),
            window_ms: r.window_s.saturating_mul(1000),
            target_id,
        })
    }

    /// The same arm with a hook called at each [`CrashPoint`].
    #[must_use]
    pub fn with_hook(mut self, hook: &'a dyn Fn(CrashPoint) -> Result<(), Halt>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// The same arm with other settings.
    #[must_use]
    pub const fn with_settings(mut self, settings: TransitionSettings) -> Self {
        self.settings = settings;
        self
    }

    // ------------------------------------------------------------------------------ helpers

    fn now(&self) -> i64 {
        self.clock.now().unix_millis()
    }

    fn fire(&self, point: CrashPoint) -> Res<()> {
        match self.hook {
            Some(hook) => hook(point).map_err(|Halt| FencedError::Halted(point)),
            None => Ok(()),
        }
    }

    fn only_owner(&self) -> Res<()> {
        if self.node == self.owner {
            Ok(())
        } else {
            refused(FencedRefusal::NotOwnerNode)
        }
    }

    fn revoked_ms(&self) -> Res<Option<i64>> {
        Ok(self
            .store
            .responsibility(&self.rid)?
            .and_then(|r| r.revoked_ms))
    }

    /// B3: revoked now, or the slot is at or after the revocation.
    fn revoked_for(&self, slot_ms: i64) -> Res<bool> {
        let now = self.now();
        Ok(self
            .revoked_ms()?
            .is_some_and(|at| now >= at || slot_ms >= at))
    }

    fn stamp(&self, tx: &FencedTx<'_>) -> Res<i64> {
        Ok(sec(self.now()).max(tx.last_at(self.node)?))
    }

    fn row(&self, line: &LogLine, pv: &FencedPreview, at_ms: i64) -> NewLogRow {
        let (kind, state, reason, fence, body) = line;
        NewLogRow {
            node: self.node,
            responsibility: Some(self.rid.clone()),
            occurrence_id: Some(pv.occurrence_id.clone()),
            scheduled_ms: Some(pv.scheduled_ms),
            kind: *kind,
            state: *state,
            reason: *reason,
            dedupe_key: Some(pv.job_identity.clone()),
            fence_token: *fence,
            detail: body.clone(),
            at_ms,
        }
    }

    /// Writes `rows` at one stamp in one transaction.
    fn append_all(&self, pv: &FencedPreview, rows: &[LogLine]) -> Res<()> {
        self.store.fenced_write(|tx| {
            let at = self.stamp(tx)?;
            for line in rows {
                tx.append(&self.row(line, pv, at))?;
            }
            Ok(())
        })
    }

    fn preview(&self, preview_id: &str) -> Res<FencedPreview> {
        self.store
            .fenced_preview(&self.rid, preview_id)?
            .ok_or(FencedError::Refused(FencedRefusal::UnknownPreview))
    }

    fn job_rows(&self, job: &str, kind: RecordKind) -> Res<Vec<LogEntry>> {
        Ok(self.store.fenced_job_rows(&self.rid, job, Some(kind))?)
    }

    /// The strongest closure of a job: a higher rank wins, and a later one wins a tie.
    fn closure(&self, job: &str) -> Res<Option<String>> {
        let mut best: Option<((u8, i64), String)> = None;
        for row in self.job_rows(job, RecordKind::OccurrenceClosed)? {
            let Some(state) = row.state else { continue };
            let key = (state.rank(), row.at_ms);
            if best.as_ref().is_none_or(|(b, _)| key >= *b) {
                let reason = row.reason.map_or("", Reason::name);
                best = Some((key, format!("{}/{reason}", state.name())));
            }
        }
        Ok(best.map(|(_, c)| c))
    }

    /// Another job of the slot was started and is not settled.
    fn prior_unresolved(&self, pv: &FencedPreview) -> Res<bool> {
        for other in self
            .store
            .fenced_occurrence_previews(&self.rid, &pv.occurrence_id)?
        {
            if other.job_identity == pv.job_identity {
                continue;
            }
            let started = !self
                .job_rows(&other.job_identity, RecordKind::IntentWritten)?
                .is_empty();
            if started && self.closure(&other.job_identity)?.is_none() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The highest fence this responsibility ever wrote.
    fn top_fence(&self) -> Res<i64> {
        let mut top = 0;
        for pv in self.store.fenced_previews(&self.rid)? {
            for row in self.job_rows(&pv.job_identity, RecordKind::IntentWritten)? {
                top = top.max(row.fence_token.unwrap_or(0));
            }
        }
        Ok(top)
    }

    /// The first failing fact as a refusal: unknown before stale before mismatch.
    fn fact_refusal(&self, required: &[RequiredFact]) -> (Option<FencedRefusal>, FactCheck) {
        let now = self.now();
        let check = classify_facts(required, |name| self.ports.probe.probe(name, now).ok(), now);
        let has = |c: PolicyCode| check.codes.contains(&c);
        let refusal = if check.codes.is_empty() {
            None
        } else if has(PolicyCode::FactUnknown) {
            Some(FencedRefusal::FactUnknown)
        } else if has(PolicyCode::FactStale) {
            Some(FencedRefusal::FactStale)
        } else {
            Some(FencedRefusal::of_fact(check.codes[0]))
        };
        (refusal, check)
    }

    /// The target's state, trusted only when readable, not older than the limit and not
    /// stamped too far ahead.
    fn read_target(&self) -> Option<ObservedState> {
        let now = self.now();
        let s = self.ports.target.read_state().ok()?;
        let ahead = s.observed_ms > now.saturating_add(self.settings.future_skew_ms);
        let old = now.saturating_sub(s.observed_ms) > self.settings.target_max_age_ms;
        (!ahead && !old).then_some(s)
    }

    /// Logs a refusal against a live slot (reason `stale_token`, the code as its note), then
    /// refuses. Nothing is written for a slot at or after the revocation.
    fn refuse<T>(&self, pv: &FencedPreview, code: FencedRefusal) -> Res<T> {
        let gone = self.revoked_ms()?.is_some_and(|at| pv.scheduled_ms >= at);
        if !gone {
            self.append_all(
                pv,
                &[(
                    RecordKind::EffectRejected,
                    None,
                    Some(Reason::StaleToken),
                    None,
                    detail(&[("note", json!(code.code()))]),
                )],
            )?;
        }
        refused(code)
    }

    /// The preview document: what the owner sees and what is stored in clear.
    fn preview_doc(job: &TransitionJob, was: &Raw, facts: &FactCheck) -> Raw {
        let snapshot = facts
            .snapshot
            .iter()
            .map(|(name, value, observed)| {
                (
                    name.clone(),
                    Raw::map(vec![
                        ("observed_ms", Raw::Int(*observed)),
                        ("value", value.clone()),
                    ]),
                )
            })
            .collect();
        let requires = job
            .requires
            .iter()
            .map(|r| {
                Raw::map(vec![
                    ("expect", r.expect.clone()),
                    ("max_age_ms", Raw::Int(r.max_age_ms)),
                    ("name", Raw::text(&r.name)),
                ])
            })
            .collect();
        Raw::map(vec![
            ("action", Raw::text(&job.action)),
            ("estimates", Raw::Map(Vec::new())),
            ("expect", job.expect.clone()),
            ("facts", Raw::Map(snapshot)),
            ("item_count", Raw::Int(1)),
            ("job_count", Raw::Int(1)),
            ("job_index", Raw::Int(0)),
            ("params", job.params.clone()),
            ("requires", Raw::List(requires)),
            ("risks", Raw::List(Vec::new())),
            ("was", was.clone()),
        ])
    }

    fn canonical_text(doc: &Raw) -> Res<String> {
        let bytes = canonical_bytes(doc).map_err(|_| FencedError::Setup("CANONICAL_REFUSED"))?;
        String::from_utf8(bytes).map_err(|_| FencedError::Setup("CANONICAL_REFUSED"))
    }

    /// The expected value and the required facts a preview was made with.
    fn preview_terms(pv: &FencedPreview) -> Res<(Raw, Vec<RequiredFact>)> {
        let bad = || FencedError::Setup("PREVIEW_UNREADABLE");
        let doc: Value = serde_json::from_str(&pv.preview).map_err(|_| bad())?;
        let expect = raw_of(doc.get("expect").ok_or_else(bad)?);
        let mut requires = Vec::new();
        for r in doc
            .get("requires")
            .and_then(Value::as_array)
            .ok_or_else(bad)?
        {
            requires.push(RequiredFact {
                name: r
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(bad)?
                    .to_owned(),
                expect: raw_of(r.get("expect").ok_or_else(bad)?),
                max_age_ms: r
                    .get("max_age_ms")
                    .and_then(Value::as_i64)
                    .ok_or_else(bad)?,
            });
        }
        Ok((expect, requires))
    }

    // ------------------------------------------------------------------------------ the preview

    /// Checks the binding, the revocation, the facts and the target, then writes one preview of
    /// `job` for slot `slot_index`. Reads only: it never sends.
    ///
    /// # Errors
    /// `NOT_OWNER_NODE`, `WRONG_TARGET`, `REVOKED`, a fact refusal, `TARGET_STATE_UNKNOWN`,
    /// `NO_CHANGE`, `PAYLOAD_SWAPPED`, a store refusal or failure.
    pub fn request(&self, job: &TransitionJob, slot_index: i64) -> Res<PreviewView> {
        self.only_owner()?;
        if job.target_id != self.target_id {
            return refused(FencedRefusal::WrongTarget);
        }
        if sha256_hex(&job.payload) != job.payload_sha256 {
            return refused(FencedRefusal::PayloadSwapped);
        }
        let slot = slot_index
            .checked_mul(self.cadence_ms)
            .and_then(|d| d.checked_add(self.first_ms))
            .filter(|_| slot_index >= 0)
            .ok_or(FencedError::Setup("BAD_SLOT"))?;
        if self.revoked_for(slot)? {
            return refused(FencedRefusal::Revoked);
        }
        let (fact, facts) = self.fact_refusal(&job.requires);
        if let Some(code) = fact {
            return refused(code);
        }
        let Some(state) = self.read_target() else {
            return refused(FencedRefusal::TargetStateUnknown);
        };
        if state.value == job.expect {
            return refused(FencedRefusal::NoChange);
        }
        let occurrence_id = format!("{}@{}", self.rid, slot.div_euclid(1000));
        let attempts = self
            .store
            .fenced_occurrence_previews(&self.rid, &occurrence_id)?
            .len();
        let attempt_no =
            u32::try_from(attempts).map_err(|_| FencedError::Setup("TOO_MANY_ATTEMPTS"))?;
        let submission_id = make_submission_id(&self.rid, &occurrence_id, attempt_no);
        // Slice 7h (review R1): the document is stored in clear and shows the target's own value,
        // so a hostile value is refused before the payload is cached or the preview written.
        let doc = Self::preview_doc(job, &state.value, &facts);
        if !storable_clean(&doc) {
            return refused(FencedRefusal::PreviewNotClean);
        }
        let created = sec(self.now());
        let pv = FencedPreview {
            preview_id: make_preview_id(&self.rid, &occurrence_id, &submission_id),
            responsibility_id: self.rid.clone(),
            scheduled_ms: slot,
            occurrence_id,
            job_identity: make_job_identity(&job.payload_sha256, &submission_id),
            submission_id,
            target_id: self.target_id.clone(),
            payload_sha256: job.payload_sha256.clone(),
            preview: Self::canonical_text(&doc)?,
            created_ms: created,
            expires_ms: created + self.settings.authorization_ttl_ms,
        };
        self.ports.payloads.put(&job.payload_sha256, &job.payload);
        self.store
            .fenced_write(|tx| tx.insert_preview(&pv).map_err(FencedError::from))?;
        Ok(FencedRuntime::view(&pv))
    }

    // ------------------------------------------------------------------------------ the send

    /// Spends the owner's token on its preview and sends the job once. Every check comes first
    /// (each refusal against a live slot is logged and spends nothing); then one transaction
    /// spends the token and writes the intent (with the marker read before the send) and the
    /// attempt; only after it commits is the job sent, outside any transaction. An answer that
    /// is not a new marker with the expected value is reconciled, never resent.
    ///
    /// # Errors
    /// A typed refusal, a halt, or a store failure.
    pub fn submit(&self, preview_id: &str, token: &str) -> Res<TransitionOutcome> {
        self.only_owner()?;
        let pv = self.preview(preview_id)?;
        let Some(auth) = token_hash(token)
            .map(|h| self.store.fenced_authorization(&h))
            .transpose()?
            .flatten()
        else {
            return refused(FencedRefusal::UnknownToken);
        };
        let now = self.now();
        if auth.preview_id != preview_id {
            return self.refuse(&pv, FencedRefusal::WrongJob);
        }
        if pv.target_id != auth.target_id || pv.target_id != self.target_id {
            return self.refuse(&pv, FencedRefusal::WrongTarget);
        }
        if now < auth.issued_ms {
            return self.refuse(&pv, FencedRefusal::ClockBehind);
        }
        if !before_expiry(now, auth.expires_ms) {
            return self.refuse(&pv, FencedRefusal::Expired);
        }
        if auth.consumed_ms.is_some() {
            return self.refuse(&pv, FencedRefusal::Replayed);
        }
        let payload = match self.ports.payloads.get(&pv.payload_sha256) {
            Some(b) if sha256_hex(&b) == pv.payload_sha256 => b,
            _ => return self.refuse(&pv, FencedRefusal::PayloadSwapped),
        };
        if self.revoked_for(pv.scheduled_ms)? {
            return self.refuse(&pv, FencedRefusal::Revoked);
        }
        if now < pv.scheduled_ms {
            return self.refuse(&pv, FencedRefusal::BeforeSlot);
        }
        if now >= pv.scheduled_ms + self.window_ms {
            return self.refuse(&pv, FencedRefusal::WindowPassed);
        }
        if self.prior_unresolved(&pv)? {
            return self.refuse(&pv, FencedRefusal::PriorSubmissionUnresolved);
        }
        let (expect, requires) = Self::preview_terms(&pv)?;
        if let (Some(code), _) = self.fact_refusal(&requires) {
            return self.refuse(&pv, code);
        }
        let Some(before) = self.read_target() else {
            return self.refuse(&pv, FencedRefusal::TargetStateUnknown);
        };
        if before.value == expect {
            return self.refuse(&pv, FencedRefusal::NoChange);
        }
        // G11 (Slice 7h): the send path's preflight (its credential file), before the token.
        if self.ports.target.ready().is_err() {
            return self.refuse(&pv, FencedRefusal::TargetUnreachable);
        }
        let Ok(lease) = self.ports.target.acquire(self.top_fence()?) else {
            return self.refuse(&pv, FencedRefusal::TargetUnreachable);
        };
        self.write_intent(&pv, &auth, lease, &before.marker)?;
        self.fire(CrashPoint::AfterIntent)?;
        if self.revoked_in_flight(&pv)? {
            return Ok(TransitionOutcome::of(
                JobStatus::Settled,
                Some(REVOKED_IN_FLIGHT),
            ));
        }
        let reply = self
            .ports
            .target
            .submit(&pv.job_identity, &pv.payload_sha256, &payload, lease);
        self.fire(CrashPoint::AfterSend)?;
        let proved = matches!(
            &reply,
            Ok(TransitionReply::Accepted { marker, value })
                if *marker != before.marker && *value == expect
        );
        let mut out = if proved {
            self.confirm(&pv, lease.0, false)?
        } else {
            self.reconcile(&pv)?
        };
        out.posts = 1;
        out.reply = reply.ok().map(StepReply::Transition);
        Ok(out)
    }

    /// G12 (Slice 7h): after the intent commits and before any byte leaves, `revoked_ms` is read
    /// again and judged on the raw instant, the floored stamp and the slot. When it is crossed,
    /// the "not sent" proof is written (a `revoked_before_send` note and the
    /// `revoked_in_flight` closure, one transaction) and nothing is sent. A frozen log (the slot
    /// at or after the revocation) refuses those rows: the send is skipped all the same.
    fn revoked_in_flight(&self, pv: &FencedPreview) -> Res<bool> {
        let raw = self.now();
        let crossed = self
            .revoked_ms()?
            .is_some_and(|r| raw >= r || sec(raw) >= r || pv.scheduled_ms >= r);
        if !crossed {
            return Ok(false);
        }
        let note = detail(&[
            ("n", json!(1)),
            ("note", json!(REVOKED_BEFORE_SEND)),
            ("target", json!(pv.target_id)),
        ]);
        let rows = [
            (RecordKind::ReconcileNote, None, None, None, note),
            (
                RecordKind::OccurrenceClosed,
                Some(ClosureState::PendingOrUnknown),
                Some(Reason::RevokedInFlight),
                None,
                "{}".to_owned(),
            ),
        ];
        match self.append_all(pv, &rows) {
            Ok(()) | Err(FencedError::Refused(FencedRefusal::StoreRefused)) => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// The one transaction before a send: re-checks the clock, the expiry, the revocation and
    /// the window at the stamp, spends the token once, writes the intent and the attempt.
    fn write_intent(
        &self,
        pv: &FencedPreview,
        auth: &FencedAuthorization,
        lease: Lease,
        pre: &Marker,
    ) -> Res<()> {
        let target = json!(pv.target_id);
        self.store.fenced_write(|tx| {
            // The raw instant too: the stamp is floored to whole seconds (and never goes back),
            // so a sub-second expiry or revocation crossed during the target calls would slip
            // past it (review R320 N2, as R316 N1 for the ledger arm).
            let raw = self.now();
            if raw < auth.issued_ms {
                return refused(FencedRefusal::ClockBehind);
            }
            if !before_expiry(raw, auth.expires_ms) {
                return refused(FencedRefusal::Expired);
            }
            let at = self.stamp(tx)?;
            if at < auth.issued_ms {
                return refused(FencedRefusal::ClockBehind);
            }
            if !before_expiry(at, auth.expires_ms) {
                return refused(FencedRefusal::Expired);
            }
            if tx
                .revoked_ms(&self.rid)?
                .is_some_and(|r| raw >= r || at >= r || pv.scheduled_ms >= r)
            {
                return refused(FencedRefusal::Revoked);
            }
            if at >= pv.scheduled_ms + self.window_ms {
                return refused(FencedRefusal::WindowPassed);
            }
            if tx.consume(&auth.token_hash, at)? != 1 {
                return refused(FencedRefusal::Replayed);
            }
            let intent = detail(&[
                ("effect_kind", json!("new")),
                ("note", json!(format!("pre:{}", pre.as_str()))),
                ("takeover", json!(false)),
                ("target", target.clone()),
            ]);
            let fence = Some(lease.0);
            tx.append(&self.row(
                &(RecordKind::IntentWritten, None, None, fence, intent),
                pv,
                at,
            ))?;
            let attempt = detail(&[("target", target.clone())]);
            tx.append(&self.row(
                &(RecordKind::EffectAttempted, None, None, fence, attempt),
                pv,
                at,
            ))?;
            self.fire(CrashPoint::BeforeCommit)
        })
    }

    fn confirm(&self, pv: &FencedPreview, fence: i64, reconciled: bool) -> Res<TransitionOutcome> {
        let target = json!(pv.target_id);
        let (body, reason) = if reconciled {
            (
                detail(&[("reconciled", json!(true)), ("target", target)]),
                Reason::ReconciledApplied,
            )
        } else {
            (
                detail(&[("result", json!("accepted")), ("target", target)]),
                Reason::Confirmed,
            )
        };
        self.append_all(
            pv,
            &[
                (RecordKind::EffectConfirmed, None, None, Some(fence), body),
                (
                    RecordKind::OccurrenceClosed,
                    Some(ClosureState::Done),
                    Some(reason),
                    None,
                    "{}".to_owned(),
                ),
            ],
        )?;
        let closure = format!("done/{}", reason.name());
        Ok(TransitionOutcome::of(JobStatus::Confirmed, Some(&closure)))
    }

    // ------------------------------------------------------------------------------ reconcile

    /// B4: what one read proves. Applied only for a new marker, the expected value and a stamp
    /// from the intent to `now + future_skew_ms`; a stamp past that is never proof.
    fn judge(
        &self,
        read: Option<ObservedState>,
        pre: &Marker,
        expect: &Raw,
        intent_ms: i64,
    ) -> Reading {
        let Some(s) = read else {
            return Reading::Again("unreadable");
        };
        if s.observed_ms > self.now().saturating_add(self.settings.future_skew_ms) {
            return Reading::Again("future_stamp");
        }
        if s.marker != *pre && s.value == *expect && intent_ms <= s.observed_ms {
            return Reading::Applied;
        }
        Reading::Settle(if s.marker == *pre {
            "unchanged"
        } else {
            "changed_elsewhere"
        })
    }

    /// Reads, never sends. Up to `reconcile_max` reads, paced by `reconcile_interval_ms`.
    fn reconcile(&self, pv: &FencedPreview) -> Res<TransitionOutcome> {
        let job = &pv.job_identity;
        if let Some(c) = self.closure(job)? {
            return Ok(TransitionOutcome::of(JobStatus::Settled, Some(&c)));
        }
        let Some(intent) = self
            .job_rows(job, RecordKind::IntentWritten)?
            .into_iter()
            .next()
        else {
            return refused(FencedRefusal::NoIntent);
        };
        let pre = serde_json::from_str::<Value>(&intent.detail)
            .ok()
            .and_then(|d| d.get("note").and_then(Value::as_str).map(str::to_owned))
            .and_then(|n| n.strip_prefix("pre:").and_then(Marker::new))
            .ok_or(FencedError::Setup("INTENT_UNREADABLE"))?;
        let fence = intent.fence_token.unwrap_or(0);
        let (expect, _) = Self::preview_terms(pv)?;
        let target = json!(pv.target_id);
        let mut polled = false;
        loop {
            let notes = self.job_rows(job, RecordKind::ReconcileNote)?;
            let count = notes.len();
            if count >= self.settings.reconcile_max {
                return self.exhaust(pv);
            }
            if let Some(last) = notes.last() {
                if sec(self.now()) < last.at_ms + self.settings.reconcile_interval_ms {
                    let status = if polled {
                        JobStatus::Unknown
                    } else {
                        JobStatus::Wait
                    };
                    return Ok(TransitionOutcome::of(status, None));
                }
            }
            polled = true;
            let reading = self.judge(
                self.ports.target.read_state().ok(),
                &pre,
                &expect,
                intent.at_ms,
            );
            let note = |word: &str| {
                detail(&[
                    ("n", json!(count + 1)),
                    ("note", json!(word)),
                    ("target", target.clone()),
                ])
            };
            match reading {
                Reading::Applied => return self.confirm(pv, fence, true),
                Reading::Again(word) => {
                    let line = (RecordKind::ReconcileNote, None, None, None, note(word));
                    self.append_all(pv, &[line])?;
                }
                Reading::Settle(word) => {
                    self.append_all(
                        pv,
                        &[
                            (RecordKind::ReconcileNote, None, None, None, note(word)),
                            (
                                RecordKind::OccurrenceClosed,
                                Some(ClosureState::PendingOrUnknown),
                                Some(Reason::StartedUnconfirmed),
                                None,
                                "{}".to_owned(),
                            ),
                        ],
                    )?;
                    return Ok(TransitionOutcome::of(
                        JobStatus::Unconfirmed,
                        Some(UNCONFIRMED),
                    ));
                }
            }
        }
    }

    fn exhaust(&self, pv: &FencedPreview) -> Res<TransitionOutcome> {
        self.append_all(
            pv,
            &[
                (
                    RecordKind::Escalation,
                    None,
                    Some(Reason::ReconcileExhausted),
                    None,
                    "{}".to_owned(),
                ),
                (
                    RecordKind::OccurrenceClosed,
                    Some(ClosureState::PendingOrUnknown),
                    Some(Reason::StartedUnconfirmed),
                    None,
                    "{}".to_owned(),
                ),
            ],
        )?;
        Ok(TransitionOutcome::of(
            JobStatus::Exhausted,
            Some(UNCONFIRMED),
        ))
    }

    /// What the log durably says about the job of `pv` (Slice 7h). Read only.
    pub(crate) fn durable(&self, pv: &FencedPreview) -> Res<DurableJob> {
        let job = &pv.job_identity;
        let has_intent = !self.job_rows(job, RecordKind::IntentWritten)?.is_empty();
        let revoked_note = self
            .job_rows(job, RecordKind::ReconcileNote)?
            .iter()
            .any(|row| {
                serde_json::from_str::<Value>(&row.detail)
                    .ok()
                    .and_then(|d| d.get("note").and_then(Value::as_str).map(str::to_owned))
                    .is_some_and(|n| n == REVOKED_BEFORE_SEND)
            });
        Ok(DurableJob {
            closure: self.closure(job)?,
            has_intent,
            revoked_note,
            frozen: self.revoked_ms()?.is_some_and(|r| pv.scheduled_ms >= r),
        })
    }

    /// Reconciles one job now (paced: not sooner than the interval after the last read).
    ///
    /// # Errors
    /// `NOT_OWNER_NODE`, `UNKNOWN_PREVIEW`, `NO_INTENT`, a store failure.
    pub fn reconcile_once(&self, preview_id: &str) -> Res<TransitionOutcome> {
        self.only_owner()?;
        let pv = self.preview(preview_id)?;
        self.reconcile(&pv)
    }

    /// After a restart: reconciles one started job by reading only. A job with no intent was
    /// never started and is refused (`NO_INTENT`); a settled one reports its closure.
    ///
    /// # Errors
    /// `NOT_OWNER_NODE`, `UNKNOWN_PREVIEW`, `NO_INTENT`, a store failure.
    pub fn recover(&self, preview_id: &str) -> Res<TransitionOutcome> {
        self.only_owner()?;
        let pv = self.preview(preview_id)?;
        if self
            .job_rows(&pv.job_identity, RecordKind::IntentWritten)?
            .is_empty()
        {
            return refused(FencedRefusal::NoIntent);
        }
        self.reconcile(&pv)
    }
}
