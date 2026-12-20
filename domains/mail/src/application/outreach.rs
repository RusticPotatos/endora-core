//! The outreach desk (Slice 7f Part 2, work #331): owner-previewed drafts through the pinned
//! foundation `FencedRuntime`, one artifact per draft, capacity 1, on a fenced errand with
//! duplicate bound 0 and no takeover. Inbound mail has no door in here.
//!
//! Stage 1 is the Part 1 `OutreachScrubber`; stage 2 is the calendar slot read through the
//! Part 1 `availability` probe; the owner console issues the single-use token; the
//! [`MailTarget`] checks the Sent folder before it submits. The desk adds one rule of its own
//! (B1): a draft whose `Message-ID` or slot is still held by a live draft on the same mail
//! target is refused before any preview is made.

use std::collections::{BTreeMap, BTreeSet};

use endora_foundation::application::fenced::{
    CrashPoint, FencedError, FencedPorts, FencedRefusal, FencedRuntime, FencedSettings, Halt,
    JobOutcome, PreviewView, REJECTED_UNAPPLIED, ReauthOutcome, RequestOutcome,
};
use endora_foundation::application::ports::{
    ArtifactScrubber, PayloadStore, ProbeFault, WorldFactProbe,
};
use endora_foundation::domain::fenced_policy::{FactStatus, FencedPolicy, PolicyCode};
use endora_foundation::domain::responsibility::{Node, Raw, RecordKind};
use endora_foundation::infrastructure::{FencedPreview, Store, sha256_hex};
use endora_kernel::Clock;
use serde_json::Value;

use super::compose::{payload_draft, raw_of};
use super::mail_target::MailTarget;
use super::ports::{SentFolder, SubmissionPort};
use crate::domain::availability::{
    CalendarSource, Slot, SlotFact, overlaps, parse_slot, probe_slot_free, slot_name,
};
use crate::domain::outreach_scrub::{Draft, OutreachPolicy, OutreachScrubber, ScrubCode};

/// The desk's policy: the Part 1 outreach policy plus what the fenced runtime needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeskPolicy {
    /// The scrubber's policy (recipients, limits, `Message-ID` domain, denylist).
    pub outreach: OutreachPolicy,
    /// The owner's own address: the `From` header and the envelope sender.
    pub owner_from: String,
    /// How long an owner authorization lives after its preview, in milliseconds.
    pub authorization_ttl_ms: i64,
    /// The oldest calendar read a proposed slot may rest on, in milliseconds.
    pub calendar_max_age_ms: i64,
    /// The approved profile every payload names, if any.
    pub profile_ref: Option<String>,
    /// The risks the owner sees on every preview.
    pub risks: Vec<String>,
}

/// The ports the desk reads and acts through. None of them is a transport here.
#[derive(Clone, Copy)]
pub struct DeskPorts<'a> {
    /// The one submission door.
    pub submission: &'a dyn SubmissionPort,
    /// The read-only Sent folder.
    pub sent: &'a dyn SentFolder,
    /// The read-only calendar.
    pub calendar: &'a dyn CalendarSource,
    /// The content-addressed payload bytes.
    pub payloads: &'a dyn PayloadStore,
}

/// The desk's own refusals (B1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeskCode {
    /// A live draft on the same mail target already has this `Message-ID`.
    DuplicateDraft,
    /// A live draft on the same mail target already proposes an overlapping slot.
    SlotHeld,
}

impl DeskCode {
    /// The code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateDraft => "DUPLICATE_DRAFT",
            Self::SlotHeld => "SLOT_HELD",
        }
    }
}

/// Why a draft got no preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftRefusal {
    /// Held by a live draft (stage `desk`).
    Desk(Vec<DeskCode>),
    /// The outreach scrubber's findings (stage `scrub`).
    Scrub(Vec<ScrubCode>),
    /// The fenced runtime's refusal (stage `prepare`).
    Prepare(Vec<PolicyCode>),
}

impl DraftRefusal {
    /// The refusing stage: `desk`, `scrub` or `prepare`.
    #[must_use]
    pub const fn stage(&self) -> &'static str {
        match self {
            Self::Desk(_) => "desk",
            Self::Scrub(_) => "scrub",
            Self::Prepare(_) => "prepare",
        }
    }

    /// The sorted codes.
    #[must_use]
    pub fn codes(&self) -> Vec<&'static str> {
        match self {
            Self::Desk(c) => c.iter().map(|c| c.as_str()).collect(),
            Self::Scrub(c) => c.iter().map(|c| c.as_str()).collect(),
            Self::Prepare(c) => c.iter().map(|c| c.code()).collect(),
        }
    }
}

/// What a draft request came to. Nothing leaves at this point; the owner issues the token.
#[derive(Debug, Clone, PartialEq)]
pub enum DraftOutcome {
    /// Refused, with the stage and codes.
    Refused(DraftRefusal),
    /// The calendar does not show the slot free and fresh: ask the owner about these facts.
    Abstained {
        /// The sorted fact codes.
        codes: Vec<PolicyCode>,
        /// The sorted fact names.
        ask: Vec<String>,
    },
    /// The one preview of the draft.
    Preview(PreviewView),
}

/// The fenced policy of one draft: one artifact per job, at most one job, and the calendar
/// fact of `slot` when it names one (`calendar.slot_free:START/END` must be `true`, read no
/// longer ago than `calendar_max_age_ms`).
///
/// # Errors
/// [`FencedError::Setup`] (`BAD_POLICY`) when the result does not parse.
pub fn fenced_policy_for(
    policy: &DeskPolicy,
    slot: Option<&str>,
) -> Result<FencedPolicy, FencedError> {
    let required = slot
        .and_then(parse_slot)
        .map(|span| {
            Raw::map(vec![
                ("expect", Raw::Bool(true)),
                ("max_age_ms", Raw::Int(policy.calendar_max_age_ms)),
                ("name", Raw::text(&slot_name(span))),
            ])
        })
        .into_iter()
        .collect();
    let doc = Raw::map(vec![
        (
            "authorization_ttl_ms",
            Raw::Int(policy.authorization_ttl_ms),
        ),
        ("bounds", Raw::Map(Vec::new())),
        ("capacity_per_job", Raw::Int(1)),
        ("estimates", Raw::Map(Vec::new())),
        ("max_jobs", Raw::Int(1)),
        (
            "observer_fact",
            Raw::map(vec![
                ("expect", Raw::Bool(true)),
                ("max_age_ms", Raw::Int(1)),
                ("name", Raw::text("unused")),
            ]),
        ),
        (
            "profile_ref",
            Raw::opt(policy.profile_ref.as_deref(), Raw::text),
        ),
        ("required_facts", Raw::List(required)),
        (
            "risks",
            Raw::List(policy.risks.iter().map(|r| Raw::text(r)).collect()),
        ),
        ("scrub", Raw::Map(Vec::new())),
    ]);
    FencedPolicy::from_raw(&doc).map_err(|_| FencedError::Setup("BAD_POLICY"))
}

/// The calendar as a world-fact probe: Known(free) from a fresh read, an old read as a known
/// value with its age (the runtime then says `FACT_STALE`), otherwise unknown. Never a guess.
struct CalendarProbe<'a> {
    source: &'a dyn CalendarSource,
    max_age_ms: i64,
}

impl WorldFactProbe for CalendarProbe<'_> {
    fn probe(&self, name: &str, now_ms: i64) -> Result<FactStatus, ProbeFault> {
        Ok(
            match probe_slot_free(self.source, name, now_ms, self.max_age_ms) {
                SlotFact::Known { free, observed_ms } => FactStatus::Known {
                    value: Raw::Bool(free),
                    observed_ms,
                    source: "calendar".to_owned(),
                },
                SlotFact::Stale { observed_ms } => FactStatus::Known {
                    value: Raw::Null,
                    observed_ms,
                    source: "calendar".to_owned(),
                },
                SlotFact::Unknown { reason } => FactStatus::Unknown {
                    reason: reason.as_str().to_owned(),
                },
            },
        )
    }
}

/// The outreach scrubber as the runtime's stage 1: defence in depth behind the desk's own
/// scrub. Its codes are mail codes, so any finding is reported as `ARTIFACT_MALFORMED`.
struct ScrubStage {
    scrubber: OutreachScrubber,
}

impl ArtifactScrubber for ScrubStage {
    fn scrub(&self, artifact: &Raw) -> Vec<PolicyCode> {
        let clean = json_of(artifact).is_some_and(|v| self.scrubber.scrub(&v).is_empty());
        if clean {
            Vec::new()
        } else {
            vec![PolicyCode::ArtifactMalformed]
        }
    }
}

/// The JSON form of a runtime value; `None` for text that is not valid Unicode or a value
/// JSON cannot hold.
fn json_of(raw: &Raw) -> Option<Value> {
    Some(match raw {
        Raw::Null => Value::Null,
        Raw::Bool(b) => Value::Bool(*b),
        Raw::Int(n) => Value::from(*n),
        Raw::BigInt(t) => serde_json::from_str(t).ok()?,
        Raw::Float(f) => Value::Number(serde_json::Number::from_f64(*f)?),
        Raw::Text(_) => Value::String(raw.as_text()?),
        Raw::List(items) => Value::Array(items.iter().map(json_of).collect::<Option<_>>()?),
        Raw::Map(pairs) => Value::Object(
            pairs
                .iter()
                .map(|(k, v)| Some((k.clone(), json_of(v)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

type Hook<'a> = &'a dyn Fn(CrashPoint) -> Result<(), Halt>;

/// One errand's outreach desk.
pub struct OutreachDesk<'a> {
    store: &'a Store,
    clock: &'a dyn Clock,
    ports: DeskPorts<'a>,
    policy: DeskPolicy,
    rid: String,
    node: Node,
    target_id: String,
    hook: Option<Hook<'a>>,
    settings: FencedSettings,
}

impl<'a> OutreachDesk<'a> {
    /// The desk of the fenced errand `rid`, acting as its owner node (see [`Self::with_node`]
    /// for a desk run from another node).
    ///
    /// # Errors
    /// [`FencedError::Setup`] when the errand is unknown, not fenced, allows takeover or a
    /// duplicate, names no target, or the policy does not parse; [`FencedError::Store`].
    pub fn new(
        store: &'a Store,
        clock: &'a dyn Clock,
        ports: DeskPorts<'a>,
        policy: DeskPolicy,
        rid: &str,
    ) -> Result<Self, FencedError> {
        let stored = store
            .responsibility(rid)?
            .ok_or(FencedError::Setup("UNKNOWN_RESPONSIBILITY"))?;
        let node = stored.record.owner;
        let target_id = stored.record.params.target.clone().unwrap_or_default();
        let desk = Self {
            store,
            clock,
            ports,
            policy,
            rid: rid.to_owned(),
            node,
            target_id,
            hook: None,
            settings: FencedSettings::default(),
        };
        // the runtime's own checks: fenced, no takeover, duplicate bound 0, a target
        let target = desk.target();
        let probe = desk.probe();
        desk.runtime(&target, &probe, None, None)?;
        Ok(desk)
    }

    /// The same desk with a hook called at each [`CrashPoint`] (tests and drills).
    #[must_use]
    pub fn with_hook(mut self, hook: &'a dyn Fn(CrashPoint) -> Result<(), Halt>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// The same desk acting as `node`. [`Self::new`] acts as the errand's owner node; a caller on
    /// another node (the watchdog) names its own, so the runtime's `NOT_OWNER_NODE` guard
    /// applies to it instead of the desk silently taking the owner's place.
    #[must_use]
    pub const fn with_node(mut self, node: Node) -> Self {
        self.node = node;
        self
    }

    /// The same desk with other runtime settings.
    #[must_use]
    pub const fn with_settings(mut self, settings: FencedSettings) -> Self {
        self.settings = settings;
        self
    }

    fn now(&self) -> i64 {
        self.clock.now().unix_millis()
    }

    fn target(&self) -> MailTarget<'a> {
        MailTarget::new(
            self.store,
            self.clock,
            self.ports,
            &self.policy,
            &self.rid,
            &self.target_id,
        )
    }

    fn probe(&self) -> CalendarProbe<'a> {
        CalendarProbe {
            source: self.ports.calendar,
            max_age_ms: self.policy.calendar_max_age_ms,
        }
    }

    /// The runtime for one call, with the calendar fact of `slot` required.
    fn runtime<'r>(
        &'r self,
        target: &'r MailTarget<'a>,
        probe: &'r CalendarProbe<'a>,
        scrub: Option<&'r ScrubStage>,
        slot: Option<&str>,
    ) -> Result<FencedRuntime<'r>, FencedError> {
        let ports = FencedPorts {
            target,
            probe,
            payloads: self.ports.payloads,
        };
        let policy = fenced_policy_for(&self.policy, slot)?;
        let mut rt =
            FencedRuntime::new(self.store, self.clock, ports, policy, &self.rid, self.node)?
                .with_settings(self.settings);
        if let Some(hook) = self.hook {
            rt = rt.with_hook(hook);
        }
        if let Some(scrub) = scrub {
            rt = rt.with_scrubber(scrub);
        }
        Ok(rt)
    }

    /// Runs `f` on the runtime of this errand, requiring the slot of the preview's draft.
    fn with_runtime<T>(
        &self,
        preview_id: Option<&str>,
        f: impl FnOnce(&FencedRuntime<'_>) -> Result<T, FencedError>,
    ) -> Result<T, FencedError> {
        let slot = match preview_id {
            Some(pv) => self
                .store
                .fenced_preview(&self.rid, pv)?
                .and_then(|p| self.draft_of(&p.payload_sha256))
                .and_then(|d| {
                    d.get("proposed_slot")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                }),
            None => None,
        };
        let (target, probe) = (self.target(), self.probe());
        let scrub = ScrubStage {
            scrubber: OutreachScrubber::new(self.policy.outreach.clone()),
        };
        let rt = self.runtime(&target, &probe, Some(&scrub), slot.as_deref())?;
        f(&rt)
    }

    /// The untyped draft of a stored payload (no hash check: a draft that still reads holds).
    fn draft_of(&self, sha: &str) -> Option<Value> {
        payload_draft(&self.ports.payloads.get(sha)?)
    }

    /// The closure of one job as `state/reason`: the highest rank, the latest on a tie.
    fn closure(&self, rid: &str, job: &str) -> Result<Option<String>, FencedError> {
        let mut best: Option<((u8, i64), String)> = None;
        for row in self
            .store
            .fenced_job_rows(rid, job, Some(RecordKind::OccurrenceClosed))?
        {
            let Some(state) = row.state else { continue };
            let key = (state.rank(), row.at_ms);
            if best.as_ref().is_none_or(|(b, _)| key >= *b) {
                let reason = row.reason.map_or("", |r| r.name());
                best = Some((key, format!("{}/{reason}", state.name())));
            }
        }
        Ok(best.map(|(_, c)| c))
    }

    /// Whether the log shows an intent or an attempt for the job: it may already have left.
    fn attempted(&self, rid: &str, job: &str) -> Result<bool, FencedError> {
        Ok(self.store.fenced_job_rows(rid, job, None)?.iter().any(|r| {
            matches!(
                r.kind,
                RecordKind::IntentWritten | RecordKind::EffectAttempted
            )
        }))
    }

    /// Whether a stored draft is still alive (B1). It is dead only when proved unapplied, or
    /// when it never left and never can: its errand's revocation has taken effect or covers its
    /// slot. A draft that was attempted or sent stays alive after a revocation, because the
    /// message may already be out.
    fn alive(
        &self,
        pv: &FencedPreview,
        revoked: Option<i64>,
        now: i64,
    ) -> Result<bool, FencedError> {
        if self
            .closure(&pv.responsibility_id, &pv.job_identity)?
            .as_deref()
            == Some(REJECTED_UNAPPLIED)
        {
            return Ok(false);
        }
        let ended = revoked.is_some_and(|r| now >= r || pv.scheduled_ms >= r);
        Ok(!ended || self.attempted(&pv.responsibility_id, &pv.job_identity)?)
    }

    /// The `Message-ID`s and slots of every live draft on this desk's mail target, on every
    /// errand bound to it. Revocation is read against the clock, so one still in the future
    /// holds nothing back.
    fn held(&self) -> Result<(BTreeSet<String>, Vec<Slot>), FencedError> {
        let now = self.now();
        let mut revoked: BTreeMap<String, Option<i64>> = BTreeMap::new();
        let (mut ids, mut slots) = (BTreeSet::new(), Vec::new());
        for pv in self.store.fenced_all_previews()? {
            if pv.target_id != self.target_id {
                continue;
            }
            let r = match revoked.get(&pv.responsibility_id) {
                Some(r) => *r,
                None => {
                    let r = self
                        .store
                        .responsibility(&pv.responsibility_id)?
                        .and_then(|s| s.revoked_ms);
                    revoked.insert(pv.responsibility_id.clone(), r);
                    r
                }
            };
            if !self.alive(&pv, r, now)? {
                continue;
            }
            let Some(draft) = self.draft_of(&pv.payload_sha256) else {
                continue;
            };
            if let Some(m) = draft.get("message_id").and_then(Value::as_str) {
                ids.insert(m.to_owned());
            }
            if let Some(span) = draft
                .get("proposed_slot")
                .and_then(Value::as_str)
                .and_then(parse_slot)
            {
                slots.push(span);
            }
        }
        Ok((ids, slots))
    }

    /// The desk's refusals for a draft with this `Message-ID` and slot: sorted, empty when no live
    /// draft on the mail target holds either.
    fn hold_codes(
        &self,
        message_id: &str,
        slot: Option<&str>,
    ) -> Result<Vec<DeskCode>, FencedError> {
        let (ids, slots) = self.held()?;
        let mut codes = Vec::new();
        if ids.contains(message_id) {
            codes.push(DeskCode::DuplicateDraft);
        }
        let span = slot.filter(|s| !s.is_empty()).and_then(parse_slot);
        if span.is_some_and(|s| overlaps(&slots, s.start_ms, s.end_ms)) {
            codes.push(DeskCode::SlotHeld);
        }
        codes.sort();
        Ok(codes)
    }

    /// Stages 1 to 4 for one draft: the desk's hold, the scrub, the calendar, the preview.
    /// Nothing leaves; the owner issues the token on the console.
    ///
    /// # Errors
    /// [`FencedError`] from the store or the runtime.
    pub fn request_draft(&self, draft: &Draft) -> Result<DraftOutcome, FencedError> {
        let codes = self.hold_codes(&draft.message_id, draft.proposed_slot.as_deref())?;
        if !codes.is_empty() {
            return Ok(DraftOutcome::Refused(DraftRefusal::Desk(codes)));
        }
        let artifact = draft.artifact();
        let found = OutreachScrubber::new(self.policy.outreach.clone()).scrub(&artifact);
        if !found.is_empty() {
            return Ok(DraftOutcome::Refused(DraftRefusal::Scrub(found)));
        }
        let (target, probe) = (self.target(), self.probe());
        let scrub = ScrubStage {
            scrubber: OutreachScrubber::new(self.policy.outreach.clone()),
        };
        let slot = draft.proposed_slot.as_deref().filter(|s| !s.is_empty());
        let rt = self.runtime(&target, &probe, Some(&scrub), slot)?;
        Ok(match rt.request(&raw_of(&artifact))? {
            RequestOutcome::Refused { codes, .. } => {
                DraftOutcome::Refused(DraftRefusal::Prepare(codes))
            }
            RequestOutcome::Abstained { codes, ask } => DraftOutcome::Abstained { codes, ask },
            RequestOutcome::Preview(mut previews) => match previews.len() {
                1 => DraftOutcome::Preview(previews.remove(0)),
                _ => return Err(FencedError::Setup("NOT_ONE_PREVIEW")),
            },
        })
    }

    /// Submits an authorized preview: the slot is read again, the Sent folder is checked, and
    /// the message is handed over at most once.
    ///
    /// # Errors
    /// [`FencedError`]: a refusal, a halt or a store failure.
    pub fn submit(
        &self,
        preview_id: &str,
        token: &str,
        target_id: Option<&str>,
    ) -> Result<JobOutcome, FencedError> {
        self.with_runtime(Some(preview_id), |rt| {
            rt.submit(preview_id, token, target_id)
        })
    }

    /// A fresh preview of the same draft for the same slot, after the calendar is read again.
    ///
    /// A job proved unapplied has released its `Message-ID` and slot (B1), so another errand may
    /// have drafted either since. The desk looks at its holds again before the runtime mints the
    /// fresh preview, and refuses with `DUPLICATE_DRAFT` or `SLOT_HELD` (the first when both
    /// apply). Any other preview goes straight to the runtime, which refuses it by its own rules.
    ///
    /// # Errors
    /// [`FencedError`]: the hold codes above (as [`FencedError::Setup`]) or the runtime's.
    pub fn reauthorize(&self, preview_id: &str) -> Result<ReauthOutcome, FencedError> {
        if let Some(pv) = self.store.fenced_preview(&self.rid, preview_id)? {
            let proved = self
                .closure(&pv.responsibility_id, &pv.job_identity)?
                .as_deref()
                == Some(REJECTED_UNAPPLIED);
            if let Some(draft) = self.draft_of(&pv.payload_sha256).filter(|_| proved) {
                let id = draft
                    .get("message_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let slot = draft.get("proposed_slot").and_then(Value::as_str);
                if let Some(code) = self.hold_codes(id, slot)?.first() {
                    return Err(FencedError::Setup(code.as_str()));
                }
            }
        }
        self.with_runtime(Some(preview_id), |rt| rt.reauthorize_preview(preview_id))
    }

    /// One reconcile of an uncertain job against the Sent folder. Never a retry.
    ///
    /// # Errors
    /// [`FencedError`].
    pub fn reconcile_once(&self, preview_id: &str) -> Result<JobOutcome, FencedError> {
        self.with_runtime(Some(preview_id), |rt| rt.reconcile_once(preview_id))
    }

    /// Recovery after a restart: every open job is reconciled, none is resent.
    ///
    /// # Errors
    /// [`FencedError`].
    pub fn recover(&self) -> Result<Vec<JobOutcome>, FencedError> {
        self.with_runtime(None, |rt| rt.recover())
    }

    /// What the owner sees before authorizing: the runtime's card plus the exact draft and the
    /// closure so far. Never a token or a token hash.
    ///
    /// # Errors
    /// [`FencedError`] (`UNKNOWN_PREVIEW`, `PAYLOAD_SWAPPED` when the stored payload no longer
    /// hashes to the previewed hash, a store failure).
    pub fn preview_card(&self, preview_id: &str) -> Result<Value, FencedError> {
        let mut card = self.with_runtime(None, |rt| rt.preview_card(preview_id))?;
        let pv = self.store.fenced_preview(&self.rid, preview_id)?;
        // The owner is shown only the draft that was previewed: stored bytes that no longer
        // hash to the previewed hash are refused, as `submit` would refuse them.
        let swapped = pv.as_ref().is_some_and(|p| {
            self.ports
                .payloads
                .get(&p.payload_sha256)
                .is_some_and(|bytes| sha256_hex(&bytes) != p.payload_sha256)
        });
        if swapped {
            return Err(FencedError::Refused(FencedRefusal::PayloadSwapped));
        }
        let draft = pv
            .as_ref()
            .and_then(|p| self.draft_of(&p.payload_sha256))
            .unwrap_or(Value::Null);
        let closure = match &pv {
            Some(p) => self.closure(&self.rid, &p.job_identity)?,
            None => None,
        };
        if let Value::Object(o) = &mut card {
            o.insert("draft".to_owned(), draft);
            o.insert(
                "closure".to_owned(),
                closure.map_or(Value::Null, Value::String),
            );
        }
        Ok(card)
    }
}
