//! The Desk as a whole: what the pages, the JSON and the advisor tick all share. It reads Core
//! through a [`SnapshotReader`], keeps advisories in its own [`DeskStore`], and holds no handle
//! that could change Core.

use crate::advisor::{Advisor, TickReport};
use crate::config::AdvisorMode;
use crate::episode::{Episode, EpisodeState, episodes};
use crate::loops::{Finding, findings};
use crate::ports::{Clock, ReadError, SnapshotReader};
use crate::store::{Advisory, DeskStore};
use crate::task_receipt;
use crate::view::Snapshot;

/// How advisories are shown, who may read, and when data is stale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// A snapshot older than this (ms) is stale.
    pub stale_ms: i64,
    /// Shadow or visible.
    pub mode: AdvisorMode,
    /// Arms whose advisories may be shown as the advisory panel (visible mode only).
    pub validated: Vec<String>,
    /// Tailnet logins allowed to read; empty means no login check.
    pub allow_logins: Vec<String>,
    /// The configured arms, in order (shown on the about page).
    pub models: Vec<String>,
}

/// The Desk.
pub struct Desk {
    reader: Box<dyn SnapshotReader>,
    store: DeskStore,
    advisor: Advisor,
    clock: Box<dyn Clock>,
    settings: Settings,
    /// Host health's reader (work #247); `None`: unconfigured.
    envelope_reader: Option<Box<dyn crate::ports::EnvelopeReader>>,
    /// One host health evaluation at a time (tried, never waited on).
    envelope_gate: std::sync::Mutex<()>,
    /// Owner requests (work #267); `None`: off, the read-only Desk.
    owner: Option<crate::owner_submit::OwnerSubmit>,
}

/// One consistent look at Core and the advisories.
#[derive(Debug, Clone)]
pub struct View {
    /// Core's snapshot.
    pub snapshot: Snapshot,
    /// Its failure episodes, newest first.
    pub episodes: Vec<Episode>,
    /// Repeated failures found among each routine's newest completed items: `stuck` first, then
    /// by routine. Recomputed from the snapshot every time; nothing is kept.
    pub loops: Vec<Finding>,
    /// The newest advisories.
    pub advisories: Vec<Advisory>,
    /// Now.
    pub now_ms: i64,
    /// How old the snapshot is.
    pub age_ms: i64,
    /// Older than the bound.
    pub stale: bool,
    /// Shadow or visible.
    pub mode: AdvisorMode,
    /// Validated arms.
    pub validated: Vec<String>,
    /// Configured arms.
    pub models: Vec<String>,
}

impl Desk {
    /// A Desk over its parts.
    #[must_use]
    pub fn new(
        reader: Box<dyn SnapshotReader>,
        store: DeskStore,
        advisor: Advisor,
        clock: Box<dyn Clock>,
        settings: Settings,
    ) -> Self {
        Self {
            reader,
            store,
            advisor,
            clock,
            settings,
            envelope_reader: None,
            envelope_gate: std::sync::Mutex::new(()),
            owner: None,
        }
    }

    /// The Desk with owner requests on (work #267; `main` attaches it only for `owner-submit on`
    /// with a valid policy).
    #[must_use]
    pub fn with_owner_submit(mut self, owner: crate::owner_submit::OwnerSubmit) -> Self {
        self.owner = Some(owner);
        self
    }

    /// Owner requests, when on.
    #[must_use]
    pub fn owner(&self) -> Option<&crate::owner_submit::OwnerSubmit> {
        self.owner.as_ref()
    }

    /// Whether owner requests are on.
    #[must_use]
    pub fn owner_requests_on(&self) -> bool {
        self.owner.as_ref().is_some_and(|o| o.policy().enabled)
    }

    /// The Desk with host health read from `reader` (work #247; `main` attaches the file reader
    /// only when the config names an `envelope-dir`).
    #[must_use]
    pub fn with_envelopes(mut self, reader: Box<dyn crate::ports::EnvelopeReader>) -> Self {
        self.envelope_reader = Some(reader);
        self
    }

    /// Whether host health is configured.
    #[must_use]
    pub fn has_envelopes(&self) -> bool {
        self.envelope_reader.is_some()
    }

    /// Host health now: read and evaluated on every call, nothing kept. Only one evaluation runs
    /// at a time; when another holds the gate this answers `reader_busy` at once and reads nothing,
    /// so a read stuck in the file system holds one request thread and never a queue of them.
    #[must_use]
    pub fn envelopes(&self) -> crate::envelopes::Report {
        let now_s = self.now_ms().div_euclid(1000);
        let Some(reader) = &self.envelope_reader else {
            return crate::envelopes::evaluate(&crate::envelopes::Input::Unconfigured, now_s);
        };
        let _held = match self.envelope_gate.try_lock() {
            Ok(g) => g,
            // The gate guards no data, so a panic elsewhere left nothing to repair.
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return crate::envelopes::evaluate(&crate::envelopes::Input::Busy, now_s);
            }
        };
        crate::envelopes::evaluate(&reader.read(), now_s)
    }

    /// The Desk's own database.
    #[must_use]
    pub const fn store(&self) -> &DeskStore {
        &self.store
    }

    /// The settings.
    #[must_use]
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Now.
    #[must_use]
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    /// Reads Core's snapshot and the advisories.
    ///
    /// # Errors
    /// [`ReadError`] when there is no snapshot that can be trusted.
    pub fn view(&self) -> Result<View, ReadError> {
        let snapshot = self.reader.read()?;
        let now_ms = self.now_ms();
        let age_ms = now_ms.saturating_sub(snapshot.generated_at_ms);
        let advisories = self.store.recent(300).unwrap_or_default();
        Ok(View {
            episodes: episodes(&snapshot),
            loops: findings(&snapshot),
            snapshot,
            advisories,
            now_ms,
            age_ms,
            stale: age_ms > self.settings.stale_ms,
            mode: self.settings.mode,
            validated: self.settings.validated.clone(),
            models: self.settings.models.clone(),
        })
    }

    /// One advisor tick over the current snapshot.
    ///
    /// # Errors
    /// A sentence when there is no snapshot or `desk.db` fails.
    pub fn advise_tick(&self) -> Result<TickReport, String> {
        let snap = self.reader.read().map_err(|e| e.said())?;
        self.advisor
            .tick(&snap, &self.store, self.now_ms(), self.settings.stale_ms)
    }
}

impl View {
    /// The loop finding that belongs to an episode: only the **latest unrecovered** episode of its
    /// routine (the first `failing` one in the Desk's own episode order) carries it. A recovered
    /// episode, or a second unrecovered one, never does; a finding with no such episode is shown
    /// only on its own list.
    #[must_use]
    pub fn loop_for(&self, e: &Episode) -> Option<&Finding> {
        if e.state != EpisodeState::Failing {
            return None;
        }
        let latest = self
            .episodes
            .iter()
            .find(|x| x.routine == e.routine && x.state == EpisodeState::Failing)?;
        if latest.key != e.key {
            return None;
        }
        self.loops.iter().find(|f| f.routine == e.routine)
    }

    /// The advisory kept for an episode's fan-out and cause: its decision, else its newest
    /// `unavailable` attempt.
    #[must_use]
    pub fn advisory_for(&self, e: &Episode) -> Option<&Advisory> {
        let sig = e.signature.as_deref()?;
        let mine = || {
            self.advisories
                .iter()
                .filter(|a| a.leader_key == e.leader_key && a.signature == sig)
        };
        mine()
            .find(|a| a.outcome != "unavailable")
            .or_else(|| mine().next())
    }

    /// Whether the advisory's source evidence is positively known to hold no `task.receipt` row.
    /// It fails closed (work #235, Q9, Sol review B1): a task advisory stays in shadow whatever the
    /// mode until the advisor has been calibrated on receipt-shaped evidence, and the snapshot is
    /// bounded (items, rows per item, rows in all), so "no task row to be seen" is not enough on
    /// its own. Clearance needs all of:
    ///
    /// - the advisory's stored signature still matches its source item's retained evidence (so
    ///   stripping a task row after an advisory was saved never clears it in `/api/v1/diagnoses`);
    /// - the advisory's own item, the newest failed item of every episode it is shown for (its own
    ///   episode and its fan-out), and the routines concerned are present in the snapshot, each
    ///   resolves to a goal whose immutable `scope` names no `task.*` call, and each source item
    ///   has at least one non-empty probe row (not Core's own `core.*` control rows) and no
    ///   `task.receipt` row; and
    /// - no item of the goals or routines concerned holds a `task.receipt` row.
    ///
    /// An episode that lists no failed item, a missing item, routine or goal, a mismatched
    /// signature, or empty evidence never clears.
    fn source_is_task_free(&self, a: &Advisory) -> bool {
        let snap = &self.snapshot;
        let goal_is_task_free = |goal_id: i64| {
            snap.goals
                .iter()
                .find(|g| g.id == goal_id)
                .is_some_and(|g| {
                    !g.scope
                        .iter()
                        .any(|c| c == task_receipt::CALL || c.starts_with("task."))
                })
        };
        let known_clean = |item_id: i64| {
            let Some(item) = snap.items.iter().find(|i| i.id == item_id) else {
                return false;
            };
            if !goal_is_task_free(item.goal) {
                return false;
            }
            snap.evidence.get(&item_id).is_some_and(|rows| {
                !task_receipt::has_task_row(rows)
                    && rows
                        .iter()
                        .any(|r| !r.call.starts_with("core.") && !r.output.trim().is_empty())
            })
        };
        let source_sig_matches = snap
            .evidence
            .get(&a.item)
            .and_then(|rows| crate::episode::signature(rows))
            .is_some_and(|sig| sig == a.signature);
        if !source_sig_matches {
            return false;
        }
        let mut sources = vec![a.item];
        let mut routines: Vec<i64> = Vec::new();
        let mut goals: Vec<i64> = Vec::new();
        if let Some(item) = snap.items.iter().find(|i| i.id == a.item) {
            goals.push(item.goal);
            if let Some(r) = item.routine {
                routines.push(r);
            }
        }
        for e in self
            .episodes
            .iter()
            .filter(|e| e.key == a.episode_key || e.leader_key == a.leader_key)
        {
            let Some(item) = e.item else {
                return false;
            };
            sources.push(item);
            routines.push(e.routine);
            let Some(routine) = snap.routines.iter().find(|r| r.id == e.routine) else {
                return false;
            };
            goals.push(routine.goal);
        }
        if !goals.iter().all(|&g| goal_is_task_free(g)) {
            return false;
        }
        sources.iter().all(|&i| known_clean(i))
            && !snap
                .items
                .iter()
                .filter(|i| {
                    goals.contains(&i.goal) || i.routine.is_some_and(|r| routines.contains(&r))
                })
                .any(|i| {
                    snap.evidence
                        .get(&i.id)
                        .is_some_and(|rows| task_receipt::has_task_row(rows))
                })
    }

    /// Whether an advisory is shown as the advisory panel: visible mode, an arm named validated,
    /// and a source that is positively known to hold no task receipt. Anything else stays collapsed
    /// as an unvalidated (shadow) advisory.
    #[must_use]
    pub fn is_cleared(&self, a: &Advisory) -> bool {
        self.mode == AdvisorMode::Visible
            && self.validated.contains(&a.model)
            && self.source_is_task_free(a)
    }
}

/// The wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    }
}
