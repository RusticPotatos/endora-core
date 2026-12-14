//! The Desk as a whole: what the pages, the JSON and the advisor tick all share. It reads Core
//! through a [`SnapshotReader`], keeps advisories in its own [`DeskStore`], and holds no handle
//! that could change Core.

use crate::advisor::{Advisor, TickReport};
use crate::config::AdvisorMode;
use crate::episode::{Episode, episodes};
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
}

/// One consistent look at Core and the advisories.
#[derive(Debug, Clone)]
pub struct View {
    /// Core's snapshot.
    pub snapshot: Snapshot,
    /// Its failure episodes, newest first.
    pub episodes: Vec<Episode>,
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
        }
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
    /// bounded and trims silently (items, rows per item, rows in all), so "no task row to be seen"
    /// is not "no task row". Clearance needs all of:
    ///
    /// - the advisory's own item has evidence in the snapshot, with at least one non-empty probe row
    ///   (not Core's own `core.*` control rows), none of them a `task.receipt` row;
    /// - the same for the newest failed item of every episode the advisory is shown for (its own
    ///   episode and its fan-out), so an advisory reused for a later failed item of a task-bearing
    ///   episode is never cleared; and
    /// - no item of the routines concerned holds a `task.receipt` row.
    ///
    /// An episode that lists no failed item, or an item with no evidence, never clears.
    fn source_is_task_free(&self, a: &Advisory) -> bool {
        let snap = &self.snapshot;
        let known_clean = |item: i64| {
            snap.evidence.get(&item).is_some_and(|rows| {
                !task_receipt::has_task_row(rows)
                    && rows
                        .iter()
                        .any(|r| !r.call.starts_with("core.") && !r.output.trim().is_empty())
            })
        };
        let mut sources = vec![a.item];
        let mut routines: Vec<i64> = snap
            .items
            .iter()
            .filter(|i| i.id == a.item)
            .filter_map(|i| i.routine)
            .collect();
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
        }
        sources.iter().all(|&i| known_clean(i))
            && !snap
                .items
                .iter()
                .filter(|i| i.routine.is_some_and(|r| routines.contains(&r)))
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
