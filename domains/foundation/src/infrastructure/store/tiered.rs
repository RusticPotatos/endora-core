//! The store side of tiered escalation (Slice 7d, work #304; schema step 15 here, unified step
//! 17 per work #306 CF10). Five tables hold what the closed log cannot: the registered
//! deterministic guards (the amortized intelligence), the single-use owner authorizations for a
//! frontier call (a hash only, consumed once), one durable row per model call written BEFORE the
//! call, one final outcome per incident, and the durable intent of a handoff to the fenced
//! runtime. The step's triggers make the file itself refuse what the contract forbids; a guard's
//! refusal (a constraint) is told apart from a backend failure as in the fenced store
//! ([`FencedStoreError`]).
//!
//! Backup and restore are a page copy (`endora_persistence::snapshot` or an idle file copy):
//! nothing here replays rows, so no trigger fires on restore and no restore order exists.

use endora_persistence::backend;
use rusqlite::{Connection, ErrorCode, OptionalExtension, params};

use super::{Res, Store, col};
use crate::infrastructure::FencedStoreError;

fn written(e: rusqlite::Error) -> FencedStoreError {
    if e.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) {
        FencedStoreError::Refused(e.to_string())
    } else {
        FencedStoreError::Backend(backend(e))
    }
}

fn read(e: rusqlite::Error) -> FencedStoreError {
    FencedStoreError::Backend(backend(e))
}

/// One active guard as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGuard {
    /// Its id.
    pub guard_id: String,
    /// The rule's canonical JSON text.
    pub rule: String,
    /// Its entries.
    pub entries: i64,
    /// The tier it came from (0 for configuration).
    pub source_tier: i64,
}

/// One frontier authorization as stored (the token itself never is).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierAuthorization {
    /// The responsibility it belongs to.
    pub responsibility_id: String,
    /// The packet it is bound to.
    pub packet_sha256: String,
    /// Its cap, in cloud units.
    pub max_cloud_units: i64,
    /// Its expiry (inclusive).
    pub expires_ms: i64,
    /// When it was issued.
    pub issued_ms: i64,
    /// When it was spent, once.
    pub consumed_ms: Option<i64>,
}

/// One outcome row, as the metrics read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierOutcomeRow {
    /// 0, 1 or 2.
    pub resolved_tier: i64,
    /// Whether it failed closed.
    pub fail_closed: bool,
    /// Model calls it took.
    pub model_calls: i64,
    /// Cloud units it cost.
    pub cloud_units: i64,
    /// Whether it is verified.
    pub verified: bool,
    /// Whether its class had an adoption before it.
    pub recurrence: bool,
    /// The change in active guard entries it made.
    pub complexity_delta: i64,
}

/// A new call row: the intent, written before the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTierCall<'a> {
    /// `c-` and 20 hex characters.
    pub call_id: &'a str,
    /// The responsibility.
    pub responsibility_id: &'a str,
    /// The incident.
    pub incident_id: &'a str,
    /// The class signature.
    pub class_sig: &'a str,
    /// 1 (local or verifier) or 2 (frontier).
    pub tier: i64,
    /// The model profile.
    pub model_profile: &'a str,
    /// The model family.
    pub family: &'a str,
    /// The consumed token's hash (frontier only).
    pub token_hash: Option<&'a str>,
    /// The packet's digest (frontier only).
    pub packet_sha256: Option<&'a str>,
    /// The cap (0 for a local call).
    pub cap_units: i64,
    /// When the intent was written.
    pub intent_ms: i64,
}

/// A new guard row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTierGuard<'a> {
    /// `s-` (seeded) or `g-` (adopted) and 20 hex characters.
    pub guard_id: &'a str,
    /// The responsibility.
    pub responsibility_id: &'a str,
    /// The class signature.
    pub class_sig: &'a str,
    /// The rule's kind.
    pub kind: &'a str,
    /// The rule's canonical JSON text.
    pub rule: &'a str,
    /// Its entries.
    pub entries: i64,
    /// 0 (configuration), 1 or 2.
    pub source_tier: i64,
    /// The packet a frontier guard came from.
    pub packet_sha256: Option<&'a str>,
    /// When it was registered.
    pub registered_ms: i64,
}

/// A new outcome row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTierOutcome<'a> {
    /// The incident.
    pub incident_id: &'a str,
    /// The responsibility.
    pub responsibility_id: &'a str,
    /// The class signature.
    pub class_sig: &'a str,
    /// 0, 1 or 2.
    pub resolved_tier: i64,
    /// The closed status word.
    pub status: &'a str,
    /// The reason word.
    pub reason: &'a str,
    /// Model calls it took.
    pub model_calls: i64,
    /// Cloud units it cost.
    pub cloud_units: i64,
    /// Whether it is verified.
    pub verified: bool,
    /// Whether its class had an adoption before it.
    pub recurrence: bool,
    /// The change in active guard entries.
    pub complexity_delta: i64,
    /// The guard an adoption registered.
    pub guard_id: Option<&'a str>,
    /// When it closed.
    pub at_ms: i64,
}

fn spent(c: &Connection, rid: &str, since: i64) -> rusqlite::Result<i64> {
    c.query_row(
        "SELECT COALESCE(SUM(CASE WHEN units_used IS NULL THEN cap_units ELSE units_used END), 0) FROM tier_calls WHERE responsibility_id = ?1 AND tier = 2 AND intent_ms > ?2",
        params![rid, since],
        |r| r.get(0),
    )
}

/// One open handoff (`closure IS NULL`), as recovery reads it (Slice 7h, review R6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenTierJob {
    /// The handoff's job id.
    pub job_id: String,
    /// The incident that claimed it.
    pub incident_id: String,
    /// When it was claimed.
    pub intent_ms: i64,
}

fn incident_has_job(c: &Connection, incident_id: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT 1 FROM tier_fenced_jobs WHERE incident_id = ?1",
        [incident_id],
        |_| Ok(()),
    )
    .optional()
    .map(|o| o.is_some())
}

fn outcome_exists(c: &Connection, incident_id: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT 1 FROM tier_outcomes WHERE incident_id = ?1",
        [incident_id],
        |_| Ok(()),
    )
    .optional()
    .map(|o| o.is_some())
}

/// One `BEGIN IMMEDIATE` transaction of the tiered runtime.
pub struct TieredTx<'c> {
    c: &'c Connection,
}

impl TieredTx<'_> {
    /// Cloud units spent (or reserved at their cap while open) by frontier calls after `since`.
    ///
    /// # Errors
    /// [`FencedStoreError::Backend`].
    pub fn period_spent(&self, rid: &str, since: i64) -> Result<i64, FencedStoreError> {
        spent(self.c, rid, since).map_err(read)
    }

    /// Frontier calls of one class after `since`.
    ///
    /// # Errors
    /// [`FencedStoreError::Backend`].
    pub fn class_frontier_calls(
        &self,
        rid: &str,
        class_sig: &str,
        since: i64,
    ) -> Result<i64, FencedStoreError> {
        self.c
            .query_row(
                "SELECT COUNT(*) FROM tier_calls WHERE responsibility_id = ?1 AND class_sig = ?2 AND tier = 2 AND intent_ms > ?3",
                params![rid, class_sig, since],
                |r| r.get(0),
            )
            .map_err(read)
    }

    /// The responsibility's revocation instant, if any (`None` too when it is not stored).
    ///
    /// # Errors
    /// [`FencedStoreError::Backend`].
    pub fn revoked_ms(&self, rid: &str) -> Result<Option<i64>, FencedStoreError> {
        self.c
            .query_row(
                "SELECT revoked_ms FROM responsibilities WHERE id = ?1",
                [rid],
                |r| r.get::<_, Option<i64>>(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(read)
    }

    /// Spends one authorization at `now_ms`: how many rows changed (1, or 0 when it was spent).
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn consume_authorization(
        &self,
        token_hash: &str,
        now_ms: i64,
    ) -> Result<usize, FencedStoreError> {
        self.c
            .execute(
                "UPDATE tier_authorizations SET consumed_ms = ?1 WHERE token_hash = ?2 AND consumed_ms IS NULL",
                params![now_ms, token_hash],
            )
            .map_err(written)
    }

    /// Stores one authorization (born unconsumed).
    ///
    /// # Errors
    /// [`FencedStoreError`].
    #[allow(clippy::too_many_arguments)]
    pub fn insert_authorization(
        &self,
        token_hash: &str,
        rid: &str,
        packet_sha256: &str,
        max_cloud_units: i64,
        expires_ms: i64,
        issued_ms: i64,
        owner_ack: &str,
    ) -> Result<(), FencedStoreError> {
        self.c
            .execute(
                "INSERT INTO tier_authorizations (token_hash, responsibility_id, packet_sha256, max_cloud_units, expires_ms, issued_ms, owner_ack) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![token_hash, rid, packet_sha256, max_cloud_units, expires_ms, issued_ms, owner_ack],
            )
            .map(|_| ())
            .map_err(written)
    }

    /// Writes one call's intent.
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn insert_call(&self, call: &NewTierCall<'_>) -> Result<(), FencedStoreError> {
        self.c
            .execute(
                "INSERT INTO tier_calls (call_id, responsibility_id, incident_id, class_sig, tier, model_profile, family, token_hash, packet_sha256, cap_units, intent_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    call.call_id,
                    call.responsibility_id,
                    call.incident_id,
                    call.class_sig,
                    call.tier,
                    call.model_profile,
                    call.family,
                    call.token_hash,
                    call.packet_sha256,
                    call.cap_units,
                    call.intent_ms,
                ],
            )
            .map(|_| ())
            .map_err(written)
    }

    /// Completes one call, once.
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn finish_call(
        &self,
        call_id: &str,
        now_ms: i64,
        units_used: i64,
        outcome: &str,
    ) -> Result<(), FencedStoreError> {
        self.c
            .execute(
                "UPDATE tier_calls SET completed_ms = ?1, units_used = ?2, outcome = ?3 WHERE call_id = ?4",
                params![now_ms, units_used, outcome, call_id],
            )
            .map(|_| ())
            .map_err(written)
    }

    /// Registers one guard (born active; a verified zero-call replay).
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn insert_guard(&self, g: &NewTierGuard<'_>) -> Result<(), FencedStoreError> {
        self.c
            .execute(
                "INSERT INTO tier_guards (guard_id, responsibility_id, class_sig, kind, rule, entries, source_tier, packet_sha256, replay_ok, replay_model_calls, registered_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,1,0,?9)",
                params![
                    g.guard_id,
                    g.responsibility_id,
                    g.class_sig,
                    g.kind,
                    g.rule,
                    g.entries,
                    g.source_tier,
                    g.packet_sha256,
                    g.registered_ms,
                ],
            )
            .map(|_| ())
            .map_err(written)
    }

    /// Retires one guard, once, in favour of `by`.
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn retire_guard(
        &self,
        guard_id: &str,
        now_ms: i64,
        by: &str,
    ) -> Result<(), FencedStoreError> {
        self.c
            .execute(
                "UPDATE tier_guards SET retired_ms = ?1, retired_by = ?2 WHERE guard_id = ?3",
                params![now_ms, by, guard_id],
            )
            .map(|_| ())
            .map_err(written)
    }

    /// Records one incident's final outcome.
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn insert_outcome(&self, o: &NewTierOutcome<'_>) -> Result<(), FencedStoreError> {
        self.c
            .execute(
                "INSERT INTO tier_outcomes (incident_id, responsibility_id, class_sig, resolved_tier, status, reason, model_calls, cloud_units, verified, recurrence, complexity_delta, guard_id, at_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                params![
                    o.incident_id,
                    o.responsibility_id,
                    o.class_sig,
                    o.resolved_tier,
                    o.status,
                    o.reason,
                    o.model_calls,
                    o.cloud_units,
                    i64::from(o.verified),
                    i64::from(o.recurrence),
                    o.complexity_delta,
                    o.guard_id,
                    o.at_ms,
                ],
            )
            .map(|_| ())
            .map_err(written)
    }

    /// Whether an outcome for `incident_id` is stored (read inside the claim, Slice 7h F4).
    ///
    /// # Errors
    /// [`FencedStoreError::Backend`].
    pub fn tier_outcome_exists(&self, incident_id: &str) -> Result<bool, FencedStoreError> {
        outcome_exists(self.c, incident_id).map_err(read)
    }

    /// Whether a handoff row, open or closed, names `incident_id` (Slice 7h F4, review R6).
    ///
    /// # Errors
    /// [`FencedStoreError::Backend`].
    pub fn tier_fenced_job_incident_exists(
        &self,
        incident_id: &str,
    ) -> Result<bool, FencedStoreError> {
        incident_has_job(self.c, incident_id).map_err(read)
    }

    /// Writes one handoff's intent (born open).
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn insert_fenced_job(
        &self,
        job_id: &str,
        rid: &str,
        incident_id: &str,
        now_ms: i64,
    ) -> Result<(), FencedStoreError> {
        self.c
            .execute(
                "INSERT INTO tier_fenced_jobs (job_id, responsibility_id, incident_id, intent_ms) VALUES (?1,?2,?3,?4)",
                params![job_id, rid, incident_id, now_ms],
            )
            .map(|_| ())
            .map_err(written)
    }

    /// Closes one handoff, once.
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn close_fenced_job(
        &self,
        job_id: &str,
        closure: &str,
        now_ms: i64,
    ) -> Result<(), FencedStoreError> {
        self.c
            .execute(
                "UPDATE tier_fenced_jobs SET closure = ?1, closed_ms = ?2 WHERE job_id = ?3",
                params![closure, now_ms, job_id],
            )
            .map(|_| ())
            .map_err(written)
    }
}

impl Store {
    /// Runs `f` in one `BEGIN IMMEDIATE` transaction: COMMIT when it succeeds, ROLLBACK
    /// otherwise, so a refusal inside it writes nothing.
    ///
    /// # Errors
    /// What `f` returns, or a backend failure to begin or commit.
    pub fn tiered_write<T, E: From<FencedStoreError>>(
        &self,
        f: impl FnOnce(&TieredTx<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let c = self.db.lock().map_err(FencedStoreError::from)?;
        c.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| FencedStoreError::Backend(backend(e)))?;
        match f(&TieredTx { c: &c }) {
            Ok(v) => match c.execute_batch("COMMIT") {
                Ok(()) => Ok(v),
                Err(e) => {
                    let _ = c.execute_batch("ROLLBACK");
                    Err(written(e).into())
                }
            },
            Err(e) => {
                let _ = c.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Whether an outcome for `incident_id` is stored.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_outcome_exists(&self, incident_id: &str) -> Res<bool> {
        let c = self.db.lock()?;
        outcome_exists(&c, incident_id).map_err(backend)
    }

    /// Whether a handoff row, open or closed, names `incident_id`: an open row makes its
    /// incident known to every handle (Slice 7h F4, review R6). Read only.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_fenced_job_incident_exists(&self, incident_id: &str) -> Res<bool> {
        let c = self.db.lock()?;
        incident_has_job(&c, incident_id).map_err(backend)
    }

    /// The open handoffs of `rid`, in claim (`rowid`) order: what recovery settles (Slice 7h,
    /// review R6). Read only.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn open_tier_fenced_jobs(&self, rid: &str) -> Res<Vec<OpenTierJob>> {
        let c = self.db.lock()?;
        col(
            &c,
            "SELECT job_id, incident_id, intent_ms FROM tier_fenced_jobs WHERE responsibility_id = ?1 AND closure IS NULL ORDER BY rowid",
            [rid],
            |r| {
                Ok(OpenTierJob {
                    job_id: r.get(0)?,
                    incident_id: r.get(1)?,
                    intent_ms: r.get(2)?,
                })
            },
        )
    }

    /// The active guards of one class, in registration order.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_active_guards(&self, rid: &str, class_sig: &str) -> Res<Vec<StoredGuard>> {
        let c = self.db.lock()?;
        col(
            &c,
            "SELECT guard_id, rule, entries, source_tier FROM tier_guards WHERE responsibility_id = ?1 AND class_sig = ?2 AND retired_ms IS NULL ORDER BY registered_ms, rowid",
            params![rid, class_sig],
            |r| {
                Ok(StoredGuard {
                    guard_id: r.get(0)?,
                    rule: r.get(1)?,
                    entries: r.get(2)?,
                    source_tier: r.get(3)?,
                })
            },
        )
    }

    /// Whether a model fix was ever adopted for this class.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_adopted_before(&self, rid: &str, class_sig: &str) -> Res<bool> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT 1 FROM tier_guards WHERE responsibility_id = ?1 AND class_sig = ?2 AND source_tier > 0",
            params![rid, class_sig],
            |_| Ok(()),
        )
        .optional()
        .map(|o| o.is_some())
        .map_err(backend)
    }

    /// Local fail-closed outcomes of one class.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_local_failclosed(&self, rid: &str, class_sig: &str) -> Res<i64> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT COUNT(*) FROM tier_outcomes WHERE responsibility_id = ?1 AND class_sig = ?2 AND resolved_tier = 1 AND status = 'fail_closed'",
            params![rid, class_sig],
            |r| r.get(0),
        )
        .map_err(backend)
    }

    /// Active guard entries of one responsibility.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_active_entries(&self, rid: &str) -> Res<i64> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT COALESCE(SUM(entries), 0) FROM tier_guards WHERE responsibility_id = ?1 AND retired_ms IS NULL",
            [rid],
            |r| r.get(0),
        )
        .map_err(backend)
    }

    /// Active and retired guards of one responsibility.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_guard_counts(&self, rid: &str) -> Res<(i64, i64)> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT COALESCE(SUM(retired_ms IS NULL), 0), COALESCE(SUM(retired_ms IS NOT NULL), 0) FROM tier_guards WHERE responsibility_id = ?1",
            [rid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(backend)
    }

    /// One authorization by its token's hash.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_authorization(&self, token_hash: &str) -> Res<Option<TierAuthorization>> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT responsibility_id, packet_sha256, max_cloud_units, expires_ms, issued_ms, consumed_ms FROM tier_authorizations WHERE token_hash = ?1",
            [token_hash],
            |r| {
                Ok(TierAuthorization {
                    responsibility_id: r.get(0)?,
                    packet_sha256: r.get(1)?,
                    max_cloud_units: r.get(2)?,
                    expires_ms: r.get(3)?,
                    issued_ms: r.get(4)?,
                    consumed_ms: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(backend)
    }

    /// Unspent authorizations of one responsibility still valid at `now_ms`.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_pending_authorizations(&self, rid: &str, now_ms: i64) -> Res<i64> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT COUNT(*) FROM tier_authorizations WHERE responsibility_id = ?1 AND consumed_ms IS NULL AND expires_ms >= ?2",
            params![rid, now_ms],
            |r| r.get(0),
        )
        .map_err(backend)
    }

    /// Cloud units spent after `since` (read outside a transaction, for the card).
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_period_spent(&self, rid: &str, since: i64) -> Res<i64> {
        let c = self.db.lock()?;
        spent(&c, rid, since).map_err(backend)
    }

    /// Whether a handoff for `job_id` was ever written.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_fenced_job_exists(&self, job_id: &str) -> Res<bool> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT 1 FROM tier_fenced_jobs WHERE job_id = ?1",
            [job_id],
            |_| Ok(()),
        )
        .optional()
        .map(|o| o.is_some())
        .map_err(backend)
    }

    /// The outcomes the metrics count (every one but an abstention or a handoff).
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn tier_outcome_rows(&self, rid: &str) -> Res<Vec<TierOutcomeRow>> {
        let c = self.db.lock()?;
        col(
            &c,
            "SELECT resolved_tier, status, model_calls, cloud_units, verified, recurrence, complexity_delta FROM tier_outcomes WHERE responsibility_id = ?1 AND status NOT IN ('abstained','handed_off')",
            [rid],
            |r| {
                let status: String = r.get(1)?;
                Ok(TierOutcomeRow {
                    resolved_tier: r.get(0)?,
                    fail_closed: status == "fail_closed",
                    model_calls: r.get(2)?,
                    cloud_units: r.get(3)?,
                    verified: r.get::<_, i64>(4)? == 1,
                    recurrence: r.get::<_, i64>(5)? == 1,
                    complexity_delta: r.get(6)?,
                })
            },
        )
    }
}
