//! The store side of a fenced consequential effect (Slice 7c, work #300; schema step 14 here,
//! unified step 16 per work #306). Two tables hold what the closed log cannot: the preview the
//! owner saw (immutable) and the single-use authorization bound to it (stored as a hash only,
//! consumed once). The step's triggers make the file itself refuse what the contract forbids, so
//! a guard's refusal (a constraint) is told apart from a backend failure here and typed by the
//! runtime as `STORE_REFUSED`.
//!
//! Backup and restore are a page copy (`endora_persistence::snapshot` or an idle file copy):
//! nothing here replays rows, so no trigger fires on restore and no restore order exists.

use endora_kernel::RepositoryError;
use endora_persistence::backend;
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};

use super::{LOG_SELECT, LogEntry, NewLogRow, Res, Store, col, insert_log_row_raw, log_row};
use crate::domain::responsibility::{Node, RecordKind};

/// One stored preview: the job the owner saw, bound to its slot, target and payload hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FencedPreview {
    /// `pv-` and 16 hex characters.
    pub preview_id: String,
    /// The fenced responsibility.
    pub responsibility_id: String,
    /// The slot, in whole-second milliseconds.
    pub scheduled_ms: i64,
    /// `id@seconds` of the slot.
    pub occurrence_id: String,
    /// The job's identity (payload hash prefix and submission id), unique in the file.
    pub job_identity: String,
    /// The submission id (one per attempt of a slot).
    pub submission_id: String,
    /// The target the job is bound to.
    pub target_id: String,
    /// SHA-256 of the payload bytes, in hex.
    pub payload_sha256: String,
    /// The preview document (compact JSON object).
    pub preview: String,
    /// When it was made.
    pub created_ms: i64,
    /// When an authorization for it stops being valid (exclusive).
    pub expires_ms: i64,
}

/// One stored single-use authorization: the hash of the owner's token and the binding it copies
/// from its preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FencedAuthorization {
    /// SHA-256 of the token, in hex (the token itself is never stored).
    pub token_hash: String,
    /// The preview it authorizes (one authorization per preview).
    pub preview_id: String,
    /// The preview's responsibility.
    pub responsibility_id: String,
    /// The preview's occurrence.
    pub occurrence_id: String,
    /// The preview's job.
    pub job_identity: String,
    /// The preview's target.
    pub target_id: String,
    /// The preview's payload hash.
    pub payload_sha256: String,
    /// The preview's expiry.
    pub expires_ms: i64,
    /// The owner's acknowledgement text (1 to 64 ASCII characters).
    pub owner_ack: String,
    /// When it was issued (whole-second milliseconds).
    pub issued_ms: i64,
    /// When it was spent, once.
    pub consumed_ms: Option<i64>,
}

/// Why a fenced write did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FencedStoreError {
    /// A guard of the file refused it (a trigger or a check): nothing was written.
    Refused(String),
    /// The backend failed.
    Backend(RepositoryError),
}

impl From<RepositoryError> for FencedStoreError {
    fn from(e: RepositoryError) -> Self {
        Self::Backend(e)
    }
}

impl core::fmt::Display for FencedStoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused(m) => write!(f, "refused by the store: {m}"),
            Self::Backend(e) => e.fmt(f),
        }
    }
}

fn written(e: rusqlite::Error) -> FencedStoreError {
    if e.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) {
        FencedStoreError::Refused(e.to_string())
    } else {
        FencedStoreError::Backend(backend(e))
    }
}

const PREVIEW_SELECT: &str = "SELECT preview_id, responsibility_id, scheduled_ms, occurrence_id, job_identity, submission_id, target_id, payload_sha256, preview, created_ms, expires_ms FROM fenced_previews";
const AUTHORIZATION_SELECT: &str = "SELECT token_hash, preview_id, responsibility_id, occurrence_id, job_identity, target_id, payload_sha256, expires_ms, owner_ack, issued_ms, consumed_ms FROM fenced_authorizations";

fn preview_row(r: &Row<'_>) -> rusqlite::Result<FencedPreview> {
    Ok(FencedPreview {
        preview_id: r.get(0)?,
        responsibility_id: r.get(1)?,
        scheduled_ms: r.get(2)?,
        occurrence_id: r.get(3)?,
        job_identity: r.get(4)?,
        submission_id: r.get(5)?,
        target_id: r.get(6)?,
        payload_sha256: r.get(7)?,
        preview: r.get(8)?,
        created_ms: r.get(9)?,
        expires_ms: r.get(10)?,
    })
}

fn authorization_row(r: &Row<'_>) -> rusqlite::Result<FencedAuthorization> {
    Ok(FencedAuthorization {
        token_hash: r.get(0)?,
        preview_id: r.get(1)?,
        responsibility_id: r.get(2)?,
        occurrence_id: r.get(3)?,
        job_identity: r.get(4)?,
        target_id: r.get(5)?,
        payload_sha256: r.get(6)?,
        expires_ms: r.get(7)?,
        owner_ack: r.get(8)?,
        issued_ms: r.get(9)?,
        consumed_ms: r.get(10)?,
    })
}

fn insert_authorization(c: &Connection, a: &FencedAuthorization) -> Result<(), FencedStoreError> {
    c.execute(
        "INSERT INTO fenced_authorizations (token_hash, preview_id, responsibility_id, occurrence_id, job_identity, target_id, payload_sha256, expires_ms, owner_ack, issued_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            a.token_hash,
            a.preview_id,
            a.responsibility_id,
            a.occurrence_id,
            a.job_identity,
            a.target_id,
            a.payload_sha256,
            a.expires_ms,
            a.owner_ack,
            a.issued_ms,
        ],
    )
    .map_err(written)?;
    Ok(())
}

fn rows_of(c: &Connection, sql: &str, p: impl rusqlite::Params) -> Res<Vec<LogEntry>> {
    col(c, sql, p, log_row)?.into_iter().collect()
}

/// One `BEGIN IMMEDIATE` transaction of the fenced runtime: the writes it needs, each refused
/// by the file's guards as a [`FencedStoreError::Refused`].
pub struct FencedTx<'c> {
    c: &'c Connection,
}

impl FencedTx<'_> {
    /// The latest `at_ms` `node` has written (0 for none).
    ///
    /// # Errors
    /// [`FencedStoreError::Backend`].
    pub fn last_at(&self, node: Node) -> Result<i64, FencedStoreError> {
        self.c
            .query_row(
                "SELECT COALESCE(MAX(at_ms), 0) FROM responsibility_log WHERE node = ?1",
                [node.name()],
                |r| r.get(0),
            )
            .map_err(|e| FencedStoreError::Backend(backend(e)))
    }

    /// Appends one log row.
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn append(&self, row: &NewLogRow) -> Result<i64, FencedStoreError> {
        insert_log_row_raw(self.c, row).map_err(written)
    }

    /// Inserts one preview.
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn insert_preview(&self, p: &FencedPreview) -> Result<(), FencedStoreError> {
        self.c
            .execute(
                "INSERT INTO fenced_previews (preview_id, responsibility_id, scheduled_ms, occurrence_id, job_identity, submission_id, target_id, payload_sha256, preview, created_ms, expires_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    p.preview_id,
                    p.responsibility_id,
                    p.scheduled_ms,
                    p.occurrence_id,
                    p.job_identity,
                    p.submission_id,
                    p.target_id,
                    p.payload_sha256,
                    p.preview,
                    p.created_ms,
                    p.expires_ms,
                ],
            )
            .map_err(written)?;
        Ok(())
    }

    /// When responsibility `rid` was revoked, read inside the transaction.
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
            .map_err(|e| FencedStoreError::Backend(backend(e)))
    }

    /// Spends the authorization `token_hash` at `at_ms` if it is still unspent; returns how
    /// many rows changed (1, or 0 when it was already spent).
    ///
    /// # Errors
    /// [`FencedStoreError`].
    pub fn consume(&self, token_hash: &str, at_ms: i64) -> Result<usize, FencedStoreError> {
        self.c
            .execute(
                "UPDATE fenced_authorizations SET consumed_ms = ?1 WHERE token_hash = ?2 AND consumed_ms IS NULL",
                params![at_ms, token_hash],
            )
            .map_err(written)
    }
}

impl Store {
    /// One preview of responsibility `rid`.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_preview(&self, rid: &str, preview_id: &str) -> Res<Option<FencedPreview>> {
        let c = self.db.lock()?;
        c.query_row(
            &format!("{PREVIEW_SELECT} WHERE preview_id = ?1 AND responsibility_id = ?2"),
            [preview_id, rid],
            preview_row,
        )
        .optional()
        .map_err(backend)
    }

    /// One preview by its id alone (the owner console's lookup).
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_preview_by_id(&self, preview_id: &str) -> Res<Option<FencedPreview>> {
        let c = self.db.lock()?;
        c.query_row(
            &format!("{PREVIEW_SELECT} WHERE preview_id = ?1"),
            [preview_id],
            preview_row,
        )
        .optional()
        .map_err(backend)
    }

    /// The preview of `rid` whose job a handoff row names: `tier_fenced_jobs.job_id =
    /// replace(job_identity, '.', '-')` (Slice 7h F5, review R6). Read only.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_preview_by_job_id(&self, rid: &str, job_id: &str) -> Res<Option<FencedPreview>> {
        let c = self.db.lock()?;
        c.query_row(
            &format!(
                "{PREVIEW_SELECT} WHERE responsibility_id = ?1 AND replace(job_identity, '.', '-') = ?2"
            ),
            [rid, job_id],
            preview_row,
        )
        .optional()
        .map_err(backend)
    }

    /// Every preview of `rid`, by slot, then creation, then id.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_previews(&self, rid: &str) -> Res<Vec<FencedPreview>> {
        let c = self.db.lock()?;
        col(
            &c,
            &format!(
                "{PREVIEW_SELECT} WHERE responsibility_id = ?1 ORDER BY scheduled_ms, created_ms, preview_id"
            ),
            [rid],
            preview_row,
        )
    }

    /// Every preview in the file, of every responsibility, in the order they were written.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_all_previews(&self) -> Res<Vec<FencedPreview>> {
        let c = self.db.lock()?;
        col(
            &c,
            &format!("{PREVIEW_SELECT} ORDER BY created_ms, rowid"),
            [],
            preview_row,
        )
    }

    /// Every preview of one occurrence of `rid`, oldest first.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_occurrence_previews(
        &self,
        rid: &str,
        occurrence_id: &str,
    ) -> Res<Vec<FencedPreview>> {
        let c = self.db.lock()?;
        col(
            &c,
            &format!(
                "{PREVIEW_SELECT} WHERE responsibility_id = ?1 AND occurrence_id = ?2 ORDER BY created_ms, rowid"
            ),
            [rid, occurrence_id],
            preview_row,
        )
    }

    /// The latest slot any preview of `rid` holds.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_top_slot(&self, rid: &str) -> Res<Option<i64>> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT MAX(scheduled_ms) FROM fenced_previews WHERE responsibility_id = ?1",
            [rid],
            |r| r.get(0),
        )
        .map_err(backend)
    }

    /// The authorization whose token hashes to `token_hash`.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_authorization(&self, token_hash: &str) -> Res<Option<FencedAuthorization>> {
        let c = self.db.lock()?;
        c.query_row(
            &format!("{AUTHORIZATION_SELECT} WHERE token_hash = ?1"),
            [token_hash],
            authorization_row,
        )
        .optional()
        .map_err(backend)
    }

    /// The authorization of one preview, if one was issued.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_authorization_of(&self, preview_id: &str) -> Res<Option<FencedAuthorization>> {
        let c = self.db.lock()?;
        c.query_row(
            &format!("{AUTHORIZATION_SELECT} WHERE preview_id = ?1"),
            [preview_id],
            authorization_row,
        )
        .optional()
        .map_err(backend)
    }

    /// Stores one new authorization (the owner console's only write).
    ///
    /// # Errors
    /// [`FencedStoreError`]: `Refused` when a guard refuses the binding or a second one.
    pub fn fenced_insert_authorization(
        &self,
        a: &FencedAuthorization,
    ) -> Result<(), FencedStoreError> {
        let c = self.db.lock()?;
        insert_authorization(&c, a)
    }

    /// The log rows of one job of `rid` (its dedupe key), of one kind or all, in `seq` order.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_job_rows(
        &self,
        rid: &str,
        job: &str,
        kind: Option<RecordKind>,
    ) -> Res<Vec<LogEntry>> {
        let c = self.db.lock()?;
        match kind {
            Some(k) => rows_of(
                &c,
                &format!(
                    "{LOG_SELECT} WHERE responsibility_id = ?1 AND dedupe_key = ?2 AND kind = ?3 ORDER BY seq"
                ),
                params![rid, job, k.name()],
            ),
            None => rows_of(
                &c,
                &format!(
                    "{LOG_SELECT} WHERE responsibility_id = ?1 AND dedupe_key = ?2 ORDER BY seq"
                ),
                params![rid, job],
            ),
        }
    }

    /// The node-level rows of one kind `node` wrote, in `seq` order.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn fenced_node_rows(&self, node: Node, kind: RecordKind) -> Res<Vec<LogEntry>> {
        let c = self.db.lock()?;
        rows_of(
            &c,
            &format!("{LOG_SELECT} WHERE node = ?1 AND kind = ?2 ORDER BY seq"),
            params![node.name(), kind.name()],
        )
    }

    /// Runs `f` in one `BEGIN IMMEDIATE` transaction: COMMIT when it succeeds, ROLLBACK
    /// otherwise, so a refusal or a halt inside it writes nothing.
    ///
    /// # Errors
    /// What `f` returns, or a backend failure to begin or commit.
    pub fn fenced_write<T, E: From<FencedStoreError>>(
        &self,
        f: impl FnOnce(&FencedTx<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let c = self.db.lock().map_err(FencedStoreError::from)?;
        c.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| FencedStoreError::Backend(backend(e)))?;
        match f(&FencedTx { c: &c }) {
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
}
