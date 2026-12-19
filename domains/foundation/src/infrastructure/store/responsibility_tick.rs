//! The store side of the responsibility runtime (Slice 7b.3, ADR 0158). No table, no migration,
//! no `DUMPED` entry: the tick reads and appends `responsibility_log` rows only.
//!
//! The read set of a tick is sound for the compiled step: for the batch's responsibilities every
//! row, plus every node-level row (`responsibility_id IS NULL`), both nodes, in `seq` order.
//! Truncating it to recent slots would drop earlier `intent_written` rows (the step would forget
//! what it already planned and re-alert) and earlier closures (the unknown-source streak would
//! restart), so nothing is truncated.

use endora_persistence::backend;
use rusqlite::{Connection, params, params_from_iter};

use super::{
    LOG_SELECT, LogEntry, NewLogRow, RESPONSIBILITY_SELECT, Res, Store, StoredResponsibility, col,
    insert_log_row, log_row, responsibility_row,
};
use crate::domain::responsibility::{Node, RecordKind};

/// What one tick reads, in one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickRows {
    /// The batch's responsibilities as stored now (fresh `revoked_ms`), in id order.
    pub responsibilities: Vec<StoredResponsibility>,
    /// Every row of those responsibilities and every node-level row, both nodes, `seq` order.
    pub rows: Vec<LogEntry>,
}

/// What an answer write-back did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AnswerWrite {
    /// Rows written.
    pub written: u32,
    /// Rows not written: their occurrence is at or after the responsibility's revocation.
    pub refused: u32,
    /// `effect_confirmed` rows among those written.
    pub confirmed: u32,
    /// `effect_failed` rows among those written.
    pub failed: u32,
}

fn read_tick(c: &Connection, ids: &[String]) -> Res<TickRows> {
    let marks = vec!["?"; ids.len()].join(",");
    let responsibilities = col(
        c,
        &format!("{RESPONSIBILITY_SELECT} WHERE id IN ({marks}) ORDER BY id"),
        params_from_iter(ids.iter()),
        responsibility_row,
    )?
    .into_iter()
    .collect::<Res<Vec<_>>>()?;
    let rows = col(
        c,
        &format!(
            "{LOG_SELECT} WHERE responsibility_id IS NULL OR responsibility_id IN ({marks}) ORDER BY seq"
        ),
        params_from_iter(ids.iter()),
        log_row,
    )?
    .into_iter()
    .collect::<Res<Vec<_>>>()?;
    Ok(TickRows {
        responsibilities,
        rows,
    })
}

impl Store {
    /// The tick's read set without a write lock (the prefetch and the probe read it).
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError).
    pub fn responsibility_tick_rows(&self, ids: &[String]) -> Res<TickRows> {
        let c = self.db.lock()?;
        read_tick(&c, ids)
    }

    /// One tick's authoritative step: `BEGIN IMMEDIATE`, read the read set, call the pure
    /// `decide`, insert every row it returns, COMMIT. A refusal by `decide` or by a database
    /// guard rolls back and writes nothing.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError) (a guard refusing a row included).
    pub(crate) fn step_responsibility_tick<T, E>(
        &self,
        ids: &[String],
        decide: impl FnOnce(&TickRows) -> Result<(Vec<NewLogRow>, T), E>,
    ) -> Res<Result<T, E>> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<Result<T, E>> {
            let read = read_tick(&c, ids)?;
            match decide(&read) {
                Err(e) => Ok(Err(e)),
                Ok((rows, out)) => {
                    for row in &rows {
                        insert_log_row(&c, row)?;
                    }
                    Ok(Ok(out))
                }
            }
        })();
        if matches!(done, Ok(Ok(_))) {
            c.execute_batch("COMMIT").map_err(backend)?;
        } else {
            let _ = c.execute_batch("ROLLBACK");
        }
        done
    }

    /// Writes delivery answers (`effect_confirmed` / `effect_failed` rows) of `node` in one
    /// `BEGIN IMMEDIATE`. Each row's `at_ms` becomes `max(now_ms` floored to a second, the
    /// node's newest `at_ms)`, so the log never runs backwards. A row whose occurrence is at or
    /// after its responsibility's revocation is not written (counted as refused); a confirmation
    /// for an earlier occurrence is written whatever the revocation.
    ///
    /// # Errors
    /// [`RepositoryError`](endora_kernel::RepositoryError): nothing is written.
    pub(crate) fn append_effect_answers(
        &self,
        node: Node,
        now_ms: i64,
        rows: &[NewLogRow],
    ) -> Res<AnswerWrite> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<AnswerWrite> {
            let newest: Option<i64> = c
                .query_row(
                    "SELECT MAX(at_ms) FROM responsibility_log WHERE node = ?1",
                    [node.name()],
                    |r| r.get(0),
                )
                .map_err(backend)?;
            let at_ms = now_ms
                .div_euclid(1000)
                .saturating_mul(1000)
                .max(newest.unwrap_or(0));
            let mut out = AnswerWrite::default();
            for row in rows {
                debug_assert!(matches!(
                    row.kind,
                    RecordKind::EffectConfirmed | RecordKind::EffectFailed
                ));
                let revoked: Option<i64> = c
                    .query_row(
                        "SELECT revoked_ms FROM responsibilities WHERE id = ?1",
                        params![row.responsibility],
                        |r| r.get(0),
                    )
                    .map_err(backend)?;
                let late = matches!((revoked, row.scheduled_ms), (Some(rv), Some(s)) if s >= rv);
                if late {
                    out.refused = out.refused.saturating_add(1);
                    continue;
                }
                insert_log_row(
                    &c,
                    &NewLogRow {
                        node,
                        at_ms,
                        ..row.clone()
                    },
                )?;
                out.written = out.written.saturating_add(1);
                if row.kind == RecordKind::EffectConfirmed {
                    out.confirmed = out.confirmed.saturating_add(1);
                } else {
                    out.failed = out.failed.saturating_add(1);
                }
            }
            Ok(out)
        })();
        match done {
            Ok(v) => c.execute_batch("COMMIT").map(|()| v).map_err(backend),
            Err(e) => {
                let _ = c.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }
}
