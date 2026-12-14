//! The Desk's own SQLite file (`desk.db`): the advisories it has made, and nothing from Core. It
//! is opened by this process alone; Core never reads it and no action path reads it back.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

/// The file's schema version. A file of a newer one is refused, not touched.
const SCHEMA: i64 = 1;

/// One advisory decision about one failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    /// The row id (0 before it is stored).
    pub id: i64,
    /// The key of the fan-out's first episode: advice is kept once per this and the signature.
    pub leader_key: String,
    /// The episode this was made for.
    pub episode_key: String,
    /// The failure's signature when it was advised.
    pub signature: String,
    /// The failed item whose evidence was asked about.
    pub item: i64,
    /// The arm that answered last.
    pub model: String,
    /// `verified`, `not_found`, `refused` or `unavailable`.
    pub outcome: String,
    /// The verified answer.
    pub answer: Option<String>,
    /// `(document, quote)` pairs that were checked verbatim.
    pub citations: Vec<(String, String)>,
    /// Why it was refused or unavailable.
    pub faults: Vec<String>,
    /// Wall time of the whole chain.
    pub wall_ms: i64,
    /// Prompt tokens used.
    pub prompt_tokens: u64,
    /// Completion tokens used.
    pub completion_tokens: u64,
    /// When it was made.
    pub at_ms: i64,
}

/// The `desk.db` handle.
pub struct DeskStore {
    conn: Mutex<Connection>,
}

fn e(x: impl std::fmt::Display) -> String {
    format!("desk.db: {x}")
}

impl DeskStore {
    /// Opens (and makes, mode 600) the file at `path`.
    ///
    /// # Errors
    /// A sentence when it cannot be opened or is of a newer schema.
    pub fn open(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            // Private from its first byte: made by this process alone.
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            o.open(path).map_err(e)?;
        }
        Self::from(Connection::open(path).map_err(e)?)
    }

    /// A private in-memory file, for tests.
    ///
    /// # Errors
    /// A sentence when SQLite cannot start.
    pub fn open_memory() -> Result<Self, String> {
        Self::from(Connection::open_in_memory().map_err(e)?)
    }

    fn from(c: Connection) -> Result<Self, String> {
        c.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(e)?;
        // The schema marker is read BEFORE any table is made, so a file of a newer (or garbled)
        // schema is refused with not one table, index or byte changed.
        let has_meta: bool = c
            .query_row(
                "SELECT count(*) > 0 FROM sqlite_master WHERE type='table' AND name='meta'",
                [],
                |r| r.get(0),
            )
            .map_err(e)?;
        let found: Option<String> = if has_meta {
            c.query_row("SELECT value FROM meta WHERE key='schema'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(e)?
        } else {
            None
        };
        if let Some(v) = &found {
            match v.parse::<i64>() {
                Ok(n) if n > SCHEMA => {
                    return Err(e(format!(
                        "this file is schema {n}, newer than this program understands ({SCHEMA}); nothing was changed"
                    )));
                }
                Ok(_) => {}
                Err(_) => {
                    return Err(e(format!(
                        "this file's schema marker `{}` is not a number; nothing was changed",
                        v.chars().take(40).collect::<String>()
                    )));
                }
            }
        }
        c.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS advisories (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               leader_key TEXT NOT NULL, episode_key TEXT NOT NULL, signature TEXT NOT NULL,
               item INTEGER NOT NULL, model TEXT NOT NULL, outcome TEXT NOT NULL,
               answer TEXT, citations TEXT NOT NULL, faults TEXT NOT NULL,
               wall_ms INTEGER NOT NULL, prompt_tokens INTEGER NOT NULL,
               completion_tokens INTEGER NOT NULL, at_ms INTEGER NOT NULL);
             CREATE UNIQUE INDEX IF NOT EXISTS one_decision
               ON advisories(leader_key, signature) WHERE outcome != 'unavailable';",
        )
        .map_err(e)?;
        if found.is_none() {
            c.execute(
                "INSERT OR REPLACE INTO meta(key,value) VALUES('schema',?1)",
                [SCHEMA.to_string()],
            )
            .map_err(e)?;
        }
        Ok(Self {
            conn: Mutex::new(c),
        })
    }

    fn conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn.lock().map_err(|_| e("lock poisoned"))
    }

    /// Stores one advisory. A second decision for the same episode and cause is refused.
    ///
    /// # Errors
    /// A sentence on a duplicate decision or a database error.
    pub fn insert(&self, a: &Advisory) -> Result<(), String> {
        let cites = serde_json::to_string(&a.citations).map_err(e)?;
        let faults = serde_json::to_string(&a.faults).map_err(e)?;
        self.conn()?
            .execute(
                "INSERT INTO advisories(leader_key,episode_key,signature,item,model,outcome,answer,citations,faults,wall_ms,prompt_tokens,completion_tokens,at_ms)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                params![
                    a.leader_key,
                    a.episode_key,
                    a.signature,
                    a.item,
                    a.model,
                    a.outcome,
                    a.answer,
                    cites,
                    faults,
                    a.wall_ms,
                    i64::try_from(a.prompt_tokens).unwrap_or(i64::MAX),
                    i64::try_from(a.completion_tokens).unwrap_or(i64::MAX),
                    a.at_ms
                ],
            )
            .map_err(e)?;
        Ok(())
    }

    const COLS: &'static str = "id,leader_key,episode_key,signature,item,model,outcome,answer,citations,faults,wall_ms,prompt_tokens,completion_tokens,at_ms";

    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Advisory> {
        let cites: String = r.get(8)?;
        let faults: String = r.get(9)?;
        Ok(Advisory {
            id: r.get(0)?,
            leader_key: r.get(1)?,
            episode_key: r.get(2)?,
            signature: r.get(3)?,
            item: r.get(4)?,
            model: r.get(5)?,
            outcome: r.get(6)?,
            answer: r.get(7)?,
            citations: serde_json::from_str(&cites).unwrap_or_default(),
            faults: serde_json::from_str(&faults).unwrap_or_default(),
            wall_ms: r.get(10)?,
            prompt_tokens: u64::try_from(r.get::<_, i64>(11)?).unwrap_or(0),
            completion_tokens: u64::try_from(r.get::<_, i64>(12)?).unwrap_or(0),
            at_ms: r.get(13)?,
        })
    }

    /// The decision (never an `unavailable`) kept for this episode and cause.
    ///
    /// # Errors
    /// A database error.
    pub fn find(&self, leader_key: &str, signature: &str) -> Result<Option<Advisory>, String> {
        self.conn()?
            .query_row(
                &format!("SELECT {} FROM advisories WHERE leader_key=?1 AND signature=?2 AND outcome != 'unavailable'", Self::COLS),
                params![leader_key, signature],
                Self::row,
            )
            .optional()
            .map_err(e)
    }

    /// The newest advisory of any outcome for this fan-out.
    ///
    /// # Errors
    /// A database error.
    pub fn latest_for_leader(&self, leader_key: &str) -> Result<Option<Advisory>, String> {
        self.conn()?
            .query_row(
                &format!("SELECT {} FROM advisories WHERE leader_key=?1 ORDER BY at_ms DESC, id DESC LIMIT 1", Self::COLS),
                [leader_key],
                Self::row,
            )
            .optional()
            .map_err(e)
    }

    /// The newest `limit` advisories, newest first.
    ///
    /// # Errors
    /// A database error.
    pub fn recent(&self, limit: usize) -> Result<Vec<Advisory>, String> {
        let c = self.conn()?;
        let mut st = c
            .prepare(&format!(
                "SELECT {} FROM advisories ORDER BY at_ms DESC, id DESC LIMIT ?1",
                Self::COLS
            ))
            .map_err(e)?;
        let rows = st
            .query_map([i64::try_from(limit).unwrap_or(i64::MAX)], Self::row)
            .map_err(e)?;
        rows.map(|r| r.map_err(e)).collect()
    }

    /// How many advisories were made at or after `since_ms`.
    ///
    /// # Errors
    /// A database error.
    pub fn count_since(&self, since_ms: i64) -> Result<u64, String> {
        let n: i64 = self
            .conn()?
            .query_row(
                "SELECT COUNT(*) FROM advisories WHERE at_ms >= ?1",
                [since_ms],
                |r| r.get(0),
            )
            .map_err(e)?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// How many `unavailable` rows this episode and cause have, and when the last was made.
    ///
    /// # Errors
    /// A database error.
    pub fn unavailable_attempts(
        &self,
        leader_key: &str,
        signature: &str,
    ) -> Result<(u32, Option<i64>), String> {
        let (n, last): (i64, Option<i64>) = self
            .conn()?
            .query_row(
                "SELECT COUNT(*), MAX(at_ms) FROM advisories WHERE leader_key=?1 AND signature=?2 AND outcome='unavailable'",
                params![leader_key, signature],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(e)?;
        Ok((u32::try_from(n).unwrap_or(u32::MAX), last))
    }
}
