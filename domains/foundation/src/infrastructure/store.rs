//! The store: one SQLite file, one schema, plain reads and writes. Evidence has an append and
//! readers and nothing else; triggers make the database refuse a change or removal too.

use endora_kernel::{RepositoryError, Reversibility, Tier};
use endora_persistence::{Db, backend, corrupt};
use rusqlite::{Connection, OptionalExtension, Row, params, types::ValueRef};
use sha2::{Digest, Sha256};

use super::chain;
use super::holders::{Held, Holders};
use super::legacy_evidence;
use crate::domain::pairing::{self, Label, Nonce, OfferId, PairingState, PeerId, PublicKey, Role};
use crate::domain::responsibility::{
    ClosureState, EffectClass, Node, Params, Reason, RecordKind, Responsibility, ResponsibilityId,
    SloTarget,
};
use crate::domain::{
    AcceptancePolicy, ActorKind, Check, Citation, Criterion, Diagnosis, DiagnosisOutcome, Evidence,
    Goal, GoalId, ItemId, ItemState, Kind, Notice, NoticeState, Plan, PolicyRow, Repair, Routine,
    RoutineId, WorkItem, hold::may_move, notice_key,
};

// The responsibility runtime's tick transaction and answer write-back (Slice 7b.3): no table.
mod responsibility_tick;
pub use responsibility_tick::{AnswerWrite, TickRows};

// Owner grants and peer log replication (Slice 8d): the outbox rows, cursors and the receiver's
// one-transaction apply.
mod peer_log;
pub use peer_log::{
    AppliedFrame, CatchUpMarks, GrantIssue, IssuedGrant, PeerLogCursor, PeerLogRow,
};

// The fenced effect's previews and single-use authorizations (Slice 7c): two tables, step 16.
mod fenced;
pub use fenced::{FencedAuthorization, FencedPreview, FencedStoreError, FencedTx};

// Tiered escalation's guards, authorizations, calls, outcomes and handoffs (Slice 7d): five
// tables, step 17.
mod tiered;
pub use tiered::{
    NewTierCall, NewTierGuard, NewTierOutcome, OpenTierJob, StoredGuard, TierAuthorization,
    TierOutcomeRow, TieredTx,
};

type Res<T> = Result<T, RepositoryError>;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS goals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, why TEXT NOT NULL,
  tier INTEGER NOT NULL, spend_cap_cents INTEGER NOT NULL, created_ms INTEGER NOT NULL,
  acceptance TEXT NOT NULL DEFAULT 'owner' CHECK (acceptance IN ('owner','auto-observe'))) STRICT;
CREATE TABLE IF NOT EXISTS goal_scope (
  goal_id INTEGER NOT NULL REFERENCES goals(id), call TEXT NOT NULL, PRIMARY KEY (goal_id, call)) STRICT;
CREATE TABLE IF NOT EXISTS routines (
  id INTEGER PRIMARY KEY AUTOINCREMENT, goal_id INTEGER NOT NULL REFERENCES goals(id),
  title TEXT NOT NULL, every_ms INTEGER NOT NULL, next_due_ms INTEGER NOT NULL,
  auto_accept INTEGER NOT NULL, max_failures INTEGER NOT NULL DEFAULT 5,
  consecutive_failures INTEGER NOT NULL DEFAULT 0, paused INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE IF NOT EXISTS items (
  id INTEGER PRIMARY KEY AUTOINCREMENT, goal_id INTEGER NOT NULL REFERENCES goals(id),
  routine_id INTEGER REFERENCES routines(id), title TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('open','running','done','blocked','failed')),
  attempts INTEGER NOT NULL DEFAULT 0, due_ms INTEGER, missed INTEGER NOT NULL DEFAULT 0,
  reason TEXT, accepted_by TEXT, accepted_ms INTEGER, created_ms INTEGER NOT NULL, subject TEXT) STRICT;
CREATE TABLE IF NOT EXISTS firings (
  routine_id INTEGER NOT NULL REFERENCES routines(id), due_ms INTEGER NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('fired','skipped_open','missed_down')),
  item_id INTEGER REFERENCES items(id), missed_count INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (routine_id, due_ms)) STRICT;
CREATE TABLE IF NOT EXISTS criteria (
  owner_kind TEXT NOT NULL CHECK (owner_kind IN ('goal','item')), owner_id INTEGER NOT NULL,
  idx INTEGER NOT NULL, text TEXT NOT NULL, check_call TEXT, check_input TEXT, check_expect TEXT, check_field TEXT,
  met_by TEXT, met_evidence_id INTEGER, PRIMARY KEY (owner_kind, owner_id, idx)) STRICT;
-- How each item's criteria were met. The definitions are the goal's (or the item's own rows).
CREATE TABLE IF NOT EXISTS item_met (
  item_id INTEGER NOT NULL REFERENCES items(id), idx INTEGER NOT NULL, met_by TEXT NOT NULL,
  met_evidence_id INTEGER, PRIMARY KEY (item_id, idx)) STRICT;
CREATE TABLE IF NOT EXISTS policy (
  actor TEXT NOT NULL, call TEXT NOT NULL, band TEXT NOT NULL, tier INTEGER NOT NULL,
  max_uses_per_item INTEGER, PRIMARY KEY (actor, call)) STRICT;
CREATE TABLE IF NOT EXISTS control (key TEXT PRIMARY KEY, value INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT, item_id INTEGER REFERENCES items(id), call TEXT NOT NULL,
  actor TEXT NOT NULL, band TEXT NOT NULL, decision TEXT NOT NULL CHECK (decision IN ('allow','deny')),
  kind TEXT NOT NULL, intent_id INTEGER, inputs_hash TEXT NOT NULL, output TEXT NOT NULL,
  at_ms INTEGER NOT NULL, cost_cents INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TRIGGER IF NOT EXISTS evidence_no_change BEFORE UPDATE ON evidence
  BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_removal BEFORE DELETE ON evidence
  BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_replace BEFORE INSERT ON evidence
  WHEN EXISTS (SELECT 1 FROM evidence WHERE id = NEW.id)
  BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER IF NOT EXISTS firings_no_change BEFORE UPDATE ON firings
  BEGIN SELECT RAISE(ABORT, 'firings are append-only'); END;
CREATE TRIGGER IF NOT EXISTS firings_no_removal BEFORE DELETE ON firings
  BEGIN SELECT RAISE(ABORT, 'firings are append-only'); END;
CREATE TRIGGER IF NOT EXISTS firings_no_replace BEFORE INSERT ON firings
  WHEN EXISTS (SELECT 1 FROM firings WHERE routine_id = NEW.routine_id AND due_ms = NEW.due_ms)
  BEGIN SELECT RAISE(ABORT, 'firings are append-only'); END;
";

/// One step of the schema's history. Every step is safe on a file that already has what it adds
/// (files made before versions existed are at version 0 with an unknown shape).
type Migration = fn(&Connection) -> Res<()>;

/// The ordered history: step `n` takes a file from version `n-1` to `n`.
const MIGRATIONS: [Migration; 17] = [
    migrate_to_slice4_shape,
    migrate_slice5a_watch_columns,
    migrate_actor_kind,
    migrate_owner_credential,
    migrate_evidence_chain,
    migrate_micro_usd,
    migrate_evidence_profile,
    migrate_item_holder,
    migrate_routine_retired,
    migrate_repairs,
    migrate_notices,
    migrate_diagnoses,
    migrate_responsibilities,
    migrate_pairing,
    migrate_peer_log,
    migrate_fenced_effects,
    migrate_tiered_escalation,
];

/// The first schema version that has the hash chain (see [`refuse_laundering`]).
const CHAIN_VERSION: i64 = 5;

fn column_missing(c: &Connection, table: &str, column: &str) -> Res<bool> {
    let n: i64 = c
        .query_row(
            &format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name='{column}'"),
            [],
            |r| r.get(0),
        )
        .map_err(backend)?;
    Ok(n == 0)
}

fn add_column(c: &Connection, table: &str, column: &str, ddl: &str) -> Res<()> {
    if column_missing(c, table, column)? {
        c.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}"))
            .map_err(backend)?;
    }
    Ok(())
}

/// Version 1: the tables, and the columns slices 3 and 4 added one by one.
fn migrate_to_slice4_shape(c: &Connection) -> Res<()> {
    c.execute_batch(SCHEMA).map_err(backend)?;
    // Old rows cost nothing; checks written before slice 3 have no field, so they read back as
    // no check (the owner confirms those criteria); goals before slice 4 keep owner acceptance.
    add_column(c, "evidence", "cost_cents", "INTEGER NOT NULL DEFAULT 0")?;
    add_column(c, "items", "subject", "TEXT")?;
    add_column(c, "criteria", "check_field", "TEXT")?;
    add_column(
        c,
        "goals",
        "acceptance",
        "TEXT NOT NULL DEFAULT 'owner' CHECK (acceptance IN ('owner','auto-observe'))",
    )?;
    // The policy is fixed when the owner creates the goal: the database refuses a change.
    c.execute_batch("CREATE TRIGGER IF NOT EXISTS goals_acceptance_fixed BEFORE UPDATE OF acceptance ON goals BEGIN SELECT RAISE(ABORT, 'acceptance policy is fixed at creation'); END;")
        .map_err(backend)
}

/// Version 2: a routine's failure cap and pause, and the count a summary firing stands for.
fn migrate_slice5a_watch_columns(c: &Connection) -> Res<()> {
    add_column(c, "routines", "max_failures", "INTEGER NOT NULL DEFAULT 5")?;
    add_column(
        c,
        "routines",
        "consecutive_failures",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    add_column(c, "routines", "paused", "INTEGER NOT NULL DEFAULT 0")?;
    add_column(c, "firings", "missed_count", "INTEGER NOT NULL DEFAULT 1")
}

/// Version 3: every evidence row records the actor KIND next to the name. Older rows get the
/// kind their name implies (see `legacy_evidence`).
fn migrate_actor_kind(c: &Connection) -> Res<()> {
    add_column(
        c,
        "evidence",
        "actor_kind",
        "TEXT NOT NULL DEFAULT 'capability'",
    )?;
    legacy_evidence::backfill_actor_kind(c)
}

/// Version 4: the owner credential (a salted hash, never the token), one row, never changed.
fn migrate_owner_credential(c: &Connection) -> Res<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS owner_credential (
           id INTEGER PRIMARY KEY CHECK (id = 1), salt TEXT NOT NULL, hash TEXT NOT NULL,
           created_ms INTEGER NOT NULL) STRICT;
         CREATE TRIGGER IF NOT EXISTS owner_credential_no_change BEFORE UPDATE ON owner_credential
           BEGIN SELECT RAISE(ABORT, 'the owner credential is fixed'); END;
         CREATE TRIGGER IF NOT EXISTS owner_credential_no_removal BEFORE DELETE ON owner_credential
           BEGIN SELECT RAISE(ABORT, 'the owner credential is fixed'); END;",
    )
    .map_err(backend)
}

/// Version 5: the evidence hash chain (tamper EVIDENCE: see `chain`). Rows that exist are
/// chained in id order at the upgrade.
fn migrate_evidence_chain(c: &Connection) -> Res<()> {
    add_column(c, "evidence", "prev_hash", "TEXT NOT NULL DEFAULT ''")?;
    add_column(c, "evidence", "hash", "TEXT NOT NULL DEFAULT ''")?;
    legacy_evidence::backfill_chain(c)
}

/// Largest amount of cents that can be multiplied by 10,000 and still fit an `i64`.
const MOST_CENTS: i64 = i64::MAX / 10_000;

/// Version 6: costs and caps are MICRO-USD (1 USD = 1,000,000), not cents. Goal caps and the
/// overall cap are multiplied by 10,000 in place (saturating at `i64::MAX`, an unlimited cap
/// either way) and their columns renamed. Evidence is append-only and hashed, so its rows are NOT
/// rewritten: a new nullable `cost_micros` column marks rows written in the new unit; a row
/// without it keeps its `cost_cents` (and its old hash) and is read as cents times 10,000.
fn migrate_micro_usd(c: &Connection) -> Res<()> {
    add_column(c, "evidence", "cost_micros", "INTEGER")?;
    if !column_missing(c, "goals", "spend_cap_cents")? {
        c.execute_batch(&format!(
            "UPDATE goals SET spend_cap_cents = CASE WHEN spend_cap_cents > {MOST_CENTS} THEN {max} ELSE spend_cap_cents * 10000 END;
             ALTER TABLE goals RENAME COLUMN spend_cap_cents TO spend_cap_micros;",
            max = i64::MAX
        ))
        .map_err(backend)?;
    }
    c.execute_batch(&format!(
        "UPDATE control SET key = 'overall_cap_micros', value = CASE WHEN value > {MOST_CENTS} THEN {max} ELSE value * 10000 END WHERE key = 'overall_cap_cents'",
        max = i64::MAX
    ))
    .map_err(backend)
}

/// Version 7: the confinement profile a call ran under, a structured evidence column (NULL for
/// older rows; hashed for rows written with the micro-USD unit).
fn migrate_evidence_profile(c: &Connection) -> Res<()> {
    add_column(c, "evidence", "profile", "TEXT")
}

/// Version 8: which process runs a started item (the name of its holder file, see `holders`).
/// NULL for every older item and for an item not running: recovery then behaves as it always did.
/// Not part of the evidence chain (items are not).
fn migrate_item_holder(c: &Connection) -> Res<()> {
    add_column(c, "items", "holder", "TEXT")
}

/// Version 9: a routine the owner has retired for good (`retired`, 0 for every older routine, so
/// they all behave as before). Additive: nothing is rewritten, and not part of the evidence chain
/// (the owner's retire is itself recorded there).
fn migrate_routine_retired(c: &Connection) -> Res<()> {
    add_column(c, "routines", "retired", "INTEGER NOT NULL DEFAULT 0")
}

/// Version 10: a goal's repair, the one reversible call a failed watch may make (see
/// `domain::repair`). A new table and nothing else: no old row changes. An older build refuses a
/// file at this version, so a rollback restores the backup taken before the upgrade.
fn migrate_repairs(c: &Connection) -> Res<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS repairs (
           goal_id INTEGER PRIMARY KEY REFERENCES goals(id), call TEXT NOT NULL,
           input TEXT NOT NULL, created_ms INTEGER NOT NULL) STRICT;",
    )
    .map_err(backend)
}

/// Version 11: the owner-notice outbox and each watch's failing run (ADR 0152). Two new tables and
/// nothing else: no existing table or row is touched. Not part of the evidence chain (a notice is
/// a message about state, not a decision), and a notice never holds a probe's text.
fn migrate_notices(c: &Connection) -> Res<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS watch_state (
           routine_id INTEGER PRIMARY KEY REFERENCES routines(id),
           failing_since_ms INTEGER NOT NULL, announced INTEGER NOT NULL DEFAULT 0) STRICT;
         CREATE TABLE IF NOT EXISTS notices (
           id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE,
           routine_id INTEGER NOT NULL REFERENCES routines(id), routine_title TEXT NOT NULL,
           state TEXT NOT NULL CHECK (state IN ('failing','recovered')), at_ms INTEGER NOT NULL,
           delivered_ms INTEGER, attempts INTEGER NOT NULL DEFAULT 0, acked_ms INTEGER) STRICT;",
    )
    .map_err(backend)
}

/// Version 12: a failed watch item's advisory diagnosis (ADR 0153). One new table and nothing
/// else: no existing table or row is touched. Not on the evidence chain and not in the restore
/// dump of decided state (`DUMPED`): a diagnosis is advice a model proposed and code checked, never
/// something the foundation decides from. An older build refuses a file at this version, so a
/// rollback restores the backup taken before the upgrade.
fn migrate_diagnoses(c: &Connection) -> Res<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS diagnoses (
           item_id INTEGER PRIMARY KEY REFERENCES items(id),
           outcome TEXT NOT NULL CHECK (outcome IN ('verified','not_found','refused','unavailable')),
           answer TEXT, citations TEXT NOT NULL, faults TEXT NOT NULL, at_ms INTEGER NOT NULL) STRICT;",
    )
    .map_err(backend)
}

/// Version 13: responsibilities and their append-only occurrence log (ADR 0158). Two new tables,
/// eight triggers and one index, and nothing else: no existing table or row is touched. The
/// tables exist whatever the config says and stay empty until an owner adds a responsibility.
/// Not on the evidence hash chain (the log is append-only by trigger, not hash-chained). An
/// older build refuses a file at this version, so a rollback restores the backup taken before
/// the upgrade. A later step that adds a column to `responsibilities` must recreate the
/// one-shot trigger `responsibilities_revoke_once` in that same step (it names every column).
fn migrate_responsibilities(c: &Connection) -> Res<()> {
    c.execute_batch(RESPONSIBILITY_SCHEMA).map_err(backend)
}

/// The step 13 DDL: a byte copy of the certified research artifact (its SHA-256 is pinned by
/// `tests/responsibility_schema.rs`).
const RESPONSIBILITY_SCHEMA: &str = include_str!("responsibility_schema.sql");

/// Version 14: peer pairing (ADR 0159). Four new tables, their indexes and triggers, and nothing else:
/// no existing table or row is touched. The tables exist whatever the config says and stay empty until
/// an owner pairs a machine. No private key, one-time code or token is ever stored here. Not on the
/// evidence hash chain (owner decisions about pairings are: each writes one evidence row in the same
/// transaction). An older build refuses a file at this version, so a rollback restores the backup
/// taken before the upgrade. The one-shot triggers name every column: a later step that adds a
/// column to one of these tables must recreate that table's triggers in the same step.
fn migrate_pairing(c: &Connection) -> Res<()> {
    c.execute_batch(PAIRING_SCHEMA).map_err(backend)
}

/// The step 14 DDL: a byte copy of the certified research artifact (its SHA-256 is pinned by
/// `tests/pairing_schema.rs`).
const PAIRING_SCHEMA: &str = include_str!("pairing_schema.sql");

/// Version 15: peer log replication (ADR 0159, Slice 8d). One new table, `peer_log_cursors`, and
/// its six triggers, and nothing else: no table, column, index, trigger or row of steps 1 to 14 is
/// touched. A cursor holds counters only. SQLite accepts the DDL on a file without the step-14
/// tables (a `REFERENCES` clause is not checked at `CREATE` time), so this step refuses such a
/// file first (CF13): step 15 runs only after step 14.
fn migrate_peer_log(c: &Connection) -> Res<()> {
    for table in ["pairings", "node_slots", "revoked_peer_keys"] {
        let n: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |r| r.get(0),
            )
            .map_err(backend)?;
        if n == 0 {
            return Err(backend(format!(
                "schema step 15 needs the step 14 table `{table}`, which this file lacks: refusing to migrate; nothing was changed"
            )));
        }
    }
    c.execute_batch(PEER_LOG_SCHEMA).map_err(backend)
}

/// The step 15 DDL: a byte copy of the certified research artifact (its SHA-256 is pinned by
/// `tests/peer_log_schema.rs`).
const PEER_LOG_SCHEMA: &str = include_str!("peer_log_schema.sql");

/// Version 16 (Slice 7c, work #316): the fenced effect's two STRICT tables
/// (`fenced_previews`, `fenced_authorizations`), fifteen triggers and one index. Additive only;
/// it needs step 13 and nothing else, and it is the unified step 16 after #313's step 14 and
/// #321's step 15 (work #306). Restore is a page copy (a snapshot or an idle file
/// copy), never a row replay, so no trigger fires on restore and no restore order exists.
fn migrate_fenced_effects(c: &Connection) -> Res<()> {
    c.execute_batch(FENCED_SCHEMA).map_err(backend)
}

/// The step 16 DDL: a byte copy of the certified `schema15.sql` of work #300 (its SHA-256 is
/// pinned by `tests/fenced_schema.rs`).
const FENCED_SCHEMA: &str = include_str!("fenced_schema.sql");

/// Version 17 (Slice 7d, work #317 on the certified #304): tiered escalation's five STRICT tables
/// (`tier_guards`, `tier_authorizations`, `tier_calls`, `tier_outcomes`, `tier_fenced_jobs`),
/// twenty-eight triggers and three indexes. Additive only; it needs step 13 and nothing from
/// steps 14 to 16. It is the unified step 17, after the fenced step 16 (work #306 CF10).
/// Restore is a page copy (a snapshot or an idle file copy), never a row replay, so no trigger
/// fires on restore and no restore order exists.
fn migrate_tiered_escalation(c: &Connection) -> Res<()> {
    c.execute_batch(TIERED_SCHEMA).map_err(backend)
}

/// The step 17 DDL: a byte copy of the certified `schema16.sql` of work #304 (its SHA-256 is
/// pinned by `tests/tiered_schema.rs`).
const TIERED_SCHEMA: &str = include_str!("tiered_schema.sql");

/// The schema version this build writes.
pub const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;

/// Brings the file to [`SCHEMA_VERSION`] in one transaction, or refuses to open a newer one.
fn migrate(c: &Connection) -> Res<()> {
    let found: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(backend)?;
    if found > SCHEMA_VERSION {
        return Err(backend(format!(
            "this database is schema version {found}, newer than this program understands ({SCHEMA_VERSION}): use a newer endora-foundation; nothing was changed"
        )));
    }
    if found == SCHEMA_VERSION {
        return Ok(());
    }
    c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
    let done = refuse_laundering(c, found)
        .and_then(|()| {
            MIGRATIONS
                .iter()
                .skip(usize::try_from(found).unwrap_or(0))
                .try_for_each(|step| step(c))
        })
        .and_then(|()| {
            c.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))
                .map_err(backend)
        });
    match done {
        Ok(()) => c.execute_batch("COMMIT").map_err(backend),
        Err(e) => {
            let _ = c.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Migrations are part of the TRUSTED SETUP context: whoever can run them can also edit the
/// file. They still must not turn a lowered `user_version` into a re-signing of history: when
/// any evidence row already carries a hash (so the chain exists) but the version says it should
/// not, the file is refused and left untouched. (The chain is supplemental tamper detection, not
/// proof of whole-database integrity: see `chain`.)
fn refuse_laundering(c: &Connection, found: i64) -> Res<()> {
    if found >= CHAIN_VERSION || column_missing(c, "evidence", "hash")? {
        return Ok(());
    }
    let hashed: i64 = c
        .query_row("SELECT COUNT(*) FROM evidence WHERE hash <> ''", [], |r| {
            r.get(0)
        })
        .map_err(backend)?;
    if hashed > 0 {
        return Err(backend(format!(
            "{hashed} evidence rows already carry hashes, but the file says schema version {found}, before the hash chain existed: refusing to re-sign history; nothing was changed"
        )));
    }
    Ok(())
}

/// The tables, in the order the canonical dump reads them.
const DUMPED: [&str; 25] = [
    "goals",
    "goal_scope",
    "routines",
    "items",
    "firings",
    "criteria",
    "item_met",
    "policy",
    "repairs",
    "control",
    "evidence",
    "responsibilities",
    "responsibility_log",
    "pairings",
    "pairing_grants",
    "revoked_peer_keys",
    "node_slots",
    "peer_log_cursors",
    "fenced_previews",
    "fenced_authorizations",
    "tier_guards",
    "tier_authorizations",
    "tier_calls",
    "tier_outcomes",
    "tier_fenced_jobs",
];

/// One criterion of an item as stored, with how it was met.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemCriterion {
    /// The criterion.
    pub criterion: Criterion,
    /// `check` or `owner`, once met.
    pub met_by: Option<String>,
    /// The evidence record that met it, for a check.
    pub met_evidence_id: Option<i64>,
}

/// A responsibility as stored (ADR 0158): the validated record, when it was added and, once,
/// when it was revoked. The record's `revoked` flag is always `false` here: a responsibility is
/// added active and revoked later, through `revoked_ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredResponsibility {
    /// The record (times in whole seconds, as the contract has them).
    pub record: Responsibility,
    /// When it was added (milliseconds).
    pub created_ms: i64,
    /// When it was revoked (milliseconds), if it was.
    pub revoked_ms: Option<i64>,
}

/// One row of the append-only `responsibility_log`, read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// Its position in the one log.
    pub seq: i64,
    /// The node that wrote it.
    pub node: Node,
    /// The responsibility it is about (`None` for a node-level row).
    pub responsibility: Option<String>,
    /// `id@seconds` of its occurrence (`None` for a node-level row).
    pub occurrence_id: Option<String>,
    /// The occurrence's slot in milliseconds (`None` for a node-level row).
    pub scheduled_ms: Option<i64>,
    /// What it records.
    pub kind: RecordKind,
    /// The closure state of an `occurrence_closed` row.
    pub state: Option<ClosureState>,
    /// Its reason word, where its kind has one.
    pub reason: Option<Reason>,
    /// The effect's dedupe key.
    pub dedupe_key: Option<String>,
    /// The fence token.
    pub fence_token: Option<i64>,
    /// The other fields, as a compact JSON object with sorted keys.
    pub detail: String,
    /// When it was written (Core's clock, milliseconds).
    pub at_ms: i64,
}

/// A row to append to `responsibility_log`: a [`LogEntry`] without its position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLogRow {
    /// The node that writes it.
    pub node: Node,
    /// The responsibility it is about (`None` for a node-level row).
    pub responsibility: Option<String>,
    /// `id@seconds` of its occurrence.
    pub occurrence_id: Option<String>,
    /// The occurrence's slot in milliseconds.
    pub scheduled_ms: Option<i64>,
    /// What it records.
    pub kind: RecordKind,
    /// The closure state of an `occurrence_closed` row.
    pub state: Option<ClosureState>,
    /// Its reason word.
    pub reason: Option<Reason>,
    /// The effect's dedupe key.
    pub dedupe_key: Option<String>,
    /// The fence token.
    pub fence_token: Option<i64>,
    /// The other fields, as a compact JSON object.
    pub detail: String,
    /// When it is written (milliseconds).
    pub at_ms: i64,
}

/// The one SQLite file.
pub struct Store {
    db: Db,
    /// Who runs a started item (see `holders`); `None` for a private in-memory file.
    holders: Option<Holders>,
}

fn tier_to(t: Tier) -> i64 {
    t as i64
}
fn tier_from(n: i64) -> Res<Tier> {
    [
        Tier::Public,
        Tier::Internal,
        Tier::Confidential,
        Tier::Restricted,
    ]
    .into_iter()
    .find(|t| *t as i64 == n)
    .ok_or_else(|| corrupt(format!("tier {n}")))
}
fn band_from(s: &str) -> Res<Reversibility> {
    Reversibility::from_name(s).ok_or_else(|| corrupt(format!("band {s}")))
}
fn u32_of(n: i64) -> u32 {
    u32::try_from(n).unwrap_or(0)
}

impl Store {
    /// Opens (creating if needed) the file at `path` and makes the schema.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn open(path: &str) -> Res<Self> {
        Holders::refuse_uri(path)?;
        let db = Db::open(path)?;
        let store = Self {
            db,
            holders: Holders::for_db(path)?,
        };
        let c = store.db.lock()?;
        migrate(&c)?;
        drop(c);
        Ok(store)
    }

    /// The shared handle (for backups and tests).
    #[must_use]
    pub const fn db(&self) -> &Db {
        &self.db
    }

    // ---- goals ------------------------------------------------------------------------------

    /// Stores a goal with its criteria and scope.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn insert_goal(&self, g: &Goal, now: i64) -> Res<GoalId> {
        let c = self.db.lock()?;
        c.execute("INSERT INTO goals (title, why, tier, spend_cap_micros, created_ms, acceptance) VALUES (?1,?2,?3,?4,?5,?6)",
            params![g.title, g.why, tier_to(g.tier), i64::try_from(g.spend_cap_micros).unwrap_or(i64::MAX), now, g.acceptance.name()]).map_err(backend)?;
        let id = c.last_insert_rowid();
        for call in &g.scope {
            c.execute(
                "INSERT OR IGNORE INTO goal_scope (goal_id, call) VALUES (?1,?2)",
                params![id, call],
            )
            .map_err(backend)?;
        }
        put_criteria(&c, "goal", id, &g.criteria)?;
        Ok(GoalId(id))
    }

    /// A goal by id.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`] or `Corrupt` when it is missing.
    pub fn goal(&self, id: GoalId) -> Res<Goal> {
        let c = self.db.lock()?;
        read_goal(&c, id.0)
    }

    /// Every goal, oldest first.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn goals(&self) -> Res<Vec<Goal>> {
        let c = self.db.lock()?;
        let ids: Vec<i64> = col(&c, "SELECT id FROM goals ORDER BY id", [], |r| r.get(0))?;
        ids.into_iter().map(|i| read_goal(&c, i)).collect()
    }

    // ---- routines and firings ---------------------------------------------------------------

    /// Stores a routine.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn insert_routine(
        &self,
        goal: GoalId,
        title: &str,
        every_ms: i64,
        first_due_ms: i64,
        auto_accept: bool,
        max_failures: u32,
    ) -> Res<RoutineId> {
        let c = self.db.lock()?;
        c.execute("INSERT INTO routines (goal_id, title, every_ms, next_due_ms, auto_accept, max_failures) VALUES (?1,?2,?3,?4,?5,?6)",
            params![goal.0, title, every_ms, first_due_ms, i64::from(auto_accept), i64::from(max_failures)]).map_err(backend)?;
        Ok(RoutineId(c.last_insert_rowid()))
    }

    /// A routine by id.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`]; `Corrupt` when a stored flag is neither 0 nor 1.
    pub fn routine(&self, id: RoutineId) -> Res<Routine> {
        let c = self.db.lock()?;
        c.query_row("SELECT id, goal_id, title, every_ms, next_due_ms, auto_accept, max_failures, consecutive_failures, paused, retired FROM routines WHERE id=?1", [id.0], routine_row)
            .map_err(backend)?
    }

    /// Every routine.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`]; `Corrupt` when a stored flag is neither 0 nor 1.
    pub fn routines(&self) -> Res<Vec<Routine>> {
        let c = self.db.lock()?;
        col(
            &c,
            "SELECT id, goal_id, title, every_ms, next_due_ms, auto_accept, max_failures, consecutive_failures, paused, retired FROM routines ORDER BY id",
            [],
            routine_row,
        )?
        .into_iter()
        .collect()
    }

    /// Applies a routine's plan in ONE transaction: records every missed slot, creates the one
    /// item (with its own copy of the goal's criteria) unless the previous one is still open,
    /// records that slot, and moves the routine's next due time. A crash leaves all of it or
    /// none. The plan was made from `r` before the transaction: when another process has moved
    /// the routine since (its `next_due_ms` is no longer the one the plan started from), that
    /// process already fired this slot and the plan is stale, so nothing is written and the
    /// outer `None` says so (the caller skips the routine); never a second item for one slot.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn apply_plan(
        &self,
        r: &Routine,
        plan: &Plan,
        now: i64,
    ) -> Res<Option<Option<ItemId>>> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| {
            let due: i64 = c
                .query_row(
                    "SELECT next_due_ms FROM routines WHERE id=?1",
                    [r.id.0],
                    |x| x.get(0),
                )
                .map_err(backend)?;
            if due != r.next_due_ms {
                return Ok(None);
            }
            apply_plan_in(&c, r, plan, now).map(Some)
        })();
        match &done {
            Ok(_) => c.execute_batch("COMMIT").map_err(backend)?,
            Err(_) => {
                let _ = c.execute_batch("ROLLBACK");
            }
        }
        done
    }

    /// Whether the routine's last item is still in flight (open, running or blocked).
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn routine_has_open_item(&self, r: RoutineId) -> Res<bool> {
        let c = self.db.lock()?;
        let n: i64 = c.query_row("SELECT COUNT(*) FROM items WHERE routine_id=?1 AND state IN ('open','running','blocked')", [r.0], |x| x.get(0)).map_err(backend)?;
        Ok(n > 0)
    }

    /// Whether the routine's last item blocks its next slot, for a goal that does not need the
    /// owner: an item not yet started, or cut off inside a call, blocks; one that has finished
    /// its work and merely awaits acceptance does not, EXCEPT an item a repair acted on: it waits
    /// for the owner, and a new slot must not fail and repair again behind the owner's back.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn routine_has_unfinished_item(&self, r: RoutineId) -> Res<bool> {
        let c = self.db.lock()?;
        let n: i64 = c.query_row(
            "SELECT COUNT(*) FROM items WHERE routine_id=?1 AND (state IN ('open','blocked') OR (state='running' AND EXISTS (SELECT 1 FROM evidence e WHERE e.item_id=items.id AND e.kind='intent' AND (e.actor='repair' OR e.id NOT IN (SELECT intent_id FROM evidence WHERE intent_id IS NOT NULL)))))",
            [r.0],
            |x| x.get(0),
        ).map_err(backend)?;
        Ok(n > 0)
    }

    /// Counts one more failed item for a routine and returns the new run of failures.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn add_routine_failure(&self, r: RoutineId) -> Res<u32> {
        let c = self.db.lock()?;
        c.execute(
            "UPDATE routines SET consecutive_failures = consecutive_failures + 1 WHERE id=?1",
            [r.0],
        )
        .map_err(backend)?;
        let n: i64 = c
            .query_row(
                "SELECT consecutive_failures FROM routines WHERE id=?1",
                [r.0],
                |x| x.get(0),
            )
            .map_err(backend)?;
        Ok(u32_of(n))
    }

    /// Clears a routine's run of failures and sets whether it is paused.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn reset_routine(&self, r: RoutineId, paused: bool, due_not_before: i64) -> Res<()> {
        let c = self.db.lock()?;
        c.execute(
            "UPDATE routines SET consecutive_failures=0, paused=?2, next_due_ms=MAX(next_due_ms, ?3) WHERE id=?1",
            params![r.0, i64::from(paused), due_not_before],
        )
        .map_err(backend)?;
        Ok(())
    }

    /// Records one more failed check of a watch at `now_ms` (the `failures`-th in a row): the first
    /// of a run starts it, and a run already said keeps its start. Returns when the run began and
    /// whether it was said.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn note_watch_failure(
        &self,
        r: RoutineId,
        now_ms: i64,
        failures: u32,
    ) -> Res<(i64, bool)> {
        let c = self.db.lock()?;
        let known: Option<(i64, i64)> = c
            .query_row(
                "SELECT failing_since_ms, announced FROM watch_state WHERE routine_id=?1",
                [r.0],
                |x| Ok((x.get(0)?, x.get(1)?)),
            )
            .optional()
            .map_err(backend)?;
        match known {
            Some((since, announced)) if announced != 0 || failures > 1 => {
                Ok((since, announced != 0))
            }
            _ => {
                c.execute(
                    "INSERT INTO watch_state (routine_id, failing_since_ms, announced) VALUES (?1, ?2, 0)
                     ON CONFLICT(routine_id) DO UPDATE SET failing_since_ms=?2, announced=0",
                    params![r.0, now_ms],
                )
                .map_err(backend)?;
                Ok((now_ms, false))
            }
        }
    }

    /// A watch's current failing run, if it has one: when it began and whether it was said.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn watch_run(&self, r: RoutineId) -> Res<Option<(i64, bool)>> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT failing_since_ms, announced FROM watch_state WHERE routine_id=?1",
            [r.0],
            |x| Ok((x.get::<_, i64>(0)?, x.get::<_, i64>(1)? != 0)),
        )
        .optional()
        .map_err(backend)
    }

    /// Every watch with a failing run that has not been said yet: routine, run start.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn unsaid_watch_runs(&self) -> Res<Vec<(RoutineId, i64)>> {
        let c = self.db.lock()?;
        col(
            &c,
            "SELECT routine_id, failing_since_ms FROM watch_state WHERE announced=0 ORDER BY routine_id",
            [],
            |x| Ok(Ok((RoutineId(x.get(0)?), x.get(1)?))),
        )?
        .into_iter()
        .collect()
    }

    /// Marks a watch's failing run as said.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn mark_watch_said(&self, r: RoutineId) -> Res<()> {
        let c = self.db.lock()?;
        c.execute(
            "UPDATE watch_state SET announced=1 WHERE routine_id=?1",
            [r.0],
        )
        .map_err(backend)?;
        Ok(())
    }

    /// Ends a watch's failing run (it passed, or it was never said).
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn end_watch_run(&self, r: RoutineId) -> Res<()> {
        let c = self.db.lock()?;
        c.execute("DELETE FROM watch_state WHERE routine_id=?1", [r.0])
            .map_err(backend)?;
        Ok(())
    }

    /// Puts a notice in the outbox. The key makes it idempotent: asking again for the same
    /// routine, state and run changes nothing and returns `None`; a new notice returns its id.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn raise_notice(
        &self,
        r: RoutineId,
        state: NoticeState,
        since_ms: i64,
        at_ms: i64,
    ) -> Res<Option<i64>> {
        let c = self.db.lock()?;
        let key = notice_key(r, state, since_ms);
        let made = c
            .execute(
                "INSERT OR IGNORE INTO notices (key, routine_id, routine_title, state, at_ms)
                 SELECT ?1, id, title, ?3, ?4 FROM routines WHERE id=?2",
                params![key, r.0, state.name(), at_ms],
            )
            .map_err(backend)?;
        Ok((made == 1).then(|| c.last_insert_rowid()))
    }

    /// The failed watch items (newest first, at most `limit`) that have no diagnosis yet.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn undiagnosed_failed_items(&self, limit: usize) -> Res<Vec<ItemId>> {
        let c = self.db.lock()?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = c
            .prepare(
                "SELECT id FROM items WHERE state='failed' AND routine_id IS NOT NULL
                 AND id NOT IN (SELECT item_id FROM diagnoses) ORDER BY id DESC LIMIT ?1",
            )
            .map_err(backend)?;
        let rows = stmt
            .query_map([limit], |r| Ok(ItemId(r.get(0)?)))
            .map_err(backend)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(backend)
    }

    /// Keeps a diagnosis. One per item: a second for the same item changes nothing.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn add_diagnosis(&self, d: &Diagnosis) -> Res<()> {
        let c = self.db.lock()?;
        let cites: Vec<[&str; 2]> = d
            .citations
            .iter()
            .map(|x| [x.doc.as_str(), x.quote.as_str()])
            .collect();
        c.execute(
            "INSERT OR IGNORE INTO diagnoses (item_id, outcome, answer, citations, faults, at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                d.item.0,
                d.outcome.name(),
                d.answer,
                serde_json::to_string(&cites).map_err(backend)?,
                serde_json::to_string(&d.faults).map_err(backend)?,
                d.at_ms
            ],
        )
        .map(|_| ())
        .map_err(backend)
    }

    /// An item's diagnosis, if one was kept.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`]; `Corrupt` for a stored outcome this build does not know.
    pub fn diagnosis(&self, item: ItemId) -> Res<Option<Diagnosis>> {
        Ok(self.diagnoses_where("item_id=?1", [item.0])?.pop())
    }

    /// Every kept diagnosis, oldest item first.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`]; `Corrupt` for a stored outcome this build does not know.
    pub fn diagnoses(&self) -> Res<Vec<Diagnosis>> {
        self.diagnoses_where("1=1", [])
    }

    fn diagnoses_where<P: rusqlite::Params>(&self, cond: &str, p: P) -> Res<Vec<Diagnosis>> {
        let c = self.db.lock()?;
        let mut stmt = c
            .prepare(&format!(
                "SELECT item_id, outcome, answer, citations, faults, at_ms FROM diagnoses WHERE {cond} ORDER BY item_id"
            ))
            .map_err(backend)?;
        let rows = stmt
            .query_map(p, |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })
            .map_err(backend)?;
        let mut out = Vec::new();
        for row in rows {
            let (item, outcome, answer, cites, faults, at_ms) = row.map_err(backend)?;
            let outcome = DiagnosisOutcome::from_name(&outcome)
                .ok_or_else(|| corrupt(format!("unknown diagnosis outcome `{outcome}`")))?;
            let cites: Vec<[String; 2]> = serde_json::from_str(&cites).map_err(corrupt)?;
            out.push(Diagnosis {
                item: ItemId(item),
                outcome,
                answer,
                citations: cites
                    .into_iter()
                    .map(|[doc, quote]| Citation { doc, quote })
                    .collect(),
                faults: serde_json::from_str(&faults).map_err(corrupt)?,
                at_ms,
            });
        }
        Ok(out)
    }

    /// The outbox, oldest first: every notice, or only those the owner has not acknowledged.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`]; `Corrupt` for a stored state this build does not know.
    pub fn notices(&self, include_acknowledged: bool) -> Res<Vec<Notice>> {
        let c = self.db.lock()?;
        let sql = format!(
            "SELECT id, key, routine_id, routine_title, state, at_ms, delivered_ms, attempts, acked_ms FROM notices {} ORDER BY id",
            if include_acknowledged {
                ""
            } else {
                "WHERE acked_ms IS NULL"
            }
        );
        col(&c, &sql, [], notice_row)?.into_iter().collect()
    }

    /// The notices a sink has not taken yet and the owner has not acknowledged, oldest first.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn undelivered_notices(&self) -> Res<Vec<Notice>> {
        let c = self.db.lock()?;
        col(
            &c,
            "SELECT id, key, routine_id, routine_title, state, at_ms, delivered_ms, attempts, acked_ms FROM notices WHERE delivered_ms IS NULL AND acked_ms IS NULL ORDER BY id",
            [],
            notice_row,
        )?
        .into_iter()
        .collect()
    }

    /// Records that a sink took a notice.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn mark_notice_delivered(&self, id: i64, at_ms: i64) -> Res<()> {
        let c = self.db.lock()?;
        c.execute(
            "UPDATE notices SET delivered_ms=?2 WHERE id=?1 AND delivered_ms IS NULL",
            params![id, at_ms],
        )
        .map_err(backend)?;
        Ok(())
    }

    /// Records one failed delivery attempt.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn count_notice_attempt(&self, id: i64) -> Res<()> {
        let c = self.db.lock()?;
        c.execute(
            "UPDATE notices SET attempts = attempts + 1 WHERE id=?1",
            [id],
        )
        .map_err(backend)?;
        Ok(())
    }

    /// The owner's acknowledgement. `false` when there is no such notice or it was already
    /// acknowledged.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn acknowledge_notice(&self, id: i64, at_ms: i64) -> Res<bool> {
        let c = self.db.lock()?;
        let n = c
            .execute(
                "UPDATE notices SET acked_ms=?2 WHERE id=?1 AND acked_ms IS NULL",
                params![id, at_ms],
            )
            .map_err(backend)?;
        Ok(n == 1)
    }

    /// Retires a routine: it never fires again and cannot be resumed.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn retire_routine(&self, r: RoutineId) -> Res<()> {
        let c = self.db.lock()?;
        c.execute("UPDATE routines SET retired=1 WHERE id=?1", [r.0])
            .map_err(backend)?;
        Ok(())
    }

    /// Pauses a routine.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn pause_routine(&self, r: RoutineId) -> Res<()> {
        let c = self.db.lock()?;
        c.execute("UPDATE routines SET paused=1 WHERE id=?1", [r.0])
            .map_err(backend)?;
        Ok(())
    }

    /// Every recorded slot of a routine, oldest first: `(due_ms, outcome)`.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn firings(&self, r: RoutineId) -> Res<Vec<(i64, String)>> {
        let c = self.db.lock()?;
        col(
            &c,
            "SELECT due_ms, outcome FROM firings WHERE routine_id=?1 ORDER BY due_ms",
            [r.0],
            |x| Ok((x.get(0)?, x.get(1)?)),
        )
    }

    // ---- items ------------------------------------------------------------------------------

    /// Creates an item for `goal` with its own copy of the goal's criteria.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn insert_item(
        &self,
        goal: GoalId,
        title: &str,
        subject: Option<&str>,
        own: Option<&[Criterion]>,
        now: i64,
    ) -> Res<ItemId> {
        let c = self.db.lock()?;
        let id = new_item(&c, goal.0, None, title, None, 0, now)?;
        if let Some(s) = subject {
            c.execute("UPDATE items SET subject=?1 WHERE id=?2", params![s, id.0])
                .map_err(backend)?;
        }
        if let Some(list) = own {
            put_criteria(&c, "item", id.0, list)?;
        }
        Ok(id)
    }

    /// An item by id.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`]; `Corrupt` when the stored state is unreadable.
    pub fn item(&self, id: ItemId) -> Res<WorkItem> {
        let c = self.db.lock()?;
        c.query_row(&format!("{ITEM_SELECT} WHERE id=?1"), [id.0], item_row)
            .map_err(backend)?
    }

    /// Every item, oldest first.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`]; `Corrupt` when a stored state is unreadable.
    pub fn items(&self) -> Res<Vec<WorkItem>> {
        let c = self.db.lock()?;
        col(&c, &format!("{ITEM_SELECT} ORDER BY id"), [], item_row)?
            .into_iter()
            .collect()
    }

    /// Items in `state`.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn items_in(&self, state: ItemState) -> Res<Vec<WorkItem>> {
        let c = self.db.lock()?;
        col(
            &c,
            &format!("{ITEM_SELECT} WHERE state=?1 ORDER BY id"),
            [state.name()],
            item_row,
        )?
        .into_iter()
        .collect()
    }

    /// Moves an item to `to` (the transition table decides), recording `reason`. Moving to
    /// `running` counts an attempt. `done` is refused here: only [`Store::accept_item`] reaches it.
    ///
    /// # Errors
    /// `Corrupt` for a move the rules refuse, [`RepositoryError::Backend`].
    pub(crate) fn move_item(&self, id: ItemId, to: ItemState, reason: Option<&str>) -> Res<()> {
        if to == ItemState::Done {
            return Err(corrupt("done is reached only through acceptance"));
        }
        // A running item names this process as its holder; any other state names nobody.
        let holder = match (&self.holders, to) {
            (Some(h), ItemState::Running) => {
                let name = h.own_name()?;
                self.sweep_holders(h);
                Some(name)
            }
            _ => None,
        };
        let c = self.db.lock()?;
        let from = read_state(&c, id.0)?;
        may_move(from, to).map_err(corrupt)?;
        let n = c.execute(
            "UPDATE items SET state=?1, reason=?2, attempts = attempts + ?3, holder=?6 WHERE id=?4 AND state=?5",
            params![to.name(), reason, i64::from(to == ItemState::Running), id.0, from.name(), holder],
        ).map_err(backend)?;
        if n != 1 {
            return Err(corrupt("the item changed under the move"));
        }
        Ok(())
    }

    /// Once per process, removes the free holder files no item names (a killed `serve` leaves
    /// one between ticks). Each file is locked first, so its holder is dead and no item can come
    /// to name it afterwards; a file an item still names is left for the recovery of that item.
    fn sweep_holders(&self, h: &Holders) {
        for (name, guard) in h.stale() {
            let named: i64 = self.db.lock().map_or(1, |c| {
                c.query_row("SELECT COUNT(*) FROM items WHERE holder=?1", [&name], |r| {
                    r.get(0)
                })
                .unwrap_or(1)
            });
            if named == 0 {
                guard.remove();
            }
        }
    }

    /// Takes over a RUNNING item for this process, if no other live process runs it: `true` when
    /// this process now holds it (it was held by a dead process, by none, or already by this
    /// process) and so may recover or re-check it; `false` when a live process holds it or it is
    /// not running. The take-over is one compare-and-set on the recorded holder, so two
    /// recovering processes cannot both win, and the winner is itself the live holder others see.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn adopt(&self, id: ItemId) -> Res<bool> {
        let Some(h) = &self.holders else {
            return Ok(true);
        };
        let was: Option<Option<String>> = self
            .db
            .lock()?
            .query_row(
                "SELECT holder FROM items WHERE id=?1 AND state='running'",
                [id.0],
                |r| r.get(0),
            )
            .optional()
            .map_err(backend)?;
        let Some(was) = was else {
            return Ok(false);
        };
        let guard = match was.as_deref().map(|name| (name, h.probe(name))) {
            Some((_, Held::Alive)) => return Ok(false),
            Some((_, Held::Dead(g))) => g,
            None => None,
        };
        let me = h.own_name()?;
        if was.as_deref() == Some(me.as_str()) {
            return Ok(true);
        }
        let n = self
            .db
            .lock()?
            .execute(
                "UPDATE items SET holder=?1 WHERE id=?2 AND state='running' AND holder IS ?3",
                params![me, id.0, was],
            )
            .map_err(backend)?;
        if n == 1 {
            if let Some(g) = guard {
                g.remove();
            }
        }
        Ok(n == 1)
    }

    /// Closes a running item as done, once an acceptance has been authorised.
    ///
    /// # Errors
    /// `Corrupt` when the item is not running, [`RepositoryError::Backend`].
    pub(crate) fn accept_item(&self, id: ItemId, by: &str, now: i64) -> Res<()> {
        let c = self.db.lock()?;
        let n = c.execute(
            "UPDATE items SET state='done', accepted_by=?1, accepted_ms=?2, holder=NULL WHERE id=?3 AND state='running'",
            params![by, now, id.0],
        ).map_err(backend)?;
        if n != 1 {
            return Err(corrupt("only a running item is accepted"));
        }
        Ok(())
    }

    /// An item's criteria in order, with how each was met.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn criteria(&self, id: ItemId) -> Res<Vec<ItemCriterion>> {
        let c = self.db.lock()?;
        let own = read_criteria(&c, "item", id.0, id.0)?;
        if !own.is_empty() {
            return Ok(own);
        }
        let goal: i64 = c
            .query_row("SELECT goal_id FROM items WHERE id=?1", [id.0], |r| {
                r.get(0)
            })
            .map_err(backend)?;
        read_criteria(&c, "goal", goal, id.0)
    }

    /// Marks criterion `idx` of an item met, by a `check` (citing its evidence) or the `owner`.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn mark_met(
        &self,
        id: ItemId,
        idx: usize,
        by: &str,
        evidence_id: Option<i64>,
    ) -> Res<()> {
        let c = self.db.lock()?;
        c.execute("INSERT OR REPLACE INTO item_met (item_id, idx, met_by, met_evidence_id) VALUES (?3,?4,?1,?2)",
            params![by, evidence_id, id.0, i64::try_from(idx).unwrap_or(i64::MAX)]).map_err(backend)?;
        Ok(())
    }

    /// The owner marks a criterion met, but only while the item is `open`, `running` or `blocked`
    /// (one statement, so an item finishing meanwhile cannot slip through). `false`, and nothing
    /// written, when it is finished, unreadable or absent.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn confirm_unfinished(&self, id: ItemId, idx: usize) -> Res<bool> {
        let n = self.db.lock()?.execute(
            "INSERT OR REPLACE INTO item_met (item_id, idx, met_by, met_evidence_id) SELECT ?1, ?2, 'owner', NULL WHERE EXISTS (SELECT 1 FROM items WHERE id=?1 AND state IN ('open','running','blocked'))",
            params![id.0, i64::try_from(idx).unwrap_or(i64::MAX)]).map_err(backend)?;
        Ok(n == 1)
    }

    // ---- policy and control -----------------------------------------------------------------

    /// Stores (or replaces) a policy row.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn put_policy(&self, r: &PolicyRow) -> Res<()> {
        let c = self.db.lock()?;
        c.execute("INSERT OR REPLACE INTO policy (actor, call, band, tier, max_uses_per_item) VALUES (?1,?2,?3,?4,?5)",
            params![r.actor, r.call, r.band.name(), tier_to(r.tier), r.max_uses_per_item.map(i64::from)]).map_err(backend)?;
        Ok(())
    }

    /// Every policy row.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`] or `Corrupt`.
    pub fn policy(&self) -> Res<Vec<PolicyRow>> {
        let c = self.db.lock()?;
        let raw: Vec<(String, String, String, i64, Option<i64>)> = col(
            &c,
            "SELECT actor, call, band, tier, max_uses_per_item FROM policy ORDER BY actor, call",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        raw.into_iter()
            .map(|(actor, call, band, tier, max)| {
                Ok(PolicyRow {
                    actor,
                    call,
                    band: band_from(&band)?,
                    tier: tier_from(tier)?,
                    max_uses_per_item: max.map(u32_of),
                })
            })
            .collect()
    }

    /// Records a goal's repair. Refused (by the table's key) when the goal already has one.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn insert_repair(&self, r: &Repair, now: i64) -> Res<()> {
        let c = self.db.lock()?;
        c.execute(
            "INSERT INTO repairs (goal_id, call, input, created_ms) VALUES (?1,?2,?3,?4)",
            params![r.goal.0, r.call, r.input, now],
        )
        .map_err(backend)?;
        Ok(())
    }

    /// The repair a goal names, if any.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn repair(&self, goal: GoalId) -> Res<Option<Repair>> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT call, input FROM repairs WHERE goal_id=?1",
            [goal.0],
            |r| {
                Ok(Repair {
                    goal,
                    call: r.get(0)?,
                    input: r.get(1)?,
                })
            },
        )
        .optional()
        .map_err(backend)
    }

    /// Allowed intents of `actor` making `call` on the items of `routine` just before
    /// `item`: what the failure episode's earlier items already spent.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn episode_uses(
        &self,
        routine: RoutineId,
        actor: &str,
        call: &str,
        item: ItemId,
        run: u32,
    ) -> Res<u32> {
        let c = self.db.lock()?;
        let n: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM evidence WHERE kind='intent' AND actor=?1 AND call=?2 AND item_id IN \
                 (SELECT id FROM items WHERE routine_id=?3 AND id < ?4 ORDER BY id DESC LIMIT ?5)",
                params![actor, call, routine.0, item.0, i64::from(run)],
                |r| r.get(0),
            )
            .map_err(backend)?;
        Ok(u32_of(n))
    }

    /// A control value (`stop`, `overall_cap_micros`), zero when never set.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn control(&self, key: &str) -> Res<i64> {
        let c = self.db.lock()?;
        Ok(
            c.query_row("SELECT value FROM control WHERE key=?1", [key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(backend)?
            .unwrap_or(0),
        )
    }

    /// Sets a control value.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn set_control(&self, key: &str, value: i64) -> Res<()> {
        let c = self.db.lock()?;
        c.execute(
            "INSERT OR REPLACE INTO control (key, value) VALUES (?1,?2)",
            params![key, value],
        )
        .map_err(backend)?;
        Ok(())
    }

    /// Sets a control value, getting through a busy database: an immediate transaction, a short
    /// busy timeout, and up to 10 tries 200 ms apart. Says plainly why when it still cannot.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn set_control_retrying(&self, key: &str, value: i64) -> Res<()> {
        const TRIES: u32 = 10;
        let mut last = String::new();
        for attempt in 1..=TRIES {
            {
                let c = self.db.lock()?;
                c.busy_timeout(std::time::Duration::from_millis(500))
                    .map_err(backend)?;
                let tried = c
                    .execute_batch("BEGIN IMMEDIATE")
                    .and_then(|()| {
                        c.execute(
                            "INSERT OR REPLACE INTO control (key, value) VALUES (?1,?2)",
                            params![key, value],
                        )
                    })
                    .and_then(|_| c.execute_batch("COMMIT"));
                let _ = c.busy_timeout(std::time::Duration::from_millis(5_000));
                match tried {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        let _ = c.execute_batch("ROLLBACK");
                        last = e.to_string();
                    }
                }
            }
            if attempt < TRIES {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
        Err(backend(format!(
            "the database stayed busy for {TRIES} tries ({last}); nothing was changed"
        )))
    }

    // ---- evidence: append and read, nothing else -------------------------------------------

    /// Appends one record and returns its id.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn append_evidence(&self, e: &Evidence) -> Res<i64> {
        let c = self.db.lock()?;
        // One immediate transaction: read the last link, take the next id, write the row.
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = append_in(&c, e);
        match done {
            Ok(id) => c.execute_batch("COMMIT").map(|()| id).map_err(backend),
            Err(e) => {
                let _ = c.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Records the intent of a call ONLY IF its declared maximum still fits under the goal's cap
    /// and the overall cap, as one immediate transaction: the check and the write cannot be
    /// separated by another process. The spend counted is the cost on record plus the maximum
    /// (`max_of`) of every allowed call that has no result yet, so a second process sees the
    /// first one's reservation until its actual cost replaces it. `None` means the cap would be
    /// passed and nothing was written (the caller records the refusal).
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn append_intent_reserving(
        &self,
        e: &Evidence,
        goal: GoalId,
        goal_cap: u64,
        max_cost: u64,
        max_of: &dyn Fn(&str) -> u64,
    ) -> Res<Option<i64>> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<Option<i64>> {
            if max_cost > 0 {
                let total_cap: i64 = c
                    .query_row(
                        "SELECT value FROM control WHERE key='overall_cap_micros'",
                        [],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(backend)?
                    .unwrap_or(0);
                let total_cap = u64::try_from(total_cap).unwrap_or(0);
                for (scope, cap) in [(Some(goal), goal_cap), (None, total_cap)] {
                    let open: u64 = unsettled_in(&c, scope)?.iter().map(|n| max_of(n)).sum();
                    let held = spent_in(&c, scope)?.saturating_add(open);
                    if held.saturating_add(max_cost) > cap {
                        return Ok(None);
                    }
                }
            }
            append_in(&c, e).map(Some)
        })();
        match done {
            Ok(Some(id)) => c
                .execute_batch("COMMIT")
                .map(|()| Some(id))
                .map_err(backend),
            Ok(None) => c.execute_batch("ROLLBACK").map(|()| None).map_err(backend),
            Err(e) => {
                let _ = c.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Recomputes the evidence hash chain and reports the first broken row, if any. Detection
    /// only: see the `chain` module for what it can and cannot see.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn verify_evidence_chain(&self) -> Res<chain::ChainReport> {
        {
            let c = self.db.lock()?;
            chain::verify_chain(&c)
        }
    }

    /// Every record, oldest first.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`] or `Corrupt`.
    pub fn evidence_all(&self) -> Res<Vec<Evidence>> {
        self.evidence_where("1=1", [])
    }

    /// Every record about one item, oldest first.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`] or `Corrupt`.
    pub fn evidence_for(&self, item: ItemId) -> Res<Vec<Evidence>> {
        self.evidence_where("item_id=?1", [item.0])
    }

    /// The last `n` records, oldest first.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`] or `Corrupt`.
    pub fn evidence_tail(&self, n: usize) -> Res<Vec<Evidence>> {
        let all = self.evidence_all()?;
        let skip = all.len().saturating_sub(n);
        Ok(all.into_iter().skip(skip).collect())
    }

    /// Allowed intents recorded for `actor` making `call` for `item`.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn uses(&self, actor: &str, call: &str, item: ItemId) -> Res<u32> {
        let c = self.db.lock()?;
        let n: i64 = c.query_row("SELECT COUNT(*) FROM evidence WHERE kind='intent' AND actor=?1 AND call=?2 AND item_id=?3",
            params![actor, call, item.0], |r| r.get(0)).map_err(backend)?;
        Ok(u32_of(n))
    }

    /// Micro-USD recorded as spent by results, for one goal or (with `None`) overall.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn spent_micros(&self, goal: Option<GoalId>) -> Res<u64> {
        spent_in(&*self.db.lock()?, goal)
    }

    /// The call names of allowed intents that have no result record (a crash may have cut
    /// them), for one goal or (with `None`) overall.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn unsettled_calls(&self, goal: Option<GoalId>) -> Res<Vec<String>> {
        unsettled_in(&*self.db.lock()?, goal)
    }

    /// Allowed intents of `item` with no result record: calls that may or may not have run.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`] or `Corrupt`.
    pub fn unsettled_intents(&self, item: ItemId) -> Res<Vec<Evidence>> {
        self.evidence_where("item_id=?1 AND kind='intent' AND id NOT IN (SELECT intent_id FROM evidence WHERE intent_id IS NOT NULL)", [item.0])
    }

    /// Allowed intents of `item` with no result record that were recorded since the item's latest
    /// `core.start` row: the calls of the CURRENT attempt that may or may not have run. An
    /// earlier attempt's call that never got a result was already recovered (that is what put
    /// the item back to `open` for this attempt) and the append-only evidence cannot close it, so
    /// it must not make every later pass recover the item again. An item with no `core.start`
    /// row counts every unsettled call. [`Store::unsettled_intents`] (all attempts) and
    /// [`Store::unsettled_calls`] (spend: assume the worst for every call without a result) are
    /// unchanged.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`] or `Corrupt`.
    pub fn unsettled_intents_this_attempt(&self, item: ItemId) -> Res<Vec<Evidence>> {
        self.evidence_where("item_id=?1 AND kind='intent' AND id NOT IN (SELECT intent_id FROM evidence WHERE intent_id IS NOT NULL) AND id > COALESCE((SELECT MAX(id) FROM evidence WHERE item_id=?1 AND kind='control' AND call='core.start'), 0)", [item.0])
    }

    /// Bands of the item's allowed calls.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`] or `Corrupt`.
    pub fn bands_used(&self, item: ItemId) -> Res<Vec<Reversibility>> {
        let c = self.db.lock()?;
        let raw: Vec<String> = col(
            &c,
            "SELECT band FROM evidence WHERE item_id=?1 AND kind='intent'",
            [item.0],
            |r| r.get(0),
        )?;
        raw.iter().map(|b| band_from(b)).collect()
    }

    fn evidence_where<P: rusqlite::Params>(&self, clause: &str, p: P) -> Res<Vec<Evidence>> {
        let c = self.db.lock()?;
        let raw = col(
            &c,
            &format!(
                "SELECT id, item_id, call, actor, band, decision, kind, intent_id, inputs_hash, output, at_ms, cost_cents, cost_micros, actor_kind, profile FROM evidence WHERE {clause} ORDER BY id"
            ),
            p,
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, i64>(11)?,
                    r.get::<_, Option<i64>>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, Option<String>>(14)?,
                ))
            },
        )?;
        raw.into_iter()
            .map(
                |(
                    id,
                    item,
                    call,
                    actor,
                    band,
                    dec,
                    kind,
                    intent_id,
                    inputs_hash,
                    output,
                    at_ms,
                    cents,
                    micros,
                    actor_kind,
                    profile,
                )| {
                    // A row without `cost_micros` was written in cents.
                    let cost = match micros {
                        Some(m) => u64::try_from(m).map_err(|_| corrupt(format!("cost {m}")))?,
                        None => u64::try_from(cents)
                            .ok()
                            .and_then(|c| c.checked_mul(10_000))
                            .ok_or_else(|| corrupt(format!("legacy cost {cents} cents")))?,
                    };
                    Ok(Evidence {
                        id,
                        item: item.map(ItemId),
                        call,
                        actor,
                        actor_kind: ActorKind::from_name(&actor_kind)
                            .ok_or_else(|| corrupt(format!("actor kind {actor_kind}")))?,
                        band: band_from(&band)?,
                        allowed: match dec.as_str() {
                            "allow" => true,
                            "deny" => false,
                            _ => {
                                return Err(corrupt(format!(
                                    "evidence row {id} has an unreadable decision {dec:?}"
                                )));
                            }
                        },
                        kind: Kind::from_name(&kind)
                            .ok_or_else(|| corrupt(format!("kind {kind}")))?,
                        intent_id,
                        inputs_hash,
                        output,
                        at_ms,
                        cost_micros: cost,
                        profile,
                    })
                },
            )
            .collect()
    }

    // ---- the owner credential ---------------------------------------------------------------

    /// The stored `(salt, hash)` of the owner token, as hex, if one was made.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn owner_credential(&self) -> Res<Option<(String, String)>> {
        let c = self.db.lock()?;
        c.query_row(
            "SELECT salt, hash FROM owner_credential WHERE id = 1",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(backend)
    }

    /// Stores the credential once; a second call fails on the primary key.
    pub(crate) fn insert_owner_credential(&self, salt: &str, hash: &str, now: i64) -> Res<()> {
        let c = self.db.lock()?;
        c.execute(
            "INSERT INTO owner_credential (id, salt, hash, created_ms) VALUES (1, ?1, ?2, ?3)",
            params![salt, hash, now],
        )
        .map_err(backend)?;
        Ok(())
    }

    // ---- the canonical dump -----------------------------------------------------------------

    /// Every table, in a fixed order and row order, as text: what a restore must reproduce.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn canonical_dump(&self) -> Res<String> {
        let c = self.db.lock()?;
        let mut out = String::new();
        for table in DUMPED {
            out.push_str(&format!("# {table}\n"));
            let mut stmt = c
                .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
                .map_err(backend)?;
            let n = stmt.column_count();
            let mut rows = stmt.query([]).map_err(backend)?;
            while let Some(r) = rows.next().map_err(backend)? {
                for i in 0..n {
                    match r.get_ref(i).map_err(backend)? {
                        ValueRef::Null => out.push_str("NULL"),
                        ValueRef::Integer(v) => out.push_str(&v.to_string()),
                        ValueRef::Real(v) => out.push_str(&v.to_string()),
                        ValueRef::Text(t) => {
                            out.push_str(&format!("{:?}", String::from_utf8_lossy(t)))
                        }
                        ValueRef::Blob(b) => out.push_str(&format!("blob{}", b.len())),
                    }
                    out.push('|');
                }
                out.push('\n');
            }
        }
        Ok(out)
    }

    /// SHA-256 of [`Store::canonical_dump`], in hex.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn dump_hash(&self) -> Res<String> {
        Ok(hex(&Sha256::digest(self.canonical_dump()?.as_bytes())))
    }
}

/// Lowercase hex of bytes.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Writes one evidence row inside the caller's open transaction and returns its id. A cost that
/// does not fit the integer column is an error, never a saturated value.
fn append_in(c: &Connection, e: &Evidence) -> Res<i64> {
    let cost = i64::try_from(e.cost_micros).map_err(|_| {
        backend(format!(
            "cost {} does not fit the evidence record",
            e.cost_micros
        ))
    })?;
    let prev: String = c
        .query_row(
            "SELECT hash FROM evidence ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(backend)?
        .unwrap_or_else(|| chain::GENESIS.to_owned());
    let id: i64 = c
        .query_row(
            "SELECT MAX(COALESCE((SELECT seq FROM sqlite_sequence WHERE name='evidence'),0), COALESCE((SELECT MAX(id) FROM evidence),0)) + 1",
            [],
            |r| r.get(0),
        )
        .map_err(backend)?;
    let raw = chain::RawRow {
        id,
        item: e.item.map(|i| i.0),
        call: e.call.clone(),
        actor: e.actor.clone(),
        actor_kind: e.actor_kind.name().to_owned(),
        band: e.band.name().to_owned(),
        decision: if e.allowed { "allow" } else { "deny" }.to_owned(),
        kind: e.kind.name().to_owned(),
        intent: e.intent_id,
        inputs_hash: e.inputs_hash.clone(),
        output: e.output.clone(),
        at_ms: e.at_ms,
        cost_cents: 0,
        cost_micros: Some(cost),
        profile: e.profile.clone(),
        prev_hash: prev.clone(),
        hash: String::new(),
    };
    let hash = chain::row_hash(&prev, &raw);
    c.execute(
        "INSERT INTO evidence (id, item_id, call, actor, actor_kind, band, decision, kind, intent_id, inputs_hash, output, at_ms, cost_cents, cost_micros, profile, prev_hash, hash) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
        params![
            raw.id, raw.item, raw.call, raw.actor, raw.actor_kind, raw.band,
            raw.decision, raw.kind, raw.intent, raw.inputs_hash, raw.output,
            raw.at_ms, raw.cost_cents, raw.cost_micros, raw.profile, raw.prev_hash, hash
        ],
    )
    .map_err(backend)?;
    Ok(id)
}

/// Micro-USD recorded by results for a goal or overall. A negative or overflowing sum is an error,
/// never a smaller number.
fn spent_in(c: &Connection, goal: Option<GoalId>) -> Res<u64> {
    // Rows in micro-USD and legacy rows in cents are summed apart (SQLite refuses an integer
    // overflow), then combined with checked arithmetic.
    let (micros, cents): (i64, i64) = c.query_row(
        "SELECT COALESCE(SUM(CASE WHEN e.cost_micros IS NULL THEN 0 ELSE e.cost_micros END),0), COALESCE(SUM(CASE WHEN e.cost_micros IS NULL THEN e.cost_cents ELSE 0 END),0) FROM evidence e JOIN items i ON i.id = e.item_id WHERE e.kind='result' AND (?1 IS NULL OR i.goal_id = ?1)",
        [goal.map(|g| g.0)], |r| Ok((r.get(0)?, r.get(1)?))).map_err(backend)?;
    let negative = |n: i64| {
        backend(format!(
            "the recorded spend is negative ({n}): refusing to count it"
        ))
    };
    let micros = u64::try_from(micros).map_err(|_| negative(micros))?;
    let cents = u64::try_from(cents).map_err(|_| negative(cents))?;
    cents
        .checked_mul(10_000)
        .and_then(|m| m.checked_add(micros))
        .ok_or_else(|| backend("the recorded spend overflows: refusing to count it"))
}

/// Call names of allowed intents with no result record, for a goal or overall.
fn unsettled_in(c: &Connection, goal: Option<GoalId>) -> Res<Vec<String>> {
    col(
        c,
        "SELECT e.call FROM evidence e JOIN items i ON i.id = e.item_id WHERE e.kind='intent' AND (?1 IS NULL OR i.goal_id = ?1) AND e.id NOT IN (SELECT intent_id FROM evidence WHERE intent_id IS NOT NULL)",
        [goal.map(|g| g.0)],
        |r| r.get(0),
    )
}

const ITEM_SELECT: &str = "SELECT id, goal_id, routine_id, title, state, attempts, due_ms, missed, reason, accepted_by, subject FROM items";

fn col<T, P: rusqlite::Params>(
    c: &Connection,
    sql: &str,
    p: P,
    f: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Res<Vec<T>> {
    let mut stmt = c.prepare(sql).map_err(backend)?;
    let rows = stmt.query_map(p, f).map_err(backend)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(backend)
}

/// A stored flag is 0 or 1; anything else is damage, not `true`.
fn flag(id: i64, what: &str, n: i64) -> Res<bool> {
    match n {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(corrupt(format!(
            "routine {id} has an unreadable {what} flag {n}"
        ))),
    }
}

fn notice_row(r: &Row<'_>) -> rusqlite::Result<Res<Notice>> {
    let id: i64 = r.get(0)?;
    let state: String = r.get(4)?;
    let attempts: i64 = r.get(7)?;
    let built = || -> Res<Notice> {
        Ok(Notice {
            id,
            key: r.get(1).map_err(backend)?,
            routine: RoutineId(r.get(2).map_err(backend)?),
            routine_title: r.get(3).map_err(backend)?,
            state: NoticeState::from_name(&state)
                .ok_or_else(|| corrupt(format!("notice {id} state `{state}`")))?,
            at_ms: r.get(5).map_err(backend)?,
            delivered_ms: r.get(6).map_err(backend)?,
            attempts: u32_of(attempts),
            acked_ms: r.get(8).map_err(backend)?,
        })
    };
    Ok(built())
}

fn routine_row(r: &Row<'_>) -> rusqlite::Result<Res<Routine>> {
    let id: i64 = r.get(0)?;
    let (goal, title, every_ms, next_due_ms) = (GoalId(r.get(1)?), r.get(2)?, r.get(3)?, r.get(4)?);
    let (auto, max, run, paused, retired): (i64, i64, i64, i64, i64) =
        (r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?);
    let built = || -> Res<Routine> {
        Ok(Routine {
            id: RoutineId(id),
            goal,
            title,
            every_ms,
            next_due_ms,
            auto_accept: flag(id, "auto_accept", auto)?,
            max_failures: u32_of(max),
            consecutive_failures: u32_of(run),
            paused: flag(id, "paused", paused)?,
            retired: flag(id, "retired", retired)?,
        })
    };
    Ok(built())
}

/// An unreadable stored state names the item and the value; it is never read as a valid state.
fn bad_state(id: i64, state: &str) -> RepositoryError {
    corrupt(format!("item {id} has an unreadable state {state:?}"))
}

fn item_row(r: &Row<'_>) -> rusqlite::Result<Res<WorkItem>> {
    let state: String = r.get(4)?;
    let Some(state) = ItemState::from_name(&state) else {
        return Ok(Err(bad_state(r.get(0)?, &state)));
    };
    Ok(Ok(WorkItem {
        id: ItemId(r.get(0)?),
        goal: GoalId(r.get(1)?),
        routine: r.get::<_, Option<i64>>(2)?.map(RoutineId),
        title: r.get(3)?,
        state,
        attempts: u32_of(r.get(5)?),
        due_ms: r.get(6)?,
        missed: u32_of(r.get(7)?),
        reason: r.get(8)?,
        accepted_by: r.get(9)?,
        subject: r.get(10)?,
    }))
}

fn read_state(c: &Connection, id: i64) -> Res<ItemState> {
    let s: String = c
        .query_row("SELECT state FROM items WHERE id=?1", [id], |r| r.get(0))
        .map_err(backend)?;
    ItemState::from_name(&s).ok_or_else(|| bad_state(id, &s))
}

fn put_criteria(c: &Connection, kind: &str, id: i64, list: &[Criterion]) -> Res<()> {
    for (i, k) in list.iter().enumerate() {
        let (call, input, field, expect) =
            k.check.as_ref().map_or((None, None, None, None), |ch| {
                (
                    Some(&ch.call),
                    Some(&ch.input),
                    Some(&ch.field),
                    Some(&ch.expect),
                )
            });
        c.execute("INSERT INTO criteria (owner_kind, owner_id, idx, text, check_call, check_input, check_field, check_expect) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![kind, id, i64::try_from(i).unwrap_or(i64::MAX), k.text, call, input, field, expect]).map_err(backend)?;
    }
    Ok(())
}

/// The criteria defined by `kind` (`goal` or `item`) `id`, with how `item` met each (an item's
/// state lives in `item_met`; the legacy `criteria.met_by` of a pre-slice-3 file still reads).
fn read_criteria(c: &Connection, kind: &str, id: i64, item: i64) -> Res<Vec<ItemCriterion>> {
    col(
        c,
        "SELECT k.text, k.check_call, k.check_input, k.check_expect, k.check_field, COALESCE(m.met_by, k.met_by), COALESCE(m.met_evidence_id, k.met_evidence_id) FROM criteria k LEFT JOIN item_met m ON m.item_id=?3 AND m.idx=k.idx WHERE k.owner_kind=?1 AND k.owner_id=?2 ORDER BY k.idx",
        params![kind, id, item],
        |r| {
            let check = match (
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
            ) {
                (Some(call), Some(input), Some(expect), Some(field)) => Some(Check {
                    call,
                    input,
                    field,
                    expect,
                }),
                _ => None,
            };
            Ok(ItemCriterion {
                criterion: Criterion {
                    text: r.get(0)?,
                    check,
                },
                met_by: r.get(5)?,
                met_evidence_id: r.get(6)?,
            })
        },
    )
}

fn read_goal(c: &Connection, id: i64) -> Res<Goal> {
    let (title, why, tier, cap, acceptance): (String, String, i64, i64, String) = c
        .query_row(
            "SELECT title, why, tier, spend_cap_micros, acceptance FROM goals WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(backend)?;
    Ok(Goal {
        id: GoalId(id),
        title,
        why,
        tier: tier_from(tier)?,
        spend_cap_micros: u64::try_from(cap).unwrap_or(0),
        acceptance: AcceptancePolicy::from_name(&acceptance)
            .ok_or_else(|| corrupt("goals.acceptance"))?,
        criteria: read_criteria(c, "goal", id, -1)?
            .into_iter()
            .map(|k| k.criterion)
            .collect(),
        scope: col(
            c,
            "SELECT call FROM goal_scope WHERE goal_id=?1 ORDER BY call",
            [id],
            |r| r.get(0),
        )?,
    })
}

fn new_item(
    c: &Connection,
    goal: i64,
    routine: Option<i64>,
    title: &str,
    due: Option<i64>,
    missed: u32,
    now: i64,
) -> Result<ItemId, RepositoryError> {
    c.execute("INSERT INTO items (goal_id, routine_id, title, state, due_ms, missed, created_ms) VALUES (?1,?2,?3,'open',?4,?5,?6)",
        params![goal, routine, title, due, i64::from(missed), now]).map_err(backend)?;
    Ok(ItemId(c.last_insert_rowid()))
}

fn apply_plan_in(c: &Connection, r: &Routine, plan: &Plan, now: i64) -> Res<Option<ItemId>> {
    // Slots missed while down are ONE summary row (the first missed slot, with the count).
    if let Some(first) = plan.first_missed {
        c.execute(
            "INSERT INTO firings (routine_id, due_ms, outcome, missed_count) VALUES (?1,?2,'missed_down',?3)",
            params![r.id.0, first, i64::try_from(plan.missed).unwrap_or(i64::MAX)],
        )
        .map_err(backend)?;
    }
    let mut item = None;
    if let Some(slot) = plan.latest {
        if plan.skipped_open {
            c.execute(
                "INSERT INTO firings (routine_id, due_ms, outcome) VALUES (?1,?2,'skipped_open')",
                params![r.id.0, slot],
            )
            .map_err(backend)?;
        } else {
            let id = new_item(
                c,
                r.goal.0,
                Some(r.id.0),
                &r.title,
                Some(slot),
                u32::try_from(plan.missed).unwrap_or(u32::MAX),
                now,
            )?;
            c.execute("INSERT INTO firings (routine_id, due_ms, outcome, item_id) VALUES (?1,?2,'fired',?3)", params![r.id.0, slot, id.0]).map_err(backend)?;
            item = Some(id);
        }
    }
    c.execute(
        "UPDATE routines SET next_due_ms=?1 WHERE id=?2",
        params![plan.next_due_ms, r.id.0],
    )
    .map_err(backend)?;
    Ok(item)
}

// ---- responsibilities (ADR 0158) ------------------------------------------------------------

const RESPONSIBILITY_SELECT: &str = "SELECT id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, slo_coverage_permille, slo_freshness_max_ms, slo_missed_run_budget, params, created_ms, revoked_ms FROM responsibilities";
const LOG_SELECT: &str = "SELECT seq, node, responsibility_id, occurrence_id, scheduled_ms, kind, state, reason, dedupe_key, fence_token, detail, at_ms FROM responsibility_log";

impl Store {
    /// Adds a responsibility (`created_ms = now_ms`) and its owner evidence row in one
    /// immediate transaction: both or neither. A taken id is refused by the database's
    /// `never replaced` guard.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn insert_responsibility(
        &self,
        r: &Responsibility,
        now_ms: i64,
        note: &Evidence,
    ) -> Res<()> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = insert_responsibility_in(&c, r, now_ms).and_then(|()| append_in(&c, note));
        commit_or_rollback(&c, done).map(|_| ())
    }

    /// Revokes a responsibility at `now_ms` and writes its owner evidence row, in one immediate
    /// transaction. `Ok(Some(ms))` when it was already revoked at `ms`: nothing is written.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`], also for an id that is not stored.
    pub(crate) fn revoke_responsibility(
        &self,
        id: &str,
        now_ms: i64,
        note: &Evidence,
    ) -> Res<Option<i64>> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<Option<i64>> {
            let found: Option<Option<i64>> = c
                .query_row(
                    "SELECT revoked_ms FROM responsibilities WHERE id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(backend)?;
            match found {
                None => Err(backend(format!("no responsibility {id}"))),
                Some(Some(at)) => Ok(Some(at)),
                Some(None) => {
                    c.execute(
                        "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = ?2 AND revoked_ms IS NULL",
                        params![now_ms, id],
                    )
                    .map_err(backend)?;
                    append_in(&c, note)?;
                    Ok(None)
                }
            }
        })();
        match done {
            Ok(None) => commit_or_rollback(&c, Ok(None)),
            other => {
                let _ = c.execute_batch("ROLLBACK");
                other
            }
        }
    }

    /// Appends the rows `decide` returns for one responsibility, in one immediate transaction.
    /// `decide` is pure (no connection reaches it): it sees the stored responsibility, its log
    /// rows (only that occurrence's when `scheduled_ms` is given), in `seq` order, and the time
    /// of the owner node's newest node-level heartbeat. `Ok(None)`: no such responsibility;
    /// `Ok(Some(Err(e)))`: `decide` refused; in both cases nothing is written. Otherwise the new
    /// rows' `seq`s. The pattern of `apply_plan`.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`] (a database guard refusing a row rolls every row back).
    pub(crate) fn append_responsibility_rows<E>(
        &self,
        id: &str,
        scheduled_ms: Option<i64>,
        decide: impl FnOnce(
            &StoredResponsibility,
            &[LogEntry],
            Option<i64>,
        ) -> Result<Vec<NewLogRow>, E>,
    ) -> Res<Option<Result<Vec<i64>, E>>> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<Option<Result<Vec<i64>, E>>> {
            let Some(stored) = read_responsibility(&c, id)? else {
                return Ok(None);
            };
            let rows = match scheduled_ms {
                Some(s) => col(
                    &c,
                    &format!(
                        "{LOG_SELECT} WHERE responsibility_id = ?1 AND scheduled_ms = ?2 ORDER BY seq"
                    ),
                    params![id, s],
                    log_row,
                )?,
                None => col(
                    &c,
                    &format!("{LOG_SELECT} WHERE responsibility_id = ?1 ORDER BY seq"),
                    [id],
                    log_row,
                )?,
            }
            .into_iter()
            .collect::<Res<Vec<_>>>()?;
            let heartbeat: Option<i64> = c
                .query_row(
                    "SELECT MAX(at_ms) FROM responsibility_log WHERE responsibility_id IS NULL AND scheduled_ms IS NULL AND kind = 'heartbeat' AND node = ?1",
                    [stored.record.owner.name()],
                    |r| r.get(0),
                )
                .map_err(backend)?;
            match decide(&stored, &rows, heartbeat) {
                Err(e) => Ok(Some(Err(e))),
                Ok(new) => {
                    let mut seqs = Vec::with_capacity(new.len());
                    for row in &new {
                        seqs.push(insert_log_row(&c, row)?);
                    }
                    Ok(Some(Ok(seqs)))
                }
            }
        })();
        if matches!(done, Ok(Some(Ok(_)))) {
            c.execute_batch("COMMIT").map_err(backend)?;
        } else {
            let _ = c.execute_batch("ROLLBACK");
        }
        done
    }

    /// Appends one node-level row (`heartbeat`, `coverage_note`, `downtime_gap`) and returns its
    /// `seq`.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub(crate) fn append_node_row(&self, row: &NewLogRow) -> Res<i64> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = insert_log_row(&c, row);
        commit_or_rollback(&c, done)
    }

    /// Every responsibility, in the order they were added.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn responsibilities(&self) -> Res<Vec<StoredResponsibility>> {
        let c = self.db.lock()?;
        col(
            &c,
            &format!("{RESPONSIBILITY_SELECT} ORDER BY rowid"),
            [],
            responsibility_row,
        )?
        .into_iter()
        .collect()
    }

    /// One responsibility.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn responsibility(&self, id: &str) -> Res<Option<StoredResponsibility>> {
        let c = self.db.lock()?;
        read_responsibility(&c, id)
    }

    /// The log rows of one responsibility, in `seq` order.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn responsibility_log(&self, id: &str) -> Res<Vec<LogEntry>> {
        let c = self.db.lock()?;
        col(
            &c,
            &format!("{LOG_SELECT} WHERE responsibility_id = ?1 ORDER BY seq"),
            [id],
            log_row,
        )?
        .into_iter()
        .collect()
    }

    /// How many responsibilities are stored (the snapshot's fast path).
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn responsibility_count(&self) -> Res<i64> {
        let c = self.db.lock()?;
        c.query_row("SELECT COUNT(*) FROM responsibilities", [], |r| r.get(0))
            .map_err(backend)
    }
}

/// Commits an open transaction when `done` is a success, rolls it back otherwise.
fn commit_or_rollback<T>(c: &Connection, done: Res<T>) -> Res<T> {
    match done {
        Ok(v) => c.execute_batch("COMMIT").map(|()| v).map_err(backend),
        Err(e) => {
            let _ = c.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Whole seconds as milliseconds; a value that does not fit is an error, never a wrapped one.
fn ms_of(seconds: i64, what: &str) -> Res<i64> {
    seconds
        .checked_mul(1000)
        .ok_or_else(|| backend(format!("{what} {seconds} s does not fit in milliseconds")))
}

/// A responsibility's parameters as canonical compact JSON (keys sorted, absent ones left out).
#[must_use]
pub(crate) fn responsibility_params_json(p: &Params) -> String {
    let mut m = serde_json::Map::new();
    for (k, v) in [
        ("channel", &p.channel),
        ("city", &p.city),
        ("fallback_channel", &p.fallback_channel),
        ("source", &p.source),
        ("target", &p.target),
        ("venue", &p.venue),
    ] {
        if let Some(v) = v {
            m.insert(k.to_owned(), serde_json::Value::from(v.as_str()));
        }
    }
    if let Some(n) = p.lookahead_s {
        m.insert("lookahead_s".to_owned(), serde_json::Value::from(n));
    }
    serde_json::Value::Object(m).to_string()
}

fn params_from_json(text: &str) -> Option<Params> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let mut p = Params::default();
    for (k, v) in v.as_object()? {
        if k == "lookahead_s" {
            p.lookahead_s = Some(v.as_i64()?);
            continue;
        }
        let slot = match k.as_str() {
            "source" => &mut p.source,
            "channel" => &mut p.channel,
            "fallback_channel" => &mut p.fallback_channel,
            "venue" => &mut p.venue,
            "city" => &mut p.city,
            "target" => &mut p.target,
            _ => return None,
        };
        *slot = Some(v.as_str()?.to_owned());
    }
    Some(p)
}

fn insert_responsibility_in(c: &Connection, r: &Responsibility, now_ms: i64) -> Res<()> {
    c.execute(
        "INSERT INTO responsibilities (id, owner_node, watchdog_node, first_epoch_ms, cadence_ms, window_ms, effect_class, max_fault_duplicate_bound, takeover_allowed, slo_coverage_permille, slo_freshness_max_ms, slo_missed_run_budget, params, created_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        params![
            r.id.as_str(),
            r.owner.name(),
            r.watchdog.name(),
            ms_of(r.first_epoch_utc, "first epoch")?,
            ms_of(r.cadence_s, "cadence")?,
            ms_of(r.window_s, "window")?,
            r.effect_class.name(),
            i64::from(r.max_fault_duplicate_bound),
            i64::from(r.takeover_allowed),
            i64::from(r.slo.coverage_permille),
            ms_of(r.slo.freshness_max_s, "freshness")?,
            r.slo.missed_run_budget,
            responsibility_params_json(&r.params),
            now_ms,
        ],
    )
    .map_err(backend)?;
    Ok(())
}

fn insert_log_row(c: &Connection, row: &NewLogRow) -> Res<i64> {
    insert_log_row_raw(c, row).map_err(backend)
}

/// [`insert_log_row`] with the driver's error kept, so a caller can tell a guard's refusal
/// (a constraint) from a backend failure.
fn insert_log_row_raw(c: &Connection, row: &NewLogRow) -> rusqlite::Result<i64> {
    c.execute(
        "INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, state, reason, dedupe_key, fence_token, detail, at_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            row.node.name(),
            row.responsibility,
            row.occurrence_id,
            row.scheduled_ms,
            row.kind.name(),
            row.state.map(ClosureState::name),
            row.reason.map(Reason::name),
            row.dedupe_key,
            row.fence_token,
            row.detail,
            row.at_ms,
        ],
    )?;
    Ok(c.last_insert_rowid())
}

fn read_responsibility(c: &Connection, id: &str) -> Res<Option<StoredResponsibility>> {
    col(
        c,
        &format!("{RESPONSIBILITY_SELECT} WHERE id = ?1"),
        [id],
        responsibility_row,
    )?
    .into_iter()
    .next()
    .transpose()
}

fn responsibility_row(r: &Row<'_>) -> rusqlite::Result<Res<StoredResponsibility>> {
    let id: String = r.get(0)?;
    let owner: String = r.get(1)?;
    let watchdog: String = r.get(2)?;
    let times: [i64; 3] = [r.get(3)?, r.get(4)?, r.get(5)?];
    let class: String = r.get(6)?;
    let bound: i64 = r.get(7)?;
    let takeover: i64 = r.get(8)?;
    let coverage: i64 = r.get(9)?;
    let freshness: i64 = r.get(10)?;
    let budget: i64 = r.get(11)?;
    let params: String = r.get(12)?;
    let created_ms: i64 = r.get(13)?;
    let revoked_ms: Option<i64> = r.get(14)?;
    let built = || -> Res<StoredResponsibility> {
        let bad = |what: &str| corrupt(format!("responsibility {id}: unreadable {what}"));
        let node = |s: &str| Node::from_name(s).ok_or_else(|| bad("node"));
        let whole = |ms: i64| {
            if ms % 1000 == 0 {
                Ok(ms / 1000)
            } else {
                Err(bad("time"))
            }
        };
        let takeover_allowed = match takeover {
            0 => false,
            1 => true,
            _ => return Err(bad("takeover flag")),
        };
        Ok(StoredResponsibility {
            record: Responsibility {
                id: ResponsibilityId::from_text(&id).map_err(|_| bad("id"))?,
                owner: node(&owner)?,
                watchdog: node(&watchdog)?,
                first_epoch_utc: whole(times[0])?,
                cadence_s: whole(times[1])?,
                window_s: whole(times[2])?,
                effect_class: EffectClass::from_name(&class).ok_or_else(|| bad("effect class"))?,
                max_fault_duplicate_bound: u32::try_from(bound).map_err(|_| bad("bound"))?,
                takeover_allowed,
                revoked: false,
                slo: SloTarget {
                    coverage_permille: u32::try_from(coverage).map_err(|_| bad("coverage"))?,
                    freshness_max_s: whole(freshness)?,
                    missed_run_budget: budget,
                },
                params: params_from_json(&params).ok_or_else(|| bad("params"))?,
            },
            created_ms,
            revoked_ms,
        })
    };
    Ok(built())
}

fn log_row(r: &Row<'_>) -> rusqlite::Result<Res<LogEntry>> {
    let seq: i64 = r.get(0)?;
    let node: String = r.get(1)?;
    let kind: String = r.get(5)?;
    let state: Option<String> = r.get(6)?;
    let reason: Option<String> = r.get(7)?;
    let responsibility: Option<String> = r.get(2)?;
    let occurrence_id: Option<String> = r.get(3)?;
    let scheduled_ms: Option<i64> = r.get(4)?;
    let dedupe_key: Option<String> = r.get(8)?;
    let fence_token: Option<i64> = r.get(9)?;
    let detail: String = r.get(10)?;
    let at_ms: i64 = r.get(11)?;
    let built = || -> Res<LogEntry> {
        let bad = |what: &str| corrupt(format!("responsibility log row {seq}: unreadable {what}"));
        Ok(LogEntry {
            seq,
            node: Node::from_name(&node).ok_or_else(|| bad("node"))?,
            responsibility,
            occurrence_id,
            scheduled_ms,
            kind: RecordKind::from_name(&kind).ok_or_else(|| bad("kind"))?,
            state: state
                .map(|s| ClosureState::from_name(&s).ok_or_else(|| bad("state")))
                .transpose()?,
            reason: reason
                .map(|s| Reason::from_name(&s).ok_or_else(|| bad("reason")))
                .transpose()?,
            dedupe_key,
            fence_token,
            detail,
            at_ms,
        })
    };
    Ok(built())
}

// ---- pairing (ADR 0159) ---------------------------------------------------------------------

const PAIRING_SELECT: &str = "SELECT id, role, state, own_id, own_pub, own_nonce, offer_id, issuer_pub, code_sha256, expires_ms, consumed, failed_attempts, peer_id, peer_pub, peer_label, endpoint, last_counter, last_seq, created_ms, pinned_ms, activated_ms, ended_ms, revoked_ms, revoke_origin FROM pairings";
const GRANT_SELECT: &str = "SELECT id, pairing_id, direction, grant_id, responsibility_id, effect_class, not_after_ms, seq, created_ms FROM pairing_grants";
const SLOT_SELECT: &str = "SELECT seq, slot, pairing_id, bound_ms, unbound_ms FROM node_slots";
/// How long after pinning the first heartbeat may come before the sweep ends the pairing (the
/// domain's `activation_window_s`, in milliseconds).
const ACTIVATION_WINDOW_MS: i64 = pairing::PairingRules::V1.activation_window_s * 1000;

/// Where a revocation came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOrigin {
    /// The owner of this node revoked it (`pair revoke`).
    LocalOwner,
    /// The pinned peer's signed `revoke` notice was accepted.
    PeerNotice,
}

impl RevokeOrigin {
    /// The stored word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOwner => "local_owner",
            Self::PeerNotice => "peer_notice",
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        [Self::LocalOwner, Self::PeerNotice]
            .into_iter()
            .find(|o| o.as_str() == word)
    }
}

/// Which way a grant went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantDirection {
    /// A grant this node received from the owner node (a joiner's row; the only kind 8b writes).
    Received,
    /// A grant this node issued (reserved for a later slice).
    Issued,
}

impl GrantDirection {
    /// The stored word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Issued => "issued",
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        [Self::Received, Self::Issued]
            .into_iter()
            .find(|d| d.as_str() == word)
    }
}

/// The peer a pairing pinned, once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedPeer {
    /// The peer's id (the fingerprint of its key).
    pub peer_id: PeerId,
    /// The peer's public key.
    pub peer_pub: PublicKey,
    /// The owner's name for the peer.
    pub label: Option<Label>,
    /// When it was pinned (milliseconds).
    pub pinned_ms: i64,
}

/// One pairing record as stored. It holds public values only: keys, ids and the SHA-256 of the
/// one-time code, never the code or a private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPairing {
    /// The record's id.
    pub id: i64,
    /// Which side this node played.
    pub role: Role,
    /// Where it stands (never `unpaired`: that state lives only in memory).
    pub state: PairingState,
    /// This node's id for this pairing.
    pub own_id: PeerId,
    /// This node's public key for this pairing.
    pub own_pub: PublicKey,
    /// The joiner's ceremony nonce (joiner only).
    pub own_nonce: Option<Nonce>,
    /// The offer's id.
    pub offer_id: OfferId,
    /// The issuer's public key the offer was made under.
    pub issuer_pub: PublicKey,
    /// Lowercase hex SHA-256 of the one-time code.
    pub code_sha256: String,
    /// When the offer ends (milliseconds, a whole second).
    pub expires_ms: i64,
    /// Whether the one-time code was used.
    pub consumed: bool,
    /// Failed proofs so far.
    pub failed_attempts: u32,
    /// The pinned peer, once pinned.
    pub peer: Option<PinnedPeer>,
    /// The issuer's endpoint (joiner only), canonical.
    pub endpoint: Option<String>,
    /// The highest heartbeat counter accepted.
    pub last_counter: i64,
    /// The highest sequence number accepted.
    pub last_seq: i64,
    /// When the record was opened (milliseconds).
    pub created_ms: i64,
    /// When the first heartbeat made it active.
    pub activated_ms: Option<i64>,
    /// When it ended (revoked or expired).
    pub ended_ms: Option<i64>,
    /// Where a revocation came from and when.
    pub revoked: Option<(RevokeOrigin, i64)>,
}

impl StoredPairing {
    /// Whether the pairing ended (`revoked` or `expired`: terminal).
    #[must_use]
    pub fn ended(&self) -> bool {
        matches!(self.state, PairingState::Revoked | PairingState::Expired)
    }

    /// The end time for a pairing ending at `now_ms` (D18): never before any time it already
    /// holds, so a clock that stepped back cannot make an ending fail a CHECK.
    #[must_use]
    pub fn end_time(&self, now_ms: i64) -> i64 {
        now_ms
            .max(self.created_ms)
            .max(self.peer.as_ref().map_or(0, |p| p.pinned_ms))
            .max(self.activated_ms.unwrap_or(0))
    }
}

/// The columns a new pairing record is born with (always `code_issued`, nothing used).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPairing {
    /// Which side this node plays.
    pub role: Role,
    /// This node's id for this pairing.
    pub own_id: PeerId,
    /// This node's public key for this pairing.
    pub own_pub: PublicKey,
    /// The joiner's nonce (joiner only).
    pub own_nonce: Option<Nonce>,
    /// The offer's id.
    pub offer_id: OfferId,
    /// The issuer's key (the own key at the issuer).
    pub issuer_pub: PublicKey,
    /// Lowercase hex SHA-256 of the one-time code.
    pub code_sha256: String,
    /// When the offer ends (milliseconds, a whole second).
    pub expires_ms: i64,
    /// The issuer's canonical endpoint (joiner only).
    pub endpoint: Option<String>,
    /// When the record is opened (milliseconds).
    pub created_ms: i64,
}

/// A grant to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGrant {
    /// Which way it went.
    pub direction: GrantDirection,
    /// The grant's id.
    pub grant_id: OfferId,
    /// The responsibility it is for (a step-13 row).
    pub responsibility_id: String,
    /// The one effect class this row grants.
    pub effect_class: pairing::EffectClass,
    /// When it ends (milliseconds, a whole second).
    pub not_after_ms: i64,
    /// Its sequence number.
    pub seq: i64,
    /// Lowercase hex of the owner proof reference.
    pub owner_proof_ref: String,
    /// When it was recorded (milliseconds).
    pub created_ms: i64,
}

/// A grant as stored (its owner proof reference stays in the row; only the dump reads it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGrant {
    /// The row's id.
    pub id: i64,
    /// The pairing it belongs to.
    pub pairing_id: i64,
    /// Which way it went.
    pub direction: GrantDirection,
    /// The grant's id.
    pub grant_id: OfferId,
    /// The responsibility it is for.
    pub responsibility_id: String,
    /// The effect class it grants.
    pub effect_class: pairing::EffectClass,
    /// When it ends (milliseconds).
    pub not_after_ms: i64,
    /// Its sequence number.
    pub seq: i64,
    /// When it was recorded (milliseconds).
    pub created_ms: i64,
}

/// One slot binding, live or past.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotBinding {
    /// Its position in the history.
    pub seq: i64,
    /// The slot.
    pub slot: Node,
    /// The pairing bound (`None`: this machine).
    pub pairing_id: Option<i64>,
    /// When it was bound (milliseconds).
    pub bound_ms: i64,
    /// When it was unbound, if it was.
    pub unbound_ms: Option<i64>,
}

/// One decision's changes to a pairing record, applied in one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingWrite {
    /// The state afterwards.
    pub state: PairingState,
    /// Whether the code is used afterwards.
    pub consumed: bool,
    /// Failed proofs afterwards.
    pub failed_attempts: u32,
    /// The peer pinned by this decision.
    pub pin: Option<PinnedPeer>,
    /// Set when the first heartbeat makes the pairing active.
    pub activated_ms: Option<i64>,
    /// Set when the pairing ends.
    pub ended_ms: Option<i64>,
    /// The highest heartbeat counter afterwards.
    pub last_counter: i64,
    /// The highest sequence number afterwards.
    pub last_seq: i64,
    /// Grants to record.
    pub grants: Vec<NewGrant>,
    /// Set when the decision revokes the pairing (needs `ended_ms`).
    pub revoke: Option<RevokeOrigin>,
    /// The evidence row of an owner-relevant decision.
    pub note: Option<Evidence>,
}

/// What [`Store::apply_pairing_decision`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyDecisionOutcome<T, E> {
    /// No pairing with that id; nothing written.
    NotFound,
    /// The write was applied and committed.
    Applied(T),
    /// The decision changes nothing; zero SQL writes ran.
    Unchanged(T),
    /// A grant names a responsibility this store does not hold, or holds revoked; nothing written.
    UnknownResponsibility(String),
    /// The decision function refused; nothing written.
    Refused(E),
}

/// What one revocation removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RevokeCounts {
    /// Grants dropped with the pairing.
    pub grants_dropped: u32,
    /// Live slot bindings unbound.
    pub slots_unbound: u32,
}

/// What [`Store::revoke_pairing`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeStoreOutcome {
    /// Revoked; the counts of what it removed.
    Revoked(RevokeCounts),
    /// No pairing with that id.
    NotFound,
    /// It already ended at this time; nothing written.
    AlreadyEnded(i64),
    /// No peer is pinned yet (`code_issued`); nothing written.
    NotPinned,
}

impl Store {
    /// Opens a pairing record and writes its evidence row in one immediate transaction: both or
    /// neither. `make_note` receives the new record's id.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`] (a database guard refusing the row rolls both back).
    pub(crate) fn insert_pairing(
        &self,
        row: &NewPairing,
        make_note: impl FnOnce(i64) -> Evidence,
    ) -> Res<i64> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<i64> {
            c.execute(
                "INSERT INTO pairings (role, state, own_id, own_pub, own_nonce, offer_id, issuer_pub, code_sha256, expires_ms, endpoint, created_ms) VALUES (?1, 'code_issued', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    row.role.as_str(),
                    row.own_id.to_string(),
                    row.own_pub.as_str(),
                    row.own_nonce.as_ref().map(Nonce::as_str),
                    row.offer_id.as_str(),
                    row.issuer_pub.as_str(),
                    row.code_sha256,
                    row.expires_ms,
                    row.endpoint,
                    row.created_ms
                ],
            )
            .map_err(backend)?;
            let id = c.last_insert_rowid();
            append_in(&c, &make_note(id))?;
            Ok(id)
        })();
        commit_or_rollback(&c, done)
    }

    /// Applies one decision to one pairing in one immediate transaction. `decide` is pure (no
    /// connection reaches it): it sees the stored record and every revoked peer id, and returns
    /// its result with the write to make, if any. `Ok(None)` writes nothing (zero SQL writes, so
    /// an ended record is never touched); a write first checks every granted responsibility
    /// (D14), then records a revocation, updates the record (the AFTER trigger drops grants and
    /// unbinds slots when it ends), records the grants and appends the evidence row.
    ///
    /// # Errors
    /// [`RepositoryError`] (a database guard refusing any row rolls everything back).
    pub(crate) fn apply_pairing_decision<T, E>(
        &self,
        id: i64,
        decide: impl FnOnce(&StoredPairing, &[PeerId]) -> Result<(T, Option<PairingWrite>), E>,
    ) -> Res<ApplyDecisionOutcome<T, E>> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<(bool, ApplyDecisionOutcome<T, E>)> {
            let Some(stored) = read_pairing(&c, id)? else {
                return Ok((false, ApplyDecisionOutcome::NotFound));
            };
            let revoked = revoked_ids_in(&c)?;
            let (t, write) = match decide(&stored, &revoked) {
                Err(e) => return Ok((false, ApplyDecisionOutcome::Refused(e))),
                Ok(pair) => pair,
            };
            let Some(write) = write else {
                return Ok((false, ApplyDecisionOutcome::Unchanged(t)));
            };
            for g in &write.grants {
                let live: Option<i64> = c
                    .query_row(
                        "SELECT 1 FROM responsibilities WHERE id = ?1 AND revoked_ms IS NULL",
                        [&g.responsibility_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(backend)?;
                if live.is_none() {
                    return Ok((
                        false,
                        ApplyDecisionOutcome::UnknownResponsibility(g.responsibility_id.clone()),
                    ));
                }
            }
            write_pairing(&c, &stored, &write)?;
            Ok((true, ApplyDecisionOutcome::Applied(t)))
        })();
        match done {
            Ok((true, outcome)) => c.execute_batch("COMMIT").map(|()| outcome).map_err(backend),
            Ok((false, outcome)) => {
                let _ = c.execute_batch("ROLLBACK");
                Ok(outcome)
            }
            Err(e) => {
                let _ = c.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Revokes a pinned or active pairing at `ended_ms` (raised to the record's own times, D18)
    /// in ONE immediate transaction: the key goes into `revoked_peer_keys`, the record becomes
    /// `revoked` (the trigger drops its grants and unbinds its slots) and the evidence row built
    /// from the counts is appended. `make_note` also receives the highest issued grant `seq`, read
    /// inside the same transaction before the grants are dropped, so a revoke notice signed by the
    /// callback can never tie a grant committed by another process. Nothing is written for a
    /// missing, unpinned or ended record.
    ///
    /// # Errors
    /// [`RepositoryError`] (any failure rolls everything back).
    pub(crate) fn revoke_pairing(
        &self,
        id: i64,
        ended_ms: i64,
        origin: RevokeOrigin,
        make_note: impl FnOnce(RevokeCounts, i64) -> Evidence,
    ) -> Res<RevokeStoreOutcome> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<(bool, RevokeStoreOutcome)> {
            let Some(stored) = read_pairing(&c, id)? else {
                return Ok((false, RevokeStoreOutcome::NotFound));
            };
            if stored.ended() {
                return Ok((
                    false,
                    RevokeStoreOutcome::AlreadyEnded(stored.ended_ms.unwrap_or(0)),
                ));
            }
            let Some(peer) = stored.peer.as_ref() else {
                return Ok((false, RevokeStoreOutcome::NotPinned));
            };
            let at = stored.end_time(ended_ms);
            let grants: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM pairing_grants WHERE pairing_id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .map_err(backend)?;
            let slots: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM node_slots WHERE pairing_id = ?1 AND unbound_ms IS NULL",
                    [id],
                    |r| r.get(0),
                )
                .map_err(backend)?;
            let counts = RevokeCounts {
                grants_dropped: u32_of(grants),
                slots_unbound: u32_of(slots),
            };
            let issued_floor = peer_log::max_issued_in(&c, id)?;
            insert_revoked_key(&c, id, peer, at, origin)?;
            c.execute(
                "UPDATE pairings SET state = 'revoked', ended_ms = ?1, revoked_ms = ?1, revoke_origin = ?2 WHERE id = ?3 AND state IN ('key_pinned','active')",
                params![at, origin.as_str(), id],
            )
            .map_err(backend)?;
            append_in(&c, &make_note(counts, issued_floor))?;
            Ok((true, RevokeStoreOutcome::Revoked(counts)))
        })();
        match done {
            Ok((true, outcome)) => c.execute_batch("COMMIT").map(|()| outcome).map_err(backend),
            Ok((false, outcome)) => {
                let _ = c.execute_batch("ROLLBACK");
                Ok(outcome)
            }
            Err(e) => {
                let _ = c.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Ends every offer whose time passed and every pinned pairing whose activation window
    /// passed (D17), in one immediate transaction, and returns their own ids so the caller can
    /// unlink their key files. No evidence: no decision was made. Reads first, so a store with
    /// nothing due takes no write lock.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub(crate) fn expire_due_pairings(&self, now_ms: i64) -> Res<Vec<PeerId>> {
        const DUE: &str = " WHERE (state = 'code_issued' AND expires_ms <= ?1) OR (state = 'key_pinned' AND pinned_ms + ?2 <= ?1) ORDER BY id";
        let c = self.db.lock()?;
        let due = |c: &Connection| -> Res<Vec<StoredPairing>> {
            col(
                c,
                &format!("{PAIRING_SELECT}{DUE}"),
                params![now_ms, ACTIVATION_WINDOW_MS],
                pairing_row,
            )?
            .into_iter()
            .collect()
        };
        if due(&c)?.is_empty() {
            return Ok(Vec::new());
        }
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<Vec<PeerId>> {
            let rows = due(&c)?;
            for p in &rows {
                c.execute(
                    "UPDATE pairings SET state = 'expired', ended_ms = ?1 WHERE id = ?2",
                    params![p.end_time(now_ms), p.id],
                )
                .map_err(backend)?;
            }
            Ok(rows.into_iter().map(|p| p.own_id).collect())
        })();
        commit_or_rollback(&c, done)
    }

    /// Binds `slot` to a pairing (or to this machine) at `now_ms` with its evidence row, in one
    /// immediate transaction: the slot's live binding and the node's live binding, if any, are
    /// unbound first. Returns the new binding's `seq`.
    ///
    /// # Errors
    /// [`RepositoryError`] (the database refuses a pairing that is not active and unrevoked).
    pub(crate) fn bind_slot(
        &self,
        slot: Node,
        pairing_id: Option<i64>,
        now_ms: i64,
        note: &Evidence,
    ) -> Res<i64> {
        let c = self.db.lock()?;
        c.execute_batch("BEGIN IMMEDIATE").map_err(backend)?;
        let done = (|| -> Res<i64> {
            c.execute(
                "UPDATE node_slots SET unbound_ms = max(?1, bound_ms) WHERE unbound_ms IS NULL AND (slot = ?2 OR ifnull(pairing_id, 0) = ifnull(?3, 0))",
                params![now_ms, slot.name(), pairing_id],
            )
            .map_err(backend)?;
            c.execute(
                "INSERT INTO node_slots (slot, pairing_id, bound_ms) VALUES (?1, ?2, ?3)",
                params![slot.name(), pairing_id, now_ms],
            )
            .map_err(backend)?;
            let seq = c.last_insert_rowid();
            append_in(&c, note)?;
            Ok(seq)
        })();
        commit_or_rollback(&c, done)
    }

    /// Every pairing record, in the order they were opened.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn pairings(&self) -> Res<Vec<StoredPairing>> {
        let c = self.db.lock()?;
        col(
            &c,
            &format!("{PAIRING_SELECT} ORDER BY id"),
            [],
            pairing_row,
        )?
        .into_iter()
        .collect()
    }

    /// One pairing record.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn pairing(&self, id: i64) -> Res<Option<StoredPairing>> {
        let c = self.db.lock()?;
        read_pairing(&c, id)
    }

    /// The record that pinned this peer, if any (a key is pinned once, by one record).
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn pairing_by_peer(&self, peer: &PeerId) -> Res<Option<StoredPairing>> {
        let c = self.db.lock()?;
        let mut rows = col(
            &c,
            &format!("{PAIRING_SELECT} WHERE peer_id = ?1"),
            [peer.to_string()],
            pairing_row,
        )?;
        rows.pop().transpose()
    }

    /// Every peer id ever revoked on this node, in the order they were revoked.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn revoked_peer_ids(&self) -> Res<Vec<PeerId>> {
        let c = self.db.lock()?;
        revoked_ids_in(&c)
    }

    /// One pairing's grants, in the order they were recorded.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn pairing_grants(&self, pairing_id: i64) -> Res<Vec<StoredGrant>> {
        let c = self.db.lock()?;
        col(
            &c,
            &format!("{GRANT_SELECT} WHERE pairing_id = ?1 ORDER BY id"),
            [pairing_id],
            grant_row,
        )?
        .into_iter()
        .collect()
    }

    /// Every slot binding, history included, in `seq` order.
    ///
    /// # Errors
    /// [`RepositoryError`].
    pub fn node_slots(&self) -> Res<Vec<SlotBinding>> {
        let c = self.db.lock()?;
        col(&c, &format!("{SLOT_SELECT} ORDER BY seq"), [], slot_row)?
            .into_iter()
            .collect()
    }

    /// How many pairing records are stored.
    ///
    /// # Errors
    /// [`RepositoryError::Backend`].
    pub fn pairing_count(&self) -> Res<i64> {
        let c = self.db.lock()?;
        c.query_row("SELECT COUNT(*) FROM pairings", [], |r| r.get(0))
            .map_err(backend)
    }
}

fn read_pairing(c: &Connection, id: i64) -> Res<Option<StoredPairing>> {
    let mut rows = col(
        c,
        &format!("{PAIRING_SELECT} WHERE id = ?1"),
        [id],
        pairing_row,
    )?;
    rows.pop().transpose()
}

fn revoked_ids_in(c: &Connection) -> Res<Vec<PeerId>> {
    col(
        c,
        "SELECT peer_id FROM revoked_peer_keys ORDER BY rowid",
        [],
        |r| r.get::<_, String>(0),
    )?
    .into_iter()
    .map(|t| PeerId::from_hex(&t).ok_or_else(|| corrupt("a revoked peer id".to_owned())))
    .collect()
}

fn insert_revoked_key(
    c: &Connection,
    pairing_id: i64,
    peer: &PinnedPeer,
    at: i64,
    origin: RevokeOrigin,
) -> Res<()> {
    c.execute(
        "INSERT INTO revoked_peer_keys (peer_id, peer_pub, pairing_id, revoked_ms, origin) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            peer.peer_id.to_string(),
            peer.peer_pub.as_str(),
            pairing_id,
            at,
            origin.as_str()
        ],
    )
    .map_err(backend)?;
    Ok(())
}

/// One decision's write, inside the caller's open transaction.
fn write_pairing(c: &Connection, stored: &StoredPairing, w: &PairingWrite) -> Res<()> {
    if let Some(origin) = w.revoke {
        let peer = stored
            .peer
            .as_ref()
            .ok_or_else(|| corrupt(format!("pairing {} revoked without a peer", stored.id)))?;
        let at = w
            .ended_ms
            .ok_or_else(|| corrupt(format!("pairing {} revoked without an end", stored.id)))?;
        insert_revoked_key(c, stored.id, peer, at, origin)?;
    }
    let pin = w.pin.as_ref();
    c.execute(
        "UPDATE pairings SET state = ?1, consumed = ?2, failed_attempts = ?3, peer_id = COALESCE(?4, peer_id), peer_pub = COALESCE(?5, peer_pub), peer_label = CASE WHEN ?4 IS NULL THEN peer_label ELSE ?6 END, pinned_ms = COALESCE(?7, pinned_ms), activated_ms = COALESCE(?8, activated_ms), ended_ms = COALESCE(?9, ended_ms), last_counter = ?10, last_seq = ?11, revoked_ms = CASE WHEN ?12 IS NULL THEN revoked_ms ELSE ?9 END, revoke_origin = COALESCE(?12, revoke_origin) WHERE id = ?13",
        params![
            w.state.as_str(),
            i64::from(w.consumed),
            i64::from(w.failed_attempts),
            pin.map(|p| p.peer_id.to_string()),
            pin.map(|p| p.peer_pub.as_str().to_owned()),
            pin.and_then(|p| p.label.as_ref().map(|l| l.as_str().to_owned())),
            pin.map(|p| p.pinned_ms),
            w.activated_ms,
            w.ended_ms,
            w.last_counter,
            w.last_seq,
            w.revoke.map(RevokeOrigin::as_str),
            stored.id
        ],
    )
    .map_err(backend)?;
    for g in &w.grants {
        c.execute(
            "INSERT INTO pairing_grants (pairing_id, direction, grant_id, responsibility_id, effect_class, not_after_ms, seq, owner_proof_ref, created_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                stored.id,
                g.direction.as_str(),
                g.grant_id.as_str(),
                g.responsibility_id,
                g.effect_class.as_str(),
                g.not_after_ms,
                g.seq,
                g.owner_proof_ref,
                g.created_ms
            ],
        )
        .map_err(backend)?;
    }
    if let Some(note) = &w.note {
        append_in(c, note)?;
    }
    Ok(())
}

fn pairing_row(r: &Row<'_>) -> rusqlite::Result<Res<StoredPairing>> {
    let id: i64 = r.get(0)?;
    let text = |n: usize| r.get::<_, String>(n);
    let opt = |n: usize| r.get::<_, Option<String>>(n);
    let bad = move |what: &str| corrupt(format!("pairing {id} has an unreadable {what}"));
    let (role, state, own_id, own_pub) = (text(1)?, text(2)?, text(3)?, text(4)?);
    let (own_nonce, offer_id, issuer_pub, code) = (opt(5)?, text(6)?, text(7)?, text(8)?);
    let (expires_ms, consumed, failed): (i64, i64, i64) = (r.get(9)?, r.get(10)?, r.get(11)?);
    let (peer_id, peer_pub, peer_label, endpoint) = (opt(12)?, opt(13)?, opt(14)?, opt(15)?);
    let (last_counter, last_seq, created_ms): (i64, i64, i64) =
        (r.get(16)?, r.get(17)?, r.get(18)?);
    let pinned_ms: Option<i64> = r.get(19)?;
    let (activated_ms, ended_ms, revoked_ms): (Option<i64>, Option<i64>, Option<i64>) =
        (r.get(20)?, r.get(21)?, r.get(22)?);
    let origin = opt(23)?;
    Ok((|| -> Res<StoredPairing> {
        let peer = match (peer_id, peer_pub, pinned_ms) {
            (None, None, None) => None,
            (Some(pid), Some(key), Some(at)) => Some(PinnedPeer {
                peer_id: PeerId::from_hex(&pid).ok_or_else(|| bad("peer id"))?,
                peer_pub: PublicKey::from_wire(&key).ok_or_else(|| bad("peer key"))?,
                label: match peer_label {
                    None => None,
                    Some(l) => Some(Label::from_wire(&l).ok_or_else(|| bad("peer label"))?),
                },
                pinned_ms: at,
            }),
            _ => return Err(bad("pin")),
        };
        let revoked = match (origin, revoked_ms) {
            (None, None) => None,
            (Some(o), Some(at)) => Some((
                RevokeOrigin::from_word(&o).ok_or_else(|| bad("revoke origin"))?,
                at,
            )),
            _ => return Err(bad("revocation")),
        };
        Ok(StoredPairing {
            id,
            role: Role::from_wire(&role).ok_or_else(|| bad("role"))?,
            state: PairingState::from_wire(&state)
                .filter(|s| *s != PairingState::Unpaired)
                .ok_or_else(|| bad("state"))?,
            own_id: PeerId::from_hex(&own_id).ok_or_else(|| bad("own id"))?,
            own_pub: PublicKey::from_wire(&own_pub).ok_or_else(|| bad("own key"))?,
            own_nonce: match own_nonce {
                None => None,
                Some(n) => Some(Nonce::from_wire(&n).ok_or_else(|| bad("nonce"))?),
            },
            offer_id: OfferId::from_wire(&offer_id).ok_or_else(|| bad("offer id"))?,
            issuer_pub: PublicKey::from_wire(&issuer_pub).ok_or_else(|| bad("issuer key"))?,
            code_sha256: code,
            expires_ms,
            consumed: match consumed {
                0 => false,
                1 => true,
                _ => return Err(bad("consumed flag")),
            },
            failed_attempts: u32::try_from(failed).map_err(|_| bad("attempt count"))?,
            peer,
            endpoint,
            last_counter,
            last_seq,
            created_ms,
            activated_ms,
            ended_ms,
            revoked,
        })
    })())
}

fn grant_row(r: &Row<'_>) -> rusqlite::Result<Res<StoredGrant>> {
    let id: i64 = r.get(0)?;
    let (pairing_id, direction, grant_id): (i64, String, String) =
        (r.get(1)?, r.get(2)?, r.get(3)?);
    let (responsibility_id, class): (String, String) = (r.get(4)?, r.get(5)?);
    let (not_after_ms, seq, created_ms): (i64, i64, i64) = (r.get(6)?, r.get(7)?, r.get(8)?);
    let bad = |what: &str| corrupt(format!("grant {id} has an unreadable {what}"));
    Ok((|| -> Res<StoredGrant> {
        Ok(StoredGrant {
            id,
            pairing_id,
            direction: GrantDirection::from_word(&direction).ok_or_else(|| bad("direction"))?,
            grant_id: OfferId::from_wire(&grant_id).ok_or_else(|| bad("grant id"))?,
            responsibility_id,
            effect_class: pairing::EffectClass::from_wire(&class)
                .ok_or_else(|| bad("effect class"))?,
            not_after_ms,
            seq,
            created_ms,
        })
    })())
}

fn slot_row(r: &Row<'_>) -> rusqlite::Result<Res<SlotBinding>> {
    let seq: i64 = r.get(0)?;
    let slot: String = r.get(1)?;
    let (pairing_id, bound_ms, unbound_ms): (Option<i64>, i64, Option<i64>) =
        (r.get(2)?, r.get(3)?, r.get(4)?);
    Ok(Node::from_name(&slot)
        .map(|slot| SlotBinding {
            seq,
            slot,
            pairing_id,
            bound_ms,
            unbound_ms,
        })
        .ok_or_else(|| corrupt(format!("slot binding {seq} names an unknown slot"))))
}
