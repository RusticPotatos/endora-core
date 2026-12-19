//! Shared fixtures for the responsibility tests (ADR 0158): a Core on a fixed manual clock with
//! an enrolled owner, and responsibility records built through the 7b.1 validator. Every value is
//! synthetic.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;

use endora_foundation::application::{Core, OccurrenceEvent, OwnerProof};
use endora_foundation::domain::responsibility::{
    ClosureState, Node, Raw, Reason, RecordKind, Responsibility, ResponsibilityId,
};
use endora_foundation::infrastructure::ManualClock;

/// The first slot of every fixture responsibility, in whole seconds.
pub const FIRST_S: i64 = 1_799_539_200;
/// The fixture clock starts one second before the first slot.
pub const START_MS: i64 = FIRST_S * 1000 - 1000;
/// One hour between slots.
pub const CADENCE_S: i64 = 3600;
/// Ten minutes of window.
pub const WINDOW_S: i64 = 600;

pub const TOKEN: &str = concat!(
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef"
);

pub struct Lab {
    pub core: Core,
    pub clock: Arc<ManualClock>,
    pub dir: PathBuf,
    pub db: PathBuf,
}

impl Lab {
    /// A file-backed Core (so raw SQLite can inspect and attack the same file).
    pub fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("resp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let clock = Arc::new(ManualClock::new(START_MS));
        let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
        core.enroll_owner(TOKEN).unwrap();
        Self {
            core,
            clock,
            dir,
            db,
        }
    }

    pub fn proof(&self) -> OwnerProof {
        self.core.authenticate_owner(TOKEN).unwrap()
    }

    /// Moves the clock to `ms` (absolute).
    pub fn at(&self, ms: i64) {
        use endora_kernel::Clock as _;
        let now = self.clock.now().unix_millis();
        assert!(ms >= now, "the fixture clock only moves forward");
        self.clock.set(ms);
    }

    pub fn raw(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        c
    }

    pub fn count(&self, sql: &str) -> i64 {
        self.raw().query_row(sql, [], |r| r.get(0)).unwrap()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A raw responsibility record with the fixture schedule; `edit` may change any field.
pub fn record_raw(id: &str, edit: impl FnOnce(&mut Vec<(String, Raw)>)) -> Raw {
    let mut pairs: Vec<(String, Raw)> = vec![
        ("responsibility_id".into(), Raw::text(id)),
        ("owner_node".into(), Raw::text("node-primary")),
        ("watchdog_node".into(), Raw::text("node-watchdog")),
        ("first_epoch_utc".into(), Raw::Int(FIRST_S)),
        ("cadence_s".into(), Raw::Int(CADENCE_S)),
        ("window_s".into(), Raw::Int(WINDOW_S)),
        ("effect_class".into(), Raw::text("idempotent_informational")),
        ("max_fault_duplicate_bound".into(), Raw::Int(1)),
        ("takeover_allowed".into(), Raw::Bool(true)),
        ("revoked".into(), Raw::Bool(false)),
        (
            "slo_target".into(),
            Raw::map(vec![
                ("coverage_permille", Raw::Int(1000)),
                ("freshness_max_s", Raw::Int(7200)),
                ("missed_run_budget", Raw::Int(0)),
            ]),
        ),
        (
            "params".into(),
            Raw::map(vec![
                ("source", Raw::text("feed")),
                ("channel", Raw::text("chat")),
            ]),
        ),
    ];
    edit(&mut pairs);
    Raw::Map(pairs)
}

pub fn set(pairs: &mut [(String, Raw)], key: &str, value: Raw) {
    for (k, v) in pairs.iter_mut() {
        if k == key {
            *v = value;
            return;
        }
    }
    panic!("no field {key}");
}

pub fn record(id: &str) -> Responsibility {
    Responsibility::validate(&record_raw(id, |_| {})).unwrap()
}

pub fn rid(id: &str) -> ResponsibilityId {
    ResponsibilityId::from_text(id).unwrap()
}

/// The slot `k` of the fixture schedule, in whole seconds.
pub const fn slot(k: i64) -> i64 {
    FIRST_S + k * CADENCE_S
}

/// An occurrence-level event with no state, reason or detail.
pub fn event(id: &str, k: i64, kind: RecordKind) -> OccurrenceEvent {
    OccurrenceEvent {
        responsibility: Some(rid(id)),
        scheduled_epoch_s: Some(slot(k)),
        kind,
        state: None,
        reason: None,
        dedupe_key: None,
        fence_token: None,
        detail: std::collections::BTreeMap::new(),
    }
}

pub fn closure(id: &str, k: i64, state: ClosureState, reason: Reason) -> OccurrenceEvent {
    OccurrenceEvent {
        state: Some(state),
        reason: Some(reason),
        ..event(id, k, RecordKind::OccurrenceClosed)
    }
}

pub fn heartbeat() -> OccurrenceEvent {
    OccurrenceEvent {
        responsibility: None,
        scheduled_epoch_s: None,
        ..event("x", 0, RecordKind::Heartbeat)
    }
}

/// An informational effect intent, attempt or confirmation on key `key`.
pub fn effect(id: &str, k: i64, kind: RecordKind, key: &str) -> OccurrenceEvent {
    let mut e = event(id, k, kind);
    e.dedupe_key = Some(key.to_owned());
    if kind == RecordKind::IntentWritten {
        e.detail
            .insert("scope".into(), serde_json::Value::from("effect"));
    }
    if matches!(
        kind,
        RecordKind::EffectAttempted | RecordKind::EffectConfirmed
    ) {
        e.detail.insert("no".into(), serde_json::Value::from(1));
        e.detail
            .insert("channel".into(), serde_json::Value::from("chat"));
    }
    e
}

/// The occurrence-scope intent the owner writes when it starts an occurrence.
pub fn occurrence_intent(id: &str, k: i64) -> OccurrenceEvent {
    let mut e = event(id, k, RecordKind::IntentWritten);
    e.detail
        .insert("scope".into(), serde_json::Value::from("occurrence"));
    e.detail
        .insert("takeover".into(), serde_json::Value::from(false));
    e
}

pub const PRIMARY: Node = Node::Primary;
pub const WATCHDOG: Node = Node::Watchdog;
