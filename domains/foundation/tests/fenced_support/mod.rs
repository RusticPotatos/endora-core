//! The world around the fenced runtime for its tests (Slice 7c, work #300): a simulated fenced
//! target that keeps its own ground truth, a fact table, a content-addressed payload store and an
//! owner. Every value is synthetic. The target records, at the instant of every `submit`, what a
//! SEPARATE connection to the store file can see (intent, attempt, consumed authorization and the
//! binding), so a send made before the commit, or inside a transaction, is caught from outside.
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use endora_foundation::application::fenced::{
    CrashPoint, FencedPorts, FencedRuntime, Halt, OwnerConsole, TokenSource,
};
use endora_foundation::application::ports::{
    FencedTarget, PayloadStore, ProbeFault, TargetFault, TargetReply, TargetState, TargetStateKind,
    WorldFactProbe,
};
use endora_foundation::application::{Core, OwnerProof};
use endora_foundation::domain::fenced_policy::{FactStatus, FencedPolicy};
use endora_foundation::domain::responsibility::{Node, Raw, Responsibility};
use endora_foundation::infrastructure::{ManualClock, sha256_hex};
use serde_json::Value;

/// The owner token of every test Core (synthetic).
pub const OWNER_TOKEN: &str = concat!(
    "fedcba9876543210",
    "fedcba9876543210",
    "fedcba9876543210",
    "fedcba9876543210"
);
/// How many applied jobs the simulated target remembers.
pub const HISTORY_KEPT: usize = 16;

/// A decoded JSON value as the contract's `Raw` (integers stay integers, floats stay floats).
pub fn raw(v: &Value) -> Raw {
    match v {
        Value::Null => Raw::Null,
        Value::Bool(b) => Raw::Bool(*b),
        Value::Number(n) => n
            .as_i64()
            .map(Raw::Int)
            .or_else(|| n.as_f64().map(Raw::Float))
            .unwrap_or(Raw::Null),
        Value::String(s) => Raw::text(s),
        Value::Array(a) => Raw::List(a.iter().map(raw).collect()),
        Value::Object(o) => Raw::Map(o.iter().map(|(k, v)| (k.clone(), raw(v))).collect()),
    }
}

/// A copy of `doc` with the number at `path` replaced by NaN (JSON cannot hold one).
pub fn with_nan(doc: &Raw, path: &[String]) -> Raw {
    match (doc, path.split_first()) {
        (Raw::Map(pairs), Some((head, rest))) => Raw::Map(
            pairs
                .iter()
                .map(|(k, v)| {
                    if k == head {
                        if rest.is_empty() {
                            (k.clone(), Raw::Float(f64::NAN))
                        } else {
                            (k.clone(), with_nan(v, rest))
                        }
                    } else {
                        (k.clone(), v.clone())
                    }
                })
                .collect(),
        ),
        _ => doc.clone(),
    }
}

/// One certified fixture file of the offline proof (r300), byte for byte.
pub fn fixture(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/fenced")
        .join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

// ---------------------------------------------------------------------------------- the target

/// One port call, as the target saw it.
#[derive(Debug, Clone)]
pub struct Call {
    pub node: Node,
    pub kind: &'static str,
    pub job: Option<String>,
    pub lease: Option<i64>,
    pub at_ms: i64,
    pub sent_sha256: Option<String>,
    pub claimed_sha256: Option<String>,
    pub witness: Option<Witness>,
}

/// What a separate connection to the store saw at the instant of a `submit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Witness {
    pub intent_durable: bool,
    pub attempt_durable: bool,
    pub consumed_auth: bool,
    pub binding_ok: bool,
}

/// How the next `submit` misbehaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Script {
    Ok,
    Lost,
    Delayed(i64),
    AcceptTimeout,
    Garbled,
    BumpLease,
}

#[derive(Debug, Clone)]
struct Current {
    job: String,
    kind: TargetStateKind,
    detail: String,
}

struct Pending {
    due_ms: i64,
    job: String,
    sha: String,
    payload: Vec<u8>,
    lease: i64,
}

/// A fenced target with ground truth. It does not dedupe by job: a repeated job runs again.
pub struct SimTarget {
    pub target_id: String,
    clock: Arc<ManualClock>,
    db: PathBuf,
    reachable: Cell<bool>,
    high_water: Cell<i64>,
    current: RefCell<Option<Current>>,
    history: RefCell<Vec<(String, i64)>>,
    history_floor: Cell<i64>,
    pub applies: RefCell<BTreeMap<String, u32>>,
    pub stale_rejections: Cell<u32>,
    pub stale_accepted: Cell<u32>,
    pub calls: RefCell<Vec<Call>>,
    script: Cell<Script>,
    pending: RefCell<Vec<Pending>>,
    unreachable_after: Cell<bool>,
    /// When set, the target reports no history floor (it cannot say how far back it remembers).
    pub no_floor: Cell<bool>,
    /// When set, the clock jumps to this instant during the next `acquire` (a slow target call).
    pub set_clock_on_acquire: Cell<Option<i64>>,
}

impl SimTarget {
    pub fn new(target_id: &str, clock: Arc<ManualClock>, db: PathBuf) -> Self {
        Self {
            target_id: target_id.to_owned(),
            clock,
            db,
            reachable: Cell::new(true),
            high_water: Cell::new(0),
            current: RefCell::new(None),
            history: RefCell::new(Vec::new()),
            history_floor: Cell::new(0),
            applies: RefCell::new(BTreeMap::new()),
            stale_rejections: Cell::new(0),
            stale_accepted: Cell::new(0),
            calls: RefCell::new(Vec::new()),
            script: Cell::new(Script::Ok),
            pending: RefCell::new(Vec::new()),
            unreachable_after: Cell::new(false),
            no_floor: Cell::new(false),
            set_clock_on_acquire: Cell::new(None),
        }
    }

    fn now(&self) -> i64 {
        use endora_kernel::Clock as _;
        self.clock.now().unix_millis()
    }

    pub fn script(&self, s: Script) {
        self.script.set(s);
    }
    pub fn unreachable_after_next_submit(&self) {
        self.unreachable_after.set(true);
    }
    pub fn set_reachable(&self, flag: bool) {
        self.reachable.set(flag);
    }
    pub fn foreign_job(&self, job: &str) {
        *self.current.borrow_mut() = Some(Current {
            job: job.to_owned(),
            kind: TargetStateKind::Running,
            detail: String::new(),
        });
        self.remember(job, self.high_water.get());
        *self.applies.borrow_mut().entry(job.to_owned()).or_default() += 1;
    }
    pub fn complete(&self) {
        if let Some(c) = self.current.borrow_mut().as_mut() {
            if c.kind == TargetStateKind::Running {
                c.kind = TargetStateKind::Completed;
            }
        }
    }
    pub fn fault(&self, detail: &str) {
        if let Some(c) = self.current.borrow_mut().as_mut() {
            c.kind = TargetStateKind::Faulted;
            c.detail = detail.to_owned();
        }
    }
    pub fn clear(&self) {
        *self.current.borrow_mut() = None;
    }

    fn remember(&self, job: &str, lease: i64) {
        let mut h = self.history.borrow_mut();
        h.push((job.to_owned(), lease));
        while h.len() > HISTORY_KEPT {
            let (_, gone) = h.remove(0);
            self.history_floor
                .set(self.history_floor.get().max(gone + 1));
        }
    }

    /// Late deliveries that are now due obey the same fence and busy rules as any call.
    pub fn tick(&self) {
        let now = self.now();
        let due: Vec<Pending> = {
            let mut p = self.pending.borrow_mut();
            let (due, keep): (Vec<_>, Vec<_>) = p.drain(..).partition(|x| x.due_ms <= now);
            *p = keep;
            due
        };
        for d in due {
            let _ = self.apply(&d.job, &d.sha, &d.payload, d.lease);
        }
    }

    fn apply(&self, job: &str, sha: &str, payload: &[u8], lease: i64) -> TargetReply {
        if sha256_hex(payload) != sha {
            return TargetReply::Rejected { stale_token: false };
        }
        if self.current.borrow().is_some() {
            return TargetReply::Rejected { stale_token: false };
        }
        if lease < self.high_water.get() {
            self.stale_rejections.set(self.stale_rejections.get() + 1);
            return TargetReply::Rejected { stale_token: true };
        }
        *self.current.borrow_mut() = Some(Current {
            job: job.to_owned(),
            kind: TargetStateKind::Running,
            detail: String::new(),
        });
        self.remember(job, lease);
        *self.applies.borrow_mut().entry(job.to_owned()).or_default() += 1;
        TargetReply::Accepted
    }

    fn note(&self, node: Node, kind: &'static str) -> usize {
        let mut calls = self.calls.borrow_mut();
        calls.push(Call {
            node,
            kind,
            job: None,
            lease: None,
            at_ms: self.now(),
            sent_sha256: None,
            claimed_sha256: None,
            witness: None,
        });
        calls.len() - 1
    }

    /// What a separate connection to the store file sees for `job` right now.
    fn witness(&self, job: &str, payload: &[u8]) -> Witness {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        let count = |sql: &str| -> i64 { c.query_row(sql, [job], |r| r.get(0)).unwrap() };
        let intent = count(
            "SELECT COUNT(*) FROM responsibility_log WHERE kind = 'intent_written' AND dedupe_key = ?1",
        ) > 0;
        let attempt = count(
            "SELECT COUNT(*) FROM responsibility_log WHERE kind = 'effect_attempted' AND dedupe_key = ?1",
        ) > 0;
        let row: Option<(String, String, i64, Option<i64>)> = c
            .query_row(
                "SELECT p.target_id, p.payload_sha256, p.expires_ms, a.consumed_ms FROM fenced_previews p JOIN fenced_authorizations a ON a.preview_id = p.preview_id WHERE p.job_identity = ?1",
                [job],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .ok();
        let consumed = row.as_ref().is_some_and(|r| r.3.is_some());
        let binding = row.as_ref().is_some_and(|r| {
            r.0 == self.target_id && r.1 == sha256_hex(payload) && self.now() < r.2
        });
        Witness {
            intent_durable: intent,
            attempt_durable: attempt,
            consumed_auth: consumed,
            binding_ok: binding,
        }
    }

    pub fn current_kind(&self) -> Option<TargetStateKind> {
        self.current.borrow().as_ref().map(|c| c.kind)
    }

    pub fn submits_of(&self, job: &str) -> usize {
        self.calls
            .borrow()
            .iter()
            .filter(|c| c.kind == "submit" && c.job.as_deref() == Some(job))
            .count()
    }
}

/// What one node holds of the target: the three port methods, recorded with the caller.
pub struct NodeView<'a> {
    pub target: &'a SimTarget,
    pub node: Node,
}

impl FencedTarget for NodeView<'_> {
    fn acquire(&self) -> Result<i64, TargetFault> {
        let t = self.target;
        let i = t.note(self.node, "acquire");
        if let Some(ms) = t.set_clock_on_acquire.take() {
            t.clock.set(ms);
        }
        if !t.reachable.get() {
            return Err(TargetFault::Unreachable);
        }
        t.high_water.set(t.high_water.get() + 1);
        t.calls.borrow_mut()[i].lease = Some(t.high_water.get());
        Ok(t.high_water.get())
    }

    fn submit(
        &self,
        job_identity: &str,
        payload_sha256: &str,
        payload: &[u8],
        lease: i64,
    ) -> Result<TargetReply, TargetFault> {
        let t = self.target;
        let witness = t.witness(job_identity, payload);
        let i = t.note(self.node, "submit");
        {
            let mut calls = t.calls.borrow_mut();
            let c = &mut calls[i];
            c.job = Some(job_identity.to_owned());
            c.lease = Some(lease);
            c.sent_sha256 = Some(sha256_hex(payload));
            c.claimed_sha256 = Some(payload_sha256.to_owned());
            c.witness = Some(witness);
        }
        let script = t.script.replace(Script::Ok);
        if script == Script::BumpLease {
            t.high_water.set(t.high_water.get() + 1);
        }
        let outcome: Result<TargetReply, TargetFault> = match script {
            Script::Lost => Err(TargetFault::Timeout),
            Script::Delayed(ms) => {
                t.pending.borrow_mut().push(Pending {
                    due_ms: t.now() + ms,
                    job: job_identity.to_owned(),
                    sha: payload_sha256.to_owned(),
                    payload: payload.to_vec(),
                    lease,
                });
                Err(TargetFault::Timeout)
            }
            Script::AcceptTimeout => {
                let _ = t.apply(job_identity, payload_sha256, payload, lease);
                Err(TargetFault::Timeout)
            }
            Script::Garbled => {
                let _ = t.apply(job_identity, payload_sha256, payload, lease);
                Ok(TargetReply::Unrecognized)
            }
            Script::Ok | Script::BumpLease => {
                Ok(t.apply(job_identity, payload_sha256, payload, lease))
            }
        };
        if t.unreachable_after.replace(false) {
            t.reachable.set(false);
        }
        outcome
    }

    fn query_state(&self) -> Result<TargetState, TargetFault> {
        let t = self.target;
        t.note(self.node, "query_state");
        if !t.reachable.get() {
            return Err(TargetFault::Unreachable);
        }
        let cur = t.current.borrow();
        Ok(TargetState {
            kind: cur.as_ref().map_or(TargetStateKind::Idle, |c| c.kind),
            job_identity: cur.as_ref().map(|c| c.job.clone()),
            detail: cur.as_ref().map_or(String::new(), |c| c.detail.clone()),
            history: t.history.borrow().iter().map(|(j, _)| j.clone()).collect(),
            history_floor: (!t.no_floor.get()).then(|| t.history_floor.get()),
        })
    }
}

// ---------------------------------------------------------------------------------- facts, bytes

/// A fact is a value of a given age at probe time, or unknown with a reason. Unset is unknown.
#[derive(Default)]
pub struct SimProbe {
    table: RefCell<BTreeMap<String, Option<(Raw, i64)>>>,
    pub calls: Cell<u32>,
}

impl SimProbe {
    pub fn set(&self, name: &str, value: Raw, age_ms: i64) {
        self.table
            .borrow_mut()
            .insert(name.to_owned(), Some((value, age_ms)));
    }
    pub fn unknown(&self, name: &str) {
        self.table.borrow_mut().insert(name.to_owned(), None);
    }
    /// Sets facts from a fixture `{name: {value, age_ms} | {unknown}}` map.
    pub fn set_all(&self, facts: &Value) {
        for (name, spec) in facts.as_object().unwrap() {
            if spec.get("unknown").is_some() {
                self.unknown(name);
            } else {
                self.set(
                    name,
                    raw(&spec["value"]),
                    spec.get("age_ms").and_then(Value::as_i64).unwrap_or(0),
                );
            }
        }
    }
}

impl WorldFactProbe for SimProbe {
    fn probe(&self, name: &str, now_ms: i64) -> Result<FactStatus, ProbeFault> {
        self.calls.set(self.calls.get() + 1);
        match self.table.borrow().get(name) {
            Some(Some((v, age))) => Ok(FactStatus::Known {
                value: v.clone(),
                observed_ms: now_ms - age,
                source: "sim".to_owned(),
            }),
            Some(None) => Ok(FactStatus::Unknown {
                reason: "no-signal".to_owned(),
            }),
            None => Ok(FactStatus::Unknown {
                reason: "unset".to_owned(),
            }),
        }
    }
}

/// Content-addressed payload bytes; a test may tamper with them.
#[derive(Default)]
pub struct MemoryPayloads {
    pub data: RefCell<BTreeMap<String, Vec<u8>>>,
}

impl MemoryPayloads {
    pub fn tamper(&self, sha: &str, data: &[u8]) {
        self.data.borrow_mut().insert(sha.to_owned(), data.to_vec());
    }
}

impl PayloadStore for MemoryPayloads {
    fn get(&self, sha256: &str) -> Option<Vec<u8>> {
        self.data.borrow().get(sha256).cloned()
    }
    fn put(&self, sha256: &str, data: &[u8]) {
        self.data
            .borrow_mut()
            .insert(sha256.to_owned(), data.to_vec());
    }
}

/// Deterministic owner tokens for the tests (the real console draws from the operating system).
pub struct DetTokens {
    seed: String,
    n: Cell<u32>,
}

impl DetTokens {
    pub fn new(seed: &str) -> Self {
        Self {
            seed: seed.to_owned(),
            n: Cell::new(0),
        }
    }
}

impl TokenSource for DetTokens {
    fn next_token(&self) -> Option<String> {
        self.n.set(self.n.get() + 1);
        Some(sha256_hex(
            format!("{}|token|{}", self.seed, self.n.get()).as_bytes(),
        ))
    }
}

// ---------------------------------------------------------------------------------- the rig

/// One scenario's world: a file-backed Core with an enrolled owner and one fenced
/// responsibility, the simulated environment and a crash switch.
pub struct Rig {
    pub core: Core,
    pub clock: Arc<ManualClock>,
    pub dir: PathBuf,
    pub db: PathBuf,
    pub target: SimTarget,
    pub probe: SimProbe,
    pub payloads: MemoryPayloads,
    pub tokens: DetTokens,
    pub policy: FencedPolicy,
    pub rid: String,
    pub target_id: String,
    pub crash: Cell<Option<CrashPoint>>,
    pub issued: RefCell<Vec<String>>,
    acks: Cell<u32>,
}

impl Rig {
    /// A rig from a fixture document (`start_ms`, `responsibility`, `target_id`, `policy`, `facts`).
    pub fn from_fixture(name: &str, doc: &Value) -> Self {
        let start = doc["start_ms"].as_i64().unwrap();
        let res = &doc["responsibility"];
        Self::new(
            name,
            start,
            res["id"].as_str().unwrap(),
            res["cadence_ms"].as_i64().unwrap(),
            res["window_ms"].as_i64().unwrap(),
            doc["target_id"].as_str().unwrap(),
            &doc["policy"],
            &doc["facts"],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &str,
        start_ms: i64,
        rid: &str,
        cadence_ms: i64,
        window_ms: i64,
        target_id: &str,
        policy: &Value,
        facts: &Value,
    ) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("fenced-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let clock = Arc::new(ManualClock::new(start_ms));
        let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
        core.enroll_owner(OWNER_TOKEN).unwrap();
        let proof = core.authenticate_owner(OWNER_TOKEN).unwrap();
        core.add_responsibility(
            &proof,
            fenced_record(rid, start_ms, cadence_ms, window_ms, target_id),
        )
        .unwrap();
        let probe = SimProbe::default();
        probe.set_all(facts);
        Self {
            target: SimTarget::new(target_id, clock.clone(), db.clone()),
            core,
            clock,
            dir,
            db,
            probe,
            payloads: MemoryPayloads::default(),
            tokens: DetTokens::new(name),
            policy: FencedPolicy::from_raw(&raw(policy)).unwrap(),
            rid: rid.to_owned(),
            target_id: target_id.to_owned(),
            crash: Cell::new(None),
            issued: RefCell::new(Vec::new()),
            acks: Cell::new(0),
        }
    }

    pub fn now(&self) -> i64 {
        use endora_kernel::Clock as _;
        self.clock.now().unix_millis()
    }

    pub fn proof(&self) -> OwnerProof {
        self.core.authenticate_owner(OWNER_TOKEN).unwrap()
    }

    /// Arms a crash at `point`: the hook halts the runtime there once.
    pub fn arm(&self, point: CrashPoint) {
        self.crash.set(Some(point));
    }

    pub fn hook(&self) -> impl Fn(CrashPoint) -> Result<(), Halt> + '_ {
        move |p| {
            if self.crash.get() == Some(p) {
                self.crash.set(None);
                return Err(Halt);
            }
            Ok(())
        }
    }

    /// The runtime of `node` on a view of the target that records `node` as the caller.
    pub fn with_runtime<T>(&self, node: Node, f: impl FnOnce(&FencedRuntime<'_>) -> T) -> T {
        let view = NodeView {
            target: &self.target,
            node,
        };
        let hook = self.hook();
        let rt = FencedRuntime::new(
            self.core.store(),
            self.clock.as_ref(),
            FencedPorts {
                target: &view,
                probe: &self.probe,
                payloads: &self.payloads,
            },
            self.policy.clone(),
            &self.rid,
            node,
        )
        .unwrap()
        .with_hook(&hook);
        f(&rt)
    }

    pub fn primary<T>(&self, f: impl FnOnce(&FencedRuntime<'_>) -> T) -> T {
        self.with_runtime(Node::Primary, f)
    }

    pub fn watchdog<T>(&self, f: impl FnOnce(&FencedRuntime<'_>) -> T) -> T {
        self.with_runtime(Node::Watchdog, f)
    }

    pub fn console(&self) -> OwnerConsole<'_> {
        OwnerConsole::new(self.core.store(), self.clock.as_ref(), &self.tokens)
    }

    /// The owner authorizes one preview with a fresh ack; the token is remembered for the leak scan.
    pub fn authorize(&self, preview_id: &str) -> Result<String, &'static str> {
        let n = self.acks.get();
        self.acks.set(n + 1);
        let ack = format!(
            "ack-{}",
            &sha256_hex(format!("{n}|{preview_id}").as_bytes())[..16]
        );
        let token = self
            .console()
            .authorize(preview_id, &ack)
            .map_err(|e| e.code())?;
        self.issued.borrow_mut().push(token.clone());
        Ok(token)
    }

    pub fn set_clock(&self, ms: i64) {
        self.clock.set(ms);
        self.target.tick();
    }

    pub fn advance(&self, ms: i64) {
        self.clock.advance(ms);
        self.target.tick();
    }

    /// The job identity of a stored preview.
    pub fn job_of(&self, preview_id: &str) -> String {
        self.raw_conn()
            .query_row(
                "SELECT job_identity FROM fenced_previews WHERE preview_id = ?1",
                [preview_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    pub fn raw_conn(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        c
    }

    pub fn count(&self, sql: &str) -> i64 {
        self.raw_conn().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// Every TEXT cell of every table of the file, for the token-leak scan.
    pub fn all_text(&self) -> String {
        let c = self.raw_conn();
        let tables: Vec<String> = c
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let mut out = String::new();
        for t in tables {
            let mut s = c.prepare(&format!("SELECT * FROM {t}")).unwrap();
            let n = s.column_count();
            let mut rows = s.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                for i in 0..n {
                    if let rusqlite::types::ValueRef::Text(b) = r.get_ref(i).unwrap() {
                        out.push_str(&String::from_utf8_lossy(b));
                        out.push('\n');
                    }
                }
            }
        }
        out
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A fenced responsibility record (no takeover, duplicate bound 0, the target as its parameter).
pub fn fenced_record(
    rid: &str,
    first_ms: i64,
    cadence_ms: i64,
    window_ms: i64,
    target_id: &str,
) -> Responsibility {
    Responsibility::validate(&Raw::map(vec![
        ("responsibility_id", Raw::text(rid)),
        ("owner_node", Raw::text("node-primary")),
        ("watchdog_node", Raw::text("node-watchdog")),
        ("first_epoch_utc", Raw::Int(first_ms / 1000)),
        ("cadence_s", Raw::Int(cadence_ms / 1000)),
        ("window_s", Raw::Int(window_ms / 1000)),
        ("effect_class", Raw::text("fenced_consequential")),
        ("max_fault_duplicate_bound", Raw::Int(0)),
        ("takeover_allowed", Raw::Bool(false)),
        ("revoked", Raw::Bool(false)),
        (
            "slo_target",
            Raw::map(vec![
                ("coverage_permille", Raw::Int(1000)),
                ("freshness_max_s", Raw::Int(cadence_ms / 1000)),
                ("missed_run_budget", Raw::Int(0)),
            ]),
        ),
        ("params", Raw::map(vec![("target", Raw::text(target_id))])),
    ]))
    .unwrap()
}

/// The generic two-fact policy most runtime tests use (domain free).
pub fn generic_policy(ttl_ms: i64) -> Value {
    serde_json::json!({
        "authorization_ttl_ms": ttl_ms,
        "bounds": {"level": [0, 10]},
        "capacity_per_job": 2,
        "estimates": {"per_item": {"seconds": 5}},
        "max_jobs": 4,
        "observer_fact": {"expect": "alive", "max_age_ms": 120000, "name": "observer"},
        "profile_ref": "profile-x",
        "required_facts": [{"expect": "ready", "max_age_ms": 60000, "name": "state"}],
        "risks": ["cannot be undone by this runtime"],
        "scrub": {
            "directive_rules": [{"kind": "substring", "text": "$("}],
            "executable_fields": ["hook"],
            "max_depth": 8,
            "max_items": 16
        }
    })
}

pub fn generic_facts() -> Value {
    serde_json::json!({
        "state": {"age_ms": 1000, "value": "ready"},
        "observer": {"age_ms": 1000, "value": "alive"}
    })
}

/// A request of `n` one-unit items with `level` 5.
pub fn generic_artifact(n: usize) -> Raw {
    let items: Vec<Value> = (0..n)
        .map(|i| serde_json::json!({"id": format!("i{i}"), "units": 1}))
        .collect();
    raw(&serde_json::json!({"items": items, "params": {"level": 5}}))
}

/// The first slot of the generic rig (whole seconds as ms).
pub const GENERIC_START_MS: i64 = 1_800_000_000_000;

/// A generic rig: one-hour cadence, one-hour window, the given TTL.
pub fn generic_rig(name: &str, ttl_ms: i64) -> Rig {
    Rig::new(
        name,
        GENERIC_START_MS,
        "fenced-one",
        3_600_000,
        3_600_000,
        "target-one",
        &generic_policy(ttl_ms),
        &generic_facts(),
    )
}
