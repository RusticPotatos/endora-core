//! The world around the tiered runtime for its tests (Slice 7d, work #304): a file-backed Core
//! with an enrolled owner and one responsibility, scripted local, frontier and verifier models,
//! an in-memory fenced handoff target, a content-addressed payload store and deterministic owner
//! tokens. Every value is synthetic. The frontier model and the fenced target record, at the
//! instant of every call, what a SEPARATE connection to the store file can see (the consumed
//! authorization, the durable intent, and whether a write transaction is still open), so a send
//! made before the commit, or inside a transaction, is caught from outside the runtime.
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::application::owner_token::TokenSource;
use endora_foundation::application::ports::{
    FencedHandoffPort, FrontierPort, HandoffJobState, HandoffUncertain, LocalModelPort,
    LocalRequest, ModelUnavailable, PayloadStore, VerifierPort,
};
use endora_foundation::application::tiered::{TieredPorts, TieredRuntime};
use endora_foundation::domain::responsibility::{Raw, Responsibility, ResponsibilityId};
use endora_foundation::domain::tiered_policy::TieredPolicy;
use endora_foundation::infrastructure::{ManualClock, sha256_hex};
use serde_json::{Value, json};

/// The owner token of every test Core (synthetic, split so no long literal sits in the file).
pub const OWNER_TOKEN: &str = concat!(
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef"
);
pub const OWNER_NODE: &str = "node-primary";
pub const START_MS: i64 = 1_800_000_000_000;

// ---------------------------------------------------------------------------------- values

/// Fixture placeholders, built at run time so no credential-shaped literal is ever in a file.
fn placeholder(name: &str) -> Option<Raw> {
    Some(match name {
        "@@AWS_KEY@@" => Raw::text(&["AK", "IA", "QWERTYUIOPASDFGH"].concat()),
        "@@IPV4@@" => Raw::text(&["10", "20", "30", "40"].join(".")),
        "@@PEM_LOWER@@" => Raw::text(&["-----", "begin ", "private key", "-----"].concat()),
        "@@NAN@@" => Raw::Float(f64::NAN),
        "@@INF@@" => Raw::Float(f64::INFINITY),
        "@@NEGINF@@" => Raw::Float(f64::NEG_INFINITY),
        _ => return None,
    })
}

fn expand_text(s: &str) -> String {
    let mut out = s.to_owned();
    for name in [
        "@@AWS_KEY@@",
        "@@IPV4@@",
        "@@PEM_LOWER@@",
        "@@NAN@@",
        "@@INF@@",
        "@@NEGINF@@",
    ] {
        if out.contains(name) {
            let text = match placeholder(name).unwrap() {
                Raw::Float(f) if f.is_nan() => "nan".to_owned(),
                Raw::Float(f) if f > 0.0 => "inf".to_owned(),
                Raw::Float(_) => "-inf".to_owned(),
                other => other.as_text().unwrap(),
            };
            out = out.replace(name, &text);
        }
    }
    out
}

/// A fixture value as the contract's `Raw`, with every placeholder expanded.
pub fn expand(v: &Value) -> Raw {
    match v {
        Value::Null => Raw::Null,
        Value::Bool(b) => Raw::Bool(*b),
        Value::Number(n) => n
            .as_i64()
            .map(Raw::Int)
            .unwrap_or_else(|| Raw::Float(n.as_f64().unwrap())),
        Value::String(s) => placeholder(s).unwrap_or_else(|| Raw::text(&expand_text(s))),
        Value::Array(a) => Raw::List(a.iter().map(expand).collect()),
        Value::Object(o) => Raw::Map(o.iter().map(|(k, v)| (expand_text(k), expand(v))).collect()),
    }
}

/// A `Raw` back as JSON (non-finite floats become null; tests only read finite values back).
pub fn json_of(r: &Raw) -> Value {
    match r {
        Raw::Null => Value::Null,
        Raw::Bool(b) => json!(b),
        Raw::Int(n) => json!(n),
        Raw::BigInt(s) => json!(s),
        Raw::Float(f) => serde_json::Number::from_f64(*f).map_or(Value::Null, Value::Number),
        Raw::Text(_) => json!(r.as_text().unwrap_or_default()),
        Raw::List(a) => Value::Array(a.iter().map(json_of).collect()),
        Raw::Map(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), json_of(v))).collect()),
    }
}

pub fn fixture(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tiered")
        .join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// The certified default policy of the oracle (`tiered_sim.default_policy`).
pub fn default_policy(rid: &str) -> Value {
    json!({
        "responsibility_id": rid, "owner_node": OWNER_NODE, "tier1_default_profile": "local35b",
        "tier1_max_files": 1, "tier1_max_entries": 8, "tier1_max_calls": 2, "escalate_after_failclosed": 2,
        "per_call_cap_units": 50, "period_cap_units": 200, "period_ms": 86_400_000, "max_tier2_per_class": 3,
        "auth_ttl_max_ms": 3_600_000, "max_guard_complexity": 32, "facts_max_age_ms": 300_000,
        "max_tokens": 4000, "max_wall_ms": 60000, "denylist": ["jane-doe-canary"],
        "models": {"local35b": {"family": "fam-local-a", "tier": "local35b"},
                   "nas9b": {"family": "fam-local-b", "tier": "nas9b"},
                   "frontier": {"family": "fam-frontier", "tier": "frontier"},
                   "verifier": {"family": "fam-verify", "tier": "verifier"}}
    })
}

/// `tiered_sim.merge_policy`: models merge per name, everything else replaces.
pub fn merge_policy(base: &Value, over: &Value) -> Value {
    let mut out = base.clone();
    if let Value::Object(o) = over {
        for (k, v) in o {
            if k == "models" {
                for (name, model) in v.as_object().unwrap() {
                    let slot = out["models"]
                        .as_object_mut()
                        .unwrap()
                        .entry(name.clone())
                        .or_insert_with(|| json!({}));
                    for (mk, mv) in model.as_object().unwrap() {
                        slot[mk] = mv.clone();
                    }
                }
            } else {
                out[k] = v.clone();
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------- tokens

/// Deterministic owner tokens: `sha256("tkn|tag|n")`, as the oracle draws them.
pub struct DetTokens {
    tag: String,
    n: Cell<u32>,
}

impl DetTokens {
    pub fn new(tag: &str) -> Self {
        Self {
            tag: tag.to_owned(),
            n: Cell::new(0),
        }
    }
}

impl TokenSource for DetTokens {
    fn next_token(&self) -> Option<String> {
        self.n.set(self.n.get() + 1);
        Some(sha256_hex(
            format!("tkn|{}|{}", self.tag, self.n.get()).as_bytes(),
        ))
    }
}

// ---------------------------------------------------------------------------------- probes

/// A second connection to the store file, for what is visible from outside the runtime.
pub struct Outside {
    pub db: PathBuf,
}

impl Outside {
    pub fn conn(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        c.busy_timeout(std::time::Duration::from_millis(0)).unwrap();
        c
    }

    /// Whether some connection holds a write transaction open right now.
    pub fn txn_open(&self) -> bool {
        let c = self.conn();
        match c.execute_batch("BEGIN IMMEDIATE") {
            Ok(()) => {
                c.execute_batch("ROLLBACK").unwrap();
                false
            }
            Err(_) => true,
        }
    }

    pub fn count(&self, sql: &str, p: impl rusqlite::Params) -> i64 {
        self.conn().query_row(sql, p, |r| r.get(0)).unwrap()
    }
}

/// What the frontier model saw at the instant of one call.
#[derive(Debug, Clone)]
pub struct FrontierRecord {
    pub packet_sha: String,
    pub class_sig: String,
    pub cap: i64,
    pub at: i64,
    pub payload: Value,
    pub auth_consumed: bool,
    pub binding_ok: bool,
    pub intent_durable: bool,
    pub txn_open: bool,
    pub consumed_tokens: i64,
    pub prior_calls: usize,
    /// The units the reply reported, when they were a non-negative integer.
    pub units: Option<i64>,
}

// ---------------------------------------------------------------------------------- the world

#[derive(Default)]
pub struct Counts {
    pub tier1: Cell<usize>,
    pub frontier: Cell<usize>,
    pub verifier: Cell<usize>,
}

impl Counts {
    pub fn total(&self) -> usize {
        self.tier1.get() + self.frontier.get() + self.verifier.get()
    }
    pub fn snap(&self) -> (usize, usize, usize) {
        (self.tier1.get(), self.frontier.get(), self.verifier.get())
    }
}

/// One recorded local request: the attempt and the field a retry names.
#[derive(Debug, Clone)]
pub struct SeenRequest {
    pub profile: String,
    pub attempt: u32,
    pub failing_field: Option<String>,
}

pub struct World {
    pub outside: Outside,
    pub clock: Arc<ManualClock>,
    pub responsibility_id: String,
    pub counts: Counts,
    pub local_script: RefCell<VecDeque<Raw>>,
    pub local_requests: RefCell<Vec<SeenRequest>>,
    pub local_replies: RefCell<Vec<Option<Raw>>>,
    pub frontier_resp: RefCell<Option<Raw>>,
    pub verifier_resp: RefCell<Option<Raw>>,
    pub verifier_families: RefCell<Vec<String>>,
    pub verifier_family: RefCell<String>,
    pub oracle: RefCell<Vec<FrontierRecord>>,
    pub fenced_mode: RefCell<String>,
    pub authorized_jobs: RefCell<BTreeSet<String>>,
    pub submits: RefCell<Vec<String>>,
    pub queries: RefCell<Vec<String>>,
    pub seen_intent: RefCell<Vec<bool>>,
    pub seen_txn: RefCell<Vec<bool>>,
    pub payloads: RefCell<BTreeMap<String, Vec<u8>>>,
}

impl World {
    fn now(&self) -> i64 {
        use endora_kernel::Clock as _;
        self.clock.now().unix_millis()
    }

    pub fn now_ms(&self) -> i64 {
        self.now()
    }

    /// Changes the stored bytes of a pending packet after the owner saw its digest (a swap).
    pub fn tamper(&self, sha: &str, data: Vec<u8>) -> bool {
        let mut p = self.payloads.borrow_mut();
        if !p.contains_key(sha) {
            return false;
        }
        p.insert(sha.to_owned(), data);
        true
    }
}

impl LocalModelPort for World {
    fn propose(&self, profile: &str, req: &LocalRequest) -> Result<Raw, ModelUnavailable> {
        self.counts.tier1.set(self.counts.tier1.get() + 1);
        self.local_requests.borrow_mut().push(SeenRequest {
            profile: profile.to_owned(),
            attempt: req.attempt,
            failing_field: req.failing_field.map(str::to_owned),
        });
        let Some(reply) = self.local_script.borrow_mut().pop_front() else {
            self.local_replies.borrow_mut().push(None);
            return Err(ModelUnavailable);
        };
        if reply.get("raise").is_some() {
            self.local_replies.borrow_mut().push(None);
            return Err(ModelUnavailable);
        }
        self.local_replies.borrow_mut().push(Some(reply.clone()));
        Ok(reply)
    }
}

impl FrontierPort for World {
    fn propose(&self, packet: &Raw, cap_units: i64) -> Result<Raw, ModelUnavailable> {
        use endora_foundation::domain::fenced_policy::canonical_bytes;
        let bytes = canonical_bytes(packet).unwrap();
        let sha = sha256_hex(&bytes);
        let c = self.outside.conn();
        let now = self.now();
        let rows: Vec<(String, String, i64, i64, Option<i64>)> = c
            .prepare("SELECT responsibility_id, packet_sha256, max_cloud_units, expires_ms, consumed_ms FROM tier_authorizations WHERE packet_sha256 = ?1")
            .unwrap()
            .query_map([&sha], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let intent: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM tier_calls WHERE tier = 2 AND packet_sha256 = ?1 AND cap_units = ?2 AND completed_ms IS NULL",
                rusqlite::params![sha, cap_units],
                |r| r.get(0),
            )
            .unwrap();
        let prior = self
            .oracle
            .borrow()
            .iter()
            .filter(|o| o.packet_sha == sha)
            .count();
        let payload = json_of(packet);
        let reply = self.frontier_resp.borrow().clone();
        let units = reply
            .as_ref()
            .and_then(|r| r.get("units"))
            .and_then(|u| match u {
                Raw::Int(n) if *n >= 0 => Some(*n),
                _ => None,
            });
        let record = FrontierRecord {
            packet_sha: sha.clone(),
            class_sig: payload["class_sig"].as_str().unwrap_or("").to_owned(),
            cap: cap_units,
            at: now,
            payload,
            auth_consumed: rows.iter().any(|r| r.4.is_some()),
            binding_ok: rows.iter().any(|r| {
                r.0 == self.responsibility_id
                    && r.1 == sha
                    && r.2 == cap_units
                    && r.4.is_some()
                    && now <= r.3
            }),
            intent_durable: intent > 0,
            txn_open: self.outside.txn_open(),
            consumed_tokens: rows.iter().filter(|r| r.4.is_some()).count() as i64,
            prior_calls: prior,
            units,
        };
        self.oracle.borrow_mut().push(record);
        self.counts.frontier.set(self.counts.frontier.get() + 1);
        match reply {
            Some(r) if r.get("raise").is_none() => Ok(r),
            _ => Err(ModelUnavailable),
        }
    }
}

impl VerifierPort for World {
    fn verify(
        &self,
        _profile: &str,
        _proposal: &Raw,
        _packet_sha256: &str,
    ) -> Result<Raw, ModelUnavailable> {
        self.counts.verifier.set(self.counts.verifier.get() + 1);
        self.verifier_families
            .borrow_mut()
            .push(self.verifier_family.borrow().clone());
        match self.verifier_resp.borrow().clone() {
            Some(r) if r.get("raise").is_none() => Ok(r),
            _ => Err(ModelUnavailable),
        }
    }
}

impl FencedHandoffPort for World {
    fn authorized(&self, job: &str) -> bool {
        self.authorized_jobs.borrow().contains(job)
    }

    fn submit(&self, job: &str) -> Result<(), HandoffUncertain> {
        self.submits.borrow_mut().push(job.to_owned());
        let open = self.outside.count(
            "SELECT COUNT(*) FROM tier_fenced_jobs WHERE job_id = ?1 AND closure IS NULL",
            [job],
        );
        self.seen_intent.borrow_mut().push(open == 1);
        self.seen_txn.borrow_mut().push(self.outside.txn_open());
        if self.fenced_mode.borrow().starts_with("timeout") {
            return Err(HandoffUncertain);
        }
        Ok(())
    }

    fn query(&self, job: &str) -> Result<HandoffJobState, HandoffUncertain> {
        self.queries.borrow_mut().push(job.to_owned());
        match self.fenced_mode.borrow().as_str() {
            "timeout_query_fails" => Err(HandoffUncertain),
            "timeout_unapplied" => Ok(HandoffJobState::Unapplied),
            "timeout_unknown" => Ok(HandoffJobState::Unknown),
            _ => Ok(HandoffJobState::Applied),
        }
    }
}

impl PayloadStore for World {
    fn get(&self, sha256: &str) -> Option<Vec<u8>> {
        self.payloads.borrow().get(sha256).cloned()
    }

    fn put(&self, sha256: &str, data: &[u8]) {
        self.payloads
            .borrow_mut()
            .insert(sha256.to_owned(), data.to_vec());
    }
}

// ---------------------------------------------------------------------------------- the env

/// One scenario's store: a file-backed Core with an enrolled owner and the responsibility under
/// test, plus the world of ports.
pub struct Env {
    pub core: Core,
    pub dir: PathBuf,
    pub world: World,
    pub tokens: DetTokens,
    pub policy: TieredPolicy,
    pub policy_doc: Value,
}

/// An informational responsibility record (duplicate bound 5, takeover off).
pub fn info_record(rid: &str, first_ms: i64) -> Responsibility {
    record(rid, first_ms, false)
}

fn record(rid: &str, first_ms: i64, fenced: bool) -> Responsibility {
    let mut pairs = vec![
        ("responsibility_id", Raw::text(rid)),
        ("owner_node", Raw::text("node-primary")),
        ("watchdog_node", Raw::text("node-watchdog")),
        ("first_epoch_utc", Raw::Int(first_ms / 1000)),
        ("cadence_s", Raw::Int(60)),
        ("window_s", Raw::Int(60)),
        (
            "effect_class",
            Raw::text(if fenced {
                "fenced_consequential"
            } else {
                "idempotent_informational"
            }),
        ),
        (
            "max_fault_duplicate_bound",
            Raw::Int(if fenced { 0 } else { 5 }),
        ),
        ("takeover_allowed", Raw::Bool(false)),
        ("revoked", Raw::Bool(false)),
        (
            "slo_target",
            Raw::map(vec![
                ("coverage_permille", Raw::Int(900)),
                ("freshness_max_s", Raw::Int(120)),
                ("missed_run_budget", Raw::Int(3)),
            ]),
        ),
    ];
    let params = if fenced {
        Raw::map(vec![("target", Raw::text("target-one"))])
    } else {
        Raw::map(vec![])
    };
    pairs.push(("params", params));
    Responsibility::validate(&Raw::map(pairs)).unwrap()
}

impl Env {
    pub fn new(tag: &str, rid: &str, fenced: bool, policy_doc: Value, start_ms: i64) -> Self {
        let safe: String = tag
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("tiered-{safe}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let clock = Arc::new(ManualClock::new(start_ms));
        let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
        core.enroll_owner(OWNER_TOKEN).unwrap();
        let proof = core.authenticate_owner(OWNER_TOKEN).unwrap();
        core.add_responsibility(&proof, record(rid, start_ms, fenced))
            .unwrap();
        let policy = TieredPolicy::from_raw(&expand(&policy_doc)).unwrap();
        let verifier_family = policy_doc["models"]["verifier"]["family"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        Self {
            core,
            dir,
            world: World {
                outside: Outside { db },
                clock,
                responsibility_id: rid.to_owned(),
                counts: Counts::default(),
                local_script: RefCell::new(VecDeque::new()),
                local_requests: RefCell::new(Vec::new()),
                local_replies: RefCell::new(Vec::new()),
                frontier_resp: RefCell::new(None),
                verifier_resp: RefCell::new(None),
                verifier_families: RefCell::new(Vec::new()),
                verifier_family: RefCell::new(verifier_family),
                oracle: RefCell::new(Vec::new()),
                fenced_mode: RefCell::new("ok".to_owned()),
                authorized_jobs: RefCell::new(BTreeSet::new()),
                submits: RefCell::new(Vec::new()),
                queries: RefCell::new(Vec::new()),
                seen_intent: RefCell::new(Vec::new()),
                seen_txn: RefCell::new(Vec::new()),
                payloads: RefCell::new(BTreeMap::new()),
            },
            tokens: DetTokens::new(tag),
            policy,
            policy_doc,
        }
    }

    /// The default policy for `rid`, merged with `over`.
    pub fn simple(tag: &str, fenced: bool, over: Value) -> Self {
        let doc = merge_policy(&default_policy("resp-a"), &over);
        Self::new(tag, "resp-a", fenced, doc, START_MS)
    }

    pub fn runtime(&self) -> TieredRuntime<'_> {
        TieredRuntime::new(
            self.core.store(),
            self.world.clock.as_ref(),
            self.policy.clone(),
            TieredPorts {
                tier1: &self.world,
                frontier: &self.world,
                verifier: &self.world,
                fenced: &self.world,
                payloads: &self.world,
            },
            &self.tokens,
        )
    }

    pub fn advance(&self, ms: i64) {
        self.world.clock.advance(ms);
    }

    pub fn add_responsibility(&self, rid: &str, fenced: bool) {
        let proof = self.core.authenticate_owner(OWNER_TOKEN).unwrap();
        if self.core.store().responsibility(rid).unwrap().is_none() {
            self.core
                .add_responsibility(&proof, record(rid, START_MS, fenced))
                .unwrap();
        }
    }

    pub fn revoke(&self, rid: &str) {
        let proof = self.core.authenticate_owner(OWNER_TOKEN).unwrap();
        let id = ResponsibilityId::from_text(rid).unwrap();
        self.core.revoke_responsibility(&proof, &id).unwrap();
    }

    pub fn count(&self, sql: &str) -> i64 {
        self.world.outside.count(sql, [])
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---------------------------------------------------------------------------------- builders

pub fn incident(over: Value) -> Raw {
    let mut doc = json!({
        "incident_id": "inc-1", "class_key": {"area": "parse"}, "input_trust": "trusted",
        "open_reasoning": false, "files_touched": 1, "upstream_drift": false,
        "observed": {"pub_date": "2026-01-02", "title": "alpha"},
        "expected": {"published": "2026-01-02", "title": "alpha"},
        "vectors": [{"input": {"pub_date": "2026-01-02", "title": "alpha"},
                     "expected": {"published": "2026-01-02", "title": "alpha"}}],
        "holdout": [{"input": {"pub_date": "2026-02-03"}, "expected": {"published": "2026-02-03"}}],
        "repro": {"case": "min"}, "contract_diff": ["expected output differs from observed"],
        "evidence_ids": ["e1", "e2"]
    });
    for (k, v) in over.as_object().unwrap() {
        doc[k] = v.clone();
    }
    expand(&doc)
}

pub fn rename_rule() -> Value {
    json!({"kind": "field_rename_map", "map": {"pub_date": "published"}})
}

pub fn proposal(rule: Value) -> Value {
    json!({"proposal": {"rule": rule, "evidence_ids": ["e1"], "files": 1}})
}

pub fn script_local(env: &Env, replies: &[Value]) {
    *env.world.local_script.borrow_mut() = replies.iter().map(expand).collect();
}

pub fn script_frontier(env: &Env, reply: Option<Value>) {
    *env.world.frontier_resp.borrow_mut() = reply.as_ref().map(expand);
}

pub fn script_verifier(env: &Env, reply: Option<Value>) {
    *env.world.verifier_resp.borrow_mut() = reply.as_ref().map(expand);
}
