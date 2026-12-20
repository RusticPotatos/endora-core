//! Slice 7h (work #328, certified design #326): the production handoff from the tiered runtime
//! (`TieredRuntime::handoff_fenced`) through `TransitionRuntimeHandoff` and the state-transition
//! arm (`TransitionRuntime`) to the home-automation target (`EntityServiceTarget` over
//! `HaClient`), driven end to end against the ephemeral loopback mock of `ha_support`.
//!
//! T1 replays the 101 certified golden scenarios (`fixtures/slice7h`, copied byte for byte from
//! the #326 corpus) and compares every step code, closure, POST count, store count and leak scan
//! with the hand-written expectations. The other tests name one finding or gate each (F1 to F5,
//! G11, G12, R1 to R6, T2 to T10 of the design). A crash is a panic at the named point: the
//! store is reopened from its file (an open transaction rolls back), every volatile grant is
//! lost and the mock (the world) keeps what it was told. Every entity, token and value is
//! synthetic; secrets are built at run time.

mod ha_support;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::time::Duration;

use endora_foundation::application::Core;
use endora_foundation::application::fenced::{
    CrashPoint, FencedError, Halt, OwnerConsole, REVOKED_IN_FLIGHT, TokenSource, TransitionPorts,
    TransitionRuntime, TransitionSettings,
};
use endora_foundation::application::ports::{
    FencedHandoffPort, FrontierPort, HandoffJobState, HandoffRefusal, HandoffUncertain,
    LocalModelPort, LocalRequest, Marker, ModelUnavailable, ObservedState, StateTransitionTarget,
    TransitionFault, TransitionReply, VerifierPort, WorldFactProbe,
};
use endora_foundation::application::tiered::{
    HandoffTarget, TieredError, TieredPorts, TieredRuntime, TransitionRuntimeHandoff, tier_job_id,
};
use endora_foundation::domain::fenced_policy::FactStatus;
use endora_foundation::domain::responsibility::{Node, Raw, Responsibility};
use endora_foundation::domain::tiered_policy::TieredPolicy;
use endora_foundation::infrastructure::{ManualClock, Store, sha256_hex};
use endora_foundation_observe::ha::{
    EntityServiceTarget, HaActionPlanner, HaClient, HaPolicy, LocalHostUrl, TokenFile,
};
use serde_json::{Value, json};

use ha_support::{GetMode, MockHa, Payloads, Plan, Reply, raw};

const T0: i64 = 1_800_000_000_000;
const START_NOW: i64 = T0 + 10_400;
const CREATED_MS: i64 = T0 - 86_400_000;
const RID: &str = "thermo-lab";
const LAB: &str = "climate.lab";
const DEN: &str = "climate.den";
const OWNER: &str = concat!(
    "a1b2c3d4e5f60718",
    "a1b2c3d4e5f60718",
    "a1b2c3d4e5f60718",
    "a1b2c3d4e5f60718"
);

static SEQ: AtomicUsize = AtomicUsize::new(0);
static QUIET: Once = Once::new();

/// A simulated crash at a named point: the panic that carries it is expected and silent.
struct SimCrash(&'static str);

fn quiet_crashes() {
    QUIET.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if info.payload().downcast_ref::<SimCrash>().is_none() {
                default(info);
            }
        }));
    });
}

fn hex_of(label: &str) -> String {
    sha256_hex(label.as_bytes())
}

// ---------------------------------------------------------------------------------- ports

struct NoModel;
impl LocalModelPort for NoModel {
    fn propose(&self, _: &str, _: &LocalRequest) -> Result<Raw, ModelUnavailable> {
        Err(ModelUnavailable)
    }
}
impl FrontierPort for NoModel {
    fn propose(&self, _: &Raw, _: i64) -> Result<Raw, ModelUnavailable> {
        Err(ModelUnavailable)
    }
}
impl VerifierPort for NoModel {
    fn verify(&self, _: &str, _: &Raw, _: &str) -> Result<Raw, ModelUnavailable> {
        Err(ModelUnavailable)
    }
}

/// Deterministic owner tokens (the console draws from the operating system in the product).
#[derive(Default)]
struct Tokens(Cell<u32>);
impl TokenSource for Tokens {
    fn next_token(&self) -> Option<String> {
        self.0.set(self.0.get() + 1);
        Some(hex_of(&format!("r328|owner|{}", self.0.get())))
    }
}

/// The one required fact (`hvac_mode`), independent of the target (as the model has it).
struct Facts {
    state: Cell<&'static str>,
}
impl WorldFactProbe for Facts {
    fn probe(
        &self,
        _name: &str,
        now_ms: i64,
    ) -> Result<FactStatus, endora_foundation::application::ports::ProbeFault> {
        let known = |value: &str, age: i64| FactStatus::Known {
            value: Raw::text(value),
            observed_ms: now_ms - age,
            source: "sim".to_owned(),
        };
        Ok(match self.state.get() {
            "unknown" => FactStatus::Unknown {
                reason: "no-signal".to_owned(),
            },
            "stale" => known("heat", 60_001),
            "mismatch" => known("cool", 1000),
            _ => known("heat", 1000),
        })
    }
}

// ---------------------------------------------------------------------------------- the world

#[derive(Debug, Clone)]
struct PreviewInfo {
    preview_id: String,
    job_identity: String,
    job_id: String,
    slot: i64,
    payload_sha256: String,
}

#[derive(Default, Clone)]
struct Ctx {
    hooks: Vec<Value>,
    crash: Option<String>,
    post: String,
    job: String,
    winner: Option<Value>,
}

/// Options a named test may change beyond the corpus's setup.
#[derive(Default, Clone, Copy)]
struct Extra {
    /// The token file must belong to another user (G11 `TOKEN_WRONG_OWNER`).
    wrong_owner: bool,
}

struct World {
    dir: PathBuf,
    db: PathBuf,
    clock: Arc<ManualClock>,
    store: RefCell<Store>,
    mock: MockHa,
    uid: u32,
    send_token: PathBuf,
    bearer: String,
    hostile: String,
    frontier: String,
    unknown: String,
    policy: Arc<HaPolicy>,
    tiered_policy: TieredPolicy,
    lab_send: EntityServiceTarget,
    lab_read: EntityServiceTarget,
    lab_dead: EntityServiceTarget,
    adapter_entity: String,
    adapter: Result<EntityServiceTarget, HandoffRefusal>,
    facts: Facts,
    payloads: Payloads,
    tokens: Tokens,
    ttl: i64,
    swapped: bool,
    node: Cell<Node>,
    previews: RefCell<BTreeMap<String, PreviewInfo>>,
    owner_tokens: RefCell<BTreeMap<String, String>>,
    hostile_marker: RefCell<Option<Marker>>,
    ctx: RefCell<Vec<Ctx>>,
    nested: Cell<bool>,
    errors: RefCell<Vec<String>>,
    receipts: RefCell<Vec<Value>>,
    recover_posts: Cell<usize>,
}

fn record(fenced: bool) -> Responsibility {
    let mut pairs: Vec<(String, Raw)> = vec![
        ("responsibility_id".into(), Raw::text(RID)),
        ("owner_node".into(), Raw::text("node-primary")),
        ("watchdog_node".into(), Raw::text("node-watchdog")),
        ("first_epoch_utc".into(), Raw::Int(T0 / 1000)),
        ("cadence_s".into(), Raw::Int(3600)),
        ("window_s".into(), Raw::Int(600)),
        (
            "effect_class".into(),
            Raw::text(if fenced {
                "fenced_consequential"
            } else {
                "idempotent_informational"
            }),
        ),
        (
            "max_fault_duplicate_bound".into(),
            Raw::Int(i64::from(!fenced)),
        ),
        ("takeover_allowed".into(), Raw::Bool(!fenced)),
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
            if fenced {
                Raw::map(vec![("target", Raw::text(LAB))])
            } else {
                Raw::Map(Vec::new())
            },
        ),
    ];
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    Responsibility::validate(&Raw::Map(pairs)).unwrap()
}

fn write_0600(path: &Path, data: &[u8]) {
    let _ = std::fs::remove_file(path);
    std::fs::write(path, data).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn ha_policy_doc(port: u16, extra_services: &[(String, String)]) -> Value {
    let mut services = vec![json!(["climate", "set_temperature"])];
    services.extend(extra_services.iter().map(|(d, s)| json!([d, s])));
    json!({
        "base_url": format!("http://127.0.0.1:{port}"),
        "lan_https_hosts": [],
        "read_entities": [LAB, DEN],
        "services": services,
        "facts": {"hvac_mode": {"entity_id": LAB, "attribute": null, "max_age_ms": 60000}},
        "actions": {"set_setpoint": {"entity_id": LAB, "domain": "climate",
            "service": "set_temperature", "param": "temperature", "min": 16.0, "max": 26.0,
            "expect_value": null, "observe_attribute": "temperature",
            "requires": [{"name": "hvac_mode", "expect": "heat", "max_age_ms": 60000}]}}
    })
}

fn tiered_policy() -> TieredPolicy {
    TieredPolicy::from_raw(&raw(&json!({
        "responsibility_id": RID, "owner_node": "node-primary", "tier1_default_profile": "local35b",
        "tier1_max_files": 1, "tier1_max_entries": 8, "tier1_max_calls": 2,
        "escalate_after_failclosed": 2, "per_call_cap_units": 50, "period_cap_units": 200,
        "period_ms": 86_400_000, "max_tier2_per_class": 3, "auth_ttl_max_ms": 3_600_000,
        "max_guard_complexity": 32, "facts_max_age_ms": 60_000, "max_tokens": 4000,
        "max_wall_ms": 60000, "denylist": ["jane-doe-canary"],
        "models": {"local35b": {"family": "fam-local-a", "tier": "local35b"},
                   "nas9b": {"family": "fam-local-b", "tier": "nas9b"},
                   "frontier": {"family": "fam-frontier", "tier": "frontier"},
                   "verifier": {"family": "fam-verify", "tier": "verifier"}}
    })))
    .unwrap()
}

fn refusal_of(code: &str) -> HandoffRefusal {
    match code {
        "SERVICE_NOT_ALLOWLISTED" | "SERVICE_REFUSED" => HandoffRefusal::ServiceNotAllowlisted,
        "ENTITY_NOT_ALLOWLISTED" | "ENTITY_ID_REFUSED" => HandoffRefusal::EntityNotAllowlisted,
        _ => HandoffRefusal::NotAuthorized,
    }
}

impl World {
    fn new(setup: &Value) -> Self {
        Self::with(setup, Extra::default())
    }

    #[allow(clippy::too_many_lines)]
    fn with(setup: &Value, extra: Extra) -> Self {
        quiet_crashes();
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .canonicalize()
            .unwrap();
        let dir = base.join(format!("slice7h-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let fenced = setup.get("fenced").and_then(Value::as_bool).unwrap_or(true);
        let clock = Arc::new(ManualClock::new(CREATED_MS));
        {
            let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
            core.enroll_owner(OWNER).unwrap();
            let proof = core.authenticate_owner(OWNER).unwrap();
            core.add_responsibility(&proof, record(fenced)).unwrap();
        }
        clock.set(START_NOW);
        let store = Store::open(db.to_str().unwrap()).unwrap();
        let bearer = format!(
            "eyJ{}.{}.{}",
            &hex_of("r328|hdr")[..18],
            &hex_of("r328|body")[..20],
            &hex_of("r328|sig")[..20]
        );
        let hostile = format!(
            "eyJ{}.{}.{}",
            &hex_of("r328|hostile|a")[..16],
            &hex_of("r328|hostile|b")[..16],
            &hex_of("r328|hostile|c")[..16]
        );
        let uid = std::fs::metadata(&dir).unwrap().uid();
        let send_token = dir.join("send-token");
        let read_token = dir.join("read-token");
        write_0600(&send_token, format!("{bearer}\n").as_bytes());
        write_0600(&read_token, format!("{bearer}\n").as_bytes());
        let mock = MockHa::start(Some(bearer.clone()), clock.clone());
        mock.set_entity(LAB, "heat", Some(json!({"temperature": 20.0})), 1000, None);
        mock.set_entity(DEN, "heat", Some(json!({"temperature": 19.0})), 1000, None);
        let extra_services: Vec<(String, String)> = setup
            .get("allow_services")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .map(|p| {
                        (
                            p[0].as_str().unwrap().to_owned(),
                            p[1].as_str().unwrap().to_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        // The real policy refuses a denied service domain at load (a stronger wall than the
        // model's allowlist check): assert it, then keep only the pairs it admits.
        let full = ha_policy_doc(mock.port, &extra_services);
        let denied: Vec<(String, String)> = extra_services
            .iter()
            .filter(|(d, _)| {
                endora_foundation_observe::ha::DENIED_SERVICE_DOMAINS.contains(&d.as_str())
            })
            .cloned()
            .collect();
        if !denied.is_empty() {
            assert_eq!(
                HaPolicy::from_json(&full).err().map(|e| e.code()),
                Some("POLICY_DENIED_SERVICE")
            );
        }
        let kept: Vec<(String, String)> = extra_services
            .into_iter()
            .filter(|p| !denied.contains(p))
            .collect();
        let policy = Arc::new(HaPolicy::from_json(&ha_policy_doc(mock.port, &kept)).unwrap());
        let send_uid = if extra.wrong_owner {
            uid.wrapping_add(1)
        } else {
            uid
        };
        let client = |token: &Path, owner: u32, port: u16| {
            Arc::new(
                HaClient::new(
                    LocalHostUrl::parse(&format!("http://127.0.0.1:{port}"), &[]).unwrap(),
                    TokenFile::new(token, owner),
                )
                .with_timeout(Duration::from_millis(300)),
            )
        };
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let send_client = client(&send_token, send_uid, mock.port);
        let target = |c: Arc<HaClient>, entity: &str, domain: &str, service: &str| {
            EntityServiceTarget::new(c, &policy, entity, domain, service, Some("temperature"))
        };
        let lab_send = target(send_client.clone(), LAB, "climate", "set_temperature").unwrap();
        let lab_read = target(
            client(&read_token, uid, mock.port),
            LAB,
            "climate",
            "set_temperature",
        )
        .unwrap();
        let lab_dead = target(
            client(&send_token, send_uid, dead_port),
            LAB,
            "climate",
            "set_temperature",
        )
        .unwrap();
        let a = setup.get("adapter").cloned().unwrap_or_else(|| json!({}));
        let field = |k: &str, d: &str| a.get(k).and_then(Value::as_str).unwrap_or(d).to_owned();
        let (entity, domain, service) = (
            field("entity", LAB),
            field("domain", "climate"),
            field("service", "set_temperature"),
        );
        let adapter =
            target(send_client, &entity, &domain, &service).map_err(|e| refusal_of(e.code()));
        let w = Self {
            dir,
            db,
            clock,
            store: RefCell::new(store),
            mock,
            uid,
            send_token,
            bearer,
            hostile,
            frontier: hex_of("r328|frontier"),
            unknown: hex_of("r328|unknown"),
            policy,
            tiered_policy: tiered_policy(),
            lab_send,
            lab_read,
            lab_dead,
            adapter_entity: entity,
            adapter,
            facts: Facts {
                state: Cell::new("ok"),
            },
            payloads: Payloads::default(),
            tokens: Tokens::default(),
            ttl: setup
                .get("ttl_ms")
                .and_then(Value::as_i64)
                .unwrap_or(600_000),
            swapped: setup.get("payload").and_then(Value::as_str) == Some("swapped"),
            node: Cell::new(Node::Primary),
            previews: RefCell::new(BTreeMap::new()),
            owner_tokens: RefCell::new(BTreeMap::new()),
            hostile_marker: RefCell::new(None),
            ctx: RefCell::new(Vec::new()),
            nested: Cell::new(false),
            errors: RefCell::new(Vec::new()),
            receipts: RefCell::new(Vec::new()),
            recover_posts: Cell::new(0),
        };
        let prepared = setup
            .get("prepared")
            .cloned()
            .unwrap_or_else(|| json!([{"job": "main", "slot": 0, "expect": 21.5}]));
        for item in prepared.as_array().unwrap() {
            let res = w.prepare(
                item["job"].as_str().unwrap(),
                item.get("slot").and_then(Value::as_i64).unwrap_or(0),
                item["expect"].as_f64().unwrap(),
                "owner ok",
            );
            assert_eq!(res, json!({"status": "prepared"}), "setup prepare");
        }
        if w.swapped {
            for pv in w.previews.borrow().values() {
                w.payloads.tamper(&pv.payload_sha256, b"swapped bytes");
            }
        }
        w
    }

    fn now(&self) -> i64 {
        use endora_kernel::Clock as _;
        self.clock.now().unix_millis()
    }

    fn settings(&self) -> TransitionSettings {
        TransitionSettings {
            authorization_ttl_ms: self.ttl,
            ..TransitionSettings::default()
        }
    }

    fn raw_conn(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        c
    }

    fn error(&self, text: String) {
        self.errors.borrow_mut().push(text);
    }

    fn crash_reset(&self) {
        // The process is gone: reopen the store from its file (an open transaction rolls
        // back); the grants and the leases die with the old objects.
        let store = Store::open(self.db.to_str().unwrap()).unwrap();
        *self.store.borrow_mut() = store;
        self.ctx.borrow_mut().clear();
        self.nested.set(false);
    }

    fn resolve(&self, value: &str) -> String {
        match value {
            "@bearer" => self.bearer.clone(),
            "@hostile" => self.hostile.clone(),
            "@hex64" => hex_of("r328|hex-ack"),
            "@long65" => "owner-approves-".repeat(5)[..65].to_owned(),
            "@nonascii" => "ok\u{e9}".to_owned(),
            "@plain64" => "owner ok ".repeat(8)[..64].to_owned(),
            other => other.to_owned(),
        }
    }

    fn token_for(&self, kind: &str, name: &str) -> String {
        let owner = |n: &str| {
            self.owner_tokens
                .borrow()
                .get(n)
                .cloned()
                .unwrap_or_else(|| self.unknown.clone())
        };
        match kind {
            "valid" => owner(name),
            "unknown" => self.unknown.clone(),
            "frontier" => self.frontier.clone(),
            k => owner(k.strip_prefix("of:").unwrap()),
        }
    }

    fn set_token_file(&self, kind: &str) {
        let path = &self.send_token;
        let _ = std::fs::remove_file(path);
        let body = format!("{}\n", self.bearer);
        match kind {
            "ok" => write_0600(path, body.as_bytes()),
            "fifo" => {
                let ok = std::process::Command::new("mkfifo")
                    .arg(path)
                    .status()
                    .unwrap()
                    .success();
                assert!(ok);
            }
            "symlink" => {
                let real = self.dir.join("send-token-real");
                write_0600(&real, body.as_bytes());
                std::os::unix::fs::symlink(&real, path).unwrap();
            }
            "mode0644" => {
                write_0600(path, body.as_bytes());
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            other => panic!("token file kind {other}"),
        }
    }

    fn revoke(&self, at_ms: i64) -> bool {
        self.raw_conn()
            .execute(
                "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = ?2",
                rusqlite::params![at_ms, RID],
            )
            .is_ok()
    }

    // ------------------------------------------------------------------------------ hooks

    fn crash_if(&self, point: &'static str) {
        if self.nested.get() {
            return;
        }
        let hit = self
            .ctx
            .borrow_mut()
            .last_mut()
            .is_some_and(|c| c.crash.as_deref() == Some(point) && c.crash.take().is_some());
        if hit {
            panic_any(SimCrash(point));
        }
    }

    fn fire(&self, phase: &str) {
        if self.nested.get() {
            return;
        }
        let (hooks, winner, job) = {
            let mut stack = self.ctx.borrow_mut();
            let Some(top) = stack.last_mut() else { return };
            let (now, keep): (Vec<Value>, Vec<Value>) =
                top.hooks.drain(..).partition(|h| h["phase"] == phase);
            top.hooks = keep;
            let winner = if phase == "tier_checked" {
                top.winner.take()
            } else {
                None
            };
            (now, winner, top.job.clone())
        };
        for h in hooks {
            if let Some(ms) = h.get("advance").and_then(Value::as_i64) {
                self.clock.advance(ms);
            }
            if let Some(off) = h.get("revoke_offset_ms").and_then(Value::as_i64) {
                assert!(self.revoke(self.now() + off), "hook revoke");
            }
            if h.get("revoke_at_slot").and_then(Value::as_bool) == Some(true) {
                let slot = self.previews.borrow()[&job].slot;
                assert!(self.revoke(slot), "hook revoke at slot");
            }
            if let Some(kind) = h.get("token_file").and_then(Value::as_str) {
                self.set_token_file(kind);
            }
            if let Some(mode) = h.get("ha_reads").and_then(Value::as_str) {
                self.set_reads(mode);
            }
            if let Some(name) = h.get("direct_submit").and_then(Value::as_str) {
                self.nested.set(true);
                let res = self.direct_submit(name, "valid");
                self.nested.set(false);
                self.receipts.borrow_mut().push(res);
            }
        }
        if let Some(step) = winner {
            let res = self.handoff(&step, None);
            self.receipts.borrow_mut().push(res);
        }
    }

    fn set_reads(&self, mode: &str) {
        self.mock.set_get_mode(match mode {
            "fail" => GetMode::Fail,
            "future" => GetMode::Future(10_000),
            _ => GetMode::Normal,
        });
    }

    fn hook(&self) -> impl Fn(CrashPoint) -> Result<(), Halt> + '_ {
        move |p: CrashPoint| {
            match p {
                CrashPoint::BeforeCommit => self.crash_if("before_commit"),
                CrashPoint::AfterIntent => {
                    self.crash_if("after_intent");
                    self.fire("intent_committed");
                }
                CrashPoint::AfterSend => self.crash_if("after_send"),
            }
            Ok(())
        }
    }

    fn post_plan(kind: &str) -> Option<Plan> {
        use ha_support::Apply::{No, Other, Yes};
        let (reply, apply) = match kind {
            "ok" => (Reply::Normal, Yes),
            "ok_unreported" => (Reply::Json(json!([])), Yes),
            "ok_noop" => (Reply::Json(json!([])), No),
            "clamped" => (Reply::Normal, Other),
            "s401" => (Reply::Status(401), No),
            "s403" => (Reply::Status(403), No),
            "s500" => (Reply::Status(500), No),
            "s500_applied" => (Reply::Status(500), Yes),
            "timeout" => (Reply::Timeout, No),
            "timeout_applied" => (Reply::Timeout, Yes),
            "non_json_applied" => (Reply::ContentType("text/plain"), Yes),
            "conn_refused" => return None,
            other => panic!("post plan {other}"),
        };
        Some(Plan::of(reply).apply(apply))
    }

    // ------------------------------------------------------------------------------ the arm

    fn owner_runtime<'s>(
        &'s self,
        store: &'s Store,
        target: &'s TestTarget<'s>,
        hook: &'s dyn Fn(CrashPoint) -> Result<(), Halt>,
    ) -> Result<TransitionRuntime<'s>, FencedError> {
        Ok(TransitionRuntime::new(
            store,
            self.clock.as_ref(),
            TransitionPorts {
                target,
                probe: &self.facts,
                payloads: &self.payloads,
            },
            RID,
            self.node.get(),
        )?
        .with_settings(self.settings())
        .with_hook(hook))
    }

    fn prepare(&self, name: &str, slot: i64, expect: f64, ack: &str) -> Value {
        let store = self.store.borrow();
        let target = TestTarget {
            w: self,
            send: &self.lab_send,
        };
        let hook = self.hook();
        let job = HaActionPlanner::new(self.policy.clone())
            .plan(
                "set_setpoint",
                &Raw::map(vec![("temperature", Raw::Float(expect))]),
            )
            .unwrap();
        let pv = match self
            .owner_runtime(&store, &target, &hook)
            .and_then(|rt| rt.request(&job, slot))
        {
            Ok(pv) => pv,
            Err(e) => {
                self.error(format!("{e:?} {e}"));
                return json!({"status": "refused", "code": e.code()});
            }
        };
        self.previews.borrow_mut().insert(
            name.to_owned(),
            PreviewInfo {
                preview_id: pv.preview_id.clone(),
                job_id: tier_job_id(&pv.job_identity).unwrap(),
                job_identity: pv.job_identity.clone(),
                slot: pv.scheduled_ms,
                payload_sha256: pv.payload_sha256.clone(),
            },
        );
        match OwnerConsole::new(&store, self.clock.as_ref(), &self.tokens)
            .authorize(&pv.preview_id, &self.resolve(ack))
        {
            Ok(token) => {
                self.owner_tokens
                    .borrow_mut()
                    .insert(name.to_owned(), token);
                json!({"status": "prepared"})
            }
            Err(e) => {
                self.error(format!("{e:?}"));
                json!({"status": "refused", "code": e.code()})
            }
        }
    }

    fn direct_submit(&self, name: &str, token_kind: &str) -> Value {
        let Some(pv) = self.previews.borrow().get(name).cloned() else {
            return json!({"status": "refused", "code": "UNKNOWN_PREVIEW"});
        };
        let token = self.token_for(token_kind, name);
        let store = self.store.borrow();
        let target = TestTarget {
            w: self,
            send: &self.lab_send,
        };
        let hook = self.hook();
        let res = self
            .owner_runtime(&store, &target, &hook)
            .and_then(|rt| rt.submit(&pv.preview_id, &token));
        drop(store);
        match res {
            Ok(out) => json!({
                "status": "submitted",
                "code": (out.posts == 0).then_some("REVOKED_IN_FLIGHT"),
                "closure": self.fenced_closure(&pv.job_identity),
                "posts": out.posts,
            }),
            Err(e) => {
                self.error(format!("{e:?} {e}"));
                json!({"status": "refused", "code": e.code()})
            }
        }
    }

    // ------------------------------------------------------------------------------ the handoff

    fn adapter<'s>(
        &'s self,
        store: &'s Store,
        port: Result<&'s dyn StateTransitionTarget, HandoffRefusal>,
        hook: &'s dyn Fn(CrashPoint) -> Result<(), Halt>,
    ) -> TransitionRuntimeHandoff<'s> {
        TransitionRuntimeHandoff::new(
            store,
            self.clock.as_ref(),
            RID,
            self.node.get(),
            HandoffTarget {
                target_id: self.adapter_entity.clone(),
                port,
            },
            &self.facts,
            &self.payloads,
        )
        .with_settings(self.settings())
        .with_hook(hook)
    }

    fn tiered<'s>(
        &'s self,
        store: &'s Store,
        fenced: &'s dyn FencedHandoffPort,
    ) -> TieredRuntime<'s> {
        TieredRuntime::new(
            store,
            self.clock.as_ref(),
            self.tiered_policy.clone(),
            TieredPorts {
                tier1: &NoModel,
                frontier: &NoModel,
                verifier: &NoModel,
                fenced,
                payloads: &self.payloads,
            },
            &self.tokens,
        )
        .with_node(self.node.get())
    }

    fn handoff(&self, st: &Value, winner: Option<Value>) -> Value {
        let s = |k: &str, d: &str| st.get(k).and_then(Value::as_str).unwrap_or(d).to_owned();
        let job = s("job", "main");
        self.ctx.borrow_mut().push(Ctx {
            hooks: st
                .get("hooks")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            crash: st.get("crash").and_then(Value::as_str).map(str::to_owned),
            post: s("post", "ok"),
            job: job.clone(),
            winner,
        });
        let res = self.run_handoff(st, &job);
        self.ctx.borrow_mut().pop();
        res
    }

    fn run_handoff(&self, st: &Value, job: &str) -> Value {
        let s = |k: &str, d: &str| st.get(k).and_then(Value::as_str).unwrap_or(d).to_owned();
        let store = self.store.borrow();
        let hook = self.hook();
        let target;
        let port: Result<&dyn StateTransitionTarget, HandoffRefusal> = match &self.adapter {
            Ok(t) => {
                target = TestTarget { w: self, send: t };
                Ok(&target)
            }
            Err(r) => Err(*r),
        };
        let adapter = self.adapter(&store, port, &hook);
        let pv = self.previews.borrow().get(job).cloned();
        let job_id = match &pv {
            Some(p) => adapter
                .grant(&p.preview_id, &self.token_for(&s("token", "valid"), job))
                .unwrap_or_else(|_| p.job_id.clone()),
            None => format!("job-{job}"),
        };
        let port = TestPort {
            w: self,
            inner: &adapter,
        };
        let facts = st
            .get("facts")
            .cloned()
            .unwrap_or_else(|| json!({"state": "known", "age_ms": 1000}));
        let request = Raw::map(vec![
            ("incident_id", Raw::text(&s("incident", ""))),
            ("job_id", Raw::text(&job_id)),
            ("origin", Raw::text(&s("origin", "deterministic"))),
            ("facts", raw(&facts)),
        ]);
        let res = self.tiered(&store, &port).handoff_fenced(&request);
        match res {
            Ok(out) if out.status == "abstained" => {
                json!({"status": "abstained", "code": out.reason})
            }
            Ok(out) => json!({"status": out.status, "code": out.code, "closure": out.closure}),
            Err(e) => {
                self.error(format!("{e:?} {e}"));
                match e {
                    TieredError::Refused(r) => json!({"status": "refused", "code": r.code()}),
                    TieredError::Store(_) => json!({"status": "error", "code": "STORE_ERROR"}),
                }
            }
        }
    }

    fn recover(&self) -> Value {
        self.ctx.borrow_mut().push(Ctx::default());
        let before = self.mock.posts();
        let store = self.store.borrow();
        let hook = self.hook();
        let target;
        let port: Result<&dyn StateTransitionTarget, HandoffRefusal> = match &self.adapter {
            Ok(t) => {
                target = TestTarget { w: self, send: t };
                Ok(&target)
            }
            Err(r) => Err(*r),
        };
        let adapter = self.adapter(&store, port, &hook);
        let port = TestPort {
            w: self,
            inner: &adapter,
        };
        let res = self.tiered(&store, &port).recover_handoffs();
        drop(store);
        self.ctx.borrow_mut().pop();
        self.recover_posts
            .set(self.recover_posts.get() + self.mock.posts() - before);
        match res {
            Ok(list) => {
                let names = self.names_by_job_id();
                let closures: Vec<Value> = list
                    .iter()
                    .map(|(job_id, c)| json!([names[job_id], c.unwrap_or("open")]))
                    .collect();
                json!({"status": "recovered", "closures": closures})
            }
            Err(e) => {
                self.error(format!("{e:?} {e}"));
                json!({"status": "error", "code": e.code()})
            }
        }
    }

    fn concurrent(&self, st: &Value) -> Value {
        let winner = st["winner"].as_str().unwrap();
        let loser = if winner == "a" { "b" } else { "a" };
        // Both sides pass their gates before either claims: the loser's gates run first and
        // the winner runs whole at the loser's last instant before its claim (two processes).
        let loser_res = self.handoff(&st[loser], Some(st[winner].clone()));
        let winner_res = self.receipts.borrow_mut().pop().unwrap();
        let (a, b) = if winner == "a" {
            (winner_res, loser_res)
        } else {
            (loser_res, winner_res)
        };
        json!({"status": "pair", "a": a, "b": b})
    }

    // ------------------------------------------------------------------------------ steps

    fn step(&self, st: &Value) -> Value {
        let ok = json!({"status": "ok"});
        match st["op"].as_str().unwrap() {
            "handoff" => self.handoff(st, None),
            "concurrent_handoff" => self.concurrent(st),
            "recover" => self.recover(),
            "advance" => {
                self.clock.advance(st["ms"].as_i64().unwrap());
                ok
            }
            "revoke" => {
                if self.revoke(self.now() + st["offset_ms"].as_i64().unwrap()) {
                    ok
                } else {
                    self.error("STORE_REFUSED".to_owned());
                    json!({"status": "refused", "code": "STORE_REFUSED"})
                }
            }
            "direct_submit" => {
                self.ctx.borrow_mut().push(Ctx {
                    post: st
                        .get("post")
                        .and_then(Value::as_str)
                        .unwrap_or("ok")
                        .to_owned(),
                    job: st["job"].as_str().unwrap().to_owned(),
                    ..Ctx::default()
                });
                let kind = st.get("token").and_then(Value::as_str).unwrap_or("valid");
                let res = self.direct_submit(st["job"].as_str().unwrap(), kind);
                self.ctx.borrow_mut().pop();
                res
            }
            "prepare" => self.prepare(
                st["job"].as_str().unwrap(),
                st.get("slot").and_then(Value::as_i64).unwrap_or(0),
                st["expect"].as_f64().unwrap(),
                st.get("ack").and_then(Value::as_str).unwrap_or("owner ok"),
            ),
            "ha" => {
                if let Some(v) = st.get("value") {
                    if v.as_str() == Some("@hostile") {
                        // The target's value becomes hostile text: the mock keeps a number, and
                        // every reading of exactly this change shows the hostile text instead.
                        let current = self.mock.attribute(LAB, "temperature");
                        self.mock.set_entity(
                            LAB,
                            "heat",
                            Some(json!({"temperature": current})),
                            0,
                            None,
                        );
                        let marker = self.lab_read.read_state().unwrap().marker;
                        *self.hostile_marker.borrow_mut() = Some(marker);
                    } else {
                        self.mock.set_entity(
                            LAB,
                            "heat",
                            Some(json!({"temperature": v.as_f64().unwrap()})),
                            0,
                            None,
                        );
                    }
                }
                if let Some(mode) = st.get("reads").and_then(Value::as_str) {
                    self.set_reads(mode);
                }
                if let Some(off) = st.get("observed_offset").and_then(Value::as_i64) {
                    self.mock.set_updated_ms(LAB, self.now() + off);
                }
                ok
            }
            "fact" => {
                self.facts.state.set(match st["state"].as_str().unwrap() {
                    "unknown" => "unknown",
                    "stale" => "stale",
                    "mismatch" => "mismatch",
                    _ => "ok",
                });
                ok
            }
            "token_file" => {
                self.set_token_file(st["kind"].as_str().unwrap());
                ok
            }
            "node" => {
                self.node
                    .set(Node::from_name(st["node"].as_str().unwrap()).unwrap());
                ok
            }
            other => panic!("op {other}"),
        }
    }

    fn run_step(&self, st: &Value) -> Value {
        let res = match catch_unwind(AssertUnwindSafe(|| self.step(st))) {
            Ok(v) => v,
            Err(payload) => {
                let Some(SimCrash(point)) = payload.downcast_ref::<SimCrash>() else {
                    std::panic::resume_unwind(payload);
                };
                let code = format!("CRASH_{}", point.to_uppercase());
                self.crash_reset();
                self.error(code.clone());
                json!({"status": "crashed", "code": code})
            }
        };
        self.receipts.borrow_mut().push(res.clone());
        res
    }

    // ------------------------------------------------------------------------------ the summary

    fn names_by_job_id(&self) -> BTreeMap<String, String> {
        self.previews
            .borrow()
            .iter()
            .map(|(n, p)| (p.job_id.clone(), n.clone()))
            .collect()
    }

    fn count(&self, sql: &str) -> i64 {
        self.raw_conn().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn rows(&self, sql: &str, p: &[&dyn rusqlite::ToSql]) -> Vec<Vec<Option<String>>> {
        let c = self.raw_conn();
        let mut st = c.prepare(sql).unwrap();
        let n = st.column_count();
        st.query_map(p, |r| {
            (0..n)
                .map(|i| {
                    Ok(match r.get_ref(i)? {
                        rusqlite::types::ValueRef::Null => None,
                        rusqlite::types::ValueRef::Integer(v) => Some(v.to_string()),
                        rusqlite::types::ValueRef::Real(v) => Some(v.to_string()),
                        rusqlite::types::ValueRef::Text(t) | rusqlite::types::ValueRef::Blob(t) => {
                            Some(String::from_utf8_lossy(t).into_owned())
                        }
                    })
                })
                .collect()
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    /// The strongest closure of a job (a higher rank wins, a later one wins a tie).
    fn fenced_closure(&self, job_identity: &str) -> Option<String> {
        let rank = |s: &str| match s {
            "done" => 3,
            "skipped_with_reason" => 2,
            "missed_and_reported" => 1,
            _ => 0,
        };
        let mut best: Option<((i32, i64), String)> = None;
        for r in self.rows(
            "SELECT state, reason, at_ms FROM responsibility_log WHERE dedupe_key = ?1 AND kind = 'occurrence_closed' ORDER BY seq",
            &[&job_identity],
        ) {
            let state = r[0].clone().unwrap();
            let key = (rank(&state), r[2].as_ref().unwrap().parse::<i64>().unwrap());
            if best.as_ref().is_none_or(|(b, _)| key >= *b) {
                best = Some((key, format!("{state}/{}", r[1].clone().unwrap())));
            }
        }
        best.map(|b| b.1)
    }

    fn summary(&self) -> Value {
        let names = self.names_by_job_id();
        let mut fenced = serde_json::Map::new();
        for (name, pv) in self.previews.borrow().iter() {
            let intents = self.rows(
                "SELECT seq FROM responsibility_log WHERE dedupe_key = ?1 AND kind = 'intent_written'",
                &[&pv.job_identity],
            );
            let v = self
                .fenced_closure(&pv.job_identity)
                .unwrap_or_else(|| if intents.is_empty() { "none" } else { "open" }.to_owned());
            fenced.insert(name.clone(), json!(v));
        }
        let by_preview: BTreeMap<String, String> = self
            .previews
            .borrow()
            .iter()
            .map(|(n, p)| (p.preview_id.clone(), n.clone()))
            .collect();
        let mut consumed = serde_json::Map::new();
        for r in self.rows(
            "SELECT preview_id, consumed_ms FROM fenced_authorizations",
            &[],
        ) {
            consumed.insert(
                by_preview[r[0].as_ref().unwrap()].clone(),
                json!(r[1].is_some()),
            );
        }
        let mut tier = serde_json::Map::new();
        for r in self.rows("SELECT job_id, closure FROM tier_fenced_jobs", &[]) {
            tier.insert(
                names[r[0].as_ref().unwrap()].clone(),
                json!(r[1].clone().unwrap_or_else(|| "open".to_owned())),
            );
        }
        let mut outcomes = serde_json::Map::new();
        for r in self.rows("SELECT incident_id, status, reason FROM tier_outcomes", &[]) {
            outcomes.insert(
                r[0].clone().unwrap(),
                json!(format!(
                    "{}/{}",
                    r[1].clone().unwrap(),
                    r[2].clone().unwrap()
                )),
            );
        }
        let kind = |k: &str| {
            self.count(&format!(
                "SELECT count(*) FROM responsibility_log WHERE kind = '{k}'"
            ))
        };
        json!({
            "posts": self.mock.posts(),
            "applied": self.mock.applied_count(),
            "tier": tier,
            "fenced": fenced,
            "consumed": consumed,
            "intents": kind("intent_written"),
            "attempts": kind("effect_attempted"),
            "rejected": kind("effect_rejected"),
            "outcomes": outcomes,
            "leaks": self.leak_scan(),
        })
    }

    fn secret_labels(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::from([
            ("bearer".to_owned(), self.bearer.clone()),
            ("frontier".to_owned(), self.frontier.clone()),
            ("hostile".to_owned(), self.hostile.clone()),
        ]);
        for (name, t) in self.owner_tokens.borrow().iter() {
            out.insert(format!("owner:{name}"), t.clone());
        }
        out
    }

    /// Every surface a secret could reach: the store file and its WAL (written pages,
    /// committed or not), every row of every table, the error texts and the step receipts.
    fn leak_scan(&self) -> Vec<String> {
        let mut files = String::new();
        for entry in std::fs::read_dir(&self.dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("core.db") && entry.path().is_file() {
                files.push_str(&String::from_utf8_lossy(
                    &std::fs::read(entry.path()).unwrap(),
                ));
            }
        }
        let mut dump = String::new();
        let tables: Vec<String> = self
            .rows(
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
                &[],
            )
            .into_iter()
            .map(|r| r[0].clone().unwrap())
            .collect();
        for t in tables {
            for r in self.rows(&format!("SELECT * FROM \"{t}\""), &[]) {
                dump.push_str(&format!("{t}:{r:?}\n"));
            }
        }
        let errors = self.errors.borrow().join("\n");
        let receipts: Vec<String> = self
            .receipts
            .borrow()
            .iter()
            .map(Value::to_string)
            .collect();
        let surfaces = [
            ("db", files),
            ("dump", dump),
            ("errors", errors),
            ("receipts", receipts.join("\n")),
        ];
        let mut found = Vec::new();
        for (sname, text) in &surfaces {
            for (label, secret) in self.secret_labels() {
                if text.contains(&secret) {
                    found.push(format!("{sname}:{label}"));
                }
            }
        }
        found
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---------------------------------------------------------------------------------- wrappers

/// The adapter's target with the scenario's world around it: every port call is the real
/// `EntityServiceTarget` call over HTTP, with the hook phases of the model fired around it.
struct TestTarget<'w> {
    w: &'w World,
    send: &'w EntityServiceTarget,
}

impl StateTransitionTarget for TestTarget<'_> {
    fn ready(&self) -> Result<(), TransitionFault> {
        self.send.ready()
    }

    fn acquire(
        &self,
        floor: i64,
    ) -> Result<endora_foundation::application::ports::Lease, TransitionFault> {
        let lease = self.send.acquire(floor);
        self.w.fire("prechecked");
        lease
    }

    fn submit(
        &self,
        job_identity: &str,
        payload_sha256: &str,
        payload: &[u8],
        lease: endora_foundation::application::ports::Lease,
    ) -> Result<TransitionReply, TransitionFault> {
        self.w.fire("before_post");
        let kind = if self.w.nested.get() {
            "ok".to_owned()
        } else {
            self.w
                .ctx
                .borrow()
                .last()
                .map_or_else(|| "ok".to_owned(), |c| c.post.clone())
        };
        let reply = match kind.as_str() {
            "echo_secret" => {
                self.w
                    .mock
                    .plan_post(Plan::of(Reply::Echo(self.w.bearer.clone())));
                self.send
                    .submit(job_identity, payload_sha256, payload, lease)
            }
            k => match World::post_plan(k) {
                Some(plan) => {
                    self.w.mock.plan_post(plan);
                    self.send
                        .submit(job_identity, payload_sha256, payload, lease)
                }
                None => self
                    .w
                    .lab_dead
                    .submit(job_identity, payload_sha256, payload, lease),
            },
        };
        if let Err(TransitionFault(code)) = &reply {
            self.w.error((*code).to_owned());
        }
        if let Ok(TransitionReply::Uncertain { detail }) = &reply {
            self.w.error((*detail).to_owned());
        }
        self.w.crash_if("during_post");
        self.w.fire("after_post");
        reply
    }

    fn read_state(&self) -> Result<ObservedState, TransitionFault> {
        // Reads go through their own client: the model swaps only the send path's token file.
        let mut s = self.w.lab_read.read_state()?;
        if self.w.hostile_marker.borrow().as_ref() == Some(&s.marker) {
            s.value = Raw::text(&self.w.hostile);
        }
        Ok(s)
    }
}

/// The adapter with the tier phases of the model fired around it.
struct TestPort<'w, 'a> {
    w: &'w World,
    inner: &'a TransitionRuntimeHandoff<'a>,
}

impl FencedHandoffPort for TestPort<'_, '_> {
    fn authorized(&self, job_id: &str) -> bool {
        self.check(job_id).is_ok()
    }

    fn check(&self, job_id: &str) -> Result<(), HandoffRefusal> {
        let r = self.inner.check(job_id);
        if r.is_ok() {
            self.w.fire("tier_checked");
        }
        r
    }

    fn submit(&self, job_id: &str) -> Result<(), HandoffUncertain> {
        self.w.crash_if("after_tier_insert");
        self.w.fire("tier_inserted");
        let r = self.inner.submit(job_id);
        // A confirmed submit is closed by the tier with no query: the crash after the fenced
        // closure (before the tier close) happens here instead.
        if r.is_ok() {
            self.w.crash_if("after_fenced_close");
        }
        r
    }

    fn query(&self, job_id: &str) -> Result<HandoffJobState, HandoffUncertain> {
        let r = self.inner.query(job_id);
        if !matches!(r, Ok(HandoffJobState::Pending)) {
            self.w.crash_if("after_fenced_close");
        }
        r
    }

    fn last_code(&self, job_id: &str) -> Option<&'static str> {
        self.inner.last_code(job_id)
    }

    fn recover(&self, job_id: &str) -> Result<HandoffJobState, HandoffUncertain> {
        self.inner.recover(job_id)
    }
}

// ---------------------------------------------------------------------------------- the corpus

fn fixture(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/slice7h")
        .join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn scenarios() -> Vec<Value> {
    let doc = fixture("scenarios.json");
    assert_eq!(doc["corpus"], "slice7h");
    doc["scenarios"].as_array().unwrap().clone()
}

fn scenario(id: &str) -> Value {
    scenarios()
        .into_iter()
        .find(|s| s["id"] == id)
        .unwrap_or_else(|| panic!("no scenario {id}"))
}

fn expected(id: &str) -> Value {
    fixture("expected.json")["expected"][id].clone()
}

struct Trace {
    steps: Vec<Value>,
    final_: Value,
    recover_posts: usize,
}

fn trace_with(s: &Value, extra: Extra) -> (World, Trace) {
    let w = World::with(&s["setup"], extra);
    let steps: Vec<Value> = s["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|st| w.run_step(st))
        .collect();
    let final_ = w.summary();
    let recover_posts = w.recover_posts.get();
    (
        w,
        Trace {
            steps,
            final_,
            recover_posts,
        },
    )
}

fn trace(s: &Value) -> Trace {
    trace_with(s, Extra::default()).1
}

fn run_id(id: &str) -> Trace {
    let t = trace(&scenario(id));
    let e = expected(id);
    assert_eq!(Value::Array(t.steps.clone()), e["steps"], "{id}: steps");
    assert_eq!(t.final_, e["final"], "{id}: final");
    t
}

// ---------------------------------------------------------------------------------- T1

#[test]
fn t1_the_101_golden_scenarios_match_the_certified_expectations() {
    let all = scenarios();
    assert_eq!(all.len(), 101);
    let exp = fixture("expected.json");
    let mut mismatches = Vec::new();
    for s in &all {
        let id = s["id"].as_str().unwrap();
        let t = trace(s);
        let e = &exp["expected"][id];
        if Value::Array(t.steps.clone()) != e["steps"] {
            mismatches.push(format!(
                "{id} steps\n  got  {}\n  want {}",
                Value::Array(t.steps.clone()),
                e["steps"]
            ));
        }
        if t.final_ != e["final"] {
            mismatches.push(format!(
                "{id} final\n  got  {}\n  want {}",
                t.final_, e["final"]
            ));
        }
        // Recovery reads only: it never sends.
        if t.recover_posts != 0 {
            mismatches.push(format!("{id}: recovery sent {} POSTs", t.recover_posts));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of 101 scenarios differ:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

#[test]
fn t1_every_category_and_every_code_of_the_corpus_is_exercised() {
    let all = scenarios();
    let cats: std::collections::BTreeSet<&str> = all
        .iter()
        .map(|s| s["category"].as_str().unwrap())
        .collect();
    assert_eq!(cats.len(), 15, "{cats:?}");
    let exp = fixture("expected.json");
    let mut codes = std::collections::BTreeSet::new();
    for v in exp["expected"].as_object().unwrap().values() {
        for st in v["steps"].as_array().unwrap() {
            if let Some(c) = st.get("code").and_then(Value::as_str) {
                codes.insert(c.to_owned());
            }
        }
    }
    for c in [
        "REVOKED_IN_FLIGHT",
        "PREVIEW_NOT_CLEAN",
        "BAD_OWNER_ACK",
        "TARGET_UNREACHABLE",
        "SERVICE_NOT_ALLOWLISTED",
        "ENTITY_NOT_ALLOWLISTED",
        "WRONG_TARGET",
        "NOT_OWNER_NODE",
        "STORE_REFUSED",
    ] {
        assert!(codes.contains(c), "{c}");
    }
}

// ---------------------------------------------------------------------------------- T2 to T8

#[test]
fn t2_f1_a_store_refusal_after_the_post_never_closes_unapplied() {
    let t = run_id("g11_store_refusal_after_send_is_never_unapplied");
    assert_eq!(t.steps[0]["code"], "STORE_REFUSED");
    assert_eq!(t.steps[0]["closure"], "started_unconfirmed");
    assert_eq!(t.final_["posts"], 1);
}

#[test]
fn t3_f2_an_unreadable_read_keeps_the_row_open_and_recovery_proves_it_applied() {
    let t = run_id("e08_unreadable_then_recovered_applied");
    assert_eq!(t.steps[0]["closure"], Value::Null);
    assert_eq!(t.steps[3]["closures"], json!([["main", "confirmed"]]));
    run_id("e10_recover_paced_then_settled");
}

#[test]
fn t4_f3_every_crash_point_recovers_with_no_extra_post() {
    for id in [
        "f01_crash_after_tier_insert",
        "f02_crash_before_commit",
        "f03_crash_after_intent_never_posts",
        "f04_crash_during_post_applied",
        "f05_crash_during_post_not_applied",
        "f06_crash_after_send",
        "f07_crash_after_fenced_close",
        "f08_crash_then_rehandoff_refused",
        "f10_recover_is_idempotent",
        "f12_replay_after_recover",
    ] {
        let t = run_id(id);
        assert_eq!(t.recover_posts, 0, "{id}");
        assert!(t.final_["posts"].as_u64().unwrap() <= 1, "{id}");
    }
}

#[test]
fn t5_f4_an_open_row_makes_its_incident_known_to_every_handle() {
    let t = run_id("f09_crash_then_same_incident_refused");
    assert_eq!(t.steps[1]["code"], "DUPLICATE_INCIDENT");
    run_id("h01_concurrent_same_job_a_wins");
    run_id("h02_concurrent_same_job_b_wins");
    run_id("h03_concurrent_same_incident_two_jobs");
}

#[test]
fn t6_g11_token_file_traps_spend_no_owner_token() {
    for id in [
        "d14_token_file_fifo_preflight",
        "d15_token_file_symlink_preflight",
        "d16_token_file_wrong_mode_preflight",
    ] {
        let t = run_id(id);
        assert_eq!(t.final_["consumed"]["main"], false, "{id}");
        assert_eq!(t.final_["posts"], 0, "{id}");
    }
    // A token file of another user: the same preflight, the same refusal, nothing spent.
    let (w, t) = trace_with(
        &json!({"setup": {}, "steps": [{"op": "handoff", "incident": "i-a"}]}),
        Extra { wrong_owner: true },
    );
    assert_eq!(
        t.steps[0],
        json!({"status": "handed_off", "code": "TARGET_UNREACHABLE", "closure": "unapplied"})
    );
    assert_eq!(t.final_["consumed"]["main"], false);
    assert_eq!(w.mock.posts(), 0);
}

#[test]
fn t7_g12_a_revocation_after_the_intent_keeps_the_post_from_leaving() {
    let t = run_id("g07_race_after_intent_skips_post");
    assert_eq!(t.final_["posts"], 0);
    assert_eq!(t.final_["fenced"]["main"], REVOKED_IN_FLIGHT);
    let t = run_id("g10_frozen_log_at_slot_revocation");
    assert_eq!(t.final_["posts"], 0);
    run_id("g05_race_subsecond_inside_intent_tx");
    run_id("g06_race_whole_second_inside_intent_tx");
    run_id("g08_race_irreducible_window_before_post");
}

#[test]
fn t8_owner_acks_and_preview_documents_are_scrubbed() {
    for id in [
        "i01_ack_is_bearer_token",
        "i02_ack_is_hex_run",
        "i03_ack_blank",
        "i04_ack_too_long",
        "i05_ack_not_ascii",
        "i06_ack_is_jwt_shape",
        "i07_ack_64_plain_ok",
        "i08_hostile_state_preview_refused",
        "i09_hostile_state_handoff_not_stored",
    ] {
        run_id(id);
    }
}

// ---------------------------------------------------------------------------------- R1 to R6

#[test]
fn r1_a_hostile_preview_is_neither_cached_nor_stored() {
    let w = World::new(&json!({}));
    w.run_step(&json!({"op": "ha", "value": "@hostile"}));
    let before = w.count("SELECT count(*) FROM fenced_previews");
    let res = w.run_step(&json!({"op": "prepare", "job": "j2", "expect": 22.0}));
    assert_eq!(res["code"], "PREVIEW_NOT_CLEAN");
    assert_eq!(w.count("SELECT count(*) FROM fenced_previews"), before);
    // The payload of the refused job was never put in the payload store.
    let job = HaActionPlanner::new(w.policy.clone())
        .plan(
            "set_setpoint",
            &Raw::map(vec![("temperature", Raw::Float(22.0))]),
        )
        .unwrap();
    use endora_foundation::application::ports::PayloadStore as _;
    assert!(w.payloads.get(&job.payload_sha256).is_none());
    assert!(w.leak_scan().is_empty());
}

#[test]
fn r2_g8_refusal_codes_reach_the_tier_unchanged() {
    for (id, code) in [
        (
            "d01_adapter_denied_service_domain",
            "SERVICE_NOT_ALLOWLISTED",
        ),
        ("d02_adapter_unlisted_service", "SERVICE_NOT_ALLOWLISTED"),
        ("d03_adapter_bound_to_other_entity", "WRONG_TARGET"),
        (
            "d04_adapter_entity_not_allowlisted",
            "ENTITY_NOT_ALLOWLISTED",
        ),
        (
            "d21_denied_domain_even_when_owner_listed",
            "SERVICE_NOT_ALLOWLISTED",
        ),
    ] {
        let t = run_id(id);
        assert_eq!(t.steps[0]["code"], code, "{id}");
        assert_eq!(t.final_["tier"], json!({}), "{id}: no claim row");
    }
}

#[test]
fn r3_g3_a_node_that_does_not_own_the_responsibility_writes_no_claim() {
    let t = run_id("b11_not_owner_node");
    assert_eq!(t.final_["tier"], json!({}));
}

#[test]
fn r4_a_clock_stepped_back_never_wedges_the_row_open() {
    // After the POST the clock steps back 5 s: the close is clamped to the claim's instant.
    let s = json!({"setup": {}, "steps": [
        {"op": "handoff", "incident": "i-a", "hooks": [{"phase": "after_post", "advance": -5000}]}]});
    let (w, t) = trace_with(&s, Extra::default());
    assert_eq!(t.steps[0]["closure"], "confirmed");
    let r = w.rows("SELECT intent_ms, closed_ms FROM tier_fenced_jobs", &[]);
    assert_eq!(r[0][0], r[0][1], "closed_ms == intent_ms");
    // A crash after the claim, then a clock 5 s behind the claim: recovery still closes it,
    // with its outcome in the same transaction.
    let s = json!({"setup": {}, "steps": [
        {"op": "handoff", "incident": "i-a", "crash": "after_tier_insert"}]});
    let (w, _) = trace_with(&s, Extra::default());
    w.clock.advance(-5000);
    let res = w.run_step(&json!({"op": "recover"}));
    assert_eq!(res["closures"], json!([["main", "unapplied"]]));
    let r = w.rows("SELECT intent_ms, closed_ms FROM tier_fenced_jobs", &[]);
    assert_eq!(r[0][0], r[0][1]);
    assert_eq!(
        w.summary()["outcomes"],
        json!({"i-a": "handed_off/unapplied"})
    );
}

#[test]
fn r5_g12_returns_before_the_post_even_when_its_rows_are_refused() {
    let t = run_id("g10_frozen_log_at_slot_revocation");
    assert_eq!(t.steps[0]["code"], "REVOKED_IN_FLIGHT");
    assert_eq!(t.final_["posts"], 0);
    assert_eq!(t.final_["fenced"]["main"], "open");
}

#[test]
fn r6_the_schema_17_reads_answer_from_existing_tables() {
    let s = json!({"setup": {}, "steps": [
        {"op": "handoff", "incident": "i-a", "crash": "after_tier_insert"}]});
    let (w, _) = trace_with(&s, Extra::default());
    let store = w.store.borrow();
    let main = w.previews.borrow()["main"].clone();
    assert!(store.tier_fenced_job_incident_exists("i-a").unwrap());
    assert!(!store.tier_fenced_job_incident_exists("i-b").unwrap());
    let open = store.open_tier_fenced_jobs(RID).unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].job_id, main.job_id);
    assert_eq!(open[0].incident_id, "i-a");
    let pv = store
        .fenced_preview_by_job_id(RID, &main.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(pv.preview_id, main.preview_id);
    assert!(
        store
            .fenced_preview_by_job_id("other", &main.job_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        endora_foundation::infrastructure::SCHEMA_VERSION,
        17,
        "no schema step"
    );
}

// ---------------------------------------------------------------------------------- T9, T10

#[test]
fn t9_the_store_walls_refuse_raw_sql_attacks() {
    let (w, t) = trace_with(&scenario("a01_happy_confirmed"), Extra::default());
    assert_eq!(t.steps[0]["closure"], "confirmed");
    let c = w.raw_conn();
    // A second attempt of the same job, copied from the first: one attempt per job.
    let second = c.execute(
        "INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, state, reason, dedupe_key, fence_token, detail, at_ms)
         SELECT node, responsibility_id, occurrence_id, scheduled_ms, kind, state, reason, dedupe_key, fence_token, detail, at_ms
         FROM responsibility_log WHERE kind = 'effect_attempted'",
        [],
    );
    assert!(second.unwrap_err().to_string().contains("attempt"));
    // After a revocation, an intent stamped at or after it: no new effect after revocation.
    let now = w.now();
    assert!(w.revoke(now - 1000));
    let late = c.execute(
        "INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, state, reason, dedupe_key, fence_token, detail, at_ms)
         SELECT node, responsibility_id, occurrence_id, scheduled_ms, kind, state, reason, dedupe_key, fence_token, detail, ?1
         FROM responsibility_log WHERE kind = 'intent_written'",
        [now],
    );
    assert!(late.is_err());
    // An open tier row cannot be closed twice, nor born closed.
    let twice = c.execute(
        "UPDATE tier_fenced_jobs SET closure = 'unapplied', closed_ms = closed_ms",
        [],
    );
    assert!(twice.is_err());
    assert_eq!(
        w.count("SELECT count(*) FROM responsibility_log WHERE kind = 'effect_attempted'"),
        1
    );
}

#[test]
fn t10_the_leak_scan_finds_a_planted_secret_in_the_file_the_wal_and_the_rows() {
    let (w, t) = trace_with(&scenario("a06_echo_secret_not_stored"), Extra::default());
    assert_eq!(t.final_["leaks"], json!([]));
    // Positive control: one committed row carrying the bearer token.
    w.raw_conn()
        .execute(
            "INSERT INTO responsibility_log (node, kind, detail, at_ms) VALUES ('node-primary', 'heartbeat', json_object('note', ?1), 0)",
            [&w.bearer],
        )
        .unwrap();
    let found = w.leak_scan();
    assert!(found.contains(&"db:bearer".to_owned()), "{found:?}");
    assert!(found.contains(&"dump:bearer".to_owned()), "{found:?}");
    // Error texts carry codes only.
    for e in w.errors.borrow().iter() {
        for secret in w.secret_labels().values() {
            assert!(!e.contains(secret.as_str()));
        }
    }
}

#[test]
fn t10_no_corpus_scenario_leaves_a_secret_anywhere() {
    for s in scenarios() {
        let t = trace(&s);
        assert_eq!(t.final_["leaks"], json!([]), "{}", s["id"]);
    }
}

#[test]
fn the_handoff_adapter_stays_off_the_wire_on_every_refused_gate() {
    for id in [
        "b01_origin_tier2_refused",
        "b04_origin_unknown_word",
        "b06_facts_invalid",
        "b09_not_fenced",
        "b10_ghost_job_not_authorized",
        "c01_token_unknown",
        "c03_wrong_tier_frontier_token",
        "c04_expired_exactly_at_gate",
    ] {
        let (w, t) = trace_with(&scenario(id), Extra::default());
        assert_eq!(t.final_["posts"], 0, "{id}");
        assert_eq!(w.mock.calls() > 0, w.mock.gets() > 0, "{id}: only reads");
    }
}

#[test]
fn the_uid_of_the_token_file_is_the_running_user() {
    let w = World::new(&json!({}));
    assert_eq!(std::fs::metadata(&w.send_token).unwrap().uid(), w.uid);
}
