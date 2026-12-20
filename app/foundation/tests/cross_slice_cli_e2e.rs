//! Cross-slice end-to-end proof at the adapter and binary edge (work #325, over the #306 stack).
//! The domain-level half is `domains/foundation/tests/cross_slice_e2e.rs`; this half needs the
//! command line crate's adapters:
//!
//! 1. the tiered handoff (#317) reaches the state-transition arm (#316 store, #320 runtime) and
//!    the home-automation REST adapter against an in-process `127.0.0.1:0` mock: confirmed once
//!    with the intent and the spent token durable before the POST, a lost answer reconciled by a
//!    loopback read with zero duplicate POSTs, a lost-before-apply POST closed honestly
//!    unconfirmed, a refusal before any send closing the handoff row `unapplied`, and a
//!    sub-second revocation refusing escalation and handoff while the attempt from before it is
//!    settled with no new POST. The tiered port has no production adapter onto the
//!    state-transition arm (`FencedRuntimeHandoff` wraps the ledger arm only), so the port below
//!    is a TEST-ONLY bridge built from public API, exactly as `FencedRuntimeHandoff` is built;
//! 2. two machines over RFC 7250 Ed25519 raw-public-key TLS 1.3 on the loopback address
//!    (#313, #315, #321): pair, a `pair grant` from another process, granted rows and cursors
//!    replicated once both ways, the steady-state catch-up gate (#321 B1), fenced and tiered rows
//!    beside replication that never cross the wire, then an online revoke failing closed at once;
//! 3. the real binary on two machines: one bound by its own `node_slots` row steps cleanly to its
//!    spool, one unbound makes no `DB.outbox/` directory at all (#314 B3 with the #321 seam);
//! 4. swapped link and FIFO traps against `OutboxSink`, `SnapshotFileSource` and the
//!    home-automation token file all fail closed with zero victim writes and no hang.
//!
//! Every key, address, entity and time is synthetic; tokens are built at run time.

#![cfg(unix)]

#[allow(dead_code)]
#[path = "../src/pairing_http.rs"]
mod pairing_http;

mod ha_support;

#[path = "../../../domains/foundation/tests/peer_log_support/mod.rs"]
mod peer_log_support;

#[path = "../../../domains/foundation/tests/tiered_support/mod.rs"]
mod tiered_support;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::ops::Deref;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::mpsc::{Receiver, sync_channel};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use endora_foundation::application::fenced::{FencedError, JobStatus};
use endora_foundation::application::owner_token::token_hash;
use endora_foundation::application::ports::{
    Delivery, DeliveryFault, DeliveryOutcome, DeliverySink, FencedHandoffPort, FetchFault,
    FetchResult, HandoffJobState, HandoffUncertain, SlotView, SourceFetcher,
};
use endora_foundation::application::tiered::{
    TieredError, TieredPorts, TieredRuntime, tier_job_id,
};
use endora_foundation::application::{
    Ceremony, Core, InboundRoute, OfferHello, PairingCode, PairingLoop, PairingNoticeStore,
    PairingTransport, PeerLogCode, Reply, Route, RouteTable, SlotTarget, SourceConfig, TickCaps,
    TickParams, TickReport, TickState, TransportError, decode_frame, parse_log_refusal,
};
use endora_foundation::domain::pairing::endpoint::{self, PeerEndpoint, TlsRequirement};
use endora_foundation::domain::pairing::{EffectClass, PairingState, PeerId, PublicKey};
use endora_foundation::domain::responsibility::{Node, Raw, Responsibility};
use endora_foundation::domain::tiered_policy::TieredPolicy;
use endora_foundation::infrastructure::{
    FsPairingNoticeStore, ManualClock, OutboxSink, RingPairingCrypto, SnapshotFileSource,
};
use endora_foundation_observe::ha::{read_token_file, read_token_file_with};
use endora_kernel::Clock as _;
use serde_json::json;

use ha_support::{Apply, Env as HaEnv, MAIN, Opts, Plan, Reply as HaReply, THERMO};
use pairing_http::{HttpPairingClient, HttpPairingServer, Inbound, Listener, Outbound, PinSlot};
use peer_log_support::{
    Side, UNTIL_S, advance, bind_all, declared, grant_event, heartbeat_row, hold_both, label, none,
    source_row, token,
};
use tiered_support::{
    Counts, Outside, World, default_policy, expand, incident, merge_policy, proposal, rename_rule,
};

const W: &str = "node-watchdog";
const P: &str = "node-primary";

// ================================================================ shared helpers

fn code<T: std::fmt::Debug>(r: Result<T, TieredError>) -> String {
    match r {
        Err(e) => e.code().to_owned(),
        Ok(v) => panic!("expected a refusal, got {v:?}"),
    }
}

/// A scratch directory that is removed when the test ends, on a pass and on a panic alike.
struct Scratch(PathBuf);

impl Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cross-slice-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

/// The tiered ports' scripted world over an EXISTING store file (the shared store).
fn world_on(db: &Path, clock: Arc<ManualClock>, rid: &str) -> World {
    World {
        outside: Outside { db: db.to_owned() },
        clock,
        responsibility_id: rid.to_owned(),
        counts: Counts::default(),
        local_script: RefCell::new(VecDeque::new()),
        local_requests: RefCell::new(Vec::new()),
        local_replies: RefCell::new(Vec::new()),
        frontier_resp: RefCell::new(None),
        verifier_resp: RefCell::new(None),
        verifier_families: RefCell::new(Vec::new()),
        verifier_family: RefCell::new("fam-verify".to_owned()),
        oracle: RefCell::new(Vec::new()),
        fenced_mode: RefCell::new("ok".to_owned()),
        authorized_jobs: RefCell::new(BTreeSet::new()),
        submits: RefCell::new(Vec::new()),
        queries: RefCell::new(Vec::new()),
        seen_intent: RefCell::new(Vec::new()),
        seen_txn: RefCell::new(Vec::new()),
        payloads: RefCell::new(BTreeMap::new()),
    }
}

fn tiered_policy(rid: &str) -> TieredPolicy {
    let doc = merge_policy(&default_policy(rid), &json!({}));
    TieredPolicy::from_raw(&expand(&doc)).unwrap()
}

fn handoff(id: &str, job: &str, origin: &str) -> Raw {
    expand(
        &json!({"incident_id": id, "job_id": job, "origin": origin, "facts": {"state": "known", "age_ms": 1000}}),
    )
}

/// Runs `work` on its own thread and waits a bounded time: a hang is a failed test.
fn within_five_seconds<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    rx.recv_timeout(Duration::from_secs(5)).ok()
}

/// Makes a named pipe at `path`. A host without a working `mkfifo` fails the test loudly: a
/// silently skipped trap case would read as a pass that proved nothing.
fn make_fifo(path: &Path) {
    let made = Command::new("mkfifo").arg(path).status();
    assert!(
        made.as_ref().is_ok_and(|s| s.success()),
        "mkfifo is required for the FIFO trap cases and is unavailable or failed ({made:?}): \
         install it rather than skipping the traps"
    );
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn files_in(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, Iterator::count)
}

fn contains_bytes(haystack: &[u8], needle: &str) -> bool {
    assert!(!needle.is_empty(), "an empty secret matches everything");
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

/// Where any of `secrets` appears: every text and blob column of every table in `sqlite_master`
/// (not a hand-picked few), the raw bytes of the database file and its WAL, and every error text
/// the scenario produced. An empty list means none of them is stored or shown.
fn clear_leaks(env: &HaEnv, secrets: &[&str]) -> Vec<String> {
    use rusqlite::types::ValueRef;
    let mut found = Vec::new();
    let c = env.raw_conn();
    let tables: Vec<String> = c
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        tables.len() >= 25,
        "the scan covers the whole schema, not a few tables: {tables:?}"
    );
    for t in &tables {
        let mut st = c.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let n = st.column_count();
        let mut rows = st.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            for i in 0..n {
                let (ValueRef::Text(b) | ValueRef::Blob(b)) = r.get_ref(i).unwrap() else {
                    continue;
                };
                for s in secrets {
                    if contains_bytes(b, s) {
                        found.push(format!("table {t} column {i}"));
                    }
                }
            }
        }
    }
    let wal = PathBuf::from(format!("{}-wal", env.db.display()));
    for file in [env.db.clone(), wal] {
        let Ok(bytes) = std::fs::read(&file) else {
            continue;
        };
        for s in secrets {
            if contains_bytes(&bytes, s) {
                found.push(format!("file bytes {}", file.display()));
            }
        }
    }
    for (i, text) in env.error_texts.borrow().iter().enumerate() {
        for s in secrets {
            if contains_bytes(text.as_bytes(), s) {
                found.push(format!("error text #{i}"));
            }
        }
    }
    found
}

// ================================================================ 1. tiered -> HA loopback

/// A TEST-ONLY `FencedHandoffPort` onto the state-transition arm: the same three moves as the
/// production `FencedRuntimeHandoff` (owner grant, one submit, a read to settle), built from
/// public API only. A refusal by the arm happens before any send, so it reads as never
/// applied; anything else uncertain is read once, and a state-transition target can never prove
/// a call unapplied, so an unproved read stays unknown.
struct TransitionHandoff<'e> {
    ha: &'e HaEnv,
    grants: RefCell<BTreeMap<String, (String, String)>>,
    refused_before_send: RefCell<BTreeSet<String>>,
}

impl<'e> TransitionHandoff<'e> {
    fn new(ha: &'e HaEnv) -> Self {
        Self {
            ha,
            grants: RefCell::new(BTreeMap::new()),
            refused_before_send: RefCell::new(BTreeSet::new()),
        }
    }

    fn grant(&self, preview_id: &str, token: &str) -> String {
        let pv = self
            .ha
            .core
            .store()
            .fenced_preview_by_id(preview_id)
            .unwrap()
            .unwrap();
        let job = tier_job_id(&pv.job_identity).unwrap();
        self.grants
            .borrow_mut()
            .insert(job.clone(), (preview_id.to_owned(), token.to_owned()));
        job
    }

    fn grant_of(&self, job: &str) -> Option<(String, String)> {
        self.grants.borrow().get(job).cloned()
    }
}

impl FencedHandoffPort for TransitionHandoff<'_> {
    fn authorized(&self, job_id: &str) -> bool {
        let Some((preview_id, token)) = self.grant_of(job_id) else {
            return false;
        };
        token_hash(&token)
            .and_then(|h| self.ha.core.store().fenced_authorization(&h).ok().flatten())
            .is_some_and(|a| a.preview_id == preview_id && a.consumed_ms.is_none())
    }

    fn submit(&self, job_id: &str) -> Result<(), HandoffUncertain> {
        let Some((preview_id, token)) = self.grant_of(job_id) else {
            return Err(HandoffUncertain);
        };
        match self.ha.with_rt(MAIN, |rt| rt.submit(&preview_id, &token)) {
            Ok(o) if o.status == JobStatus::Confirmed => Ok(()),
            Ok(_) => Err(HandoffUncertain),
            Err(FencedError::Refused(_)) => {
                self.refused_before_send
                    .borrow_mut()
                    .insert(job_id.to_owned());
                Err(HandoffUncertain)
            }
            Err(_) => Err(HandoffUncertain),
        }
    }

    fn query(&self, job_id: &str) -> Result<HandoffJobState, HandoffUncertain> {
        if self.refused_before_send.borrow().contains(job_id) {
            return Ok(HandoffJobState::Unapplied);
        }
        let Some((preview_id, _)) = self.grant_of(job_id) else {
            return Err(HandoffUncertain);
        };
        match self.ha.with_rt(MAIN, |rt| rt.reconcile_once(&preview_id)) {
            Ok(o) if o.status == JobStatus::Confirmed => Ok(HandoffJobState::Applied),
            Ok(o) if o.closure.as_deref().is_some_and(|c| c.starts_with("done/")) => {
                Ok(HandoffJobState::Applied)
            }
            Ok(_) => Ok(HandoffJobState::Unknown),
            Err(_) => Err(HandoffUncertain),
        }
    }
}

fn temp(v: f64) -> Raw {
    Raw::map(vec![("temperature", Raw::Float(v))])
}

fn heat(env: &HaEnv, setpoint: f64) {
    env.mock.set_entity(
        THERMO,
        "heat",
        Some(json!({"temperature": setpoint})),
        0,
        None,
    );
}

/// Suite 1 (HA edge): the tiered handoff through the state-transition arm to the REST adapter.
#[test]
#[allow(clippy::too_many_lines)]
fn tiered_handoff_reaches_the_home_automation_arm_over_loopback_with_zero_duplicates() {
    let env = HaEnv::new(Opts::default());
    let world = world_on(&env.db, env.clock.clone(), MAIN);
    let tokens = tiered_support::DetTokens::new("e2e-ha");
    let port = TransitionHandoff::new(&env);
    let rt = TieredRuntime::new(
        env.core.store(),
        env.clock.as_ref(),
        tiered_policy(MAIN),
        TieredPorts {
            tier1: &world,
            frontier: &world,
            verifier: &world,
            fenced: &port,
            payloads: &world,
        },
        &tokens,
    );

    // (a) Preview, single-use owner token, durable intent, one POST, confirmed.
    heat(&env, 20.0);
    let (_, pv_a, tok_a) = env.prepare("set_setpoint", temp(21.5));
    let job_a = port.grant(&pv_a.preview_id, &tok_a);
    assert_eq!(
        code(rt.handoff_fenced(&handoff("ha-m", &job_a, "tier2"))),
        "MODEL_ACTUATION_REFUSED"
    );
    assert_eq!(env.mock.posts(), 0, "a model never actuates");
    let a = rt
        .handoff_fenced(&handoff("ha-a", &job_a, "deterministic"))
        .unwrap();
    assert_eq!((a.status, a.closure), ("handed_off", Some("confirmed")));
    assert_eq!(env.mock.posts(), 1);
    assert_eq!(env.mock.attribute(THERMO, "temperature"), json!(21.5));
    let snap = env
        .mock
        .log()
        .into_iter()
        .rev()
        .find(|l| l.method == "POST")
        .and_then(|l| l.snap)
        .unwrap();
    assert!(
        snap.intent_rows > 0 && snap.consumed_auths > 0 && !snap.in_transaction,
        "the intent and the spent token were durable, outside a transaction: {snap:?}"
    );
    assert!(snap.body_matches_preview, "the previewed body");
    assert_eq!(
        code(rt.handoff_fenced(&handoff("ha-a2", &job_a, "deterministic"))),
        "ALREADY_SUBMITTED"
    );
    assert!(env.submit(&pv_a.preview_id, &tok_a).is_err(), "single use");
    assert_eq!(env.mock.posts(), 1);

    // (b) The answer is lost after the target applied: one POST, then a loopback read proves it.
    heat(&env, 20.0);
    let (_, pv_b, tok_b) = env.prepare("set_setpoint", temp(22.0));
    let job_b = port.grant(&pv_b.preview_id, &tok_b);
    env.mock.plan_post(Plan::of(HaReply::Timeout));
    let gets_before = env.mock.gets_after_post();
    let b = rt
        .handoff_fenced(&handoff("ha-b", &job_b, "deterministic"))
        .unwrap();
    assert_eq!(b.closure, Some("confirmed"), "{b:?}");
    assert_eq!(
        env.mock.posts(),
        2,
        "max_fault_duplicate_bound = 0: no second POST"
    );
    assert!(
        env.mock.gets_after_post() > gets_before,
        "settled by a read"
    );
    assert_eq!(env.mock.attribute(THERMO, "temperature"), json!(22.0));

    // (b2) The POST is lost before the target applied: honestly unconfirmed, never resent.
    heat(&env, 20.0);
    let (_, pv_u, tok_u) = env.prepare("set_setpoint", temp(23.0));
    let job_u = port.grant(&pv_u.preview_id, &tok_u);
    env.mock
        .plan_post(Plan::of(HaReply::Timeout).apply(Apply::No));
    let u = rt
        .handoff_fenced(&handoff("ha-u", &job_u, "deterministic"))
        .unwrap();
    assert_eq!(u.closure, Some("started_unconfirmed"), "{u:?}");
    assert_eq!(env.mock.posts(), 3);
    assert_eq!(env.mock.attribute(THERMO, "temperature"), json!(20.0));

    // (c) A refusal before any send (the required fact no longer holds): the handoff row
    // closes `unapplied` and nothing reached the target.
    heat(&env, 20.0);
    let (_, pv_c, tok_c) = env.prepare("set_setpoint", temp(24.0));
    let job_c = port.grant(&pv_c.preview_id, &tok_c);
    env.mock.set_entity(THERMO, "off", None, 0, None);
    let c = rt
        .handoff_fenced(&handoff("ha-c", &job_c, "deterministic"))
        .unwrap();
    assert_eq!((c.status, c.closure), ("handed_off", Some("unapplied")));
    assert_eq!(env.mock.posts(), 3, "no POST");

    // (d) A sub-second revocation.
    heat(&env, 20.0);
    let (_, pv_d, tok_d) = env.prepare("set_setpoint", temp(25.0));
    let (_, pv_e, tok_e) = env.prepare("set_setpoint", temp(19.0));
    let job_d = port.grant(&pv_d.preview_id, &tok_d);
    let job_e = port.grant(&pv_e.preview_id, &tok_e);
    let late = rt
        .handle(
            &incident(json!({"incident_id": "ha-late", "files_touched": 3})),
            None,
        )
        .unwrap();
    let late_t = rt
        .issue_authorization(
            "node-primary",
            &late.packet_sha256.unwrap(),
            &Raw::Int(30),
            &Raw::Int(3_600_000),
        )
        .unwrap();
    let revoke_at = (env.now() / 1000 + 1) * 1000 + 250;
    // This arm sets `revoked_ms` with the harness's raw SQL (`env.revoke_at`); the production
    // `Core::revoke_responsibility` call is exercised in `cross_slice_e2e.rs` (suite 1, step d).
    env.revoke_at(MAIN, revoke_at);
    env.at(revoke_at - 1);
    env.mock
        .plan_post(Plan::of(HaReply::Timeout).apply(Apply::No));
    let d = rt
        .handoff_fenced(&handoff("ha-d", &job_d, "deterministic"))
        .unwrap();
    assert_eq!(
        d.status, "handed_off",
        "one millisecond before the revocation"
    );
    assert_eq!(
        d.closure,
        Some("started_unconfirmed"),
        "a POST lost before the target applied is never claimed applied or unapplied"
    );
    let posts = env.mock.posts();
    assert_eq!(posts, 4);
    env.at(revoke_at);
    let mut reply = proposal(rename_rule());
    reply["units"] = json!(5);
    *world.frontier_resp.borrow_mut() = Some(expand(&reply));
    assert_eq!(code(rt.escalate("ha-late", &late_t.token)), "REVOKED");
    assert_eq!(
        code(rt.handoff_fenced(&handoff("ha-e", &job_e, "deterministic"))),
        "REVOKED"
    );
    assert!(
        env.submit(&pv_e.preview_id, &tok_e).is_err(),
        "the arm refuses too"
    );
    assert_eq!(world.counts.frontier.get(), 0, "no frontier call");
    // The attempt from before the revocation is read again and settled honestly: no new POST.
    env.advance(1_000);
    let settled = env
        .recover(&pv_d.preview_id)
        .expect("recover reads the attempt from before the revocation");
    assert_eq!(
        (settled.status, settled.posts),
        (JobStatus::Settled, 0),
        "already settled, and no send: {settled:?}"
    );
    assert_eq!(env.mock.posts(), posts, "no POST after the revocation");
    assert_eq!(env.mock.forbidden_posts(), 0);

    // Every handoff row joins its preview; the closures are what was proved.
    let rows = env.strings(
        "SELECT t.closure FROM tier_fenced_jobs t JOIN fenced_previews p ON t.job_id = replace(p.job_identity, '.', '-') ORDER BY t.rowid",
    );
    assert_eq!(rows.len(), 5, "{rows:?}");
    assert_eq!(
        &rows[..4],
        ["confirmed", "confirmed", "started_unconfirmed", "unapplied"]
    );
    assert_eq!(rows[4], "started_unconfirmed");
    // No owner token, and not the home-automation bearer token, in clear anywhere: every table
    // (fenced and tiered authorizations, the occurrence log, previews, calls, outcomes), the raw
    // bytes of the database file and its WAL, and every error text this scenario produced.
    let secrets: Vec<&str> = [
        &tok_a,
        &tok_b,
        &tok_u,
        &tok_c,
        &tok_d,
        &tok_e,
        &late_t.token,
        &env.token_value,
    ]
    .iter()
    .map(|t| t.as_str())
    .collect();
    let leaks = clear_leaks(&env, &secrets);
    assert!(
        leaks.is_empty(),
        "a secret is stored or shown in clear: {leaks:?}"
    );
    // Positive control: the same scan DOES see what is stored, here the hash of an issued token
    // (in the fenced authorizations table and in the file's bytes).
    let hashed = token_hash(&tok_a).unwrap();
    let seen = clear_leaks(&env, &[hashed.as_str()]);
    assert!(
        seen.iter()
            .any(|l| l.contains("table fenced_authorizations")),
        "the scan reads table text: {seen:?}"
    );
    assert!(
        seen.iter().any(|l| l.starts_with("file bytes")),
        "the scan reads the raw file: {seen:?}"
    );
}

// ================================================================ 2. two machines over TLS 1.3

/// One machine: a `Side` and its HTTPS server with the route table kept fresh.
struct Machine {
    side: Side,
    ring: Arc<RingPairingCrypto>,
    notices: FsPairingNoticeStore,
    routes: Arc<RwLock<RouteTable>>,
    pin: Arc<PinSlot>,
    rx: Option<Receiver<Inbound>>,
    server: Option<HttpPairingServer>,
    offer: Cell<Option<i64>>,
}

impl Deref for Machine {
    type Target = Side;
    fn deref(&self) -> &Side {
        &self.side
    }
}

impl Machine {
    fn new(name: &str) -> Self {
        let side = Side::new(&format!("e2e-tls-{name}"));
        let ring = Arc::new(side.crypto());
        let notices = side.notices();
        Self {
            side,
            ring,
            notices,
            routes: Arc::new(RwLock::new(RouteTable::default())),
            pin: Arc::new(PinSlot::new()),
            rx: None,
            server: None,
            offer: Cell::new(None),
        }
    }
    fn listen(&mut self) {
        let (tx, rx) = sync_channel(8);
        let clock = Arc::clone(&self.side.clock);
        let server = HttpPairingServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            Listener {
                crypto: Arc::clone(&self.ring),
                key_dir: self.side.keys.clone(),
                routes: Arc::clone(&self.routes),
                inbox: tx,
                pin: Some(Arc::clone(&self.pin)),
                pin_wait: Duration::from_millis(300),
                now_ms: Arc::new(move || clock.now().unix_millis()),
            },
        )
        .unwrap();
        self.server = Some(server);
        self.rx = Some(rx);
        self.refresh();
    }
    fn addr(&self) -> SocketAddr {
        self.server.as_ref().unwrap().local_addr()
    }
    fn endpoint(&self) -> PeerEndpoint {
        endpoint::parse(
            &format!("https://127.0.0.1:{}", self.addr().port()),
            TlsRequirement::Required,
        )
        .unwrap()
    }
    fn refresh(&self) {
        let table = self
            .side
            .core
            .pairing_routes(&*self.ring, &self.notices, self.offer.get())
            .unwrap();
        *self.routes.write().unwrap() = table;
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        if let Some(s) = self.server.take() {
            s.stop();
        }
    }
}

/// The listening machine's loop thread, played on the test thread; every body both ways kept.
struct Served<'a> {
    node: &'a Machine,
    client: HttpPairingClient,
    ceremony: RefCell<Option<Ceremony>>,
    state: RefCell<PairingLoop>,
    bodies: RefCell<Vec<Vec<u8>>>,
}

impl<'a> Served<'a> {
    fn new(node: &'a Machine) -> Self {
        Self {
            node,
            client: HttpPairingClient::new().unwrap(),
            ceremony: RefCell::new(None),
            state: RefCell::new(PairingLoop::new()),
            bodies: RefCell::new(Vec::new()),
        }
    }
    fn serve(&self, inbound: Inbound) {
        self.bodies.borrow_mut().push(inbound.body.clone());
        let reply = inbound.reply.clone();
        let (tx, rx) = sync_channel(1);
        pairing_http::serve_one(
            &self.node.core,
            &*self.node.ring,
            &self.node.notices,
            self.ceremony.borrow_mut().as_mut(),
            &mut self.state.borrow_mut(),
            Inbound {
                reply: tx,
                ..inbound
            },
        );
        self.node.refresh();
        let out = rx.recv().unwrap_or(Outbound {
            status: 503,
            body: Vec::new(),
        });
        self.bodies.borrow_mut().push(out.body.clone());
        let _ = reply.send(out);
    }
    fn pump<T: Send>(&self, work: impl FnOnce(&HttpPairingClient) -> T + Send) -> T {
        let rx = self.node.rx.as_ref().unwrap();
        let client = &self.client;
        std::thread::scope(|s| {
            let job = s.spawn(move || work(client));
            while !job.is_finished() {
                if let Ok(inbound) = rx.recv_timeout(Duration::from_millis(5)) {
                    self.serve(inbound);
                }
            }
            job.join().unwrap()
        })
    }
}

impl PairingTransport for Served<'_> {
    fn hello(&self, e: &PeerEndpoint) -> Result<OfferHello, TransportError> {
        self.pump(|c| c.hello(e))
    }
    fn send(&self, e: &PeerEndpoint, r: &Route, body: &[u8]) -> Result<Reply, TransportError> {
        self.pump(|c| c.send(e, r, body))
    }
    fn poll_pin(
        &self,
        e: &PeerEndpoint,
        issuer: &PublicKey,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.pump(|c| c.poll_pin(e, issuer))
    }
    fn fetch_notice(
        &self,
        e: &PeerEndpoint,
        peer: &PeerId,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.pump(|c| c.fetch_notice(e, peer))
    }
    fn send_log(&self, e: &PeerEndpoint, r: &Route, body: &[u8]) -> Result<Reply, TransportError> {
        self.pump(|c| c.send_log(e, r, body))
    }
}

/// The full ceremony over real TLS: (issuer id, joiner id), both `key_pinned`.
fn ceremony(a: &Machine, b: &Machine, served: &Served<'_>) -> (i64, i64) {
    let issuer = a
        .core
        .pair_start(&a.proof(), &*a.ring, 600, Some(label("watch-box")))
        .unwrap();
    let a_id = issuer.pairing_id();
    let code = PairingCode::parse(&issuer.code().render()).unwrap();
    *served.ceremony.borrow_mut() = Some(Ceremony::Issuer(issuer));
    a.offer.set(Some(a_id));
    a.refresh();
    let ep = a.endpoint();
    let hello = served.hello(&ep).unwrap();
    let (joiner, request) = b
        .core
        .join_begin(&b.proof(), &*b.ring, &ep, code, &hello, label("node-b"))
        .unwrap();
    let b_id = joiner.pairing_id();
    let mut joiner = Ceremony::Joiner(joiner);
    let route = Route::Offer {
        issuer: hello.issuer_pub.clone(),
    };
    let reply = served.send(&ep, &route, &request).unwrap();
    assert_eq!(reply.status, 200);
    let verified = b
        .core
        .process_pairing_message(&*b.ring, Some(&mut joiner), b_id, &none(), &reply.body)
        .unwrap();
    assert_eq!(verified.decision.code(), "JOIN_ACCEPT_VERIFIED");
    {
        let mut held = served.ceremony.borrow_mut();
        let Some(Ceremony::Issuer(c)) = held.as_mut() else {
            panic!("the issuer's ceremony")
        };
        let done = a.core.pair_confirm(&a.proof(), &*a.ring, c, true).unwrap();
        a.pin.set(done.reply.unwrap());
    }
    a.refresh();
    let pin = served
        .poll_pin(&ep, &hello.issuer_pub)
        .unwrap()
        .expect("pin_confirm");
    let pinned = b
        .core
        .process_pairing_message(&*b.ring, Some(&mut joiner), b_id, &none(), &pin)
        .unwrap();
    assert_eq!(pinned.decision.code(), "KEY_PINNED");
    *served.ceremony.borrow_mut() = None;
    a.offer.set(None);
    a.refresh();
    (a_id, b_id)
}

fn tick(b: &Machine, served: &Served<'_>, lp: &mut PairingLoop) -> Vec<String> {
    b.core
        .pairing_tick(&*b.ring, served, &b.notices, lp, &declared())
        .unwrap()
        .into_iter()
        .map(|l| l.to_string())
        .collect()
}

fn step(a: &Side, b: &Side, ms: i64) {
    advance(&[a, b], ms);
}

fn route_to(b: &Machine, b_id: i64) -> Route {
    let peer = b.pairing(b_id).peer.unwrap();
    Route::Pinned {
        peer: peer.peer_id,
        key: peer.peer_pub,
    }
}

#[derive(Default)]
struct Taken(std::sync::Mutex<usize>);
impl DeliverySink for Taken {
    fn deliver(&self, _: &Delivery) -> DeliveryOutcome {
        *self.0.lock().unwrap() += 1;
        DeliveryOutcome::Delivered
    }
}
struct Quiet;
impl SourceFetcher for Quiet {
    fn fetch(&self, _: &str) -> FetchResult {
        FetchResult::Unreachable(FetchFault::NotConfigured)
    }
}
struct Bound(Node);
impl SlotView for Bound {
    fn bound_slot(&self) -> Option<Node> {
        Some(self.0)
    }
}

fn feed_params() -> TickParams {
    let mut sources = BTreeMap::new();
    sources.insert(
        "feed".to_owned(),
        SourceConfig {
            schema: "feed-v1".to_owned(),
            max_age_s: 3600,
        },
    );
    TickParams {
        every_s: 60,
        sources,
        caps: TickCaps::default(),
    }
}

/// Whether one tick of `side` as `slot` is held at the catch-up gate.
fn catching_up(side: &Side, slot: Node, state: &mut TickState) -> bool {
    match side
        .core
        .tick_responsibilities(
            &feed_params(),
            state,
            &Quiet,
            &Taken::default(),
            &Bound(slot),
        )
        .unwrap()
    {
        TickReport::Ran(run) => run.skipped.iter().any(|(_, w)| *w == "catch_up"),
        TickReport::Unbound => panic!("bound"),
    }
}

/// Suite 2: two machines over TLS 1.3 raw public keys, grants, replication, the catch-up gate,
/// fenced and tiered rows beside replication, and an online revoke failing closed at once.
#[test]
#[allow(clippy::too_many_lines)]
fn two_node_tls13_pairing_grants_replication_and_revocation_with_fenced_tiered_coexistence() {
    let mut a = Machine::new("a");
    let b = Machine::new("b");
    a.listen();
    let served = Served::new(&a);
    let mut lp = PairingLoop::new();
    let (a_id, b_id) = ceremony(&a, &b, &served);
    tick(&b, &served, &mut lp);
    assert_eq!(a.state(a_id), PairingState::Active);
    assert_eq!(b.state(b_id), PairingState::Active);
    bind_all(&a, &b, a_id, b_id);
    a.refresh();
    let peer = b.own_id(b_id);
    hold_both(&a, &b, "match-alerts");

    // `pair grant` from another process on the issuer's file, delivered head of line over TLS.
    let cli = a.process();
    let got = cli
        .pair_grant(
            &cli.authenticate_owner(&token()).unwrap(),
            &*a.ring,
            peer,
            grant_event(
                peer,
                "match-alerts",
                &[EffectClass::IdempotentInformational],
                UNTIL_S,
            ),
        )
        .unwrap();
    drop(cli);
    for _ in 0..3 {
        step(&a, &b, 1_000);
        tick(&b, &served, &mut lp);
    }
    assert_eq!(b.received_grants(), 1, "the grant was delivered once");
    assert!(
        served.bodies.borrow().contains(&got.notice),
        "the bytes on the wire are the bytes the grant process signed"
    );
    // A fenced grant is refused locally with zero writes.
    let before = a.dump();
    assert!(
        a.core
            .pair_grant(
                &a.proof(),
                &*a.ring,
                peer,
                grant_event(
                    peer,
                    "match-alerts",
                    &[EffectClass::FencedConsequential],
                    UNTIL_S
                ),
            )
            .is_err()
    );
    assert_eq!(a.dump(), before);

    // Fenced and tiered state on the issuer, beside replication.
    let fenced_first = (a.now_ms() / 1000 + 1) * 1000;
    a.core
        .add_responsibility(&a.proof(), fenced_record("valve-guard", fenced_first))
        .unwrap();
    let world = world_on(&a.db, a.clock.clone(), "valve-guard");
    let tier_tokens = tiered_support::DetTokens::new("e2e-tls-tier");
    let port = NoTarget;
    {
        let rt = TieredRuntime::new(
            a.core.store(),
            a.clock.as_ref(),
            tiered_policy("valve-guard"),
            TieredPorts {
                tier1: &world,
                frontier: &world,
                verifier: &world,
                fenced: &port,
                payloads: &world,
            },
            &tier_tokens,
        );
        rt.seed_guard(
            &expand(&json!({"area": "items"})),
            &expand(&json!({"kind": "required_fields", "fields": ["title"]})),
        )
        .unwrap();
        let ok = rt
            .handle(
                &incident(json!({"incident_id": "tls-g1", "class_key": {"area": "items"}, "observed": {"title": "t"}, "expected": {"title": "t"}})),
                None,
            )
            .unwrap();
        assert_eq!((ok.status, ok.tier, ok.model_calls), ("resolved", 0, 0));
    }

    // Granted and node-level rows replicate once, both ways; cursors follow.
    heartbeat_row(&b, W);
    source_row(&b, W, "match-alerts", 0, 16);
    heartbeat_row(&a, P);
    tick(&b, &served, &mut lp);
    step(&a, &b, 1_000);
    tick(&b, &served, &mut lp);
    assert_eq!(a.rows_of(W), 2);
    assert_eq!(b.rows_of(P), 1);
    assert_eq!(a.log_of(W), b.log_of(W), "the replica is the origin's log");
    assert_eq!(b.log_of(P), a.log_of(P));
    let top = b.count("SELECT MAX(seq) FROM responsibility_log WHERE node = 'node-watchdog'");
    let cur = a.core.store().peer_log_cursor(a_id).unwrap().unwrap();
    assert_eq!((cur.through_seq, cur.rows_in), (top, 2));
    for _ in 0..3 {
        step(&a, &b, 60_000);
        tick(&b, &served, &mut lp);
    }
    assert_eq!((a.rows_of(W), b.rows_of(P)), (2, 1), "never appended twice");
    // Fenced and tiered rows never cross the wire.
    for t in ["tier_guards", "tier_outcomes", "fenced_previews"] {
        assert_eq!(b.count(&format!("SELECT COUNT(*) FROM {t}")), 0, "{t}");
    }
    assert!(a.count("SELECT COUNT(*) FROM tier_outcomes") >= 1);
    assert_eq!(
        b.count("SELECT COUNT(*) FROM responsibilities WHERE id = 'valve-guard'"),
        0
    );

    // #321 B1: a steady-state exchange after the owner's last own row; an hour's outage; the
    // gate is closed on the first tick, writes nothing, and one applied frame opens it.
    heartbeat_row(&a, P);
    step(&a, &b, 1_000);
    tick(&b, &served, &mut lp);
    let marks = a.core.store().catch_up_marks(Node::Primary).unwrap();
    assert!(marks.last_frame_ms > marks.last_own_ms, "{marks:?}");
    step(&a, &b, 3_600_000);
    let mut st = TickState::fresh();
    assert!(catching_up(&a, Node::Primary, &mut st), "closed on tick 1");
    let rows = a.rows_of(P);
    assert!(catching_up(&a, Node::Primary, &mut st));
    assert_eq!(a.rows_of(P), rows, "a closed gate writes nothing");
    heartbeat_row(&b, W);
    tick(&b, &served, &mut lp);
    assert!(
        !catching_up(&a, Node::Primary, &mut st),
        "opened by one frame"
    );

    // An online revoke: both sides revoked at once, no grant, no live peer slot, and a captured
    // frame refused with zero writes by the Core and over the wire.
    let captured = served
        .bodies
        .borrow()
        .iter()
        .rev()
        .find(|body| {
            decode_frame(body).is_ok_and(|f| f.origin_node == Node::Watchdog && !f.rows.is_empty())
        })
        .cloned()
        .expect("a captured frame");
    let a_own = a.own_id(a_id);
    let done = a.core.pair_revoke(&a.proof(), &*a.ring, peer).unwrap();
    a.notices.put(&a_own, &done.notice.unwrap()).unwrap();
    a.refresh();
    tick(&b, &served, &mut lp);
    for (s, id) in [(&*a, a_id), (&*b, b_id)] {
        assert_eq!(s.state(id), PairingState::Revoked);
        assert_eq!(s.count("SELECT COUNT(*) FROM pairing_grants"), 0);
        assert_eq!(
            s.count("SELECT COUNT(*) FROM node_slots WHERE pairing_id IS NOT NULL AND unbound_ms IS NULL"),
            0
        );
    }
    let before = a.dump();
    let out = a
        .core
        .peer_log_inbound(
            &*a.ring,
            &mut served.state.borrow_mut(),
            InboundRoute::Pairing(a_id),
            &captured,
        )
        .unwrap();
    let refusal = parse_log_refusal(out.body()).map(|(c, _)| c);
    assert_eq!(
        (out.status(), refusal),
        (403, Some(PeerLogCode::PairingNotLive))
    );
    let wire = served.send_log(&a.endpoint(), &route_to(&b, b_id), &captured);
    // Fail closed on the wire: the transport errors, or the server answers an explicit refusal.
    match &wire {
        Err(_) => {}
        Ok(r) => assert!(
            matches!(r.status, 401 | 403 | 404),
            "never applied on the wire, got status {}",
            r.status
        ),
    }
    assert!(
        a.core
            .pair_grant(
                &a.proof(),
                &*a.ring,
                peer,
                grant_event(
                    peer,
                    "match-alerts",
                    &[EffectClass::IdempotentInformational],
                    UNTIL_S
                ),
            )
            .is_err(),
        "no grant to a revoked peer"
    );
    assert_eq!(a.dump(), before, "zero writes after the revoke");
    // Fenced and tiered state survives the revoke untouched.
    assert!(a.count("SELECT COUNT(*) FROM tier_outcomes") >= 1);
}

/// A tiered handoff port with no target: the TLS suite only records Tier 0 beside replication.
struct NoTarget;
impl FencedHandoffPort for NoTarget {
    fn authorized(&self, _: &str) -> bool {
        false
    }
    fn submit(&self, _: &str) -> Result<(), HandoffUncertain> {
        Err(HandoffUncertain)
    }
    fn query(&self, _: &str) -> Result<HandoffJobState, HandoffUncertain> {
        Err(HandoffUncertain)
    }
}

fn fenced_record(rid: &str, first_ms: i64) -> Responsibility {
    Responsibility::validate(&Raw::map(vec![
        ("responsibility_id", Raw::text(rid)),
        ("owner_node", Raw::text("node-primary")),
        ("watchdog_node", Raw::text("node-watchdog")),
        ("first_epoch_utc", Raw::Int(first_ms / 1000)),
        ("cadence_s", Raw::Int(3600)),
        ("window_s", Raw::Int(3600)),
        ("effect_class", Raw::text("fenced_consequential")),
        ("max_fault_duplicate_bound", Raw::Int(0)),
        ("takeover_allowed", Raw::Bool(false)),
        ("revoked", Raw::Bool(false)),
        (
            "slo_target",
            Raw::map(vec![
                ("coverage_permille", Raw::Int(1000)),
                ("freshness_max_s", Raw::Int(3600)),
                ("missed_run_budget", Raw::Int(0)),
            ]),
        ),
        (
            "params",
            Raw::map(vec![("target", Raw::text("target-one"))]),
        ),
    ]))
    .unwrap()
}

// ================================================================ 3. the binary, bound and unbound

const TOKEN: &str = concat!(
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef"
);

/// A proxy the environment names (a private address built at run time): never used.
fn proxy() -> String {
    format!(
        "http://{}:9",
        [172, 31, 0, 9].map(|o: u8| o.to_string()).join(".")
    )
}

fn run_bin(db: &Path, cfg: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_endora-foundation"))
        .arg("--db")
        .arg(db)
        .arg("--config")
        .arg(cfg)
        .env_remove("ENDORA_FOUNDATION_CONFIG")
        .env_remove("ENDORA_FOUNDATION_DB")
        .env_remove("ENDORA_OWNER_TOKEN_FILE")
        .envs([("HTTPS_PROXY", proxy()), ("HTTP_PROXY", proxy())])
        .args(args)
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn now_s() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// A machine holding one due informational responsibility and a fresh local feed; `bind`
/// gives it its own `node_slots` row (`pair bind-slot node-primary this-machine`).
fn machine_with_due_slot(dir: &Path, name: &str, bind: bool) -> PathBuf {
    let db = dir.join(format!("{name}.db"));
    let first = now_s() - 30;
    let core = Core::open(
        db.to_str().unwrap(),
        Arc::new(ManualClock::new((first - 60) * 1000)),
    )
    .unwrap();
    core.enroll_owner(TOKEN).unwrap();
    let proof = core.authenticate_owner(TOKEN).unwrap();
    let r = Responsibility::validate(&Raw::map(vec![
        ("responsibility_id", Raw::text("cli-a")),
        ("owner_node", Raw::text("node-primary")),
        ("watchdog_node", Raw::text("node-watchdog")),
        ("first_epoch_utc", Raw::Int(first)),
        ("cadence_s", Raw::Int(3600)),
        ("window_s", Raw::Int(600)),
        ("effect_class", Raw::text("idempotent_informational")),
        ("max_fault_duplicate_bound", Raw::Int(1)),
        ("takeover_allowed", Raw::Bool(true)),
        ("revoked", Raw::Bool(false)),
        (
            "slo_target",
            Raw::map(vec![
                ("coverage_permille", Raw::Int(1000)),
                ("freshness_max_s", Raw::Int(7200)),
                ("missed_run_budget", Raw::Int(0)),
            ]),
        ),
        (
            "params",
            Raw::map(vec![
                ("source", Raw::text("feed")),
                ("channel", Raw::text("chat")),
            ]),
        ),
    ]))
    .unwrap();
    core.add_responsibility(&proof, r).unwrap();
    if bind {
        core.bind_node_slot(&proof, Node::Primary, SlotTarget::ThisMachine)
            .unwrap();
    }
    drop(core);
    let sources = format!("{}.sources", db.display());
    std::fs::create_dir_all(&sources).unwrap();
    std::fs::write(
        format!("{sources}/feed.json"),
        format!(
            r#"{{"schema":"feed-v1","generated_at":{},"events":[{{"event_id":"e1","title":"Opening","venue":"Main Hall","city":"New York","start_epoch":{},"status":"scheduled"}}]}}"#,
            first - 5,
            first + 3000
        ),
    )
    .unwrap();
    db
}

fn log_rows(db: &Path) -> i64 {
    rusqlite::Connection::open(db)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM responsibility_log", [], |r| r.get(0))
        .unwrap()
}

/// Suite 3 (binary): a machine bound by its own `node_slots` row steps cleanly with no node line;
/// an unbound one does nothing and makes no `DB.outbox/` directory.
#[test]
fn the_binary_steps_a_slot_bound_machine_and_an_unbound_one_makes_no_outbox() {
    let dir = scratch("bin");
    let cfg = dir.join("c.conf");
    std::fs::write(
        &cfg,
        "responsibilities on\nresponsibility-source feed feed-v1 3600\n",
    )
    .unwrap();

    let unbound = machine_with_due_slot(&dir, "unbound", false);
    let o = run_bin(&unbound, &cfg, &["responsibility", "tick", "--once"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("unbound"), "{}", text(&o));
    assert_eq!(log_rows(&unbound), 0);
    assert!(
        !Path::new(&format!("{}.outbox", unbound.display())).exists(),
        "an unbound tick made the outbox directory"
    );
    let o = run_bin(&unbound, &cfg, &["run-due"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(!Path::new(&format!("{}.outbox", unbound.display())).exists());

    let bound = machine_with_due_slot(&dir, "bound", true);
    let o = run_bin(&bound, &cfg, &["responsibility", "tick", "--once"]);
    let out = text(&o);
    assert_eq!(o.status.code(), Some(0), "{out}");
    assert!(out.contains("slot node-primary"), "{out}");
    assert!(out.contains("stepped cli-a"), "{out}");
    assert!(out.contains("delivered 1"), "{out}");
    assert!(!out.contains(&proxy()), "no proxy is used or named");
    let outbox = PathBuf::from(format!("{}.outbox", bound.display()));
    assert_eq!(files_in(&outbox), 1);
    let o = run_bin(&bound, &cfg, &["responsibility", "tick", "--once"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(files_in(&outbox), 1, "nothing delivered twice");
}

// ================================================================ 4. link and FIFO traps

fn delivery() -> Delivery {
    Delivery {
        responsibility: "cli-a".to_owned(),
        occurrence: "cli-a@1800000000".to_owned(),
        key: "cli-a@1800000000#e1".to_owned(),
        kind: "new".to_owned(),
        channel: "chat".to_owned(),
        attempt: 1,
    }
}

fn not_configured(r: &FetchResult) -> bool {
    matches!(r, FetchResult::Unreachable(FetchFault::NotConfigured))
}

/// Suite 4: swapped links and named pipes against the outbox spool, the snapshot source and
/// the home-automation token file all fail closed with zero victim writes and no hang.
#[test]
#[allow(clippy::too_many_lines)]
fn swapped_link_and_fifo_traps_fail_closed_with_zero_victim_writes_and_no_hang() {
    let dir = scratch("traps");
    let victim = dir.join("victim");
    std::fs::create_dir_all(&victim).unwrap();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();

    // OutboxSink: a linked spool is refused at open.
    symlink(&victim, format!("{}.outbox", path("o1.db"))).unwrap();
    assert!(OutboxSink::beside(&path("o1.db")).is_err());
    // A spool swapped for a link after open: nothing is written through it.
    let sink = OutboxSink::beside(&path("o2.db")).unwrap();
    let real = format!("{}.outbox", path("o2.db"));
    std::fs::rename(&real, dir.join("o2-moved")).unwrap();
    symlink(&victim, &real).unwrap();
    assert_eq!(
        sink.deliver(&delivery()),
        DeliveryOutcome::Refused(DeliveryFault::Io)
    );
    // A named pipe in the spool's place: refused at once.
    let fifo_spool = format!("{}.outbox", path("o3.db"));
    make_fifo(Path::new(&fifo_spool));
    let db = path("o3.db");
    let got = within_five_seconds(move || OutboxSink::beside(&db).is_err());
    assert_eq!(got, Some(true), "a pipe spool is refused without blocking");
    assert_eq!(files_in(&victim), 0, "0 victim writes through the spool");
    assert_eq!(files_in(&dir.join("o2-moved")), 0);

    // SnapshotFileSource: a linked file, a linked directory and a named pipe all read as absent.
    let doc = r#"{"schema":"feed-v1","generated_at":1,"events":[]}"#;
    let outside_doc = dir.join("outside-feed.json");
    std::fs::write(&outside_doc, doc).unwrap();
    let s1 = format!("{}.sources", path("s1.db"));
    std::fs::create_dir_all(&s1).unwrap();
    symlink(&outside_doc, format!("{s1}/feed.json")).unwrap();
    assert!(not_configured(
        &SnapshotFileSource::beside(&path("s1.db")).fetch("feed")
    ));
    let real_dir = dir.join("real-sources");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::write(real_dir.join("feed.json"), doc).unwrap();
    symlink(&real_dir, format!("{}.sources", path("s2.db"))).unwrap();
    assert!(not_configured(
        &SnapshotFileSource::beside(&path("s2.db")).fetch("feed")
    ));
    let s3 = format!("{}.sources", path("s3.db"));
    std::fs::create_dir_all(&s3).unwrap();
    make_fifo(Path::new(&format!("{s3}/feed.json")));
    let src = SnapshotFileSource::beside(&path("s3.db"));
    let got = within_five_seconds(move || not_configured(&src.fetch("feed")));
    assert_eq!(got, Some(true), "a pipe source is refused without blocking");
    // Control: the same document as a plain file is read.
    let s4 = format!("{}.sources", path("s4.db"));
    std::fs::create_dir_all(&s4).unwrap();
    std::fs::write(format!("{s4}/feed.json"), doc).unwrap();
    assert!(matches!(
        SnapshotFileSource::beside(&path("s4.db")).fetch("feed"),
        FetchResult::Document(_)
    ));

    // The home-automation token file: a link, a pipe, and a swap after the parent was held.
    let uid = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&dir).unwrap().uid()
    };
    let write_0600 = |p: &Path, data: &[u8]| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(p, data).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    let good = dir.join("token-good");
    write_0600(&good, b"Tsyntheticsyntheticsynthetic01\n");
    assert!(read_token_file(&good, uid).is_ok(), "control");
    let link = dir.join("token-link");
    symlink(&good, &link).unwrap();
    assert_eq!(
        read_token_file(&link, uid).unwrap_err().code(),
        "TOKEN_SYMLINK_REFUSED"
    );
    let pipe = dir.join("token-pipe");
    make_fifo(&pipe);
    let p = pipe.clone();
    let got = within_five_seconds(move || read_token_file(&p, uid).map(|_| ()));
    assert_eq!(
        got.expect("the read blocked on a pipe").unwrap_err().code(),
        "TOKEN_NOT_REGULAR"
    );
    let swapped = dir.join("token-swapped");
    write_0600(&swapped, b"Tsyntheticsyntheticsynthetic02\n");
    let got = read_token_file_with(&swapped, uid, &|| {
        std::fs::remove_file(&swapped).unwrap();
        symlink(&good, &swapped).unwrap();
    });
    assert_eq!(got.unwrap_err().code(), "TOKEN_SYMLINK_REFUSED");

    // End to end: the adapter's own token file swapped for a link to another valid token. The
    // client refuses before any request, so the mock sees no call and no credential.
    let env = HaEnv::new(Opts::default());
    let other = env.dir.join("other-token");
    write_0600(&other, b"Tsyntheticsyntheticsynthetic03\n");
    std::fs::remove_file(&env.token_path).unwrap();
    symlink(&other, &env.token_path).unwrap();
    let calls = env.mock.calls();
    assert!(env.client.get(&format!("/api/states/{THERMO}")).is_err());
    assert_eq!(env.mock.calls(), calls, "no request with a swapped token");
    assert_eq!(env.mock.auth_seen(), 0, "no credential reached the mock");
}
