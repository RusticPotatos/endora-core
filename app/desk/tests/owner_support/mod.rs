//! Shared doubles for the owner-request tests (work #267). Every value is synthetic.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use endora_desk::owner_json::Json;
use endora_desk::owner_policy::{OwnerReq, Policy};
use endora_desk::owner_receipt::Location;
use endora_desk::owner_submit::{
    Entropy, InboxError, InboxPort, NoEntropy, OwnerSubmit, ReceiptPort, ReceiptRead, SpoolPort,
};
use endora_desk::ports::Clock;

pub const OWNER: &str = "owner@example.com";
pub const OTHER: &str = "second@example.com";
pub const HOST: &str = "desk.example.com:10002";
pub const ORIGIN: &str = "https://desk.example.com:10002";
pub const PROFILE: &str = "sandbox-roster/py-unittest";
pub const LINT: &str = "sandbox-roster/py-lint";
/// 2026-12-17T12:00:00Z.
pub const NOW_S: i64 = 1_797_508_800;

pub fn policy() -> Policy {
    let p = Policy {
        enabled: true,
        owner_logins: vec![OWNER.into(), OTHER.into()],
        origin: ORIGIN.into(),
        host: HOST.into(),
        profiles: vec![PROFILE.into()],
        ..Policy::default()
    };
    p.validate().unwrap();
    p
}

/// A clock the test moves (seconds).
#[derive(Clone)]
pub struct TestClock(pub Arc<Mutex<i64>>);
impl TestClock {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(NOW_S)))
    }
    pub fn advance(&self, s: i64) {
        *self.0.lock().unwrap() += s;
    }
}
impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        *self.0.lock().unwrap() * 1000
    }
}

/// Counting bytes: every draw differs, so ids and nonces differ.
pub struct Counter(pub AtomicU64);
impl Entropy for Counter {
    fn fill(&self, buf: &mut [u8]) -> Result<(), NoEntropy> {
        let n = self.0.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (n >> ((i % 8) * 8)) as u8 ^ (i as u8).wrapping_mul(31);
        }
        Ok(())
    }
}
pub fn counter() -> Arc<Counter> {
    Arc::new(Counter(AtomicU64::new(0)))
}

/// `(task id, bytes)` of each publication.
pub type Written = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// An inbox that records each publication and answers as scripted (default: published).
#[derive(Clone, Default)]
pub struct MemInbox {
    pub written: Written,
    pub script: Arc<Mutex<Vec<Result<(), InboxError>>>>,
    pub calls: Arc<Mutex<usize>>,
}
impl MemInbox {
    pub fn answer(&self, r: Result<(), InboxError>) {
        self.script.lock().unwrap().push(r);
    }
    pub fn count(&self) -> usize {
        self.written.lock().unwrap().len()
    }
}
impl InboxPort for MemInbox {
    fn submit(&self, task_id: &str, data: &[u8]) -> Result<(), InboxError> {
        *self.calls.lock().unwrap() += 1;
        let scripted = {
            let mut s = self.script.lock().unwrap();
            if s.is_empty() {
                None
            } else {
                Some(s.remove(0))
            }
        };
        let r = scripted.unwrap_or(Ok(()));
        if r.is_ok() || r == Err(InboxError::Uncertain) || r == Err(InboxError::Other) {
            self.written
                .lock()
                .unwrap()
                .push((task_id.to_owned(), data.to_vec()));
        }
        r
    }
}

/// A spool known by name.
#[derive(Clone, Default)]
pub struct MemSpool {
    pub at: Arc<Mutex<Vec<(String, Location)>>>,
    pub taken_prefixes: Arc<Mutex<Vec<String>>>,
}
impl SpoolPort for MemSpool {
    fn locate(&self, task_id: &str) -> Option<Location> {
        self.at
            .lock()
            .unwrap()
            .iter()
            .find(|(t, _)| t == task_id)
            .map(|(_, l)| *l)
    }
    fn taken(&self, task_id: &str) -> bool {
        self.locate(task_id).is_some()
            || self
                .taken_prefixes
                .lock()
                .unwrap()
                .iter()
                .any(|p| task_id.starts_with(p.as_str()))
    }
}

/// Receipts by `(label/verifier, task id)`.
#[derive(Clone, Default)]
pub struct MemReceipts {
    pub map: Arc<Mutex<Vec<(String, String, ReceiptRead)>>>,
}
impl MemReceipts {
    pub fn put(&self, profile: &str, task_id: &str, r: ReceiptRead) {
        self.map
            .lock()
            .unwrap()
            .push((profile.to_owned(), task_id.to_owned(), r));
    }
}
impl ReceiptPort for MemReceipts {
    fn read(&self, label: &str, verifier: &str, task_id: &str) -> ReceiptRead {
        let p = format!("{label}/{verifier}");
        self.map
            .lock()
            .unwrap()
            .iter()
            .find(|(pp, t, _)| *pp == p && (t == task_id || t == "*"))
            .map_or(ReceiptRead::Missing, |(_, _, r)| r.clone())
    }
}

pub struct World {
    pub owner: OwnerSubmit,
    pub inbox: MemInbox,
    pub spool: MemSpool,
    pub receipts: MemReceipts,
    pub clock: TestClock,
}

pub fn world_with(policy: Policy) -> World {
    let (inbox, spool, receipts, clock) = (
        MemInbox::default(),
        MemSpool::default(),
        MemReceipts::default(),
        TestClock::new(),
    );
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let owner = OwnerSubmit::new(
        policy,
        key,
        Box::new(clock.clone()),
        counter(),
        Box::new(inbox.clone()),
        Box::new(spool.clone()),
        Box::new(receipts.clone()),
    );
    World {
        owner,
        inbox,
        spool,
        receipts,
        clock,
    }
}

pub fn world() -> World {
    world_with(policy())
}

pub fn headers(login: &str) -> Vec<(String, String)> {
    vec![
        ("host".into(), HOST.into()),
        ("origin".into(), ORIGIN.into()),
        ("content-type".into(), "application/json".into()),
        ("tailscale-user-login".into(), login.into()),
        ("sec-fetch-site".into(), "same-origin".into()),
    ]
}

pub fn post(path: &str, login: &str, body: &str, extra: &[(&str, &str)]) -> OwnerReq {
    let mut h = headers(login);
    h.push(("content-length".into(), body.len().to_string()));
    for (k, v) in extra {
        h.push(((*k).into(), (*v).into()));
    }
    OwnerReq {
        method: "POST".into(),
        path: path.into(),
        headers: h,
        peer_loopback: true,
        body: body.as_bytes().to_vec(),
    }
}

pub fn get(path: &str, login: &str) -> OwnerReq {
    OwnerReq {
        method: "GET".into(),
        path: path.into(),
        headers: vec![
            ("host".into(), HOST.into()),
            ("tailscale-user-login".into(), login.into()),
        ],
        peer_loopback: true,
        body: Vec::new(),
    }
}

pub fn preview_req(phrase: &str, login: &str) -> OwnerReq {
    let body = serde_json::json!({ "phrase": phrase }).to_string();
    post("/api/v1/owner/preview", login, &body, &[])
}

pub fn confirm_req(token: &str, csrf: &str, login: &str, step_up: Option<&str>) -> OwnerReq {
    let mut b = serde_json::json!({ "token": token });
    if let Some(s) = step_up {
        b["step_up"] = s.into();
    }
    post(
        "/api/v1/owner/confirm",
        login,
        &b.to_string(),
        &[("x-desk-csrf", csrf)],
    )
}

/// Preview then return (token, csrf).
pub fn previewed(w: &World, phrase: &str, login: &str) -> (String, String) {
    let r = w.owner.handle(&preview_req(phrase, login));
    assert_eq!(r.status, 200, "{}", r.body);
    (
        r.body["token"].as_str().unwrap().to_owned(),
        r.body["csrf"].as_str().unwrap().to_owned(),
    )
}

/// A sealed valid receipt (the mirror's `make_receipt`).
pub fn receipt(task_id: &str, profile: &str, status: &str) -> Json {
    let (label, verifier) = profile.split_once('/').unwrap();
    let (stop, recheck, guard) = match status {
        "verified" => ("finish", "passed", true),
        "failed" => ("max_turns", "skipped", true),
        "unavailable" => ("internal_error", "skipped", true),
        _ => ("guard_stop", "skipped", false),
    };
    let exit = match status {
        "verified" => 0,
        "failed" => 1,
        _ => 2,
    };
    let diff = if status == "verified" { 100 } else { 0 };
    let diff_sha = if diff == 0 {
        format!("sha256:{}", endora_desk::owner_request::sha_hex(b""))
    } else {
        format!("sha256:{}", endora_desk::owner_request::sha_hex(b"diff"))
    };
    let s = Json::s;
    endora_desk::owner_receipt::seal(&Json::obj(&[
        ("schema", s("task-receipt-v1")),
        ("task_id", s(task_id)),
        ("submitted_at", s("2026-12-17T12:00:00Z")),
        ("finished_at", s("2026-12-17T12:03:00Z")),
        ("model", s("Qwen4-oQ3e")),
        ("exit_code", Json::Int(exit)),
        ("status", s(status)),
        ("verifier_id", s(verifier)),
        ("workdir_label", s(label)),
        ("stop_reason", s(stop)),
        ("patch_recheck", s(recheck)),
        ("mac_guard_ok", Json::Bool(guard)),
        ("edits", Json::Int(2)),
        ("elapsed_ms", Json::Int(120_000)),
        ("diff_bytes", Json::Int(diff)),
        ("diff_sha256", s(&diff_sha)),
        ("verifier_output_excerpt", Json::Arr(vec![s("OK")])),
        (
            "offload_sha256",
            s(&format!(
                "sha256:{}",
                endora_desk::owner_request::sha_hex(b"offload")
            )),
        ),
        ("receipt_sha256", s("")),
    ]))
}

/// A fresh scratch directory under the system temporary directory.
pub fn scratch(name: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "desk-owner-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
