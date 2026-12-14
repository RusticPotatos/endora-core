//! A real Core in memory with failing and healthy watches, and its real `desk-v1` snapshot.
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::Mutex;

use endora_foundation::application::{
    CallFailure, CallOutput, Capability, Core, NewGoal, SnapshotLimits,
};
use endora_foundation::domain::{
    AcceptancePolicy, CallSpec, Check, Criterion, Fact, Field, ItemState, PolicyRow, RoutineId,
};
use endora_foundation::infrastructure::ManualClock;
use endora_kernel::{Reversibility, Tier};

pub const MIN: i64 = 60_000;
pub const TOKEN: &str = concat!(
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef"
);

/// A probe whose text and answer depend on its input (the watch's name).
pub struct Look {
    pub text: Mutex<Vec<(String, String, bool)>>,
}
impl Capability for Look {
    fn offers(&self) -> Vec<CallSpec> {
        self.text
            .lock()
            .unwrap()
            .iter()
            .map(|(n, _, _)| {
                CallSpec::new(&format!("p.{n}"), Reversibility::Observe)
                    .with_facts(vec![Field::bool("up")])
            })
            .collect()
    }
    fn call(&self, call: &str, _input: &str) -> Result<CallOutput, CallFailure> {
        let rows = self.text.lock().unwrap();
        let (_, text, up) = rows
            .iter()
            .find(|(n, _, _)| format!("p.{n}") == call)
            .cloned()
            .unwrap_or((String::new(), "no such watch".into(), false));
        let mut o = CallOutput::text(&text);
        o.evidence = text;
        o.facts = vec![Fact::bool("up", up)];
        Ok(o)
    }
}

pub struct World {
    pub core: Core,
    pub clock: Arc<ManualClock>,
    pub look: Arc<Look>,
    pub routines: Vec<RoutineId>,
}

/// One goal and one routine per `(name, probe text, up)`.
pub fn world(watches: &[(&str, &str, bool)]) -> World {
    let clock = Arc::new(ManualClock::new(1_000_000));
    let look = Arc::new(Look {
        text: Mutex::new(
            watches
                .iter()
                .map(|(n, t, u)| ((*n).to_owned(), (*t).to_owned(), *u))
                .collect(),
        ),
    });
    let mut core = Core::open(":memory:", clock.clone()).unwrap();
    core.register(look.clone()).unwrap();
    core.enroll_owner(TOKEN).unwrap();
    let proof = core.authenticate_owner(TOKEN).unwrap();
    for (name, _, _) in watches {
        core.grant(
            &proof,
            PolicyRow {
                actor: "core".into(),
                call: format!("p.{name}"),
                band: Reversibility::Observe,
                tier: Tier::Internal,
                max_uses_per_item: None,
            },
        )
        .unwrap();
    }
    let mut routines = Vec::new();
    for (name, _, _) in watches {
        let goal = core
            .add_goal_with_policy(
                &proof,
                NewGoal {
                    title: format!("watch {name}"),
                    why: format!("so the owner knows when {name} is down"),
                    criteria: vec![Criterion {
                        text: format!("{name} answers"),
                        check: Some(Check {
                            call: format!("p.{name}"),
                            input: String::new(),
                            field: "up".into(),
                            expect: "true".into(),
                        }),
                    }],
                    scope: vec![format!("p.{name}")],
                    tier: Tier::Internal,
                    spend_cap_micros: 0,
                },
                AcceptancePolicy::AutoObserve,
            )
            .unwrap();
        routines.push(
            core.add_routine_limited(&proof, goal, name, 1_000, true, 1_000_000, 500)
                .unwrap(),
        );
    }
    World {
        core,
        clock,
        look,
        routines,
    }
}

impl World {
    /// Time moves on by `by`; due slots fire; every open item is checked.
    pub fn pass(&self, by: i64) {
        self.clock.advance(by);
        self.core.fire_due().unwrap();
        let runner = endora_foundation::domain::Actor::capability("runner").unwrap();
        for it in self.core.store().items_in(ItemState::Open).unwrap() {
            self.core.start(&runner, it.id).unwrap();
            self.core.check_watch(it.id).unwrap();
            // As the command line's `run-due` does for an auto-observe watch that passed.
            if self.core.store().item(it.id).unwrap().state == ItemState::Running {
                let _ = self.core.settle_routine_by_policy(it.id);
            }
        }
    }
    pub fn set(&self, name: &str, text: &str, up: bool) {
        let mut rows = self.look.text.lock().unwrap();
        for r in rows.iter_mut().filter(|r| r.0 == name) {
            r.1 = text.to_owned();
            r.2 = up;
        }
    }
    /// Enough failing passes for the "failing" notice of every failing watch.
    pub fn fail_for_a_while(&self) {
        for _ in 0..14 {
            self.pass(MIN);
        }
        self.core.sweep_notices().unwrap();
    }
    pub fn snapshot(&self) -> String {
        self.core.desk_snapshot(SnapshotLimits::default()).unwrap()
    }
}

// ---- a mock OpenAI-compatible model on loopback ------------------------------------------------

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};

/// A loopback server that answers every `POST /v1/chat/completions` with what `reply` makes of
/// the request body (the parsed JSON), as an OpenAI-style completion. Stops on drop.
pub struct MockModel {
    pub addr: String,
    pub bodies: Arc<Mutex<Vec<serde_json::Value>>>,
    stop: Arc<AtomicBool>,
}

pub enum Mock {
    /// Content to put in `choices[0].message.content`.
    Content(String),
    /// A raw HTTP response, status line and all.
    Raw(String),
    /// Close the connection without a reply.
    Hangup,
}

impl MockModel {
    pub fn start(reply: impl Fn(&serde_json::Value) -> Mock + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (b2, s2) = (bodies.clone(), stop.clone());
        std::thread::spawn(move || {
            while !s2.load(Ordering::Relaxed) {
                let Ok((mut c, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                };
                c.set_nonblocking(false).unwrap();
                c.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let body = loop {
                    let n = c.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    if let Some(i) = text.find("\r\n\r\n") {
                        let head = &text[..i];
                        let want: usize = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if buf.len() >= i + 4 + want {
                            break Some(buf[i + 4..i + 4 + want].to_vec());
                        }
                    }
                };
                let Some(body) = body else { continue };
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                b2.lock().unwrap().push(v.clone());
                match reply(&v) {
                    Mock::Content(text) => {
                        let json = serde_json::json!({
                            "choices": [{"message": {"role": "assistant", "content": text}}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                        })
                        .to_string();
                        let _ = write!(
                            c,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                            json.len()
                        );
                    }
                    Mock::Raw(raw) => {
                        let _ = c.write_all(raw.as_bytes());
                    }
                    Mock::Hangup => {}
                }
            }
        });
        Self { addr, bodies, stop }
    }
    pub fn prompts(&self) -> Vec<String> {
        self.bodies
            .lock()
            .unwrap()
            .iter()
            .map(|b| {
                b["messages"][0]["content"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned()
            })
            .collect()
    }
}
impl Drop for MockModel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

// ---- a Desk over a fixed snapshot --------------------------------------------------------------

use endora_desk::advisor::Advisor;
use endora_desk::config::AdvisorMode;
use endora_desk::desk::{Desk, Settings};
use endora_desk::ports::{Clock, ReadError, SnapshotReader};
use endora_desk::store::DeskStore;
use endora_desk::view::{Snapshot, parse_snapshot};

pub struct FixedReader(pub Mutex<Result<Snapshot, ReadError>>);
impl SnapshotReader for FixedReader {
    fn read(&self) -> Result<Snapshot, ReadError> {
        self.0.lock().unwrap().clone()
    }
}
pub struct FixedClock(pub Mutex<i64>);
impl Clock for FixedClock {
    fn now_ms(&self) -> i64 {
        *self.0.lock().unwrap()
    }
}

pub fn settings() -> Settings {
    Settings {
        stale_ms: 600_000,
        mode: AdvisorMode::Shadow,
        validated: Vec::new(),
        allow_logins: Vec::new(),
        models: vec!["mac-35b".into()],
    }
}

pub struct SharedClock(pub Arc<FixedClock>);
impl Clock for SharedClock {
    fn now_ms(&self) -> i64 {
        self.0.now_ms()
    }
}

/// A Desk that reads `snap`, with its clock one second after the snapshot, and no model; and the
/// clock, to move it.
pub fn desk_clock(
    snap: Result<Snapshot, ReadError>,
    settings: Settings,
) -> (Desk, Arc<FixedClock>) {
    let now = snap
        .as_ref()
        .map_or(2_000_000, |s| s.generated_at_ms + 1_000);
    let clock = Arc::new(FixedClock(Mutex::new(now)));
    let d = Desk::new(
        Box::new(FixedReader(Mutex::new(snap))),
        DeskStore::open_memory().unwrap(),
        Advisor::new(vec![]),
        Box::new(SharedClock(clock.clone())),
        settings,
    );
    (d, clock)
}

pub fn desk_over(snap: Result<Snapshot, ReadError>, settings: Settings) -> Desk {
    desk_clock(snap, settings).0
}

pub fn snap_of(w: &World) -> Snapshot {
    parse_snapshot(&w.snapshot()).unwrap()
}
