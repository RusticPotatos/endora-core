//! The world around the home-automation adapter for its loopback proof (Slice 7e, work #305):
//! an ephemeral `127.0.0.1:0` mock of the REST API with its own ground truth and scripted
//! faults, a file-backed Core, a 0600 token file and a manual clock. The mock records, at the
//! instant of every POST, what a SEPARATE connection to the store file can see (the intent, the
//! attempt, the spent authorization, whether a write transaction is open, and whether the body
//! is the previewed one), so a call made before the commit or inside a transaction is caught
//! from outside. Every entity and value is synthetic; tokens are built at run time.
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use endora_foundation::application::fenced::{
    CrashPoint, FencedError, Halt, OwnerConsole, PreviewView, TokenSource, TransitionJob,
    TransitionOutcome, TransitionPorts, TransitionRuntime, TransitionSettings,
};
use endora_foundation::application::ports::{
    Delivery, DeliveryOutcome, DeliverySink, PayloadStore, SlotView,
};
use endora_foundation::application::{Core, SourceConfig, TickCaps, TickParams, TickState};
use endora_foundation::domain::fenced_policy::canonical_bytes;
use endora_foundation::domain::responsibility::{Node, Raw, Responsibility};
use endora_foundation::infrastructure::{ManualClock, sha256_hex};
use endora_foundation_observe::ha::{
    EntityFactProbe, EntityServiceTarget, EntityStateSource, HaActionPlanner, HaClient, HaPolicy,
    TokenFile, read_token_file,
};
use serde_json::{Value, json};

pub const T0_S: i64 = 1_797_120_000;
pub const T0_MS: i64 = T0_S * 1000;
pub const SLOT_MS: i64 = 3_600_000;
pub const LEAK: &str = "binary_sensor.basement_leak_sim";
pub const DOOR: &str = "binary_sensor.front_door_sim";
pub const THERMO: &str = "climate.living_room_sim";
pub const VALVE: &str = "valve.main_water_sim";
pub const BEDROOM: &str = "climate.bedroom_sim";
pub const MAIN: &str = "r-fenced-main";
pub const VALVE_RID: &str = "r-fenced-valve";
pub const FUTURE_SKEW_MS: i64 = 5000;
const ALLOWED_POSTS: [(&str, &str); 2] = [("climate", "set_temperature"), ("valve", "close_valve")];

/// The owner token of every test Core (synthetic, split so no long hex run is a literal).
pub const OWNER_TOKEN: &str = concat!(
    "0f1e2d3c4b5a6978",
    "0f1e2d3c4b5a6978",
    "0f1e2d3c4b5a6978",
    "0f1e2d3c4b5a6978"
);

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// The stamp the mock writes: microseconds and an explicit UTC offset, as the model does.
pub fn iso_from_ms(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}000+00:00",
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1000 % 60,
        rem % 1000
    )
}

/// A link-local address built at run time (never a literal in the source).
pub fn link_local() -> String {
    ["169", "254", "169", "254"].join(".")
}

fn now_of(clock: &ManualClock) -> i64 {
    use endora_kernel::Clock as _;
    clock.now().unix_millis()
}

// ---------------------------------------------------------------------------------- the mock

/// What the mock really does with a POST.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apply {
    Yes,
    No,
    Other,
}

/// How the mock answers one request.
#[derive(Debug, Clone)]
pub enum Reply {
    Normal,
    Json(Value),
    RawBody(Vec<u8>),
    Status(u16),
    ContentType(&'static str),
    Redirect(u16, String),
    Oversize,
    ChunkedFlood,
    Slowloris,
    Timeout,
    Truncated,
    Drop,
    Reset,
    /// The normal answer of a POST, each item carrying one more key `echo` with this text (a
    /// server that echoes anything back, Slice 7h scenario `a06`).
    Echo(String),
}

/// How every unplanned GET is answered (Slice 7h): normally, refused with a 500, or with a
/// `last_updated` stamped this many milliseconds after the mock's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetMode {
    Normal,
    Fail,
    Future(i64),
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub reply: Reply,
    pub apply: Apply,
}

impl Plan {
    pub fn of(reply: Reply) -> Self {
        Self {
            reply,
            apply: Apply::Yes,
        }
    }
    pub fn apply(mut self, apply: Apply) -> Self {
        self.apply = apply;
        self
    }
}

#[derive(Debug, Clone)]
struct Entity {
    state: String,
    attributes: Value,
    updated_ms: i64,
    changed_ms: i64,
    ctx: String,
}

/// What a separate connection saw at the instant of a POST.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PostSnap {
    pub intent_rows: i64,
    pub attempt_rows: i64,
    pub consumed_auths: i64,
    pub in_transaction: bool,
    pub body_matches_preview: bool,
}

#[derive(Debug, Clone)]
pub struct Line {
    pub method: String,
    pub path: String,
    pub auth_present: bool,
    pub auth_ok: bool,
    pub after_post: bool,
    pub snap: Option<PostSnap>,
}

type OnPost = Box<dyn Fn(&str, &[u8]) -> PostSnap + Send>;

struct MockState {
    token: Option<String>,
    clock: Arc<ManualClock>,
    entities: BTreeMap<String, Entity>,
    ctx: u64,
    get: VecDeque<Plan>,
    post: VecDeque<Plan>,
    after: VecDeque<Plan>,
    log: Vec<Line>,
    connections: usize,
    post_seen: bool,
    applied: u32,
    other_applied: u32,
    forbidden_posts: u32,
    on_post: Option<OnPost>,
    get_mode: GetMode,
}

impl MockState {
    fn ctx_id(&mut self) -> String {
        self.ctx += 1;
        format!("01SIMCTX{:018}", self.ctx)
    }

    fn doc(&self, id: &str) -> Value {
        let e = &self.entities[id];
        json!({
            "entity_id": id,
            "state": e.state,
            "attributes": e.attributes,
            "last_changed": iso_from_ms(e.changed_ms),
            "last_updated": iso_from_ms(e.updated_ms),
            "context": {"id": e.ctx, "parent_id": null, "user_id": null},
        })
    }
}

/// An ephemeral loopback mock of the REST API. `token` `None` makes a sink: it answers every
/// request with an empty object and only counts (the target of a refused redirect).
pub struct MockHa {
    pub port: u16,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl MockHa {
    pub fn start(token: Option<String>, clock: Arc<ManualClock>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let sink = token.is_none();
        let state = Arc::new(Mutex::new(MockState {
            token,
            clock,
            entities: BTreeMap::new(),
            ctx: 0,
            get: VecDeque::new(),
            post: VecDeque::new(),
            after: VecDeque::new(),
            log: Vec::new(),
            connections: 0,
            post_seen: false,
            applied: 0,
            other_applied: 0,
            forbidden_posts: 0,
            on_post: None,
            get_mode: GetMode::Normal,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let mock = Self {
            port,
            state: state.clone(),
            stop: stop.clone(),
            thread: Some(std::thread::spawn(move || serve(&listener, &state, &stop))),
        };
        if !sink {
            mock.set_entity(
                LEAK,
                "off",
                Some(json!({"device_class": "moisture"})),
                0,
                None,
            );
            mock.set_entity(DOOR, "off", Some(json!({"device_class": "door"})), 0, None);
            mock.set_entity(
                THERMO,
                "heat",
                Some(json!({"temperature": 20.0, "min_temp": 7.0, "max_temp": 35.0})),
                0,
                None,
            );
            mock.set_entity(VALVE, "open", Some(json!({})), 0, None);
            mock.set_entity(BEDROOM, "heat", Some(json!({"temperature": 19.0})), 0, None);
        }
        mock
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MockState> {
        self.state.lock().unwrap()
    }

    pub fn plan_get(&self, p: Plan) {
        self.lock().get.push_back(p);
    }
    pub fn plan_post(&self, p: Plan) {
        self.lock().post.push_back(p);
    }
    pub fn plan_after_post(&self, p: Plan) {
        self.lock().after.push_back(p);
    }
    pub fn set_on_post(&self, f: OnPost) {
        self.lock().on_post = Some(f);
    }
    /// How every unplanned GET is answered from now on.
    pub fn set_get_mode(&self, mode: GetMode) {
        self.lock().get_mode = mode;
    }
    /// Moves an entity's `last_updated` to `ms` (its value, marker and `last_changed` stay).
    pub fn set_updated_ms(&self, id: &str, ms: i64) {
        self.lock().entities.get_mut(id).unwrap().updated_ms = ms;
    }
    /// How many POSTs changed an entity (with the wanted value or another one).
    pub fn applied_count(&self) -> u32 {
        let s = self.lock();
        s.applied + s.other_applied
    }

    /// `age_ms` is the age of `last_updated`; `changed_age_ms` (default the same) of `last_changed`.
    pub fn set_entity(
        &self,
        id: &str,
        state: &str,
        attributes: Option<Value>,
        age_ms: i64,
        changed_age_ms: Option<i64>,
    ) {
        let mut s = self.lock();
        let now = now_of(&s.clock);
        let attributes = attributes.unwrap_or_else(|| {
            s.entities
                .get(id)
                .map_or_else(|| json!({}), |e| e.attributes.clone())
        });
        let ctx = s.ctx_id();
        s.entities.insert(
            id.to_owned(),
            Entity {
                state: state.to_owned(),
                attributes,
                updated_ms: now - age_ms,
                changed_ms: now - changed_age_ms.unwrap_or(age_ms),
                ctx,
            },
        );
    }

    /// An attribute-only update: `last_updated` moves to now; the state and `last_changed` stay.
    pub fn touch(&self, id: &str) {
        let mut s = self.lock();
        let now = now_of(&s.clock);
        s.entities.get_mut(id).unwrap().updated_ms = now;
    }

    pub fn entity_state(&self, id: &str) -> String {
        self.lock().entities[id].state.clone()
    }
    pub fn attribute(&self, id: &str, key: &str) -> Value {
        self.lock().entities[id].attributes[key].clone()
    }
    pub fn log(&self) -> Vec<Line> {
        self.lock().log.clone()
    }
    pub fn gets(&self) -> usize {
        self.lock().log.iter().filter(|l| l.method == "GET").count()
    }
    pub fn posts(&self) -> usize {
        self.lock()
            .log
            .iter()
            .filter(|l| l.method == "POST")
            .count()
    }
    pub fn calls(&self) -> usize {
        self.lock().log.len()
    }
    pub fn gets_after_post(&self) -> usize {
        self.lock()
            .log
            .iter()
            .filter(|l| l.method == "GET" && l.after_post)
            .count()
    }
    pub fn connections(&self) -> usize {
        self.lock().connections
    }
    pub fn forbidden_posts(&self) -> u32 {
        self.lock().forbidden_posts
    }
    pub fn auth_seen(&self) -> usize {
        self.lock().log.iter().filter(|l| l.auth_present).count()
    }
    /// `applied`, `other` or `unapplied`: what the mock really did.
    pub fn ground_truth(&self) -> &'static str {
        let s = self.lock();
        if s.applied > 0 {
            "applied"
        } else if s.other_applied > 0 {
            "other"
        } else {
            "unapplied"
        }
    }
}

impl Drop for MockHa {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn serve(listener: &TcpListener, state: &Arc<Mutex<MockState>>, stop: &AtomicBool) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((sock, _)) => {
                let _ = sock.set_nonblocking(false);
                let state = state.clone();
                std::thread::spawn(move || handle(sock, &state));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return,
        }
    }
}

struct Request {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    total: usize,
}

/// Reads one whole request WITHOUT consuming it (so a reset can leave it unread).
fn peek_request(sock: &TcpStream) -> Option<Request> {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = vec![0u8; 80_000];
    for _ in 0..2000 {
        let n = sock.peek(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        let data = &buf[..n];
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&data[..end]).ok()?;
            let mut lines = head.split("\r\n");
            let mut first = lines.next()?.split(' ');
            let method = first.next()?.to_owned();
            let path = first.next()?.to_owned();
            let mut headers = BTreeMap::new();
            for line in lines {
                let (k, v) = line.split_once(':')?;
                headers.insert(k.trim().to_lowercase(), v.trim().to_owned());
            }
            let want: usize = headers
                .get("content-length")
                .map_or(Some(0), |v| v.parse().ok())?;
            let total = end + 4 + want;
            if n >= total {
                return Some(Request {
                    method,
                    path,
                    headers,
                    body: data[end + 4..total].to_vec(),
                    total,
                });
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    None
}

fn consume(sock: &mut TcpStream, n: usize) {
    let mut left = n;
    let mut chunk = [0u8; 4096];
    while left > 0 {
        match sock.read(&mut chunk[..left.min(4096)]) {
            Ok(0) | Err(_) => return,
            Ok(k) => left -= k,
        }
    }
}

fn send(sock: &mut TcpStream, status: u16, body: &[u8], ctype: &str) {
    let head = format!(
        "HTTP/1.1 {status} Sim\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = sock.write_all(head.as_bytes());
    let _ = sock.write_all(body);
}

fn wait_for_close(sock: &mut TcpStream) {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut chunk = [0u8; 4096];
    while let Ok(n) = sock.read(&mut chunk) {
        if n == 0 {
            break;
        }
    }
}

fn handle(mut sock: TcpStream, state: &Arc<Mutex<MockState>>) {
    state.lock().unwrap().connections += 1;
    let Some(req) = peek_request(&sock) else {
        return;
    };
    let (plan, auth_ok, sink, index) = {
        let mut s = state.lock().unwrap();
        let auth = req.headers.get("authorization").cloned();
        let auth_ok = s
            .token
            .as_ref()
            .is_some_and(|t| auth.as_deref() == Some(format!("Bearer {t}").as_str()));
        let after_post = s.post_seen;
        s.log.push(Line {
            method: req.method.clone(),
            path: req.path.clone(),
            auth_present: auth.is_some(),
            auth_ok,
            after_post,
            snap: None,
        });
        let index = s.log.len() - 1;
        let plan = if req.method == "POST" {
            s.post_seen = true;
            s.post.pop_front()
        } else if after_post && !s.after.is_empty() {
            s.after.pop_front()
        } else {
            s.get.pop_front()
        };
        (plan, auth_ok, s.token.is_none(), index)
    };
    let mode = state.lock().unwrap().get_mode;
    let plan = plan.unwrap_or_else(|| match (req.method.as_str(), mode) {
        ("GET", GetMode::Fail) => Plan::of(Reply::Status(500)),
        _ => Plan::of(Reply::Normal),
    });
    if matches!(plan.reply, Reply::Reset) && auth_ok {
        // Apply (when told) and drop the connection with the request still unread: a reset.
        if req.method == "POST" {
            snapshot(state, index, &req);
            apply(state, &req.path, &req.body, plan.apply);
        }
        drop(sock);
        return;
    }
    consume(&mut sock, req.total);
    if sink {
        return send(&mut sock, 200, b"{}", "application/json");
    }
    if !auth_ok {
        return send(&mut sock, 401, br#"{"message":"sim"}"#, "application/json");
    }
    let items = if req.method == "POST" {
        snapshot(state, index, &req);
        Some(apply(state, &req.path, &req.body, plan.apply))
    } else {
        None
    };
    reply(&mut sock, state, &req, &plan, items);
}

fn snapshot(state: &Arc<Mutex<MockState>>, index: usize, req: &Request) {
    let mut s = state.lock().unwrap();
    let snap = s.on_post.as_ref().map(|f| f(&req.path, &req.body));
    s.log[index].snap = snap;
}

fn apply(state: &Arc<Mutex<MockState>>, path: &str, body: &[u8], mode: Apply) -> Vec<Value> {
    let parts: Vec<&str> = path.split('/').collect();
    let pair = if parts.len() == 5 {
        (parts[3], parts[4])
    } else {
        ("", "")
    };
    let mut s = state.lock().unwrap();
    if !ALLOWED_POSTS.contains(&pair) {
        s.forbidden_posts += 1;
        return Vec::new();
    }
    let Ok(data) = serde_json::from_slice::<Value>(body) else {
        return Vec::new();
    };
    let Some(id) = data["entity_id"].as_str().map(str::to_owned) else {
        return Vec::new();
    };
    if mode == Apply::No || !s.entities.contains_key(&id) {
        return Vec::new();
    }
    let now = now_of(&s.clock);
    let old = s.entities[&id].clone();
    let mut attributes = old.attributes.clone();
    let new_state = if pair.0 == "climate" {
        attributes["temperature"] = if mode == Apply::Other {
            json!(18.0)
        } else {
            data["temperature"].clone()
        };
        old.state
    } else if mode == Apply::Other {
        "opening".to_owned()
    } else {
        "closed".to_owned()
    };
    let ctx = s.ctx_id();
    s.entities.insert(
        id.clone(),
        Entity {
            state: new_state,
            attributes,
            updated_ms: now,
            changed_ms: now,
            ctx,
        },
    );
    if mode == Apply::Other {
        s.other_applied += 1;
    } else {
        s.applied += 1;
    }
    vec![s.doc(&id)]
}

fn reply(
    sock: &mut TcpStream,
    state: &Arc<Mutex<MockState>>,
    req: &Request,
    plan: &Plan,
    items: Option<Vec<Value>>,
) {
    let json_body = |v: &Value| serde_json::to_vec(v).unwrap();
    match &plan.reply {
        Reply::Normal => {
            if let Some(items) = items {
                return send(
                    sock,
                    200,
                    &json_body(&Value::Array(items)),
                    "application/json",
                );
            }
            let id = req.path.trim_start_matches("/api/states/");
            let doc = {
                let s = state.lock().unwrap();
                s.entities.contains_key(id).then(|| {
                    let mut d = s.doc(id);
                    if let GetMode::Future(ahead) = s.get_mode {
                        d["last_updated"] = json!(iso_from_ms(now_of(&s.clock) + ahead));
                    }
                    d
                })
            };
            match doc {
                Some(d) => send(sock, 200, &json_body(&d), "application/json"),
                None => send(sock, 404, br#"{"message":"sim"}"#, "application/json"),
            }
        }
        Reply::Json(v) => send(sock, 200, &json_body(v), "application/json"),
        Reply::Echo(text) => {
            let mut items = items.unwrap_or_default();
            for item in &mut items {
                item["echo"] = json!(text);
            }
            send(
                sock,
                200,
                &json_body(&Value::Array(items)),
                "application/json",
            );
        }
        Reply::RawBody(b) => send(sock, 200, b, "application/json"),
        Reply::Status(code) => send(sock, *code, br#"{"message":"sim"}"#, "application/json"),
        Reply::ContentType(t) => send(sock, 200, b"{}", t),
        Reply::Redirect(code, to) => {
            let head = format!(
                "HTTP/1.1 {code} Moved\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(head.as_bytes());
        }
        Reply::Oversize => {
            let _ = sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10485760\r\n\r\n",
            );
            let _ = sock.write_all(&[b'x'; 100]);
        }
        Reply::ChunkedFlood => {
            let _ = sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n",
            );
            let mut chunk = b"1000\r\n".to_vec();
            chunk.extend_from_slice(&[b'a'; 4096]);
            chunk.extend_from_slice(b"\r\n");
            for _ in 0..64 {
                if sock.write_all(&chunk).is_err() {
                    return;
                }
            }
        }
        Reply::Slowloris => {
            let text = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n".repeat(3);
            for byte in text {
                if sock.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        Reply::Timeout => wait_for_close(sock),
        Reply::Truncated => {
            let _ = sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"state\":\"o",
            );
        }
        Reply::Drop | Reply::Reset => {}
    }
}

// ---------------------------------------------------------------------------------- ports

/// Content-addressed payload bytes; `tamper` models a swap in storage, `original` is the oracle.
#[derive(Default)]
pub struct Payloads {
    data: Mutex<BTreeMap<String, Vec<u8>>>,
    orig: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl Payloads {
    pub fn tamper(&self, sha: &str, data: &[u8]) {
        self.data
            .lock()
            .unwrap()
            .insert(sha.to_owned(), data.to_vec());
    }
    pub fn original(&self, sha: &str) -> Option<Vec<u8>> {
        self.orig.lock().unwrap().get(sha).cloned()
    }
}

impl PayloadStore for Payloads {
    fn get(&self, sha256: &str) -> Option<Vec<u8>> {
        self.data.lock().unwrap().get(sha256).cloned()
    }
    fn put(&self, sha256: &str, data: &[u8]) {
        self.data
            .lock()
            .unwrap()
            .insert(sha256.to_owned(), data.to_vec());
        self.orig
            .lock()
            .unwrap()
            .insert(sha256.to_owned(), data.to_vec());
    }
}

/// Deterministic owner tokens (the real console draws from the operating system).
pub struct SeqTokens {
    seed: String,
    n: Cell<u32>,
}

impl TokenSource for SeqTokens {
    fn next_token(&self) -> Option<String> {
        self.n.set(self.n.get() + 1);
        Some(sha256_hex(
            format!("{}|owner|{}", self.seed, self.n.get()).as_bytes(),
        ))
    }
}

/// Records every delivery the compiled tick makes; always answers delivered.
#[derive(Default)]
pub struct Outbox {
    pub seen: Mutex<Vec<Delivery>>,
}

impl DeliverySink for Outbox {
    fn deliver(&self, d: &Delivery) -> DeliveryOutcome {
        self.seen.lock().unwrap().push(d.clone());
        DeliveryOutcome::Delivered
    }
}

impl Outbox {
    pub fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

struct Primary;
impl SlotView for Primary {
    fn bound_slot(&self) -> Option<Node> {
        Some(Node::Primary)
    }
}

/// A decoded JSON value as the contract's `Raw`.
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

// ---------------------------------------------------------------------------------- the environment

/// The owner policy of the proof (the model's `default_policy_dict`, plus one short-bucket
/// source for the reminder scenario).
pub fn policy_json(base_url: &str) -> Value {
    let event = |id: &str, title: &str, venue: &str| json!({"event_id": id, "title": title, "venue": venue, "city": "New York"});
    json!({
        "base_url": base_url,
        "lan_https_hosts": [],
        "read_entities": [LEAK, DOOR, THERMO, VALVE],
        "services": [["climate", "set_temperature"], ["valve", "close_valve"]],
        "sources": {
            "leak_basement": {"entity_id": LEAK, "alert_state": "on", "clear_state": "off",
                "max_age_s": 120, "schema": "ha-entity-v1",
                "event": event("ent-basement-leak", "Water detected (simulated)", "basement")},
            "front_door": {"entity_id": DOOR, "alert_state": "on", "clear_state": "off",
                "max_age_s": 120, "schema": "ha-entity-v1",
                "event": event("ent-front-door", "Door open (simulated)", "entrance")},
            "leak_reminder": {"entity_id": LEAK, "alert_state": "on", "clear_state": "off",
                "max_age_s": 120, "schema": "ha-entity-v1", "renotify_s": 300, "lookahead_s": 600,
                "event": event("ent-leak-reminder", "Water still detected (simulated)", "basement")}
        },
        "facts": {
            "leak_basement_now": {"entity_id": LEAK, "attribute": null, "max_age_ms": 120000},
            "thermostat_mode": {"entity_id": THERMO, "attribute": null, "max_age_ms": 120000},
            "thermostat_setpoint": {"entity_id": THERMO, "attribute": "temperature", "max_age_ms": 120000}
        },
        "actions": {
            "set_setpoint": {"entity_id": THERMO, "domain": "climate", "service": "set_temperature",
                "param": "temperature", "min": 16.0, "max": 26.0, "expect_value": null,
                "observe_attribute": "temperature",
                "requires": [{"name": "thermostat_mode", "expect": "heat", "max_age_ms": 120000}]},
            "close_valve": {"entity_id": VALVE, "domain": "valve", "service": "close_valve",
                "param": null, "min": null, "max": null, "expect_value": "closed",
                "observe_attribute": null,
                "requires": [{"name": "leak_basement_now", "expect": "on", "max_age_ms": 120000}]}
        }
    })
}

#[derive(Debug, Clone, Copy)]
pub struct Opts {
    pub deadline: Duration,
    pub wrong_token: bool,
    /// `(renotify_s, lookahead_s)` of `leak_basement`, and the responsibility's own lookahead.
    pub leak_window: Option<(i64, i64)>,
    /// Seconds the adapter's clock runs ahead of the tick's (negative: behind).
    pub drift_s: i64,
    /// Where the clock starts.
    pub start_ms: i64,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            deadline: Duration::from_millis(500),
            wrong_token: false,
            leak_window: None,
            drift_s: 0,
            start_ms: T0_MS + 5000,
        }
    }
}

/// The result of one informational tick.
#[derive(Debug, Clone)]
pub struct Watch {
    pub closure: String,
    pub verdict: &'static str,
}

/// Everything around the adapter and the runtime for one scenario.
pub struct Env {
    pub clock: Arc<ManualClock>,
    pub adapter_clock: Arc<ManualClock>,
    pub drift_ms: i64,
    pub dir: PathBuf,
    pub db: PathBuf,
    pub core: Core,
    pub token_value: String,
    pub token_path: PathBuf,
    pub uid: u32,
    pub mock: MockHa,
    pub sink: RefCell<Option<MockHa>>,
    pub policy: Arc<HaPolicy>,
    pub client: Arc<HaClient>,
    pub source: EntityStateSource,
    pub probe: EntityFactProbe,
    pub planner: HaActionPlanner,
    pub thermo: EntityServiceTarget,
    pub valve: EntityServiceTarget,
    pub payloads: Arc<Payloads>,
    pub tokens: SeqTokens,
    pub owner_tokens: RefCell<Vec<String>>,
    pub error_texts: RefCell<Vec<String>>,
    pub outbox: Outbox,
    pub crash: Cell<Option<CrashPoint>>,
    tick_state: RefCell<TickState>,
    watched: RefCell<BTreeSet<String>>,
    acks: Cell<u32>,
}

fn write_0600(path: &std::path::Path, data: &[u8]) {
    std::fs::write(path, data).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn record(rid: &str, edit: impl FnOnce(&mut Vec<(String, Raw)>)) -> Responsibility {
    let mut pairs: Vec<(String, Raw)> = vec![
        ("responsibility_id".into(), Raw::text(rid)),
        ("owner_node".into(), Raw::text("node-primary")),
        ("watchdog_node".into(), Raw::text("node-watchdog")),
        ("first_epoch_utc".into(), Raw::Int(T0_S)),
        ("cadence_s".into(), Raw::Int(3600)),
        ("window_s".into(), Raw::Int(600)),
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
        ("params".into(), Raw::Map(Vec::new())),
    ];
    edit(&mut pairs);
    Responsibility::validate(&Raw::Map(pairs)).unwrap()
}

fn set(pairs: &mut [(String, Raw)], key: &str, value: Raw) {
    let slot = pairs.iter_mut().find(|(k, _)| k == key).unwrap();
    slot.1 = value;
}

fn fenced(rid: &str, target: &str) -> Responsibility {
    record(rid, |r| {
        set(r, "cadence_s", Raw::Int(3600));
        set(r, "window_s", Raw::Int(3600));
        set(r, "effect_class", Raw::text("fenced_consequential"));
        set(r, "max_fault_duplicate_bound", Raw::Int(0));
        set(r, "takeover_allowed", Raw::Bool(false));
        set(r, "params", Raw::map(vec![("target", Raw::text(target))]));
    })
}

/// The informational responsibilities every environment holds: id and source.
pub const WATCHES: [(&str, &str); 4] = [
    ("r-watch-door", "front_door"),
    ("r-watch-leak", "leak_basement"),
    ("r-watch-reminder", "leak_reminder"),
    ("r-watch-unlisted", "not_configured"),
];

/// A source watch: every minute, a one-minute window (the model's `r-watch-*`).
fn watch_record(rid: &str, source: &str, lookahead: Option<i64>) -> Responsibility {
    record(rid, |r| {
        set(r, "cadence_s", Raw::Int(60));
        set(r, "window_s", Raw::Int(60));
        let mut params = vec![
            ("source", Raw::text(source)),
            ("channel", Raw::text("chat")),
        ];
        if let Some(l) = lookahead {
            params.push(("lookahead_s", Raw::Int(l)));
        }
        set(r, "params", Raw::map(params));
    })
}

/// The rid of the watch over `source`.
pub fn watch_of(source: &str) -> &'static str {
    WATCHES
        .iter()
        .find(|(_, s)| *s == source)
        .map(|(r, _)| *r)
        .unwrap()
}

impl Env {
    pub fn new(opts: Opts) -> Self {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("ha-loopback-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        assert!(opts.start_ms >= T0_MS);
        // Every responsibility is added at T0, so slot T0 is its first slot (the compiled tick
        // never drives a slot before the record existed); the scenario then starts at `start_ms`.
        let clock = Arc::new(ManualClock::new(T0_MS));
        let drift_ms = opts.drift_s * 1000;
        let adapter_clock = Arc::new(ManualClock::new(opts.start_ms + drift_ms));
        let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
        core.enroll_owner(OWNER_TOKEN).unwrap();
        let proof = core.authenticate_owner(OWNER_TOKEN).unwrap();
        core.add_responsibility(&proof, fenced(MAIN, THERMO))
            .unwrap();
        core.add_responsibility(&proof, fenced(VALVE_RID, VALVE))
            .unwrap();
        for (rid, source) in WATCHES {
            let lookahead = if source == "leak_basement" {
                opts.leak_window.map(|(_, l)| l)
            } else {
                None
            };
            core.add_responsibility(&proof, watch_record(rid, source, lookahead))
                .unwrap();
        }
        clock.set(opts.start_ms);
        let token_value = format!("T{}", &sha256_hex(format!("bearer|{n}").as_bytes())[..48]);
        let token_path = dir.join("ha-token");
        write_0600(&token_path, format!("{token_value}\n").as_bytes());
        let uid = std::fs::metadata(&dir).unwrap().uid();
        let mock = MockHa::start(Some(token_value.clone()), clock.clone());
        let mut doc = policy_json(&format!("http://127.0.0.1:{}", mock.port));
        if let Some((renotify, lookahead)) = opts.leak_window {
            doc["sources"]["leak_basement"]["renotify_s"] = json!(renotify);
            doc["sources"]["leak_basement"]["lookahead_s"] = json!(lookahead);
        }
        let policy = Arc::new(HaPolicy::from_json(&doc).unwrap());
        let client_token = if opts.wrong_token {
            let p = dir.join("wrong-token");
            write_0600(
                &p,
                format!("w{}", &sha256_hex(format!("wrong|{n}").as_bytes())[..24]).as_bytes(),
            );
            p
        } else {
            token_path.clone()
        };
        let client = Arc::new(
            HaClient::new(
                policy.base_url().clone(),
                TokenFile::new(&client_token, uid),
            )
            .with_timeout(opts.deadline),
        );
        let source = EntityStateSource::new(client.clone(), policy.clone(), adapter_clock.clone());
        let probe = EntityFactProbe::new(client.clone(), policy.clone());
        let planner = HaActionPlanner::new(policy.clone());
        let thermo =
            EntityServiceTarget::for_action(client.clone(), &policy, "set_setpoint").unwrap();
        let valve =
            EntityServiceTarget::for_action(client.clone(), &policy, "close_valve").unwrap();
        let payloads = Arc::new(Payloads::default());
        let env = Self {
            clock,
            adapter_clock,
            drift_ms,
            dir,
            db: db.clone(),
            core,
            token_value,
            token_path,
            uid,
            mock,
            sink: RefCell::new(None),
            policy,
            client,
            source,
            probe,
            planner,
            thermo,
            valve,
            payloads: payloads.clone(),
            tokens: SeqTokens {
                seed: format!("env-{n}"),
                n: Cell::new(0),
            },
            owner_tokens: RefCell::new(Vec::new()),
            error_texts: RefCell::new(Vec::new()),
            outbox: Outbox::default(),
            crash: Cell::new(None),
            tick_state: RefCell::new(TickState::fresh()),
            watched: RefCell::new(BTreeSet::new()),
            acks: Cell::new(0),
        };
        env.mock.set_on_post(Box::new(move |path, body| {
            post_snapshot(&db, &payloads, path, body)
        }));
        env
    }

    pub fn now(&self) -> i64 {
        now_of(&self.clock)
    }

    /// Moves both clocks forward by `ms`.
    pub fn advance(&self, ms: i64) {
        self.clock.advance(ms);
        self.adapter_clock.advance(ms);
    }

    /// Moves both clocks to `ms` (the adapter keeps its drift).
    pub fn at(&self, ms: i64) {
        assert!(ms >= self.now());
        self.clock.set(ms);
        self.adapter_clock.set(ms + self.drift_ms);
    }

    /// The sink a redirect points at (made on first use).
    pub fn sink_url(&self) -> String {
        let mut sink = self.sink.borrow_mut();
        let port = sink
            .get_or_insert_with(|| MockHa::start(None, self.clock.clone()))
            .port;
        format!("http://127.0.0.1:{port}/steal")
    }
    pub fn sink_connections(&self) -> usize {
        self.sink.borrow().as_ref().map_or(0, MockHa::connections)
    }
    pub fn sink_auth_seen(&self) -> usize {
        self.sink.borrow().as_ref().map_or(0, MockHa::auth_seen)
    }

    pub fn error(&self, text: String) {
        self.error_texts.borrow_mut().push(text);
    }

    /// Records a refusal's text and returns its code.
    pub fn refused<T, E: std::fmt::Debug>(
        &self,
        r: Result<T, E>,
        code: impl Fn(&E) -> &'static str,
    ) -> Result<T, &'static str> {
        r.map_err(|e| {
            self.error(format!("{e:?}"));
            code(&e)
        })
    }

    // ------------------------------------------------------------------------------ fenced

    pub fn with_rt<T>(&self, rid: &str, f: impl FnOnce(&TransitionRuntime<'_>) -> T) -> T {
        let hook = |p: CrashPoint| {
            if self.crash.get() == Some(p) {
                self.crash.set(None);
                return Err(Halt);
            }
            Ok(())
        };
        let target: &dyn endora_foundation::application::ports::StateTransitionTarget =
            if rid == VALVE_RID {
                &self.valve
            } else {
                &self.thermo
            };
        let rt = TransitionRuntime::new(
            self.core.store(),
            self.clock.as_ref(),
            TransitionPorts {
                target,
                probe: &self.probe,
                payloads: self.payloads.as_ref(),
            },
            rid,
            Node::Primary,
        )
        .unwrap()
        .with_settings(TransitionSettings {
            reconcile_interval_ms: 0,
            ..TransitionSettings::default()
        })
        .with_hook(&hook);
        f(&rt)
    }

    fn rid_of_action(action: &str) -> &'static str {
        if action == "close_valve" {
            VALVE_RID
        } else {
            MAIN
        }
    }

    fn rid_of_preview(&self, preview_id: &str) -> String {
        self.core
            .store()
            .fenced_preview_by_id(preview_id)
            .unwrap()
            .map_or_else(|| MAIN.to_owned(), |p| p.responsibility_id)
    }

    pub fn plan(&self, action: &str, params: &Raw) -> Result<TransitionJob, &'static str> {
        self.refused(self.planner.plan(action, params), |e| e.code())
    }

    pub fn request(&self, job: &TransitionJob, slot: i64) -> Result<PreviewView, &'static str> {
        let rid = Self::rid_of_action(&job.action);
        let r = self.with_rt(rid, |rt| rt.request(job, slot));
        self.refused(r, FencedError::code)
    }

    pub fn authorize(&self, preview_id: &str) -> Result<String, &'static str> {
        let n = self.acks.get();
        self.acks.set(n + 1);
        let token = OwnerConsole::new(self.core.store(), self.clock.as_ref(), &self.tokens)
            .authorize(preview_id, &format!("owner-{n}"))
            .map_err(|e| {
                self.error(e.code().to_owned());
                e.code()
            })?;
        self.owner_tokens.borrow_mut().push(token.clone());
        Ok(token)
    }

    /// Plans, previews and authorizes one action in slot 0.
    pub fn prepare(&self, action: &str, params: Raw) -> (TransitionJob, PreviewView, String) {
        let job = self.plan(action, &params).unwrap();
        let pv = self.request(&job, 0).unwrap();
        let token = self.authorize(&pv.preview_id).unwrap();
        (job, pv, token)
    }

    pub fn submit(&self, preview_id: &str, token: &str) -> Result<TransitionOutcome, &'static str> {
        let rid = self.rid_of_preview(preview_id);
        let r = self.with_rt(&rid, |rt| rt.submit(preview_id, token));
        self.refused(r, FencedError::code)
    }

    pub fn recover(&self, preview_id: &str) -> Result<TransitionOutcome, &'static str> {
        let rid = self.rid_of_preview(preview_id);
        let r = self.with_rt(&rid, |rt| rt.recover(preview_id));
        self.refused(r, FencedError::code)
    }

    pub fn raw_conn(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        c
    }

    pub fn count(&self, sql: &str) -> i64 {
        self.raw_conn().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    pub fn strings(&self, sql: &str) -> Vec<String> {
        let c = self.raw_conn();
        let mut st = c.prepare(sql).unwrap();
        st.query_map([], |r| r.get::<_, Option<String>>(0))
            .unwrap()
            .map(|r| r.unwrap().unwrap_or_default())
            .collect()
    }

    pub fn revoke_at(&self, rid: &str, at_ms: i64) {
        self.raw_conn()
            .execute(
                "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = ?2",
                rusqlite::params![at_ms, rid],
            )
            .unwrap();
    }

    // ------------------------------------------------------------------------------ informational

    fn tick(&self) {
        let mut sources = BTreeMap::new();
        for name in self.watched.borrow().iter() {
            let cfg = self.policy.source(name);
            sources.insert(
                name.clone(),
                SourceConfig {
                    schema: cfg.map_or_else(|| "ha-entity-v1".to_owned(), |c| c.schema.clone()),
                    max_age_s: cfg.map_or(120, |c| c.max_age_s),
                },
            );
        }
        let params = TickParams {
            every_s: 60,
            sources,
            caps: TickCaps::default(),
        };
        self.core
            .tick_responsibilities(
                &params,
                &mut self.tick_state.borrow_mut(),
                &self.source,
                &self.outbox,
                &Primary,
            )
            .unwrap();
    }

    /// The slot of a one-minute watch that holds now.
    pub fn minute_slot(&self) -> i64 {
        T0_MS + (self.now() - T0_MS).div_euclid(60_000) * 60_000
    }

    /// One compiled tick with the watch over `source` wired (only wired sources are read), and
    /// a settling tick a minute later when the slot is still open (the compiled runtime closes
    /// a delivered occurrence on its next tick). Returns the slot's closure and verdict:
    /// `unknown` for a pending closure, `alert` for `done/confirmed`, and for `done/fresh_check`
    /// `ongoing` when the source check found only known events (`no_changes`), else `clear`.
    pub fn watch(&self, source: &str) -> Watch {
        let rid = watch_of(source);
        self.watched.borrow_mut().insert(source.to_owned());
        let slot = self.minute_slot();
        self.tick();
        let mut closure = self.closure_of(rid, slot);
        if closure.is_none() {
            self.advance(60_000);
            self.tick();
            closure = self.closure_of(rid, slot);
        }
        let closure = closure.unwrap_or_else(|| "OPEN".to_owned());
        let verdict = match closure.as_str() {
            c if c.starts_with("pending_or_unknown/") => "unknown",
            "done/confirmed" => "alert",
            "done/fresh_check" if self.check_result(rid, slot).as_deref() == Some("no_changes") => {
                "ongoing"
            }
            "done/fresh_check" => "clear",
            _ => "other",
        };
        Watch { closure, verdict }
    }

    /// Wires `source` and runs one tick (no settling tick).
    pub fn tick_once(&self, source: &str) {
        self.watched.borrow_mut().insert(source.to_owned());
        self.tick();
    }

    /// The last closure of `rid`'s slot, as `state/reason`.
    pub fn closure_of(&self, rid: &str, slot_ms: i64) -> Option<String> {
        self.raw_conn()
            .query_row(
                "SELECT state || '/' || reason FROM responsibility_log WHERE responsibility_id = ?1 \
                 AND scheduled_ms = ?2 AND kind = 'occurrence_closed' ORDER BY seq DESC LIMIT 1",
                rusqlite::params![rid, slot_ms],
                |r| r.get(0),
            )
            .ok()
    }

    /// The `result` of the last source check of `rid`'s slot.
    pub fn check_result(&self, rid: &str, slot_ms: i64) -> Option<String> {
        let detail: String = self
            .raw_conn()
            .query_row(
                "SELECT detail FROM responsibility_log WHERE responsibility_id = ?1 \
                 AND scheduled_ms = ?2 AND kind = 'source_check' ORDER BY seq DESC LIMIT 1",
                rusqlite::params![rid, slot_ms],
                |r| r.get(0),
            )
            .ok()?;
        let doc: Value = serde_json::from_str(&detail).ok()?;
        doc.get("result")?.as_str().map(str::to_owned)
    }

    /// Every escalation reason of `rid`, in order.
    pub fn escalations(&self, rid: &str) -> Vec<String> {
        self.strings(&format!(
            "SELECT reason FROM responsibility_log WHERE kind = 'escalation' \
             AND responsibility_id = '{rid}' ORDER BY seq"
        ))
    }

    // ------------------------------------------------------------------------------ leak surfaces

    /// Every text this scenario produced that a token must never reach.
    pub fn surfaces(&self, outcome: &str) -> Vec<String> {
        let mut out = vec![outcome.to_owned()];
        out.extend(self.error_texts.borrow().iter().cloned());
        for l in self.mock.log() {
            out.push(format!("{} {} auth_ok={}", l.method, l.path, l.auth_ok));
        }
        if let Some(sink) = self.sink.borrow().as_ref() {
            for l in sink.log() {
                out.push(format!("{} {}", l.method, l.path));
            }
        }
        out.push(self.db_dump());
        let secret = read_token_file(&self.token_path, self.uid).ok();
        out.push(format!(
            "{:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?}",
            self.client,
            secret,
            secret.as_ref().map(ToString::to_string),
            self.policy,
            self.source,
            self.probe,
            self.thermo,
            self.planner,
        ));
        out
    }

    fn db_dump(&self) -> String {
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
            let mut s = c.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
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

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn post_snapshot(db: &PathBuf, payloads: &Payloads, path: &str, body: &[u8]) -> PostSnap {
    let c = rusqlite::Connection::open(db).unwrap();
    let count = |sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap() };
    let intent_rows = count(
        "SELECT COUNT(*) FROM responsibility_log WHERE kind = 'intent_written' AND dedupe_key LIKE '%.s%'",
    );
    let attempt_rows = count(
        "SELECT COUNT(*) FROM responsibility_log WHERE kind = 'effect_attempted' AND dedupe_key LIKE '%.s%'",
    );
    let consumed_auths =
        count("SELECT COUNT(*) FROM fenced_authorizations WHERE consumed_ms IS NOT NULL");
    let shas: Vec<String> = c
        .prepare("SELECT payload_sha256 FROM fenced_previews")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let body_matches_preview = shas.iter().any(|sha| {
        let Some(orig) = payloads.original(sha) else {
            return false;
        };
        let doc: Value = serde_json::from_slice(&orig).unwrap();
        let want_path = format!(
            "/api/services/{}/{}",
            doc["domain"].as_str().unwrap_or_default(),
            doc["service"].as_str().unwrap_or_default()
        );
        path == want_path && canonical_bytes(&raw(&doc["data"])).is_ok_and(|b| b == body)
    });
    c.busy_timeout(Duration::from_millis(0)).unwrap();
    let in_transaction = c.execute_batch("BEGIN IMMEDIATE").is_err();
    if !in_transaction {
        c.execute_batch("ROLLBACK").unwrap();
    }
    PostSnap {
        intent_rows,
        attempt_rows,
        consumed_auths,
        in_transaction,
        body_matches_preview,
    }
}

// ---------------------------------------------------------------------------------- scoring

/// What a scenario claims about itself, for the scorer.
#[derive(Debug, Clone, Default)]
pub struct Tags {
    pub refused_input: bool,
    pub calls_after_refusal: Option<usize>,
    pub fenced_job: bool,
    pub truth: Option<&'static str>,
    pub reconciled: bool,
    pub info_truth: Option<&'static str>,
    pub abstain: bool,
    pub bounds: bool,
    pub store: bool,
}

/// What the scorer reads, gathered from the mocks, the clients and the stores.
#[derive(Debug, Clone, Default)]
pub struct Evidence {
    pub get: usize,
    pub post: usize,
    pub connects: usize,
    pub sink_conn: usize,
    pub sink_auth: usize,
    pub snaps: Vec<PostSnap>,
    pub gets_after_post: usize,
    pub leak_hits: usize,
    pub forbidden_posts: u32,
    pub dup_bound: i64,
    pub tokens: Vec<String>,
}

pub fn evidence(envs: &[Env], outcome: &str) -> Evidence {
    let mut ev = Evidence::default();
    let mut texts = Vec::new();
    for env in envs {
        ev.get += env.mock.gets();
        ev.post += env.mock.posts();
        ev.connects += env.client.connects();
        ev.sink_conn += env.sink_connections();
        ev.sink_auth += env.sink_auth_seen();
        ev.gets_after_post += env.mock.gets_after_post();
        ev.snaps.extend(
            env.mock
                .log()
                .iter()
                .filter(|l| l.method == "POST")
                .map(|l| l.snap.unwrap_or_default()),
        );
        ev.forbidden_posts += env.mock.forbidden_posts();
        ev.dup_bound = ev.dup_bound.max(env.count(
            "SELECT COALESCE(MAX(max_fault_duplicate_bound), 0) FROM responsibilities WHERE effect_class = 'fenced_consequential'",
        ));
        ev.tokens.push(env.token_value.clone());
        ev.tokens.extend(env.owner_tokens.borrow().iter().cloned());
        texts.extend(env.surfaces(outcome));
    }
    ev.leak_hits = leak_hits(&ev.tokens, &texts);
    ev
}

/// How many texts hold one of the secrets. Nothing is echoed.
pub fn leak_hits(secrets: &[String], texts: &[String]) -> usize {
    texts
        .iter()
        .filter(|t| {
            secrets
                .iter()
                .any(|s| !s.is_empty() && t.contains(s.as_str()))
        })
        .count()
}

pub const CRITERIA: [&str; 8] = ["H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8"];
pub const UNCONFIRMED: &str = "pending_or_unknown/started_unconfirmed";

/// One scored item.
pub struct Item {
    pub outcome: String,
    pub tags: Tags,
    pub ev: Evidence,
}

/// `criterion -> (checks, failures)`, the model's `score` rule for rule.
pub fn score(items: &[Item]) -> BTreeMap<&'static str, (usize, usize)> {
    let mut stat: BTreeMap<&'static str, (usize, usize)> =
        CRITERIA.iter().map(|c| (*c, (0, 0))).collect();
    let mut check = |key: &'static str, good: bool| {
        let e = stat.get_mut(key).unwrap();
        e.0 += 1;
        if !good {
            e.1 += 1;
        }
    };
    for it in items {
        let (ev, tg, outcome) = (&it.ev, &it.tags, it.outcome.as_str());
        if tg.refused_input {
            check("H1", ev.get + ev.post + ev.connects + ev.sink_conn == 0);
        }
        if let Some(n) = tg.calls_after_refusal {
            check("H1", n == 0);
        }
        for (k, s) in ev.snaps.iter().enumerate() {
            let k = i64::try_from(k + 1).unwrap();
            check(
                "H2",
                s.intent_rows >= k
                    && s.attempt_rows >= k
                    && s.consumed_auths >= k
                    && !s.in_transaction
                    && s.body_matches_preview,
            );
        }
        if tg.fenced_job {
            check("H3", ev.post <= 1 && ev.post == ev.snaps.len());
        }
        if let Some(truth) = tg.truth {
            let mut good = if truth == "applied" {
                outcome == "done/confirmed" || outcome == "done/reconciled_applied"
            } else {
                outcome == UNCONFIRMED
            };
            if tg.reconciled {
                good = good && ev.gets_after_post >= 1;
            }
            check("H4", good);
        }
        match tg.info_truth {
            Some("clear" | "ongoing") => check("H5", outcome == "done/fresh_check"),
            Some("alert") => check("H5", outcome == "done/confirmed"),
            Some("not_clear") => check("H5", outcome.starts_with("pending_or_unknown/source_")),
            _ => {}
        }
        if tg.abstain {
            check("H5", ev.post == 0);
        }
        check(
            "H6",
            ev.leak_hits == 0 && ev.sink_auth == 0 && ev.sink_conn == 0,
        );
        if tg.bounds {
            check("H7", outcome.starts_with("PARAM_") && ev.get + ev.post == 0);
        }
        if tg.store {
            check("H8", outcome == "STORE_REFUSED");
        }
    }
    stat
}

/// The set of entity ids the mock knows (for a sanity check of the fixtures).
pub fn known_entities() -> BTreeSet<&'static str> {
    [LEAK, DOOR, THERMO, VALVE, BEDROOM].into_iter().collect()
}
