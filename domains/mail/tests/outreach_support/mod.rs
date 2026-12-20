//! The world around the outreach desk for its tests (Slice 7f Part 2, work #331): a file-backed
//! Core with fenced errands, a submission server that keeps its own ground truth, a Sent folder, a
//! calendar with a hidden true schedule, a content-addressed payload store and an owner. Every
//! value is synthetic and every credential-shaped value is built from pieces at run time.
//!
//! The submission server never trusts the desk: at the instant of every call it reads the store
//! file through a SEPARATE connection and records what was durable (intent, attempt, a consumed
//! authorization) and whether the bytes on the wire match the previewed draft. Nothing here shares
//! code with the desk: the wire is inspected, the dates are computed and the payloads are decoded
//! independently.
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use endora_foundation::application::fenced::{CrashPoint, Halt, OwnerConsole, TokenSource};
use endora_foundation::application::ports::PayloadStore;
use endora_foundation::application::{Core, OwnerProof};
use endora_foundation::domain::responsibility::{Raw, Responsibility};
use endora_foundation::infrastructure::{ManualClock, sha256_hex};
use endora_mail::application::{
    DeskPolicy, DeskPorts, OutreachDesk, SentFolder, SentLookup, SentUnreachable, SubmissionFault,
    SubmissionPort, decode_sent_lookup,
};
use endora_mail::domain::availability::{CalendarRead, CalendarSource, Unreachable};
use endora_mail::domain::outreach_scrub::OutreachPolicy;
use serde_json::{Value, json};

/// The owner token of every test Core (synthetic).
pub const OWNER_TOKEN: &str = concat!(
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef"
);
pub const START_MS: i64 = 1_797_606_000_000;
pub const DAY: i64 = 86_400_000;
pub const WEEK: i64 = 7 * DAY;
pub const AT: &str = "@";

pub fn addr(local: &str, domain: &str) -> String {
    format!("{local}{AT}{domain}")
}

// ---------------------------------------------------------------------------------- run-time values

/// Credential-shaped and personal-looking values, built from pieces so no literal sits in a file.
pub fn secret_table() -> BTreeMap<&'static str, String> {
    BTreeMap::from([
        ("aws", ["AKIA", "IOSFODNN7", "EXAMPLE"].concat()),
        (
            "ghp",
            ["ghp_", "a1B2c3D4e5F6g7H8", "i9J0k1L2m3N4o5P6q7R8"].concat(),
        ),
        ("ip", ["192", "168", "1", "10"].join(".")),
        ("home", ["", "home", "jane", "notes"].join("/")),
        ("pw", ["pass", "word", "=", "hunter2", "hunter2"].concat()),
    ])
}

fn civil(days: i64) -> (i64, i64, i64) {
    // Howard Hinnant's algorithm, written here independently of the crate under test.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// An iCalendar UTC time from milliseconds.
pub fn ics_stamp(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (y, m, d) = civil(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// `START/END` of a slot `[start, start+len)`.
pub fn slot_text(start: i64, len: i64) -> String {
    format!("{}/{}", ics_stamp(start), ics_stamp(start + len))
}

/// Fixture placeholders: `{at}`, `{uNNNN}`, `{k:name}`, `{t:N}` and `{d:N}` (no regular expression).
pub fn expand_text(text: &str, base: i64) -> String {
    let table = secret_table();
    let mut out = String::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            out.push_str(&rest[open..]);
            return out;
        };
        let key = &after[..close];
        let hexish =
            |s: &str| (4..=6).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit());
        let num = |s: &str| {
            let digits = s.strip_prefix('-').unwrap_or(s);
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        };
        let replaced = if key == "at" {
            Some(AT.to_owned())
        } else if let Some(name) = key.strip_prefix("k:") {
            table.get(name).cloned()
        } else if let Some(n) = key.strip_prefix("t:").filter(|n| num(n)) {
            Some(ics_stamp(base + n.parse::<i64>().unwrap()))
        } else if let Some(n) = key.strip_prefix("d:").filter(|n| num(n)) {
            Some(ics_stamp(base + n.parse::<i64>().unwrap())[..8].to_owned())
        } else if let Some(h) = key.strip_prefix('u').filter(|h| hexish(h)) {
            char::from_u32(u32::from_str_radix(h, 16).unwrap()).map(String::from)
        } else {
            None
        };
        match replaced {
            Some(r) => {
                out.push_str(&r);
                rest = &after[close + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn expand(v: &Value, base: i64) -> Value {
    match v {
        Value::String(s) => Value::String(expand_text(s, base)),
        Value::Array(a) => Value::Array(a.iter().map(|x| expand(x, base)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), expand(x, base)))
                .collect(),
        ),
        other => other.clone(),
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

/// Standard base64 (RFC 4648) decoding, for the encoded subject on the wire.
fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let clean: Vec<u8> = text.bytes().filter(|b| *b != b'=').collect();
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        let mut acc = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c)? << (18 - 6 * i);
        }
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}

// ---------------------------------------------------------------------------------- the wire

const WIRE_HEADERS: [&str; 11] = [
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "in-reply-to",
    "references",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
];

/// What a real server would see in the submitted bytes, read independently of the desk.
#[derive(Debug, Clone, Default)]
pub struct WireView {
    pub message_id: String,
    pub bcc_headers: usize,
    pub attachment_parts: usize,
    pub extra_headers: usize,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub body: String,
    pub text: String,
}

pub fn inspect_wire(wire: &[u8]) -> WireView {
    let text = String::from_utf8_lossy(wire).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut view = WireView {
        text: text.clone(),
        ..WireView::default()
    };
    let mut content_type = String::new();
    for line in head.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            view.extra_headers += 1;
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_owned();
        if name == "bcc" {
            view.bcc_headers += 1;
        }
        if !WIRE_HEADERS.contains(&name.as_str()) {
            view.extra_headers += 1;
        }
        let list = |v: &str| {
            v.split(',')
                .map(|a| a.trim().to_owned())
                .collect::<Vec<_>>()
        };
        match name.as_str() {
            "message-id" => view.message_id = value,
            "to" => view.to = list(&value),
            "cc" => view.cc = list(&value),
            "content-type" => content_type = value.to_ascii_lowercase(),
            "content-disposition" => view.attachment_parts += 1,
            "subject" => {
                view.subject = match value
                    .strip_prefix("=?utf-8?b?")
                    .and_then(|v| v.strip_suffix("?="))
                {
                    Some(enc) => {
                        String::from_utf8(b64_decode(enc).unwrap_or_default()).unwrap_or_default()
                    }
                    None => value,
                }
            }
            _ => {}
        }
    }
    if !content_type.starts_with("text/") || content_type.contains("multipart") {
        view.attachment_parts += 1;
    }
    view.body = body.replace("\r\n", "\n").trim_end_matches('\n').to_owned();
    view
}

// ---------------------------------------------------------------------------------- payloads, tokens

#[derive(Default)]
pub struct MemoryPayloads {
    data: RefCell<BTreeMap<String, Vec<u8>>>,
}

impl MemoryPayloads {
    pub fn tamper(&self, sha: &str, bytes: &[u8]) {
        self.data
            .borrow_mut()
            .insert(sha.to_owned(), bytes.to_vec());
    }
    pub fn remove(&self, sha: &str) {
        self.data.borrow_mut().remove(sha);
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

// ---------------------------------------------------------------------------------- the Sent folder

/// The owner's Sent folder, answered as JSON so the desk's fail-closed decoder is exercised.
pub struct FakeSent {
    clock: Arc<ManualClock>,
    pub entries: RefCell<Vec<(String, i64)>>,
    pub complete: Cell<bool>,
    pub unreachable: Cell<bool>,
    pub observed_offset_ms: Cell<i64>,
    pub keep_copy: Cell<bool>,
    pub raw_entries: RefCell<Option<Value>>,
    pub lookups: Cell<usize>,
}

impl FakeSent {
    pub fn new(clock: Arc<ManualClock>) -> Self {
        Self {
            clock,
            entries: RefCell::new(Vec::new()),
            complete: Cell::new(true),
            unreachable: Cell::new(false),
            observed_offset_ms: Cell::new(0),
            keep_copy: Cell::new(true),
            raw_entries: RefCell::new(None),
            lookups: Cell::new(0),
        }
    }
    pub fn add(&self, message_id: &str, at_ms: i64) {
        self.entries
            .borrow_mut()
            .push((message_id.to_owned(), at_ms));
    }
    fn now(&self) -> i64 {
        use endora_kernel::Clock as _;
        self.clock.now().unix_millis()
    }
}

impl SentFolder for FakeSent {
    fn lookup(&self) -> Result<SentLookup, SentUnreachable> {
        self.lookups.set(self.lookups.get() + 1);
        if self.unreachable.get() {
            return Err(SentUnreachable);
        }
        let entries = match self.raw_entries.borrow().clone() {
            Some(v) => v,
            None => Value::Array(
                self.entries
                    .borrow()
                    .iter()
                    .map(|(m, t)| json!({"message_id": m, "internal_ms": t}))
                    .collect(),
            ),
        };
        let answer = json!({
            "entries": entries,
            "observed_ms": self.now() + self.observed_offset_ms.get(),
            "complete": self.complete.get(),
        });
        decode_sent_lookup(&answer)
    }
}

// ---------------------------------------------------------------------------------- the calendar

pub struct FakeCalendar {
    clock: Arc<ManualClock>,
    pub ics: RefCell<Option<String>>,
    pub age_ms: Cell<i64>,
    pub future_ms: Cell<i64>,
    pub readable: Cell<bool>,
    pub truth_busy: RefCell<Vec<(i64, i64)>>,
    pub reads: Cell<usize>,
}

impl FakeCalendar {
    pub fn new(clock: Arc<ManualClock>) -> Self {
        Self {
            clock,
            ics: RefCell::new(None),
            age_ms: Cell::new(0),
            future_ms: Cell::new(0),
            readable: Cell::new(true),
            truth_busy: RefCell::new(Vec::new()),
            reads: Cell::new(0),
        }
    }

    pub fn set(&self, ics: &str, age_ms: i64, future_ms: i64, truth: Vec<(i64, i64)>) {
        *self.ics.borrow_mut() = Some(ics.to_owned());
        self.age_ms.set(age_ms);
        self.future_ms.set(future_ms);
        *self.truth_busy.borrow_mut() = truth;
    }

    /// A plain calendar of `events` (absolute ms spans), read `age_ms` ago.
    pub fn events(&self, events: &[(i64, i64)], age_ms: i64) {
        let mut ics = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n");
        for (a, b) in events {
            ics.push_str(&format!(
                "BEGIN:VEVENT\r\nDTSTART:{}\r\nDTEND:{}\r\nEND:VEVENT\r\n",
                ics_stamp(*a),
                ics_stamp(*b)
            ));
        }
        ics.push_str("END:VCALENDAR\r\n");
        self.set(&ics, age_ms, 0, events.to_vec());
    }

    pub fn unreachable(&self) {
        *self.ics.borrow_mut() = None;
    }

    pub fn trustworthy(&self, max_age_ms: i64) -> bool {
        self.ics.borrow().is_some()
            && self.readable.get()
            && self.future_ms.get() <= 5000
            && self.age_ms.get() <= max_age_ms
    }

    pub fn overlaps_truth(&self, start: i64, end: i64) -> bool {
        self.truth_busy
            .borrow()
            .iter()
            .any(|(s, e)| *s < end && start < *e)
    }
}

impl CalendarSource for FakeCalendar {
    fn fetch(&self) -> Result<CalendarRead, Unreachable> {
        use endora_kernel::Clock as _;
        self.reads.set(self.reads.get() + 1);
        let ics = self.ics.borrow().clone().ok_or(Unreachable)?;
        Ok(CalendarRead {
            ics,
            observed_ms: self.clock.now().unix_millis() - self.age_ms.get() + self.future_ms.get(),
        })
    }
}

// ---------------------------------------------------------------------------------- the submission server

/// How the next submission misbehaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Script {
    Ok,
    Reject,
    Unreachable,
    TimeoutBefore,
    TimeoutAfter,
    Late(i64),
}

impl Script {
    pub fn named(name: &str, delay_ms: i64) -> Self {
        match name {
            "reject" => Self::Reject,
            "unreachable" => Self::Unreachable,
            "timeout_before" => Self::TimeoutBefore,
            "timeout_after" => Self::TimeoutAfter,
            "late" => Self::Late(delay_ms),
            "ok" => Self::Ok,
            other => panic!("BAD_SCRIPT {other}"),
        }
    }
}

/// What the store showed, through a separate connection, at the instant of a call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Witness {
    pub job: Option<String>,
    pub intent_durable: bool,
    pub attempt_durable: bool,
    pub consumed_auth: bool,
    pub binding_ok: bool,
    pub revoked: bool,
    pub expired: bool,
}

#[derive(Debug, Clone)]
pub struct Call {
    pub at_ms: i64,
    pub message_id: String,
    pub rcpts: Vec<String>,
    pub view: WireView,
    pub witness: Witness,
    pub slot: Option<String>,
    pub reply: &'static str,
    pub leaks_on_wire: usize,
}

#[derive(Debug, Clone)]
pub struct Delivery {
    pub message_id: String,
    pub at_ms: i64,
    pub slot: Option<String>,
}

pub struct FakeSubmission {
    clock: Arc<ManualClock>,
    db: PathBuf,
    payloads: Rc<MemoryPayloads>,
    sent: Rc<FakeSent>,
    pub calls: RefCell<Vec<Call>>,
    pub deliveries: RefCell<Vec<Delivery>>,
    pending: RefCell<Vec<(i64, Delivery)>>,
    script: Cell<Script>,
    pub leak_canaries: RefCell<Vec<String>>,
    /// When set, the Sent folder stops answering right after the next call.
    pub sent_down_after: Cell<bool>,
}

/// The payload's draft, decoded independently of the desk.
pub fn draft_of_payload(bytes: &[u8]) -> Option<Value> {
    let doc: Value = serde_json::from_slice(bytes).ok()?;
    let d = doc.get("items")?.get(0)?.clone();
    d.is_object().then_some(d)
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

impl FakeSubmission {
    fn now(&self) -> i64 {
        use endora_kernel::Clock as _;
        self.clock.now().unix_millis()
    }

    pub fn script(&self, s: Script) {
        self.script.set(s);
    }

    pub fn new(
        clock: Arc<ManualClock>,
        db: PathBuf,
        payloads: Rc<MemoryPayloads>,
        sent: Rc<FakeSent>,
    ) -> Self {
        Self {
            clock,
            db,
            payloads,
            sent,
            calls: RefCell::new(Vec::new()),
            deliveries: RefCell::new(Vec::new()),
            pending: RefCell::new(Vec::new()),
            script: Cell::new(Script::Ok),
            leak_canaries: RefCell::new(Vec::new()),
            sent_down_after: Cell::new(false),
        }
    }

    fn payloads(&self) -> &MemoryPayloads {
        &self.payloads
    }

    fn sent(&self) -> &FakeSent {
        &self.sent
    }

    fn deliver(&self, d: Delivery) {
        if self.sent().keep_copy.get() {
            self.sent().add(&d.message_id, d.at_ms);
        }
        self.deliveries.borrow_mut().push(d);
    }

    /// Delivers every late message that is due.
    pub fn tick(&self) {
        let now = self.now();
        let mut due: Vec<(i64, Delivery)> = Vec::new();
        self.pending.borrow_mut().retain(|(at, d)| {
            if *at <= now {
                due.push((*at, d.clone()));
                false
            } else {
                true
            }
        });
        due.sort_by_key(|(at, _)| *at);
        for (at, mut d) in due {
            d.at_ms = at;
            self.deliver(d);
        }
    }

    pub fn delivered(&self) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        for d in self.deliveries.borrow().iter() {
            *out.entry(d.message_id.clone()).or_default() += 1;
        }
        out
    }

    pub fn calls_of(&self, message_id: &str) -> usize {
        self.calls
            .borrow()
            .iter()
            .filter(|c| c.message_id == message_id)
            .count()
    }

    fn witness(&self, view: &WireView, rcpts: &[String]) -> (Witness, Option<String>) {
        let now = self.now();
        let c = rusqlite::Connection::open(&self.db).unwrap();
        let rows: Vec<(String, String, String, Option<i64>, i64)> = c
            .prepare(
                "SELECT p.responsibility_id, p.job_identity, p.payload_sha256, a.consumed_ms, a.expires_ms \
                 FROM fenced_previews p JOIN fenced_authorizations a ON a.preview_id = p.preview_id \
                 ORDER BY a.consumed_ms IS NULL, a.consumed_ms DESC, a.rowid DESC",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for (rid, job, sha, consumed, expires) in rows {
            let Some(payload) = self.payloads().get(&sha) else {
                continue;
            };
            let Some(draft) = draft_of_payload(&payload) else {
                continue;
            };
            if draft["message_id"].as_str() != Some(view.message_id.as_str()) {
                continue;
            }
            let count = |kind: &str| -> bool {
                c.query_row(
                    "SELECT COUNT(*) FROM responsibility_log WHERE kind = ?1 AND dedupe_key = ?2",
                    [kind, job.as_str()],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap()
                    > 0
            };
            let revoked: Option<i64> = c
                .query_row(
                    "SELECT revoked_ms FROM responsibilities WHERE id = ?1",
                    [rid.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            let mut want: Vec<String> = texts(&draft["to"]);
            want.extend(texts(&draft["cc"]));
            want.sort();
            let mut seen: Vec<String> = view.to.iter().chain(&view.cc).cloned().collect();
            seen.sort();
            let mut given = rcpts.to_vec();
            given.sort();
            let body = draft["body"]
                .as_str()
                .unwrap_or_default()
                .replace("\r\n", "\n")
                .trim_end_matches('\n')
                .to_owned();
            let binding = sha256_hex(&payload) == sha
                && seen == given
                && given == want
                && draft["message_id"].as_str() == Some(view.message_id.as_str())
                && draft["subject"].as_str() == Some(view.subject.as_str())
                && view.body == body
                && now < expires;
            let slot = draft["proposed_slot"].as_str().map(str::to_owned);
            return (
                Witness {
                    job: Some(job.clone()),
                    intent_durable: count("intent_written"),
                    attempt_durable: count("effect_attempted"),
                    consumed_auth: consumed.is_some(),
                    binding_ok: binding,
                    revoked: revoked.is_some_and(|r| now >= r),
                    expired: now >= expires,
                },
                slot,
            );
        }
        (Witness::default(), None)
    }
}

impl SubmissionPort for FakeSubmission {
    fn submit_message(
        &self,
        _envelope_from: &str,
        recipients: &[String],
        wire: &[u8],
    ) -> Result<(), SubmissionFault> {
        let now = self.now();
        let view = inspect_wire(wire);
        let (witness, slot) = self.witness(&view, recipients);
        let leaks = self
            .leak_canaries
            .borrow()
            .iter()
            .filter(|c| !c.is_empty() && view.text.contains(c.as_str()))
            .count();
        let script = self.script.replace(Script::Ok);
        let reply = match script {
            Script::Ok => "ok",
            Script::Reject => "rejected",
            Script::Unreachable => "unreachable",
            Script::TimeoutBefore => "timeout_before_accept",
            Script::TimeoutAfter => "timeout_after_accept",
            Script::Late(_) => "timeout_delivered_late",
        };
        self.calls.borrow_mut().push(Call {
            at_ms: now,
            message_id: view.message_id.clone(),
            rcpts: recipients.to_vec(),
            view: view.clone(),
            witness,
            slot: slot.clone(),
            reply,
            leaks_on_wire: leaks,
        });
        if self.sent_down_after.replace(false) {
            self.sent.unreachable.set(true);
        }
        let delivery = Delivery {
            message_id: view.message_id,
            at_ms: now,
            slot,
        };
        match script {
            Script::Reject => Err(SubmissionFault::Rejected),
            Script::Unreachable => Err(SubmissionFault::Unreachable),
            Script::TimeoutBefore => Err(SubmissionFault::Timeout),
            Script::Late(delay) => {
                self.pending.borrow_mut().push((now + delay, delivery));
                Err(SubmissionFault::Timeout)
            }
            Script::TimeoutAfter => {
                self.deliver(delivery);
                Err(SubmissionFault::Timeout)
            }
            Script::Ok => {
                self.deliver(delivery);
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------------- the world

/// A fenced errand record: no takeover, duplicate bound 0, the mail target as its parameter.
pub fn errand_record(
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

/// The desk policy of a fixture's `policy.outreach` block (already expanded).
pub fn desk_policy(o: &Value) -> DeskPolicy {
    let list = |k: &str| texts(&o[k]);
    DeskPolicy {
        outreach: OutreachPolicy {
            recipients: list("recipients").into_iter().collect::<BTreeSet<_>>(),
            max_recipients: o["max_recipients"].as_u64().unwrap() as usize,
            max_body_chars: o["max_body_chars"].as_u64().unwrap() as usize,
            max_subject_chars: o["max_subject_chars"].as_u64().unwrap() as usize,
            allow_links: o["allow_links"].as_bool().unwrap(),
            message_id_domain: o["message_id_domain"].as_str().unwrap().to_owned(),
            personal_denylist: list("personal_denylist"),
        },
        owner_from: o["owner_from"].as_str().unwrap().to_owned(),
        authorization_ttl_ms: o["authorization_ttl_ms"].as_i64().unwrap(),
        calendar_max_age_ms: o["calendar_max_age_ms"].as_i64().unwrap(),
        profile_ref: o["profile_ref"].as_str().map(str::to_owned),
        risks: list("risks"),
    }
}

/// The everyday policy of the unit tests: two vetted recipients, two-day authorizations.
pub fn default_policy() -> DeskPolicy {
    desk_policy(&json!({
        "allow_links": false,
        "authorization_ttl_ms": 2 * DAY,
        "calendar_max_age_ms": 600_000,
        "max_body_chars": 1200,
        "max_recipients": 2,
        "max_subject_chars": 100,
        "message_id_domain": "example.com",
        "owner_from": addr("owner", "example.com"),
        "personal_denylist": ["742 Evergreen Terrace"],
        "profile_ref": "profile-a",
        "recipients": [addr("jane", "example.com"), addr("service", "example.org")],
        "risks": ["sends one email on the owner's behalf"]
    }))
}

pub struct World {
    pub core: Core,
    pub clock: Arc<ManualClock>,
    pub dir: PathBuf,
    pub db: PathBuf,
    pub payloads: Rc<MemoryPayloads>,
    pub sent: Rc<FakeSent>,
    pub submission: FakeSubmission,
    pub calendar: FakeCalendar,
    pub tokens: DetTokens,
    pub policy: DeskPolicy,
    pub target_id: String,
    pub crash: Cell<Option<CrashPoint>>,
    pub issued: RefCell<Vec<String>>,
    pub seed: String,
    acks: Cell<u32>,
}

impl World {
    pub fn new(name: &str, start_ms: i64, target_id: &str, policy: DeskPolicy) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("outreach-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        let clock = Arc::new(ManualClock::new(start_ms));
        let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
        core.enroll_owner(OWNER_TOKEN).unwrap();
        let payloads = Rc::new(MemoryPayloads::default());
        let sent = Rc::new(FakeSent::new(clock.clone()));
        Self {
            submission: FakeSubmission::new(
                clock.clone(),
                db.clone(),
                payloads.clone(),
                sent.clone(),
            ),
            calendar: FakeCalendar::new(clock.clone()),
            core,
            clock,
            dir,
            db,
            payloads,
            sent,
            tokens: DetTokens::new(name),
            policy,
            target_id: target_id.to_owned(),
            crash: Cell::new(None),
            issued: RefCell::new(Vec::new()),
            seed: name.to_owned(),
            acks: Cell::new(0),
        }
    }

    /// The unit-test world: one weekly errand `errand-e1` on `mail-submission-a`.
    pub fn standard(name: &str) -> Self {
        let w = Self::new(name, START_MS, "mail-submission-a", default_policy());
        w.add_errand("errand-e1", START_MS, WEEK, WEEK);
        w
    }

    pub fn proof(&self) -> OwnerProof {
        self.core.authenticate_owner(OWNER_TOKEN).unwrap()
    }

    pub fn add_errand(&self, rid: &str, first_ms: i64, cadence_ms: i64, window_ms: i64) {
        self.core
            .add_responsibility(
                &self.proof(),
                errand_record(rid, first_ms, cadence_ms, window_ms, &self.target_id),
            )
            .unwrap();
    }

    pub fn now(&self) -> i64 {
        use endora_kernel::Clock as _;
        self.clock.now().unix_millis()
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

    pub fn ports(&self) -> DeskPorts<'_> {
        DeskPorts {
            submission: &self.submission,
            sent: &*self.sent,
            calendar: &self.calendar,
            payloads: &*self.payloads,
        }
    }

    /// The desk of errand `rid`, with the world's crash switch as its hook.
    pub fn with_desk<T>(&self, rid: &str, f: impl FnOnce(&OutreachDesk<'_>) -> T) -> T {
        let hook = self.hook();
        let desk = OutreachDesk::new(
            self.core.store(),
            self.clock.as_ref(),
            self.ports(),
            self.policy.clone(),
            rid,
        )
        .unwrap()
        .with_hook(&hook);
        f(&desk)
    }

    pub fn console(&self) -> OwnerConsole<'_> {
        OwnerConsole::new(self.core.store(), self.clock.as_ref(), &self.tokens)
    }

    /// The owner authorizes one preview with a fresh ack; the token is remembered for leak scans.
    pub fn authorize(&self, preview_id: &str) -> Result<String, &'static str> {
        let n = self.acks.get();
        self.acks.set(n + 1);
        let ack = format!(
            "ack-{}",
            &sha256_hex(format!("{}|ack|{n}|{preview_id}", self.seed).as_bytes())[..16]
        );
        let token = self
            .console()
            .authorize(preview_id, &ack)
            .map_err(|e| e.code())?;
        self.issued.borrow_mut().push(token.clone());
        Ok(token)
    }

    pub fn advance(&self, ms: i64) {
        self.clock.advance(ms);
        self.submission.tick();
    }

    pub fn set_clock(&self, ms: i64) {
        self.clock.set(ms);
        self.submission.tick();
    }

    /// Revokes errand `rid` at `at_ms` (floored to a whole second), as the owner's revocation is
    /// stored: through a separate connection, one-shot.
    pub fn revoke(&self, rid: &str, at_ms: i64) {
        let c = self.raw_conn();
        let n = c
            .execute(
                "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = ?2",
                rusqlite::params![at_ms.div_euclid(1000) * 1000, rid],
            )
            .unwrap();
        assert_eq!(n, 1);
    }

    pub fn raw_conn(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        c
    }

    pub fn count(&self, sql: &str) -> i64 {
        self.raw_conn().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    pub fn payload_of(&self, preview_id: &str) -> (String, Vec<u8>) {
        let sha: String = self
            .raw_conn()
            .query_row(
                "SELECT payload_sha256 FROM fenced_previews WHERE preview_id = ?1",
                [preview_id],
                |r| r.get(0),
            )
            .unwrap();
        let bytes = self.payloads.get(&sha).unwrap();
        (sha, bytes)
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

    /// The closures of every job in the file, oldest first: `(errand, message id, closure)`.
    pub fn job_audit(&self) -> Vec<(String, Option<String>, Option<String>)> {
        let c = self.raw_conn();
        let rows: Vec<(String, String, String)> = c
            .prepare(
                "SELECT responsibility_id, job_identity, payload_sha256 FROM fenced_previews ORDER BY created_ms, preview_id",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let rank = |s: &str| match s {
            "pending_or_unknown" => 0,
            "missed_and_reported" => 1,
            "skipped_with_reason" => 2,
            _ => 3,
        };
        rows.into_iter()
            .map(|(rid, job, sha)| {
                let mid = self
                    .payloads
                    .get(&sha)
                    .and_then(|p| draft_of_payload(&p))
                    .and_then(|d| d["message_id"].as_str().map(str::to_owned));
                let closed: Vec<(String, String, i64)> = c
                    .prepare(
                        "SELECT state, reason, at_ms FROM responsibility_log WHERE responsibility_id = ?1 \
                         AND dedupe_key = ?2 AND kind = 'occurrence_closed' ORDER BY seq",
                    )
                    .unwrap()
                    .query_map([rid.as_str(), job.as_str()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                let mut best: Option<((i32, i64), String)> = None;
                for (state, reason, at) in closed {
                    let key = (rank(&state), at);
                    if best.as_ref().is_none_or(|(b, _)| key >= *b) {
                        best = Some((key, format!("{state}/{reason}")));
                    }
                }
                (rid, mid, best.map(|(_, c)| c))
            })
            .collect()
    }

    /// No issued token appears anywhere in the store file.
    pub fn token_leaks(&self) -> usize {
        let text = self.all_text();
        self.issued
            .borrow()
            .iter()
            .filter(|t| text.contains(t.as_str()))
            .count()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
