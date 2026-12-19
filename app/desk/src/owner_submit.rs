//! Owner requests (work #267), application: the use case. Preview (read-only), confirm (the one
//! write, single use) and read-back, over four ports: the inbox writer, the spool locator, the
//! receipt reader and the entropy source. Time comes from the existing [`Clock`] port.
//!
//! The confirm path restores a spent preview token only on a typed, definite "nothing was
//! published" refusal. When the writer's commit point may have been passed, the answer is `202`
//! with the task id and the read-back path, and the token stays spent: a retry could otherwise
//! queue the same work twice.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::owner_json::Json;
use crate::owner_policy::{OwnerReq, PATH_TASK_PREFIX, Policy, Route, gate};
use crate::owner_receipt::{Location, ReceiptFound, TaskView, project_state};
use crate::owner_request::{
    MAX_ID_RETRIES, MIN_STEP_UP, Origin, PREVIEW_SCHEMA, Rejected, Request, SCHEMA_DESK, bad, bind,
    build_task_request, is_core_task_id, message, new_task_id, parse_json_body, parse_phrase,
    parse_structured, sha_hex, utc_string,
};
use crate::owner_token::{
    PreviewRecord, PreviewStore, RateLimiter, csrf_for, ct_eq, mint_token, parse_token,
};
use crate::owner_wire::{WireStop, wire_to_req};
use crate::ports::Clock;

/// Why the inbox writer did not answer "published".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboxError {
    /// Definitely not published: nothing was linked (the token may come back).
    NotPublished(Rejected),
    /// The commit point was (or may have been) passed and a later step failed.
    Uncertain,
    /// Any other failure once the writer was called: it proves nothing, so it is uncertain too.
    Other,
}

/// The one write: publish `data` as `<task_id>.json` in the Desk's own inbox.
pub trait InboxPort: Send + Sync {
    /// Publishes, or says why not.
    ///
    /// # Errors
    /// [`InboxError`].
    fn submit(&self, task_id: &str, data: &[u8]) -> Result<(), InboxError>;
}

/// Where a task id sits in the spool, by name only (read-only).
pub trait SpoolPort: Send + Sync {
    /// The most advanced place the exact name sits, or `None`.
    fn locate(&self, task_id: &str) -> Option<Location>;
    /// Whether the id is in use anywhere, collision-suffixed names included.
    fn taken(&self, task_id: &str) -> bool;
}

/// What one receipt read found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptRead {
    /// A strict JSON object.
    Ok(Json),
    /// No file.
    Missing,
    /// A file that cannot be trusted.
    Unreadable,
    /// Another read holds the reader (a raced FIFO stalled it): nothing was looked at.
    Busy,
}

/// Receipts under `RECEIPTS/LABEL/VERIFIER/ID.json` (read-only).
pub trait ReceiptPort: Send + Sync {
    /// One read.
    fn read(&self, label: &str, verifier: &str, task_id: &str) -> ReceiptRead;
}

/// No randomness could be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoEntropy;

/// Random bytes.
pub trait Entropy: Send + Sync {
    /// Fills `buf`.
    ///
    /// # Errors
    /// [`NoEntropy`] when no randomness can be had.
    fn fill(&self, buf: &mut [u8]) -> Result<(), NoEntropy>;
}

/// An answer before it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// Status.
    pub status: u16,
    /// The JSON body.
    pub body: Value,
    /// The audit-only reason word.
    pub reason: &'static str,
    /// `Allow`, on a 405.
    pub allow: Option<&'static str>,
}

/// The error document: code and fixed message, nothing echoed.
#[must_use]
pub fn error_reply(r: Rejected) -> Reply {
    Reply {
        status: r.status,
        body: json!({"schema": SCHEMA_DESK, "error": {"code": r.code, "message": message(r.code)}}),
        reason: r.reason,
        allow: (r.status == 405).then_some("GET, HEAD"),
    }
}

/// A task view as the read-back JSON.
#[must_use]
pub fn task_json(v: &TaskView) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("task_id".into(), Value::from(v.task_id.clone()));
    m.insert("state".into(), Value::from(v.state));
    m.insert("reason".into(), Value::from(v.reason));
    if let Some(f) = &v.receipt {
        m.insert(
            "receipt_sha256".into(),
            Value::from(f.receipt_sha256.clone()),
        );
        m.insert("recheck".into(), Value::from(f.recheck.clone()));
        m.insert("edits".into(), Value::from(f.edits));
        m.insert("elapsed_ms".into(), Value::from(f.elapsed_ms));
        m.insert("output_lines".into(), Value::from(f.output_lines.clone()));
    }
    Value::Object(m)
}

fn json_of(j: &Json) -> Value {
    match j {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Int(n) => Value::from(*n),
        Json::Str(s) => Value::from(s.clone()),
        Json::Arr(a) => Value::Array(a.iter().map(json_of).collect()),
        Json::Obj(p) => Value::Object(p.iter().map(|(k, v)| (k.clone(), json_of(v))).collect()),
    }
}

/// The use case.
pub struct OwnerSubmit {
    policy: Policy,
    key: [u8; 32],
    clock: Box<dyn Clock>,
    rng: Arc<dyn Entropy>,
    writer: Box<dyn InboxPort>,
    locator: Box<dyn SpoolPort>,
    receipts: Box<dyn ReceiptPort>,
    store: PreviewStore,
    limiter: RateLimiter,
}

impl OwnerSubmit {
    /// The use case over its ports. `policy` must already be valid ([`Policy::validate`]).
    #[must_use]
    pub fn new(
        policy: Policy,
        key: [u8; 32],
        clock: Box<dyn Clock>,
        rng: Arc<dyn Entropy>,
        writer: Box<dyn InboxPort>,
        locator: Box<dyn SpoolPort>,
        receipts: Box<dyn ReceiptPort>,
    ) -> Self {
        Self {
            policy,
            key,
            clock,
            rng,
            writer,
            locator,
            receipts,
            store: PreviewStore::default(),
            limiter: RateLimiter::default(),
        }
    }

    /// The policy.
    #[must_use]
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    fn now(&self) -> i64 {
        self.clock.now_ms().div_euclid(1000)
    }

    /// Open previews now.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        self.store.open_count(self.now(), None)
    }

    /// One owner request that already passed the wire.
    #[must_use]
    pub fn handle(&self, req: &OwnerReq) -> Reply {
        self.handle_inner(req).unwrap_or_else(error_reply)
    }

    fn handle_inner(&self, req: &OwnerReq) -> Result<Reply, Rejected> {
        let (route, login) = gate(&self.policy, req)?;
        let now = self.now();
        if route == Route::Task {
            return self.task(&req.path[PATH_TASK_PREFIX.len()..]);
        }
        let limit = if route == Route::Preview {
            self.policy.preview_rate
        } else {
            self.policy.confirm_rate
        };
        if !self.limiter.allow(&login, route.word(), limit, now) {
            return Err(Rejected::new(429, "rate_limited", "rate_limited"));
        }
        let body = parse_json_body(&req.body, self.policy.max_body)?;
        if route == Route::Preview {
            return self.preview(&login, &body, now);
        }
        self.confirm(&login, &body, req, now)
    }

    /// Raw head bytes in: the head rules and the existing login check first, then (flag on, owner
    /// path) the owner layer.
    #[must_use]
    pub fn handle_wire(
        &self,
        head_bytes: &[u8],
        body: &[u8],
        peer_loopback: bool,
        allow_logins: &[String],
    ) -> Reply {
        match wire_to_req(&self.policy, allow_logins, head_bytes, body, peer_loopback) {
            Err(WireStop::Legacy(l)) => Reply {
                status: l.status,
                body: json!({"legacy": l.reason}),
                reason: l.reason,
                allow: l.allow,
            },
            Err(WireStop::Owner(r)) => error_reply(r),
            Ok(req) => self.handle(&req),
        }
    }

    // ---- read-back

    /// The read-back of one task id (also used by a status preview).
    #[must_use]
    pub fn state_for(&self, task_id: &str) -> Option<TaskView> {
        let loc = self.locator.locate(task_id);
        let mut best = (ReceiptFound::Missing, None);
        for profile in &self.policy.profiles {
            let Some((label, verifier)) = profile.split_once('/') else {
                continue;
            };
            match self.receipts.read(label, verifier, task_id) {
                ReceiptRead::Ok(obj) => {
                    best = (ReceiptFound::Ok(obj), Some(profile.as_str()));
                    break;
                }
                ReceiptRead::Missing => {}
                // A busy reader looked at nothing: never read that as "no receipt".
                ReceiptRead::Unreadable | ReceiptRead::Busy => {
                    best = (ReceiptFound::Unreadable, None);
                }
            }
        }
        project_state(task_id, loc, &best.0, best.1, &self.policy.denylist).ok()
    }

    fn task(&self, task_id: &str) -> Result<Reply, Rejected> {
        if !is_core_task_id(task_id) {
            return Err(bad("task_id_shape"));
        }
        let view = self.state_for(task_id).ok_or(bad("task_id_shape"))?;
        Ok(Reply {
            status: 200,
            body: json!({"schema": SCHEMA_DESK, "task": task_json(&view)}),
            reason: "ok",
            allow: None,
        })
    }

    // ---- preview (read-only)

    fn preview(&self, login: &str, body: &Json, now: i64) -> Result<Reply, Rejected> {
        let keys = body.keys().unwrap_or_default();
        let req = match keys.as_slice() {
            ["phrase"] => match body.get("phrase") {
                Some(Json::Str(s)) => parse_phrase(s)?,
                _ => return Err(bad("phrase_type")),
            },
            ["request"] => parse_structured(body.get("request").unwrap_or(&Json::Null))?,
            _ => return Err(bad("preview_keys")),
        };
        let bound = bind(&req, &self.policy.profiles, Origin::Owner)?;
        let mut doc = serde_json::Map::new();
        doc.insert("schema".into(), Value::from(PREVIEW_SCHEMA));
        doc.insert("request".into(), json_of(&bound.request.to_json()));
        doc.insert(
            "request_hash".into(),
            Value::from(bound.request_hash.clone()),
        );
        doc.insert("template".into(), Value::from(bound.template));
        doc.insert(
            "prompt".into(),
            bound.prompt.clone().map_or(Value::Null, Value::from),
        );
        doc.insert("effects".into(), Value::from(bound.effects.to_vec()));
        doc.insert("readback".into(), Value::from(bound.readback.to_vec()));
        doc.insert("origin".into(), Value::from(bound.origin.word()));
        doc.insert("confirm_required".into(), Value::from(bound.effectful));
        if let Request::Status { task_id } = &bound.request {
            let view = self.state_for(task_id).ok_or(bad("task_id_shape"))?;
            doc.insert("task".into(), task_json(&view));
            return Ok(Reply {
                status: 200,
                body: Value::Object(doc),
                reason: "ok",
                allow: None,
            });
        }
        let mut nonce = [0u8; 16];
        self.rng
            .fill(&mut nonce)
            .map_err(|_| Rejected::new(500, "internal_error", "entropy"))?;
        let nonce = crate::owner_request::hex(&nonce);
        let expiry = now + self.policy.ttl_s;
        let rec = PreviewRecord {
            owner: login.to_owned(),
            request: bound.request.clone(),
            request_hash: bound.request_hash.clone(),
            expiry,
            spent: false,
        };
        if !self.store.put(&nonce, rec, now, self.policy.max_previews) {
            return Err(Rejected::new(429, "too_many_previews", "preview_cap"));
        }
        doc.insert("expires_at".into(), Value::from(expiry));
        doc.insert(
            "token".into(),
            Value::from(mint_token(
                &self.key,
                login,
                &bound.request_hash,
                &nonce,
                expiry,
            )),
        );
        doc.insert(
            "csrf".into(),
            Value::from(csrf_for(&self.key, &nonce, login)),
        );
        Ok(Reply {
            status: 200,
            body: Value::Object(doc),
            reason: "ok",
            allow: None,
        })
    }

    // ---- confirm (the write)

    fn confirm(
        &self,
        login: &str,
        body: &Json,
        req: &OwnerReq,
        now: i64,
    ) -> Result<Reply, Rejected> {
        let step_up_on = self.policy.step_up_sha256.is_some();
        let keys = body.keys().unwrap_or_default();
        let keys_ok = keys.contains(&"token")
            && keys
                .iter()
                .all(|k| *k == "token" || (step_up_on && *k == "step_up"));
        let Some(Json::Str(token)) = body.get("token").filter(|_| keys_ok) else {
            return Err(bad("confirm_keys"));
        };
        let step_up = match body.get("step_up") {
            None => None,
            Some(Json::Str(s)) if s.chars().count() <= 200 => Some(s.as_str()),
            Some(_) => return Err(bad("step_up_type")),
        };
        let (nonce, expiry) =
            parse_token(token).ok_or(Rejected::new(400, "token_invalid", "token_shape"))?;
        let Some(rec) = self.store.get(&nonce, now) else {
            if now >= expiry {
                return Err(Rejected::new(410, "token_expired", "token_expired"));
            }
            return Err(Rejected::new(400, "token_invalid", "token_unknown"));
        };
        if rec.owner != login {
            return Err(Rejected::new(403, "forbidden", "token_owner_mismatch"));
        }
        let good = mint_token(&self.key, &rec.owner, &rec.request_hash, &nonce, expiry);
        if expiry != rec.expiry || !ct_eq(good.as_bytes(), token.as_bytes()) {
            return Err(Rejected::new(400, "token_invalid", "token_mac"));
        }
        let csrf = req.values("x-desk-csrf").first().copied().unwrap_or("");
        if !ct_eq(
            csrf_for(&self.key, &nonce, login).as_bytes(),
            csrf.as_bytes(),
        ) {
            return Err(Rejected::new(403, "forbidden", "csrf_mismatch"));
        }
        if let Some(want) = &self.policy.step_up_sha256 {
            let Some(given) = step_up else {
                return Err(Rejected::new(403, "forbidden", "step_up_missing"));
            };
            if given.chars().count() < MIN_STEP_UP {
                return Err(bad("step_up_short"));
            }
            if !ct_eq(sha_hex(given.as_bytes()).as_bytes(), want.as_bytes()) {
                return Err(Rejected::new(403, "forbidden", "step_up_mismatch"));
            }
        }
        if now >= rec.expiry {
            return Err(Rejected::new(410, "token_expired", "token_expired"));
        }
        if rec.spent {
            return Err(Rejected::new(409, "token_spent", "token_spent"));
        }
        // Nothing the client sent is used from here on: the request is the server's own record.
        let bound = bind(&rec.request, &self.policy.profiles, Origin::Owner)?;
        if bound.request_hash != rec.request_hash {
            return Err(Rejected::new(400, "token_invalid", "hash_drift"));
        }
        if !self.store.take(&nonce, now) {
            return Err(Rejected::new(409, "token_spent", "token_spent"));
        }
        match self.publish(&bound, now) {
            Ok(tid) => Ok(Reply {
                status: 200,
                body: json!({"schema": SCHEMA_DESK, "state": "queued", "task_id": tid,
                    "request_hash": bound.request_hash, "readback": format!("{PATH_TASK_PREFIX}{tid}")}),
                reason: "ok",
                allow: None,
            }),
            Err(Publish::Uncertain(tid)) => Ok(Reply {
                status: 202,
                body: json!({"schema": SCHEMA_DESK, "state": "uncertain", "task_id": tid,
                    "request_hash": bound.request_hash, "readback": format!("{PATH_TASK_PREFIX}{tid}"),
                    "error": {"code": "outcome_uncertain", "message": message("outcome_uncertain")}}),
                reason: "outcome_uncertain",
                allow: None,
            }),
            Err(Publish::NotPublished(r)) => {
                // An explicit "definitely not published" and nothing else gives the token back
                // (a failure before the writer was reached is one: nothing could be published).
                self.store.restore(&nonce);
                Err(r)
            }
        }
    }

    /// Global task-id uniqueness at the Desk: any spool state (collision suffixes included), the
    /// promoter's quarantine, or a receipt under any allowed profile.
    fn id_in_use(&self, tid: &str) -> bool {
        if self.locator.taken(tid) {
            return true;
        }
        self.policy.profiles.iter().any(|p| {
            p.split_once('/')
                .is_none_or(|(l, v)| self.receipts.read(l, v, tid) != ReceiptRead::Missing)
        })
    }

    fn publish(&self, bound: &crate::owner_request::Bound, now: i64) -> Result<String, Publish> {
        let mut last = Rejected::new(409, "task_exists", "id_in_use");
        for _ in 0..MAX_ID_RETRIES {
            let mut r = [0u8; 3];
            if self.rng.fill(&mut r).is_err() {
                // Before the writer: nothing can have been published.
                return Err(Publish::NotPublished(Rejected::new(
                    500,
                    "internal_error",
                    "unexpected",
                )));
            }
            let tid = new_task_id(now, r);
            if self.id_in_use(&tid) {
                last = Rejected::new(409, "task_exists", "id_in_use");
                continue;
            }
            let data = build_task_request(bound, &tid, &utc_string(now))
                .and_then(|t| t.bytes())
                .map_err(|_| {
                    Publish::NotPublished(Rejected::new(500, "internal_error", "unexpected"))
                })?;
            match self.writer.submit(&tid, &data) {
                Ok(()) => return Ok(tid),
                Err(InboxError::NotPublished(r)) if r.code == "task_exists" => last = r,
                Err(InboxError::NotPublished(r)) => return Err(Publish::NotPublished(r)),
                Err(InboxError::Uncertain | InboxError::Other) => {
                    return Err(Publish::Uncertain(tid));
                }
            }
        }
        Err(Publish::NotPublished(last))
    }
}

/// How one confirm's publication ended, when it did not end published.
enum Publish {
    /// Definitely not published: the token comes back.
    NotPublished(Rejected),
    /// The writer was reached and did not say: the token stays spent.
    Uncertain(String),
}
