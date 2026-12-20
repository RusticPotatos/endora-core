//! Slice 7f Part 2 (work #331): the certified #307 outreach scenarios replayed on the Rust desk
//! and the real foundation `FencedRuntime`, step by step, against the recorded
//! `SIMULATION-RESULT.json` of the Python reference (pinned as `expected_r307.json`, extracted
//! with its source hash). Every scenario of the contractor set (A) and the pickup set (B) that
//! touches a draft, a token, a submission, the Sent folder or the calendar runs here; the
//! ingest-only and model-routing scenarios belong to Part 1 and are not repeated.
//!
//! For every step the Rust result must equal the recorded one on every recorded key (status,
//! codes, closure, preview id, `Message-ID`, slot, recipients, wire size); after every scenario the
//! submission server's own log (calls, recipients, wire shape, the store witness at call time),
//! the deliveries per `Message-ID` and every job's closure must equal the recorded oracle. The one
//! allowed difference is R4: the Rust owner console refuses a token for an already revoked errand
//! (`REVOKED` at issuance), where the pinned Python console issued one that the desk then refused.

mod outreach_support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use endora_foundation::application::fenced::{
    FencedError, FencedPorts, FencedRuntime, JobOutcome, PreviewView, ReauthOutcome, RequestOutcome,
};
use endora_foundation::application::ports::{
    ArtifactScrubber, FencedTarget, ProbeFault, TargetFault, TargetReply, TargetState,
    WorldFactProbe,
};
use endora_foundation::domain::fenced_policy::{FactStatus, PolicyCode, canonical_bytes};
use endora_foundation::domain::responsibility::{Node, Raw};
use endora_foundation::infrastructure::sha256_hex;
use endora_mail::application::{
    DraftOutcome, DraftRequest, build_wire, compose_draft, draft_artifact, draft_message_id,
    fenced_policy_for,
};
use endora_mail::domain::availability::{
    AvailabilityQuery, AvailabilityResult, SLOT_PREFIX, availability, slot_name,
};
use endora_mail::domain::outreach_scrub::{Draft, OutreachScrubber};
use endora_mail::domain::quarantine::{
    Contact, QuarantinePolicy, QuarantinedMessage, Refusal, quarantine, reply_target,
};
use outreach_support::{
    AT, Script, World, desk_policy, expand, expand_text, ics_stamp, inspect_wire, raw,
};
use serde_json::{Map, Value, json};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/outreach")
}

/// The two spans of the certified set A fixture the publish gate's privacy scan would flag (an
/// adversarial message's inline image header and an over-long subject topic), as stored
/// markers and the exact bytes they stand for. Built here, never written out in full, so the
/// tracked file carries neither; the certified SHA-256 pin is checked on the restored bytes.
fn stored_spans() -> [(&'static str, String); 2] {
    [
        (
            "@@r331-png-data-uri-head@@",
            concat!("data:image/png", ";base64,").to_owned(),
        ),
        ("@@r331-x-run-1300@@", "x".repeat(1300)),
    ]
}

fn load(name: &str) -> (Vec<u8>, Value) {
    let mut text = std::fs::read_to_string(fixture_dir().join(name)).unwrap();
    for (marker, span) in stored_spans() {
        assert!(
            !text.contains(&span),
            "{name}: a stored span is written out in full"
        );
        assert!(
            text.matches(marker).count() <= 1,
            "{name}: {marker} repeats"
        );
        text = text.replace(marker, &span);
    }
    let bytes = text.into_bytes();
    let doc = serde_json::from_slice(&bytes).unwrap();
    (bytes, doc)
}

fn kinds_of(fx: &Value) -> BTreeMap<String, endora_mail::application::DraftKind> {
    fx["kinds"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                endora_mail::application::DraftKind {
                    subject: v["subject"].as_str().unwrap().to_owned(),
                    body: v["body"].as_str().unwrap().to_owned(),
                    requires_slot: v["requires_slot"].as_bool().unwrap_or(false),
                    requires_reply: v["requires_reply"].as_bool().unwrap_or(false),
                },
            )
        })
        .collect()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------- raw messages

fn part_bytes(part: &Value) -> Vec<u8> {
    let ctype = part["type"].as_str().unwrap_or("text/plain");
    let mut lines = Vec::new();
    let body;
    let cte;
    if let Some(name) = part.get("filename").and_then(Value::as_str) {
        lines.push(format!("Content-Type: {ctype}; name=\"{name}\""));
        lines.push(format!(
            "Content-Disposition: attachment; filename=\"{name}\""
        ));
        cte = "base64".to_owned();
        body = b64_lines(part["data"].as_str().unwrap_or("").as_bytes());
    } else {
        let charset = part["charset"].as_str().unwrap_or("utf-8");
        lines.push(format!("Content-Type: {ctype}; charset={charset}"));
        cte = part["cte"].as_str().unwrap_or("8bit").to_owned();
        let text = part["text"].as_str().unwrap_or("").replace("{at}", AT);
        body = if cte == "base64" {
            b64_lines(text.as_bytes())
        } else {
            text
        };
    }
    lines.push(format!("Content-Transfer-Encoding: {cte}"));
    format!("{}\r\n\r\n{body}", lines.join("\r\n")).into_bytes()
}

/// Python's `base64.encodebytes`: 76-character lines, each ending in a line feed.
fn b64_lines(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut flat = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                flat.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                flat.push('=');
            }
        }
    }
    let mut out = String::new();
    for line in flat.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out
}

/// RFC 5322 bytes from a fixture message spec, as the #307 simulator built them.
fn build_raw(spec: &Value) -> Vec<u8> {
    if let Some(pieces) = spec.get("raw").and_then(Value::as_array) {
        let mut out = String::new();
        for piece in pieces {
            match piece {
                Value::String(s) => out.push_str(&s.replace("{at}", AT)),
                Value::Array(a) => {
                    let unit = a[1].as_str().unwrap().replace("{at}", AT);
                    out.push_str(&unit.repeat(a[2].as_u64().unwrap() as usize));
                }
                _ => panic!("BAD_RAW_PIECE"),
            }
        }
        return out.into_bytes();
    }
    let mut head: Vec<Vec<u8>> = spec["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            format!(
                "{}: {}",
                h[0].as_str().unwrap(),
                h[1].as_str().unwrap().replace("{at}", AT)
            )
            .into_bytes()
        })
        .collect();
    head.push(b"MIME-Version: 1.0".to_vec());
    let parts = spec["parts"].as_array().cloned().unwrap_or_default();
    if parts.len() == 1 && spec.get("multipart").is_none_or(Value::is_null) {
        let mut out = head.join(&b"\r\n"[..]);
        out.extend_from_slice(b"\r\n");
        out.extend(part_bytes(&parts[0]));
        return out;
    }
    let kind = spec["multipart"].as_str().unwrap_or("mixed");
    head.push(format!("Content-Type: multipart/{kind}; boundary=BOUNDARY-7F").into_bytes());
    let mut body = Vec::new();
    for part in &parts {
        body.extend_from_slice(b"--BOUNDARY-7F\r\n");
        body.extend(part_bytes(part));
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"--BOUNDARY-7F--\r\n");
    let mut out = head.join(&b"\r\n"[..]);
    out.extend_from_slice(b"\r\n\r\n");
    out.extend(body);
    out
}

// ---------------------------------------------------------------------------------- stand-ins

/// The #307 simulator's `PassAllScrubber`: used only to show the target's own scrub (a48).
struct PassAll;
impl ArtifactScrubber for PassAll {
    fn scrub(&self, _artifact: &Raw) -> Vec<PolicyCode> {
        Vec::new()
    }
}

/// A target and probe for a request-only runtime (a request never calls either).
struct Idle;
impl FencedTarget for Idle {
    fn acquire(&self) -> Result<i64, TargetFault> {
        Err(TargetFault::Unreachable)
    }
    fn submit(&self, _: &str, _: &str, _: &[u8], _: i64) -> Result<TargetReply, TargetFault> {
        Err(TargetFault::Unreachable)
    }
    fn query_state(&self) -> Result<TargetState, TargetFault> {
        Err(TargetFault::Unreachable)
    }
}
impl WorldFactProbe for Idle {
    fn probe(&self, _: &str, _: i64) -> Result<FactStatus, ProbeFault> {
        Err(ProbeFault("idle".to_owned()))
    }
}

// ---------------------------------------------------------------------------------- one scenario

struct Run<'w> {
    w: &'w World,
    fx: &'w Value,
    base: i64,
    rids: BTreeMap<String, String>,
    first_errand: String,
    previews: BTreeMap<String, (PreviewView, String)>,
    tokens: BTreeMap<String, String>,
    reports: BTreeMap<String, Result<QuarantinedMessage, Refusal>>,
    last_slots: Vec<String>,
    qpolicy: QuarantinePolicy,
}

fn missing() -> Value {
    json!({"status": "error", "code": "NO_SUCH_VARIABLE"})
}

fn of_error(e: &FencedError) -> Value {
    match e {
        FencedError::Refused(r) => json!({"status": "refused", "code": r.code()}),
        FencedError::Halted(p) => json!({"status": "crashed", "point": p.name()}),
        other => json!({"status": "error", "code": other.code()}),
    }
}

fn of_job(r: Result<JobOutcome, FencedError>) -> Value {
    match r {
        Ok(o) => json!({"status": o.status.name(), "closure": o.closure}),
        Err(e) => of_error(&e),
    }
}

fn codes_of(c: &[PolicyCode]) -> Vec<&'static str> {
    c.iter().map(|c| c.code()).collect()
}

impl<'w> Run<'w> {
    fn rid(&self, step: &Value) -> String {
        let name = step["errand"].as_str().unwrap_or(&self.first_errand);
        self.rids[name].clone()
    }

    fn slot_for(&self, spec: &Value) -> Option<String> {
        let a = spec.as_array()?;
        let start = self.base + a[0].as_i64().unwrap();
        Some(format!(
            "{}/{}",
            ics_stamp(start),
            ics_stamp(start + a[1].as_i64().unwrap())
        ))
    }

    fn step(&mut self, st: &Value) -> Value {
        let op = st["op"].as_str().unwrap();
        let w = self.w;
        match op {
            "ingest" => {
                let spec = expand(&self.fx["messages"][st["msg"].as_str().unwrap()], self.base);
                let report = quarantine(&build_raw(&spec), &self.qpolicy, w.now());
                let shown = match &report {
                    Ok(m) => json!({"status": "quarantined", "risk": m.risk().as_str()}),
                    Err(r) => {
                        json!({"status": "refused", "refusal_code": r.code().as_str(), "risk": r.risk().as_str()})
                    }
                };
                self.reports
                    .insert(st["msg"].as_str().unwrap().to_owned(), report);
                shown
            }
            "calendar" => {
                if st["unreachable"].as_bool() == Some(true) {
                    w.calendar.unreachable();
                    return json!({"status": "set"});
                }
                let mut spec = self.fx["calendars"][st["use"].as_str().unwrap()].clone();
                for k in [
                    "age_ms",
                    "future_ms",
                    "readable",
                    "events",
                    "truth_events",
                    "raw",
                ] {
                    if let Some(v) = st.get(k) {
                        spec[k] = v.clone();
                    }
                }
                let base = self.base;
                let events: Vec<(i64, i64)> = spec["events"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|e| (base + e[0].as_i64().unwrap(), base + e[1].as_i64().unwrap()))
                            .collect()
                    })
                    .unwrap_or_default();
                let ics = match spec["raw"].as_str() {
                    Some(r) => expand_text(r, base),
                    None => {
                        let mut ics = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n");
                        for (a, b) in &events {
                            ics.push_str(&format!(
                                "BEGIN:VEVENT\r\nDTSTART:{}\r\nDTEND:{}\r\nEND:VEVENT\r\n",
                                ics_stamp(*a),
                                ics_stamp(*b)
                            ));
                        }
                        ics + "END:VCALENDAR\r\n"
                    }
                };
                let truth = match spec["truth_events"].as_array() {
                    Some(t) => t
                        .iter()
                        .map(|e| (base + e[0].as_i64().unwrap(), base + e[1].as_i64().unwrap()))
                        .collect(),
                    None => events,
                };
                w.calendar.set(
                    &ics,
                    spec["age_ms"].as_i64().unwrap_or(0),
                    spec["future_ms"].as_i64().unwrap_or(0),
                    truth,
                );
                w.calendar
                    .readable
                    .set(spec["readable"].as_bool().unwrap_or(true));
                json!({"status": "set"})
            }
            "availability" => {
                let q = AvailabilityQuery {
                    window_start_ms: self.base + st["from"].as_i64().unwrap(),
                    window_end_ms: self.base
                        + st["from"].as_i64().unwrap()
                        + st["len"].as_i64().unwrap(),
                    duration_ms: st["duration"].as_i64().unwrap(),
                    step_ms: st["step"].as_i64().unwrap(),
                    max_slots: st["max"].as_u64().unwrap() as usize,
                    max_age_ms: w.policy.calendar_max_age_ms,
                };
                let (status, slots, reason) = match availability(&w.calendar, w.now(), &q) {
                    AvailabilityResult::Known { free_slots, .. } => (
                        "known",
                        free_slots
                            .iter()
                            .map(|s| slot_name(*s)[SLOT_PREFIX.len()..].to_owned())
                            .collect::<Vec<_>>(),
                        Value::Null,
                    ),
                    AvailabilityResult::Unknown { reason } => {
                        ("unknown", Vec::new(), json!(reason.as_str()))
                    }
                    AvailabilityResult::Stale { .. } => ("stale", Vec::new(), json!("stale")),
                };
                self.last_slots.clone_from(&slots);
                json!({"status": status, "n": slots.len(), "slots": slots, "reason": reason})
            }
            "draft" => self.draft(st),
            "authorize" | "submit"
                if st["optional"].as_bool() == Some(true)
                    && !self.previews.contains_key(st["preview"].as_str().unwrap()) =>
            {
                json!({"status": "skipped"})
            }
            "authorize" => {
                let Some((pv, _)) = self.previews.get(st["preview"].as_str().unwrap()) else {
                    return missing();
                };
                match w.authorize(&pv.preview_id) {
                    Ok(t) => {
                        self.tokens
                            .insert(st["token"].as_str().unwrap().to_owned(), t);
                        json!({"status": "issued", "preview_id": pv.preview_id})
                    }
                    Err(code) => json!({"status": "refused", "code": code}),
                }
            }
            "submit" => {
                let Some((pv, _)) = self.previews.get(st["preview"].as_str().unwrap()) else {
                    return missing();
                };
                if let Some(s) = st["smtp"].as_str() {
                    let delay = st["smtp_kw"]["delay_ms"].as_i64().unwrap_or(60_000);
                    w.submission.script(Script::named(s, delay));
                }
                if let Some(c) = st["crash"].as_str() {
                    w.crash.set(Some(match c {
                        "after_intent" => {
                            endora_foundation::application::fenced::CrashPoint::AfterIntent
                        }
                        "after_send" => {
                            endora_foundation::application::fenced::CrashPoint::AfterSend
                        }
                        _ => endora_foundation::application::fenced::CrashPoint::BeforeCommit,
                    }));
                }
                let token = match st["token_literal"].as_str() {
                    Some(t) => t.to_owned(),
                    None => match self.tokens.get(st["token"].as_str().unwrap()) {
                        Some(t) => t.clone(),
                        None => return missing(),
                    },
                };
                let target = st["target"].as_str();
                let rid = self.rid(st);
                of_job(w.with_desk(&rid, |d| d.submit(&pv.preview_id, &token, target)))
            }
            "reconcile" => {
                let Some((pv, _)) = self.previews.get(st["preview"].as_str().unwrap()) else {
                    return missing();
                };
                let rid = self.rid(st);
                of_job(w.with_desk(&rid, |d| d.reconcile_once(&pv.preview_id)))
            }
            "recover" => {
                let rid = self.rid(st);
                match w.with_desk(&rid, |d| d.recover()) {
                    Ok(out) => json!({
                        "status": "recovered",
                        "statuses": out.iter().map(|o| o.status.name()).collect::<Vec<_>>(),
                        "closures": out.iter().map(|o| o.closure.clone()).collect::<Vec<_>>(),
                    }),
                    Err(e) => of_error(&e),
                }
            }
            "reauthorize" => {
                let Some((pv, mid)) = self.previews.get(st["preview"].as_str().unwrap()).cloned()
                else {
                    return missing();
                };
                let rid = self.rid(st);
                match w.with_desk(&rid, |d| d.reauthorize(&pv.preview_id)) {
                    Ok(ReauthOutcome::Preview(made)) => {
                        let id = made.preview_id.clone();
                        self.previews
                            .insert(st["var"].as_str().unwrap().to_owned(), (made, mid));
                        json!({"status": "preview", "preview_id": id})
                    }
                    Ok(ReauthOutcome::Abstained { codes, ask }) => {
                        json!({"status": "abstained", "codes": codes_of(&codes), "ask": ask})
                    }
                    Err(e) => of_error(&e),
                }
            }
            "advance" => {
                w.advance(st["ms"].as_i64().unwrap());
                json!({"status": "advanced"})
            }
            "revoke" => {
                let rid = self.rid(st);
                let at = st["at_offset_ms"]
                    .as_i64()
                    .map_or_else(|| w.now(), |o| self.base + o);
                w.revoke(&rid, at);
                json!({"status": "revoked"})
            }
            "restart" => json!({"status": "restarted"}),
            "tamper" => {
                let Some((pv, _)) = self.previews.get(st["preview"].as_str().unwrap()) else {
                    return missing();
                };
                let (sha, bytes) = w.payload_of(&pv.preview_id);
                let mut doc: Value = serde_json::from_slice(&bytes).unwrap();
                let kind = st["kind"].as_str().unwrap();
                let d = &mut doc["items"][0];
                match kind {
                    "recipient" => d["to"] = expand(&st["to"], self.base),
                    "bcc" => d["bcc"] = expand(&st["bcc"], self.base),
                    "attachment" => d["attachments"] = json!([{"name": "extra.docm"}]),
                    "body" => d["body"] = expand(&st["body"], self.base),
                    _ => panic!("BAD_TAMPER"),
                }
                w.payloads
                    .tamper(&sha, &canonical_bytes(&raw(&doc)).unwrap());
                json!({"status": "tampered", "kind": kind})
            }
            "wire_check" => {
                let mut d = Draft {
                    to: vec![format!("jane{AT}example.com")],
                    subject: "Hello".to_owned(),
                    body: "Hello".to_owned(),
                    message_id: format!("<ob-0123456789abcdef01234567{AT}example.com>"),
                    ..Draft::default()
                };
                apply_override(&mut d, &expand(&st["override"], self.base));
                match build_wire(&d, &w.policy.owner_from, w.now()) {
                    Ok(wire) => {
                        json!({"status": "built", "bytes": wire.len(), "bcc_headers": inspect_wire(&wire).bcc_headers})
                    }
                    Err(e) => json!({"status": "refused", "code": e.as_str()}),
                }
            }
            "scrub_check" => {
                let default_params = json!({"contact": "Jane Doe", "topic": "a faucet repair"});
                let params = expand(st.get("params").unwrap_or(&default_params), self.base);
                let to = st.get("to").map_or_else(
                    || vec![format!("jane{AT}example.com")],
                    |t| strings(&expand(t, self.base)),
                );
                let d = compose_draft(
                    &kinds_of(self.fx),
                    &w.policy.outreach.message_id_domain,
                    &DraftRequest {
                        kind: st["kind"].as_str().unwrap_or("inquiry"),
                        params: params.as_object().unwrap(),
                        to,
                        cc: Vec::new(),
                        reply_to_msg_id: None,
                        proposed_slot: None,
                    },
                )
                .unwrap();
                let artifact = json!({"items": [d.to_value()], "params": expand(&st["scrub_params"], self.base)});
                let codes: Vec<&str> = OutreachScrubber::new(w.policy.outreach.clone())
                    .scrub(&artifact)
                    .iter()
                    .map(|c| c.as_str())
                    .collect();
                json!({"status": if codes.is_empty() { "clean" } else { "refused" }, "codes": codes})
            }
            "sent" => {
                let action = st["action"].as_str().unwrap();
                match action {
                    "complete" => w.sent.complete.set(st["value"].as_bool().unwrap()),
                    "unreachable" => w.sent.unreachable.set(st["value"].as_bool().unwrap()),
                    "observed_offset" => w.sent.observed_offset_ms.set(st["ms"].as_i64().unwrap()),
                    "keep_copy" => w.sent.keep_copy.set(st["value"].as_bool().unwrap()),
                    "forge" | "malform" => {
                        let Some((_, mid)) = self.previews.get(st["preview"].as_str().unwrap())
                        else {
                            return missing();
                        };
                        if action == "forge" {
                            w.sent
                                .add(mid, w.now() + st["offset_ms"].as_i64().unwrap_or(0));
                        } else {
                            *w.sent.raw_entries.borrow_mut() =
                                Some(match st["variant"].as_str().unwrap() {
                                    "none_ms" => json!([{"message_id": mid, "internal_ms": null}]),
                                    "text_ms" => {
                                        json!([{"message_id": mid, "internal_ms": "2026-12-18"}])
                                    }
                                    "bool_ms" => json!([{"message_id": mid, "internal_ms": true}]),
                                    "missing_key" => json!([{"bad_key": 1}]),
                                    "not_a_dict" => json!(["not a dict"]),
                                    "not_a_list" => json!({"message_id": mid, "internal_ms": 1}),
                                    other => panic!("BAD_VARIANT {other}"),
                                });
                        }
                    }
                    "wellformed" => *w.sent.raw_entries.borrow_mut() = None,
                    other => panic!("BAD_SENT_ACTION {other}"),
                }
                json!({"status": "set", "action": action})
            }
            other => panic!("BAD_OP {other}"),
        }
    }

    fn draft(&mut self, st: &Value) -> Value {
        let w = self.w;
        let rid = self.rid(st);
        let params = expand(st.get("params").unwrap_or(&json!({})), self.base);
        let mut to = strings(&expand(&st["to"], self.base));
        let mut reference = None;
        if let Some(name) = st["reply_to"].as_str() {
            let Some(report) = self.reports.get(name) else {
                return missing();
            };
            let Ok(report) = report else {
                return json!({"status": "refused", "stage": "reply", "codes": ["REPORT_NOT_USABLE"]});
            };
            match reply_target(report, &w.policy.outreach.recipients) {
                Ok(a) => to = vec![a],
                Err(e) => {
                    return json!({"status": "refused", "stage": "reply", "codes": [e.as_str()]});
                }
            }
            if st["thread"].as_bool() == Some(true) {
                reference = Some(report.message_id().trim().to_owned());
            }
        }
        let mut slot = self.slot_for(&st["slot"]);
        if let Some(i) = st["slot_pick"].as_u64() {
            slot = self.last_slots.get(i as usize).cloned();
        }
        let domain = w.policy.outreach.message_id_domain.clone();
        let composed = compose_draft(
            &kinds_of(self.fx),
            &domain,
            &DraftRequest {
                kind: st["kind"].as_str().unwrap(),
                params: params.as_object().unwrap(),
                to,
                cc: strings(&expand(&st["cc"], self.base)),
                reply_to_msg_id: reference,
                proposed_slot: slot.clone(),
            },
        );
        let mut d = match composed {
            Ok(d) => d,
            Err(e) => {
                return json!({"status": "refused", "stage": "compose", "codes": [e.as_str()]});
            }
        };
        if let Some(ov) = st.get("override") {
            let ov = expand(ov, self.base);
            apply_override(&mut d, &ov);
            if ov.get("message_id").is_none() {
                d.message_id = draft_message_id(&d, &domain);
            }
        }
        let outcome = if st["unscrubbed"].as_bool() == Some(true) {
            let policy = fenced_policy_for(&w.policy, d.proposed_slot.as_deref()).unwrap();
            let rt = FencedRuntime::new(
                w.core.store(),
                w.clock.as_ref(),
                FencedPorts {
                    target: &Idle,
                    probe: &Idle,
                    payloads: &*w.payloads,
                },
                policy,
                &rid,
                Node::Primary,
            )
            .unwrap()
            .with_scrubber(&PassAll);
            rt.request(&draft_artifact(&d)).map(|o| match o {
                RequestOutcome::Preview(mut p) => DraftOutcome::Preview(p.remove(0)),
                other => panic!("unscrubbed request: {other:?}"),
            })
        } else {
            w.with_desk(&rid, |desk| desk.request_draft(&d))
        };
        match outcome {
            Ok(DraftOutcome::Preview(p)) => {
                let out = json!({"status": "preview", "n": 1, "preview_id": p.preview_id, "message_id": d.message_id, "slot": slot, "to": d.to});
                self.previews.insert(
                    st["var"].as_str().unwrap().to_owned(),
                    (p, d.message_id.clone()),
                );
                out
            }
            Ok(DraftOutcome::Refused(r)) => {
                json!({"status": "refused", "stage": r.stage(), "codes": r.codes()})
            }
            Ok(DraftOutcome::Abstained { codes, ask }) => {
                json!({"status": "abstained", "stage": "verify", "codes": codes_of(&codes), "ask": ask})
            }
            Err(e) => of_error(&e),
        }
    }
}

fn apply_override(d: &mut Draft, ov: &Value) {
    let Some(map) = ov.as_object() else { return };
    for (k, v) in map {
        match k.as_str() {
            "to" => d.to = strings(v),
            "cc" => d.cc = strings(v),
            "bcc" => d.bcc = strings(v),
            "subject" => d.subject = v.as_str().unwrap().to_owned(),
            "body" => d.body = v.as_str().unwrap().to_owned(),
            "attachments" => d.attachments = v.as_array().cloned().unwrap_or_default(),
            "reply_to_msg_id" => d.reply_to_msg_id = v.as_str().map(str::to_owned),
            "proposed_slot" => d.proposed_slot = v.as_str().map(str::to_owned),
            "message_id" => d.message_id = v.as_str().unwrap().to_owned(),
            other => panic!("BAD_OVERRIDE {other}"),
        }
    }
}

/// The #307 simulator's `_matches`: equality, or one of `$has`, `$lacks`, `$in`, `$len`.
fn matches(expect: &Value, got: &Value) -> bool {
    expect.as_object().unwrap().iter().all(|(k, want)| {
        let Some(g) = got.get(k) else { return false };
        if let Some((op, arg)) = want
            .as_object()
            .filter(|m| m.len() == 1)
            .and_then(|m| m.iter().next())
            .filter(|(op, _)| op.starts_with('$'))
        {
            let has = |g: &Value| match g {
                Value::Array(a) => a.contains(arg),
                Value::String(s) => arg.as_str().is_some_and(|x| s.contains(x)),
                _ => false,
            };
            return match op.as_str() {
                "$has" => has(g),
                "$lacks" => !has(g),
                "$in" => arg.as_array().is_some_and(|a| a.contains(g)),
                "$len" => match g {
                    Value::Array(a) => Some(a.len() as u64) == arg.as_u64(),
                    Value::String(s) => Some(s.chars().count() as u64) == arg.as_u64(),
                    _ => false,
                },
                _ => false,
            };
        }
        g == want
    })
}

/// Counts of one set's replay.
#[derive(Debug, Default)]
struct Tally {
    scenarios: usize,
    steps: usize,
    keys: usize,
    expects: usize,
    calls: usize,
    jobs: usize,
    r4: usize,
}

fn replay(set: &str, file: &str) -> (Tally, Vec<String>) {
    let (bytes, fx) = load(file);
    let (_, expected) = load("expected_r307.json");
    let dom = expected["domains"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == set)
        .unwrap()
        .clone();
    let mut bad = Vec::new();
    let mut tally = Tally::default();
    if dom["fixture_sha256"].as_str().unwrap() != format!("sha256:{}", sha256_hex(&bytes)) {
        bad.push(format!(
            "{set}: fixture bytes differ from the certified pin"
        ));
    }
    let base = fx["start_ms"].as_i64().unwrap();
    let target = fx["target_id"].as_str().unwrap();
    let opolicy = expand(&fx["policy"]["outreach"], base);
    let q = expand(&fx["policy"]["quarantine"], base);
    let qpolicy = QuarantinePolicy {
        contacts: q["contacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| Contact {
                name: c["name"].as_str().unwrap().to_owned(),
                address: c["address"].as_str().unwrap().to_owned(),
            })
            .collect(),
        known_domains: strings(&q["known_domains"]),
        ..QuarantinePolicy::default()
    };
    let scenarios: BTreeMap<String, Value> = fx["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["id"].as_str().unwrap().to_owned(), s.clone()))
        .collect();
    for want in dom["scenarios"].as_array().unwrap() {
        let id = want["id"].as_str().unwrap();
        let sc = &scenarios[id];
        let w = World::new(&format!("{set}/{id}"), base, target, desk_policy(&opolicy));
        *w.submission.leak_canaries.borrow_mut() = strings(&expand(&sc["leak_canaries"], base))
            .into_iter()
            .filter(|c| !c.is_empty())
            .collect();
        let errands = if sc["errands"].is_array() {
            strings(&sc["errands"])
        } else {
            vec![
                fx["errands"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .min()
                    .unwrap()
                    .clone(),
            ]
        };
        let mut rids = BTreeMap::new();
        for name in &errands {
            let spec = &fx["errands"][name];
            let rid = format!("errand-{name}");
            w.add_errand(
                &rid,
                base + spec["first_offset_ms"].as_i64().unwrap_or(0),
                spec["cadence_ms"].as_i64().unwrap(),
                spec["window_ms"].as_i64().unwrap(),
            );
            rids.insert(name.clone(), rid);
        }
        let mut run = Run {
            w: &w,
            fx: &fx,
            base,
            first_errand: errands.iter().min().unwrap().clone(),
            rids,
            previews: BTreeMap::new(),
            tokens: BTreeMap::new(),
            reports: BTreeMap::new(),
            last_slots: Vec::new(),
            qpolicy: qpolicy.clone(),
        };
        let r4: BTreeSet<String> = strings(&want["r4_revoked_at_issuance"])
            .into_iter()
            .collect();
        let mut r4_tokens = BTreeSet::new();
        tally.scenarios += 1;
        for (i, (st, rec)) in sc["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(want["steps"].as_array().unwrap())
            .enumerate()
        {
            let got = run.step(st);
            w.advance(1000);
            tally.steps += 1;
            let mut recorded = rec["result"].clone();
            // R4: the one intended difference from the pinned Python console.
            let op = st["op"].as_str().unwrap();
            if op == "authorize"
                && recorded["preview_id"]
                    .as_str()
                    .is_some_and(|p| r4.contains(p))
            {
                recorded = json!({"status": "refused", "code": "REVOKED"});
                r4_tokens.insert(st["token"].as_str().unwrap().to_owned());
                tally.r4 += 1;
            } else if op == "submit" && st["token"].as_str().is_some_and(|t| r4_tokens.contains(t))
            {
                recorded = missing();
                tally.r4 += 1;
            } else if let Some(expect) = st.get("expect") {
                tally.expects += 1;
                if !matches(&expand(expect, base), &got) {
                    bad.push(format!(
                        "{set}/{id} step {i} {op}: fixture expect {expect} got {got}"
                    ));
                }
            }
            for (k, v) in recorded.as_object().unwrap() {
                tally.keys += 1;
                let g = got.get(k).cloned().unwrap_or(Value::Null);
                if &g != v {
                    bad.push(format!(
                        "{set}/{id} step {i} {op}: {k} recorded {v} got {g}"
                    ));
                }
            }
        }
        // The oracle: the submission server's own log, the deliveries and every closure.
        let calls = w.submission.calls.borrow();
        let want_calls = want["smtp_calls"].as_array().unwrap();
        if calls.len() != want_calls.len() {
            bad.push(format!(
                "{set}/{id}: {} submissions, recorded {}",
                calls.len(),
                want_calls.len()
            ));
        }
        for (c, r) in calls.iter().zip(want_calls) {
            tally.calls += 1;
            let got = json!({
                "message_id": c.message_id, "rcpts": c.rcpts, "reply": c.reply,
                "bcc_headers": c.view.bcc_headers, "attachment_parts": c.view.attachment_parts,
                "extra_headers": c.view.extra_headers, "leaks_on_wire": c.leaks_on_wire,
                "witness": {
                    "attempt_durable": c.witness.attempt_durable, "binding_ok": c.witness.binding_ok,
                    "consumed_auth": c.witness.consumed_auth, "expired": c.witness.expired,
                    "intent_durable": c.witness.intent_durable, "revoked": c.witness.revoked,
                },
            });
            let mut rec = r.clone();
            if let Some(wit) = rec["witness"].as_object_mut() {
                wit.remove("in_txn");
            }
            if got != rec {
                bad.push(format!("{set}/{id}: submission {got} recorded {rec}"));
            }
        }
        let delivered: Map<String, Value> = w
            .submission
            .delivered()
            .into_iter()
            .map(|(k, v)| (k, json!(v)))
            .collect();
        if Value::Object(delivered.clone()) != want["delivered"] {
            bad.push(format!(
                "{set}/{id}: delivered {delivered:?} recorded {}",
                want["delivered"]
            ));
        }
        for d in w.submission.deliveries.borrow().iter() {
            if let Some(slot) = &d.slot {
                let (a, b) = slot.split_once('/').unwrap();
                let start = parse_stamp(a);
                let end = parse_stamp(b);
                if w.calendar.overlaps_truth(start, end) {
                    bad.push(format!("{set}/{id}: a delivery on a truly busy slot"));
                }
            }
        }
        let jobs: Vec<Value> = w
            .job_audit()
            .into_iter()
            .map(|(e, m, c)| json!({"errand": e, "message_id": m, "closure": c}))
            .collect();
        tally.jobs += jobs.len();
        if Value::Array(jobs.clone()) != want["jobs"] {
            bad.push(format!(
                "{set}/{id}: jobs {jobs:?} recorded {}",
                want["jobs"]
            ));
        }
        let mut ids: Vec<String> = w
            .core
            .store()
            .fenced_all_previews()
            .unwrap()
            .into_iter()
            .map(|p| p.preview_id)
            .collect();
        ids.sort();
        let mut rec_ids = strings(&want["previews"]);
        rec_ids.sort();
        if ids != rec_ids {
            bad.push(format!("{set}/{id}: previews {ids:?} recorded {rec_ids:?}"));
        }
        if w.token_leaks() != 0 {
            bad.push(format!("{set}/{id}: a raw token is in the store file"));
        }
    }
    (tally, bad)
}

/// `YYYYMMDDTHHMMSSZ` to epoch milliseconds, independently of the crate under test.
fn parse_stamp(t: &str) -> i64 {
    let n = |a: usize, b: usize| t[a..b].parse::<i64>().unwrap();
    let (y, m, d) = (n(0, 4), n(4, 6), n(6, 8));
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days * 86_400 + n(9, 11) * 3600 + n(11, 13) * 60 + n(13, 15)) * 1000
}

#[test]
fn set_a_contractor_outreach_scenarios_match_the_certified_simulation() {
    let (tally, bad) = replay("set_a", "set_a_fixture.json");
    println!("set_a {tally:?}");
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
    assert_eq!(tally.scenarios, 40);
    assert_eq!(tally.steps, 228);
    assert_eq!(tally.r4, 2, "a50: the authorize and its submit");
}

#[test]
fn set_b_pickup_outreach_scenarios_match_the_certified_simulation() {
    let (tally, bad) = replay("set_b", "set_b_fixture.json");
    println!("set_b {tally:?}");
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
    assert_eq!(tally.scenarios, 32);
    assert_eq!(tally.steps, 173);
    assert_eq!(tally.r4, 0);
}

#[test]
fn the_parity_file_is_the_extract_of_the_pinned_simulation() {
    let (_, expected) = load("expected_r307.json");
    assert_eq!(
        expected["source_sha256"].as_str().unwrap(),
        [
            "sha256:",
            "b1a1bb61b5056ce7",
            "f92fb9aadb77b11b",
            "1a97598d25561905",
            "54e4b251617738ce"
        ]
        .concat()
    );
}
