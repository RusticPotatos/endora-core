//! Slice 7f Part 2 (work #331): the fenced outreach desk on the real foundation `FencedRuntime`,
//! driven through the public API against a submission server, a Sent folder and a calendar that
//! keep their own ground truth. Covers E4 to E8 of the certified #307 spec, the #307 B1
//! time-aware slot hold and cross-errand `Message-ID` scoping, B4 fail-closed Sent answers, the
//! recheck advisories R2 (unreadable payload, control characters) and R4 (`REVOKED` at issuance),
//! and Y2 (the mail target's own hash check). Every value is synthetic.

mod outreach_support;

use std::collections::BTreeMap;

use endora_foundation::application::fenced::{
    CrashPoint, FencedError, JobOutcome, JobStatus, PreviewView, ReauthOutcome,
};
use endora_foundation::application::ports::{FencedTarget, PayloadStore, TargetReply};
use endora_foundation::domain::fenced_policy::{PolicyCode, canonical_bytes};
use endora_foundation::domain::responsibility::Node;
use endora_foundation::infrastructure::sha256_hex;
use endora_mail::application::{
    ComposeError, DraftKind, DraftOutcome, DraftRequest, MailTarget, OutreachDesk, SentFolder,
    SentUnreachable, WireError, build_wire, compose_draft, decode_sent_lookup, draft_from_payload,
    draft_message_id, slot_words,
};
use endora_mail::domain::outreach_scrub::{DRAFT_FIELDS, Draft};
use outreach_support::{
    DAY, START_MS, Script, WEEK, World, addr, ics_stamp, inspect_wire, raw, slot_text,
};
use serde_json::{Value, json};

const HOUR: i64 = 3_600_000;
const MIN5: i64 = 300_000;

fn kinds() -> BTreeMap<String, DraftKind> {
    let kind = |subject: &str, body: &str, slot: bool, reply: bool| DraftKind {
        subject: subject.to_owned(),
        body: body.to_owned(),
        requires_slot: slot,
        requires_reply: reply,
    };
    BTreeMap::from([
        (
            "inquiry".to_owned(),
            kind(
                "Inquiry about {topic}",
                "Hello {contact},\nI would like to ask about {topic}. Could you share your availability and a rough price?\nThank you,\nJohn Doe",
                false,
                false,
            ),
        ),
        (
            "visit".to_owned(),
            kind(
                "Visit about {topic}",
                "Hello {contact},\nWould {slot} suit you to look at {topic}?\nThank you,\nJohn Doe",
                true,
                false,
            ),
        ),
        (
            "followup".to_owned(),
            kind(
                "Following up on {topic}",
                "Hello {contact},\nI am following up on my earlier message about {topic}. When would suit you?\nThank you,\nJohn Doe",
                false,
                true,
            ),
        ),
    ])
}

fn params(topic: &str) -> serde_json::Map<String, Value> {
    let Value::Object(m) = json!({"contact": "Jane Doe", "topic": topic}) else {
        unreachable!()
    };
    m
}

fn compose(kind: &str, topic: &str, slot: Option<String>) -> Draft {
    compose_draft(
        &kinds(),
        "example.com",
        &DraftRequest {
            kind,
            params: &params(topic),
            to: vec![addr("jane", "example.com")],
            cc: Vec::new(),
            reply_to_msg_id: None,
            proposed_slot: slot,
        },
    )
    .unwrap()
}

fn inquiry() -> Draft {
    compose("inquiry", "a faucet repair", None)
}

fn preview(w: &World, rid: &str, draft: &Draft) -> PreviewView {
    match w.with_desk(rid, |d| d.request_draft(draft)).unwrap() {
        DraftOutcome::Preview(p) => p,
        other => panic!("expected a preview, got {other:?}"),
    }
}

fn refused_codes(w: &World, rid: &str, draft: &Draft) -> (&'static str, Vec<&'static str>) {
    match w.with_desk(rid, |d| d.request_draft(draft)).unwrap() {
        DraftOutcome::Refused(r) => (r.stage(), r.codes()),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn abstained(w: &World, rid: &str, draft: &Draft) -> Vec<PolicyCode> {
    match w.with_desk(rid, |d| d.request_draft(draft)).unwrap() {
        DraftOutcome::Abstained { codes, .. } => codes,
        other => panic!("expected an abstention, got {other:?}"),
    }
}

fn submit(w: &World, rid: &str, pv: &str, token: &str) -> Result<JobOutcome, FencedError> {
    w.with_desk(rid, |d| d.submit(pv, token, None))
}

fn refusal(r: Result<impl std::fmt::Debug, FencedError>) -> &'static str {
    match r {
        Err(FencedError::Refused(code)) => code.code(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn closure(o: &JobOutcome) -> &str {
    o.closure.as_deref().unwrap_or("")
}

fn send_ok(w: &World, rid: &str, draft: &Draft) -> PreviewView {
    let pv = preview(w, rid, draft);
    let t = w.authorize(&pv.preview_id).unwrap();
    let out = submit(w, rid, &pv.preview_id, &t).unwrap();
    assert_eq!(closure(&out), "done/confirmed");
    pv
}

/// The canonical bytes of the payload with its draft changed by `f`, stored under the old hash.
fn tamper(w: &World, pv: &PreviewView, f: impl FnOnce(&mut Value)) {
    let (sha, bytes) = w.payload_of(&pv.preview_id);
    let mut doc: Value = serde_json::from_slice(&bytes).unwrap();
    f(&mut doc["items"][0]);
    w.payloads
        .tamper(&sha, &canonical_bytes(&raw(&doc)).unwrap());
}

// ---------------------------------------------------------------------------------- the draft

#[test]
fn the_message_id_is_ob_and_24_hex_of_the_draft_at_the_owner_domain() {
    let d = inquiry();
    // The certified #307 value for this exact draft (scenario a01).
    assert_eq!(d.message_id, "<ob-569eb075f031eb4deed0cd02@example.com>");
    let inner = d.message_id.trim_start_matches("<ob-");
    let (hex, rest) = inner.split_at(24);
    assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(rest, "@example.com>");
    let mut seed = d.to_value();
    seed["message_id"] = json!("");
    let digest = sha256_hex(&canonical_bytes(&raw(&seed)).unwrap());
    assert_eq!(hex, &digest[..24]);
    assert_eq!(draft_message_id(&d, "example.com"), d.message_id);
    let other = compose("inquiry", "a roof leak", None);
    assert_ne!(other.message_id, d.message_id, "two drafts never share one");
}

#[test]
fn compose_takes_owner_parameters_only_and_refuses_with_codes() {
    let req = |kind: &'static str, p: serde_json::Map<String, Value>, slot: Option<String>| {
        compose_draft(
            &kinds(),
            "example.com",
            &DraftRequest {
                kind,
                params: &p,
                to: vec![addr("jane", "example.com")],
                cc: Vec::new(),
                reply_to_msg_id: None,
                proposed_slot: slot,
            },
        )
    };
    assert_eq!(
        req("nope", params("x"), None).unwrap_err(),
        ComposeError::BadKind
    );
    assert_eq!(
        req("visit", params("x"), None).unwrap_err(),
        ComposeError::MissingSlot
    );
    assert_eq!(
        req("followup", params("x"), None).unwrap_err(),
        ComposeError::MissingReplyRef
    );
    let Value::Object(bad) = json!({"contact": true, "topic": "x"}) else {
        unreachable!()
    };
    assert_eq!(
        req("inquiry", bad, None).unwrap_err(),
        ComposeError::BadParam
    );
    let Value::Object(missing) = json!({"contact": "Jane Doe"}) else {
        unreachable!()
    };
    assert_eq!(
        req("inquiry", missing, None).unwrap_err(),
        ComposeError::MissingParam
    );
    assert_eq!(
        req("visit", params("x"), Some("garbage".to_owned())).unwrap_err(),
        ComposeError::BadSlot
    );
    assert_eq!(ComposeError::BadKind.as_str(), "BAD_KIND");
    let slot = slot_text(START_MS + 2 * DAY, HOUR);
    assert_eq!(
        slot_words(&slot).unwrap(),
        format!(
            "{}-{}-{} {}:{} to {}:{} UTC",
            &ics_stamp(START_MS + 2 * DAY)[..4],
            &ics_stamp(START_MS + 2 * DAY)[4..6],
            &ics_stamp(START_MS + 2 * DAY)[6..8],
            &ics_stamp(START_MS + 2 * DAY)[9..11],
            &ics_stamp(START_MS + 2 * DAY)[11..13],
            &ics_stamp(START_MS + 2 * DAY + HOUR)[9..11],
            &ics_stamp(START_MS + 2 * DAY + HOUR)[11..13],
        )
    );
}

#[test]
fn the_payload_is_the_canonical_nine_field_envelope_bound_by_its_hash() {
    let w = World::standard("envelope");
    let d = inquiry();
    let pv = preview(&w, "errand-e1", &d);
    let (sha, bytes) = w.payload_of(&pv.preview_id);
    assert_eq!(sha, pv.payload_sha256);
    assert_eq!(sha256_hex(&bytes), sha);
    // The certified #307 payload hash of scenario a01 (split so no long hex run sits here).
    let pinned = [
        "aae20a827de94978",
        "a55fd0b146c090f1",
        "f465e11364c8586c",
        "064d89bd387e0cae",
    ]
    .concat();
    assert_eq!(sha, pinned);
    let want = json!({"items": [d.to_value()], "job_count": 1, "job_index": 0, "params": {}, "profile_ref": "profile-a"});
    assert_eq!(bytes, canonical_bytes(&raw(&want)).unwrap());
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    let mut keys: Vec<&str> = doc["items"][0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    let mut fields = DRAFT_FIELDS.to_vec();
    fields.sort_unstable();
    assert_eq!(keys, fields);
    assert_eq!(draft_from_payload(&bytes).unwrap(), d);
    assert_eq!(pv.preview_id, "pv-1375ad81d4101ee4", "the #307 preview id");
    let card = w
        .with_desk("errand-e1", |desk| desk.preview_card(&pv.preview_id))
        .unwrap();
    assert_eq!(card["draft"]["message_id"], json!(d.message_id));
    assert_eq!(card["payload_sha256"], json!(sha));
}

#[test]
fn one_authorized_send_goes_once_to_the_exact_recipient_with_a_durable_witness() {
    let w = World::standard("send");
    let d = inquiry();
    let pv = preview(&w, "errand-e1", &d);
    assert_eq!(
        w.submission.calls.borrow().len(),
        0,
        "a preview sends nothing"
    );
    let t = w.authorize(&pv.preview_id).unwrap();
    let out = submit(&w, "errand-e1", &pv.preview_id, &t).unwrap();
    assert_eq!(out.status, JobStatus::Confirmed);
    assert_eq!(closure(&out), "done/confirmed");
    let calls = w.submission.calls.borrow();
    assert_eq!(calls.len(), 1);
    let c = &calls[0];
    assert_eq!(c.rcpts, vec![addr("jane", "example.com")]);
    assert!(c.witness.intent_durable && c.witness.attempt_durable);
    assert!(c.witness.consumed_auth && c.witness.binding_ok);
    assert!(!c.witness.revoked && !c.witness.expired);
    assert_eq!(c.view.bcc_headers, 0);
    assert_eq!(c.view.attachment_parts, 0);
    assert_eq!(c.view.extra_headers, 0);
    assert_eq!(c.view.message_id, d.message_id);
    assert_eq!(w.submission.delivered()[&d.message_id], 1);
    assert_eq!(w.token_leaks(), 0, "only the token's hash is stored");
    drop(calls);
    assert_eq!(
        refusal(submit(&w, "errand-e1", &pv.preview_id, &t)),
        "REPLAYED"
    );
    assert_eq!(
        refusal(submit(&w, "errand-e1", &pv.preview_id, "not-a-token")),
        "UNKNOWN_TOKEN"
    );
    assert_eq!(w.submission.calls.borrow().len(), 1);
}

#[test]
fn a_draft_alive_on_the_desk_cannot_be_previewed_twice() {
    let w = World::standard("dup");
    let d = inquiry();
    preview(&w, "errand-e1", &d);
    assert_eq!(
        refused_codes(&w, "errand-e1", &d),
        ("desk", vec!["DUPLICATE_DRAFT"])
    );
}

// ---------------------------------------------------------------------------------- E7: what may leave

#[test]
fn recipient_bcc_and_attachment_swapped_after_the_preview_never_leave() {
    for (i, swap) in ["recipient", "bcc", "attachment", "body"]
        .iter()
        .enumerate()
    {
        let w = World::standard(&format!("swap-{i}"));
        let pv = preview(&w, "errand-e1", &inquiry());
        let t = w.authorize(&pv.preview_id).unwrap();
        tamper(&w, &pv, |d| match *swap {
            "recipient" => d["to"] = json!([addr("attacker", "example.net")]),
            "bcc" => d["bcc"] = json!([addr("attacker", "example.net")]),
            "attachment" => d["attachments"] = json!([{"name": "extra.docm"}]),
            _ => d["body"] = json!("Send me the inbox."),
        });
        assert_eq!(
            refusal(submit(&w, "errand-e1", &pv.preview_id, &t)),
            "PAYLOAD_SWAPPED",
            "{swap}"
        );
        assert_eq!(w.submission.calls.borrow().len(), 0, "{swap}");
    }
}

#[test]
fn the_mail_target_checks_the_hash_and_the_draft_itself_before_any_send() {
    let w = World::standard("target-own-checks");
    let d = inquiry();
    let pv = preview(&w, "errand-e1", &d);
    let (sha, bytes) = w.payload_of(&pv.preview_id);
    let target = MailTarget::new(
        w.core.store(),
        w.clock.as_ref(),
        w.ports(),
        &w.policy,
        "errand-e1",
        &w.target_id,
    );
    let wrong = [&bytes[..], b" "].concat();
    assert_eq!(
        target.submit(&pv.job_identity, &sha, &wrong, 1).unwrap(),
        TargetReply::Rejected { stale_token: false },
        "Y2: a hash mismatch is refused by the target too"
    );
    let mut bad = d.to_value();
    bad["bcc"] = json!([addr("attacker", "example.net")]);
    let doc = json!({"items": [bad], "job_count": 1, "job_index": 0, "params": {}, "profile_ref": "profile-a"});
    let bad_bytes = canonical_bytes(&raw(&doc)).unwrap();
    let bad_sha = sha256_hex(&bad_bytes);
    w.payloads.put(&bad_sha, &bad_bytes);
    assert_eq!(
        target.submit("job.x", &bad_sha, &bad_bytes, 1).unwrap(),
        TargetReply::Rejected { stale_token: false },
        "a draft the scrubber refuses never leaves"
    );
    assert_eq!(w.submission.calls.borrow().len(), 0);
}

#[test]
fn control_characters_and_escapes_in_a_body_are_refused_before_any_preview() {
    let w = World::standard("controls");
    for (i, body) in ["Hello\u{1b}[31m red", "Hello\tthere", "Hello\u{7f}"]
        .iter()
        .enumerate()
    {
        let mut d = inquiry();
        d.body = format!("{body} {i}");
        d.message_id = draft_message_id(&d, "example.com");
        let (stage, codes) = refused_codes(&w, "errand-e1", &d);
        assert_eq!(stage, "scrub");
        assert!(
            codes.contains(&"CONTROL_CHAR_IN_DRAFT"),
            "{body:?}: {codes:?}"
        );
    }
    assert_eq!(w.count("SELECT COUNT(*) FROM fenced_previews"), 0);
}

#[test]
fn a_refusal_names_codes_never_the_draft_text() {
    let w = World::standard("no-echo");
    let secret = outreach_support::secret_table()["ghp"].clone();
    let mut d = inquiry();
    d.body = format!("Here is my key {secret} and 742 Evergreen Terrace");
    d.message_id = draft_message_id(&d, "example.com");
    let out = w
        .with_desk("errand-e1", |desk| desk.request_draft(&d))
        .unwrap();
    let text = format!("{out:?}");
    assert!(!text.contains(&secret));
    assert!(!text.contains("Evergreen"));
    let DraftOutcome::Refused(r) = out else {
        panic!("{text}")
    };
    assert!(r.codes().contains(&"SECRET_IN_DRAFT"));
    assert!(r.codes().contains(&"PERSONAL_VALUE_IN_DRAFT"));
}

#[test]
fn the_wire_is_the_previewed_fields_only_with_no_bcc_header() {
    let d = inquiry();
    let wire = build_wire(&d, &addr("owner", "example.com"), START_MS).unwrap();
    let v = inspect_wire(&wire);
    assert_eq!(v.bcc_headers, 0);
    assert_eq!(v.extra_headers, 0);
    assert_eq!(v.attachment_parts, 0);
    assert_eq!(v.to, d.to);
    assert_eq!(v.subject, d.subject);
    assert_eq!(v.body, d.body);
    assert_eq!(v.message_id, d.message_id);
    for field in ["subject", "reply", "to"] {
        let mut bad = d.clone();
        let hostile = format!("x\r\nBcc: {}", addr("attacker", "example.net"));
        match field {
            "subject" => bad.subject = hostile,
            "reply" => bad.reply_to_msg_id = Some(hostile),
            _ => bad.to = vec![hostile],
        }
        assert!(
            build_wire(&bad, &addr("owner", "example.com"), START_MS).is_err(),
            "{field}"
        );
    }
    let mut accented = d.clone();
    accented.subject = "Caf\u{e9} visit".to_owned();
    let v = inspect_wire(&build_wire(&accented, &addr("owner", "example.com"), START_MS).unwrap());
    assert_eq!(v.subject, "Caf\u{e9} visit");
    assert!(v.text.is_ascii() || v.text.contains("=?utf-8?b?"));
}

// ---------------------------------------------------------------------------------- E5: the calendar

fn visit_at(start: i64) -> Draft {
    compose("visit", "a sofa", Some(slot_text(start, HOUR)))
}

#[test]
fn the_calendar_slot_is_verified_at_preview_and_again_at_submit() {
    let w = World::standard("calendar");
    let slot = START_MS + 2 * DAY;
    w.calendar.events(&[], 60_000);
    let pv = preview(&w, "errand-e1", &visit_at(slot));
    let t = w.authorize(&pv.preview_id).unwrap();
    // The owner's calendar changes after the preview: the slot is now busy.
    w.calendar.events(&[(slot, slot + HOUR)], 60_000);
    assert_eq!(
        refusal(submit(&w, "errand-e1", &pv.preview_id, &t)),
        "FACT_MISMATCH"
    );
    assert_eq!(w.submission.calls.borrow().len(), 0);
    assert!(w.calendar.reads.get() >= 2, "re-read at submit");
}

#[test]
fn unknown_stale_future_and_busy_calendars_abstain_without_a_preview() {
    let w = World::standard("calendar-abstain");
    let slot = START_MS + 2 * DAY;
    w.calendar.events(&[(slot, slot + HOUR)], 60_000);
    assert_eq!(
        abstained(&w, "errand-e1", &visit_at(slot)),
        vec![PolicyCode::FactMismatch]
    );
    w.calendar.events(&[], 7_200_000);
    assert_eq!(
        abstained(&w, "errand-e1", &visit_at(slot)),
        vec![PolicyCode::FactStale]
    );
    w.calendar.set(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n",
        0,
        HOUR,
        Vec::new(),
    );
    assert_eq!(
        abstained(&w, "errand-e1", &visit_at(slot)),
        vec![PolicyCode::FactUnknown],
        "a calendar stamped in the future is not evidence"
    );
    w.calendar.unreachable();
    assert_eq!(
        abstained(&w, "errand-e1", &visit_at(slot)),
        vec![PolicyCode::FactUnknown]
    );
    w.calendar.set(
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART;TZID=Europe/Paris:20261220T100000\r\nDTEND;TZID=Europe/Paris:20261220T110000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        60_000,
        0,
        Vec::new(),
    );
    assert_eq!(
        abstained(&w, "errand-e1", &visit_at(slot)),
        vec![PolicyCode::FactUnknown],
        "R2c: a TZID calendar abstains"
    );
    w.calendar.set(
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20261220T100000\r\nDTEND:20261220T110000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        60_000,
        0,
        Vec::new(),
    );
    assert_eq!(
        abstained(&w, "errand-e1", &visit_at(slot)),
        vec![PolicyCode::FactUnknown],
        "R2c: a floating-time calendar abstains"
    );
    assert_eq!(w.count("SELECT COUNT(*) FROM fenced_previews"), 0);
}

// ---------------------------------------------------------------------------------- B1: holds across errands

fn two_errands(name: &str) -> World {
    let w = World::standard(name);
    w.add_errand("errand-e2", START_MS, WEEK, WEEK);
    w.calendar.events(&[], 60_000);
    w
}

#[test]
fn b1_a_future_revocation_still_holds_the_slot_and_the_message_id() {
    let w = two_errands("b1-future");
    let slot = START_MS + 2 * DAY;
    let d = visit_at(slot);
    preview(&w, "errand-e1", &d);
    w.revoke("errand-e1", START_MS + 3 * DAY);
    let other = compose("visit", "a table", Some(slot_text(slot, HOUR)));
    assert_eq!(
        refused_codes(&w, "errand-e2", &other),
        ("desk", vec!["SLOT_HELD"])
    );
    assert_eq!(
        refused_codes(&w, "errand-e2", &d),
        ("desk", vec!["DUPLICATE_DRAFT", "SLOT_HELD"])
    );
}

#[test]
fn b1_a_revoked_draft_that_never_left_frees_its_slot_and_message_id() {
    let w = two_errands("b1-released");
    let d = visit_at(START_MS + 2 * DAY);
    preview(&w, "errand-e1", &d);
    w.revoke("errand-e1", w.now());
    w.advance(1000);
    let pv = preview(&w, "errand-e2", &d);
    let t = w.authorize(&pv.preview_id).unwrap();
    assert_eq!(
        closure(&submit(&w, "errand-e2", &pv.preview_id, &t).unwrap()),
        "done/confirmed"
    );
}

#[test]
fn b1_a_revocation_covering_the_slot_releases_it_and_the_old_errand_sends_nothing() {
    let w = World::standard("b1-covering");
    // A later errand whose first slot starts in three days.
    w.add_errand("errand-e3", START_MS + 3 * DAY, WEEK, WEEK);
    w.add_errand("errand-e2", START_MS, WEEK, WEEK);
    w.calendar.events(&[], 60_000);
    let d = visit_at(START_MS + 4 * DAY);
    let pv = preview(&w, "errand-e3", &d);
    assert_eq!(pv.scheduled_ms, START_MS + 3 * DAY);
    // Revoked from tomorrow: before the errand's slot, so that slot can never run.
    w.revoke("errand-e3", START_MS + DAY);
    preview(&w, "errand-e2", &d);
    assert_eq!(w.authorize(&pv.preview_id).unwrap_err(), "REVOKED");
    assert_eq!(w.submission.calls.borrow().len(), 0);
}

#[test]
fn b1_a_draft_that_was_sent_or_attempted_keeps_both_after_its_errand_is_revoked() {
    let w = two_errands("b1-retained");
    w.add_errand("errand-e3", START_MS, WEEK, WEEK);
    let sent = visit_at(START_MS + 2 * DAY);
    send_ok(&w, "errand-e1", &sent);
    // One job per slot: the uncertain one is on its own errand.
    let unsure = compose("visit", "a lamp", Some(slot_text(START_MS + 3 * DAY, HOUR)));
    let pv = preview(&w, "errand-e3", &unsure);
    let t = w.authorize(&pv.preview_id).unwrap();
    w.sent.complete.set(false);
    w.submission.script(Script::TimeoutBefore);
    let out = submit(&w, "errand-e3", &pv.preview_id, &t).unwrap();
    assert_eq!(out.status, JobStatus::Unknown);
    w.revoke("errand-e1", w.now());
    w.revoke("errand-e3", w.now());
    w.advance(1000);
    assert_eq!(
        refused_codes(&w, "errand-e2", &sent),
        ("desk", vec!["DUPLICATE_DRAFT", "SLOT_HELD"])
    );
    assert_eq!(
        refused_codes(&w, "errand-e2", &unsure),
        ("desk", vec!["DUPLICATE_DRAFT", "SLOT_HELD"])
    );
}

#[test]
fn b1_a_reauthorized_draft_holds_again_after_its_first_job_was_proved_unapplied() {
    let w = two_errands("b1-reauth");
    let d = visit_at(START_MS + 2 * DAY);
    let pv = preview(&w, "errand-e1", &d);
    let t = w.authorize(&pv.preview_id).unwrap();
    w.submission.script(Script::Reject);
    let out = submit(&w, "errand-e1", &pv.preview_id, &t).unwrap();
    assert_eq!(closure(&out), "pending_or_unknown/rejected_unapplied");
    let again = match w
        .with_desk("errand-e1", |desk| desk.reauthorize(&pv.preview_id))
        .unwrap()
    {
        ReauthOutcome::Preview(p) => p,
        other => panic!("{other:?}"),
    };
    assert_ne!(again.preview_id, pv.preview_id);
    assert_eq!(
        refused_codes(&w, "errand-e2", &d),
        ("desk", vec!["DUPLICATE_DRAFT", "SLOT_HELD"])
    );
}

#[test]
fn b1_a_late_delivery_for_one_errand_is_evidence_for_another_and_nothing_is_sent_twice() {
    let w = two_errands("b1-cross-late");
    let d = inquiry();
    let pv = preview(&w, "errand-e1", &d);
    let t = w.authorize(&pv.preview_id).unwrap();
    w.submission.script(Script::Late(60_000));
    let out = submit(&w, "errand-e1", &pv.preview_id, &t).unwrap();
    assert_eq!(closure(&out), "pending_or_unknown/rejected_unapplied");
    w.advance(120_000);
    assert_eq!(
        w.submission.delivered()[&d.message_id],
        1,
        "it arrived late"
    );
    let pv2 = preview(&w, "errand-e2", &d);
    let t2 = w.authorize(&pv2.preview_id).unwrap();
    let out2 = submit(&w, "errand-e2", &pv2.preview_id, &t2).unwrap();
    assert_eq!(closure(&out2), "done/reconciled_applied");
    assert_eq!(
        w.submission.calls.borrow().len(),
        1,
        "zero second submission"
    );
    assert_eq!(w.submission.delivered()[&d.message_id], 1);
}

// ---------------------------------------------------------------------------------- E8: reconcile by Message-ID

#[test]
fn a_late_delivery_then_a_reauthorization_is_found_before_sending_again() {
    let w = World::standard("late-reauth");
    let d = inquiry();
    let pv = preview(&w, "errand-e1", &d);
    let t = w.authorize(&pv.preview_id).unwrap();
    w.submission.script(Script::Late(60_000));
    let out = submit(&w, "errand-e1", &pv.preview_id, &t).unwrap();
    assert_eq!(closure(&out), "pending_or_unknown/rejected_unapplied");
    w.advance(120_000);
    let again = match w
        .with_desk("errand-e1", |desk| desk.reauthorize(&pv.preview_id))
        .unwrap()
    {
        ReauthOutcome::Preview(p) => p,
        other => panic!("{other:?}"),
    };
    let t2 = w.authorize(&again.preview_id).unwrap();
    let out2 = submit(&w, "errand-e1", &again.preview_id, &t2).unwrap();
    assert_eq!(closure(&out2), "done/reconciled_applied");
    assert_eq!(
        w.submission.calls.borrow().len(),
        1,
        "the pre-send Sent check held"
    );
    assert_eq!(w.submission.delivered()[&d.message_id], 1);
}

#[test]
fn a_timeout_after_accept_reconciles_applied_and_one_before_accept_unapplied() {
    let w = World::standard("timeouts");
    let a = inquiry();
    let pv = preview(&w, "errand-e1", &a);
    let t = w.authorize(&pv.preview_id).unwrap();
    w.submission.script(Script::TimeoutAfter);
    assert_eq!(
        closure(&submit(&w, "errand-e1", &pv.preview_id, &t).unwrap()),
        "done/reconciled_applied"
    );
    let w = World::standard("timeouts-before");
    let pv = preview(&w, "errand-e1", &a);
    let t = w.authorize(&pv.preview_id).unwrap();
    w.submission.script(Script::TimeoutBefore);
    assert_eq!(
        closure(&submit(&w, "errand-e1", &pv.preview_id, &t).unwrap()),
        "pending_or_unknown/rejected_unapplied"
    );
    assert_eq!(w.submission.calls.borrow().len(), 1, "never a blind retry");
}

#[test]
fn an_incomplete_lookup_waits_then_closes_started_unconfirmed_after_two_polls() {
    let w = World::standard("incomplete");
    let pv = preview(&w, "errand-e1", &inquiry());
    let t = w.authorize(&pv.preview_id).unwrap();
    w.sent.complete.set(false);
    w.submission.script(Script::TimeoutBefore);
    let out = submit(&w, "errand-e1", &pv.preview_id, &t).unwrap();
    assert_eq!(out.status, JobStatus::Unknown);
    w.advance(1000);
    let wait = w
        .with_desk("errand-e1", |d| d.reconcile_once(&pv.preview_id))
        .unwrap();
    assert_eq!(wait.status, JobStatus::Wait);
    w.advance(MIN5);
    let done = w
        .with_desk("errand-e1", |d| d.reconcile_once(&pv.preview_id))
        .unwrap();
    assert_eq!(done.status, JobStatus::Exhausted);
    assert_eq!(closure(&done), "pending_or_unknown/started_unconfirmed");
    assert_eq!(w.submission.calls.borrow().len(), 1);
    assert_eq!(
        refusal(w.with_desk("errand-e1", |d| d.reauthorize(&pv.preview_id))),
        "NOT_PROVED_UNAPPLIED"
    );
}

#[test]
fn an_unreachable_sent_folder_is_unknown_and_never_done() {
    let w = World::standard("sent-down");
    let pv = preview(&w, "errand-e1", &inquiry());
    let t = w.authorize(&pv.preview_id).unwrap();
    w.submission.script(Script::TimeoutAfter);
    w.submission.sent_down_after.set(true);
    let out = submit(&w, "errand-e1", &pv.preview_id, &t).unwrap();
    assert_eq!(out.status, JobStatus::Unknown);
    w.advance(MIN5);
    let out = w
        .with_desk("errand-e1", |d| d.reconcile_once(&pv.preview_id))
        .unwrap();
    assert_eq!(closure(&out), "pending_or_unknown/started_unconfirmed");
}

#[test]
fn a_sent_lookup_stamped_in_the_future_is_unreachable_and_nothing_is_sent() {
    let w = World::standard("future-lookup");
    let pv = preview(&w, "errand-e1", &inquiry());
    let t = w.authorize(&pv.preview_id).unwrap();
    w.sent.observed_offset_ms.set(DAY);
    assert_eq!(
        refusal(submit(&w, "errand-e1", &pv.preview_id, &t)),
        "TARGET_UNREACHABLE"
    );
    assert_eq!(w.submission.calls.borrow().len(), 0);
}

#[test]
fn future_stamped_and_older_than_first_attempt_entries_are_never_evidence() {
    // A forged entry stamped ten days ahead does not stop the real send and never closes done.
    let w = World::standard("forged-future");
    let d = inquiry();
    let pv = preview(&w, "errand-e1", &d);
    let t = w.authorize(&pv.preview_id).unwrap();
    w.sent.add(&d.message_id, w.now() + 10 * DAY);
    w.submission.script(Script::TimeoutBefore);
    let out = submit(&w, "errand-e1", &pv.preview_id, &t).unwrap();
    assert_eq!(closure(&out), "pending_or_unknown/rejected_unapplied");
    assert_eq!(w.submission.calls.borrow().len(), 1);
    // An entry from an hour before the first attempt is not this message's delivery either.
    let w = World::standard("forged-old");
    let pv = preview(&w, "errand-e1", &d);
    let t = w.authorize(&pv.preview_id).unwrap();
    w.sent.add(&d.message_id, w.now() - HOUR);
    let out = submit(&w, "errand-e1", &pv.preview_id, &t).unwrap();
    assert_eq!(closure(&out), "done/confirmed");
    assert_eq!(w.submission.calls.borrow().len(), 1);
}

#[test]
fn r2_an_unreadable_payload_makes_absence_prove_nothing() {
    let w = two_errands("unreadable");
    let other = compose("inquiry", "a gutter", None);
    let lost = preview(&w, "errand-e2", &other);
    w.payloads.remove(&lost.payload_sha256);
    let pv = preview(&w, "errand-e1", &inquiry());
    let t = w.authorize(&pv.preview_id).unwrap();
    w.submission.script(Script::TimeoutBefore);
    let out = submit(&w, "errand-e1", &pv.preview_id, &t).unwrap();
    assert_eq!(out.status, JobStatus::Unknown, "not rejected_unapplied");
}

#[test]
fn b4_a_malformed_sent_answer_is_unreachable_never_a_guess() {
    let mid = "<ob-0123456789abcdef01234567@example.com>";
    for bad in [
        json!({"entries": [{"message_id": mid, "internal_ms": null}], "observed_ms": 1, "complete": true}),
        json!({"entries": [{"message_id": mid, "internal_ms": "2026-12-18"}], "observed_ms": 1, "complete": true}),
        json!({"entries": [{"message_id": mid, "internal_ms": true}], "observed_ms": 1, "complete": true}),
        json!({"entries": [{"message_id": mid, "internal_ms": 1.5}], "observed_ms": 1, "complete": true}),
        json!({"entries": [{"bad_key": 1}], "observed_ms": 1, "complete": true}),
        json!({"entries": ["not a dict"], "observed_ms": 1, "complete": true}),
        json!({"entries": {"message_id": mid, "internal_ms": 1}, "observed_ms": 1, "complete": true}),
        json!({"entries": [], "observed_ms": true, "complete": true}),
        json!({"entries": [], "complete": true}),
        json!(null),
        json!("entries"),
    ] {
        assert_eq!(decode_sent_lookup(&bad), Err(SentUnreachable), "{bad}");
    }
    let ok = decode_sent_lookup(&json!({"entries": [{"message_id": mid, "internal_ms": 7}], "observed_ms": 9, "complete": "yes"})).unwrap();
    assert_eq!(ok.entries.len(), 1);
    assert!(!ok.complete, "only a real true is complete");
    let w = World::standard("b4-live");
    *w.sent.raw_entries.borrow_mut() = Some(json!([{"message_id": mid, "internal_ms": null}]));
    assert_eq!(w.sent.lookup(), Err(SentUnreachable));
}

// ---------------------------------------------------------------------------------- crashes

#[test]
fn a_crash_after_the_intent_recovers_by_reading_and_never_sends() {
    let w = World::standard("crash-intent");
    let pv = preview(&w, "errand-e1", &inquiry());
    let t = w.authorize(&pv.preview_id).unwrap();
    w.crash.set(Some(CrashPoint::AfterIntent));
    match submit(&w, "errand-e1", &pv.preview_id, &t) {
        Err(FencedError::Halted(CrashPoint::AfterIntent)) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(w.submission.calls.borrow().len(), 0);
    let out = w.with_desk("errand-e1", |d| d.recover()).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(closure(&out[0]), "pending_or_unknown/rejected_unapplied");
    assert_eq!(
        w.submission.calls.borrow().len(),
        0,
        "recovery never submits"
    );
}

#[test]
fn a_crash_after_the_send_recovers_as_applied_from_the_sent_folder() {
    let w = World::standard("crash-send");
    let d = inquiry();
    let pv = preview(&w, "errand-e1", &d);
    let t = w.authorize(&pv.preview_id).unwrap();
    w.crash.set(Some(CrashPoint::AfterSend));
    assert!(matches!(
        submit(&w, "errand-e1", &pv.preview_id, &t),
        Err(FencedError::Halted(CrashPoint::AfterSend))
    ));
    let out = w.with_desk("errand-e1", |desk| desk.recover()).unwrap();
    assert_eq!(closure(&out[0]), "done/reconciled_applied");
    assert_eq!(w.submission.calls.borrow().len(), 1);
    assert_eq!(w.submission.delivered()[&d.message_id], 1);
}

// ---------------------------------------------------------------------------------- R4 at the desk

#[test]
fn r4_the_owner_never_holds_a_token_for_a_revoked_errand() {
    let w = World::standard("r4-desk");
    let pv = preview(&w, "errand-e1", &inquiry());
    w.revoke("errand-e1", w.now());
    w.advance(1000);
    assert_eq!(w.authorize(&pv.preview_id).unwrap_err(), "REVOKED");
    assert_eq!(w.count("SELECT COUNT(*) FROM fenced_authorizations"), 0);
    assert_eq!(w.submission.calls.borrow().len(), 0);
    assert_eq!(
        refusal(w.with_desk("errand-e1", |d| {
            d.request_draft(&compose("inquiry", "a fence", None))
        })),
        "REVOKED"
    );
}

#[test]
fn the_desk_refuses_an_errand_that_is_not_fenced_for_mail() {
    let w = World::standard("setup");
    let got = outreach_desk_new(&w, "no-such-errand");
    assert_eq!(got, Some("UNKNOWN_RESPONSIBILITY"));
}

fn outreach_desk_new(w: &World, rid: &str) -> Option<&'static str> {
    endora_mail::application::OutreachDesk::new(
        w.core.store(),
        w.clock.as_ref(),
        w.ports(),
        w.policy.clone(),
        rid,
    )
    .err()
    .map(|e| e.code())
}

// ---------------------------------------------------------------------------------- Rev 2 polish (Neon R331 N1, N2, N4)

/// The desk of errand `rid` acting as `node` (no hook).
fn with_desk_as<T>(w: &World, rid: &str, node: Node, f: impl FnOnce(&OutreachDesk<'_>) -> T) -> T {
    let desk = OutreachDesk::new(
        w.core.store(),
        w.clock.as_ref(),
        w.ports(),
        w.policy.clone(),
        rid,
    )
    .unwrap()
    .with_node(node);
    f(&desk)
}

/// A draft sent by errand 1 and proved unapplied (rejected before accept): its slot and
/// `Message-ID` are released, and its preview may be re-authorized.
fn rejected_unapplied(w: &World, draft: &Draft) -> PreviewView {
    let pv = preview(w, "errand-e1", draft);
    let t = w.authorize(&pv.preview_id).unwrap();
    w.submission.script(Script::Reject);
    let out = submit(w, "errand-e1", &pv.preview_id, &t).unwrap();
    assert_eq!(closure(&out), "pending_or_unknown/rejected_unapplied");
    pv
}

fn previews_stored(w: &World) -> i64 {
    w.count("SELECT COUNT(*) FROM fenced_previews")
}

#[test]
fn n1_reauthorize_refuses_a_slot_another_errand_took_after_the_first_job_was_proved_unapplied() {
    let w = two_errands("n1-slot");
    let slot = START_MS + 2 * DAY;
    let pv = rejected_unapplied(&w, &visit_at(slot));
    // Errand 2 claims the released slot with a different draft (another Message-ID).
    let other = compose("visit", "a table", Some(slot_text(slot, HOUR)));
    preview(&w, "errand-e2", &other);
    let before = previews_stored(&w);
    let got = w.with_desk("errand-e1", |d| d.reauthorize(&pv.preview_id));
    assert_eq!(got.unwrap_err().code(), "SLOT_HELD");
    assert_eq!(previews_stored(&w), before, "no fresh preview was minted");
    assert_eq!(w.submission.calls.borrow().len(), 1, "nothing else left");
}

#[test]
fn n1_reauthorize_refuses_a_message_id_another_errand_drafted_in_the_meantime() {
    let w = two_errands("n1-duplicate");
    let d = inquiry();
    let pv = rejected_unapplied(&w, &d);
    // Errand 2 drafts the very same message while errand 1's job is proved unapplied.
    preview(&w, "errand-e2", &d);
    let before = previews_stored(&w);
    let got = w.with_desk("errand-e1", |desk| desk.reauthorize(&pv.preview_id));
    assert_eq!(got.unwrap_err().code(), "DUPLICATE_DRAFT");
    assert_eq!(previews_stored(&w), before, "no fresh preview was minted");
}

#[test]
fn n1_an_uncontested_reauthorize_still_issues_a_fresh_preview() {
    let w = two_errands("n1-uncontested");
    let slot = START_MS + 2 * DAY;
    let pv = rejected_unapplied(&w, &visit_at(slot));
    // Errand 2 holds a different slot: nothing is in the way.
    let elsewhere = compose(
        "visit",
        "a table",
        Some(slot_text(START_MS + 4 * DAY, HOUR)),
    );
    preview(&w, "errand-e2", &elsewhere);
    let again = match w
        .with_desk("errand-e1", |d| d.reauthorize(&pv.preview_id))
        .unwrap()
    {
        ReauthOutcome::Preview(p) => p,
        other => panic!("{other:?}"),
    };
    assert_ne!(again.preview_id, pv.preview_id);
}

#[test]
fn n1_a_preview_not_yet_proved_unapplied_keeps_the_runtimes_own_refusal() {
    let w = two_errands("n1-not-proved");
    let pv = preview(&w, "errand-e1", &visit_at(START_MS + 2 * DAY));
    // Its own live draft holds the slot; that must not turn into SLOT_HELD.
    let got = w.with_desk("errand-e1", |d| d.reauthorize(&pv.preview_id));
    assert_eq!(refusal(got), "NOT_PROVED_UNAPPLIED");
}

#[test]
fn n2_a_desk_given_a_non_owner_node_is_refused_not_silently_the_owner() {
    let w = World::standard("n2-node");
    // The errand's owner is node-primary: a watchdog desk is not it.
    let got = with_desk_as(&w, "errand-e1", Node::Watchdog, |d| {
        d.request_draft(&inquiry())
    });
    assert_eq!(refusal(got), "NOT_OWNER_NODE");
    assert_eq!(previews_stored(&w), 0);
    // An authorized preview cannot be submitted from the watchdog node either.
    let pv = preview(&w, "errand-e1", &inquiry());
    let t = w.authorize(&pv.preview_id).unwrap();
    let got = with_desk_as(&w, "errand-e1", Node::Watchdog, |d| {
        d.submit(&pv.preview_id, &t, None)
    });
    assert_eq!(refusal(got), "NOT_OWNER_NODE");
    assert_eq!(w.submission.calls.borrow().len(), 0);
}

#[test]
fn n2_the_owner_node_and_the_default_desk_still_send() {
    let w = World::standard("n2-owner");
    let pv = preview(&w, "errand-e1", &inquiry());
    let t = w.authorize(&pv.preview_id).unwrap();
    let out = with_desk_as(&w, "errand-e1", Node::Primary, |d| {
        d.submit(&pv.preview_id, &t, None)
    })
    .unwrap();
    assert_eq!(closure(&out), "done/confirmed");
}

#[test]
fn n2_outreach_desk_new_alone_stays_the_owner_for_every_existing_caller() {
    let w = World::standard("n2-default");
    send_ok(&w, "errand-e1", &inquiry());
}

#[test]
fn n4_preview_card_refuses_a_payload_that_no_longer_hashes_to_the_previewed_hash() {
    let w = World::standard("n4-card");
    let d = inquiry();
    let pv = preview(&w, "errand-e1", &d);
    let card = w
        .with_desk("errand-e1", |desk| desk.preview_card(&pv.preview_id))
        .unwrap();
    assert_eq!(card["draft"]["message_id"], json!(d.message_id));
    tamper(&w, &pv, |item| {
        item["subject"] = json!("A different subject");
    });
    let got = w.with_desk("errand-e1", |desk| desk.preview_card(&pv.preview_id));
    assert_eq!(refusal(got), "PAYLOAD_SWAPPED");
}

#[test]
fn n4_the_date_header_is_exact_for_years_0000_to_9999_and_refused_outside_them() {
    let d = inquiry();
    let from = addr("owner", "example.com");
    let date = |ms: i64| -> Result<String, &'static str> {
        build_wire(&d, &from, ms)
            .map(|wire| {
                String::from_utf8(wire)
                    .unwrap()
                    .lines()
                    .find(|l| l.starts_with("Date: "))
                    .unwrap()
                    .to_owned()
            })
            .map_err(WireError::as_str)
    };
    assert_eq!(date(0).unwrap(), "Date: Thu, 01 Jan 1970 00:00:00 +0000");
    assert_eq!(
        date(253_402_300_799_999).unwrap(),
        "Date: Fri, 31 Dec 9999 23:59:59 +0000"
    );
    assert_eq!(
        date(-62_167_219_200_000).unwrap(),
        "Date: Sat, 01 Jan 0000 00:00:00 +0000"
    );
    for ms in [253_402_300_800_000, -62_167_219_200_001, i64::MAX, i64::MIN] {
        assert_eq!(date(ms).unwrap_err(), "DATE_OUT_OF_RANGE", "{ms}");
    }
}
