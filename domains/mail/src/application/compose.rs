//! Drafts, their `Message-ID`s and the one wire form (Slice 7f Part 2, work #331).
//!
//! A draft is the canonical nine-field envelope of Part 1. Its `Message-ID` is derived from the
//! draft itself (`<ob-` + 24 hex of SHA-256 over the draft with an empty `message_id` +
//! `@domain>`), so the payload hash the owner authorizes binds it too. The wire carries only
//! the previewed fields under a fixed header set, and never a `Bcc` header.

use std::collections::BTreeMap;

use endora_foundation::domain::fenced_policy::canonical_bytes;
use endora_foundation::domain::responsibility::Raw;
use endora_foundation::infrastructure::sha256_hex;
use serde_json::{Map, Value};

use crate::domain::availability::{format_ics_time, parse_slot};
use crate::domain::outreach_scrub::Draft;

/// One kind of draft the owner set up: templates with `{name}` holes, and what it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftKind {
    /// The subject template.
    pub subject: String,
    /// The body template.
    pub body: String,
    /// Whether the draft proposes a slot (filled into `{slot}`).
    pub requires_slot: bool,
    /// Whether the draft answers a message.
    pub requires_reply: bool,
}

/// Why no draft was composed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeError {
    /// No such kind.
    BadKind,
    /// The kind needs a slot and none was given.
    MissingSlot,
    /// The kind answers a message and no reference was given.
    MissingReplyRef,
    /// A parameter is not text or an integer.
    BadParam,
    /// A template hole is unclosed, empty or not a plain name.
    BadTemplate,
    /// A template names a parameter that was not given.
    MissingParam,
    /// The slot is not `START/END` in iCalendar UTC form.
    BadSlot,
}

impl ComposeError {
    /// The error's code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadKind => "BAD_KIND",
            Self::MissingSlot => "MISSING_SLOT",
            Self::MissingReplyRef => "MISSING_REPLY_REF",
            Self::BadParam => "BAD_PARAM",
            Self::BadTemplate => "BAD_TEMPLATE",
            Self::MissingParam => "MISSING_PARAM",
            Self::BadSlot => "BAD_SLOT",
        }
    }
}

/// What the owner asked to draft: a kind, its parameters and the envelope. Never text from an
/// inbound message: a reply names its message by reference only.
pub struct DraftRequest<'a> {
    /// The kind's name.
    pub kind: &'a str,
    /// The owner's parameters: text or integers.
    pub params: &'a Map<String, Value>,
    /// To.
    pub to: Vec<String>,
    /// Cc.
    pub cc: Vec<String>,
    /// The `Message-ID` it answers, if any.
    pub reply_to_msg_id: Option<String>,
    /// The verified slot it proposes, if any, as `START/END`.
    pub proposed_slot: Option<String>,
}

/// Why no wire form was built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// A header value holds a carriage return, a line feed or a NUL.
    HeaderInjection,
    /// The clock reads a year outside `0000` to `9999`, which a four-digit date cannot hold.
    DateOutOfRange,
}

impl WireError {
    /// The error's code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HeaderInjection => "HEADER_INJECTION",
            Self::DateOutOfRange => "DATE_OUT_OF_RANGE",
        }
    }
}

/// A draft from the owner's data-driven templates: the owner's words and the verified slot
/// only. `Bcc` and attachments are always empty; the `Message-ID` is derived last.
///
/// # Errors
/// [`ComposeError`].
pub fn compose_draft(
    kinds: &BTreeMap<String, DraftKind>,
    domain: &str,
    req: &DraftRequest<'_>,
) -> Result<Draft, ComposeError> {
    let spec = kinds.get(req.kind).ok_or(ComposeError::BadKind)?;
    let slot = req.proposed_slot.as_deref().filter(|s| !s.is_empty());
    if spec.requires_slot && slot.is_none() {
        return Err(ComposeError::MissingSlot);
    }
    let reply = req.reply_to_msg_id.as_deref().filter(|s| !s.is_empty());
    if spec.requires_reply && reply.is_none() {
        return Err(ComposeError::MissingReplyRef);
    }
    let mut values = BTreeMap::new();
    for (key, value) in req.params {
        let text = match value {
            Value::String(s) => s.clone(),
            Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
            _ => return Err(ComposeError::BadParam),
        };
        values.insert(key.clone(), text);
    }
    if let Some(slot) = slot {
        values.insert("slot".to_owned(), slot_words(slot)?);
    }
    let mut draft = Draft {
        to: req.to.clone(),
        cc: req.cc.clone(),
        bcc: Vec::new(),
        subject: fill(&spec.subject, &values)?,
        body: fill(&spec.body, &values)?,
        attachments: Vec::new(),
        reply_to_msg_id: req.reply_to_msg_id.clone(),
        proposed_slot: req.proposed_slot.clone(),
        message_id: String::new(),
    };
    draft.message_id = draft_message_id(&draft, domain);
    Ok(draft)
}

/// `{name}` holes filled from `values`; a name is ASCII letters, digits and `_`.
fn fill(template: &str, values: &BTreeMap<String, String>) -> Result<String, ComposeError> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let close = after.find('}').ok_or(ComposeError::BadTemplate)?;
        let key = &after[..close];
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(ComposeError::BadTemplate);
        }
        out.push_str(values.get(key).ok_or(ComposeError::MissingParam)?);
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// The draft's own `Message-ID`: `<ob-` + the first 24 hex of SHA-256 over the canonical draft
/// with an empty `message_id`, then `@domain>`. Any change to any other field changes it.
#[must_use]
pub fn draft_message_id(draft: &Draft, domain: &str) -> String {
    let mut blank = draft.clone();
    blank.message_id = String::new();
    let bytes = canonical_bytes(&raw_of(&blank.to_value())).unwrap_or_default();
    let digest = sha256_hex(&bytes);
    format!("<ob-{}@{domain}>", &digest[..24])
}

/// The runtime artifact of one draft: `{"items": [draft], "params": {}}`.
#[must_use]
pub fn draft_artifact(draft: &Draft) -> Raw {
    raw_of(&draft.artifact())
}

/// The draft inside a stored payload, typed; `None` when the payload is not ASCII JSON whose
/// first item is a well-formed nine-field draft.
#[must_use]
pub fn draft_from_payload(bytes: &[u8]) -> Option<Draft> {
    draft_from_value(&payload_draft(bytes)?)
}

/// The first item of a stored payload, untyped: ASCII JSON only, as the canonical form is.
pub(crate) fn payload_draft(bytes: &[u8]) -> Option<Value> {
    if !bytes.is_ascii() {
        return None;
    }
    let doc: Value = serde_json::from_slice(bytes).ok()?;
    let item = doc.get("items")?.get(0)?;
    item.is_object().then(|| item.clone())
}

/// A typed draft from exactly the nine fields with their exact types.
pub(crate) fn draft_from_value(value: &Value) -> Option<Draft> {
    let Value::Object(o) = value else {
        return None;
    };
    if o.len() != crate::domain::outreach_scrub::DRAFT_FIELDS.len() {
        return None;
    }
    let texts = |k: &str| -> Option<Vec<String>> {
        o.get(k)?
            .as_array()?
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    let text = |k: &str| o.get(k)?.as_str().map(str::to_owned);
    let maybe = |k: &str| -> Option<Option<String>> {
        match o.get(k)? {
            Value::Null => Some(None),
            Value::String(s) => Some(Some(s.clone())),
            _ => None,
        }
    };
    Some(Draft {
        to: texts("to")?,
        cc: texts("cc")?,
        bcc: texts("bcc")?,
        subject: text("subject")?,
        body: text("body")?,
        attachments: o.get("attachments")?.as_array()?.clone(),
        reply_to_msg_id: maybe("reply_to_msg_id")?,
        proposed_slot: maybe("proposed_slot")?,
        message_id: text("message_id")?,
    })
}

/// The runtime's value form of a JSON value (integers past `i64` kept as decimal text).
pub(crate) fn raw_of(value: &Value) -> Raw {
    match value {
        Value::Null => Raw::Null,
        Value::Bool(b) => Raw::Bool(*b),
        Value::Number(n) => n.as_i64().map_or_else(
            || {
                if n.is_u64() {
                    Raw::BigInt(n.to_string())
                } else {
                    n.as_f64().map_or(Raw::Null, Raw::Float)
                }
            },
            Raw::Int,
        ),
        Value::String(s) => Raw::text(s),
        Value::Array(a) => Raw::List(a.iter().map(raw_of).collect()),
        Value::Object(o) => Raw::Map(o.iter().map(|(k, v)| (k.clone(), raw_of(v))).collect()),
    }
}

/// A slot in words: `YYYY-MM-DD HH:MM to HH:MM UTC`.
///
/// # Errors
/// [`ComposeError::BadSlot`].
pub fn slot_words(slot: &str) -> Result<String, ComposeError> {
    let span = parse_slot(slot).ok_or(ComposeError::BadSlot)?;
    let (a, b) = (format_ics_time(span.start_ms), format_ics_time(span.end_ms));
    Ok(format!(
        "{}-{}-{} {}:{} to {}:{} UTC",
        &a[..4],
        &a[4..6],
        &a[6..8],
        &a[9..11],
        &a[11..13],
        &b[9..11],
        &b[11..13]
    ))
}

const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The first millisecond of year 0000 and the last of year 9999, UTC: the span a four-digit year
/// (and so the fixed-width slices of [`format_ics_time`]) can hold.
const DATE_MIN_MS: i64 = -62_167_219_200_000;
const DATE_MAX_MS: i64 = 253_402_300_799_999;

/// An RFC 5322 date in UTC: `Thu, 01 Jan 1970 00:00:00 +0000`; `None` for an instant outside
/// years 0000 to 9999.
fn rfc_date(ms: i64) -> Option<String> {
    if !(DATE_MIN_MS..=DATE_MAX_MS).contains(&ms) {
        return None;
    }
    let days = ms.div_euclid(1_000).div_euclid(86_400);
    let t = format_ics_time(ms);
    let month: usize = t[4..6].parse().unwrap_or(1);
    Some(format!(
        "{}, {} {} {} {}:{}:{} +0000",
        WEEKDAYS[usize::try_from(days.rem_euclid(7)).unwrap_or(0)],
        &t[6..8],
        MONTHS[month.clamp(1, 12) - 1],
        &t[..4],
        &t[9..11],
        &t[11..13],
        &t[13..15]
    ))
}

/// The submitted message: only the previewed fields, a fixed header set and no `Bcc` header.
/// A non-ASCII subject is sent as one UTF-8 base64 encoded word; the body is CRLF-normalized.
///
/// # Errors
/// [`WireError::HeaderInjection`] when a header value holds CR, LF or NUL;
/// [`WireError::DateOutOfRange`] when `now_ms` is outside years 0000 to 9999.
pub fn build_wire(draft: &Draft, owner_from: &str, now_ms: i64) -> Result<Vec<u8>, WireError> {
    let headers = draft.to.iter().chain(&draft.cc).map(String::as_str).chain([
        draft.subject.as_str(),
        draft.message_id.as_str(),
        owner_from,
        draft.reply_to_msg_id.as_deref().unwrap_or(""),
    ]);
    for value in headers {
        if value.contains(['\r', '\n', '\0']) {
            return Err(WireError::HeaderInjection);
        }
    }
    let subject = if draft.subject.is_ascii() {
        draft.subject.clone()
    } else {
        format!("=?utf-8?b?{}?=", base64(draft.subject.as_bytes()))
    };
    let mut lines = vec![
        format!("From: {owner_from}"),
        format!("To: {}", draft.to.join(", ")),
    ];
    if !draft.cc.is_empty() {
        lines.push(format!("Cc: {}", draft.cc.join(", ")));
    }
    lines.push(format!("Subject: {subject}"));
    let date = rfc_date(now_ms).ok_or(WireError::DateOutOfRange)?;
    lines.push(format!("Date: {date}"));
    lines.push(format!("Message-ID: {}", draft.message_id));
    if let Some(reply) = draft.reply_to_msg_id.as_deref().filter(|r| !r.is_empty()) {
        lines.push(format!("In-Reply-To: {reply}"));
        lines.push(format!("References: {reply}"));
    }
    lines.push("MIME-Version: 1.0".to_owned());
    lines.push("Content-Type: text/plain; charset=utf-8".to_owned());
    lines.push("Content-Transfer-Encoding: 8bit".to_owned());
    let body = draft.body.replace("\r\n", "\n").replace('\n', "\r\n");
    Ok(format!("{}\r\n\r\n{body}\r\n", lines.join("\r\n")).into_bytes())
}

/// Standard base64 (RFC 4648) with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}
