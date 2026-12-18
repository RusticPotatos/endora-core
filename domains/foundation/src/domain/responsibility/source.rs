//! Source checks and event versions (contract 4.6, 4.10, 4.16).
//!
//! The domain computes no hash: the version of an event body comes through the
//! [`EventVersioner`] port.

use super::raw::{CodePoint, Raw, ToRaw};
use super::vocab::{Epoch, MAX_SOURCE_EVENTS, ReasonCode, Refusal, Refused, Seconds};

/// The keys every event carries.
pub const EVENT_KEYS: [&str; 6] = [
    "event_id",
    "title",
    "venue",
    "city",
    "start_epoch",
    "status",
];
/// The most characters of an event's title, venue or city.
pub const MAX_EVENT_TEXT: usize = 200;

/// The answer of one source read.
#[derive(Debug, Clone, PartialEq)]
pub enum SourceCheck {
    /// Reachable, schema valid and fresh: the events, cloned.
    Ok(Vec<Raw>),
    /// Anything else: `unreachable`, `schema_drift` or `stale`. Never "no events".
    Unknown(ReasonCode),
}

impl ToRaw for SourceCheck {
    fn to_raw(&self) -> Raw {
        match self {
            Self::Ok(events) => Raw::map(vec![
                ("status", Raw::text("ok")),
                ("events", Raw::List(events.clone())),
            ]),
            Self::Unknown(reason) => Raw::map(vec![
                ("status", Raw::text("unknown")),
                ("reason", Raw::text(reason.name())),
            ]),
        }
    }
}

/// Whether `text` matches `^[A-Za-z0-9][A-Za-z0-9-]{0,39}$` (no trailing newline).
fn is_event_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && rest.len() < 40
        && rest.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
}

fn event_text(event: &Raw, key: &str) -> bool {
    event
        .get(key)
        .and_then(Raw::as_text)
        .is_some_and(|t| (1..=MAX_EVENT_TEXT).contains(&t.chars().count()))
}

/// Whether one raw event is valid: every key present, a valid id, text of 1 to 200 characters,
/// a non negative integer start and a status of `scheduled` or `cancelled`.
#[must_use]
pub fn valid_event(event: &Raw) -> bool {
    if event.as_map().is_none() || !EVENT_KEYS.iter().all(|k| event.has(k)) {
        return false;
    }
    let id_ok = event
        .get("event_id")
        .and_then(Raw::as_text)
        .is_some_and(|t| is_event_id(&t));
    let texts_ok = ["title", "venue", "city"]
        .iter()
        .all(|k| event_text(event, k));
    let start_ok = event
        .get("start_epoch")
        .and_then(Raw::as_wide_int)
        .is_some_and(|s| s >= 0);
    let status_ok = event
        .get("status")
        .is_some_and(|s| s.eq_text("scheduled") || s.eq_text("cancelled"));
    id_ok && texts_ok && start_ok && status_ok
}

/// Check a raw source document read at `now`.
#[must_use]
pub fn check_source(raw: &Raw, now: Epoch, max_age_s: Seconds, schema: &str) -> SourceCheck {
    if *raw == Raw::Null {
        return SourceCheck::Unknown(ReasonCode::Unreachable);
    }
    let drift = SourceCheck::Unknown(ReasonCode::SchemaDrift);
    if raw.as_map().is_none() || !raw.get("schema").is_some_and(|s| s.eq_text(schema)) {
        return drift;
    }
    let events = raw.get("events").and_then(Raw::as_list);
    let generated = raw.get("generated_at").and_then(Raw::as_wide_int);
    let (Some(events), Some(generated)) = (events, generated) else {
        return drift;
    };
    if events.len() > MAX_SOURCE_EVENTS || !events.iter().all(valid_event) {
        return drift;
    }
    let now = i128::from(now);
    // A stamp in the future, or one so old that its age does not fit an `i128`, is stale.
    let fresh = generated <= now
        && now
            .checked_sub(generated)
            .is_some_and(|age| age <= i128::from(max_age_s));
    if !fresh {
        return SourceCheck::Unknown(ReasonCode::Stale);
    }
    SourceCheck::Ok(events.to_vec())
}

/// The port that turns a compact event body into its version (the first 12 hex digits of its
/// SHA-256). The domain never hashes; the caller supplies the answer.
pub trait EventVersioner {
    /// The version of `compact_body`.
    fn version(&self, compact_body: &str) -> String;
}

/// Append `points` as a JSON string with every character outside printable ASCII escaped
/// (`\uXXXX`, surrogate pairs above the basic plane), as the reference engine writes it.
pub(crate) fn push_json_string(out: &mut String, points: &[CodePoint]) {
    out.push('"');
    for &point in points {
        match point {
            0x22 => out.push_str("\\\""),
            0x5C => out.push_str("\\\\"),
            0x0A => out.push_str("\\n"),
            0x0D => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            0x08 => out.push_str("\\b"),
            0x0C => out.push_str("\\f"),
            0x20..=0x7E => out.push(char::from_u32(point).unwrap_or('?')),
            0x1_0000.. => {
                let v = point - 0x1_0000;
                let high = 0xD800 + (v >> 10);
                let low = 0xDC00 + (v & 0x3FF);
                out.push_str(&format!("\\u{high:04x}\\u{low:04x}"));
            }
            _ => out.push_str(&format!("\\u{point:04x}")),
        }
    }
    out.push('"');
}

/// Whether `text` is an optional minus sign then one or more ASCII digits.
fn is_decimal(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn push_int(out: &mut String, value: &Raw) -> bool {
    match value {
        Raw::Int(v) => out.push_str(&v.to_string()),
        Raw::BigInt(text) if is_decimal(text) => out.push_str(text),
        _ => return false,
    }
    true
}

/// The compact body `{"start_epoch":N,"status":"S","title":"T"}` (keys sorted, every
/// character outside printable ASCII escaped) whose hash is the event's version.
///
/// # Errors
/// `bad_event` unless the event has an integer `start_epoch` and text `status` and `title`.
pub fn event_compact(event: &Raw) -> Refused<String> {
    let bad = || Refusal::new("bad_event");
    let mut out = String::from("{\"start_epoch\":");
    if !push_int(&mut out, event.get("start_epoch").ok_or_else(bad)?) {
        return Err(bad());
    }
    for key in ["status", "title"] {
        // Only real text: a lone surrogate or a number past the Unicode range is refused.
        let Some(Raw::Text(points)) = event.get(key).filter(|v| v.as_text().is_some()) else {
            return Err(bad());
        };
        out.push_str(&format!(",\"{key}\":"));
        push_json_string(&mut out, points);
    }
    out.push('}');
    Ok(out)
}

/// The dedupe key `event_id:version`.
#[must_use]
pub fn event_key(event_id: &str, version: &str) -> String {
    format!("{event_id}:{version}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_body_escapes_like_the_engine() {
        let event = Raw::map(vec![
            ("start_epoch", Raw::Int(5)),
            ("status", Raw::text("scheduled")),
            (
                "title",
                Raw::Text(vec![0x41, 0x7F, 0xE9, 0x1F600, 0x22, 0x0A]),
            ),
        ]);
        assert_eq!(
            event_compact(&event).unwrap(),
            "{\"start_epoch\":5,\"status\":\"scheduled\",\"title\":\"A\\u007f\\u00e9\\ud83d\\ude00\\\"\\n\"}"
        );
        assert_eq!(event_compact(&Raw::Null), Err(Refusal::new("bad_event")));
    }

    #[test]
    fn a_fresh_empty_source_is_the_only_no_events() {
        let doc = |generated: i64| {
            Raw::map(vec![
                ("schema", Raw::text("events-v1")),
                ("generated_at", Raw::Int(generated)),
                ("events", Raw::List(Vec::new())),
            ])
        };
        assert_eq!(
            check_source(&doc(100), 100, 0, "events-v1"),
            SourceCheck::Ok(Vec::new())
        );
        assert_eq!(
            check_source(&doc(99), 100, 0, "events-v1"),
            SourceCheck::Unknown(ReasonCode::Stale)
        );
        assert_eq!(
            check_source(&Raw::Null, 100, 0, "events-v1"),
            SourceCheck::Unknown(ReasonCode::Unreachable)
        );
        assert_eq!(
            check_source(&doc(100), 100, 0, "events-v2"),
            SourceCheck::Unknown(ReasonCode::SchemaDrift)
        );
    }
}
