//! The two outside doors of the outreach desk (Slice 7f Part 2, work #331): one message
//! submission, and one read of the owner's Sent folder. Neither has a transport here; the
//! composition root supplies them, and tests supply fakes. There is no recall, no resend and no
//! inbound door.

use serde_json::Value;

/// Why a submission did not go through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmissionFault {
    /// The submission service refused the message: nothing left.
    Rejected,
    /// No answer in time: the message may or may not have left.
    Timeout,
    /// The service could not be reached: the message may or may not have left.
    Unreachable,
}

/// Hands one finished message to the owner's submission service. Called at most once per
/// fenced attempt, and only by the mail target.
pub trait SubmissionPort {
    /// Submits `wire` from `envelope_from` to exactly `recipients`.
    ///
    /// # Errors
    /// [`SubmissionFault`]: refused, timed out or unreachable.
    fn submit_message(
        &self,
        envelope_from: &str,
        recipients: &[String],
        wire: &[u8],
    ) -> Result<(), SubmissionFault>;
}

/// One message in the Sent folder: its `Message-ID` and when the folder says it arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentEntry {
    /// The `Message-ID` header, angle brackets included.
    pub message_id: String,
    /// The folder's own arrival time, in epoch milliseconds.
    pub internal_ms: i64,
}

/// One read of the Sent folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentLookup {
    /// The entries read.
    pub entries: Vec<SentEntry>,
    /// When the folder was read, by its own clock.
    pub observed_ms: i64,
    /// Whether the read covers the whole folder: only a complete read can prove absence.
    pub complete: bool,
}

/// The Sent folder could not be read, or its answer was not an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentUnreachable;

/// A read-only view of the owner's Sent folder. One method; nothing here writes.
pub trait SentFolder {
    /// The folder as it is now.
    ///
    /// # Errors
    /// [`SentUnreachable`] when the folder cannot be read.
    fn lookup(&self) -> Result<SentLookup, SentUnreachable>;
}

/// The typed lookup from a folder's JSON answer, failing closed: an object with an integer
/// `observed_ms` and an `entries` list whose every entry has a text `message_id` and an
/// integer `internal_ms` (booleans and floats refused). One malformed entry spoils the whole
/// answer, so no entry is ever guessed at. `complete` counts only when it is exactly `true`.
///
/// # Errors
/// [`SentUnreachable`] for any other shape.
pub fn decode_sent_lookup(answer: &Value) -> Result<SentLookup, SentUnreachable> {
    let Value::Object(doc) = answer else {
        return Err(SentUnreachable);
    };
    let observed_ms = whole(doc.get("observed_ms")).ok_or(SentUnreachable)?;
    let Some(Value::Array(raw)) = doc.get("entries") else {
        return Err(SentUnreachable);
    };
    let mut entries = Vec::with_capacity(raw.len());
    for entry in raw {
        let Value::Object(e) = entry else {
            return Err(SentUnreachable);
        };
        let Some(Value::String(message_id)) = e.get("message_id") else {
            return Err(SentUnreachable);
        };
        let internal_ms = whole(e.get("internal_ms")).ok_or(SentUnreachable)?;
        entries.push(SentEntry {
            message_id: message_id.clone(),
            internal_ms,
        });
    }
    Ok(SentLookup {
        entries,
        observed_ms,
        complete: doc.get("complete") == Some(&Value::Bool(true)),
    })
}

/// A JSON integer inside the signed 64 bit range; never a boolean or a float.
fn whole(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Number(n)) => n.as_i64(),
        _ => None,
    }
}
