//! The seams between the Desk's use cases and the outside: the snapshot file, the clock and the
//! model. Each has one real adapter and test doubles.

use endora_foundation::application::DiagnosisModel;

use crate::view::Snapshot;

/// Why the snapshot could not be read. Every one of these is shown, never hidden, and none of
/// them stops the Desk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// No file at the path: Core has not written one (or is not configured to).
    Missing,
    /// The file exists but cannot be read.
    Unreadable(String),
    /// The file is damaged (see [`crate::view::SnapshotError::Corrupt`]).
    Corrupt(String),
    /// The file is a schema this Desk does not read.
    UnknownSchema(String),
}

impl ReadError {
    /// One sentence for the page and the JSON.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Missing => "Core has not written a snapshot yet (no snapshot file)".to_owned(),
            Self::Unreadable(m) => format!("the snapshot file cannot be read: {m}"),
            Self::Corrupt(m) => format!("the snapshot file is damaged: {m}"),
            Self::UnknownSchema(s) => {
                format!("the snapshot file is schema `{s}`, which this Desk does not read")
            }
        }
    }
}

/// Where Core's state comes from. The one real adapter reads a file; nothing here can ask Core
/// to do anything.
pub trait SnapshotReader: Send + Sync {
    /// The newest snapshot.
    ///
    /// # Errors
    /// [`ReadError`] when there is none that can be trusted.
    fn read(&self) -> Result<Snapshot, ReadError>;
}

/// Where host health comes from (work #247). The one real adapter reads the envelope check's two
/// recorded files; it never writes, and nothing here can change the host.
pub trait EnvelopeReader: Send + Sync {
    /// The two files as found, or why they could not be had.
    fn read(&self) -> crate::envelopes::Input;
}

/// Unix milliseconds now.
pub trait Clock: Send + Sync {
    /// The time.
    fn now_ms(&self) -> i64;
}

/// What a model arm used since it was last asked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Requests made.
    pub calls: u64,
    /// Tokens in prompts, as the server counted them.
    pub prompt_tokens: u64,
    /// Tokens in replies.
    pub completion_tokens: u64,
}

/// One arm of the advisor: a model that proposes words. Its reply is checked by Core's own pure
/// functions before anything is kept.
pub trait AdvisoryModel: DiagnosisModel + Send + Sync {
    /// The arm's name, as shown ("mac-35b").
    fn label(&self) -> &str;
    /// What was used since the last call to this, and resets it.
    fn take_usage(&self) -> Usage;
}
