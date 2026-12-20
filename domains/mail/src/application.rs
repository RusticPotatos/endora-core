//! The mail context's application layer (Slice 7f Part 2, work #331): the fenced outreach desk.
//!
//! The desk composes the foundation's `FencedRuntime` (Slice 7c) with the mail domain's Part 1
//! pieces: the draft scrubber is stage 1, the calendar availability probe is stage 2, and a mail
//! target submits once and reconciles by `Message-ID` through the Sent folder. Every outside
//! effect sits behind a port in [`ports`]; this crate holds no network transport.

pub mod compose;
pub mod mail_target;
pub mod outreach;
pub mod ports;

pub use compose::{
    ComposeError, DraftKind, DraftRequest, WireError, build_wire, compose_draft, draft_artifact,
    draft_from_payload, draft_message_id, slot_words,
};
pub use mail_target::MailTarget;
pub use outreach::{
    DeskCode, DeskPolicy, DeskPorts, DraftOutcome, DraftRefusal, OutreachDesk, fenced_policy_for,
};
pub use ports::{
    SentEntry, SentFolder, SentLookup, SentUnreachable, SubmissionFault, SubmissionPort,
    decode_sent_lookup,
};
