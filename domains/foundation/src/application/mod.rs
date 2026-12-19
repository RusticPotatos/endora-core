//! The one engine ([`Core`]) and the one capability port ([`Capability`]).

pub mod core;
pub mod owner;
mod ports;
mod responsibility;
mod snapshot;

pub use core::{
    Acceptance, Advice, Core, Delivery, Fired, ItemListing, NewGoal, NewItem, Outcome, Ran,
    Recovered, WatchEnd, advise,
};
pub use owner::{AuthError, OwnerProof};
pub use ports::{CallFailure, CallOutput, Capability, DiagnosisModel, NoticeSink};
pub use responsibility::{
    OWNER_HEARTBEAT_TIMEOUT_MS, OccurrenceEvent, OccurrenceStatus, RECONCILE_BATCH,
    REPORT_MAX_OCCURRENCES, RESPONSIBILITY_EXISTS, RESPONSIBILITY_REVOKED, ReconcileSummary,
    ResponsibilityReport,
};
pub use snapshot::{SNAPSHOT_SCHEMA, SnapshotLimits, snapshot_json};
