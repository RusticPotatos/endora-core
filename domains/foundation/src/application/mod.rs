//! The one engine ([`Core`]) and the one capability port ([`Capability`]).

pub mod core;
pub mod owner;
mod pairing;
mod pairing_transport;
mod ports;
mod responsibility;
mod snapshot;

pub use core::{
    Acceptance, Advice, Core, Delivery, Fired, ItemListing, NewGoal, NewItem, Outcome, Ran,
    Recovered, WatchEnd, advise,
};
pub use owner::{AuthError, OwnerProof};
pub use pairing::{
    Ceremony, IssuerCeremony, JoinerCeremony, NewIdentity, OfferHello,
    PAIRING_GRANT_UNKNOWN_RESPONSIBILITY, PAIRING_NOT_LIVE, PAIRING_OWNER_CONFIRM_LOCAL_ONLY,
    PairingCode, PairingCrypto, PairingCryptoError, PairingRow, Processed, Revoked, Sas,
    SlotTarget,
};
pub use pairing_transport::{
    HEARTBEAT_EVERY_MS, InboundOutcome, InboundRoute, LIVENESS_ROW_EVERY_MS, MAX_BODY_BYTES,
    NOTICE_LIFETIME_MS, NoticeStoreError, PairingLoop, PairingNoticeStore, PairingTransport, Reply,
    Route, RouteEntry, RouteTable, TickLine, TransportError, refusal_body,
};
pub use ports::{CallFailure, CallOutput, Capability, DiagnosisModel, NoticeSink};
pub use responsibility::{
    OWNER_HEARTBEAT_TIMEOUT_MS, OccurrenceEvent, OccurrenceStatus, RECONCILE_BATCH,
    REPORT_MAX_OCCURRENCES, RESPONSIBILITY_EXISTS, RESPONSIBILITY_REVOKED, ReconcileSummary,
    ResponsibilityReport,
};
pub use snapshot::{SNAPSHOT_SCHEMA, SnapshotLimits, snapshot_json};
