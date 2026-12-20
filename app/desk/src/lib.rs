//! # Endora Desk
//!
//! A window on Core with no authority of its own. It reads the `desk-v1` snapshot file Core writes
//! (`snapshot-file` in Core's config), shows goals, routines, items, evidence and failure
//! episodes as pages and as JSON, and runs an **advisory** failure investigator beside it.
//!
//! What it is not, by construction (each line is a test in `tests/boundaries.rs`):
//! - it starts no process and holds no Docker access: Core's file is its only way in;
//! - it answers `GET` and `HEAD` only, and nothing it serves changes anything; the one exception is
//!   off by default (work #267, `owner-submit on`): the owner may preview, then confirm, one
//!   bounded repair task, which the Desk writes into its own inbox for a host promoter to judge
//!   again (`owner_*`, `spool_inbox`, `reader_receipt`, `entropy_urandom`);
//! - the one other exception (work #343) is a stateless, loopback-only seam, `trust_http`: it takes
//!   a trust record in the request, runs one of Core's pure trust rules on it and answers with the
//!   decision or the updated record; it stores nothing and reaches nothing;
//! - it never writes to Core: the advisor stores into its own `desk.db`, and nothing reads that
//!   back into an action;
//! - it adds no third-party crate.
//!
//! Core's own pure checks (`endora_foundation::domain::diagnosis`, with the instruction guard of
//! work #162) decide whether the model's words may be shown; the model only proposes.

#![forbid(unsafe_code)]

pub mod advisor;
pub mod api;
pub mod check_config;
pub mod config;
pub mod desk;
pub mod entropy_urandom;
pub mod envelopes;
pub mod episode;
pub mod http;
pub mod loops;
pub mod model_http;
pub mod owner_http;
pub mod owner_json;
pub mod owner_page;
pub mod owner_policy;
pub mod owner_receipt;
pub mod owner_request;
pub mod owner_submit;
pub mod owner_token;
pub mod owner_wire;
pub mod pages;
pub mod ports;
pub mod proposal;
pub mod reader_envelope;
pub mod reader_file;
pub mod reader_receipt;
pub mod responsibilities;
pub mod spool_inbox;
pub mod store;
pub mod task_receipt;
pub mod trust_http;
pub mod view;
