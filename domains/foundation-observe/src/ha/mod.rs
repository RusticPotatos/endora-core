//! The home-automation REST adapter (Slice 7e, work #305; ADR 0158): three ports over one
//! owner-configured, local REST endpoint. Owner-reserved: this module is compiled and tested
//! against an ephemeral loopback mock only. The product constructs it only behind the `ha`
//! commands (Slice 7h, work #328), which stay off until the owner adds the three
//! `home-automation-*` config lines, so it reaches no real host until the owner wires it.
//!
//! * [`EntityStateSource`] reads one entity per source for the informational tick
//!   (`SourceFetcher`): a fresh clear state is an empty list, a fresh alert state is one event
//!   inside the compiled forward window, and every doubt is unreachable or schema drift, never a
//!   clear.
//! * [`EntityFactProbe`] reads one named fact (`WorldFactProbe`): known only when fresh.
//! * [`EntityServiceTarget`] is a state-transition target (`StateTransitionTarget`) bound to
//!   one entity and one allowlisted service.
//!
//! Hygiene, by construction: a base URL is `http://127.0.0.1:PORT` or an owner-listed https host
//! (https is validated but its handshake is not modelled, so it is refused before any socket);
//! one fresh agent per call with no proxy, no redirect, a body cap and one total deadline; the
//! bearer token is read from a 0600 file per call and is shown by no `Debug`; a refusal is a
//! fixed code that never holds input text, a path or a secret.

mod address;
mod client;
mod grammar;
mod planner;
mod policy;
mod probe;
mod source;
mod target;
mod token;

pub use address::LocalHostUrl;
pub use client::{BODY_CAP, HaClient, HaResponse, MAX_POST_BODY};
pub use grammar::{dns_host_ok, entity_id_ok, finite_in_range, stamp_ms, word_ok};
pub use planner::HaActionPlanner;
pub use policy::{ActionCfg, FactCfg, HaPolicy, SourceCfg};
pub use probe::EntityFactProbe;
pub use source::{EntityStateSource, alert_event};
pub use target::EntityServiceTarget;
pub use token::{MAX_TOKEN_CHARS, Secret, TokenFile, read_token_file, read_token_file_with};

/// Service domains that can run code, restart the host or change automations: never
/// allowlisted, whatever the owner lists.
pub const DENIED_SERVICE_DOMAINS: [&str; 9] = [
    "shell_command",
    "script",
    "python_script",
    "pyscript",
    "homeassistant",
    "hassio",
    "rest_command",
    "command_line",
    "automation",
];
/// The compiled tick's default forward window (`step.rs` `DEFAULT_LOOKAHEAD_S`), in seconds.
pub const DEFAULT_LOOKAHEAD_S: i64 = 259_200;
/// The default reminder bucket of a continuing alert, in seconds.
pub const DEFAULT_RENOTIFY_S: i64 = 86_400;
/// The shortest reminder bucket, in seconds.
pub const MIN_RENOTIFY_S: i64 = 60;
/// How far past the poll an alert's start is kept, so a clock up to this far behind still lands
/// inside the compiled window (B1), in seconds.
pub const WINDOW_SLACK_S: i64 = 60;
/// The oldest fact age an owner may accept, in milliseconds.
pub const MAX_FACT_AGE_MS: i64 = 86_400_000;
/// How far ahead of the probe's clock a stamp may be and still be trusted, in milliseconds.
pub const FUTURE_SKEW_MS: i64 = 5000;

/// A refusal or a fault: one fixed code. Its text forms are the code alone.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HaError(pub &'static str);

impl HaError {
    /// The code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.0
    }
}

impl core::fmt::Display for HaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl core::fmt::Debug for HaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HaError({})", self.0)
    }
}

impl core::error::Error for HaError {}

/// Shorthand for a result with an [`HaError`].
pub type HaResult<T> = Result<T, HaError>;
