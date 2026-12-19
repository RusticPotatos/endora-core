//! ASSET (Slice 7g, work #322, ADR 0158): which consumable an owned asset needs next, when, and
//! which part really fits, for any asset in any domain, as a read-only owner preview.
//!
//! One generic mechanism, four deterministic parts and one hard boundary:
//!
//! 1. **Spec model.** An asset states its `consumable_kind`, structured `requirements` (a closed set
//!    of operators), installed quantity, service life and aging window. A catalog part states its
//!    `kind`, structured `attrs`, `spec_status` and `recall_status`. Nothing else decides fit.
//! 2. **Verifier.** [`verify_candidate`] answers `COMPATIBLE`, `INCOMPATIBLE` or `INSUFFICIENT_SPEC`
//!    from the structured fields alone. Free text is untrusted data: it is never read for a decision
//!    and never copied onto a card. Missing or ambiguous data fails closed.
//! 3. **Lifecycle.** [`assess_asset`] combines live readings (through the [`AssetProbe`] port, the
//!    shape of the #300 world-fact probe) with the age clock and a wear-rate projection. Stale or
//!    offline telemetry neither loses an alert nor invents one.
//! 4. **Batching.** [`evaluate`] groups due assets by exact part spec and by maintenance visit into
//!    one owner card per group, sharing ONE pool of verified spares between every line of the poll
//!    (a spare is never counted twice), with `net = max(0, needed - spares_verified)`.
//! 5. **Boundary.** The only effect class ever emitted is [`EFFECT_CLASS`]
//!    (`idempotent_informational`). There is no cart, checkout, payment, order or network call
//!    anywhere in this module: the owner buys. Only an owner-confirmed [`record_install`] resets a
//!    lifecycle clock.
//!
//! Models propose; deterministic policy authorizes: a model may suggest a part or a spec, but a row
//! only counts once its `spec_status` is `verified`, set by the owner or deterministic ingestion.
//!
//! Everything here is a pure function of its arguments. Values come in as loosely typed [`Raw`] at
//! the edge, so type refusals (a bool is not a number, NaN is not a quantity, `"3000"` is text) are
//! part of the contract, exactly as the certified #308 oracle states them. The domain computes no
//! hash: digests come through the [`AssetHasher`] port and event versions through the compiled
//! [`EventVersioner`](super::responsibility::EventVersioner). The event document, its check, its
//! window and its dedupe key are the compiled responsibility contract's own (`source.rs`, `step.rs`).

mod book;
mod evaluate;
mod lifecycle;
mod scrub;
mod spec;
mod watch;

use super::fenced_policy::canonical_bytes;
use super::responsibility::{EffectClass, Raw};

pub use super::responsibility::{EVENT_KEYS, MAX_EVENT_TEXT, MAX_SOURCE_EVENTS};
pub use book::{Install, current_install_ms, dump_book, record_install, verify_book};
pub use evaluate::{Poll, evaluate, spec_id};
pub use lifecycle::{assess_asset, probe_reading, resolve_reading};
pub use scrub::{check_clean, names_a_secret_key, render_guard, scrub_findings, scrub_value};
pub use spec::{
    Policy, check_quantity, claims_compat_text, default_policy, validate_asset, validate_candidate,
    validate_policy, validate_requirements, verify_candidate,
};
pub use watch::{AssetSource, CompiledWatch, event_key, event_version};

/// The one effect class this slice emits: the compiled informational class's wire name.
pub const EFFECT_CLASS: &str = EffectClass::Informational.name();
/// Every effect class this slice can emit.
pub const EFFECT_CLASSES_EMITTED: [&str; 1] = [EFFECT_CLASS];
/// The asset book's schema.
pub const BOOK_SCHEMA: &str = "asset-book-v1";
/// A preview card's schema.
pub const CARD_SCHEMA: &str = "buy-prep-card-v1";
/// The schema of the event document the compiled informational watch reads.
pub const DOC_SCHEMA: &str = "asset-prep-events-v1";
/// The source name the household-assets responsibility reads.
pub const SOURCE_NAME: &str = "household-assets";
/// How far after `now` an event's start is placed, so it is inside the compiled window.
pub const WINDOW_SLACK_S: i64 = 60;
/// The fixed `venue` of every event (a responsibility may filter on it, as `step.rs` does).
pub const EVENT_VENUE: &str = "asset-prep";
/// The fixed `city` of every event.
pub const EVENT_CITY: &str = "local";
/// The status of every event: the compiled check accepts only `scheduled` or `cancelled`, so the
/// urgency lives in the title, never in the status.
pub const EVENT_STATUS: &str = "scheduled";
/// The default freshness of the event document, in seconds.
pub const DEFAULT_MAX_AGE_S: i64 = 3600;
/// The notice every card carries.
pub const NOTICE: &str =
    "PREVIEW ONLY. Endora places no order, cart, checkout or payment. The owner buys.";
/// The keys of a card, and nothing else.
pub const CARD_KEYS: [&str; 8] = [
    "schema",
    "card_id",
    "effect_class",
    "urgency",
    "lines",
    "affected_assets",
    "visit_groups",
    "notice",
];
/// The keys of a card line, and nothing else.
pub const LINE_KEYS: [&str; 10] = [
    "spec_id",
    "consumable_kind",
    "assets",
    "needed",
    "spares_verified",
    "net_quantity",
    "status",
    "recommended",
    "fallbacks",
    "rejected",
];
/// The first entry's `prev` in the replacement chain.
pub const GENESIS: &str = "genesis";

/// The largest integer an attribute, a bound or a reading may hold.
pub const INT_LIMIT: i64 = 1_000_000_000_000;
/// The largest instant, in milliseconds.
pub const MS_LIMIT: i64 = 100_000_000_000_000;
/// The most assets in a book.
pub const MAX_ASSETS: usize = 256;
/// The most spare entries in a book.
pub const MAX_SPARES: usize = 256;
/// The most listings in a catalog.
pub const MAX_CATALOG: usize = 2000;
/// The most replacement entries in a book.
pub const MAX_REPLACEMENTS: usize = 4096;
/// The most requirements of an asset.
pub const MAX_REQS: usize = 64;
/// The most attributes of a listing.
pub const MAX_ATTRS: usize = 64;
/// The largest quantity.
pub const MAX_QTY: i64 = 10_000;
/// The longest free text of a listing, in characters.
pub const MAX_TEXT: usize = 2000;
/// The largest book file, in bytes.
pub const MAX_BOOK_BYTES: usize = 1 << 20;
/// The longest list of an attribute or an operand.
pub const MAX_LIST: usize = 16;
/// The deepest value the structured scrubber walks.
pub const SCRUB_MAX_DEPTH: usize = 12;
/// The most nodes one scrubber pass counts.
pub const SCRUB_MAX_NODES: usize = 20_000;

/// The schema decision of this slice: no table, no trigger, no schema step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaDecision {
    /// New tables.
    pub new_tables: u32,
    /// New triggers.
    pub new_triggers: u32,
    /// The schema step, if any.
    pub schema_step: Option<u32>,
    /// Where the durable state lives instead.
    pub durable_state: [&'static str; 2],
    /// When to revisit the decision.
    pub revisit_if: &'static str,
}

/// 0 tables, 0 triggers, no step: the asset book file (hash-chained replacements) and the compiled
/// step's planned keys (dedupe) hold all durable state.
pub const SCHEMA_DECISION: SchemaDecision = SchemaDecision {
    new_tables: 0,
    new_triggers: 0,
    schema_step: None,
    durable_state: [
        "asset-book file (owner configuration, hash chained replacements)",
        "compiled step planned keys (dedupe)",
    ],
    revisit_if: "the owner wants the replacement history inside core.db backups or replicated to a peer node",
};

/// A refusal: one fixed code, never input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssetError(&'static str);

impl AssetError {
    /// A refusal with the fixed `code` (for the adapters outside the domain).
    #[must_use]
    pub const fn new(code: &'static str) -> Self {
        Self(code)
    }

    /// The fixed refusal code (`ASSET_INVALID`, `BOOK_TAMPERED`, `SCRUB_FINDING`, ...).
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for AssetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for AssetError {}

/// The result of an asset operation.
pub type AssetResult<T> = Result<T, AssetError>;

/// The port that hashes: the lowercase hexadecimal SHA-256 of some bytes. The domain never hashes.
pub trait AssetHasher {
    /// The 64 lowercase hex digits of the SHA-256 of `bytes`.
    fn sha256_hex(&self, bytes: &[u8]) -> String;
}

/// The port that reads one named reading (`<asset_id>/<metric>`), read only, shaped like the #300
/// world-fact probe: `{"status": "known", "value", "observed_ms", "source"}` or
/// `{"status": "unknown"}`. `None` is a probe that failed: an offline sensor, never a clear.
pub trait AssetProbe {
    /// The answer for `name` at `now_ms`.
    fn probe(&self, name: &str, now_ms: i64) -> Option<Raw>;
}

/// The canonical bytes of `value` (sorted keys, compact, ASCII only), the form every digest is taken
/// over.
///
/// # Errors
/// `CANONICAL_REFUSED` for a non-finite number or a value with no canonical form.
pub fn canonical(value: &Raw) -> AssetResult<Vec<u8>> {
    canonical_bytes(value).map_err(|_| AssetError("CANONICAL_REFUSED"))
}

/// `sha256:` and the 64 hex digits of the canonical bytes of `value`.
///
/// # Errors
/// As [`canonical`].
pub fn digest_of(value: &Raw, hasher: &dyn AssetHasher) -> AssetResult<String> {
    Ok(format!("sha256:{}", hasher.sha256_hex(&canonical(value)?)))
}

/// The first 12 hex digits of the SHA-256 of the canonical bytes of `value`.
///
/// # Errors
/// As [`canonical`].
pub fn sha12(value: &Raw, hasher: &dyn AssetHasher) -> AssetResult<String> {
    let mut hex = hasher.sha256_hex(&canonical(value)?);
    hex.truncate(12);
    Ok(hex)
}

// ---------------------------------------------------------------------------------- grammar

/// An integer in `[low, high]` (a bool is never an integer; a big integer is out of every range).
pub(crate) fn int_in(value: &Raw, low: i64, high: i64) -> Option<i64> {
    match value {
        Raw::Int(n) if (low..=high).contains(n) => Some(*n),
        _ => None,
    }
}

fn chars_ok(value: &Raw, allowed: fn(u32) -> bool, limit: usize) -> bool {
    matches!(value, Raw::Text(p) if (1..=limit).contains(&p.len()) && p.iter().all(|&c| allowed(c)))
}

fn id_char(c: u32) -> bool {
    char::from_u32(c).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn word_char(c: u32) -> bool {
    id_char(c) || c == u32::from('+') || c == u32::from('/')
}

fn label_char(c: u32) -> bool {
    id_char(c) || c == u32::from(' ')
}

/// An identifier: 1 to `limit` characters of `[A-Za-z0-9._-]`.
pub(crate) fn ident_n(value: &Raw, limit: usize) -> bool {
    chars_ok(value, id_char, limit)
}

/// An identifier of at most 40 characters.
pub(crate) fn ident(value: &Raw) -> bool {
    ident_n(value, 40)
}

/// A word: an identifier that may also hold `+` and `/`, at most 40 characters.
pub(crate) fn word(value: &Raw) -> bool {
    chars_ok(value, word_char, 40)
}

/// A label: identifier characters and spaces, 1 to `limit` characters.
pub(crate) fn label(value: &Raw, limit: usize) -> bool {
    chars_ok(value, label_char, limit)
}

/// Whether `value` is a map whose keys are exactly `keys`.
pub(crate) fn keys_are(value: &Raw, keys: &[&str]) -> bool {
    value.as_map().is_some_and(|pairs| {
        pairs.len() == keys.len() && keys.iter().all(|k| pairs.iter().any(|(n, _)| n == k))
    })
}

/// Whether every key of the map `value` is in `allowed` and every key of `required` is present.
pub(crate) fn keys_within(value: &Raw, required: &[&str], allowed: &[&str]) -> bool {
    value.as_map().is_some_and(|pairs| {
        required.iter().all(|k| pairs.iter().any(|(n, _)| n == k))
            && pairs.iter().all(|(n, _)| allowed.contains(&n.as_str()))
    })
}

/// A copy of the map `value` without `key`.
pub(crate) fn without(value: &Raw, key: &str) -> Raw {
    match value {
        Raw::Map(pairs) => Raw::Map(pairs.iter().filter(|(k, _)| k != key).cloned().collect()),
        other => other.clone(),
    }
}

/// A list of text values.
pub(crate) fn texts<S: AsRef<str>>(items: &[S]) -> Raw {
    Raw::List(items.iter().map(|s| Raw::text(s.as_ref())).collect())
}

/// An instant in milliseconds, `0 ..= MS_LIMIT`, or the refusal `code`.
pub(crate) fn check_ms(value: &Raw, code: &'static str) -> AssetResult<i64> {
    int_in(value, 0, MS_LIMIT).ok_or(AssetError(code))
}
