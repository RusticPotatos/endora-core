//! The single-use owner token rules (work #306 simplification S3; review note N4), in one place
//! for every owner-issued authorization: how a token is minted, how it is stored (its SHA-256
//! only), what an owner acknowledgement may be, and that an expiry is exclusive. The fenced
//! effect's console uses them today; any later single-use owner authorization reuses them
//! rather than writing its own.

use crate::domain::egress_scrub::storable_clean;
use crate::domain::responsibility::Raw;
use crate::infrastructure::{hex, os_random, sha256_hex};

/// The longest owner acknowledgement, in characters (all ASCII).
pub const OWNER_ACK_MAX: usize = 64;
/// The random bytes in one minted token (64 hex characters).
pub const TOKEN_BYTES: usize = 32;

/// Where single-use owner tokens come from. The real one draws from the operating system; a
/// test injects a deterministic one.
pub trait TokenSource {
    /// A fresh token, or `None` when none can be drawn.
    fn next_token(&self) -> Option<String>;
}

/// Tokens of [`TOKEN_BYTES`] random bytes from the operating system, as lowercase hex.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsTokenSource;

impl TokenSource for OsTokenSource {
    fn next_token(&self) -> Option<String> {
        os_random(TOKEN_BYTES).ok().map(|b| hex(&b))
    }
}

/// Whether `ack` is an acceptable owner acknowledgement: 1 to [`OWNER_ACK_MAX`] ASCII
/// characters, not all blank, and storable in clear (it is kept forever): no run of 32 or more
/// hex characters, no JWT shape, no `Bearer` value, no key block, no known secret (Slice 7h).
#[must_use]
pub fn ack_ok(ack: &str) -> bool {
    ack.is_ascii()
        && ack.len() <= OWNER_ACK_MAX
        && !ack.trim().is_empty()
        && storable_clean(&Raw::text(ack))
}

/// A fresh token from `source`: printable ASCII with no blank, or `None`.
#[must_use]
pub fn mint(source: &dyn TokenSource) -> Option<String> {
    source
        .next_token()
        .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
}

/// What is stored for a token: its SHA-256 in hex. A token that is not ASCII has no hash and
/// matches nothing.
#[must_use]
pub fn token_hash(token: &str) -> Option<String> {
    token.is_ascii().then(|| sha256_hex(token.as_bytes()))
}

/// Whether an instant is still before an expiry. Exclusive: at the expiry itself it is late,
/// judged on the raw instant so a sub-second time to live is never stretched to a whole second.
#[must_use]
pub const fn before_expiry(now_ms: i64, expires_ms: i64) -> bool {
    now_ms < expires_ms
}

/// Whether an instant is still within an INCLUSIVE expiry: the expiry instant itself is valid.
/// The frontier authorizations of tiered escalation (work #304) use this reading, as their
/// table's trigger does (`consumed_ms > expires_ms` is refused); work #306 note N4 keeps the two
/// readings apart on purpose.
#[must_use]
pub const fn not_after_expiry(now_ms: i64, expires_ms: i64) -> bool {
    now_ms <= expires_ms
}

/// The acknowledgement recorded with a frontier authorization (its column holds 1 to 40
/// characters).
pub const TIER_OWNER_ACK: &str = "owner";
