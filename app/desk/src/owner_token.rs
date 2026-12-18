//! Owner requests (work #267), application: preview tokens. HMAC-SHA256 (RFC 2104) written over
//! the `sha2` crate and pinned by the RFC 4231 known answers, a constant-time compare, the token
//! and CSRF values, the in-memory single-use preview store and the sliding rate limiter. The key is
//! drawn at process start and held in memory only: a restart forgets every open preview.

use std::collections::HashMap;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use crate::owner_request::{Request, hex};

const BLOCK: usize = 64;

/// HMAC-SHA256 (RFC 2104).
#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(msg)
        .finalize();
    let outer = Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize();
    outer.into()
}

/// Constant-time equality (the time depends on the lengths only).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn mac(key: &[u8], parts: &[&str]) -> String {
    hex(&hmac_sha256(key, parts.join("|").as_bytes()))
}

/// `nonce.expiry.hex(HMAC(key, "desk-preview-v1|owner|request_hash|nonce|expiry"))`.
#[must_use]
pub fn mint_token(
    key: &[u8],
    owner: &str,
    request_hash: &str,
    nonce_hex: &str,
    expiry: i64,
) -> String {
    let e = expiry.to_string();
    let m = mac(
        key,
        &["desk-preview-v1", owner, request_hash, nonce_hex, &e],
    );
    format!("{nonce_hex}.{e}.{m}")
}

/// `hex(HMAC(key, "desk-csrf-v1|owner|nonce"))`.
#[must_use]
pub fn csrf_for(key: &[u8], nonce_hex: &str, owner: &str) -> String {
    mac(key, &["desk-csrf-v1", owner, nonce_hex])
}

/// `([0-9a-f]{32})\.([0-9]{1,12})\.([0-9a-f]{64})`: the nonce and the expiry.
#[must_use]
pub fn parse_token(token: &str) -> Option<(String, i64)> {
    let mut it = token.split('.');
    let (n, e, m) = (it.next()?, it.next()?, it.next()?);
    let lower_hex = |s: &str| {
        s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    };
    if it.next().is_some()
        || n.len() != 32
        || !lower_hex(n)
        || !(1..=12).contains(&e.len())
        || !e.bytes().all(|c| c.is_ascii_digit())
        || m.len() != 64
        || !lower_hex(m)
    {
        return None;
    }
    Some((n.to_owned(), e.parse().ok()?))
}

/// Whether `token` is a valid, unexpired preview token for `owner` and `request_hash`.
#[must_use]
pub fn verify_token(key: &[u8], token: &str, owner: &str, now: i64, request_hash: &str) -> bool {
    let Some((nonce, expiry)) = parse_token(token) else {
        return false;
    };
    let good = mint_token(key, owner, request_hash, &nonce, expiry);
    ct_eq(good.as_bytes(), token.as_bytes()) && now < expiry
}

/// The server's record of one open preview: the only source of parameters at confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewRecord {
    /// The authenticated login that previewed.
    pub owner: String,
    /// The canonical request.
    pub request: Request,
    /// Its hash.
    pub request_hash: String,
    /// Unix seconds; expired at and after.
    pub expiry: i64,
    /// Confirmed already.
    pub spent: bool,
}

/// Open previews, in memory only.
#[derive(Debug, Default)]
pub struct PreviewStore {
    recs: Mutex<HashMap<String, PreviewRecord>>,
}

impl PreviewStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, PreviewRecord>> {
        // The map holds plain values; a panic elsewhere cannot leave one half-written.
        self.recs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn purge(map: &mut HashMap<String, PreviewRecord>, now: i64) {
        map.retain(|_, r| now < r.expiry);
    }

    /// Unspent, unexpired previews (of `owner`, or of everyone).
    #[must_use]
    pub fn open_count(&self, now: i64, owner: Option<&str>) -> usize {
        let mut map = self.lock();
        Self::purge(&mut map, now);
        map.values()
            .filter(|r| !r.spent && owner.is_none_or(|o| r.owner == o))
            .count()
    }

    /// Stores a new open preview unless its owner already has `cap` open.
    #[must_use]
    pub fn put(&self, nonce: &str, rec: PreviewRecord, now: i64, cap: usize) -> bool {
        let mut map = self.lock();
        Self::purge(&mut map, now);
        let open = map
            .values()
            .filter(|r| !r.spent && r.owner == rec.owner)
            .count();
        if open >= cap {
            return false;
        }
        map.insert(
            nonce.to_owned(),
            PreviewRecord {
                spent: false,
                ..rec
            },
        );
        true
    }

    /// A copy of the record, if it exists and has not expired.
    #[must_use]
    pub fn get(&self, nonce: &str, now: i64) -> Option<PreviewRecord> {
        let mut map = self.lock();
        Self::purge(&mut map, now);
        map.get(nonce).cloned()
    }

    /// The single-use step: under one lock, exactly one caller moves `open` to `spent`.
    #[must_use]
    pub fn take(&self, nonce: &str, now: i64) -> bool {
        let mut map = self.lock();
        Self::purge(&mut map, now);
        match map.get_mut(nonce) {
            Some(r) if !r.spent => {
                r.spent = true;
                true
            }
            _ => false,
        }
    }

    /// Back to open: only after a definite "nothing was published".
    pub fn restore(&self, nonce: &str) {
        if let Some(r) = self.lock().get_mut(nonce) {
            r.spent = false;
        }
    }
}

/// The sliding window, seconds.
pub const RATE_WINDOW_S: i64 = 60;

/// A sliding 60 s window per key.
#[derive(Debug, Default)]
pub struct RateLimiter {
    hits: Mutex<HashMap<(String, &'static str), Vec<i64>>>,
}

impl RateLimiter {
    /// Counts one hit and says whether it is within `limit` per window.
    #[must_use]
    pub fn allow(&self, owner: &str, route: &'static str, limit: usize, now: i64) -> bool {
        let mut map = self
            .hits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hits = map.entry((owner.to_owned(), route)).or_default();
        hits.retain(|t| *t > now - RATE_WINDOW_S);
        if hits.len() >= limit {
            return false;
        }
        hits.push(now);
        true
    }
}
