//! The owner's asset book: assets, spare stock and a hash-chained replacement log. Pure: the file
//! adapter (`infrastructure::read_book_file`, `write_file_noclobber`) moves the bytes.

use std::collections::{BTreeMap, BTreeSet};

use super::scrub::scrub_findings;
use super::spec::{check_quantity, validate_asset, validate_candidate};
use super::{
    AssetError, AssetHasher, AssetResult, BOOK_SCHEMA, GENESIS, MAX_ASSETS, MAX_QTY,
    MAX_REPLACEMENTS, MAX_SPARES, MS_LIMIT, Raw, canonical, check_ms, digest_of, ident, ident_n,
    int_in, keys_are, without,
};

const BOOK_KEYS: [&str; 5] = ["schema", "assets", "spares", "replacements", "chain_head"];
const ENTRY_KEYS: [&str; 8] = [
    "asset_id",
    "installed_ms",
    "part_id",
    "quantity",
    "owner_ack",
    "from_spares",
    "prev",
    "digest",
];
/// How far in the future an install may be dated (the default policy's skew), in milliseconds.
const INSTALL_SKEW_MS: i64 = 60_000;

fn invalid() -> AssetError {
    AssetError("BOOK_INVALID")
}

fn tampered() -> AssetError {
    AssetError("BOOK_TAMPERED")
}

fn digest_ok(value: &Raw) -> bool {
    value.as_text().is_some_and(|t| {
        t.len() == 71
            && t.starts_with("sha256:")
            && t[7..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn entry_digest(entry: &Raw, hasher: &dyn AssetHasher) -> AssetResult<String> {
    digest_of(&without(entry, "digest"), hasher)
}

fn list<'a>(book: &'a Raw, key: &str) -> &'a [Raw] {
    book.get(key).and_then(Raw::as_list).unwrap_or_default()
}

fn entry_shape_ok(entry: &Raw) -> bool {
    let f = |k: &str| entry.get(k).unwrap_or(&Raw::Null);
    keys_are(entry, &ENTRY_KEYS)
        && ident(f("asset_id"))
        && int_in(f("installed_ms"), 0, MS_LIMIT).is_some()
        && ident(f("part_id"))
        && int_in(f("quantity"), 1, MAX_QTY).is_some()
        && ident_n(f("owner_ack"), 64)
        && matches!(f("from_spares"), Raw::Bool(_))
        && (f("prev").eq_text(GENESIS) || digest_ok(f("prev")))
        && digest_ok(f("digest"))
}

/// The structure, identifiers and spares of a book and the hash chain of its replacement log, then
/// the scrubber over every asset, spare and replacement entry (one element at a time), so
/// [`dump_book`], which verifies first, can never write a secret.
///
/// # Errors
/// `BOOK_INVALID` for a bad structure, `ASSET_INVALID` for a bad asset, `BOOK_TAMPERED` when the chain
/// does not verify (a rewritten, reordered, deleted or back-dated entry, or a moved head), and
/// `SCRUB_FINDING` for a secret in any section.
pub fn verify_book(book: &Raw, hasher: &dyn AssetHasher) -> AssetResult<()> {
    if !keys_are(book, &BOOK_KEYS) || !book.get("schema").is_some_and(|s| s.eq_text(BOOK_SCHEMA)) {
        return Err(invalid());
    }
    let (Some(assets), Some(spares), Some(log)) = (
        book.get("assets").and_then(Raw::as_list),
        book.get("spares").and_then(Raw::as_list),
        book.get("replacements").and_then(Raw::as_list),
    ) else {
        return Err(invalid());
    };
    let head_is_text = book
        .get("chain_head")
        .is_some_and(|h| h.as_text().is_some());
    if assets.len() > MAX_ASSETS
        || spares.len() > MAX_SPARES
        || log.len() > MAX_REPLACEMENTS
        || !head_is_text
    {
        return Err(invalid());
    }
    let mut last: BTreeMap<String, Option<i64>> = BTreeMap::new();
    for asset in assets {
        validate_asset(asset)?;
        let id = asset
            .get("asset_id")
            .and_then(Raw::as_text)
            .unwrap_or_default();
        let initial = asset.get("initial_installed_ms").and_then(Raw::as_int);
        if last.insert(id, initial).is_some() {
            return Err(invalid());
        }
    }
    let mut parts = BTreeSet::new();
    for spare in spares {
        let Some(count) = spare.as_map().and_then(|_| spare.get("count")) else {
            return Err(invalid());
        };
        if validate_candidate(&without(spare, "count")).is_err() || check_quantity(count).is_err() {
            return Err(invalid());
        }
        if !parts.insert(
            spare
                .get("part_id")
                .and_then(Raw::as_text)
                .unwrap_or_default(),
        ) {
            return Err(invalid());
        }
    }
    let mut prev = Raw::text(GENESIS);
    for entry in log {
        if !entry_shape_ok(entry) {
            return Err(invalid());
        }
        let digest = entry.get("digest").cloned().unwrap_or(Raw::Null);
        if entry.get("prev") != Some(&prev)
            || Some(entry_digest(entry, hasher)?) != digest.as_text()
        {
            return Err(tampered());
        }
        let id = entry
            .get("asset_id")
            .and_then(Raw::as_text)
            .unwrap_or_default();
        let at = entry.get("installed_ms").and_then(Raw::as_int).unwrap_or(0);
        let Some(before) = last.get_mut(&id) else {
            return Err(invalid());
        };
        if before.is_some_and(|b| at <= b) {
            return Err(tampered());
        }
        *before = Some(at);
        prev = digest;
    }
    if book.get("chain_head") != Some(&prev) {
        return Err(tampered());
    }
    for item in spares.iter().chain(log) {
        if !scrub_findings(item, &[]).is_empty() {
            return Err(AssetError("SCRUB_FINDING"));
        }
    }
    Ok(())
}

/// When the asset's current part was installed: its latest confirmed replacement, else its initial
/// install, else unknown.
#[must_use]
pub fn current_install_ms(book: &Raw, asset: &Raw) -> Option<i64> {
    let id = asset.get("asset_id");
    list(book, "replacements")
        .iter()
        .filter(|e| e.get("asset_id") == id)
        .filter_map(|e| e.get("installed_ms").and_then(Raw::as_int))
        .max()
        .or_else(|| asset.get("initial_installed_ms").and_then(Raw::as_int))
}

/// An owner-confirmed replacement. `part_id` and `quantity` may be `Null` (an unspecified part, the
/// asset's installed quantity); `from_spares` must be a bool.
#[derive(Debug, Clone, Copy)]
pub struct Install<'a> {
    /// The asset replaced.
    pub asset_id: &'a Raw,
    /// When the new part went in, in milliseconds.
    pub installed_ms: &'a Raw,
    /// Now, in milliseconds.
    pub now_ms: &'a Raw,
    /// The owner's acknowledgement: an identifier of at most 64 characters, never secret-shaped.
    pub owner_ack: &'a Raw,
    /// The part installed, or `Null`.
    pub part_id: &'a Raw,
    /// How many, or `Null`.
    pub quantity: &'a Raw,
    /// Whether the part came out of the spare stock.
    pub from_spares: &'a Raw,
}

fn set(map: &mut Raw, key: &str, value: Raw) {
    if let Raw::Map(pairs) = map {
        match pairs.iter_mut().find(|(k, _)| k == key) {
            Some(slot) => slot.1 = value,
            None => pairs.push((key.to_owned(), value)),
        }
    }
}

fn list_mut<'a>(book: &'a mut Raw, key: &str) -> Option<&'a mut Vec<Raw>> {
    match book {
        Raw::Map(pairs) => pairs
            .iter_mut()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| match v {
                Raw::List(items) => Some(items),
                _ => None,
            }),
        _ => None,
    }
}

/// The owner confirms a replacement: a NEW book with one more hash-chained entry (the input is not
/// changed). The asset's lifecycle clock restarts at `installed_ms`, so a reading observed before it
/// can never fire again. An identical entry is idempotent; spares taken are decremented.
///
/// # Errors
/// The book's own refusals, then `NOW_INVALID`, `UNKNOWN_ASSET`, `INSTALL_INVALID`,
/// `OWNER_ACK_INVALID`, `PART_INVALID`, `BAD_QUANTITY`, `INSTALL_IN_FUTURE` (more than 60 s ahead),
/// `TIME_BACKWARDS` and `SPARES_UNDERFLOW` (never a negative count).
pub fn record_install(
    book: &Raw,
    install: &Install<'_>,
    hasher: &dyn AssetHasher,
) -> AssetResult<Raw> {
    verify_book(book, hasher)?;
    let now_ms = check_ms(install.now_ms, "NOW_INVALID")?;
    let asset = list(book, "assets")
        .iter()
        .find(|a| ident(install.asset_id) && a.get("asset_id") == Some(install.asset_id))
        .ok_or(AssetError("UNKNOWN_ASSET"))?;
    let installed_ms = check_ms(install.installed_ms, "INSTALL_INVALID")?;
    if !ident_n(install.owner_ack, 64) || !scrub_findings(install.owner_ack, &[]).is_empty() {
        return Err(AssetError("OWNER_ACK_INVALID"));
    }
    let Raw::Bool(from_spares) = *install.from_spares else {
        return Err(AssetError("PART_INVALID"));
    };
    let part_id = match install.part_id {
        Raw::Null if from_spares => return Err(AssetError("PART_INVALID")),
        Raw::Null => Raw::text("unspecified"),
        p if ident(p) && scrub_findings(p, &[]).is_empty() => p.clone(),
        _ => return Err(AssetError("PART_INVALID")),
    };
    let qty = match install.quantity {
        Raw::Null => asset
            .get("installed_quantity")
            .and_then(Raw::as_int)
            .unwrap_or(0),
        q => check_quantity(q)?,
    };
    if qty < 1 {
        return Err(AssetError("BAD_QUANTITY"));
    }
    if installed_ms > now_ms + INSTALL_SKEW_MS {
        return Err(AssetError("INSTALL_IN_FUTURE"));
    }
    let mut entry = Raw::map(vec![
        ("asset_id", install.asset_id.clone()),
        ("installed_ms", Raw::Int(installed_ms)),
        ("part_id", part_id.clone()),
        ("quantity", Raw::Int(qty)),
        ("owner_ack", install.owner_ack.clone()),
        ("from_spares", Raw::Bool(from_spares)),
    ]);
    let probe = entry.as_map().unwrap_or_default().to_vec();
    let same = |e: &Raw| probe.iter().all(|(k, v)| e.get(k) == Some(v));
    if list(book, "replacements").iter().any(same) {
        return Ok(book.clone());
    }
    if current_install_ms(book, asset).is_some_and(|last| installed_ms <= last) {
        return Err(AssetError("TIME_BACKWARDS"));
    }
    let mut next = book.clone();
    if from_spares {
        let spares = list_mut(&mut next, "spares").ok_or_else(invalid)?;
        let held = spares
            .iter_mut()
            .find(|s| s.get("part_id") == Some(&part_id))
            .ok_or(AssetError("SPARES_UNDERFLOW"))?;
        let count = held.get("count").and_then(Raw::as_int).unwrap_or(0);
        if count < qty {
            return Err(AssetError("SPARES_UNDERFLOW"));
        }
        set(held, "count", Raw::Int(count - qty));
    }
    set(
        &mut entry,
        "prev",
        book.get("chain_head").cloned().unwrap_or(Raw::Null),
    );
    let digest = Raw::text(&entry_digest(&entry, hasher)?);
    set(&mut entry, "digest", digest.clone());
    list_mut(&mut next, "replacements")
        .ok_or_else(invalid)?
        .push(entry);
    set(&mut next, "chain_head", digest);
    verify_book(&next, hasher)?;
    Ok(next)
}

/// The book's canonical bytes and a newline, after [`verify_book`] (so a secret is never written).
///
/// # Errors
/// As [`verify_book`], or `CANONICAL_REFUSED`.
pub fn dump_book(book: &Raw, hasher: &dyn AssetHasher) -> AssetResult<Vec<u8>> {
    verify_book(book, hasher)?;
    let mut bytes = canonical(book)?;
    bytes.push(b'\n');
    Ok(bytes)
}
