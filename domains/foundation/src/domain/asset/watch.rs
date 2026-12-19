//! The compiled informational watch over the asset document, and the source adapter that answers
//! with that document. The document check, the event validity, the compact body and the dedupe key
//! are the compiled responsibility contract's own (`source.rs`); this module only adds the window,
//! the venue/city filter of `step.rs` and revocation in Epoch seconds.

use std::collections::BTreeSet;

use super::evaluate::{Poll, evaluate};
use super::spec::validate_policy;
use super::{
    AssetError, AssetHasher, AssetProbe, AssetResult, DEFAULT_MAX_AGE_S, DOC_SCHEMA, Raw,
    SOURCE_NAME, check_ms,
};
use crate::domain::responsibility::{
    EventVersioner, SourceCheck, check_source, event_compact, event_key as compiled_key,
};

fn bad_event() -> AssetError {
    AssetError("BAD_EVENT")
}

/// The version of one event: the first 12 hex digits of the hash of its compiled compact body.
///
/// # Errors
/// `BAD_EVENT` unless the event has an integer `start_epoch` and text `status` and `title`.
pub fn event_version(event: &Raw, versioner: &dyn EventVersioner) -> AssetResult<String> {
    let body = event_compact(event).map_err(|_| bad_event())?;
    Ok(versioner.version(&body))
}

/// The compiled dedupe key `event_id:version` of one event.
///
/// # Errors
/// `BAD_EVENT` for an event without a text id or a compact body.
pub fn event_key(event: &Raw, versioner: &dyn EventVersioner) -> AssetResult<String> {
    let id = event
        .get("event_id")
        .and_then(Raw::as_text)
        .ok_or_else(bad_event)?;
    Ok(compiled_key(&id, &event_version(event, versioner)?))
}

/// A model of the compiled informational check (`step.rs`): the document must pass the compiled
/// `check_source` (else it is `schema_drift`, `stale` or `unreachable`, never a clear), only events
/// of the configured venue and city whose `start_epoch` is inside `[now, now + lookahead]` count,
/// each `id:version` key is delivered once, and a revoked responsibility does nothing.
#[derive(Debug, Clone)]
pub struct CompiledWatch {
    planned: BTreeSet<String>,
    lookahead_s: i64,
    max_age_s: i64,
    schema: &'static str,
    venue: Option<String>,
    city: Option<String>,
}

fn reply(result: &str, new_keys: &[String], n_window: usize, n_dropped: usize) -> Raw {
    let count = |n: usize| Raw::Int(i64::try_from(n).unwrap_or(i64::MAX));
    Raw::map(vec![
        ("result", Raw::text(result)),
        (
            "new_keys",
            Raw::List(new_keys.iter().map(|k| Raw::text(k)).collect()),
        ),
        ("n_window", count(n_window)),
        ("n_dropped", count(n_dropped)),
    ])
}

impl CompiledWatch {
    /// A watch with `lookahead_s`, the default freshness (3600 s), the asset document schema and no
    /// venue or city filter (a responsibility registered with `venue: None, city: None`).
    #[must_use]
    pub const fn new(lookahead_s: i64) -> Self {
        Self {
            planned: BTreeSet::new(),
            lookahead_s,
            max_age_s: DEFAULT_MAX_AGE_S,
            schema: DOC_SCHEMA,
            venue: None,
            city: None,
        }
    }

    /// The same watch filtered like `step.rs:read_source`: an event counts only when its venue
    /// (and city) equals the given one; `None` keeps every value.
    #[must_use]
    pub fn filtered(mut self, venue: Option<&str>, city: Option<&str>) -> Self {
        self.venue = venue.map(str::to_owned);
        self.city = city.map(str::to_owned);
        self
    }

    /// The compiled Epoch second from which a revocation at `revoked_ms` holds: the ceiling of
    /// `revoked_ms / 1000`. `now_s >= epoch` is then exactly `revoked_ms <= now_s * 1000`, so the
    /// millisecond book and the second-based compiled engine agree on every boundary.
    ///
    /// # Errors
    /// `REVOCATION_INVALID` for anything but an integer millisecond in `[0, 10^14]`.
    pub fn revocation_epoch(revoked_ms: &Raw) -> AssetResult<i64> {
        let ms = check_ms(revoked_ms, "REVOCATION_INVALID")?;
        Ok(ms.div_euclid(1000) + i64::from(ms.rem_euclid(1000) != 0))
    }

    fn keeps(&self, event: &Raw) -> bool {
        let matches = |key: &str, want: Option<&String>| {
            want.is_none_or(|w| event.get(key).is_some_and(|v| v.eq_text(w)))
        };
        matches("venue", self.venue.as_ref()) && matches("city", self.city.as_ref())
    }

    /// One tick at `now_s`: `{"result", "new_keys", "n_window", "n_dropped"}` with result `revoked`,
    /// a source reason, `no_events`, `notify` or `no_changes`.
    ///
    /// # Errors
    /// `REVOCATION_INVALID`; `BAD_EVENT` cannot happen for an event the compiled check accepted.
    pub fn tick(
        &mut self,
        doc: &Raw,
        now_s: i64,
        revoked_ms: &Raw,
        versioner: &dyn EventVersioner,
    ) -> AssetResult<Raw> {
        if *revoked_ms != Raw::Null && now_s >= Self::revocation_epoch(revoked_ms)? {
            return Ok(reply("revoked", &[], 0, 0));
        }
        let events = match check_source(doc, now_s, self.max_age_s, self.schema) {
            SourceCheck::Unknown(reason) => return Ok(reply(reason.name(), &[], 0, 0)),
            SourceCheck::Ok(events) => events,
        };
        let (now, lookahead) = (i128::from(now_s), i128::from(self.lookahead_s));
        let mut window: Vec<&Raw> = events
            .iter()
            .filter(|e| self.keeps(e))
            .filter(|e| {
                e.get("start_epoch")
                    .and_then(Raw::as_wide_int)
                    .is_some_and(|s| now <= s && s <= now + lookahead)
            })
            .collect();
        window.sort_by_key(|e| e.get("event_id").and_then(Raw::as_text).unwrap_or_default());
        let mut new: Vec<String> = Vec::new();
        for event in &window {
            let key = event_key(event, versioner)?;
            if !self.planned.contains(&key) && !new.contains(&key) {
                new.push(key);
            }
        }
        self.planned.extend(new.iter().cloned());
        let result = if window.is_empty() {
            "no_events"
        } else if new.is_empty() {
            "no_changes"
        } else {
            "notify"
        };
        Ok(reply(
            result,
            &new,
            window.len(),
            events.len() - window.len(),
        ))
    }
}

/// A `SourceFetcher` shaped adapter: it answers with the document of the compiled informational
/// watch, `["ok", {"schema", "generated_at", "events"}]`, or `["unreachable"]` for another source
/// name, or `["malformed"]` when the book or catalog is refused.
#[derive(Debug, Clone)]
pub struct AssetSource {
    book: Raw,
    catalog: Raw,
    policy: Raw,
    name: &'static str,
}

impl AssetSource {
    /// An adapter over `book` and `catalog` with `policy` (`None` or `Null` for the default).
    ///
    /// # Errors
    /// `POLICY_INVALID`.
    pub fn new(book: Raw, catalog: Raw, policy: Option<&Raw>) -> AssetResult<Self> {
        let policy = match policy {
            None | Some(Raw::Null) => super::spec::default_policy(),
            Some(p) => p.clone(),
        };
        validate_policy(&policy)?;
        Ok(Self {
            book,
            catalog,
            policy,
            name: SOURCE_NAME,
        })
    }

    /// One fetch at `poll.now_ms` (the poll's own policy is ignored: the adapter's holds).
    ///
    /// # Errors
    /// `NOW_INVALID`, `REVOCATION_INVALID`, `REVOKED` and `REGISTRY_UNREACHABLE`, decided before any
    /// probe call.
    pub fn fetch(
        &self,
        source_name: &Raw,
        poll: &Poll<'_>,
        probe: &dyn AssetProbe,
        hasher: &dyn AssetHasher,
    ) -> AssetResult<Raw> {
        if !source_name.eq_text(self.name) {
            return Ok(Raw::List(vec![Raw::text("unreachable")]));
        }
        let now_ms = check_ms(poll.now_ms, "NOW_INVALID")?;
        if *poll.revoked_ms != Raw::Null
            && check_ms(poll.revoked_ms, "REVOCATION_INVALID")? <= now_ms
        {
            return Err(AssetError("REVOKED"));
        }
        if *poll.registry_reachable != Raw::Bool(true) {
            return Err(AssetError("REGISTRY_UNREACHABLE"));
        }
        let inner = Poll {
            now_ms: poll.now_ms,
            policy: Some(&self.policy),
            revoked_ms: &Raw::Null,
            registry_reachable: &Raw::Bool(true),
        };
        let Ok(result) = evaluate(&self.book, &self.catalog, probe, &inner, hasher) else {
            return Ok(Raw::List(vec![Raw::text("malformed")]));
        };
        let doc = Raw::map(vec![
            ("schema", Raw::text(DOC_SCHEMA)),
            ("generated_at", Raw::Int(now_ms.div_euclid(1000))),
            (
                "events",
                result.get("events").cloned().unwrap_or(Raw::List(vec![])),
            ),
        ]);
        Ok(Raw::List(vec![Raw::text("ok"), doc]))
    }
}
