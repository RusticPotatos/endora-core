//! The informational source (`SourceFetcher`) and the one state read every adapter shares.

use std::sync::Arc;

use endora_foundation::application::ports::{FetchFault, FetchResult, SourceFetcher};
use endora_foundation::domain::responsibility::Raw;
use endora_foundation::infrastructure::{decode_document, sha256_hex};
use endora_kernel::Clock;

use super::client::HaClient;
use super::grammar::stamp_ms;
use super::policy::{HaPolicy, SourceCfg};
use super::{HaError, WINDOW_SLACK_S};

const STATE_UNAVAILABLE: &str = "unavailable";
const STATE_UNKNOWN: &str = "unknown";
const EVENT_SUFFIX_HEX: usize = 12;

/// Why one state read gave no object: unreachable (no usable answer) or malformed (an answer
/// that is not the entity's state object).
pub(super) enum ReadProblem {
    /// A transport fault or a status other than 200.
    Unreachable(&'static str),
    /// A wrong content type, bad JSON, or another entity's object.
    Malformed(&'static str),
}

impl ReadProblem {
    /// The fixed code.
    pub(super) const fn code(&self) -> &'static str {
        match self {
            Self::Unreachable(c) | Self::Malformed(c) => c,
        }
    }

    /// The probe's reason word for this problem: the code in lower case.
    pub(super) fn reason(&self) -> &'static str {
        match self.code() {
            "HA_STATUS" => "ha_status",
            "HA_CONTENT_TYPE" => "ha_content_type",
            "HA_JSON" => "ha_json",
            "HA_ENTITY_MISMATCH" => "ha_entity_mismatch",
            "HTTP_TIMEOUT" => "http_timeout",
            "HTTP_CONNECT_FAILED" => "http_connect_failed",
            "HTTP_RESET" => "http_reset",
            "HTTP_TRUNCATED" => "http_truncated",
            "HTTP_TOO_LARGE" => "http_too_large",
            "HTTP_REDIRECT_REFUSED" => "http_redirect_refused",
            "HTTP_TLS_NOT_MODELLED" => "http_tls_not_modelled",
            "HTTP_MALFORMED" => "http_malformed",
            _ => "token_refused",
        }
    }
}

/// One read of one entity: its decoded state object, or why not. The object must name the
/// entity asked for.
pub(super) fn get_state_doc(client: &HaClient, entity_id: &str) -> Result<Raw, ReadProblem> {
    let resp = client
        .get(&format!("/api/states/{entity_id}"))
        .map_err(|e: HaError| ReadProblem::Unreachable(e.code()))?;
    if resp.status != 200 {
        return Err(ReadProblem::Unreachable("HA_STATUS"));
    }
    if !resp.json {
        return Err(ReadProblem::Malformed("HA_CONTENT_TYPE"));
    }
    let obj = decode_document(&resp.body).map_err(|_| ReadProblem::Malformed("HA_JSON"))?;
    if obj.get("entity_id").and_then(Raw::as_text).as_deref() != Some(entity_id) {
        return Err(ReadProblem::Malformed("HA_ENTITY_MISMATCH"));
    }
    Ok(obj)
}

/// The state text, or one numeric attribute as a float, or the reason word why not.
#[allow(clippy::cast_precision_loss)]
pub(super) fn read_value(obj: &Raw, attribute: Option<&str>) -> Result<Raw, &'static str> {
    let state = match obj.get("state") {
        Some(Raw::Text(_)) => obj.get("state").and_then(Raw::as_text),
        _ => None,
    };
    let state = state.filter(|s| !s.is_empty()).ok_or("state_missing")?;
    if state == STATE_UNAVAILABLE {
        return Err("state_unavailable");
    }
    if state == STATE_UNKNOWN {
        return Err("state_unknown");
    }
    let Some(attribute) = attribute else {
        return Ok(Raw::text(&state));
    };
    let value = obj
        .get("attributes")
        .filter(|a| matches!(a, Raw::Map(_)))
        .and_then(|a| a.get(attribute))
        .ok_or("attribute_missing")?;
    match value {
        Raw::Int(i) => Ok(Raw::Float(*i as f64)),
        Raw::Float(f) if f.is_finite() => Ok(Raw::Float(*f)),
        Raw::Float(_) => Err("attribute_not_finite"),
        _ => Err("attribute_not_number"),
    }
}

/// The context id of a state object, if it is non-empty text.
pub(super) fn context_id(obj: &Raw) -> Option<String> {
    obj.get("context")
        .filter(|c| matches!(c, Raw::Map(_)))
        .and_then(|c| c.get("id"))
        .and_then(Raw::as_text)
        .filter(|id| !id.is_empty())
}

/// The one event of an active alert, shaped for the compiled window filter
/// `now <= start_epoch <= now + lookahead` (B1). Identity: the base id plus 12 hex of the
/// transition instant, so a new transition is a new event. Version: `start_epoch` is the end of
/// the current reminder bucket counted from the transition and kept at least
/// [`WINDOW_SLACK_S`] past `now_s`, so it stays still inside one bucket and moves once per
/// bucket.
#[must_use]
pub fn alert_event(cfg: &SourceCfg, changed_ms: i64, now_s: i64) -> Raw {
    let step = cfg.renotify_s.max(1);
    let changed_s = changed_ms.div_euclid(1000).max(0);
    let anchor = now_s + WINDOW_SLACK_S;
    let buckets = if changed_s >= anchor {
        0
    } else {
        let gap = u64::try_from(anchor - changed_s).unwrap_or(0);
        let per = u64::try_from(step).unwrap_or(1);
        i64::try_from(gap.div_ceil(per)).unwrap_or(0)
    };
    let suffix = &sha256_hex(changed_ms.to_string().as_bytes())[..EVENT_SUFFIX_HEX];
    Raw::map(vec![
        ("event_id", Raw::text(&format!("{}-{suffix}", cfg.event_id))),
        ("title", Raw::text(&cfg.title)),
        ("venue", Raw::text(&cfg.venue)),
        ("city", Raw::text(&cfg.city)),
        ("start_epoch", Raw::Int(changed_s + buckets * step)),
        ("status", Raw::text("scheduled")),
    ])
}

/// The `SourceFetcher` of one configured entity per source. A fresh clear state is an empty
/// event list; a fresh alert state is one event ([`alert_event`]); an unavailable, unknown,
/// missing or unexpected state is unreachable, never a clear; an unusable stamp, a
/// `last_changed` after `last_updated` or a bad body is malformed. The poll instant comes from
/// the injected clock.
pub struct EntityStateSource {
    client: Arc<HaClient>,
    policy: Arc<HaPolicy>,
    clock: Arc<dyn Clock + Send + Sync>,
}

impl EntityStateSource {
    /// A source reading through `client` under `policy`, polling at `clock`'s instant.
    #[must_use]
    pub fn new(
        client: Arc<HaClient>,
        policy: Arc<HaPolicy>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        Self {
            client,
            policy,
            clock,
        }
    }
}

fn transport_fault(code: &str) -> FetchFault {
    match code {
        "HTTP_TIMEOUT" => FetchFault::Timeout,
        "HTTP_CONNECT_FAILED" => FetchFault::Connect,
        "HTTP_REDIRECT_REFUSED" => FetchFault::RedirectRefused,
        "HTTP_TOO_LARGE" => FetchFault::TooLarge,
        "HTTP_TLS_NOT_MODELLED" => FetchFault::UrlRefused,
        "HA_STATUS" => FetchFault::Status,
        _ => FetchFault::Transport,
    }
}

impl SourceFetcher for EntityStateSource {
    fn fetch(&self, source: &str) -> FetchResult {
        let Some(cfg) = self.policy.source(source) else {
            return FetchResult::Unreachable(FetchFault::NotConfigured);
        };
        let obj = match get_state_doc(&self.client, &cfg.entity_id) {
            Ok(obj) => obj,
            Err(ReadProblem::Unreachable(code)) => {
                return FetchResult::Unreachable(transport_fault(code));
            }
            Err(ReadProblem::Malformed("HA_CONTENT_TYPE")) => {
                return FetchResult::Malformed(FetchFault::ContentType);
            }
            Err(ReadProblem::Malformed(_)) => {
                return FetchResult::Malformed(FetchFault::DocumentNotObject);
            }
        };
        let state = match obj.get("state") {
            Some(Raw::Text(_)) => obj.get("state").and_then(Raw::as_text),
            _ => None,
        };
        let usable = state
            .as_deref()
            .is_some_and(|s| s == cfg.alert_state || s == cfg.clear_state);
        if !usable {
            return FetchResult::Unreachable(FetchFault::Status);
        }
        let Some(updated) = obj.get("last_updated").and_then(Raw::as_text) else {
            return FetchResult::Malformed(FetchFault::DocumentNotObject);
        };
        let changed = match obj.get("last_changed") {
            Some(Raw::Text(_)) => obj.get("last_changed").and_then(Raw::as_text),
            _ => None,
        };
        let stamps = stamp_ms(&updated).and_then(|u| {
            let c = changed.as_deref().map_or(Ok(u), stamp_ms)?;
            Ok((u, c))
        });
        let Ok((updated_ms, changed_ms)) = stamps else {
            return FetchResult::Malformed(FetchFault::DocumentNotObject);
        };
        if changed_ms > updated_ms {
            return FetchResult::Malformed(FetchFault::DocumentNotObject);
        }
        let mut events = Vec::new();
        if state.as_deref() == Some(cfg.alert_state.as_str()) {
            let now_s = self.clock.now().unix_millis().div_euclid(1000);
            events.push(alert_event(cfg, changed_ms, now_s));
        }
        FetchResult::Document(Raw::map(vec![
            ("schema", Raw::text(&cfg.schema)),
            ("generated_at", Raw::Int(updated_ms.div_euclid(1000))),
            ("events", Raw::List(events)),
        ]))
    }
}

impl core::fmt::Debug for EntityStateSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "EntityStateSource({:?})", self.client)
    }
}
