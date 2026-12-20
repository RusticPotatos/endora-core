//! The world-fact probe (`WorldFactProbe`): known only for a trusted, parseable, fresh state.

use std::sync::Arc;

use endora_foundation::application::ports::{ProbeFault, WorldFactProbe};
use endora_foundation::domain::fenced_policy::FactStatus;

use super::FUTURE_SKEW_MS;
use super::client::HaClient;
use super::grammar::stamp_ms;
use super::policy::HaPolicy;
use super::source::{get_state_doc, read_value};

/// The probe of every configured fact. Every doubt is unknown, so a precondition is never
/// guessed; the runtime judges staleness again on its own clock.
pub struct EntityFactProbe {
    client: Arc<HaClient>,
    policy: Arc<HaPolicy>,
}

impl EntityFactProbe {
    /// A probe reading through `client` under `policy`.
    #[must_use]
    pub fn new(client: Arc<HaClient>, policy: Arc<HaPolicy>) -> Self {
        Self { client, policy }
    }
}

fn unknown(reason: &str) -> FactStatus {
    FactStatus::Unknown {
        reason: reason.to_owned(),
    }
}

impl WorldFactProbe for EntityFactProbe {
    fn probe(&self, name: &str, now_ms: i64) -> Result<FactStatus, ProbeFault> {
        let Some(cfg) = self.policy.fact(name) else {
            return Ok(unknown("fact_not_configured"));
        };
        let obj = match get_state_doc(&self.client, &cfg.entity_id) {
            Ok(obj) => obj,
            Err(problem) => return Ok(unknown(problem.reason())),
        };
        let value = match read_value(&obj, cfg.attribute.as_deref()) {
            Ok(v) => v,
            Err(reason) => return Ok(unknown(reason)),
        };
        let Some(stamp) = obj
            .get("last_updated")
            .filter(|s| !matches!(s, endora_foundation::domain::responsibility::Raw::Null))
        else {
            return Ok(unknown("timestamp_missing"));
        };
        let Some(observed) = stamp.as_text().and_then(|t| stamp_ms(&t).ok()) else {
            return Ok(unknown("timestamp_unparseable"));
        };
        if observed > now_ms + FUTURE_SKEW_MS {
            return Ok(unknown("timestamp_future"));
        }
        if now_ms - observed > cfg.max_age_ms {
            return Ok(unknown("timestamp_stale"));
        }
        Ok(FactStatus::Known {
            value,
            observed_ms: observed,
            source: "ha-entity".to_owned(),
        })
    }
}

impl core::fmt::Debug for EntityFactProbe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "EntityFactProbe({:?})", self.client)
    }
}
