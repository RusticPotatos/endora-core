//! The action planner: a named action, or a free-form call a model proposed, becomes one
//! canonical payload. Nothing here opens a connection.

use std::sync::Arc;

use endora_foundation::application::fenced::TransitionJob;
use endora_foundation::domain::fenced_policy::canonical_bytes;
use endora_foundation::domain::responsibility::Raw;

use super::grammar::{entity_id_ok, finite_in_range, word_ok};
use super::policy::HaPolicy;
use super::{HaError, HaResult};

/// Plans payloads under one policy. Refusals come in a fixed order: entity grammar, service
/// grammar, service allowlist (with the hard deny list), entity allowlist, the configured
/// action, then the parameters.
pub struct HaActionPlanner {
    policy: Arc<HaPolicy>,
}

impl HaActionPlanner {
    /// A planner under `policy`.
    #[must_use]
    pub fn new(policy: Arc<HaPolicy>) -> Self {
        Self { policy }
    }

    /// The job of a configured action with these parameters.
    ///
    /// # Errors
    /// `ACTION_UNKNOWN`, `PARAM_UNEXPECTED`, `PARAM_MISSING`, `PARAM_NOT_NUMBER`,
    /// `PARAM_NOT_FINITE`, `PARAM_OUT_OF_RANGE` or `PAYLOAD_REFUSED`.
    pub fn plan(&self, action: &str, params: &Raw) -> HaResult<TransitionJob> {
        let cfg = self
            .policy
            .action(action)
            .ok_or(HaError("ACTION_UNKNOWN"))?;
        let Raw::Map(pairs) = params else {
            return Err(HaError("PARAM_UNEXPECTED"));
        };
        if pairs
            .iter()
            .any(|(k, _)| cfg.param.as_deref() != Some(k.as_str()))
        {
            return Err(HaError("PARAM_UNEXPECTED"));
        }
        let mut data = vec![("entity_id".to_owned(), Raw::text(&cfg.entity_id))];
        let expect = match (&cfg.param, cfg.min, cfg.max) {
            (Some(param), Some(low), Some(high)) => {
                let given = params.get(param).ok_or(HaError("PARAM_MISSING"))?;
                let value = Raw::Float(finite_in_range(given, low, high)?);
                data.push((param.clone(), value.clone()));
                value
            }
            (Some(_), _, _) => return Err(HaError("PARAM_MISSING")),
            (None, _, _) => Raw::text(cfg.expect_value.as_deref().unwrap_or_default()),
        };
        let data = Raw::Map(data);
        let payload = canonical_bytes(&Raw::map(vec![
            ("action", Raw::text(action)),
            ("data", data.clone()),
            ("domain", Raw::text(&cfg.domain)),
            ("service", Raw::text(&cfg.service)),
        ]))
        .map_err(|_| HaError("PAYLOAD_REFUSED"))?;
        Ok(TransitionJob::new(
            action,
            &cfg.entity_id,
            payload,
            expect,
            data,
            cfg.requires.clone(),
        ))
    }

    /// The job of a free-form call, if it matches a configured action exactly.
    ///
    /// # Errors
    /// `ENTITY_ID_REFUSED`, `SERVICE_REFUSED`, `SERVICE_NOT_ALLOWLISTED`,
    /// `ENTITY_NOT_ALLOWLISTED`, `ACTION_NOT_CONFIGURED`, then as [`HaActionPlanner::plan`].
    pub fn plan_call(
        &self,
        entity_id: &str,
        domain: &str,
        service: &str,
        data: &Raw,
    ) -> HaResult<TransitionJob> {
        if !entity_id_ok(entity_id) {
            return Err(HaError("ENTITY_ID_REFUSED"));
        }
        if !word_ok(domain) || !word_ok(service) {
            return Err(HaError("SERVICE_REFUSED"));
        }
        if !self.policy.service_allowed(domain, service) {
            return Err(HaError("SERVICE_NOT_ALLOWLISTED"));
        }
        if !self.policy.readable_entity(entity_id) {
            return Err(HaError("ENTITY_NOT_ALLOWLISTED"));
        }
        let name = self
            .policy
            .actions()
            .find(|(_, c)| c.entity_id == entity_id && c.domain == domain && c.service == service)
            .map(|(name, _)| name.clone())
            .ok_or(HaError("ACTION_NOT_CONFIGURED"))?;
        self.plan(&name, data)
    }
}

impl core::fmt::Debug for HaActionPlanner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HaActionPlanner({:?})", self.policy)
    }
}
