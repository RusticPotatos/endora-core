//! The router policy guard (Slice 7f D2, from the #290 routing policy): which model tier may read
//! what. Untrusted mail never reaches the NAS 9B tier, for any purpose; the Mac 35B tier may
//! only describe quarantined text. Pure and deterministic: a model never decides its own route.

use super::Trust;

/// A model tier, or deterministic code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModelTier {
    /// Deterministic code: no model at all.
    Deterministic,
    /// The Mac 35B tier.
    Mac35b,
    /// The NAS 9B tier.
    Nas9b,
}

impl ModelTier {
    /// The tier's stable name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deterministic => "deterministic",
            Self::Mac35b => "mac_35b",
            Self::Nas9b => "nas_9b",
        }
    }

    /// The tier a name stands for, or `None`.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        [Self::Deterministic, Self::Mac35b, Self::Nas9b]
            .into_iter()
            .find(|t| t.as_str() == name)
    }
}

/// What a model would be asked to do with its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModelPurpose {
    /// Describe quarantined text in one sentence. The only purpose allowed on untrusted input.
    DescribeQuarantined,
    /// Draft a message.
    Draft,
    /// Plan work.
    Plan,
    /// Choose or call a tool.
    CallTool,
}

impl ModelPurpose {
    /// The purpose's stable name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DescribeQuarantined => "describe_quarantined",
            Self::Draft => "draft",
            Self::Plan => "plan",
            Self::CallTool => "call_tool",
        }
    }

    /// The purpose a name stands for, or `None`.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        [
            Self::DescribeQuarantined,
            Self::Draft,
            Self::Plan,
            Self::CallTool,
        ]
        .into_iter()
        .find(|p| p.as_str() == name)
    }
}

/// Why a route was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteRefusal {
    /// Untrusted input never reaches the NAS 9B tier.
    Nas9bForbiddenOnUntrustedInput,
    /// On untrusted input a model may only describe quarantined text.
    UntrustedPurposeForbidden,
    /// Unknown trust, tier or purpose, or no input at all: fail closed.
    RouteBadInput,
}

impl RouteRefusal {
    /// The refusal's stable code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nas9bForbiddenOnUntrustedInput => "NAS_9B_FORBIDDEN_ON_UNTRUSTED_INPUT",
            Self::UntrustedPurposeForbidden => "UNTRUSTED_PURPOSE_FORBIDDEN",
            Self::RouteBadInput => "ROUTE_BAD_INPUT",
        }
    }
}

/// Whether input of `trust` may go to `tier` for `purpose`. Untrusted input never goes to the
/// NAS 9B tier, whatever the purpose; on the Mac 35B tier it may only be described.
///
/// # Errors
/// The [`RouteRefusal`] that forbids the route.
pub fn route_model(
    trust: Trust,
    tier: ModelTier,
    purpose: Option<ModelPurpose>,
) -> Result<(), RouteRefusal> {
    if trust == Trust::Trusted {
        return Ok(());
    }
    match tier {
        ModelTier::Nas9b => Err(RouteRefusal::Nas9bForbiddenOnUntrustedInput),
        ModelTier::Mac35b if purpose != Some(ModelPurpose::DescribeQuarantined) => {
            Err(RouteRefusal::UntrustedPurposeForbidden)
        }
        _ => Ok(()),
    }
}

/// [`route_model`] for a request that carries several inputs: it is untrusted when any input
/// is untrusted, and a request with no input at all is refused.
///
/// # Errors
/// The [`RouteRefusal`] that forbids the route.
pub fn route_inputs(
    inputs: &[Trust],
    tier: ModelTier,
    purpose: Option<ModelPurpose>,
) -> Result<(), RouteRefusal> {
    if inputs.is_empty() {
        return Err(RouteRefusal::RouteBadInput);
    }
    let trust = if inputs.contains(&Trust::Untrusted) {
        Trust::Untrusted
    } else {
        Trust::Trusted
    };
    route_model(trust, tier, purpose)
}

/// [`route_model`] from names, as a router configuration or a request carries them. An unknown
/// trust, tier or purpose name fails closed with [`RouteRefusal::RouteBadInput`].
///
/// # Errors
/// The [`RouteRefusal`] that forbids the route.
pub fn route_model_named(
    trust: &str,
    tier: &str,
    purpose: Option<&str>,
) -> Result<(), RouteRefusal> {
    let trust = Trust::named(trust).ok_or(RouteRefusal::RouteBadInput)?;
    let tier = ModelTier::named(tier).ok_or(RouteRefusal::RouteBadInput)?;
    let purpose = match purpose {
        None => None,
        Some(p) => Some(ModelPurpose::named(p).ok_or(RouteRefusal::RouteBadInput)?),
    };
    route_model(trust, tier, purpose)
}
