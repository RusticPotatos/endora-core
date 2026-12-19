//! The owner policy: allowlists and bounds, all validated at construction. A bad entry refuses
//! the whole policy.

use std::collections::{BTreeMap, BTreeSet};

use endora_foundation::domain::fenced_policy::RequiredFact;
use endora_foundation::domain::responsibility::Raw;
use serde_json::Value;

use super::address::LocalHostUrl;
use super::grammar::{dns_host_ok, entity_id_ok, event_id_ok, text_ok, word_ok};
use super::{
    DEFAULT_LOOKAHEAD_S, DEFAULT_RENOTIFY_S, DENIED_SERVICE_DOMAINS, HaError, HaResult,
    MAX_FACT_AGE_MS, MIN_RENOTIFY_S, WINDOW_SLACK_S,
};

const MAX_BASE_EVENT_ID: usize = 27;
const MALFORMED: HaError = HaError("POLICY_MALFORMED");

/// One informational source: an entity whose alert state becomes one event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceCfg {
    /// The entity read.
    pub entity_id: String,
    /// The state that means an alert.
    pub alert_state: String,
    /// The state that means clear.
    pub clear_state: String,
    /// The freshness bound the domain check applies, in seconds.
    pub max_age_s: i64,
    /// The document schema name.
    pub schema: String,
    /// The forward window a bound responsibility must have at least, in seconds.
    pub lookahead_s: i64,
    /// The reminder bucket of a continuing alert, in seconds.
    pub renotify_s: i64,
    /// The base event id (at most 27 characters).
    pub event_id: String,
    /// The event title.
    pub title: String,
    /// The event venue.
    pub venue: String,
    /// The event city.
    pub city: String,
}

/// One named world fact: an entity's state or one numeric attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactCfg {
    /// The entity read.
    pub entity_id: String,
    /// The attribute, or `None` for the state.
    pub attribute: Option<String>,
    /// The oldest reading accepted, in milliseconds.
    pub max_age_ms: i64,
}

/// One configured action: one entity, one allowlisted service, at most one bounded parameter.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionCfg {
    /// The entity changed.
    pub entity_id: String,
    /// The service domain.
    pub domain: String,
    /// The service.
    pub service: String,
    /// The one parameter, if any.
    pub param: Option<String>,
    /// The parameter's lower bound.
    pub min: Option<f64>,
    /// The parameter's upper bound.
    pub max: Option<f64>,
    /// The state expected afterwards, for an action with no parameter.
    pub expect_value: Option<String>,
    /// The attribute read back, or `None` for the state.
    pub observe_attribute: Option<String>,
    /// The facts that must hold.
    pub requires: Vec<RequiredFact>,
}

/// The owner policy.
#[derive(Clone)]
pub struct HaPolicy {
    base_url: LocalHostUrl,
    read_entities: BTreeSet<String>,
    services: BTreeSet<(String, String)>,
    sources: BTreeMap<String, SourceCfg>,
    facts: BTreeMap<String, FactCfg>,
    actions: BTreeMap<String, ActionCfg>,
}

fn int_of(v: Option<&Value>) -> Option<i64> {
    v.filter(|v| v.is_i64() || v.is_u64())
        .and_then(Value::as_i64)
}

fn text_of(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|t| text_ok(t))
}

fn opt_word(v: Option<&Value>) -> HaResult<Option<String>> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if word_ok(s) => Ok(Some(s.clone())),
        Some(_) => Err(MALFORMED),
    }
}

fn entity_of(v: Option<&Value>) -> HaResult<String> {
    v.and_then(Value::as_str)
        .filter(|t| entity_id_ok(t))
        .map(str::to_owned)
        .ok_or(HaError("ENTITY_ID_REFUSED"))
}

fn service_pair(domain: Option<&Value>, service: Option<&Value>) -> HaResult<(String, String)> {
    match (
        domain.and_then(Value::as_str),
        service.and_then(Value::as_str),
    ) {
        (Some(d), Some(s)) if word_ok(d) && word_ok(s) => Ok((d.to_owned(), s.to_owned())),
        _ => Err(HaError("SERVICE_REFUSED")),
    }
}

fn age_ms(v: Option<&Value>) -> HaResult<i64> {
    int_of(v)
        .filter(|a| (1000..=MAX_FACT_AGE_MS).contains(a))
        .ok_or(MALFORMED)
}

fn items(v: Option<&Value>) -> HaResult<&[Value]> {
    match v {
        None => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        Some(_) => Err(MALFORMED),
    }
}

fn entries(v: Option<&Value>) -> HaResult<Vec<(&String, &Value)>> {
    match v {
        None => Ok(Vec::new()),
        Some(Value::Object(m)) => Ok(m.iter().collect()),
        Some(_) => Err(MALFORMED),
    }
}

impl HaPolicy {
    /// Validates a policy document, in one fixed order: the base URL and its host list, the
    /// readable entities, the services (a denied domain refuses the whole policy), then each
    /// source, fact and action.
    ///
    /// # Errors
    /// `POLICY_MALFORMED`, a URL code, `ENTITY_ID_REFUSED`, `SERVICE_REFUSED`,
    /// `POLICY_DENIED_SERVICE`, `POLICY_ENTITY_NOT_READABLE` or `POLICY_BOUNDS_INVALID`.
    pub fn from_json(doc: &Value) -> HaResult<Self> {
        let d = doc.as_object().ok_or(MALFORMED)?;
        let hosts: Vec<&str> = match d.get("lan_https_hosts") {
            None => Vec::new(),
            Some(Value::Array(list)) => list
                .iter()
                .map(|h| h.as_str().filter(|h| dns_host_ok(h)).ok_or(MALFORMED))
                .collect::<HaResult<_>>()?,
            Some(_) => return Err(MALFORMED),
        };
        let base_text = d
            .get("base_url")
            .and_then(Value::as_str)
            .ok_or(HaError("URL_SYNTAX"))?;
        let base_url = LocalHostUrl::parse(base_text, &hosts)?;
        let read_entities = items(d.get("read_entities"))?
            .iter()
            .map(|e| entity_of(Some(e)))
            .collect::<HaResult<BTreeSet<_>>>()?;
        let mut services = BTreeSet::new();
        for pair in items(d.get("services"))? {
            let [domain, service] = pair.as_array().map(Vec::as_slice).unwrap_or_default() else {
                return Err(MALFORMED);
            };
            let pair = service_pair(Some(domain), Some(service))?;
            if DENIED_SERVICE_DOMAINS.contains(&pair.0.as_str()) {
                return Err(HaError("POLICY_DENIED_SERVICE"));
            }
            services.insert(pair);
        }
        let mut policy = Self {
            base_url,
            read_entities,
            services,
            sources: BTreeMap::new(),
            facts: BTreeMap::new(),
            actions: BTreeMap::new(),
        };
        for (name, cfg) in entries(d.get("sources"))? {
            let source = policy.parse_source(name, cfg)?;
            policy.sources.insert(name.clone(), source);
        }
        for (name, cfg) in entries(d.get("facts"))? {
            let fact = policy.parse_fact(name, cfg)?;
            policy.facts.insert(name.clone(), fact);
        }
        for (name, cfg) in entries(d.get("actions"))? {
            let action = policy.parse_action(name, cfg)?;
            policy.actions.insert(name.clone(), action);
        }
        Ok(policy)
    }

    fn readable(&self, v: Option<&Value>) -> HaResult<String> {
        let entity = entity_of(v)?;
        if !self.read_entities.contains(&entity) {
            return Err(HaError("POLICY_ENTITY_NOT_READABLE"));
        }
        Ok(entity)
    }

    fn parse_source(&self, name: &str, cfg: &Value) -> HaResult<SourceCfg> {
        let cfg = cfg.as_object().filter(|_| word_ok(name)).ok_or(MALFORMED)?;
        let event = match cfg.get("event") {
            None => serde_json::Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(_) => return Err(MALFORMED),
        };
        let event_id = event
            .get("event_id")
            .and_then(Value::as_str)
            .filter(|t| event_id_ok(t, 40) && t.len() <= MAX_BASE_EVENT_ID)
            .ok_or(MALFORMED)?;
        let [Some(title), Some(venue), Some(city)] =
            ["title", "venue", "city"].map(|k| text_of(event.get(k)))
        else {
            return Err(MALFORMED);
        };
        let max_age_s = int_of(cfg.get("max_age_s"))
            .filter(|a| (1..=86_400).contains(a))
            .ok_or(MALFORMED)?;
        let schema = text_of(cfg.get("schema")).ok_or(MALFORMED)?;
        let (Some(alert_state), Some(clear_state)) = (
            text_of(cfg.get("alert_state")),
            text_of(cfg.get("clear_state")),
        ) else {
            return Err(MALFORMED);
        };
        let setting = |key: &str, default: i64| match cfg.get(key) {
            None => Some(default),
            v => int_of(v),
        };
        let (Some(lookahead_s), Some(renotify_s)) = (
            setting("lookahead_s", DEFAULT_LOOKAHEAD_S),
            setting("renotify_s", DEFAULT_RENOTIFY_S),
        ) else {
            return Err(MALFORMED);
        };
        if renotify_s < MIN_RENOTIFY_S || renotify_s + 2 * WINDOW_SLACK_S > lookahead_s {
            return Err(MALFORMED);
        }
        Ok(SourceCfg {
            entity_id: self.readable(cfg.get("entity_id"))?,
            alert_state: alert_state.to_owned(),
            clear_state: clear_state.to_owned(),
            max_age_s,
            schema: schema.to_owned(),
            lookahead_s,
            renotify_s,
            event_id: event_id.to_owned(),
            title: title.to_owned(),
            venue: venue.to_owned(),
            city: city.to_owned(),
        })
    }

    fn parse_fact(&self, name: &str, cfg: &Value) -> HaResult<FactCfg> {
        let cfg = cfg.as_object().filter(|_| word_ok(name)).ok_or(MALFORMED)?;
        let attribute = opt_word(cfg.get("attribute"))?;
        let max_age_ms = age_ms(cfg.get("max_age_ms"))?;
        Ok(FactCfg {
            entity_id: self.readable(cfg.get("entity_id"))?,
            attribute,
            max_age_ms,
        })
    }

    fn parse_action(&self, name: &str, cfg: &Value) -> HaResult<ActionCfg> {
        let cfg = cfg.as_object().filter(|_| word_ok(name)).ok_or(MALFORMED)?;
        let entity_id = self.readable(cfg.get("entity_id"))?;
        let (domain, service) = service_pair(cfg.get("domain"), cfg.get("service"))?;
        if DENIED_SERVICE_DOMAINS.contains(&domain.as_str())
            || !self.services.contains(&(domain.clone(), service.clone()))
        {
            return Err(HaError("POLICY_DENIED_SERVICE"));
        }
        let param = opt_word(cfg.get("param"))?;
        let observe_attribute = opt_word(cfg.get("observe_attribute"))?;
        let real = |key: &str| {
            cfg.get(key)
                .and_then(Value::as_f64)
                .filter(|f| f.is_finite())
        };
        let (min, max) = (real("min"), real("max"));
        if param.is_some() && !matches!((min, max), (Some(lo), Some(hi)) if lo < hi) {
            return Err(HaError("POLICY_BOUNDS_INVALID"));
        }
        let expect_value = text_of(cfg.get("expect_value")).map(str::to_owned);
        if param.is_none() && expect_value.is_none() {
            return Err(MALFORMED);
        }
        let mut requires = Vec::new();
        for req in items(cfg.get("requires"))? {
            let req = req.as_object().ok_or(MALFORMED)?;
            let name = req
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| self.facts.contains_key(*n))
                .ok_or(MALFORMED)?;
            let expect = text_of(req.get("expect")).ok_or(MALFORMED)?;
            requires.push(RequiredFact {
                name: name.to_owned(),
                expect: Raw::text(expect),
                max_age_ms: age_ms(req.get("max_age_ms"))?,
            });
        }
        Ok(ActionCfg {
            entity_id,
            domain,
            service,
            param,
            min,
            max,
            expect_value,
            observe_attribute,
            requires,
        })
    }

    /// The validated base URL.
    #[must_use]
    pub const fn base_url(&self) -> &LocalHostUrl {
        &self.base_url
    }

    /// Whether the entity may be read.
    #[must_use]
    pub fn readable_entity(&self, entity_id: &str) -> bool {
        self.read_entities.contains(entity_id)
    }

    /// Whether the service is allowlisted (and not in a denied domain).
    #[must_use]
    pub fn service_allowed(&self, domain: &str, service: &str) -> bool {
        !DENIED_SERVICE_DOMAINS.contains(&domain)
            && self
                .services
                .contains(&(domain.to_owned(), service.to_owned()))
    }

    /// A configured source.
    #[must_use]
    pub fn source(&self, name: &str) -> Option<&SourceCfg> {
        self.sources.get(name)
    }

    /// A configured fact.
    #[must_use]
    pub fn fact(&self, name: &str) -> Option<&FactCfg> {
        self.facts.get(name)
    }

    /// A configured action.
    #[must_use]
    pub fn action(&self, name: &str) -> Option<&ActionCfg> {
        self.actions.get(name)
    }

    /// Every configured action, by name.
    pub fn actions(&self) -> impl Iterator<Item = (&String, &ActionCfg)> {
        self.actions.iter()
    }

    /// Checks the binding of a source to a responsibility whose `lookahead_s` is `lookahead_s`
    /// (`None`: the compiled default). It must be at least the source's, or the compiled window
    /// filter would drop the source's events.
    ///
    /// # Errors
    /// `HA_SOURCE_NOT_CONFIGURED` or `BINDING_LOOKAHEAD_TOO_SMALL`.
    pub fn check_binding(&self, source: &str, lookahead_s: Option<i64>) -> HaResult<()> {
        let cfg = self
            .source(source)
            .ok_or(HaError("HA_SOURCE_NOT_CONFIGURED"))?;
        if lookahead_s.unwrap_or(DEFAULT_LOOKAHEAD_S) < cfg.lookahead_s {
            return Err(HaError("BINDING_LOOKAHEAD_TOO_SMALL"));
        }
        Ok(())
    }
}

impl core::fmt::Debug for HaPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "HaPolicy({} entities, {} services)",
            self.read_entities.len(),
            self.services.len()
        )
    }
}
