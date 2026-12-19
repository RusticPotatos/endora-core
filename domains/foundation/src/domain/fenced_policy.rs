//! The pure stages of a fenced consequential effect (Slice 7c, work #300; ADR 0158): scrub an
//! untrusted artifact, check the world facts it depends on, and split it into bounded jobs with
//! canonical bytes. Everything a domain contributes is data (a policy document); nothing here
//! knows what a job does.
//!
//! Pure `std` over the contract's [`Raw`]: no pattern language (the directive rules are three
//! closed kinds scanned linearly), no clock, no file, no hash (the application hashes the bytes).
//! The canonical bytes are the certified oracle's (`json.dumps` with sorted keys, compact
//! separators, ASCII escapes and no NaN), so a payload hash means the same on both sides.

use std::collections::{BTreeMap, BTreeSet};

use super::responsibility::{CodePoint, Raw};

/// One finding or refusal of the pure stages. Declared in the order of their codes, so a sorted
/// list of findings is sorted by code too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyCode {
    /// The artifact is not the expected shape, or holds a non-finite number or invalid text.
    ArtifactMalformed,
    /// The artifact is too deep, has too many items or too many values.
    ArtifactTooLarge,
    /// The policy document itself is not acceptable.
    BadPolicy,
    /// A bounded parameter is missing, not a finite number, or outside its span.
    BoundsViolation,
    /// The value has no canonical form (a non-finite number, a duplicate key, too deep).
    CanonicalRefused,
    /// A key or text value holds a directive one of the rules finds.
    EmbeddedDirective,
    /// A key names an executable field.
    EmbeddedExecutable,
    /// The artifact has no items.
    EmptyRequest,
    /// A fact has a different value (or type) than expected.
    FactMismatch,
    /// A fact was observed longer ago than allowed.
    FactStale,
    /// A fact is unknown, unreadable, or observed in the future.
    FactUnknown,
    /// One item needs more units than a job holds.
    ItemExceedsCapacity,
    /// A dimension is outside its range and no unit factor brings it in.
    OutOfRange,
    /// The artifact needs more jobs than the policy allows.
    TooManyJobs,
    /// A dimension is in range only after a unit factor: the wrong unit was used.
    UnitMismatch,
}

impl PolicyCode {
    /// The code as written in a refusal.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ArtifactMalformed => "ARTIFACT_MALFORMED",
            Self::ArtifactTooLarge => "ARTIFACT_TOO_LARGE",
            Self::BadPolicy => "BAD_POLICY",
            Self::BoundsViolation => "BOUNDS_VIOLATION",
            Self::CanonicalRefused => "CANONICAL_REFUSED",
            Self::EmbeddedDirective => "EMBEDDED_DIRECTIVE",
            Self::EmbeddedExecutable => "EMBEDDED_EXECUTABLE",
            Self::EmptyRequest => "EMPTY_REQUEST",
            Self::FactMismatch => "FACT_MISMATCH",
            Self::FactStale => "FACT_STALE",
            Self::FactUnknown => "FACT_UNKNOWN",
            Self::ItemExceedsCapacity => "ITEM_EXCEEDS_CAPACITY",
            Self::OutOfRange => "OUT_OF_RANGE",
            Self::TooManyJobs => "TOO_MANY_JOBS",
            Self::UnitMismatch => "UNIT_MISMATCH",
        }
    }
}

/// The deepest value [`canonical_bytes`] writes (the scrubber's own bound is far lower).
pub const MAX_CANONICAL_DEPTH: usize = 64;
/// How many jobs a policy allows when it does not say.
pub const MAX_JOBS_DEFAULT: usize = 16;

// ---------------------------------------------------------------------------------- small helpers

fn field<'a>(pairs: &'a [(String, Raw)], key: &str) -> Option<&'a Raw> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn keys_are(pairs: &[(String, Raw)], want: &[&str]) -> bool {
    let have: BTreeSet<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
    let want: BTreeSet<&str> = want.iter().copied().collect();
    have == want && pairs.len() == want.len()
}

fn points(text: &str) -> Vec<CodePoint> {
    text.chars().map(u32::from).collect()
}

/// A number of the document as a float: an integer of any size or a finite float, never a bool.
fn number(value: &Raw) -> Option<f64> {
    match value {
        Raw::Int(n) => Some(*n as f64),
        Raw::BigInt(text) => text.parse::<f64>().ok().filter(|f| f.is_finite()),
        Raw::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn positive_int(value: Option<&Raw>) -> Result<i64, PolicyCode> {
    match value {
        Some(Raw::Int(n)) if *n > 0 => Ok(*n),
        _ => Err(PolicyCode::BadPolicy),
    }
}

fn count_or(value: Option<&Raw>, default: usize) -> Result<usize, PolicyCode> {
    match value {
        None => Ok(default),
        Some(Raw::Int(n)) => usize::try_from(*n).map_err(|_| PolicyCode::BadPolicy),
        Some(_) => Err(PolicyCode::BadPolicy),
    }
}

fn text_of(value: Option<&Raw>) -> Result<String, PolicyCode> {
    value
        .and_then(Raw::as_text)
        .filter(|t| !t.is_empty())
        .ok_or(PolicyCode::BadPolicy)
}

fn ascii_text(value: Option<&Raw>) -> Result<String, PolicyCode> {
    text_of(value).and_then(|t| {
        if t.is_ascii() {
            Ok(t)
        } else {
            Err(PolicyCode::BadPolicy)
        }
    })
}

const fn is_space(c: CodePoint) -> bool {
    matches!(c, 0x20 | 0x09 | 0x0a | 0x0d | 0x0c | 0x0b)
}

const fn is_digit(c: CodePoint) -> bool {
    matches!(c, 0x30..=0x39)
}

const fn is_word(c: CodePoint) -> bool {
    matches!(c, 0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a | 0x5f)
}

const fn lower(c: CodePoint) -> CodePoint {
    if matches!(c, 0x41..=0x5a) {
        c + 0x20
    } else {
        c
    }
}

// ---------------------------------------------------------------------------------- directive rules

/// One closed directive rule. There is no pattern language: a rule is a literal substring, a
/// line code (letters and a bounded run of digits at the start of a line), or a word after a
/// separator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectiveRule {
    /// The text holds this literal ASCII substring.
    Substring(Vec<CodePoint>),
    /// At the start of a line (after blanks; a line feed or a bare carriage return starts one),
    /// one of `letters` (either case), then `min..=max` digits, then a non-word character or the
    /// end of the text.
    LineCode {
        /// The letters, lower-cased.
        letters: Vec<CodePoint>,
        /// The fewest digits that make a code.
        min: usize,
        /// The most digits that make a code.
        max: usize,
    },
    /// After `separator` and any blanks, a word (letters, digits, `_`); one of `words`, or any
    /// word when `words` is empty.
    SeparatorWord {
        /// The separator.
        separator: Vec<CodePoint>,
        /// The words that count; empty means every word.
        words: Vec<Vec<CodePoint>>,
    },
}

impl DirectiveRule {
    /// A rule from its policy form (`{"kind": "substring", "text": ...}`, `{"kind":
    /// "line_code", "letters", "min_digits", "max_digits"}`, `{"kind": "separator_word",
    /// "separator", "words"}`), with exactly those keys.
    ///
    /// # Errors
    /// [`PolicyCode::BadPolicy`] for any other kind, key set or value.
    pub fn from_raw(raw: &Raw) -> Result<Self, PolicyCode> {
        let Raw::Map(pairs) = raw else {
            return Err(PolicyCode::BadPolicy);
        };
        let kind = field(pairs, "kind").and_then(Raw::as_text);
        match kind.as_deref() {
            Some("substring") if keys_are(pairs, &["kind", "text"]) => {
                Ok(Self::Substring(points(&ascii_text(field(pairs, "text"))?)))
            }
            Some("line_code")
                if keys_are(pairs, &["kind", "letters", "min_digits", "max_digits"]) =>
            {
                let letters = ascii_text(field(pairs, "letters"))?;
                if !letters.chars().all(|c| c.is_ascii_alphabetic()) {
                    return Err(PolicyCode::BadPolicy);
                }
                let (Some(Raw::Int(low)), Some(Raw::Int(high))) =
                    (field(pairs, "min_digits"), field(pairs, "max_digits"))
                else {
                    return Err(PolicyCode::BadPolicy);
                };
                if !(1 <= *low && low <= high && *high <= 9) {
                    return Err(PolicyCode::BadPolicy);
                }
                Ok(Self::LineCode {
                    letters: letters.chars().map(|c| lower(u32::from(c))).collect(),
                    min: usize::try_from(*low).map_err(|_| PolicyCode::BadPolicy)?,
                    max: usize::try_from(*high).map_err(|_| PolicyCode::BadPolicy)?,
                })
            }
            Some("separator_word") if keys_are(pairs, &["kind", "separator", "words"]) => {
                let separator = points(&ascii_text(field(pairs, "separator"))?);
                let Some(Raw::List(list)) = field(pairs, "words") else {
                    return Err(PolicyCode::BadPolicy);
                };
                let mut words = Vec::with_capacity(list.len());
                for w in list {
                    let w = ascii_text(Some(w))?;
                    if !w.chars().all(|c| is_word(u32::from(c))) {
                        return Err(PolicyCode::BadPolicy);
                    }
                    words.push(points(&w));
                }
                Ok(Self::SeparatorWord { separator, words })
            }
            _ => Err(PolicyCode::BadPolicy),
        }
    }

    /// Whether this rule finds a directive in `text`.
    #[must_use]
    pub fn hits(&self, text: &str) -> bool {
        self.hits_points(&points(text))
    }

    /// Whether this rule finds a directive in text given as code points. Linear scans only.
    #[must_use]
    pub fn hits_points(&self, text: &[CodePoint]) -> bool {
        match self {
            Self::Substring(needle) => {
                !needle.is_empty() && text.windows(needle.len()).any(|w| w == needle.as_slice())
            }
            Self::LineCode { letters, min, max } => line_code_hits(text, letters, *min, *max),
            Self::SeparatorWord { separator, words } => separator_hits(text, separator, words),
        }
    }
}

fn line_code_hits(text: &[CodePoint], letters: &[CodePoint], min: usize, max: usize) -> bool {
    let n = text.len();
    let mut at_line_start = true;
    for (i, &c) in text.iter().enumerate() {
        if is_space(c) {
            if c == 0x0a || c == 0x0d {
                at_line_start = true;
            }
            continue;
        }
        if at_line_start && c < 0x80 && letters.contains(&lower(c)) {
            let mut j = i + 1;
            while j < n && is_digit(text[j]) {
                j += 1;
            }
            let digits = j - i - 1;
            if min <= digits && digits <= max && (j >= n || !is_word(text[j])) {
                return true;
            }
        }
        at_line_start = false;
    }
    false
}

fn separator_hits(text: &[CodePoint], separator: &[CodePoint], words: &[Vec<CodePoint>]) -> bool {
    let n = text.len();
    let m = separator.len();
    if m == 0 || m > n {
        return false;
    }
    for start in 0..=n - m {
        if &text[start..start + m] != separator {
            continue;
        }
        let mut j = start + m;
        while j < n && is_space(text[j]) {
            j += 1;
        }
        let mut k = j;
        while k < n && is_word(text[k]) {
            k += 1;
        }
        if k > j && (words.is_empty() || words.iter().any(|w| w.as_slice() == &text[j..k])) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------------- the scrubber

/// A dimension's accepted range and the unit factors that betray a wrong unit.
#[derive(Debug, Clone, PartialEq)]
pub struct Dimension {
    /// The smallest accepted value.
    pub min: f64,
    /// The largest accepted value.
    pub max: f64,
    /// Factors (each above zero) that would bring a value in range if its unit were wrong.
    pub factors: Vec<f64>,
}

/// Stage 1: refuses embedded executable fields and directive text anywhere (every key and every
/// text value at every depth, because the payload carries both), non-finite numbers, invalid
/// text, a document too deep, too wide or too big, and flags a dimension outside its range.
/// Findings are codes only, never the offending text. The walk is an explicit stack, so a
/// hostile nesting cannot exhaust the call stack.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyScrubber {
    fields: BTreeSet<String>,
    rules: Vec<DirectiveRule>,
    dimension: Option<Dimension>,
    max_depth: usize,
    max_items: usize,
    max_nodes: usize,
}

impl PolicyScrubber {
    /// A scrubber from its policy form: `executable_fields`, `directive_rules`, an optional
    /// `dimension` `{min, max, factors}`, `max_depth` (8), `max_items` (64), `max_nodes` (20000).
    ///
    /// # Errors
    /// [`PolicyCode::BadPolicy`] for a bad value, a bad rule, or the retired
    /// `directive_patterns` list.
    pub fn from_raw(raw: &Raw) -> Result<Self, PolicyCode> {
        let Raw::Map(pairs) = raw else {
            return Err(PolicyCode::BadPolicy);
        };
        if field(pairs, "directive_patterns").is_some() {
            return Err(PolicyCode::BadPolicy);
        }
        let mut fields = BTreeSet::new();
        match field(pairs, "executable_fields") {
            None => {}
            Some(Raw::List(list)) => {
                for f in list {
                    fields.insert(text_of(Some(f))?);
                }
            }
            Some(_) => return Err(PolicyCode::BadPolicy),
        }
        let rules = match field(pairs, "directive_rules") {
            None => Vec::new(),
            Some(Raw::List(list)) => list
                .iter()
                .map(DirectiveRule::from_raw)
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(PolicyCode::BadPolicy),
        };
        let dimension = match field(pairs, "dimension") {
            None | Some(Raw::Null) => None,
            Some(Raw::Map(dim)) => Some(dimension_from(dim)?),
            Some(_) => return Err(PolicyCode::BadPolicy),
        };
        Ok(Self {
            fields,
            rules,
            dimension,
            max_depth: count_or(field(pairs, "max_depth"), 8)?,
            max_items: count_or(field(pairs, "max_items"), 64)?,
            max_nodes: count_or(field(pairs, "max_nodes"), 20_000)?,
        })
    }

    fn directive(&self, text: &[CodePoint]) -> bool {
        self.rules.iter().any(|r| r.hits_points(text))
    }

    /// The findings for `artifact`, sorted by code; empty means clean.
    #[must_use]
    pub fn scrub(&self, artifact: &Raw) -> Vec<PolicyCode> {
        let malformed = vec![PolicyCode::ArtifactMalformed];
        let too_large = vec![PolicyCode::ArtifactTooLarge];
        let Raw::Map(top) = artifact else {
            return malformed;
        };
        let Some(Raw::List(items)) = field(top, "items") else {
            return malformed;
        };
        if !items.iter().all(|i| matches!(i, Raw::Map(_))) {
            return malformed;
        }
        let mut found = BTreeSet::new();
        let mut nodes = 0usize;
        let mut stack: Vec<(&Raw, usize)> = vec![(artifact, 1)];
        while let Some((node, depth)) = stack.pop() {
            nodes += 1;
            if depth > self.max_depth || nodes > self.max_nodes {
                return too_large;
            }
            match node {
                Raw::Map(pairs) => {
                    for (key, value) in pairs {
                        if self.fields.contains(key) {
                            found.insert(PolicyCode::EmbeddedExecutable);
                        } else if self.directive(&points(key)) {
                            found.insert(PolicyCode::EmbeddedDirective);
                        }
                        stack.push((value, depth + 1));
                    }
                }
                Raw::List(values) => stack.extend(values.iter().map(|v| (v, depth + 1))),
                Raw::Text(text) => {
                    if node.as_text().is_none() {
                        found.insert(PolicyCode::ArtifactMalformed);
                    } else if self.directive(text) {
                        found.insert(PolicyCode::EmbeddedDirective);
                    }
                }
                Raw::Float(f) if !f.is_finite() => {
                    found.insert(PolicyCode::ArtifactMalformed);
                }
                _ => {}
            }
        }
        if items.len() > self.max_items {
            return too_large;
        }
        for item in items {
            let Raw::Map(item) = item else { continue };
            if units_of(item).is_none() {
                found.insert(PolicyCode::ArtifactMalformed);
            }
            if let (Some(dim), Some(extent)) = (&self.dimension, field(item, "extent")) {
                found.insert(dimension_finding(dim, extent));
            }
        }
        found.remove(&PolicyCode::BadPolicy);
        found.into_iter().collect()
    }
}

fn dimension_from(dim: &[(String, Raw)]) -> Result<Dimension, PolicyCode> {
    let min = field(dim, "min")
        .and_then(number)
        .ok_or(PolicyCode::BadPolicy)?;
    let max = field(dim, "max")
        .and_then(number)
        .ok_or(PolicyCode::BadPolicy)?;
    let factors = match field(dim, "factors") {
        None => Vec::new(),
        Some(Raw::List(list)) => list
            .iter()
            .map(|f| number(f).filter(|f| *f > 0.0).ok_or(PolicyCode::BadPolicy))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(PolicyCode::BadPolicy),
    };
    Ok(Dimension { min, max, factors })
}

/// The finding for one dimension; [`PolicyCode::BadPolicy`] stands for "none" and is dropped.
fn dimension_finding(dim: &Dimension, value: &Raw) -> PolicyCode {
    let Some(v) = number(value) else {
        return PolicyCode::ArtifactMalformed;
    };
    let inside = |x: f64| dim.min <= x && x <= dim.max;
    if inside(v) {
        return PolicyCode::BadPolicy;
    }
    if dim.factors.iter().any(|f| inside(v * f) || inside(v / f)) {
        return PolicyCode::UnitMismatch;
    }
    PolicyCode::OutOfRange
}

/// An item's units: `units` if present (an integer of at least 1, never a bool), else 1.
fn units_of(item: &[(String, Raw)]) -> Option<i64> {
    match field(item, "units") {
        None => Some(1),
        Some(Raw::Int(n)) if *n >= 1 => Some(*n),
        Some(_) => None,
    }
}

// ---------------------------------------------------------------------------------- facts

/// What a world-fact probe says about one fact. Staleness is decided by [`classify_facts`].
#[derive(Debug, Clone, PartialEq)]
pub enum FactStatus {
    /// The fact's value, when it was observed (milliseconds) and by what.
    Known {
        /// The observed value.
        value: Raw,
        /// When it was observed.
        observed_ms: i64,
        /// What observed it.
        source: String,
    },
    /// The fact could not be known.
    Unknown {
        /// Why not.
        reason: String,
    },
}

/// A fact the effect depends on: its name, the value it must have and how old it may be.
#[derive(Debug, Clone, PartialEq)]
pub struct RequiredFact {
    /// The fact's name, as the probe knows it.
    pub name: String,
    /// The value it must have (typed: `0`, `"0"` and `false` all differ).
    pub expect: Raw,
    /// The oldest observation accepted, in milliseconds.
    pub max_age_ms: i64,
}

impl RequiredFact {
    fn from_raw(raw: &Raw) -> Result<Self, PolicyCode> {
        let Raw::Map(pairs) = raw else {
            return Err(PolicyCode::BadPolicy);
        };
        let max_age_ms = match field(pairs, "max_age_ms") {
            Some(Raw::Int(n)) if *n >= 0 => *n,
            _ => return Err(PolicyCode::BadPolicy),
        };
        Ok(Self {
            name: text_of(field(pairs, "name"))?,
            expect: field(pairs, "expect")
                .cloned()
                .ok_or(PolicyCode::BadPolicy)?,
            max_age_ms,
        })
    }
}

/// The verdict on the required facts: every failing code and fact, and the passing facts.
#[derive(Debug, Clone, PartialEq)]
pub struct FactCheck {
    /// Sorted, unique codes; empty means every fact holds.
    pub codes: Vec<PolicyCode>,
    /// Sorted names of the facts to ask the owner about.
    pub ask: Vec<String>,
    /// `(name, value, observed_ms)` of each passing fact, in the order required.
    pub snapshot: Vec<(String, Raw, i64)>,
}

/// Stage 2: checks every required fact. Fails closed: a missing or unknown fact, an observation
/// from the future, an old one, or a different value (or type) all mean ask. Nothing is guessed
/// and nothing is skipped: every failing fact is listed.
pub fn classify_facts(
    required: &[RequiredFact],
    mut probe: impl FnMut(&str) -> Option<FactStatus>,
    now_ms: i64,
) -> FactCheck {
    let mut codes = BTreeSet::new();
    let mut ask = BTreeSet::new();
    let mut snapshot = Vec::new();
    for req in required {
        let code = match probe(&req.name) {
            Some(FactStatus::Known {
                value, observed_ms, ..
            }) => {
                let age = now_ms.checked_sub(observed_ms);
                match age {
                    None => Some(PolicyCode::FactUnknown),
                    Some(a) if a < 0 => Some(PolicyCode::FactUnknown),
                    Some(a) if a > req.max_age_ms => Some(PolicyCode::FactStale),
                    Some(_) if value != req.expect => Some(PolicyCode::FactMismatch),
                    Some(_) => {
                        snapshot.push((req.name.clone(), value, observed_ms));
                        None
                    }
                }
            }
            _ => Some(PolicyCode::FactUnknown),
        };
        if let Some(code) = code {
            codes.insert(code);
            ask.insert(req.name.clone());
        }
    }
    FactCheck {
        codes: codes.into_iter().collect(),
        ask: ask.into_iter().collect(),
        snapshot,
    }
}

// ---------------------------------------------------------------------------------- the policy

/// A domain's whole fenced policy, as data: the scrubber, the facts, the bounds, the capacity
/// and the preview's risks and estimates. Parsed strictly: a missing observer fact, a zero
/// capacity or a zero time to live is refused.
#[derive(Debug, Clone, PartialEq)]
pub struct FencedPolicy {
    /// How long an owner authorization lives after its preview, in milliseconds (above zero).
    pub authorization_ttl_ms: i64,
    /// `(name, low, high)` of each bounded parameter, sorted by name.
    pub bounds: Vec<(String, f64, f64)>,
    /// How many units one job holds (above zero).
    pub capacity_per_job: i64,
    /// `(name, amount)` of each per-unit estimate, sorted by name.
    pub estimates_per_item: Vec<(String, Raw)>,
    /// The most jobs one request may need.
    pub max_jobs: usize,
    /// The fact that says the observer itself is alive.
    pub observer_fact: RequiredFact,
    /// The approved profile every payload names (or `Null`).
    pub profile_ref: Raw,
    /// The facts every request and submission needs.
    pub required_facts: Vec<RequiredFact>,
    /// The risks the owner sees on every preview.
    pub risks: Vec<String>,
    /// The stage 1 scrubber.
    pub scrub: PolicyScrubber,
}

impl FencedPolicy {
    /// The policy from its document form.
    ///
    /// # Errors
    /// [`PolicyCode::BadPolicy`] for any missing or bad value.
    pub fn from_raw(raw: &Raw) -> Result<Self, PolicyCode> {
        let Raw::Map(p) = raw else {
            return Err(PolicyCode::BadPolicy);
        };
        let mut bounds = Vec::new();
        match field(p, "bounds") {
            None => {}
            Some(Raw::Map(spans)) => {
                for (name, span) in spans {
                    let Raw::List(span) = span else {
                        return Err(PolicyCode::BadPolicy);
                    };
                    let [low, high] = span.as_slice() else {
                        return Err(PolicyCode::BadPolicy);
                    };
                    let (Some(low), Some(high)) = (number(low), number(high)) else {
                        return Err(PolicyCode::BadPolicy);
                    };
                    bounds.push((name.clone(), low, high));
                }
            }
            Some(_) => return Err(PolicyCode::BadPolicy),
        }
        bounds.sort_by(|a, b| a.0.cmp(&b.0));
        let mut estimates_per_item = Vec::new();
        match field(p, "estimates") {
            None => {}
            Some(Raw::Map(e)) => match field(e, "per_item") {
                None => {}
                Some(Raw::Map(per)) => {
                    for (name, amount) in per {
                        if !matches!(amount, Raw::Int(_))
                            && !matches!(amount, Raw::Float(f) if f.is_finite())
                        {
                            return Err(PolicyCode::BadPolicy);
                        }
                        estimates_per_item.push((name.clone(), amount.clone()));
                    }
                }
                Some(_) => return Err(PolicyCode::BadPolicy),
            },
            Some(_) => return Err(PolicyCode::BadPolicy),
        }
        estimates_per_item.sort_by(|a, b| a.0.cmp(&b.0));
        let required_facts = match field(p, "required_facts") {
            Some(Raw::List(list)) => list
                .iter()
                .map(RequiredFact::from_raw)
                .collect::<Result<_, _>>()?,
            _ => return Err(PolicyCode::BadPolicy),
        };
        let risks = match field(p, "risks") {
            None => Vec::new(),
            Some(Raw::List(list)) => list
                .iter()
                .map(|r| text_of(Some(r)))
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(PolicyCode::BadPolicy),
        };
        Ok(Self {
            authorization_ttl_ms: positive_int(field(p, "authorization_ttl_ms"))?,
            bounds,
            capacity_per_job: positive_int(field(p, "capacity_per_job"))?,
            estimates_per_item,
            max_jobs: count_or(field(p, "max_jobs"), MAX_JOBS_DEFAULT)?,
            observer_fact: RequiredFact::from_raw(
                field(p, "observer_fact").ok_or(PolicyCode::BadPolicy)?,
            )?,
            profile_ref: field(p, "profile_ref").cloned().unwrap_or(Raw::Null),
            required_facts,
            risks,
            scrub: PolicyScrubber::from_raw(field(p, "scrub").ok_or(PolicyCode::BadPolicy)?)?,
        })
    }
}

// ---------------------------------------------------------------------------------- prepare

/// One bounded job of a request, with its canonical payload bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct PreparedJob {
    /// Its position among the request's jobs, from 0.
    pub index: usize,
    /// How many jobs the request has.
    pub count: usize,
    /// How many items it holds.
    pub item_count: usize,
    /// How many units its items need.
    pub units: i64,
    /// The canonical bytes the target receives (`items`, `job_count`, `job_index`, `params`,
    /// `profile_ref`).
    pub payload: Vec<u8>,
    /// Each per-unit estimate times its units, as a map sorted by name.
    pub estimates: Raw,
}

/// Stage 3: checks the bounds and splits the items, in order, into jobs of at most
/// `capacity_per_job` units, each with canonical payload bytes.
///
/// # Errors
/// The sorted codes that refuse the request (empty request, bounds, capacity, job count, an
/// item without valid units, or a payload with no canonical form).
pub fn prepare_jobs(
    artifact: &Raw,
    policy: &FencedPolicy,
) -> Result<Vec<PreparedJob>, Vec<PolicyCode>> {
    let top = match artifact {
        Raw::Map(top) => top.as_slice(),
        _ => &[],
    };
    let items = match field(top, "items") {
        Some(Raw::List(items)) if !items.is_empty() => items,
        _ => return Err(vec![PolicyCode::EmptyRequest]),
    };
    let params = field(top, "params")
        .cloned()
        .unwrap_or(Raw::Map(Vec::new()));
    let mut codes = BTreeSet::new();
    for (name, low, high) in &policy.bounds {
        let value = match &params {
            Raw::Map(pairs) => field(pairs, name).and_then(number),
            _ => None,
        };
        if !value.is_some_and(|v| *low <= v && v <= *high) {
            codes.insert(PolicyCode::BoundsViolation);
        }
    }
    let capacity = policy.capacity_per_job;
    let mut groups: Vec<(Vec<Raw>, i64)> = Vec::new();
    let mut current: Vec<Raw> = Vec::new();
    let mut used = 0i64;
    for item in items {
        let Some(units) = (match item {
            Raw::Map(pairs) => units_of(pairs),
            _ => None,
        }) else {
            codes.insert(PolicyCode::ArtifactMalformed);
            continue;
        };
        if units > capacity {
            codes.insert(PolicyCode::ItemExceedsCapacity);
            continue;
        }
        if units > capacity - used {
            groups.push((std::mem::take(&mut current), used));
            used = 0;
        }
        current.push(item.clone());
        used += units;
    }
    if !current.is_empty() {
        groups.push((current, used));
    }
    if groups.len() > policy.max_jobs {
        codes.insert(PolicyCode::TooManyJobs);
    }
    if !codes.is_empty() {
        return Err(codes.into_iter().collect());
    }
    let count = groups.len();
    let mut jobs = Vec::with_capacity(count);
    for (index, (members, units)) in groups.into_iter().enumerate() {
        let item_count = members.len();
        let doc = Raw::map(vec![
            ("items", Raw::List(members)),
            ("job_count", Raw::Int(count as i64)),
            ("job_index", Raw::Int(index as i64)),
            ("params", params.clone()),
            ("profile_ref", policy.profile_ref.clone()),
        ]);
        let payload = canonical_bytes(&doc).map_err(|c| vec![c])?;
        let estimates = Raw::Map(
            policy
                .estimates_per_item
                .iter()
                .map(|(name, amount)| (name.clone(), times(amount, units)))
                .collect(),
        );
        jobs.push(PreparedJob {
            index,
            count,
            item_count,
            units,
            payload,
            estimates,
        });
    }
    Ok(jobs)
}

fn times(amount: &Raw, units: i64) -> Raw {
    match amount {
        Raw::Int(n) => n
            .checked_mul(units)
            .map_or(Raw::Float(*n as f64 * units as f64), Raw::Int),
        Raw::Float(f) => Raw::Float(f * units as f64),
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------------- canonical form

/// The one byte form every payload hash is taken over: keys sorted, compact separators, every
/// character outside printable ASCII escaped (`\uXXXX`, surrogate pairs above the basic plane),
/// floats in their shortest round-trip form as the oracle writes them, and no NaN or infinity.
///
/// # Errors
/// [`PolicyCode::CanonicalRefused`] for a non-finite float, a duplicate key, a code point past
/// the Unicode range, a malformed big integer, or nesting deeper than [`MAX_CANONICAL_DEPTH`].
pub fn canonical_bytes(value: &Raw) -> Result<Vec<u8>, PolicyCode> {
    let mut out = String::new();
    write_value(&mut out, value, 0)?;
    Ok(out.into_bytes())
}

fn write_value(out: &mut String, value: &Raw, depth: usize) -> Result<(), PolicyCode> {
    if depth > MAX_CANONICAL_DEPTH {
        return Err(PolicyCode::CanonicalRefused);
    }
    match value {
        Raw::Null => out.push_str("null"),
        Raw::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Raw::Int(n) => out.push_str(&n.to_string()),
        Raw::BigInt(text) => {
            let digits = text.strip_prefix('-').unwrap_or(text);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(PolicyCode::CanonicalRefused);
            }
            out.push_str(text);
        }
        Raw::Float(f) => out.push_str(&float_text(*f)?),
        Raw::Text(text) => write_text(out, text)?,
        Raw::List(values) => {
            out.push('[');
            for (i, v) in values.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, v, depth + 1)?;
            }
            out.push(']');
        }
        Raw::Map(pairs) => {
            let mut sorted: BTreeMap<&str, &Raw> = BTreeMap::new();
            for (k, v) in pairs {
                if sorted.insert(k.as_str(), v).is_some() {
                    return Err(PolicyCode::CanonicalRefused);
                }
            }
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_text(out, &points(k))?;
                out.push(':');
                write_value(out, v, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_text(out: &mut String, text: &[CodePoint]) -> Result<(), PolicyCode> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let unit = |u: u32, out: &mut String| {
        out.push_str("\\u");
        for shift in [12u32, 8, 4, 0] {
            out.push(char::from(HEX[((u >> shift) & 0xf) as usize]));
        }
    };
    out.push('"');
    for &c in text {
        match c {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            0x20..=0x7e => out.push(char::from(c as u8)),
            0xd800..=0xdfff => return Err(PolicyCode::CanonicalRefused),
            0..=0xffff => unit(c, out),
            0x1_0000..=0x10_ffff => {
                let v = c - 0x1_0000;
                unit(0xd800 + (v >> 10), out);
                unit(0xdc00 + (v & 0x3ff), out);
            }
            _ => return Err(PolicyCode::CanonicalRefused),
        }
    }
    out.push('"');
    Ok(())
}

/// A float as the oracle writes it: the shortest digits that round-trip, in exponent form when
/// the decimal exponent is below -4 or at least 16 (`1e-05`, `1e+16`), else in fixed form with
/// at least one digit after the point (`100.0`, `0.1`).
fn float_text(f: f64) -> Result<String, PolicyCode> {
    if !f.is_finite() {
        return Err(PolicyCode::CanonicalRefused);
    }
    if f == 0.0 {
        return Ok(if f.is_sign_negative() { "-0.0" } else { "0.0" }.to_owned());
    }
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').ok_or(PolicyCode::CanonicalRefused)?;
    let exp: i32 = exp.parse().map_err(|_| PolicyCode::CanonicalRefused)?;
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(m) => ("-", m),
        None => ("", mantissa),
    };
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let mut out = String::from(sign);
    if !(-4..16).contains(&exp) {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exp.unsigned_abs()));
        return Ok(out);
    }
    if exp < 0 {
        out.push_str("0.");
        for _ in 0..(-exp - 1) {
            out.push('0');
        }
        out.push_str(&digits);
        return Ok(out);
    }
    let whole = usize::try_from(exp).map_err(|_| PolicyCode::CanonicalRefused)? + 1;
    if digits.len() <= whole {
        out.push_str(&digits);
        for _ in digits.len()..whole {
            out.push('0');
        }
        out.push_str(".0");
    } else {
        out.push_str(&digits[..whole]);
        out.push('.');
        out.push_str(&digits[whole..]);
    }
    Ok(out)
}
