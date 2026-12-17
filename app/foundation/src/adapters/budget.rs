//! The view budget of an adapter line (ADR 0154 amendment 2, work #240 Slice 2b).
//!
//! An adapter answers with facts the owner's line declares, and what Core stores is one of a
//! countable set of views. This module counts them exactly, refuses a line whose views could
//! carry more than 64 bits when the config is read, keeps every int inside the range the owner
//! wrote, and puts the facts in declaration order so the order an adapter chose says nothing.
//!
//! The count: every fact is optional, so a fact of width `w` (an int range, 2 for a bool, the
//! list length for a word) contributes `w + 1` states and `P` is their product. An ok answer is
//! one of `P` assignments; a partial needs at least one fact and names one of four buckets, so
//! `(P - 1) * 4` more. `N = 5P - 4`, and a line is admitted iff `N <= 2^64`. Every step is a
//! checked `u128` operation: an overflow is a refusal, never a wrap, and no float is used.

use endora_foundation::domain::{Fact, FactValue};

use super::{AdapterLine, FactDecl, FactKind, check_words, plain_name};

/// The most views a line may allow: a true 64-bit bound.
const LIMIT: u128 = 1 << 64;

/// The inclusive signed 64-bit range an int fact may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntRange {
    pub lo: i64,
    pub hi: i64,
}

impl IntRange {
    /// A bare `int`: every `i64`.
    pub const FULL: Self = Self {
        lo: i64::MIN,
        hi: i64::MAX,
    };

    /// How many values the range holds, `1 ..= 2^64` (0 for a reversed range, which no line holds).
    #[must_use]
    pub fn width(self) -> u128 {
        u128::try_from(i128::from(self.hi) - i128::from(self.lo) + 1).unwrap_or(0)
    }

    #[must_use]
    pub fn contains(self, v: i64) -> bool {
        (self.lo..=self.hi).contains(&v)
    }
}

/// More than `2^128` states: the exact count does not fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overflow;

/// Why a range spec is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeError {
    /// Not `<lo>..<hi>` with two canonical whole numbers.
    Shape,
    /// `lo` is above `hi`.
    Empty,
    /// An endpoint is not a signed 64-bit number.
    Outside,
}

/// A canonical decimal: `0`, or an optional `-` and a digit 1 to 9 and more digits. No `+`, no
/// leading zero, no `-0`, no space, no `_`.
fn number(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    s == "0"
        || (digits.starts_with(|c: char| ('1'..='9').contains(&c))
            && digits.chars().all(|c| c.is_ascii_digit()))
}

/// Reads the text after `int:`: `<lo>..<hi>`, both inclusive.
///
/// # Errors
/// [`RangeError`] saying what is wrong; the shape is judged before the size.
pub fn parse_range(spec: &str) -> Result<IntRange, RangeError> {
    let (lo, hi) = spec.split_once("..").ok_or(RangeError::Shape)?;
    if !number(lo) || !number(hi) {
        return Err(RangeError::Shape);
    }
    let lo: i64 = lo.parse().map_err(|_| RangeError::Outside)?;
    let hi: i64 = hi.parse().map_err(|_| RangeError::Outside)?;
    if lo > hi {
        return Err(RangeError::Empty);
    }
    Ok(IntRange { lo, hi })
}

/// The owner's sentence for a refused range (`at()` adds the config line).
pub(super) fn range_error(family: &str, name: &str, e: RangeError) -> String {
    let what = match e {
        RangeError::Shape => "must be <lo>..<hi>, two whole numbers",
        RangeError::Empty => "is empty: lo is above hi",
        RangeError::Outside => "is outside signed 64-bit whole numbers",
    };
    format!("adapter {family}: fact {name} range {what}")
}

fn width_of(kind: &FactKind) -> u128 {
    match kind {
        FactKind::Int(r) => r.width(),
        FactKind::Bool => 2,
        FactKind::Word(words) => u128::try_from(words.len()).unwrap_or(u128::MAX),
    }
}

/// `N = 5P - 4`: the views an adapter can give for these facts. For a word list with distinct
/// entries it is exact; a repeated entry is counted as written, so it is an upper bound.
///
/// # Errors
/// [`Overflow`] when `P` or `5P` does not fit in `u128`.
pub fn view_states(facts: &[FactDecl]) -> Result<u128, Overflow> {
    let mut p: u128 = 1;
    for f in facts {
        let factor = width_of(&f.kind).checked_add(1).ok_or(Overflow)?;
        p = p.checked_mul(factor).ok_or(Overflow)?;
    }
    p.checked_mul(5)
        .and_then(|x| x.checked_sub(4))
        .ok_or(Overflow)
}

/// `ceil(log2 n)` for `n >= 2`, in whole bits.
fn ceil_log2(n: u128) -> u32 {
    128 - (n - 1).leading_zeros()
}

/// Everything about a line that does not need the filesystem: at least one fact, plain unique
/// names, legal word lists, `lo <= hi` for every int, and the budget. Called when the config line
/// is parsed and again by `Adapters::load`, so a line built by hand gets the same checks.
///
/// # Errors
/// A sentence for the owner naming the adapter.
pub fn validate_line(line: &AdapterLine) -> Result<u128, String> {
    let family = &line.family;
    if line.facts.is_empty() {
        return Err(format!(
            "adapter {family}: declare at least one fact=<name>:<type>"
        ));
    }
    for (i, d) in line.facts.iter().enumerate() {
        if !plain_name(&d.name) || line.facts[..i].iter().any(|x| x.name == d.name) {
            return Err(format!(
                "adapter {family}: fact name `{}` is not a plain name or is repeated",
                d.name
            ));
        }
        match &d.kind {
            FactKind::Int(r) if r.lo > r.hi => {
                return Err(range_error(family, &d.name, RangeError::Empty));
            }
            FactKind::Word(words) => check_words(family, &d.name, words)?,
            FactKind::Int(_) | FactKind::Bool => {}
        }
    }
    let advice =
        "give each int a range (fact=<name>:int:<lo>..<hi>), drop a fact, or split the line";
    match view_states(&line.facts) {
        Ok(n) if n <= LIMIT => Ok(n),
        Ok(n) => Err(format!(
            "adapter {family}: its facts allow about 2^{} different answers (more than 2^64): {advice}",
            ceil_log2(n)
        )),
        Err(Overflow) => Err(format!(
            "adapter {family}: its facts allow more than 2^128 different answers (more than 2^64): {advice}"
        )),
    }
}

/// The facts in declaration order (a stable sort): an undeclared fact, which Core refuses with
/// one closed sentence and never keeps, goes last in answer order. What an adapter chose to put
/// first carries nothing.
#[must_use]
pub fn canonical(decl: &[FactDecl], mut facts: Vec<Fact>) -> Vec<Fact> {
    facts.sort_by_key(|f| {
        decl.iter()
            .position(|d| d.name == f.name)
            .unwrap_or(usize::MAX)
    });
    facts
}

/// Whether every int fact the line declares with a range lies inside it. A fact that is not
/// declared, or whose type is not the declared one, is left to Core's closed contract check.
#[must_use]
pub fn in_range(decl: &[FactDecl], facts: &[Fact]) -> bool {
    facts.iter().all(|f| {
        match (
            &f.value,
            decl.iter().find(|d| d.name == f.name).map(|d| &d.kind),
        ) {
            (FactValue::Int(v), Some(FactKind::Int(r))) => r.contains(*v),
            _ => true,
        }
    })
}
