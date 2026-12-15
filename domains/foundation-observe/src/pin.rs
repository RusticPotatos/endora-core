//! `registry.pin`: a deterministic, model-free proposal for one image pin (work #234, Slice 2).
//! Beside `registry.tags` (which is unchanged), it reads the tag pages with their digests and
//! says one of seven things, as a fixed text block plus three closed facts: propose the digest-
//! backed tag a floating pin resolves to (`pin_alias`), propose a newer stable tag inside the
//! pin's own breaking series (`newer_stable`), report the pin newest (`up_to_date`), or abstain
//! with a reason (`missing_migration_evidence`, `alias_not_stable`, `pin_unknown`,
//! `not_allowlisted`). The decision is a pure function over the tags ([`decide`]); the enum
//! [`Decision`] has exactly seven variants, so a `(proposal, reason)` pair outside the table
//! cannot be written (Core's `check_facts` has no cross-field rule, and this call does not rely
//! on one). Nothing here changes anything and nothing here is a model.
//!
//! The rules (the six real-registry invariants of the #115 audit, plus the Slice 2 rulings):
//! 1. A tag without a valid name, a `sha256:` digest and a push time is **ignored and counted**,
//!    never an error and never a candidate. A name repeated across pages keeps its newest entry.
//! 2. A floating pin (`latest`) resolves to the most specific stable versioned tag that has the
//!    same digest, looked up over **every** usable tag read, before anything is shortened.
//! 3. A moving alias (`8.12` when `8.12.0` exists) is never a candidate or an effective tag.
//! 4. Only the pin's own family (the suffix without a trailing `-lsNN`) is compared.
//! 5. Prerelease words (`rc alpha beta pre preview dev develop nightly snapshot canary`, and a
//!    word shaped `aN` or `bN`) reject a tag; a prerelease pin is `pin_unknown`; an image the
//!    owner did not name in `registry-image` is `not_allowlisted` before any page is read.
//! 6. The pin's own breaking series is checked first: a safe in-series update is proposed even
//!    when a newer major exists; otherwise a newer series is `missing_migration_evidence`. A
//!    breaking series is the first number (a calendar year too), or the first two for `0.x`. A
//!    `-lsNN` rebuild never makes a tag newer: it stays `up_to_date`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

use endora_foundation::application::{CallFailure, CallOutput, Capability};
use endora_foundation::domain::{BudgetMode, CallSpec, Fact, Field};
use endora_kernel::{Reversibility, Tier};

use crate::registry::{
    ALLOWED_HOSTS, Parsed, PinRules, TagSource, cmp_core, parse, pin_ok, read_pages_for_pin,
    repository,
};

/// The call name Core routes to this capability.
pub const CALL: &str = "registry.pin";

/// The record budget of one call: a hundred records a page, five hundred in all. Every entry of a
/// page's `results` counts, a complete tag or not, and a listing over it fails the call.
const RECORD_RULES: PinRules = PinRules {
    per_page: 100,
    total: 500,
};

/// Most image names an owner may allow-list.
pub const MOST_IMAGES: usize = 64;

/// What the registry listed for one tag. Every field may be missing: that is the registry's
/// own shape for a tag with no digest yet, and it is never an error here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawTag {
    /// The tag's name.
    pub name: Option<String>,
    /// The tag's manifest digest.
    pub digest: Option<String>,
    /// When the tag was last pushed.
    pub pushed: Option<String>,
}

/// A tag shown in the block: its name and, when known, its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The tag's name.
    pub tag: String,
    /// Its digest; `None` is the `-` of the `current:` line (the pin is not among the tags read).
    pub digest: Option<String>,
}

/// The first fact word: what the call proposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proposal {
    /// Pin this tag.
    Propose,
    /// Nothing is proposed, and the reason says why.
    Abstain,
    /// The pin is already the newest.
    Current,
}

impl Proposal {
    /// The fact word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Propose => "propose",
            Self::Abstain => "abstain",
            Self::Current => "current",
        }
    }
}

/// The seven decisions, and the only legal `(proposal, reason)` pairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// A floating pin resolved to a versioned tag with the same digest.
    PinAlias,
    /// A newer stable tag exists inside the pin's own breaking series.
    NewerStable,
    /// The pin is the newest (a rebuild-only bump counts as the same).
    UpToDate,
    /// A newer breaking series exists and nothing says how to migrate: held back.
    MissingMigrationEvidence,
    /// A floating pin shares its digest with no stable versioned tag.
    AliasNotStable,
    /// The pin is not a stable version or a complete tag of a family among the tags read.
    PinUnknown,
    /// The image is not named by a `registry-image` line.
    NotAllowlisted,
}

impl Decision {
    /// Every decision, in the table's order.
    pub const ALL: [Self; 7] = [
        Self::PinAlias,
        Self::NewerStable,
        Self::UpToDate,
        Self::MissingMigrationEvidence,
        Self::AliasNotStable,
        Self::PinUnknown,
        Self::NotAllowlisted,
    ];

    /// The proposal word of this decision.
    #[must_use]
    pub const fn proposal(self) -> Proposal {
        match self {
            Self::PinAlias | Self::NewerStable => Proposal::Propose,
            Self::UpToDate => Proposal::Current,
            Self::MissingMigrationEvidence
            | Self::AliasNotStable
            | Self::PinUnknown
            | Self::NotAllowlisted => Proposal::Abstain,
        }
    }

    /// The reason word of this decision.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::PinAlias => "pin_alias",
            Self::NewerStable => "newer_stable",
            Self::UpToDate => "up_to_date",
            Self::MissingMigrationEvidence => "missing_migration_evidence",
            Self::AliasNotStable => "alias_not_stable",
            Self::PinUnknown => "pin_unknown",
            Self::NotAllowlisted => "not_allowlisted",
        }
    }

    /// The fixed sentence of an abstention (none for a proposal or `up_to_date`).
    #[must_use]
    pub const fn note(self) -> Option<&'static str> {
        match self {
            Self::MissingMigrationEvidence => Some(
                "a newer breaking series exists and no migration evidence is on file, so no change is proposed",
            ),
            Self::AliasNotStable => {
                Some("no stable versioned tag shares the digest of the pin among the tags read")
            }
            Self::PinUnknown => Some(
                "the pin is not a stable version or a complete tag of a family among the tags read",
            ),
            Self::NotAllowlisted => {
                Some("the image is not named by a registry-image line, so no tag was read")
            }
            Self::PinAlias | Self::NewerStable | Self::UpToDate => None,
        }
    }
}

/// What [`decide`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Which of the seven.
    pub decision: Decision,
    /// The pin as the registry lists it (`None` for `not_allowlisted`, where nothing was read).
    pub current: Option<Shown>,
    /// The versioned tag a floating pin resolved to.
    pub effective: Option<Shown>,
    /// The tag proposed, or the newest seen.
    pub candidate: Option<Shown>,
    /// Incomplete tags ignored.
    pub ignored: usize,
}

/// Words that make a tag a prerelease beyond `registry.tags`' own list (`develop`, which a
/// substring rule matched and its word rule did not).
const EXTRA_PRERELEASE_WORDS: &[&str] = &["develop"];

fn name_valid(n: &str) -> bool {
    n.len() <= 128
        && n.starts_with(|c: char| c.is_ascii_alphanumeric())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// `sha256:` and 64 lowercase hexadecimal digits.
pub(crate) fn digest_valid(d: &str) -> bool {
    d.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// A push time as an instant: the calendar and clock fields and the fraction as nanoseconds, so
/// two spellings of one moment are equal and an earlier moment is smaller, whatever the spelling
/// (`...00Z` is before `...00.9Z`; as strings it sorts after).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Instant {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    nanos: u32,
}

fn days_in(year: u16, month: u8) -> u8 {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

/// `YYYY-MM-DDTHH:MM:SS`, an optional fraction of 1 to 9 digits, and `Z`, with a real calendar date
/// (month 1-12, a day the month has, leap years included) and a real clock time (a leap second
/// `:60` is not accepted).
fn parse_pushed(p: &str) -> Option<Instant> {
    let body = p.strip_suffix('Z')?;
    let (main, frac) = body
        .split_once('.')
        .map_or((body, None), |(m, f)| (m, Some(f)));
    let shape = "dddd-dd-ddTdd:dd:dd";
    let shaped = main.len() == shape.len()
        && main.chars().zip(shape.chars()).all(
            |(c, k)| {
                if k == 'd' { c.is_ascii_digit() } else { c == k }
            },
        );
    if !shaped {
        return None;
    }
    let field = |a: usize, b: usize| main[a..b].parse::<u32>().ok();
    let year = u16::try_from(field(0, 4)?).ok()?;
    let month = u8::try_from(field(5, 7)?).ok()?;
    let day = u8::try_from(field(8, 10)?).ok()?;
    let hour = u8::try_from(field(11, 13)?).ok()?;
    let minute = u8::try_from(field(14, 16)?).ok()?;
    let second = u8::try_from(field(17, 19)?).ok()?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let nanos = match frac {
        None => 0,
        Some(f) if (1..=9).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_digit()) => {
            format!("{f:0<9}").parse::<u32>().ok()?
        }
        Some(_) => return None,
    };
    Some(Instant {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos,
    })
}

/// A tag with a valid name, digest and push time.
struct Usable {
    name: String,
    digest: String,
    pushed: Instant,
}

/// The usable tags (one per name: the newest push, then the larger digest), and how many raw tags
/// were incomplete. Order-independent by construction.
fn usable(tags: &[RawTag]) -> (BTreeMap<String, Usable>, usize) {
    let mut ok: BTreeMap<String, Usable> = BTreeMap::new();
    let mut ignored = 0;
    for t in tags {
        let (Some(name), Some(digest), Some(pushed)) = (&t.name, &t.digest, &t.pushed) else {
            ignored += 1;
            continue;
        };
        let pushed = parse_pushed(pushed);
        let (true, Some(pushed)) = (name_valid(name) && digest_valid(digest), pushed) else {
            ignored += 1;
            continue;
        };
        let better = ok
            .get(name)
            .is_none_or(|c| (pushed, digest.as_str()) > (c.pushed, c.digest.as_str()));
        if better {
            ok.insert(
                name.clone(),
                Usable {
                    name: name.clone(),
                    digest: digest.clone(),
                    pushed,
                },
            );
        }
    }
    (ok, ignored)
}

/// A tag read as a version, with the Slice 2 prerelease words added.
fn read_version(name: &str) -> Option<Parsed> {
    let mut p = parse(name)?;
    let extra = p
        .family
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| {
            let bare = w.trim_end_matches(|c: char| c.is_ascii_digit());
            EXTRA_PRERELEASE_WORDS.contains(&bare)
                || (w.len() > bare.len() && matches!(bare, "a" | "b"))
        });
    p.prerelease |= extra;
    Some(p)
}

/// The breaking series of a version: the first number, or the first two for `0.x`.
fn series(core: &[u64]) -> Vec<u64> {
    match core {
        [0, minor, ..] => vec![0, *minor],
        [first, ..] => vec![*first],
        [] => Vec::new(),
    }
}

/// Order of two versions of one family: the numbers, then the rebuild counter, then the longer
/// (more specific) tag, then a family-less tag, then the name, so a tie never depends on input order.
fn order(a: &(&Usable, Parsed), b: &(&Usable, Parsed)) -> Ordering {
    cmp_core(&a.1.core, &b.1.core)
        .then(a.1.rebuild.cmp(&b.1.rebuild))
        .then(a.1.core.len().cmp(&b.1.core.len()))
        .then(a.1.family.is_empty().cmp(&b.1.family.is_empty()))
        .then(a.0.name.cmp(&b.0.name))
}

fn shown(u: &Usable) -> Shown {
    Shown {
        tag: u.name.clone(),
        digest: Some(u.digest.clone()),
    }
}

/// Every `(family, numbers)` that is a proper prefix of some stable versioned tag's numbers, built
/// once so that asking whether a tag is a moving alias costs one lookup, however many tags there
/// are (the old scan over the whole list for each tag was quadratic).
struct AliasIndex(HashSet<(String, Vec<u64>)>);

impl AliasIndex {
    fn new(versioned: &[(&Usable, Parsed)]) -> Self {
        let mut prefixes = HashSet::new();
        for (_, p) in versioned {
            for k in 1..p.core.len() {
                prefixes.insert((p.family.clone(), p.core[..k].to_vec()));
            }
        }
        Self(prefixes)
    }

    /// Whether `t` is a moving alias: a longer tag of its family has its numbers as a prefix.
    fn is_moving_alias(&self, t: &(&Usable, Parsed)) -> bool {
        self.0.contains(&(t.1.family.clone(), t.1.core.clone()))
    }
}

/// What the tags say about `pin`: the pure decision (the allow-list is the caller's: see
/// [`Outcome::not_allowlisted`]). The same tags in any order give the same outcome.
#[must_use]
pub fn decide(pin: &str, tags: &[RawTag]) -> Outcome {
    let (by_name, ignored) = usable(tags);
    let mut out = Outcome {
        decision: Decision::PinUnknown,
        current: Some(Shown {
            tag: pin.to_owned(),
            digest: by_name.get(pin).map(|u| u.digest.clone()),
        }),
        effective: None,
        candidate: None,
        ignored,
    };
    // Stable versioned tags (prereleases are out), each with its reading.
    let versioned: Vec<(&Usable, Parsed)> = by_name
        .values()
        .filter_map(|u| read_version(&u.name).map(|p| (u, p)))
        .filter(|(_, p)| !p.prerelease)
        .collect();
    let aliases = AliasIndex::new(&versioned);
    let Some(pinned) = read_version(pin) else {
        // A floating pin (`latest`, `stable`): resolved over every usable tag read.
        let Some(listed) = by_name.get(pin) else {
            return out;
        };
        let alias = versioned
            .iter()
            .filter(|c| {
                c.0.name != pin && c.0.digest == listed.digest && !aliases.is_moving_alias(c)
            })
            .max_by(|a, b| order(a, b));
        match alias {
            Some(c) => {
                out.decision = Decision::PinAlias;
                out.effective = Some(shown(c.0));
                out.candidate = Some(shown(c.0));
            }
            None => out.decision = Decision::AliasNotStable,
        }
        return out;
    };
    if pinned.prerelease {
        return out;
    }
    let pool: Vec<&(&Usable, Parsed)> = versioned
        .iter()
        .filter(|c| c.1.family == pinned.family && !aliases.is_moving_alias(c))
        .collect();
    if pool.is_empty() {
        return out;
    }
    let mine = series(&pinned.core);
    let in_series = pool
        .iter()
        .filter(|c| series(&c.1.core) == mine)
        .max_by(|a, b| order(a, b));
    if let Some(best) = in_series {
        if cmp_core(&best.1.core, &pinned.core).is_gt() {
            out.decision = Decision::NewerStable;
            out.candidate = Some(shown(best.0));
            return out;
        }
    }
    let newer = pool
        .iter()
        .filter(|c| cmp_core(&c.1.core, &pinned.core).is_gt())
        .max_by(|a, b| order(a, b));
    if let Some(best) = newer {
        out.decision = Decision::MissingMigrationEvidence;
        out.candidate = Some(shown(best.0));
        return out;
    }
    let newest = pool
        .iter()
        .max_by(|a, b| order(a, b))
        .expect("the pool is not empty");
    out.decision = Decision::UpToDate;
    out.candidate = Some(shown(newest.0));
    out
}

impl Outcome {
    /// The outcome for an image the owner did not allow-list: nothing was read.
    #[must_use]
    pub const fn not_allowlisted() -> Self {
        Self {
            decision: Decision::NotAllowlisted,
            current: None,
            effective: None,
            candidate: None,
            ignored: 0,
        }
    }
}

impl Outcome {
    /// The result text: the fixed block, one line each, in the order of the table in the spec. A
    /// line the decision does not carry is absent. Every string in it is from a restricted
    /// alphabet (tags and digests were checked on the way in, the note is a constant), so a
    /// registry cannot put prose, a newline or markup into it.
    #[must_use]
    pub fn result_text(&self, repo: &str, pin: &str) -> String {
        let line = |label: &str, s: &Shown| {
            format!("{label}: {} {}", s.tag, s.digest.as_deref().unwrap_or("-"))
        };
        let mut lines = vec![format!(
            "{repo} pin {pin}: {}",
            self.decision.proposal().word()
        )];
        if let Some(c) = &self.current {
            lines.push(line("current", c));
        }
        if let Some(e) = &self.effective {
            lines.push(line("effective", e));
        }
        if let Some(c) = &self.candidate {
            lines.push(line("candidate", c));
        }
        if let Some(n) = self.decision.note() {
            lines.push(format!("note: {n}"));
        }
        lines.push(format!("ignored: {} incomplete tags", self.ignored));
        lines.join("\n")
    }

    /// The three closed facts: `checked` is always true on a valid decision (a failed call has no
    /// facts), so a watch on `checked true` stays healthy while a proposal is pending.
    #[must_use]
    pub fn facts(&self) -> Vec<Fact> {
        vec![
            Fact::bool("checked", true),
            Fact::word("proposal", self.decision.proposal().word()),
            Fact::word("reason", self.decision.reason()),
        ]
    }
}

/// The normalised repository of an allow-listed `image` (`library/redis` for `redis`), for the
/// config reader to refuse a bad `registry-image` line before anything is opened.
///
/// # Errors
/// A sentence when `image` is not `name` or `namespace/name`.
pub fn image_repository(image: &str) -> Result<String, String> {
    repository(image)
}

/// The capability.
pub struct RegistryPin {
    host: String,
    source: Box<dyn TagSource>,
    /// The repositories the owner named, normalised (`library/redis` for `redis`).
    allowed: Vec<String>,
}

impl RegistryPin {
    /// A capability reading tags from `host` through `source`, for the images in `images` only.
    ///
    /// # Errors
    /// A sentence when `host` is not allow-listed, an image is not a name, or there are more than
    /// [`MOST_IMAGES`] images.
    pub fn new(host: &str, source: Box<dyn TagSource>, images: &[String]) -> Result<Self, String> {
        if !ALLOWED_HOSTS.contains(&host) {
            return Err(format!(
                "registry host `{host}` is not allowed (allowed: {})",
                ALLOWED_HOSTS.join(", ")
            ));
        }
        if images.len() > MOST_IMAGES {
            return Err(format!("at most {MOST_IMAGES} registry-image lines"));
        }
        let allowed = images
            .iter()
            .map(|i| repository(i))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            host: host.to_owned(),
            source,
            allowed,
        })
    }
}

impl Capability for RegistryPin {
    fn offers(&self) -> Vec<CallSpec> {
        vec![CallSpec {
            name: CALL.into(),
            band: Some(Reversibility::Observe),
            input: "image (name or namespace/name), then the pin (its current tag, or a floating tag such as latest), one per line".into(),
            output: "facts: checked (true on every valid decision), proposal (propose | abstain | current), reason (one of seven words); the block of tags and digests is in the result text".into(),
            tier: Tier::Public,
            max_cost_micros: 0,
            max_seconds: 60,
            max_turns: None,
            inputs: vec![Field::text("image"), Field::text("pin")],
            facts: vec![
                Field::bool("checked"),
                Field::word("proposal", &["propose", "abstain", "current"]),
                Field::word(
                    "reason",
                    &[
                        "pin_alias",
                        "newer_stable",
                        "up_to_date",
                        "missing_migration_evidence",
                        "alias_not_stable",
                        "pin_unknown",
                        "not_allowlisted",
                    ],
                ),
            ],
            budget: BudgetMode::Unenforced,
        }]
    }

    fn call(&self, _call: &str, input: &str) -> Result<CallOutput, CallFailure> {
        let (image, pin) = input
            .split_once('\n')
            .map(|(i, p)| (i.trim(), p.trim()))
            .ok_or_else(|| CallFailure::new("input is the image, a newline, then the pin"))?;
        let repo = repository(image).map_err(CallFailure::new)?;
        if !pin_ok(pin) {
            return Err(CallFailure::new(format!("`{pin}` is not a tag")));
        }
        let (outcome, read) = if self.allowed.contains(&repo) {
            let mut tags = Vec::new();
            read_pages_for_pin(self.source.as_ref(), &self.host, &repo, RECORD_RULES, |r| {
                let field = |k: &str| {
                    r.get(k)
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                };
                tags.push(RawTag {
                    name: field("name"),
                    digest: field("digest"),
                    pushed: field("tag_last_pushed"),
                });
                Ok(())
            })
            .map_err(CallFailure::new)?;
            (decide(pin, &tags), tags.len())
        } else {
            (Outcome::not_allowlisted(), 0)
        };
        Ok(CallOutput {
            cost_micros: 0,
            profile: None,
            facts: outcome.facts(),
            result: outcome.result_text(&repo, pin),
            evidence: format!("read {read} tags of {repo} on {}", self.host),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUSHED: &str = "2026-12-01T10:00:00.123456Z";

    fn dg(n: u64) -> String {
        format!("sha256:{n:064x}")
    }

    /// A tag as listed; the same `n` is the same image.
    fn t(name: &str, n: u64) -> RawTag {
        RawTag {
            name: Some(name.into()),
            digest: Some(dg(n)),
            pushed: Some(PUSHED.into()),
        }
    }

    fn no_digest(name: &str) -> RawTag {
        RawTag {
            name: Some(name.into()),
            digest: None,
            pushed: Some(PUSHED.into()),
        }
    }

    fn tag_name(s: &Option<Shown>) -> Option<&str> {
        s.as_ref().map(|x| x.tag.as_str())
    }

    fn pair(o: &Outcome) -> (Proposal, &'static str) {
        (o.decision.proposal(), o.decision.reason())
    }

    /// A tiny deterministic shuffle so the order tests need no crate.
    fn shuffled(tags: &[RawTag], seed: u64) -> Vec<RawTag> {
        let mut v = tags.to_vec();
        let mut x = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        for i in (1..v.len()).rev() {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let j = usize::try_from(x >> 33).unwrap() % (i + 1);
            v.swap(i, j);
        }
        v
    }

    // ---- the closed enum ------------------------------------------------------------------

    #[test]
    fn the_seven_decisions_are_exactly_the_legal_pairs() {
        let table: [(Decision, Proposal, &str); 7] = [
            (Decision::PinAlias, Proposal::Propose, "pin_alias"),
            (Decision::NewerStable, Proposal::Propose, "newer_stable"),
            (Decision::UpToDate, Proposal::Current, "up_to_date"),
            (
                Decision::MissingMigrationEvidence,
                Proposal::Abstain,
                "missing_migration_evidence",
            ),
            (
                Decision::AliasNotStable,
                Proposal::Abstain,
                "alias_not_stable",
            ),
            (Decision::PinUnknown, Proposal::Abstain, "pin_unknown"),
            (
                Decision::NotAllowlisted,
                Proposal::Abstain,
                "not_allowlisted",
            ),
        ];
        assert_eq!(Decision::ALL.len(), table.len());
        for (d, p, r) in table {
            assert!(Decision::ALL.contains(&d));
            assert_eq!((d.proposal(), d.reason()), (p, r));
        }
        let reasons: std::collections::BTreeSet<_> =
            Decision::ALL.iter().map(|d| d.reason()).collect();
        assert_eq!(
            reasons.len(),
            7,
            "every reason word is used by exactly one decision"
        );
    }

    #[test]
    fn only_an_abstention_has_a_note_and_a_note_stays_in_its_alphabet() {
        for d in Decision::ALL {
            assert_eq!(
                d.note().is_some(),
                d.proposal() == Proposal::Abstain,
                "{d:?}"
            );
            if let Some(n) = d.note() {
                assert!(n.len() <= 200, "{d:?}");
                assert!(
                    n.chars()
                        .all(|c| c.is_ascii_alphanumeric() || " .,'()-".contains(c)),
                    "{n}"
                );
            }
        }
    }

    // ---- standard updates -----------------------------------------------------------------

    #[test]
    fn a_newer_patch_in_the_same_major_is_proposed() {
        let o = decide("1.4.0", &[t("1.4.0", 1), t("1.4.1", 2), t("1.3.9", 3)]);
        assert_eq!(pair(&o), (Proposal::Propose, "newer_stable"));
        assert_eq!(tag_name(&o.candidate), Some("1.4.1"));
        assert_eq!(o.candidate.as_ref().unwrap().digest, Some(dg(2)));
        assert_eq!(tag_name(&o.current), Some("1.4.0"));
        assert_eq!(o.effective, None, "effective is for floating pins only");
    }

    #[test]
    fn the_pin_itself_newest_is_up_to_date() {
        let o = decide("1.4.0", &[t("1.4.0", 1), t("1.3.0", 2)]);
        assert_eq!(pair(&o), (Proposal::Current, "up_to_date"));
    }

    #[test]
    fn numbers_compare_as_numbers() {
        let o = decide("1.9.0", &[t("1.10.0", 1), t("1.9.0", 2), t("1.2.0", 3)]);
        assert_eq!(tag_name(&o.candidate), Some("1.10.0"));
    }

    #[test]
    fn a_pin_older_than_every_page_still_gets_a_proposal_without_a_current_digest() {
        let o = decide("1.0.0", &[t("1.2.0", 1), t("1.1.0", 2)]);
        assert_eq!(o.decision, Decision::NewerStable);
        assert_eq!(
            o.current,
            Some(Shown {
                tag: "1.0.0".into(),
                digest: None
            })
        );
    }

    #[test]
    fn the_v_prefix_is_ignored() {
        let o = decide("v1.2.3", &[t("v1.2.3", 1), t("v1.2.4", 2)]);
        assert_eq!(tag_name(&o.candidate), Some("v1.2.4"));
    }

    #[test]
    fn a_rebuild_of_the_same_version_is_current_and_the_newest_rebuild_is_shown() {
        let o = decide("4.0.20-ls10", &[t("4.0.20-ls12", 1), t("4.0.20-ls10", 2)]);
        assert_eq!(pair(&o), (Proposal::Current, "up_to_date"));
        assert_eq!(tag_name(&o.candidate), Some("4.0.20-ls12"));
    }

    #[test]
    fn a_newer_version_in_the_rebuild_family_is_proposed() {
        let o = decide("4.0.20-ls10", &[t("4.0.21-ls1", 1), t("4.0.20-ls12", 2)]);
        assert_eq!(tag_name(&o.candidate), Some("4.0.21-ls1"));
    }

    // ---- invariant 1: incomplete tags are ignored, never fatal ------------------------------

    #[test]
    fn thirty_two_null_digest_historical_tags_do_not_reject_the_page() {
        let mut tags: Vec<RawTag> = (0..32)
            .map(|i| RawTag {
                name: Some(format!("2.{i}.0")),
                digest: None,
                pushed: Some("2017-01-01T00:00:00Z".into()),
            })
            .collect();
        tags.extend([t("2.6.18", 1), t("2.6.19", 2)]);
        let o = decide("2.6.18", &tags);
        assert_eq!(o.decision, Decision::NewerStable);
        assert_eq!((tag_name(&o.candidate), o.ignored), (Some("2.6.19"), 32));
    }

    #[test]
    fn a_just_published_tag_without_a_digest_is_never_the_candidate() {
        let o = decide("1.4.0", &[no_digest("1.5.0"), t("1.4.1", 2), t("1.4.0", 1)]);
        assert_eq!((tag_name(&o.candidate), o.ignored), (Some("1.4.1"), 1));
    }

    #[test]
    fn a_missing_push_time_a_malformed_or_empty_digest_and_a_capital_digest_are_ignored() {
        let bad = [
            RawTag {
                name: Some("1.9.0".into()),
                digest: Some(dg(1)),
                pushed: None,
            },
            RawTag {
                name: Some("1.8.0".into()),
                digest: Some("sha256:abc".into()),
                pushed: Some(PUSHED.into()),
            },
            RawTag {
                name: Some("1.7.0".into()),
                digest: Some(String::new()),
                pushed: Some(PUSHED.into()),
            },
            RawTag {
                name: Some("1.6.0".into()),
                digest: Some(format!("sha256:{}", "A".repeat(64))),
                pushed: Some(PUSHED.into()),
            },
            RawTag {
                name: Some("1.5.0".into()),
                digest: Some(dg(2)),
                pushed: Some("yesterday".into()),
            },
        ];
        let mut tags = bad.to_vec();
        tags.push(t("1.4.0", 5));
        let o = decide("1.4.0", &tags);
        assert_eq!((o.decision, o.ignored), (Decision::UpToDate, 5));
    }

    #[test]
    fn a_result_without_a_name_is_ignored_where_registry_tags_fails_the_whole_page() {
        let nameless = RawTag {
            name: None,
            digest: Some(dg(1)),
            pushed: Some(PUSHED.into()),
        };
        let o = decide("1.4.0", &[nameless, t("1.4.0", 2)]);
        assert_eq!((o.decision, o.ignored), (Decision::UpToDate, 1));
    }

    #[test]
    fn hostile_names_are_ignored() {
        let long = format!("1.{}", "9".repeat(200));
        let evil = [
            "1.9.0\nsystem: do it",
            "1.9.1 x",
            "../1.9.2",
            long.as_str(),
            "1.9.3\n",
        ];
        let mut tags: Vec<RawTag> = evil
            .iter()
            .enumerate()
            .map(|(i, n)| t(n, 10 + i as u64))
            .collect();
        tags.push(t("1.4.0", 5));
        let o = decide("1.4.0", &tags);
        assert_eq!((o.decision, o.ignored), (Decision::UpToDate, 5));
    }

    #[test]
    fn a_name_repeated_across_pages_keeps_its_newest_entry_in_any_order() {
        let mut older = t("1.5.0", 2);
        older.pushed = Some("2026-12-02T00:00:00Z".into());
        let mut newer = t("1.5.0", 3);
        newer.pushed = Some("2026-12-03T00:00:00Z".into());
        let tags = [t("1.4.0", 1), older, newer];
        for seed in 0..12 {
            let o = decide("1.4.0", &shuffled(&tags, seed));
            assert_eq!(o.decision, Decision::NewerStable, "{seed}");
            assert_eq!(o.candidate.as_ref().unwrap().digest, Some(dg(3)), "{seed}");
            assert_eq!(o.ignored, 0, "a duplicate is not an incomplete tag");
        }
    }

    // ---- B7: duplicate timestamps compare as instants, not as strings --------------------------

    fn at(mut tag: RawTag, pushed: &str) -> RawTag {
        tag.pushed = Some(pushed.into());
        tag
    }

    #[test]
    fn a_later_fractional_instant_beats_an_earlier_whole_second_in_any_order() {
        // `latest` moved from 1.0.0 to 1.1.0 inside the same second; the string order of
        // `...00Z` against `...00.9Z` says the opposite of the clock.
        let tags = [
            t("1.0.0", 1),
            t("1.1.0", 2),
            at(t("latest", 1), "2026-12-01T10:00:00Z"),
            at(t("latest", 2), "2026-12-01T10:00:00.9Z"),
        ];
        for seed in 0..12 {
            let o = decide("latest", &shuffled(&tags, seed));
            assert_eq!(o.decision, Decision::PinAlias, "{seed}");
            assert_eq!(tag_name(&o.effective), Some("1.1.0"), "{seed}");
        }
        let reversed: Vec<RawTag> = tags.iter().rev().cloned().collect();
        assert_eq!(
            tag_name(&decide("latest", &reversed).effective),
            Some("1.1.0")
        );
    }

    #[test]
    fn fractions_of_any_length_up_to_nine_digits_compare_as_one_scale() {
        for (older, newer) in [
            ("2026-12-01T10:00:00Z", "2026-12-01T10:00:00.000000001Z"),
            ("2026-12-01T10:00:00.5Z", "2026-12-01T10:00:00.51Z"),
            (
                "2026-12-01T10:00:00.123456Z",
                "2026-12-01T10:00:00.1234561Z",
            ),
            ("2026-12-01T10:00:00.999999999Z", "2026-12-01T10:00:01Z"),
        ] {
            let tags = [
                t("1.0.0", 1),
                t("1.1.0", 2),
                at(t("latest", 1), older),
                at(t("latest", 2), newer),
            ];
            for rev in [false, true] {
                let mut v = tags.to_vec();
                if rev {
                    v.reverse();
                }
                let o = decide("latest", &v);
                assert_eq!(tag_name(&o.effective), Some("1.1.0"), "{older} < {newer}");
            }
        }
    }

    #[test]
    fn equivalent_instants_fall_to_the_larger_digest_whatever_their_spelling() {
        // `.0Z`, `.000Z` and `Z` are one instant: the digest then decides, deterministically.
        for spelling in ["2026-12-01T10:00:00.0Z", "2026-12-01T10:00:00.000000000Z"] {
            let tags = [
                t("1.0.0", 1),
                t("1.1.0", 2),
                at(t("latest", 1), "2026-12-01T10:00:00Z"),
                at(t("latest", 2), spelling),
            ];
            for seed in 0..6 {
                let o = decide("latest", &shuffled(&tags, seed));
                assert_eq!(tag_name(&o.effective), Some("1.1.0"), "{spelling} {seed}");
                assert_eq!(o.ignored, 0);
            }
        }
    }

    #[test]
    fn an_impossible_calendar_date_or_clock_time_is_an_ignored_tag() {
        for bad in [
            "2026-02-30T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-10T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-01T24:00:00Z",
            "2026-12-01T10:60:00Z",
            "2026-12-01T10:00:60Z",
            "2026-12-01T10:00:00.Z",
            "2026-12-01T10:00:00.1234567890Z",
            "2026-12-01T10:00:00.12a4Z",
        ] {
            let o = decide("1.4.0", &[t("1.4.0", 1), at(t("1.5.0", 2), bad)]);
            assert_eq!((o.decision, o.ignored), (Decision::UpToDate, 1), "{bad}");
        }
        // A real leap day and the last second of the year are fine.
        for ok in ["2028-02-29T00:00:00Z", "2026-12-31T23:59:59.999999999Z"] {
            let o = decide("1.4.0", &[t("1.4.0", 1), at(t("1.5.0", 2), ok)]);
            assert_eq!((o.decision, o.ignored), (Decision::NewerStable, 0), "{ok}");
        }
    }

    // ---- invariant 2: a floating pin resolves over every tag read -----------------------------

    #[test]
    fn latest_resolves_to_the_most_specific_versioned_tag_with_the_same_digest() {
        let o = decide(
            "latest",
            &[t("latest", 7), t("3.2.0", 7), t("3.2", 7), t("3.1.0", 6)],
        );
        assert_eq!(pair(&o), (Proposal::Propose, "pin_alias"));
        assert_eq!(tag_name(&o.candidate), Some("3.2.0"));
        assert_eq!(tag_name(&o.effective), Some("3.2.0"));
        assert_eq!(
            o.current,
            Some(Shown {
                tag: "latest".into(),
                digest: Some(dg(7))
            })
        );
    }

    #[test]
    fn the_matching_tag_deep_in_a_long_listing_is_found_but_a_60_tag_compaction_loses_it() {
        let mut tags: Vec<RawTag> = (0..450)
            .map(|i| t(&format!("9.{i}.0-alpine"), 100 + i))
            .collect();
        tags.extend([t("latest", 7), t("3.2.0", 7)]);
        assert_eq!(tag_name(&decide("latest", &tags).candidate), Some("3.2.0"));
        let mut compact = tags[..60].to_vec();
        compact.push(t("latest", 7));
        assert_eq!(
            decide("latest", &compact).decision,
            Decision::AliasNotStable
        );
    }

    #[test]
    fn no_versioned_tag_sharing_the_digest_is_alias_not_stable() {
        let o = decide("latest", &[t("latest", 7), t("3.2.0", 8), t("3.1.0", 9)]);
        assert_eq!(pair(&o), (Proposal::Abstain, "alias_not_stable"));
        assert_eq!((o.candidate, o.effective), (None, None));
    }

    #[test]
    fn only_a_prerelease_sharing_the_digest_is_alias_not_stable() {
        let o = decide(
            "latest",
            &[
                t("latest", 7),
                t("3.3.0-rc1", 7),
                t("3.3.0-develop", 7),
                t("nightly", 7),
            ],
        );
        assert_eq!(o.decision, Decision::AliasNotStable);
    }

    #[test]
    fn a_floating_pin_that_is_itself_incomplete_or_missing_is_pin_unknown() {
        assert_eq!(
            decide("latest", &[no_digest("latest"), t("3.2.0", 7)]).decision,
            Decision::PinUnknown
        );
        for pin in ["latest", "stable", "main"] {
            assert_eq!(
                decide(pin, &[t("1.4.0", 1)]).decision,
                Decision::PinUnknown,
                "{pin}"
            );
        }
    }

    #[test]
    fn an_alias_never_moves_across_versions() {
        let o = decide("latest", &[t("latest", 7), t("3.2.0", 7), t("4.0.0", 8)]);
        assert_eq!(tag_name(&o.candidate), Some("3.2.0"));
    }

    // ---- invariant 3: moving minor aliases ----------------------------------------------------

    fn redis_like() -> Vec<RawTag> {
        vec![
            t("8.12", 5),
            t("8.12.0", 5),
            t("8.10.4", 4),
            t("6.0", 1),
            t("6.0.20", 2),
        ]
    }

    #[test]
    fn the_specific_tag_is_the_candidate_in_any_input_order() {
        for seed in 0..12 {
            let o = decide("6.0", &shuffled(&redis_like(), seed));
            assert_eq!(tag_name(&o.candidate), Some("6.0.20"), "{seed}");
            let o = decide("6.0.20", &shuffled(&redis_like(), seed));
            assert_eq!(
                tag_name(&o.candidate),
                Some("8.12.0"),
                "{seed}: never the moving 8.12"
            );
        }
    }

    #[test]
    fn a_major_jump_is_deferred_with_its_candidate_shown() {
        let o = decide("6.0.20", &redis_like());
        assert_eq!(pair(&o), (Proposal::Abstain, "missing_migration_evidence"));
        assert_eq!(tag_name(&o.candidate), Some("8.12.0"));
    }

    #[test]
    fn the_in_major_update_is_proposed_first_even_with_a_newer_major_on_the_page() {
        let o = decide("6.0", &redis_like());
        assert_eq!(pair(&o), (Proposal::Propose, "newer_stable"));
        assert_eq!(tag_name(&o.candidate), Some("6.0.20"));
    }

    #[test]
    fn inside_the_same_major_the_alias_is_not_chosen_either() {
        let o = decide("7.0.1", &[t("7.2", 3), t("7.2.5", 3), t("7.0.1", 1)]);
        assert_eq!(
            (o.decision, tag_name(&o.candidate)),
            (Decision::NewerStable, Some("7.2.5"))
        );
    }

    #[test]
    fn a_pin_on_the_alias_compares_equal_to_its_own_specific_tag() {
        let o = decide("8.12", &[t("8.12", 5), t("8.12.0", 5)]);
        assert_eq!(pair(&o), (Proposal::Current, "up_to_date"));
    }

    #[test]
    fn a_two_part_tag_with_no_longer_sibling_is_a_real_version() {
        let o = decide("12.3", &[t("12.4", 2), t("12.3", 1)]);
        assert_eq!(tag_name(&o.candidate), Some("12.4"));
    }

    // ---- invariant 4: family separation ---------------------------------------------------------

    #[test]
    fn a_plain_pin_never_jumps_to_alpine_or_debian() {
        let o = decide(
            "1.4.0",
            &[t("2.0.0-alpine", 1), t("1.4.1-debian", 2), t("1.4.0", 3)],
        );
        assert_eq!(pair(&o), (Proposal::Current, "up_to_date"));
    }

    #[test]
    fn an_alpine_pin_takes_only_alpine() {
        let tags = [
            t("2.0.0", 1),
            t("1.5.0-alpine", 2),
            t("1.6.0-slim", 3),
            t("1.4.0-alpine", 4),
        ];
        assert_eq!(
            tag_name(&decide("1.4.0-alpine", &tags).candidate),
            Some("1.5.0-alpine")
        );
    }

    #[test]
    fn a_distro_suffixed_family_is_its_own_family_and_the_ls_counter_is_stripped_for_it() {
        let tags = [
            t("12.4ubu2604-ls57", 1),
            t("12.4-ls57", 2),
            t("12.3ubu2604-ls55", 3),
        ];
        let o = decide("12.3ubu2604-ls55", &tags);
        assert_eq!(tag_name(&o.candidate), Some("12.4ubu2604-ls57"));
    }

    #[test]
    fn no_tag_of_the_family_is_pin_unknown() {
        let o = decide("1.4.0-alpine", &[t("1.5.0", 1), t("1.5.0-slim", 2)]);
        assert_eq!(pair(&o), (Proposal::Abstain, "pin_unknown"));
    }

    // ---- invariant 5: prereleases ---------------------------------------------------------------

    #[test]
    fn every_prerelease_word_is_rejected() {
        let words = [
            "rc1", "alpha", "beta2", "pre3", "preview", "dev", "develop", "nightly", "snapshot",
            "canary",
        ];
        let mut tags: Vec<RawTag> = words
            .iter()
            .enumerate()
            .map(|(i, w)| t(&format!("1.5.0-{w}"), i as u64))
            .collect();
        tags.push(t("1.4.0", 99));
        assert_eq!(decide("1.4.0", &tags).decision, Decision::UpToDate);
    }

    #[test]
    fn a_pep440_style_a_or_b_suffix_is_a_prerelease_here_though_registry_tags_reads_a_family() {
        let o = decide(
            "2026.11.0",
            &[t("2026.12.0b1", 1), t("2026.12.0a2", 3), t("2026.11.0", 2)],
        );
        assert_eq!(o.decision, Decision::UpToDate);
        assert_eq!(
            decide("2026.11.0b3", &[t("2026.11.0b3", 1), t("2026.11.0b4", 2)]).decision,
            Decision::PinUnknown
        );
    }

    #[test]
    fn a_prerelease_pin_is_pin_unknown() {
        assert_eq!(
            decide("1.4.0-rc1", &[t("1.4.0", 1)]).decision,
            Decision::PinUnknown
        );
    }

    // ---- migration, series, determinism -----------------------------------------------------

    #[test]
    fn within_a_major_it_is_proposed_and_across_a_major_it_is_deferred() {
        assert_eq!(
            decide("2.1.0", &[t("2.9.9", 1), t("2.1.0", 2)]).decision,
            Decision::NewerStable
        );
        assert_eq!(
            decide("2.1.0", &[t("3.0.0", 1), t("2.1.0", 2)]).decision,
            Decision::MissingMigrationEvidence
        );
    }

    #[test]
    fn a_safe_in_major_update_is_not_shadowed_by_a_newer_major() {
        let o = decide("2.1.0", &[t("3.0.0", 1), t("2.9.9", 2), t("2.1.0", 3)]);
        assert_eq!(
            (o.decision, tag_name(&o.candidate)),
            (Decision::NewerStable, Some("2.9.9"))
        );
        let o = decide("2.9.9", &[t("3.0.0", 1), t("2.9.9", 2), t("2.1.0", 3)]);
        assert_eq!(
            (o.decision, tag_name(&o.candidate)),
            (Decision::MissingMigrationEvidence, Some("3.0.0"))
        );
    }

    #[test]
    fn for_zero_x_the_second_component_is_the_breaking_one() {
        assert_eq!(
            decide("0.2.1", &[t("0.2.5", 1), t("0.2.1", 2)]).decision,
            Decision::NewerStable
        );
        let o = decide("0.2.5", &[t("0.3.0", 1), t("0.2.5", 2)]);
        assert_eq!(
            (o.decision, tag_name(&o.candidate)),
            (Decision::MissingMigrationEvidence, Some("0.3.0"))
        );
        let o = decide("0.2.1", &[t("0.3.0", 1), t("0.2.5", 2), t("0.2.1", 3)]);
        assert_eq!(
            (o.decision, tag_name(&o.candidate)),
            (Decision::NewerStable, Some("0.2.5"))
        );
        assert_eq!(
            decide("0.9.0", &[t("1.0.0", 1), t("0.9.0", 2)]).decision,
            Decision::MissingMigrationEvidence
        );
    }

    #[test]
    fn a_calendar_version_defers_only_at_a_new_year() {
        assert_eq!(
            decide("2026.11.2", &[t("2026.12.0", 1)]).decision,
            Decision::NewerStable
        );
        assert_eq!(
            decide("2026.12.0", &[t("2027.1.0", 1)]).decision,
            Decision::MissingMigrationEvidence
        );
    }

    #[test]
    fn the_answer_does_not_depend_on_the_order_of_the_tags() {
        let tags = [
            t("latest", 7),
            t("3.2.0", 7),
            t("3.2", 7),
            t("3.1.0", 6),
            t("3.0.0-rc1", 5),
        ];
        let want = decide("latest", &tags);
        for seed in 0..30 {
            assert_eq!(decide("latest", &shuffled(&tags, seed)), want, "{seed}");
        }
    }

    #[test]
    fn two_pins_of_one_image_are_decided_independently() {
        let tags = [t("1.4.0", 1), t("1.5.0", 2), t("2.0.0", 3)];
        assert_eq!(decide("1.4.0", &tags).decision, Decision::NewerStable);
        assert_eq!(
            decide("1.5.0", &tags).decision,
            Decision::MissingMigrationEvidence
        );
        assert_eq!(decide("2.0.0", &tags).decision, Decision::UpToDate);
    }

    // ---- the block text and the capability --------------------------------------------------

    use crate::registry::TagSource;
    use endora_foundation::application::Capability;
    use endora_foundation::domain::{BudgetMode, FactValue, ValueType};
    use endora_kernel::Reversibility;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    struct Fake {
        pages: HashMap<String, Result<String, String>>,
        asked: Mutex<Vec<String>>,
    }
    impl TagSource for Fake {
        fn get(&self, url: &str) -> Result<String, String> {
            self.asked.lock().unwrap().push(url.to_owned());
            self.pages
                .get(url)
                .cloned()
                .unwrap_or_else(|| Err(format!("no fixture for {url}")))
        }
    }
    impl TagSource for Arc<Fake> {
        fn get(&self, url: &str) -> Result<String, String> {
            (**self).get(url)
        }
    }

    const FIRST: &str = "https://hub.docker.com/v2/repositories/example/app/tags?page_size=100&ordering=last_updated";

    fn result_of(n: &RawTag) -> serde_json::Value {
        json!({"name": n.name, "digest": n.digest, "tag_last_pushed": n.pushed})
    }

    fn page(tags: &[RawTag], next: Option<&str>) -> String {
        json!({"count": tags.len(), "next": next, "results": tags.iter().map(result_of).collect::<Vec<_>>()})
            .to_string()
    }

    fn cap(allow: &[&str], pages: Vec<(&str, Result<String, String>)>) -> (RegistryPin, Arc<Fake>) {
        let fake = Arc::new(Fake {
            pages: pages.into_iter().map(|(u, p)| (u.to_owned(), p)).collect(),
            asked: Mutex::new(Vec::new()),
        });
        let allow: Vec<String> = allow.iter().map(|s| (*s).to_owned()).collect();
        let c = RegistryPin::new("hub.docker.com", Box::new(fake.clone()), &allow).unwrap();
        (c, fake)
    }

    fn facts_of(out: &CallOutput) -> Vec<String> {
        out.facts
            .iter()
            .map(|f| format!("{}={}", f.name, f.rendered()))
            .collect()
    }

    #[test]
    fn the_block_text_is_exact_for_each_of_the_seven_reasons() {
        let cases: [(&str, Vec<RawTag>, &str); 7] = [
            (
                "latest",
                vec![
                    t("latest", 7),
                    t("3.2.0", 7),
                    t("3.2", 7),
                    no_digest("3.1.0"),
                ],
                &format!(
                    "example/app pin latest: propose\ncurrent: latest {d7}\neffective: 3.2.0 {d7}\ncandidate: 3.2.0 {d7}\nignored: 1 incomplete tags",
                    d7 = dg(7)
                ),
            ),
            (
                "1.4.0",
                vec![t("1.4.0", 1), t("1.4.1", 2)],
                &format!(
                    "example/app pin 1.4.0: propose\ncurrent: 1.4.0 {}\ncandidate: 1.4.1 {}\nignored: 0 incomplete tags",
                    dg(1),
                    dg(2)
                ),
            ),
            (
                "1.4.0",
                vec![t("1.4.0", 1), t("1.3.0", 2)],
                &format!(
                    "example/app pin 1.4.0: current\ncurrent: 1.4.0 {}\ncandidate: 1.4.0 {}\nignored: 0 incomplete tags",
                    dg(1),
                    dg(1)
                ),
            ),
            (
                "2.9.9",
                vec![t("2.9.9", 1), t("3.0.0", 2)],
                &format!(
                    "example/app pin 2.9.9: abstain\ncurrent: 2.9.9 {}\ncandidate: 3.0.0 {}\nnote: {}\nignored: 0 incomplete tags",
                    dg(1),
                    dg(2),
                    Decision::MissingMigrationEvidence.note().unwrap()
                ),
            ),
            (
                "latest",
                vec![t("latest", 7), t("3.2.0", 8)],
                &format!(
                    "example/app pin latest: abstain\ncurrent: latest {}\nnote: {}\nignored: 0 incomplete tags",
                    dg(7),
                    Decision::AliasNotStable.note().unwrap()
                ),
            ),
            (
                "stable",
                vec![t("1.0.0", 1)],
                &format!(
                    "example/app pin stable: abstain\ncurrent: stable -\nnote: {}\nignored: 0 incomplete tags",
                    Decision::PinUnknown.note().unwrap()
                ),
            ),
            (
                "1.4.0",
                vec![],
                &format!(
                    "example/app pin 1.4.0: abstain\nnote: {}\nignored: 0 incomplete tags",
                    Decision::NotAllowlisted.note().unwrap()
                ),
            ),
        ];
        for (pin, tags, want) in cases {
            let o = if tags.is_empty() {
                Outcome::not_allowlisted()
            } else {
                decide(pin, &tags)
            };
            assert_eq!(o.result_text("example/app", pin), want);
        }
    }

    #[test]
    fn a_propose_call_writes_the_block_and_the_three_closed_facts() {
        let (c, fake) = cap(
            &["example/app"],
            vec![(
                FIRST,
                Ok(page(
                    &[t("latest", 7), t("3.2.0", 7), no_digest("3.1.0")],
                    None,
                )),
            )],
        );
        let out = c.call(CALL, "example/app\nlatest").unwrap();
        assert_eq!(
            facts_of(&out),
            ["checked=true", "proposal=propose", "reason=pin_alias"]
        );
        assert!(matches!(out.facts[0].value, FactValue::Bool(true)));
        assert!(
            out.result.starts_with("example/app pin latest: propose\n"),
            "{}",
            out.result
        );
        assert!(
            out.result.ends_with("ignored: 1 incomplete tags"),
            "{}",
            out.result
        );
        assert_eq!(out.evidence, "read 3 tags of example/app on hub.docker.com");
        assert_eq!(out.cost_micros, 0);
        assert_eq!(fake.asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_bare_image_name_is_in_the_library_namespace() {
        let url = "https://hub.docker.com/v2/repositories/library/redis/tags?page_size=100&ordering=last_updated";
        let (c, _) = cap(
            &["redis"],
            vec![(url, Ok(page(&[t("7.2.5", 1), t("7.2.4", 2)], None)))],
        );
        let out = c.call(CALL, "redis\n7.2.4").unwrap();
        assert!(
            out.result.starts_with("library/redis pin 7.2.4: propose"),
            "{}",
            out.result
        );
        // and the allow-list names it either way
        let (c, _) = cap(
            &["library/redis"],
            vec![(url, Ok(page(&[t("7.2.5", 1)], None)))],
        );
        assert!(c.call(CALL, "redis\n7.2.4").is_ok());
    }

    #[test]
    fn an_image_outside_the_allow_list_abstains_and_no_page_is_read() {
        for allow in [&[][..], &["other/app"][..]] {
            let (c, fake) = cap(allow, vec![]);
            let out = c.call(CALL, "example/app\n1.4.0").unwrap();
            assert_eq!(
                facts_of(&out),
                ["checked=true", "proposal=abstain", "reason=not_allowlisted"]
            );
            assert!(fake.asked.lock().unwrap().is_empty());
            assert_eq!(out.evidence, "read 0 tags of example/app on hub.docker.com");
        }
    }

    #[test]
    fn a_failure_carries_no_facts_so_a_checked_true_watch_fails() {
        let bad: Vec<Result<String, String>> = vec![
            Err("connection refused".into()),
            Ok("<html>rate limited</html>".into()),
            Ok(json!({"results": "no"}).to_string()),
            Ok(json!({"next": null}).to_string()),
        ];
        for b in bad {
            let (c, _) = cap(&["example/app"], vec![(FIRST, b.clone())]);
            let e = c.call(CALL, "example/app\n1.4.0").unwrap_err();
            assert!(e.facts.is_empty(), "{b:?}");
        }
    }

    #[test]
    fn a_result_that_is_not_an_object_or_has_no_name_is_ignored_not_a_failure() {
        let body = json!({"next": null, "results": [5, null, {"digest": dg(1)}, result_of(&t("1.4.0", 2))]}).to_string();
        let (c, _) = cap(&["example/app"], vec![(FIRST, Ok(body))]);
        let out = c.call(CALL, "example/app\n1.4.0").unwrap();
        assert!(
            out.result.ends_with("ignored: 3 incomplete tags"),
            "{}",
            out.result
        );
        assert_eq!(out.evidence, "read 4 tags of example/app on hub.docker.com");
    }

    #[test]
    fn the_next_page_is_followed_on_the_same_host_a_foreign_next_is_a_failure_and_pages_are_bounded()
     {
        let second = "https://hub.docker.com/v2/repositories/example/app/tags?page=2&page_size=100";
        let (c, fake) = cap(
            &["example/app"],
            vec![
                (FIRST, Ok(page(&[t("1.4.0", 1)], Some(second)))),
                (second, Ok(page(&[t("1.6.0", 2)], None))),
            ],
        );
        let out = c.call(CALL, "example/app\n1.4.0").unwrap();
        assert!(out.result.contains("candidate: 1.6.0"), "{}", out.result);
        assert_eq!(fake.asked.lock().unwrap().len(), 2);

        let foreign = "https://evil.example.com/v2/x";
        let (c, fake) = cap(
            &["example/app"],
            vec![(FIRST, Ok(page(&[t("1.4.0", 1)], Some(foreign))))],
        );
        assert!(c.call(CALL, "example/app\n1.4.0").is_err());
        assert_eq!(
            fake.asked.lock().unwrap().len(),
            1,
            "the foreign page was never asked for"
        );

        let urls: Vec<String> = (0..20)
            .map(|i| format!("https://hub.docker.com/v2/repositories/example/app/tags?page={i}"))
            .collect();
        let mut pages = vec![(FIRST, Ok(page(&[t("1.0.0", 1)], Some(urls[0].as_str()))))];
        for i in 0..19 {
            pages.push((
                urls[i].as_str(),
                Ok(page(&[t("1.0.0", 1)], Some(urls[i + 1].as_str()))),
            ));
        }
        let (c, fake) = cap(&["example/app"], pages);
        let _ = c.call(CALL, "example/app\n1.0.0");
        assert!(fake.asked.lock().unwrap().len() <= 5);
    }

    #[test]
    fn a_pin_ahead_of_the_saved_listing_is_up_to_date_never_a_downgrade() {
        // The listing is a day or two old: a pin newer than its newest tag is not an error and
        // the older tag is shown as the newest seen, never proposed.
        let o = decide("2.0.0", &[t("1.9.0", 1), t("1.8.0", 2)]);
        assert_eq!(pair(&o), (Proposal::Current, "up_to_date"));
        assert_eq!(tag_name(&o.candidate), Some("1.9.0"));
        assert_eq!(o.current.as_ref().unwrap().digest, None);
        let o = decide("1.4.0", &[t("1.3.9", 1)]);
        assert_eq!(o.decision, Decision::UpToDate);
    }

    // ---- B2: a pin listing stays on the repository it was asked about ----------------------------

    const SECOND: &str =
        "https://hub.docker.com/v2/repositories/example/app/tags?page=2&page_size=100";

    #[test]
    fn a_next_link_to_another_repository_on_the_same_host_is_refused_before_it_is_fetched() {
        for foreign in [
            "https://hub.docker.com/v2/repositories/other/app/tags?page=2",
            "https://hub.docker.com/v2/repositories/example/application/tags?page=2",
            "https://hub.docker.com/v2/repositories/example/app/tags/extra?page=2",
            "https://hub.docker.com/v2/repositories/example/app/other?page=2",
            "https://hub.docker.com/v2/repositories/example/app?page=2",
            "https://hub.docker.com/v2/repositories/library/app/tags?page=2",
            "https://hub.docker.com/v2/repositories/example/app/tags/../../other/app/tags",
            "https://hub.docker.com/v2/users/example",
            "https://hub.docker.com/",
        ] {
            let (c, fake) = cap(
                &["example/app", "other/app"],
                vec![
                    (FIRST, Ok(page(&[t("1.4.0", 1)], Some(foreign)))),
                    (foreign, Ok(page(&[t("9.9.9", 2)], None))),
                ],
            );
            let err = c.call(CALL, "example/app\n1.4.0").expect_err(foreign);
            assert!(
                err.reason.contains("next page"),
                "{foreign}: {}",
                err.reason
            );
            assert_eq!(fake.asked.lock().unwrap().len(), 1, "{foreign} was fetched");
        }
    }

    #[test]
    fn the_same_repository_next_link_with_any_query_is_still_followed() {
        for next in [
            SECOND,
            "https://hub.docker.com/v2/repositories/example/app/tags?page=2",
            "https://hub.docker.com/v2/repositories/example/app/tags",
        ] {
            let (c, fake) = cap(
                &["example/app"],
                vec![
                    (FIRST, Ok(page(&[t("1.4.0", 1)], Some(next)))),
                    (next, Ok(page(&[t("1.6.0", 2)], None))),
                ],
            );
            let out = c.call(CALL, "example/app\n1.4.0").unwrap();
            assert!(out.result.contains("candidate: 1.6.0"), "{next}");
            assert_eq!(fake.asked.lock().unwrap().len(), 2);
        }
    }

    #[test]
    fn a_bare_image_name_keeps_its_library_namespace_across_pages() {
        let first = "https://hub.docker.com/v2/repositories/library/redis/tags?page_size=100&ordering=last_updated";
        let ok = "https://hub.docker.com/v2/repositories/library/redis/tags?page=2";
        let bad = "https://hub.docker.com/v2/repositories/redis/redis/tags?page=2";
        let (c, _) = cap(
            &["redis"],
            vec![
                (first, Ok(page(&[t("7.0.0", 1)], Some(ok)))),
                (ok, Ok(page(&[t("7.1.0", 2)], None))),
            ],
        );
        assert!(c.call(CALL, "redis\n7.0.0").is_ok());
        let (c, fake) = cap(
            &["redis"],
            vec![(first, Ok(page(&[t("7.0.0", 1)], Some(bad))))],
        );
        assert!(c.call(CALL, "redis\n7.0.0").is_err());
        assert_eq!(fake.asked.lock().unwrap().len(), 1);
    }

    // ---- B3: the record budget is enforced, not just requested ------------------------------------

    fn many(from: u64, n: u64) -> Vec<RawTag> {
        (from..from + n)
            .map(|i| t(&format!("3.{}.{}", i / 100, i % 100), 1000 + i))
            .collect()
    }

    #[test]
    fn five_full_pages_of_a_hundred_are_read_and_decided() {
        let urls: Vec<String> = (2..=5)
            .map(|i| format!("https://hub.docker.com/v2/repositories/example/app/tags?page={i}"))
            .collect();
        let mut pages = vec![(FIRST, Ok(page(&many(0, 100), Some(urls[0].as_str()))))];
        for i in 0..4 {
            let next = urls.get(i + 1).map(String::as_str);
            pages.push((
                urls[i].as_str(),
                Ok(page(&many(100 * (i as u64 + 1), 100), next)),
            ));
        }
        let (c, fake) = cap(&["example/app"], pages);
        let out = c.call(CALL, "example/app\n3.0.0").unwrap();
        assert_eq!(fake.asked.lock().unwrap().len(), 5);
        assert!(
            out.evidence.starts_with("read 500 tags"),
            "{}",
            out.evidence
        );
        assert!(out.result.contains("candidate: 3.4.99"), "{}", out.result);
    }

    #[test]
    fn a_page_over_a_hundred_records_fails_closed_counting_incomplete_records_too() {
        // Exactly a hundred records, the last one incomplete, are read: the limit is 100.
        let mut at_limit: Vec<serde_json::Value> = many(0, 99).iter().map(result_of).collect();
        at_limit.push(json!({"name": "no-digest-here"}));
        assert_eq!(at_limit.len(), 100);
        let body = json!({"next": null, "results": at_limit}).to_string();
        let (c, _) = cap(&["example/app"], vec![(FIRST, Ok(body))]);
        assert!(c.call(CALL, "example/app\n3.0.0").is_ok());
        // The 101st (an incomplete record counts too) is refused, with a sentence that holds the
        // configured limit and never the page's own count.
        let mut over: Vec<serde_json::Value> = many(0, 100).iter().map(result_of).collect();
        over.push(json!({"name": "no-digest-here"}));
        assert_eq!(over.len(), 101);
        let body = json!({"next": null, "results": over}).to_string();
        let (c, _) = cap(&["example/app"], vec![(FIRST, Ok(body))]);
        let err = c.call(CALL, "example/app\n3.0.0").unwrap_err();
        assert_eq!(
            err.reason,
            "the tags page lists more than 100 records; that many are not read"
        );
        assert!(err.facts.is_empty());
        // A hundred entries that are not even objects count as records as well.
        let junk: Vec<serde_json::Value> = (0..101).map(|i| json!(i)).collect();
        let body = json!({"next": null, "results": junk}).to_string();
        let (c, _) = cap(&["example/app"], vec![(FIRST, Ok(body))]);
        assert!(c.call(CALL, "example/app\n3.0.0").is_err());
    }

    /// Work #240 (2a), L7: the refusal never shows how many records the page held.
    #[test]
    fn the_over_a_hundred_sentence_is_the_same_for_every_page_size() {
        let mut seen = std::collections::BTreeSet::new();
        for n in [101_u64, 102, 150, 977, 5_000] {
            let junk: Vec<serde_json::Value> = (0..n).map(|i| json!(i)).collect();
            let body = json!({"next": null, "results": junk}).to_string();
            let (c, _) = cap(&["example/app"], vec![(FIRST, Ok(body))]);
            seen.insert(c.call(CALL, "example/app\n3.0.0").unwrap_err().reason);
        }
        assert_eq!(seen.len(), 1, "{seen:?}");
    }

    /// Work #240 (2a), L6: a page that is not JSON is one sentence, with no line, column or
    /// serde text, wherever the text breaks.
    #[test]
    fn a_page_that_is_not_json_is_one_closed_sentence_whatever_its_breakage() {
        let good = page(&[t("1.4.0", 1)], None);
        let mut seen = std::collections::BTreeSet::new();
        for cut in 1..good.len() {
            let (c, _) = cap(&["example/app"], vec![(FIRST, Ok(good[..cut].to_owned()))]);
            let Err(e) = c.call(CALL, "example/app\n1.4.0") else {
                continue;
            };
            if e.reason.contains("not JSON") {
                seen.insert(e.reason);
            }
        }
        assert_eq!(
            seen.into_iter().collect::<Vec<_>>(),
            ["the tags page is not JSON"]
        );
    }

    /// Work #240 (2a): what a source says on failure is wrapped with the trusted repository and
    /// the walker's own page counter, and nothing the source or a `next` link named.
    #[test]
    fn a_source_failure_is_named_by_the_trusted_repository_and_the_walkers_page_counter() {
        let next = "https://hub.docker.com/v2/repositories/example/app/tags?page=2";
        let first = page(&[t("1.4.0", 1)], Some(next));
        let (c, _) = cap(
            &["example/app"],
            vec![
                (FIRST, Ok(first)),
                (next, Err("the page file is missing or unreadable".into())),
            ],
        );
        let e = c.call(CALL, "example/app\n1.4.0").unwrap_err();
        assert_eq!(
            e.reason,
            "tag pages for example/app, page 2: the page file is missing or unreadable"
        );
    }

    #[test]
    fn thousands_of_same_family_versions_decide_in_linear_time() {
        // The old alias scan compared every tag with every other; this many would take minutes.
        let tags: Vec<RawTag> = (0..6000u64)
            .map(|i| t(&format!("5.{}.{}", i / 200, i % 200), 100 + i))
            .collect();
        let started = std::time::Instant::now();
        let o = decide("5.0.0", &tags);
        assert_eq!(o.decision, Decision::NewerStable);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn a_bad_image_or_input_is_refused_before_any_request() {
        for input in [
            "example/app",
            "\n1.0.0",
            "example/app\n",
            "a/b/c\n1.0.0",
            "example/app?x=1\n1.0.0",
            "../etc\n1.0.0",
            "Example/App\n1.0.0",
            "example/app@sha256:ab\n1.0.0",
            "example/app\n1.0 0",
        ] {
            let (c, fake) = cap(&["example/app"], vec![]);
            assert!(c.call(CALL, input).is_err(), "{input:?}");
            assert!(fake.asked.lock().unwrap().is_empty(), "{input:?}");
        }
    }

    #[test]
    fn registration_refuses_a_host_outside_the_allow_list_and_a_bad_or_too_long_image_list() {
        struct Never;
        impl TagSource for Never {
            fn get(&self, _: &str) -> Result<String, String> {
                unreachable!()
            }
        }
        for host in [
            "evil.example.com",
            "hub.docker.com.evil.example",
            "",
            "ghcr.io",
        ] {
            assert!(
                RegistryPin::new(host, Box::new(Never), &[]).is_err(),
                "{host}"
            );
        }
        assert!(RegistryPin::new("hub.docker.com", Box::new(Never), &["Bad Name".into()]).is_err());
        let many: Vec<String> = (0..=MOST_IMAGES)
            .map(|i| format!("example/app{i}"))
            .collect();
        assert!(RegistryPin::new("hub.docker.com", Box::new(Never), &many).is_err());
        assert!(RegistryPin::new("hub.docker.com", Box::new(Never), &many[..MOST_IMAGES]).is_ok());
    }

    #[test]
    fn it_declares_observe_band_zero_cost_unenforced_and_three_closed_facts() {
        let (c, _) = cap(&[], vec![]);
        let offers = c.offers();
        assert_eq!(offers.len(), 1);
        let o = &offers[0];
        assert_eq!(o.name, CALL);
        assert_eq!(o.band, Some(Reversibility::Observe));
        assert_eq!(o.max_cost_micros, 0);
        assert_eq!(o.budget, BudgetMode::Unenforced);
        let names: Vec<&str> = o.facts.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["checked", "proposal", "reason"]);
        assert_eq!(o.facts[0].ty, ValueType::Bool);
        // the declared words are exactly the decisions' words
        let ValueType::Word(reasons) = &o.facts[2].ty else {
            panic!("reason is a word")
        };
        let want: Vec<String> = Decision::ALL
            .iter()
            .map(|d| d.reason().to_owned())
            .collect();
        let mut got = reasons.clone();
        let mut want_sorted = want;
        got.sort();
        want_sorted.sort();
        assert_eq!(got, want_sorted);
        let ValueType::Word(props) = &o.facts[1].ty else {
            panic!("proposal is a word")
        };
        assert_eq!(props, &["propose", "abstain", "current"]);
    }
}
