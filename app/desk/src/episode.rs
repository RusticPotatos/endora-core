//! Failure episodes: pure, no IO. An episode is Core's own notion (a `failing` notice and its
//! `recovered` partner share the key's run start, ADR 0152); this adds the failure's signature and
//! the deterministic fan-out line ("one host cause, not three bugs").

use sha2::{Digest as _, Sha256};

use crate::task_receipt;
use crate::view::{EvidenceRow, Notice, Snapshot};

/// Watches that began failing within this long of the first, with identical failure text, are one
/// fan-out (a generous tick: Core's routines are 15 minutes apart at the slowest here).
pub const FAN_OUT_WINDOW_MS: i64 = 900_000;

/// Where an episode stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpisodeState {
    /// Core said the watch is failing and has not said it recovered.
    Failing,
    /// Core said it recovered.
    Recovered,
}

impl EpisodeState {
    /// The word on pages and in JSON.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Failing => "failing",
            Self::Recovered => "recovered",
        }
    }
}

/// One failing run of one watch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Episode {
    /// Core's notice key of the `failing` notice (`rN-failing-<ms>`): the one dedupe key.
    pub key: String,
    /// The routine.
    pub routine: i64,
    /// Its title when Core said it.
    pub routine_title: String,
    /// When the failing run began (from the key).
    pub since_ms: i64,
    /// Failing or recovered.
    pub state: EpisodeState,
    /// When Core said it failed.
    pub notified_ms: i64,
    /// When Core said it recovered.
    pub recovered_ms: Option<i64>,
    /// Failed items in a row now.
    pub failures: u32,
    /// Failures that pause the routine.
    pub max_failures: u32,
    /// The newest failed item of the routine that the snapshot lists.
    pub item: Option<i64>,
    /// The failure's signature (see [`signature`]); `None` with no probe text to sign.
    pub signature: Option<String>,
    /// The key of the first episode of this fan-out (its own key when it is alone). An advisory is
    /// kept once per leader and signature.
    pub leader_key: String,
    /// The keys of the other episodes of the same fan-out.
    pub shared_with: Vec<String>,
}

/// The run start in a notice key `rN-<state>-<ms>`.
fn since_of(key: &str) -> Option<i64> {
    key.rsplit('-').next()?.parse().ok()
}

/// Every episode of `s`, newest run first. Failing runs that began close together with the same
/// failure text are linked as one fan-out.
#[must_use]
pub fn episodes(s: &Snapshot) -> Vec<Episode> {
    let mut out: Vec<Episode> = Vec::new();
    for n in s.notices.iter().filter(|n| n.state == "failing") {
        let Some(since) = since_of(&n.key) else {
            continue;
        };
        let recovered: Option<&Notice> = s.notices.iter().find(|r| {
            r.state == "recovered" && r.routine == n.routine && since_of(&r.key) == Some(since)
        });
        let routine = s.routines.iter().find(|r| r.id == n.routine);
        let item = s
            .items
            .iter()
            .filter(|i| i.routine == Some(n.routine) && i.state == "failed")
            .map(|i| i.id)
            .max();
        let signature = item
            .and_then(|i| s.evidence.get(&i))
            .and_then(|rows| signature(rows));
        out.push(Episode {
            key: n.key.clone(),
            routine: n.routine,
            routine_title: n.routine_title.clone(),
            since_ms: since,
            state: if recovered.is_some() {
                EpisodeState::Recovered
            } else {
                EpisodeState::Failing
            },
            notified_ms: n.at_ms,
            recovered_ms: recovered.map(|r| r.at_ms),
            failures: routine.map_or(0, |r| r.consecutive_failures),
            max_failures: routine.map_or(0, |r| r.max_failures),
            item,
            signature,
            leader_key: n.key.clone(),
            shared_with: Vec::new(),
        });
    }
    link_fan_outs(&mut out);
    out.sort_by(|a, b| b.since_ms.cmp(&a.since_ms).then_with(|| a.key.cmp(&b.key)));
    out
}

fn link_fan_outs(eps: &mut [Episode]) {
    let mut order: Vec<usize> = (0..eps.len())
        .filter(|&i| eps[i].state == EpisodeState::Failing && eps[i].signature.is_some())
        .collect();
    order.sort_by(|&a, &b| {
        eps[a]
            .since_ms
            .cmp(&eps[b].since_ms)
            .then_with(|| eps[a].key.cmp(&eps[b].key))
    });
    let mut grouped = vec![false; eps.len()];
    for (pos, &lead) in order.iter().enumerate() {
        if grouped[lead] {
            continue;
        }
        grouped[lead] = true;
        let mut members = vec![lead];
        for &other in &order[pos + 1..] {
            if grouped[other]
                || eps[other].signature != eps[lead].signature
                || eps[other].since_ms - eps[lead].since_ms > FAN_OUT_WINDOW_MS
            {
                continue;
            }
            grouped[other] = true;
            members.push(other);
        }
        let keys: Vec<String> = members.iter().map(|&m| eps[m].key.clone()).collect();
        let leader = keys[0].clone();
        for &m in &members {
            eps[m].leader_key.clone_from(&leader);
            eps[m].shared_with = keys.iter().filter(|k| **k != eps[m].key).cloned().collect();
        }
    }
}

/// "3 watches began failing within one tick with identical failure text" for an episode that
/// shares its failure with others; `None` for one that stands alone.
#[must_use]
pub fn fan_out_line(e: &Episode) -> Option<String> {
    (!e.shared_with.is_empty()).then(|| {
        format!(
            "{} watches began failing within one tick with identical failure text",
            e.shared_with.len() + 1
        )
    })
}

/// The `(name, text)` sources an advisory is asked about: every probe row with text, named
/// `evidence-<row id>`, oldest first: the same as Core's own `diagnosis_sources`. Core's own
/// control rows (`core.*`: "item started", "watch failed: criterion 1 not met ...") say that
/// something failed, never why, so the model is not shown them (as in [`signature`]).
#[must_use]
pub fn advice_sources(rows: &[EvidenceRow]) -> Vec<(String, String)> {
    rows.iter()
        .filter(|r| !r.call.starts_with("core.") && !r.output.trim().is_empty())
        .filter(|r| !task_receipt::is_unreadable_row(r))
        .map(|r| (format!("evidence-{}", r.id), r.output.clone()))
        .collect()
}

/// A hash of what the probe said when the item failed: the text of every row that is not one of
/// Core's own control rows (those carry ids and counters), whitespace collapsed and timestamp-like
/// words replaced. The call's name is not part of it, so three watches that print the same cause
/// sign the same. Identical repeated failures sign the same; a changed cause
/// signs differently. `None` when no row carries probe text.
#[must_use]
pub fn signature(rows: &[EvidenceRow]) -> Option<String> {
    let mut hash = Sha256::new();
    let mut any = false;
    for r in rows
        .iter()
        .filter(|r| !r.call.starts_with("core.") && !r.output.trim().is_empty())
    {
        any = true;
        hash.update(normalise(&r.output).as_bytes());
        hash.update([0]);
    }
    any.then(|| format!("{:x}", hash.finalize()))
}

fn normalise(text: &str) -> String {
    text.split_whitespace()
        .map(|w| if timey(w) { "<t>" } else { w })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A word that is a clock reading, a date or an epoch number (so a repeated failure does not look
/// new because the time moved).
fn timey(word: &str) -> bool {
    let w = word.trim_matches(|c: char| ",;.()[]\"'".contains(c));
    if w.len() < 8 || !w.chars().any(|c| c.is_ascii_digit()) {
        return false;
    }
    if !w
        .chars()
        .all(|c| c.is_ascii_digit() || ":.-+TZ/".contains(c))
    {
        return false;
    }
    let digits_only = w.chars().all(|c| c.is_ascii_digit());
    if digits_only {
        return w.len() >= 10;
    }
    w.contains(':') || w.matches('-').count() >= 2
}
