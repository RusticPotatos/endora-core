//! Repeat-failure detection over Core's own list of completed items (work #246). Pure: a parsed
//! snapshot in, findings out; it opens no file, socket or database, reads no clock and keeps
//! nothing between calls.
//!
//! A routine is flagged only when its **newest completed item failed** (a recovered watch is
//! never flagged) and its newest [`WINDOW`] completed items hold a repetition:
//!
//! 1. [`Class::RepeatCause`]: the newest failure has a known cause (an `episode::signature`) and
//!    the trailing run of failures with that same known cause is [`REPEAT_AT`] or more;
//!    [`Severity::Stuck`] from [`STUCK_AT`].
//! 2. [`Class::FlappingCause`]: not the above, but that known cause appears [`REPEAT_AT`] or more
//!    times among the failures of the window (successes or other causes in between).
//! 3. [`Class::ChangingCause`]: not either, but the trailing run of failures (any causes, known or
//!    not) is [`REPEAT_AT`] or more.
//!
//! An unknown cause equals nothing, not even another unknown one: it can only reach the third
//! class. Items that are not `done` or `failed` (`open`, `running`, `blocked`, any other word) are
//! left out before the window is cut: they are neither failures nor successes.
//!
//! Every field of a [`Finding`] is a closed word, a Core id or count, the owner's own routine
//! title, or the existing `episode::signature` digest. No evidence text, item title or reason is
//! ever read into one.

use std::collections::BTreeSet;

use crate::episode::signature;
use crate::view::Snapshot;

/// Window of completed items looked at per routine.
pub const WINDOW: usize = 8;
/// Failures that make a repetition.
pub const REPEAT_AT: u32 = 3;
/// Same-cause failures in a row that make it stuck.
pub const STUCK_AT: u32 = 6;

/// The kind of repetition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// The same known cause, in a row.
    RepeatCause,
    /// The same known cause, interrupted.
    FlappingCause,
    /// Failures in a row whose causes differ or are unknown.
    ChangingCause,
}

impl Class {
    /// The word in JSON and on pages.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::RepeatCause => "repeat_cause",
            Self::FlappingCause => "flapping_cause",
            Self::ChangingCause => "changing_cause",
        }
    }
}

/// How serious.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Three or more.
    Repeating,
    /// Six or more of the same cause in a row.
    Stuck,
}

impl Severity {
    /// The word in JSON and on pages.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Repeating => "repeating",
            Self::Stuck => "stuck",
        }
    }
}

/// One completed item of a routine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Whether it failed.
    pub failed: bool,
    /// The failure's signature, `None` when unknown.
    pub signature: Option<String>,
}

/// A verdict over one window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    /// The class.
    pub class: Class,
    /// The severity.
    pub severity: Severity,
    /// The count.
    pub count: u32,
    /// Offset in the window of the oldest supporting item.
    pub since_offset: usize,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The routine.
    pub routine: i64,
    /// Its title.
    pub routine_title: String,
    /// The class.
    pub class: Class,
    /// The severity.
    pub severity: Severity,
    /// The count.
    pub count: u32,
    /// The oldest supporting item.
    pub since_item: i64,
    /// The newest completed item.
    pub item: i64,
    /// The newest failure's signature.
    pub signature: Option<String>,
    /// Whether the routine is paused.
    pub paused: bool,
}

impl Severity {
    const fn rank(self) -> u8 {
        match self {
            Self::Stuck => 0,
            Self::Repeating => 1,
        }
    }
}

/// The verdict for the newest [`WINDOW`] steps of `tail` (oldest first), or `None`. The
/// `since_offset` indexes the part of `tail` that was looked at.
#[must_use]
pub fn classify_tail(tail: &[Step]) -> Option<Verdict> {
    let tail = &tail[tail.len().saturating_sub(WINDOW)..];
    let newest = tail.last().filter(|s| s.failed)?;
    let n = tail.len();
    if let Some(sig) = newest.signature.as_deref() {
        let same = |s: &Step| s.failed && s.signature.as_deref() == Some(sig);
        let run = tail.iter().rev().take_while(|s| same(s)).count();
        if run >= REPEAT_AT as usize {
            return Some(Verdict {
                class: Class::RepeatCause,
                severity: if run >= STUCK_AT as usize {
                    Severity::Stuck
                } else {
                    Severity::Repeating
                },
                count: u32::try_from(run).unwrap_or(u32::MAX),
                since_offset: n - run,
            });
        }
        let matches: Vec<usize> = (0..n).filter(|&k| same(&tail[k])).collect();
        if matches.len() >= REPEAT_AT as usize {
            return Some(Verdict {
                class: Class::FlappingCause,
                severity: Severity::Repeating,
                count: u32::try_from(matches.len()).unwrap_or(u32::MAX),
                since_offset: matches[0],
            });
        }
    }
    let failed_run = tail.iter().rev().take_while(|s| s.failed).count();
    (failed_run >= REPEAT_AT as usize).then(|| Verdict {
        class: Class::ChangingCause,
        severity: Severity::Repeating,
        count: u32::try_from(failed_run).unwrap_or(u32::MAX),
        since_offset: n - failed_run,
    })
}

/// The verdict as `(class, severity, count)` for the newest [`WINDOW`] of `steps`.
#[must_use]
pub fn classify(steps: &[Step]) -> Option<(Class, Severity, u32)> {
    classify_tail(steps).map(|v| (v.class, v.severity, v.count))
}

/// Every finding of a snapshot: at most one per routine that is not retired, `stuck` before
/// `repeating`, then by routine id.
#[must_use]
pub fn findings(s: &Snapshot) -> Vec<Finding> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for r in s.routines.iter().filter(|r| r.status != "retired") {
        if !seen.insert(r.id) {
            continue;
        }
        let mut done: Vec<_> = s
            .items
            .iter()
            .filter(|i| i.routine == Some(r.id) && matches!(i.state.as_str(), "done" | "failed"))
            .collect();
        done.sort_by_key(|i| i.id);
        let window = &done[done.len().saturating_sub(WINDOW)..];
        let tail: Vec<Step> = window
            .iter()
            .map(|i| {
                let failed = i.state == "failed";
                Step {
                    failed,
                    signature: if failed {
                        s.evidence.get(&i.id).and_then(|rows| signature(rows))
                    } else {
                        None
                    },
                }
            })
            .collect();
        let Some(v) = classify_tail(&tail) else {
            continue;
        };
        let (Some(first), Some(newest)) = (window.get(v.since_offset), window.last()) else {
            continue;
        };
        out.push(Finding {
            routine: r.id,
            routine_title: r.title.clone(),
            class: v.class,
            severity: v.severity,
            count: v.count,
            since_item: first.id,
            item: newest.id,
            signature: match v.class {
                Class::ChangingCause => None,
                _ => tail.last().and_then(|t| t.signature.clone()),
            },
            paused: r.status.starts_with("paused"),
        });
    }
    out.sort_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then_with(|| a.routine.cmp(&b.routine))
    });
    out
}

/// The fixed sentence for a finding: a template picked by its class, one integer, and the word
/// `stuck` when it is. Nothing else is ever in it.
#[must_use]
pub fn summary(f: &Finding) -> String {
    let base = match f.class {
        Class::RepeatCause => format!("same cause {} times in a row", f.count),
        Class::FlappingCause => format!(
            "same cause {} times in the last {WINDOW}, with other results between",
            f.count
        ),
        Class::ChangingCause => {
            format!("{} failures in a row, causes differ or unknown", f.count)
        }
    };
    if f.severity == Severity::Stuck {
        format!("{base}, stuck")
    } else {
        base
    }
}
