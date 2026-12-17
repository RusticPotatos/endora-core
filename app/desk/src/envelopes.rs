//! # Host health from the envelope check (work #247)
//!
//! Pure: the bytes of the envelope check's two recorded files (`envelope.jsonl`, the history, and
//! `envelope-meta.json`, the last-success stamps) and the Desk clock in whole seconds go in, a
//! [`Report`] comes out. Nothing here touches a file, a socket, the environment, a process or the
//! clock; the one adapter is `reader_envelope`, and the Desk passes the time in.
//!
//! What a report claims, and no more: the health of the **last recorded sample** (the newest valid
//! history row) under the detector's rules R1 (free space per volume), R2 (24 h consumption jump,
//! built-in floors), R7 (swap-out rate, memory pressure, memory available) and the R11 conditions the
//! two files can show (failed sources, stale stamps, damaged lines, a damaged freshness file). R9
//! (class budgets) is never evaluated and every summary says so. The certified Python detector is
//! the oracle; the golden vectors under `tests/fixtures/envelopes` pin this module to it.
//!
//! Where the Desk is deliberately stricter than the detector, each divergence has an identifier and
//! vectors: D1 (line over 16,384 bytes), D2 (a byte, page or size counter over 2^53, or one serde_json
//! cannot read as an integer), D3 (`-0` in an integer field), D4 (non-ASCII digits in a stamp), D6
//! (mount label shape, `mem`, at most 8 mounts), D7 (host or boot id over 128 bytes), D8 (page size
//! over 2^20), D9 (what serde_json itself refuses: nesting deeper than its limit, a number out of
//! `f64` range) and D10 (freshness keys must be label-shaped, at most 16). Those are nine populated
//! identifiers; there is no D5. Each one only ever turns an accepted line into a damaged one, or the
//! freshness file into a rejected one: the Desk is louder than the detector, never quieter.
//!
//! The Desk-only guards: G1 (the newest sample is more than 36 h old: `sample_stale`), G2 (rows of
//! more than one host: `history_mixed_hosts`, nothing evaluated), G3 (the closed label vocabulary:
//! `root`, `scratch`, `mac_data` and `mem` are shown as such, every other label only as `other_N`),
//! G4 (the read gate is held: `reader_busy`), G5 (no valid row) and G6 (more than 2,000 lines).
//!
//! Privacy: no string read from the files reaches a [`Report`]. Labels pass through
//! [`public_ids`]; host, boot id, error texts, freshness keys, numbers of bytes, device ids, line
//! numbers and parser messages are dropped after validation.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

/// The history file's name, the only other name the adapter opens besides [`META_FILE`].
pub const HISTORY_FILE: &str = "envelope.jsonl";
/// The freshness file's name.
pub const META_FILE: &str = "envelope-meta.json";
/// Largest history file read; a larger one is never partially read.
pub const HISTORY_CAP: u64 = 2_097_152;
/// Largest freshness file read.
pub const META_CAP: u64 = 65_536;
/// Longest non-blank history line (D1).
pub const LINE_MAX: usize = 16_384;
/// Most non-blank history lines (G6); the detector keeps 400 rows.
pub const LINES_MAX: usize = 2_000;
/// Most mounts in one row (D6).
pub const MOUNTS_MAX: usize = 8;
/// Largest byte, page or size counter (D2): every comparison stays exact in `f64`.
pub const COUNTER_MAX: u64 = 1 << 53;
/// Largest page size (D8).
pub const PAGE_SIZE_MAX: u64 = 1 << 20;
/// Longest host and boot id, in bytes (D7).
pub const TEXT_MAX: usize = 128;
/// Most freshness keys (D10): up to 9 current sources plus 7 dropped ones.
pub const META_KEYS_MAX: usize = 16;
/// The 36 h limit for a stamp and for the newest sample (strictly older is stale).
pub const STALE_SECONDS: i64 = 129_600;
/// Most `other_N` public ids: 8 row mounts plus 16 freshness keys.
pub const OTHER_MAX: usize = 24;

/// Detector conditions the two files cannot show.
pub const R11_NOT_OBSERVABLE: [&str; 6] = [
    "deadline",
    "lock",
    "quarantine_write",
    "report_write",
    "state_write",
    "unrecorded_attempts",
];

/// Issue codes of the error class (closed).
pub const ERROR_CODES: [&str; 23] = [
    "dir_missing",
    "dir_not_a_directory",
    "dir_symlink",
    "dir_unreadable",
    "history_changed",
    "history_corrupt_line",
    "history_missing",
    "history_mixed_hosts",
    "history_not_regular",
    "history_symlink",
    "history_too_large",
    "history_too_many_lines",
    "history_unreadable",
    "meta_changed",
    "meta_invalid",
    "meta_not_regular",
    "meta_source_label_rejected",
    "meta_symlink",
    "meta_too_large",
    "meta_unreadable",
    "no_valid_rows",
    "reader_busy",
    "source_unavailable",
];

/// Issue codes of the stale class (closed).
pub const STALE_CODES: [&str; 2] = ["sample_stale", "source_stale"];

/// The sentence every banner ends with.
pub const R9_SENTENCE: &str =
    "Class budgets (R9) are not checked here, so this is not the full envelope check.";
/// What the page checks and what it cannot see.
pub const COVERAGE_SENTENCE: &str = "Checked here: R1, R2, R7 and the R11 conditions visible in the two recorded files. Not visible here: collection attempts that were not recorded, deadline, lock, state, report and quarantine write failures.";
/// The R2 floors are the defaults (parity limit P1).
pub const FLOORS_SENTENCE: &str = "R2 floors are the built-in defaults (root 5, scratch 5, mac_data 40, other volumes 10 GiB); per-volume overrides are not recorded and not shown.";
/// How other volume names are shown.
pub const LABELS_SENTENCE: &str = "Volume names other than root, scratch and mac_data are shown as other_1, other_2 and so on; the numbers hold within this page only.";
/// When there is no newest valid row.
pub const NO_SAMPLE_SENTENCE: &str = "No usable recorded sample.";
/// When a rule is still building its baseline.
pub const WARMING_SENTENCE: &str = "Warming up: baselines for some rules are still building.";

const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;
const KNOWN_LABELS: [&str; 4] = ["mac_data", "mem", "root", "scratch"];
const ROW_KEYS: [&str; 9] = [
    "schema_version",
    "collected_at_utc",
    "utc_date",
    "host",
    "boot_id",
    "page_size",
    "mounts",
    "mem",
    "sources",
];
const MEM_KEYS: [&str; 4] = [
    "mem_available_bytes",
    "swap_total_bytes",
    "swap_free_bytes",
    "pswpout_pages",
];

/// Why the configured directory cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirFault {
    /// It does not exist.
    Missing,
    /// It is not a directory.
    NotADirectory,
    /// It is a symbolic link (refused).
    Symlink,
    /// It cannot be searched or read.
    Unreadable,
}

impl DirFault {
    /// The issue code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Missing => "dir_missing",
            Self::NotADirectory => "dir_not_a_directory",
            Self::Symlink => "dir_symlink",
            Self::Unreadable => "dir_unreadable",
        }
    }
}

/// Why one of the two files cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFault {
    /// It does not exist (for the freshness file the adapter reports "no stamps" instead).
    Missing,
    /// It is a symbolic link (refused).
    Symlink,
    /// It is not a regular file.
    NotRegular,
    /// It is over its cap, before or during the read.
    TooLarge,
    /// It cannot be opened or read.
    Unreadable,
    /// The file or the directory was replaced while it was being opened.
    Changed,
}

impl FileFault {
    /// The issue code for the history file (`history`) or the freshness file.
    #[must_use]
    pub const fn code(self, history: bool) -> &'static str {
        match (self, history) {
            (Self::Missing, true) => "history_missing",
            (Self::Symlink, true) => "history_symlink",
            (Self::NotRegular, true) => "history_not_regular",
            (Self::TooLarge, true) => "history_too_large",
            (Self::Unreadable, true) => "history_unreadable",
            (Self::Changed, true) => "history_changed",
            (Self::Missing | Self::Unreadable, false) => "meta_unreadable",
            (Self::Symlink, false) => "meta_symlink",
            (Self::NotRegular, false) => "meta_not_regular",
            (Self::TooLarge, false) => "meta_too_large",
            (Self::Changed, false) => "meta_changed",
        }
    }
}

/// What the evaluator is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// No `envelope-dir` line: nothing is read.
    Unconfigured,
    /// Another evaluation holds the read gate: nothing is read (G4).
    Busy,
    /// The directory cannot be used.
    DirFault(DirFault),
    /// The two files as read.
    Files {
        /// The history bytes.
        history: Result<Vec<u8>, FileFault>,
        /// The freshness bytes; `None` when there is no freshness file (no stamps, not an error).
        meta: Result<Option<Vec<u8>>, FileFault>,
    },
}

/// The overall status, in precedence order (closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// No `envelope-dir` line.
    Unconfigured,
    /// An error-class issue.
    Error,
    /// A stale-class issue.
    Stale,
    /// A volume critically low on free space (R1).
    Alert,
    /// A rule needs attention.
    Warn,
    /// The recorded checks shown passed.
    Ok,
}

impl Status {
    /// The word in the JSON.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::Error => "error",
            Self::Stale => "stale",
            Self::Alert => "alert",
            Self::Warn => "warn",
            Self::Ok => "ok",
        }
    }
}

/// How much of the newest sample's sources carry a usable last-success stamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// Every source has one.
    Full,
    /// Some do.
    Partial,
    /// None do, or there is no usable freshness file, or no sample.
    None,
}

impl Coverage {
    /// The word in the JSON.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::None => "none",
        }
    }
}

/// A rule shown in the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleId {
    /// Free space of one volume.
    R1,
    /// The 24 h consumption jump of one volume.
    R2,
    /// The swap-out rate.
    R7a,
    /// Memory pressure (PSI full avg300).
    R7b,
    /// Memory available.
    R7c,
}

impl RuleId {
    /// The word in the JSON.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::R1 => "R1",
            Self::R2 => "R2",
            Self::R7a => "R7a",
            Self::R7b => "R7b",
            Self::R7c => "R7c",
        }
    }
    /// The unit of its value.
    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            Self::R1 | Self::R2 | Self::R7c => "gib",
            Self::R7a => "mib_per_day",
            Self::R7b => "psi_pct",
        }
    }
}

/// A rule's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleStatus {
    /// Passed.
    Ok,
    /// Needs attention.
    Warn,
    /// Critical (R1 only).
    Alert,
    /// The baseline is still building.
    Warmup,
}

impl RuleStatus {
    /// The word in the JSON.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Alert => "alert",
            Self::Warmup => "warmup",
        }
    }
}

/// Why a rule is warming up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// No earlier sample to compare with.
    NoBaseline,
    /// Earlier samples in the window are of another volume (size or device changed).
    IdentityChanged,
    /// A reboot, a page size change or a counter decrease.
    NewBaseline,
    /// The previous sample is under 1 h old.
    TooSoon,
}

impl Reason {
    /// The word in the JSON.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::NoBaseline => "no_baseline",
            Self::IdentityChanged => "identity_changed",
            Self::NewBaseline => "new_baseline",
            Self::TooSoon => "too_soon",
        }
    }
    /// The words on the page.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::NoBaseline => "warming up: no earlier sample to compare with",
            Self::IdentityChanged => "warming up: the volume's size or device changed",
            Self::NewBaseline => "warming up: reboot, page size change or counter decrease",
            Self::TooSoon => "warming up: the previous sample is under 1 h old",
        }
    }
}

/// One rule's result. Every string is from the closed vocabulary.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    /// Which rule.
    pub id: RuleId,
    /// The volume's public id (R1, R2).
    pub volume: Option<String>,
    /// Its status.
    pub status: RuleStatus,
    /// The displayed value, rounded for reading (the decision used the exact value).
    pub value: Option<f64>,
    /// The R2 floor in GiB.
    pub floor_gib: Option<f64>,
    /// R1: free percent, one decimal.
    pub free_pct: Option<f64>,
    /// R1: size in GiB, one decimal.
    pub size_gib: Option<f64>,
    /// Why it is warming up.
    pub reason: Option<Reason>,
}

/// The R12 counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Rules with a result (ok, warn, alert).
    pub checked: u64,
    /// Rules warming up.
    pub skipped: u64,
    /// The sum of every issue count.
    pub errors: u64,
    /// Rules at warn or alert.
    pub findings: u64,
}

/// What the Desk says about host health.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// Whether an `envelope-dir` line is set.
    pub configured: bool,
    /// The overall status.
    pub status: Status,
    /// A rule is warming up.
    pub warming_up: bool,
    /// The Desk clock, whole seconds times 1000.
    pub as_of_ms: i64,
    /// The newest valid row's stamp, Unix seconds.
    pub latest_s: Option<i64>,
    /// Its age in hours, one decimal.
    pub age_hours: Option<f64>,
    /// Valid rows.
    pub sample_count: u64,
    /// The counts.
    pub counts: Counts,
    /// Freshness coverage.
    pub freshness: Coverage,
    /// The rules, volumes by public id then R7a, R7b, R7c.
    pub rules: Vec<Rule>,
    /// `(code, count)`, sorted by code.
    pub issues: Vec<(&'static str, u64)>,
    /// Public ids of failed sources, sorted.
    pub failed_sources: Vec<String>,
    /// Public ids of stale sources, sorted.
    pub stale_sources: Vec<String>,
}

impl Report {
    /// The newest sample's stamp, re-formatted from the parsed instant (never copied).
    #[must_use]
    pub fn latest_collected_at_utc(&self) -> Option<String> {
        self.latest_s.map(format_stamp)
    }
}

/// The mutation self-test's switches: `None` is the evaluator; every other value breaks exactly one
/// rule, so the golden vectors can show they would catch it. No production module uses this.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutant {
    /// The real evaluator.
    None,
    /// R1 warns under 25 percent instead of 20.
    R1WarnDivisor4,
    /// R2 warns at the floor instead of above it.
    R2GreaterOrEqual,
    /// R7a needs 3,601 s instead of 3,600.
    R7MinElapsed3601,
    /// A stamp exactly 36 h old is stale.
    SourceStaleGreaterOrEqual,
    /// R2 takes the last of equally near baselines instead of the first.
    R2LastMin,
    /// A sample exactly 36 h old is stale.
    SampleAgeGreaterOrEqual,
    /// Mixed hosts are not refused.
    NoMixedHostCheck,
    /// Freshness keys are not shape-checked.
    NoD10Check,
    /// Labels are shown as read.
    IdentityLabels,
    /// Display rounding is half-up.
    HalfUpRounding,
}

/// Evaluates the input at the Desk clock `now_s` (Unix seconds).
#[must_use]
pub fn evaluate(input: &Input, now_s: i64) -> Report {
    evaluate_mutant(input, now_s, Mutant::None)
}

/// [`evaluate`] with one rule broken on purpose (the mutation self-test only).
#[doc(hidden)]
#[must_use]
pub fn evaluate_mutant(input: &Input, now_s: i64, m: Mutant) -> Report {
    let mut report = Report {
        configured: true,
        status: Status::Error,
        warming_up: false,
        as_of_ms: now_s.saturating_mul(1000),
        latest_s: None,
        age_hours: None,
        sample_count: 0,
        counts: Counts::default(),
        freshness: Coverage::None,
        rules: Vec::new(),
        issues: Vec::new(),
        failed_sources: Vec::new(),
        stale_sources: Vec::new(),
    };
    let mut issues = Issues::default();
    match input {
        Input::Unconfigured => {
            report.configured = false;
        }
        Input::Busy => issues.bump("reader_busy", 1),
        Input::DirFault(f) => issues.bump(f.code(), 1),
        Input::Files { history, meta } => {
            evaluate_files(history, meta, now_s, m, &mut report, &mut issues);
        }
    }
    finish(report, issues)
}

#[derive(Default)]
struct Issues(BTreeMap<&'static str, u64>);

impl Issues {
    fn bump(&mut self, code: &'static str, n: u64) {
        if n > 0 {
            *self.0.entry(code).or_insert(0) += n;
        }
    }
}

fn finish(mut r: Report, issues: Issues) -> Report {
    r.issues = issues.0.into_iter().collect();
    r.counts.errors = r.issues.iter().map(|(_, n)| n).sum();
    for rule in &r.rules {
        match rule.status {
            RuleStatus::Ok => r.counts.checked += 1,
            RuleStatus::Warn | RuleStatus::Alert => {
                r.counts.checked += 1;
                r.counts.findings += 1;
            }
            RuleStatus::Warmup => r.counts.skipped += 1,
        }
    }
    r.warming_up = r.counts.skipped > 0;
    let has = |codes: &[&str]| r.issues.iter().any(|(c, _)| codes.contains(c));
    let rule_is = |s: RuleStatus| r.rules.iter().any(|x| x.status == s);
    r.status = if !r.configured {
        Status::Unconfigured
    } else if has(&ERROR_CODES) {
        Status::Error
    } else if has(&STALE_CODES) {
        Status::Stale
    } else if rule_is(RuleStatus::Alert) {
        Status::Alert
    } else if rule_is(RuleStatus::Warn) {
        Status::Warn
    } else {
        Status::Ok
    };
    r
}

// ---- reading the files ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Volume {
    size: u64,
    avail: u64,
    dev: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct Memory {
    available: u64,
    pswpout: u64,
    psi: f64,
}

/// One accepted history row: only what the rules need. Host and boot id are kept to compare, never
/// to show.
#[derive(Debug, Clone)]
struct Row {
    t: i64,
    host: String,
    boot: Option<String>,
    page_size: Option<u64>,
    mounts: BTreeMap<String, Option<Volume>>,
    mem: Option<Memory>,
    sources: BTreeMap<String, bool>,
}

enum MetaError {
    Invalid,
    LabelRejected,
}

fn evaluate_files(
    history: &Result<Vec<u8>, FileFault>,
    meta: &Result<Option<Vec<u8>>, FileFault>,
    now_s: i64,
    m: Mutant,
    report: &mut Report,
    issues: &mut Issues,
) {
    let stamps = match meta {
        Err(f) => {
            issues.bump(f.code(false), 1);
            None
        }
        Ok(None) => None,
        Ok(Some(bytes)) => match parse_meta(bytes, now_s, m) {
            Ok(s) => Some(s),
            Err(MetaError::Invalid) => {
                issues.bump("meta_invalid", 1);
                None
            }
            Err(MetaError::LabelRejected) => {
                issues.bump("meta_source_label_rejected", 1);
                None
            }
        },
    };
    let bytes = match history {
        Err(f) => {
            issues.bump(f.code(true), 1);
            return;
        }
        Ok(b) => b,
    };
    let lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    if lines.iter().filter(|l| !is_blank(l)).count() > LINES_MAX {
        issues.bump("history_too_many_lines", 1);
        return;
    }
    let (rows, corrupt) = load_rows(&lines, now_s);
    issues.bump("history_corrupt_line", corrupt);
    let Some(latest) = rows.last() else {
        issues.bump("no_valid_rows", 1);
        return;
    };
    let hosts: BTreeSet<&str> = rows.iter().map(|r| r.host.as_str()).collect();
    if hosts.len() > 1 && m != Mutant::NoMixedHostCheck {
        issues.bump("history_mixed_hosts", 1);
        return;
    }
    let earlier = &rows[..rows.len() - 1];
    let empty = BTreeMap::new();
    let stamps_ref = stamps.as_ref().unwrap_or(&empty);
    let mut labels: BTreeSet<String> = latest.sources.keys().cloned().collect();
    labels.extend(stamps_ref.keys().cloned());
    let ids = if m == Mutant::IdentityLabels {
        labels.iter().map(|l| (l.clone(), l.clone())).collect()
    } else {
        public_ids(&labels)
    };
    let id = |l: &str| ids.get(l).cloned().unwrap_or_default();

    let mut failed: Vec<String> = latest
        .sources
        .iter()
        .filter(|(_, ok)| !**ok)
        .map(|(l, _)| id(l))
        .collect();
    failed.sort();
    let mut stale: Vec<String> = labels
        .iter()
        .filter(|l| {
            stamps_ref.get(*l).is_some_and(|t| {
                let age = now_s - t;
                if m == Mutant::SourceStaleGreaterOrEqual {
                    age >= STALE_SECONDS
                } else {
                    age > STALE_SECONDS
                }
            })
        })
        .map(|l| id(l))
        .collect();
    stale.sort();
    issues.bump("source_unavailable", failed.len() as u64);
    issues.bump("source_stale", stale.len() as u64);
    let age = now_s - latest.t;
    let sample_stale = if m == Mutant::SampleAgeGreaterOrEqual {
        age >= STALE_SECONDS
    } else {
        age > STALE_SECONDS
    };
    if sample_stale {
        issues.bump("sample_stale", 1);
    }
    let sources: BTreeSet<&String> = latest.sources.keys().collect();
    let stamped = sources
        .iter()
        .filter(|s| stamps_ref.contains_key(**s))
        .count();
    report.freshness = if stamped == sources.len() {
        Coverage::Full
    } else if stamped > 0 {
        Coverage::Partial
    } else {
        Coverage::None
    };
    report.latest_s = Some(latest.t);
    report.age_hours = Some(round(age as f64 / 3600.0, 1, m));
    report.sample_count = rows.len() as u64;
    report.failed_sources = failed;
    report.stale_sources = stale;
    report.rules = rules(latest, earlier, &id, m);
}

fn is_blank(line: &[u8]) -> bool {
    line.iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
}

/// Accepts rows as the detector's `load_history` does, minus the Desk's stricter rules: a line the
/// Desk refuses counts as damaged and never blocks a later one (duplicate date and stamp order are
/// tracked over accepted rows only).
fn load_rows(lines: &[&[u8]], now_s: i64) -> (Vec<Row>, u64) {
    let mut rows: Vec<Row> = Vec::new();
    let mut corrupt = 0;
    let mut dates: BTreeSet<(String, i64)> = BTreeSet::new();
    let mut last: BTreeMap<String, i64> = BTreeMap::new();
    for line in lines.iter().filter(|l| !is_blank(l)) {
        let Some(row) = parse_row(line, now_s) else {
            corrupt += 1;
            continue;
        };
        let day = (row.host.clone(), row.t.div_euclid(86_400));
        if dates.contains(&day) || last.get(&row.host).is_some_and(|t| row.t <= *t) {
            corrupt += 1;
            continue;
        }
        dates.insert(day);
        last.insert(row.host.clone(), row.t);
        rows.push(row);
    }
    (rows, corrupt)
}

/// A non-negative integer that serde_json read as one, at most [`COUNTER_MAX`] (D2, D3). Bool,
/// floats (including `1.0` and `-0`), negative numbers and strings are refused.
#[must_use]
pub fn strict_int(v: &Value) -> Option<u64> {
    let n = v.as_number()?;
    if !n.is_u64() {
        return None;
    }
    n.as_u64().filter(|x| *x <= COUNTER_MAX)
}

/// Python's `str.isspace` for one character (Rust's `char::is_whitespace` minus U+001C..U+001F).
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn text_in(v: &Value, max: usize) -> Option<&str> {
    v.as_str().filter(|s| !s.is_empty() && s.len() <= max)
}

fn parse_row(line: &[u8], now_s: i64) -> Option<Row> {
    if line.len() > LINE_MAX {
        return None;
    }
    let text = std::str::from_utf8(line).ok()?;
    let v: Value = serde_json::from_str(text).ok()?;
    let o = v.as_object()?;
    if o.get("schema_version").and_then(strict_int) != Some(1) {
        return None;
    }
    let mounts = o.get("mounts")?.as_object()?;
    let sources = o.get("sources")?.as_object()?;
    if !ROW_KEYS.iter().all(|k| o.contains_key(*k)) {
        return None;
    }
    let stamp = o["collected_at_utc"].as_str()?;
    let t = parse_stamp(stamp).filter(|t| *t <= now_s)?;
    if o["utc_date"].as_str() != Some(&stamp[..10]) {
        return None;
    }
    let host = text_in(&o["host"], TEXT_MAX)?;
    if mounts.len() > MOUNTS_MAX || mounts.keys().any(|l| !is_label(l) || l == "mem") {
        return None;
    }
    if sources.len() != mounts.len() + 1
        || !sources.contains_key("mem")
        || !mounts.keys().all(|l| sources.contains_key(l))
    {
        return None;
    }
    let mut row = Row {
        t,
        host: host.to_owned(),
        boot: None,
        page_size: None,
        mounts: BTreeMap::new(),
        mem: None,
        sources: BTreeMap::new(),
    };
    for (name, s) in sources {
        let ok = source_ok(s)?;
        row.sources.insert(name.clone(), ok);
        if name == "mem" {
            if !ok {
                if !(o["mem"].is_null() && o["boot_id"].is_null() && o["page_size"].is_null()) {
                    return None;
                }
                continue;
            }
            row.mem = Some(check_mem(&o["mem"])?);
            row.boot = Some(text_in(&o["boot_id"], TEXT_MAX)?.to_owned());
            row.page_size =
                Some(strict_int(&o["page_size"]).filter(|p| *p > 0 && *p <= PAGE_SIZE_MAX)?);
            continue;
        }
        let m = &mounts[name];
        if !ok {
            if !m.is_null() {
                return None;
            }
            row.mounts.insert(name.clone(), None);
            continue;
        }
        let m = m.as_object()?;
        let dev = m.get("dev").filter(|d| !d.is_null());
        if name != "mac_data" && dev.is_none() {
            return None;
        }
        row.mounts.insert(name.clone(), Some(check_vol(m, dev)?));
    }
    Some(row)
}

/// A source object: exactly `ok` and `error`; ok with a null error, or failed with a non-blank one.
fn source_ok(s: &Value) -> Option<bool> {
    let s = s.as_object()?;
    if s.len() != 2 || !s.contains_key("error") {
        return None;
    }
    let ok = s.get("ok")?.as_bool()?;
    let fine = if ok {
        s["error"].is_null()
    } else {
        s["error"]
            .as_str()
            .is_some_and(|e| e.chars().any(|c| !py_space(c)))
    };
    fine.then_some(ok)
}

fn check_vol(m: &Map<String, Value>, dev: Option<&Value>) -> Option<Volume> {
    let size = strict_int(m.get("size_bytes")?)?;
    let avail = strict_int(m.get("avail_bytes")?)?;
    if size == 0 || avail > size {
        return None;
    }
    let dev = match dev {
        None => None,
        Some(d) => Some(strict_int(d)?),
    };
    Some(Volume { size, avail, dev })
}

fn check_mem(v: &Value) -> Option<Memory> {
    let o = v.as_object()?;
    let mut n = [0_u64; 4];
    for (i, k) in MEM_KEYS.iter().enumerate() {
        n[i] = strict_int(o.get(*k)?)?;
    }
    let psi = o.get("psi_full_avg300")?.as_number()?.as_f64()?;
    if !psi.is_finite() || psi < 0.0 || n[2] > n[1] {
        return None;
    }
    Some(Memory {
        available: n[0],
        pswpout: n[3],
        psi: psi + 0.0,
    })
}

fn parse_meta(bytes: &[u8], now_s: i64, m: Mutant) -> Result<BTreeMap<String, i64>, MetaError> {
    let parsed = std::str::from_utf8(bytes)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(t).ok());
    let Some(Value::Object(o)) = parsed else {
        return Err(MetaError::Invalid);
    };
    if o.get("schema_version").and_then(strict_int) != Some(1) {
        return Err(MetaError::Invalid);
    }
    let Some(stamps) = o.get("last_success_utc").and_then(Value::as_object) else {
        return Err(MetaError::Invalid);
    };
    if !o
        .get("corrupt_lines_seen")
        .and_then(Value::as_number)
        .is_some_and(serde_json::Number::is_u64)
    {
        return Err(MetaError::Invalid);
    }
    let mut out = BTreeMap::new();
    for (k, v) in stamps {
        let t = v
            .as_str()
            .and_then(parse_stamp)
            .filter(|t| *t <= now_s)
            .ok_or(MetaError::Invalid)?;
        out.insert(k.clone(), t);
    }
    if m != Mutant::NoD10Check && (out.len() > META_KEYS_MAX || out.keys().any(|k| !is_label(k))) {
        return Err(MetaError::LabelRejected);
    }
    Ok(out)
}

// ---- the rules -----------------------------------------------------------------------------------

/// The built-in R2 floor in GiB (parity limit P1: overrides are not recorded).
fn floor_gib(label: &str) -> u64 {
    match label {
        "mac_data" => 40,
        "root" | "scratch" => 5,
        _ => 10,
    }
}

fn rules(latest: &Row, earlier: &[Row], id: &dyn Fn(&str) -> String, m: Mutant) -> Vec<Rule> {
    let gib = GIB as f64;
    let mut volumes: Vec<(String, Vec<Rule>)> = Vec::new();
    for (label, v) in &latest.mounts {
        let Some(v) = v else { continue };
        let public = id(label);
        let warn_div = if m == Mutant::R1WarnDivisor4 { 4 } else { 5 };
        let r1 = if v.avail * 10 < v.size {
            RuleStatus::Alert
        } else if v.avail * warn_div < v.size || v.avail < 50 * GIB {
            RuleStatus::Warn
        } else {
            RuleStatus::Ok
        };
        let mut out = vec![Rule {
            id: RuleId::R1,
            volume: Some(public.clone()),
            status: r1,
            value: Some(round(v.avail as f64 / gib, 2, m)),
            floor_gib: None,
            free_pct: Some(round(100.0 * v.avail as f64 / v.size as f64, 1, m)),
            size_gib: Some(round(v.size as f64 / gib, 1, m)),
            reason: None,
        }];
        out.push(r2(label, v, latest, earlier, public.clone(), m));
        volumes.push((public, out));
    }
    volumes.sort_by(|a, b| a.0.cmp(&b.0));
    let mut all: Vec<Rule> = volumes.into_iter().flat_map(|(_, r)| r).collect();
    if let Some(mem) = latest.mem {
        all.extend(r7(&mem, latest, earlier, m));
    }
    all
}

fn r2(label: &str, v: &Volume, latest: &Row, earlier: &[Row], public: String, m: Mutant) -> Rule {
    let floor = floor_gib(label);
    let mut rule = Rule {
        id: RuleId::R2,
        volume: Some(public),
        status: RuleStatus::Warmup,
        value: None,
        floor_gib: Some(floor as f64),
        free_pct: None,
        size_gib: None,
        reason: None,
    };
    // As the detector: the distance from 24 h in float hours, the window 3 h inclusive.
    let window: Vec<(f64, &Volume)> = earlier
        .iter()
        .filter_map(|r| {
            let prev = r.mounts.get(label)?.as_ref()?;
            let dist = ((latest.t - r.t) as f64 / 3600.0 - 24.0).abs();
            (dist <= 3.0).then_some((dist, prev))
        })
        .collect();
    let mut best: Option<(f64, &Volume)> = None;
    for (dist, prev) in &window {
        let same = (prev.size.abs_diff(v.size) as f64) <= 0.01 * v.size as f64 && prev.dev == v.dev;
        if !same {
            continue;
        }
        let better = match best {
            None => true,
            Some((d, _)) if m == Mutant::R2LastMin => *dist <= d,
            Some((d, _)) => *dist < d,
        };
        if better {
            best = Some((*dist, prev));
        }
    }
    let Some((_, p)) = best else {
        rule.reason = Some(if window.is_empty() {
            Reason::NoBaseline
        } else {
            Reason::IdentityChanged
        });
        return rule;
    };
    let rose = i128::from(v.size - v.avail) - i128::from(p.size - p.avail);
    let limit = i128::from(floor) * i128::from(GIB);
    let warn = if m == Mutant::R2GreaterOrEqual {
        rose >= limit
    } else {
        rose > limit
    };
    rule.status = if warn {
        RuleStatus::Warn
    } else {
        RuleStatus::Ok
    };
    rule.value = Some(round(rose as f64 / GIB as f64, 2, m));
    rule
}

fn r7(mem: &Memory, latest: &Row, earlier: &[Row], m: Mutant) -> [Rule; 3] {
    let blank = |id| Rule {
        id,
        volume: None,
        status: RuleStatus::Ok,
        value: None,
        floor_gib: None,
        free_pct: None,
        size_gib: None,
        reason: None,
    };
    let mut a = blank(RuleId::R7a);
    let prev = earlier.iter().rev().find(|r| r.mem.is_some());
    let min_elapsed = if m == Mutant::R7MinElapsed3601 {
        3601.0
    } else {
        3600.0
    };
    match prev.and_then(|p| Some((p, p.mem?))) {
        None => a.reason = Some(Reason::NoBaseline),
        Some((p, pm))
            if p.boot != latest.boot
                || p.page_size != latest.page_size
                || mem.pswpout < pm.pswpout =>
        {
            a.reason = Some(Reason::NewBaseline);
        }
        Some((p, _)) if ((latest.t - p.t) as f64) < min_elapsed => {
            a.reason = Some(Reason::TooSoon);
        }
        Some((p, pm)) => {
            let elapsed = (latest.t - p.t) as f64;
            let bytes =
                u128::from(mem.pswpout - pm.pswpout) * u128::from(latest.page_size.unwrap_or(0));
            let rate = bytes as f64 / (elapsed / 86_400.0);
            a.status = if rate > (400 * MIB) as f64 {
                RuleStatus::Warn
            } else {
                RuleStatus::Ok
            };
            a.value = Some(round(rate / MIB as f64, 0, m));
        }
    }
    if a.reason.is_some() {
        a.status = RuleStatus::Warmup;
    }
    let mut b = blank(RuleId::R7b);
    b.status = if mem.psi > 5.0 {
        RuleStatus::Warn
    } else {
        RuleStatus::Ok
    };
    b.value = Some(round(mem.psi, 2, m));
    let mut c = blank(RuleId::R7c);
    c.status = if mem.available < 4 * GIB {
        RuleStatus::Warn
    } else {
        RuleStatus::Ok
    };
    c.value = Some(round(mem.available as f64 / GIB as f64, 2, m));
    [a, b, c]
}

// ---- numbers, stamps and labels ------------------------------------------------------------------

fn round(x: f64, dp: usize, m: Mutant) -> f64 {
    if m != Mutant::HalfUpRounding {
        return round_dp(x, dp);
    }
    let scale = 10_f64.powi(i32::try_from(dp).unwrap_or(0));
    (x * scale + 0.5).floor() / scale + 0.0
}

/// Rounds for display as Python's `"%.Nf"` does: the exact binary value, to nearest, ties to even.
/// Zero is always `0.0`, never `-0.0`.
#[must_use]
pub fn round_dp(x: f64, dp: usize) -> f64 {
    format!("{x:.dp$}").parse::<f64>().unwrap_or(x) + 0.0
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
#[must_use]
pub const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// `YYYY-MM-DDTHH:MM:SSZ` with ASCII digits only (D4), a real calendar date and clock time (no
/// second 60), year 1 to 9999, to Unix seconds.
#[must_use]
pub fn parse_stamp(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 {
        return None;
    }
    for (i, c) in b.iter().enumerate() {
        let want = match i {
            4 | 7 => Some(b'-'),
            10 => Some(b'T'),
            13 | 16 => Some(b':'),
            19 => Some(b'Z'),
            _ => None,
        };
        match want {
            Some(w) if *c != w => return None,
            None if !c.is_ascii_digit() => return None,
            _ => {}
        }
    }
    let num = |from: usize, to: usize| {
        b[from..to]
            .iter()
            .fold(0_i64, |acc, d| acc * 10 + i64::from(d - b'0'))
    };
    let (y, mo, d, h, mi, se) = (
        num(0, 4),
        num(5, 7),
        num(8, 10),
        num(11, 13),
        num(14, 16),
        num(17, 19),
    );
    let month_days = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(y) => 29,
        2 => 28,
        _ => return None,
    };
    if y < 1 || d < 1 || d > month_days || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3_600 + mi * 60 + se)
}

/// Unix seconds to `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn format_stamp(t: i64) -> String {
    let (days, rem) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// The label shape: `^[a-z][a-z0-9_]{0,23}$`.
#[must_use]
pub fn is_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 24
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// The public id of each label (G3): the four labels the detector itself names are shown as they
/// are; every other label only as `other_N`, N its 1-based rank in byte order among this report's
/// unknown labels.
#[must_use]
pub fn public_ids(labels: &BTreeSet<String>) -> BTreeMap<String, String> {
    let mut rank = 0;
    labels
        .iter()
        .map(|l| {
            if KNOWN_LABELS.contains(&l.as_str()) {
                return (l.clone(), l.clone());
            }
            rank += 1;
            (l.clone(), format!("other_{rank}"))
        })
        .collect()
}

/// Whether a string is in the report's closed output vocabulary (a stamp aside).
#[must_use]
pub fn is_public_word(s: &str) -> bool {
    const WORDS: &[&str] = &[
        "desk-v1",
        "last_recorded_sample",
        "default",
        "full",
        "partial",
        "none",
        "warmup",
        "R1",
        "R2",
        "R7",
        "R11",
        "R9",
        "R7a",
        "R7b",
        "R7c",
        "gib",
        "mib_per_day",
        "psi_pct",
        "ok",
        "warn",
        "alert",
        "stale",
        "error",
        "unconfigured",
        "no_baseline",
        "identity_changed",
        "new_baseline",
        "too_soon",
        "mac_data",
        "mem",
        "root",
        "scratch",
    ];
    WORDS.contains(&s)
        || ERROR_CODES.contains(&s)
        || STALE_CODES.contains(&s)
        || R11_NOT_OBSERVABLE.contains(&s)
        || s.strip_prefix("other_")
            .and_then(|n| n.parse::<usize>().ok())
            .is_some_and(|n| (1..=OTHER_MAX).contains(&n) && s == format!("other_{n}"))
}

// ---- sentences -----------------------------------------------------------------------------------

/// The banner's CSS class.
#[must_use]
pub const fn banner_class(s: Status) -> &'static str {
    match s {
        Status::Ok => "good",
        Status::Warn | Status::Unconfigured => "warn",
        Status::Alert | Status::Stale | Status::Error => "bad",
    }
}

/// The banner's sentence, ending with [`R9_SENTENCE`].
#[must_use]
pub fn banner_text(s: Status) -> String {
    let first = match s {
        Status::Ok => "The recorded checks shown here passed.",
        Status::Warn => "At least one recorded check needs attention.",
        Status::Alert => "A volume is critically low on free space.",
        Status::Stale => "The recorded data is too old to trust.",
        Status::Error => "The recorded data could not be fully read, or a source failed.",
        Status::Unconfigured => "Host health is not configured.",
    };
    format!("{first} {R9_SENTENCE}")
}

/// The freshness sentence.
#[must_use]
pub const fn freshness_text(c: Coverage) -> &'static str {
    match c {
        Coverage::Full => {
            "Freshness: every source of the last recorded sample has a last-success stamp, each checked against the 36 h limit."
        }
        Coverage::Partial => {
            "Freshness: some sources of the last recorded sample have no last-success stamp; their freshness was not checked. The 36 h sample age limit still applies."
        }
        Coverage::None => {
            "Freshness: no usable last-success stamps; per-source freshness was not checked. The 36 h sample age limit still applies."
        }
    }
}

/// The home chip's text; `None` when unconfigured (no chip).
#[must_use]
pub fn chip_text(r: &Report) -> Option<String> {
    if r.status == Status::Unconfigured {
        return None;
    }
    let word = if r.status == Status::Ok && r.warming_up {
        "ok, warming up"
    } else {
        r.status.word()
    };
    let age = r.age_hours.map_or_else(
        || "no sample".to_owned(),
        |a| format!("sample {a:.1} h old"),
    );
    let coverage = match r.freshness {
        Coverage::Full => "checked",
        Coverage::Partial => "partial",
        Coverage::None => "not checked",
    };
    Some(format!(
        "hosts: {word} ({age}; recorded checks only; R9 not checked; freshness {coverage})"
    ))
}

/// The line about the newest sample.
#[must_use]
pub fn sample_sentence(stamp: &str, age_hours: f64, samples: u64) -> String {
    format!(
        "Last recorded sample: {stamp} UTC, {age_hours:.1} h before this page was made, from {samples} samples. This is the last recorded sample, not the latest collection attempt."
    )
}

/// The fixed sentence of an issue code (empty for a code outside the closed list).
#[must_use]
pub fn issue_sentence(code: &str) -> &'static str {
    match code {
        "dir_missing" => "The configured envelope directory does not exist.",
        "dir_not_a_directory" => "The configured envelope path is not a directory.",
        "dir_symlink" => "The configured envelope path is a symbolic link, which is refused.",
        "dir_unreadable" => "The configured envelope directory cannot be read.",
        "history_missing" => "The history file is missing.",
        "history_symlink" => "The history file is a symbolic link, which is refused.",
        "history_not_regular" => "The history file is not a regular file.",
        "history_too_large" => "The history file is larger than 2 MiB and was not read.",
        "history_unreadable" => "The history file cannot be read.",
        "history_changed" => "The history file changed while it was being opened.",
        "history_too_many_lines" => "The history file has more than 2000 lines and was not used.",
        "history_corrupt_line" => "Lines of the history are damaged and were not used.",
        "history_mixed_hosts" => {
            "The history holds samples from more than one host, which is not supported."
        }
        "no_valid_rows" => "The history holds no usable sample.",
        "meta_symlink" => "The freshness file is a symbolic link, which is refused.",
        "meta_not_regular" => "The freshness file is not a regular file.",
        "meta_too_large" => "The freshness file is larger than 64 KiB and was not read.",
        "meta_unreadable" => "The freshness file cannot be read.",
        "meta_changed" => "The freshness file changed while it was being opened.",
        "meta_invalid" => "The freshness file is damaged.",
        "meta_source_label_rejected" => {
            "The freshness file names a source this view cannot show safely, or too many sources."
        }
        "source_unavailable" => "Sources failed in the last recorded sample.",
        "source_stale" => "Sources have not succeeded for more than 36 hours.",
        "sample_stale" => "The last recorded sample is more than 36 hours old.",
        "reader_busy" => "Another host health read was in progress; reload in a moment.",
        _ => "",
    }
}

/// The HTTP status of both routes: 503 for `error` and `stale`, 200 otherwise.
#[must_use]
pub const fn http_status(s: Status) -> u16 {
    match s {
        Status::Error | Status::Stale => 503,
        _ => 200,
    }
}
