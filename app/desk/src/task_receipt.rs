//! Bounded-task cards (work #235, Slice 3): a strict, pure reading of what Core's `task.receipt`
//! wrote into an evidence row. A host runner decides (a named check in a disposable copy, never a
//! model); Core reads the receipt and writes a fixed block; this module only **reads** that block and
//! fails loud when a row is not exactly it: an extra, missing or reordered line, a digest that is not
//! lowercase hex, a word outside its closed set, a `(status, stop, recheck, guard)` combination outside
//! the legal table, a calendar date that does not exist, counts that disagree with the lines, a read
//! line naming another profile. Such a row is a card in state `unreadable` and its raw text is shown
//! escaped, never guessed at. A `failed:` row is `check_failed`.
//!
//! Excerpt lines exist only as `out| <text>` lines between the `shown:` line and the facts, so a line of
//! verifier output cannot be read as a header, the facts or the read line. No file, socket, process or
//! database is touched here; nothing here can change anything.

use std::collections::BTreeMap;

use crate::view::{EvidenceRow, Item, Snapshot};

/// The call whose rows are read.
pub const CALL: &str = "task.receipt";
/// Longest raw or failure text kept on a card, in characters.
pub const MAX_DETAIL: usize = 200;
/// The one model the block may name.
const MODEL: &str = "Qwen4-oQ3e";
/// The digest of the empty patch.
const EMPTY_SHA: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// The sentence that stands in for a withheld excerpt line.
const WITHHELD_LINE: &str = "[withheld: reads as an instruction]";
const MOST_EXCERPT_LINES: u64 = 40;
const MOST_LINE_CHARS: usize = 160;
const MOST_FILE_BYTES: u64 = 64 * 1024;
const MOST_EDITS: u64 = 1000;
const MOST_ELAPSED_MS: u64 = 3_600_000;
const MOST_DIFF_BYTES: u64 = 16 * 1024 * 1024;
const MOST_BLOCK_CHARS: usize = 2_000;

const STATUSES: [&str; 4] = ["verified", "failed", "unavailable", "guard_stop"];
const LOOP_STOPS: [&str; 6] = [
    "finish",
    "max_turns",
    "wall_cap",
    "stuck_loop",
    "no_tool_call",
    "truncated_loop",
];
const INFRA_STOPS: [&str; 3] = ["api_error", "internal_error", "prep_failed"];
const RECHECKS: [&str; 3] = ["passed", "failed", "skipped"];

/// What a card says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The named check passed, on the diff and again on a fresh copy.
    Verified,
    /// The model loop ended and the check did not pass.
    Failed,
    /// Infrastructure failed: not a verdict on the task.
    Unavailable,
    /// The host's memory guard stopped the run.
    GuardStop,
    /// Core could not read the receipt (a `failed:` row).
    CheckFailed,
    /// The row is not the fixed block.
    Unreadable,
}

impl State {
    /// The word in the JSON.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Unavailable => "unavailable",
            Self::GuardStop => "guard_stop",
            Self::CheckFailed => "check_failed",
            Self::Unreadable => "unreadable",
        }
    }

    fn of_status(status: &str) -> Option<Self> {
        match status {
            "verified" => Some(Self::Verified),
            "failed" => Some(Self::Failed),
            "unavailable" => Some(Self::Unavailable),
            "guard_stop" => Some(Self::GuardStop),
            _ => None,
        }
    }
}

/// One card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// The item whose evidence it was read from.
    pub item: i64,
    /// The evidence row.
    pub evidence_id: i64,
    /// When the row was written.
    pub at_ms: i64,
    /// The working copy's name, when the header was readable.
    pub workdir_label: Option<String>,
    /// The verifier's name, when the header was readable.
    pub verifier_id: Option<String>,
    /// The task's id.
    pub task_id: Option<String>,
    /// What the card says.
    pub state: State,
    /// The model the block names.
    pub model: Option<String>,
    /// When the task was submitted.
    pub submitted_at: Option<String>,
    /// When the runner finished.
    pub finished_at: Option<String>,
    /// Run time in milliseconds.
    pub elapsed_ms: Option<u64>,
    /// Whether the memory guard ran and stayed quiet.
    pub guard_ok: Option<bool>,
    /// Why the run ended (a closed word).
    pub stop_reason: Option<String>,
    /// The patch recheck (a closed word).
    pub recheck: Option<String>,
    /// Edits the model made.
    pub edits: Option<u64>,
    /// Digest of the whole stored patch (the patch itself stays on the host).
    pub diff_sha256: Option<String>,
    /// Size of that patch.
    pub diff_bytes: Option<u64>,
    /// Digest of the tool the runner ran.
    pub tool_sha256: Option<String>,
    /// Digest of the receipt's canonical form.
    pub receipt_sha256: Option<String>,
    /// Excerpt lines Core replaced by the fixed sentence.
    pub withheld: Option<u64>,
    /// Excerpt lines shown.
    pub out_shown: Option<u64>,
    /// Excerpt lines the receipt held.
    pub out_total: Option<u64>,
    /// The excerpt lines shown (the tail of the verifier's output).
    pub output_lines: Vec<String>,
    /// Bytes of `latest.json` Core read.
    pub read_bytes: Option<u64>,
    /// The failure reason, or the raw text of an unreadable row, cut at [`MAX_DETAIL`].
    pub detail: Option<String>,
}

/// One sentence per stop word, for the cards (never model text).
#[must_use]
pub fn stop_sentence(word: &str) -> &'static str {
    match word {
        "finish" => "the model said it was done",
        "max_turns" => "the model used all its turns",
        "wall_cap" => "the loop reached its time limit",
        "stuck_loop" => "the model repeated itself",
        "no_tool_call" => "the model replied without acting",
        "truncated_loop" => "a model reply was cut off",
        "api_error" => "the model endpoint failed",
        "internal_error" => "the task runner failed",
        "prep_failed" => "the working copy could not be prepared",
        "guard_stop" => "the memory guard tripped",
        _ => "",
    }
}

/// One sentence per recheck word.
#[must_use]
pub fn recheck_sentence(word: &str) -> &'static str {
    match word {
        "passed" => "the diff was applied to a fresh copy and the check passed again",
        "failed" => "the diff was applied to a fresh copy and the check did not pass",
        "skipped" => "the patch recheck did not run",
        _ => "",
    }
}

/// The card for one evidence row, or `None` when the row is not a `task.receipt` result.
#[must_use]
pub fn parse_row(item: i64, row: &EvidenceRow) -> Option<Card> {
    if row.call != CALL || row.kind != "result" {
        return None;
    }
    let mut card = Card {
        item,
        evidence_id: row.id,
        at_ms: row.at_ms,
        workdir_label: None,
        verifier_id: None,
        task_id: None,
        state: State::Unreadable,
        model: None,
        submitted_at: None,
        finished_at: None,
        elapsed_ms: None,
        guard_ok: None,
        stop_reason: None,
        recheck: None,
        edits: None,
        diff_sha256: None,
        diff_bytes: None,
        tool_sha256: None,
        receipt_sha256: None,
        withheld: None,
        out_shown: None,
        out_total: None,
        output_lines: Vec::new(),
        read_bytes: None,
        detail: None,
    };
    if let Some(why) = row.output.strip_prefix("failed:") {
        let first = why.trim().lines().next().unwrap_or("");
        card.state = State::CheckFailed;
        card.detail = Some(cut(first));
        return Some(card);
    }
    match read_block(&row.output) {
        Ok(b) => {
            card.workdir_label = Some(b.label);
            card.verifier_id = Some(b.verifier);
            card.task_id = Some(b.task_id);
            card.state = b.state;
            card.model = Some(MODEL.to_owned());
            card.submitted_at = Some(b.submitted_at);
            card.finished_at = Some(b.finished_at);
            card.elapsed_ms = Some(b.elapsed_ms);
            card.guard_ok = Some(b.guard_ok);
            card.stop_reason = Some(b.stop);
            card.recheck = Some(b.recheck);
            card.edits = Some(b.edits);
            card.diff_sha256 = Some(b.diff_sha256);
            card.diff_bytes = Some(b.diff_bytes);
            card.tool_sha256 = Some(b.tool_sha256);
            card.receipt_sha256 = Some(b.receipt_sha256);
            card.withheld = Some(b.withheld);
            card.out_shown = Some(b.out_shown);
            card.out_total = Some(b.out_total);
            card.output_lines = b.output_lines;
            card.read_bytes = Some(b.read_bytes);
        }
        Err(header) => {
            if let Some((label, verifier)) = header {
                card.workdir_label = Some(label);
                card.verifier_id = Some(verifier);
            }
            card.detail = Some(cut(&row.output));
        }
    }
    Some(card)
}

/// `text` as one line of at most [`MAX_DETAIL`] characters (newlines become spaces).
fn cut(text: &str) -> String {
    text.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .take(MAX_DETAIL)
        .collect()
}

// ---- field shapes ------------------------------------------------------------------------------

fn label_ok(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn task_id_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 25
        && b.starts_with(b"t-")
        && b[2..10].iter().all(u8::is_ascii_digit)
        && b[10] == b'T'
        && b[11..17].iter().all(u8::is_ascii_digit)
        && &b[17..19] == b"Z-"
        && b[19..]
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// `sha256:` and 64 lowercase hexadecimal digits: an uppercase digit is not one.
fn digest_ok(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn number(s: &str, most_digits: usize) -> Option<u64> {
    (!s.is_empty() && s.len() <= most_digits && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Seconds since the epoch of a real `YYYY-MM-DDTHH:MM:SSZ` time in the years 2000 to 2999.
fn epoch(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    let shape = b.len() == 20
        && [4, 7].iter().all(|&i| b[i] == b'-')
        && b[10] == b'T'
        && [13, 16].iter().all(|&i| b[i] == b':')
        && b[19] == b'Z'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit());
    if !shape {
        return None;
    }
    let n = |from: usize, to: usize| ts[from..to].parse::<i64>().ok();
    let (year, month, day) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
    let (hour, minute, second) = (n(11, 13)?, n(14, 16)?, n(17, 19)?);
    let days_in = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => return None,
    };
    if !(2000..=2999).contains(&year)
        || !(1..=days_in).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// The legal table, as the Core capability enforces it (the same 27 combinations).
fn legal(status: &str, stop: &str, recheck: &str, guard_ok: bool) -> bool {
    let loop_stop = LOOP_STOPS.contains(&stop);
    let infra = INFRA_STOPS.contains(&stop);
    match status {
        "verified" => guard_ok && recheck == "passed" && (loop_stop || stop == "api_error"),
        "failed" => {
            guard_ok
                && ((loop_stop && matches!(recheck, "failed" | "skipped"))
                    || (stop == "api_error" && recheck == "failed"))
        }
        "unavailable" => infra && recheck == "skipped",
        "guard_stop" => !guard_ok && recheck == "skipped" && stop == "guard_stop",
        _ => false,
    }
}

// ---- the block ---------------------------------------------------------------------------------

/// A block that passed every check.
struct Block {
    label: String,
    verifier: String,
    task_id: String,
    state: State,
    submitted_at: String,
    finished_at: String,
    elapsed_ms: u64,
    guard_ok: bool,
    stop: String,
    recheck: String,
    edits: u64,
    diff_sha256: String,
    diff_bytes: u64,
    tool_sha256: String,
    receipt_sha256: String,
    withheld: u64,
    out_shown: u64,
    out_total: u64,
    output_lines: Vec<String>,
    read_bytes: u64,
}

type Header = Option<(String, String)>;

/// The header's profile and task id, when the first line alone is well formed.
fn header_of(first: &str) -> Option<(String, String, String, String)> {
    let (left, status) = first.rsplit_once(": ")?;
    let (profile, id) = left.split_once(" task ")?;
    let (label, verifier) = profile.split_once('/')?;
    (label_ok(label) && label_ok(verifier) && task_id_ok(id) && STATUSES.contains(&status)).then(
        || {
            (
                label.to_owned(),
                verifier.to_owned(),
                id.to_owned(),
                status.to_owned(),
            )
        },
    )
}

/// Reads the fixed block. On a deviation, `Err` holds the header's profile when the first line alone
/// was well formed.
fn read_block(output: &str) -> Result<Block, Header> {
    let lines: Vec<&str> = output.split('\n').collect();
    let Some((label, verifier, task_id, status)) = header_of(lines[0]) else {
        return Err(None);
    };
    let known: Header = Some((label.clone(), verifier.clone()));
    let bad = || known.clone();
    if output.chars().count() > MOST_BLOCK_CHARS
        || !output
            .chars()
            .all(|c| c == '\n' || (' '..='~').contains(&c))
    {
        return Err(bad());
    }
    let mut at = 1;
    let mut take = |prefix: &str| -> Option<&str> {
        let l = lines.get(at)?.strip_prefix(prefix)?;
        at += 1;
        Some(l)
    };
    let model = take("model: ").ok_or_else(bad)?;
    let submitted_at = take("submitted: ").ok_or_else(bad)?;
    let finished_at = take("finished: ").ok_or_else(bad)?;
    let elapsed = take("elapsed: ").ok_or_else(bad)?;
    let guard = take("guard: ").ok_or_else(bad)?;
    let stop = take("stop: ").ok_or_else(bad)?;
    let recheck = take("recheck: ").ok_or_else(bad)?;
    let edits = take("edits: ").ok_or_else(bad)?;
    let diff = take("diff: ").ok_or_else(bad)?;
    let tool = take("tool: ").ok_or_else(bad)?;
    let receipt = take("receipt: ").ok_or_else(bad)?;
    let withheld = take("withheld: ").ok_or_else(bad)?;
    let shown = take("shown: ").ok_or_else(bad)?;
    let mut output_lines = Vec::new();
    while let Some(l) = take("out| ") {
        output_lines.push(l.to_owned());
    }
    let facts = take("[facts] ").ok_or_else(bad)?;
    let read = take("-- read ").ok_or_else(bad)?;
    if at != lines.len() {
        return Err(bad());
    }
    if model != MODEL {
        return Err(bad());
    }
    let (Some(submitted), Some(finished)) = (epoch(submitted_at), epoch(finished_at)) else {
        return Err(bad());
    };
    let elapsed_ms = elapsed
        .strip_suffix(" ms")
        .and_then(|n| number(n, 7))
        .ok_or_else(bad)?;
    let guard_ok = match guard {
        "ok" => true,
        "not_ok" => false,
        _ => return Err(bad()),
    };
    let edits = number(edits, 4).ok_or_else(bad)?;
    let (diff_sha256, diff_bytes) = diff
        .strip_suffix(" bytes")
        .and_then(|d| d.split_once(' '))
        .and_then(|(sha, n)| Some((sha, number(n, 8)?)))
        .filter(|(sha, _)| digest_ok(sha))
        .ok_or_else(bad)?;
    let withheld = withheld
        .strip_suffix(" lines")
        .and_then(|n| number(n, 3))
        .ok_or_else(bad)?;
    let (out_shown, out_total) = shown
        .strip_prefix("out ")
        .and_then(|s| s.strip_suffix(" lines"))
        .and_then(|s| s.split_once(" of "))
        .and_then(|(a, b)| Some((number(a, 2)?, number(b, 2)?)))
        .ok_or_else(bad)?;
    if !digest_ok(tool) || !digest_ok(receipt) {
        return Err(bad());
    }
    let state = State::of_status(&status).ok_or_else(bad)?;
    if facts != format!("checked=true outcome={status}") {
        return Err(bad());
    }
    let read_bytes = read
        .split_once(" bytes of ")
        .and_then(|(n, rest)| {
            let name = rest.strip_suffix("/latest.json")?;
            (name == format!("{label}/{verifier}")).then(|| number(n, 6))?
        })
        .filter(|n| (1..=MOST_FILE_BYTES).contains(n))
        .ok_or_else(bad)?;
    // The counts against the lines, and the bounds of the receipt itself.
    if out_shown != output_lines.len() as u64
        || out_shown > out_total
        || out_total > MOST_EXCERPT_LINES
        || withheld > out_total
        || output_lines
            .iter()
            .filter(|l| l.as_str() == WITHHELD_LINE)
            .count() as u64
            > withheld
        || output_lines
            .iter()
            .any(|l| l.chars().count() > MOST_LINE_CHARS)
    {
        return Err(bad());
    }
    // The complete legal table and the numeric bounds (the receipt parse's own rules).
    let diff_empty = diff_bytes == 0;
    if !legal(&status, stop, recheck, guard_ok)
        || !STATUSES.contains(&status.as_str())
        || !RECHECKS.contains(&recheck)
        || diff_empty != (diff_sha256 == EMPTY_SHA)
        || diff_bytes > MOST_DIFF_BYTES
        || edits > MOST_EDITS
        || elapsed_ms > MOST_ELAPSED_MS
        || finished < submitted
        || i64::try_from(elapsed_ms).unwrap_or(i64::MAX) > (finished - submitted) * 1000 + 1000
    {
        return Err(bad());
    }
    Ok(Block {
        label,
        verifier,
        task_id,
        state,
        submitted_at: submitted_at.to_owned(),
        finished_at: finished_at.to_owned(),
        elapsed_ms,
        guard_ok,
        stop: stop.to_owned(),
        recheck: recheck.to_owned(),
        edits,
        diff_sha256: diff_sha256.to_owned(),
        diff_bytes,
        tool_sha256: tool.to_owned(),
        receipt_sha256: receipt.to_owned(),
        withheld,
        out_shown,
        out_total,
        output_lines,
        read_bytes,
    })
}

// ---- what the advisor and the pages ask of a row or an item ------------------------------------

/// Whether an item is a pure `task.receipt` watch whose every answer is an infrastructure outcome
/// (`unavailable` or `guard_stop`): the advisor then leaves it alone, because the cause is already a
/// closed word on the card and a model chain on the Mac whose memory pressure may have caused it would
/// only restate it. As conservative as `proposal::has_proposal`, and for the same reason; it holds only
/// when
///
/// - the item holds no row of any other call but Core's own control rows (`core.*`), so a goal that
///   also checks a service keeps its diagnosis, and a task block pasted into a probe's output is that
///   probe's text and turns nothing; and
/// - it has at least one answer (a non-intent `task.receipt` row) and **every** such answer reads as
///   the fixed block in state `unavailable` or `guard_stop`: never a `failed`, `verified`,
///   `check_failed` or `unreadable` row, a refusal, or a mixture (an old outage must not hide a later
///   failure, and a later outage must not hide an earlier one).
#[must_use]
pub fn is_task_infra(rows: &[EvidenceRow]) -> bool {
    if rows
        .iter()
        .any(|r| r.call != CALL && !r.call.starts_with("core."))
    {
        return false;
    }
    let mut answers = rows
        .iter()
        .filter(|r| r.call == CALL && r.kind != "intent")
        .peekable();
    answers.peek().is_some()
        && answers.all(|r| {
            parse_row(0, r)
                .is_some_and(|c| matches!(c.state, State::Unavailable | State::GuardStop))
        })
}

/// Whether an item holds any `task.receipt` (or `task.*`) row: its advisories stay in shadow until
/// the advisor has been calibrated on receipt-shaped rows, whatever the Desk's advisor mode.
#[must_use]
pub fn has_task_row(rows: &[EvidenceRow]) -> bool {
    rows.iter()
        .any(|r| r.call == CALL || r.call.starts_with("task."))
}

/// Whether a row is a `task.receipt` result that does not read as the fixed block or as Core's own
/// `failed:` sentence: it is not evidence for a model, and it is left out of the advisor's sources.
#[must_use]
pub fn is_unreadable_row(row: &EvidenceRow) -> bool {
    parse_row(0, row).is_some_and(|c| c.state == State::Unreadable)
}

/// Every card the snapshot holds: the newest per `(working copy, verifier)`, newest first.
#[must_use]
pub fn cards(snap: &Snapshot) -> Vec<Card> {
    cards_from(&snap.items, &snap.evidence)
}

/// Cards from items and their evidence. A row with a readable header is keyed by its profile; one
/// without, and a `failed:` row, by its item. A newer failed check hides an older card of the same
/// routine (an old verdict must not look current), and a newer card hides an older failure.
#[must_use]
pub fn cards_from(items: &[Item], evidence: &BTreeMap<i64, Vec<EvidenceRow>>) -> Vec<Card> {
    let routine_of = |item: i64| items.iter().find(|i| i.id == item).and_then(|i| i.routine);
    let mut all: Vec<Card> = evidence
        .iter()
        .flat_map(|(item, rows)| rows.iter().filter_map(|r| parse_row(*item, r)))
        .collect();
    all.sort_by(|a, b| (b.at_ms, b.evidence_id).cmp(&(a.at_ms, a.evidence_id)));
    let mut seen_profiles: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    let mut seen_items: std::collections::BTreeSet<(i64, bool)> = std::collections::BTreeSet::new();
    let mut newest_failure: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
    let mut has_newer_card: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
    let mut kept: Vec<Card> = Vec::new();
    for c in all {
        let routine = routine_of(c.item);
        match (&c.workdir_label, &c.verifier_id) {
            (Some(label), Some(verifier)) => {
                if !seen_profiles.insert((label.clone(), verifier.clone())) {
                    continue;
                }
                // An older card than a failure of the same routine is not current.
                let newer_failure = routine
                    .and_then(|r| newest_failure.get(&r))
                    .is_some_and(|f| *f > (c.at_ms, c.evidence_id));
                if newer_failure {
                    continue;
                }
                if let Some(r) = routine {
                    has_newer_card.insert(r);
                }
            }
            _ => {
                if !seen_items.insert((c.item, c.state == State::CheckFailed)) {
                    continue;
                }
                if c.state == State::CheckFailed {
                    // An older failure than a card of the same routine is not current.
                    if routine.is_some_and(|r| has_newer_card.contains(&r)) {
                        continue;
                    }
                    if let Some(r) = routine {
                        newest_failure.entry(r).or_insert((c.at_ms, c.evidence_id));
                    }
                }
            }
        }
        kept.push(c);
    }
    kept
}
