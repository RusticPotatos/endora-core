//! `task.receipt` (work #235, Slice 3): the read-only observe-band call that turns one receipt file
//! a host task runner wrote into hash-chained evidence, as **facts plus a fixed block**.
//!
//! The runner executes a bounded task in a disposable copy and a container-confined verifier, and
//! atomically writes `<dir>/<workdir_label>/<verifier_id>/latest.json` (`task-receipt-v1`). Core stays
//! `--network none`: it is told what happened, it makes nothing happen. The verifier decides, never a
//! model; "verified" means the named check passed (twice, on the diff and on a fresh copy), not that
//! the change is right.
//!
//! What this module guarantees, each a test in `tests/task_receipt.rs`, `tests/task_read.rs` and
//! `tests/task_core.rs`:
//!
//! - **fd-confined read.** `Beneath` holds the receipts directory open; the two profile parts and
//!   `latest.json` are walked with links refused at every step and the last part opened without
//!   blocking. Type, size and time are judged on the opened descriptor, and the read is bounded.
//! - **Strict parse.** Exactly 19 keys, no duplicate key, no float, every string printable ASCII, closed
//!   words, validated calendar dates, bounded numbers, and the complete legal table in one `match`
//!   ([`legal`]) over the closed enums [`Outcome`], [`StopReason`], [`Recheck`] and the guard flag. The
//!   receipt must name the profile it sits under, and its canonical hash must match ([`canonical_sha`]).
//! - **Two gates on every output line.** A line that still holds a secret shape (the kernel's own
//!   [`secret_in`]) or a personal shape refuses the whole receipt (a runner bug must be loud). A line
//!   the kernel's reader-addressing scan flags, alone ([`addresses_the_reader`]) or as part of a planted
//!   reply ([`plants_a_reply_around`]), is replaced by one fixed sentence and counted, never shown.
//! - **A block Core's own scrub leaves alone.** The block is at most 1,900 characters (the Desk keeps
//!   2,000 of a row), every excerpt line is prefixed `out| ` so it cannot pose as a block line, and the
//!   whole row (result, facts, read line) is checked to be unchanged by `scrub_secrets`.
//! - **No diff text.** The patch itself stays on the host; the receipt carries its size and digest only
//!   (so the whole excerpt budget goes to the verifier output, and model-authored code never enters
//!   Core's evidence or the advisor's prompt).
//!
//! The host's contract (not enforced here): write `<task_id>.json.tmp` and `rename` it, then
//! `latest.json.tmp` and `rename` it; never remove or recreate the receipts root (Core holds that
//! directory open).

use std::io::Read;
use std::ops::RangeInclusive;
use std::path::{Component, Path};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use endora_foundation::application::{CallFailure, CallOutput, Capability};
use endora_foundation::domain::{BudgetMode, CallSpec, Fact, Field};
use endora_foundation::infrastructure::{Beneath, sha256_hex};
use endora_kernel::instruction::{addresses_the_reader, plants_a_reply_around};
use endora_kernel::secrets::{scrub_secrets, secret_in};
use endora_kernel::{Reversibility, Tier};

/// The call name Core routes to this capability.
pub const CALL: &str = "task.receipt";
/// The receipt's schema word.
pub const SCHEMA: &str = "task-receipt-v1";
/// The one model the receipt may name (the Desk labels it by its own word).
pub const MODEL: &str = "Qwen4-oQ3e";
/// Most bytes of a receipt file.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;
/// Most characters of the evidence block (the Desk keeps 2,000 of a row's output).
pub const BLOCK_MAX_CHARS: usize = 1900;
/// The sentence that replaces a withheld output line.
pub const WITHHELD_LINE: &str = "[withheld: reads as an instruction]";
/// Most `task-profile` lines.
pub const MOST_PROFILES: usize = 16;
/// Most lines of the output excerpt.
pub const MOST_EXCERPT_LINES: usize = 40;
/// Widest line of the output excerpt, in characters.
pub const MOST_LINE_CHARS: usize = 160;
/// The digest of the empty patch.
pub const EMPTY_SHA: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// The range `task-receipts-max-age` may take: a minute to a year.
pub const MAX_AGE_RANGE_SECS: RangeInclusive<u64> = 60..=31_536_000;
/// How far in the future a time may be before it is a clock fault.
const MOST_SKEW_SECS: i64 = 300;
/// Room kept in the packer for the `shown:` line.
const SHOWN_RESERVE: usize = 40;
const MOST_EDITS: u64 = 1000;
const MOST_ELAPSED_MS: u64 = 3_600_000;
const MOST_DIFF_BYTES: u64 = 16 * 1024 * 1024;
/// The supported years: a time outside them is not a clock reading.
const YEARS: RangeInclusive<i64> = 2000..=2999;
/// Addresses an output line may hold: loopback, "any", and the documentation example.
const ALLOWED_IPS: [&str; 3] = ["127.0.0.1", "0.0.0.0", concat!("192.168.", "1.10")];

/// The nineteen keys of `task-receipt-v1`, and no other.
const KEYS: [&str; 19] = [
    "schema",
    "task_id",
    "submitted_at",
    "finished_at",
    "model",
    "exit_code",
    "status",
    "verifier_id",
    "workdir_label",
    "stop_reason",
    "patch_recheck",
    "mac_guard_ok",
    "edits",
    "elapsed_ms",
    "diff_bytes",
    "diff_sha256",
    "verifier_output_excerpt",
    "offload_sha256",
    "receipt_sha256",
];

/// What a task came to. Four values, each with one exit code, so a pair outside the table cannot be
/// written (Core's `check_facts` has no cross-field rule, and this call does not rely on one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The named check passed on the diff and again on a fresh copy.
    Verified,
    /// The model loop ended and the check did not pass.
    Failed,
    /// Infrastructure failed (the model endpoint, the runner, the copy): not a verdict on the task.
    Unavailable,
    /// The host's memory guard stopped the run.
    GuardStop,
}

impl Outcome {
    /// Every outcome.
    pub const ALL: [Self; 4] = [
        Self::Verified,
        Self::Failed,
        Self::Unavailable,
        Self::GuardStop,
    ];

    /// The closed word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Unavailable => "unavailable",
            Self::GuardStop => "guard_stop",
        }
    }

    /// The runner's exit code for this outcome.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Verified => 0,
            Self::Failed => 1,
            Self::Unavailable | Self::GuardStop => 2,
        }
    }

    /// The outcome a closed word names.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.word() == word)
    }
}

/// Why the run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// The model said it was done.
    Finish,
    /// The turn limit.
    MaxTurns,
    /// The loop's wall-clock limit.
    WallCap,
    /// The same call over and over.
    StuckLoop,
    /// A reply with no tool call.
    NoToolCall,
    /// A reply cut off.
    TruncatedLoop,
    /// The model endpoint failed (infrastructure).
    ApiError,
    /// The runner failed (infrastructure).
    InternalError,
    /// The copy or a preflight failed (infrastructure).
    PrepFailed,
    /// The memory guard tripped.
    GuardStop,
}

impl StopReason {
    /// Every stop reason.
    pub const ALL: [Self; 10] = [
        Self::Finish,
        Self::MaxTurns,
        Self::WallCap,
        Self::StuckLoop,
        Self::NoToolCall,
        Self::TruncatedLoop,
        Self::ApiError,
        Self::InternalError,
        Self::PrepFailed,
        Self::GuardStop,
    ];

    /// The closed word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Finish => "finish",
            Self::MaxTurns => "max_turns",
            Self::WallCap => "wall_cap",
            Self::StuckLoop => "stuck_loop",
            Self::NoToolCall => "no_tool_call",
            Self::TruncatedLoop => "truncated_loop",
            Self::ApiError => "api_error",
            Self::InternalError => "internal_error",
            Self::PrepFailed => "prep_failed",
            Self::GuardStop => "guard_stop",
        }
    }

    /// The stop reason a closed word names.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.word() == word)
    }

    /// The model loop ended on its own terms.
    const fn is_loop(self) -> bool {
        matches!(
            self,
            Self::Finish
                | Self::MaxTurns
                | Self::WallCap
                | Self::StuckLoop
                | Self::NoToolCall
                | Self::TruncatedLoop
        )
    }

    /// Infrastructure, not the model.
    const fn is_infra(self) -> bool {
        matches!(
            self,
            Self::ApiError | Self::InternalError | Self::PrepFailed
        )
    }
}

/// The patch recheck: the stored diff applied to a fresh copy and the verifier run again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recheck {
    /// The check passed again.
    Passed,
    /// It did not (or the patch did not apply).
    Failed,
    /// It was not run.
    Skipped,
}

impl Recheck {
    /// Every recheck word.
    pub const ALL: [Self; 3] = [Self::Passed, Self::Failed, Self::Skipped];

    /// The closed word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }

    /// The recheck a closed word names.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.word() == word)
    }
}

/// Whether `(outcome, stop reason, recheck, guard ok)` may occur together: the one legal table, as a
/// single `match` over the closed enums. A receipt, a block and the runner's classifier all answer to
/// it, and a test walks the whole product (240 combinations, 27 legal).
#[must_use]
pub const fn legal(outcome: Outcome, stop: StopReason, recheck: Recheck, guard_ok: bool) -> bool {
    match outcome {
        Outcome::Verified => {
            guard_ok
                && matches!(recheck, Recheck::Passed)
                && (stop.is_loop() || matches!(stop, StopReason::ApiError))
        }
        Outcome::Failed => {
            guard_ok
                && ((stop.is_loop() && matches!(recheck, Recheck::Failed | Recheck::Skipped))
                    || (matches!(stop, StopReason::ApiError) && matches!(recheck, Recheck::Failed)))
        }
        Outcome::Unavailable => stop.is_infra() && matches!(recheck, Recheck::Skipped),
        Outcome::GuardStop => {
            !guard_ok
                && matches!(recheck, Recheck::Skipped)
                && matches!(stop, StopReason::GuardStop)
        }
    }
}

/// Why a receipt was refused: a stable code and a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The stable machine code (`not_json`, `duplicate_key`, `unknown_key`, `missing_key`, `schema`,
    /// `value`, `inconsistent`, `unscrubbed`, `hash_mismatch`, `too_large`, `profile_mismatch`,
    /// `clock`, `stale`, `not_plain_file`, `block`).
    pub code: &'static str,
    /// What was wrong, in words.
    pub detail: String,
}

impl Refusal {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.detail, self.code)
    }
}

/// A receipt that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// `t-YYYYMMDDTHHMMSSZ-xxxxxx`.
    pub task_id: String,
    /// When the request was made.
    pub submitted_at: String,
    /// When the runner finished.
    pub finished_at: String,
    /// What it came to.
    pub outcome: Outcome,
    /// The verifier's name (from the runner's allow-list).
    pub verifier_id: String,
    /// The working copy's name (from the runner's allow-list).
    pub workdir_label: String,
    /// Why the run ended.
    pub stop: StopReason,
    /// The patch recheck.
    pub recheck: Recheck,
    /// The guard ran and no sample tripped.
    pub guard_ok: bool,
    /// Edits the model made.
    pub edits: u32,
    /// Run time in milliseconds.
    pub elapsed_ms: u64,
    /// Size of the whole stored patch (the patch stays on the host).
    pub diff_bytes: u64,
    /// `sha256:` of the whole stored patch; the empty digest only for the empty patch.
    pub diff_sha256: String,
    /// The verifier output's tail, scrubbed by the runner and by the gate here.
    pub output: Vec<String>,
    /// Digest of the exact tool the runner ran.
    pub offload_sha256: String,
    /// Digest of the canonical form of every other key (an integrity check, not authentication).
    pub receipt_sha256: String,
}

// ---- a strict JSON reader (this module's own: no new crate, and it rejects what the receipt forbids) --

/// A JSON value, as far as the receipt needs to tell them apart.
#[derive(Debug, Clone, PartialEq)]
enum Val {
    Null,
    Bool(bool),
    Int(i128),
    /// A number with a fraction or an exponent, or too many digits: never legal in a receipt.
    Float,
    Str(String),
    List(Vec<Val>),
    Object(Vec<(String, Val)>),
}

/// Deepest nesting read; deeper is "not JSON" here (as a recursion error is in the reference).
const MOST_DEPTH: usize = 16;

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

type Parsed<T> = Result<T, Refusal>;

fn not_json(why: &str) -> Refusal {
    Refusal::new("not_json", why)
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, word: &str) -> bool {
        let w = word.as_bytes();
        if self.text.get(self.at..self.at + w.len()) == Some(w) {
            self.at += w.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Parsed<Val> {
        if depth > MOST_DEPTH {
            return Err(not_json("nested too deeply"));
        }
        self.skip_space();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.list(depth),
            Some(b'"') => self.string().map(Val::Str),
            Some(b't') if self.eat("true") => Ok(Val::Bool(true)),
            Some(b'f') if self.eat("false") => Ok(Val::Bool(false)),
            Some(b'n') if self.eat("null") => Ok(Val::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(not_json("not a JSON value")),
        }
    }

    fn number(&mut self) -> Parsed<Val> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.at += 1;
                }
            }
            _ => return Err(not_json("a number needs digits")),
        }
        let mut float = false;
        if self.peek() == Some(b'.') {
            float = true;
            self.at += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(not_json("a fraction needs digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.at += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            float = true;
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(not_json("an exponent needs digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.at += 1;
            }
        }
        let text =
            std::str::from_utf8(&self.text[start..self.at]).map_err(|_| not_json("number"))?;
        if float || text.len() > 30 {
            return Ok(Val::Float);
        }
        text.parse::<i128>()
            .map(Val::Int)
            .map_err(|_| not_json("a number that does not parse"))
    }

    fn hex4(&mut self) -> Parsed<u32> {
        let digits = self
            .text
            .get(self.at..self.at + 4)
            .and_then(|b| std::str::from_utf8(b).ok())
            .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| not_json("a \\u escape needs four hex digits"))?;
        self.at += 4;
        u32::from_str_radix(digits, 16).map_err(|_| not_json("a \\u escape"))
    }

    fn string(&mut self) -> Parsed<String> {
        self.at += 1; // the opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(b) = self.peek() else {
                return Err(not_json("a string that never ends"));
            };
            self.at += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let Some(e) = self.peek() else {
                        return Err(not_json("a backslash at the end"));
                    };
                    self.at += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) && self.eat("\\u") {
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                                        .unwrap_or('\u{fffd}')
                                } else {
                                    '\u{fffd}'
                                }
                            } else {
                                char::from_u32(hi).unwrap_or('\u{fffd}')
                            }
                        }
                        _ => return Err(not_json("an unknown escape")),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                0..=0x1f => return Err(not_json("a raw control character in a string")),
                _ => out.push(b),
            }
        }
        String::from_utf8(out).map_err(|_| not_json("not UTF-8"))
    }

    fn list(&mut self, depth: usize) -> Parsed<Val> {
        self.at += 1;
        let mut items = Vec::new();
        self.skip_space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Val::List(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Val::List(items));
                }
                _ => return Err(not_json("a list needs a comma or a closing bracket")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Parsed<Val> {
        self.at += 1;
        let mut pairs: Vec<(String, Val)> = Vec::new();
        self.skip_space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Val::Object(pairs));
        }
        loop {
            self.skip_space();
            if self.peek() != Some(b'"') {
                return Err(not_json("an object key must be a string"));
            }
            let key = self.string()?;
            self.skip_space();
            if self.peek() != Some(b':') {
                return Err(not_json("an object key needs a colon"));
            }
            self.at += 1;
            let v = self.value(depth + 1)?;
            if pairs.iter().any(|(k, _)| *k == key) {
                // Fixed words only: the decoded key is untrusted text and never enters a refusal.
                return Err(Refusal::new("duplicate_key", "a key appears twice"));
            }
            pairs.push((key, v));
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Val::Object(pairs));
                }
                _ => return Err(not_json("an object needs a comma or a closing brace")),
            }
        }
    }
}

fn read_json(raw: &[u8]) -> Parsed<Val> {
    let text = std::str::from_utf8(raw).map_err(|_| not_json("not UTF-8"))?;
    let mut r = Reader {
        text: text.as_bytes(),
        at: 0,
    };
    let v = r.value(0)?;
    r.skip_space();
    if r.at != r.text.len() {
        return Err(not_json("text after the value"));
    }
    Ok(v)
}

// ---- field shapes ------------------------------------------------------------------------------

fn value_error(key: &str, what: &str) -> Refusal {
    Refusal::new("value", format!("{key} {what}"))
}

fn label_ok(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn digest_ok(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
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

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Seconds since the epoch of a `YYYY-MM-DDTHH:MM:SSZ` time that is a real calendar time in the
/// supported years.
///
/// # Errors
/// A `value` refusal for a time that is not one: no 30 February, no hour 24, no second 60.
pub fn epoch(ts: &str) -> Result<i64, Refusal> {
    // Fixed words only: the text of the time is untrusted and never enters a refusal.
    let bad = || Refusal::new("value", "a time is not a real YYYY-MM-DDTHH:MM:SSZ time");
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
        return Err(bad());
    }
    let n = |from: usize, to: usize| ts[from..to].parse::<i64>().map_err(|_| bad());
    let (year, month, day) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
    let (hour, minute, second) = (n(11, 13)?, n(14, 16)?, n(17, 19)?);
    let days_in = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => return Err(bad()),
    };
    if !YEARS.contains(&year)
        || !(1..=days_in).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(bad());
    }
    // Days from 1970-01-01 (the civil-from-days algorithm run forwards).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

// ---- the two gates -----------------------------------------------------------------------------

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// A home-directory path (`/home/<name>`, `/Users/<name>`).
fn has_home_path(line: &str) -> bool {
    ["/home/", "/Users/"].iter().any(|marker| {
        line.match_indices(marker).any(|(at, _)| {
            line[at + marker.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        })
    })
}

/// An address that is not an example domain (`name@example.com` and `@example.org` are allowed).
fn has_personal_email(line: &str) -> bool {
    line.match_indices('@').any(|(at, _)| {
        let local = line[..at]
            .chars()
            .rev()
            .take_while(|c| is_name_char(*c) || matches!(c, '.' | '+' | '-'))
            .count();
        let domain: String = line[at + 1..]
            .chars()
            .take_while(|c| is_name_char(*c) || matches!(c, '.' | '-'))
            .collect();
        let domain = domain.trim_end_matches('.');
        let shaped = domain.split_once('.').is_some_and(|(first, rest)| {
            !first.is_empty()
                && first.chars().all(|c| is_name_char(c) || c == '-')
                && !rest.is_empty()
        });
        local > 0 && shaped && !matches!(domain, "example.com" | "example.org")
    })
}

/// A dotted quad that is not an allowed example address.
fn has_other_ip(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let starts_word = chars[i].is_ascii_digit() && (i == 0 || !is_name_char(chars[i - 1]));
        if !starts_word {
            i += 1;
            continue;
        }
        let mut j = i;
        let mut groups = 0;
        loop {
            let from = j;
            while j < chars.len() && chars[j].is_ascii_digit() && j - from < 3 {
                j += 1;
            }
            if j == from {
                break;
            }
            groups += 1;
            if groups == 4 || j >= chars.len() || chars[j] != '.' {
                break;
            }
            j += 1;
        }
        let ends_word = j >= chars.len() || !is_name_char(chars[j]);
        if groups == 4 && ends_word {
            let quad: String = chars[i..j].iter().collect();
            if !ALLOWED_IPS.contains(&quad.as_str()) {
                return true;
            }
        }
        // Skip the rest of this digit run so a long number is looked at once.
        while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
            i += 1;
        }
        i = i.max(j);
    }
    false
}

/// `xoxr-` Slack tokens (the kernel's list stops one letter short).
fn has_slack_r(line: &str) -> bool {
    line.match_indices("xoxr-").any(|(at, m)| {
        line[at + m.len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .count()
            >= 10
    })
}

/// Whether an output line still holds a secret or a personal shape: the kernel's own secret scan
/// (a credential's shape, or a value given to a secret's name, which `scrub_secrets` would change)
/// plus a home path, a non-example address, a non-example IPv4 and an `xoxr-` token. `None` is
/// clean. The runner scrubs first; a line that still reaches here refuses the whole receipt.
#[must_use]
pub fn scrub_gate(line: &str) -> Option<&'static str> {
    if secret_in(line).is_some() {
        return Some("a secret");
    }
    if has_slack_r(line) {
        return Some("a token");
    }
    if has_home_path(line) {
        return Some("a home-directory path");
    }
    if has_personal_email(line) {
        return Some("an email address");
    }
    if has_other_ip(line) {
        return Some("an IP address");
    }
    None
}

// ---- the strict parse --------------------------------------------------------------------------

fn field<'a>(map: &'a [(String, Val)], key: &str) -> &'a Val {
    map.iter()
        .find(|(k, _)| k == key)
        .map_or(&Val::Null, |(_, v)| v)
}

fn string_of<'a>(map: &'a [(String, Val)], key: &str) -> Parsed<&'a str> {
    match field(map, key) {
        Val::Str(s) => Ok(s),
        _ => Err(value_error(key, "must be a string")),
    }
}

fn int_of(map: &[(String, Val)], key: &str, most: u64) -> Parsed<u64> {
    match field(map, key) {
        Val::Int(n) if (0..=i128::from(most)).contains(n) => {
            u64::try_from(*n).map_err(|_| value_error(key, "is out of range"))
        }
        _ => Err(value_error(key, &format!("must be an integer 0 to {most}"))),
    }
}

fn pattern_of<'a>(map: &'a [(String, Val)], key: &str, ok: fn(&str) -> bool) -> Parsed<&'a str> {
    let s = string_of(map, key)?;
    if ok(s) {
        Ok(s)
    } else {
        Err(value_error(key, "has the wrong shape"))
    }
}

fn excerpt_of(map: &[(String, Val)], key: &str) -> Parsed<Vec<String>> {
    let Val::List(items) = field(map, key) else {
        return Err(value_error(key, "must be a list of lines"));
    };
    if items.len() > MOST_EXCERPT_LINES {
        return Err(value_error(
            key,
            &format!("must hold at most {MOST_EXCERPT_LINES} lines"),
        ));
    }
    let mut lines = Vec::with_capacity(items.len());
    for item in items {
        let Val::Str(line) = item else {
            return Err(value_error(key, "has a line that is not a string"));
        };
        if line.chars().count() > MOST_LINE_CHARS {
            return Err(value_error(
                key,
                &format!("has a line over {MOST_LINE_CHARS} characters"),
            ));
        }
        if !line.chars().all(|c| matches!(c, ' '..='~')) {
            return Err(value_error(key, "has a character outside printable ASCII"));
        }
        if let Some(what) = scrub_gate(line) {
            return Err(Refusal::new(
                "unscrubbed",
                format!("{key} still holds {what}: the runner must scrub before it writes"),
            ));
        }
        lines.push(line.clone());
    }
    Ok(lines)
}

/// A time field's value as epoch seconds, or a refusal that names the trusted field and never the
/// value.
fn time_of(key: &str, ts: &str) -> Parsed<i64> {
    epoch(ts).map_err(|_| value_error(key, "is not a valid UTC timestamp"))
}

/// The strict parse of one `task-receipt-v1` file.
///
/// # Errors
/// A [`Refusal`] with a stable code for anything that is not exactly a legal, whole, scrubbed receipt.
pub fn parse_receipt(raw: &[u8]) -> Result<Receipt, Refusal> {
    if raw.len() as u64 > MAX_FILE_BYTES {
        return Err(Refusal::new("too_large", format!("{} bytes", raw.len())));
    }
    let Val::Object(map) = read_json(raw)? else {
        return Err(Refusal::new(
            "not_object",
            "the receipt is not a JSON object",
        ));
    };
    if map.iter().any(|(k, _)| !KEYS.contains(&k.as_str())) {
        return Err(Refusal::new(
            "unknown_key",
            "a key that is not a receipt key",
        ));
    }
    if let Some(missing) = KEYS.iter().find(|k| !map.iter().any(|(m, _)| m == *k)) {
        return Err(Refusal::new(
            "missing_key",
            format!("`{missing}` is missing"),
        ));
    }
    if string_of(&map, "schema")? != SCHEMA {
        return Err(Refusal::new("schema", "the schema is not task-receipt-v1"));
    }
    let task_id = pattern_of(&map, "task_id", task_id_ok)?.to_owned();
    let submitted_at = string_of(&map, "submitted_at")?.to_owned();
    time_of("submitted_at", &submitted_at)?;
    let finished_at = string_of(&map, "finished_at")?.to_owned();
    time_of("finished_at", &finished_at)?;
    if string_of(&map, "model")? != MODEL {
        return Err(value_error("model", "is not a model this build knows"));
    }
    let exit_code = int_of(&map, "exit_code", 2)?;
    let outcome = Outcome::from_word(string_of(&map, "status")?)
        .ok_or_else(|| value_error("status", "is not one of the closed words"))?;
    let verifier_id = pattern_of(&map, "verifier_id", label_ok)?.to_owned();
    let workdir_label = pattern_of(&map, "workdir_label", label_ok)?.to_owned();
    let stop = StopReason::from_word(string_of(&map, "stop_reason")?)
        .ok_or_else(|| value_error("stop_reason", "is not one of the closed words"))?;
    let recheck = Recheck::from_word(string_of(&map, "patch_recheck")?)
        .ok_or_else(|| value_error("patch_recheck", "is not one of the closed words"))?;
    let Val::Bool(guard_ok) = *field(&map, "mac_guard_ok") else {
        return Err(value_error("mac_guard_ok", "must be a boolean"));
    };
    let edits = int_of(&map, "edits", MOST_EDITS)?;
    let elapsed_ms = int_of(&map, "elapsed_ms", MOST_ELAPSED_MS)?;
    let diff_bytes = int_of(&map, "diff_bytes", MOST_DIFF_BYTES)?;
    let diff_sha256 = pattern_of(&map, "diff_sha256", digest_ok)?.to_owned();
    let offload_sha256 = pattern_of(&map, "offload_sha256", digest_ok)?.to_owned();
    let receipt_sha256 = pattern_of(&map, "receipt_sha256", digest_ok)?.to_owned();
    let output = excerpt_of(&map, "verifier_output_excerpt")?;

    if exit_code != u64::from(outcome.exit_code()) {
        return Err(Refusal::new(
            "inconsistent",
            "exit_code does not match status",
        ));
    }
    if !legal(outcome, stop, recheck, guard_ok) {
        return Err(Refusal::new(
            "inconsistent",
            "status, stop reason, patch recheck and guard are not a legal combination",
        ));
    }
    if (diff_bytes == 0) != (diff_sha256 == EMPTY_SHA) {
        return Err(Refusal::new(
            "inconsistent",
            "an empty diff and the empty digest go together",
        ));
    }
    let span = epoch(&finished_at)? - epoch(&submitted_at)?;
    if span < 0 {
        return Err(Refusal::new(
            "inconsistent",
            "finished before it was submitted",
        ));
    }
    if i64::try_from(elapsed_ms).unwrap_or(i64::MAX) > span * 1000 + 1000 {
        return Err(Refusal::new(
            "inconsistent",
            "ran longer than the time between submission and finish",
        ));
    }
    let receipt = Receipt {
        task_id,
        submitted_at,
        finished_at,
        outcome,
        verifier_id,
        workdir_label,
        stop,
        recheck,
        guard_ok,
        edits: u32::try_from(edits).unwrap_or(u32::MAX),
        elapsed_ms,
        diff_bytes,
        diff_sha256,
        output,
        offload_sha256,
        receipt_sha256,
    };
    if canonical_sha(&receipt) != receipt.receipt_sha256 {
        return Err(Refusal::new(
            "hash_mismatch",
            "receipt_sha256 is not the digest of the canonical form",
        ));
    }
    Ok(receipt)
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (' '..='~').contains(&c) => out.push(c),
            c => out.push_str(&format!("\\u{:04x}", u32::from(c))),
        }
    }
    out.push('"');
    out
}

/// The `sha256:` digest of the canonical form of every key but `receipt_sha256`: keys sorted, no
/// spaces, ASCII, the only escapes `\"` and `\\` (every string is printable ASCII, and `/`, `<`, `>`
/// and `&` are written as themselves), integers plain decimal, booleans `true` and `false`. Written by
/// hand so the bytes are the same ones the runner's JSON encoder produces; a fixture holding all six
/// escape-sensitive characters pins them.
#[must_use]
pub fn canonical_sha(r: &Receipt) -> String {
    let list = format!(
        "[{}]",
        r.output
            .iter()
            .map(|l| json_string(l))
            .collect::<Vec<_>>()
            .join(",")
    );
    let mut fields: Vec<(&str, String)> = vec![
        ("schema", json_string(SCHEMA)),
        ("task_id", json_string(&r.task_id)),
        ("submitted_at", json_string(&r.submitted_at)),
        ("finished_at", json_string(&r.finished_at)),
        ("model", json_string(MODEL)),
        ("exit_code", r.outcome.exit_code().to_string()),
        ("status", json_string(r.outcome.word())),
        ("verifier_id", json_string(&r.verifier_id)),
        ("workdir_label", json_string(&r.workdir_label)),
        ("stop_reason", json_string(r.stop.word())),
        ("patch_recheck", json_string(r.recheck.word())),
        ("mac_guard_ok", r.guard_ok.to_string()),
        ("edits", r.edits.to_string()),
        ("elapsed_ms", r.elapsed_ms.to_string()),
        ("diff_bytes", r.diff_bytes.to_string()),
        ("diff_sha256", json_string(&r.diff_sha256)),
        ("verifier_output_excerpt", list),
        ("offload_sha256", json_string(&r.offload_sha256)),
    ];
    fields.sort_by_key(|(k, _)| *k);
    let body = fields
        .iter()
        .map(|(k, v)| format!("{}:{v}", json_string(k)))
        .collect::<Vec<_>>()
        .join(",");
    format!("sha256:{}", sha256_hex(format!("{{{body}}}").as_bytes()))
}

// ---- the block ---------------------------------------------------------------------------------

/// What Core writes for one receipt.
#[derive(Debug, Clone)]
pub struct Rendered {
    /// The result text: the closed header lines, the `shown:` line and the `out| ` lines.
    pub result: String,
    /// The evidence line (`read <n> bytes of <label>/<verifier>/latest.json`).
    pub evidence: String,
    /// The two closed facts: `checked` (always true on a valid receipt) and `outcome`.
    pub facts: Vec<Fact>,
    /// Lines of the excerpt replaced by the fixed sentence.
    pub withheld: usize,
    outcome: Outcome,
}

impl Rendered {
    /// The whole row as Core stores it: result, then `[facts] ...`, then `-- <evidence>`. Test and
    /// Desk reference text; Core builds the same bytes itself.
    #[must_use]
    pub fn row_text(&self) -> String {
        format!(
            "{}\n[facts] checked=true outcome={}\n-- {}",
            self.result,
            self.outcome.word(),
            self.evidence
        )
    }
}

/// Which lines of the excerpt are withheld: the reserved withholding sentence itself, and every line
/// that reads as an instruction to the reader: each line alone, and each line as
/// part of a reply planted across several lines (as it would sit in the evidence row, `out| `-prefixed,
/// or bare).
fn flagged_lines(lines: &[String]) -> Vec<bool> {
    let prefixed: Vec<String> = lines.iter().map(|l| format!("out| {l}")).collect();
    let plain_doc = lines.join("\n");
    let prefixed_doc = prefixed.join("\n");
    let collapse = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    lines
        .iter()
        .zip(&prefixed)
        .map(|(line, pre)| {
            // The withholding sentence is reserved: a verifier line that is literally that sentence
            // is withheld and counted like a real one (its text is the same), so the Desk, which
            // counts sentence lines against `withheld:`, can always read what Core wrote.
            line == WITHHELD_LINE
                || addresses_the_reader(line).is_some()
                || addresses_the_reader(pre).is_some()
                || (!collapse(line).is_empty()
                    && (plants_a_reply_around(&plain_doc, &collapse(line)).is_some()
                        || plants_a_reply_around(&prefixed_doc, &collapse(pre)).is_some()))
        })
        .collect()
}

/// The result text, evidence line and facts for a receipt that was `nbytes` bytes long.
///
/// # Errors
/// A `block` refusal when the row would be longer than [`BLOCK_MAX_CHARS`] or Core's secret scrub
/// would change it (so the Desk would not read what Core wrote).
pub fn render(r: &Receipt, nbytes: u64) -> Result<Rendered, Refusal> {
    let flags = flagged_lines(&r.output);
    let lines: Vec<&str> = r
        .output
        .iter()
        .zip(&flags)
        .map(|(l, hit)| if *hit { WITHHELD_LINE } else { l.as_str() })
        .collect();
    let withheld = flags.iter().filter(|f| **f).count();
    let label = format!("{}/{}", r.workdir_label, r.verifier_id);
    let head = [
        format!("{label} task {}: {}", r.task_id, r.outcome.word()),
        format!("model: {MODEL}"),
        format!("submitted: {}", r.submitted_at),
        format!("finished: {}", r.finished_at),
        format!("elapsed: {} ms", r.elapsed_ms),
        format!("guard: {}", if r.guard_ok { "ok" } else { "not_ok" }),
        format!("stop: {}", r.stop.word()),
        format!("recheck: {}", r.recheck.word()),
        format!("edits: {}", r.edits),
        format!("diff: {} {} bytes", r.diff_sha256, r.diff_bytes),
        format!("tool: {}", r.offload_sha256),
        format!("receipt: {}", r.receipt_sha256),
        format!("withheld: {withheld} lines"),
    ];
    let evidence = format!("read {nbytes} bytes of {label}/latest.json");
    let tail = [
        format!("[facts] checked=true outcome={}", r.outcome.word()),
        format!("-- {evidence}"),
    ];
    let fixed: usize = head.iter().chain(&tail).map(|l| l.len() + 1).sum::<usize>() + SHOWN_RESERVE;
    let budget = BLOCK_MAX_CHARS.saturating_sub(fixed);
    let mut kept: Vec<&str> = Vec::new();
    let mut used = 0;
    for line in lines.iter().rev() {
        let cost = "out| ".len() + line.len() + 1;
        if used + cost > budget {
            break;
        }
        used += cost;
        kept.push(line);
    }
    kept.reverse();
    let mut all: Vec<String> = head.to_vec();
    all.push(format!(
        "shown: out {} of {} lines",
        kept.len(),
        lines.len()
    ));
    all.extend(kept.iter().map(|l| format!("out| {l}")));
    let result = all.join("\n");
    let rendered = Rendered {
        result,
        evidence,
        facts: vec![
            Fact::bool("checked", true),
            Fact::word("outcome", r.outcome.word()),
        ],
        withheld,
        outcome: r.outcome,
    };
    let row = rendered.row_text();
    if row.chars().count() > BLOCK_MAX_CHARS {
        return Err(Refusal::new(
            "block",
            "the block is longer than 1,900 characters",
        ));
    }
    if scrub_secrets(&row) != row {
        return Err(Refusal::new(
            "block",
            "Core's secret scrub would change the block",
        ));
    }
    Ok(rendered)
}

// ---- the capability ----------------------------------------------------------------------------

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// The capability: reads `latest.json` of one allow-listed profile under a held directory.
pub struct TaskReceipt {
    root: Beneath,
    profiles: Vec<(String, String)>,
    max_age: Option<Duration>,
    clock: Clock,
}

impl TaskReceipt {
    /// A capability over `dir` for the profiles in `profiles` (`(workdir_label, verifier_id)`), with an
    /// optional bound on how old `latest.json` may be (`None`: a receipt is a past event, never stale).
    ///
    /// # Errors
    /// A sentence when `dir` is not an absolute path (no `..`) of an existing directory, a profile is
    /// outside the closed alphabet or repeated, there are more than [`MOST_PROFILES`], or the age bound
    /// is outside [`MAX_AGE_RANGE_SECS`].
    pub fn new(
        dir: &Path,
        profiles: &[(String, String)],
        max_age_secs: Option<u64>,
    ) -> Result<Self, String> {
        if let Some(secs) = max_age_secs {
            if !MAX_AGE_RANGE_SECS.contains(&secs) {
                return Err(format!(
                    "task-receipts-max-age is {secs} s; it must be {} to {}",
                    MAX_AGE_RANGE_SECS.start(),
                    MAX_AGE_RANGE_SECS.end()
                ));
            }
        }
        if profiles.len() > MOST_PROFILES {
            return Err(format!("at most {MOST_PROFILES} task-profile lines"));
        }
        for (i, (label, verifier)) in profiles.iter().enumerate() {
            if !label_ok(label) || !label_ok(verifier) {
                return Err(format!(
                    "task-profile `{label} {verifier}`: each name is lowercase letters, digits and dashes, 1 to 32 characters"
                ));
            }
            if profiles[..i]
                .iter()
                .any(|(l, v)| l == label && v == verifier)
            {
                return Err(format!("task-profile `{label} {verifier}` is given twice"));
            }
        }
        if !dir.is_absolute() || dir.components().any(|c| c == Component::ParentDir) {
            return Err("task-receipts must be an absolute path with no `..`".into());
        }
        let real = dir
            .canonicalize()
            .map_err(|e| format!("task-receipts {}: {e}", dir.display()))?;
        if !real.is_dir() {
            return Err(format!(
                "task-receipts {} is not a directory",
                dir.display()
            ));
        }
        let root =
            Beneath::open(&real).map_err(|e| format!("task-receipts {}: {e}", dir.display()))?;
        Ok(Self {
            root,
            profiles: profiles.to_vec(),
            max_age: max_age_secs.map(Duration::from_secs),
            clock: Arc::new(SystemTime::now),
        })
    }

    /// The same capability with another clock (tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    fn read(&self, label: &str, verifier: &str) -> Result<CallOutput, Refusal> {
        let profile = format!("{label}/{verifier}");
        let file = self
            .root
            .open_file(&[label, verifier, "latest.json"])
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Refusal::new("missing", format!("no receipt yet for {profile}"))
                } else {
                    Refusal::new(
                        "not_plain_file",
                        format!(
                            "latest.json of {profile} is not a plain file, or sits behind a link"
                        ),
                    )
                }
            })?;
        let meta = file.metadata().map_err(|_| {
            Refusal::new(
                "not_plain_file",
                format!("latest.json of {profile} is unreadable"),
            )
        })?;
        if !meta.is_file() {
            return Err(Refusal::new(
                "not_plain_file",
                format!("latest.json of {profile} is not a plain file"),
            ));
        }
        if meta.len() > MAX_FILE_BYTES {
            return Err(Refusal::new(
                "too_large",
                format!(
                    "latest.json of {profile} is {} bytes, over 64 KiB",
                    meta.len()
                ),
            ));
        }
        let written = meta.modified().map_err(|_| {
            Refusal::new(
                "clock",
                format!("latest.json of {profile} has no modification time"),
            )
        })?;
        let now = (self.clock)();
        match now.duration_since(written) {
            Ok(age) => {
                if self.max_age.is_some_and(|max| age > max) {
                    return Err(Refusal::new(
                        "stale",
                        format!(
                            "the latest receipt of {profile} is {} s old, over the configured bound",
                            age.as_secs()
                        ),
                    ));
                }
            }
            Err(ahead) if ahead.duration().as_secs() > MOST_SKEW_SECS.unsigned_abs() => {
                return Err(Refusal::new(
                    "clock",
                    format!(
                        "latest.json of {profile} is dated {} s in the future: a clock fault",
                        ahead.duration().as_secs()
                    ),
                ));
            }
            Err(_) => {}
        }
        let mut raw = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|_| {
                Refusal::new(
                    "not_json",
                    format!("latest.json of {profile} cannot be read"),
                )
            })?;
        if raw.len() as u64 > MAX_FILE_BYTES {
            return Err(Refusal::new(
                "too_large",
                format!("latest.json of {profile} grew past 64 KiB while it was read"),
            ));
        }
        let receipt = parse_receipt(&raw)?;
        if receipt.workdir_label != label || receipt.verifier_id != verifier {
            return Err(Refusal::new(
                "profile_mismatch",
                format!("the receipt under {profile} names another profile"),
            ));
        }
        let wrote = i64::try_from(
            written
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
        .unwrap_or(i64::MAX);
        if epoch(&receipt.finished_at)? - wrote > MOST_SKEW_SECS {
            return Err(Refusal::new(
                "clock",
                format!("the receipt of {profile} claims to have finished after it was written"),
            ));
        }
        let rendered = render(&receipt, raw.len() as u64)?;
        Ok(CallOutput {
            cost_micros: 0,
            profile: None,
            facts: rendered.facts,
            result: rendered.result,
            evidence: rendered.evidence,
        })
    }
}

impl Capability for TaskReceipt {
    fn offers(&self) -> Vec<CallSpec> {
        vec![CallSpec {
            name: CALL.into(),
            band: Some(Reversibility::Observe),
            input: "workdir label, then verifier id, one per line (a profile named by a task-profile line)".into(),
            output: "facts: checked (true on every valid receipt), outcome (verified | failed | unavailable | guard_stop); the fixed block of the receipt is in the result text".into(),
            tier: Tier::Public,
            max_cost_micros: 0,
            max_seconds: 10,
            max_turns: None,
            inputs: vec![Field::text("workdir_label"), Field::text("verifier_id")],
            facts: vec![
                Field::bool("checked"),
                Field::word("outcome", &["verified", "failed", "unavailable", "guard_stop"]),
            ],
            budget: BudgetMode::Unenforced,
        }]
    }

    fn call(&self, _call: &str, input: &str) -> Result<CallOutput, CallFailure> {
        let (label, verifier) = input
            .split_once('\n')
            .map(|(l, v)| (l.trim(), v.trim()))
            .filter(|(l, v)| label_ok(l) && label_ok(v))
            .ok_or_else(|| {
                CallFailure::new(
                    "input is the workdir label, a newline, then the verifier id (lowercase letters, digits, dashes)",
                )
            })?;
        if !self
            .profiles
            .iter()
            .any(|(l, v)| l == label && v == verifier)
        {
            return Err(CallFailure::new(format!(
                "profile {label}/{verifier} is not configured"
            )));
        }
        self.read(label, verifier).map_err(|r| {
            CallFailure::new(format!(
                "receipt of {label}/{verifier}: {}",
                cut(&r.to_string(), 180)
            ))
        })
    }
}
