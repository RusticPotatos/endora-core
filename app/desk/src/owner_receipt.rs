//! Owner requests (work #267), domain: the strict receipt rules, the state projector and the
//! output guard. Pure: no IO, no clock, no randomness.
//!
//! The guard is the Core secret contract, not a new set of patterns: the kernel's own secret scan
//! (`endora_kernel::secrets::secret_in`, the same code the runner's Python gate is a port of) plus
//! the four personal shapes of Core's task-receipt scrub gate (a home-directory path, a
//! non-example address, a non-example IPv4, an `xoxr-` token), copied function for function. The
//! Desk then adds two display-only shapes and the owner's configurable denylist, so it can only
//! withhold more than Core. A receipt is never authentication (its hash is integrity only); only a
//! receipt that passes every rule here can make a task read `verified_ok`.

use endora_kernel::secrets::secret_in;

use crate::owner_json::{self, Json};
use crate::owner_request::{self, Rejected, epoch, is_core_task_id, is_label};

/// The receipt's schema.
pub const RECEIPT_SCHEMA: &str = "task-receipt-v1";
/// The one model word a receipt may carry.
pub const RECEIPT_MODEL: &str = "Qwen4-oQ3e";
/// Most excerpt lines.
pub const MAX_EXCERPT_LINES: usize = 40;
/// Longest excerpt line, in characters.
pub const MAX_LINE_CHARS: usize = 160;
/// Largest receipt file.
pub const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
/// What a withheld line reads as.
pub const WITHHELD: &str = "[withheld]";

/// The 19 closed receipt keys.
pub const RECEIPT_KEYS: [&str; 19] = [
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

fn is_stop(s: &str) -> bool {
    LOOP_STOPS.contains(&s) || INFRA_STOPS.contains(&s) || s == "guard_stop"
}

// ---- the Core secret contract ------------------------------------------------------------------

/// The three example addresses the Core gate allows (built so no address sits whole in source).
fn allowed_ip(quad: &str) -> bool {
    [
        ["127", "0", "0", "1"].join("."),
        ["0", "0", "0", "0"].join("."),
        ["192", "168", "1", "10"].join("."),
    ]
    .iter()
    .any(|a| a == quad)
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// A home-directory path (Core's `has_home_path`).
fn has_home_path(line: &str) -> bool {
    [["/", "home", "/"].concat(), ["/", "Users", "/"].concat()]
        .iter()
        .any(|marker| {
            line.match_indices(marker.as_str()).any(|(at, _)| {
                line[at + marker.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
            })
        })
}

/// An address that is not an example domain (Core's `has_personal_email`).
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

/// A dotted quad that is not an allowed example address (Core's `has_other_ip`).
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
            if !allowed_ip(&quad) {
                return true;
            }
        }
        while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
            i += 1;
        }
        i = i.max(j);
    }
    false
}

/// `xoxr-` Slack tokens (Core's `has_slack_r`).
fn has_slack_r(line: &str) -> bool {
    line.match_indices("xoxr-").any(|(at, m)| {
        line[at + m.len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .count()
            >= 10
    })
}

/// Core's scrub gate: why `line` would refuse a receipt as unscrubbed, or `None` when clean.
#[must_use]
pub fn core_gate(line: &str) -> Option<&'static str> {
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

/// Display-only extras the Core gate does not list: `ghu_` and `ghr_` tokens (20 or more
/// alphanumerics, not preceded by one) and `ASIA` key ids (exactly 16 upper-case alphanumerics,
/// not inside a longer run).
fn extra_shape(line: &str) -> bool {
    let b = line.as_bytes();
    let alnum = |c: u8| c.is_ascii_alphanumeric();
    let upnum = |c: u8| c.is_ascii_uppercase() || c.is_ascii_digit();
    for i in 0..b.len() {
        if b[i..].starts_with(b"ghu_") || b[i..].starts_with(b"ghr_") {
            let before_ok = i == 0 || !alnum(b[i - 1]);
            let run = b[i + 4..].iter().take_while(|c| alnum(**c)).count();
            if before_ok && run >= 20 {
                return true;
            }
        }
        if b[i..].starts_with(b"ASIA") {
            let before_ok = i == 0 || !upnum(b[i - 1]);
            let run = b[i + 4..].iter().take_while(|c| upnum(**c)).count();
            if before_ok && run == 16 {
                return true;
            }
        }
    }
    false
}

fn deny_hit(line: &str, denylist: &[String]) -> bool {
    let low = line.to_lowercase();
    denylist.iter().any(|d| low.contains(d.as_str()))
}

fn printable(line: &str) -> bool {
    line.chars().all(|c| (' '..='~').contains(&c))
}

/// One line for display: unchanged, or [`WITHHELD`].
#[must_use]
pub fn guard_line(line: &str, denylist: &[String]) -> String {
    if line.chars().count() > MAX_LINE_CHARS
        || !printable(line)
        || core_gate(line).is_some()
        || extra_shape(line)
        || deny_hit(line, denylist)
    {
        return WITHHELD.to_owned();
    }
    line.to_owned()
}

/// At most 40 guarded lines (a non-string is withheld; a non-list is no lines).
#[must_use]
pub fn guard_lines(lines: &Json, denylist: &[String]) -> Vec<String> {
    let Json::Arr(items) = lines else {
        return Vec::new();
    };
    items
        .iter()
        .take(MAX_EXCERPT_LINES)
        .map(|x| {
            x.as_str()
                .map_or_else(|| WITHHELD.to_owned(), |s| guard_line(s, denylist))
        })
        .collect()
}

// ---- receipt rules -------------------------------------------------------------------------------

/// `sha256:` over the canonical encoding of every key but `receipt_sha256`.
#[must_use]
pub fn canonical_sha(obj: &Json) -> String {
    let body = match obj {
        Json::Obj(pairs) => Json::Obj(
            pairs
                .iter()
                .filter(|(k, _)| k != "receipt_sha256")
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    };
    format!(
        "sha256:{}",
        owner_request::sha_hex(owner_json::canonical(&body).as_bytes())
    )
}

/// The receipt with its integrity hash set (tests and fixtures).
#[must_use]
pub fn seal(obj: &Json) -> Json {
    let sha = canonical_sha(obj);
    match obj {
        Json::Obj(pairs) => {
            let mut out: Vec<(String, Json)> = pairs
                .iter()
                .filter(|(k, _)| k != "receipt_sha256")
                .cloned()
                .collect();
            out.push(("receipt_sha256".to_owned(), Json::Str(sha)));
            Json::Obj(out)
        }
        other => other.clone(),
    }
}

/// The legal (status, stop, recheck, guard) table: the same 27 of 240 the runner enforces.
#[must_use]
pub fn legal_combo(status: &str, stop: &str, recheck: &str, guard_ok: bool) -> bool {
    if !STATUSES.contains(&status) || !is_stop(stop) || !RECHECKS.contains(&recheck) {
        return false;
    }
    if (status == "guard_stop") != (stop == "guard_stop") {
        return false;
    }
    match status {
        "verified" => {
            guard_ok && recheck == "passed" && (LOOP_STOPS.contains(&stop) || stop == "api_error")
        }
        "failed" => {
            let loop_failure =
                LOOP_STOPS.contains(&stop) && matches!(recheck, "failed" | "skipped");
            let recheck_failure = stop == "api_error" && recheck == "failed";
            guard_ok && (loop_failure || recheck_failure)
        }
        "unavailable" => INFRA_STOPS.contains(&stop) && recheck == "skipped",
        _ => !guard_ok && recheck == "skipped",
    }
}

fn digest_ok(s: &str) -> bool {
    s.len() == 71
        && s.starts_with("sha256:")
        && s[7..]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn empty_sha() -> String {
    format!("sha256:{}", owner_request::sha_hex(b""))
}

fn rint(obj: &Json, key: &'static str, lo: i64, hi: i64) -> Result<i64, &'static str> {
    match obj.get(key) {
        Some(Json::Int(v)) if (lo..=hi).contains(v) => Ok(*v),
        _ => Err(key),
    }
}

fn rstr<'a>(obj: &'a Json, key: &'static str) -> Result<&'a str, &'static str> {
    obj.get(key).and_then(Json::as_str).ok_or(key)
}

/// The strict receipt check (the runner's `check_receipt`, scrub gate included). A receipt that
/// fails any rule is not evidence of anything. `denylist` can only refuse more.
///
/// # Errors
/// The rule that failed, a closed word.
pub fn check_receipt(obj: &Json, denylist: &[String]) -> Result<(), &'static str> {
    let Some(mut keys) = obj.keys() else {
        return Err("not_object");
    };
    keys.sort_unstable();
    let mut want = RECEIPT_KEYS.to_vec();
    want.sort_unstable();
    if keys != want {
        return Err("keys");
    }
    if obj.get("schema").and_then(Json::as_str) != Some(RECEIPT_SCHEMA)
        || obj.get("model").and_then(Json::as_str) != Some(RECEIPT_MODEL)
    {
        return Err("closed_word");
    }
    if !is_core_task_id(rstr(obj, "task_id")?) {
        return Err("task_id");
    }
    let sub = epoch(rstr(obj, "submitted_at").map_err(|_| "time")?).ok_or("time")?;
    let fin = epoch(rstr(obj, "finished_at").map_err(|_| "time")?).ok_or("time")?;
    let status = rstr(obj, "status")?;
    if !STATUSES.contains(&status) {
        return Err("status");
    }
    let stop = rstr(obj, "stop_reason").map_err(|_| "closed_word")?;
    let recheck = rstr(obj, "patch_recheck").map_err(|_| "closed_word")?;
    if !is_stop(stop) || !RECHECKS.contains(&recheck) {
        return Err("closed_word");
    }
    for key in ["verifier_id", "workdir_label"] {
        if !is_label(rstr(obj, key)?) {
            return Err(key);
        }
    }
    let Some(Json::Bool(guard_ok)) = obj.get("mac_guard_ok") else {
        return Err("guard");
    };
    let exit_code = rint(obj, "exit_code", 0, 2)?;
    rint(obj, "edits", 0, 1000)?;
    let elapsed = rint(obj, "elapsed_ms", 0, 3_600_000)?;
    let diff_bytes = rint(obj, "diff_bytes", 0, 16 * 1024 * 1024)?;
    for key in ["diff_sha256", "offload_sha256", "receipt_sha256"] {
        if !digest_ok(rstr(obj, key)?) {
            return Err(key);
        }
    }
    let Some(Json::Arr(lines)) = obj.get("verifier_output_excerpt") else {
        return Err("excerpt");
    };
    if lines.len() > MAX_EXCERPT_LINES {
        return Err("excerpt");
    }
    for line in lines {
        let Json::Str(line) = line else {
            return Err("excerpt");
        };
        if line.chars().count() > MAX_LINE_CHARS || !printable(line) {
            return Err("excerpt");
        }
        if core_gate(line).is_some() || deny_hit(line, denylist) {
            return Err("unscrubbed");
        }
    }
    let want_exit = match status {
        "verified" => 0,
        "failed" => 1,
        _ => 2,
    };
    if exit_code != want_exit {
        return Err("exit_code");
    }
    if !legal_combo(status, stop, recheck, *guard_ok) {
        return Err("combination");
    }
    if (diff_bytes == 0) != (rstr(obj, "diff_sha256")? == empty_sha()) {
        return Err("diff");
    }
    if fin < sub || elapsed > (fin - sub) * 1000 + 1000 {
        return Err("time");
    }
    if canonical_sha(obj) != rstr(obj, "receipt_sha256")? {
        return Err("hash");
    }
    Ok(())
}

// ---- the state projector -------------------------------------------------------------------------

/// Where a request file sits, by name only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    /// Desk's own inbox (not yet promoted).
    Inbox,
    /// `spool/pending`.
    Pending,
    /// `spool/running`.
    Running,
    /// `spool/done`.
    Done,
    /// `spool/rejected` (the runner refused it).
    Rejected,
    /// The promoter's private quarantine (the promoter refused it).
    Quarantine,
}

/// What a receipt read found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptFound {
    /// A strict JSON object was read.
    Ok(Json),
    /// No file.
    Missing,
    /// A file exists but cannot be trusted as one (unreadable, oversized, a link, not regular,
    /// not JSON, or the reader was busy).
    Unreadable,
}

/// What the owner is told about one task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskView {
    /// The task id.
    pub task_id: String,
    /// `queued`, `running`, `verified_ok`, `failed`, `refused` or `unknown`.
    pub state: &'static str,
    /// A closed reason word.
    pub reason: &'static str,
    /// From a receipt that passed every rule only.
    pub receipt: Option<ReceiptFacts>,
}

/// The facts shown from a receipt that passed every rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptFacts {
    /// The integrity hash.
    pub receipt_sha256: String,
    /// The patch recheck word.
    pub recheck: String,
    /// Edits made.
    pub edits: i64,
    /// Elapsed milliseconds.
    pub elapsed_ms: i64,
    /// The excerpt, every line through [`guard_line`].
    pub output_lines: Vec<String>,
}

/// What the owner is told. A receipt that checks out decides; otherwise only where the file sits,
/// and never a success. `unknown` is a real answer.
///
/// # Errors
/// `400 bad_request` (`task_id_shape`).
pub fn project_state(
    task_id: &str,
    location: Option<Location>,
    receipt: &ReceiptFound,
    expect_profile: Option<&str>,
    denylist: &[String],
) -> Result<TaskView, Rejected> {
    if !is_core_task_id(task_id) {
        return Err(owner_request::bad("task_id_shape"));
    }
    let view = |state, reason, receipt| TaskView {
        task_id: task_id.to_owned(),
        state,
        reason,
        receipt,
    };
    match receipt {
        ReceiptFound::Ok(obj) => {
            let valid = check_receipt(obj, denylist).is_ok()
                && obj.get("task_id").and_then(Json::as_str) == Some(task_id)
                && expect_profile.is_none_or(|p| {
                    let label = obj
                        .get("workdir_label")
                        .and_then(Json::as_str)
                        .unwrap_or("");
                    let verifier = obj.get("verifier_id").and_then(Json::as_str).unwrap_or("");
                    format!("{label}/{verifier}") == p
                });
            if !valid {
                return Ok(view("unknown", "receipt_invalid", None));
            }
            let s = |k: &str| obj.get(k).and_then(Json::as_str).unwrap_or("").to_owned();
            let n = |k: &str| match obj.get(k) {
                Some(Json::Int(v)) => *v,
                _ => 0,
            };
            let (state, reason) = match s("status").as_str() {
                "verified" => ("verified_ok", "receipt_verified"),
                "failed" => ("failed", "check_failed"),
                "unavailable" => ("failed", "unavailable"),
                _ => ("failed", "guard_stop"),
            };
            let facts = ReceiptFacts {
                receipt_sha256: s("receipt_sha256"),
                recheck: s("patch_recheck"),
                edits: n("edits"),
                elapsed_ms: n("elapsed_ms"),
                output_lines: guard_lines(
                    obj.get("verifier_output_excerpt").unwrap_or(&Json::Null),
                    denylist,
                ),
            };
            Ok(view(state, reason, Some(facts)))
        }
        ReceiptFound::Unreadable => Ok(view("unknown", "receipt_invalid", None)),
        ReceiptFound::Missing => Ok(match location {
            Some(Location::Inbox | Location::Pending) => view("queued", "waiting", None),
            Some(Location::Running) => view("running", "in_progress", None),
            Some(Location::Rejected) => view("refused", "runner_rejected", None),
            Some(Location::Quarantine) => view("refused", "promoter_refused", None),
            Some(Location::Done) => view("unknown", "done_without_receipt", None),
            None => view("unknown", "not_found", None),
        }),
    }
}
