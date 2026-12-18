//! Owner requests (work #267), domain: the closed grammar, the binder, the canonical form and its
//! hash, the fixed prompt template, the closed `task-request-v1` and the strict body reader. Pure:
//! no IO, no clock, no randomness, no HTTP. It imports only `std`, `sha2` and the other owner
//! domain module.
//!
//! Two templates exist and nothing else can be requested: `repair-profile-v1` (queue one bounded
//! repair task for an allowlisted profile) and `task-status-v1` (read only). The prompt the runner
//! gives its model is never owner text: it is a fixed sentence filled only with the allowlisted
//! verifier id.

use sha2::{Digest, Sha256};

use crate::owner_json::{self, Json, JsonError};

/// Error document schema (unchanged `desk-v1`).
pub const SCHEMA_DESK: &str = "desk-v1";
/// The preview document's schema.
pub const PREVIEW_SCHEMA: &str = "desk-owner-preview-v1";
/// The request file's schema (#235).
pub const REQUEST_SCHEMA: &str = "task-request-v1";
/// The existing closed `via` word Desk writes (no runner change).
pub const VIA: &str = "gate";
/// The repair template.
pub const TEMPLATE_REPAIR: &str = "repair-profile-v1";
/// The read-only template.
pub const TEMPLATE_STATUS: &str = "task-status-v1";
/// Longest plain phrase, in characters.
pub const MAX_PHRASE: usize = 200;
/// Default body cap.
pub const MAX_BODY: usize = 2048;
/// Hard body cap.
pub const MAX_BODY_HARD: usize = 4096;
/// Deepest JSON body.
pub const MAX_DEPTH: usize = 4;
/// Largest request file.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;
/// Preview lifetime, seconds.
pub const TTL_S: i64 = 300;
/// Longest allowed preview lifetime.
pub const TTL_HARD: i64 = 3600;
/// Most requests waiting (advisory at Desk, authoritative at the promoter).
pub const MAX_PENDING: usize = 8;
/// Shortest step-up secret that can ever have been provisioned.
pub const MIN_STEP_UP: usize = 16;
/// How many task ids a confirm tries.
pub const MAX_ID_RETRIES: usize = 3;

/// The closed public error codes (17).
pub const CODES: [&str; 17] = [
    "bad_request",
    "forbidden",
    "not_found",
    "method_not_allowed",
    "token_spent",
    "task_exists",
    "token_expired",
    "payload_too_large",
    "unsupported_media_type",
    "rate_limited",
    "too_many_previews",
    "queue_full",
    "profile_not_allowed",
    "token_invalid",
    "spool_unavailable",
    "internal_error",
    "outcome_uncertain",
];

/// The one fixed ASCII message of each public code.
#[must_use]
pub fn message(code: &str) -> &'static str {
    match code {
        "bad_request" => "the request is not valid",
        "forbidden" => "forbidden",
        "not_found" => "no such route",
        "method_not_allowed" => "this window is read-only here: GET and HEAD only",
        "token_spent" => "this preview was already confirmed",
        "task_exists" => "a task with that id already exists, try again",
        "token_expired" => "this preview has expired, preview again",
        "payload_too_large" => "the request body is too large",
        "unsupported_media_type" => "send application/json",
        "rate_limited" => "too many requests, wait a minute",
        "too_many_previews" => "too many open previews, confirm or wait",
        "queue_full" => "the task queue is full, wait for the runner",
        "profile_not_allowed" => "that profile is not enabled for owner requests",
        "token_invalid" => "the preview token is not valid",
        "spool_unavailable" => "the task queue is unavailable",
        "outcome_uncertain" => {
            "the request was written but could not be confirmed durable, check its task status before trying again"
        }
        _ => "something went wrong, nothing was queued",
    }
}

/// A refusal. `code` is public and closed; `reason` is a closed word for the audit only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rejected {
    /// HTTP status.
    pub status: u16,
    /// Public code (one of [`CODES`]).
    pub code: &'static str,
    /// Audit-only reason word.
    pub reason: &'static str,
}

impl Rejected {
    /// A refusal; the reason defaults to the code.
    #[must_use]
    pub const fn new(status: u16, code: &'static str, reason: &'static str) -> Self {
        Self {
            status,
            code,
            reason,
        }
    }
}

/// `400 bad_request` with a reason.
#[must_use]
pub const fn bad(reason: &'static str) -> Rejected {
    Rejected::new(400, "bad_request", reason)
}

/// `[a-z0-9_]{1,40}`: every error code and reason must be this.
#[must_use]
pub fn safe_code(value: &str) -> bool {
    (1..=40).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// `t-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}` (the core task id form).
#[must_use]
pub fn is_core_task_id(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 25
        && b.starts_with(b"t-")
        && b[2..10].iter().all(u8::is_ascii_digit)
        && b[10] == b'T'
        && b[11..17].iter().all(u8::is_ascii_digit)
        && b[17] == b'Z'
        && b[18] == b'-'
        && b[19..]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// `[a-z0-9][a-z0-9-]{0,31}` (a label or a verifier id).
#[must_use]
pub fn is_label(value: &str) -> bool {
    let b = value.as_bytes();
    (1..=32).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `LABEL/VERIFIER`, both labels.
#[must_use]
pub fn is_profile(value: &str) -> bool {
    value.matches('/').count() == 1
        && value
            .split_once('/')
            .is_some_and(|(l, v)| is_label(l) && is_label(v))
}

/// The repair's focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    /// `default`.
    Default,
    /// `smallest_change`.
    SmallestChange,
}

impl Focus {
    /// The closed word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::SmallestChange => "smallest_change",
        }
    }
    fn from_word(w: &str) -> Option<Self> {
        match w {
            "default" => Some(Self::Default),
            "smallest_change" => Some(Self::SmallestChange),
            _ => None,
        }
    }
}

/// One canonical request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Queue one bounded repair task.
    Repair {
        /// `LABEL/VERIFIER`.
        profile: String,
        /// The focus.
        focus: Focus,
    },
    /// Read one task's state.
    Status {
        /// The core task id.
        task_id: String,
    },
}

impl Request {
    /// As a JSON object (`goal` plus the typed arguments).
    #[must_use]
    pub fn to_json(&self) -> Json {
        match self {
            Self::Repair { profile, focus } => Json::obj(&[
                ("goal", Json::s("repair")),
                ("profile", Json::s(profile)),
                ("focus", Json::s(focus.word())),
            ]),
            Self::Status { task_id } => {
                Json::obj(&[("goal", Json::s("status")), ("task_id", Json::s(task_id))])
            }
        }
    }

    /// Sorted keys, compact, ASCII.
    #[must_use]
    pub fn canonical(&self) -> String {
        owner_json::canonical(&self.to_json())
    }

    /// `sha256:` plus the hex digest of [`Self::canonical`].
    #[must_use]
    pub fn hash(&self) -> String {
        format!("sha256:{}", sha_hex(self.canonical().as_bytes()))
    }
}

/// Lower-case hex SHA-256.
#[must_use]
pub fn sha_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn phrase_char_ok(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, ' ' | '/' | '.' | '_' | ':' | '-')
}

/// A short plain phrase into one canonical request. Closed grammar, ASCII only.
///
/// # Errors
/// `400 bad_request` with `phrase_too_long`, `phrase_charset`, `unknown_goal`, `profile_shape`,
/// `focus_unknown` or `task_id_shape`.
pub fn parse_phrase(text: &str) -> Result<Request, Rejected> {
    if text.chars().count() > MAX_PHRASE {
        return Err(bad("phrase_too_long"));
    }
    if !text.chars().all(phrase_char_ok) {
        return Err(bad("phrase_charset"));
    }
    let mut t: Vec<&str> = text.split_whitespace().collect();
    let mut low: Vec<String> = t.iter().map(|w| w.to_ascii_lowercase()).collect();
    let mut focus = Focus::Default;
    if t.len() >= 2 && low[t.len() - 2..] == ["smallest", "change"] {
        focus = Focus::SmallestChange;
        t.truncate(t.len() - 2);
        low.truncate(low.len() - 2);
    }
    let first = low.first().map_or("", String::as_str);
    let profile = if first == "repair" && t.len() == 2 {
        t[1].to_owned()
    } else if first == "repair" && t.len() == 4 && low[2] == "with" {
        format!("{}/{}", t[1], t[3])
    } else if low.len() >= 5
        && low[..5] == ["fix", "the", "failing", "check", "in"]
        && t.len() == 8
        && low[6] == "using"
    {
        format!("{}/{}", t[5], t[7])
    } else if focus == Focus::Default && first == "status" && t.len() == 2 {
        return status(t[1]);
    } else if focus == Focus::Default
        && low.len() >= 2
        && low[..2] == ["show", "task"]
        && t.len() == 3
    {
        return status(t[2]);
    } else {
        return Err(bad("unknown_goal"));
    };
    repair(&profile, Some(focus.word()))
}

fn status(task_id: &str) -> Result<Request, Rejected> {
    if !is_core_task_id(task_id) {
        return Err(bad("task_id_shape"));
    }
    Ok(Request::Status {
        task_id: task_id.to_owned(),
    })
}

fn repair(profile: &str, focus: Option<&str>) -> Result<Request, Rejected> {
    if !is_profile(profile) {
        return Err(bad("profile_shape"));
    }
    let focus = focus
        .and_then(Focus::from_word)
        .ok_or(bad("focus_unknown"))?;
    Ok(Request::Repair {
        profile: profile.to_owned(),
        focus,
    })
}

/// The structured form (also the model-proposal form): a closed object, exact key sets, strict
/// types.
///
/// # Errors
/// `400 bad_request` with `request_type`, `unknown_goal`, `request_keys`, `profile_shape`,
/// `focus_unknown` or `task_id_shape`.
pub fn parse_structured(obj: &Json) -> Result<Request, Rejected> {
    let Json::Obj(_) = obj else {
        return Err(bad("request_type"));
    };
    let goal = obj.get("goal").and_then(Json::as_str);
    let mut keys = obj.keys().unwrap_or_default();
    keys.sort_unstable();
    match goal {
        Some("repair") => {
            if keys != ["goal", "profile"] && keys != ["focus", "goal", "profile"] {
                return Err(bad("request_keys"));
            }
            let profile = obj.get("profile").and_then(Json::as_str);
            let Some(profile) = profile else {
                return Err(bad("profile_shape"));
            };
            let focus = match obj.get("focus") {
                None => Some("default"),
                Some(f) => f.as_str(),
            };
            if !is_profile(profile) {
                return Err(bad("profile_shape"));
            }
            repair(profile, focus)
        }
        Some("status") => {
            if keys != ["goal", "task_id"] {
                return Err(bad("request_keys"));
            }
            match obj.get("task_id").and_then(Json::as_str) {
                Some(id) => status(id),
                None => Err(bad("task_id_shape")),
            }
        }
        _ => Err(bad("unknown_goal")),
    }
}

/// Who proposed a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The owner's own words.
    Owner,
    /// A model's words (untrusted; the same grammar and binder).
    Model,
}

impl Origin {
    /// The closed word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Model => "model",
        }
    }
}

/// What a repair does, in order (shown on the preview).
pub const EFFECTS_REPAIR: [&str; 4] = [
    "queue one bounded repair task for the named profile",
    "the host runner edits a throwaway copy of the repository, never your clone",
    "a check runs in a container with no network",
    "a patch and a receipt are kept on the host, nothing is applied to your repository",
];
/// How a repair is read back.
pub const READBACK_REPAIR: [&str; 3] = [
    "the task id is shown after you confirm",
    "the state moves queued, running, then verified_ok or failed, or refused",
    "success is shown only from a sealed receipt whose hash checks and whose task id matches",
];
/// What a status read does.
pub const EFFECTS_STATUS: [&str; 1] = ["none: this only reads state"];
/// How a status read is read back.
pub const READBACK_STATUS: [&str; 1] =
    ["the state is read from the host spool and the receipt, nothing is changed"];

const PROMPT_SMALLEST: &str = "\nPrefer a one-line change if one is enough.";

/// The fixed prompt: only the verifier id is filled in. The label is not in it.
///
/// # Errors
/// `400 bad_request` (`prompt_label`, `prompt_verifier`) for a malformed id.
pub fn render_prompt(label: &str, verifier: &str, focus: Focus) -> Result<String, Rejected> {
    if !is_label(label) {
        return Err(bad("prompt_label"));
    }
    if !is_label(verifier) {
        return Err(bad("prompt_verifier"));
    }
    let base = format!(
        "Make the named check pass in this repository copy.\nCheck id: {verifier}.\nEdit only non-test source files.\nKeep the change as small as you can."
    );
    Ok(match focus {
        Focus::Default => base,
        Focus::SmallestChange => base + PROMPT_SMALLEST,
    })
}

/// A request bound to its template. Immutable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    /// The canonical request.
    pub request: Request,
    /// Its canonical text.
    pub canonical: String,
    /// Its hash.
    pub request_hash: String,
    /// Whether confirming it writes anything (repair only).
    pub effectful: bool,
    /// The template id.
    pub template: &'static str,
    /// The prompt (repair only).
    pub prompt: Option<String>,
    /// What it does.
    pub effects: &'static [&'static str],
    /// How it is read back.
    pub readback: &'static [&'static str],
    /// Who proposed it.
    pub origin: Origin,
}

/// Maps a request to its closed template. The only gate between text and effect.
///
/// # Errors
/// `403 profile_not_allowed` for a repair of a profile not in `profiles` (an empty list refuses
/// every repair).
pub fn bind(request: &Request, profiles: &[String], origin: Origin) -> Result<Bound, Rejected> {
    let (canonical, request_hash) = (request.canonical(), request.hash());
    match request {
        Request::Status { .. } => Ok(Bound {
            request: request.clone(),
            canonical,
            request_hash,
            effectful: false,
            template: TEMPLATE_STATUS,
            prompt: None,
            effects: &EFFECTS_STATUS,
            readback: &READBACK_STATUS,
            origin,
        }),
        Request::Repair { profile, focus } => {
            if !profiles.iter().any(|p| p == profile) {
                return Err(Rejected::new(
                    403,
                    "profile_not_allowed",
                    "profile_not_listed",
                ));
            }
            let (label, verifier) = profile.split_once('/').ok_or(bad("profile_shape"))?;
            Ok(Bound {
                request: request.clone(),
                canonical,
                request_hash,
                effectful: true,
                template: TEMPLATE_REPAIR,
                prompt: Some(render_prompt(label, verifier, *focus)?),
                effects: &EFFECTS_REPAIR,
                readback: &READBACK_REPAIR,
                origin,
            })
        }
    }
}

/// A model's words: the same parser and the same binder as the owner's, marked `model`. The
/// result carries no token, no id and writes nothing.
///
/// # Errors
/// As [`parse_phrase`], [`parse_structured`] and [`bind`]; `proposal_type` for anything that is
/// neither a string nor an object.
pub fn propose_from_model(untrusted: &Json, profiles: &[String]) -> Result<Bound, Rejected> {
    let req = match untrusted {
        Json::Str(s) => parse_phrase(s)?,
        Json::Obj(_) => parse_structured(untrusted)?,
        _ => return Err(bad("proposal_type")),
    };
    bind(&req, profiles, Origin::Model)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DDTHH:MM:SSZ`, a real date with the year 2000 to 2999, to Unix seconds.
#[must_use]
pub fn epoch(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let s = &b[r];
        if !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(s).ok()?.parse().ok()
    };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, s) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(2000..=2999).contains(&y)
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h >= 24
        || mi >= 60
        || s >= 60
        || d > days_in_month(y, mo)
    {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3_600 + mi * 60 + s)
}

fn civil(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn utc_string(secs: i64) -> String {
    let (y, m, d, h, mi, s) = civil(secs);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// `t-YYYYMMDDTHHMMSSZ-<6 hex>` from the time and three random bytes.
#[must_use]
pub fn new_task_id(now_s: i64, rand3: [u8; 3]) -> String {
    let (y, m, d, h, mi, s) = civil(now_s);
    format!("t-{y:04}{m:02}{d:02}T{h:02}{mi:02}{s:02}Z-{}", hex(&rand3))
}

/// The closed `task-request-v1`: exactly six keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRequest {
    /// `LABEL/VERIFIER`.
    pub profile: String,
    /// The core task id.
    pub task_id: String,
    /// The template prompt.
    pub prompt: String,
    /// When, `YYYY-MM-DDTHH:MM:SSZ`.
    pub submitted_at: String,
}

impl TaskRequest {
    /// As JSON: `schema, profile, task_id, prompt, submitted_at, via`.
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(&[
            ("schema", Json::s(REQUEST_SCHEMA)),
            ("profile", Json::s(&self.profile)),
            ("task_id", Json::s(&self.task_id)),
            ("prompt", Json::s(&self.prompt)),
            ("submitted_at", Json::s(&self.submitted_at)),
            ("via", Json::s(VIA)),
        ])
    }

    /// The file's bytes: `json.dumps(sort_keys=True, ensure_ascii=True)` plus a newline (the
    /// `task_submit.py` encoding).
    ///
    /// # Errors
    /// `413 payload_too_large` (`request_over_8k`).
    pub fn bytes(&self) -> Result<Vec<u8>, Rejected> {
        let mut data = owner_json::python_default(&self.to_json()).into_bytes();
        data.push(b'\n');
        if data.len() > MAX_REQUEST_BYTES {
            return Err(Rejected::new(413, "payload_too_large", "request_over_8k"));
        }
        Ok(data)
    }
}

/// The request file for a bound repair.
///
/// # Errors
/// `400 bad_request`: `not_effectful`, `task_id_shape`, `submitted_at`.
pub fn build_task_request(
    bound: &Bound,
    task_id: &str,
    submitted_at: &str,
) -> Result<TaskRequest, Rejected> {
    let (Request::Repair { profile, .. }, true, Some(prompt)) =
        (&bound.request, bound.effectful, &bound.prompt)
    else {
        return Err(bad("not_effectful"));
    };
    if !is_core_task_id(task_id) {
        return Err(bad("task_id_shape"));
    }
    if epoch(submitted_at).is_none() {
        return Err(bad("submitted_at"));
    }
    Ok(TaskRequest {
        profile: profile.clone(),
        task_id: task_id.to_owned(),
        prompt: prompt.clone(),
        submitted_at: submitted_at.to_owned(),
    })
}

/// The strict body reader: at most `max_bytes`, depth at most 4 (pre-scanned), no duplicate key,
/// no number, no constant, valid UTF-8 without a BOM, an object, no lone surrogate.
///
/// # Errors
/// `413 payload_too_large` (`body_too_large`); `400 bad_request` with `body_empty`, `too_deep`,
/// `duplicate_key`, `number_not_allowed`, `constant_not_allowed`, `body_not_json`,
/// `body_not_object` or `body_bad_string`.
pub fn parse_json_body(raw: &[u8], max_bytes: usize) -> Result<Json, Rejected> {
    if raw.len() > max_bytes {
        return Err(Rejected::new(413, "payload_too_large", "body_too_large"));
    }
    if raw.is_empty() {
        return Err(bad("body_empty"));
    }
    if !owner_json::depth_ok(raw, MAX_DEPTH) {
        return Err(bad("too_deep"));
    }
    let parsed = owner_json::parse(raw, false).map_err(|e| match e {
        JsonError::Duplicate => bad("duplicate_key"),
        JsonError::Number => bad("number_not_allowed"),
        JsonError::Constant => bad("constant_not_allowed"),
        JsonError::TooDeep => bad("too_deep"),
        JsonError::Syntax => bad("body_not_json"),
    })?;
    if !matches!(parsed.value, Json::Obj(_)) {
        return Err(bad("body_not_object"));
    }
    if parsed.lone_surrogate {
        return Err(bad("body_bad_string"));
    }
    Ok(parsed.value)
}
