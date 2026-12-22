//! The loopback trust authority seam (work #343): `/api/v1/trust/*` lets a product layer on the same
//! host (the unified app) hand every consequential trust decision to Core's pure rules in
//! `endora_foundation::domain::trust_progression`, and carry out none itself.
//!
//! The seam holds no state and changes nothing: each call carries the whole trust record in, runs
//! one pure rule on it and answers with the decision or the updated record. The caller stores the
//! record; a forged or corrupted one is refused by the rules themselves, whatever it claims.
//!
//! * `GET  /api/v1/trust/health`: the authority's name and the schema version.
//! * `POST /api/v1/trust/evaluate`: classify the declared effects, check the approval card and the
//!   record, and decide: run now, run on its own, ask the owner, blocked for a connector, or blocked
//!   because the owner paused or revoked it.
//! * `POST /api/v1/trust/record-outcome`: record one finished run (silent promotion, demotion,
//!   replay and time checks) and return the record.
//! * `POST /api/v1/trust/override`: apply the owner's one-tap control and return the record.
//!
//! Every route is loopback only. A request that carries a proxy's forwarding or login header is
//! not a loopback request even when the socket is (a reverse proxy on the host makes a remote
//! caller look local), so it is refused too. The routes sit before the login list: the list is for
//! the owner's pages; this seam is for a process on the host.
//!
//! A `POST` must be `application/json` (UTF-8) with an exact `Content-Length` of at most 64 KiB;
//! chunked bodies, a missing or repeated length and a repeated content type are refused before the
//! body is read. The body is read by the Desk's strict reader (no duplicate key, float, constant,
//! byte order mark or control character; nesting capped before parsing), and every object accepts
//! exactly its documented keys. A refusal is `{"ok":false,"error":"<CODE>"}` with the status in
//! [`error_status_and_code`] or the wire table below; nothing here panics on any input. The
//! vocabulary is closed snake_case words; the record on the wire is the full
//! [`TrustRecord`] with every field present.

use endora_foundation::domain::trust_progression::{
    ActionClass, ApprovalPreview, DemotionReason, HardRedLine, InitiationSource, OutcomeEvent,
    OutcomeResult, OwnerOverride, Readiness, RunDecision, TrustError, TrustRecord, TrustTier,
    VerificationMode, classify_effects, evaluate_run,
};

use crate::http::Response;
use crate::owner_json::{self, Json, JsonError};
use crate::owner_wire::{Head, owner_headers};

/// The namespace of the seam.
pub const PREFIX: &str = "/api/v1/trust";
/// Most body bytes a `POST` may declare.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Deepest nesting a body may have (the record's id list is the deepest honest value).
const MAX_JSON_DEPTH: usize = 6;
/// The one content type every answer carries.
const CONTENT_TYPE: &str = "application/json; charset=utf-8";
/// Headers a reverse proxy adds: their presence means the caller is not on this host.
const PROXY_HEADERS: [&str; 7] = [
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "forwarded",
    "x-real-ip",
    "tailscale-user-login",
    "tailscale-user-name",
];

/// What the server does next with a parsed head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustStep {
    /// Not a trust request: the existing code answers.
    NotTrust,
    /// The answer, without reading a body.
    Answer(Response),
    /// The head passed the gate: read exactly this many body bytes, then [`with_body`].
    NeedBody(usize),
}

/// A refusal: the status and the closed code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refusal {
    status: u16,
    code: &'static str,
}

const fn wire(code: &'static str) -> Refusal {
    Refusal { status: 400, code }
}

fn trust(e: TrustError) -> Refusal {
    let (status, code) = error_status_and_code(e);
    Refusal { status, code }
}

/// The status and closed code of a refusal by the trust rules. Matched without a wildcard: a new
/// refusal in the rules must be given a code here before the crate builds.
#[must_use]
pub const fn error_status_and_code(e: TrustError) -> (u16, &'static str) {
    match e {
        TrustError::ReplayEventRefused => (409, "REPLAY_EVENT_REFUSED"),
        TrustError::TimestampRegressionRefused => (409, "TIMESTAMP_REGRESSION_REFUSED"),
        TrustError::InvalidTitleOrPreview => (422, "INVALID_TITLE_OR_PREVIEW"),
        TrustError::EmptyDeclaredEffects => (422, "EMPTY_DECLARED_EFFECTS"),
        TrustError::SelfToolDigestRequired => (422, "SELF_TOOL_DIGEST_REQUIRED"),
        TrustError::SelfToolDigestMismatch => (422, "SELF_TOOL_DIGEST_MISMATCH"),
        TrustError::SandboxVerificationRequired => (422, "SANDBOX_VERIFICATION_REQUIRED"),
        TrustError::RedLineCannotAutoPromote => (422, "RED_LINE_CANNOT_AUTO_PROMOTE"),
        TrustError::StateInvariantViolation => (422, "STATE_INVARIANT_VIOLATION"),
        TrustError::InvalidThreshold => (422, "INVALID_THRESHOLD"),
        TrustError::UnknownEffectTag => (422, "UNKNOWN_EFFECT_TAG"),
    }
}

// ---------------------------------------------------------------------------------------------
// Answers
// ---------------------------------------------------------------------------------------------

fn answer(status: u16, body: &Json) -> Response {
    Response {
        status,
        content_type: CONTENT_TYPE,
        body: owner_json::canonical(body).into_bytes(),
        extra: Vec::new(),
    }
}

fn refuse(r: Refusal) -> Response {
    answer(
        r.status,
        &Json::obj(&[("ok", Json::Bool(false)), ("error", Json::s(r.code))]),
    )
}

fn refuse_with(status: u16, code: &'static str) -> Response {
    refuse(Refusal { status, code })
}

fn not_allowed(allow: &'static str) -> Response {
    let mut r = refuse_with(405, "METHOD_NOT_ALLOWED");
    r.extra.push(("Allow", allow.to_owned()));
    r
}

/// `400 LENGTH_MISMATCH`: more bytes arrived than the declared length.
#[must_use]
pub fn length_mismatch() -> Response {
    refuse_with(400, "LENGTH_MISMATCH")
}

/// `408 REQUEST_TIMEOUT`: fewer bytes arrived than declared, in time.
#[must_use]
pub fn timeout() -> Response {
    refuse_with(408, "REQUEST_TIMEOUT")
}

// ---------------------------------------------------------------------------------------------
// The head gate
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Health,
    Evaluate,
    RecordOutcome,
    Override,
}

fn path_of(target: &str) -> &str {
    target.split(['?', '#']).next().unwrap_or("")
}

/// Whether `target` is in the trust namespace (a query string is ignored here, refused later).
#[must_use]
pub fn is_trust_path(target: &str) -> bool {
    let path = path_of(target);
    path == PREFIX
        || path
            .strip_prefix(PREFIX)
            .is_some_and(|r| r.starts_with('/'))
}

fn route_of(path: &str) -> Option<Route> {
    Some(match path.strip_prefix(PREFIX)? {
        "/health" => Route::Health,
        "/evaluate" => Route::Evaluate,
        "/record-outcome" => Route::RecordOutcome,
        "/override" => Route::Override,
        _ => return None,
    })
}

fn proxied(head: &Head) -> bool {
    head.legacy_headers
        .iter()
        .any(|(name, _)| PROXY_HEADERS.contains(&name.as_str()))
}

/// The single value of a header, `Err` when it is repeated.
fn single<'a>(headers: &'a [(String, String)], name: &str) -> Result<Option<&'a str>, ()> {
    let mut found = headers.iter().filter(|(k, _)| k == name);
    let first = found.next();
    if found.next().is_some() {
        return Err(());
    }
    Ok(first.map(|(_, v)| v.as_str()))
}

fn json_content_type(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let mut parts = lower.split(';');
    if parts.next().map(str::trim) != Some("application/json") {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, _) => true,
        (Some(param), None) => param.trim() == "charset=utf-8",
        _ => false,
    }
}

/// The declared body length of a `POST`, after the whole envelope passed.
fn post_gate(head: &Head) -> Result<usize, Refusal> {
    let headers = owner_headers(&head.raw_headers).map_err(|_| wire("BAD_REQUEST"))?;
    if headers.iter().any(|(k, _)| k == "transfer-encoding") {
        return Err(wire("CHUNKED_REFUSED"));
    }
    let content_type =
        single(&headers, "content-type").map_err(|()| wire("UNSUPPORTED_CONTENT_TYPE"))?;
    if !content_type.is_some_and(json_content_type) {
        return Err(wire("UNSUPPORTED_CONTENT_TYPE"));
    }
    let length = single(&headers, "content-length").map_err(|()| wire("BAD_LENGTH"))?;
    let Some(length) = length else {
        return Err(wire("LENGTH_REQUIRED"));
    };
    if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
        return Err(wire("BAD_LENGTH"));
    }
    match length.parse::<usize>() {
        Ok(n) if n <= MAX_BODY_BYTES => Ok(n),
        _ => Err(Refusal {
            status: 413,
            code: "BODY_TOO_LARGE",
        }),
    }
}

/// The decision before any body byte is read.
#[must_use]
pub fn before_body(head: &Head, peer_loopback: bool) -> TrustStep {
    if !is_trust_path(&head.target) {
        return TrustStep::NotTrust;
    }
    if !peer_loopback || proxied(head) {
        return TrustStep::Answer(refuse_with(403, "LOOPBACK_REQUIRED"));
    }
    if head.target.contains(['?', '#']) {
        return TrustStep::Answer(refuse_with(400, "QUERY_NOT_ALLOWED"));
    }
    let Some(route) = route_of(&head.target) else {
        return TrustStep::Answer(refuse_with(404, "NOT_FOUND"));
    };
    if route == Route::Health {
        if head.method != "GET" {
            return TrustStep::Answer(not_allowed("GET"));
        }
        return TrustStep::Answer(answer(
            200,
            &Json::obj(&[
                ("ok", Json::Bool(true)),
                ("authority", Json::s("endora_core_rust_v1")),
                ("schema_version", Json::Int(1)),
            ]),
        ));
    }
    if head.method != "POST" {
        return TrustStep::Answer(not_allowed("POST"));
    }
    match post_gate(head) {
        Ok(n) => TrustStep::NeedBody(n),
        Err(r) => TrustStep::Answer(refuse(r)),
    }
}

/// The answer once exactly the declared body arrived (the whole gate runs again on it).
#[must_use]
pub fn with_body(head: &Head, peer_loopback: bool, body: &[u8]) -> Response {
    match before_body(head, peer_loopback) {
        TrustStep::NeedBody(n) if n == body.len() => {}
        TrustStep::NeedBody(_) => return length_mismatch(),
        TrustStep::Answer(r) => return r,
        TrustStep::NotTrust => return refuse_with(404, "NOT_FOUND"),
    }
    let Some(route) = route_of(&head.target) else {
        return refuse_with(404, "NOT_FOUND");
    };
    match run(route, body) {
        Ok(json) => answer(200, &json),
        Err(r) => refuse(r),
    }
}

// ---------------------------------------------------------------------------------------------
// Reading a body
// ---------------------------------------------------------------------------------------------

fn parse_body(body: &[u8]) -> Result<Json, Refusal> {
    if !owner_json::depth_ok(body, MAX_JSON_DEPTH) {
        return Err(wire("JSON_TOO_DEEP"));
    }
    match owner_json::parse(body, true) {
        Ok(parsed) if !parsed.lone_surrogate => Ok(parsed.value),
        Ok(_) | Err(JsonError::Syntax | JsonError::Number | JsonError::Constant) => {
            Err(wire("MALFORMED_JSON"))
        }
        Err(JsonError::Duplicate) => Err(wire("DUPLICATE_KEY")),
        Err(JsonError::TooDeep) => Err(wire("JSON_TOO_DEEP")),
    }
}

/// An object that accepts exactly its documented keys.
struct Fields<'a>(&'a [(String, Json)]);

fn fields<'a>(value: &'a Json, allowed: &[&str]) -> Result<Fields<'a>, Refusal> {
    let Json::Obj(pairs) = value else {
        return Err(wire("WRONG_TYPE"));
    };
    if pairs.iter().any(|(k, _)| !allowed.contains(&k.as_str())) {
        return Err(wire("UNKNOWN_KEY"));
    }
    Ok(Fields(pairs))
}

impl<'a> Fields<'a> {
    fn opt(&self, key: &str) -> Option<&'a Json> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn req(&self, key: &str) -> Result<&'a Json, Refusal> {
        self.opt(key).ok_or(wire("MISSING_KEY"))
    }
}

fn text(v: &Json) -> Result<&str, Refusal> {
    v.as_str().ok_or(wire("WRONG_TYPE"))
}

fn boolean(v: &Json) -> Result<bool, Refusal> {
    match v {
        Json::Bool(b) => Ok(*b),
        _ => Err(wire("WRONG_TYPE")),
    }
}

fn unsigned(v: &Json) -> Result<u64, Refusal> {
    match v {
        Json::Int(n) => u64::try_from(*n).map_err(|_| wire("INVALID_VALUE")),
        _ => Err(wire("WRONG_TYPE")),
    }
}

fn counter(v: &Json) -> Result<u32, Refusal> {
    u32::try_from(unsigned(v)?).map_err(|_| wire("INVALID_VALUE"))
}

fn strings(v: &Json) -> Result<Vec<String>, Refusal> {
    let Json::Arr(items) = v else {
        return Err(wire("WRONG_TYPE"));
    };
    items.iter().map(|x| text(x).map(str::to_owned)).collect()
}

fn text_or_null(v: &Json) -> Result<Option<String>, Refusal> {
    match v {
        Json::Null => Ok(None),
        other => text(other).map(|s| Some(s.to_owned())),
    }
}

// ---------------------------------------------------------------------------------------------
// The closed vocabulary
// ---------------------------------------------------------------------------------------------

fn word<T: Copy>(table: &[(&str, T)], w: &str) -> Result<T, Refusal> {
    table
        .iter()
        .find(|(name, _)| *name == w)
        .map(|(_, v)| *v)
        .ok_or(wire("INVALID_VALUE"))
}

fn name_of<T: Copy + PartialEq>(table: &[(&'static str, T)], v: T) -> &'static str {
    table
        .iter()
        .find(|(_, x)| *x == v)
        .map_or("unknown", |(name, _)| *name)
}

const PLAIN_CLASSES: [(&str, ActionClass); 5] = [
    ("read_only_diagnose", ActionClass::ReadOnlyDiagnose),
    ("draft_local_plan", ActionClass::DraftLocalPlan),
    ("bounded_local_repair", ActionClass::BoundedLocalRepair),
    (
        "bounded_host_maintenance",
        ActionClass::BoundedHostMaintenance,
    ),
    (
        "sandbox_verified_self_tool",
        ActionClass::SandboxVerifiedSelfTool,
    ),
];
const RED_LINES: [(&str, HardRedLine); 3] = [
    ("financial_spend", HardRedLine::FinancialSpend),
    ("personal_data_mutate", HardRedLine::PersonalDataMutate),
    ("external_comms_send", HardRedLine::ExternalCommsSend),
];
const TIERS: [(&str, TrustTier); 4] = [
    ("ask_first", TrustTier::AskFirst),
    ("autonomous_with_receipt", TrustTier::AutonomousWithReceipt),
    ("paused", TrustTier::Paused),
    ("revoked", TrustTier::Revoked),
];
const READINESS: [(&str, Readiness); 5] = [
    ("live_read_only", Readiness::LiveReadOnly),
    ("draft_local_ai", Readiness::DraftLocalAi),
    ("needs_connector", Readiness::NeedsConnector),
    ("simulated_dry_run", Readiness::SimulatedDryRun),
    ("live_approved_execution", Readiness::LiveApprovedExecution),
];
const VERIFICATION_MODES: [(&str, VerificationMode); 2] = [
    (
        "live_readonly_measured",
        VerificationMode::LiveReadonlyMeasured,
    ),
    ("simulated_dry_run", VerificationMode::SimulatedDryRun),
];
const SOURCES: [(&str, InitiationSource); 2] = [
    ("explicit_owner_chat", InitiationSource::ExplicitOwnerChat),
    (
        "scheduled_or_proactive",
        InitiationSource::ScheduledOrProactive,
    ),
];
const OVERRIDES: [(&str, OwnerOverride); 4] = [
    ("ask_me_again", OwnerOverride::AskMeAgain),
    ("pause", OwnerOverride::Pause),
    ("resume", OwnerOverride::Resume),
    ("revoke", OwnerOverride::Revoke),
];
const REASONS: [(&str, DemotionReason); 8] = [
    ("needs_connector", DemotionReason::NeedsConnector),
    ("execution_failed", DemotionReason::ExecutionFailed),
    ("read_back_failed", DemotionReason::ReadBackFailed),
    ("boundary_broken", DemotionReason::BoundaryBroken),
    ("rollback_not_ready", DemotionReason::RollbackNotReady),
    (
        "unverified_side_effect_claim",
        DemotionReason::UnverifiedSideEffectClaim,
    ),
    ("sandbox_not_verified", DemotionReason::SandboxNotVerified),
    ("owner_declined", DemotionReason::OwnerDeclined),
];

/// A class as its word and, for a red line, its category.
fn class_words(class: ActionClass) -> (&'static str, Option<&'static str>) {
    match class {
        ActionClass::RedLine(line) => ("red_line", Some(name_of(&RED_LINES, line))),
        plain => (name_of(&PLAIN_CLASSES, plain), None),
    }
}

fn class_from(word_of_class: &str, category: &Json) -> Result<ActionClass, Refusal> {
    if word_of_class == "red_line" {
        let line = word(
            &RED_LINES,
            text(category).map_err(|_| wire("INVALID_VALUE"))?,
        )?;
        return Ok(ActionClass::RedLine(line));
    }
    if *category != Json::Null {
        return Err(wire("INVALID_VALUE"));
    }
    word(&PLAIN_CLASSES, word_of_class)
}

const RECORD_KEYS: [&str; 12] = [
    "action_class",
    "red_line_category",
    "tier",
    "readiness",
    "clean_streak",
    "verified_receipt_count",
    "promote_threshold",
    "sandbox_verified",
    "self_tool_digest",
    "last_timestamp_utc",
    "seen_event_ids",
    "demotion_count",
];

fn record_from(v: &Json) -> Result<TrustRecord, Refusal> {
    let f = fields(v, &RECORD_KEYS)?;
    let class = class_from(text(f.req("action_class")?)?, f.req("red_line_category")?)?;
    Ok(TrustRecord {
        action_class: class,
        tier: word(&TIERS, text(f.req("tier")?)?)?,
        readiness: word(&READINESS, text(f.req("readiness")?)?)?,
        clean_streak: counter(f.req("clean_streak")?)?,
        verified_receipt_count: counter(f.req("verified_receipt_count")?)?,
        promote_threshold: counter(f.req("promote_threshold")?)?,
        sandbox_verified: boolean(f.req("sandbox_verified")?)?,
        self_tool_digest: text_or_null(f.req("self_tool_digest")?)?,
        last_timestamp_utc: unsigned(f.req("last_timestamp_utc")?)?,
        seen_event_ids: strings(f.req("seen_event_ids")?)?,
        demotion_count: counter(f.req("demotion_count")?)?,
    })
}

fn int(n: u64) -> Json {
    Json::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

fn opt_text(v: Option<&str>) -> Json {
    v.map_or(Json::Null, Json::s)
}

fn record_to(r: &TrustRecord) -> Json {
    let (class, category) = class_words(r.action_class);
    Json::obj(&[
        ("action_class", Json::s(class)),
        ("red_line_category", opt_text(category)),
        ("tier", Json::s(name_of(&TIERS, r.tier))),
        ("readiness", Json::s(name_of(&READINESS, r.readiness))),
        ("clean_streak", int(u64::from(r.clean_streak))),
        (
            "verified_receipt_count",
            int(u64::from(r.verified_receipt_count)),
        ),
        ("promote_threshold", int(u64::from(r.promote_threshold))),
        ("sandbox_verified", Json::Bool(r.sandbox_verified)),
        ("self_tool_digest", opt_text(r.self_tool_digest.as_deref())),
        ("last_timestamp_utc", int(r.last_timestamp_utc)),
        (
            "seen_event_ids",
            Json::Arr(r.seen_event_ids.iter().map(|id| Json::s(id)).collect()),
        ),
        ("demotion_count", int(u64::from(r.demotion_count))),
    ])
}

fn preview_from(v: &Json) -> Result<ApprovalPreview, Refusal> {
    let f = fields(
        v,
        &["title", "user_goal_summary", "concrete_action_preview"],
    )?;
    ApprovalPreview::new(
        text(f.req("title")?)?,
        text(f.req("user_goal_summary")?)?,
        text(f.req("concrete_action_preview")?)?,
    )
    .map_err(trust)
}

fn preview_to(p: &ApprovalPreview) -> Json {
    Json::obj(&[
        ("title", Json::s(p.title())),
        ("user_goal_summary", Json::s(p.user_goal_summary())),
        (
            "concrete_action_preview",
            Json::s(p.concrete_action_preview()),
        ),
    ])
}

fn event_from(v: &Json) -> Result<OutcomeEvent, Refusal> {
    let f = fields(
        v,
        &[
            "event_id",
            "timestamp_utc",
            "owner_approved",
            "executed_ok",
            "read_back_passed",
            "boundary_intact",
            "rollback_ready",
            "readiness",
            "sandbox_verified",
            "self_tool_digest",
            "receipt_summary",
            "declared_effects",
            "verification_mode",
            "canary_failed",
        ],
    )?;
    // The three recovery fields are optional; omitted (or null) means "never said" and fails
    // closed in the domain (work #382).
    let declared_effects = match f.opt("declared_effects") {
        None | Some(Json::Null) => None,
        Some(v) => Some(strings(v)?),
    };
    let verification_mode = match f.opt("verification_mode") {
        None | Some(Json::Null) => None,
        Some(v) => Some(word(&VERIFICATION_MODES, text(v)?)?),
    };
    let canary_failed = match f.opt("canary_failed") {
        None | Some(Json::Null) => false,
        Some(v) => boolean(v)?,
    };
    Ok(OutcomeEvent {
        event_id: text(f.req("event_id")?)?.to_owned(),
        timestamp_utc: unsigned(f.req("timestamp_utc")?)?,
        owner_approved: boolean(f.req("owner_approved")?)?,
        executed_ok: boolean(f.req("executed_ok")?)?,
        read_back_passed: boolean(f.req("read_back_passed")?)?,
        boundary_intact: boolean(f.req("boundary_intact")?)?,
        rollback_ready: boolean(f.req("rollback_ready")?)?,
        readiness: word(&READINESS, text(f.req("readiness")?)?)?,
        sandbox_verified: boolean(f.req("sandbox_verified")?)?,
        self_tool_digest: text_or_null(f.req("self_tool_digest")?)?,
        receipt_summary: text(f.req("receipt_summary")?)?.to_owned(),
        declared_effects,
        verification_mode,
        canary_failed,
    })
}

// ---------------------------------------------------------------------------------------------
// The use cases
// ---------------------------------------------------------------------------------------------

fn run(route: Route, body: &[u8]) -> Result<Json, Refusal> {
    let doc = parse_body(body)?;
    match route {
        Route::Health => Err(wire("BAD_REQUEST")),
        Route::Evaluate => evaluate(&doc),
        Route::RecordOutcome => record_outcome(&doc),
        Route::Override => apply_override(&doc),
    }
}

fn evaluate(doc: &Json) -> Result<Json, Refusal> {
    let f = fields(
        doc,
        &[
            "record",
            "declared_effects",
            "source",
            "readiness",
            "approval_preview",
        ],
    )?;
    let record = record_from(f.req("record")?)?;
    let effects = strings(f.req("declared_effects")?)?;
    let source = word(&SOURCES, text(f.req("source")?)?)?;
    let readiness = word(&READINESS, text(f.req("readiness")?)?)?;
    let card = match f.opt("approval_preview") {
        None | Some(Json::Null) => None,
        Some(v) => Some(preview_from(v)?),
    };
    record.validate_invariants().map_err(trust)?;
    let effective = classify_effects(&effects, record.action_class).map_err(trust)?;
    // Trust earned for the record's own class does not carry to a class the declared effects made
    // heavier; a pause or a revocation always holds.
    let tier = match record.tier {
        TrustTier::Paused | TrustTier::Revoked => record.tier,
        earned if effective == record.action_class => earned,
        _ => TrustTier::AskFirst,
    };
    let placeholder;
    let shown = if let Some(card) = &card {
        card
    } else {
        placeholder =
            ApprovalPreview::new("Pending approval", "Pending approval.", "Pending approval.")
                .map_err(trust)?;
        &placeholder
    };
    let decision = match evaluate_run(tier, effective, readiness, source, shown) {
        RunDecision::ExecuteImmediateWithReceipt => ("execute_immediate_with_receipt", None),
        RunDecision::ExecuteAutonomousWithReceipt => ("execute_autonomous_with_receipt", None),
        RunDecision::RequireOwnerApproval(p) => {
            if card.is_none() {
                return Err(Refusal {
                    status: 422,
                    code: "APPROVAL_PREVIEW_REQUIRED",
                });
            }
            ("require_owner_approval", Some(p))
        }
        RunDecision::BlockedNeedsConnector => ("blocked_needs_connector", None),
        RunDecision::BlockedPausedOrRevoked => ("blocked_paused_or_revoked", None),
    };
    let (class, category) = class_words(effective);
    Ok(Json::obj(&[
        ("ok", Json::Bool(true)),
        ("decision", Json::s(decision.0)),
        ("effective_action_class", Json::s(class)),
        ("permanent_hard_red_line", Json::Bool(category.is_some())),
        ("red_line_category", opt_text(category)),
        (
            "approval_preview",
            decision.1.as_ref().map_or(Json::Null, preview_to),
        ),
    ]))
}

fn record_outcome(doc: &Json) -> Result<Json, Refusal> {
    let f = fields(doc, &["record", "event"])?;
    let mut record = record_from(f.req("record")?)?;
    let event = event_from(f.req("event")?)?;
    record.validate_invariants().map_err(trust)?;
    let result = record.record_outcome(&event).map_err(trust)?;
    let (outcome, reason) = match result {
        OutcomeResult::StreakAdvanced => ("streak_advanced", None),
        OutcomeResult::SilentlyPromoted => ("silently_promoted", None),
        OutcomeResult::AutonomousRunRecorded => ("autonomous_run_recorded", None),
        OutcomeResult::RedLineApprovalRecorded => ("red_line_approval_recorded", None),
        OutcomeResult::Demoted(r) => ("demoted", Some(r)),
        OutcomeResult::DemotedDigestChanged => ("demoted_digest_changed", None),
        OutcomeResult::StreakReset(r) => ("streak_reset", Some(r)),
        OutcomeResult::IgnoredPausedOrRevoked => ("ignored_paused_or_revoked", None),
    };
    Ok(Json::obj(&[
        ("ok", Json::Bool(true)),
        ("outcome", Json::s(outcome)),
        (
            "demotion_reason",
            opt_text(reason.map(|r| name_of(&REASONS, r))),
        ),
        ("record", record_to(&record)),
    ]))
}

fn apply_override(doc: &Json) -> Result<Json, Refusal> {
    let f = fields(doc, &["record", "command", "timestamp_utc", "event_id"])?;
    let mut record = record_from(f.req("record")?)?;
    let command = word(&OVERRIDES, text(f.req("command")?)?)?;
    let timestamp = unsigned(f.req("timestamp_utc")?)?;
    let event_id = text(f.req("event_id")?)?;
    record.validate_invariants().map_err(trust)?;
    record
        .apply_override(command, timestamp, event_id)
        .map_err(trust)?;
    Ok(Json::obj(&[
        ("ok", Json::Bool(true)),
        ("record", record_to(&record)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_wire::parse_head;

    fn head(raw: &str) -> Head {
        parse_head(&raw.replace('\n', "\r\n")).expect("a valid head")
    }

    fn answer(step: TrustStep) -> Response {
        match step {
            TrustStep::Answer(r) => r,
            other => panic!("expected an answer, got {other:?}"),
        }
    }

    fn body_json(r: &Response) -> serde_json::Value {
        serde_json::from_slice(&r.body).expect("a JSON body")
    }

    const POST_HEAD: &str = "POST /api/v1/trust/evaluate HTTP/1.1\nHost: x\nContent-Type: application/json\nContent-Length: 2";

    #[test]
    fn only_the_trust_namespace_is_ours() {
        for t in [
            "/api/v1/trust",
            "/api/v1/trust/",
            "/api/v1/trust/health",
            "/api/v1/trust/health?x=1",
            "/api/v1/trust/x/y",
        ] {
            assert!(is_trust_path(t), "{t}");
        }
        for t in [
            "/",
            "/api/v1/health",
            "/api/v1/trusted",
            "/api/v1/trusty/health",
            "/api/v1/owner/trust",
            "/API/v1/trust/health",
            "/api/v1/Trust/health",
        ] {
            assert!(!is_trust_path(t), "{t}");
        }
        assert_eq!(
            before_body(&head("GET /api/v1/health HTTP/1.1\nHost: x"), true),
            TrustStep::NotTrust
        );
    }

    #[test]
    fn a_non_loopback_peer_is_refused_on_get_and_post_before_any_body_is_read() {
        for raw in [
            "GET /api/v1/trust/health HTTP/1.1\nHost: x",
            POST_HEAD,
            "GET /api/v1/trust/unknown HTTP/1.1\nHost: x",
            "DELETE /api/v1/trust/evaluate HTTP/1.1\nHost: x",
        ] {
            let r = answer(before_body(&head(raw), false));
            assert_eq!(r.status, 403, "{raw}");
            assert_eq!(
                body_json(&r),
                serde_json::json!({"ok": false, "error": "LOOPBACK_REQUIRED"})
            );
            assert_eq!(r.content_type, "application/json; charset=utf-8");
        }
        let r = with_body(&head(POST_HEAD), false, b"{}");
        assert_eq!(r.status, 403);
    }

    #[test]
    fn a_loopback_get_health_is_answered_and_a_valid_post_head_asks_for_its_body() {
        let r = answer(before_body(
            &head("GET /api/v1/trust/health HTTP/1.1\nHost: x"),
            true,
        ));
        assert_eq!(r.status, 200);
        assert_eq!(
            body_json(&r),
            serde_json::json!({"ok": true, "authority": "endora_core_rust_v1", "schema_version": 1})
        );
        assert_eq!(before_body(&head(POST_HEAD), true), TrustStep::NeedBody(2));
    }

    #[test]
    fn every_trust_error_has_a_closed_code_and_a_status() {
        use TrustError::*;
        let all = [
            ReplayEventRefused,
            TimestampRegressionRefused,
            InvalidTitleOrPreview,
            EmptyDeclaredEffects,
            SelfToolDigestRequired,
            SelfToolDigestMismatch,
            SandboxVerificationRequired,
            RedLineCannotAutoPromote,
            StateInvariantViolation,
            InvalidThreshold,
            UnknownEffectTag,
        ];
        let mut codes = std::collections::BTreeSet::new();
        for e in all {
            let (status, code) = error_status_and_code(e);
            assert!(matches!(status, 409 | 422), "{e:?}");
            assert!(
                !code.is_empty() && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'),
                "{e:?}"
            );
            assert!(codes.insert(code), "{code} is used twice");
        }
        assert_eq!(
            error_status_and_code(ReplayEventRefused),
            (409, "REPLAY_EVENT_REFUSED")
        );
    }
}
