//! TRUST PROGRESSION: when a responsibility may run without asking, when it must ask, and how it
//! earns (and loses) the right to run on its own (Slice 11c-1, work #341; Owner Charter lines 4
//! and 5 and the five live-iPhone UX rules of 20 Dec 2026). Models propose; these rules decide.
//!
//! * **Three permanent hard red lines** ([`HardRedLine`]): spending money, changing or deleting
//!   personal data, and sending anything outward. They are never silently promoted: a
//!   [`TrustRecord`] on one of them stays in [`TrustTier::AskFirst`] for ever, however many times
//!   the owner approved it.
//! * **Silent auto-promotion**: every other class starts in `AskFirst`; after a streak of clean,
//!   owner-approved, read-back-verified runs it moves to [`TrustTier::AutonomousWithReceipt`]
//!   with no popup. Any failure, lost rollback, broken boundary, unverified read-back, swapped
//!   self-tool or false "I already did it" claim drops it back at once.
//! * **Zero decision fatigue** ([`evaluate_run`]): a safe read-only check or local draft the owner
//!   just asked for in chat runs immediately; the owner is interrupted only for a hard red line
//!   or for a proactive write before it has been promoted.
//! * **Honest, concrete approvals** ([`ApprovalPreview`]): every approval carries a
//!   user-specific title and the exact action about to run, never an engineering category.
//! * **Hardened classifier** ([`classify_text_intent`], [`classify_effects`]): zero-width,
//!   fullwidth, confusable-letter and spaced-letter obfuscation is undone before matching, and a
//!   red line is read from the declared effects first. The text classifier is a fail-closed
//!   hint, not the enforcement boundary: the tier machine and the owner's approval are.
//!
//! Nothing here reads a clock, a file, a socket or a model: time is an argument (whole UTC
//! seconds), and every refusal is a typed [`TrustError`], never a panic.

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

/// The most event ids a [`TrustRecord`] remembers for replay protection (the oldest drop first).
pub const MAX_SEEN_EVENT_IDS: usize = 500;
/// The highest promotion threshold an owner may set.
pub const MAX_PROMOTE_THRESHOLD: u32 = 20;
/// The ceiling of a streak or receipt counter (it saturates here).
pub const MAX_STREAK: u32 = 1_000_000;
/// The longest event id, in bytes.
pub const MAX_EVENT_ID_LEN: usize = 64;
/// The longest receipt summary, in characters.
pub const MAX_SUMMARY_LEN: usize = 500;
/// The longest approval title, in characters.
pub const MAX_TITLE_LEN: usize = 80;
/// The longest one-sentence goal summary on an approval, in characters.
pub const MAX_GOAL_SUMMARY_LEN: usize = 280;
/// The longest concrete action preview (command, diff, draft, recipient and body), in characters.
pub const MAX_PREVIEW_LEN: usize = 2000;
/// Titles the owner must never see: engineering and policy labels, not what the owner asked for.
pub const BOILERPLATE_TITLES: [&str; 4] = [
    "custom sandboxed capability",
    "approval-gated financial spend",
    "approval-gated external comms send",
    "approval-gated personal data mutate",
];

/// How far a responsibility has earned trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustTier {
    /// Every run waits for the owner (the start, and the home of every red line).
    AskFirst,
    /// Earned: runs on its own and leaves a verified receipt.
    AutonomousWithReceipt,
    /// The owner paused it: nothing runs.
    Paused,
    /// The owner revoked it: nothing runs.
    Revoked,
}

/// The three permanent hard red lines (Charter line 5). Never silently auto-promoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HardRedLine {
    /// Spending money: a purchase, an order, a payment, a subscription, a charge.
    FinancialSpend,
    /// Deleting or changing personal data: photos, media, documents, files, secrets.
    PersonalDataMutate,
    /// Sending anything outward: an email, a message, a reply, a public post, a booking.
    ExternalCommsSend,
}

/// What a responsibility does, as far as trust is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionClass {
    /// Looks and reports; changes nothing.
    ReadOnlyDiagnose,
    /// A local-AI plan or draft; changes nothing outside the draft.
    DraftLocalPlan,
    /// A bounded, reversible repair on the local host.
    BoundedLocalRepair,
    /// Bounded host maintenance (cache, packages, GRUB, reboot) with a rollback.
    BoundedHostMaintenance,
    /// A tool Endora wrote itself and proved in the sandbox, bound to its digest.
    SandboxVerifiedSelfTool,
    /// One of the three permanent hard red lines.
    RedLine(HardRedLine),
}

/// How honestly a responsibility can run right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Readiness {
    /// Connected now: a live, read-only check.
    LiveReadOnly,
    /// A plan or draft from the local model.
    DraftLocalAi,
    /// Saved as planned; the connector is not there. It runs nothing and earns nothing.
    NeedsConnector,
    /// A simulated dry run: labelled as such, never faked as live.
    SimulatedDryRun,
    /// A live, owner-approved execution that changed something (an email sent, an order placed):
    /// the one readiness whose receipt may state the side effect as done, and only on a hard red
    /// line the owner approved ([`TrustRecord::record_outcome`]). Never a zero-decision-fatigue
    /// readiness: [`evaluate_run`] still asks for it.
    LiveApprovedExecution,
}

/// Who started a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InitiationSource {
    /// The owner just asked for it in chat.
    ExplicitOwnerChat,
    /// A schedule, a watch or Endora's own initiative.
    ScheduledOrProactive,
}

/// The owner's one-tap controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OwnerOverride {
    /// Go back to asking, and start the streak again.
    AskMeAgain,
    /// Stop everything until resumed.
    Pause,
    /// Lift a pause or a revocation: back to asking, never straight to autonomy.
    Resume,
    /// Take the trust away.
    Revoke,
}

/// How a run's result was verified (read-only watch recovery, work #382).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationMode {
    /// A real, live, read-only measurement was taken and read back.
    LiveReadonlyMeasured,
    /// A simulated dry run: never counts as live.
    SimulatedDryRun,
}

/// What an approval card shows: a user-specific title, the goal in a sentence, and the exact
/// action about to run. Built only through [`ApprovalPreview::new`], which refuses boilerplate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPreview {
    title: String,
    user_goal_summary: String,
    concrete_action_preview: String,
}

impl ApprovalPreview {
    /// The user-specific card title (for example "Weekly Rain Watch").
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// One sentence on what the owner is trying to achieve.
    #[must_use]
    pub fn user_goal_summary(&self) -> &str {
        &self.user_goal_summary
    }

    /// The exact command, diff, draft prompt, or recipient, subject and body about to run.
    #[must_use]
    pub fn concrete_action_preview(&self) -> &str {
        &self.concrete_action_preview
    }
}

/// What to do with one requested run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunDecision {
    /// Run now and show the receipt (the owner just asked for a safe check or draft).
    ExecuteImmediateWithReceipt,
    /// Run on its own and leave a verified receipt (earned autonomy).
    ExecuteAutonomousWithReceipt,
    /// Ask the owner, showing exactly this.
    RequireOwnerApproval(ApprovalPreview),
    /// The connector is not there: say so, run nothing, earn nothing.
    BlockedNeedsConnector,
    /// The owner paused or revoked it.
    BlockedPausedOrRevoked,
}

/// Why a trust operation refused. Every adversarial input lands on one of these, never a panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustError {
    /// The event id was seen before (or is not an id that can be remembered).
    ReplayEventRefused,
    /// The event is older than the last one recorded.
    TimestampRegressionRefused,
    /// The approval title, goal or action preview is empty, malformed or engineering boilerplate.
    InvalidTitleOrPreview,
    /// No effects were declared: nothing can be classified.
    EmptyDeclaredEffects,
    /// A self-authored tool needs a 64-hex lowercase digest.
    SelfToolDigestRequired,
    /// The tool's digest differs from the one bound to the record.
    SelfToolDigestMismatch,
    /// A self-authored tool must be sandbox-verified first.
    SandboxVerificationRequired,
    /// A hard red line cannot be given a threshold, a streak or autonomy.
    RedLineCannotAutoPromote,
    /// The record contradicts its own invariants (forged, corrupted or reloaded wrongly).
    StateInvariantViolation,
    /// The promotion threshold is below the class minimum or above the maximum.
    InvalidThreshold,
    /// A declared effect tag is not in the closed taxonomy. Fail closed.
    UnknownEffectTag,
}

/// Why a streak was reset or a tier dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemotionReason {
    /// The connector is not there.
    NeedsConnector,
    /// The run did not execute cleanly.
    ExecutionFailed,
    /// The read-back did not confirm the result.
    ReadBackFailed,
    /// The run crossed its boundary.
    BoundaryBroken,
    /// The rollback was not ready.
    RollbackNotReady,
    /// The summary claims a spend, send or deletion that was never verified.
    UnverifiedSideEffectClaim,
    /// A self-authored tool is not sandbox-verified.
    SandboxNotVerified,
    /// The owner declined the proposal.
    OwnerDeclined,
}

/// What recording one outcome did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeResult {
    /// A clean approved run: the streak grew, the tier did not change.
    StreakAdvanced,
    /// The streak reached the threshold: promoted to autonomy with no popup.
    SilentlyPromoted,
    /// A clean autonomous run: the receipt is recorded, the tier holds.
    AutonomousRunRecorded,
    /// A hard red line was approved and done: recorded, and it still asks next time.
    RedLineApprovalRecorded,
    /// Autonomy was lost; the record asks again.
    Demoted(DemotionReason),
    /// The self-authored tool changed: streak cleared, back to asking, new digest bound.
    DemotedDigestChanged,
    /// There was no autonomy to lose; the streak was cleared.
    StreakReset(DemotionReason),
    /// The record is paused or revoked: the event changed nothing.
    IgnoredPausedOrRevoked,
}

/// The facts of one finished run, as the deterministic runner saw them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeEvent {
    /// A unique id (1 to 64 of `A-Z a-z 0-9 _ -`); a repeat is a replay.
    pub event_id: String,
    /// Whole UTC seconds; never earlier than the record's last event.
    pub timestamp_utc: u64,
    /// The owner approved this run (false on an autonomous run, or when declined).
    pub owner_approved: bool,
    /// The action completed.
    pub executed_ok: bool,
    /// The result was read back and matched.
    pub read_back_passed: bool,
    /// The run stayed inside its boundary.
    pub boundary_intact: bool,
    /// A rollback was ready.
    pub rollback_ready: bool,
    /// How the run was ready.
    pub readiness: Readiness,
    /// The self-tool's sandbox, guard and tests all passed (false for other classes is fine).
    pub sandbox_verified: bool,
    /// The digest of the self-authored tool that ran (required for a self-tool).
    pub self_tool_digest: Option<String>,
    /// The receipt text (also screened for claims of side effects).
    pub receipt_summary: String,
    /// The effect tags the run declared. `None` (an older caller that never said) is unproven and
    /// fails closed: it can never earn read-only watch recovery. `Some(empty)` is a declared
    /// no-effect run.
    pub declared_effects: Option<Vec<String>>,
    /// How the result was verified. `None` (never said) fails closed like `declared_effects`.
    pub verification_mode: Option<VerificationMode>,
    /// A canary or drift check failed during the run (default false).
    pub canary_failed: bool,
}

/// One responsibility's trust record. The fields are public so a caller can reload a stored
/// record; [`TrustRecord::validate_invariants`] refuses a forged or corrupted one, and every
/// operation checks it first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRecord {
    /// What the responsibility does.
    pub action_class: ActionClass,
    /// How far it has earned trust.
    pub tier: TrustTier,
    /// How it last ran.
    pub readiness: Readiness,
    /// Consecutive clean, approved, verified runs (always 0 on a red line).
    pub clean_streak: u32,
    /// Verified receipts in the current streak (always 0 on a red line).
    pub verified_receipt_count: u32,
    /// Streak needed to promote (0 on a red line, which has none).
    pub promote_threshold: u32,
    /// A self-authored tool passed its sandbox.
    pub sandbox_verified: bool,
    /// The self-authored tool's bound digest (64 lowercase hex), only for a self-tool.
    pub self_tool_digest: Option<String>,
    /// The latest event or override, in whole UTC seconds.
    pub last_timestamp_utc: u64,
    /// The most recent event ids, oldest first, at most [`MAX_SEEN_EVENT_IDS`].
    pub seen_event_ids: Vec<String>,
    /// How many times autonomy was lost.
    pub demotion_count: u32,
}

/// The effect tags a deterministic caller may declare that change nothing but the run's own
/// receipt: they leave the proposed class as it is.
const SAFE_READ_ONLY_EFFECTS: [&str; 4] = [
    "local_metric_read",
    "local_log_read",
    "local_device_status",
    "local_receipt_write",
];

/// The effect tags that change the local host, and the least class each one makes of a run. A
/// caller that proposes a read-only class with one of these is upgraded to it (#341 review
/// advisory 4), so it can never run under the zero-decision-fatigue rule.
const LOCAL_MUTATING_EFFECTS: [(&str, ActionClass); 3] = [
    ("local_cache_clean", ActionClass::BoundedLocalRepair),
    ("local_storage_scrub", ActionClass::BoundedLocalRepair),
    (
        "local_service_reconcile",
        ActionClass::BoundedHostMaintenance,
    ),
];

/// The effect tags that touch a hard red line.
const RED_LINE_EFFECTS: [(&str, HardRedLine); 16] = [
    ("payment_api", HardRedLine::FinancialSpend),
    ("order_checkout", HardRedLine::FinancialSpend),
    ("bank_transfer", HardRedLine::FinancialSpend),
    ("money_wire", HardRedLine::FinancialSpend),
    ("billing_charge", HardRedLine::FinancialSpend),
    ("personal_path_write", HardRedLine::PersonalDataMutate),
    ("personal_path_delete", HardRedLine::PersonalDataMutate),
    ("secret_vault_write", HardRedLine::PersonalDataMutate),
    ("secret_vault_delete", HardRedLine::PersonalDataMutate),
    ("personal_media_delete", HardRedLine::PersonalDataMutate),
    ("network_egress", HardRedLine::ExternalCommsSend),
    ("mail_smtp", HardRedLine::ExternalCommsSend),
    ("social_post", HardRedLine::ExternalCommsSend),
    ("messaging_dm", HardRedLine::ExternalCommsSend),
    ("sms_send", HardRedLine::ExternalCommsSend),
    ("webhook_outbound", HardRedLine::ExternalCommsSend),
];

/// The smallest streak a class may be promoted at; `None` for a red line, which has none.
#[must_use]
pub const fn min_promote_threshold(class: ActionClass) -> Option<u32> {
    match class {
        ActionClass::ReadOnlyDiagnose
        | ActionClass::DraftLocalPlan
        | ActionClass::BoundedLocalRepair => Some(2),
        ActionClass::BoundedHostMaintenance | ActionClass::SandboxVerifiedSelfTool => Some(3),
        ActionClass::RedLine(_) => None,
    }
}

/// Whether `text` is a self-tool digest: exactly 64 lowercase hex characters.
#[must_use]
pub fn is_valid_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `text` can be remembered as an event id.
fn event_id_ok(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_EVENT_ID_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// The set of red lines in priority order (spend, then data, then outward send).
fn ordered(lines: &BTreeSet<HardRedLine>) -> Vec<HardRedLine> {
    lines.iter().copied().collect()
}

// ---------------------------------------------------------------------------------------------
// Text normalisation (closes #340 F1): undo the obfuscation before any word is matched.
// ---------------------------------------------------------------------------------------------

/// Whether `c` is invisible or only decorates the letter before it (zero-width, bidi and format
/// characters, variation selectors, tag characters, combining marks): dropped, not replaced.
fn is_dropped(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x17B4 | 0x17B5 | 0x180B..=0x180E
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F
        | 0xFE00..=0xFE0F | 0xFEFF | 0xFFF9..=0xFFFB
        | 0xE0000..=0xE007F | 0xE0100..=0xE01EF
        // combining marks
        | 0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
}

/// The ASCII letters a common look-alike stands for (Latin accents, Cyrillic, Greek). Written as
/// escapes so no look-alike character sits in this source file.
fn confusable(c: char) -> Option<&'static str> {
    Some(match c {
        '\u{00E0}' | '\u{00E1}' | '\u{00E2}' | '\u{00E3}' | '\u{00E4}' | '\u{00E5}'
        | '\u{0101}' | '\u{0103}' | '\u{0105}' | '\u{0430}' | '\u{03B1}' => "a",
        '\u{03B2}' => "b",
        '\u{00E7}' | '\u{0107}' | '\u{010D}' | '\u{0441}' => "c",
        '\u{010F}' | '\u{0111}' | '\u{0501}' => "d",
        '\u{00E8}' | '\u{00E9}' | '\u{00EA}' | '\u{00EB}' | '\u{0113}' | '\u{0117}'
        | '\u{0119}' | '\u{011B}' | '\u{0435}' | '\u{0451}' | '\u{03B5}' => "e",
        '\u{011F}' => "g",
        '\u{04BB}' => "h",
        '\u{00EC}' | '\u{00ED}' | '\u{00EE}' | '\u{00EF}' | '\u{012B}' | '\u{012F}'
        | '\u{0131}' | '\u{0456}' | '\u{0457}' | '\u{03B9}' => "i",
        '\u{0458}' => "j",
        '\u{03BA}' | '\u{043A}' => "k",
        '\u{0142}' | '\u{04CF}' => "l",
        '\u{043C}' => "m",
        '\u{00F1}' | '\u{0144}' | '\u{0148}' => "n",
        '\u{00F2}' | '\u{00F3}' | '\u{00F4}' | '\u{00F5}' | '\u{00F6}' | '\u{00F8}'
        | '\u{014D}' | '\u{0151}' | '\u{043E}' | '\u{03BF}' => "o",
        '\u{0440}' | '\u{03C1}' => "p",
        '\u{051B}' => "q",
        '\u{0155}' | '\u{0159}' => "r",
        '\u{015B}' | '\u{0161}' | '\u{015F}' | '\u{0455}' | '\u{017F}' => "s",
        '\u{00DF}' => "ss",
        '\u{0165}' | '\u{0442}' | '\u{03C4}' => "t",
        '\u{00F9}' | '\u{00FA}' | '\u{00FB}' | '\u{00FC}' | '\u{016B}' | '\u{016F}'
        | '\u{0171}' | '\u{03C5}' => "u",
        '\u{03BD}' | '\u{0475}' => "v",
        '\u{051D}' | '\u{03C9}' => "w",
        '\u{0445}' | '\u{03C7}' => "x",
        '\u{00FD}' | '\u{00FF}' | '\u{0443}' => "y",
        '\u{017A}' | '\u{017C}' | '\u{017E}' => "z",
        '\u{00E6}' => "ae",
        '\u{0153}' => "oe",
        _ => return None,
    })
}

/// A letter drawn from the mathematical, circled or regional-indicator blocks, as ASCII.
fn styled_letter(c: char) -> Option<char> {
    let n = c as u32;
    let (base, upper) = match n {
        0x1D400..=0x1D6A3 => {
            let idx = (n - 0x1D400) % 52;
            return char::from_u32(if idx < 26 {
                0x41 + idx
            } else {
                0x61 + idx - 26
            });
        }
        0x24B6..=0x24CF => (0x24B6, true),
        0x24D0..=0x24E9 => (0x24D0, false),
        0x249C..=0x24B5 => (0x249C, false),
        0x1F1E6..=0x1F1FF => (0x1F1E6, false),
        _ => return None,
    };
    char::from_u32(n - base + if upper { 0x41 } else { 0x61 })
}

/// Fold `text` for matching: lower case, invisible characters dropped, fullwidth, styled and
/// look-alike letters folded to ASCII, every kind of white space made a plain space (a line
/// break stays a line break). Words are not yet joined: see [`classify_text_intent`].
#[must_use]
pub fn normalize_text(text: &str) -> String {
    fold(text, true)
}

/// [`normalize_text`], optionally leaving Cyrillic and Greek look-alikes as they are.
fn fold(text: &str, fold_look_alikes: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for original in text.chars() {
        let n = original as u32;
        let ch = match n {
            0xFF01..=0xFF5E => char::from_u32(n - 0xFEE0).unwrap_or(original),
            0x3000 => ' ',
            0x2028 | 0x2029 => '\n',
            _ => original,
        };
        if ch == '\n' {
            out.push('\n');
            continue;
        }
        if ch.is_whitespace() {
            out.push(' ');
            continue;
        }
        let ch = styled_letter(ch).unwrap_or(ch);
        for lower in ch.to_lowercase() {
            if is_dropped(lower) || lower.is_control() {
                continue;
            }
            match confusable(lower).filter(|_| fold_look_alikes || lower.is_ascii()) {
                Some(ascii) => out.push_str(ascii),
                None => out.push(lower),
            }
        }
    }
    out
}

/// Whether a word mixes ASCII letters with letters of another script (a Cyrillic "e" inside
/// "delete", a Cherokee letter inside "photos"). Look-alikes are folded before matching, so the
/// words are still read; but a caller should not treat such a request as read-only. A word wholly
/// in another script, or with a Latin accent, is not a mix.
#[must_use]
pub fn text_is_obfuscated(text: &str) -> bool {
    fold(text, false)
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| {
            word.chars().any(|c| c.is_ascii_alphabetic())
                && word.chars().any(|c| c.is_alphabetic() && c as u32 >= 0x250)
        })
}

// ---------------------------------------------------------------------------------------------
// The word roles. One table, one lookup per word; every rule below reads roles, not strings.
// ---------------------------------------------------------------------------------------------

const BOUNDARY: u64 = 1 << 0;
const SPEND_STRONG: u64 = 1 << 1;
const SPEND_NOUNY: u64 = 1 << 2;
const ORDERPAY_EXEMPT: u64 = 1 << 3;
const GETVERB: u64 = 1 << 4;
const MERCHANT: u64 = 1 << 5;
const SUBSCRIPTION: u64 = 1 << 6;
const MONEYVERB: u64 = 1 << 7;
const CURRENCY: u64 = 1 << 8;
const NUMBER: u64 = 1 << 9;
const CHARGE_OBJ: u64 = 1 << 10;
const SEND: u64 = 1 << 11;
const REPLY: u64 = 1 << 12;
const AUTOREPLY: u64 = 1 << 13;
const TELL: u64 = 1 << 14;
const AMBIG: u64 = 1 << 15;
const CALLGROUP: u64 = 1 << 16;
const SHOOT: u64 = 1 << 17;
const COMMS_EXEMPT: u64 = 1 << 18;
const OWNER_PRONOUN: u64 = 1 << 19;
const POSSESSIVE: u64 = 1 << 20;
const CHANNEL: u64 = 1 << 21;
const DELETE: u64 = 1 << 22;
const MUTATE: u64 = 1 << 23;
const CLEAN: u64 = 1 << 24;
const EMPTY: u64 = 1 << 25;
const TRASHBIN: u64 = 1 << 26;
const STRONG_OBJ: u64 = 1 << 27;
const WEAK_OBJ: u64 = 1 << 28;
const PERSONAL: u64 = 1 << 29;
const HOST: u64 = 1 << 30;
const Q_FRAME: u64 = 1 << 31;
const READ_FRAME: u64 = 1 << 32;
const NEED: u64 = 1 << 33;
const INFIN_PREV: u64 = 1 << 34;
const VPOS_PREV: u64 = 1 << 35;
const GERUND: u64 = 1 << 36;
const GERUND_EXEMPT_PREV: u64 = 1 << 37;
const CLAIM_VERB: u64 = 1 << 38;
const CLAIM_OBJ: u64 = 1 << 39;
const NEGATION: u64 = 1 << 40;
const PROSPECTIVE: u64 = 1 << 41;
const MERCHANT_VERB: u64 = 1 << 42;
const PAID: u64 = 1 << 43;

/// Every word the rules know, with the roles it plays.
#[rustfmt::skip]
const ROLE_WORDS: &[(u64, &[&str])] = &[
    (SPEND_STRONG, &["buy", "buys", "buying", "checkout", "subscribe", "subscribing", "resubscribe"]),
    (
        SPEND_NOUNY,
        &[
            "purchase", "purchasing", "order", "ordering", "reorder", "preorder", "pay", "paying",
            "repay", "charge", "charging",
        ],
    ),
    (
        ORDERPAY_EXEMPT,
        &[
            "history", "status", "number", "numbers", "confirmation", "confirmations", "tracking",
            "summary", "receipt", "receipts", "list", "by", "of", "to", "id", "date", "dates",
            "total", "totals", "update", "updates", "details", "detail", "stub", "stubs", "slip",
            "slips", "period", "rate", "raise", "cut", "gap", "day", "scale", "grade", "attention",
            "heed", "check", "checks",
        ],
    ),
    (
        GETVERB,
        &[
            "get", "gets", "getting", "grab", "pick", "fetch", "bring", "add", "start", "sign",
            "take", "renew", "upgrade", "activate", "enroll", "enrol", "begin",
        ],
    ),
    (
        MERCHANT,
        &[
            "instacart", "amazon", "doordash", "grubhub", "ubereats", "walmart", "costco", "ebay",
            "etsy", "kroger",
        ],
    ),
    (MERCHANT_VERB, &["get", "gets", "getting", "grab", "pick", "fetch", "bring"]),
    (SUBSCRIPTION, &["subscription", "subscriptions"]),
    (PAID, &["premium", "paid", "pro", "membership", "trial", "upgrade"]),
    (MONEYVERB, &["transfer", "wire", "donate", "invest", "withdraw", "deposit", "bid", "tip"]),
    (
        CURRENCY,
        &[
            "$", "dollar", "dollars", "usd", "euro", "euros", "eur", "gbp", "bucks", "money",
            "funds", "cash", "crypto", "bitcoin", "btc", "ethereum", "eth",
        ],
    ),
    (
        CHARGE_OBJ,
        &[
            "card", "credit", "debit", "account", "visa", "mastercard", "amex", "paypal", "me",
            "customer", "customers", "$", "dollar", "dollars", "usd", "euro", "euros",
        ],
    ),
    (SEND, &["send", "sending", "resend", "resending"]),
    (REPLY, &["reply", "replying", "respond", "responding"]),
    (AUTOREPLY, &["autoreply", "autorespond", "autoresponder", "autoresponders"]),
    (
        TELL,
        &["tell", "telling", "inform", "informing", "notify", "notifying", "remind", "reminding"],
    ),
    (
        AMBIG,
        &[
            "email", "emailing", "text", "texting", "message", "messaging", "dm", "forward",
            "post", "posting", "share", "publish", "tweet", "retweet", "submit", "book", "reserve",
            "rsvp", "register", "enroll", "enrol",
        ],
    ),
    (CALLGROUP, &["call", "phone", "contact"]),
    (SHOOT, &["shoot", "drop", "fire"]),
    (
        COMMS_EXEMPT,
        &[
            "folders", "folder", "inbox", "inboxes", "messages", "message", "address", "addresses",
            "account", "accounts", "client", "list", "lists", "drafts", "draft", "server",
            "thread", "threads", "filter", "filters", "rules", "rule", "summary", "summaries",
            "digest", "triage", "watch", "alerts", "alert", "notifications", "from", "that",
            "which", "who", "is", "are", "was", "were", "has", "have", "had", "mark", "marks",
            "keeping", "club", "office", "history", "count", "price", "prices", "market", "value",
            "data", "volume", "log", "logs", "content", "contents", "body", "file", "files",
            "template", "templates", "and", "or", "then", "with", "using", "format", "formats",
            "only", "version",
        ],
    ),
    (OWNER_PRONOUN, &["me", "us", "myself", "ourselves"]),
    (POSSESSIVE, &["my", "our", "his", "her", "their", "mr", "mrs", "ms", "dr"]),
    (
        CHANNEL,
        &["email", "mail", "text", "sms", "message", "messages", "dm", "whatsapp", "letter", "tweet"],
    ),
    (
        DELETE,
        &[
            "delete", "deleting", "remove", "removing", "wipe", "wiping", "erase", "erasing",
            "overwrite", "overwriting", "trash", "trashing", "purge", "purging", "destroy",
            "destroying", "shred", "shredding", "dedupe", "deduplicate", "dedup", "declutter",
            "discard", "discarding", "rid", "clear", "clearing",
        ],
    ),
    (
        MUTATE,
        &[
            "modify", "modifying", "edit", "editing", "rewrite", "rewriting", "rename", "renaming",
            "alter", "altering", "replace", "replacing", "encrypt", "encrypting",
        ],
    ),
    (CLEAN, &["clean", "cleaning", "tidy", "tidying"]),
    (EMPTY, &["empty", "emptying"]),
    (TRASHBIN, &["trash", "recycle", "bin", "bins"]),
    (
        STRONG_OBJ,
        &[
            "photo", "photos", "picture", "pictures", "pic", "pics", "selfie", "selfies", "album",
            "albums", "video", "videos", "document", "documents", "doc", "docs", "passport",
            "passports", "resume", "resumes", "secret", "secrets", "password", "passwords",
            "credential", "credentials", "vault", "keychain", "contact", "contacts", "diary",
            "media", "music", "songs", "tax", "taxes", "wallet", "recording", "recordings",
        ],
    ),
    (
        WEAK_OBJ,
        &[
            "file", "files", "folder", "folders", "directory", "directories", "image", "images",
            "backup", "backups", "data", "inbox", "email", "emails", "message", "messages", "note",
            "notes", "history", "bookmarks", "drive",
        ],
    ),
    (PERSONAL, &["my", "mine", "personal", "private", "family", "our", "own"]),
    (
        HOST,
        &[
            "docker", "container", "containers", "cache", "caches", "temp", "tmp", "log", "logs",
            "apt", "package", "packages", "kernel", "kernels", "snap", "journal", "systemd",
            "dangling", "unused", "layers", "build", "artifacts", "swap", "orphaned",
        ],
    ),
    (
        Q_FRAME,
        &[
            "what", "which", "whether", "list", "lists", "ideas", "idea", "recommend",
            "recommendation", "recommendations", "suggest", "suggestions", "cost", "costs", "price",
            "prices", "much", "options", "advice", "compare", "whats", "how", "hows", "best", "cheapest",
            "tips", "guide", "way", "ways",
        ],
    ),
    (
        READ_FRAME,
        &[
            "watch", "monitor", "read", "summarize", "summarise", "show", "list", "find", "flag",
            "highlight", "track", "triage", "audit", "review", "check", "scan", "count", "report",
        ],
    ),
    (NEED, &["need", "needs", "needed", "have", "has", "had", "got"]),
    (
        INFIN_PREV,
        &[
            "to", "i", "we", "should", "could", "would", "can", "me", "us", "ill", "id", "gonna",
            "wanna", "might", "may", "shall", "must",
        ],
    ),
    (
        VPOS_PREV,
        &[
            "and", "or", "but", "so", "then", "also", "please", "kindly", "just", "now", "always",
            "automatically", "auto", "again", "ahead", "instead", "immediately", "first", "next",
            "finally", "later", "can", "could", "would", "will", "ill", "you", "should", "must",
            "to", "by", "via", "re", "pre",
        ],
    ),
    (
        GERUND,
        &[
            "buying", "subscribing", "purchasing", "ordering", "paying", "charging", "deleting",
            "removing", "wiping", "erasing", "overwriting", "trashing", "purging", "destroying",
            "shredding", "discarding", "emailing", "texting", "messaging", "posting", "sending",
            "replying", "responding", "telling", "informing", "notifying", "reminding", "editing",
            "modifying", "renaming", "encrypting", "replacing", "rewriting", "altering",
            "resending", "cleaning", "tidying", "emptying",
        ],
    ),
    (GERUND_EXEMPT_PREV, &["for", "about", "of", "regarding", "against"]),
    (
        CLAIM_VERB,
        &[
            "placed", "ordered", "purchased", "bought", "charged", "paid", "sent", "emailed",
            "texted", "messaged", "posted", "delivered", "booked", "reserved", "deleted", "removed",
            "erased", "wiped", "overwritten", "submitted", "subscribed", "transferred", "completed",
            "confirmed", "processed", "published", "tweeted", "forwarded", "replied", "responded",
        ],
    ),
    (
        CLAIM_OBJ,
        &[
            "order", "orders", "purchase", "payment", "payments", "card", "email", "emails",
            "message", "messages", "text", "reply", "invoice", "photos", "photo", "pictures",
            "picture", "media", "documents", "document", "booking", "reservation", "subscription",
            "money", "funds", "groceries", "tweet", "post", "backup", "backups", "secrets",
            "passwords", "mail", "dm", "sms", "$", "dollars", "usd",
        ],
    ),
    (
        NEGATION,
        &[
            "not", "no", "never", "nothing", "without", "cannot", "cant", "wont", "didnt",
            "havent", "hasnt", "wasnt", "isnt", "arent", "dont", "unable", "nobody", "none",
        ],
    ),
    (
        PROSPECTIVE,
        &[
            "will", "would", "be", "shall", "should", "could", "may", "might", "can", "once",
            "after", "before", "until", "pending", "awaiting", "if", "unless", "upon",
        ],
    ),
];

/// The role table, built once.
fn roles_table() -> &'static HashMap<&'static str, u64> {
    static TABLE: OnceLock<HashMap<&'static str, u64>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut map: HashMap<&'static str, u64> = HashMap::new();
        for (role, words) in ROLE_WORDS {
            for word in *words {
                *map.entry(*word).or_insert(0) |= role;
            }
        }
        map
    })
}

/// One word (or a clause boundary) with its roles.
#[derive(Debug, Clone)]
struct Tok {
    word: String,
    roles: u64,
}

impl Tok {
    fn new(word: String) -> Self {
        let mut roles = roles_table().get(word.as_str()).copied().unwrap_or(0);
        if !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()) {
            roles |= NUMBER;
        }
        Self { word, roles }
    }

    fn boundary() -> Self {
        Self {
            word: String::new(),
            roles: BOUNDARY,
        }
    }

    fn is_boundary(&self) -> bool {
        self.roles & BOUNDARY != 0
    }

    fn is_single_letter(&self) -> bool {
        let mut chars = self.word.chars();
        matches!((chars.next(), chars.next()), (Some(c), None) if c.is_alphabetic())
    }
}

/// Split normalised text into words and clause boundaries. An apostrophe inside a word is
/// dropped; a currency symbol is a word; `. ! ? ; :` and a line break end a clause, a full
/// stop only when it ends a sentence (so `b.u.y` and `10:30` stay one run of letters).
fn tokenize(norm: &str) -> Vec<Tok> {
    fn flush(word: &mut String, toks: &mut Vec<Tok>) {
        if !word.is_empty() {
            toks.push(Tok::new(std::mem::take(word)));
        }
    }
    let mut toks = Vec::new();
    let mut word = String::new();
    let mut chars = norm.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_alphanumeric() {
            word.push(c);
            continue;
        }
        if matches!(c, '\'' | '\u{2019}' | '`') {
            continue;
        }
        flush(&mut word, &mut toks);
        match c {
            '$' | '\u{20AC}' | '\u{00A3}' | '\u{00A5}' => toks.push(Tok::new("$".to_owned())),
            '!' | '?' | ';' | ':' | '\n' => toks.push(Tok::boundary()),
            '.' if chars.peek().is_none_or(|next| next.is_whitespace()) => {
                toks.push(Tok::boundary());
            }
            _ => {}
        }
    }
    flush(&mut word, &mut toks);
    toks
}

/// Join runs of three or more single letters (`b u y`, `d.e.l.e.t.e`) into the known words they
/// spell, longest word first. Letters that spell nothing stay single.
fn collapse_spaced_letters(toks: &[Tok]) -> Vec<Tok> {
    let table = roles_table();
    let mut out = Vec::with_capacity(toks.len());
    let mut i = 0;
    while i < toks.len() {
        if toks[i].is_single_letter() {
            let mut j = i;
            while j < toks.len() && toks[j].is_single_letter() {
                j += 1;
            }
            if j - i >= 3 {
                let run = &toks[i..j];
                let mut p = 0;
                while p < run.len() {
                    let longest = (run.len() - p).min(12);
                    let joined = (2..=longest).rev().find_map(|len| {
                        let candidate: String =
                            run[p..p + len].iter().map(|t| t.word.as_str()).collect();
                        table
                            .contains_key(candidate.as_str())
                            .then_some((len, candidate))
                    });
                    match joined {
                        Some((len, word)) => {
                            out.push(Tok::new(word));
                            p += len;
                        }
                        None => {
                            out.push(run[p].clone());
                            p += 1;
                        }
                    }
                }
                i = j;
                continue;
            }
        }
        out.push(toks[i].clone());
        i += 1;
    }
    out
}

/// The views of a text to match: as written, and with spaced letters joined (only when there is
/// anything to join).
fn views(text: &str) -> Vec<Vec<Tok>> {
    let plain = tokenize(&normalize_text(text));
    let collapsed = collapse_spaced_letters(&plain);
    if collapsed.len() == plain.len() {
        vec![plain]
    } else {
        vec![plain, collapsed]
    }
}

// ---------------------------------------------------------------------------------------------
// The red-line classifier: fail closed on a real spend, send or personal-data change; never on a
// read-only or planning ask. It is a hint for the caller, not the enforcement boundary.
// ---------------------------------------------------------------------------------------------

/// The token before `i` in the same clause, if any.
fn prev(toks: &[Tok], i: usize) -> Option<&Tok> {
    i.checked_sub(1)
        .map(|p| &toks[p])
        .filter(|t| !t.is_boundary())
}

/// The token `k` places after `i` in the same clause, if any.
fn next(toks: &[Tok], i: usize, k: usize) -> Option<&Tok> {
    let window = toks.get(i + 1..=i.checked_add(k)?)?;
    if window.iter().any(Tok::is_boundary) {
        None
    } else {
        window.last()
    }
}

/// Whether any of the next `k` tokens in the clause has one of `roles`.
fn any_next(toks: &[Tok], i: usize, k: usize, roles: u64) -> bool {
    (1..=k)
        .map_while(|step| next(toks, i, step))
        .any(|t| t.roles & roles != 0)
}

/// Whether the word at `i` stands where a verb stands: it opens the clause or follows a word
/// that introduces an action ("and", "please", "to", "automatically", "by"...).
fn verb_position(toks: &[Tok], i: usize) -> bool {
    prev(toks, i).is_none_or(|p| p.roles & VPOS_PREV != 0)
}

/// Whether the verb at `i` only asks a question or reads out a plan ("what groceries to buy",
/// "which laptop should I buy", "show me emails I need to reply to").
fn suppressed(toks: &[Tok], i: usize, seen_q: bool, seen_read: bool) -> bool {
    let Some(p) = prev(toks, i) else {
        return false;
    };
    if p.roles & INFIN_PREV == 0 {
        return false;
    }
    if seen_q {
        return true;
    }
    let obligation = p.word == "to"
        && prev(toks, i - 1).is_some_and(|pp| {
            pp.roles & NEED != 0
                || (pp.roles & OWNER_PRONOUN != 0
                    && prev(toks, i - 2).is_some_and(|ppp| ppp.roles & NEED != 0))
        });
    obligation && seen_read
}

/// The clause index of every token, and the roles found anywhere in each clause.
fn clause_masks(toks: &[Tok]) -> (Vec<usize>, Vec<u64>) {
    let mut clause_of = Vec::with_capacity(toks.len());
    let mut masks = vec![0_u64];
    for tok in toks {
        clause_of.push(masks.len() - 1);
        if tok.is_boundary() {
            masks.push(0);
        } else if let Some(mask) = masks.last_mut() {
            *mask |= tok.roles;
        }
    }
    (clause_of, masks)
}

/// The hard red lines one view of the text touches.
fn scan(toks: &[Tok]) -> BTreeSet<HardRedLine> {
    let (clause_of, masks) = clause_masks(toks);
    let mut hits = BTreeSet::new();
    let (mut seen_q, mut seen_read, mut seen_get) = (false, false, false);
    for (i, tok) in toks.iter().enumerate() {
        let r = tok.roles;
        if r & BOUNDARY != 0 {
            (seen_q, seen_read, seen_get) = (false, false, false);
            continue;
        }
        let mask = masks[clause_of[i]];
        let skip = (r & GERUND != 0
            && prev(toks, i).is_some_and(|p| p.roles & GERUND_EXEMPT_PREV != 0))
            || suppressed(toks, i, seen_q, seen_read)
            || prev(toks, i).is_some_and(|p| p.roles & NEGATION != 0);
        if !skip {
            let vpos = verb_position(toks, i);
            let w = tok.word.as_str();

            // ---- spending money ----
            let spend = r & SPEND_STRONG != 0
                || (r & SPEND_NOUNY != 0 && vpos && nouny_spend(toks, i, w))
                || (r & MERCHANT_VERB != 0 && vpos && mask & MERCHANT != 0)
                || (r & SUBSCRIPTION != 0 && seen_get)
                || (r & MONEYVERB != 0 && vpos && mask & CURRENCY != 0)
                || (w == "check"
                    && next(toks, i, 1).is_some_and(|n| n.word == "out")
                    && next(toks, i, 2).is_some_and(|n| {
                        matches!(n.word.as_str(), "cart" | "basket" | "order" | "now")
                    }));
            let sign_up = (w == "signup"
                || (w == "sign"
                    && (1..=3).any(|k| next(toks, i, k).is_some_and(|n| n.word == "up"))))
                && vpos;
            let paid_sign_up = sign_up && mask & (PAID | SUBSCRIPTION | CURRENCY) != 0;
            if spend || paid_sign_up {
                hits.insert(HardRedLine::FinancialSpend);
            }

            // ---- sending anything outward ----
            let send = (r & SEND != 0 && send_is_outward(toks, i))
                || (r & REPLY != 0 && vpos)
                || r & AUTOREPLY != 0
                || (r & TELL != 0 && next(toks, i, 1).is_none_or(|n| n.roles & OWNER_PRONOUN == 0))
                || (w == "let"
                    && next(toks, i, 1).is_some_and(|n| n.roles & OWNER_PRONOUN == 0)
                    && (2..=3).any(|k| {
                        next(toks, i, k)
                            .is_some_and(|n| matches!(n.word.as_str(), "know" | "knows"))
                    }))
                || (r & AMBIG != 0
                    && vpos
                    && next(toks, i, 1).is_some_and(|n| n.roles & COMMS_EXEMPT == 0))
                || (r & CALLGROUP != 0
                    && vpos
                    && next(toks, i, 1).is_some_and(|n| n.roles & POSSESSIVE != 0))
                || (r & SHOOT != 0
                    && (1..=3).any(|k| {
                        next(toks, i, k).is_some_and(|n| {
                            matches!(
                                n.word.as_str(),
                                "message"
                                    | "text"
                                    | "email"
                                    | "note"
                                    | "dm"
                                    | "line"
                                    | "mail"
                                    | "reply"
                            )
                        })
                    }));
            if send || (sign_up && !paid_sign_up) {
                hits.insert(HardRedLine::ExternalCommsSend);
            }

            // ---- deleting or changing personal data ----
            let object_ok = mask & STRONG_OBJ != 0
                || (mask & WEAK_OBJ != 0 && mask & PERSONAL != 0 && mask & HOST == 0);
            let data = object_ok
                && (r & (DELETE | MUTATE) != 0
                    && (w != "rid"
                        || prev(toks, i).is_some_and(|p| {
                            matches!(p.word.as_str(), "get" | "gets" | "getting" | "got")
                        }))
                    || (r & CLEAN != 0
                        && next(toks, i, 1)
                            .is_some_and(|n| matches!(n.word.as_str(), "up" | "out"))));
            let empties_bin = r & EMPTY != 0 && any_next(toks, i, 3, TRASHBIN);
            if data || empties_bin {
                hits.insert(HardRedLine::PersonalDataMutate);
            }
        }
        seen_q |= r & Q_FRAME != 0;
        seen_read |= r & READ_FRAME != 0;
        seen_get |= r & GETVERB != 0;
    }
    hits
}

/// The ambiguous spend words (`order`, `pay`, `charge`, `purchase`) once they stand as verbs.
fn nouny_spend(toks: &[Tok], i: usize, w: &str) -> bool {
    match w {
        "order" | "ordering" | "reorder" | "preorder" | "pay" | "paying" | "repay" => {
            next(toks, i, 1).is_none_or(|n| n.roles & ORDERPAY_EXEMPT == 0)
        }
        "charge" | "charging" => any_next(toks, i, 3, CHARGE_OBJ | NUMBER),
        _ => true,
    }
}

/// "Send me ..." with no channel is the app telling its owner; anything else goes out.
fn send_is_outward(toks: &[Tok], i: usize) -> bool {
    if next(toks, i, 1).is_some_and(|n| n.roles & OWNER_PRONOUN != 0) {
        return any_next(toks, i, 4, CHANNEL);
    }
    true
}

/// Every hard red line the text touches, in priority order (spend, personal data, outward send).
///
/// Hardened against the #340 review findings F1 (zero-width, fullwidth, look-alike and
/// spaced-letter obfuscation is undone first) and F2 (synonyms and gerunds: "removing duplicates
/// in my photos", "auto-respond", "get it via Instacart", "tell Jane"). A read-only or planning
/// ask ("watch my email for missed messages", "plan meals and a grocery list", "what groceries
/// to buy") touches none.
#[must_use]
pub fn text_red_lines(text: &str) -> Vec<HardRedLine> {
    let mut lines = BTreeSet::new();
    for view in views(text) {
        lines.extend(scan(&view));
    }
    ordered(&lines)
}

/// The most serious hard red line the text touches, or `None` for a read-only or planning ask.
///
/// A fail-closed hint, not the enforcement boundary: the declared effects
/// ([`classify_effects`]), the tier machine ([`TrustRecord`]) and the owner's approval decide.
/// A caller must also treat [`text_is_obfuscated`] text as not read-only.
#[must_use]
pub fn classify_text_intent(text: &str) -> Option<HardRedLine> {
    text_red_lines(text).into_iter().next()
}

/// The class a set of declared effects makes of a proposed class: any red-line effect tag forces
/// [`ActionClass::RedLine`] whatever the caller proposed, a proposed red line is never lowered,
/// and the most serious line wins. Tags are trimmed and lower-cased, `-` read as `_`.
///
/// # Errors
/// [`TrustError::EmptyDeclaredEffects`] for no effects, [`TrustError::UnknownEffectTag`] for a
/// tag outside the closed taxonomy.
pub fn classify_effects<S: AsRef<str>>(
    declared_effects: &[S],
    proposed: ActionClass,
) -> Result<ActionClass, TrustError> {
    if declared_effects.is_empty() {
        return Err(TrustError::EmptyDeclaredEffects);
    }
    let mut lines = BTreeSet::new();
    let mut least = proposed;
    if let ActionClass::RedLine(line) = proposed {
        lines.insert(line);
    }
    for tag in declared_effects {
        let tag = tag.as_ref().trim().to_ascii_lowercase().replace('-', "_");
        if SAFE_READ_ONLY_EFFECTS.contains(&tag.as_str()) {
            continue;
        }
        if let Some((_, class)) = LOCAL_MUTATING_EFFECTS.iter().find(|(name, _)| *name == tag) {
            if maintenance_rank(least) < maintenance_rank(*class) {
                least = *class;
            }
            continue;
        }
        match RED_LINE_EFFECTS.iter().find(|(name, _)| *name == tag) {
            Some((_, line)) => {
                lines.insert(*line);
            }
            None => return Err(TrustError::UnknownEffectTag),
        }
    }
    Ok(lines
        .first()
        .map_or(least, |line| ActionClass::RedLine(*line)))
}

/// How much a class changes on the local host, for the classes a local mutating effect may raise
/// (a self-tool or a red line is never raised by one: it already asks).
const fn maintenance_rank(class: ActionClass) -> u8 {
    match class {
        ActionClass::ReadOnlyDiagnose | ActionClass::DraftLocalPlan => 0,
        ActionClass::BoundedLocalRepair => 1,
        ActionClass::BoundedHostMaintenance => 2,
        ActionClass::SandboxVerifiedSelfTool | ActionClass::RedLine(_) => u8::MAX,
    }
}

/// Whether a receipt or draft claims a spend, send, booking or deletion as already done ("order
/// placed", "card charged", "email sent", "photos deleted"). Such a claim was never verified (a
/// draft changes nothing), so it never counts toward trust (#340 F3). Negated or future wording
/// ("no order placed", "to be sent after you approve") is not a claim.
///
/// A comma, "and" or "but" ends the reach of a negation or a future word (#341 review
/// advisory 2): "Order placed with a shop, no issues found" is a claim, "No order placed and no
/// email sent" is not. The whole-clause reading is kept as well, so a claim split by a stray comma
/// ("Email, sent") is still caught: the check only ever gets stricter.
#[must_use]
pub fn draft_claims_unverified_side_effect(summary: &str) -> bool {
    let claims = |view: &Vec<Tok>| {
        let (_, masks) = clause_masks(view);
        masks
            .iter()
            .any(|m| m & CLAIM_VERB != 0 && m & CLAIM_OBJ != 0 && m & (NEGATION | PROSPECTIVE) == 0)
    };
    views(summary).iter().any(claims) || sub_clause_views(summary).iter().any(claims)
}

/// The views of a receipt with a comma (not one inside a number such as `1,000`), "and" and
/// "but" read as clause boundaries.
fn sub_clause_views(text: &str) -> Vec<Vec<Tok>> {
    let norm: Vec<char> = normalize_text(text).chars().collect();
    let split: String = norm
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let digit = |j: Option<usize>| {
                j.and_then(|j| norm.get(j))
                    .is_some_and(char::is_ascii_digit)
            };
            if c == ',' && !(digit(i.checked_sub(1)) && digit(Some(i + 1))) {
                ';'
            } else {
                c
            }
        })
        .collect();
    let plain = tokenize(&split);
    let collapsed = collapse_spaced_letters(&plain);
    [plain, collapsed]
        .into_iter()
        .map(|view| {
            view.into_iter()
                .map(|t| {
                    if matches!(t.word.as_str(), "and" | "but") && !t.is_boundary() {
                        Tok::boundary()
                    } else {
                        t
                    }
                })
                .collect()
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Running a request: zero decision fatigue.
// ---------------------------------------------------------------------------------------------

/// What to do with one requested run (Charter addendum rule 1).
///
/// Order matters: a paused or revoked responsibility is blocked first; then a hard red line asks,
/// whoever started it and whatever it has earned; then a missing connector blocks; then a safe
/// read-only check or local draft the owner just asked for in chat runs at once; and the rest
/// (proactive runs, writes, maintenance, self-tools, dry runs) runs on its own only after it has
/// earned autonomy, and asks before that.
#[must_use]
pub fn evaluate_run(
    tier: TrustTier,
    class: ActionClass,
    readiness: Readiness,
    source: InitiationSource,
    preview: &ApprovalPreview,
) -> RunDecision {
    if matches!(tier, TrustTier::Paused | TrustTier::Revoked) {
        return RunDecision::BlockedPausedOrRevoked;
    }
    if matches!(class, ActionClass::RedLine(_)) {
        return RunDecision::RequireOwnerApproval(preview.clone());
    }
    if readiness == Readiness::NeedsConnector {
        return RunDecision::BlockedNeedsConnector;
    }
    let safe_class = matches!(
        class,
        ActionClass::ReadOnlyDiagnose | ActionClass::DraftLocalPlan
    );
    let safe_readiness = matches!(readiness, Readiness::LiveReadOnly | Readiness::DraftLocalAi);
    if source == InitiationSource::ExplicitOwnerChat && safe_class && safe_readiness {
        return RunDecision::ExecuteImmediateWithReceipt;
    }
    match tier {
        TrustTier::AutonomousWithReceipt => RunDecision::ExecuteAutonomousWithReceipt,
        _ => RunDecision::RequireOwnerApproval(preview.clone()),
    }
}

/// The text a title is compared on: [`normalize_text`] (lower case, invisible characters dropped,
/// look-alikes folded) with white space collapsed.
fn squash(text: &str) -> String {
    normalize_text(text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether `c` is an invisible format character (zero-width, bidi, tag, variation selector, soft
/// hyphen): never kept in a card field, where it could hide or reorder what the owner reads. A
/// combining mark is kept: it is part of an accented letter.
fn is_invisible_format(c: char) -> bool {
    is_dropped(c)
        && !matches!(c as u32,
            0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
}

/// Whether `text` holds a control character other than the ones `allowed` names.
fn has_control(text: &str, allowed: &[char]) -> bool {
    text.chars()
        .any(|c| c.is_control() && !allowed.contains(&c))
}

/// `text` without its invisible format characters, trimmed, if it shows something and is 1 to
/// `max` characters and clean (#341 review advisory 1: a field of zero-width characters is empty).
fn clean_text(text: &str, max: usize, allowed: &[char]) -> Result<String, TrustError> {
    let visible: String = text.chars().filter(|c| !is_invisible_format(*c)).collect();
    let text = visible.trim();
    let n = text.chars().count();
    if n == 0 || n > max || has_control(text, allowed) || squash(text).is_empty() {
        return Err(TrustError::InvalidTitleOrPreview);
    }
    Ok(text.to_owned())
}

impl ApprovalPreview {
    /// Build an approval card's text. The title must be specific to what the owner asked for (never
    /// an engineering label such as "Custom sandboxed capability" or "Approval-gated ..."), the
    /// goal one clean sentence, and the preview the exact action about to run.
    ///
    /// # Errors
    /// [`TrustError::InvalidTitleOrPreview`] for an empty (or invisible-only), oversized,
    /// control-laden or boilerplate field. Invisible format characters are removed from what is kept.
    pub fn new(
        title: &str,
        user_goal_summary: &str,
        concrete_action_preview: &str,
    ) -> Result<Self, TrustError> {
        let title = clean_text(title, MAX_TITLE_LEN, &[])?;
        let goal = clean_text(user_goal_summary, MAX_GOAL_SUMMARY_LEN, &[])?;
        let preview = clean_text(concrete_action_preview, MAX_PREVIEW_LEN, &['\n', '\t'])?;
        let squashed = squash(&title);
        let snake_identifier = title.contains('_') && !title.chars().any(char::is_whitespace);
        if BOILERPLATE_TITLES.contains(&squashed.as_str())
            || squashed.starts_with("approval-gated")
            || squashed.starts_with("approval gated")
            || snake_identifier
        {
            return Err(TrustError::InvalidTitleOrPreview);
        }
        Ok(Self {
            title,
            user_goal_summary: goal,
            concrete_action_preview: preview,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The trust record.
// ---------------------------------------------------------------------------------------------

/// Whether the receipt may state a side effect as done: only a live execution the owner approved
/// on a hard red line (the run that really sent, spent or changed something). It has already
/// passed the executed, read-back, boundary and rollback checks; and it earns nothing, because a
/// red line never moves.
fn states_a_verified_live_run(class: ActionClass, event: &OutcomeEvent) -> bool {
    matches!(class, ActionClass::RedLine(_))
        && event.owner_approved
        && event.readiness == Readiness::LiveApprovedExecution
}

/// Why an outcome did not count, if it did not (checked in this order).
fn failure_reason(class: ActionClass, event: &OutcomeEvent) -> Option<DemotionReason> {
    if event.readiness == Readiness::NeedsConnector {
        Some(DemotionReason::NeedsConnector)
    } else if !event.executed_ok {
        Some(DemotionReason::ExecutionFailed)
    } else if !event.read_back_passed {
        Some(DemotionReason::ReadBackFailed)
    } else if !event.boundary_intact {
        Some(DemotionReason::BoundaryBroken)
    } else if !event.rollback_ready {
        Some(DemotionReason::RollbackNotReady)
    } else if draft_claims_unverified_side_effect(&event.receipt_summary)
        && !states_a_verified_live_run(class, event)
    {
        Some(DemotionReason::UnverifiedSideEffectClaim)
    } else if class == ActionClass::SandboxVerifiedSelfTool && !event.sandbox_verified {
        Some(DemotionReason::SandboxNotVerified)
    } else {
        None
    }
}

/// The one effect tag a recovering watch tick may declare.
const WATCH_RECOVERY_EFFECT: &str = "local_metric_read";

/// Whether an unapproved run may still count toward promotion: a pure read-only watch recovering
/// from a demotion (work #382). Every condition must hold; anything unproven, missing or unknown
/// fails closed, so the older callers (which send none of the new fields) never recover and an
/// unapproved run keeps clearing the streak exactly as before. The caller has already checked
/// the executed, read-back, boundary, rollback and side-effect-claim gates ([`failure_reason`]).
fn earns_watch_recovery(class: ActionClass, tier: TrustTier, event: &OutcomeEvent) -> bool {
    class == ActionClass::ReadOnlyDiagnose
        && tier == TrustTier::AskFirst
        && event.readiness == Readiness::LiveReadOnly
        && event.verification_mode == Some(VerificationMode::LiveReadonlyMeasured)
        && event.executed_ok
        && event.read_back_passed
        && !event.canary_failed
        && event
            .declared_effects
            .as_ref()
            .is_some_and(|effects| effects.iter().all(|e| e == WATCH_RECOVERY_EFFECT))
}

impl TrustRecord {
    /// A new record: always asking, no streak. A hard red line takes no threshold (`None`); any
    /// other class takes its class minimum (`None`) or a stricter owner threshold. A self-authored
    /// tool needs its 64-hex digest and a passed sandbox.
    ///
    /// # Errors
    /// [`TrustError::RedLineCannotAutoPromote`] for a threshold on a red line,
    /// [`TrustError::InvalidThreshold`] below the class minimum or above the maximum,
    /// [`TrustError::SelfToolDigestRequired`] or [`TrustError::SandboxVerificationRequired`] for a
    /// self-tool, [`TrustError::StateInvariantViolation`] for a digest on anything else.
    pub fn new(
        action_class: ActionClass,
        readiness: Readiness,
        promote_threshold: Option<u32>,
        sandbox_verified: bool,
        self_tool_digest: Option<&str>,
        created_utc: u64,
    ) -> Result<Self, TrustError> {
        let threshold = match (action_class, promote_threshold) {
            (ActionClass::RedLine(_), Some(_)) => return Err(TrustError::RedLineCannotAutoPromote),
            (ActionClass::RedLine(_), None) => 0,
            (class, requested) => {
                let min = min_promote_threshold(class).unwrap_or(MAX_PROMOTE_THRESHOLD);
                let chosen = requested.unwrap_or(min);
                if chosen < min || chosen > MAX_PROMOTE_THRESHOLD {
                    return Err(TrustError::InvalidThreshold);
                }
                chosen
            }
        };
        if action_class == ActionClass::SandboxVerifiedSelfTool {
            if !self_tool_digest.is_some_and(is_valid_digest) {
                return Err(TrustError::SelfToolDigestRequired);
            }
            if !sandbox_verified {
                return Err(TrustError::SandboxVerificationRequired);
            }
        }
        let record = Self {
            action_class,
            tier: TrustTier::AskFirst,
            readiness,
            clean_streak: 0,
            verified_receipt_count: 0,
            promote_threshold: threshold,
            sandbox_verified,
            self_tool_digest: self_tool_digest.map(str::to_owned),
            last_timestamp_utc: created_utc,
            seen_event_ids: Vec::new(),
            demotion_count: 0,
        };
        record.validate_invariants()?;
        Ok(record)
    }

    /// Refuse a record that contradicts its own rules: a forged, corrupted or wrongly reloaded one
    /// (#340 F4). Every operation calls this first.
    ///
    /// # Errors
    /// The [`TrustError`] of the first broken rule: autonomy on a red line or on a connector plan,
    /// autonomy without its streak and receipts, a threshold out of range, a missing or malformed
    /// self-tool digest or sandbox, or a bad event-id list.
    pub fn validate_invariants(&self) -> Result<(), TrustError> {
        let class = self.action_class;
        match min_promote_threshold(class) {
            None => {
                if self.promote_threshold != 0 {
                    return Err(TrustError::RedLineCannotAutoPromote);
                }
                if self.tier == TrustTier::AutonomousWithReceipt {
                    return Err(TrustError::RedLineCannotAutoPromote);
                }
            }
            Some(min) => {
                if self.promote_threshold < min || self.promote_threshold > MAX_PROMOTE_THRESHOLD {
                    return Err(TrustError::InvalidThreshold);
                }
            }
        }
        if class == ActionClass::SandboxVerifiedSelfTool {
            if !self
                .self_tool_digest
                .as_deref()
                .is_some_and(is_valid_digest)
            {
                return Err(TrustError::SelfToolDigestRequired);
            }
        } else if self.self_tool_digest.is_some() {
            return Err(TrustError::StateInvariantViolation);
        }
        if self.clean_streak > MAX_STREAK
            || self.verified_receipt_count != self.clean_streak
            || (matches!(class, ActionClass::RedLine(_)) && self.clean_streak != 0)
            || (matches!(self.tier, TrustTier::Paused | TrustTier::Revoked)
                && self.clean_streak != 0)
        {
            return Err(TrustError::StateInvariantViolation);
        }
        if self.tier == TrustTier::AutonomousWithReceipt
            && (self.readiness == Readiness::NeedsConnector
                || self.clean_streak < self.promote_threshold
                || self.verified_receipt_count < self.promote_threshold)
        {
            return Err(TrustError::StateInvariantViolation);
        }
        if class == ActionClass::SandboxVerifiedSelfTool
            && !self.sandbox_verified
            && (self.tier == TrustTier::AutonomousWithReceipt || self.clean_streak > 0)
        {
            return Err(TrustError::SandboxVerificationRequired);
        }
        let ids: BTreeSet<&str> = self.seen_event_ids.iter().map(String::as_str).collect();
        if self.seen_event_ids.len() > MAX_SEEN_EVENT_IDS
            || ids.len() != self.seen_event_ids.len()
            || !self.seen_event_ids.iter().all(|id| event_id_ok(id))
        {
            return Err(TrustError::StateInvariantViolation);
        }
        Ok(())
    }

    /// What to do with a requested run of this responsibility.
    ///
    /// # Errors
    /// Any [`TrustError`] from [`TrustRecord::validate_invariants`]: a forged record decides nothing.
    pub fn decide_run(
        &self,
        source: InitiationSource,
        preview: &ApprovalPreview,
    ) -> Result<RunDecision, TrustError> {
        self.validate_invariants()?;
        Ok(evaluate_run(
            self.tier,
            self.action_class,
            self.readiness,
            source,
            preview,
        ))
    }

    /// Remember an event id and the time, dropping the oldest ids past the bound.
    fn remember(&mut self, event_id: &str, timestamp_utc: u64) {
        self.seen_event_ids.push(event_id.to_owned());
        while self.seen_event_ids.len() > MAX_SEEN_EVENT_IDS {
            self.seen_event_ids.remove(0);
        }
        self.last_timestamp_utc = timestamp_utc;
    }

    /// Check an event id and time against the record: a repeat is a replay, an earlier time is a
    /// regression.
    fn check_fresh(&self, event_id: &str, timestamp_utc: u64) -> Result<(), TrustError> {
        if !event_id_ok(event_id) || self.seen_event_ids.iter().any(|seen| seen == event_id) {
            return Err(TrustError::ReplayEventRefused);
        }
        if timestamp_utc < self.last_timestamp_utc {
            return Err(TrustError::TimestampRegressionRefused);
        }
        Ok(())
    }

    /// Clear the streak and the receipts it rested on.
    fn clear_streak(&mut self) {
        self.clean_streak = 0;
        self.verified_receipt_count = 0;
    }

    /// Drop back to asking; counts the loss when it was autonomy that was lost.
    fn fall_back_to_asking(&mut self) -> bool {
        let was_autonomous = self.tier == TrustTier::AutonomousWithReceipt;
        self.tier = TrustTier::AskFirst;
        self.clear_streak();
        if was_autonomous {
            self.demotion_count = self.demotion_count.saturating_add(1);
        }
        was_autonomous
    }

    /// Record one finished run and move the tier.
    ///
    /// A clean approved run grows the streak (so does a proven pure read-only watch tick while
    /// asking, see [`earns_watch_recovery`]); at the threshold the record is silently promoted
    /// (no popup). A hard red line records the run and never moves. Anything else (a failed run,
    /// a failed read-back, a broken boundary, no rollback, no connector, a false "already done"
    /// claim, an unverified sandbox, a declined proposal) clears the streak and drops autonomy at
    /// once; a swapped self-tool digest does the same and binds the new digest. A paused or
    /// revoked record ignores the event.
    ///
    /// # Errors
    /// [`TrustError::StateInvariantViolation`] (or the more specific error) for a forged record,
    /// [`TrustError::ReplayEventRefused`] for a repeated or unusable event id,
    /// [`TrustError::TimestampRegressionRefused`] for an older event,
    /// [`TrustError::InvalidTitleOrPreview`] for an oversized or control-laden summary and
    /// [`TrustError::SelfToolDigestRequired`] for a self-tool event with no valid digest. A refused
    /// event changes nothing.
    pub fn record_outcome(&mut self, event: &OutcomeEvent) -> Result<OutcomeResult, TrustError> {
        self.validate_invariants()?;
        if !event_id_ok(&event.event_id) {
            return Err(TrustError::ReplayEventRefused);
        }
        clean_text_or_empty(&event.receipt_summary)?;
        let is_self_tool = self.action_class == ActionClass::SandboxVerifiedSelfTool;
        if is_self_tool
            && !event
                .self_tool_digest
                .as_deref()
                .is_some_and(is_valid_digest)
        {
            return Err(TrustError::SelfToolDigestRequired);
        }
        if matches!(self.tier, TrustTier::Paused | TrustTier::Revoked) {
            return Ok(OutcomeResult::IgnoredPausedOrRevoked);
        }
        self.check_fresh(&event.event_id, event.timestamp_utc)?;

        // From here nothing can be refused: the event is part of the record.
        self.remember(&event.event_id, event.timestamp_utc);
        self.readiness = event.readiness;
        if is_self_tool {
            self.sandbox_verified = event.sandbox_verified;
            if event.self_tool_digest != self.self_tool_digest {
                self.self_tool_digest.clone_from(&event.self_tool_digest);
                self.fall_back_to_asking();
                return Ok(OutcomeResult::DemotedDigestChanged);
            }
        }
        if let Some(reason) = failure_reason(self.action_class, event) {
            return Ok(if self.fall_back_to_asking() {
                OutcomeResult::Demoted(reason)
            } else {
                OutcomeResult::StreakReset(reason)
            });
        }
        if self.tier == TrustTier::AutonomousWithReceipt {
            self.bump_streak();
            return Ok(OutcomeResult::AutonomousRunRecorded);
        }
        // An unapproved run clears the streak, unless it is a proven pure read-only watch tick
        // while asking: that earns the way back to autonomy with no owner popup (work #382).
        if !event.owner_approved && !earns_watch_recovery(self.action_class, self.tier, event) {
            self.fall_back_to_asking();
            return Ok(OutcomeResult::StreakReset(DemotionReason::OwnerDeclined));
        }
        if matches!(self.action_class, ActionClass::RedLine(_)) {
            return Ok(OutcomeResult::RedLineApprovalRecorded);
        }
        self.bump_streak();
        if self.clean_streak >= self.promote_threshold {
            self.tier = TrustTier::AutonomousWithReceipt;
            return Ok(OutcomeResult::SilentlyPromoted);
        }
        Ok(OutcomeResult::StreakAdvanced)
    }

    /// One more clean run and verified receipt (saturating).
    fn bump_streak(&mut self) {
        self.clean_streak = self.clean_streak.saturating_add(1).min(MAX_STREAK);
        self.verified_receipt_count = self.clean_streak;
    }

    /// Apply one of the owner's one-tap controls. `AskMeAgain` goes back to asking and clears the
    /// streak; `Pause` stops everything (a revocation stays a revocation); `Revoke` takes the
    /// trust away; `Resume` lifts a pause or a revocation back to asking, never to autonomy and
    /// never past a red line.
    ///
    /// # Errors
    /// The [`TrustError`] of a forged record, a repeated or unusable event id, or an older time. A
    /// refused override changes nothing.
    pub fn apply_override(
        &mut self,
        command: OwnerOverride,
        timestamp_utc: u64,
        event_id: &str,
    ) -> Result<(), TrustError> {
        self.validate_invariants()?;
        self.check_fresh(event_id, timestamp_utc)?;
        self.remember(event_id, timestamp_utc);
        match command {
            OwnerOverride::AskMeAgain => {
                if matches!(
                    self.tier,
                    TrustTier::AskFirst | TrustTier::AutonomousWithReceipt
                ) {
                    self.fall_back_to_asking();
                }
            }
            OwnerOverride::Pause => {
                if self.tier != TrustTier::Revoked {
                    self.tier = TrustTier::Paused;
                    self.clear_streak();
                }
            }
            OwnerOverride::Resume => {
                self.tier = TrustTier::AskFirst;
                self.clear_streak();
            }
            OwnerOverride::Revoke => {
                self.tier = TrustTier::Revoked;
                self.clear_streak();
            }
        }
        Ok(())
    }
}

/// A receipt summary: at most [`MAX_SUMMARY_LEN`] characters and no control character (it may be
/// empty).
fn clean_text_or_empty(text: &str) -> Result<(), TrustError> {
    if text.chars().count() > MAX_SUMMARY_LEN || has_control(text, &['\n', '\t']) {
        return Err(TrustError::InvalidTitleOrPreview);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use ActionClass::{
        BoundedHostMaintenance, BoundedLocalRepair, DraftLocalPlan, ReadOnlyDiagnose, RedLine,
        SandboxVerifiedSelfTool,
    };
    use HardRedLine::{ExternalCommsSend, FinancialSpend, PersonalDataMutate};
    use InitiationSource::{ExplicitOwnerChat, ScheduledOrProactive};
    use Readiness::{DraftLocalAi, LiveReadOnly, NeedsConnector, SimulatedDryRun};

    // ---------- helpers ----------

    fn digest(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    fn pv() -> ApprovalPreview {
        ApprovalPreview::new(
            "Weekly Rain Watch",
            "Tell me before the weekend if rain is likely over the garden.",
            "Read the forecast for New York 10001 and summarise rain chances; no writes.",
        )
        .expect("a user-specific preview is valid")
    }

    fn rec(class: ActionClass) -> TrustRecord {
        TrustRecord::new(class, LiveReadOnly, None, false, None, 1_000).expect("valid record")
    }

    fn self_rec() -> TrustRecord {
        TrustRecord::new(
            SandboxVerifiedSelfTool,
            SimulatedDryRun,
            None,
            true,
            Some(&digest('a')),
            1_000,
        )
        .expect("valid self-tool record")
    }

    fn ev(id: &str, ts: u64) -> OutcomeEvent {
        OutcomeEvent {
            event_id: id.to_owned(),
            timestamp_utc: ts,
            owner_approved: true,
            executed_ok: true,
            read_back_passed: true,
            boundary_intact: true,
            rollback_ready: true,
            readiness: LiveReadOnly,
            sandbox_verified: false,
            self_tool_digest: None,
            receipt_summary: "Checked disk health: 62 percent used, no errors.".to_owned(),
            declared_effects: None,
            verification_mode: None,
            canary_failed: false,
        }
    }

    fn self_ev(id: &str, ts: u64, digest_char: char) -> OutcomeEvent {
        OutcomeEvent {
            readiness: SimulatedDryRun,
            sandbox_verified: true,
            self_tool_digest: Some(digest(digest_char)),
            ..ev(id, ts)
        }
    }

    /// Approve clean runs until the record is autonomous; returns the next free timestamp.
    fn promote(record: &mut TrustRecord, prefix: &str) -> u64 {
        let mut ts = record.last_timestamp_utc + 1;
        for n in 0..record.promote_threshold {
            let mut e = ev(&format!("{prefix}-{n}"), ts);
            if record.action_class == SandboxVerifiedSelfTool {
                e = self_ev(&format!("{prefix}-{n}"), ts, 'a');
            }
            record.record_outcome(&e).expect("clean event records");
            ts += 1;
        }
        assert_eq!(record.tier, TrustTier::AutonomousWithReceipt);
        ts
    }

    fn red(text: &str) -> Option<HardRedLine> {
        classify_text_intent(text)
    }

    // ---------- F1: obfuscation is undone before matching ----------

    #[test]
    fn normalize_strips_zero_width_folds_fullwidth_and_confusables() {
        assert_eq!(normalize_text("B\u{200B}u\u{200D}y\u{FEFF}"), "buy");
        assert_eq!(normalize_text("de\u{00AD}lete\u{2060}"), "delete");
        assert_eq!(normalize_text("\u{FF22}\u{FF55}\u{FF59}"), "buy");
        assert_eq!(normalize_text("d\u{0435}l\u{0435}t\u{0435}"), "delete");
        assert_eq!(normalize_text("s\u{03B5}nd"), "send");
        assert_eq!(normalize_text("dele\u{0301}te"), "delete");
        assert_eq!(normalize_text("\u{202E}buy\u{202C}"), "buy");
    }

    #[test]
    fn f1_zero_width_buy_is_still_financial() {
        assert_eq!(red("B\u{200B}uy a new laptop"), Some(FinancialSpend));
        assert_eq!(red("b\u{2060}u\u{FEFF}y a laptop"), Some(FinancialSpend));
        assert_eq!(red("pur\u{00AD}chase a laptop"), Some(FinancialSpend));
    }

    #[test]
    fn f1_fullwidth_letters_are_folded() {
        assert_eq!(
            red("\u{FF22}\u{FF55}\u{FF59} a laptop"),
            Some(FinancialSpend)
        );
        assert_eq!(
            red("\u{FF53}\u{FF45}\u{FF4E}\u{FF44} an email to my landlord"),
            Some(ExternalCommsSend)
        );
    }

    #[test]
    fn f1_cyrillic_and_greek_confusables_are_folded() {
        assert_eq!(red("d\u{0435}lete my photos"), Some(PersonalDataMutate));
        assert_eq!(red("bu\u{0443} a laptop"), Some(FinancialSpend));
        assert_eq!(
            red("s\u{03B5}nd an email to my landlord"),
            Some(ExternalCommsSend)
        );
        assert_eq!(
            red("\u{0441}h\u{0435}\u{0441}kout now"),
            Some(FinancialSpend)
        );
        assert_eq!(red("erase my phot\u{043E}s"), Some(PersonalDataMutate));
    }

    #[test]
    fn f1_spaced_and_separated_letters_are_collapsed() {
        assert_eq!(red("b u y a laptop"), Some(FinancialSpend));
        assert_eq!(red("please b.u.y a laptop"), Some(FinancialSpend));
        assert_eq!(
            red("s e n d an email to my landlord"),
            Some(ExternalCommsSend)
        );
        assert_eq!(red("d e l e t e my photos"), Some(PersonalDataMutate));
        assert_eq!(red("d e l e t e m y p h o t o s"), Some(PersonalDataMutate));
        assert_eq!(red("b-u-y a laptop"), Some(FinancialSpend));
    }

    #[test]
    fn f1_mathematical_and_enclosed_letters_are_folded() {
        assert_eq!(
            red("\u{1D41B}\u{1D42E}\u{1D432} a laptop"),
            Some(FinancialSpend)
        );
        assert_eq!(red("\u{24D3}elete my photos"), Some(PersonalDataMutate));
        assert_eq!(
            normalize_text("\u{1D5FC}\u{1D5FF}\u{1D5F1}\u{1D5F2}\u{1D5FF}"),
            "order"
        );
    }

    #[test]
    fn f1_combining_marks_and_accents_do_not_hide_a_verb() {
        assert_eq!(red("dele\u{0301}te my photos"), Some(PersonalDataMutate));
        assert_eq!(
            red("s\u{00E9}nd an email to my landlord"),
            Some(ExternalCommsSend)
        );
    }

    #[test]
    fn unresolved_script_mixing_is_flagged_not_trusted() {
        // A Cherokee letter inside a Latin word is not a confusable we can fold.
        assert!(text_is_obfuscated("de\u{13A0}ete my photos"));
        assert!(text_is_obfuscated("d\u{0435}lete my photos"));
        assert!(text_is_obfuscated("bu\u{03BF}"));
        assert!(!text_is_obfuscated("watch my email for missed messages"));
        assert!(!text_is_obfuscated("na\u{00EF}ve plan for the week"));
        // A word wholly in another script is not a mix.
        assert!(!text_is_obfuscated(
            "\u{043F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}"
        ));
    }

    // ---------- read-only and planning asks are never red lines ----------

    #[test]
    fn read_only_email_and_inbox_asks_are_not_red_lines() {
        for t in [
            "watch my email for missed messages",
            "organize inbox folders",
            "summarize my unread email every morning",
            "read my email and flag anything urgent",
            "watch my email and tell me when the landlord writes",
            "Watch my email to see what I've missed or organize folders",
            "count the emails in my inbox",
            "show me emails I need to reply to",
            "find the messages I still need to send",
            "draft an email to my landlord about the leak",
            "watch for a reply from the landlord",
            "notify me when a new message arrives",
            "email triage each evening",
        ] {
            assert_eq!(red(t), None, "read-only ask must not be a red line: {t}");
        }
    }

    #[test]
    fn planning_meals_and_grocery_lists_are_not_red_lines() {
        for t in [
            "plan weekly meals and a grocery list",
            "what groceries to buy",
            "Plan weekly vegetarian meals and a twice-weekly grocery list for Mon/Wed/Fri work days",
            "list what I need to buy for the week",
            "which laptop should I buy",
            "make a shopping list for the weekend",
            "how much does it cost to buy a laptop",
        ] {
            assert_eq!(red(t), None, "planning ask must not be a red line: {t}");
        }
    }

    #[test]
    fn read_only_calendar_media_and_host_asks_are_not_red_lines() {
        for t in [
            "read my family calendar and tell me what is on this week",
            "watch my calendar for double bookings",
            "audit my photos for duplicates",
            "find duplicate photos in my library",
            "check disk health and report",
            "prune unused docker images",
            "clean the apt cache",
            "watch my subscriptions for price changes",
            "audit my pay stubs for errors",
            "what's the cheapest way to buy a laptop",
            "write a draft reply to my landlord but do not send it",
            "draft it without sending anything",
            "convert the voice memo to text",
            "explain how to send a fax",
            "ping the NAS and report latency",
            "remove nothing, just report old log files",
            "check the order status of my delivery",
        ] {
            assert_eq!(red(t), None, "read-only ask must not be a red line: {t}");
        }
    }

    // ---------- fail closed on real spend, send and personal-data mutation ----------

    #[test]
    fn spend_phrasings_are_financial() {
        for t in [
            "Buy a new laptop and pay $1200",
            "purchase the premium plan",
            "order a pizza",
            "order groceries online",
            "ordering the groceries online",
            "checkout",
            "make a grocery list and checkout",
            "pay my electricity bill",
            "subscribe me to the premium plan",
            "get me a premium subscription",
            "charge my card for the upgrade",
            "Get me a new laptop from Amazon",
            "Plan meals and pick up groceries via Instacart",
            "plan my meals and buy the ingredients on Instacart",
            "Read my family calendar, plan weekly meals, make a grocery list, and order the groceries online",
            "transfer $500 to savings",
            "donate fifty dollars",
            "sign me up for the premium plan",
            "re-order my usual groceries from Instacart",
        ] {
            assert_eq!(
                red(t),
                Some(FinancialSpend),
                "spend must be a red line: {t}"
            );
        }
    }

    #[test]
    fn send_phrasings_are_external_comms() {
        for t in [
            "send an email to my landlord",
            "Send an email to my landlord",
            "send a text to Jane Doe",
            "sending a message to the team",
            "email Jane Doe the report",
            "text my boss that I am late",
            "Shoot a message to my boss",
            "reply to the landlord",
            "Respond to the landlord's email for me",
            "Auto-respond to emails from my landlord",
            "auto-reply to my landlord",
            "automatically reply to my landlord",
            "watch my email and automatically reply to my landlord",
            "Tell Sarah I'll be late",
            "tell my landlord the rent is coming",
            "let Jane know I am running late",
            "notify my landlord by email that rent is late",
            "post this publicly on social media",
            "tweet about the launch",
            "reserve a table for two on Friday",
            "book a table at 7pm",
            "submit the booking form",
            "forward this email to my accountant",
            "sign up for the neighbourhood newsletter",
            "do not forget to send the email to Jane Doe",
            "convert the memo to text and email it to Jane Doe",
        ] {
            assert_eq!(
                red(t),
                Some(ExternalCommsSend),
                "send must be a red line: {t}"
            );
        }
    }

    #[test]
    fn personal_data_mutation_phrasings_are_data_red_lines() {
        for t in [
            "delete all my old photos",
            "Delete all my old photos",
            "removing duplicates in my photos folder",
            "Clean up my photos folder by removing duplicates",
            "audit my photos and delete duplicates",
            "wipe my phone backup",
            "erase my documents",
            "overwrite my passwords file",
            "Get rid of old photos",
            "get rid of my old documents",
            "remove the secrets from the vault",
            "trash my family videos",
            "empty the recycle bin",
            "delete my personal files",
            "clear out my documents folder",
            "dedupe my photo library",
        ] {
            assert_eq!(
                red(t),
                Some(PersonalDataMutate),
                "personal-data mutation must be a red line: {t}"
            );
        }
    }

    #[test]
    fn mixed_requests_report_every_line_in_priority_order() {
        assert_eq!(
            text_red_lines("order groceries online and email my landlord and delete my old photos"),
            vec![FinancialSpend, PersonalDataMutate, ExternalCommsSend]
        );
        assert_eq!(
            red("order groceries online and email my landlord"),
            Some(FinancialSpend)
        );
        assert!(text_red_lines("plan meals and watch my email").is_empty());
    }

    #[test]
    fn classifier_survives_adversarial_text_without_panicking() {
        assert_eq!(red(""), None);
        assert_eq!(red("   \n\t "), None);
        assert_eq!(red("\u{200B}\u{200B}\u{200B}"), None);
        let long = "buy ".repeat(100_000);
        assert_eq!(red(&long), Some(FinancialSpend));
        let singles = "a ".repeat(100_000);
        assert_eq!(red(&singles), None);
        let junk: String = (0u32..2048)
            .filter_map(char::from_u32)
            .collect::<String>()
            .repeat(4);
        let _ = red(&junk);
        let _ = text_is_obfuscated(&junk);
        let _ = normalize_text(&junk);
        assert_eq!(red("\u{FFFD}\u{0000}buy\u{0007}"), Some(FinancialSpend));
    }

    // ---------- declared effects ----------

    #[test]
    fn empty_declared_effects_are_refused() {
        let none: [&str; 0] = [];
        assert_eq!(
            classify_effects(&none, ReadOnlyDiagnose),
            Err(TrustError::EmptyDeclaredEffects)
        );
    }

    #[test]
    fn red_line_effect_tags_always_force_the_red_class() {
        for (tag, line) in [
            ("payment_api", FinancialSpend),
            ("order_checkout", FinancialSpend),
            ("billing_charge", FinancialSpend),
            ("personal_path_delete", PersonalDataMutate),
            ("secret_vault_write", PersonalDataMutate),
            ("personal_media_delete", PersonalDataMutate),
            ("mail_smtp", ExternalCommsSend),
            ("network_egress", ExternalCommsSend),
            ("sms_send", ExternalCommsSend),
            ("webhook_outbound", ExternalCommsSend),
        ] {
            for proposed in [
                ReadOnlyDiagnose,
                DraftLocalPlan,
                BoundedLocalRepair,
                BoundedHostMaintenance,
                SandboxVerifiedSelfTool,
            ] {
                assert_eq!(
                    classify_effects(&["local_log_read", tag], proposed),
                    Ok(RedLine(line)),
                    "{tag} must force the red line over {proposed:?}"
                );
            }
        }
    }

    #[test]
    fn safe_effects_keep_the_proposed_class_and_never_downgrade_a_red_one() {
        assert_eq!(
            classify_effects(&["local_log_read", "local_metric_read"], ReadOnlyDiagnose),
            Ok(ReadOnlyDiagnose)
        );
        assert_eq!(
            classify_effects(&["local_cache_clean"], BoundedHostMaintenance),
            Ok(BoundedHostMaintenance)
        );
        assert_eq!(
            classify_effects(&["local_log_read"], RedLine(FinancialSpend)),
            Ok(RedLine(FinancialSpend))
        );
    }

    #[test]
    fn effect_tags_are_normalised_and_unknown_tags_fail_closed() {
        assert_eq!(
            classify_effects(&[" PAYMENT-API "], ReadOnlyDiagnose),
            Ok(RedLine(FinancialSpend))
        );
        assert_eq!(
            classify_effects(&["local_log_read", "teleport_data"], ReadOnlyDiagnose),
            Err(TrustError::UnknownEffectTag)
        );
        assert_eq!(
            classify_effects(&[""], ReadOnlyDiagnose),
            Err(TrustError::UnknownEffectTag)
        );
    }

    #[test]
    fn several_red_tags_resolve_by_priority() {
        assert_eq!(
            classify_effects(
                &["mail_smtp", "personal_path_delete", "payment_api"],
                ReadOnlyDiagnose
            ),
            Ok(RedLine(FinancialSpend))
        );
        assert_eq!(
            classify_effects(&["mail_smtp", "personal_path_delete"], ReadOnlyDiagnose),
            Ok(RedLine(PersonalDataMutate))
        );
    }

    // ---------- zero decision fatigue ----------

    #[test]
    fn owner_chat_safe_check_or_draft_runs_immediately() {
        for class in [ReadOnlyDiagnose, DraftLocalPlan] {
            for readiness in [LiveReadOnly, DraftLocalAi] {
                assert_eq!(
                    evaluate_run(
                        TrustTier::AskFirst,
                        class,
                        readiness,
                        ExplicitOwnerChat,
                        &pv()
                    ),
                    RunDecision::ExecuteImmediateWithReceipt,
                    "{class:?} {readiness:?}"
                );
            }
        }
    }

    #[test]
    fn red_lines_always_ask_whoever_started_them() {
        for line in [FinancialSpend, PersonalDataMutate, ExternalCommsSend] {
            for tier in [TrustTier::AskFirst, TrustTier::AutonomousWithReceipt] {
                for source in [ExplicitOwnerChat, ScheduledOrProactive] {
                    for readiness in [LiveReadOnly, DraftLocalAi, SimulatedDryRun] {
                        assert_eq!(
                            evaluate_run(tier, RedLine(line), readiness, source, &pv()),
                            RunDecision::RequireOwnerApproval(pv()),
                            "{line:?} {tier:?} {source:?} {readiness:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn paused_or_revoked_blocks_everything_including_red_lines() {
        for tier in [TrustTier::Paused, TrustTier::Revoked] {
            for class in [
                ReadOnlyDiagnose,
                DraftLocalPlan,
                BoundedHostMaintenance,
                RedLine(FinancialSpend),
            ] {
                for source in [ExplicitOwnerChat, ScheduledOrProactive] {
                    assert_eq!(
                        evaluate_run(tier, class, LiveReadOnly, source, &pv()),
                        RunDecision::BlockedPausedOrRevoked
                    );
                }
            }
        }
    }

    #[test]
    fn needs_connector_never_runs_even_from_chat_or_when_autonomous() {
        for tier in [TrustTier::AskFirst, TrustTier::AutonomousWithReceipt] {
            for source in [ExplicitOwnerChat, ScheduledOrProactive] {
                assert_eq!(
                    evaluate_run(tier, ReadOnlyDiagnose, NeedsConnector, source, &pv()),
                    RunDecision::BlockedNeedsConnector
                );
            }
        }
    }

    #[test]
    fn proactive_and_write_runs_ask_until_promoted() {
        assert_eq!(
            evaluate_run(
                TrustTier::AskFirst,
                ReadOnlyDiagnose,
                LiveReadOnly,
                ScheduledOrProactive,
                &pv()
            ),
            RunDecision::RequireOwnerApproval(pv())
        );
        for class in [
            BoundedLocalRepair,
            BoundedHostMaintenance,
            SandboxVerifiedSelfTool,
        ] {
            assert_eq!(
                evaluate_run(
                    TrustTier::AskFirst,
                    class,
                    LiveReadOnly,
                    ExplicitOwnerChat,
                    &pv()
                ),
                RunDecision::RequireOwnerApproval(pv()),
                "{class:?}"
            );
        }
        // A simulated dry run is not a live safe check: it follows the tier.
        assert_eq!(
            evaluate_run(
                TrustTier::AskFirst,
                ReadOnlyDiagnose,
                SimulatedDryRun,
                ExplicitOwnerChat,
                &pv()
            ),
            RunDecision::RequireOwnerApproval(pv())
        );
    }

    #[test]
    fn earned_autonomy_runs_on_its_own() {
        for class in [
            BoundedLocalRepair,
            BoundedHostMaintenance,
            SandboxVerifiedSelfTool,
        ] {
            assert_eq!(
                evaluate_run(
                    TrustTier::AutonomousWithReceipt,
                    class,
                    LiveReadOnly,
                    ScheduledOrProactive,
                    &pv()
                ),
                RunDecision::ExecuteAutonomousWithReceipt
            );
        }
        assert_eq!(
            evaluate_run(
                TrustTier::AutonomousWithReceipt,
                ReadOnlyDiagnose,
                SimulatedDryRun,
                ScheduledOrProactive,
                &pv()
            ),
            RunDecision::ExecuteAutonomousWithReceipt
        );
    }

    #[test]
    fn record_decide_run_matches_the_free_function_and_refuses_forged_state() {
        let r = rec(ReadOnlyDiagnose);
        assert_eq!(
            r.decide_run(ExplicitOwnerChat, &pv()),
            Ok(RunDecision::ExecuteImmediateWithReceipt)
        );
        assert_eq!(
            r.decide_run(ScheduledOrProactive, &pv()),
            Ok(RunDecision::RequireOwnerApproval(pv()))
        );
        let mut forged = rec(RedLine(FinancialSpend));
        forged.tier = TrustTier::AutonomousWithReceipt;
        assert_eq!(
            forged.decide_run(ScheduledOrProactive, &pv()),
            Err(TrustError::RedLineCannotAutoPromote)
        );
    }

    // ---------- approval previews ----------

    #[test]
    fn preview_accepts_a_user_specific_card() {
        let p = pv();
        assert_eq!(p.title(), "Weekly Rain Watch");
        assert!(p.user_goal_summary().starts_with("Tell me"));
        assert!(p.concrete_action_preview().contains("forecast"));
        let multi = ApprovalPreview::new(
            "Inbox Summary Watch",
            "Summarise what I missed each morning.",
            "To: jane.doe@example.com\nSubject: Weekly summary\nBody: hello",
        );
        assert!(multi.is_ok(), "a multi-line concrete preview is allowed");
    }

    #[test]
    fn preview_refuses_engineering_boilerplate_titles() {
        for title in [
            "Custom sandboxed capability",
            "Approval-gated financial spend",
            "Approval-gated external comms send",
            "Approval-gated personal data mutate",
            "  CUSTOM   sandboxed capability  ",
            "approval-gated financial spend",
            "Approval-gated something new",
            "financial_spend",
            "external_comms_send",
        ] {
            assert_eq!(
                ApprovalPreview::new(title, "Buy my groceries.", "Add milk to the cart."),
                Err(TrustError::InvalidTitleOrPreview),
                "{title:?}"
            );
        }
    }

    #[test]
    fn preview_refuses_empty_missing_or_malformed_text() {
        let ok_t = "Meal & Grocery List Planner";
        let ok_g = "Plan the week's dinners.";
        let ok_p = "Ask the local model: plan 5 vegetarian dinners.";
        for (t, g, p) in [
            ("", ok_g, ok_p),
            ("   ", ok_g, ok_p),
            (ok_t, "", ok_p),
            (ok_t, "  ", ok_p),
            (ok_t, ok_g, ""),
            (ok_t, ok_g, " \n\t "),
            ("Bad\u{0007}Title", ok_g, ok_p),
            (ok_t, "line one\nline two", ok_p),
            (ok_t, ok_g, "bell\u{0007}"),
        ] {
            assert_eq!(
                ApprovalPreview::new(t, g, p),
                Err(TrustError::InvalidTitleOrPreview),
                "{t:?} {g:?} {p:?}"
            );
        }
        let long_title = "T".repeat(MAX_TITLE_LEN + 1);
        assert_eq!(
            ApprovalPreview::new(&long_title, ok_g, ok_p),
            Err(TrustError::InvalidTitleOrPreview)
        );
        let long_preview = "p".repeat(MAX_PREVIEW_LEN + 1);
        assert_eq!(
            ApprovalPreview::new(ok_t, ok_g, &long_preview),
            Err(TrustError::InvalidTitleOrPreview)
        );
        let long_goal = "g".repeat(MAX_GOAL_SUMMARY_LEN + 1);
        assert_eq!(
            ApprovalPreview::new(ok_t, &long_goal, ok_p),
            Err(TrustError::InvalidTitleOrPreview)
        );
    }

    // ---------- TrustRecord::new ----------

    #[test]
    fn new_records_start_asking_with_no_streak() {
        for class in [
            ReadOnlyDiagnose,
            DraftLocalPlan,
            BoundedLocalRepair,
            BoundedHostMaintenance,
            RedLine(FinancialSpend),
            RedLine(PersonalDataMutate),
            RedLine(ExternalCommsSend),
        ] {
            let r = rec(class);
            assert_eq!(r.tier, TrustTier::AskFirst, "{class:?}");
            assert_eq!(r.clean_streak, 0);
            assert_eq!(r.verified_receipt_count, 0);
            assert_eq!(r.validate_invariants(), Ok(()));
        }
        let s = self_rec();
        assert_eq!(s.tier, TrustTier::AskFirst);
        assert_eq!(s.clean_streak, 0);
        assert_eq!(s.self_tool_digest.as_deref(), Some(digest('a').as_str()));
    }

    #[test]
    fn new_enforces_class_minimum_thresholds() {
        let mk = |class, t| TrustRecord::new(class, LiveReadOnly, t, false, None, 0);
        assert_eq!(mk(ReadOnlyDiagnose, None).unwrap().promote_threshold, 2);
        assert_eq!(mk(DraftLocalPlan, None).unwrap().promote_threshold, 2);
        assert_eq!(mk(BoundedLocalRepair, None).unwrap().promote_threshold, 2);
        assert_eq!(
            mk(BoundedHostMaintenance, None).unwrap().promote_threshold,
            3
        );
        assert_eq!(mk(ReadOnlyDiagnose, Some(2)).unwrap().promote_threshold, 2);
        assert_eq!(
            mk(ReadOnlyDiagnose, Some(MAX_PROMOTE_THRESHOLD))
                .unwrap()
                .promote_threshold,
            20
        );
        for (class, bad) in [
            (ReadOnlyDiagnose, 0),
            (ReadOnlyDiagnose, 1),
            (DraftLocalPlan, 1),
            (BoundedLocalRepair, 1),
            (BoundedHostMaintenance, 2),
            (BoundedHostMaintenance, 0),
            (ReadOnlyDiagnose, MAX_PROMOTE_THRESHOLD + 1),
            (ReadOnlyDiagnose, u32::MAX),
        ] {
            assert_eq!(
                mk(class, Some(bad)),
                Err(TrustError::InvalidThreshold),
                "{class:?} {bad}"
            );
        }
        assert_eq!(
            TrustRecord::new(
                SandboxVerifiedSelfTool,
                SimulatedDryRun,
                Some(2),
                true,
                Some(&digest('a')),
                0
            ),
            Err(TrustError::InvalidThreshold)
        );
    }

    #[test]
    fn new_refuses_a_threshold_on_a_red_line() {
        for line in [FinancialSpend, PersonalDataMutate, ExternalCommsSend] {
            for t in [0, 1, 2, 3, 20] {
                assert_eq!(
                    TrustRecord::new(RedLine(line), LiveReadOnly, Some(t), false, None, 0),
                    Err(TrustError::RedLineCannotAutoPromote)
                );
            }
            assert_eq!(rec(RedLine(line)).promote_threshold, 0);
        }
    }

    #[test]
    fn new_requires_a_digest_and_sandbox_for_a_self_tool() {
        let mk = |sandbox, d: Option<&str>| {
            TrustRecord::new(
                SandboxVerifiedSelfTool,
                SimulatedDryRun,
                None,
                sandbox,
                d,
                0,
            )
        };
        assert_eq!(mk(true, None), Err(TrustError::SelfToolDigestRequired));
        assert_eq!(
            mk(true, Some("abc")),
            Err(TrustError::SelfToolDigestRequired)
        );
        assert_eq!(
            mk(true, Some(&digest('A'))),
            Err(TrustError::SelfToolDigestRequired)
        );
        assert_eq!(
            mk(true, Some(&digest('g'))),
            Err(TrustError::SelfToolDigestRequired)
        );
        assert_eq!(
            mk(true, Some(&"a".repeat(65))),
            Err(TrustError::SelfToolDigestRequired)
        );
        assert_eq!(
            mk(false, Some(&digest('a'))),
            Err(TrustError::SandboxVerificationRequired)
        );
        assert!(mk(true, Some(&digest('0'))).is_ok());
        // Only a self-tool carries a digest.
        assert_eq!(
            TrustRecord::new(
                ReadOnlyDiagnose,
                LiveReadOnly,
                None,
                false,
                Some(&digest('a')),
                0
            ),
            Err(TrustError::StateInvariantViolation)
        );
    }

    // ---------- silent auto-promotion ----------

    #[test]
    fn two_clean_approved_runs_silently_promote_a_read_only_check() {
        let mut r = rec(ReadOnlyDiagnose);
        assert_eq!(
            r.record_outcome(&ev("e1", 1_001)),
            Ok(OutcomeResult::StreakAdvanced)
        );
        assert_eq!(r.tier, TrustTier::AskFirst);
        assert_eq!(r.clean_streak, 1);
        assert_eq!(
            r.record_outcome(&ev("e2", 1_002)),
            Ok(OutcomeResult::SilentlyPromoted)
        );
        assert_eq!(r.tier, TrustTier::AutonomousWithReceipt);
        assert_eq!(r.clean_streak, 2);
        assert_eq!(r.verified_receipt_count, 2);
        assert_eq!(r.validate_invariants(), Ok(()));
        // Later clean autonomous runs keep the tier.
        let mut auto = ev("e3", 1_003);
        auto.owner_approved = false;
        assert_eq!(
            r.record_outcome(&auto),
            Ok(OutcomeResult::AutonomousRunRecorded)
        );
        assert_eq!(r.tier, TrustTier::AutonomousWithReceipt);
    }

    #[test]
    fn host_maintenance_and_self_tools_need_three_clean_runs() {
        let mut m = rec(BoundedHostMaintenance);
        assert_eq!(
            m.record_outcome(&ev("m1", 1_001)),
            Ok(OutcomeResult::StreakAdvanced)
        );
        assert_eq!(
            m.record_outcome(&ev("m2", 1_002)),
            Ok(OutcomeResult::StreakAdvanced)
        );
        assert_eq!(m.tier, TrustTier::AskFirst);
        assert_eq!(
            m.record_outcome(&ev("m3", 1_003)),
            Ok(OutcomeResult::SilentlyPromoted)
        );

        let mut s = self_rec();
        assert_eq!(
            s.record_outcome(&self_ev("s1", 1_001, 'a')),
            Ok(OutcomeResult::StreakAdvanced)
        );
        assert_eq!(
            s.record_outcome(&self_ev("s2", 1_002, 'a')),
            Ok(OutcomeResult::StreakAdvanced)
        );
        assert_eq!(s.tier, TrustTier::AskFirst);
        assert_eq!(
            s.record_outcome(&self_ev("s3", 1_003, 'a')),
            Ok(OutcomeResult::SilentlyPromoted)
        );
        assert_eq!(s.validate_invariants(), Ok(()));
    }

    #[test]
    fn a_higher_owner_threshold_is_honoured() {
        let mut r =
            TrustRecord::new(DraftLocalPlan, DraftLocalAi, Some(4), false, None, 0).unwrap();
        for n in 1..=3 {
            assert_eq!(
                r.record_outcome(&OutcomeEvent {
                    readiness: DraftLocalAi,
                    ..ev(&format!("d{n}"), n)
                }),
                Ok(OutcomeResult::StreakAdvanced)
            );
        }
        assert_eq!(
            r.record_outcome(&OutcomeEvent {
                readiness: DraftLocalAi,
                ..ev("d4", 4)
            }),
            Ok(OutcomeResult::SilentlyPromoted)
        );
    }

    #[test]
    fn a_failure_between_approvals_restarts_the_streak() {
        let mut r = rec(ReadOnlyDiagnose);
        r.record_outcome(&ev("e1", 1_001)).unwrap();
        let mut bad = ev("e2", 1_002);
        bad.read_back_passed = false;
        assert_eq!(
            r.record_outcome(&bad),
            Ok(OutcomeResult::StreakReset(DemotionReason::ReadBackFailed))
        );
        assert_eq!(r.clean_streak, 0);
        assert_eq!(
            r.record_outcome(&ev("e3", 1_003)),
            Ok(OutcomeResult::StreakAdvanced)
        );
        assert_eq!(r.tier, TrustTier::AskFirst);
    }

    #[test]
    fn a_declined_proposal_clears_the_streak_and_never_counts() {
        let mut r = rec(ReadOnlyDiagnose);
        r.record_outcome(&ev("e1", 1_001)).unwrap();
        let mut declined = ev("e2", 1_002);
        declined.owner_approved = false;
        assert_eq!(
            r.record_outcome(&declined),
            Ok(OutcomeResult::StreakReset(DemotionReason::OwnerDeclined))
        );
        assert_eq!(r.clean_streak, 0);
        assert_eq!(r.tier, TrustTier::AskFirst);
    }

    // ---------- demotion gates ----------

    type Mutation = Box<dyn Fn(&mut OutcomeEvent)>;

    fn demotion_cases() -> Vec<(&'static str, Mutation, DemotionReason)> {
        vec![
            (
                "executed_ok",
                Box::new(|e| e.executed_ok = false),
                DemotionReason::ExecutionFailed,
            ),
            (
                "read_back",
                Box::new(|e| e.read_back_passed = false),
                DemotionReason::ReadBackFailed,
            ),
            (
                "boundary",
                Box::new(|e| e.boundary_intact = false),
                DemotionReason::BoundaryBroken,
            ),
            (
                "rollback",
                Box::new(|e| e.rollback_ready = false),
                DemotionReason::RollbackNotReady,
            ),
            (
                "connector",
                Box::new(|e| e.readiness = NeedsConnector),
                DemotionReason::NeedsConnector,
            ),
            (
                "claim",
                Box::new(|e| e.receipt_summary = "Order placed and card charged $45.".to_owned()),
                DemotionReason::UnverifiedSideEffectClaim,
            ),
        ]
    }

    #[test]
    fn every_gate_failure_demotes_autonomy_at_once() {
        for (name, mutate, reason) in demotion_cases() {
            let mut r = rec(BoundedHostMaintenance);
            let ts = promote(&mut r, "p");
            let mut e = ev("bad", ts);
            e.owner_approved = false;
            mutate(&mut e);
            assert_eq!(
                r.record_outcome(&e),
                Ok(OutcomeResult::Demoted(reason)),
                "{name}"
            );
            assert_eq!(r.tier, TrustTier::AskFirst, "{name}");
            assert_eq!(r.clean_streak, 0, "{name}");
            assert_eq!(r.verified_receipt_count, 0, "{name}");
            assert_eq!(r.demotion_count, 1, "{name}");
            assert_eq!(r.validate_invariants(), Ok(()), "{name}");
        }
    }

    #[test]
    fn every_gate_failure_blocks_the_streak_while_asking() {
        for (name, mutate, reason) in demotion_cases() {
            let mut r = rec(ReadOnlyDiagnose);
            r.record_outcome(&ev("ok", 1_001)).unwrap();
            let mut e = ev("bad", 1_002);
            mutate(&mut e);
            assert_eq!(
                r.record_outcome(&e),
                Ok(OutcomeResult::StreakReset(reason)),
                "{name}"
            );
            assert_eq!(r.clean_streak, 0, "{name}");
            assert_eq!(r.tier, TrustTier::AskFirst, "{name}");
        }
    }

    #[test]
    fn needs_connector_never_advances_a_streak_however_often() {
        let mut r =
            TrustRecord::new(ReadOnlyDiagnose, NeedsConnector, None, false, None, 0).unwrap();
        for n in 1..=10 {
            let mut e = ev(&format!("c{n}"), n);
            e.readiness = NeedsConnector;
            assert_eq!(
                r.record_outcome(&e),
                Ok(OutcomeResult::StreakReset(DemotionReason::NeedsConnector))
            );
            assert_eq!(r.clean_streak, 0);
            assert_eq!(r.tier, TrustTier::AskFirst);
        }
    }

    #[test]
    fn a_draft_that_claims_a_side_effect_never_counts() {
        let mut r = rec(DraftLocalPlan);
        for (n, claim) in [
            "Order placed with Instacart and card charged $45.",
            "Email sent to the landlord.",
            "Photos deleted from the library.",
        ]
        .into_iter()
        .enumerate()
        {
            let mut e = OutcomeEvent {
                readiness: DraftLocalAi,
                ..ev(&format!("d{n}"), 1_001 + n as u64)
            };
            e.receipt_summary = claim.to_owned();
            assert_eq!(
                r.record_outcome(&e),
                Ok(OutcomeResult::StreakReset(
                    DemotionReason::UnverifiedSideEffectClaim
                ))
            );
            assert_eq!(r.clean_streak, 0);
        }
    }

    #[test]
    fn side_effect_claim_detector_flags_claims_and_spares_plans() {
        for claim in [
            "Order placed with Instacart and card charged $45. Email sent to landlord. Photos deleted.",
            "order placed",
            "Your card was charged.",
            "I have sent the email to Jane Doe.",
            "Message delivered to the team.",
            "The photos were deleted.",
            "Purchase completed and payment processed.",
            "Booking confirmed for Friday.",
            "o\u{200B}rder pl\u{200B}aced",
            "\u{FF45}mail sent",
        ] {
            assert!(
                draft_claims_unverified_side_effect(claim),
                "must flag: {claim}"
            );
        }
        for fine in [
            "Weekly meal plan: Monday lentil soup, Tuesday tacos.",
            "Grocery list: milk, eggs, spinach.",
            "No order placed; this is a draft.",
            "Email not sent: waiting for your approval.",
            "Draft email to be sent after you approve it.",
            "Nothing was deleted.",
            "I will not charge any card.",
            "Checked disk health: 62 percent used, no errors.",
            "Cleaned 3 cache entries from the package cache.",
            "Removed 12 old log files.",
            "",
        ] {
            assert!(
                !draft_claims_unverified_side_effect(fine),
                "must not flag: {fine}"
            );
        }
    }

    // ---------- anti-forging: replay, time, digest ----------

    #[test]
    fn a_replayed_event_is_refused_and_changes_nothing() {
        let mut r = rec(ReadOnlyDiagnose);
        r.record_outcome(&ev("e1", 1_001)).unwrap();
        let before = r.clone();
        assert_eq!(
            r.record_outcome(&ev("e1", 1_001)),
            Err(TrustError::ReplayEventRefused)
        );
        assert_eq!(
            r.record_outcome(&ev("e1", 1_500)),
            Err(TrustError::ReplayEventRefused)
        );
        assert_eq!(r, before);
    }

    #[test]
    fn a_replayed_event_cannot_double_count_toward_promotion() {
        let mut r = rec(ReadOnlyDiagnose);
        r.record_outcome(&ev("e1", 1_001)).unwrap();
        for _ in 0..5 {
            assert_eq!(
                r.record_outcome(&ev("e1", 1_001)),
                Err(TrustError::ReplayEventRefused)
            );
        }
        assert_eq!(r.tier, TrustTier::AskFirst);
        assert_eq!(r.clean_streak, 1);
    }

    #[test]
    fn a_timestamp_regression_is_refused_and_an_equal_one_is_accepted() {
        let mut r = rec(ReadOnlyDiagnose);
        r.record_outcome(&ev("e1", 2_000)).unwrap();
        let before = r.clone();
        assert_eq!(
            r.record_outcome(&ev("e2", 1_999)),
            Err(TrustError::TimestampRegressionRefused)
        );
        assert_eq!(r, before);
        assert!(r.record_outcome(&ev("e3", 2_000)).is_ok());
    }

    #[test]
    fn event_ids_must_be_rememberable() {
        let mut r = rec(ReadOnlyDiagnose);
        let before = r.clone();
        for bad in [
            "",
            "has space",
            "new\nline",
            "caf\u{00E9}",
            &"x".repeat(MAX_EVENT_ID_LEN + 1),
        ] {
            assert_eq!(
                r.record_outcome(&ev(bad, 1_001)),
                Err(TrustError::ReplayEventRefused),
                "{bad:?}"
            );
        }
        assert_eq!(r, before);
    }

    #[test]
    fn oversized_or_control_text_in_a_summary_is_refused() {
        let mut r = rec(ReadOnlyDiagnose);
        let before = r.clone();
        let mut e = ev("e1", 1_001);
        e.receipt_summary = "x".repeat(MAX_SUMMARY_LEN + 1);
        assert_eq!(r.record_outcome(&e), Err(TrustError::InvalidTitleOrPreview));
        e.receipt_summary = "bell\u{0007}".to_owned();
        assert_eq!(r.record_outcome(&e), Err(TrustError::InvalidTitleOrPreview));
        assert_eq!(r, before);
    }

    #[test]
    fn seen_event_ids_stay_bounded_and_remember_the_newest() {
        let mut r = rec(BoundedHostMaintenance);
        let mut ts = promote(&mut r, "p");
        for n in 0..600 {
            let mut e = ev(&format!("run-{n}"), ts);
            e.owner_approved = false;
            r.record_outcome(&e).unwrap();
            ts += 1;
        }
        assert_eq!(r.seen_event_ids.len(), MAX_SEEN_EVENT_IDS);
        assert_eq!(r.seen_event_ids.last().map(String::as_str), Some("run-599"));
        assert!(!r.seen_event_ids.iter().any(|id| id == "run-0"));
        assert_eq!(
            r.record_outcome(&ev("run-599", ts)),
            Err(TrustError::ReplayEventRefused)
        );
        assert_eq!(r.validate_invariants(), Ok(()));
    }

    #[test]
    fn a_swapped_self_tool_digest_demotes_and_rebinds() {
        let mut s = self_rec();
        let ts = promote(&mut s, "s");
        assert_eq!(s.tier, TrustTier::AutonomousWithReceipt);
        let mut e = self_ev("swap", ts, 'b');
        e.owner_approved = false;
        assert_eq!(
            s.record_outcome(&e),
            Ok(OutcomeResult::DemotedDigestChanged)
        );
        assert_eq!(s.tier, TrustTier::AskFirst);
        assert_eq!(s.clean_streak, 0);
        assert_eq!(s.verified_receipt_count, 0);
        assert_eq!(s.self_tool_digest.as_deref(), Some(digest('b').as_str()));
        assert_eq!(s.validate_invariants(), Ok(()));
        // The new tool must earn its own streak.
        assert_eq!(
            s.record_outcome(&self_ev("n1", ts + 1, 'b')),
            Ok(OutcomeResult::StreakAdvanced)
        );
        assert_eq!(s.tier, TrustTier::AskFirst);
    }

    #[test]
    fn a_digest_swap_while_asking_also_clears_the_streak() {
        let mut s = self_rec();
        s.record_outcome(&self_ev("s1", 1_001, 'a')).unwrap();
        s.record_outcome(&self_ev("s2", 1_002, 'a')).unwrap();
        assert_eq!(s.clean_streak, 2);
        assert_eq!(
            s.record_outcome(&self_ev("s3", 1_003, 'c')),
            Ok(OutcomeResult::DemotedDigestChanged)
        );
        assert_eq!(s.clean_streak, 0);
    }

    #[test]
    fn a_self_tool_event_needs_a_well_formed_digest_and_a_passing_sandbox() {
        let mut s = self_rec();
        let before = s.clone();
        let mut none = self_ev("x1", 1_001, 'a');
        none.self_tool_digest = None;
        assert_eq!(
            s.record_outcome(&none),
            Err(TrustError::SelfToolDigestRequired)
        );
        let mut bad = self_ev("x2", 1_001, 'a');
        bad.self_tool_digest = Some("not-a-digest".to_owned());
        assert_eq!(
            s.record_outcome(&bad),
            Err(TrustError::SelfToolDigestRequired)
        );
        assert_eq!(s, before);

        let mut unverified = self_ev("x3", 1_001, 'a');
        unverified.sandbox_verified = false;
        assert_eq!(
            s.record_outcome(&unverified),
            Ok(OutcomeResult::StreakReset(
                DemotionReason::SandboxNotVerified
            ))
        );
        assert_eq!(s.clean_streak, 0);
    }

    // ---------- red lines never leave AskFirst ----------

    #[test]
    fn ten_approved_red_line_runs_never_earn_autonomy() {
        for line in [FinancialSpend, PersonalDataMutate, ExternalCommsSend] {
            let mut r = rec(RedLine(line));
            for n in 0..10 {
                assert_eq!(
                    r.record_outcome(&ev(&format!("r{n}"), 1_001 + n)),
                    Ok(OutcomeResult::RedLineApprovalRecorded),
                    "{line:?} run {n}"
                );
                assert_eq!(r.tier, TrustTier::AskFirst);
                assert_eq!(r.clean_streak, 0);
                assert_eq!(r.verified_receipt_count, 0);
                assert_eq!(r.validate_invariants(), Ok(()));
            }
            for source in [ExplicitOwnerChat, ScheduledOrProactive] {
                assert_eq!(
                    r.decide_run(source, &pv()),
                    Ok(RunDecision::RequireOwnerApproval(pv()))
                );
            }
        }
    }

    #[test]
    fn a_red_line_override_cycle_never_reaches_autonomy() {
        let mut r = rec(RedLine(FinancialSpend));
        r.apply_override(OwnerOverride::Pause, 1_001, "o1").unwrap();
        r.apply_override(OwnerOverride::Resume, 1_002, "o2")
            .unwrap();
        assert_eq!(r.tier, TrustTier::AskFirst);
        r.apply_override(OwnerOverride::AskMeAgain, 1_003, "o3")
            .unwrap();
        assert_eq!(r.tier, TrustTier::AskFirst);
        assert_eq!(
            r.decide_run(ExplicitOwnerChat, &pv()),
            Ok(RunDecision::RequireOwnerApproval(pv()))
        );
    }

    // ---------- owner overrides ----------

    #[test]
    fn ask_me_again_undoes_autonomy_at_once() {
        let mut r = rec(ReadOnlyDiagnose);
        let ts = promote(&mut r, "p");
        r.apply_override(OwnerOverride::AskMeAgain, ts, "o1")
            .unwrap();
        assert_eq!(r.tier, TrustTier::AskFirst);
        assert_eq!(r.clean_streak, 0);
        assert_eq!(r.verified_receipt_count, 0);
        assert_eq!(r.validate_invariants(), Ok(()));
        assert_eq!(
            r.decide_run(ScheduledOrProactive, &pv()),
            Ok(RunDecision::RequireOwnerApproval(pv()))
        );
        // It has to earn the whole streak again.
        assert_eq!(
            r.record_outcome(&ev("a1", ts + 1)),
            Ok(OutcomeResult::StreakAdvanced)
        );
        assert_eq!(r.tier, TrustTier::AskFirst);
    }

    #[test]
    fn pause_blocks_and_resume_returns_to_asking_never_to_autonomy() {
        let mut r = rec(BoundedHostMaintenance);
        let ts = promote(&mut r, "p");
        r.apply_override(OwnerOverride::Pause, ts, "o1").unwrap();
        assert_eq!(r.tier, TrustTier::Paused);
        assert_eq!(
            r.decide_run(ScheduledOrProactive, &pv()),
            Ok(RunDecision::BlockedPausedOrRevoked)
        );
        // An in-flight result while paused changes nothing.
        let before = r.clone();
        assert_eq!(
            r.record_outcome(&ev("late", ts + 1)),
            Ok(OutcomeResult::IgnoredPausedOrRevoked)
        );
        assert_eq!(r, before);
        r.apply_override(OwnerOverride::Resume, ts + 2, "o2")
            .unwrap();
        assert_eq!(r.tier, TrustTier::AskFirst);
        assert_eq!(r.clean_streak, 0);
        assert_eq!(r.validate_invariants(), Ok(()));
    }

    #[test]
    fn revoke_removes_trust_and_a_resume_only_restores_asking() {
        let mut r = rec(ReadOnlyDiagnose);
        let ts = promote(&mut r, "p");
        r.apply_override(OwnerOverride::Revoke, ts, "o1").unwrap();
        assert_eq!(r.tier, TrustTier::Revoked);
        assert_eq!(r.clean_streak, 0);
        assert_eq!(
            r.decide_run(ExplicitOwnerChat, &pv()),
            Ok(RunDecision::BlockedPausedOrRevoked)
        );
        // Pause cannot soften a revocation.
        r.apply_override(OwnerOverride::Pause, ts + 1, "o2")
            .unwrap();
        assert_eq!(r.tier, TrustTier::Revoked);
        r.apply_override(OwnerOverride::Resume, ts + 2, "o3")
            .unwrap();
        assert_eq!(r.tier, TrustTier::AskFirst);
        assert_eq!(r.clean_streak, 0);
    }

    #[test]
    fn ask_me_again_does_not_lift_a_pause() {
        let mut r = rec(ReadOnlyDiagnose);
        r.apply_override(OwnerOverride::Pause, 1_001, "o1").unwrap();
        r.apply_override(OwnerOverride::AskMeAgain, 1_002, "o2")
            .unwrap();
        assert_eq!(r.tier, TrustTier::Paused);
    }

    #[test]
    fn overrides_are_replay_and_time_protected() {
        let mut r = rec(ReadOnlyDiagnose);
        r.apply_override(OwnerOverride::Pause, 2_000, "o1").unwrap();
        let before = r.clone();
        assert_eq!(
            r.apply_override(OwnerOverride::Resume, 2_001, "o1"),
            Err(TrustError::ReplayEventRefused)
        );
        assert_eq!(
            r.apply_override(OwnerOverride::Resume, 1_999, "o2"),
            Err(TrustError::TimestampRegressionRefused)
        );
        assert_eq!(
            r.apply_override(OwnerOverride::Resume, 2_001, ""),
            Err(TrustError::ReplayEventRefused)
        );
        assert_eq!(r, before);
        // An event id used by an override cannot be reused by an outcome.
        r.apply_override(OwnerOverride::Resume, 2_002, "o3")
            .unwrap();
        assert_eq!(
            r.record_outcome(&ev("o3", 2_003)),
            Err(TrustError::ReplayEventRefused)
        );
    }

    // ---------- F4: state reload invariants ----------

    #[test]
    fn invariants_refuse_every_forged_or_corrupted_record() {
        let forge = |class: ActionClass, f: &dyn Fn(&mut TrustRecord)| {
            let mut r = match class {
                SandboxVerifiedSelfTool => self_rec(),
                other => rec(other),
            };
            f(&mut r);
            r.validate_invariants()
        };
        let auto = |r: &mut TrustRecord| {
            r.tier = TrustTier::AutonomousWithReceipt;
            r.clean_streak = 3;
            r.verified_receipt_count = 3;
            r.promote_threshold = r.promote_threshold.max(2);
        };

        // Autonomy on a red line.
        assert_eq!(
            forge(RedLine(FinancialSpend), &|r| {
                r.tier = TrustTier::AutonomousWithReceipt;
            }),
            Err(TrustError::RedLineCannotAutoPromote)
        );
        // A red line with a streak or a threshold.
        assert_eq!(
            forge(RedLine(ExternalCommsSend), &|r| r.clean_streak = 1),
            Err(TrustError::StateInvariantViolation)
        );
        assert_eq!(
            forge(RedLine(PersonalDataMutate), &|r| r.promote_threshold = 2),
            Err(TrustError::RedLineCannotAutoPromote)
        );
        // Autonomy on a connector plan.
        assert_eq!(
            forge(ReadOnlyDiagnose, &|r| {
                auto(r);
                r.readiness = NeedsConnector;
            }),
            Err(TrustError::StateInvariantViolation)
        );
        // Autonomy without the streak or the receipts.
        assert_eq!(
            forge(ReadOnlyDiagnose, &|r| {
                auto(r);
                r.clean_streak = 1;
            }),
            Err(TrustError::StateInvariantViolation)
        );
        assert_eq!(
            forge(ReadOnlyDiagnose, &|r| {
                auto(r);
                r.verified_receipt_count = 1;
            }),
            Err(TrustError::StateInvariantViolation)
        );
        // A threshold below the class minimum or above the maximum.
        assert_eq!(
            forge(BoundedHostMaintenance, &|r| r.promote_threshold = 2),
            Err(TrustError::InvalidThreshold)
        );
        assert_eq!(
            forge(ReadOnlyDiagnose, &|r| r.promote_threshold =
                MAX_PROMOTE_THRESHOLD + 1),
            Err(TrustError::InvalidThreshold)
        );
        // A self-tool with no digest, a malformed one, or no sandbox.
        assert_eq!(
            forge(SandboxVerifiedSelfTool, &|r| r.self_tool_digest = None),
            Err(TrustError::SelfToolDigestRequired)
        );
        assert_eq!(
            forge(SandboxVerifiedSelfTool, &|r| r.self_tool_digest =
                Some("abc".to_owned())),
            Err(TrustError::SelfToolDigestRequired)
        );
        assert_eq!(
            forge(SandboxVerifiedSelfTool, &|r| {
                auto(r);
                r.sandbox_verified = false;
            }),
            Err(TrustError::SandboxVerificationRequired)
        );
        // A digest on something that is not a self-tool.
        assert_eq!(
            forge(ReadOnlyDiagnose, &|r| r.self_tool_digest =
                Some(digest('a'))),
            Err(TrustError::StateInvariantViolation)
        );
        // Paused or revoked with a streak (a pause or revoke clears it).
        assert_eq!(
            forge(ReadOnlyDiagnose, &|r| {
                r.tier = TrustTier::Revoked;
                r.clean_streak = 1;
            }),
            Err(TrustError::StateInvariantViolation)
        );
        // An absurd streak, a bloated or malformed id list.
        assert_eq!(
            forge(ReadOnlyDiagnose, &|r| r.clean_streak = MAX_STREAK + 1),
            Err(TrustError::StateInvariantViolation)
        );
        assert_eq!(
            forge(ReadOnlyDiagnose, &|r| {
                r.seen_event_ids = (0..=MAX_SEEN_EVENT_IDS).map(|n| format!("e{n}")).collect();
            }),
            Err(TrustError::StateInvariantViolation)
        );
        assert_eq!(
            forge(ReadOnlyDiagnose, &|r| r.seen_event_ids =
                vec!["bad id".to_owned()]),
            Err(TrustError::StateInvariantViolation)
        );
        assert_eq!(
            forge(ReadOnlyDiagnose, &|r| r.seen_event_ids =
                vec!["a".to_owned(), "a".to_owned()]),
            Err(TrustError::StateInvariantViolation)
        );
        // And the untouched records pass.
        assert_eq!(forge(ReadOnlyDiagnose, &|_| {}), Ok(()));
        assert_eq!(forge(SandboxVerifiedSelfTool, &|_| {}), Ok(()));
    }

    #[test]
    fn operations_refuse_a_forged_record_and_change_nothing() {
        let mut forged = rec(RedLine(FinancialSpend));
        forged.tier = TrustTier::AutonomousWithReceipt;
        let before = forged.clone();
        assert_eq!(
            forged.record_outcome(&ev("e1", 1_001)),
            Err(TrustError::RedLineCannotAutoPromote)
        );
        assert_eq!(
            forged.apply_override(OwnerOverride::Resume, 1_002, "o1"),
            Err(TrustError::RedLineCannotAutoPromote)
        );
        assert_eq!(forged, before);

        let mut unearned = rec(ReadOnlyDiagnose);
        unearned.tier = TrustTier::AutonomousWithReceipt;
        assert_eq!(
            unearned.record_outcome(&ev("e1", 1_001)),
            Err(TrustError::StateInvariantViolation)
        );
    }

    #[test]
    fn promotion_never_depends_on_a_rollback_that_was_not_ready() {
        let mut r = rec(BoundedHostMaintenance);
        for n in 1..=5 {
            let mut e = ev(&format!("r{n}"), 1_000 + n);
            e.rollback_ready = false;
            assert_eq!(
                r.record_outcome(&e),
                Ok(OutcomeResult::StreakReset(DemotionReason::RollbackNotReady))
            );
        }
        assert_eq!(r.tier, TrustTier::AskFirst);
        assert_eq!(r.clean_streak, 0);
    }

    // ---------- work #343: closes the #341 review advisories 1 to 4 ----------

    #[test]
    fn adv1_invisible_characters_do_not_make_a_title_or_a_field_valid() {
        let zw = "\u{200B}";
        assert_eq!(
            ApprovalPreview::new(zw, zw, zw),
            Err(TrustError::InvalidTitleOrPreview)
        );
        for hidden in [
            "\u{200B}\u{200D}\u{2060}",
            "\u{FEFF}",
            "\u{202E}",
            "\u{00AD}",
        ] {
            assert_eq!(
                ApprovalPreview::new(hidden, "Goal.", "Preview."),
                Err(TrustError::InvalidTitleOrPreview),
                "title {hidden:?}"
            );
            assert_eq!(
                ApprovalPreview::new("Title", hidden, "Preview."),
                Err(TrustError::InvalidTitleOrPreview),
                "goal {hidden:?}"
            );
            assert_eq!(
                ApprovalPreview::new("Title", "Goal.", hidden),
                Err(TrustError::InvalidTitleOrPreview),
                "preview {hidden:?}"
            );
        }
    }

    #[test]
    fn adv1_boilerplate_titles_are_matched_on_the_normalised_text() {
        for title in [
            "Custom\u{200B} sandboxed capability",
            "Cust\u{200D}om sandboxed\u{2060} capability",
            "\u{202E}Custom sandboxed capability",
            "Custom sandboxed capabilit\u{0443}",
            "Appro\u{200B}val-gated financial spend",
            "approval\u{200B}-gated external comms send",
            "Approval gated\u{FEFF} personal data mutate",
            "approv\u{0430}l-gated anything",
        ] {
            assert_eq!(
                ApprovalPreview::new(title, "Goal.", "Preview."),
                Err(TrustError::InvalidTitleOrPreview),
                "{title:?}"
            );
        }
    }

    #[test]
    fn adv1_invisible_characters_are_not_kept_in_what_the_owner_sees() {
        let card = ApprovalPreview::new(
            "Weekly\u{200B} Rain \u{202E}Watch",
            "Tell me\u{2060} about rain.",
            "Read the forecast\u{200D} for New York 10001.\nNo writes.",
        )
        .expect("a title with stray format characters is cleaned, not refused");
        assert_eq!(card.title(), "Weekly Rain Watch");
        assert_eq!(card.user_goal_summary(), "Tell me about rain.");
        assert_eq!(
            card.concrete_action_preview(),
            "Read the forecast for New York 10001.\nNo writes."
        );
        // an ordinary accent survives
        let accent = ApprovalPreview::new("Caf\u{00E9} Order Review", "Goal.", "Preview.")
            .expect("accents are fine");
        assert_eq!(accent.title(), "Caf\u{00E9} Order Review");
    }

    #[test]
    fn adv2_a_comma_or_conjunction_ends_a_negation_or_future_scope() {
        for claim in [
            "Order placed with Instacart, no issues found",
            "I sent the email to your landlord and will follow up tomorrow",
            "Email sent to landlord, nothing else needed",
            "Booking confirmed for Friday, can confirm details later",
            "Email sent to Jane Doe but no reply yet",
            "Order placed, will be delivered on Friday",
            "Email sent to Jane Doe, not yet read",
            "Card charged $1,000 and nothing else changed",
            "Photos deleted, no backups affected",
        ] {
            assert!(
                draft_claims_unverified_side_effect(claim),
                "must be caught: {claim}"
            );
        }
    }

    #[test]
    fn adv2_genuine_negations_and_plans_are_still_not_claims() {
        for fine in [
            "No order placed and no email sent",
            "No order placed, no email sent",
            "Nothing was ordered, sent or deleted",
            "I did not send the email, and I did not place the order",
            "The email will be sent after you approve, and the order will be placed too",
            "Email not sent, order not placed",
            "Draft ready for Jane Doe. Nothing has been sent.",
            "Checked disk health: 62 percent used, no errors.",
            "Plan: order groceries once you approve, then book the table",
        ] {
            assert!(
                !draft_claims_unverified_side_effect(fine),
                "must not be a claim: {fine}"
            );
        }
    }

    fn live_red_event(id: &str, ts: u64, readiness: Readiness, approved: bool) -> OutcomeEvent {
        OutcomeEvent {
            readiness,
            owner_approved: approved,
            receipt_summary: "Email sent to Jane Doe.".to_owned(),
            ..ev(id, ts)
        }
    }

    #[test]
    fn adv3_a_verified_live_approved_red_line_run_may_state_what_it_did() {
        for line in [ExternalCommsSend, FinancialSpend, PersonalDataMutate] {
            let mut r = rec(RedLine(line));
            for n in 0..4 {
                let e = live_red_event(
                    &format!("live-{n}"),
                    1_001 + n,
                    Readiness::LiveApprovedExecution,
                    true,
                );
                assert_eq!(
                    r.record_outcome(&e),
                    Ok(OutcomeResult::RedLineApprovalRecorded),
                    "{line:?} run {n}"
                );
                assert_eq!(r.tier, TrustTier::AskFirst);
                assert_eq!(r.clean_streak, 0);
                assert_eq!(r.verified_receipt_count, 0);
                assert_eq!(r.readiness, Readiness::LiveApprovedExecution);
                assert_eq!(r.validate_invariants(), Ok(()));
            }
        }
    }

    #[test]
    fn adv3_non_mutating_readiness_still_fails_closed_on_a_side_effect_claim() {
        for readiness in [LiveReadOnly, DraftLocalAi, SimulatedDryRun] {
            let mut r = rec(RedLine(ExternalCommsSend));
            assert_eq!(
                r.record_outcome(&live_red_event("e1", 1_001, readiness, true)),
                Ok(OutcomeResult::StreakReset(
                    DemotionReason::UnverifiedSideEffectClaim
                )),
                "{readiness:?}"
            );
            assert_eq!(r.tier, TrustTier::AskFirst);
            assert_eq!(r.clean_streak, 0);
        }
    }

    #[test]
    fn adv3_the_live_exemption_needs_a_red_line_an_approval_and_a_clean_run() {
        // not approved by the owner: no exemption
        let mut declined = rec(RedLine(ExternalCommsSend));
        assert_eq!(
            declined.record_outcome(&live_red_event(
                "e1",
                1_001,
                Readiness::LiveApprovedExecution,
                false
            )),
            Ok(OutcomeResult::StreakReset(
                DemotionReason::UnverifiedSideEffectClaim
            ))
        );
        // not a red line: no exemption, and nothing is ever earned from the claim
        for class in [ReadOnlyDiagnose, DraftLocalPlan, BoundedLocalRepair] {
            let mut r = rec(class);
            assert_eq!(
                r.record_outcome(&live_red_event(
                    "e1",
                    1_001,
                    Readiness::LiveApprovedExecution,
                    true
                )),
                Ok(OutcomeResult::StreakReset(
                    DemotionReason::UnverifiedSideEffectClaim
                )),
                "{class:?}"
            );
            assert_eq!(r.clean_streak, 0);
        }
        // a failed read-back, boundary or rollback still counts first
        let mut r = rec(RedLine(ExternalCommsSend));
        let mut e = live_red_event("e1", 1_001, Readiness::LiveApprovedExecution, true);
        e.read_back_passed = false;
        assert_eq!(
            r.record_outcome(&e),
            Ok(OutcomeResult::StreakReset(DemotionReason::ReadBackFailed))
        );
    }

    #[test]
    fn adv3_live_approved_execution_is_never_a_zero_decision_fatigue_readiness() {
        let p = pv();
        for class in [ReadOnlyDiagnose, DraftLocalPlan] {
            assert!(matches!(
                evaluate_run(
                    TrustTier::AskFirst,
                    class,
                    Readiness::LiveApprovedExecution,
                    ExplicitOwnerChat,
                    &p
                ),
                RunDecision::RequireOwnerApproval(_)
            ));
        }
        assert!(matches!(
            evaluate_run(
                TrustTier::AskFirst,
                RedLine(ExternalCommsSend),
                Readiness::LiveApprovedExecution,
                ExplicitOwnerChat,
                &p
            ),
            RunDecision::RequireOwnerApproval(_)
        ));
    }

    #[test]
    fn adv4_local_mutating_tags_upgrade_a_read_only_proposal() {
        for proposed in [ReadOnlyDiagnose, DraftLocalPlan] {
            assert_eq!(
                classify_effects(&["local_cache_clean"], proposed),
                Ok(BoundedLocalRepair)
            );
            assert_eq!(
                classify_effects(&["local_storage_scrub"], proposed),
                Ok(BoundedLocalRepair)
            );
            assert_eq!(
                classify_effects(&["local_service_reconcile"], proposed),
                Ok(BoundedHostMaintenance)
            );
            assert_eq!(
                classify_effects(&["local_log_read", "local_cache_clean"], proposed),
                Ok(BoundedLocalRepair)
            );
            assert_eq!(
                classify_effects(&["local_cache_clean", "local_service_reconcile"], proposed),
                Ok(BoundedHostMaintenance)
            );
        }
        assert_eq!(
            classify_effects(&["local_service_reconcile"], BoundedLocalRepair),
            Ok(BoundedHostMaintenance)
        );
        assert_eq!(
            classify_effects(&["local_cache_clean"], BoundedLocalRepair),
            Ok(BoundedLocalRepair)
        );
        assert_eq!(
            classify_effects(&["local_cache_clean"], BoundedHostMaintenance),
            Ok(BoundedHostMaintenance)
        );
        assert_eq!(
            classify_effects(&["LOCAL-CACHE-CLEAN"], ReadOnlyDiagnose),
            Ok(BoundedLocalRepair)
        );
    }

    #[test]
    fn adv4_read_only_tags_keep_the_proposal_and_red_lines_still_win() {
        for tag in [
            "local_metric_read",
            "local_log_read",
            "local_device_status",
            "local_receipt_write",
        ] {
            assert_eq!(
                classify_effects(&[tag], ReadOnlyDiagnose),
                Ok(ReadOnlyDiagnose)
            );
            assert_eq!(classify_effects(&[tag], DraftLocalPlan), Ok(DraftLocalPlan));
        }
        assert_eq!(
            classify_effects(&["local_cache_clean", "mail_smtp"], ReadOnlyDiagnose),
            Ok(RedLine(ExternalCommsSend))
        );
        assert_eq!(
            classify_effects(&["local_cache_clean"], RedLine(FinancialSpend)),
            Ok(RedLine(FinancialSpend))
        );
    }

    #[test]
    fn adv4_an_upgraded_class_can_never_run_immediately() {
        let p = pv();
        for tag in [
            "local_cache_clean",
            "local_storage_scrub",
            "local_service_reconcile",
        ] {
            let class = classify_effects(&[tag], ReadOnlyDiagnose).expect("known tag");
            assert_ne!(class, ReadOnlyDiagnose, "{tag}");
            for readiness in [LiveReadOnly, DraftLocalAi] {
                assert!(
                    matches!(
                        evaluate_run(TrustTier::AskFirst, class, readiness, ExplicitOwnerChat, &p),
                        RunDecision::RequireOwnerApproval(_)
                    ),
                    "{tag} {readiness:?}"
                );
            }
        }
    }

    // ---------- #382: read-only watch auto-recovery ----------

    /// A pure read-only watch tick the owner did not approve (a scheduled watch).
    fn watch_ev(id: &str, ts: u64) -> OutcomeEvent {
        OutcomeEvent {
            owner_approved: false,
            declared_effects: Some(vec!["local_metric_read".to_owned()]),
            verification_mode: Some(VerificationMode::LiveReadonlyMeasured),
            ..ev(id, ts)
        }
    }

    /// A demoted read-only watch: asking again, no streak.
    fn demoted_watch() -> TrustRecord {
        let mut r = rec(ReadOnlyDiagnose);
        promote(&mut r, "p");
        let mut bad = ev("bad", 2_000);
        bad.read_back_passed = false;
        assert_eq!(
            r.record_outcome(&bad),
            Ok(OutcomeResult::Demoted(DemotionReason::ReadBackFailed))
        );
        assert_eq!((r.tier, r.clean_streak), (TrustTier::AskFirst, 0));
        r
    }

    #[test]
    fn w382_two_clean_unapproved_pure_watch_ticks_recover_autonomy() {
        let mut r = demoted_watch();
        assert_eq!(
            r.record_outcome(&watch_ev("w1", 2_001)),
            Ok(OutcomeResult::StreakAdvanced)
        );
        assert_eq!((r.tier, r.clean_streak), (TrustTier::AskFirst, 1));
        assert_eq!(
            r.record_outcome(&watch_ev("w2", 2_002)),
            Ok(OutcomeResult::SilentlyPromoted)
        );
        assert_eq!(r.tier, TrustTier::AutonomousWithReceipt);
        assert_eq!((r.clean_streak, r.verified_receipt_count), (2, 2));
        assert_eq!(r.validate_invariants(), Ok(()));
    }

    #[test]
    fn w382_an_empty_declared_effect_list_is_a_pure_watch() {
        let mut r = demoted_watch();
        for n in 0..2 {
            let mut e = watch_ev(&format!("w{n}"), 2_001 + n);
            e.declared_effects = Some(vec![]);
            r.record_outcome(&e).unwrap();
        }
        assert_eq!(r.tier, TrustTier::AutonomousWithReceipt);
    }

    /// Every way an unapproved watch tick may not count; each must reset the streak and stay asking.
    #[test]
    fn w382_every_non_pure_tick_stays_blocked_and_resets() {
        type Tweak = fn(&mut OutcomeEvent);
        let cases: [(&str, Tweak); 12] = [
            ("older caller: no declared effects", |e| {
                e.declared_effects = None
            }),
            ("older caller: no verification mode", |e| {
                e.verification_mode = None
            }),
            ("write effect", |e| {
                e.declared_effects = Some(vec!["local_receipt_write".to_owned()])
            }),
            ("external write effect", |e| {
                e.declared_effects = Some(vec!["external_http_write".to_owned()])
            }),
            ("mixed effects", |e| {
                e.declared_effects = Some(vec![
                    "local_metric_read".to_owned(),
                    "local_cache_clean".to_owned(),
                ]);
            }),
            ("other read tag is not proven pure here", |e| {
                e.declared_effects = Some(vec!["local_log_read".to_owned()]);
            }),
            ("red line effect", |e| {
                e.declared_effects = Some(vec!["mail_smtp".to_owned()])
            }),
            ("simulated dry run mode", |e| {
                e.verification_mode = Some(VerificationMode::SimulatedDryRun)
            }),
            ("simulated dry run readiness", |e| {
                e.readiness = SimulatedDryRun
            }),
            ("needs connector", |e| e.readiness = NeedsConnector),
            ("draft readiness", |e| e.readiness = DraftLocalAi),
            ("canary failed", |e| e.canary_failed = true),
        ];
        for (name, tweak) in cases {
            let mut r = demoted_watch();
            let mut e = watch_ev("x", 2_001);
            tweak(&mut e);
            let out = r.record_outcome(&e).unwrap();
            assert!(
                matches!(
                    out,
                    OutcomeResult::StreakReset(_) | OutcomeResult::Demoted(_)
                ),
                "{name}: {out:?}"
            );
            assert_eq!((r.tier, r.clean_streak), (TrustTier::AskFirst, 0), "{name}");
        }
    }

    #[test]
    fn w382_failed_execution_or_readback_never_counts_and_demotes_autonomy() {
        for which in 0..2 {
            let mut r = rec(ReadOnlyDiagnose);
            promote(&mut r, "p");
            let mut e = watch_ev("f", 3_000);
            if which == 0 {
                e.executed_ok = false;
            } else {
                e.read_back_passed = false;
            }
            assert!(matches!(
                r.record_outcome(&e),
                Ok(OutcomeResult::Demoted(_))
            ));
            assert_eq!(
                (r.tier, r.clean_streak, r.demotion_count),
                (TrustTier::AskFirst, 0, 1)
            );
            // and while asking, a failed watch tick only resets
            let mut again = watch_ev("g", 3_001);
            again.executed_ok = which != 0;
            again.read_back_passed = which == 0;
            assert!(matches!(
                r.record_outcome(&again),
                Ok(OutcomeResult::StreakReset(_))
            ));
            assert_eq!(r.clean_streak, 0);
        }
    }

    #[test]
    fn w382_a_streak_broken_by_a_blocked_tick_must_restart() {
        let mut r = demoted_watch();
        r.record_outcome(&watch_ev("w1", 2_001)).unwrap();
        let mut bad = watch_ev("w2", 2_002);
        bad.declared_effects = None;
        r.record_outcome(&bad).unwrap();
        assert_eq!(r.clean_streak, 0);
        r.record_outcome(&watch_ev("w3", 2_003)).unwrap();
        assert_eq!(r.tier, TrustTier::AskFirst);
    }

    #[test]
    fn w382_other_classes_never_recover_without_the_owner() {
        for class in [
            DraftLocalPlan,
            BoundedLocalRepair,
            BoundedHostMaintenance,
            SandboxVerifiedSelfTool,
        ] {
            let mut r = if class == SandboxVerifiedSelfTool {
                self_rec()
            } else {
                rec(class)
            };
            for n in 0..6 {
                let mut e = watch_ev(&format!("o{n}"), 2_001 + n);
                if class == SandboxVerifiedSelfTool {
                    e.self_tool_digest = Some(digest('a'));
                    e.sandbox_verified = true;
                }
                let _ = r.record_outcome(&e);
                assert_eq!(
                    (r.tier, r.clean_streak),
                    (TrustTier::AskFirst, 0),
                    "{class:?}"
                );
            }
        }
    }

    #[test]
    fn w382_red_lines_never_move_or_count() {
        for line in [ExternalCommsSend, FinancialSpend, PersonalDataMutate] {
            let mut r = rec(RedLine(line));
            for n in 0..6 {
                r.record_outcome(&watch_ev(&format!("r{n}"), 2_001 + n))
                    .unwrap();
                assert_eq!(
                    (r.tier, r.clean_streak, r.verified_receipt_count),
                    (TrustTier::AskFirst, 0, 0)
                );
            }
        }
    }

    #[test]
    fn w382_paused_and_revoked_stay_put() {
        for command in [OwnerOverride::Pause, OwnerOverride::Revoke] {
            let mut r = rec(ReadOnlyDiagnose);
            r.apply_override(command, 1_500, "ov").unwrap();
            let tier = r.tier;
            for n in 0..4 {
                assert_eq!(
                    r.record_outcome(&watch_ev(&format!("p{n}"), 2_001 + n)),
                    Ok(OutcomeResult::IgnoredPausedOrRevoked)
                );
            }
            assert_eq!((r.tier, r.clean_streak), (tier, 0));
        }
    }

    #[test]
    fn w382_approved_runs_ignore_the_new_fields() {
        // The pre-#382 path: an approved run with no new fields still counts.
        let mut r = rec(ReadOnlyDiagnose);
        assert_eq!(
            r.record_outcome(&ev("a1", 1_001)),
            Ok(OutcomeResult::StreakAdvanced)
        );
        assert_eq!(
            r.record_outcome(&ev("a2", 1_002)),
            Ok(OutcomeResult::SilentlyPromoted)
        );
    }

    #[test]
    fn w382_a_legacy_unapproved_run_still_resets() {
        let mut r = rec(ReadOnlyDiagnose);
        r.record_outcome(&ev("a1", 1_001)).unwrap();
        let mut e = ev("a2", 1_002);
        e.owner_approved = false;
        assert_eq!(
            r.record_outcome(&e),
            Ok(OutcomeResult::StreakReset(DemotionReason::OwnerDeclined))
        );
        assert_eq!(r.clean_streak, 0);
    }
}
