//! Whether a closure may be written over an occurrence's current state: the pure guard the
//! persistence slice runs before it appends an `occurrence_closed` record.

use super::log::LogRecord;
use super::view::{OccurrenceView, View};
use super::vocab::{OccurrenceState, ReasonCode, RecordKind, Refusal, Refused};

/// The evidence about one occurrence a closure is judged against, read from its records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CloseEvidence {
    /// An effect may have happened (B1): a fenced token, or an informational attempt not
    /// explicitly answered with a failure.
    pub unproven_attempt: bool,
    /// Any effect was attempted.
    pub attempted: bool,
    /// Any effect was confirmed, including a reconciled read back.
    pub confirmed: bool,
    /// A fenced token was rejected (someone else holds a newer one).
    pub rejected: bool,
    /// A fresh, valid source check was written.
    pub fresh_check: bool,
}

impl CloseEvidence {
    /// The evidence in the records of one occurrence (both logs; any order). Unproven
    /// attempts are judged exactly as the view judges them.
    #[must_use]
    pub fn from_records<'a>(records: impl IntoIterator<Item = &'a LogRecord>) -> Self {
        let owned: Vec<LogRecord> = records.into_iter().cloned().collect();
        let view = View::fold(&[&owned], None);
        let mut out = Self {
            unproven_attempt: view.occ.values().any(OccurrenceView::has_unproven_attempt),
            ..Self::default()
        };
        for rec in &owned {
            match rec.kind {
                RecordKind::EffectAttempted => out.attempted = true,
                RecordKind::EffectConfirmed => out.confirmed = true,
                RecordKind::EffectRejected => out.rejected = true,
                RecordKind::SourceCheck if rec.get("status").eq_text("ok") => {
                    out.fresh_check = true
                }
                _ => {}
            }
        }
        out
    }
}

/// Whether a closure `(proposed, reason)` may be appended over the occurrence's current merged
/// state (`None`: open). The rules, each a refusal code:
///
/// 1. `bad_closure`: the pair is not one of the 20 closure pairs.
/// 2. `closure_lowers_rank`: the strongest evidence wins, so a closure never lowers the rank.
/// 3. `unproven_attempt`: an occurrence whose effect may have happened is never closed
///    `missed_and_reported`, nor `skipped_with_reason` / `revoked` (invariant 3, B1).
/// 4. `closure_without_evidence`: `done` needs a confirmed effect, or a fresh check for
///    `fresh_check` and `takeover_late`; `fenced_out` needs a rejected token.
/// 5. `pending_needs_evidence`: `pending_or_unknown` is never rewritten without new positive
///    evidence. Above it only `done` (rule 4), `fenced_out` (rule 4), or an owner-certain miss
///    with no attempt at all (`never_started_past_window`, `no_attempt_past_window`) may stand.
///
/// # Errors
/// The first rule that refuses.
pub fn may_close(
    current: Option<OccurrenceState>,
    proposed: OccurrenceState,
    reason: ReasonCode,
    evidence: &CloseEvidence,
) -> Refused<()> {
    if reason.closure_state() != Some(proposed) {
        return Err(Refusal::new("bad_closure"));
    }
    if current.is_some_and(|c| proposed.rank() < c.rank()) {
        return Err(Refusal::new("closure_lowers_rank"));
    }
    let coerced = match proposed {
        OccurrenceState::MissedAndReported => evidence.unproven_attempt || evidence.attempted,
        OccurrenceState::SkippedWithReason => {
            reason == ReasonCode::Revoked && evidence.unproven_attempt
        }
        _ => false,
    };
    if coerced {
        return Err(Refusal::new("unproven_attempt"));
    }
    let supported = match (proposed, reason) {
        (OccurrenceState::Done, ReasonCode::FreshCheck | ReasonCode::TakeoverLate) => {
            evidence.confirmed || evidence.fresh_check
        }
        (OccurrenceState::Done, _) => evidence.confirmed,
        (OccurrenceState::SkippedWithReason, ReasonCode::FencedOut) => evidence.rejected,
        _ => true,
    };
    if !supported {
        return Err(Refusal::new("closure_without_evidence"));
    }
    let upgrade = current == Some(OccurrenceState::PendingOrUnknown)
        && proposed != OccurrenceState::PendingOrUnknown;
    let upgrade_ok = matches!(
        (proposed, reason),
        (OccurrenceState::Done, _)
            | (OccurrenceState::SkippedWithReason, ReasonCode::FencedOut)
            | (
                OccurrenceState::MissedAndReported,
                ReasonCode::NeverStartedPastWindow | ReasonCode::NoAttemptPastWindow,
            )
    );
    if upgrade && !upgrade_ok {
        return Err(Refusal::new("pending_needs_evidence"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: CloseEvidence = CloseEvidence {
        unproven_attempt: false,
        attempted: false,
        confirmed: false,
        rejected: false,
        fresh_check: false,
    };

    #[test]
    fn closures_never_lower_rank_and_never_coerce() {
        use OccurrenceState::{Done, MissedAndReported, PendingOrUnknown, SkippedWithReason};
        let confirmed = CloseEvidence {
            confirmed: true,
            ..NONE
        };
        assert_eq!(
            may_close(None, Done, ReasonCode::Confirmed, &confirmed),
            Ok(())
        );
        assert_eq!(
            may_close(None, Done, ReasonCode::Confirmed, &NONE),
            Err(Refusal::new("closure_without_evidence"))
        );
        assert_eq!(
            may_close(None, Done, ReasonCode::Revoked, &confirmed),
            Err(Refusal::new("bad_closure"))
        );
        assert_eq!(
            may_close(
                Some(Done),
                PendingOrUnknown,
                ReasonCode::StartedUnconfirmed,
                &NONE
            ),
            Err(Refusal::new("closure_lowers_rank"))
        );
        let unproven = CloseEvidence {
            unproven_attempt: true,
            attempted: true,
            ..NONE
        };
        assert_eq!(
            may_close(None, SkippedWithReason, ReasonCode::Revoked, &unproven),
            Err(Refusal::new("unproven_attempt"))
        );
        assert_eq!(
            may_close(
                None,
                MissedAndReported,
                ReasonCode::OwnerHealthyNoIntent,
                &unproven
            ),
            Err(Refusal::new("unproven_attempt"))
        );
        assert_eq!(
            may_close(
                Some(PendingOrUnknown),
                SkippedWithReason,
                ReasonCode::Revoked,
                &NONE
            ),
            Err(Refusal::new("pending_needs_evidence"))
        );
        assert_eq!(
            may_close(
                Some(PendingOrUnknown),
                MissedAndReported,
                ReasonCode::OwnerHealthyNoIntent,
                &NONE
            ),
            Err(Refusal::new("pending_needs_evidence"))
        );
        assert_eq!(
            may_close(
                Some(PendingOrUnknown),
                MissedAndReported,
                ReasonCode::NeverStartedPastWindow,
                &NONE
            ),
            Ok(())
        );
        assert_eq!(
            may_close(
                Some(PendingOrUnknown),
                Done,
                ReasonCode::ReconciledApplied,
                &confirmed
            ),
            Ok(())
        );
        assert_eq!(
            may_close(
                Some(PendingOrUnknown),
                PendingOrUnknown,
                ReasonCode::RevokedInFlight,
                &unproven
            ),
            Ok(())
        );
    }
}
