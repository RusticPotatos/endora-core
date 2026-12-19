-- Schema step 13 (migrate_responsibilities): two new STRICT tables, eight triggers, one index.
-- Nothing else: no existing table, column, trigger or row is touched. Every statement is
-- IF NOT EXISTS, so the step is safe on a file that already has what it adds. Closed lists are
-- the certified work #272 contract (RESPONSIBILITY-SRE-SPEC.md b0e2715c, responsibility_sre.py
-- 14e34758). Times are milliseconds; the contract's seconds are stored as whole-second ms.
CREATE TABLE IF NOT EXISTS responsibilities (
  id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 40 AND id GLOB '[a-z]*' AND id NOT GLOB '*[^a-z0-9-]*'),
  owner_node TEXT NOT NULL CHECK (owner_node IN ('node-primary','node-watchdog')),
  watchdog_node TEXT NOT NULL CHECK (watchdog_node IN ('node-primary','node-watchdog')),
  first_epoch_ms INTEGER NOT NULL CHECK (first_epoch_ms BETWEEN 0 AND 100000000000000 AND first_epoch_ms % 1000 = 0),
  cadence_ms INTEGER NOT NULL CHECK (cadence_ms BETWEEN 1000 AND 10000000000 AND cadence_ms % 1000 = 0),
  window_ms INTEGER NOT NULL CHECK (window_ms BETWEEN 1000 AND 10000000000 AND window_ms % 1000 = 0),
  effect_class TEXT NOT NULL CHECK (effect_class IN ('idempotent_informational','fenced_consequential')),
  max_fault_duplicate_bound INTEGER NOT NULL CHECK (max_fault_duplicate_bound BETWEEN 0 AND 100),
  takeover_allowed INTEGER NOT NULL CHECK (takeover_allowed IN (0,1)),
  slo_coverage_permille INTEGER NOT NULL CHECK (slo_coverage_permille BETWEEN 0 AND 1000),
  slo_freshness_max_ms INTEGER NOT NULL CHECK (slo_freshness_max_ms >= 1000 AND slo_freshness_max_ms % 1000 = 0),
  slo_missed_run_budget INTEGER NOT NULL CHECK (slo_missed_run_budget >= 0),
  params TEXT NOT NULL CHECK (length(params) <= 2048 AND json_valid(params) AND json_type(params) = 'object'),
  created_ms INTEGER NOT NULL CHECK (created_ms >= 0),
  revoked_ms INTEGER CHECK (revoked_ms IS NULL OR revoked_ms >= created_ms),
  CHECK (owner_node <> watchdog_node),
  CHECK (window_ms <= cadence_ms),
  CHECK (effect_class <> 'fenced_consequential' OR max_fault_duplicate_bound = 0)) STRICT;
CREATE TRIGGER IF NOT EXISTS responsibilities_revoke_once BEFORE UPDATE ON responsibilities
  WHEN NOT (OLD.revoked_ms IS NULL AND NEW.revoked_ms IS NOT NULL
    AND NEW.id IS OLD.id AND NEW.owner_node IS OLD.owner_node AND NEW.watchdog_node IS OLD.watchdog_node
    AND NEW.first_epoch_ms IS OLD.first_epoch_ms AND NEW.cadence_ms IS OLD.cadence_ms
    AND NEW.window_ms IS OLD.window_ms AND NEW.effect_class IS OLD.effect_class
    AND NEW.max_fault_duplicate_bound IS OLD.max_fault_duplicate_bound
    AND NEW.takeover_allowed IS OLD.takeover_allowed
    AND NEW.slo_coverage_permille IS OLD.slo_coverage_permille
    AND NEW.slo_freshness_max_ms IS OLD.slo_freshness_max_ms
    AND NEW.slo_missed_run_budget IS OLD.slo_missed_run_budget
    AND NEW.params IS OLD.params AND NEW.created_ms IS OLD.created_ms)
  BEGIN SELECT RAISE(ABORT, 'a responsibility changes once: revoked_ms is set from NULL, nothing else'); END;
CREATE TRIGGER IF NOT EXISTS responsibilities_no_removal BEFORE DELETE ON responsibilities
  BEGIN SELECT RAISE(ABORT, 'responsibilities are never removed'); END;
CREATE TRIGGER IF NOT EXISTS responsibilities_no_replace BEFORE INSERT ON responsibilities
  WHEN EXISTS (SELECT 1 FROM responsibilities WHERE id = NEW.id)
  BEGIN SELECT RAISE(ABORT, 'responsibilities are never replaced'); END;
CREATE TABLE IF NOT EXISTS responsibility_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  node TEXT NOT NULL CHECK (node IN ('node-primary','node-watchdog')),
  responsibility_id TEXT REFERENCES responsibilities(id) ON DELETE RESTRICT,
  occurrence_id TEXT,
  scheduled_ms INTEGER CHECK (scheduled_ms IS NULL OR (scheduled_ms BETWEEN 0 AND 999999999999000 AND scheduled_ms % 1000 = 0)),
  kind TEXT NOT NULL CHECK (kind IN ('intent_written','effect_attempted','effect_confirmed','effect_failed',
    'effect_rejected','occurrence_closed','heartbeat','source_check','escalation','missed_detected',
    'coverage_note','downtime_gap','repair_requested','reconcile_note')),
  state TEXT CHECK (state IS NULL OR state IN ('done','skipped_with_reason','missed_and_reported','pending_or_unknown')),
  reason TEXT CHECK (reason IS NULL OR reason IN (
    'confirmed','takeover_late','fresh_check','reconciled_applied',
    'revoked','fenced_out',
    'never_started_past_window','owner_healthy_no_intent','no_attempt_past_window',
    'revoked_in_flight','owner_unobserved','started_unconfirmed','source_unreachable','source_schema_drift',
    'source_stale','source_unknown','delivery_failed','delivery_unconfirmed','rejected_unapplied',
    'target_unreachable',
    'source_unknown_streak','reconcile_exhausted','delivery_exhausted',
    'unreachable','schema_drift','stale','stale_token')),
  dedupe_key TEXT CHECK (dedupe_key IS NULL OR length(dedupe_key) BETWEEN 1 AND 128),
  fence_token INTEGER CHECK (fence_token IS NULL OR fence_token >= 1),
  detail TEXT NOT NULL DEFAULT '{}' CHECK (length(detail) <= 2048 AND json_valid(detail) AND json_type(detail) = 'object'),
  at_ms INTEGER NOT NULL CHECK (at_ms >= 0),
  CHECK ((kind IN ('heartbeat','coverage_note','downtime_gap')) = (responsibility_id IS NULL)),
  CHECK ((responsibility_id IS NULL) = (occurrence_id IS NULL) AND (occurrence_id IS NULL) = (scheduled_ms IS NULL)),
  CHECK (scheduled_ms IS NULL OR occurrence_id = responsibility_id || '@' || (scheduled_ms / 1000)),
  CHECK ((kind = 'occurrence_closed') = (state IS NOT NULL)),
  CHECK (state IS NULL
    OR (state = 'done' AND coalesce(reason, '') IN ('confirmed','takeover_late','fresh_check','reconciled_applied'))
    OR (state = 'skipped_with_reason' AND coalesce(reason, '') IN ('revoked','fenced_out'))
    OR (state = 'missed_and_reported' AND coalesce(reason, '') IN ('never_started_past_window',
      'owner_healthy_no_intent','no_attempt_past_window'))
    OR (state = 'pending_or_unknown' AND coalesce(reason, '') IN ('revoked_in_flight','owner_unobserved',
      'started_unconfirmed','source_unreachable','source_schema_drift','source_stale','source_unknown',
      'delivery_failed','delivery_unconfirmed','rejected_unapplied','target_unreachable'))),
  CHECK (CASE kind
    WHEN 'occurrence_closed' THEN reason IS NOT NULL
    WHEN 'escalation' THEN coalesce(reason, '') IN ('revoked_in_flight','source_unknown_streak',
      'reconcile_exhausted','delivery_exhausted','rejected_unapplied','target_unreachable')
    WHEN 'source_check' THEN reason IS NULL OR reason IN ('unreachable','schema_drift','stale')
    WHEN 'repair_requested' THEN coalesce(reason, '') = 'schema_drift'
    WHEN 'effect_rejected' THEN coalesce(reason, '') = 'stale_token'
    ELSE reason IS NULL END)) STRICT;
CREATE INDEX IF NOT EXISTS responsibility_log_by_occurrence
  ON responsibility_log (responsibility_id, scheduled_ms, seq);
CREATE TRIGGER IF NOT EXISTS responsibility_log_no_change BEFORE UPDATE ON responsibility_log
  BEGIN SELECT RAISE(ABORT, 'the responsibility log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS responsibility_log_no_removal BEFORE DELETE ON responsibility_log
  BEGIN SELECT RAISE(ABORT, 'the responsibility log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS responsibility_log_no_replace BEFORE INSERT ON responsibility_log
  WHEN EXISTS (SELECT 1 FROM responsibility_log WHERE seq = NEW.seq)
  BEGIN SELECT RAISE(ABORT, 'the responsibility log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS responsibility_log_on_schedule BEFORE INSERT ON responsibility_log
  WHEN NEW.scheduled_ms IS NOT NULL AND EXISTS (SELECT 1 FROM responsibilities r
    WHERE r.id = NEW.responsibility_id
      AND (NEW.scheduled_ms < r.first_epoch_ms OR (NEW.scheduled_ms - r.first_epoch_ms) % r.cadence_ms <> 0
        OR (r.revoked_ms IS NOT NULL AND NEW.scheduled_ms >= r.revoked_ms)))
  BEGIN SELECT RAISE(ABORT, 'not an occurrence on this responsibility''s schedule'); END;
CREATE TRIGGER IF NOT EXISTS responsibility_log_no_effect_after_revoke BEFORE INSERT ON responsibility_log
  WHEN NEW.kind IN ('intent_written','effect_attempted') AND EXISTS (SELECT 1 FROM responsibilities r
    WHERE r.id = NEW.responsibility_id AND r.revoked_ms IS NOT NULL AND NEW.at_ms >= r.revoked_ms)
  BEGIN SELECT RAISE(ABORT, 'no new effect after revocation'); END;
