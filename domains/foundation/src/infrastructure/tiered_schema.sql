-- Schema step 16 (migrate_tiered_escalation), work #304 Slice 7d: five new STRICT tables, 28 triggers, 3 indexes.
-- Additive only: no existing table, column, trigger or row of step 13 (or of step 15 of #300, when merged) is touched.
-- Every statement is guarded, so the step is safe on a file that already has what it adds. It needs step 13
-- (responsibilities) and nothing from step 15. Times are milliseconds. Cloud units are whole integers.
-- The tables hold what the closed responsibility log cannot: the registered deterministic guards (the amortized
-- intelligence), the single-use owner authorizations for a frontier call, one durable row per model call (written
-- BEFORE the call), one final outcome per incident, and the durable intent of a handoff to the fenced runtime.
-- The triggers make the store itself refuse what the contract forbids: a frontier call with no consumed authorization
-- bound to the same packet and the same cap, a local call that carries a token or a cloud cap, an authorization
-- born consumed or consumed after it expired, a guard from a frontier tier with no verified zero-call replay, an
-- outcome claiming Tier 0 with a model call, a replayed or replaced row, any removal, and a second submit of one job.
-- Rev 2 (audit REVIEW-NEON-R304.md B2 to B4, N5) adds: a guard that came from a model never silences a failure
-- (on_fail is escalate); an adoption or a verified frontier outcome joins its call and its guard on the SAME responsibility
-- and class (and the guard's tier); an accepted call never used more than its cap; a frontier guard needs an ACCEPTED
-- frontier call for its packet, class and responsibility; fail closed is never verified and a local tier never carries
-- cloud units; a local call carries no packet digest; retired_by has the shape of a guard id; and no fenced job intent is
-- written for a revoked responsibility (no new effect after revocation, as in step 13).
-- Every unique key has a BEFORE INSERT guard (the lesson of #300 finding B1): SQLite resolves REPLACE by deleting the
-- losing row WITHOUT firing a DELETE trigger while recursive_triggers is off, so INSERT OR REPLACE would otherwise
-- rewrite a spent authorization or a registered guard. The unique constraint stays as a second wall.
CREATE TABLE IF NOT EXISTS tier_guards (
  guard_id TEXT PRIMARY KEY CHECK (length(guard_id) BETWEEN 1 AND 64 AND guard_id NOT GLOB '*[^a-z0-9-]*'),
  responsibility_id TEXT NOT NULL REFERENCES responsibilities(id) ON DELETE RESTRICT,
  class_sig TEXT NOT NULL CHECK (length(class_sig) = 64 AND class_sig NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL CHECK (kind IN ('required_fields','bounded_range','field_rename_map','value_map')),
  rule TEXT NOT NULL CHECK (length(rule) <= 2048 AND json_valid(rule) AND json_type(rule) = 'object'),
  entries INTEGER NOT NULL CHECK (entries BETWEEN 1 AND 64),
  source_tier INTEGER NOT NULL CHECK (source_tier IN (0,1,2)),
  packet_sha256 TEXT CHECK (packet_sha256 IS NULL OR (length(packet_sha256) = 64 AND packet_sha256 NOT GLOB '*[^0-9a-f]*')),
  replay_ok INTEGER NOT NULL CHECK (replay_ok IN (0,1)),
  replay_model_calls INTEGER NOT NULL CHECK (replay_model_calls = 0),
  registered_ms INTEGER NOT NULL CHECK (registered_ms >= 0),
  retired_ms INTEGER CHECK (retired_ms IS NULL OR retired_ms >= registered_ms),
  retired_by TEXT,
  CHECK (source_tier = 0 OR replay_ok = 1),
  CHECK (source_tier <> 2 OR packet_sha256 IS NOT NULL),
  CHECK (source_tier = 0 OR json_extract(rule, '$.on_fail') IS NULL OR json_extract(rule, '$.on_fail') = 'escalate'),
  CHECK (retired_by IS NULL OR (length(retired_by) BETWEEN 1 AND 64 AND retired_by NOT GLOB '*[^a-z0-9-]*')),
  CHECK ((retired_ms IS NULL) = (retired_by IS NULL))) STRICT;
CREATE INDEX IF NOT EXISTS tier_guards_by_class ON tier_guards (responsibility_id, class_sig);
CREATE TRIGGER IF NOT EXISTS tier_guards_no_replace BEFORE INSERT ON tier_guards
  WHEN EXISTS (SELECT 1 FROM tier_guards WHERE guard_id = NEW.guard_id)
  BEGIN SELECT RAISE(ABORT, 'guards are never replaced'); END;
CREATE TRIGGER IF NOT EXISTS tier_guards_born_active BEFORE INSERT ON tier_guards
  WHEN NEW.retired_ms IS NOT NULL OR NEW.retired_by IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'a guard is born active'); END;
CREATE TRIGGER IF NOT EXISTS tier_guards_frontier_needs_authorization BEFORE INSERT ON tier_guards
  WHEN NEW.source_tier = 2 AND NOT EXISTS (SELECT 1 FROM tier_authorizations a
    WHERE a.packet_sha256 = NEW.packet_sha256 AND a.responsibility_id = NEW.responsibility_id
      AND a.consumed_ms IS NOT NULL)
  BEGIN SELECT RAISE(ABORT, 'a frontier guard needs a consumed authorization for its packet'); END;
CREATE TRIGGER IF NOT EXISTS tier_guards_frontier_needs_accepted_call BEFORE INSERT ON tier_guards
  WHEN NEW.source_tier = 2 AND NOT EXISTS (SELECT 1 FROM tier_calls c
    WHERE c.tier = 2 AND c.outcome = 'accepted' AND c.packet_sha256 = NEW.packet_sha256
      AND c.responsibility_id = NEW.responsibility_id AND c.class_sig = NEW.class_sig)
  BEGIN SELECT RAISE(ABORT, 'a frontier guard needs an accepted frontier call for its packet, class and responsibility'); END;
CREATE TRIGGER IF NOT EXISTS tier_guards_retire_once BEFORE UPDATE ON tier_guards
  WHEN NOT (OLD.retired_ms IS NULL AND NEW.retired_ms IS NOT NULL AND NEW.retired_by IS NOT NULL
    AND NEW.guard_id IS OLD.guard_id AND NEW.responsibility_id IS OLD.responsibility_id
    AND NEW.class_sig IS OLD.class_sig AND NEW.kind IS OLD.kind AND NEW.rule IS OLD.rule
    AND NEW.entries IS OLD.entries AND NEW.source_tier IS OLD.source_tier
    AND NEW.packet_sha256 IS OLD.packet_sha256 AND NEW.replay_ok IS OLD.replay_ok
    AND NEW.replay_model_calls IS OLD.replay_model_calls AND NEW.registered_ms IS OLD.registered_ms)
  BEGIN SELECT RAISE(ABORT, 'a guard changes once: it is retired, nothing else'); END;
CREATE TRIGGER IF NOT EXISTS tier_guards_no_removal BEFORE DELETE ON tier_guards
  BEGIN SELECT RAISE(ABORT, 'guards are never removed'); END;
CREATE TABLE IF NOT EXISTS tier_authorizations (
  token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
  responsibility_id TEXT NOT NULL REFERENCES responsibilities(id) ON DELETE RESTRICT,
  packet_sha256 TEXT NOT NULL CHECK (length(packet_sha256) = 64 AND packet_sha256 NOT GLOB '*[^0-9a-f]*'),
  max_cloud_units INTEGER NOT NULL CHECK (max_cloud_units BETWEEN 1 AND 1000000),
  expires_ms INTEGER NOT NULL,
  issued_ms INTEGER NOT NULL CHECK (issued_ms >= 0),
  owner_ack TEXT NOT NULL CHECK (length(owner_ack) BETWEEN 1 AND 40),
  consumed_ms INTEGER CHECK (consumed_ms IS NULL OR consumed_ms >= issued_ms),
  CHECK (expires_ms > issued_ms)) STRICT;
CREATE TRIGGER IF NOT EXISTS tier_authorizations_no_replace BEFORE INSERT ON tier_authorizations
  WHEN EXISTS (SELECT 1 FROM tier_authorizations WHERE token_hash = NEW.token_hash)
  BEGIN SELECT RAISE(ABORT, 'authorizations are never replaced'); END;
CREATE TRIGGER IF NOT EXISTS tier_authorizations_born_unconsumed BEFORE INSERT ON tier_authorizations
  WHEN NEW.consumed_ms IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'an authorization is born unconsumed'); END;
CREATE TRIGGER IF NOT EXISTS tier_authorizations_consume_once BEFORE UPDATE ON tier_authorizations
  WHEN NOT (OLD.consumed_ms IS NULL AND NEW.consumed_ms IS NOT NULL
    AND NEW.token_hash IS OLD.token_hash AND NEW.responsibility_id IS OLD.responsibility_id
    AND NEW.packet_sha256 IS OLD.packet_sha256 AND NEW.max_cloud_units IS OLD.max_cloud_units
    AND NEW.expires_ms IS OLD.expires_ms AND NEW.issued_ms IS OLD.issued_ms AND NEW.owner_ack IS OLD.owner_ack)
  BEGIN SELECT RAISE(ABORT, 'an authorization changes once: it is consumed, nothing else'); END;
CREATE TRIGGER IF NOT EXISTS tier_authorizations_not_after_expiry BEFORE UPDATE ON tier_authorizations
  WHEN NEW.consumed_ms IS NOT NULL AND NEW.consumed_ms > OLD.expires_ms
  BEGIN SELECT RAISE(ABORT, 'an expired authorization is never consumed'); END;
CREATE TRIGGER IF NOT EXISTS tier_authorizations_no_removal BEFORE DELETE ON tier_authorizations
  BEGIN SELECT RAISE(ABORT, 'authorizations are never removed'); END;
CREATE TABLE IF NOT EXISTS tier_calls (
  call_id TEXT PRIMARY KEY CHECK (length(call_id) BETWEEN 1 AND 64 AND call_id NOT GLOB '*[^a-z0-9-]*'),
  responsibility_id TEXT NOT NULL REFERENCES responsibilities(id) ON DELETE RESTRICT,
  incident_id TEXT NOT NULL CHECK (length(incident_id) BETWEEN 1 AND 64),
  class_sig TEXT NOT NULL CHECK (length(class_sig) = 64 AND class_sig NOT GLOB '*[^0-9a-f]*'),
  tier INTEGER NOT NULL CHECK (tier IN (1,2)),
  model_profile TEXT NOT NULL CHECK (length(model_profile) BETWEEN 1 AND 40),
  family TEXT NOT NULL CHECK (length(family) BETWEEN 1 AND 40),
  token_hash TEXT CHECK (token_hash IS NULL OR (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*')),
  packet_sha256 TEXT CHECK (packet_sha256 IS NULL OR (length(packet_sha256) = 64 AND packet_sha256 NOT GLOB '*[^0-9a-f]*')),
  cap_units INTEGER NOT NULL CHECK (cap_units BETWEEN 0 AND 1000000),
  intent_ms INTEGER NOT NULL CHECK (intent_ms >= 0),
  completed_ms INTEGER CHECK (completed_ms IS NULL OR completed_ms >= intent_ms),
  units_used INTEGER CHECK (units_used IS NULL OR units_used >= 0),
  outcome TEXT CHECK (outcome IS NULL OR outcome IN ('accepted','rejected','schema_failed','over_budget','unavailable')),
  CHECK (tier = 2 OR (token_hash IS NULL AND packet_sha256 IS NULL AND cap_units = 0)),
  CHECK (tier = 1 OR (token_hash IS NOT NULL AND packet_sha256 IS NOT NULL AND cap_units >= 1)),
  CHECK (outcome IS NOT 'accepted' OR units_used <= cap_units),
  CHECK ((completed_ms IS NULL) = (outcome IS NULL))) STRICT;
CREATE INDEX IF NOT EXISTS tier_calls_by_class ON tier_calls (responsibility_id, class_sig, intent_ms);
CREATE TRIGGER IF NOT EXISTS tier_calls_no_replace BEFORE INSERT ON tier_calls
  WHEN EXISTS (SELECT 1 FROM tier_calls WHERE call_id = NEW.call_id)
  BEGIN SELECT RAISE(ABORT, 'calls are never replaced'); END;
CREATE TRIGGER IF NOT EXISTS tier_calls_born_open BEFORE INSERT ON tier_calls
  WHEN NEW.completed_ms IS NOT NULL OR NEW.units_used IS NOT NULL OR NEW.outcome IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'a call row is the intent: it is born open'); END;
CREATE TRIGGER IF NOT EXISTS tier_calls_frontier_needs_authorization BEFORE INSERT ON tier_calls
  WHEN NEW.tier = 2 AND NOT EXISTS (SELECT 1 FROM tier_authorizations a
    WHERE a.token_hash = NEW.token_hash AND a.responsibility_id = NEW.responsibility_id
      AND a.packet_sha256 = NEW.packet_sha256 AND a.max_cloud_units = NEW.cap_units
      AND a.consumed_ms IS NOT NULL AND a.consumed_ms <= NEW.intent_ms AND NEW.intent_ms <= a.expires_ms)
  BEGIN SELECT RAISE(ABORT, 'a frontier call needs a consumed authorization bound to its packet and cap'); END;
CREATE TRIGGER IF NOT EXISTS tier_calls_one_frontier_per_token BEFORE INSERT ON tier_calls
  WHEN NEW.tier = 2 AND EXISTS (SELECT 1 FROM tier_calls c WHERE c.tier = 2 AND c.token_hash = NEW.token_hash)
  BEGIN SELECT RAISE(ABORT, 'one authorization pays for one frontier call'); END;
CREATE TRIGGER IF NOT EXISTS tier_calls_complete_once BEFORE UPDATE ON tier_calls
  WHEN NOT (OLD.completed_ms IS NULL AND NEW.completed_ms IS NOT NULL AND NEW.units_used IS NOT NULL
    AND NEW.outcome IS NOT NULL AND NEW.call_id IS OLD.call_id AND NEW.responsibility_id IS OLD.responsibility_id
    AND NEW.incident_id IS OLD.incident_id AND NEW.class_sig IS OLD.class_sig AND NEW.tier IS OLD.tier
    AND NEW.model_profile IS OLD.model_profile AND NEW.family IS OLD.family AND NEW.token_hash IS OLD.token_hash
    AND NEW.packet_sha256 IS OLD.packet_sha256 AND NEW.cap_units IS OLD.cap_units AND NEW.intent_ms IS OLD.intent_ms)
  BEGIN SELECT RAISE(ABORT, 'a call completes once'); END;
CREATE TRIGGER IF NOT EXISTS tier_calls_local_costs_nothing BEFORE UPDATE ON tier_calls
  WHEN NEW.tier = 1 AND NEW.units_used <> 0
  BEGIN SELECT RAISE(ABORT, 'a local call costs 0 cloud units'); END;
CREATE TRIGGER IF NOT EXISTS tier_calls_no_removal BEFORE DELETE ON tier_calls
  BEGIN SELECT RAISE(ABORT, 'calls are never removed'); END;
CREATE TABLE IF NOT EXISTS tier_outcomes (
  incident_id TEXT PRIMARY KEY CHECK (length(incident_id) BETWEEN 1 AND 64),
  responsibility_id TEXT NOT NULL REFERENCES responsibilities(id) ON DELETE RESTRICT,
  class_sig TEXT NOT NULL CHECK (length(class_sig) = 64 AND class_sig NOT GLOB '*[^0-9a-f]*'),
  resolved_tier INTEGER NOT NULL CHECK (resolved_tier IN (0,1,2)),
  status TEXT NOT NULL CHECK (status IN ('resolved','reported','adopted','fail_closed','abstained','handed_off')),
  reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 40 AND reason NOT GLOB '*[^a-z0-9_]*'),
  model_calls INTEGER NOT NULL CHECK (model_calls BETWEEN 0 AND 8),
  cloud_units INTEGER NOT NULL CHECK (cloud_units >= 0),
  verified INTEGER NOT NULL CHECK (verified IN (0,1)),
  recurrence INTEGER NOT NULL CHECK (recurrence IN (0,1)),
  complexity_delta INTEGER NOT NULL CHECK (complexity_delta BETWEEN -64 AND 64),
  guard_id TEXT,
  at_ms INTEGER NOT NULL CHECK (at_ms >= 0),
  CHECK (resolved_tier > 0 OR (model_calls = 0 AND cloud_units = 0)),
  CHECK (resolved_tier = 2 OR cloud_units = 0),
  CHECK (status NOT IN ('abstained','handed_off') OR (model_calls = 0 AND cloud_units = 0 AND verified = 0)),
  CHECK (status <> 'fail_closed' OR verified = 0),
  CHECK (status NOT IN ('resolved','adopted') OR verified = 1)) STRICT;
CREATE TRIGGER IF NOT EXISTS tier_outcomes_no_replace BEFORE INSERT ON tier_outcomes
  WHEN EXISTS (SELECT 1 FROM tier_outcomes WHERE incident_id = NEW.incident_id)
  BEGIN SELECT RAISE(ABORT, 'outcomes are never replaced'); END;
CREATE TRIGGER IF NOT EXISTS tier_outcomes_frontier_needs_call BEFORE INSERT ON tier_outcomes
  WHEN NEW.resolved_tier = 2 AND NEW.verified = 1 AND NOT EXISTS (SELECT 1 FROM tier_calls c
    WHERE c.incident_id = NEW.incident_id AND c.tier = 2 AND c.outcome = 'accepted'
      AND c.responsibility_id = NEW.responsibility_id AND c.class_sig = NEW.class_sig)
  BEGIN SELECT RAISE(ABORT, 'a verified frontier outcome needs an accepted frontier call'); END;
CREATE TRIGGER IF NOT EXISTS tier_outcomes_adoption_needs_guard BEFORE INSERT ON tier_outcomes
  WHEN NEW.status = 'adopted' AND NOT EXISTS (SELECT 1 FROM tier_guards g
    WHERE g.guard_id = NEW.guard_id AND g.replay_ok = 1 AND g.replay_model_calls = 0
      AND g.responsibility_id = NEW.responsibility_id AND g.class_sig = NEW.class_sig AND g.source_tier = NEW.resolved_tier)
  BEGIN SELECT RAISE(ABORT, 'an adoption needs a guard with a verified zero-call replay'); END;
CREATE TRIGGER IF NOT EXISTS tier_outcomes_no_change BEFORE UPDATE ON tier_outcomes
  BEGIN SELECT RAISE(ABORT, 'an outcome never changes'); END;
CREATE TRIGGER IF NOT EXISTS tier_outcomes_no_removal BEFORE DELETE ON tier_outcomes
  BEGIN SELECT RAISE(ABORT, 'outcomes are never removed'); END;
CREATE TABLE IF NOT EXISTS tier_fenced_jobs (
  job_id TEXT PRIMARY KEY CHECK (length(job_id) BETWEEN 1 AND 64 AND job_id NOT GLOB '*[^a-z0-9-]*'),
  responsibility_id TEXT NOT NULL REFERENCES responsibilities(id) ON DELETE RESTRICT,
  incident_id TEXT NOT NULL CHECK (length(incident_id) BETWEEN 1 AND 64),
  intent_ms INTEGER NOT NULL CHECK (intent_ms >= 0),
  closure TEXT CHECK (closure IS NULL OR closure IN ('confirmed','unapplied','started_unconfirmed')),
  closed_ms INTEGER CHECK (closed_ms IS NULL OR closed_ms >= intent_ms),
  CHECK ((closure IS NULL) = (closed_ms IS NULL))) STRICT;
CREATE TRIGGER IF NOT EXISTS tier_fenced_jobs_no_replace BEFORE INSERT ON tier_fenced_jobs
  WHEN EXISTS (SELECT 1 FROM tier_fenced_jobs WHERE job_id = NEW.job_id)
  BEGIN SELECT RAISE(ABORT, 'a job is submitted at most once'); END;
CREATE TRIGGER IF NOT EXISTS tier_fenced_jobs_only_fenced BEFORE INSERT ON tier_fenced_jobs
  WHEN NOT EXISTS (SELECT 1 FROM responsibilities r
    WHERE r.id = NEW.responsibility_id AND r.effect_class = 'fenced_consequential'
      AND (r.revoked_ms IS NULL OR NEW.intent_ms < r.revoked_ms))
  BEGIN SELECT RAISE(ABORT, 'a handoff belongs to a fenced responsibility that is not revoked'); END;
CREATE TRIGGER IF NOT EXISTS tier_fenced_jobs_born_open BEFORE INSERT ON tier_fenced_jobs
  WHEN NEW.closure IS NOT NULL OR NEW.closed_ms IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'a job row is the intent: it is born open'); END;
CREATE TRIGGER IF NOT EXISTS tier_fenced_jobs_close_once BEFORE UPDATE ON tier_fenced_jobs
  WHEN NOT (OLD.closure IS NULL AND NEW.closure IS NOT NULL AND NEW.job_id IS OLD.job_id
    AND NEW.responsibility_id IS OLD.responsibility_id AND NEW.incident_id IS OLD.incident_id
    AND NEW.intent_ms IS OLD.intent_ms)
  BEGIN SELECT RAISE(ABORT, 'a job closes once'); END;
CREATE TRIGGER IF NOT EXISTS tier_fenced_jobs_no_removal BEFORE DELETE ON tier_fenced_jobs
  BEGIN SELECT RAISE(ABORT, 'jobs are never removed'); END;
CREATE INDEX IF NOT EXISTS tier_outcomes_by_class ON tier_outcomes (responsibility_id, class_sig, at_ms);
