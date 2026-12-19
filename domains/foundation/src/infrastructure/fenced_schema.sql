-- Schema step 15 (migrate_fenced_effects), work #300 Slice 7c: two new STRICT tables, fifteen triggers, one index.
-- Additive only: no existing table, column, trigger or row of step 13 or step 14 is touched. Every statement is
-- guarded, so the step is safe on a file that already has what it adds. It needs step 13 (responsibilities,
-- responsibility_log) and nothing from step 14. Times are milliseconds, whole seconds where the log needs them.
-- The two tables hold what the closed log cannot: the preview the owner saw (immutable) and the single-use
-- authorization bound to it (stored as a hash, consumed once). The triggers make the store itself refuse what the
-- contract forbids: an intent or attempt with no consumed authorization or no fence token, an attempt with no
-- prior intent, a second attempt of one job, a preview for a responsibility that is not fenced, an authorization
-- born consumed, backdated or already expired, a fenced responsibility that allows takeover, and any act by a node
-- that does not own the responsibility.
-- Every unique key of both tables also has a BEFORE INSERT guard (the rev 2 fix of audit finding B1): SQLite
-- resolves REPLACE by deleting the losing row WITHOUT firing a DELETE trigger unless recursive_triggers is on, and
-- it is off in the production store, so INSERT OR REPLACE would otherwise rewrite a preview or un-consume a spent
-- authorization. The unique constraint stays as a second wall. The same lesson guards step 13 and step 14.
CREATE TABLE IF NOT EXISTS fenced_previews (
  preview_id TEXT PRIMARY KEY CHECK (length(preview_id) BETWEEN 1 AND 40 AND preview_id NOT GLOB '*[^a-z0-9-]*'),
  responsibility_id TEXT NOT NULL REFERENCES responsibilities(id) ON DELETE RESTRICT,
  scheduled_ms INTEGER NOT NULL CHECK (scheduled_ms BETWEEN 0 AND 999999999999000 AND scheduled_ms % 1000 = 0),
  occurrence_id TEXT NOT NULL CHECK (occurrence_id = responsibility_id || '@' || (scheduled_ms / 1000)),
  job_identity TEXT NOT NULL UNIQUE CHECK (length(job_identity) BETWEEN 1 AND 128),
  submission_id TEXT NOT NULL CHECK (length(submission_id) BETWEEN 1 AND 64),
  target_id TEXT NOT NULL CHECK (length(target_id) BETWEEN 1 AND 64),
  payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
  preview TEXT NOT NULL CHECK (length(preview) <= 8192 AND json_valid(preview) AND json_type(preview) = 'object'),
  created_ms INTEGER NOT NULL CHECK (created_ms >= 0),
  expires_ms INTEGER NOT NULL CHECK (expires_ms > created_ms)) STRICT;
CREATE INDEX IF NOT EXISTS fenced_previews_by_occurrence ON fenced_previews (responsibility_id, scheduled_ms);
CREATE TRIGGER IF NOT EXISTS fenced_previews_no_replace BEFORE INSERT ON fenced_previews
  WHEN EXISTS (SELECT 1 FROM fenced_previews WHERE preview_id = NEW.preview_id OR job_identity = NEW.job_identity)
  BEGIN SELECT RAISE(ABORT, 'previews are never replaced'); END;
CREATE TRIGGER IF NOT EXISTS fenced_previews_only_fenced BEFORE INSERT ON fenced_previews
  WHEN NOT EXISTS (SELECT 1 FROM responsibilities r
    WHERE r.id = NEW.responsibility_id AND r.effect_class = 'fenced_consequential')
  BEGIN SELECT RAISE(ABORT, 'a preview belongs to a fenced responsibility'); END;
CREATE TRIGGER IF NOT EXISTS fenced_previews_no_change BEFORE UPDATE ON fenced_previews
  BEGIN SELECT RAISE(ABORT, 'a preview never changes'); END;
CREATE TRIGGER IF NOT EXISTS fenced_previews_no_removal BEFORE DELETE ON fenced_previews
  BEGIN SELECT RAISE(ABORT, 'a preview is never removed'); END;
CREATE TABLE IF NOT EXISTS fenced_authorizations (
  token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
  preview_id TEXT NOT NULL UNIQUE REFERENCES fenced_previews(preview_id) ON DELETE RESTRICT,
  responsibility_id TEXT NOT NULL,
  occurrence_id TEXT NOT NULL,
  job_identity TEXT NOT NULL,
  target_id TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  expires_ms INTEGER NOT NULL,
  owner_ack TEXT NOT NULL CHECK (length(owner_ack) BETWEEN 1 AND 64 AND trim(owner_ack) <> ''),
  issued_ms INTEGER NOT NULL CHECK (issued_ms >= 0),
  consumed_ms INTEGER CHECK (consumed_ms IS NULL OR consumed_ms >= issued_ms)) STRICT;
CREATE TRIGGER IF NOT EXISTS fenced_authorizations_no_replace BEFORE INSERT ON fenced_authorizations
  WHEN EXISTS (SELECT 1 FROM fenced_authorizations WHERE token_hash = NEW.token_hash OR preview_id = NEW.preview_id)
  BEGIN SELECT RAISE(ABORT, 'authorizations are never replaced'); END;
CREATE TRIGGER IF NOT EXISTS fenced_authorizations_match_preview BEFORE INSERT ON fenced_authorizations
  WHEN NOT EXISTS (SELECT 1 FROM fenced_previews p
    WHERE p.preview_id = NEW.preview_id AND p.responsibility_id = NEW.responsibility_id
      AND p.occurrence_id = NEW.occurrence_id AND p.job_identity = NEW.job_identity
      AND p.target_id = NEW.target_id AND p.payload_sha256 = NEW.payload_sha256 AND p.expires_ms = NEW.expires_ms
      AND NEW.consumed_ms IS NULL AND NEW.issued_ms >= p.created_ms AND NEW.issued_ms < p.expires_ms)
  BEGIN SELECT RAISE(ABORT, 'an authorization binds exactly its preview, is born unconsumed and inside its window'); END;
CREATE TRIGGER IF NOT EXISTS fenced_authorizations_consume_once BEFORE UPDATE ON fenced_authorizations
  WHEN NOT (OLD.consumed_ms IS NULL AND NEW.consumed_ms IS NOT NULL AND NEW.consumed_ms < OLD.expires_ms
    AND NEW.token_hash IS OLD.token_hash AND NEW.preview_id IS OLD.preview_id
    AND NEW.responsibility_id IS OLD.responsibility_id AND NEW.occurrence_id IS OLD.occurrence_id
    AND NEW.job_identity IS OLD.job_identity AND NEW.target_id IS OLD.target_id
    AND NEW.payload_sha256 IS OLD.payload_sha256 AND NEW.expires_ms IS OLD.expires_ms
    AND NEW.owner_ack IS OLD.owner_ack AND NEW.issued_ms IS OLD.issued_ms)
  BEGIN SELECT RAISE(ABORT, 'an authorization is consumed once, before it expires, and changes nothing else'); END;
CREATE TRIGGER IF NOT EXISTS fenced_authorizations_no_removal BEFORE DELETE ON fenced_authorizations
  BEGIN SELECT RAISE(ABORT, 'an authorization is never removed'); END;
CREATE TRIGGER IF NOT EXISTS fenced_no_takeover BEFORE INSERT ON responsibilities
  WHEN NEW.effect_class = 'fenced_consequential' AND NEW.takeover_allowed <> 0
  BEGIN SELECT RAISE(ABORT, 'a fenced responsibility never allows takeover'); END;
CREATE TRIGGER IF NOT EXISTS fenced_acts_owner_only BEFORE INSERT ON responsibility_log
  WHEN NEW.kind IN ('intent_written','effect_attempted') AND EXISTS (SELECT 1 FROM responsibilities r
    WHERE r.id = NEW.responsibility_id AND r.effect_class = 'fenced_consequential' AND r.owner_node <> NEW.node)
  BEGIN SELECT RAISE(ABORT, 'only the owner node acts on a fenced responsibility'); END;
CREATE TRIGGER IF NOT EXISTS fenced_acts_need_fence BEFORE INSERT ON responsibility_log
  WHEN NEW.kind IN ('intent_written','effect_attempted') AND NEW.fence_token IS NULL AND EXISTS (
    SELECT 1 FROM responsibilities r
    WHERE r.id = NEW.responsibility_id AND r.effect_class = 'fenced_consequential' AND r.owner_node = NEW.node)
  BEGIN SELECT RAISE(ABORT, 'a fenced intent or attempt carries its fence token'); END;
CREATE TRIGGER IF NOT EXISTS fenced_intent_needs_authorization BEFORE INSERT ON responsibility_log
  WHEN NEW.kind = 'intent_written' AND EXISTS (SELECT 1 FROM responsibilities r
    WHERE r.id = NEW.responsibility_id AND r.effect_class = 'fenced_consequential' AND r.owner_node = NEW.node)
    AND NOT EXISTS (SELECT 1 FROM fenced_authorizations a JOIN fenced_previews p ON p.preview_id = a.preview_id
      WHERE a.responsibility_id = NEW.responsibility_id AND a.occurrence_id = NEW.occurrence_id
        AND a.job_identity = NEW.dedupe_key AND p.scheduled_ms = NEW.scheduled_ms AND a.consumed_ms IS NOT NULL
        AND a.consumed_ms <= NEW.at_ms AND NEW.at_ms < a.expires_ms)
  BEGIN SELECT RAISE(ABORT, 'a fenced intent needs the consumed authorization of its preview'); END;
CREATE TRIGGER IF NOT EXISTS fenced_attempt_needs_authorization BEFORE INSERT ON responsibility_log
  WHEN NEW.kind = 'effect_attempted' AND EXISTS (SELECT 1 FROM responsibilities r
    WHERE r.id = NEW.responsibility_id AND r.effect_class = 'fenced_consequential' AND r.owner_node = NEW.node)
    AND NOT EXISTS (SELECT 1 FROM fenced_authorizations a
      WHERE a.responsibility_id = NEW.responsibility_id AND a.occurrence_id = NEW.occurrence_id
        AND a.job_identity = NEW.dedupe_key AND a.consumed_ms IS NOT NULL
        AND a.consumed_ms <= NEW.at_ms AND NEW.at_ms < a.expires_ms)
  BEGIN SELECT RAISE(ABORT, 'a fenced attempt needs a consumed authorization'); END;
CREATE TRIGGER IF NOT EXISTS fenced_attempt_needs_intent BEFORE INSERT ON responsibility_log
  WHEN NEW.kind = 'effect_attempted' AND EXISTS (SELECT 1 FROM responsibilities r
    WHERE r.id = NEW.responsibility_id AND r.effect_class = 'fenced_consequential' AND r.owner_node = NEW.node)
    AND NOT EXISTS (SELECT 1 FROM responsibility_log i
      WHERE i.kind = 'intent_written' AND i.node = NEW.node AND i.responsibility_id = NEW.responsibility_id
        AND i.occurrence_id = NEW.occurrence_id AND i.dedupe_key = NEW.dedupe_key AND i.at_ms <= NEW.at_ms)
  BEGIN SELECT RAISE(ABORT, 'a fenced attempt needs its intent first'); END;
CREATE TRIGGER IF NOT EXISTS fenced_one_attempt_per_job BEFORE INSERT ON responsibility_log
  WHEN NEW.kind = 'effect_attempted' AND EXISTS (SELECT 1 FROM responsibilities r
    WHERE r.id = NEW.responsibility_id AND r.effect_class = 'fenced_consequential' AND r.owner_node = NEW.node)
    AND EXISTS (SELECT 1 FROM responsibility_log a
      WHERE a.kind = 'effect_attempted' AND a.responsibility_id = NEW.responsibility_id
        AND a.dedupe_key = NEW.dedupe_key)
  BEGIN SELECT RAISE(ABORT, 'a fenced job is attempted once'); END;
