-- Schema step 15 (migrate_peer_log): one new STRICT table and six triggers, for cross-machine peer_log replication
-- (ADR 0159, Slice 8d). Nothing else: no table, column, CHECK, index, trigger or row of steps 1 to 14 is touched, and
-- every statement is IF NOT EXISTS. A cursor row holds counters only: no key, signature, code, token, endpoint or row
-- content. One row per pairing: how far this machine has read the peer's own log (the peer's responsibility_log seq),
-- committed in the same transaction as the replicated rows, so a redelivered frame never appends a row twice. Times
-- are milliseconds. Every unique key also has a BEFORE INSERT guard, because REPLACE conflict resolution deletes the
-- losing row without firing a DELETE trigger.
CREATE TABLE IF NOT EXISTS peer_log_cursors (
  pairing_id INTEGER PRIMARY KEY REFERENCES pairings(id) ON DELETE RESTRICT,
  origin_node TEXT NOT NULL CHECK (origin_node IN ('node-primary','node-watchdog')),
  through_seq INTEGER NOT NULL CHECK (through_seq BETWEEN 0 AND 9007199254740992),
  rows_in INTEGER NOT NULL CHECK (rows_in BETWEEN 0 AND 9007199254740992),
  frames_in INTEGER NOT NULL CHECK (frames_in BETWEEN 0 AND 9007199254740992),
  updated_ms INTEGER NOT NULL CHECK (updated_ms BETWEEN 0 AND 100000000000000),
  CHECK (rows_in <= through_seq)) STRICT;
CREATE TRIGGER IF NOT EXISTS peer_log_cursors_born_live BEFORE INSERT ON peer_log_cursors
  WHEN NOT EXISTS (SELECT 1 FROM pairings p JOIN node_slots s ON s.pairing_id = p.id
    WHERE p.id = NEW.pairing_id AND p.state = 'active' AND s.slot = NEW.origin_node AND s.unbound_ms IS NULL
      AND NOT EXISTS (SELECT 1 FROM revoked_peer_keys k WHERE k.peer_id = p.peer_id))
  BEGIN SELECT RAISE(ABORT, 'a cursor is born on an active pairing whose slot is bound to it'); END;
CREATE TRIGGER IF NOT EXISTS peer_log_cursors_born_zero BEFORE INSERT ON peer_log_cursors
  WHEN NEW.through_seq <> 0 OR NEW.rows_in <> 0 OR NEW.frames_in <> 0
  BEGIN SELECT RAISE(ABORT, 'a cursor is born at zero'); END;
CREATE TRIGGER IF NOT EXISTS peer_log_cursors_no_replace BEFORE INSERT ON peer_log_cursors
  WHEN EXISTS (SELECT 1 FROM peer_log_cursors WHERE pairing_id = NEW.pairing_id)
  BEGIN SELECT RAISE(ABORT, 'a cursor is never replaced'); END;
CREATE TRIGGER IF NOT EXISTS peer_log_cursors_forward_only BEFORE UPDATE ON peer_log_cursors
  WHEN NOT (NEW.pairing_id IS OLD.pairing_id AND NEW.origin_node IS OLD.origin_node
    AND NEW.through_seq >= OLD.through_seq AND NEW.rows_in >= OLD.rows_in AND NEW.frames_in >= OLD.frames_in
    AND NEW.updated_ms >= OLD.updated_ms)
  BEGIN SELECT RAISE(ABORT, 'a cursor keeps its pairing and slot and only moves forward'); END;
CREATE TRIGGER IF NOT EXISTS peer_log_cursors_live_only BEFORE UPDATE ON peer_log_cursors
  WHEN NOT EXISTS (SELECT 1 FROM pairings p JOIN node_slots s ON s.pairing_id = p.id
    WHERE p.id = OLD.pairing_id AND p.state = 'active' AND s.slot = OLD.origin_node AND s.unbound_ms IS NULL
      AND NOT EXISTS (SELECT 1 FROM revoked_peer_keys k WHERE k.peer_id = p.peer_id))
  BEGIN SELECT RAISE(ABORT, 'a cursor moves only while its pairing is active and its slot is bound'); END;
CREATE TRIGGER IF NOT EXISTS peer_log_cursors_no_removal BEFORE DELETE ON peer_log_cursors
  BEGIN SELECT RAISE(ABORT, 'cursors are never removed'); END;
