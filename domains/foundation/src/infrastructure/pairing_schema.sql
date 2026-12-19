-- Schema step 14 (migrate_pairing): four new STRICT tables, their indexes and triggers, for peer pairing
-- (ADR 0159, Slice 8b). Nothing else: no table, column, CHECK, trigger or row of steps 1 to 13 is touched,
-- and every statement is IF NOT EXISTS. Closed lists are the Slice 8a domain words at endora-core 2855b07d
-- (domains/foundation/src/domain/pairing/mod.rs). Times are milliseconds. No private key, one-time code,
-- owner token or other secret is ever stored: a pairing row holds public keys, ids and the SHA-256 of the
-- one-time code only. Every unique key also has a BEFORE INSERT or BEFORE UPDATE guard, because REPLACE
-- conflict resolution deletes the losing row without firing a DELETE trigger.
CREATE TABLE IF NOT EXISTS pairings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  role TEXT NOT NULL CHECK (role IN ('issuer','joiner')),
  state TEXT NOT NULL CHECK (state IN ('code_issued','key_pinned','active','revoked','expired')),
  own_id TEXT NOT NULL CHECK (length(own_id) = 32 AND own_id NOT GLOB '*[^0-9a-f]*'),
  own_pub TEXT NOT NULL CHECK (length(own_pub) = 43 AND own_pub NOT GLOB '*[^A-Za-z0-9_-]*'),
  own_nonce TEXT CHECK (own_nonce IS NULL OR (length(own_nonce) = 22 AND own_nonce NOT GLOB '*[^A-Za-z0-9_-]*')),
  offer_id TEXT NOT NULL CHECK (length(offer_id) = 22 AND offer_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  issuer_pub TEXT NOT NULL CHECK (length(issuer_pub) = 43 AND issuer_pub NOT GLOB '*[^A-Za-z0-9_-]*'),
  code_sha256 TEXT NOT NULL CHECK (length(code_sha256) = 64 AND code_sha256 NOT GLOB '*[^0-9a-f]*'),
  expires_ms INTEGER NOT NULL CHECK (expires_ms BETWEEN 1000 AND 100000000000000 AND expires_ms % 1000 = 0),
  consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0,1)),
  failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 3),
  peer_id TEXT CHECK (peer_id IS NULL OR (length(peer_id) = 32 AND peer_id NOT GLOB '*[^0-9a-f]*')),
  peer_pub TEXT CHECK (peer_pub IS NULL OR (length(peer_pub) = 43 AND peer_pub NOT GLOB '*[^A-Za-z0-9_-]*')),
  peer_label TEXT CHECK (peer_label IS NULL OR (length(peer_label) BETWEEN 1 AND 32
    AND peer_label NOT GLOB '*[^a-z0-9-]*')),
  endpoint TEXT CHECK (endpoint IS NULL OR (length(endpoint) BETWEEN 10 AND 300 AND endpoint NOT GLOB '*[^!-~]*'
    AND (endpoint GLOB 'https://?*' OR endpoint GLOB 'http://?*'))),
  last_counter INTEGER NOT NULL DEFAULT 0 CHECK (last_counter BETWEEN 0 AND 9007199254740992),
  last_seq INTEGER NOT NULL DEFAULT 0 CHECK (last_seq BETWEEN 0 AND 9007199254740992),
  created_ms INTEGER NOT NULL CHECK (created_ms BETWEEN 0 AND 100000000000000),
  pinned_ms INTEGER CHECK (pinned_ms IS NULL OR pinned_ms BETWEEN created_ms AND 100000000000000),
  activated_ms INTEGER CHECK (activated_ms IS NULL OR (pinned_ms IS NOT NULL
    AND activated_ms BETWEEN pinned_ms AND 100000000000000)),
  ended_ms INTEGER CHECK (ended_ms IS NULL OR ended_ms BETWEEN created_ms AND 100000000000000),
  revoked_ms INTEGER CHECK (revoked_ms IS NULL OR revoked_ms = ended_ms),
  revoke_origin TEXT CHECK (revoke_origin IS NULL OR revoke_origin IN ('local_owner','peer_notice')),
  CHECK ((role = 'issuer' AND own_nonce IS NULL AND issuer_pub = own_pub)
    OR (role = 'joiner' AND own_nonce IS NOT NULL AND issuer_pub <> own_pub AND consumed = 0 AND failed_attempts = 0)),
  CHECK (expires_ms > created_ms AND expires_ms <= created_ms + 900000),
  CHECK ((peer_id IS NULL) = (peer_pub IS NULL) AND (peer_id IS NULL) = (pinned_ms IS NULL)),
  CHECK (peer_id IS NULL OR (peer_id <> own_id AND peer_pub <> own_pub)),
  CHECK (role = 'issuer' OR peer_pub IS NULL OR peer_pub = issuer_pub),
  CHECK (role = 'joiner' OR state NOT IN ('key_pinned','active') OR consumed = 1),
  CHECK ((state = 'revoked') = (revoked_ms IS NOT NULL) AND (revoked_ms IS NULL) = (revoke_origin IS NULL)),
  CHECK (CASE state
    WHEN 'code_issued' THEN peer_id IS NULL AND activated_ms IS NULL AND ended_ms IS NULL
    WHEN 'key_pinned' THEN peer_id IS NOT NULL AND activated_ms IS NULL AND ended_ms IS NULL
    WHEN 'active' THEN activated_ms IS NOT NULL AND ended_ms IS NULL
    WHEN 'revoked' THEN peer_id IS NOT NULL AND ended_ms IS NOT NULL
    ELSE activated_ms IS NULL AND ended_ms IS NOT NULL END)) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS pairings_peer_key_once ON pairings (peer_id) WHERE peer_id IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS pairings_born_offered BEFORE INSERT ON pairings
  WHEN NEW.state <> 'code_issued' OR NEW.peer_id IS NOT NULL OR NEW.consumed <> 0 OR NEW.failed_attempts <> 0
    OR NEW.last_counter <> 0 OR NEW.last_seq <> 0
  BEGIN SELECT RAISE(ABORT, 'a pairing is born with an open offer and nothing else'); END;
CREATE TRIGGER IF NOT EXISTS pairings_no_replace BEFORE INSERT ON pairings
  WHEN EXISTS (SELECT 1 FROM pairings WHERE id = NEW.id OR own_id = NEW.own_id
    OR (role = NEW.role AND offer_id = NEW.offer_id))
  BEGIN SELECT RAISE(ABORT, 'pairings are never replaced'); END;
CREATE TRIGGER IF NOT EXISTS pairings_joiner_issuer_not_revoked BEFORE INSERT ON pairings
  WHEN NEW.role = 'joiner' AND EXISTS (SELECT 1 FROM revoked_peer_keys WHERE peer_pub = NEW.issuer_pub)
  BEGIN SELECT RAISE(ABORT, 'a revoked key is never pinned again'); END;
CREATE TRIGGER IF NOT EXISTS pairings_no_removal BEFORE DELETE ON pairings
  BEGIN SELECT RAISE(ABORT, 'pairings are never removed'); END;
CREATE TRIGGER IF NOT EXISTS pairings_identity_fixed BEFORE UPDATE ON pairings
  WHEN NOT (NEW.id IS OLD.id AND NEW.role IS OLD.role AND NEW.own_id IS OLD.own_id
    AND NEW.own_pub IS OLD.own_pub AND NEW.own_nonce IS OLD.own_nonce AND NEW.offer_id IS OLD.offer_id
    AND NEW.issuer_pub IS OLD.issuer_pub AND NEW.code_sha256 IS OLD.code_sha256
    AND NEW.expires_ms IS OLD.expires_ms AND NEW.created_ms IS OLD.created_ms)
  BEGIN SELECT RAISE(ABORT, 'a pairing keeps its identity and its offer'); END;
CREATE TRIGGER IF NOT EXISTS pairings_forward_only BEFORE UPDATE ON pairings
  WHEN NOT ((OLD.state = 'code_issued' AND NEW.state IN ('code_issued','key_pinned','expired'))
    OR (OLD.state = 'key_pinned' AND NEW.state IN ('key_pinned','active','revoked','expired'))
    OR (OLD.state = 'active' AND NEW.state IN ('active','revoked')))
  BEGIN SELECT RAISE(ABORT, 'a pairing moves only forward, and an ended pairing never changes'); END;
CREATE TRIGGER IF NOT EXISTS pairings_pin_once BEFORE UPDATE ON pairings
  WHEN (OLD.peer_id IS NOT NULL AND NOT (NEW.peer_id IS OLD.peer_id AND NEW.peer_pub IS OLD.peer_pub
      AND NEW.peer_label IS OLD.peer_label AND NEW.pinned_ms IS OLD.pinned_ms))
    OR (OLD.peer_id IS NULL AND NEW.peer_id IS NOT NULL
      AND NOT (OLD.state = 'code_issued' AND NEW.state = 'key_pinned'))
    OR (OLD.activated_ms IS NOT NULL AND NEW.activated_ms IS NOT OLD.activated_ms)
  BEGIN SELECT RAISE(ABORT, 'a peer is pinned once, by the pin step, and never changes'); END;
CREATE TRIGGER IF NOT EXISTS pairings_counters_rise BEFORE UPDATE ON pairings
  WHEN NEW.consumed < OLD.consumed OR NEW.failed_attempts < OLD.failed_attempts
    OR NEW.last_counter < OLD.last_counter OR NEW.last_seq < OLD.last_seq
  BEGIN SELECT RAISE(ABORT, 'offer use and peer counters only rise'); END;
CREATE TRIGGER IF NOT EXISTS pairings_key_pinned_once BEFORE UPDATE ON pairings
  WHEN NEW.peer_id IS NOT NULL AND OLD.peer_id IS NULL
    AND EXISTS (SELECT 1 FROM pairings WHERE (peer_id = NEW.peer_id OR peer_pub = NEW.peer_pub) AND id <> OLD.id)
  BEGIN SELECT RAISE(ABORT, 'a key is pinned once'); END;
CREATE TRIGGER IF NOT EXISTS pairings_never_pin_revoked BEFORE UPDATE ON pairings
  WHEN NEW.peer_id IS NOT NULL AND OLD.peer_id IS NULL AND EXISTS (SELECT 1 FROM revoked_peer_keys
    WHERE peer_id = NEW.peer_id OR peer_pub = NEW.peer_pub)
  BEGIN SELECT RAISE(ABORT, 'a revoked key is never pinned again'); END;
CREATE TRIGGER IF NOT EXISTS pairings_revoke_recorded BEFORE UPDATE ON pairings
  WHEN NEW.state = 'revoked' AND OLD.state <> 'revoked' AND NOT EXISTS (SELECT 1 FROM revoked_peer_keys k
    WHERE k.pairing_id = OLD.id AND k.peer_id = OLD.peer_id AND k.revoked_ms = NEW.revoked_ms
      AND k.origin = NEW.revoke_origin)
  BEGIN SELECT RAISE(ABORT, 'a revocation is recorded in revoked_peer_keys first'); END;
CREATE TABLE IF NOT EXISTS pairing_grants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pairing_id INTEGER NOT NULL REFERENCES pairings(id) ON DELETE RESTRICT,
  direction TEXT NOT NULL CHECK (direction IN ('received','issued')),
  grant_id TEXT NOT NULL CHECK (length(grant_id) = 22 AND grant_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  responsibility_id TEXT NOT NULL REFERENCES responsibilities(id) ON DELETE RESTRICT,
  effect_class TEXT NOT NULL CHECK (effect_class IN ('read_only','idempotent_informational')),
  not_after_ms INTEGER NOT NULL CHECK (not_after_ms BETWEEN 1000 AND 100000000000000 AND not_after_ms % 1000 = 0),
  seq INTEGER NOT NULL CHECK (seq BETWEEN 1 AND 9007199254740992),
  owner_proof_ref TEXT NOT NULL CHECK (length(owner_proof_ref) = 64 AND owner_proof_ref NOT GLOB '*[^0-9a-f]*'),
  created_ms INTEGER NOT NULL CHECK (created_ms BETWEEN 0 AND 100000000000000),
  CHECK (not_after_ms > created_ms),
  UNIQUE (pairing_id, grant_id, effect_class)) STRICT;
CREATE TRIGGER IF NOT EXISTS pairing_grants_live_pairing BEFORE INSERT ON pairing_grants
  WHEN NOT EXISTS (SELECT 1 FROM pairings p WHERE p.id = NEW.pairing_id AND p.state IN ('key_pinned','active')
    AND p.role = CASE NEW.direction WHEN 'received' THEN 'joiner' ELSE 'issuer' END
    AND NOT EXISTS (SELECT 1 FROM revoked_peer_keys k WHERE k.peer_id = p.peer_id))
  BEGIN SELECT RAISE(ABORT, 'a grant needs a live, unrevoked pairing on its side'); END;
CREATE TRIGGER IF NOT EXISTS pairing_grants_live_responsibility BEFORE INSERT ON pairing_grants
  WHEN EXISTS (SELECT 1 FROM responsibilities r WHERE r.id = NEW.responsibility_id AND r.revoked_ms IS NOT NULL)
  BEGIN SELECT RAISE(ABORT, 'a grant names a live responsibility'); END;
CREATE TRIGGER IF NOT EXISTS pairing_grants_no_replace BEFORE INSERT ON pairing_grants
  WHEN EXISTS (SELECT 1 FROM pairing_grants WHERE id = NEW.id OR (pairing_id = NEW.pairing_id
    AND grant_id = NEW.grant_id AND effect_class = NEW.effect_class))
  BEGIN SELECT RAISE(ABORT, 'grants are never replaced'); END;
CREATE TRIGGER IF NOT EXISTS pairing_grants_no_change BEFORE UPDATE ON pairing_grants
  BEGIN SELECT RAISE(ABORT, 'a grant never changes'); END;
CREATE TRIGGER IF NOT EXISTS pairing_grants_end_with_pairing BEFORE DELETE ON pairing_grants
  WHEN EXISTS (SELECT 1 FROM pairings p WHERE p.id = OLD.pairing_id AND p.state NOT IN ('revoked','expired'))
  BEGIN SELECT RAISE(ABORT, 'a grant ends only with its pairing'); END;
CREATE TABLE IF NOT EXISTS revoked_peer_keys (
  peer_id TEXT PRIMARY KEY CHECK (length(peer_id) = 32 AND peer_id NOT GLOB '*[^0-9a-f]*'),
  peer_pub TEXT NOT NULL CHECK (length(peer_pub) = 43 AND peer_pub NOT GLOB '*[^A-Za-z0-9_-]*'),
  pairing_id INTEGER NOT NULL REFERENCES pairings(id) ON DELETE RESTRICT,
  revoked_ms INTEGER NOT NULL CHECK (revoked_ms BETWEEN 0 AND 100000000000000),
  origin TEXT NOT NULL CHECK (origin IN ('local_owner','peer_notice'))) STRICT;
CREATE TRIGGER IF NOT EXISTS revoked_peer_keys_names_live_pin BEFORE INSERT ON revoked_peer_keys
  WHEN NOT EXISTS (SELECT 1 FROM pairings p WHERE p.id = NEW.pairing_id AND p.peer_id = NEW.peer_id
    AND p.peer_pub = NEW.peer_pub AND p.state IN ('key_pinned','active'))
  BEGIN SELECT RAISE(ABORT, 'a revoked key names its pinned pairing'); END;
CREATE TRIGGER IF NOT EXISTS revoked_peer_keys_no_replace BEFORE INSERT ON revoked_peer_keys
  WHEN EXISTS (SELECT 1 FROM revoked_peer_keys WHERE peer_id = NEW.peer_id OR peer_pub = NEW.peer_pub
    OR pairing_id = NEW.pairing_id)
  BEGIN SELECT RAISE(ABORT, 'a revoked key is revoked forever'); END;
CREATE TRIGGER IF NOT EXISTS revoked_peer_keys_no_change BEFORE UPDATE ON revoked_peer_keys
  BEGIN SELECT RAISE(ABORT, 'a revoked key is revoked forever'); END;
CREATE TRIGGER IF NOT EXISTS revoked_peer_keys_no_removal BEFORE DELETE ON revoked_peer_keys
  BEGIN SELECT RAISE(ABORT, 'a revoked key is revoked forever'); END;
CREATE TABLE IF NOT EXISTS node_slots (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  slot TEXT NOT NULL CHECK (slot IN ('node-primary','node-watchdog')),
  pairing_id INTEGER REFERENCES pairings(id) ON DELETE RESTRICT,
  bound_ms INTEGER NOT NULL CHECK (bound_ms BETWEEN 0 AND 100000000000000),
  unbound_ms INTEGER CHECK (unbound_ms IS NULL OR unbound_ms BETWEEN bound_ms AND 100000000000000)) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS node_slots_one_live ON node_slots (slot) WHERE unbound_ms IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS node_slots_one_live_per_node ON node_slots (ifnull(pairing_id, 0))
  WHERE unbound_ms IS NULL;
CREATE TRIGGER IF NOT EXISTS node_slots_bind_live BEFORE INSERT ON node_slots
  WHEN NEW.unbound_ms IS NOT NULL OR EXISTS (SELECT 1 FROM node_slots WHERE seq = NEW.seq
    OR (unbound_ms IS NULL AND (slot = NEW.slot OR ifnull(pairing_id, 0) = ifnull(NEW.pairing_id, 0))))
  BEGIN SELECT RAISE(ABORT, 'a slot binding starts live, on a free slot and node, and is never replaced'); END;
CREATE TRIGGER IF NOT EXISTS node_slots_active_pairing BEFORE INSERT ON node_slots
  WHEN NEW.pairing_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pairings p WHERE p.id = NEW.pairing_id
    AND p.state = 'active' AND NOT EXISTS (SELECT 1 FROM revoked_peer_keys k WHERE k.peer_id = p.peer_id))
  BEGIN SELECT RAISE(ABORT, 'a slot binds only an active, unrevoked pairing'); END;
CREATE TRIGGER IF NOT EXISTS node_slots_unbind_once BEFORE UPDATE ON node_slots
  WHEN NOT (OLD.unbound_ms IS NULL AND NEW.unbound_ms IS NOT NULL AND NEW.seq IS OLD.seq
    AND NEW.slot IS OLD.slot AND NEW.pairing_id IS OLD.pairing_id AND NEW.bound_ms IS OLD.bound_ms)
  BEGIN SELECT RAISE(ABORT, 'a slot binding changes once: unbound_ms is set, nothing else'); END;
CREATE TRIGGER IF NOT EXISTS node_slots_no_removal BEFORE DELETE ON node_slots
  BEGIN SELECT RAISE(ABORT, 'slot bindings are never removed'); END;
CREATE TRIGGER IF NOT EXISTS pairings_end_drops_authority AFTER UPDATE OF state ON pairings
  WHEN NEW.state IN ('revoked','expired') AND OLD.state NOT IN ('revoked','expired')
  BEGIN
    DELETE FROM pairing_grants WHERE pairing_id = NEW.id;
    UPDATE node_slots SET unbound_ms = max(NEW.ended_ms, bound_ms) WHERE pairing_id = NEW.id AND unbound_ms IS NULL;
  END;
