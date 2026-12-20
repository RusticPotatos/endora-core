# 0158 - A responsibility is a record, an occurrence log and a watchdog contract; default off

## Status

Proposed, 2026-12-18, EXPERIMENTAL. AI-assisted (Claude). Builds on
[0150](0150-current-architecture-the-foundation.md) (where code goes),
[0152](0152-owner-notices-an-outbox-and-a-local-sink.md) (notices are messages about state, not decisions) and
[0155](0155-the-desk-a-read-only-window-on-core.md) (the read-only Desk). The contract is the certified
reference of work #272: specification
`sha256:b0e2715cc8ddd9142b21c9e85250dc0e4cfe4755e4877c5cd01f5608090261e9`, reference engine
`sha256:14e34758ef0059450b935e27c629cef2cd3ae272f8f4df9e062a72bc5a2a47ef`. Nothing here is enabled on a live host by this
change.

## Context

Routines fire one item per due slot and summarize missed slots as one row; that rule is FROZEN and stays. Work that
must happen on a schedule and be accounted for needs more: an identity for each occurrence computed from the schedule
(never from the moment a run starts), one visible closure per occurrence, an honest state for "started, outcome
unknown", revocation in one action, and a watchdog that never reports "missed" for an owner it cannot see. The
`firings` table cannot hold that (its outcome list has no unknown state, and a change to it would break a frozen row),
so a responsibility lives beside routines, not inside them.

The work is split so that each step is small and shippable: 7a pins the certified contract as golden vectors; 7b.1
adds the pure rules (`domain/responsibility.rs`) with no runtime change; 7b.2 (this change) adds the store, the Core
API and read-only views; 7c, after the owner decides a live use, adds owner write commands and the reconcile tick.

## Decision

1. **Pure rules in the domain, persistence in the one store.** The rules (identity, closure states, `may_close`,
   the watchdog verdict, the fence decision, source classification, the reconcile plan, the SLO report) are pure
   functions in `domain/responsibility.rs`. Schema step 13 adds two STRICT tables, `responsibilities` and
   `responsibility_log`, eight triggers and one index, and nothing else. The DDL is a byte copy of the certified
   research artifact, pinned by its SHA-256 in a test.
2. **Closed lists are the certified ones, enforced twice.** The effect classes, the two node labels, the 14 record
   kinds, the four closure states, the 20 legal pairs of closure state and reason, the six escalation reasons and the
   reasons of three other kinds are CHECK constraints, derived from the reference engine's source and checked against
   every combination on real SQLite. The application checks first; the database is the second wall.
3. **A responsibility changes once.** A trigger allows exactly one update: `revoked_ms` set from NULL, every other
   column equal. Rows are never deleted or replaced, and a log row cannot lose its responsibility
   (`ON DELETE RESTRICT`). Revocation is one owner action; after it, no intent or attempt may be recorded, while a
   confirmation of an earlier attempt still may, so an in-flight attempt closes honestly.
4. **The occurrence log is append-only.** Three triggers refuse update, removal and overwrite (the `firings`
   pattern, including `INSERT OR REPLACE`). Two more refuse a record for an occurrence that is not on the schedule, or
   that is scheduled at or after revocation.
5. **Four closure states, one honest unknown.** `done`, `skipped_with_reason`, `missed_and_reported` and
   `pending_or_unknown`; a pending occurrence is never rewritten without new positive evidence (`may_close`, checked
   inside the write transaction).
6. **Reconciliation is a plan, not an action.** `Core::reconcile_responsibilities` appends only missed, closure,
   escalation and note records. It never calls a capability, never attempts an effect, never writes evidence and is not
   called by `run-due` or `serve`. It reports "missed" only when the owner node's heartbeat is fresh; otherwise it
   records `pending_or_unknown`. With no executor, a takeover is never run.
7. **Owner decisions are on the chain.** Adding and revoking need an `OwnerProof`, and each writes one evidence row in
   the same transaction as its store change. The log itself is not on the hash chain.
8. **Default off, read-only surfaces.** The config line `responsibilities on` enables two read-only commands,
   `responsibilities` and `responsibility show ID`; any other value refuses the config before the database opens, and
   without the line both commands exit 2 before anything is opened. The `desk-v1` snapshot gains an optional
   `responsibilities` key, written only when Core holds at least one responsibility, so an empty store gives the same
   document as before apart from `core.store_schema`. The Desk adds a pure view module, the `/responsibilities` page and
   `GET /api/v1/responsibilities`; GET and HEAD only, and its method gate is unchanged.

## Consequences

- Schema 13 is refused by older binaries; a rollback restores the backup taken before the upgrade, as for every step.
  The canonical dump now reads 13 tables, so a file's dump hash changes once at the upgrade even with both tables empty.
- Node names are two fixed labels and the replica is the store itself: nothing here involves a second machine. Real
  node identities, pairing and replication need a later step and a table rebuild (SQLite cannot change a CHECK).
- The per-node hash-chained log of the contract is not reproduced: the log is append-only by trigger only, so a
  same-user process that can edit the file can rewrite it undetected (the boundary already stated for the store). This
  gap is named in the STABILITY row, not dropped.
- A new reason, kind or state needs a new schema step that rebuilds the table; the one-shot trigger must be recreated if
  a column is ever added.
- No new crate and no new dependency: the store uses `rusqlite`, `sha2` and `serde_json`, already in the tree.

## Not built

Owner write commands (add, revoke), the reconcile tick in `run-due` and `serve`, any effect execution or notification
delivery, a fence-token issuer, heartbeats from a real node, node pairing and replication between machines, a hash
chain over the log, and a Home chip on the Desk. These wait for 7c and an owner decision about a live use.

## Runtime (Slice 7b.3)

Work #314 builds the runtime certified by #298 (rev 3) on schema 13, with no new table, trigger or migration.
It supersedes two items of "Not built" above: the tick in `run-due` and `serve`, and notification delivery.

- **Probe, then one transaction per tick.** `Core::tick_responsibilities` first runs the pure `node_step` once with
  every source unanswered to learn which sources are due, fetches each due source once with no lock held, then runs the
  one authoritative `node_step` inside `BEGIN IMMEDIATE` over freshly read rows (every row of the batch's
  responsibilities plus every node-level row, never truncated) and inserts what it appended in that transaction. A
  revoke made during the fetch is therefore seen. One step writes one heartbeat.
- **Write before send, idempotent keys.** Sends are delivered only after the commit, through the `DeliverySink` port,
  under the domain's effect key, and the answers are written back (`effect_confirmed` for delivered or duplicate,
  `effect_failed` for refused, nothing for uncertain) in one more transaction. A crash before or after the delivery
  leaves an attempt with no answer; the domain retries it under the same key and the receiver answers duplicate.
- **Anchored clock.** Each responsibility's anchor is its first unsettled slot, so slots missed while the machine was
  down are driven and closed later, never dropped; ranges wider than the compiled limits are stepped in catch-up
  batches apart from the live ones.
- **Slot-gated.** A machine acts only as the node its slot binding names (`SlotView`); unbound, it does nothing. The
  binding is the config line `responsibility-node`, else (Slice 8d) this machine's own `node_slots` binding.
- **Refused before the step.** A fenced responsibility (`fenced_unsupported`), a window below the tick
  (`window_below_tick`) and a responsibility whose source is not configured (`source_unconfigured`) are skipped with
  their word and write nothing.
- **Local by default.** The default adapters are `SnapshotFileSource` (`DB.sources/NAME.json`, strict decoder) and
  `OutboxSink` (`DB.outbox/`, hard-link spool). The HTTP source (`HttpJsonSource`, no redirect, body cap, public-scope
  resolver, no proxy) and the webhook sink (`HttpDeliverySink`) are owner-reserved under ADR 0152; the sink's one
  dependency line (`ureq = "3.4"` in `app/foundation/Cargo.toml`, one lock edge, no new crate) was owner-approved on
  2026-12-18.
- **Amended by Slice 8d (ADR 0159, work #299).** (1) Grant filter: a responsibility this machine does not own is acted
  on only under a live grant of its effect class on an active pairing (issued grants on an issuer pairing, received
  ones on a joiner pairing); otherwise it is skipped as `ungranted` and writes no row. (2) Anchor floor: a non-owner's
  anchor starts at the first slot at or after `max(first_epoch, created, grant)` (`anchor_floor`). (3) Catch-up gate:
  a restarted process with an active pairing whose own last row is at least the heartbeat timeout old skips its step
  as `catch_up` until one frame is applied or `max(240 s, 3 ticks)` has passed. A stored frame lifts the gate in advance
  only when it arrived in the takeover window (at or after the own last row plus the timeout) and is itself younger
  than the timeout, so a normal exchange between two owner ticks never opens it. (4)
  Order: on the watchdog slot the pairing round runs before the step, on the owner's after it. Peer rows arrive only by
  replication; the read set is unchanged.

## Fenced effects (Slice 7c)

Work #316 builds the fenced consequential effect certified by #300 and simplified by #306, as library code
with no command, adapter or Desk wiring. It supersedes "a fence-token issuer" in "Not built" above.

- **Schema step 16** (after #313's step 14 and #321's step 15, per #306): the certified `schema15.sql` byte for byte, two STRICT
  tables (`fenced_previews`, `fenced_authorizations`), fifteen triggers and one index, additive only. The store itself
  refuses an intent or attempt without a consumed authorization or a fence token, a second attempt of a job, an act by
  a node that does not own the responsibility, a replaced, changed or removed preview or authorization, and a fenced
  responsibility that allows takeover (Core refuses it first with `bad_responsibility:takeover_allowed`).
- **Six stages, one runtime.** `FencedRuntime` scrubs the artifact (`domain::fenced_policy`, pure `std`, three closed
  directive rule kinds, no pattern language), checks the world facts, splits bounded jobs with canonical bytes,
  writes owner previews, and submits only after one transaction spends the owner's single-use token and writes the
  intent and attempt. An uncertain answer is reconciled (fence first, then read), never resent; a job is proved
  unapplied only when the target's history floor covers its fence. It never runs `node_step`.
- **Owner tokens.** `OwnerConsole` issues one token per preview and stores only its SHA-256; the rules (64 ASCII
  characters of acknowledgement, exclusive expiry on the raw instant) live in `application::owner_token` for reuse.
- **Read-only watchdog.** The watchdog node never acquires the fence and never submits; its `owner_unobserved` closure
  is never final. Observation reports `monitoring_gap`, never clear, and never polls a job already seen completed or
  faulted; a target's fault text is scrubbed of credential shapes before it is kept.
- **Restore is a page copy** (`VACUUM INTO` or an idle file copy): no row is replayed, so no restore order exists.

## Tiered escalation (Slice 7d)

Work #317 builds the tiered escalation and intelligence amortization certified by #304 (rev 2) and simplified by #306,
as library code with no command, provider client, key, adapter or Desk wiring (owner-reserved, #306 section 2.4).

- **Schema step 17** (after the fenced step 16, #306 CF10): the certified `schema16.sql` byte for byte, five STRICT tables
  (`tier_guards`, `tier_authorizations`, `tier_calls`, `tier_outcomes`, `tier_fenced_jobs`), twenty-eight triggers and
  three indexes, additive only. The store itself refuses a frontier call without a consumed authorization bound to its
  packet and cap, a second call on one token, a replaced, changed or removed row, a frontier guard without an accepted
  frontier call, an accepted call over its cap, a verified fail-closed outcome, a model guard that reports instead of
  escalating, and a handoff intent at or after a revocation.
- **Three tiers, one runtime.** `application::tiered::TieredRuntime` tries the deterministic guards first (no model
  call), then one local model behind a sealed schema gate with one calibrated retry naming the failing field, bounds
  and a vector gate, then a frontier call. The frontier needs an owner token bound to (responsibility, packet digest,
  cap, inclusive expiry), consumed in the same `BEGIN IMMEDIATE` transaction that re-reads the spend limits and writes
  the intent; the call is made after the commit. A frontier proposal also needs a verifier of another family
  (`family.strip().lower()` differs). Every adoption is replayed at Tier 0 with no model call before its guard is
  registered, so the class never needs a model again.
- **One egress walk.** `domain::egress_scrub` (pure `std`, an explicit stack, a depth bound that marks a branch and
  goes on with its siblings) scans every key and value of a packet before it is hashed, shown or sent, and again before
  the call; key names go through the kernel's `names_a_secret_key`, whose only exemption is the exact path
  `budget.max_tokens`. The fenced runtime's fault text now uses the same `redact_text`.
- **One fenced path.** A handoff takes a deterministic origin only and goes through the Slice 7c `FencedRuntime`
  (`FencedRuntimeHandoff`), never a second path. Its row's `job_id` is the preview's `job_identity` with the one `.`
  replaced by `-` (the step 17 check admits no `.`), so one equality joins them.
- **Revocation is time aware** in `escalate`, `handoff_fenced` and the handoff trigger: no new effect from the
  revocation instant on, as in step 13.
- **Restore is a page copy** (`VACUUM INTO` or an idle file copy): no row is replayed, so no restore order exists.

## State-transition targets and the home-automation adapter (Slice 7e)

Work #320 builds the state-transition arm and the home-automation REST adapter certified by #305 (verdict
APPROVE_SLICE7E_SPEC), as compiled, inert library and adapter code. Nothing in the product constructs the adapter: no
command, config line, Desk card or real host reaches it, and its only network test is an ephemeral `127.0.0.1:0` mock.

- **An additive port, no schema step (B2).** `application::ports::StateTransitionTarget` (`acquire`, `submit`,
  `read_state`) is for a target that stores a value, not a job ledger. `TargetPort` and `ReconcileStrategy` name the two
  arms; `FencedTarget` and `FencedRuntime` are byte-identical. The new `application::fenced::TransitionRuntime` writes
  only the existing schema step 16 tables and log, under the same guard triggers, so no migration is added.
- **Confirmation needs a changed marker, the expected value and a trusted stamp (B4).** A job is confirmed only when the
  target shows a new change marker (16 hex of the SHA-256 of its change id), the typed expected value, and a stamp at
  or after the intent and at most `FUTURE_SKEW_MS` (5 s) past the runtime's clock. Such a target can never prove a call
  unapplied, so this arm never closes `rejected_unapplied`: doubt closes `pending_or_unknown/started_unconfirmed`, and
  a job still unsettled after the reconcile limit is escalated `reconcile_exhausted`. A started job is never resent.
- **Revocation is time-aware (B3).** `request` and `submit` refuse at or after the revocation instant, and for a slot
  at or after it; work before a future revocation still runs.
- **The adapter lives in `foundation-observe/src/ha/`**, which already holds `ureq`, so the lock is unchanged and Core
  never names the HTTP client. `EntityStateSource` (`SourceFetcher`), `EntityFactProbe` (`WorldFactProbe`) and
  `EntityServiceTarget` (`StateTransitionTarget`) read and call one owner-configured base URL: `http://127.0.0.1:PORT`
  or an owner-listed https host (validated, but its handshake is not modelled, so every https call is refused before a
  socket). One fresh agent per call, no proxy, no redirect followed, a content-type check, a body cap, one total
  deadline, no retry; the bearer token is read per call from a 0600 file of this user and no `Debug` shows it.
  Every answer must name the entity asked for, and a `last_changed` after `last_updated` is malformed (`HA_TIME_ORDER`).
- **Alerts land inside the compiled window (B1).** An alert event's `start_epoch` is the end of the current reminder
  bucket counted from the transition, kept at least 60 s past the poll, so the compiled `in_window` filter keeps it
  for every sensor age and a clock offset of up to 60 s (a 140-case sweep through the compiled tick); a source binding
  needs a `lookahead_s` at least the source's.
- **Hard denials.** Service domains that run code, restart the host or change automations (nine, `shell_command` to
  `automation`) can never be allowlisted; a target is bound at construction to one entity and one allowlisted service
  and re-checks the payload's binding before any call.
- **Proof.** `app/foundation/tests/ha_loopback.rs` runs the 164 certified scenarios (seven groups, criteria H1 to H8)
  against the real store and the compiled tick, the 140-case window sweep, and 11 doctored controls the scorer must
  catch. The token file is opened through `Beneath` (no link followed, no block on a pipe, the file judged on the open
  descriptor: a swap of the name between a check and the open cannot change the file read; review R320 N1), and the
  intent transaction of the transition arm judges the raw instant for expiry and revocation (review R320 N2).
  Owner-reserved and not built: any live wiring (CLI, Desk, a real host or token) and an https handshake.

## Asset purchase prep (Slice 7g)

Work #322 builds the asset purchase-prep preview certified by #308 (`APPROVE_SLICE7G_SPEC`) as library code in
`endora-foundation`, with no command, config line, Desk key, adapter wiring or schema step.

- **One generic mechanism.** `domain::asset` (pure `std` plus the kernel) holds a generalized asset book: assets with a
  consumable kind and structured requirements, a shared spare stock, and a hash-chained replacement log that only an
  owner-confirmed `record_install` extends. `verify_candidate` decides fit from structured fields alone (free text is
  never read for a decision and never copied onto a card); `assess_asset` combines live readings with the age clock;
  `evaluate` batches due assets by exact spec (requirements sorted by attribute and operator, `one_of` values in
  canonical order) and by maintenance visit, and shares ONE pool of verified spares between every line of a poll.
- **Informational only.** Every card and event carries the effect class `idempotent_informational`. There is no cart,
  checkout, payment, order or network call: the owner buys. Purchases, vendor checkout, live sensor and hardware
  queries, and the CLI and Desk wiring stay owner-reserved.
- **The compiled contract, unchanged.** The event document passes the compiled `check_source` (six keys,
  `MAX_SOURCE_EVENTS`, `MAX_EVENT_TEXT`, a future `generated_at` is stale) and its dedupe key is the compiled
  `event_key`. `CompiledWatch` applies the venue and city filter of `read_source`, and a revocation in milliseconds
  holds from the Epoch second `ceil(revoked_ms / 1000)`, which is exactly `revoked_ms <= now_s * 1000`.
- **The book file.** It is read and written only through `Beneath` (`O_NOFOLLOW` at every step, `O_NONBLOCK` on the
  last, `O_EXCL` to create): a plain file owned by the caller with mode `0600`, never followed through a link, never
  overwritten. Its spares and replacements are scrubbed before it is loaded or dumped.
- **Scrubber hardening.** The kernel's `names_a_secret_name` checks secret endings per word as well as on the whole
  name (with digit suffixes), and `structured_secret_rules` splits a bearer word glued by `=` and scans every link of a
  text for credentials. `scrub_secrets` is unchanged.
- **No schema step.** The replacement history lives in the owner's book file; revisit when the owner wants it inside
  `core.db` backups or replicated to a peer node.
