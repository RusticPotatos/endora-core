# 0159 - Explicit owner-authorized peer pairing and revocation; pure rules first, default off

## Status

Proposed, 2026-12-18, EXPERIMENTAL. AI-assisted (Claude). Builds on
[0150](0150-current-architecture-the-foundation.md) (where code goes),
[0155](0155-the-desk-a-read-only-window-on-core.md) (loopback-only surfaces) and 0158 (responsibilities, the two node
labels; drafted in work #292). The design is the certified research of work #286, distribution and pairing
specification `sha256:464eb76fbca2f6a8c0ceeb1604b734b3f985b3858922fd499e6ded62a07a03bd`, and work #287, wire contract
`sha256:c0d93c929220ef4e31b3cf003437746c6cdf26f22efc0dda8b7259200ac75bec` with 58 golden vectors
`sha256:cc59cca9b4cb45a042a83b159a413ff981c3e613330442d54895f5b82c7c4c71`. The node-label bridge builds on the work
#292 specification `sha256:c6e151c01493afed3fb648f53d7a3dde00f2081f41ccbde5c22d9e85c750f3c6`. Nothing here is enabled
on a live host by this change.

## Context

A second machine can make Endora's watch more honest: each node reports the other's silence, and a responsibility can
name a watchdog that is not the machine it watches. The unsafe way to get there is a system that copies itself onto
other machines; that is the shape of a worm, it carries credentials nobody approved, and nobody can say afterwards who
allowed it. The safe way is an explicit ceremony that the owner runs on both machines, a fixed wire format with no
negotiation, pinned keys, and authority granted per responsibility, never by a node's own description of itself.

Work #287 left two notes open. N3: the reference refuses a revocation notice that names the receiving node, so a
revoked joiner never learns it was dropped, and nothing said what revocation means on the joiner side or how a
machine comes back. N4: the endpoint a joiner dials had no grammar (bracketed IPv6 in particular), and three sentences
of the release specification were imprecise.

Core's dependency tree has no Ed25519 or HMAC crate. `sha2` is already a dependency of the foundation crate; `ring` is
in the lock file but only the legacy node and the TLS stack use it.

## Decision

1. **Pure rules in the domain.** The module `domain/pairing/` holds the closed message types, the six states, the fixed
   check order (forbidden keys anywhere, known type, negotiation keys, version, exact shapes, then the handler), the
   state machine and its 24 refusal codes; its `endpoint.rs` holds the endpoint grammar. All of it imports `std`
   only: no clock, file, socket, random source, JSON crate or crypto crate, and a purity test enforces it. Bytes enter
   as a domain-owned decoded value, time as seconds, and cryptography as verified facts (proof verdicts, key
   fingerprints, a signature verdict) that the application computes through a `PairingCrypto` port. The one-time code
   never enters the domain.
2. **The certified vectors are the contract.** All 58 #287 vectors and 76 supplemental vectors (N3, N4 and signature
   cases) replay in the domain's tests from repository fixtures. The fixtures group long hexadecimal values in blocks
   of sixteen so the repository privacy scan stays at zero findings; the test decodes them and pins their hash.
3. **Revocation is unilateral, immediate and final (N3).** `pair revoke PEER_ID` on either machine needs only the
   owner on that machine. It takes effect at once, without the peer, while partitioned or offline, and drops every
   grant tied to that peer in the same transaction. A signed notice to the peer is best effort and advisory; a notice
   that names the receiver and comes from its pinned peer is honoured, because it can only remove trust. A revoked
   key is never pinned again on either side (a unique index is the second wall), and a returning machine needs a new
   `pair start` ceremony and a new key.
4. **One endpoint grammar (N4).** A peer endpoint is scheme, host and port: `https`, or `http` only for a loopback
   literal while no TLS is required; a bracketed IPv6, a strict dotted IPv4 or a lowercase hostname; port 1 to 65535
   without leading zeros; a host that spells a number any other way (octal, hexadecimal, shorthand) is refused.
   Userinfo, zone ids, paths, queries, fragments, percent-encoding and non-ASCII are refused, each with its own fixed
   code, checked in a fixed order and never echoed. IP literals must be loopback or private;
   every address a hostname resolves to must pass the same scope check; redirects are never followed.
5. **Real node identities without a rebuild.** `node-primary` and `node-watchdog` stay as logical slots. Schema step 14
   adds `pairings`, `pairing_offers`, `pairing_grants` and `node_slots`, which binds a slot to an active pairing over
   time; no step 13 table, CHECK, trigger or row changes. Grants reference a responsibility and, in wire version 1,
   cover only `read_only` and `idempotent_informational`.
6. **Three slices.** 8a ships the pure rules, the fixtures and the purity test with no change to `Cargo.toml`,
   `Cargo.lock` or the schema, and nothing reachable at runtime. 8b adds schema step 14, the application service and
   the commands behind the config line `pairing on` (default off; the ceremony on loopback only), and one new
   dependency edge, `ring`, for Ed25519 (no new package), which needs an independent review. 8c adds the
   authenticated transport and the heartbeat loop; enabling it on real machines is the owner's decision.
7. **Release-specification errata (N4).** The action pins and release image digests are placeholders, but the base
   image digests are real pins; the Desk refuses every non-loopback listen address and has no override; the release
   hygiene URL pattern must also see a bracketed IPv6 host. The certified specification is not edited; the next
   release step applies these readings.

## Consequences

- Wire version 1 keeps every certified outcome. The two additions (a received notice naming the receiver, and the
  revoked-key refusal) change no message shape, so no version bump is needed; the strict reading is kept as a
  recorded expectation in the vectors.
- An invalid signature is refused as an unpinned peer: no new wire code is introduced for it.
- Schema 14 (8b) is refused by older binaries, as for every step. A third node, or two watchdogs for one
  responsibility, still needs a table rebuild and its own decision.
- `pair list` and `pair revoke` are never gated by the config line: turning pairing off must never prevent removing
  trust.
- Heartbeat constants stay provisional until the responsibility contract of work #272 is certified.

## Slice 8b

Built in work #313 (specification of work #296, schema DDL
`sha256:f538fdfe3e2e030cef61065fc157159bafcb78b8ee02bb75e7dfdef3e1b8d935`). Schema step 14 adds `pairings`,
`pairing_grants`, `revoked_peer_keys` and `node_slots` with 3 indexes and 25 triggers, copied verbatim; no step 13
object changes. D3: one transaction revokes (the key is recorded first, then the record ends, and an AFTER trigger
drops its grants and unbinds its slots), and a revoked key is never pinned again (the application refuses it, and so
does the database). D4: the one-time code lives in memory only; the store holds its SHA-256. D5: `pair start` and
`join` exit 2 with the line off before the database opens, and with it on after every local check, writing
nothing, because there is no transport yet; the code is never asked for. D8: the joiner checks the issuer's key
(canonical, not revoked) and the offer's time before it makes a key or a row. D19: `ring` 0.17.14 is an edge in
`domains/foundation` only (the lock file gains one line, 0 new packages) and is named only in
`infrastructure/pairing_crypto.rs`. Keys are PKCS#8 files, mode 0600 in a 0700 `DB.pairing-keys/` beside the
database, never in the store, the snapshot, evidence or `backup`. `pair revoke` returns the signed revoke notice
for 8c to deliver; it is signed before the key is unlinked. The Rust tests mirror `verify_schema14.py` (68 checks,
60 single and 10 layered planted defects): every one of the 25 triggers removed alone is caught by its named check,
and 10 layered pairs are each masked alone and caught together.

## Slice 8c

Built in work #315 (specification of work #297, with the #299 and #306 CF1 withdrawal of D13(b)). D1: the transport
is a port in the application (`PairingTransport`, `PairingNoticeStore`) with its adapter in the composition root
(`app/foundation/src/pairing_http.rs`), the only file that names `rustls` or opens a listening socket; the
foundation crate gains no TLS, HTTP or async dependency. D3 to D7: TLS 1.3 only with the ring provider passed
explicitly; RFC 7250 raw Ed25519 public keys, no certificate and no certificate authority; the listener picks a key
per handshake by SNI (`offer.pairing.invalid`, `OWN_ID.pairing.invalid`; any other name aborts the handshake); the
client decides the pin inside the handshake, before any HTTP byte, for every pinned route and the ceremony POST; the
hello is the one unpinned request of the ceremony and its key must equal the TLS key. D11: a hand-written HTTP/1.1
codec with fixed caps (65,536-byte bodies both ways, 413 before a body byte is read, 8,192 header bytes and 32
lines, 1 to 7 length digits, no `Transfer-Encoding`, no redirects, 8 connections, one request per connection) and
fixed timeouts. D13: each tick appends this machine's own node-level heartbeat row at most once per 120 s; D13(b),
a row written under the peer's slot by the receiver, is withdrawn and never written. D14: a pairing's failure is
one line for that pairing and never stops the others. D18: a revoke's signed notice is kept as
`DB.pairing-keys/OWN_ID.notice` for 7 days from `ended_ms`, served on the notice channel with the listener's own
notice key (made at bind, swept after a crash, forgotten at stop), pushed by a joiner until heard, and a body from
the unpinned notice route counts only when it is a `revoke` that verifies under the pinned key. D19: the listener
never touches Core; requests cross a bounded inbox to the loop thread, and the pin long poll waits on a slot shared
with the owner's prompt. D22: `rustls` 0.23.43 is an edge of `endora-foundation-cli` only (one line in the lock
file, 0 new packages), after the owner's dependency review. D23: `pair start` runs its own listener for the window
(`--bind`, else the `pairing-listen` line, else loopback port 8443); `serve` listens only with `pairing-listen`.
D25: keys are never cached; every handshake signs through `PairingCrypto`, so a forgotten key serves no new
handshake. The simulator of the specification (D21) ran 22 scenarios; the Rust tests cover the same ground on real
rustls over loopback, including two real processes pairing, a heartbeat and a revoke heard after a restart.

## Slice 8d

Built in work #321 (specification of work #299, certified APPROVE_SLICE8D_SPEC). G1 and G2: `GrantEvent` and the
pure `apply_local_grant` (LG1 to LG7, no new refusal code) leave `LocalEvent` untouched; `GRANT_ISSUED` is appended
last and is never on the wire. G4 to G6 and G13: `pair grant` issues one grant in one `BEGIN IMMEDIATE` in its own
process; the issued `pairing_grants` rows are the durable outbox, and `serve` rebuilds the signed notice from them
byte for byte (Ed25519 is deterministic), checks its `owner_proof_ref` before signing (a mismatch is
`GRANT_REF_MISMATCH`, evidence `core.grant_ref_mismatch` once, never offered), and offers the head of the outbox only,
in `seq` order, one per ack round trip, again after `min(30 s * 2^(n-1), 900 s)`. The ack is the joiner's `last_seq`,
learned only from an applied frame's signed `grant_ack`. A grant's `seq` and `pair revoke`'s notice take the floor
`MAX(issued seq) + 1`. G7: schema step 15 adds `peer_log_cursors` with six guards. G8, G9 and G14: replication rides
`POST /v1/pairing/log` on the 8c pinned channel; a frame carries only rows of responsibilities both sides hold a live
grant for with the same definition digest, plus node-level rows when the receiver accepts any; the sender counts the
exact encoded bytes against the 65,536-byte cap, and the receiver checks its own slot, then runs checks 4 to 13 and
the write in one transaction (any refusal writes nothing). G10: D13(b) stays withdrawn, and D13(a), the per-tick
liveness row of 8c, is removed: liveness comes from the runtime's replicated heartbeat rows. G11: the runtime
amendments are recorded in ADR 0158. G12: no exactly-once claim; a partition gives at most the duplicate bound per
key. The proofs are the Rust tests X01 to X16, eight of them over real TLS 1.3 on loopback in separate Cores; the
crate adds no dependency line and the lock file is unchanged.

## Not built

Key rotation for a live pairing, grants for consequential effects, a run
between two real machines, reconcile wired into run-due, and any discovery. No message type installs, starts or
upgrades software, and none will.
