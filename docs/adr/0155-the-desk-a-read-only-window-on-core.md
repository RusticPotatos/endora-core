# 0155 - The Desk: a read-only window on Core

## Status

Accepted, 2026-12-13, EXPERIMENTAL. AI-assisted (Claude). Builds on
[0152](0152-owner-notices-an-outbox-and-a-local-sink.md) (the notice key defines a failure episode),
[0153](0153-advisory-diagnosis-of-a-failed-watch.md) (advisory diagnosis) and
[0154](0154-pinned-parser-adapters-the-one-exception-to-text-is-never-a-fact.md) (the adapter exit-code
reasons). Nothing here is enabled on a live host by this change.

**Amended 2026-12-17 (work #267, Slice 6):** the Desk gains an opt-in, default-off, authenticated owner
request path (`owner-submit on`). It never writes to Core or the spool: it writes one canonical
`task-request-v1` into its own one-way inbox. A host promoter (`deploy/tasks/desk_inbox_promote.py`, run as the
runner user) is the second, independent judge of every inbox file and copies accepted bytes into the spool, so
the inbox stays an untrusted directory and Core's authority is unchanged. With the flag off the Desk is read-only
exactly as decided here. Enabling it on a live host stays owner-reserved. See
[the Desk API](../desk/api-v1.md) and `deploy/tasks/README.md`.

## Context

Core answers `status` and `notices` on the command line, but the owner has no page to look at, and
the advisory diagnosis needs a model that Core's own container (`--network none`) cannot reach.
Adding a listener, a model client or a write path to Core would widen the one component that holds
authority.

## Decision

1. **Core writes a file.** The `snapshot-file` config line (mirroring `notice-file`) makes each tick
   write a `desk-v1` JSON snapshot atomically (a uniquely named temporary file made with
   `create_new`, so a planted symlink is never followed). Core never reads credential storage or
   `owner.token` into it, and every free-text field passes through the shape-based secret
   scrubber; the scrubber cannot recognize an arbitrary secret written as plain prose.
2. **The Desk only reads it.** `endora-desk` is a separate binary (`app/desk`, ROCA: a composition
   root and interface) that answers `GET` and `HEAD` only, listens on loopback only, starts no
   process, has no container runtime access and adds no third-party crate. A source test fails the
   build if that stops being true.
3. **The advisor lives outside Core.** It calls a loopback OpenAI-compatible model and reuses Core's
   pure diagnosis checks and the guard from ADR 0153 through `application::advise` (the store-free
   half of `diagnose_item`). It runs in shadow by default; an advisory is kept in the Desk's own
   `desk.db`, once per failure episode, and nothing reads it back into an action. Models propose;
   Core's checks authorize.
4. **Step 0.** The pinned-adapter runner explains a crash from a fixed exit-code table, and on Docker
   exit 125 does one read-only `docker image inspect` to say whether the pinned image is missing.
   The words come from the table, never from the adapter's text, so no schema changes.

## Consequences

- The viewer and the model call are outside Core's trust boundary and can be deleted without
  touching Core.
- A missing, unreadable or corrupt snapshot is a 503 on every page and data API except `/about`,
  which describes the Desk itself and answers 200 without Core's data. A stale one is shown
  with a red banner (pages and the data API answer 200; only `/api/v1/snapshot` carries
  `desk.stale: true`), and `/api/v1/health`, which
  a monitor reads by status code, answers 503: nothing reads as healthy when it is not.
- With an `allow-login` list the login check precedes the method gate: an unauthorized write is
  403 (no `Allow`), an authorized one is 405 with `Allow: GET, HEAD`. Nothing routes a write.
- The loopback rule has no override: the listen address is resolved once, every resolved address
  must be loopback, and the same addresses are bound.
- The advisor's accuracy is not claimed: shadow mode exists so the owner can measure it first.

## Not built

A write or approve path from the Desk (beyond the default-off owner request path in the amendment above), delivery of notices, a non-loopback listener, a model that is
not on the same host, and any live deployment.
