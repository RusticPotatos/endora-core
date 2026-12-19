Status: EXPERIMENTAL

# The Desk and the `desk-v1` snapshot

The Desk (`endora-desk`, `app/desk`) is a read-only window on Core. Core writes one JSON file, the
`desk-v1` snapshot; the Desk reads that file and nothing else of Core's. This page is the contract
between them and the Desk's own HTTP interface. The decision is [ADR 0155](../adr/0155-the-desk-a-read-only-window-on-core.md).

## What the Desk is not

- It does not write to Core, call Core, hold Core's owner token or open Core's database.
- It answers `GET` and `HEAD` only. Every other method gets `405` with `Allow: GET, HEAD`, except
  that when an `allow-login` list is set the login check comes first (see "Order of checks"). The one
  exception is the default-off owner request path (see "Owner requests"): with `owner-submit on`, two
  `/api/v1/owner/` routes take a small JSON `POST` and one takes a `GET`.
- It starts no process and has no container runtime access. A test fails the build if its source
  names a process call, the container runtime or its socket.
- It adds no third-party crate (`serde_json`, `rusqlite` and `sha2` are already in the lock file).

## Core side: the `snapshot-file` config line

```text
snapshot-file /path/to/snapshot.json
```

Each `run-due` and `serve` tick writes the snapshot atomically (a temp file in the same directory,
synced, then renamed; mode 644), also when the stop switch refuses the run, so the Desk can show the
stop. A snapshot that cannot be written is said on the run's output and retried on the next run; it
never fails the run. Without the line nothing is written. The writer makes a fresh, uniquely named
temporary file with `create_new` (it never follows or truncates anything already at that name), so
a planted symlink cannot redirect a write. Core never reads credential storage or `owner.token` into
the file. Every free-text field it exports (goal, criterion, routine, item and notice titles,
reasons, evidence, diagnosis answers and faults) passes through the same shape-based scrubber as
`diagnose` (`DB_PASSWORD=...`, `Bearer ...`, known key shapes, private key blocks). The scrubber
recognizes credentials by shape and by the name they are given; it cannot find an arbitrary secret
written as plain prose, so the guarantee is "known shapes are removed", not "no secret can appear".
Protocol ids, timestamps and enum names are not scrubbed.

## The `desk-v1` document

Top level fields: `schema` (`"desk-v1"`), `generated_at_ms`, `core` (`version`, `store_schema`),
`stop_switch`, `goals`, `routines`, `items`, `evidence`, `needs_owner`, `notices`, `diagnoses`, and `responsibilities` (optional: only when Core holds at least one).

- `goals`: id, title, why, state, acceptance policy, tier, `items_total`, `items_by_state`, `stopped`.
- `routines`: id, goal, title, status (`running`, `paused_failures`, `paused_owner`, `retired`),
  cadence and failure counts.
- `items`: recent items per goal (bounded), with state and timestamps.
- `evidence`: rows by item id for the newest items only, each clipped (`[truncated: kept N
  characters]`) and bounded in count.
- `needs_owner`: what waits for the owner (accept, confirm, resume goal).
- `notices`: the failing and recovered notices with their keys (`rN-failing-<ms>`, `rN-recovered-<ms>`).
- `diagnoses`: Core's own advisory diagnoses (ADR 0153), if any.
- `responsibilities`: additive, EXPERIMENTAL (ADR 0158): each responsibility's record, its SLO report and its 20 newest occurrences (closed words, ids, times; parameter text scrubbed). Absent when Core holds none, so older snapshots read as before.

The Desk parses these into typed values (unknown fields are ignored, so Core may add fields; a
different `schema` string, a file over 16 MiB or malformed JSON is refused) and re-serializes only
the typed fields.

## Desk side: HTTP

| Path | What |
|---|---|
| `/` | Home: stop switch, what needs the owner, failing watches, the freshness of the data |
| `/goals`, `/goals/ID`, `/routines`, `/episodes`, `/proposals`, `/items/ID`, `/about` | Responsive HTML, no script, no outside resource, every value escaped |
| `/api/v1/snapshot` | The snapshot plus a `desk` object (`as_of_ms`, `age_ms`, `stale`, `advisor_mode`, `models`) |
| `/api/v1/health` | `{schema, status, ok, stale, age_ms, ...}`: `200` only when `ok`, else `503` |
| `/api/v1/episodes` | Failure episodes derived from the notices, with the advisory if any |
| `/api/v1/diagnoses` | The Desk's own advisories (`shadow` flag, tokens, no cost) |
| `/api/v1/tasks` | Additive, EXPERIMENTAL: `{schema, tasks}`, the bounded-task cards read from `task.receipt` result rows, newest first, one per working copy and verifier, read only. Each entry has `item`, `evidence_id`, `at_ms`, `profile` (`{workdir_label, verifier_id}`), `task_id`, `state` (`verified`, `failed`, `unavailable`, `guard_stop`, `check_failed` or `unreadable`), `model`, `submitted_at`, `finished_at`, `elapsed_ms`, `guard_ok`, `stop_reason`, `recheck`, `edits`, `diff` (`{sha256, bytes}`: the patch itself never leaves the host), `tool_sha256`, `receipt_sha256`, `withheld`, `shown` (`{out, out_of}`), `output_lines` (the verifier's output tail, quoted) and `detail` (the failure sentence, or the raw text of an unreadable row, cut at 200 characters); fields a row could not give are `null` |
| `/api/v1/proposals` | Additive, EXPERIMENTAL: `{schema, proposals}`, the pin decision cards read from `registry.pin` result rows, newest first, read only. Each entry has `item`, `evidence_id`, `at_ms`, `image`, `pin`, `state` (`propose`, `abstain`, `current`, `check_failed` or `unreadable`), `reason`, `current`, `effective` and `candidate` (each `{tag, digest}` or `null`), `note`, `ignored`, `tags_read`, `host` and `detail` (the failure sentence, or the raw text of an unreadable row, cut at 200 characters) |
| `/proposals` | HTML page of the same cards, newest first, every state; Home groups the readable ones into pin updates, held back and floating pins ready to freeze, and leaves up-to-date pins off the page |
| `/responsibilities`, `/api/v1/responsibilities` | Additive, EXPERIMENTAL (ADR 0158): `{schema, status, responsibilities}` with `status` `unconfigured` (no key), `ok` or `unreadable`; the HTML page of the same, read only |

### Status codes by snapshot state

| Snapshot | HTML pages | `/api/v1/snapshot`, `episodes`, `diagnoses` | `/api/v1/health` |
|---|---|---|---|
| fresh | `200` | `200` | `200`, `ok: true`, `stale: false`, `status: "ok"` |
| stale (older than `stale-seconds`) | `200` with a red "stale" banner | `200`; only `/api/v1/snapshot` carries `desk.stale: true`, `episodes` and `diagnoses` return their data with no `desk` object | `503`, `ok: false`, `stale: true`, `status: "stale"` |
| missing, unreadable, corrupt or unknown schema | `503` with a sentence (`/about` excepted, below) | `503` with `error.kind` | `503`, `ok: false`, `stale: true`, `status` = the same kind, plus `error` |

A stale snapshot is deliberately still shown (the last known data, plainly marked, is more useful to
a person than a blank page), but nothing that reads a status code alone is told a stale Core is
healthy: `/api/v1/health` is the endpoint for that and it answers `503`. An unusable snapshot is
`503` on every data route and every page but one, never an empty page that looks healthy. The exception
is `/about`, which describes the Desk itself, needs no Core data, and answers `200` even when the
snapshot is missing, unreadable, corrupt or of an unknown schema. In the health body `stale` is true
whenever there is no fresh data, including when there is no readable snapshot at all.

### Listen address

The listen address must be loopback (`--listen`, or `listen` in the config). The Desk resolves it to
socket addresses, requires every one to be loopback, and binds exactly those addresses, so a name
is not resolved a second time between the check and the bind. There is no flag or setting that
lifts this: `0.0.0.0`, `[::]` and any non-loopback host are refused at start, and an unknown
argument (including the removed `--allow-non-loopback-for-tests`) is an error.

### Order of checks

1. If an `allow-login` list is configured, the `Tailscale-User-Login` header of a proxy on the same
   host must be on it, else `403` (any method; no `Allow` header, so a stranger learns nothing about
   what the Desk accepts).
2. Then the method: anything but `GET` or `HEAD` is `405` with `Allow: GET, HEAD`.
3. Then the route. So an unauthorized `POST` is `403`, an authorized or unrestricted `POST` is `405`.

With `owner-submit on`, a path under `/api/v1/owner` or `/owner` goes to the owner gate between steps 1
and 2; every other path keeps this order unchanged.

### Owner requests (work #267, EXPERIMENTAL, default off)

Without `owner-submit on` none of this exists: `/owner` is `404` and every `POST` is the `405` above. With it,
the owner can ask for exactly two things, in a closed grammar: one bounded repair run of an allowlisted
profile (`repair LABEL/VERIFIER`, optionally `smallest change`) and the state of a task. The prompt the runner
gets is one of two fixed templates that name only the verifier id; no owner text reaches it.

| Route | What |
|---|---|
| `GET /owner` | One page with a fixed script (its own CSP hash; every other page keeps the no-script CSP) |
| `POST /api/v1/owner/preview` | `{phrase}` or a structured request: the canonical request, its effects and a single-use token (300 s) with a CSRF value |
| `POST /api/v1/owner/confirm` | The token and CSRF value: writes one `task-request-v1` (`via: "gate"`) into the Desk's own inbox and answers the task id |
| `GET /api/v1/owner/task/ID` | The task's state from the spool names and the sealed receipt only; success needs a receipt whose hash checks |

Before any body byte is read: the TCP peer must be loopback (the proxy on the same host), `Host` must match
the configured origin, there must be exactly one owner login (each `owner-login` is also an `allow-login`), and
a `POST` must carry the configured `Origin`, no `Sec-Fetch-Site` other than `same-origin`, `Content-Type:
application/json`, one `Content-Length` of at most 2 KiB and no `Transfer-Encoding`; a confirm also needs one
`X-Desk-Csrf`. Per-owner rate limits (20 previews, 5 confirms a minute) and at most 16 open previews apply. Tokens are HMAC-SHA256 under a key drawn at start-up, so a
restart forgets every preview. A confirm whose write may have happened (`OUTCOME_UNCERTAIN`) answers `202` with
the task id and spends the token; the token comes back only when nothing was written.

The Desk never writes the runner's spool. A host promoter (`deploy/tasks/desk_inbox_promote.py`, see
`deploy/tasks/README.md`) judges each inbox file again and copies it into the spool. Config lines: `owner-submit
on|off`, `owner-login`, `owner-origin`, `owner-profile`, `owner-inbox`, `owner-spool`, `owner-receipts`,
`owner-step-up-sha256` and `owner-deny`; with `on`, a missing or invalid piece stops the Desk at start-up.
Turning it on for a live Desk is owner-reserved.

### The Desk's own database

`desk.db` records its schema version in `meta`. A file whose version is newer than the program's, or
is not a number, is refused before any table or index is made, so a rollback to an older Desk never
alters a newer file.

## The advisor (shadow by default)

When the config names a model (`model LABEL HOST:PORT MODEL [reasoning-none]`, loopback only) the
Desk asks it why a failed watch failed, using Core's own checks (`domain::diagnosis`, including the
guard that refuses a quote that gives orders) through `application::advise`. Advisories are stored
in the Desk's own `desk.db` (mode 600), once per fan-out of identical failures within 15 minutes, at
most one chain per tick and 12 per day. In `advisor shadow` (the default) an advisory is shown only
as "unvalidated advisory (shadow)". It is shown as the advisory only when `advisor visible` is set
and the model's label is in `validated`. Nothing reads an advisory back into an action.

## Config

```text
snapshot /path/to/snapshot.json
db /path/to/desk.db
listen 127.0.0.1:8794
model mac-35b 127.0.0.1:11437 some-model reasoning-none
advisor shadow
validated mac-35b
allow-login jane.doe@example.com
stale-seconds 600
poll-seconds 30
```
