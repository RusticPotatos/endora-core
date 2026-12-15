# 0154 - Pinned parser adapters: the one exception to "text a command printed is never a fact"

## Status

Accepted, 2026-11-25, for a **practice run on a non-live copy only**. AI-assisted (Claude). The owner
decided on 2026-11-25 that the integration be built and rehearsed first; **enabling an adapter on a
live instance, and classifying any adapter, stay reserved to the owner** and are not done by this
record. Builds on [0150](0150-current-architecture-the-foundation.md) (the foundation) and on the
Docker and `bwrap` confinement backends of the git capability.

## Context

Until now a fact has come only from what Core's own code observed: a connection opened, a status
line it parsed, an exit code. `probes.rs` says it in one line: text a command printed "is never a
fact". That keeps Core's checks out of reach of anything a remote service or a log can say, and it
has a price: the useful readings (how many ports listen, how much memory is free, how many updates
are pending) are printed text, and a person reads them by hand.

A sealed experiment (adapt-eval v0.5, 25 Nov 2026) asked a model to write small parsers for such
text. Under a fixed gate (security scan, own tests, hidden correctness cases, 66 wrong-shape cases
that must be refused, structural contract) six of six families were accepted, 28 of 28 real outputs
were read correctly and 17 of 17 deliberately wrong inputs were refused. The result is one run of
one creator model, observe band only.

## Decision

**Text becomes a fact only through a parser the owner classified, pinned by hash, ran confined, and
whose words never enter the record.** This is a narrow exception, not a change of principle:
everything else printed by a command, a remote service or a model is still never a fact.

- **The owner's config line is the classification.** `adapter <family> <probe-name> <tree-sha256>
  observe fact=<name>:<type>...`. The facts the call may return are the ones on that line (`int`,
  `int:lo..hi`, `bool`, or `word:a|b` from a closed list), not the ones the adapter's own `adapter.json` claims;
  that file and `manifest.json` are only cross-checked, and a disagreement, a `network` or `writes`
  claim, a non-empty `egress`, `write_scope` or `secrets`, or a band other than `observe` refuses the
  line when the config is read. **The only band accepted is `observe`**: this path cannot classify
  anything above it, so it can never grow into authority over an action.
- **The text comes from an owner-configured command probe**, run exactly as `probe.run` runs it
  (scrubbed environment, no stdin, no network of its own), kept whole up to 256 KiB. A command that
  exits non-zero, is ended by a signal or prints more than the cap is **not parsed**: a table cut
  short can look whole.
- **Pinned.** The adapter is a directory `<data>/adapters/<sha256-of-tree>/` (the tree hash the gate
  computes: sorted `[path, sha256]` pairs as compact JSON; a symlink or an odd file name is refused),
  copied there by the owner, never fetched, never inside the repository. Core recomputes the hash at
  start and before every call. At start a mismatch leaves the adapter **not offered** (the owner's
  other commands, the stop switch among them, keep working) and says so on stderr; between calls a
  mismatch is a failed call and nothing runs. The call is named `adapter.<family>.<hash8>`, so a
  policy row granted for one version can never authorize another.
- **Confined, as a read-only filter.** `python3 -I -S -B adapter.py` reads the text as
  `{"text": ...}` on stdin and writes one JSON object, in a 10 s wall clock, with the adapter
  directory read-only, no network, no writable path but a small tmpfs, memory and cpu limits and an
  answer capped at 64 KiB. Under `bwrap` where it can run (address-space, cpu and file limits through
  `prlimit`; no process limit, because `RLIMIT_NPROC` counts the whole user), else in a Docker
  container from a local image (`adapter-image`, never pulled). With neither, **nothing runs** and the
  call fails.
- **What each answer becomes** (`decide`, `check_facts`, the evidence record, acceptance and the hash
  chain are used as they are; no line of them changes):

  | The adapter says | Core records |
  |---|---|
  | `ok` and facts | the facts, the command's raw text beside them for offline replay, profile `adapter:<hash8>:<backend>` |
  | `partial` and facts | a **failed** call that keeps the checked facts: a criterion is never met by a partial read |
  | `refused` | a failed call, no facts (a watch counts the failure and pauses at its cap) |
  | not the contract, over time, crashed, too long | a failed call, no facts |
  | a fact the line did not declare, or of another type | a contract violation: the result is refused and the goal stops until the owner resumes it |

- **No adapter text enters the record.** The adapter's `reason` is dropped; Core writes fixed words
  and a four-way bucket (`adapter 09d771f6: partial (more than a quarter, up to half, of the rows
  parsed)`; see the amendment of 15 Dec 2026 below, which corrects an earlier claim that the counts
  and names of an answer were not printed). The existing instruction scan caught only
  20 of 55 planted instructions in adapter text, so it is a floor and not the control; the control is
  that no such text is ever stored or shown to a model.
- **Authority is unchanged.** The caller still needs a policy row for that exact call name at band
  `observe`, the goal's scope must name it, the item must be running and the stop switch off. Cost
  is zero and unenforced, exactly as `probe.run` declares.
- **Revoke** by deleting the config line (the call becomes `UnknownCall`); immediate stop by the
  stop switch. **Roll back** by removing every `adapter` line or running the previous binary: there is
  no schema change, so the old binary reads the store unchanged, and facts already written stay.

## Consequences

- One new capability beside `probe.run`, in the composition root (`app/foundation/src/adapters.rs`),
  one read-only filter runner in the confinement module and one function in the observe crate that
  reads a command's text whole. `endora-foundation-cli` gains `sha2` (already in the lock file).
- A call that fails keeps no raw text (`CallFailure` has no evidence field, and the domain is not
  changed): the text of a refusal is not replayable. A silent misread the adapter still accepts is
  the dangerous case and is only mitigated: the raw text of every accepted fact is kept, `partial` is
  a failure, and a live start begins in a shadow period in which no goal's criterion reads the facts.
- The Docker backend needs the daemon's socket, and `bwrap` needs unprivileged user namespaces; a
  Core in a container has neither by default. Live use therefore needs a deliberate choice of where
  the parser runs; this record does not make it.

## Not built

- No model creates or classifies an adapter at run time. Whether an adapter is enabled on a live
  instance is **not asserted here**: a deployment configuration was seen on 15 Dec 2026 to declare
  adapter lines (a configuration inspection only; the running service was not checked).
- Families without real samples (`smart_health`, `nginx_log`, the canary) and `zpool_status` (an empty
  shape only) are not part of the first wave.

## Amendment, 15 Dec 2026 (work #240, Slice 2a): the refusal channel

An independent audit found that the sentence "No adapter text enters the record" was false as built:
an adapter chooses names, words and numbers, and four refusal paths printed them. Slice 2a closes
those paths; it changes **text only**, not the answer contract, the grammar of an `adapter` line, the
pinned `adapter.json` manifests, the store schema or the `desk-v1` keys.

- A fact the call does not declare is refused as `a fact that <call> does not declare` (no name); an
  off-list word as `fact field <declared name> is not a valid word of [<declared list>]` (no value).
- A partial answer names one of four buckets of `parsed / seen` (at most a quarter, at most half,
  at most three quarters, more), by exact integer comparison; neither count is printed. A partial
  still keeps its checked facts and is still a failure.
- A crash prints a fixed sentence for a signal, exit 126, 127, 137 and the two Docker 125 cases, and
  one generic sentence for every other exit code.
- A registry page's `next` link, its JSON error position, its record count and the HTTP client's
  error text are no longer printed; a page walk names only the repository it was asked for and its own
  page counter. `FilePages` no longer names a repository, page or file that a page's `next` chose.
- The `desk-v1` clip marker reads `[truncated: kept N characters]`, without the original length.

**Stated limits.** (1) The accept/refuse bit, the closed class, timing and the facts of an accepted
or partial answer remain: bits are not harm. (2) One call has `N + C` observable states, where `N`
counts the admissible ok and partial answers (fact values, presence, **order** and the partial bucket)
and `C` the other closed outcome classes, some of which depend on the trusted declared names and types.
No bound of 64 bits or 8 bytes is claimed by Slice 2a: ranges, canonical order and a load-time budget
are Slice 2b, below, which corrects this. (3) Across calls the leakage adds. `max_uses_per_item` is optional and
counted per actor, call and item, so a finite cumulative bound needs a finite cap on every applicable
policy row; without one there is no finite guarantee. (4) The statements cover the adapter-controlled
refusal projection only. The accepted raw command text kept in evidence, the registry success and
abstention blocks (tags, digests, `ignored` counts) and `Fault::said` (which repeats model-chosen
source text) are outside this fix. (5) `registry.tags` does not require a `next` link to stay on the
same repository; `registry.pin` does.

## Amendment 2, 15 Dec 2026 (work #240, Slice 2b): the view budget, ranges and canonical order

The line grammar gains `int:lo..hi` (inclusive signed 64-bit decimal endpoints, canonical numbers
only: no `+`, no leading zero, no `-0`, no space; a singleton is allowed). A bare `int` is still
read and means the full `i64` range. A ranged int is still an `int` to `adapter.json`, so a pinned
manifest needs no rehash and the call name `adapter.<family>.<h8>` is unchanged. The ranges are the
owner's, in the config line; an adapter cannot widen them.

- **The budget.** Every fact is optional, so a fact of width `w` (an int range, 2 for a bool, the
  list length for a word) adds `w + 1` states and `P` is their product. An ok answer is one of `P`
  assignments; a partial needs at least one fact and names one of four buckets, so `(P - 1) * 4`
  more: `N = 5P - 4`. **A line is admitted iff `N <= 2^64`** (not `floor(log2 N) <= 64`), in checked
  `u128` arithmetic with no float; an overflow is a refusal, never a wrap. It runs when the config
  line is parsed and again in `Adapters::load`, so a line built by hand gets the same checks. A line
  over the budget is a start-up refusal with `config line <n>` (a bare `int` alone is over: 66.3 bits).
  Word-list entries are counted as written, so `N` is exact for distinct entries and an upper bound
  when an entry repeats.
- **Range enforcement.** An int outside its declared range, in an ok or a partial answer, fails the
  call with one fixed sentence (`unreadable output (a value outside its declared range)`), keeps no
  facts, and is never clamped or fixed up. A JSON integer beyond `i64` is still `not the contract`.
- **Canonical order.** Facts are stored in declaration order (undeclared names last, refused by
  Core's closed check), on both the ok and the partial path, so the order an adapter chose carries
  nothing. Twenty booleans were 81 bits of order alone (`20! * 2^20`); they are now 34 bits.
- **The guarantee, stated honestly.** One admitted view (ok or partial) is one of at most `2^64`
  states: this is the only "64 bits" claim. One call has `N + C` states, `C <= 15 + 2k` closed other
  classes (the accept/refuse bit is inside `C`), so `N + C` can exceed `2^64` and stays below `2^65`:
  at most 8 whole bytes per call. A K-byte guarantee needs `2^(8K) <=` the number of distinct
  observable states (an injective encoding of every message), decided by counting, not by a prefix
  that happens to match. Across calls the leakage adds: with a finite `max_uses_per_item` on every
  applicable policy row, one item admits at most the sum of the caps times `log2(N + C)` bits per
  adapter; a row with no cap has no finite guarantee, and split lines or more items add capacity.
- **Outside the claim.** The accepted raw command text kept in evidence, registry success and
  abstention blocks, `Fault::said`, timing, and meaning carried by a closed `word` fact.
- **Admission stays strict.** The new binary refuses an old bare-int config wherever that config is
  read; the old binary refuses `int:lo..hi`. They move as one coordinated pair. The stop switch
  stays reachable with no config at all (omit `--config`, unset `ENDORA_FOUNDATION_CONFIG`, pass
  `--db`): a regression test pins that route and that the same over-budget config handed in is refused.

## Alternatives considered

- **Trust the adapter's own `adapter.json` for the facts.** Rejected: then the model that wrote the
  code classifies it. The owner's line decides.
- **Let the adapter's `reason` into the record, scanned.** Rejected for the recall above.
- **Parse in Core's own process.** Rejected: model-written code in the authority boundary's process.
- **A new capability crate.** Rejected for now: one module and one helper, no abstraction without a
  second user.
