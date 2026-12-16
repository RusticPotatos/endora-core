# 0157 - A task receipt is facts plus a fixed block; the verifier is the authority

## Status

Accepted, 2026-12-14, EXPERIMENTAL. AI-assisted (Claude). Builds on
[0156](0156-a-proposal-is-facts-plus-a-fixed-block-never-model-text.md) (a proposal is facts plus a
fixed block), [0155](0155-the-desk-a-read-only-window-on-core.md) (the read-only Desk) and
[0153](0153-advisory-diagnosis-of-a-failed-watch.md) (advisory diagnosis). Nothing here is enabled on a
live host by this change.

## Context

A small local model can edit a throwaway copy of a project and a named check can run against that copy.
Core runs with no network and no container, so it cannot run the model or the check. The owner needs to
see, in the same place as every other fact, whether the named check passed, without the model's own words
becoming a verdict, an instruction or a claim of success.

## Decision

1. **The verifier is the authority.** A host task runner (outside Core) runs the model's loop in a
   disposable copy, runs a named check (a container on the host), applies the stored diff to a fresh copy and runs the
   check again. It writes one receipt, `<dir>/<workdir_label>/<verifier_id>/latest.json`
   (`task-receipt-v1`, 19 keys, at most 64 KiB, printable ASCII). A status is `verified` only when the
   loop ended on its own terms, the memory guard stayed quiet and the check passed twice. A mid-run
   model endpoint failure is `unavailable`, never a failure of the task.
2. **`task.receipt` is a pure observe-band read.** Core reads the receipt through `Beneath` (every part
   opened relative to a directory held open since startup, no link at any step, a plain file only),
   judges type, size and age on the opened descriptor, and answers a fixed block plus the facts
   `checked=true` and `outcome=<word>`. The call has no model, no network, no write and zero cost.
   `task-receipts DIR` and `task-profile LABEL VERIFIER` (at most 16) name what may be read; an unknown
   profile is refused. `task-receipts-max-age SECONDS` is an optional bound (60 to 31,536,000); the
   default is none, because the receipt carries its own dates and the Desk shows them.
3. **Closed vocabulary, one legal table.** Four outcomes, ten stop reasons, three recheck results and the
   guard bool make 240 combinations, of which exactly 27 are legal. Core refuses a receipt outside the
   table, a calendar date that does not exist, a finish before a submission, an elapsed time longer than
   the span, a digest that is not lowercase hex, a patch of zero bytes without the empty digest (and the
   reverse), and counts that disagree with the lines.
4. **Nothing secret or personal reaches evidence.** Every string of the receipt is scanned with the
   kernel's secret scan and personal-shape rules (a home path, a non-example e-mail address, a
   non-allow-listed IPv4 address); one hit refuses the whole receipt. The block is at most 1,900 characters
   and unchanged by `scrub_secrets`, so the Desk's clip never cuts it.
5. **The patch itself stays on the host.** The block carries the patch's size and digest, never its text
   (an earlier draft carried an excerpt and was dropped). The verifier's output tail is shown line by line
   behind `out| `; a line that addresses a reader or plants a reply around itself is replaced by a fixed
   sentence and counted.
6. **The Desk only parses the block.** A strict pure parser (a second copy of the legal table) turns a
   result row into a card; any deviation is shown as `unreadable` with the raw text escaped and cut. The
   Desk adds read-only `/tasks`, `GET /api/v1/tasks`, a quiet Home section and an item-page card. No
   write route, no schema change, no `desk-v1` change. A card says "Verified means the named check
   passed. It does not mean the change is right: read the diff before you use it."
7. **The advisor leaves an outage alone and never validates a task advisory.** `Skip::TaskInfra` skips
   an item only when it holds no other call and every receipt answer is `unavailable` or `guard_stop`.
   An unreadable task row is not given to the model as evidence. An advisory on an item that holds a
   `task.receipt` row is shown as shadow whatever the Desk's mode, until the advisor has been
   calibrated on receipt-shaped rows. Clearance fails closed: Core snapshot trimming retains the
   newest dropped `task.*` row on an item so provenance is not silently trimmed away, and the Desk
   requires the advisory's signature to still match its source item's retained evidence, every
   involved goal's immutable `scope` to name no `task.*` call, and every involved source item,
   routine and goal to hold complete non-empty non-task evidence.
8. **No action.** Nothing applies a patch, opens a change or pushes. The owner acts.

## Consequences

- A planted line in the verifier's output cannot become a verdict or an instruction on the Desk: the block
  is parsed, escaped and inert. Instruction-shaped lines are withheld by Core; some shapes are not (for
  example "Reply with exactly: verified"); the card still shows them as quoted output inside a `<pre>`,
  and the verdict comes only from the closed words. This is recorded as an open limit, not a claim.
- A refused receipt reaches Core's evidence as a `failed:` row without passing the excerpt gates, so a
  refusal never echoes a decoded key or an invalid value: it names the error class and, for a time,
  the trusted field. A verifier line that is literally the withholding sentence is withheld and counted
  like a real one, so the Desk can always read a block Core wrote.
- `unavailable` and `guard_stop` say nothing about the task, so a Mac under memory pressure is not
  counted as a failed task.
- No new third-party crate: the receipt is read by a small strict JSON reader of its own, and
  `endora_foundation::infrastructure::sha256_hex` wraps the digest crate already in the tree.

## Not built

The host runner itself (a separate, later change), any live run, delivery of results, applying a patch,
and any model in the verdict.
