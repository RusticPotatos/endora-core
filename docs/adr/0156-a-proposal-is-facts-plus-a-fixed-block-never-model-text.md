# 0156 - A proposal is facts plus a fixed block, never model text

## Status

Accepted, 2026-12-14, EXPERIMENTAL. AI-assisted (Claude). Builds on
[0155](0155-the-desk-a-read-only-window-on-core.md) (the read-only Desk) and
[0153](0153-advisory-diagnosis-of-a-failed-watch.md) (advisory diagnosis). Nothing here is enabled on
a live host by this change.

## Context

A pinned image can go stale. Deciding whether to propose a newer pin needs the registry's tag list, and
a proposal shown to the owner must not be text a model wrote or text a registry could plant.

## Decision

1. **`registry.pin` is a pure observe-band capability.** Its decision is a closed seven-variant Rust
   enum (`propose`, `abstain` or `current`, each with its reason), so an illegal pair cannot exist.
   Core's fact check has no cross-field rule and no claim is made that it has one. Facts are
   `checked`, `proposal` and `reason`; the rest is a fixed-shape block whose only free text is a tag
   name or digest that passed a strict validator.
2. **Tags come from a host-written file or the network, never from a model.** `FilePages` reads
   `page-{1..5}.json` under one directory held open since startup, each part opened relative to the
   one before with links refused at every step, and judges type, size and age on the opened file;
   it fails closed when stale. A pin's `next` link must stay on the same repository and a listing
   is held to 100 records a page and 500 in all. `registry.tags` keeps its own source and rules.
3. **The Desk only parses the block.** A strict pure parser turns a result row into a card; any
   deviation is shown as `unreadable` with the raw text escaped and cut. The Desk adds no write route,
   no schema change and no `desk-v1` change.
4. **No action.** Nothing edits a pin, opens a change or pushes. The owner acts.

## Consequences

- A planted tag name or note cannot become an instruction: the block is parsed, escaped and inert.
- Floating pins that match a stable versioned tag by digest are offered as "ready to freeze" in a
  separate quiet section.
- Accuracy on real registries is measured offline only (replayed saved pages); a live run is not claimed.

## Not built

Any pin-editing action, a network page reader on a live host, delivery of proposals, and any model in
the decision.
