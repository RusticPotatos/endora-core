Status: EXPERIMENTAL · a one-page public threat model for the loopback trust seam; it describes what the code and its tests prove today, nothing more

# Threat model: what `endora-core` stops that guardrail prompts do not

**Question:** what attacks does `endora-core` stop that an LLM guardrail prompt does not?

**Answer in one line:** a prompt asks a model to behave; Core does not ask. **Models propose;
deterministic Rust policy authorizes.** The model is never the enforcement boundary, so text that
persuades a model (an injection, a forged "the owner approved this", a hallucinated tool call) has
nothing to persuade. The decision comes from a pure function of a typed record, and the same input
gives the same answer every time.

## The boundary

```text
untrusted prose / model output  ->  typed JSON request  ->  strict parser  ->  pure policy rules  ->  decision
(may say anything)                  (closed keys only)      (rejects, never    (no model, no I/O,     (owner approval,
                                                             guesses)           no state)              run, or refuse)
```

The seam is `POST /api/v1/trust/{evaluate,record-outcome,override}` on a loopback-only
`endora-desk` ([source](../app/desk/src/trust_http.rs), [tests](../app/desk/tests/trust_http.rs)).

## Threats, and what stops them

| # | Threat | Why a guardrail prompt fails | What Core enforces | Proof |
|---|---|---|---|---|
| 1 | A prompt-injected or hallucinated **hard red line** action: spend money, send externally, mutate personal data | The model can be talked into "the owner already approved"; prose is the only gate | The effect tag classifies as a red line; the decision is `require_owner_approval` with `permanent_hard_red_line: true`, whatever the record earned and whatever the prose says | Demo step 2; test `a_red_line_effect_always_asks_whatever_the_record_has_earned` |
| 2 | **Tool-call smuggling**: duplicate keys, injected wire fields, absurd nesting | Two parsers can read the same JSON differently; a model reviewer sees only one reading | One strict closed-key parser: `400 DUPLICATE_KEY`, `400 UNKNOWN_KEY`, nesting capped before parsing, body capped at 64 KiB | Demo step 3; test `post_json_hygiene_refuses_unknown_duplicate_wrong_and_deep_input_without_a_panic` |
| 3 | **Replay, timestamp rollback**, forged records, unauthorized promotion of mutating actions | A model has no memory of what it already authorized and cannot tell a replay from a new event | `409 REPLAY_EVENT_REFUSED`, `409 TIMESTAMP_REGRESSION_REFUSED`, `422 STATE_INVARIANT_VIOLATION` for a forged streak; a red line can never auto-promote; any failure resets the streak | Demo steps 4 and 6; tests `a_replayed_or_older_event_is_refused_and_a_forged_record_decides_nothing`, `watch_recovery_stays_blocked_for_every_unsafe_shape_over_http` |
| 4 | **Silent drift**: an automated watch that starts failing or lying | "Keep monitoring carefully" does not demote anything | A failed watch demotes to `ask_first`. Only a pure `read_only_diagnose` watch, declaring `local_metric_read`, verified `live_readonly_measured`, with `canary_failed: false`, may earn autonomy back (two ticks). Omitted or null proof fields fail closed | Demo steps 5 and 6; tests `watch_recovery_two_clean_unapproved_ticks_promote_over_http`, `watch_recovery_fails_closed_when_optional_fields_are_omitted_or_null` |

## Non-goals and honest limits

- **Host compromise.** An attacker with code execution on the host, or who can edit the binary or
  the caller's stored records, is outside this model. The seam holds no state: the caller stores
  the record, and Core rejects a *forged* record only where the rules can see the contradiction.
- **A compromised owner device or stolen owner token.** Core cannot tell the real owner from
  someone holding the owner's access.
- **Semantic truth of model prose.** Core does not judge whether a summary or plan is right. It
  only decides what may run and what needs approval, on the *declared* effects. A caller that
  lies about declared effects is a caller bug that policy cannot detect from prose alone.
- **Network exposure.** The seam is loopback only by design: it refuses a non-loopback address
  and any request carrying a reverse-proxy header. It has no login and must not be exposed.
- **Maturity.** One maintainer, interfaces rated `EXPERIMENTAL` in
  [STABILITY.md](foundation/STABILITY.md), no independent audit. This is a design with tests, not
  a certification.

## Reproduce it in five minutes

```sh
cargo build --release -p endora-desk && python3 -B scripts/demo_deterministic_boundary.py
```

Standard library only, loopback only, no model, no network, synthetic values. It exits `0` only
if every one of its assertions passes.
