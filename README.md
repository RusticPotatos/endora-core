Status: CURRENT · the foundation on `main`; its interfaces are rated in docs/foundation/STABILITY.md (6 FROZEN, 27 EXPERIMENTAL)

# Endora

**Endora is a local-first foundation for autonomous work. It holds goals, authorizes execution,
records evidence, and coordinates replaceable capabilities without tying the system to a particular
model, vendor or agent framework.**

You give it a goal and the rule for when the goal is met. It decides, from policy you wrote, what may
run, runs it through a **capability** (a small piece of code that touches the world), writes down what
happened before and after, and counts the work as done only when the criteria are met and an
authorized person accepts. If the process dies halfway, it picks up from what it wrote down. It
knows no language model and needs none; a model can sit behind a capability, and nothing here depends
on which.

**Status labels** used in these pages: `CURRENT` (matches the code), `EXPERIMENTAL` (works, may
change), `LEGACY` (the earlier HQ product or design, true for its time), `UNSUPPORTED` (known not to
work or not to be relied on), `PLANNED` (not built; never described as if it were).
**Today this is one maintainer's project with one release line**; interfaces are rated individually in
[STABILITY.md](docs/foundation/STABILITY.md).

## What works today

| What | Status | Notes |
|---|---|---|
| Goals, routines, work items, criteria, owner acceptance | CURRENT (interfaces FROZEN) | `docs/start.md` walks through it |
| Authority: bands, tiers, default deny, stop switch, spend caps in micro-USD | CURRENT (owner decision commands EXPERIMENTAL) | [trust and spend](docs/trust-and-spend.md) |
| Evidence: an intent before each call and a result after, append-only through the engine | CURRENT; the hash chain on top is EXPERIMENTAL | detects edits; not proof of whole-database integrity |
| Crash recovery: items a dead process left running are settled from the database file; an item a live process is running is left alone | EXPERIMENTAL (a new rating on 15 Nov 2026: this page said CURRENT and STABILITY had no row; stays EXPERIMENTAL until a new independent review of the fixes) | a second `run-due`, a `serve` tick or a `git-task` on one database file leaves a live item alone; an item interrupted once whose re-run met its criteria waits for you however many passes follow; one host and one local file system, tested on macOS (the earlier lease tests also in one Linux container); limits below the table |
| Trust progression: per-class trust records, promotion and demotion rules, served as a stateless loopback-only `POST /api/v1/trust/...` seam by `endora-desk` (loopback only, see its crate docs in `app/desk/src/trust_http.rs`) | EXPERIMENTAL | a pure rule run on the record in the request; nothing is stored. Since work #382, an unapproved run counts toward promotion only for a `read_only_diagnose` record that is asking and only when it is a proven live read-only measurement; the three new optional event fields fail closed when omitted ([CHANGELOG](CHANGELOG.md)) |
| Observe capability: tcp, http and command probes you write in a config file | CURRENT | no code needed |
| Git capability: a code change by a configured agent, verified on a clean copy, then waits for you | EXPERIMENTAL | `git.publish` is always refused: nothing here publishes |
| Claude Code CLI as the agent of the git capability | EXPERIMENTAL | macOS only; costs real money; the dollar cap is unverified |
| Confinement of untrusted agents: macOS `sandbox-exec`, Docker per call on Linux | EXPERIMENTAL (the macOS scripted profile was unfrozen on 15 Nov 2026: an escape was found and fixed, awaiting independent review) | Linux `bwrap` is written but not verified on any host tested |
| A real agent under the Docker backend | UNSUPPORTED | no network in the container; credential handling is not designed for it |
| Retiring a goal or a routine | UNSUPPORTED | not implemented: no command closes a goal or deletes a routine; the stop switch halts everything; [Known limits](docs/foundation/README.md#known-limits) |
| Replacing a lost owner token | UNSUPPORTED | not implemented: keep a second copy of the token file with the same care as the database |
| A per-call owner approval (`approve-call`) | PLANNED | does not exist; an outward-reversible call is refused, not asked about |
| Container image for the runner | EXPERIMENTAL | built and healthchecked on one Linux host; not deployed as a service |

**Crash recovery: limits.** Stop all running `endora-foundation` processes before upgrading the binary. The lease does not hold, and a live holder's items are recovered as if it had died, when: a host process and a container share one database file through a Docker Desktop bind mount (the lock does not cross the VM; reproduced by an independent review); a single holder file is deleted or replaced while its holder lives; or the same database is opened through a hard link or a file-only bind mount (each path gets its own `.holders` directory). A path beginning with the lowercase `file:` is refused (write `./file:x` for a file of that name). Overlapping `run-due` processes race for the same open items; the one that loses skips the item and carries on (exit 0). What is and is not claimed: [TRUST-BOUNDARY.md D4b](docs/foundation/TRUST-BOUNDARY.md#d4b-several-processes-on-one-database).

Not built, and not promised: a plugin loader, a wire protocol or schema for capabilities, a language
SDK, a conformance suite, a web console for the foundation. A capability today is a Rust type
compiled into a binary ([the contract, exactly](docs/architecture.md#what-an-integration-must-satisfy-today)).

## Run it

Needs Rust 1.87 or newer (`rust-toolchain.toml` pins 1.87.0), `sh`, and `python3` or `perl` (for a throwaway local listener). No model,
no network beyond `127.0.0.1`, no account.

```sh
cargo build -p endora-foundation-cli                          # builds target/debug/endora-foundation
sh examples/a-observe/run.sh                                  # runs example A in a temp directory; prints "run.sh OK"
sh scripts/foundation-smoke.sh target/debug/endora-foundation # an end-to-end smoke test; prints "smoke OK"
```

Tests, from the repository root:

```sh
cargo test -p endora-foundation trust_progression   # the trust rules, including the #382 read-only recovery policy
cargo test -p endora-desk --test trust_http         # the loopback trust seam
cargo test --workspace --all-features               # everything (the full pre-handoff gate is in AGENTS.md)
```

Then do it by hand, one command at a time, with every flag explained: [docs/start.md](docs/start.md).
`target/debug/endora-foundation --help` lists every command, option, environment variable and exit code (it opens no database); `--version` prints the version and schema.

## 5-Minute Reproducible Demo

What does Core stop that a guardrail prompt does not? Read the one-page [public threat model](docs/THREAT-MODEL-PUBLIC.md), then see it happen: a prompt-injected spend is still sent to the owner, smuggled JSON and replays are refused, and a read-only watch recovers only on measured evidence.

```sh
cargo build --release -p endora-desk && python3 -B scripts/demo_deterministic_boundary.py
```

Python standard library only, loopback only, no model and no network; it exits `0` only if every check passes.

## Where to go

| You want to | Go to | Audience |
|---|---|---|
| **Use** it: run it, write goals and probes, back it up, keep it running | [docs/start.md](docs/start.md), [docs/foundation/README.md](docs/foundation/README.md), [docs/operate.md](docs/operate.md) | someone with Rust and a terminal |
| **Build** on it: add a capability, integrate a tool | [docs/architecture.md](docs/architecture.md#where-does-my-code-go), [terminology](docs/terminology.md) | a Rust developer |
| **Contribute**: change Core, add docs, review | [CONTRIBUTING.md](CONTRIBUTING.md), [docs/architecture.md](docs/architecture.md) | a contributor |

All pages by audience: [docs/README.md](docs/README.md).

## Workspace layout

| Path | What lives there |
|---|---|
| `shared/` | cross-cutting crates: `kernel`, `persistence`, `protocol` |
| `domains/` | `foundation` (Core), `foundation-observe`, `foundation-git`, plus the earlier HQ contexts (`platform`, `capabilities`, `team`, `sound`, `mail`) |
| `crates/` | `endora-application`, `endora-infrastructure` (cross-context use cases and adapters, HQ era) |
| `app/` | composition roots, one binary each: `foundation` (`endora-foundation`), `desk` (`endora-desk`), `cli` (`endora`), `node`, `hq`, `worker`, `runner`, `sound` |
| `clients/terminal` | the handheld terminal client (HTTP only) |

## Architecture

Endora is a responsibility-oriented modular monolith using established Domain-Driven Design and
Clean Architecture principles. Core owns durable work, authority and evidence; capabilities own
their implementations and integrations. Dependencies point inward, keeping the domain independent of
infrastructure and vendors.

The crates of the foundation, as they are (checked with `cargo metadata`; a solid arrow is a normal
dependency, a dotted one is development-only):

```mermaid
flowchart BT
  kernel["endora-kernel<br/>ids, time, errors, Reversibility, Tier"]
  persistence["endora-persistence<br/>SQLite handle"]
  subgraph corebox["endora-foundation (Core)"]
    domain["domain<br/>goals, policy, acceptance, evidence rules"]
    infra["infrastructure<br/>SQLite store, hash chain, clock"]
    app["application<br/>Core engine, the Capability port"]
  end
  observe["endora-foundation-observe<br/>probe.run"]
  git["endora-foundation-git<br/>git.prepare, change, verify, publish (refused)"]
  cli["endora-foundation-cli<br/>the endora-foundation binary"]
  desk["endora-desk<br/>read-only window and loopback trust seam"]
  persistence --> kernel
  domain --> kernel
  infra --> domain
  infra --> persistence
  app --> domain
  app -. "known shortcut: Store is concrete" .-> infra
  observe --> corebox
  observe --> kernel
  git --> corebox
  git --> kernel
  git -. "dev only" .-> observe
  cli --> corebox
  cli --> git
  cli --> observe
  cli --> persistence
  cli --> kernel
  desk --> corebox
  desk --> kernel
  linkStyle 5 stroke:#d00,stroke-width:2px,stroke-dasharray:4 3
```

Capabilities depend on Core's crate, never the other way round; Core does not name any capability.
Core's storage is a concrete SQLite store, not behind a port: a known shortcut, listed with two others
in [Known deviations](docs/architecture.md#known-deviations). Internally the project calls this
discipline ROCA ([ADR 0050](docs/adr/0050-the-shape-of-the-system.md)); the current statement of it
is [ADR 0150](docs/adr/0150-current-architecture-the-foundation.md) (Proposed).

## Legacy

Before the foundation this repository was **Endora HQ**, a team of AI agents run by a model-backed
node with a web console. That code and its documents are kept, labelled `LEGACY`, and are not the
foundation: [docs/legacy/](docs/legacy/README.md). The former front page is
[docs/legacy/README-HQ.md](docs/legacy/README-HQ.md).

## Contributing and licence

Read [CONTRIBUTING.md](CONTRIBUTING.md), the [Code of Conduct](CODE_OF_CONDUCT.md) and
[SECURITY.md](SECURITY.md). **AI-assisted contributions must be flagged as such** in the PR.
Branch from `main`.

Licensed under [Apache-2.0](LICENSE). Copyright 2026 Endora contributors. See [NOTICE](NOTICE).
