Status: CURRENT · interfaces are rated EXPERIMENTAL or FROZEN in STABILITY.md · reference page

# Endora foundation (Core)

New here? Start with [docs/start.md](../start.md) (a ten-minute first run). This page is the reference.

Core holds goals, decides what may run, runs it through one port, records what happened, asks the
owner before work counts as done, and picks up after a crash. It knows no model, no vendor and no
project. Everything it touches the world with is a **capability**, a Rust type behind one trait (today both shipped capabilities are their own crates).

State is **one SQLite file**. Evidence in it is append-only **through the engine and on connections
that carry its triggers**; a hash chain makes any other change detectable. Read "Trust and what is
enforced" below before relying on either; interfaces are rated in [STABILITY.md](STABILITY.md).

## The six verbs

| Verb | What Core does |
|---|---|
| hold | keeps goals, routines and work items |
| decide | allows a call only if policy, scope, caps and the stop switch say so (default deny) |
| run | makes the call through `Capability::call`, nothing else |
| record | writes an intent before the call and a result after it |
| require | marks an item done only when its criteria are met and an authorised actor accepts |
| recover | settles items a dead process left running, from the file alone; leaves an item a live process is running alone (EXPERIMENTAL) |

## Two levels

A **goal** says what and why, the calls it may make (scope), its data tier, its spend cap and its
done **criteria**, stored once. A **work item** is one unit of work under a goal. It answers to the
goal's criteria; it may carry a `subject` (`{subject}` in a check's input becomes it, so one
definition serves many jobs) or, rarely, criteria of its own. A **routine** is a goal's rhythm: each
firing makes one item. A missed slot is recorded; a slot is skipped while the last item is open.

## Authority

Every call declares a **band**: `observe` (reads), `reversible` (can be undone),
`outward_reversible` (leaves the house, can be undone) or `irreversible`. Unclassified counts as
irreversible, and registration rejects it. Policy rows (owner-granted) cover a band and a **tier**
(`public`, `internal`, `confidential`, `restricted`). Observe and reversible calls run on a row;
outward-reversible needs the owner; irreversible never runs. A declaration (band, tier, maximum cost,
facts) is **policy metadata, not the boundary**: the boundary is isolation (see "Trust and what is
enforced"). A capability that lies in its declaration defeats the policy, not the isolation, so review
the declaration when you add a capability. The owner's stop switch refuses every call.

Spend: every amount is in **micro-USD** (a `u64`; 1 USD = 1,000,000; the cap flags, `overall-cap`,
the `claude-code` config line and all output use it). A call declares a **maximum** cost, checked
against the goal's and the overall cap before it runs. The call returns the **actual** cost. The
cost recorded and charged is **clamped to the declared maximum**; the raw report stays in the
evidence text (`[cost] reported N micro-USD, charged the declared maximum M`). A report above the
maximum is also a violation: a row says so, the item fails and the goal stops until `resume-goal`.
A zero cap refuses every call whose maximum is above zero. A spec also declares the most **seconds**
(default 600) and **turns** (default none) it can accept; Core grants those to the capability with
the cost. See "Spend: what is enforced" below.

A criterion's check names a **fact** of the call's result and its exact value (`up true`,
`exit 0`, `tests pass`). Facts are numbers, yes/no values or fixed words chosen by the capability's
code; text an agent or a remote wrote can never be one.

## The command line

`endora-foundation [--db FILE] [--config FILE] [--token-file FILE] <command>` (or
`ENDORA_FOUNDATION_DB`, `ENDORA_FOUNDATION_CONFIG`, `ENDORA_OWNER_TOKEN_FILE`: a PATH, never the
token; `init` also takes `--token-out FILE`). Exit 0 ok, 1 error (including a mistake in the command
line), 2 refused by authority (the reason is printed). Owner commands
(`goal add`, `routine add|resume`, `repair add`, `git-task`, `overall-cap`, `accept`, `decline`, `confirm-criterion`,
`resume`, `resume-goal`) need the token file and exit 2 without it or with a wrong one.

Setup commands (work #311, EXPERIMENTAL) are answered before any database is opened: they take `--home DIR`
(else `ENDORA_HOME`, else macOS `$HOME/Library/Endora` or Linux `$XDG_DATA_HOME/endora` /
`$HOME/.local/share/endora`) and refuse `--db`, `--config` and the token options. `onboard` makes the layout
(directories 0700), `core/foundation.conf` and `desk/desk.conf` (0600) and two DISABLED service units, and
never overwrites (exit 2, `error: IO_EXISTS`). `doctor [--json] [--check-models] [--strict]` checks the home read
only: exit 0 for pass or warn, 1 for any failure (or any warning with `--strict`); it compares `foundation.db`
with this build's schema, runs the installed `endora-desk --check-config FILE --json` for the Desk's own
grammar, and never prints a token, a path or a file's text. `models discover` lists local models (exactly
`127.0.0.1`, one GET, no redirect, no credential, bounded) and writes nothing; `models add ... --yes` asks that
server again and adds one validated `model` line. Refusals are fixed codes (`refused: CODES`, exit 1). The init
command `onboard` prints is `endora-foundation --db $ENDORA_HOME/core/foundation.db init --token-out
$ENDORA_HOME/core/owner.token`.

```
goal add --title T [--why W] --criteria TEXT [--check CALL INPUT FIELD EXPECT]
         [--criteria ...] [--probe NAME] [--scope a,b] [--tier internal] [--cap MICRO_USD]
         [--acceptance owner|auto-observe]
                            a `--check` belongs to the `--criteria` before it; `--probe NAME`
                            adds a criterion of its own (so `--criteria` + `--check` + `--probe` = 2)
repair add --goal ID --action NAME
                           a failed watch of the goal may run the configured `action` once per failure
                           episode (ADR 0151), then re-check; the item then waits for the owner
routine add --goal ID (--every SECONDS | --probe NAME) [--title T] [--max-failures N]
            [--auto-accept]
routine pause ID            stop a routine firing until it is resumed (owner)
routine resume ID           lift a pause, the owner's or the one after repeated failures (owner)
routine retire ID           stop a routine for good; it cannot be resumed (owner)
status [--short [--recent N | --all]]  goals, items, evidence tail, open decisions
                            (--short: no tail; per goal the totals and the 10 newest items)
run-due                     fire due routines, start new items, run their checks
serve --every SECONDS       run-due in a loop (a container's command); SIGTERM ends it cleanly
git-task [--goal ID] [--repo PATH] --instruction T --test-cmd CMD [--cap MICRO_USD]
                            prepare, change (the configured agent), verify; waits for the owner
                            (--cap: the new goal's spend cap; a real executor needs a non-zero one)
overall-cap MICRO_USD       the owner sets the most all goals may spend together (starts at 0)
                            amounts are micro-USD: 1 USD = 1,000,000
publish ITEM                refused (exit 2): nothing here publishes; a missing or non-numeric ITEM is a
                            usage error (exit 1)
init --token-out FILE       once: make the owner credential; the token goes to FILE (mode 600)
accept ITEM | decline ITEM  the owner's decision (needs the token)
confirm-criterion ITEM N    the owner confirms criterion N (one with no check); `confirm` is a
                            deprecated alias that warns. It never approves a call.
stop | resume               stop: anyone;  resume: the owner;  resume-goal GOAL lifts a cost stop
verify-evidence             recompute the evidence hash chain; exit 1 naming the first broken row
evidence --item ID          every record about an item, in full
backup --to FILE            consistent copy (mode 600; missing parent directories are created; an
                            existing FILE is never overwritten); restore by pointing --db at it
capabilities                every registered call with its band, tier and maximum cost (the tier prints
                            capitalised, `tier=Internal`; the `--tier` flag takes lower case, `internal`)
responsibilities            the recorded responsibilities, one line each; responsibility show ID: one in
                            full (both read-only; need the config line `responsibilities on`, else exit 2)
responsibility tick --once  one runtime tick and what it did (slot, stepped, skipped, fetches, deliveries)
responsibility audit ID     persisted evidence of one responsibility; `oracle_only` names what no store
                            can know (`not_observable`); --reconcile-plan prints the plan, writing nothing
pair start --role watch [--ttl SECONDS] [--label NAME]
                            OWNER: open a pairing offer (needs the config line `pairing on`; without
                            it: exit 2 and nothing is opened)
join ENDPOINT [--label NAME]
                            OWNER: answer an offer from another machine (same config line)
pair list                   every pairing, its state, peer, slot and grants (read-only; never needs the line)
pair revoke PEER_ID         OWNER: end a pairing now, offline, on this machine (never needs the line)
pair grant PEER_ID RESPONSIBILITY_ID CLASS... --until UTC
                            OWNER: let the paired machine act on a responsibility in these effect
                            classes (read_only, idempotent_informational) until UTC
                            (YYYY-MM-DDTHH:MM:SSZ); durable, offered by `serve` (never needs the line;
                            replication needs `pairing on` and a bound slot)
pair start ... [--bind ADDR]   listen on ADDR (an IP on this network, optional :PORT; default:
                            the pairing-listen line, else loopback port 8443) for the pairing window
join ENDPOINT [--label NAME]   reads the code from the keyboard or stdin, never from the command line
pair bind-slot SLOT this-machine|PEER_ID   OWNER: say which machine is node-primary or
                            node-watchdog (needs the line `pairing on`; works offline)
```

With `responsibilities on`, `run-due` and `serve` also tick the responsibility runtime (Slice 7b.3), but only
for the slot a `responsibility-node node-primary|node-watchdog` line binds (without it: unbound, nothing is
fetched, written or sent), and `serve` refuses an `--every` above 80. `responsibility-source NAME SCHEMA
MAX_AGE_SECONDS` names a source read from the local file `DB.sources/NAME.json`; effects go to the local
spool `DB.outbox/` (mode 0700, one 0600 file per effect key, a repeat key is a duplicate). Network stays off
by default: the HTTP source and the webhook sink are compiled in but owner-reserved (ADR 0152).

The home-automation REST adapter (`endora_foundation_observe::ha`, Slice 7e, ADR 0158) is compiled in the same
way and owner-reserved: no command or config line constructs it, and it is tested only against a loopback mock.

`endora-foundation --help` (or `-h`, or `help`; also `<command> --help`) prints this command block, the
environment variables and the exit codes to stdout, and `endora-foundation --version` prints
`endora-foundation <version> (schema <n>)`. Both exit 0 and open **no** database file, even with `--db`. `--help` (or `-h`) is also accepted as the first word, or anywhere after a known command (never as an option's value), even when another word on the line is wrong or not UTF-8; `--version` works **only as the sole word** (`--version status` is refused as an unknown command, exit 1). An argument that is not UTF-8 is refused with exit 1 and never panics. The *shape* of the command line is
checked before the database is opened: a command, option or extra word Core does not know is
refused with exit 1 and named (`unknown option --cpa for goal add`, `unexpected argument ...`,
`unknown command ...`, `--title given twice for goal add`, `missing ITEM for accept`, `--token-out is only for init`), as is a bad config file (an unreadable line, `max-seconds` of a `claude-code` line outside 1 to 31,622,400 seconds), and no database file is created. The *values* are checked after it is opened: a malformed or out of range number or id (`publish abc`, `resume-goal xxx`, `overall-cap -1`, `serve --every 0`, `routine resume x`) is still refused with exit 1, and the owner-token check (exit 2) also comes after, so these refusals **create an empty database file** (at the current schema) if the path did not exist. `--every` of `routine add` and `serve` is 1 to 31,622,400 seconds (366 days). An unknown item, goal, routine or criterion says so
(`no item 9`, `no goal 99`, `item 1 has 1 criterion: there is no criterion 7`; exit 1), a move the item's
state does not allow says what the state is (`item 3 is already failed`; exit 1 for `decline`, and `accept`
stays a refusal, exit 2), and `run-due` with nothing to do says so (`nothing due (N routines)` or `no routines:
a goal needs a routine to make items`). `status --short` leaves out the evidence tail and lists, per goal, its totals and only the 10 newest items (`--recent N`, or `--all` for every item). A goal on its own does nothing: `run-due` only works on work
items, and a routine is what makes them.

`goal add` grants Core the observe-band calls its checks need (the owner wrote them). A routine
item stays running until you `accept` it (or the routine allows `--auto-accept` for observe work), so
the routine waits for you. A standing watch can set the goal's **acceptance** to `auto-observe`: an
item whose calls were all observe-band and whose criteria were all met by structured checks is
accepted as `policy:auto-observe` and the next slot runs; anything else waits for you. Only
`goal add` sets it, and the file refuses a later change. A git task is reversible work, so it is
never auto-accepted. The config file is not kept in the repository:

```
probe web tcp 127.0.0.1:8080 60                    # name kind target interval-seconds
probe api http 127.0.0.1:8080/health 60
probe slow command sleep 3 300                     # kind `command`: the rest of the line before the interval
git /var/lib/endora/jobs /srv/template -- sh agent.sh   # scratch root, template, agent command line
action restart-web reversible touch /var/lib/endora/restart-web   # name, `reversible` (any other word is refused), command
registry-host hub.docker.com                       # enables the read-only registry.tags call; only an allow-listed host loads
adapter ss_listen web-ports <tree-sha256> observe fact=listen_count:int:0..131072 fact=ssh_listening:bool   # family probe pin band facts; an int carries its range, int:lo..hi
adapter-image python:3.12-slim                     # the local image Docker runs adapters in where bwrap cannot
pairing on                                         # (ADR 0159): enables `pair start` and `join`; absent by default
pairing-listen 127.0.0.1:8443                      # (needs `pairing on`): where `serve` listens for paired machines; absent: no listener
```

Real-executor lines (see "Real executors"):

```
claude-code /path/to/claude claude-haiku-5-5 300000 8 180   # binary model max-micro-usd max-turns [max-seconds]
claude-credential /path/to/access-token-file              # read at call time; recommended: an owner-only file
claude-arg --effort                                       # (repeatable) extra CLI words
```

A probe gives the call `probe.run <name>` with facts `up` (tcp, http), `status` (http) and `exit`
(command). Probe commands and the git agent line are the owner's, written in the config.

An `adapter` line registers a **pinned parser** of one command probe's text as an observe-band call,
`adapter.<family>.<first 8 hex of the pin>`, at zero cost, with no input ([ADR 0154](../adr/0154-pinned-parser-adapters-the-one-exception-to-text-is-never-a-fact.md)).
The line is the owner's classification: the probe it reads (a `probe ... command` line), the SHA-256 of the adapter's
directory tree, the band word (only `observe` loads) and the facts it may return (`int`, `bool`, `word:a|b`). The
directory is `adapters/<pin>/` beside the database (`adapter.py`, `adapter.json`, `manifest.json`), copied there by the
owner; Core recomputes the pin at start and before every call. The adapter runs confined (no network, nothing writable
but a small tmpfs): under `bwrap` where it can run, else in Docker from the local image named by `adapter-image`
(default `python:3.12-slim`; never pulled); with neither, nothing runs. `ok` gives the facts and keeps the command's raw
text; `partial`, `refused` and unreadable output are failed calls (a partial keeps its checked facts, which never meet a
criterion); a fact the line did not declare breaks the contract and stops the goal. The adapter's own words are never
recorded. Delete the line to revoke. Enabling one on a live instance is the owner's decision.

An `action` is a repair the owner may attach to a goal: `action.run <name>`, reversible band, run like a
command probe (scrubbed environment) with fact `exit`. It runs only through `repair add` and only when
that goal's watch fails, once per failure episode ([ADR 0151](../adr/0151-a-repair-policy-for-a-failed-watch.md)):
the goal's scope must name `action.run`, the stop switch and the cap refuse it, and the item waits for the
owner after the re-check. A goal with no repair behaves as before.

`registry-host hub.docker.com` registers `registry.tags <image> <pin>` (two input lines), an observe-band
call at zero cost that reads the public Docker Hub tags of one image over https, with no credential and
no redirect, at most five pages of 100 tags, and states whether a newer stable tag of the pin's own
family exists. Its one fact is `update` (`available` or `current`); the newest tag's name is in the
result text only. An `rc`, `beta`, `alpha`, `pre`, `dev`, `nightly`, `snapshot` or `canary` tag is
skipped, so is a tag of another family (`-alpine` against a plain pin), a `v` prefix is ignored, and an
`-lsNN` rebuild of the same version is `current`. A fetch error, an unreadable page, an unparseable or
prerelease pin, or no tag of the pin's family is a failed call with no fact, never a guess. It changes
nothing: no pin edit, no `git.change`, no push. Only `hub.docker.com` is allow-listed; any other host
makes the config refuse to load. A goal or routine for it is written as with a probe (`--scope
registry.tags`, a check on `update` equal to `current`).

`registry-image <image>` lines (one per image, `ns/name`) plus `registry-host` also register
`registry.pin <image> <pin>` (EXPERIMENTAL, observe band, zero cost, no model). It reads the same tag
pages and answers with a fixed block and three facts: `checked=true`, `proposal` (`propose`, `abstain`
or `current`) and `reason`, one of seven closed values (`pin_alias`, `newer_stable`, `up_to_date`,
`missing_migration_evidence`, `alias_not_stable`, `pin_unknown`, `not_allowlisted`). A floating pin
(`latest`, `stable`: a tag that is not a version) that matches a stable versioned tag by digest proposes freezing to it; a newer
stable tag in the pin's own breaking series proposes that tag; a newer series only is an abstention
that asks for migration evidence; an `-lsNN` rebuild is `current`. An image not named by a
`registry-image` line reads no page. It never edits a pin and never pushes. For a pin, a `next` link must be a page of the same repository and a listing is at most 100 records a page and 500 in all (a larger one is a failed call, not a shortened one); when a tag name is listed twice the later push time wins, compared as an instant. `registry.tags` is
unchanged.

`registry-pages DIR` makes `registry.pin` read host-written files `DIR/<ns>/<name>/page-{1..5}.json`
instead of the network, with no `..`, no symlink at any step of the path (every part is opened relative to the directory held open since startup, so a swap between a check and a read has nothing to swap into), a plain file only (a pipe fails at once), at most 4 MiB a file, and a failed (never guessed)
result once a page is older than `registry-pages-max-age` seconds (default 172800, range 60 to
2592000). It needs `registry-host`; `registry.tags` keeps reading the host. See ADR 0156.

`task-receipts DIR` plus `task-profile LABEL VERIFIER` (repeatable, at most 16) register `task.receipt
<workdir_label> <verifier_id>` (EXPERIMENTAL, observe band, zero cost, no model, no network). A host task runner outside
Core (`deploy/tasks`, EXPERIMENTAL) runs a small model's edit loop in a disposable copy and a named check, and writes
`DIR/<label>/<verifier>/latest.json`; Core only reads it, with every path part opened relative to a directory held
open since startup (no link, a plain file only, at most 64 KiB), and answers a fixed block plus the facts
`checked=true` and `outcome` (`verified`, `failed`, `unavailable` or `guard_stop`). A receipt that is not
exactly the closed shape, that holds a secret or a personal value, or whose dates and counts disagree is a failed
call, not a guess. `task-receipts-max-age SECONDS` (60 to 31,536,000) optionally refuses an older file; the
default is no bound. The call changes nothing and nothing here applies a patch. See ADR 0157.

## Known limits

What an operator cannot do today. Each item is **not implemented**; nothing here says it is coming.
Running it long-term: [../operate.md](../operate.md).

- **A native install on macOS cannot separate Core from the Desk.** Both run as the same user, so the Desk
  process can open `core/owner.token`; `doctor` checks modes and owners, not what a process does. On Linux
  the rendered units' mount rules separate them only where unprivileged user namespaces are available.
  `doctor` enforces the holder lease's "one host, one local file system" by refusing a remote file system
  under `core/` (`FS_REMOTE`), and cannot see a Docker Desktop bind mount.

- **A goal or a routine cannot be retired.** There is no command to close a goal, pause or delete a
  routine, or remove an item, and nothing deletes rows. What does stop work, each checked by running it:
  1. the **stop switch** (`stop`, then `resume`): it refuses every call, for all goals at once;
  2. a routine whose goal has `--acceptance owner` (the default) and which was made without `--auto-accept`
     waits while its latest item is neither accepted nor declined: leaving that item undecided parks the
     routine (`run-due` prints `skipped_open true`; the item shows under `OPEN DECISIONS` for ever). This
     is a side effect, not a feature. `decline` does not stop a routine: the next slot starts a new item;
  3. five failed items in a row pause a routine until `routine resume ID`.
  A goal with no routine does nothing, and stays listed. To drop everything: back the database up, then
  start a new one with its own `--db` and `init`; the old file keeps the history.
- **A lost owner token cannot be replaced.** The database keeps only a salted hash of it, and `init` refuses
  to run again (`already enrolled`, exit 2). With the token file gone, no owner command can run on that
  database again: `status`, `evidence`, `verify-evidence`, `backup`, `stop`, `capabilities`, `run-due` and
  `serve` still work, so routines keep firing, but nothing can be accepted, added or resumed. Keep a second
  copy of the token file, apart from the database and with the same care. Editing the database by hand to
  remove the credential is outside the trust model and is not supported. To regain control: back up (the
  history stays readable), start a new database, `init`, and make the goals again.
- **Back up before you upgrade the binary. A newer binary upgrades any database file it opens, including a
  backup you only inspect; keep one copy that the newer binary has never opened.** Every command, the
  read-only ones too (`status`, `evidence`, `verify-evidence`, `capabilities`), opens the file read-write
  and runs the pending schema migrations (the current schema is version 11). An older binary then refuses
  the file, and there is no downgrade path.
- **No machine-readable output.** `--help` and `--version` exist (see "The command line" above); there is
  no JSON mode, and `status --json` is refused as an unknown option.
- **Four helper binaries are built with the crates and are not part of the product.** `foundation-status`
  (domains/foundation) and `foundation-git-status` (domains/foundation-git) print the goals, items and the
  evidence tail (not the routines or the open decisions that `endora-foundation status` also prints; `foundation-git-status` adds an `AWAITING ACCEPTANCE` list). They
  are **not read-only in the sense of "opens nothing"**: like every command they open the database file
  read-write, so a missing file is **created** at the current schema and an older file is **migrated**.
  Nothing in the repository runs them. `foundation-run` (foundation-observe) and `foundation-git-run`
  (foundation-git) are the runners the process tests start and kill (`CARGO_BIN_EXE_...` in `slice1.rs`,
  `slice2.rs`, `slice5b.rs`); they are test harnesses, not tools to run. They are left where they are
  because moving or fixing them means editing the Core and capability crates, which the command-line
  change does not do (a read-only open is a later Core increment); **use
  `endora-foundation`**.

- **A closed stdout can hide a committed change.** If stdout is closed before the command prints its result
  (`... | head -0`), the command's change may already be committed and the exit code is 1; one line goes to
  stderr (`output closed: the change may have been applied`), if stderr is open. Check with `status` before
  retrying; do not script a blind retry of `goal add` (it would make a second goal). A refusal still exits 2.

## Trust and what is enforced

The boundary is **process and filesystem isolation**: an untrusted executor (an agent, a script it
writes) runs where it cannot read the owner token or open the database. Everything inside Core's
own process is trusted code. Details and the list of known gaps: [TRUST-BOUNDARY.md](TRUST-BOUNDARY.md).

- **Isolation is verified per target.** macOS `sandbox-exec` profile: tested (`agent_attacks.rs`:
  token unreadable, database unopenable); EXPERIMENTAL since 15 Nov 2026, when an independent review found an escape that is now fixed and awaits a new review (TRUST-BOUNDARY.md D2 says what was fixed and what stays open). Linux Docker backend: tested on the Linux test host (see below). NAS:
  Docker backend tested with the `docker.rs` attack table (secrets, writes outside the job directory, network, no Docker socket, mount and ptrace, fork and memory limits, timeout, hard-kill reaping), plus hand-run checks and a bridged control (see STABILITY.md); `agent_attacks.rs` is macOS only. A same-user, unconfined process can read the
  token and edit the database: documented, not fixed.
- **Application-level checks are defence in depth against mistakes by trusted code, not a boundary.**
  Actor types, `OwnerProof`, the owner credential and the triggers catch a mistaken call; they do not
  stop code that runs in the Core process or a file-level writer. First-time enrolment (`init`) is a
  step in the **trusted setup context**: it exits 2 if a credential exists, and it cannot tell who ran
  it first on a credential-less file. Migrations are also part of the trusted setup.
- **Evidence.** Append-only through the engine API and on connections that carry the triggers. The
  hash chain (`prev_hash`, `hash`; `verify-evidence`) is **supplemental tamper detection for the rows
  it covers**, not proof of whole-database integrity: it cannot see the removal of the last rows, a
  re-forged chain, or any other table. Keep the printed head hash elsewhere.
- **The owner token** is stored only as a salted SHA-256 (256 bits of OS randomness, so a slow KDF
  adds a dependency and no safety); it is never printed, logged or put in an argument or environment
  value. The observe capability's child processes and the git capability's agent get a scrubbed
  environment (minimal `PATH` and `HOME`, plus an allow-list: `probe-env` in the config).
- **Spend** has three parts that must not be read as one.
  1. *Declared enforcement* is a capability's own claim (`BudgetMode::Enforced { units }`). Core
     checks that the call's maximum is at or under the claim and passes the granted budget; **Core
     does not verify the claim**. `git.change` declares `Enforced` only when the config has a
     `claude-code` line; with the default scripted executor it declares `Unenforced` and a zero
     maximum, and `probe.run` has a zero maximum.
  2. *Measured limits.* Turns: the Claude Code CLI is given `--max-turns`; in the one real run that
     tested it, `--max-turns 1` ended at 2 turns. Wall-clock: the capability's process-group kill
     (a macOS `setsid` child escapes it), tested with fake CLIs and scripted agents only.
  3. *Unverified.* The dollar cap: `--max-budget-usd` is passed, but no real run reached it.

  What holds for dollars today is Core's own: it **trusts the cost a capability reports**, clamped to
  the call's declared maximum (a report above it is a violation row, the item fails, the goal
  stops). A failed call that reports 0 is charged 0. Before a call Core reserves the maximum against
  the goal and overall caps in the same transaction that writes the intent, so two connections to one
  file cannot both pass the check (tested with threads; for processes see
  [TRUST-BOUNDARY.md](TRUST-BOUNDARY.md#d4b-several-processes-on-one-database)). See "Spend: what is enforced".
- **Known gap:** a per-call owner approval (`approve-call`) does not exist; an outward-reversible
  call is refused, not asked about. It would be an additive command.

### Where the isolation is verified

"Linux test host" and "NAS" name the maintainer's own machines (Ubuntu 26.04 and 24.04). They record
what was tested; you do not need either.

| Environment | Status |
|---|---|
| macOS `sandbox-exec` (Apple silicon) | Verified by `agent_attacks.rs`: confined agent cannot read the token file, open or write the database, or accept; and (a finding of an independent review, fixed) cannot signal the engine or pid 1 while it can still signal its own children (`slice5b.rs`, `slice6.rs`). The same script unconfined can read the token and edit the database (the stated boundary). Since 15 Nov 2026: also no LaunchServices open, no preference or pasteboard access (`macos_profile_hardening.rs`); an escape found by an independent review was fixed and awaits a new review. |
| Linux Docker backend (Linux test host, Ubuntu 26.04, kernel 7.0, Docker 29, rootful daemon) | Verified by `domains/foundation-git/tests/docker.rs` (attack script: secrets, writes, network, pids, memory, token and database absent, no Docker socket) and by the confinement tests running for real through it (an earlier text said "27"; no grouping of the test files gives that number, so it is dropped: run `cargo test -p endora-foundation-git` on a Linux host for the count). See "The Docker backend" below. |
| Linux `bwrap` | NOT verified: absent on the Linux test host and the NAS, and user namespaces are AppArmor-restricted there. Argument vector unit-tested; the probe now runs the real flags. |
| Real executor (Claude Code CLI) on macOS | Three real runs (a fix accepted by the owner, a turn-limit stop, a confinement probe): the sandbox acted before the token layer; see "Real executors" for what was and was not exercised by the agent's own tools. Not run on Linux (the Docker container has no network, so a real agent needs its own design there). |

## The Docker backend (Linux hosts without a usable `bwrap`)

`Confinement::Auto` picks, in order: macOS `sandbox-exec`; Linux `bwrap` if a probe with the *real*
flag set passes; Docker if `docker version` answers and the executor image is **already present
locally** (nothing is ever pulled); else it fails closed with a message naming each backend tried
and why it failed. One plain container per executor call:
`docker run --rm --pull never --network none --read-only --cap-drop ALL --security-opt
no-new-privileges --pids-limit 128 --memory 512m --memory-swap 512m --cpus 1 --user <uid>:<gid>
--tmpfs /tmp:rw,noexec,nosuid,size=64m --init`, the job directory as the **only** mount, and an
`--env-file` holding only the allow-listed variables (the image's own `ENV` is removed first).

- **Image.** `Options::executor_image`, else `ENDORA_FOUNDATION_EXECUTOR_IMAGE`, else `alpine:3.23`
  (`sh` and busybox tools only). The git capability runs `git` itself in the container, so a job
  needs an image that has `git` (and whatever its test command needs). `Options::read_dirs`
  (a toolchain mounted from the host) is refused: put the toolchain in the image.
- **Paths.** The job directory is mounted at the same path it has on the host (not `/job`), so
  every path in the job's environment and arguments stays valid; the agent script named by
  absolute path is copied into `<job>/.exec/` for the call. The container user is the job
  directory's owner (never root), so the job directory can still be removed by Core.
- **Limits.** The wall-clock limit is enforced by `docker kill <name>`, and by an in-container
  `timeout` one second longer, so even a SIGKILLed Core leaves a container that ends itself at the limit.
  Each container name is recorded under `<scratch>/.meta/.containers/` *before* it starts; building
  a `GitChange` (a Core start) or calling `GitChange::reap_leftovers()` removes every recorded
  container (`docker rm -f`). Core's own `recover()` is in the domain crate and does not call it.
- **Trust.** The Docker daemon is root: a container escape is a host compromise, and whoever may
  talk to the daemon (the user running Core) is root-equivalent. Core must run as a user you
  already trust with that. A container with no network cannot run a real agent that needs a model API:
  that needs its own network design.

## Adding a capability (one page)

1. Place it by [the placement rule](../architecture.md#where-does-my-code-go): usually one module
   implementing `Capability` in your own crate or binary; a new crate under `domains/` only for its own
   dependencies, release rhythm, owner or reuse. Either way it depends on `endora-foundation` and
   `endora-kernel`.
2. Implement `Capability`: `offers()` returns one `CallSpec` per call (name, **band**, input and
   output in words, tier, maximum cost); `call(name, input)` returns a `CallOutput` with the actual
   `cost_micros` (micro-USD), `facts` (what your code observed), `result`, `evidence` (text for
   people) and, if it ran confined, the `profile` it ran under (a structured evidence column).
3. Declare the band honestly: Core cannot see inside the call. Observe means it changes nothing.
4. Build facts only from what the code observed (an exit code, a parsed status), never from text
   an agent or a remote produced. A word-valued fact is accepted only if it is in the closed list the
   call's spec declares (`Field::word(name, &[...])`, each word at most 32 characters of `a-z 0-9 _ -`).
5. Register it: `core.register(Arc::new(MyCap::new(config)))?`. A duplicate call name, an empty
   name or a missing band is refused with the call's name.
6. Add it to the command line's `main.rs` behind a config line, add a policy row (`grant`) for each
   actor that may call it, and put the call in a goal's scope.
7. Test with a scripted stand-in: no model, no network, no paid API.

## The git capability's confinement (what it promises, what it does not)

`domains/foundation-git` runs an agent's code, so it is built as if the agent were hostile.

- **Acceptance is decided on a fresh copy.** `git.prepare` keeps the template, its tree hash and
  the protected-path rules in `<scratch>/.meta/<job>/`, which the sandbox hides from the agent.
  `git.change` copies the agent's files (never its `.git`, symlinks kept as symlinks) into a
  repository the capability made itself and records the diff from there, with no external diff,
  textconv, filter or attribute from the agent's tree. `git.verify` applies that patch to a clean
  export of the template and runs the tests there. A patch that touches a protected path (the test
  command's files, `tests/`, `scripts/`, the config's and per-job `protected` list) is refused as
  `tests=tampered` and recorded, not dropped.
- **A shell test must run to its end.** The harness adds a random marker after the sourced test
  script; `exit 0` inside the script or anything it sources is `tests=fail exit=0 incomplete`. A
  template test script that ends in its own `exit 0` needs `Options::trust_exit_code`. Code that
  runs in the test's own process and forges the harness could still look like a pass: the owner's
  `accept` remains the gate.
- **Confinement (macOS `sandbox-exec`; Linux `bwrap` written, not run; Linux Docker verified).** Writes only in the job
  directory; reads only there, the system paths and the files the config names; no network. The
  environment is explicit and minimal (`Options::env_allow` lets named variables through). The
  call's process group is killed when it ends (see the macOS limits next).
- **Known limits of the macOS backend** (a weekly independent review found these; not fixed):
  a child that calls `setsid` leaves the process group, survives the group kill and outlives the call
  (it stays confined to the job directory); killing Core outright does not stop the agent; there is no
  limit on disk written or on process count (the Docker backend has pids, memory and cpu limits). The
  profile is `(allow default)` with denials, so every operation it allows is a potential route: an
  escape through LaunchServices was found and fixed (it now denies those operations and preference and
  pasteboard access; the fix awaits independent review), and exec and the other mach lookups stay open.
  An allow-list rebuild is the longer-term fix. The stricter denials were not tried with a real CLI.
  Also open: launchd shows other jobs' environment variables (never put a secret in a launch agent's or a
  launched app's environment; TRUST-BOUNDARY.md D2).
  The readable prefixes, and what is denied by directory and by name, are listed in TRUST-BOUNDARY.md D1.
- **Evidence is capped and redacted.** 16 KB per output field with the full length in a marker;
  private-key blocks, `NAME=value` for secret-looking names and well-known token prefixes become
  `[redacted]` (the lists are `SECRET_NAMES` and `SECRET_PREFIXES` in `confine.rs`).
- `git.verify` stays **observe**: it runs agent code only in a confined, temporary copy (tested:
  no write outside it, no network, no read outside it).

## Real executors

`domains/foundation-git` can run the **Claude Code CLI** (`claude -p`) as the agent of `git.change`
(`Options::executor = AgentExecutor::ClaudeCode { binary, model, extra_args }`). It is the first
executor that is not a script, and the first to *declare* `Enforced` spend (a claim Core does not
verify, see "Spend: what is enforced").

**Declared budget.** `git.change` then declares a non-zero maximum (default 300,000 micro-USD =
0.30 USD, set by `ClaudeLimits`), the turns it accepts (default 8) and `Enforced { units: 500000 }`
(0.50 USD per call is the most this executor claims; a maximum above it is
`refused-unenforceable`). `Capability::call_budgeted` builds the command line from the budget Core
granted (cost, turns, seconds from the spec): the smaller of that and the executor's own ceilings.

| Limit | Who enforces it | How | Measured (CLI 2.1.322) |
|---|---|---|---|
| Dollars | the CLI | `--max-budget-usd <grant>` | cap never reached in any run (all runs cost 0.0002 to 0.0026 USD); overshoot behaviour **not verified** |
| Turns | the CLI | `--max-turns <n>` (works, but is missing from `--help`) | one real run: `--max-turns 1` reported `num_turns=2`, ended `error_max_turns`, item failed (one turn over; nothing else is measured about turns) |
| Seconds | the capability | kills the process group at the deadline (on macOS a `setsid` child escapes the group) | unit-tested with a fake CLI (a hang is killed; cost unknown, so the maximum is charged) |

The actual cost returned to Core is `total_cost_usd` from `--output-format json`, converted to
micro-USD and rounded **up** (a whole cheap run is 1,500 to 2,600 micro-USD; cents rounded it up to a
whole cent, a 4 to 6 times overcharge, which is why the unit changed). If it is above the granted
maximum, Core clamps the charge and records the violation. A report that cannot be read, or a kill,
is charged the maximum.

**The `real-agent` sandbox profile** (macOS; Linux refuses it). The result row's `profile` column says `real-agent` (`evidence --item` prints it).
It differs from the scripted profile only here: outbound TCP to port 443 and the DNS resolver
socket are allowed (no inbound, no bind, no loopback, no other port); `/private/etc` is readable
(certificates, resolver); the paths in `Options::deny_paths` (the CLI sets the token file and the
database) and the home folders that hold credentials or agent settings (SSH keys, cloud and GPG
credentials, the Library folder, general and Claude configuration) are denied by name on top of the
general `/Users` deny. Readable: the job folder, the
system paths, the `claude` binary file and nothing else of the home. Writable: the job folder only
(`HOME`, `CLAUDE_CONFIG_DIR` and `CLAUDE_CODE_TMPDIR` all point inside it).

**Credentials.** The real runs needed the Claude login's access token to be passed to the
sandboxed child (the profile hides the login's usual store). What was verified: the login is an
access token only (no refresh token, no keychain access); on macOS Core reads it from the file named
by `claude-credential <file>` and passes it only in the child's environment. A scan of the job
directories, databases, evidence rows, logs and the repository history after the macOS runs found
no credential. Core does not check the file's mode: keep it outside the repository and the job
directories, with mode 600 (a recommendation, not enforced behaviour). With the Docker backend the
job's variables, a credential among them, go through an env file in Core's scratch area,
a per-call file under `<scratch>/.meta/.logs/` (not the job directory that is mounted into the container; mode 600).
It is removed only when the call ends normally: a Core killed outright leaves it, credential
included, until it is removed by hand, because nothing at start-up cleans `.logs`. The macOS scan
does not cover this path. Running a real agent under the Docker backend
is therefore **not supported yet**: it needs its own design (no network by default, an egress and
credential design, for example a one-shot env file in a tmpfs deleted right after the container
starts). Scan for token shapes before any push or copy.
The CLI is started with `--restricted --safe-mode --strict-mcp-config
--disable-slash-commands --no-session-persistence`, only the tools `Read,Edit,Write,Glob,Grep,Bash`,
`--permission-prompts none`, and an allow list of `sh test.sh`, `cat`, `ls`, `git diff|status`:
no web tools, no MCP, no user, project or local settings.

**Residual risk (read this).** The agent has outbound HTTPS to any host and its parent process holds
the access token in its environment. An agent that finds a way to read that environment can send
the token out. What reduces it: only the access token is present (the refresh token and the Keychain
stay out of reach); the agent's own tool commands do not inherit it (env scrub); `ps` cannot run
in the profile (setuid) and the system `python3` shim fails there; the token file is not in the
job; the owner token file and the database are denied by name (a run showed `accept` failing with
`Operation not permitted`). What remains: no test proves the parent's environment unreadable by
every route (a script in an allowed interpreter with a sysctl call is untested); egress is not
limited to the API host (the profile filters by port, not by name); the token is valid until it
expires. Treat the machine's other secrets as safe only because they are not readable, and rotate
the access token after any run you did not trust. A Linux profile with a network allow-list is
future work.

## Spend: what is enforced

- **Units.** Micro-USD everywhere (`u64`, checked arithmetic). Files written in cents are migrated
  (schema 6): caps are multiplied by 10,000; evidence rows are never rewritten, an old row keeps its
  cents and its hash and is read as cents times 10,000.
- **Schema 8 (15 Nov 2026).** One nullable column, `items.holder`: the name of the lock file of the
  process running a started item (`<db>.holders/<pid>-<time>`, see
  [TRUST-BOUNDARY.md](TRUST-BOUNDARY.md#d4b-several-processes-on-one-database)). It is NULL for every
  older item and for an item that is not running, in which case recovery behaves as it always did. The
  evidence rows, their hashes and the chain are untouched; a file at schema 7 migrates by adding the
  column. A holders directory sits beside the database file (`live.db.holders/`, mode 700). A process
  killed outright can leave an empty file in it: the recovery that settles an item naming it removes
  it, and any process that starts an item removes the free files no item names (once, at its first
  start of an item); the directory is safe to delete when nothing runs. `--db` takes a plain file path:
  a name that begins with the lowercase `file:` is a SQLite URI and is refused (write `./file:x` for a
  file of that name). **Upgrading: stop every running `endora-foundation` process (`serve`,
  `git-task`, cron `run-due`) before the first run of the new binary**, or an item the old process is
  running is recovered as if it had died.
- **What `Enforced` means.** It is the capability's claim that its executor limits its own spend; Core
  checks the call's maximum against it and does not verify it (see [trust and spend](../trust-and-spend.md)).
  Core's clamp and violation row are the second line, and they only see what the capability reports.
- **Turns (measured once).** Core grants turns in the call's budget and does not check them afterwards.
  The git capability passes `--max-turns <n>` to the Claude Code CLI, `n` being the smaller of the granted
  turns and the executor's own ceiling, and reports `agent_turns` and `agent_stop` as facts. The CLI does
  the stopping. In the one real run that tested it (CLI 2.1.322), `--max-turns 1` ended with
  `num_turns=2` and `error_max_turns`: one turn over the limit. Nothing else is measured about turns.
- **Wall-clock:** enforced by the capability's process-group kill at the deadline (on macOS a child that calls `setsid` escapes the group; and by the
  container's own timeout under Docker). Tested with a fake CLI and scripted agents; not with the
  real CLI hanging.
- **Dollars:** the CLI accepts `--max-budget-usd`, but no real run came near the cap, so the dollar
  cap is **accepted by the CLI and unproven**. Core's pre-call check against the caps and the
  clamp after the call are what hold today.

## Known deviations from the architecture

The project's design rules (responsibility-based modules, dependencies pointing inward, replaceable
infrastructure) are stated in [the architecture page](../architecture.md). The code deviates in three
known places (a fourth, stale comments, is fixed; see the last item). They are documented, not fixed:

- **Storage has no port.** `application` imports the concrete SQLite `Store` and a `ManualClock`
  from `infrastructure` (`domains/foundation/src/application/core.rs`, `owner.rs`). The only port is
  `Capability`. Replacing SQLite would touch the application layer.
- **Capabilities depend on Core's whole crate.** `foundation-observe` and `foundation-git` depend on
  `endora-foundation`, including its SQLite store, not on a narrow contract crate.
- **Domain purity is by convention.** `domain`, `application` and `infrastructure` are modules of one
  crate whose `Cargo.toml` has `rusqlite` and `sha2`; no compiler rule or test stops a domain file from
  importing them (today none does).
- **Stale comments in `domains/foundation-git/src/claude.rs`: FIXED on 15 Nov 2026** (comment-only change, branch `fix/cli-usability`). The comments no longer say `--max-turns` "stops after that many turns" or that a dollar-capped run "can end ABOVE the cap by up to one step"; they state what is verified: one real run, `--max-turns 1`, ended one turn over, and no real run reached the dollar cap (the cap is unverified). The comments on the process-group kill (lib.rs, confine.rs) now also say that a macOS `setsid` child escapes it.
