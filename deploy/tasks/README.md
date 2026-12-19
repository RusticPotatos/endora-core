Status: EXPERIMENTAL

# Host task runner (Slice 3, Phase 2)

A small, stdlib-only Python runner that turns a one-line task request into one `task-receipt-v1` that Core
reads with `task.receipt` (see `domains/foundation-observe/src/task.rs` and ADR 0157). It lives beside Core
in `deploy/` and is not part of the Rust workspace: Core only reads the file the runner writes. Nothing
here runs on its own until an owner installs the two systemd units on a host.

```
task_submit.py  ->  spool/pending/ID.json  ->  task_runner.py run-one  ->  RECEIPTS/LABEL/VERIFIER/ID.json
                                                  |                        RECEIPTS/LABEL/VERIFIER/latest.json
                                                  +-> local_offload.py (the model's edit loop, on a copy)
                                                  +-> verifier_container.py (the check, in a hardened container)
task_status.py  reads the receipts (read-only) and can verify a receipt's integrity hash
```

## What each file is

| File | Role |
| --- | --- |
| `task_runner.py` | One request per run: preflight, two plain copies, the model loop, the host diff, the independent recheck, the receipt, cleanup. |
| `verifier_container.py` | The only `--verifier` target. Runs the profile's check in a container with every flag of Core's own confinement builder. |
| `task_submit.py` | Validates and writes one request into the spool (at most 8 waiting, at most 8 KiB each). |
| `task_status.py` | Lists or shows receipts; `--verify ID` recomputes the integrity hash. |
| `task_common.py` | Config, request and receipt rules, the scrubber, the patch and tree checks. One legal table (27 of 240). |
| `local_offload.py` | A sanitized vendored copy of the model loop. The runner pins its sha256 and refuses to run a changed file. |
| `profiles.example.conf.txt` | A fictional allow-list. Copy it, change it, keep it owner-only writable. |
| `endora-task-runner.service.txt`, `.timer.txt` | Example oneshot unit and 60 second timer. |
| `desk_inbox_promote.py` | Slice 6: copies owner requests from the Desk inbox into the spool, after judging each one again. |
| `endora-desk-inbox-promote.service.txt`, `.timer.txt` | Example oneshot unit and 60 second timer for the promoter. |

## Trust boundaries

- A request names a profile (`LABEL/VERIFIER`), a task id and a prompt. It is never a command, a path, an image
  or a limit. Anything else is refused into `spool/rejected/` with a one-line note and no receipt.
- The model works on a `git archive` copy of the configured ref: regular files and directories only, at most
  5,000 files and 50 MiB, no `.git`. The owner's clone is read by `git archive` and `git rev-parse` only, with the
  system and global git config off and hooks, fsmonitor and symlinks disabled.
- The check runs in a container with no network, a read-only root, all capabilities dropped, a pids, memory and
  cpu limit, a tmpfs `/tmp` and the tree mounted read-only. Each run has its own name `eltr-ID-N`; the runner
  removes any container with that prefix when it finishes. Output is capped at 64 KiB and the receipt keeps at
  most 40 scrubbed lines of 160 characters.
- The diff is computed on the host with `git diff --no-index`. A patch over 256 KiB is refused, never cut. Before
  `git apply` the patch is parsed: no symlink or gitlink mode, no binary change, no `..`, absolute or `.git` path,
  no protected glob, no `conftest.py`, `sitecustomize.py`, `usercustomize.py` or `*.pth`.
- A passing run is rechecked: the patch is applied to a fresh archive of the ref and the check is run again. A pass
  that needs state the patch does not carry fails the recheck. A recheck that could not run at all (the helper
  refused or crashed, Docker could not start the run or invoke the command, exit 125, 126 or 127, or the recheck
  timed out) is not a verdict on the patch: the receipt is `unavailable`, exit 2, stop `internal_error`,
  recheck `skipped`. A check that ran and failed, a patch that does not apply and a refused patch stay `failed`.
- The spool is safe for several submitters. A request is written and fsynced under a hidden staging name
  (`pending/.tmp-<pid>-<hex>`, which the runner ignores and never counts), then published with a no-overwrite link
  under a short `spool/spool.lock`; the same lock covers the duplicate-id check, the bound of eight waiting
  requests and the runner's own moves between `pending`, `running`, `done` and `rejected`. It is never held while
  a model runs. A staging file left by a crashed submitter is removed after an hour.
- When `total_wall` runs out, or the runner is interrupted, every process the call started is ended and waited
  for before the containers are reaped and the work tree is deleted: the offload group, the verifier shell
  that `local_offload` starts in a new session, the container helper and its Docker client. Each call tags its
  processes with a random `ENDORA_TASK_SCOPE` token in their environment and the runner finds them through
  `/proc` (SIGTERM, a short grace, then SIGKILL until a fresh scan finds none). This needs a Linux host; elsewhere
  only the offload group is signalled.
- The Mac guard is always on: the runner always passes `--mac-ssh-target` from the config and never
  `--skip-mac-guard`. A run whose guard never sampled, was off or tripped is never a pass.
- `receipt_sha256` is an integrity hash of the other 18 keys, not authentication. Anyone who can write the receipt
  directory can write a matching hash.

## Desk inbox promoter (Slice 6, inert until installed)

When the owner turns on `owner-submit` in the Desk, the Desk writes one canonical `task-request-v1` per confirmed
request into its own one-way inbox, never into the spool. `desk_inbox_promote.py`, run as the runner user on a 60
second timer, is the second and independent judge of each file there. The inbox is an untrusted submission
directory, so an inbox inode is never linked or renamed into the spool: bytes are copied.

- Each entry is pinned with `O_PATH|O_NOFOLLOW`; a link, FIFO, device, directory or a file over 8 KiB is refused
  without being opened. A directory is removed only when empty; one that cannot be removed stays in the inbox, is
  noted once in the quarantine (by device and inode) and never stops the run or the entries after it. A regular
  file is opened `O_NOFOLLOW|O_NONBLOCK`, checked to be the pinned inode and read once into memory.
- That snapshot must have exactly the six keys `schema, profile, task_id, prompt, submitted_at, via`, `via` equal to
  `gate`, a profile from the promoter's own `--profile` list, an id equal to the file name in Core's form, a real
  time, a prompt byte-equal to one of the two fixed templates, and the exact canonical bytes the Desk writes.
- Accepted bytes go to a fresh runner-owned 0600 staging file in `pending/` (fsynced), then under `spool.lock`: an id
  used anywhere (any spool state, numbered names included, or a receipt under any allowed profile) is a duplicate,
  unless the same bytes already sit there (a crash leftover, counted as `recovered`); eight waiting leaves the entry
  in the inbox for the next run; otherwise a no-overwrite link publishes it. Inbox and spool may be on different
  filesystems.
- Every refusal is kept as a fresh 0600 copy plus a one-line `.note` in `promoter_quarantine/` (0700), a sibling of
  the spool. Never in `spool/rejected/`: the runner treats any `rejected/ID*.json` as proof the id was used.
- The inbox name is removed afterwards on a best effort basis, only while it is still the inode that was read.
  `stat` then `unlink` is not atomic against a hostile writable inbox: a replacement swapped in between can be
  lost (its submitter resubmits); the published bytes never change.
- At most `--max-entries` (default 64) entries are judged per run; the rest wait. A compromised Desk can still fill
  the inbox itself, so put it on a small volume or a quota.

```
desk_inbox_promote.py --config PROFILES.CONF --inbox /srv/endora/desk-inbox --profile LABEL/VERIFIER [--profile ...]
```

Exit 0 a run finished (the counts `promoted`, `rejected`, `left`, `recovered` as one JSON line), 2 refused to start
(an unknown profile, a relative, linked or world-writable inbox), 1 an I/O error. Deployment (owner-reserved,
Slice 6c): the runner user owns the inbox, the Desk container's group may write it, mode 1770; the Desk gets the
spool and receipts read-only. Pruning the quarantine is a 6c item.

## Configuration

`profiles.conf` must be a plain file owned by the runner user or root and not writable by group or other. See
`profiles.example.conf.txt`. The `runner` line pins `offload_sha256`; compute it with `sha256sum local_offload.py` and
write it as `sha256:64-hex-digits`. Images are pinned by digest and are never pulled by the runner: load them
first. `require_red_baseline=true` (off by default) runs the check on the untouched copy first and refuses a task
whose baseline already passes.

## Install (owner, on the host)

1. Create the runner user, the state directory and the receipts directory; the receipts directory must already
   exist, the runner never creates it.
2. Copy `profiles.example.conf.txt` to `/etc/endora/tasks/profiles.conf` and edit it.
3. Copy `endora-task-runner.service.txt` and `endora-task-runner.timer.txt` to `/etc/systemd/system/` (dropping `.txt`), edit paths, then enable the timer.
4. Point Core at the receipts with its `task-receipts` and `task-profile` lines.

Giving a user the docker group is close to giving it root on the host. Prefer rootless Docker or a dedicated
daemon for the runner user.

## Exit codes

`task_runner.py run-one`: 0 verified or nothing to do, 1 failed, 2 unavailable, guard stop or a configuration
problem. The unit treats 1 and 2 as success because the receipt is the result.

## Tests

```
PYTHONDONTWRITEBYTECODE=1 python3 -I -B -m unittest discover -s deploy/tasks/tests -p 'test_*.py'
```

The suite is offline: a fake `docker`, a fake `local_offload`, real temporary git repositories, no network, no
Mac and no model. It includes parity checks against Core's golden receipt fixtures.

## Not covered

A live host, a real container run, a real model, and the Mac guard over a real connection. Those need an owner
session.
