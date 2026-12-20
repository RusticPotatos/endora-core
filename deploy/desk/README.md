Status: EXPERIMENTAL · container recipe; the same build is running as a tailnet-only service on one host

# endora-desk in a container

`Dockerfile`: builds `endora-desk` only (`cargo build --release --locked -p endora-desk`, Rust 1.87) and
ships the one binary on `debian:bookworm-slim`, as the non-root user `desk` (UID and GID 10002). Both base
images are the digests already pinned in `deploy/foundation/Dockerfile`. The image has no `docker` client,
no `curl` or `wget`, and installs no extra package.

## Build

From the repository root:

    docker build -f deploy/desk/Dockerfile -t endora-desk:local .

## Native install

`endora-foundation onboard` writes a `desk.conf` for a native install under `$ENDORA_HOME/desk` (the Desk's
keyword is `snapshot`; Core's is `snapshot-file`), and `endora-foundation doctor` checks it with the installed
Desk's own parser (`endora-desk --check-config FILE --json`, which binds nothing and opens no database).

## Run (hardened)

The Desk is read-only toward Core: it reads Core's `desk-v1` snapshot file and writes only its own
`desk.db`. Give it the snapshot directory read-only and one data directory read-write. The data directory
must be owned by UID 10002 and hold `desk.conf` (mode 600), whose `snapshot` line points at
`/snapshot/snapshot.json` and whose `db` line points at `/data/desk.db`.

    docker run -d --name endora-desk --label lab.keep=true \
      --read-only --tmpfs /tmp \
      --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 64 --memory 128m \
      -v /path/to/desk-snapshot:/snapshot:ro \
      -v /path/to/desk-data:/data:rw \
      endora-desk:local --config /data/desk.conf

- Core writes the snapshot into `/path/to/desk-snapshot` (mounted `:rw` into Core only); the Desk sees it `:ro`.
- `--label lab.keep=true` protects the image and container from a prune that keeps labelled items.
- The server listens on loopback only (it refuses a non-loopback `listen`). To reach a loopback model
  tunnel on the host, run with `--network host`; otherwise put it behind a proxy of your choice.
  Owner access is by a login header from that proxy, for example `jane.doe@example.com`; the Desk
  answers GET and HEAD only.
- Never mount the Docker socket into this container.

Optional: host health from the envelope check (work #247). Mount the EXPORT directory that holds only
`envelope.jsonl` and `envelope-meta.json` read-only, and add one line to `desk.conf`:

    -v /path/to/envelope-export:/envelope:ro
    envelope-dir /envelope

The Desk opens only those two files, never writes, and shows "unconfigured" without the line. Mount a
DIRECTORY, never a single file, and never replace the directory itself: a bind mount pins the
directory, so only files renamed inside it are seen. Restart only the Desk container; Core is not
touched. The path in `envelope-dir` cannot contain whitespace or `#`.

What the export must guarantee (the Desk's threat model; deployment and scheduling stay with Ops):

- A trusted exporter account owns the export directory and every ancestor of it; no other account can
  create, rename or replace entries in them. Directory mode 0750 and files 0640, with a dedicated group
  the container joins explicitly (`--group-add`; the container keeps UID 10002). Never 0644 or 0755:
  the files still hold private host, boot and error text. Do not change the detector's own 0600 state
  files and do not run the Desk as root.
- Only regular files, each published by writing a temporary file in the same directory, syncing it,
  and renaming it over the final name: `envelope.jsonl` first, then `envelope-meta.json`. Each file is
  atomic on its own, the pair is not, so for one request the Desk may see new history with old stamps
  (staleness can read high: it fails loud).
- A failed or stalled export shows as `stale`: `sample_stale` 36 h after the last exported sample, and
  `source_stale` for a stamped source, with no extra mechanism.
- What the reader does not defend against, accepted under these rules: a symbolic link or FIFO raced
  in between its check and its open (a raced FIFO blocks one request thread; every other host health
  request answers `reader_busy` at once), a redirected ancestor directory, and a replace-and-restore
  of the directory between its two identity checks (the comparison establishes the same identity at
  the two observed endpoints only).

## Check an image

    docker run --rm endora-desk:local --version
    docker inspect --format '{{.Config.User}}' endora-desk:local    # 10002:10002
    docker run --rm --entrypoint sh endora-desk:local -c 'command -v docker || echo none'
