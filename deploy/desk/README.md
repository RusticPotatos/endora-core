Status: EXPERIMENTAL · container recipe; the same build is running as a tailnet-only service on one host

# endora-desk in a container

`Dockerfile`: builds `endora-desk` only (`cargo build --release --locked -p endora-desk`, Rust 1.87) and
ships the one binary on `debian:bookworm-slim`, as the non-root user `desk` (UID and GID 10002). Both base
images are the digests already pinned in `deploy/foundation/Dockerfile`. The image has no `docker` client,
no `curl` or `wget`, and installs no extra package.

## Build

From the repository root:

    docker build -f deploy/desk/Dockerfile -t endora-desk:local .

## Run (hardened)

The Desk is read-only toward Core: it reads Core's `desk-v1` snapshot file and writes only its own
`desk.db`. Give it the snapshot directory read-only and one data directory read-write. The data directory
must be owned by UID 10002 and hold `desk.conf` (mode 600), whose `snapshot-file` line points at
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

## Check an image

    docker run --rm endora-desk:local --version
    docker inspect --format '{{.Config.User}}' endora-desk:local    # 10002:10002
    docker run --rm --entrypoint sh endora-desk:local -c 'command -v docker || echo none'
