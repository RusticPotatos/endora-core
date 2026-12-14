# endora-desk: the read-only Desk as a small container image.
# Build from the repository root:  docker build -f deploy/desk/Dockerfile -t endora-desk .
# Both base images are the exact digests deploy/foundation/Dockerfile pins (no new digest enters the
# repository); the tag is kept for people, the digest is what is used.
# The image holds the one binary, no `docker` client, no shell tools beyond the base image, and runs as
# a non-root user. Hardened run flags: see README.md.

# --- build stage -----------------------------------------------------------
# Pinned to the workspace MSRV. rusqlite bundles SQLite, so the runtime needs no SQLite library.
FROM rust:1.87-bookworm@sha256:251cec8da4689d180f124ef00024c2f83f79d9bf984e43c180a598119e326b84 AS builder
ARG CARGO_JOBS=4
ENV RUSTUP_TOOLCHAIN=1.87.0
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p endora-desk -j "${CARGO_JOBS}" \
 && strip target/release/endora-desk

# --- runtime stage ---------------------------------------------------------
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
# A non-root user (10002:10002) owns /data, the only place the Desk writes (its own desk.db).
RUN groupadd --system --gid 10002 desk \
 && useradd --system --uid 10002 --gid 10002 --home-dir /data --shell /usr/sbin/nologin desk \
 && mkdir -p /data /snapshot && chown desk:desk /data
COPY --from=builder /src/target/release/endora-desk /usr/local/bin/endora-desk
USER 10002:10002
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/endora-desk"]
# The config file is mounted by the operator, e.g. `--config /data/desk.conf`.
CMD ["--help"]
