# syntax=docker/dockerfile:1

# ── Build stage ──────────────────────────────────────────────────────
# Uses the official Rust image on Debian Bookworm to match the target OS.
# Dependency caching: Cargo.toml + Cargo.lock are copied first so that
# changing source code does not invalidate the (slow) dependency download.
FROM rust:1.89-bookworm AS builder

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo fetch --locked

COPY src ./src
# `[profile.release]` already sets `strip = true`, so the binary arrives here
# stripped; a second pass was a no-op that read as an oversight.
RUN cargo build --release --locked --bin mimic

# ── Runtime stage ────────────────────────────────────────────────────
# distroless/cc-debian12:nonroot — ~20 MB, no shell, no package manager.
# The image ships with a nonroot user (uid 65532) so the binary never
# runs as root inside the container; docker-compose.yml sets uid 65534.
FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /build/target/release/mimic /usr/local/bin/mimic

WORKDIR /data
VOLUME ["/data"]
EXPOSE 2222

ENTRYPOINT ["/usr/local/bin/mimic"]
