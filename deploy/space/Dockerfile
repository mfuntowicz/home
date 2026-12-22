# syntax=docker/dockerfile:1
# Private Hugging Face Space image for the home controller.
#
# Multi-stage build from the repository root:
#   docker build -f deploy/space/Dockerfile -t home-space .
#
# The image serves the same static Svelte build as the local UI and runs the
# same home-http binary in `space` mode. It requires TLS cert/key files and
# OIDC configuration supplied as Space secrets; it fails closed when absent.
# NOTE: real HF ingress/TLS termination and forwarded-identity header behavior
# are unverified in this environment (see docs/hardware-matrix.md). Verify the
# private Space upgrade and header forwarding before enabling remote control.

FROM oven/bun:1.5.0 AS ui
WORKDIR /build/ui
COPY ui/package.json ui/bun.lock ./
RUN bun install --frozen-lockfile
COPY protocol/ /build/protocol/
COPY ui/ ./
RUN bun run build

FROM rust:1.100.0-bookworm AS rust
ENV CARGO_TERM_COLOR=never
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY rust ./rust
RUN cargo build --release --locked -p home-http

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system home \
    && useradd --system --gid home --home-dir /nonexistent --shell /usr/sbin/nologin home
COPY --from=rust /build/target/release/home-http /opt/home/bin/home-http
COPY --from=ui /build/ui/build /opt/home/ui/build
USER home
EXPOSE 7860
ENV HOME_HTTP_MODE=space \
    HOME_HTTP_STATIC_DIR=/opt/home/ui/build \
    HOME_HTTP_SPACE_ADDR=0.0.0.0:7860
ENTRYPOINT ["/opt/home/bin/home-http", "space"]
