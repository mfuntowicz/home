# syntax=docker/dockerfile:1
# Private Hugging Face Space image for the home controller.
#
# Multi-stage build from the repository root:
#   docker build -f deploy/space/Dockerfile -t home-space .
#
# The image serves the same static Svelte build as the local UI and runs the
# same home-http binary in `space` mode. OIDC and device-credential secrets are
# required at runtime. TLS cert/key secrets are required by the default TLS 1.3
# listener; set HOME_HTTP_SPACE_BEHIND_INGRESS=true only behind the trusted HF
# TLS ingress to serve plain HTTP on port 7860 (never expose it directly). Do
# not copy secret files or declare secret build arguments.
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

FROM oven/bun:1.5.0 AS hearth
WORKDIR /build/hearth
COPY hearth/package.json hearth/bun.lock ./
RUN bun install --frozen-lockfile
COPY hearth/ ./
RUN bun --bun vite build --base=/hearth/

FROM rust:1.100.0-bookworm AS rust
ENV CARGO_TERM_COLOR=never
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY rust/home-http/Cargo.toml ./rust/home-http/
COPY rust/home-http/src ./rust/home-http/src
RUN cargo build --release --locked -p home-http

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system home \
    && useradd --system --gid home --home-dir /nonexistent --shell /usr/sbin/nologin home
COPY --from=rust /build/target/release/home-http /opt/home/bin/home-http
COPY --from=ui /build/ui/build /opt/home/ui/build
COPY --from=hearth /build/hearth/dist /opt/home/ui/build/hearth
USER home
EXPOSE 7860
ENV HOME_HTTP_MODE=space \
    HOME_HTTP_STATIC_DIR=/opt/home/ui/build \
    HOME_HTTP_SPACE_ADDR=0.0.0.0:7860
# Exec directly: in the default TLS mode home-http reads the multiline
# HOME_HTTP_TLS_CERT_PEM and HOME_HTTP_TLS_KEY_PEM Space secrets from its
# environment, not image layers. With HOME_HTTP_SPACE_BEHIND_INGRESS=true it
# skips local TLS and serves plain HTTP behind the HF ingress.
ENTRYPOINT ["/opt/home/bin/home-http", "space"]
