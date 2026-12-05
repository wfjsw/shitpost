# syntax=docker/dockerfile:1
#
# One image, every service binary plus the edge. compose.yaml selects the binary per service
# with `command:`; the runtime never builds anything.
FROM rust:1-slim-bookworm AS builder

# aws-lc-sys (rustls via aws-config) needs cmake and make; the slim image only
# carries the compiler.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# rust:*-slim already carries the linker and libc headers; release builds of
# the workspace need nothing else.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY tools ./tools
COPY specs ./specs
COPY operations ./operations

# Only the service-group binaries the CS flow touches; tools and the shared
# crates come along as path dependencies.
#
# Sixteen concurrent release links are what pushes the Docker Desktop VM over
# its memory limit; on a 99%-full volume the same pressure now kills the engine
# outright (0xc000013a). So the single rustc per crate and the serial link stay:
# ONE cargo invocation compiles the whole dependency graph once and only the
# final links serialize --jobs 1 and the peak concurrent build stays at one.
# Eight batches each recompiled the dependency graph (~70 min per batch).
# Overrides apply to this build only.
ENV CARGO_BUILD_JOBS=1
ENV CARGO_INCREMENTAL=0
RUN cargo build --release --jobs 1 \
    --config profile.release.lto=false \
# codegen-units=16 is the proven setting (236-min build); the earlier OOM came
# from two image builds running concurrently, not from this one rustc.
    --config profile.release.codegen-units=16 \
    --config profile.release.strip=true \
    -p shitpost-client-server-account \
    -p shitpost-client-server-appservice \
    -p shitpost-client-server-authentication \
    -p shitpost-client-server-directory \
    -p shitpost-client-server-discovery \
    -p shitpost-client-server-keys \
    -p shitpost-client-server-media \
    -p shitpost-client-server-moderation \
    -p shitpost-client-server-profile \
    -p shitpost-client-server-push \
    -p shitpost-client-server-room-events \
    -p shitpost-client-server-room-membership \
    -p shitpost-client-server-rooms \
    -p shitpost-client-server-sync \
    -p shitpost-client-server-third-party \
    -p shitpost-client-server-voip \
    -p shitpost-edge

FROM debian:bookworm-slim AS runtime

LABEL SHITPOST_E2E=1

# CA certs for any outbound TLS seam; curl is the healthcheck client.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/shitpost-client-server-* /usr/local/bin/
COPY --from=builder /src/target/release/shitpost-edge /usr/local/bin/

WORKDIR /app
EXPOSE 18000-18016

CMD ["/usr/local/bin/shitpost-client-server-account"]
