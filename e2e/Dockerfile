# syntax=docker/dockerfile:1
#
# One image, sixteen binaries. compose.yaml selects the binary per service
# with `command:`; the runtime never builds anything.
FROM rust:1-slim-bookworm AS builder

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
# outright (0xc000013a), so the build runs in eight sequential batches of two
# with a single rustc per crate. Each batch reuses the shared target dir, so 2-8
# are mostly incremental; peak concurrent links stays at two. Overrides apply
# to this build only.
ENV CARGO_BUILD_JOBS=1
ENV CARGO_INCREMENTAL=0
RUN cargo build --release --jobs 1 \
    --config profile.release.lto=false \
    --config profile.release.codegen-units=16 \
    --config profile.release.strip=true \
    -p shitpost-client-server-account \
    -p shitpost-client-server-appservice
RUN cargo build --release --jobs 1 \
    --config profile.release.lto=false \
    --config profile.release.codegen-units=16 \
    --config profile.release.strip=true \
    -p shitpost-client-server-authentication \
    -p shitpost-client-server-directory
RUN cargo build --release --jobs 1 \
    --config profile.release.lto=false \
    --config profile.release.codegen-units=16 \
    --config profile.release.strip=true \
    -p shitpost-client-server-discovery \
    -p shitpost-client-server-keys
RUN cargo build --release --jobs 1 \
    --config profile.release.lto=false \
    --config profile.release.codegen-units=16 \
    --config profile.release.strip=true \
    -p shitpost-client-server-media \
    -p shitpost-client-server-moderation
RUN cargo build --release --jobs 1 \
    --config profile.release.lto=false \
    --config profile.release.codegen-units=16 \
    --config profile.release.strip=true \
    -p shitpost-client-server-profile \
    -p shitpost-client-server-push
RUN cargo build --release --jobs 1 \
    --config profile.release.lto=false \
    --config profile.release.codegen-units=16 \
    --config profile.release.strip=true \
    -p shitpost-client-server-room-events \
    -p shitpost-client-server-room-membership
RUN cargo build --release --jobs 1 \
    --config profile.release.lto=false \
    --config profile.release.codegen-units=16 \
    --config profile.release.strip=true \
    -p shitpost-client-server-rooms \
    -p shitpost-client-server-sync
RUN cargo build --release --jobs 1 \
    --config profile.release.lto=false \
    --config profile.release.codegen-units=16 \
    --config profile.release.strip=true \
    -p shitpost-client-server-third-party \
    -p shitpost-client-server-voip

FROM debian:bookworm-slim AS runtime

LABEL SHITPOST_E2E=1

# CA certs for any outbound TLS seam; curl is the healthcheck client.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/shitpost-client-server-* /usr/local/bin/

WORKDIR /app
EXPOSE 18000-18015

CMD ["/usr/local/bin/shitpost-client-server-account"]
