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
# The e2e image does not need the repo's thin-LTO/codegen-units=1 release
# tuning: sixteen back-to-back LTO links are what pushes the Docker Desktop VM
# over its memory limit. Overrides apply to this build only, the workspace
# profile is untouched.
ENV CARGO_BUILD_JOBS=4
RUN cargo build --release \
    --config profile.release.lto=false \
    --config profile.release.codegen-units=16 \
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
