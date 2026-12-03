#!/usr/bin/env bash
# Correctness gate. Runs the whole CS flow against real binaries through nginx
# and always tears the project down.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

# Nested `docker build` metadata steps call the Docker Desktop credential helper
# (`credsStore: desktop` in ~/.docker/config.json); when the helper is wedged the
# flow dies with "error getting credentials - err: exit status 1" while build, up
# and /versions all pass. An empty per-run config drops the helper entirely;
# unauthenticated registry pulls still work, so the gate no longer depends on it.
DOCKER_CFG=$(mktemp -d)
printf '{}' > "$DOCKER_CFG/config.json"
export DOCKER_CONFIG="$DOCKER_CFG"

# Classic builder, not BuildKit: BuildKit's own resolver dies while the daemon DNS
# points at a dead 1.1.1.1, and the classic cache from the prior build is what keeps
# the gate quick (BuildKit keeps a separate cache).
export DOCKER_BUILDKIT=0

PROJECT=shitpost-e2e
COMPOSE=(docker compose -p "$PROJECT" -f compose.yaml)
FAIL=0

ok() { echo "PASS: $1"; }
no() { echo "FAIL: $1"; FAIL=1; }

teardown() {
    trap - EXIT INT TERM
    if [ "${SHITPOST_E2E_KEEP:-0}" = "1" ]; then
        echo "--- teardown: KEEP=1, stack left running ---"
        "${COMPOSE[@]}" --profile client ps
        return 0
    fi
    echo "--- teardown: down -v --remove-orphans --rmi local ---"
    "${COMPOSE[@]}" --profile client down -v --remove-orphans --rmi local || true

    echo "--- residue: project containers ---"
    containers=$(docker ps -a \
        --filter "label=com.docker.compose.project=$PROJECT" \
        --format '{{.Names}} ({{.Image}})')
    if [ -n "$containers" ]; then echo "$containers"; else echo "(none)"; fi

    echo "--- residue: SHITPOST_E2E images ---"
    images=$(docker images --filter label=SHITPOST_E2E=1 --format '{{.Repository}}:{{.Tag}}')
    if [ -n "$images" ]; then
        echo "$images"
        # Custom-tagged images survive `down --rmi local`; remove them here.
        docker image rm -f $(docker images -q --filter label=SHITPOST_E2E=1) >/dev/null 2>&1 || true
    else
        echo "(none)"
    fi

    echo "--- docker image prune -f (dangling only) ---"
    docker image prune -f

    echo "--- residue after prune ---"
    if docker images --filter label=SHITPOST_E2E=1 --format '{{.Repository}}:{{.Tag}}' | grep -q .; then
        docker images --filter label=SHITPOST_E2E=1 --format '{{.Repository}}:{{.Tag}}'
        no "SHITPOST_E2E images remain"
    else
        echo "(none)"
    fi
    if docker ps -a --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Names}}' | grep -q .; then
        no "project containers remain"
    fi
    rm -rf "$DOCKER_CFG"
}
trap teardown EXIT INT TERM

echo "--- engine ---"
for _ in $(seq 1 120); do
    docker info >/dev/null 2>&1 && break
    sleep 1
done
if ! docker info >/dev/null 2>&1; then
    echo "FAIL: docker engine not ready after 120s"
    docker info 2>&1 | tail -20
    exit 1
fi
ok "docker engine ready"

echo "--- disk ---"
avail_kb=$(df -Pk "$HERE" | awk 'NR==2 {print $4}')
avail_kb=${avail_kb:-0}
echo "available: $((avail_kb / 1024)) MB"
if [ "$avail_kb" -lt $((5 * 1024 * 1024)) ]; then
    echo "FAIL: under 5 GB free on the workspace volume"
    df -h "$HERE"
    exit 1
fi

# Pulls work unauthenticated now that the helper is out of the path; warming the
# base image keeps the nested build's metadata step off the network. Non-fatal.
echo "--- pre-pull ---"
timeout 60 docker pull alpine:3.20 >/dev/null 2>&1 \
    && echo "alpine:3.20 present" || echo "(pre-pull skipped)"

# A previous aborted run leaves the same compose project behind; its pgdata
# volume would make every migration re-run against an already-applied schema
# (psql exit 3). Start from a clean slate every time.
echo "--- pre-clean ---"
# Keep the image here: the build below reuses it (cache); the teardown at the
# end removes it again.
"${COMPOSE[@]}" --profile client down -v --remove-orphans 2>/dev/null || true

export BUILDKIT_PROGRESS=plain
build_log=$(mktemp)

echo "--- build ---"
if [ "${SHITPOST_E2E_NO_BUILD:-0}" = "1" ]; then
    # A pre-tagged image at the same Rust source is used as-is; nothing compiles.
    ok "image present ($(docker image inspect --format '{{.Id}}' shitpost-e2e:local | cut -c8-19))"
else
    "${COMPOSE[@]}" --profile client build 2>&1 | tee "$build_log"
    build_rc=${PIPESTATUS[0]}
    if [ "$build_rc" -eq 0 ]; then
        ok "image build"
    else
        no "image build (exit $build_rc)"
        echo "--- last 40 build lines ---"
        tail -40 "$build_log"
        exit 1
    fi
fi

echo "--- up ---"
if "${COMPOSE[@]}" up -d; then
    ok "compose up"
else
    no "compose up"
fi

# Fast, bounded readiness: nginx answers /versions only after all sixteen
# upstreams are healthy (compose gates on healthchecks).
echo "--- wait for /versions through nginx ---"
code=""
for _ in $(seq 1 180); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 \
        http://127.0.0.1:18080/_matrix/client/versions || true)
    [ "$code" = "200" ] && break
    sleep 1
done
if [ "$code" = "200" ]; then
    ok "GET /versions via nginx"
else
    no "GET /versions via nginx (last status: ${code:-none})"
    "${COMPOSE[@]}" logs --no-color --tail 100 || true
fi

if [ "$code" = "200" ]; then
    echo "--- CS flow ---"
    flow_log=$(mktemp)
    "${COMPOSE[@]}" --profile client run --rm -T client 2>&1 | tee "$flow_log"
    flow_rc=${PIPESTATUS[0]}
    if [ "$flow_rc" -eq 0 ]; then
        ok "CS flow"
    else
        no "CS flow (exit $flow_rc)"
        echo "--- project state after flow ---"
        "${COMPOSE[@]}" ps -a || true
        echo "--- last client output ---"
        tail -60 "$flow_log"
    fi
fi

if [ "$FAIL" -eq 0 ]; then
    echo "RESULT: PASS"
else
    echo "RESULT: FAIL"
fi
exit "$FAIL"
