#!/usr/bin/env bash
# Correctness gate. Runs the whole CS flow against real binaries through nginx
# and always tears the project down.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

PROJECT=shitpost-e2e
COMPOSE=(docker compose -p "$PROJECT" -f compose.yaml)
FAIL=0

ok() { echo "PASS: $1"; }
no() { echo "FAIL: $1"; FAIL=1; }

teardown() {
    trap - EXIT INT TERM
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
}
trap teardown EXIT INT TERM

echo "--- build ---"
if "${COMPOSE[@]}" --profile client build; then
    ok "image build"
else
    no "image build"
    exit 1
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
    if "${COMPOSE[@]}" --profile client run --rm client; then
        ok "CS flow"
    else
        no "CS flow"
    fi
fi

if [ "$FAIL" -eq 0 ]; then
    echo "RESULT: PASS"
else
    echo "RESULT: FAIL"
fi
exit "$FAIL"
