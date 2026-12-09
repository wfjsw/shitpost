#!/usr/bin/env bash
# Correctness gate. Runs the whole CS flow against real binaries through nginx
# and always tears the project down.
set -uo pipefail
export COMPOSE_PROFILES=b-full

# Two runs share the compose project, so one run's failover drill stops the
# other's target containers mid-request. Serialize them.
exec 9>"${SHITPOST_E2E_LOCK:-/tmp/shitpost-e2e.lock}"
flock 9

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
export COMPOSE_PROFILES="${COMPOSE_PROFILES:-b-full}"
COMPOSE=(docker compose -p "$PROJECT" -f compose.yaml --profile b-full)
compose() { "${COMPOSE[@]}" "$@" 9>&-; }
FAIL=0

ok() { echo "PASS: $1"; }
no() { echo "FAIL: $1"; FAIL=1; }

teardown() {
    trap - EXIT INT TERM
    if [ "${SHITPOST_E2E_KEEP:-0}" = "1" ]; then
        echo "--- teardown: KEEP=1, stack left running ---"
        compose --profile client ps
        return 0
    fi
    echo "--- teardown: down -v --remove-orphans --rmi local ---"
    for container in $(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" --filter "name=shitpost-e2e-"); do
        docker rm -f "$container" >/dev/null 2>&1 || true
    done
    compose --profile client --profile migration down -v --remove-orphans --rmi local || true
    docker network rm "${PROJECT}_default" >/dev/null 2>&1 || true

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
docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" | xargs -r docker rm -f >/dev/null 2>&1 || true
docker ps -aq --filter "name=^/${PROJECT}-" | xargs -r docker rm -f >/dev/null 2>&1 || true
down_flags=(-v --remove-orphans)
# `down --rmi local` would delete the image NO_BUILD was given.
if [ "${SHITPOST_E2E_NO_BUILD:-0}" != "1" ]; then
    down_flags+=(--rmi local)
fi
compose --profile client --profile migration down "${down_flags[@]}" 2>/dev/null || true
docker network rm "${PROJECT}_default" >/dev/null 2>&1 || true
# `down -v` can race an exiting migrate container on some Docker versions;
# remove the named volumes again and wait until they are really gone.
docker volume rm -f shitpost-e2e_pgdata shitpost-e2e_pgdata-b shitpost-e2e_pgdata-c shitpost-e2e_media >/dev/null 2>&1 || true
for _ in $(seq 1 50); do
    docker volume ls -q | grep -q "^${PROJECT}_" || break
    sleep 0.2
done

export BUILDKIT_PROGRESS=plain
build_log=$(mktemp)

echo "--- build ---"
if [ "${SHITPOST_E2E_NO_BUILD:-0}" = "1" ]; then
    # A pre-tagged image at the same Rust source is used as-is; nothing compiles.
    if image_id=$(docker image inspect --format '{{.Id}}' shitpost-e2e:local 2>/dev/null); then
        ok "image present (${image_id:7:12})"
    else
        no "image missing (rebuild the debug image first)"
        exit 1
    fi
    compose --profile client --profile migration build client migration-client remote 2>&1 | tail -3
else
    compose --profile client --profile migration build 2>&1 | tee "$build_log"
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
if ! compose up -d --no-build; then
    echo "--- retry compose up ---"
    # First retry lets compose create the backends that were missing on the
    # failed pass. Only then restart the front proxies: they resolve upstream
    # IPs when they start, so restarting before those containers exist leaves
    # them pointing at the previous addresses.
    compose up -d --no-build >/dev/null 2>&1 || true
    compose restart nginx ingress b-ingress c-ingress c-nginx >/dev/null 2>&1 || true
    # A failed one-shot stays `Exited`; recreate it after replication is ready.
    compose up -d --no-build --force-recreate seed seed-b >/dev/null 2>&1 || true
    if compose up -d --no-build; then
        ok "compose up (retry)"
    else
        no "compose up"
        docker logs shitpost-e2e-edge-1 2>&1 | tail -80 || true
    fi
else
    ok "compose up"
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
    compose logs --no-color --tail 100 || true
fi

echo "--- wait for regional versions ---"
for port in 18081 18082; do
    rcode=""
    for _ in $(seq 1 180); do
        rcode=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 \
            "http://127.0.0.1:$port/_matrix/client/versions" || true)
        [ "$rcode" = "200" ] && break
        sleep 1
    done
    [ "$rcode" = "200" ] && ok "GET /versions via $port" || no "versions via $port ($rcode)"
done

if [ "$code" = "200" ]; then
    echo "--- CS flow ---"
    flow_log=$(mktemp)
    docker run --rm --network "${PROJECT}_default" \
        -e BASE_URL=http://nginx:8080 -e SERVER_NAME=example.org \
        -v "$HERE/client/flow.sh:/flow.sh:ro" \
        --entrypoint /bin/sh shitpost-e2e-client:local /flow.sh 2>&1 | tee "$flow_log"
    flow_rc=${PIPESTATUS[0]}
    if [ "$flow_rc" -eq 0 ]; then
        ok "CS flow"
    else
        no "CS flow (exit $flow_rc)"
        echo "--- project state after flow ---"
        compose ps -a || true
        echo "--- last client output ---"
        tail -60 "$flow_log"
    fi
fi

if [ "$code" = "200" ] && [ "$FAIL" -eq 0 ]; then
    echo "--- wait for target edge ---"
    for _ in $(seq 1 120); do
        health=$(docker inspect -f '{{.State.Health.Status}}' shitpost-e2e-b-edge-1 2>/dev/null || true)
        directory_health=$(docker inspect -f '{{.State.Health.Status}}' shitpost-e2e-b-directory-1 2>/dev/null || true)
        ingress_health=$(docker inspect -f '{{.State.Health.Status}}' shitpost-e2e-b-ingress-1 2>/dev/null || true)
        [ "$health" = "healthy" ] && [ "$directory_health" = "healthy" ] \
            && [ "$ingress_health" = "healthy" ] && break
        sleep 1
    done
    [ "$health" = "healthy" ] && [ "$directory_health" = "healthy" ] \
        && [ "$ingress_health" = "healthy" ] \
        && ok "target services healthy" \
        || no "target services ($health/$directory_health/$ingress_health)"
    echo "--- user migration flow ---"
    migration_log=$(mktemp)
    docker run --rm --network shitpost-e2e_default \
        -e BASE_A=http://ingress:8080 -e BASE_B=http://b-ingress:8080 \
        -e PGPASSWORD=shitpost \
        -v "$HERE/client/migration.sh:/migration.sh:ro" \
        --entrypoint /bin/sh shitpost-e2e-client:local /migration.sh \
        2>&1 | tee "$migration_log"
    migration_rc=${PIPESTATUS[0]}
    if [ "$migration_rc" -eq 0 ]; then
        ok "user migration flow"
    else
        no "user migration flow (exit $migration_rc)"
        echo "--- last migration output ---"
        tail -60 "$migration_log"
    fi
fi

echo "--- room migration flow ---"
room_log=$(mktemp)
docker run --rm --network shitpost-e2e_default \
    -e BASE_A=http://ingress:8080 -e BASE_B=http://b-ingress:8080 \
    -e PGPASSWORD=shitpost \
    -v "$HERE/client/room_migration.sh:/room_migration.sh:ro" \
    --entrypoint /bin/sh shitpost-e2e-client:local /room_migration.sh \
    2>&1 | tee "$room_log"
room_rc=${PIPESTATUS[0]}
if [ "$room_rc" -eq 0 ]; then
    ok "room migration flow"
else
    no "room migration flow (exit $room_rc)"
    tail -60 "$room_log"
fi

echo "--- metrics ---"
status=$(curl -sS --max-time 5 -o /tmp/metrics -w '%{http_code}' http://127.0.0.1:18080/metrics)
[ "$status" = "200" ] \
    && grep -q 'shitpost_federation_requests_total' /tmp/metrics \
    && grep -q 'shitpost_region_healthy{region="local"} 1' /tmp/metrics \
    && grep -q 'shitpost_promotion_state' /tmp/metrics \
    && ok "metrics exposed" || no "metrics ($status)"
dir_metrics=$(compose exec -T directory curl -sS --max-time 5 \
    http://127.0.0.1:18003/metrics 2>/dev/null || true)
if printf '%s' "$dir_metrics" | grep -q 'shitpost_outbox_oldest_age_seconds' \
    && printf '%s' "$dir_metrics" | grep -q 'shitpost_region_healthy'; then
    ok "directory metrics exposed"
else
    no "directory metrics"
fi

echo "--- failover drill ---"
compose stop b-edge b-directory >/dev/null 2>&1
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 \
    http://127.0.0.1:18081/_matrix/federation/v1/version || true)
[ "$code" = "502" ] && ok "down target federation fails" || no "down target federation ($code)"
status=$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/_matrix/client/versions)
[ "$status" = "200" ] && ok "local region stays up" || no "local region during outage ($status)"
compose start b-edge b-directory >/dev/null 2>&1
for _ in $(seq 1 60); do
    edge_health=$(docker inspect -f '{{.State.Health.Status}}' shitpost-e2e-b-edge-1 2>/dev/null || true)
    directory_health=$(docker inspect -f '{{.State.Health.Status}}' shitpost-e2e-b-directory-1 2>/dev/null || true)
    [ "$edge_health" = "healthy" ] && [ "$directory_health" = "healthy" ] && break
    sleep 1
done
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 \
    http://127.0.0.1:18081/_matrix/federation/v1/version || true)
[ "$code" = "200" ] && ok "target recovers" || no "target recovery ($code)"
status=$(curl -sS --max-time 10 -o /tmp/etcd-admin-login -w '%{http_code}' \
    -X POST http://127.0.0.1:18080/_matrix/client/v3/login \
    -H 'Content-Type: application/json' \
    -d '{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@admin:example.org"},"password":"admin-pass"}')
ETCD_TOKEN=$(jq -r .access_token /tmp/etcd-admin-login)
[ "$status" = "200" ] && [ "$ETCD_TOKEN" != "null" ] && ok "etcd drill login" \
    || no "etcd drill login ($status)"
status=$(curl -sS --max-time 10 -o /tmp/etcd-room -w '%{http_code}' \
    -X POST http://127.0.0.1:18080/_matrix/client/v3/createRoom \
    -H "Authorization: Bearer $ETCD_TOKEN" -H 'Content-Type: application/json' \
    -d '{"preset":"public_chat"}')
ETCD_ROOM=$(jq -r .room_id /tmp/etcd-room)
ETCD_ROOM_URI=$(printf %s "$ETCD_ROOM" | jq -sRr @uri)
[ "$status" = "200" ] && [ "$ETCD_ROOM" != "null" ] && ok "etcd drill room" \
    || no "etcd drill room ($status)"
status=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:18080/_matrix/client/v3/rooms/$ETCD_ROOM_URI/messages?dir=b&limit=1" \
    -H "Authorization: Bearer $ETCD_TOKEN")
[ "$status" = "200" ] && ok "etcd room cache primed" || no "etcd cache prime ($status)"

# One etcd member is a one-node quorum. Wait past the placement cache's fresh
# window so the read must use its bounded stale value, not a directory hit.
compose stop etcd >/dev/null 2>&1
sleep 6
status=$(curl -sS --max-time 15 -o /tmp/etcd-read -w '%{http_code}' \
    "http://127.0.0.1:18080/_matrix/client/v3/rooms/$ETCD_ROOM_URI/messages?dir=b&limit=1" \
    -H "Authorization: Bearer $ETCD_TOKEN" || true)
[ "$status" = "200" ] && ok "stale placement survives quorum loss" \
    || no "quorum cached read ($status: $(cat /tmp/etcd-read))"
status=$(curl -sS --max-time 15 -o /tmp/etcd-create-quorum -w '%{http_code}' \
    -X POST http://127.0.0.1:18080/_matrix/client/v3/createRoom \
    -H "Authorization: Bearer $ETCD_TOKEN" -H 'Content-Type: application/json' \
    -d '{"preset":"public_chat"}' || true)
[ "$status" = "500" ] && ok "new placement fails closed without quorum" \
    || no "quorum placement create ($status: $(cat /tmp/etcd-create-quorum))"
status=$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/_matrix/client/versions)
[ "$status" = "200" ] && ok "local versions serve without etcd" || no "etcd loss ($status)"
compose start etcd >/dev/null 2>&1
for _ in $(seq 1 30); do
    etcd_health=$(docker inspect -f '{{.State.Health.Status}}' shitpost-e2e-etcd-1 2>/dev/null || true)
    [ "$etcd_health" = "healthy" ] && break
    sleep 1
done
status=$(curl -sS --max-time 15 -o /tmp/etcd-create-reconnect -w '%{http_code}' \
    -X POST http://127.0.0.1:18080/_matrix/client/v3/createRoom \
    -H "Authorization: Bearer $ETCD_TOKEN" -H 'Content-Type: application/json' \
    -d '{"preset":"public_chat"}' || true)
[ "$status" = "200" ] && jq -e '.room_id' /tmp/etcd-create-reconnect >/dev/null \
    && ok "placement writes reconnect" || no "etcd reconnect create ($status: $(cat /tmp/etcd-create-reconnect))"

echo "--- standby promotion drill ---"
for _ in $(seq 1 60); do
    code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 \
        http://127.0.0.1:18082/_matrix/client/versions || true)
    [ "$code" = "200" ] && break
    sleep 1
done
[ "$code" = "200" ] && ok "standby region ready" || no "standby readiness ($code)"

FAILOVER_PLACEMENT=""
for _ in 1 2 3 4 5; do
    status=$(curl -sS --max-time 10 -o /tmp/failover-room -w '%{http_code}' \
        -X POST http://127.0.0.1:18080/_matrix/client/v3/createRoom \
        -H "Authorization: Bearer $ETCD_TOKEN" -H 'Content-Type: application/json' \
        -d '{"preset":"public_chat"}')
    FAILOVER_ROOM=$(jq -r .room_id /tmp/failover-room)
    FAILOVER_PLACEMENT=$(docker exec shitpost-e2e-etcd-1 etcdctl get \
        "/placements/room/$FAILOVER_ROOM" | tail -1 | jq -r .region)
    [ "$FAILOVER_PLACEMENT" = "local" ] && break
done
[ "$status" = "200" ] && [ "$FAILOVER_PLACEMENT" = "local" ] && ok "standby source room created" \
    || no "standby source room ($status, placement $FAILOVER_PLACEMENT)"
FAILOVER_ROOM_URI=$(printf %s "$FAILOVER_ROOM" | jq -sRr @uri)
status=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' \
    -X PUT "http://127.0.0.1:18080/_matrix/client/v3/rooms/$FAILOVER_ROOM_URI/send/m.room.message/failover" \
    -H "Authorization: Bearer $ETCD_TOKEN" -H 'Content-Type: application/json' \
    -d '{"msgtype":"m.text","body":"before failover"}')
[ "$status" = "200" ] && ok "standby source message" || no "standby source message ($status)"

compose stop postgres edge ingress >/dev/null 2>&1
for _ in $(seq 1 90); do
    promotion_state=$(docker exec shitpost-e2e-etcd-1 etcdctl get /promotions/local \
        | tail -1 | jq -r .state 2>/dev/null || true)
    [ "$promotion_state" = "done" ] && break
    sleep 1
done
[ "$promotion_state" = "done" ] && ok "automatic region promotion" \
    || no "automatic promotion ($promotion_state)"
RPO=$(docker exec shitpost-e2e-etcd-1 etcdctl get /promotions/local \
    | tail -1 | jq -r .rpo_ms 2>/dev/null || echo 999999)
[ "$RPO" -le 1000 ] && ok "promotion RPO bounded" || no "promotion RPO ($RPO)"
status=$(curl -sS --max-time 15 -o /tmp/failover-read -w '%{http_code}' \
    "http://127.0.0.1:18082/_matrix/client/v3/rooms/$FAILOVER_ROOM_URI/messages?dir=b&limit=10" \
    -H "Authorization: Bearer $ETCD_TOKEN" || true)
[ "$status" = "200" ] && jq -e '.chunk[] | select(.content.body == "before failover")' \
    /tmp/failover-read >/dev/null && ok "replicated token and room read" \
    || no "standby room read ($status: $(cat /tmp/failover-read))"
status=$(curl -sS --max-time 15 -o /tmp/failover-new-room -w '%{http_code}' \
    -X POST http://127.0.0.1:18082/_matrix/client/v3/createRoom \
    -H "Authorization: Bearer $ETCD_TOKEN" -H 'Content-Type: application/json' \
    -d '{"preset":"public_chat"}' || true)
NEW_REGION=$(docker exec shitpost-e2e-etcd-1 etcdctl get \
    "/placements/room/$(jq -r .room_id /tmp/failover-new-room)" | tail -1 | jq -r .region)
[ "$status" = "200" ] && [ "$NEW_REGION" = "c" ] && ok "promoted region accepts writes" \
    || no "standby write ($status, region $NEW_REGION: $(cat /tmp/failover-new-room))"
cmetrics=$(compose exec -T c-edge curl -sS --max-time 5 \
    http://127.0.0.1:18016/metrics 2>/dev/null || true)
printf '%s' "$cmetrics" | grep -q 'shitpost_promotion_state{source="local",state="done"} 1' \
    && ok "promotion metric published" || no "promotion metric"
compose start postgres edge ingress >/dev/null 2>&1

if [ "$FAIL" -eq 0 ]; then
    echo "RESULT: PASS"
else
    echo "RESULT: FAIL"
fi
exit "$FAIL"
