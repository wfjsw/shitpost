#!/bin/sh
# Two-region user move: queue, copy/replay, switch, redirect and drain.
set -u

A=${BASE_A:-http://ingress:8080}
B=${BASE_B:-http://b-ingress:8080}
EDGE=${BASE_EDGE:-http://edge:18016}
SERVER=example.org
TIMEOUT=30
FAIL=0

ok() { echo "PASS: $1"; }
no() { echo "FAIL: $1"; FAIL=1; }

login() { # login <base> <user> <password> <file>
    curl -sS --max-time "$TIMEOUT" -o "$4" -w '%{http_code}' \
        -X POST "$1/_matrix/client/v3/login" \
        -H 'Content-Type: application/json' \
        -d "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"$2\"},\"password\":\"$3\",\"refresh_token\":true}"
}

register() { # register <localpart> <file>
    curl -sS --max-time "$TIMEOUT" -o "$2" -w '%{http_code}' \
        -X POST "$A/_matrix/client/v3/register" \
        -H 'Content-Type: application/json' \
        -d "{\"username\":\"$1\",\"password\":\"$1-pass\",\"auth\":{\"type\":\"m.login.dummy\"}}"
}

PGA=postgres://shitpost:shitpost@postgres:5432/shitpost
PGB=postgres://shitpost:shitpost@postgres-b:5432/shitpost

status=$(login "$A" "@admin:example.org" admin-pass /tmp/admin-a)
[ "$status" = "200" ] || { no "admin A login ($status)"; exit 1; }
status=$(login "$B" "@admin-b:example.org" admin-pass /tmp/admin-b)
[ "$status" = "200" ] || { no "admin B login ($status)"; exit 1; }
TOKEN_A=$(jq -r .access_token /tmp/admin-a)
TOKEN_B=$(jq -r .access_token /tmp/admin-b)
AUTH_A="Authorization: Bearer $TOKEN_A"
AUTH_B="Authorization: Bearer $TOKEN_B"

status=$(register mover /tmp/mover.json)
[ "$status" = "200" ] || { no "register mover ($status: $(cat /tmp/mover.json 2>/dev/null))"; exit 1; }
MOVER=$(jq -r .user_id /tmp/mover.json)
status=$(login "$A" "$MOVER" mover-pass /tmp/mover-login)
[ "$status" = "200" ] || { no "login mover ($status)"; exit 1; }
MTOKEN=$(jq -r .access_token /tmp/mover-login)
RTOKEN=$(jq -r .refresh_token /tmp/mover-login)
[ "$RTOKEN" != "null" ] && [ -n "$RTOKEN" ] || { no "mover refresh token"; exit 1; }
MAUTH="Authorization: Bearer $MTOKEN"
MOVER_ENC=$(printf %s "$MOVER" | jq -sRr @uri)

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/room.json -w '%{http_code}' \
    -X POST "$EDGE/_matrix/client/v3/createRoom" -H "$MAUTH" -H 'Content-Type: application/json' \
    -d '{"name":"move"}')
[ "$status" = "200" ] || { no "create room ($status)"; exit 1; }
ROOM=$(jq -r .room_id /tmp/room.json)

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/move.json -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER_ENC/move" -H "$AUTH_A" \
    -H 'Content-Type: application/json' -d '{"target":"b"}')
[ "$status" = "403" ] && ok "start without eligibility is 403" || no "start without eligibility ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/move.json -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER_ENC/move" -H "$AUTH_A" \
    -H 'Content-Type: application/json' -d '{"target":"b","force":true}')
[ "$status" = "202" ] && ok "forced start is 202" || no "forced start ($status)"
[ "$(jq -r .state /tmp/move.json)" = "moving" ] && ok "move is moving" || no "move state"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/second.json -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER_ENC/move" -H "$AUTH_A" \
    -H 'Content-Type: application/json' -d '{"target":"b","force":true}')
[ "$status" = "409" ] && ok "second start is 409" || no "second start ($status)"

TXN=$(date +%s%N)
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/send.json -w '%{http_code}' \
    -X PUT "$EDGE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/$TXN" -H "$MAUTH" \
    -H 'Content-Type: application/json' -d '{"msgtype":"m.text","body":"queued"}')
[ "$status" = "200" ] && ok "queued message write" || no "queued message ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/acc.json -w '%{http_code}' \
    -X PUT "$EDGE/_matrix/client/v3/user/$MOVER_ENC/account_data/m.tag" -H "$MAUTH" \
    -H 'Content-Type: application/json' -d '{"queued":true}')
[ "$status" = "200" ] && ok "queued account-data write" || no "queued account data ($status)"

BIG=$(head -c 20000 /dev/zero | tr '\0' x)
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/accbig.json -w '%{http_code}' \
    -X PUT "$EDGE/_matrix/client/v3/user/$MOVER_ENC/account_data/m.big" -H "$MAUTH" \
    -H 'Content-Type: application/json' -d "{\"blob\":\"$BIG\"}")
[ "$status" = "200" ] && ok "queued large account-data write" || no "queued large account data ($status)"

queued=0
for _ in $(seq 1 50); do
    queued=$(psql "$PGA" -tAc "SELECT COUNT(*) FROM user_move_queue WHERE user_id = '$MOVER'")
    [ "$queued" -ge 3 ] && break
    sleep 0.1
done
[ "$queued" -ge 3 ] && ok "writes queued" || no "queue rows ($queued)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/copy.json -w '%{http_code}' \
    -X POST "$B/_shitpost/admin/users/$MOVER_ENC/move/copy" -H "$AUTH_B")
[ "$status" = "202" ] && ok "copy is 202" || no "copy ($status: $(cat /tmp/copy.json 2>/dev/null))"

rows=$(psql "$PGB" -tAc "SELECT COUNT(*) FROM access_tokens WHERE user_id = '$MOVER'")
[ "$rows" -ge 1 ] && ok "copy has tokens" || no "copied token rows ($rows)"
rows=$(psql "$PGB" -tAc "SELECT COUNT(*) FROM account_data WHERE user_id = '$MOVER'")
[ "$rows" -ge 1 ] && ok "queue replayed" || no "replayed account data ($rows)"

status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$EDGE/_matrix/client/v3/user/$MOVER_ENC/account_data/m.tag2" -H "$MAUTH" \
    -H 'Content-Type: application/json' -d '{"after_copy":true}')
[ "$status" = "200" ] && ok "post-copy write queued" || no "post-copy write ($status)"
queued=0
for _ in $(seq 1 50); do
    queued=$(psql "$PGA" -tAc "SELECT COUNT(*) FROM user_move_queue WHERE user_id = '$MOVER'")
    [ "$queued" -ge 1 ] && break
    sleep 0.1
done
[ "$queued" -ge 1 ] && ok "post-copy row queued" || no "post-copy queue rows ($queued)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/switch.json -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER_ENC/move/switch" -H "$AUTH_A")
[ "$status" = "200" ] && ok "switch is 200" || no "switch ($status: $(cat /tmp/switch.json 2>/dev/null))"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/who.json -w '%{http_code}' \
    "$EDGE/_matrix/client/v3/account/whoami" -H "$MAUTH")
[ "$status" = "200" ] && [ "$(jq -r .user_id /tmp/who.json)" = "$MOVER" ] \
    && ok "token routes to target" || no "token target ($status)"

rows=$(psql "$PGB" -tAc "SELECT COUNT(*) FROM account_data WHERE user_id = '$MOVER' AND account_data_type = 'm.tag2'")
[ "$rows" -ge 1 ] && ok "switch drained post-copy row" || no "post-copy row ($rows)"

status=$(curl -sS --max-time "$TIMEOUT" -D /tmp/redir.headers -o /dev/null -w '%{http_code}' \
    "$A/_matrix/client/v3/account/whoami" -H "$MAUTH")
if [ "$status" = "307" ] && grep -qi "^location: .*b-ingress.*account/whoami" /tmp/redir.headers; then
    ok "old home redirects to target"
else
    no "old home redirect ($status)"
fi

status=$(curl -sSL --location-trusted --max-time "$TIMEOUT" -o /tmp/who2.json -w '%{http_code}' \
    "$A/_matrix/client/v3/account/whoami" -H "$MAUTH")
[ "$status" = "200" ] && ok "redirect follows" || no "redirect follow ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/status.json -w '%{http_code}' \
    "$A/_shitpost/admin/users/$MOVER_ENC/move" -H "$AUTH_A")
[ "$status" = "200" ] && [ "$(jq -r .state /tmp/status.json)" = "draining" ] \
    && ok "status is draining" || no "status ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -D /tmp/refresh.headers -o /dev/null -w '%{http_code}' \
    -X POST "$A/_matrix/client/v3/refresh" -H 'Content-Type: application/json' \
    -d "{\"refresh_token\":\"$RTOKEN\"}")
if [ "$status" = "307" ] && grep -qi "^location: .*b-ingress.*refresh" /tmp/refresh.headers; then
    ok "draining refresh redirects to target"
else
    no "draining refresh redirect ($status)"
fi

status=$(curl -sSL --location-trusted --max-time "$TIMEOUT" -o /tmp/refresh2.json -w '%{http_code}' \
    -X POST "$A/_matrix/client/v3/refresh" -H 'Content-Type: application/json' \
    -d "{\"refresh_token\":\"$RTOKEN\"}")
RTOKEN2=$(jq -r .refresh_token /tmp/refresh2.json)
MTOKEN2=$(jq -r .access_token /tmp/refresh2.json)
if [ "$status" = "200" ] && [ "$RTOKEN2" != "null" ] && [ "$MTOKEN2" != "null" ]; then
    ok "draining refresh follows to target"
else
    no "draining refresh follow ($status: $(cat /tmp/refresh2.json 2>/dev/null))"
fi
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/who-refresh.json -w '%{http_code}' \
    "$EDGE/_matrix/client/v3/account/whoami" -H "Authorization: Bearer $MTOKEN2")
[ "$status" = "200" ] && [ "$(jq -r .user_id /tmp/who-refresh.json)" = "$MOVER" ] \
    && ok "refreshed token routes to target" || no "refreshed token ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -D /tmp/login-drain.headers -o /dev/null -w '%{http_code}' \
    -X POST "$A/_matrix/client/v3/login" -H 'Content-Type: application/json' \
    -d "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"$MOVER\"},\"password\":\"mover-pass\"}")
if [ "$status" = "307" ] && grep -qi "^location: .*b-ingress.*login" /tmp/login-drain.headers; then
    ok "draining login redirects to target"
else
    no "draining login redirect ($status)"
fi

status=$(curl -sSL --location-trusted --max-time "$TIMEOUT" -o /tmp/login2.json -w '%{http_code}' \
    -X POST "$A/_matrix/client/v3/login" -H 'Content-Type: application/json' \
    -d "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"$MOVER\"},\"password\":\"mover-pass\"}")
MTOKEN3=$(jq -r .access_token /tmp/login2.json)
[ "$status" = "200" ] && [ "$MTOKEN3" != "null" ] && ok "draining login follows to target" \
    || no "draining login follow ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/who-login.json -w '%{http_code}' \
    "$EDGE/_matrix/client/v3/account/whoami" -H "Authorization: Bearer $MTOKEN3")
[ "$status" = "200" ] && [ "$(jq -r .user_id /tmp/who-login.json)" = "$MOVER" ] \
    && ok "re-login token routes to target" || no "re-login token ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/finish.json -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER_ENC/move/finish" -H "$AUTH_A")
[ "$status" = "200" ] && ok "finish is 200" || no "finish ($status: $(cat /tmp/finish.json 2>/dev/null))"

psql "$PGA" -q -c "UPDATE user_migration SET updated_ts = 0 WHERE user_id = '$MOVER'"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/gc.json -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER_ENC/move/gc" -H "$AUTH_A")
[ "$status" = "200" ] && ok "gc is 200" || no "gc ($status)"
users=$(psql "$PGA" -tAc "SELECT COUNT(*) FROM users WHERE name = '$MOVER'")
[ "$users" = "0" ] && ok "old user rows deleted" || no "old user rows ($users)"
rooms=$(psql "$PGA" -tAc "SELECT COUNT(*) FROM rooms WHERE room_id = '$ROOM'")
[ "$rooms" = "1" ] && ok "room rows stay at old shard" || no "room rows ($rooms)"

# Rollback path, separate user.
status=$(register move2 /tmp/move2.json)
status=$(login "$A" "@move2:example.org" move2-pass /tmp/move2-login)
TOKEN2=$(jq -r .access_token /tmp/move2-login)
AUTH2="Authorization: Bearer $TOKEN2"
MOVER2_ENC=$(printf %s '@move2:example.org' | jq -sRr @uri)
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER2_ENC/move" -H "$AUTH_A" \
    -H 'Content-Type: application/json' -d '{"target":"b","force":true}')
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X POST "$B/_shitpost/admin/users/$MOVER2_ENC/move/copy" -H "$AUTH_B")
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/rollback.json -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER2_ENC/move/rollback" -H "$AUTH_A")
[ "$status" = "200" ] && [ "$(jq -r .state /tmp/rollback.json)" = "rolled_back" ] \
    && ok "rollback is 200" || no "rollback ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/who3.json -w '%{http_code}' \
    "$EDGE/_matrix/client/v3/account/whoami" -H "$AUTH2")
[ "$status" = "200" ] && [ "$(jq -r .user_id /tmp/who3.json)" = "@move2:example.org" ] \
    && ok "token stays at source after rollback" || no "rollback token ($status)"

# A switched move can no longer roll back; its token stays on the target.
status=$(register move3 /tmp/move3.json)
status=$(login "$A" "@move3:example.org" move3-pass /tmp/move3-login)
TOKEN3=$(jq -r .access_token /tmp/move3-login)
MOVER3_ENC=$(printf %s '@move3:example.org' | jq -sRr @uri)
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER3_ENC/move" -H "$AUTH_A" \
    -H 'Content-Type: application/json' -d '{"target":"b","force":true}')
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X POST "$B/_shitpost/admin/users/$MOVER3_ENC/move/copy" -H "$AUTH_B")
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER3_ENC/move/switch" -H "$AUTH_A")
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/users/$MOVER3_ENC/move/rollback" -H "$AUTH_A")
[ "$status" = "403" ] && ok "rollback after switch is 403" || no "late rollback ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/who4.json -w '%{http_code}' \
    "$EDGE/_matrix/client/v3/account/whoami" -H "Authorization: Bearer $TOKEN3")
[ "$status" = "200" ] && [ "$(jq -r .user_id /tmp/who4.json)" = "@move3:example.org" ] \
    && ok "token stays on target after refused rollback" || no "late rollback token ($status)"

[ "$FAIL" = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
exit "$FAIL"
