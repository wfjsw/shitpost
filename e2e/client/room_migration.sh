#!/bin/sh
# Two-region room move: copy, switch, finish and rollback.
set -u

A=${BASE_A:-http://ingress:8080}
B=${BASE_B:-http://b-ingress:8080}
SERVER=example.org
TIMEOUT=60
FAIL=0

ok() { echo "PASS: $1"; }
no() { echo "FAIL: $1"; FAIL=1; }

PGA=postgres://shitpost:shitpost@postgres:5432/shitpost
PGB=postgres://shitpost:shitpost@postgres-b:5432/shitpost

login() {
    curl -sS --max-time "$TIMEOUT" -o "$4" -w '%{http_code}' \
        -X POST "$1/_matrix/client/v3/login" \
        -H 'Content-Type: application/json' \
        -d "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"$2\"},\"password\":\"$3\"}"
}

status=$(login "$A" @admin:example.org admin-pass /tmp/ra-admin)
[ "$status" = "200" ] || { no "admin login ($status)"; exit 1; }
TOKEN=$(jq -r .access_token /tmp/ra-admin)
AUTH="Authorization: Bearer $TOKEN"

U="roommover-$(date +%s)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-reg -w '%{http_code}' \
    -X POST "$A/_matrix/client/v3/register" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$U\",\"password\":\"room-pass\",\"auth\":{\"type\":\"m.login.dummy\"}}")
[ "$status" = "200" ] || { no "register ($status)"; exit 1; }
USER=$(jq -r .user_id /tmp/ra-reg)

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-login -w '%{http_code}' \
    -X POST "$A/_matrix/client/v3/login" -H 'Content-Type: application/json' \
    -d "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"$U\"},\"password\":\"room-pass\"}")
[ "$status" = "200" ] || { no "login ($status)"; exit 1; }
UTOKEN=$(jq -r .access_token /tmp/ra-login)
UAUTH="Authorization: Bearer $UTOKEN"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-room -w '%{http_code}' \
    -X POST "$A/_matrix/client/v3/createRoom" -H "$UAUTH" -H 'Content-Type: application/json' \
    -d '{"name":"move-me","preset":"public_chat"}')
ROOM=$(jq -r .room_id /tmp/ra-room)
[ "$status" = "200" ] && [ "$ROOM" != "null" ] || { no "createRoom ($status)"; exit 1; }
R=$(printf %s "$ROOM" | jq -sRr @uri)

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-send -w '%{http_code}' \
    -X PUT "$A/_matrix/client/v3/rooms/$R/send/m.room.message/one" -H "$UAUTH" \
    -H 'Content-Type: application/json' -d '{"msgtype":"m.text","body":"before move"}')
[ "$status" = "200" ] || { no "seed message ($status: $(cat /tmp/ra-send))"; exit 1; }

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-move -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/rooms/$R/move" -H "$AUTH" -H 'Content-Type: application/json' \
    -d '{"target":"b"}')
[ "$status" = "202" ] && ok "room move starts" || no "room move start ($status: $(cat /tmp/ra-move 2>/dev/null))"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-copy -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/rooms/$R/move/copy" -H "$AUTH")
[ "$status" = "202" ] && ok "room copy" || no "room copy ($status: $(cat /tmp/ra-copy 2>/dev/null))"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-msg -w '%{http_code}' \
    "$A/_matrix/client/v3/rooms/$R/messages?dir=b&limit=20" -H "$UAUTH")
[ "$status" = "200" ] && jq -e '.chunk[] | select(.content.body == "before move")' /tmp/ra-msg >/dev/null \
    && ok "room readable before switch" || no "pre-switch read ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-switch -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/rooms/$R/move/switch" -H "$AUTH")
[ "$status" = "200" ] && ok "room switch" || no "room switch ($status: $(cat /tmp/ra-switch 2>/dev/null))"

sleep 6
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-msg2 -w '%{http_code}' \
    "$A/_matrix/client/v3/rooms/$R/messages?dir=b&limit=20" -H "$UAUTH")
[ "$status" = "200" ] && jq -e '.chunk[] | select(.content.body == "before move")' /tmp/ra-msg2 >/dev/null \
    && ok "room readable after switch" || no "post-switch read ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-write -w '%{http_code}' \
    -X PUT "$A/_matrix/client/v3/rooms/$R/send/m.room.message/two" -H "$UAUTH" \
    -H 'Content-Type: application/json' -d '{"msgtype":"m.text","body":"after move"}')
COUNT=$(psql "$PGB" -tAc "SELECT COUNT(*) FROM event_json WHERE room_id = '$ROOM' AND json::jsonb->'content'->>'body' = 'after move'")
[ "$status" = "200" ] && [ "$COUNT" = "1" ] && ok "write after switch lands" \
    || no "post-switch write ($status, target copies $COUNT: $(cat /tmp/ra-write))"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-finish -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/rooms/$R/move/finish?region=local" -H "$AUTH")
[ "$status" = "200" ] && ok "room finish" || no "room finish ($status: $(cat /tmp/ra-finish 2>/dev/null))"

LEFT=$(psql "$PGA" -tAc "SELECT COUNT(*) FROM events WHERE room_id = '$ROOM'")
RIGHT=$(psql "$PGB" -tAc "SELECT COUNT(*) FROM events WHERE room_id = '$ROOM'")
[ "$LEFT" = "0" ] && [ "$RIGHT" -gt 0 ] && ok "source rows GC'd" \
    || no "source rows (source $LEFT, target $RIGHT)"

# Rollback path: copy, then roll back before switch.
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/rb-room -w '%{http_code}' \
    -X POST "$A/_matrix/client/v3/createRoom" -H "$UAUTH" -H 'Content-Type: application/json' \
    -d '{"name":"rollback-me","preset":"public_chat"}')
ROOM2=$(jq -r .room_id /tmp/rb-room)
R2=$(printf %s "$ROOM2" | jq -sRr @uri)
curl -sS --max-time "$TIMEOUT" -o /dev/null -X POST "$A/_shitpost/admin/rooms/$R2/move" \
    -H "$AUTH" -H 'Content-Type: application/json' -d '{"target":"b"}'
curl -sS --max-time "$TIMEOUT" -o /dev/null -X POST "$A/_shitpost/admin/rooms/$R2/move/copy" -H "$AUTH"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ra-rb -w '%{http_code}' \
    -X POST "$A/_shitpost/admin/rooms/$R2/move/rollback?region=local" -H "$AUTH")
[ "$status" = "200" ] && ok "room rollback" || no "room rollback ($status)"
LEFT=$(psql "$PGA" -tAc "SELECT COUNT(*) FROM events WHERE room_id = '$ROOM2'")
[ "$LEFT" -gt 0 ] && ok "source survives rollback" || no "source rows after rollback ($LEFT)"

exit "$FAIL"
