#!/bin/sh
# curl-only CS assertions through nginx. Every step checks the exact status;
# the message body is asserted from the sync response, not from the send echo.
set -u

BASE=${BASE_URL:-http://nginx:8080}
BOB_BASE=${BOB_BASE_URL:-http://b-ingress:8080}
EDGE=${BASE_EDGE:-http://edge:18016}
REMOTE=${REMOTE_URL:-http://remote:8448}
SERVER=${SERVER_NAME:-example.org}
TIMEOUT=15
FAIL=0

ok() { echo "PASS: $1"; }
no() { echo "FAIL: $1"; FAIL=1; }

json() { # json <file> <jq-filter>
    jq -er "$2" "$1" 2>/dev/null
}

register() { # register <localpart> <outfile> [base]
    base=${3:-$BASE}
    curl -sS --max-time "$TIMEOUT" -o "$2" -w '%{http_code}' \
        -X POST "$base/_matrix/client/v3/register" \
        -H 'Content-Type: application/json' \
        -d "{\"username\":\"$1\",\"password\":\"$1-pass\",\"auth\":{\"type\":\"m.login.dummy\"}}"
}

login() { # login <localpart> <outfile> [base]
    base=${3:-$BASE}
    curl -sS --max-time "$TIMEOUT" -o "$2" -w '%{http_code}' \
        -X POST "$base/_matrix/client/v3/login" \
        -H 'Content-Type: application/json' \
        -d "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"$1\"},\"password\":\"$1-pass\"}"
}

# --- 0. edge discovery before any auth ------------------------------------
status=$(curl -sS --max-time "$TIMEOUT" -D /tmp/wk.headers -o /tmp/wk.json -w '%{http_code}' \
    "$BASE/.well-known/matrix/client")
if [ "$status" = "200" ] \
    && [ "$(json /tmp/wk.json '.["m.homeserver"].base_url')" = "https://local.example.org" ] \
    && grep -qi '^access-control-allow-origin: \*' /tmp/wk.headers \
    && grep -qi '^cache-control: public, max-age=300' /tmp/wk.headers; then
    ok "client well-known from edge"
else
    no "client well-known (status $status: $(cat /tmp/wk.json 2>/dev/null))"
    exit 1
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/wks.json -w '%{http_code}' \
    "$BASE/.well-known/matrix/server")
if [ "$status" = "200" ] \
    && [ "$(json /tmp/wks.json '.["m.server"]')" = "local.fed.example.org:8448" ]; then
    ok "server well-known from edge"
else
    no "server well-known (status $status: $(cat /tmp/wks.json 2>/dev/null))"
    exit 1
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/key.json -w '%{http_code}' \
    "$BASE/_matrix/key/v2/server")
if [ "$status" = "200" ] \
    && [ "$(json /tmp/key.json .server_name)" = "$SERVER" ] \
    && json /tmp/key.json '.["signatures"]["example.org"]["ed25519:1"]' >/dev/null; then
    ok "edge key document is signed"
else
    no "edge key document (status $status: $(cat /tmp/key.json 2>/dev/null))"
    exit 1
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/versions.json -w '%{http_code}' \
    "$BASE/_matrix/client/versions")
[ "$status" = "200" ] && json /tmp/versions.json '.versions | index("v1.19")' >/dev/null \
    && ! json /tmp/versions.json '.versions | index("v1.20")' >/dev/null \
    && ok "versions claim v1.19 only" || no "versions claim ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/wksupport.json -w '%{http_code}' "$BASE/.well-known/matrix/support")
[ "$status" = "200" ] && [ "$(json /tmp/wksupport.json '.contacts[0].matrix_id')" = "@alice:example.org" ] \
    && ok "support well-known" || no "support well-known ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/wkpolicy.json -w '%{http_code}' "$BASE/.well-known/matrix/policy_server")
[ "$status" = "200" ] && json /tmp/wkpolicy.json '.public_keys.ed25519' >/dev/null \
    && ok "policy well-known" || no "policy well-known ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/guest.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/register?kind=guest" -H 'Content-Type: application/json' -d '{}')
GUEST=$(json /tmp/guest.json .user_id)
[ "$status" = "200" ] && [ -n "$GUEST" ] && ok "guest registration" || no "guest registration ($status)"

# --- 1. register both users (verification is disabled server-side) ----------
status=$(register alice /tmp/alice.reg.json)
if [ "$status" = "200" ] && ALICE=$(json /tmp/alice.reg.json .access_token); then
    ok "register alice"
    case "$ALICE" in
        syt_local_*) ok "access token is region-prefixed" ;;
        *) no "access token prefix ($ALICE)"; exit 1 ;;
    esac
else
    no "register alice (status $status: $(cat /tmp/alice.reg.json 2>/dev/null))"
    exit 1
fi

DAG_STATUS=$(curl -sS --max-time "$TIMEOUT" -o /tmp/dag-room.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/createRoom" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' -d '{"room_version":"org.matrix.msc4242","name":"dag"}')
DAG_ROOM=$(json /tmp/dag-room.json .room_id)
[ "$DAG_STATUS" = "200" ] && [ -n "$DAG_ROOM" ] && ok "MSC4242 room create" || no "MSC4242 room create ($DAG_STATUS)"
status=$(curl -sS --max-time 20 -o /tmp/sliding.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v4/sync" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' -d '{"lists":{"main":{"ranges":[[0,5]],"timeline_limit":3,"required_state":{}}},"room_subscriptions":{}}')
[ "$status" = "200" ] && json /tmp/sliding.json '.pos' >/dev/null \
    && ok "sliding sync" || no "sliding sync ($status)"

status=$(register bob /tmp/bob.reg.json "$BOB_BASE")
if [ "$status" = "200" ] && BOB=$(json /tmp/bob.reg.json .access_token); then
    ok "register bob"
else
    no "register bob (status $status: $(cat /tmp/bob.reg.json 2>/dev/null))"
    exit 1
fi

# --- 2. login --------------------------------------------------------------
status=$(login alice /tmp/alice.login.json)
if [ "$status" = "200" ] && ALICE=$(json /tmp/alice.login.json .access_token); then
    ok "login alice"
else
    no "login alice (status $status: $(cat /tmp/alice.login.json 2>/dev/null))"
    exit 1
fi

status=$(login bob /tmp/bob.login.json "$BOB_BASE")
if [ "$status" = "200" ] && BOB=$(json /tmp/bob.login.json .access_token); then
    ok "login bob"
else
    no "login bob (status $status: $(cat /tmp/bob.login.json 2>/dev/null))"
    exit 1
fi

# --- 3. room lifecycle -----------------------------------------------------
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/room.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/createRoom" \
    -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' \
    -d '{"preset":"private_chat"}')
if [ "$status" = "200" ] && ROOM=$(json /tmp/room.json .room_id); then
    ok "createRoom"
else
    no "createRoom (status $status: $(cat /tmp/room.json 2>/dev/null))"
    exit 1
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/invite.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/rooms/$ROOM/invite" \
    -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' \
    -d "{\"user_id\":\"@bob:$SERVER\"}")
if [ "$status" = "200" ]; then
    ok "invite bob"
else
    no "invite bob (status $status: $(cat /tmp/invite.json 2>/dev/null))"
fi

status=$(curl -sS --location-trusted --max-time "$TIMEOUT" -o /tmp/join.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/rooms/$ROOM/join" \
    -H "Authorization: Bearer $BOB" \
    -H 'Content-Type: application/json' \
    -d '{}')
if [ "$status" = "200" ]; then
    ok "bob joins"
else
    no "bob joins (status $status: $(cat /tmp/join.json 2>/dev/null))"
fi

# --- 4. send + sync --------------------------------------------------------
# Capture a since token *before* the send, then prove the message arrives
# through /sync rather than trusting the send response.
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/sync0.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/sync?timeout=0" \
    -H "Authorization: Bearer $ALICE")
if [ "$status" = "200" ] && SINCE=$(json /tmp/sync0.json .next_batch); then
    ok "initial sync"
else
    no "initial sync (status $status)"
    exit 1
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/send.json -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/1" \
    -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' \
    -d '{"msgtype":"m.text","body":"hello e2e"}')
if [ "$status" = "200" ]; then
    ok "send m.room.message"
else
    no "send m.room.message (status $status: $(cat /tmp/send.json 2>/dev/null))"
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/sync1.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/sync?since=$SINCE&timeout=0" \
    -H "Authorization: Bearer $ALICE")
if [ "$status" = "200" ] && grep -q 'hello e2e' /tmp/sync1.json; then
    ok "sync returns the message"
else
    no "sync returns the message (status $status)"
fi

# --- 5b. push gateway ------------------------------------------------------
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/pusher.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/pushers/set" \
    -H "Authorization: Bearer $BOB" -H 'Content-Type: application/json' \
    -d '{"pushkey":"e2e-push","kind":"http","app_id":"org.shitpost.e2e","app_display_name":"E2E","device_display_name":"E2E","lang":"en","data":{"url":"http://remote:8448/_matrix/push/v1/notify","format":"event_id_only"}}')
if [ "$status" = "200" ]; then ok "pusher set"; else no "pusher set ($status: $(cat /tmp/pusher.json 2>/dev/null))"; fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/push-send.json -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/push-probe" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d '{"msgtype":"m.text","body":"push probe @bob:example.org","m.mentions":{"user_ids":["@bob:example.org"]}}')
PUSH_EVENT=$(jq -r '.event_id // empty' /tmp/push-send.json)
seen=""
for _ in $(seq 1 60); do
    if curl -sS --max-time 2 "$REMOTE/pushes" | jq -e --arg id "$PUSH_EVENT" \
        '.pushes[]?.notification.event_id == $id' >/dev/null; then
        seen=1
        break
    fi
    sleep 0.5
done
[ "$status" = "200" ] && [ -n "$seen" ] && ok "push gateway notified" \
    || no "push gateway ($status, seen ${seen:-no})"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/notifications.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/notifications" -H "Authorization: Bearer $BOB")
[ "$status" = "200" ] && jq -e --arg id "$PUSH_EVENT" \
    '.notifications[]? | select(.event.event_id == $id)' /tmp/notifications.json >/dev/null \
    && ok "cross-region notification returned" \
    || no "notifications ($status: $(cat /tmp/notifications.json))"

# --- 5. media round trip ---------------------------------------------------
printf 'e2e-media-payload-%s\n' "$SERVER" > /tmp/media.in
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/upload.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/media/v3/upload" \
    -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: text/plain' \
    --data-binary @/tmp/media.in)
URI=$(json /tmp/upload.json .content_uri 2>/dev/null || true)
MEDIA_ID=${URI##*/}
if [ "$status" = "200" ] && [ -n "$URI" ] && [ "$MEDIA_ID" != "$URI" ]; then
    ok "media upload"
else
    no "media upload (status $status: $(cat /tmp/upload.json 2>/dev/null))"
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/media.out -w '%{http_code}' \
    "$BASE/_matrix/client/v1/media/download/$SERVER/$MEDIA_ID" \
    -H "Authorization: Bearer $ALICE")
if [ "$status" = "200" ] && cmp -s /tmp/media.in /tmp/media.out; then
    ok "media download is byte-identical"
else
    no "media download is byte-identical (status $status)"
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/upload-b.json -w '%{http_code}' \
    -X POST "$BOB_BASE/_matrix/media/v3/upload" \
    -H "Authorization: Bearer $BOB" \
    -H 'Content-Type: text/plain' \
    --data-binary @/tmp/media.in)
URI_B=$(json /tmp/upload-b.json .content_uri 2>/dev/null || true)
MEDIA_ID_B=${URI_B##*/}
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/media-b.out -w '%{http_code}' \
    "$BASE/_matrix/client/v1/media/download/$SERVER/$MEDIA_ID_B" \
    -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && cmp -s /tmp/media.in /tmp/media-b.out && ok "cross-region media download" \
    || no "cross-region media ($status: $(cat /tmp/media-b.out 2>/dev/null))"

# --- 6. negative: bad token ------------------------------------------------
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/whoami.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/account/whoami" \
    -H 'Authorization: Bearer definitely-not-a-token')
if [ "$status" = "401" ] && grep -q 'M_UNKNOWN_TOKEN' /tmp/whoami.json; then
    ok "bad token is 401 M_UNKNOWN_TOKEN"
else
    no "bad token is 401 M_UNKNOWN_TOKEN (status $status: $(cat /tmp/whoami.json 2>/dev/null))"
fi

# --- 7. UI static assets ---------------------------------------------------
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ui.html -w '%{http_code}' "$BASE/ui/")
if [ "$status" = "200" ] && grep -q '<title>' /tmp/ui.html; then
    ok "ui index served"
else
    no "ui index served (status $status)"
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/ui-app.js -w '%{http_code}' "$BASE/ui/app.js")
if [ "$status" = "200" ] && grep -q 'hashchange' /tmp/ui-app.js; then
    ok "ui app.js served"
else
    no "ui app.js served (status $status)"
fi

# --- 8. admin console + SCIM provisioning ---------------------------------
status=$(login admin /tmp/admin.login.json)
if [ "$status" = "200" ] && ADMIN=$(json /tmp/admin.login.json .access_token); then
    ok "admin login"
else
    no "admin login (status $status: $(cat /tmp/admin.login.json 2>/dev/null))"
    ADMIN=""
fi

if [ -n "$ADMIN" ]; then
    status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/admin-users.json -w '%{http_code}' \
        "$BASE/_shitpost/admin/users?q=alice" -H "Authorization: Bearer $ADMIN")
    if [ "$status" = "200" ] && [ "$(json /tmp/admin-users.json '.total')" -ge 1 ]; then
        ok "admin user list"
    else
        no "admin user list (status $status: $(cat /tmp/admin-users.json 2>/dev/null))"
    fi

    status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/admin-reports.json -w '%{http_code}' \
        "$BASE/_shitpost/admin/reports?kind=event" -H "Authorization: Bearer $ADMIN")
    if [ "$status" = "200" ]; then
        ok "admin report queue"
    else
        no "admin report queue (status $status)"
    fi
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/scim-unauth.json -w '%{http_code}' \
    "$BASE/scim/v2/Users")
if [ "$status" = "401" ]; then
    ok "scim needs a token"
else
    no "scim needs a token (status $status)"
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/scim-user.json -w '%{http_code}' \
    -X POST "$BASE/scim/v2/Users" \
    -H "Authorization: Bearer scim-e2e" \
    -H 'Content-Type: application/scim+json' \
    -d '{"userName":"carol","externalId":"carol-ext","password":"carol-pass"}')
if [ "$status" = "201" ] && [ "$(json /tmp/scim-user.json .userName)" = "carol" ]; then
    ok "scim create user"
else
    no "scim create user (status $status: $(cat /tmp/scim-user.json 2>/dev/null))"
fi

# --- federation: version, notary keys, signed transaction ---
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-version.json -w '%{http_code}' \
    "$EDGE/_matrix/federation/v1/version")
if [ "$status" = "200" ] && [ "$(json /tmp/fed-version.json .server.name)" = "$SERVER" ]; then
    ok "federation version"
else
    no "federation version ($status)"
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-keys.json -w '%{http_code}' \
    "$EDGE/_matrix/key/v2/query?server_name=$SERVER")
if [ "$status" = "200" ] \
    && json /tmp/fed-keys.json ".server_keys[] | select(.server_name == \"$SERVER\") | .signatures[\"$SERVER\"]" >/dev/null; then
    ok "notary key query is signed"
else
    no "notary key query ($status)"
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-room.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/createRoom" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' -d '{"name":"federation","preset":"public_chat","visibility":"public"}')
ROOM=$(json /tmp/fed-room.json .room_id)
[ "$status" = "200" ] && [ -n "$ROOM" ] && ok "federation room" || no "federation room ($status)"

TOPIC1=$(curl -sS --max-time "$TIMEOUT" -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/state/m.room.topic" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"topic":"first"}' | jq -r .event_id)
TOPIC2=$(curl -sS --max-time "$TIMEOUT" -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/state/m.room.topic" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"topic":"second"}' | jq -r .event_id)
TOPIC_ENC=$(printf %s "$TOPIC2" | jq -sRr @uri)
curl -sS --max-time "$TIMEOUT" -o /tmp/replaced.json \
    "$BASE/_matrix/client/v3/rooms/$ROOM/event/$TOPIC_ENC" -H "Authorization: Bearer $ALICE"
[ "$(json /tmp/replaced.json .unsigned.replaces_state 2>/dev/null)" = "$TOPIC1" ] \
    && ok "unsigned.replaces_state" || no "unsigned.replaces_state"

ROOM_ENC=$(printf %s "$ROOM" | jq -sRr @uri)
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/directory/list/room/$ROOM_ENC" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' -d '{"visibility":"public"}')
[ "$status" = "200" ] && ok "federation room published" || no "federation room publish ($status)"
REMOTE_USER="@remote:remote:8448"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/remote-profile.json -w '%{http_code}' "$BASE/_matrix/client/v3/profile/$REMOTE_USER")
[ "$status" = "200" ] && [ "$(json /tmp/remote-profile.json .displayname)" = "Remote Dave" ] \
    && ok "remote profile" || no "remote profile ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/remote-tz.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/profile/$REMOTE_USER/m.tz")
[ "$status" = "200" ] && [ "$(json /tmp/remote-tz.json '."m.tz"')" = "Europe/London" ] \
    && ok "remote profile m.tz" || no "remote profile m.tz ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/profile/@alice:$SERVER/com.example.color" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"com.example.color":"blue"}')
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/local-color.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/profile/@alice:$SERVER/com.example.color")
[ "$status" = "200" ] && [ "$(json /tmp/local-color.json '."com.example.color"')" = "blue" ] \
    && ok "custom profile field" || no "custom profile field ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/remote-keys.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/keys/query" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' \
    -d '{"device_keys":{"@remote:remote:8448":[]}}')
[ "$status" = "200" ] && json /tmp/remote-keys.json '.device_keys["@remote:remote:8448"].RDEVICE.keys' >/dev/null \
    && ok "remote device keys" || no "remote device keys ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/remote-claim.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/keys/claim" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' \
    -d '{"one_time_keys":{"@remote:remote:8448":{"RDEVICE":"signed_curve25519"}}}')
[ "$status" = "200" ] && json /tmp/remote-claim.json '.one_time_keys["@remote:remote:8448"].RDEVICE' >/dev/null \
    && ok "remote one-time key" || no "remote one-time key ($status)"
REMOTE_ALIAS='#remote:remote:8448'
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/remote-alias.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/directory/room/$(printf %s "$REMOTE_ALIAS" | jq -sRr @uri)")
[ "$status" = "200" ] && [ "$(json /tmp/remote-alias.json .room_id)" = "!remote:remote:8448" ] \
    && ok "remote alias" || no "remote alias ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/remote-public.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/publicRooms?server=remote%3A8448")
[ "$status" = "200" ] && json /tmp/remote-public.json '.chunk[0].room_id' >/dev/null \
    && ok "remote public rooms" || no "remote public rooms ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/remote-media.png -w '%{http_code}' \
    "$BASE/_matrix/client/v1/media/download/remote%3A8448/remoteimage" -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && [ "$(head -c 4 /tmp/remote-media.png | od -An -tx1 | tr -d ' \n')" = "89504e47" ] \
    && ok "remote media" || no "remote media ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/dehydrated.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/dehydrated_device" -H "Authorization: Bearer $ALICE")
[ "$status" = "404" ] && ok "dehydrated device route" || no "dehydrated device route ($status)"

# Local space with a remote child exercises federated hierarchy.
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/space.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/createRoom" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' -d '{"name":"space","creation_content":{"type":"m.space"}}')
SPACE=$(json /tmp/space.json .room_id)
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/space-child.json -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$SPACE/state/m.space.child/$(printf %s '!remote:remote:8448' | jq -sRr @uri)" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"via":["remote:8448"]}')
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/hierarchy.json -w '%{http_code}' \
    "$BASE/_matrix/client/v1/rooms/$SPACE/hierarchy" -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && grep -q '!remote:remote:8448' /tmp/hierarchy.json \
    && ok "remote hierarchy" || no "remote hierarchy ($status)"

# Delayed events: schedule, inspect, send immediately.
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/delay.json -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/delayed_event/m.room.message/delay-e2e" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d '{"delay_ms":60000,"content":{"msgtype":"m.text","body":"delayed"}}')
DELAY_ID=$(json /tmp/delay.json .delay_id)
[ "$status" = "200" ] && [ -n "$DELAY_ID" ] && ok "delayed event schedule" || no "delayed event schedule ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/delay-get.json -w '%{http_code}' \
    "$BASE/_matrix/client/v1/delayed_events/$DELAY_ID" -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && ok "delayed event get" || no "delayed event get ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/delay-send.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v1/delayed_events/$DELAY_ID/send" -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && ok "delayed event send" || no "delayed event send ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/delay-room.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/createRoom" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' -d '{"name":"delayed membership","preset":"public_chat"}')
DROOM=$(json /tmp/delay-room.json .room_id)
curl -sS --location-trusted --max-time "$TIMEOUT" -o /dev/null -X POST "$BASE/_matrix/client/v3/join/$DROOM" \
    -H "Authorization: Bearer $BOB" -H 'Content-Type: application/json' -d '{}'
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/delay-member.json -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$DROOM/delayed_event/m.room.member/delay-member" \
    -H "Authorization: Bearer $BOB" -H 'Content-Type: application/json' \
    -d "{\"delay_ms\":60000,\"state_key\":\"@bob:$SERVER\",\"content\":{\"membership\":\"leave\"}}")
DMEMBER=$(json /tmp/delay-member.json .delay_id)
[ "$status" = "200" ] && [ -n "$DMEMBER" ] && ok "delayed membership schedule" \
    || no "delayed membership schedule ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v1/delayed_events/$DMEMBER/send" -H "Authorization: Bearer $BOB")
[ "$status" = "200" ] && ok "delayed membership send" || no "delayed membership send ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/delay-member-state.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/rooms/$DROOM/state/m.room.member/$(printf %s "@bob:$SERVER" | jq -sRr @uri)" \
    -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && [ "$(json /tmp/delay-member-state.json .membership)" = "leave" ] \
    && ok "delayed membership applied" || no "delayed membership applied ($status)"

# Thread subscription lifecycle on a fresh root event.
THREAD_STATUS=$(curl -sS --max-time "$TIMEOUT" -o /tmp/thread-root.json -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/thread-root" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d '{"msgtype":"m.text","body":"thread root"}')
THREAD_ID=$(json /tmp/thread-root.json .event_id)
THREAD_URI="/_matrix/client/v1/rooms/$ROOM/thread/$(printf %s "$THREAD_ID" | jq -sRr @uri)/subscription"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/thread-sub.json -w '%{http_code}' \
    -X PUT "$BASE$THREAD_URI" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' -d '{}')
[ "$THREAD_STATUS" = "200" ] && [ "$status" = "200" ] \
    && ok "thread subscription" || no "thread subscription ($status)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/thread-get.json -w '%{http_code}' \
    "$BASE$THREAD_URI" -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && [ "$(jq -r .automatic /tmp/thread-get.json)" = "false" ] \
    && ok "thread subscription read" || no "thread subscription read ($status: $(cat /tmp/thread-get.json 2>/dev/null))"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/thread-del.json -w '%{http_code}' \
    -X DELETE "$BASE$THREAD_URI" -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && ok "thread unsubscribe" || no "thread unsubscribe ($status: $(cat /tmp/thread-del.json 2>/dev/null))"

# Search a room after leaving it.
SEARCH_TERM="needle-$(date +%s%N)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/search-room.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/createRoom" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' -d '{"name":"search-left"}')
SEARCH_ROOM=$(json /tmp/search-room.json .room_id)
curl -sS --max-time "$TIMEOUT" -o /dev/null -X PUT \
    "$BASE/_matrix/client/v3/rooms/$SEARCH_ROOM/send/m.room.message/search-1" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d "{\"msgtype\":\"m.text\",\"body\":\"$SEARCH_TERM\"}"
curl -sS --max-time "$TIMEOUT" -o /dev/null -X POST "$BASE/_matrix/client/v3/rooms/$SEARCH_ROOM/leave" \
    -H "Authorization: Bearer $ALICE"
SEARCH_BODY=$(jq -cn --arg term "$SEARCH_TERM" --arg room "$SEARCH_ROOM" \
    '{search_categories:{room_events:{search_term:$term,keys:["content.body"],filter:{rooms:[$room]}}}}')
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/search.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/search" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' -d "$SEARCH_BODY")
[ "$status" = "200" ] && grep -q "$SEARCH_TERM" /tmp/search.json \
    && jq -e '.search_categories.room_events["org.shitpost.partial"] == false' /tmp/search.json >/dev/null \
    && ok "search left room" || no "search left room ($status)"

REMOTE_ENC=$(printf %s "$REMOTE_USER" | jq -sRr @uri)
CAROL_ENC=$(printf %s '@carol:example.org' | jq -sRr @uri)
xsign() {
    jq -cn --arg method "$1" --arg uri "$2" --arg dest "$SERVER" --argjson content "$3" \
        '{method:$method,uri:$uri,origin:"remote:8448",destination:$dest,content:$content}' \
        | curl -sS --max-time "$TIMEOUT" -X POST "$REMOTE/xmatrix" \
            -H 'Content-Type: application/json' -d @- | jq -r .header
}

MJ_URI="/_matrix/federation/v1/make_join/$ROOM_ENC/$REMOTE_ENC?origin=remote%3A8448&ver=12&ver=11"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-makejoin.json -w '%{http_code}' \
    "$EDGE$MJ_URI" -H "Authorization: $(xsign GET "$MJ_URI" '{}')")
TEMPLATE=$(jq -c '.event' /tmp/fed-makejoin.json 2>/dev/null)
[ "$status" = "200" ] && [ -n "$TEMPLATE" ] && [ "$TEMPLATE" != "null" ] \
    && ok "federation make_join" || no "federation make_join ($status: $(cat /tmp/fed-makejoin.json 2>/dev/null))"

JOIN_ID="\$join-$(date +%s%N)"
JOIN_PDU=$(printf %s "$TEMPLATE" | jq -c --arg id "$JOIN_ID" '. + {event_id:$id}')
SIGNED_JOIN=$(curl -sS --max-time "$TIMEOUT" -X POST "$REMOTE/pdu" \
    -H 'Content-Type: application/json' -d "$JOIN_PDU")
SJ_URI="/_matrix/federation/v2/send_join/$ROOM_ENC/$(printf %s "$JOIN_ID" | jq -sRr @uri)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-sendjoin.json -w '%{http_code}' \
    -X PUT "$EDGE$SJ_URI" -H "Authorization: $(xsign PUT "$SJ_URI" "$SIGNED_JOIN")" \
    -H 'Content-Type: application/json' -d "$SIGNED_JOIN")
[ "$status" = "200" ] && [ "$(json /tmp/fed-sendjoin.json '.state | length')" -gt 0 ] \
    && ok "federation send_join" || no "federation send_join ($status: $(cat /tmp/fed-sendjoin.json 2>/dev/null))"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-members.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/rooms/$ROOM/joined_members" -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && jq -e --arg u "$REMOTE_USER" '.joined[$u]' /tmp/fed-members.json >/dev/null \
    && ok "remote member joined" || no "remote member join ($status)"

TS=$(( $(date +%s) * 1000 ))
PDU=$(jq -cn --arg room "$ROOM" --argjson ts "$TS" \
    '{type:"m.room.message",sender:"@remote:remote:8448",room_id:$room,content:{msgtype:"m.text",body:"over federation"},origin_server_ts:$ts,depth:100,prev_events:[],auth_events:[]}')
SIGNED=$(curl -sS --max-time "$TIMEOUT" -X POST "$REMOTE/pdu" -H 'Content-Type: application/json' -d "$PDU")
CONTENT=$(jq -cn --argjson pdu "$SIGNED" --argjson ts "$TS" '{origin:"remote:8448",origin_server_ts:$ts,pdus:[$pdu]}')
TXN="fed-$(date +%s%N)"
URI="/_matrix/federation/v1/send/$TXN"
XJSON=$(jq -cn --arg uri "$URI" --arg dest "$SERVER" --argjson content "$CONTENT" \
    '{method:"PUT",uri:$uri,origin:"remote:8448",destination:$dest,content:$content}')
XHEADER=$(curl -sS --max-time "$TIMEOUT" -X POST "$REMOTE/xmatrix" \
    -H 'Content-Type: application/json' -d "$XJSON" | jq -r .header)
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-send.json -w '%{http_code}' \
    -X PUT "$EDGE$URI" -H "Authorization: $XHEADER" -H 'Content-Type: application/json' -d "$CONTENT")
EVENT=$(jq -r '.pdus | keys[0] // empty' /tmp/fed-send.json 2>/dev/null)
[ -n "$EVENT" ] || echo "TXBODY $(cat /tmp/fed-send.json 2>/dev/null)"
[ "$status" = "200" ] && [ -n "$EVENT" ] && ok "signed federation transaction" \
    || no "signed federation transaction ($status: $(cat /tmp/fed-send.json 2>/dev/null))"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-msg.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/rooms/$ROOM/messages?dir=b&limit=20" -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && jq -e --arg id "$EVENT" '.chunk[] | select(.event_id == $id)' /tmp/fed-msg.json >/dev/null \
    && ok "federated event is stored" || no "federated event ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-dup.json -w '%{http_code}' \
    -X PUT "$EDGE$URI" -H "Authorization: $XHEADER" -H 'Content-Type: application/json' -d "$CONTENT")
COUNT=$(curl -sS --max-time "$TIMEOUT" "$BASE/_matrix/client/v3/rooms/$ROOM/messages?dir=b&limit=50" \
    -H "Authorization: Bearer $ALICE" | jq --arg id "$EVENT" '[.chunk[] | select(.event_id == $id)] | length')
[ "$status" = "200" ] && [ "$COUNT" = "1" ] && ok "federation txn deduped" \
    || no "federation dedupe ($status, copies $COUNT)"

OUTBOUND="outbound-$(date +%s%N)"
plain_attempts_before=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/outbound" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d "{\"msgtype\":\"m.text\",\"body\":\"$OUTBOUND\"}")
seen=""
for _ in $(seq 1 20); do
    if curl -sS --max-time 2 "$REMOTE/received" | jq -e --arg body "$OUTBOUND" \
        '.pdus[] | select(.content.body == $body) | select(.hashes.sha256 and .signatures["example.org"]["ed25519:1"])' >/dev/null; then
        seen=1
        break
    fi
    sleep 0.5
done
plain_attempts_after=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
[ "$status" = "200" ] && [ -n "$seen" ] \
    && [ "${plain_attempts_after:-0}" = "${plain_attempts_before:-0}" ] \
    && ok "outbound event reached remote" \
    || no "outbound event ($status, seen ${seen:-no}, attempts ${plain_attempts_before:-0}->${plain_attempts_after:-0})"

SPLIT_A="split-a-$(date +%s%N)"
SPLIT_B="split-b-$(date +%s%N)"
split_before=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .split_413)
split_attempts_before=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
status_a=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/split-a" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d "{\"msgtype\":\"m.text\",\"body\":\"$SPLIT_A\",\"test_split\":1}")
status_b=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/split-b" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d "{\"msgtype\":\"m.text\",\"body\":\"$SPLIT_B\",\"test_split\":1}")
seen=""
for _ in $(seq 1 40); do
    count=$(curl -sS --max-time 2 "$REMOTE/received" | jq --arg a "$SPLIT_A" --arg b "$SPLIT_B" \
        '[.pdus[] | select(.content.body == $a or .content.body == $b)] | length')
    [ "$count" = "2" ] && { seen=1; break; }
    sleep 0.5
done
split_after=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .split_413)
split_attempts_after=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
[ "$status_a" = "200" ] && [ "$status_b" = "200" ] && [ -n "$seen" ] \
    && [ "${split_after:-0}" -gt "${split_before:-0}" ] \
    && [ "${split_attempts_after:-0}" = "${split_attempts_before:-0}" ] \
    && ok "outbound 413 splits and drains" || no "outbound split ($status_a/$status_b, got ${count:-0}, 413 ${split_before:-0}->${split_after:-0})"

RETRY_PDU="retry-pdu-$(date +%s%N)"
attempts_before=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/retry-pdu" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d "{\"msgtype\":\"m.text\",\"body\":\"$RETRY_PDU\",\"test_pdu_error\":1}")
seen=""
attempts_after="$attempts_before"
for _ in $(seq 1 40); do
    if [ -z "$seen" ] && curl -sS --max-time 2 "$REMOTE/received" | jq -e --arg body "$RETRY_PDU" \
        '.pdus[] | select(.content.body == $body)' >/dev/null; then
        seen=1
    fi
    attempts_after=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
    [ -n "$seen" ] && [ "${attempts_after:-0}" -ge $(( ${attempts_before:-0} + 1 )) ] && break
    sleep 0.5
done
[ "$status" = "200" ] && [ -n "$seen" ] \
    && [ "${attempts_after:-0}" -ge $(( ${attempts_before:-0} + 1 )) ] \
    && ok "per-PDU error retried" \
    || no "per-PDU retry ($status, seen ${seen:-no}, attempts ${attempts_before:-0}->${attempts_after:-0})"

RETRY_500="retry-500-$(date +%s%N)"
attempts_before=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/retry-500" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d "{\"msgtype\":\"m.text\",\"body\":\"$RETRY_500\",\"test_500\":1}")
seen=""
for _ in $(seq 1 40); do
    if curl -sS --max-time 2 "$REMOTE/received" | jq -e --arg body "$RETRY_500" \
        '.pdus[] | select(.content.body == $body)' >/dev/null; then
        seen=1
        break
    fi
    sleep 0.5
done
attempts_after=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
[ "$status" = "200" ] && [ -n "$seen" ] \
    && [ "${attempts_after:-0}" -ge $(( ${attempts_before:-0} + 1 )) ] \
    && ok "transient 500 retried" \
    || no "500 retry ($status, seen ${seen:-no}, attempts ${attempts_before:-0}->${attempts_after:-0})"

RETRY_MALFORMED="retry-malformed-$(date +%s%N)"
attempts_before=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/retry-malformed" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d "{\"msgtype\":\"m.text\",\"body\":\"$RETRY_MALFORMED\",\"test_malformed_200\":1}")
seen=""
for _ in $(seq 1 40); do
    if curl -sS --max-time 2 "$REMOTE/received" | jq -e --arg body "$RETRY_MALFORMED" \
        '.pdus[] | select(.content.body == $body)' >/dev/null; then
        seen=1
        break
    fi
    sleep 0.5
done
attempts_after=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
[ "$status" = "200" ] && [ -n "$seen" ] \
    && [ "${attempts_after:-0}" -ge $(( ${attempts_before:-0} + 1 )) ] \
    && ok "malformed 2xx retried" \
    || no "malformed 200 retry ($status, seen ${seen:-no}, attempts ${attempts_before:-0}->${attempts_after:-0})"

RETRY_MISSING="retry-missing-$(date +%s%N)"
attempts_before=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/send/m.room.message/retry-missing" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d "{\"msgtype\":\"m.text\",\"body\":\"$RETRY_MISSING\",\"test_missing_pdu\":1}")
seen=""
for _ in $(seq 1 40); do
    if curl -sS --max-time 2 "$REMOTE/received" | jq -e --arg body "$RETRY_MISSING" \
        '.pdus[] | select(.content.body == $body)' >/dev/null; then
        seen=1
        break
    fi
    sleep 0.5
done
attempts_after=$(curl -sS --max-time 2 "$REMOTE/attempts" | jq -r .total)
[ "$status" = "200" ] && [ -n "$seen" ] \
    && [ "${attempts_after:-0}" -ge $(( ${attempts_before:-0} + 1 )) ] \
    && ok "missing PDU entry retried" \
    || no "missing PDU retry ($status, seen ${seen:-no}, attempts ${attempts_before:-0}->${attempts_after:-0})"

ALICE_DEVICE=$(json /tmp/alice.login.json .device_id)
POKE=$(jq -cn --arg user "@alice:example.org" --arg device "$ALICE_DEVICE" \
    '{device_keys:{user_id:$user,device_id:$device,algorithms:["m.olm.v1.curve25519-aes-sha2"],keys:{},signatures:{}}}')
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/keys/upload" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' -d "$POKE")
seen=""
for _ in $(seq 1 20); do
    if curl -sS --max-time 2 "$REMOTE/received/edus" | jq -e --arg user "@alice:example.org" \
        '.edus[] | select(.edu_type == "m.device_list_update" and .content.user_id == $user)' >/dev/null; then
        seen=1
        break
    fi
    sleep 0.5
done
[ "$status" = "200" ] && [ -n "$seen" ] && ok "device-list poke reached remote" \
    || no "device-list poke ($status, seen ${seen:-no})"

MEDIA_URI="/_matrix/federation/v1/media/download/$MEDIA_ID"
status=$(curl -sS --max-time "$TIMEOUT" -D /tmp/fed-media.headers -o /tmp/fed-media.out -w '%{http_code}' \
    "$EDGE$MEDIA_URI" -H "Authorization: $(xsign GET "$MEDIA_URI" '{}')")
[ "$status" = "200" ] && grep -aqF -f /tmp/media.in /tmp/fed-media.out \
    && grep -aqi 'multipart/mixed' /tmp/fed-media.headers 2>/dev/null \
    && ok "federation media download" || no "federation media download ($status)"

BADHEADER=$(printf %s "$XHEADER" | sed -E 's/sig="[^"]*"/sig="AAAA"/')
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$EDGE$URI" -H "Authorization: $BADHEADER" -H 'Content-Type: application/json' -d "$CONTENT")
[ "$status" = "401" ] && ok "bad federation signature is 401" || no "bad signature ($status)"

XWRONG=$(jq -cn --arg uri "$URI" --argjson content "$CONTENT" \
    '{method:"PUT",uri:$uri,origin:"remote:8448",destination:"other.example",content:$content}')
WRONGHEADER=$(curl -sS --max-time "$TIMEOUT" -X POST "$REMOTE/xmatrix" \
    -H 'Content-Type: application/json' -d "$XWRONG" | jq -r .header)
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' \
    -X PUT "$EDGE$URI" -H "Authorization: $WRONGHEADER" -H 'Content-Type: application/json' -d "$CONTENT")
[ "$status" = "401" ] && ok "wrong destination is 401" || no "wrong destination ($status)"

INVITE_ID="\$invite-$(date +%s%N)"
INVITE_PDU=$(jq -cn --arg room "$ROOM" --arg id "$INVITE_ID" --argjson ts "$TS" \
    '{type:"m.room.member",sender:"@remote:remote:8448",state_key:"@carol:example.org",room_id:$room,content:{membership:"invite"},origin_server_ts:$ts,depth:101,prev_events:[],auth_events:[],event_id:$id}')
SIGNED_INVITE=$(curl -sS --max-time "$TIMEOUT" -X POST "$REMOTE/pdu" \
    -H 'Content-Type: application/json' -d "$INVITE_PDU")
CREATE_STATE=$(curl -sS --max-time "$TIMEOUT" \
    "$BASE/_matrix/client/v3/rooms/$ROOM/state" -H "Authorization: Bearer $ALICE")
CREATE_STRIPPED=$(printf %s "$CREATE_STATE" | jq -c '.[] | select(.type == "m.room.create") | {type,state_key,content,sender}')
echo "CREATE room=$(printf %s "$CREATE_STATE" | jq -r '.[] | select(.type == "m.room.create") | .room_id // "none"') want=$ROOM"
INVITE_BODY=$(jq -cn --argjson event "$SIGNED_INVITE" --argjson create "$CREATE_STRIPPED" \
    '{room_version:"12",event:$event,invite_room_state:[$create]}')
IV_URI="/_matrix/federation/v2/invite/$ROOM_ENC/$(printf %s "$INVITE_ID" | jq -sRr @uri)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-invite.json -w '%{http_code}' \
    -X PUT "$EDGE$IV_URI" -H "Authorization: $(xsign PUT "$IV_URI" "$INVITE_BODY")" \
    -H 'Content-Type: application/json' -d "$INVITE_BODY")
if [ "$status" = "200" ] \
    && json /tmp/fed-invite.json '.event.signatures["example.org"]["ed25519:1"]' >/dev/null; then
    ok "federation invite"
else
    no "federation invite ($status: $(cat /tmp/fed-invite.json 2>/dev/null))"
fi

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-invite-state.json -w '%{http_code}' \
    "$BASE/_matrix/client/v3/rooms/$ROOM/state/m.room.member/$CAROL_ENC" -H "Authorization: Bearer $ALICE")
[ "$status" = "200" ] && [ "$(json /tmp/fed-invite-state.json .membership)" = "invite" ] \
    && ok "invited member is in state" || no "invited member state ($status)"

PUBLIC_URI="/_matrix/federation/v1/publicRooms?limit=10"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-public.json -w '%{http_code}' \
    "$EDGE$PUBLIC_URI" -H "Authorization: $(xsign GET "$PUBLIC_URI" '{}')")
[ "$status" = "200" ] && jq -e --arg room "$ROOM" '.chunk[] | select(.room_id == $room)' /tmp/fed-public.json >/dev/null \
    && ok "federation public rooms" || no "federation public rooms ($status: $(cat /tmp/fed-public.json 2>/dev/null))"

HIER_URI="/_matrix/federation/v1/hierarchy/$ROOM_ENC"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-hier.json -w '%{http_code}' \
    "$EDGE$HIER_URI" -H "Authorization: $(xsign GET "$HIER_URI" '{}')")
[ "$status" = "200" ] && [ "$(json /tmp/fed-hier.json .room.room_id)" = "$ROOM" ] \
    && ok "federation hierarchy" || no "federation hierarchy ($status)"

TS_URI="/_matrix/federation/v1/timestamp_to_event/$ROOM_ENC?ts=$(date +%s000)&dir=b"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-timestamp.json -w '%{http_code}' \
    "$EDGE$TS_URI" -H "Authorization: $(xsign GET "$TS_URI" '{}')")
[ "$status" = "200" ] && [ -n "$(json /tmp/fed-timestamp.json .event_id)" ] \
    && ok "federation timestamp_to_event" || no "federation timestamp_to_event ($status: $(cat /tmp/fed-timestamp.json 2>/dev/null))"

ALICE_ENC=$(printf %s "@alice:$SERVER" | jq -sRr @uri)
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-openid-token.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/user/$ALICE_ENC/openid/request_token" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{}')
OPENID_TOKEN=$(json /tmp/fed-openid-token.json .access_token)
[ -n "$OPENID_TOKEN" ] || echo "OPENID_TOKEN_BODY status=$status body=$(cat /tmp/fed-openid-token.json 2>/dev/null)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-openid.json -w '%{http_code}' \
    "$EDGE/_matrix/federation/v1/openid/userinfo?access_token=$(printf %s "$OPENID_TOKEN" | jq -sRr @uri)")
[ "$status" = "200" ] && [ "$(json /tmp/fed-openid.json .sub)" = "@alice:$SERVER" ] \
    && ok "federation openid" || no "federation openid ($status)"

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-knock-room.json -w '%{http_code}' \
    -X POST "$BASE/_matrix/client/v3/createRoom" -H "Authorization: Bearer $ALICE" \
    -H 'Content-Type: application/json' \
    -d '{"name":"knock","preset":"public_chat","initial_state":[{"type":"m.room.join_rules","content":{"join_rule":"knock"}}]}')
KNOCK_ROOM=$(json /tmp/fed-knock-room.json .room_id)
if [ "$status" = "200" ] && [ -n "$KNOCK_ROOM" ]; then
    ok "federation knock room"
else
    no "federation knock room ($status)"
    KNOCK_ROOM="$ROOM"
fi
KNOCK_ROOM_ENC=$(printf %s "$KNOCK_ROOM" | jq -sRr @uri)

JOIN2="@remote2:remote:8448"
JOIN2_ENC=$(printf %s "$JOIN2" | jq -sRr @uri)
MK_URI="/_matrix/federation/v1/make_knock/$KNOCK_ROOM_ENC/$JOIN2_ENC?origin=remote%3A8448&ver=12&ver=11"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-makeknock.json -w '%{http_code}' \
    "$EDGE$MK_URI" -H "Authorization: $(xsign GET "$MK_URI" '{}')")
[ "$status" = "200" ] && ok "federation make_knock" || no "federation make_knock ($status: $(cat /tmp/fed-makeknock.json 2>/dev/null))"

KNOCK_ID="\$knock-$(date +%s%N)"
KNOCK_PDU=$(jq -c --arg id "$KNOCK_ID" '.event + {event_id:$id}' /tmp/fed-makeknock.json)
SIGNED_KNOCK=$(curl -sS --max-time "$TIMEOUT" -X POST "$REMOTE/pdu" \
    -H 'Content-Type: application/json' -d "$KNOCK_PDU")
SK_URI="/_matrix/federation/v1/send_knock/$KNOCK_ROOM_ENC/$(printf %s "$KNOCK_ID" | jq -sRr @uri)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-sendknock.json -w '%{http_code}' \
    -X PUT "$EDGE$SK_URI" -H "Authorization: $(xsign PUT "$SK_URI" "$SIGNED_KNOCK")" \
    -H 'Content-Type: application/json' -d "$SIGNED_KNOCK")
[ "$status" = "200" ] && ok "federation send_knock" || no "federation send_knock ($status: $(cat /tmp/fed-sendknock.json 2>/dev/null))"

POLICY_KEY=$(json /tmp/key.json '.verify_keys["ed25519:1"].key')
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-policy-state.json -w '%{http_code}' \
    -X PUT "$BASE/_matrix/client/v3/rooms/$ROOM/state/m.room.policy" \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
    -d "{\"via\":\"$SERVER\",\"public_keys\":{\"ed25519\":\"$POLICY_KEY\"}}")
[ "$status" = "200" ] && ok "policy state event" || no "policy state event ($status: $(cat /tmp/fed-policy-state.json 2>/dev/null))"
POLICY_URI="/_matrix/policy/v1/sign"
POLICY_PDU=$(jq -cn --arg room "$ROOM" --arg sender "$REMOTE_USER" --argjson ts "$(date +%s000)" \
    '{room_id:$room,type:"m.room.message",sender:$sender,origin_server_ts:$ts,content:{msgtype:"m.text",body:"policy"}}')
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-policy.json -w '%{http_code}' \
    -X POST "$EDGE$POLICY_URI" -H "Authorization: $(xsign POST "$POLICY_URI" "$POLICY_PDU")" \
    -H 'Content-Type: application/json' -d "$POLICY_PDU")
[ "$status" = "200" ] && json /tmp/fed-policy.json '.["example.org"]["ed25519:policy_server"]' >/dev/null \
    && ok "federation policy sign" || no "federation policy sign ($status: $(cat /tmp/fed-policy.json 2>/dev/null))"

ML_URI="/_matrix/federation/v1/make_leave/$ROOM_ENC/$REMOTE_ENC?origin=remote%3A8448&ver=12&ver=11"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-makeleave.json -w '%{http_code}' \
    "$EDGE$ML_URI" -H "Authorization: $(xsign GET "$ML_URI" '{}')")
LEAVE_ID="\$leave-$(date +%s%N)"
LEAVE_PDU=$(jq -c --arg id "$LEAVE_ID" '.event + {event_id:$id}' /tmp/fed-makeleave.json 2>/dev/null)
SIGNED_LEAVE=$(curl -sS --max-time "$TIMEOUT" -X POST "$REMOTE/pdu" \
    -H 'Content-Type: application/json' -d "$LEAVE_PDU")
[ "$status" = "200" ] && [ -n "$LEAVE_PDU" ] && ok "federation make_leave" \
    || no "federation make_leave ($status: $(cat /tmp/fed-makeleave.json 2>/dev/null))"
SL_URI="/_matrix/federation/v2/send_leave/$ROOM_ENC/$(printf %s "$LEAVE_ID" | jq -sRr @uri)"
status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/fed-sendleave.json -w '%{http_code}' \
    -X PUT "$EDGE$SL_URI" -H "Authorization: $(xsign PUT "$SL_URI" "$SIGNED_LEAVE")" \
    -H 'Content-Type: application/json' -d "$SIGNED_LEAVE")
[ "$status" = "200" ] && ok "federation send_leave" || no "federation send_leave ($status: $(cat /tmp/fed-sendleave.json 2>/dev/null))"

NOPE="/_matrix/federation/v1/nope"
XJSON=$(jq -cn --arg uri "$NOPE" --arg dest "$SERVER" '{method:"GET",uri:$uri,origin:"remote:8448",destination:$dest,content:{}}')
NOPEH=$(curl -sS --max-time "$TIMEOUT" -X POST "$REMOTE/xmatrix" -H 'Content-Type: application/json' -d "$XJSON" | jq -r .header)
status=$(curl -sS --max-time "$TIMEOUT" -o /dev/null -w '%{http_code}' "$EDGE$NOPE" -H "Authorization: $NOPEH")
[ "$status" = "404" ] && ok "unknown federation endpoint is 404" || no "unknown federation endpoint ($status)"

if [ "$FAIL" -eq 0 ]; then
    echo "FLOW: PASS"
else
    echo "FLOW: FAIL"
    exit 1
fi
