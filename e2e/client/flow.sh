#!/bin/sh
# curl-only CS assertions through nginx. Every step checks the exact status;
# the message body is asserted from the sync response, not from the send echo.
set -u

BASE=${BASE_URL:-http://nginx:8080}
SERVER=${SERVER_NAME:-example.org}
TIMEOUT=15
FAIL=0

ok() { echo "PASS: $1"; }
no() { echo "FAIL: $1"; FAIL=1; }

json() { # json <file> <jq-filter>
    jq -er "$2" "$1" 2>/dev/null
}

register() { # register <localpart> <outfile>
    curl -sS --max-time "$TIMEOUT" -o "$2" -w '%{http_code}' \
        -X POST "$BASE/_matrix/client/v3/register" \
        -H 'Content-Type: application/json' \
        -d "{\"username\":\"$1\",\"password\":\"$1-pass\",\"auth\":{\"type\":\"m.login.dummy\"}}"
}

login() { # login <localpart> <outfile>
    curl -sS --max-time "$TIMEOUT" -o "$2" -w '%{http_code}' \
        -X POST "$BASE/_matrix/client/v3/login" \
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

status=$(register bob /tmp/bob.reg.json)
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

status=$(login bob /tmp/bob.login.json)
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

status=$(curl -sS --max-time "$TIMEOUT" -o /tmp/join.json -w '%{http_code}' \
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

if [ "$FAIL" -eq 0 ]; then
    echo "FLOW: PASS"
else
    echo "FLOW: FAIL"
    exit 1
fi
