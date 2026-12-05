# webui — the admin console

A static, framework-free administrator console for this homeserver, served by
the generated nginx front door at `/ui/`. It is same-origin with the
Client-Server API; the token lives in `sessionStorage` and dies with the tab.
Plain ES modules, no build step: edit a file, reload the page.

## Serving

* nginx: `location /ui/ { alias /srv/webui/; index index.html; }`
  (emitted by `tools/shitpost-spec-codegen/src/main.rs`, so a regeneration
  keeps it). The e2e compose mounts this directory read-only at `/srv/webui`.
* Local non-compose run: point the alias at this directory.
* `/ui/dev/frame.html` — 390 px iframe harness for narrow-width checks.
`/ui/dev/gate.html?token=…&target=%23/admin/users` — full-width iframe harness
that seeds `sessionStorage` so a headless browser can open an authenticated view.

## Routes the console calls

Matrix Client-Server v3 (same-origin, `Authorization: Bearer <token>`):

| Purpose | Route |
|---|---|
| Login | `POST /_matrix/client/v3/login` (`m.login.password`) |
| Identity | `GET /_matrix/client/v3/account/whoami` |
| Logout | `POST /_matrix/client/v3/logout` |
| Joined rooms | `GET /_matrix/client/v3/sync?timeout=0` |
| Create room | `POST /_matrix/client/v3/createRoom` (`preset: private_chat`) |
| Join | `POST /_matrix/client/v3/join/{roomIdOrAlias}` |
| Devices | `GET /_matrix/client/v3/devices`, `DELETE /_matrix/client/v3/devices/{deviceId}` |
| Lock | `GET/PUT /_matrix/client/v1/admin/lock/{userId}` |
| Suspend | `GET/PUT /_matrix/client/v1/admin/suspend/{userId}` |

Console routes (authentication service, **outside the OpenAPI catalog**, so
they are documented here and nowhere in `specs/`):

| Route | Body / query | Answer |
|---|---|---|
| `GET /_shitpost/admin/users?q=&page=` | `q` substring (capped at 128 chars), `page` 1-based `1..=10000` | `{"users":[…],"page":1,"page_size":50,"total":n,"has_more":bool}`; each user: `user_id, admin, locked, suspended, deactivated, created_ts, groups` |
| `GET /_shitpost/admin/users/{userId}` | — | user row, profile, groups, external ids, devices, connection log |
| `PUT /_shitpost/admin/users/{userId}/admin` | `{"admin":bool}` | `{"user_id","admin"}` |
| `PUT /_shitpost/admin/users/{userId}/deactivated` | `{"deactivated":bool}` | `{"user_id","deactivated"}`; deactivation revokes tokens |
| `GET /_shitpost/admin/groups` | — | `{"groups":[…],"permissions":[known spellings]}`; each group: `group_id, provider, display_name, permissions, members` |
| `PUT /_shitpost/admin/groups` | `{"group","provider"?,"permissions":[spelling]}` | replaced group document |
| `PUT /_shitpost/admin/groups/{group}/members/{userId}?provider=` | — | `{"group_id","provider","user_id","member":true}` |
| `DELETE /_shitpost/admin/groups/{group}/members/{userId}?provider=` | — | same with `"member":false` |
| `GET /_shitpost/admin/reports?kind=&page=` | `kind` = `event`/`room`/`user` | `{"reports":[…],"page","page_size","total","has_more"}` |
| `GET /_shitpost/admin/media?q=&quarantined=&page=` | `q` over id/uploader/filename | paged media rows with quarantine state |
| `PUT /_shitpost/admin/media/{mediaId}` | `{"quarantined":bool,"safe"?:bool}` | new media state |
| `GET /_shitpost/admin/registration-tokens` | — | token list (full secret, admin-only) |
| `POST /_shitpost/admin/registration-tokens` | `{"uses_allowed"?,"expiry_ts"?,"length"?}` | created token |
| `PUT/DELETE /_shitpost/admin/registration-tokens/{token}` | `{"uses_allowed"?,"expiry_ts"?}` | updated row / `{"deleted":true}` |
| `GET /_shitpost/admin/rooms/{roomId}` | — | room row plus current state |
| `GET /_shitpost/admin/rooms/{roomId}/messages?page=&limit=` | — | newest-first event JSON |
| `POST /_shitpost/admin/rooms/{roomId}/send` | `{"content":{…}}` | forwards `sendMessage` |
| `PUT /_shitpost/admin/rooms/{roomId}/state/{type}/{key}` | `{"content":{…}}` | forwards `setRoomStateWithKey` |
| `PUT /_shitpost/admin/rooms/{roomId}/visibility` | `{"public":bool}` | forwards the directory visibility op |

All of them require `idp::permissions::is_server_admin` (`users.admin` or a
`server_admin` group grant) and fail with Matrix errors: `401 M_MISSING_TOKEN`
without a token, `403 M_FORBIDDEN` without the grant, `404 M_NOT_FOUND` for an
unknown member, `400 M_INVALID_PARAM` for a bad body/permission spelling.
`provider` defaults to `manual` for console-made groups.

## Views

`#/login` · `#/admin/users` · `#/admin/users/:id` · `#/admin/groups` ·
`#/admin/reports` · `#/admin/media` · `#/admin/tokens` · `#/rooms` ·
`#/rooms/:id` · `#/devices`.
Login lands on the user list. The Administration nav is hidden unless the
admin probe (`GET /_shitpost/admin/users`) answers 200; 403 hides it and sends
the account to `#/rooms`.

## Action coverage (op → control)

| Operation | UI control |
|---|---|
| `m.login.password` | Login form |
| `whoami` / identity display | Boot probe; user id in the header |
| `logout` | Header "Log out" |
| `getDevices` / `deleteDevice` | Devices table + Delete |
| `sync` (joined rooms) | Rooms list |
| `createRoom` (private_chat) | "Create private room" |
| `join` by id/alias | "Join" form |
| `getAdminLockUser` effect | Lock / Unlock row buttons (state shown as a chip) |
| `getAdminSuspendUser` effect | Suspend / Unsuspend row buttons |
| `getAdminWhoIs` (identity) | No dedicated view; user ids link from the list |
| Users list (console route) | Search + paging, link to detail |
| User detail (console route) | Admin/lock/suspend/deactivate toggles, devices, connection log |
| Group list + permissions (console routes) | Group list, permission checkboxes, free-text permission, Save, Delete |
| Group membership (console routes) | Add member field, member chip ×, provider editable on create |
| Reports (console route) | Event/room/user report queue with reason and content |
| Media (console route) | Search, state filter, quarantine/release, safe toggle |
| Registration tokens (console routes) | List, create, edit uses/expiry, delete |
| Room detail (console route) | Current state, state editor, timeline, send, publish toggle |

## What it still lacks

* No i18n, no toast stack (errors are inline only), no optimistic updates.
* The room timeline is newest-first offset paging over all event types, not a
  filtered `/messages` reader with stream tokens.
* No room-membership or power-level editor; state edits cover scalar content.
* `userName` is immutable once SCIM creates an account, so the console cannot
  rename an MXID.

## Reference dumps

`reference/*.vue` are the account-app layout dumps this console's look was
mirrored from (tokens, spacing, dark surfaces). They are not served.
