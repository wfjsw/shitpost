# ADR: Matrix federation across regions

Status: accepted and implemented against Matrix v1.19. One logical homeserver (`server_name`), many regions. Paths outside v1.19 are not kept as speculative surface.

## Inbound

Every edge serves `/.well-known/matrix/*`, `/_matrix/federation/v1/version`
and the signed `/_matrix/key/v2/server` and notary `/_matrix/key/v2/query`
locally. The notary answers the array form `{"server_keys":[...]}`, signs each
key document inside its own `signatures`, and accepts both the batch POST and
the per-server GET. `FederationSigner` signs those documents.

Other `/_matrix/federation/*` requests are verified at the edge before any
routing:

1. Parse `X-Matrix` as RFC 9110 auth-params (`origin`, `key`, `sig`).
2. Check the signed `origin`, then the allowlist (when configured). Routing
   follows; the owning shard enforces the room/server ACL (`m.room.server_acl`,
   with the room version's defaults) before endpoint work.
3. Fetch `https://<origin>/_matrix/key/v2/server` through well-known or SRV,
   verify the notary response, and take `verify_keys[key]`, or an
   `old_verify_keys[key]` whose `expired_ts` still covers the event. The
   origin is lowercased for identity, cache and rate-limit keys; the signed
   bytes keep the header spelling. Cache at most the document's
   `valid_until_ts`, capped at now + 7 days, in a 1,024-entry key cache.
   Rate-limit windows use a separate 4,096-entry namespace. Both prune
   expired entries and evict the oldest expiry, never the entry being
   written. Etcd prunes on the first write and every 32nd write, deleting at
   most 64 entries per pass: a soft per-process cap that can overshoot
   between passes.
4. Rebuild the signed object as canonical JSON with the header's original
   `origin` spelling:
   `{"method","uri","origin","destination","content"}`, where `uri` is path
   plus query and `content` is the parsed body. A bodyless request omits
   `content`; a request with an empty JSON object signs `{}` and sends it.
   Verify against the fetched key.
5. Reject when the signed `destination` is not our external `server_name`;
   never compare `Host` (delegation keeps pre-delegation names). Resolve
   delegation with a strict grammar, follow 30x with a bounded hop count,
   connect to the delegated host with its SNI and the original `Host`, accept
   IP-literal origins, and cache well-known/SRV results for their TTL.
6. Apply an origin-sharded fixed-window limit and return `429
   M_LIMIT_EXCEEDED` with `retry_after_ms`. The public front sends every
   federation path to the edge; the edge marks its internal second hop so the
   ingress sends only that hop to the directory. The hop header is only
   consumed on that internal hop, so with an ingress reachable only privately
   a client cannot spoof it. A directly exposed ingress can still bypass the
   edge limit.

PDUs are verified by the target again, over the room version's redacted event
(the full canonical form is also accepted for older peers), and their
`hashes.sha256` is recomputed. A mismatch stores the redacted event. Event IDs
are always the hash-derived ID; a v12 create's `room_id` must equal it. A PDU
with a missing/invalid policy-server signature is stored with `soft_failed` and
excluded from visible reads and relays; a valid successor clears its
predecessors inside the same persist transaction. A policy-server error
soft-fails open.

Body, URI and `Authorization` are forwarded unchanged; the target re-verifies
the signature cheaply. Unknown endpoints are `404 M_UNRECOGNIZED`, wrong
methods `405 M_UNRECOGNIZED`.

Routing is federation media by the media index, `/event` and `/query/keys` by
fan-out (the first found / merged answer), invite by invitee home, then room
placement and the v12 hash fallback for an unknown room. An invite to a foreign
room seeds the invitee shard with the room version and the invite without
running room auth locally; a local room still enforces auth. Transactions fan
out unchanged to every distinct placement, return `200` only when all ACK, and
relay per-PDU errors inside a 200. The first request claims `(origin, txn_id)`
with an insert; a duplicate waits for and returns the stored response. Only
transport/5xx failures fail the fan-out.

`state`, `state_ids`, `event`, `event_auth`, `backfill`, `get_missing_events`
and `timestamp_to_event` require the origin to have a joined member in the
room (or the room to be `world_readable`). State responses carry `state` and
`auth_chain` (or `state_ids` and `auth_chain_ids`) plus `event`; an explicit
`event_id` that is absent is 404. `event_auth` checks the event belongs to the
room. Backfill reads `v`, `from`, `to`, `limit` and `min_depth`, emits anchor
events, and keeps the origin timestamp on relays.

`make_join`/`make_knock` negotiate `ver` and return `room_version`, `event`,
and `omit_members`; `make_join` also enforces join permission and returns the
`restricted`-join auth chain. `send_join` returns the pre-join state and the
transitive auth chain, verifies resident event signatures and membership, and
accepts `omit_members`. The v2 invite wrapper and counter-signature,
`knock_room_state`, and `make_leave` follow the spec. A transaction accepts at
most 50 PDUs and 100 EDUs, requires each PDU/EDU `origin`, and dispatches the
defined to-device, receipt, typing and presence EDU types; unknown types are
ignored. `send`/`send_join`/`send_knock`/`send_leave`/`invite` surface
shape/signature failures as 400/401 and auth failures as 403, not 500.

Media and thumbnails resolve the media index and stream the object; the
directory mounts the media store. Downloads are `multipart/mixed` as the spec
requires, thumbnails validate `width`/`height`/`method` and select a fitting
thumbnail, and the spec path omits the origin segment. Failures map to
400/404/502/504 rather than a generic error.

`publicRooms`, `hierarchy`, OpenID `userinfo`, third-party `exchange_third_party_invite`
and `3pid/onbind`, and `/_matrix/policy/v1/sign` are mounted. Policy signing
routes by the PDU `room_id`; onbind fans out to the user home and every invite's
room placement, reusing the original signed body. Public-room and
space responses use the spec field shapes; OpenID accepts its unsigned query
form; third-party invites validate the address and signed request; a policy
server's deny is enforced and a policy-server failure soft-fails to allow.

The federation handlers live in the `directory` service (the only always-on
cluster-aware service with a `Ctx`), reached through a new ingress location.

## Outbound

Local events are signed and content-hashed before persist, so the stored and
federated PDU are identical. Writes that must leave the server append a
`federation_outbox` row on the owning shard in the same transaction. Rows are
claimed with a 120 s lease and processed in 50-row chunks per destination. The
whole claimed set is renewed with each chunk, and failure/renewal writes are
conditional on the lease, so a slow destination cannot let unrelated chunks
expire. The sender checks the allowlist before resolving and again on the
resolved host; redirects are not followed. Allowlists must therefore include
well-known/SRV delegation targets; a listed destination delegating outside the
list is deferred (leased, no attempt) and logs a warning. Each chunk is signed at send time
with `origin=server_name` and the remote `destination`, then resolved with
well-known/SRV. A `2xx` retires only PDUs whose response carries an entry
without `error`; a missing entry, unparseable body or missing `pdus` object is
a failure. 400/413 batches split in half; other failures back off
exponentially with per-row jitter, capped at ten attempts. A destination
blocked only by the allowlist is deferred without spending an attempt. Only
the placement drains room rows; user-shard rows are device-list pokes. Device
key changes and deletions poke every remote server sharing a room with the
user; inbound pokes update the remote device cache and drop older stream ids.
The outbox is at-least-once and duplicates are harmless by event id.

## Consequences

- A region outage still returns 502; no fence takeover.
- The key cache is in etcd, so every edge/process shares the same bounded
  cache and a key-fetch storm cannot be multiplied by edges. Key documents
  and rate-limit counters have separate caps.
- The endpoint table is hand-mounted on the directory service; the C/S catalog
  remains C/S-only.
- `old_verify_keys` authenticate events, never HTTP requests.
- The spec's v1.19 contract wins over pre-v1.19 endpoint shapes; paths removed
  from the current spec are not kept as aliases.
