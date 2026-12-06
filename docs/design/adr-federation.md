# ADR: Matrix federation across regions

Status: accepted. One logical homeserver (`server_name`), many regions.

## Inbound

Every edge serves `/.well-known/matrix/*`, `/_matrix/federation/v1/version`
and the signed `/_matrix/key/v2/server` and notary `/_matrix/key/v2/query`
locally. The notary answers the array form `{"server_keys":[...]}`, signs each
key document inside its own `signatures`, and accepts both the batch POST and
the per-server GET. `FederationSigner` signs those documents.

Other `/_matrix/federation/*` requests are verified at the edge before any
routing:

1. Parse `X-Matrix` as RFC 9110 auth-params (`origin`, `key`, `sig`).
2. Check the signed `origin`, then the allowlist (when configured).
3. Fetch `https://<origin>/_matrix/key/v2/server` through well-known or SRV,
   verify the notary response, and take `verify_keys[key]`, or an
   `old_verify_keys[key]` whose `expired_ts` still covers the event. Cache
   bounded by origin for at most the document's `valid_until_ts`, capped at
   now + 7 days.
4. Rebuild the signed object as canonical JSON:
   `{"method","uri","origin","destination","content"}`, where `uri` is path
   plus query and `content` is the parsed body. Verify it against the fetched
   key.
5. Reject when the signed `destination` is not our external `server_name`;
   never compare `Host` (delegation keeps pre-delegation names).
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
are always the hash-derived ID; a v12 create's `room_id` must equal it.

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

`state`, `state_ids`, `event`, `event_auth` and `backfill` require the origin to
have a joined member in the room (or the room to be `world_readable`). Media
and thumbnails resolve the media index and stream the object; the directory
mounts the media store. Membership handlers mount both v1 and v2 forms; a
v2 invite accepts the `{room_version,event,invite_room_state}` wrapper and
returns the locally counter-signed event. `send_knock` returns
`knock_room_state`. `send`/`send_join`/`send_knock`/`send_leave`/`invite`
surface shape/signature failures as 400/401 and auth failures as 403, not 500.

The federation handlers live in the `directory` service (the only always-on
cluster-aware service with a `Ctx`), reached through a new ingress location.
Media download/thumbnail resolve the media index and stream the object.

## Outbound

Local events are signed and content-hashed before persist, so the stored and
federated PDU are identical. Writes that must leave the server append a
`federation_outbox` row on the owning shard in the same transaction. Rows are
claimed with a 30 s lease, batched per destination, signed at send time with
`origin=server_name` and the remote `destination`, and resolved with
well-known/SRV. A `200` retires only PDUs whose response entry has no `error`;
400/413 batches split in half; other failures back off exponentially, capped
at ten attempts. Only the placement drains room rows; user-shard rows are
device-list pokes. Device key changes and deletions poke every remote server
sharing a room with the user; inbound pokes update the remote device cache and
drop older stream ids. The outbox is at-least-once and duplicates are harmless
by event id.

## Consequences

- A region outage still returns 502; no fence takeover.
- The key cache is in etcd, so every edge/process shares the same bounded
  entry and a key-fetch storm cannot be multiplied by edges.
- The endpoint table is hand-mounted on the directory service; the C/S catalog
  remains C/S-only.
- `old_verify_keys` authenticate events, never HTTP requests.
