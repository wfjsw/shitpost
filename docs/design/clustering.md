# Clustering foundation

Status: **implemented for v1**. With no cluster region the build behaves
exactly as the single-region contract in `docs/ARCHITECTURE.md`; when enabled,
`shitpost-cluster` holds the etcd placements, signer backends, health map,
placement cache and shared rate limiter, and `shitpost-edge` serves discovery,
the key document and the verbatim mTLS proxy. Token minting prefixes the user's
home region, and registration, guest, appservice, SCIM, IdP and admin-created
accounts are homed locally; room creation, invite, join and upgrade record a
placement. Sync fan-out and the membership projection, global
registration/appservice tables, media object storage, the outbound federation
queue, user migration and room copy/import are in the tree. Federation is
complete through v1.19, with RPO-gated physical-replica promotion.

## Decision summary

- One logical homeserver. `SHITPOST_SERVER_NAME` stays `example.org` on every
  node and every MXID/event keeps that name; room IDs keep it only where the
  room version has a domain. **Internal node domains are transport addresses,
  not Matrix identities.**
- A user has one **home region**. A room has one **local placement**: the
  region that holds this cluster's copy and routing for it. Matrix has no room
  home authority — room IDs are opaque, and a room version may omit the domain
  entirely (v1.16/v12), so the ID never decides placement. Where a domain is
  present it only names the allocating server to reduce namespace collisions,
  not availability. Both placements live in a strongly consistent directory
  with fencing versions.
- Each region has its own durable SQL shard. An **etcd** cluster holds only
  placements (`user → home`, `room → placement`, `alias → room`, fence),
  health leases and the cluster-wide instance-id allocator. Media bytes live
  in a shared object store; nothing else is global.
- Any edge node accepts C/S and S2S. It authenticates, resolves placement,
  and forwards the request **verbatim** over mTLS to the home region's ingress.
  The home or placement is the only writer for its rows.
- The logical server has one federation key set, one external certificate and
  one key document. Signing goes through an async `FederationSigner`; the
  implementations are a local pre-shared key, KMS/HSM, and a remote signer
  service. Every edge serves the same `/_matrix/key/v2/server`.
- Inbound S2S is routed to the room placement (room-scoped) or user home
  (user-scoped); it is not broadcast. Outbound S2S is signed by the room
  placement through the domain signer.
- `/sync` fans in from the user home (private streams) and each room placement
  (room streams). Stream tokens are cluster tokens: a map of home-allocated
  writer positions. The existing multi-writer token shape is the seam.
- Moving a user copies private state and the membership projection, bumps the
  fence and switches the directory pointer. Rooms stay where they are; a moved
  user reaches them through the normal proxy path.
- Room placements move only by an explicit copy operation, never as a side
  effect of user migration. A room copy is authoritative local state: the
  spec has no complete-room export, so the old placement is copied internally
  and S2S snapshots are verification/repair only.
- **Physical-replica failover.** `SHITPOST_CLUSTER_STANDBY_REGION` excludes a
  read-only target from new placements. `SHITPOST_CLUSTER_STANDBY_FOR` names
  its source and is required whenever the target is configured, on every
  clustered service. Only services whose own region is
  `SHITPOST_CLUSTER_STANDBY_REGION` run the promotion monitor. Once the source
  is unhealthy and replay lag is within
  `SHITPOST_CLUSTER_FAILOVER_MAX_RPO_MS`, a fenced promotion moves user, room
  and media placements to `draining`, calls `pg_promote`, rewrites token
  indices, then settles them. Mid-move placements fail closed.
- `/well-known` steers to the nearest **healthy** region with hysteresis; if
  none is healthy it returns the nearest and lets recovery catch up.
- Clients keep their base URL; the old region proxies forever after a move.
  There is no client re-discovery protocol in v1.
- Residency is closest-only: no hard pinning, and migration is always allowed.

## Why not internal domains and rewriting (#6)

The instinct — each node has `node-a.internal`, rewrite to `example.org` only
at the C/S and outgoing S2S edge — does not survive contact with event IDs.

Modern room versions derive the event ID from the redacted event itself
(`sender`, `room_id`, `state_key`, `content`, `prev_events`, …). An assertion
like `@alice:example.org` lives in all of those. If the stored event uses
`@alice:node-a.internal` and the outgoing copy is rewritten, its computed event
ID changes while `prev_events`/`auth_events` still name the old IDs. Inbound
remote events are worse: they were signed by their origin over the external
form, and we cannot re-sign them.

There are only two coherent variants if internal domains are used as Matrix
names:

1. **Store external everywhere and use internal domains only as addresses.**
   This is the recommendation: no rewrite at all.
2. Store internal names and dual-represent every event, re-mint IDs for the
   external projection, and keep an ID alias map for `prev_events`; then keep
   two canonical JSON forms and sign only the external one. Correct, but a
   large tax for zero protocol gain.

What internal domains *are* good for: mTLS identity, internal service
addresses, metrics labels, logs. What they must not be: `server_name` in
`@user`, `!room`, `#alias`, `origin`, `creator`, membership `state_key`,
`m.room.power_levels` maps, appservice namespaces or 3PID bindings.

Rewriting is also unnecessary for geo-steering. Clients and remote servers see
the external domain; the well-known documents select a region; the chosen
region proxies by directory lookup, so no name in any body changes.

If a future requirement forces per-node Matrix names, adopt variant 2 and
write it down as a replacement for this section, not as an edge rewrite.

## Room IDs are opaque; placement is ours

The [appendix](https://spec.matrix.org/latest/appendices/#room-ids) is explicit: when a room ID has a domain, that domain is "the
server name of the homeserver which created the room — it is only used to
reduce namespace collisions. There is no implication that the room in question
is still available at the corresponding homeserver." Since v1.16 the format
depends on the room version; v12 room IDs are the create event ID with `!`
instead of `$` and have **no domain at all**.

Consequences for this design:

- Never derive placement, routing or availability from a room ID.
- A placement row is written when the room is created here, or on first local
  invite/join for a remote room (`!domainless` IDs therefore work identically).
- The “creator server” is just whichever server minted the create event; in a
  cluster that happens to be our domain, on whichever node. It gets no special
  read/write/state-resolution role. Two nuances remain spec rules: a v11
  create's `room_id` domain must equal the sender's domain (all our nodes use
  `example.org`), and v12 gives the creator *user* infinite power level.
- Room IDs keep using `server_name` only where the selected room version
  requires it. The front door must not mint a v11-style ID for a v12 room.

## Topology

```mermaid
flowchart LR
  client[Clients] -->|well-known (HTTP), example.org| edgeA[Edge · fra1]
  remote[Remote servers] -->|well-known (HTTP), example.org| edgeA
  remote --> edgeB[Edge · iad1]
  edgeA -->|mTLS, verbatim| homeA[User home fra1<br/>room placement fra1]
  edgeA -->|mTLS, verbatim| homeB[User home iad1<br/>room placement iad1]
  edgeB --> homeA
  edgeB --> homeB
  homeA --> shardA[(SQL shard fra1)]
  homeB --> shardB[(SQL shard iad1)]
  homeA --> dir[(Directory<br/>quorum)]
  homeB --> dir
  homeA --> obj[(Object store)]
  homeB --> obj
```

Regions are failure and placement units. Nodes inside a region are
interchangeable; a user's **node** affinity is only a locality hint and can be
remapped inside the region without migration.

## Names and configuration

| Name | Scope | Appears in |
| --- | --- | --- |
| `example.org` | logical server | every MXID, alias, event `origin`, federation signatures; room IDs only where the room version has a domain |
| `fra1`, `iad1` | region | directory, shard URL, token prefix, DB rows |
| `fra1-node-3` | node | mTLS cert SAN, metrics, logs, internal routes |
| `https://fra1.example.org` | regional client base URL | `m.homeserver.base_url` |
| `fra1.fed.example.org:8448` | regional federation ingress | `m.server` |

New `Config` fields: `node_id`, `region`, `cluster_directory_url`,
`cluster_peer_ca`, `public_base_url` (this node's regional base URL),
`federation_signer`, `federation_signer_file`, `federation_signer_kms_key_id`,
`federation_signer_remote_url`, `federation_signer_remote_ca`.
`server_name` stays the external name in every process.
`public_base_url` is also the missing knob in `discovery.rs::public_baseurl`.

TLS: an external certificate for `example.org` on every edge, plus regional
certificates for `*.example.org` / `*.fed.example.org` where a base URL or
delegated federation target needs them. Internal links use a private CA and
per-node client certificates; a node identity is `(region, node_id)`, not a
Matrix name.

Minted bearer tokens become `<kind>_<region>_<random>` (`syt` access, `syr`
refresh, `syl` login; the prefix is a routing hint, never trusted for
identity). A tampered prefix costs a redirect, not a bypass. Operator-provided
appservice tokens are registered in the directory when the appservice is
configured. Legacy unprefixed tokens resolve through the directory's
token-hash index.

## Federation signing

Signing is an async backend interface, not a mandatory key file:

```rust
trait FederationSigner {
    async fn sign(&self, bytes: &[u8]) -> Result<Signature>; // key id + signature
    async fn key_document(&self) -> Result<KeyDocument>;      // signed verify/old keys
    async fn rotate(&self) -> Result<Rotation>;
}
```

- `file`: local pre-shared ed25519 key from a secret mount; signs in-process.
- `kms`: asymmetric Sign call against KMS/HSM; the private key never enters a
  node.
- `remote`: internal mTLS signer service with the same trait; the key lives in
  one process.

`SHITPOST_FEDERATION_SIGNER=file|kms|remote` selects the backend; the backend
owns the key id.
Every node points at the same identity and key set. Edges cache the signed
`/_matrix/key/v2/server` document for 5 minutes; the body is identical
everywhere, carries the external `server_name`, and uses a `valid_until_ts` no
more than 7 days out. Rotation adds the new verify key, waits at least a cache
window, switches signing, then keeps the old key only as `old_verify_keys`
(events only) until it expires. A signing failure fails inline federation
responses, but local event creation does not wait: queued PDUs are signed at
send time. Edges keep the last-known key document (up to its `valid_until_ts`)
so a signer outage does not also break remote key fetches. There is no
per-node fallback key.

## Placement, fencing and the directory

The directory is an etcd cluster: 3 or 5 members, client-certificate auth,
no application data, separate blast radius. Writes are CAS on the fence. Keys:

- `/placements/user/<user_id>` → `{region, node_hint, fence, state}`
- `/placements/room/<room_id>` → `{region, fence, state}`
- `/aliases/<alias>` → room ID
- `/tokens/<token_hash>` → region for legacy tokens
- `/stream-instances/<name>` → id (CAS allocation)
- `/media/<media_id>` → `{region, fence}` (download routing/quarantine)
- `/health/region/<region>/<observer>` → leases, TTL 10 s
- `/promotions/<source>` → `{target,state,rpo_ms,error,updated_at}`

Edges and region ingress watch health keys and keep an active-probe opinion.
A region is demoted after three failed 2 s probes and promoted after eight
successes; the current region is preferred while healthy (hysteresis).

Every write request carries the fence it observed. The target rejects a write
whose fence is below its row (stale edge) with a cluster-private namespaced
`409` errcode and the current placement; the edge refreshes and retries once.
The code never reaches clients in the normal path; if the retry fails, the
client gets the generic `502 M_UNKNOWN` and relies on the HTTP status. Fence increments only on a home/placement move and, from v2, on failover.

Room placement on create is allocated by load-aware jump consistent hash over
the healthy regions before the create event is minted; it does not depend on
the room ID. For an unknown room
(an invite or `make_join` for a remote room), the deterministic hash is the
fallback so the request is routable before any row exists; the row is inserted
on first local interest. The placement shard holds our copy of the room; every
participating server holds its own, and none is authoritative. A remote room's
placement is garbage-collected a retention period after the last local member
leaves and no local alias remains.

Node selection inside a region is rendezvous hashing over healthy nodes. Any
node can serve any row of its region shard; affinity is for cache locality and
user-scoped serialization, not correctness.

Caches of directory rows live at edges for at most 5 s and are fence-checked
on the response path; the directory, not the cache, is authoritative.

## Request routing

### C/S

1. Edge terminates TLS and extracts the bearer token.
2. Token prefix or directory lookup picks the **user home region**; the
   region ingress picks the node.
3. Edge forwards the original method, path, query and body over mTLS with
   `X-Shitpost-Fence`, `X-Shitpost-Origin-Node` and a fresh request ID. It
   does not parse or rewrite JSON.
4. The user home re-validates the token against its shard and serves
   user-scoped operations locally. Room-scoped operations are resolved to the
   **room placement** by the directory and proxied a second time with a signed
   internal session assertion (user, device, fence, request hash, 60 s TTL)
   over mTLS. The placement verifies the assertion and fence; it never sees
   the bearer token, so token rows stay on the user shard.
5. Local endpoints stay local: `/_matrix/client/versions`, `/.well-known/*`,
   public room directory reads, key/version documents.

Proxy contract: stream request and response bodies (media, `Range`,
`Content-Type`), hold `/sync` for its full long-poll timeout, propagate
cancellation, cap retries to idempotent verbs and txn-ID requests, and add
`X-Shitpost-Hop` so a misrouted request cannot loop.

Registration is served by the edge's region and homes the new user there.

### S2S inbound

Any edge may receive any request. It verifies the `X-Matrix` signature against
the origin's keys. The owning shard then enforces the room ACL before endpoint
work; the edge does not read room state. Routing:

- room-scoped, room exists locally (`/send`, `/state`, `/state_ids`,
  `/backfill`, `/event`, `/event_auth`, `/get_missing_events`,
  `/timestamp_to_event`, `/send_join`, `/send_leave`, `/send_knock`) → room
  home;
- invite/knock to a local user (`/invite`, `/make_knock`) → that **user
  home**, which assigns the placement and forwards;
- `make_join` and any other room path with no row → placement by hash fallback
  (the joining user may be remote);
- user-scoped (`/query/profile`, `/user/keys/*`, `/user/devices/*`,
  `/query/keys`, `/query/device_names`, 3PID lookups) → user home;
- alias (`/query/directory`), `/_matrix/federation/v1/version`,
  `/_matrix/key/v2/*` and `/.well-known/*` → served locally.

The body, URI and `Authorization` header are forwarded unchanged, because the
signature covers them. The target re-verifies (cheap) rather than trusting
the edge.
The response is relayed unchanged. Inbound transactions are acknowledged only
after the placement commits; dedupe is the existing `(origin, txn_id)` key, and
edge retries are therefore safe.

A transaction spanning homes is forwarded **unchanged** (same `txn_id`, same
body, same origin signature) to every distinct home in its room set. Each home
persists only its own rooms and acknowledges; the edge returns `200` only when
all acknowledge and fails the whole otherwise. The spec's 200 carries per-PDU
errors even when some PDUs fail, and those are relayed; only transport/5xx
failures fail the fan-out. Our PDU insert is idempotent by event ID and EDUs
are best-effort — cluster-local guarantees, not spec ones. A multi-user key
query is fanned out the same way and the response objects merged before relay.
An incoming `invite` is first checked to have a `state_key` on this server,
then handled by the user home, which assigns the placement and forwards;
`make_join` for an unknown room goes straight to the hash fallback because the
joining user may be remote.

### S2S outbound

Queued in the placement shard with destination, PDU/EDU set and next-attempt
time. The sender asks the domain signer, sets `origin` to `example.org`, signs
`destination` as the remote server name, and resolves the destination with
ordinary server discovery/SRV (the delegated host is only the transport
target, as on inbound). Retry/backoff is
per destination. Any node may run the sender, but only the placement drains
that room's queue.

## Data ownership

| Data | Home |
| --- | --- |
| access/refresh tokens, devices, E2EE keys and OTKs, to-device queue | user shard |
| account data, push rules, pushers, filters, receipts, read markers | user shard |
| profile, 3PIDs, external IDs, IdP groups | user shard |
| room events, state, extremities, auth chains, room stats | placement shard (our copy; no server is authoritative) |
| membership **projection** used by sync/visibility | user shard, fed from room placement |
| aliases, directory visibility, media ids | global directory / index |
| media bytes | object store (hash-addressed); metadata on uploader's shard |
| typing state | placement shard |
| presence | user shard |
| registration tokens, appservice registry and tokens | global directory |
| registration UIA, SSO/IdP login sessions | global ephemeral store (TTL) |
| registration/logout queues, federation outbox | room/user shard respectively |
| federation signing identity | signer backend (file, KMS or remote service), not a shard |

Membership is both: the placement shard stores the `m.room.member` events;
the user shard holds a projection so `/sync` and visibility need only
one local query. The placement emits projection changes on an internal stream;
consumers upsert idempotently by event ID. A join adds the room to the user's
sync fan-out before the join response returns.

`stream_positions` stays per shard, but instance ids come from the directory's
cluster-wide allocator so two shards cannot mint the same id. Sync tokens are
self-describing maps of `(stream, instance, position)`, including the
membership projection position; `/messages` tokens stay room-shard-local.

## Appservices and registration

An appservice is cluster-global: its `as_token`, namespaces and puppet roster
live in the directory (a small table), because any edge may be its ingress.
The AS token resolves to `(as_id, home_region)`; its puppet requests then route
by the target user's home like any other C/S request. Registration tokens are
global for the same reason, so a token works at whichever edge the user lands
on; the created user is homed at that edge's region.

## Ephemeral, notify, push and media

Redis stays per region for local fan-in. Room-scoped ephemeral state (typing)
is written at the placement; presence is written at the user home. The
placement keeps internal fan-out subscriptions for the homes of joined members and
delivers wake-ups/EDUs over an at-least-once internal stream. A missing
internal stream degrades to the existing poll fallback — hints are never
authoritative. Push rows and pushers stay at the user home; the placement
enqueues a notification event to each joined member's home after commit.

Media upload registers `media_home(media_id, home, fence)` in the directory
before the bytes are acknowledged. A download resolves that index, gets bytes
from the object store at the nearest edge, and checks quarantine metadata at
the owning home (cached briefly). A media row follows the uploader on user
migration like other private state.

Search is a per-region OpenSearch index owned by the placement; a search query
fans out to the homes of the user's joined rooms. A global index is not
required; the per-region fan-out is authoritative.

## Geo-discovery and routing

Both discovery documents are plain unauthenticated HTTP endpoints (HTTPS on
443 in production) on the external domain, served by every edge before
authentication:

`GET https://example.org/.well-known/matrix/client` →
`{"m.homeserver":{"base_url":"https://<nearest>.example.org"}}`
(`200`, `Content-Type: application/json`, `Access-Control-Allow-Origin: *`,
`Cache-Control: public, max-age=300`).

`GET https://example.org/.well-known/matrix/server` →
`{"m.server":"<nearest>.fed.example.org:8448"}` (`200`,
`Content-Type: application/json`, `Cache-Control: public, max-age=300`).

The **edge makes the geo decision** from its own region; GeoDNS/anycast only
delivers the well-known request to an edge. A static per-node document is
wrong: any edge must answer with the nearest region. The endpoints are edge
routes independent of the homeserver processes: they keep answering while the
local app, directory or shard is down. They return the nearest **healthy**
region from the edge's health map and hysteresis; only when no region is
healthy do they fall back to the nearest. We return 404 when clustering is
disabled (clients IGNORE it; federation falls through to SRV). DNS/SRV remain
the fallback when `m.server` is absent; server-side 30x redirects are followed
and a failed well-known is cached for at most an hour. Both documents use
`max-age=300` (errors 60 s): the spec recommends 24 h/48 h for the federation
document, but health steering without region failover needs faster repair.
Client-document caching is unspecified by the spec and wholly ours.

[Federation delegation](https://spec.matrix.org/latest/server-server-api/#resolving-server-names)
semantics matter: the requester resolves and connects to the delegated host,
sends its `Host`, and validates its certificate. The
`origin`/`destination` **inside the signed request and the `X-Matrix` header
stay the pre-delegation server names** (`example.org`), per the server-server
spec. Ingress therefore verifies the signed `destination` against the external
`server_name`, never against the `Host` header. The ingress is private: the
edge is the only public federation listener, so verification and rate limits
cannot be bypassed. The delegated host is pure transport; the shared external key and external identity still sign. Remote servers cache `m.server`; a moved
placement or home is still reachable because the old target proxies.

Auto-discovery is only required at login; clients typically keep `base_url`
for the session and the spec mandates no TTL. Remotes cache `m.server` for the
cache lifetime. Steering is therefore not per-request, which is fine — old
regions proxy to the current home/placement. Failing over an edge is
survivable for new discovery, not for a client or remote holding its cache
until TTL.

Certificates: `example.org` for client well-known and C/S, and
`*.example.org` / `*.fed.example.org` regional certificates for base URLs and
delegated federation ingresses.

## User migration

Residency is **closest-only**: no hard pinning. A user can move even if the
destination is farther than the current region; the operator can force it.

Trigger: cross-region activity score, e.g. ≥ 7 distinct days in 14, with a
72 h minimum and 30-day per-user cooldown. The same machinery serves an
operator-requested move.

State machine: `settled → moving → draining → settled(new)`.

1. Directory sets `moving` and bumps the fence at the current home.
2. Old home opens a write queue for the user (C/S proxied to it keeps working;
   writes append to the queue after copy starts).
3. Copy token rows, devices/keys/OTKs, to-device, account data, push
   rules/pushers, filters, receipts, profile, 3PIDs, external IDs, IdP groups,
   membership projection, sync positions and media placements to the target
   shard. Media placement switches move the directory index and restore the
   token index on rollback.
4. Replay the queue, set the directory pointer and node hint to the target,
   bump the fence, state `draining`. If replay fails the source rows are kept;
   GC never deletes them on the strength of the pointer alone.
5. Old home keeps answering fence-stale requests with a redirect for one
   token lifetime; target is now the placement.
6. After the drain window the old rows are deleted and state is `settled`.

Rollback before step 4 is: delete the target copy, bump the fence again and
reopen the old home; it never reuses the pre-move fence. The same token keeps
working throughout because token rows are followed by the
move; no re-login.

Rooms do not move on a user move. A moved user's room keys are still at the
placement shards; their `/sync` fans out to the old region. Clients keep the
old `base_url` and the old region proxies indefinitely, so a client that never
re-discovers only pays latency. There is no re-discovery protocol in v1.

## Room placement migration

The spec has **no complete-room export**. Research summary:

- [`/backfill`](https://spec.matrix.org/latest/server-server-api/#get_matrixfederationv1backfillroomid)
  is a sliding window; a resident may not have history from before it joined,
  and the response is limited by `limit`.
- [`/get_missing_events`](https://spec.matrix.org/latest/server-server-api/#post_matrixfederationv1get_missing_eventsroomid)
  is a bounded breadth-first walk of `prev_events` (default limit 10) for
  events the caller already knows it lacks.
- [`/state/{roomId}?event_id=`](https://spec.matrix.org/latest/server-server-api/#get_matrixfederationv1stateroomid),
  [`/state_ids/…`](https://spec.matrix.org/latest/server-server-api/#get_matrixfederationv1state_idsroomid)
  and [`/event_auth/…`](https://spec.matrix.org/latest/server-server-api/#get_matrixfederationv1event_authroomideventid)
  give the current state snapshot and its auth chain, but not history.
- [`/send_join`](https://spec.matrix.org/latest/server-server-api/#put_matrixfederationv2send_joinroomideventid)
  returns state and auth chain, but is a join handshake; for an existing server
  the state endpoints are the equivalent.

So S2S can reconstruct **current state + auth chain** and fill some gaps, but
cannot guarantee full DAG history. The reliable operation is our own copy from
the current placement; S2S is verification/repair, and the only bootstrap if
the old placement is lost.

State machine: `settled → moving → copying → draining → settled(new)`;
re-running a move is allowed, and rollback is before the switch. Events are
immutable and already signed by their origins, so a copy never re-signs an
event except for local events created after the switch.

1. Directory sets `moving` and bumps the fence. The old placement keeps
   serving C/S and S2S. No second delta queue is required: repeated copies and
   the final switch snapshot observe those writes directly.
2. Export, in a repeatable-read transaction: room row/version, every event in
   source stream order, current state, extremities, auth chains, room stats,
   placement-owned push/report/thread projections, federation outbox and
   stream positions. Internal snapshot API, not SQL access; one snapshot
   generation per dump so rows cannot mix generations.
3. Import and verify: recompute event hashes/IDs, verify every local and remote
   origin signature, take `state_ids` at the latest event from the old
   placement or a resident and compare the state set; repair missing prev/auth
   events with `get_missing_events`/`state`/`event_auth`/`backfill`. Record any
   irreparable history gap in room metadata. The gap is repairable through the
   internal repair route: `state_ids`/`state`/`event_auth` from a resident,
   then backfill, without claiming completeness until the missing set closes.
4. Restore the final snapshot, compare the switch CAS on the observed fence,
   set the directory pointer, bump the fence, state `draining`. Compare the
   source stream watermark across the final copy; a change records
   `history_gap`. The old placement proxies C/S and forwards any S2S that
   still arrives; remote servers never change their target because only the
   domain is federated. Switch is idempotent, so a retry does not double-bump.
5. Keep both copies in `done` as an operator-held drain window. Before
   `finish`, merge a fresh source snapshot if a gap was recorded; existing
   target rows win so post-switch writes survive. Settle the target, then GC
   the old copy with the idempotent source-row delete. Placement GC skips any
   placement in `moving` or `draining`.

Rollback before step 4 clears the target and bumps the fence again. After the
switch, finish the move (or start a new move back) rather than rewriting target
history with a rollback. If the old placement is lost, bootstrap from a
resident via `state_ids`/`state`/`event_auth` plus backfill: current state and
auth chain are exact where a resident has them, history may be partial, and
the gap is recorded rather than claimed complete. Room placement moves are
load/rebalance/operator-driven, not a consequence of user migration.

## Failure modes

| Failure | Behavior |
| --- | --- |
| one node down | region rendezvous remaps its users/rooms to healthy nodes; same shard |
| directory quorum unavailable | reads use the bounded placement cache while fresh, then its stale value; newly placed writes fail closed |
| user home / room placement region down | static health becomes `503`; after hysteresis an RPO-gated promotion moves placements to the configured physical replica and rewrites token indices. Without a standby, requests fail `502 M_UNKNOWN` until the region returns |
| region partition from directory | minority region serves local traffic but cannot write placements; majority continues; no fence takeover in v1 |
| edge down | well-known/TTL and DNS shift traffic; in-flight requests and clients/remotes with a cached edge fail until retry |
| object store unavailable | media requests fail; event traffic continues |

Without a configured standby, a region outage remains an outage. With one,
the target is a physical PostgreSQL replica: placement fences stop the old
writer, replay lag bounds RPO, and the promotion journal resumes partial
transitions. The old primary must be rebuilt as a replica before failback;
there is no mythical lossless rollback to stale rows.

## Observability

Every edge and directory exposes `/metrics`. The edge publishes verified,
rejected and rate-limited federation counters plus the local region health and
promotion gauges. The directory publishes outbox backlog, oldest-row age,
sent/failed counters and the same cluster gauges. Services initialise tracing
once; federation drain, promotion and media placement carry debug spans.

`operations/alerts/shitpost.rules.yaml` ships the scrape-side rules: unhealthy
regions, a stuck promotion, outbox backlog or age, a high rejection ratio and
edge/directory scrape loss. The e2e health, directory-outage and promotion
drills exercise the failure paths those rules observe.

## Security

- Internal hops authenticate node certificates. The bearer token is validated
  once at the user home; a hop to another home carries a signed, short-lived
  assertion bound to that request and user. `X-Forwarded-For` never decides
  authorization.
- Token prefix is a hint; only the token row decides identity.
- Fences stop a partitioned old home from committing after a move (and after a
  failover). Health leases expire after 10 s; placement changes, not probe
  cadence, use CAS so an expired owner cannot revive an old placement.
- The federation identity is one key set for the domain behind the signer;
  `/key/v2/server` is served identically by every edge (multiple hosts for one
  name is permitted but not discussed by the spec). `valid_until_ts` is capped
  at 7 days, and `old_verify_keys` cover events only. Rotation is the signer's
  job and follows the cache window in "Federation signing".
- The directory accepts writes only from cluster nodes; users cannot pin
  placements.
- Federation ingress keys use a 1,024-entry, oldest-expiry cache; rate-limit
  windows use a separate 4,096-entry namespace. Expired entries are pruned on
  write. A miss triggers one coalesced key fetch, never an unbounded request
  per PDU.
- Remote rate limits are counters sharded by origin in the global ephemeral
  store, so an origin cannot multiply its budget by choosing edges.
- Media object URLs are hash-addressed but still go through the authenticated
  media route; quarantine metadata is checked at the edge serving the bytes.

## Code seams in this tree

- `Config`: add the fields above; keep `server_name` external. Fill
  `public_baseurl` in `discovery.rs`.
- New `shitpost-cluster` crate: etcd client, placement, fence, proxy, health
  map, room export/import, ingress extractor. `ServiceState::handle` stays the
  local dispatch door; the edge builds a `Ctx` for its own region only and
  proxies instead of dispatch when the home is remote.
- `FederationSigner` trait (cluster or core) with `file`, `kms` and `remote`
  implementations; edges and the outbound sender take it from `Ctx`.
- `auth/login.rs`: `Session` and the token row gain `home_region`/`home_node`;
  token minting prefixes the region.
- `rooms.rs::generate_room_id` / `message.rs::build_pdu_json`: the placement
  is allocated first; the ID format follows the room version. v11 appends
  `:domain` (which must equal the create sender's domain); v12 has no domain,
  omits `room_id` from the create event only, and uses the **reference hash of
  the redacted create event** (URL-safe unpadded Base64) with `!` as the room
  ID. Today the helper always appends the
  domain and the PDU builder always inserts `room_id`, so the v12 create path
  is part of this work.
- `events`/`streams`: cluster-wide instance ids; sync token v2 with the
  membership projection position.
- `media`: S3-compatible backend behind the existing store trait; local path
  remains the dev default.
- Federation: new `/_matrix/federation/*` table served by every edge,
  signer-backed key document, verification cache, outbound queue table.

## Phases

0. **Seams, one region** — done: node_id/region config, etcd schema, signer
   trait and file backend, token prefixing, public base URL. This phase ran on
   one shard before regions were enabled.
1. **Two regions, C/S only** — done: placement, edge proxy, health map, user
   homes, room placements, sync fan-out, membership projection and object store.
2. **User migration** — done: state machine, queue/replay, fences, operator
   tool.
3. **Federation** — done: v1.19 inbound and outbound contracts, verification,
   keys/notary, discovery, transactions with dedupe/fan-out and limits,
   state/backfill, joins/invites/leaves/knocks, ACL/policy, media, public
   rooms/hierarchy/OpenID/third-party, allowlists, shared rate limits, outbox,
   remote device-list pokes and S2S e2e.
4. **Room placement migration** — done: fenced start/copy/switch/finish/
   rollback, id-remapping internal snapshot, state/signature verification and
   `history_gap`; see `adr-room-migration.md`.
5. **Failure hardening** — done: `/metrics` and alert rules on edge/directory,
   region, directory-outage and etcd-quorum drills, plus physical-replica
   promotion with RPO gating and an explicit failback path.

## Rejected alternatives

- **Single global database now.** Simplest, but every write pays a
  cross-region RTT and the shard seam is deferred until a painful rewrite.
  Acceptable as a phase-0 shortcut only if the directory/placement API exists
  from day one so rows can be moved later.
- **Multi-master writes per region.** Requires conflict resolution for room
  DAGs, stream positions and E2EE device lists; Synapse semantics assume one
  writer per stream.
- **Per-node Matrix domains** (see above).
- **Broadcasting inbound S2S.** Every node would need full room state and auth
  chains, and ACK semantics become ambiguous.
- **Sticky DNS only, no proxy.** A travelling user or failed region breaks;
  there is no home to route to.
- **Moving rooms on user move.** The room DAG, remote caches and aliases are
  shared; user-private state is the tractable unit.
- **Rebuilding a room over remote S2S alone.** Backfill is best-effort and
  residents may lack pre-join history; current state can be fetched, full DAG
  history cannot. Own copy, S2S only to verify/repair.
- **A per-region signing key on each node.** The domain has one key document;
  a signer backend is the single holder.

## Limits and defaults

These are the current, tested values rather than open questions; change them
with an ADR when a real workload needs more.

- The region set is explicit configuration, normally three to five regions, one
  etcd member per region. Placement uses the hash row fallback; no jump-hash
  rebalance pass exists.
- Edges probe every 2 s and demote after three failures; promotion needs eight
  successes, with a 30 s opinion TTL across observers.
- A room copy is one repeatable-read whole-room snapshot. One move per room is
  active at a time; there is no global migration concurrency knob yet.
- Federation key cache entries cap at 48 h, negative lookups back off to 1 h,
  stale docs are rejected after 7 days and old signing keys remain valid for
  10 min.
- One standby target is configured; failback is manual after rebuilding the old
  primary as a replica. The default RPO gate is 1 s.
- The local region wins routing unless another healthy region is 50% and 10 ms
  closer. Five regions is the supported operating size.
