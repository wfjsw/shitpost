# Clustering foundation

Status: **proposed**, not implemented. Federation is built on top of this, not
before it. `docs/ARCHITECTURE.md` describes the single-region contract; this
file describes the multi-region one and where it bends that contract.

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
- Each region has its own durable SQL shard. A small global directory holds
  only placements (`user → home`, `room → placement`, `alias → room`, fence)
  and the cluster-wide instance-id allocator. Media bytes live in a shared object
  store; nothing else is global.
- Any edge node accepts C/S and S2S. It authenticates, resolves placement,
  and forwards the request **verbatim** over mTLS to the home region's ingress.
  The home or placement is the only writer for its rows.
- The logical server has one federation key set, one external certificate and
  one key document. Every edge serves the same `/_matrix/key/v2/server`.
- Inbound S2S is routed to the room placement (room-scoped) or user home
  (user-scoped); it is not broadcast. Outbound S2S is signed by the room
  placement with the shared key.
- `/sync` fans in from the user home (private streams) and each room placement
  (room streams). Stream tokens are cluster tokens: a map of home-allocated
  writer positions. The existing multi-writer token shape is the seam.
- Moving a user copies private state and the membership projection, bumps the
  fence and switches the directory pointer. Rooms stay where they are; a moved
  user reaches them through the normal proxy path.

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
  read/write/state-resolution role.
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
`federation_key_path`. `server_name` stays the external name in every process.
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

## Placement, fencing and the directory

The directory is a small SQL database with a synchronous quorum (the same
Postgres/Patroni stack, separate database) or etcd. Rows:

- `user_home(user_id, region, node_hint, fence, state)`
- `room_placement(room_id, region, fence, state)`
- `alias_room(alias, room_id)`
- `token_home(token_hash, region)` for legacy tokens
- `stream_instance(name, id)` cluster-wide allocator

Every write request carries the fence it observed. The home rejects a write
whose fence is below its row (stale edge) and returns `409 M_CLUSTER_STALE`
with the current home; the edge refreshes and retries once. Fence increments
only on a home move or region failover.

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
the origin's keys, then:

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
all acknowledge and fails the whole otherwise. Duplicate PDU delivery across
retries is idempotent; EDUs are best-effort. A multi-user key query is fanned
out the same way and the response objects merged before relay. An incoming
`invite` to a local user is handled by the user home first, which assigns the
placement and forwards; `make_join` for an unknown room goes straight to the
hash fallback because the joining user may be remote.

### S2S outbound

Queued in the placement shard with destination, PDU/EDU set and next-attempt
time. The sender signs with the shared key, sets `origin` to `example.org`, signs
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
| server signing keys | secret manager / KMS, loaded by every node |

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
fans out to the homes of the user's joined rooms. A global index is a later
optimisation, not a dependency.

## Geo-discovery and routing

Both discovery documents are plain unauthenticated HTTP endpoints (HTTPS on
443 in production) on the external domain, served by every edge before
authentication:

`GET https://example.org/.well-known/matrix/client` →
`{"m.homeserver":{"base_url":"https://<nearest>.example.org"}}`
(`200`, `Content-Type: application/json`, `Access-Control-Allow-Origin: *`,
`Cache-Control: public, max-age=60`).

`GET https://example.org/.well-known/matrix/server` →
`{"m.server":"<nearest>.fed.example.org:8448"}` (`200`,
`Content-Type: application/json`, `Cache-Control: public, max-age=60`).

The **edge makes the geo decision** from its own region; GeoDNS/anycast only
delivers the well-known request to an edge. A static per-node document is
wrong: any edge must answer with the nearest region. The endpoints are edge
routes independent of the homeserver processes: they keep answering while the
local app, directory or shard is down. Both return 404 only when clustering is
disabled. DNS/SRV remain the fallback when `m.server` is absent. The
`/.well-known/matrix/client` response still honours the spec's 404-IGNORE
rule for clients.

[Federation delegation](https://spec.matrix.org/latest/server-server-api/#resolving-server-names)
semantics matter: the requester resolves and connects to the delegated host,
sends its `Host`, and validates its certificate. The
`origin`/`destination` **inside the signed request and the `X-Matrix` header
stay the pre-delegation server names** (`example.org`), per the server-server
spec. Ingress therefore verifies the signed `destination` against the external
`server_name`, never against the `Host` header. The delegated host is pure
transport; the shared external key and external identity still sign. Remote servers cache `m.server`; a moved
placement or home is still reachable because the old target proxies.

Clients cache `base_url` and remotes cache `m.server`, so steering is not
per-request. That is fine — old regions proxy to the current home/placement.
Failing over an edge is survivable for new discovery, not for a client or
remote holding its cache until TTL.

Certificates: `example.org` for client well-known and C/S, and
`*.example.org` / `*.fed.example.org` regional certificates for base URLs and
delegated federation ingresses.

## User migration

Trigger: cross-region activity score, e.g. ≥ 7 distinct days in 14, with a
72 h minimum and 30-day per-user cooldown. The same machinery serves an
operator-requested move.

State machine: `settled → moving → draining → settled(new)`.

1. Directory sets `moving` and bumps the fence at the current home.
2. Old home opens a write queue for the user (C/S proxied to it keeps working;
   writes append to the queue after copy starts).
3. Copy token rows, devices/keys/OTKs, to-device, account data, push
   rules/pushers, filters, receipts, profile, 3PIDs, external IDs, IdP groups,
   membership projection and sync positions to the target shard.
4. Replay the queue, set the directory pointer and node hint to the target,
   bump the fence, state `draining`.
5. Old home keeps answering fence-stale requests with a redirect for one
   token lifetime; target is now the placement.
6. After the drain window the old rows are deleted and state is `settled`.

Rollback before step 4 is: delete the target copy, bump the fence again and
reopen the old home; it never reuses the pre-move fence. The same token keeps
working throughout because token rows are followed by the
move; no re-login.

Rooms do not move. A moved user's room keys are still at the placement shards; their
`/sync` fans out to the old region. Rediscovery is optional: the old region
keeps proxying, so only latency suffers if the client never notices. A
`/sync` account-data extension can later tell clients the new base URL.

## Failure modes

| Failure | Behavior |
| --- | --- |
| one node down | region rendezvous remaps its users/rooms to healthy nodes; same shard |
| directory quorum unavailable | reads use cached placements within the 5 s TTL (then serve local homes only); remote writes fail closed |
| user home / room placement region down | requests fail `502 M_CLUSTER_UNAVAILABLE`; promote the sync standby, fence the old region, remap namespace |
| region partition from directory | minority region goes read-only; majority may fence and continue; old region drains |
| edge down | well-known/TTL and DNS shift traffic; in-flight requests and clients/remotes with a cached edge fail until retry |
| object store unavailable | media requests fail; event traffic continues |

Home/placement-region failover is a manual/automated runbook using synchronous or
near-synchronous shard replicas with a measured RPO. Without a promoted replica
the region's users stay down; that is explicit, not hidden behind retries.

## Security

- Internal hops authenticate node certificates. The bearer token is validated
  once at the user home; a hop to another home carries a signed, short-lived
  assertion bound to that request and user. `X-Forwarded-For` never decides
  authorization.
- Token prefix is a hint; only the token row decides identity.
- Fences stop a partitioned old home from committing after a move/failover.
- The federation key is one key id for the domain; `/key/v2/server` is served
  identically by every edge. Rotation publishes the new verify key at least
  one key-validity period before signing with it on every edge.
- The directory accepts writes only from cluster nodes; users cannot pin
  placements.
- Federation ingress keys are cached per origin with a bounded size; a miss
  triggers one key fetch, never an unbounded request per PDU.
- Remote rate limits are counters sharded by origin in the global ephemeral
  store, so an origin cannot multiply its budget by choosing edges.
- Media object URLs are hash-addressed but still go through the authenticated
  media route; quarantine metadata is checked at the edge serving the bytes.

## Code seams in this tree

- `Config`: add the fields above; keep `server_name` external. Fill
  `public_baseurl` in `discovery.rs`.
- New `shitpost-cluster` crate: directory client, placement, fence, proxy,
  ingress extractor. `ServiceState::handle` stays the local dispatch door; the
  edge builds a `Ctx` for its own region only and proxies instead of dispatch
  when the home is remote.
- `auth/login.rs`: `Session` and the token row gain `home_region`/`home_node`;
  token minting prefixes the region.
- `rooms.rs::generate_room_id` / `message.rs::build_pdu_json`: the placement
  is allocated first; the ID format follows the room version. v11 appends
  `:domain`; v12 has no domain, omits `room_id` from the create event, and
  uses the create event ID as the room ID. Today the helper always appends the
  domain and the PDU builder always inserts `room_id`, so the v12 create path
  is part of this work.
- `events`/`streams`: cluster-wide instance ids; sync token v2 with the
  membership projection position.
- `media`: S3-compatible backend behind the existing store trait; local path
  remains the dev default.
- Federation: new `/_matrix/federation/*` table served by every edge, shared
  key loader, verification cache, outbound queue table.

## Phases

0. **Seams, one region**: node_id/region config, directory schema, token
   prefixing, public base URL, key loader. Still one shard.
1. **Two regions, C/S only**: placement, edge proxy, user homes and room
   placements, sync fan-out, membership projection, object store. No
   federation yet.
2. **User migration**: state machine, queue/replay, fences, operator tool.
3. **Federation**: inbound routing/verbatim forward, outbound queue, shared key
   and key document, allowlists and remote rate limits.
4. **Failure hardening**: directory quorum, region failover, edge health,
   media/search/push distribution.
5. **Room migration** (separate design): DAG copy, state re-resolution, remote
   server key cache refresh.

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

## Open questions

- Region set stability and rebalancing weights (jump hash vs explicit table).
- Directory backend: Patroni Postgres vs etcd; both need an operational story.
- KMS signing vs mounted key; latency and blast radius.
- Data-residency constraints beyond "closest" (EU/US pinning).
- Whether room migration is needed in year one.
- Client re-discovery signal (extension vs push vs accepting the hop).
