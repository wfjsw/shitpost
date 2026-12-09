# Architecture

`shitpost` implements the Matrix Client-Server API v1.19 and Server-Server API v1.19. The C/S surface is
the 166 OpenAPI operations in `specs/matrix-client-server/v1.19`; the structure follows Synapse, the
reference homeserver. Federation is first-class, and the selected MSC surfaces below are in scope.

This document is the contract between layers. Anything not derivable from the code is recorded here.

## Scope

In scope: the 166 client-server operations, the server-server API, and these MSC surfaces:
simplified sliding sync (MSC4186), delayed events including membership (MSC4140), dehydrated devices
(MSC3814), thread subscriptions (MSC4306), historical batch import (MSC2716), state DAGs
(MSC4242), sticky events (MSC4354), unredacted reads (MSC2815), relation filters (MSC3874),
related redactions (MSC3912), invite rules (MSC4155), and OAuth capabilities (MSC3861). CAS SSO is
supported alongside OIDC/SAML. Server notices and per-user experimental-feature overrides are supported. Federation
includes remote device keys, remote-alias membership, remote leave/reject/rescind and full appservice
ephemeral fan-out. Room versions 1–12 are accepted; v12 create PDUs derive their room id from the event id for federation state/event gates;
version 1 uses the implemented state-resolution v1 algorithm, 2+ use v2. Application-service URLs may
be `http` or `https`. UIAA offers terms, email, msisdn and SSO stages when their provider/config exists.
Auth authority applies account lock/expiry on every authenticated route; logout cascades device keys, to-device rows and pushers; refresh tokens are soft-logout 401s, login tokens report expiry/reuse, UIAA sessions are user-bound, device IDs cannot collide with cross-signing keys, and one-time-key uploads are capped. v12 treats creator/additional creators as implicit PL 100. Presence, user-directory search and filter timeline limits are configurable; local media negotiates `Accept`; appservices answer user-existence queries; browser CORS is enabled; key-backup, refresh and pusher writes are rate-limited; email pushers use SMTP. Canonical-alias state validates syntax and room ownership; notifications carry receipt-derived read flags; configured `allowed_local_3pids` returns `M_THREEPID_DENIED`; a missing OAuth issuer is `404 M_UNRECOGNIZED`. Sync supports `event_format=federation`, full account-data filtering, default-offline fanout presence and unbounded newly-joined membership walks; third-party lookups and unknown local report targets return 404. Only public receipts federate, in the v1.19 `user -> {data, event_ids}` EDU shape with non-resident origins ignored; notifications expose profile tags and tuple-ordered read state; related-by filters, recursive relations, thread-bundle participation, profile-update sync (MSC4429) and UIAA recaptcha/fallback web are supported; deleted backup versions remain readable and user-signature changes are streamed. Profile values validate MXC/timezone/JSON null and can require auth or shared rooms. Create overwrites creator/version, validates aliases, and upgrade re-points them atomically. One homeserver, many processes.

Out of scope: unlisted MSCs, Matrix 2.0 identity-model work, and future extensions with no implemented
surface. A missing key in `/versions` is the capability signal.

## The service decomposition

**This homeserver is a microservice system. Each service group is its own executable.** The grouping is
not an accident of the generator's output layout; it is the deployment topology, and the code has to be
written as though every other process on the box is a stranger.

`specs/matrix-client-server/v1.19/service-groups.toml` defines the 16 groups. Each group becomes one
binary in `operations/client-server/<group>/`, binding its own `SHITPOST_*_BIND` address and serving
only its own routes. The groups are the Synapse worker split at roughly the right joints: `sync` is its
own process, `room-events` (send/persist) is its own, `media`, `keys`, `push`, and so on.

```
   ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
   │ account     │ │ sync        │ │ room-events │   … 16 binaries
   │ :18000     │ │ :180xx     │ │ :180xx     │
   └──────┬──────┘ └──────┬──────┘ └──────┬──────┘
          │               │               │
          └───────────────┼───────────────┘
                          │  the only edges out of a process
          ┌───────────────┼───────────────┐
          │               │               │
      ┌───▼───┐      ┌────▼────┐     ┌────▼────┐
      │ SQL   │      │ Redis   │     │memcached│
      └───────┘      └─────────┘     └─────────┘
```

What that means concretely:

- **A binary may not call another binary.** There is no service-to-service RPC, no in-process "call the
  sync handler from the send handler". If an operation needs something another group knows, it reads
  the shared database. Anything else is a hidden shared-memory dependency wearing a socket. The one
  internal exception is the cluster ingress of `docs/design/clustering.md`: a request whose home is
  another region is forwarded verbatim over mTLS. C/S handlers may also make signed outbound federation
  requests; those leave the cluster rather than calling a sibling binary.
- **The three stores are the whole interconnect.** SQL is durable, Redis is temporary, memcached is a
  cache. All three are shared across every process, which is exactly why nothing in process memory is
  allowed to be load-bearing — see [The stateless contract](#the-stateless-contract).
- **Every stream is multi-writer.** Because `/sync`, `/messages`, and the senders all live in different
  processes, the id generators cannot be the in-memory counters Synapse uses for single-writer streams.
  See [Stream tokens](#stream-tokens).
- **A process can be restarted, scaled out, or killed mid-request** without the others noticing. There is
  no shared warm-up, no migration lock held in memory, and no "current user" ambient state.

Each binary gets its own `ServiceState`, its own `Ctx`, and its own dispatch table. Nothing is shared
except configuration shape and the store connections.

## Layering

```
operations/client-server/<group>/          generated: routing, triage, operation metadata
        |  ServiceState::handle
        v
crates/shitpost-server/                    Ctx, ServiceState, dispatch entry point
        |
crates/shitpost-handlers/                  domain business logic (one module per service group)
        |
        +-- crates/shitpost-data/          durable storage: schema, entities, repositories
        +-- crates/shitpost-ephemeral/     temporary storage: Redis
        +-- crates/shitpost-core/          config, errors, tokens, shared types
        +-- crates/shitpost-http/          HTTP lifecycle
        +-- crates/shitpost-access-token/  access-token issue/verify
```

`operations/` is regenerated by `tools/shitpost-spec-codegen`. Generated files keep to routing,
triage, and operation metadata. Hand adapters and extra routes live inside
`BEGIN HAND <name>` / `END HAND <name>` blocks, which the generator preserves byte-for-byte into
matching placeholders; there is no wholesale-loss path.

`crates/` follows Synapse's own cut:

| crate | Synapse |
| --- | --- |
| `shitpost-core` | `synapse/types`, `synapse/api/errors`, `synapse/api/filtering`, config |
| `shitpost-access-token` | `synapse/api/auth` access-token validation |
| `shitpost-data` | `synapse/storage` |
| `shitpost-ephemeral` | `synapse/replication`, `synapse/util/redis.py`, typing/presence state |
| `shitpost-handlers` | `synapse/handlers`, `synapse/push`, `synapse/rest/client` bodies |
| `shitpost-server` | `synapse/app`, `synapse/rest/client/_base` |
| `shitpost-http` | `synapse/http` |

### The stateless contract

**Operations are stateless. They run in different processes.**

This is not a style preference; it is the direct consequence of [the service decomposition](#the-service-decomposition).
Two requests from the same client may land in two different binaries, and a handler that remembers
anything is a handler that is wrong half the time.

An operation handler is a pure function of `(Ctx, request)`. Between requests it may not retain state in
process memory. There is no shared `HashMap`, no process-local cache, no in-process linearizer, and no
"current user" ambient state.

Concretely, this is what that forbids — and what Synapse does that we therefore must not copy:

| Synapse keeps in memory | what we do |
| --- | --- |
| `@cached` / `@cachedList` (LRU caches) | memcached — see [Storage tiers](#storage-tiers) |
| `util.Linearizer` (per-key in-process locks) | database transactions and unique constraints |
| `handlers/typing.py` `user_rooms` | Redis, with TTL |
| `handlers/presence.py` timers and live state | Redis, with TTL |
| `storage/util/id_generators.py` `IdGenerator` counters | database sequences / max-id allocation inside a transaction |
| `util/ratelimit.py` in-memory buckets | Redis, with TTL |

Durable state goes to the shared SQL database. Temporary state goes to Redis. Nothing is durable *and*
process-local, and nothing is temporary *and* in SQL.

Note the `IdGenerator` row above: Synapse's `IdGenerator` is a counter in process memory and is only
correct because a single worker owns the stream. `MultiWriterIdGenerator` is the durable version —
`stream_positions` in the database. We need the durable one.

This is why the code has no `pub struct ServiceState { caches: HashMap<...> }`. `Ctx` holds the things
that are external to the process: configuration, a database connection, a Redis pool.

`Ctx` is per-process and is built once at startup. It is the only thing a handler is handed besides the
request. Anything a handler needs and does not find in `Ctx` is something it has to go and read.

## Storage tiers

Three tiers, three rules. The rules matter more than the table.

| tier | store | holds | rule |
| --- | --- | --- | --- |
| durable | shared SQL database | everything Matrix treats as real | the only source of truth |
| temporary | Redis | typing, presence liveness, rate-limit buckets | TTL'd and recomputable |
| cache | memcached | `@cached`-equivalent lookups | recomputable and invalidated on write |

1. **SQL is the only source of truth.** Nothing outside the database is authoritative.
2. **Caches and temporary state must be recomputable.** Evicting a memcached entry or a Redis key
   costs a recomputation from SQL, never a loss of information.
3. **Invalidation is cross-process.** A write in one process must not leave another process holding a
   stale cache entry. There is no in-process invalidation path.

The default is to have no cache and to query the database. A cache is an optimization that is added
deliberately, with invalidation, where it is shown to matter. An uncached implementation that is
correct beats a cached one that is wrong.

Synapse's `@cached` is the same idea and the same invariant — its cache is never a source of truth and
is invalidated on write. What we cannot copy is the mechanism: an LRU dict and a `@cached` decorator
are per-process, so they leak. memcached is the cross-process equivalent.

## Durable storage

SeaORM over PostgreSQL, MySQL/MariaDB, or SQLite, selected by `SHITPOST_DATABASE_URL`. All processes
share one database.

- Schema lives in `crates/shitpost-data/src/migrations/`. One migration file per domain, numbered in
  fixed per-domain blocks so parallel work does not collide.
- Entities live in `crates/shitpost-data/src/entity/`, one module per table.
- Repositories are free functions taking `&impl ConnectionTrait` (or `&DatabaseTransaction`), not
  structs. There is no repository object holding state.
- Writes that need atomicity open a transaction explicitly. There is no hidden linearizer.

Repositories and entities live in the shared data crate, never in generated service crates.

## Temporary storage and caches

**Redis** (`SHITPOST_REDIS_URL`) holds state that is by nature temporary and recomputable:

- typing notifications (and their expiry),
- presence liveness (`last_active_ago` bookkeeping),
- rate-limit buckets.

`shitpost-ephemeral` wraps the pool with typed helpers and TTLs. It is the only module allowed to talk
to Redis.

**memcached** (`SHITPOST_MEMCACHED_URL`) holds `@cached`-equivalent lookups. Same rules as Redis:
recomputable, invalidated on write, never authoritative. `shitpost-ephemeral` is the only module
allowed to talk to memcached as well.

## Dispatch

Generated `operations/` route tables end in `ServiceState::handle`, which calls
`shitpost_handlers::dispatch`. Dispatch is a single `match` over the OpenAPI `operationId` and calls
one function per operation.

Dispatch is per-binary. Each of the 16 executables has its own route table and its own `match`, covering
exactly the operations in its service group. There is no fallthrough to "some other process knows this
operation" — an unknown `operationId` in a binary is a 501 from that binary.

Merged endpoints (`inviteUser`/`inviteBy3PID`, `getEvents`/`peekEvents`) are already triaged by the
generated code before dispatch; each `operationIds` slice dispatch sees is exactly one id.

Handler shape:

```rust
pub async fn handle(ctx: &Ctx, request: http::Request<Bytes>) -> Result<Response, ApiError>
```

Request bodies and query strings are parsed with ruma's `IncomingRequest` types
(`ruma::api::client::…::Request::try_from_http_request`), so request and response types come from
ruma rather than being hand-rolled. Media and redirect endpoints return `http::Response<Bytes>`
directly.

Three router tables live outside the generated catalog and are merged into
their binary's generated router: the SSO callback
(`authentication/src/callback.rs`, GET for OIDC and POST for SAML), the console
admin routes (`authentication/src/admin.rs`, `/_shitpost/admin/…`) and the SCIM
v2 provisioning server (`authentication/src/scim.rs`, `/scim/v2`). Regeneration
leaves all three alone; the admin routes are documented in `webui/README.md`.

## Errors

`ApiError` is `ruma::api::client::error::Error`, whose `ErrorKind` is the full Matrix errcode set
(`M_FORBIDDEN`, `M_UNKNOWN_TOKEN`, `M_LIMIT_EXCEEDED`, `M_NOT_FOUND`, UIAA, …) together with the
spec's extra fields (`soft_logout`, `retry_after_ms`, admin docs). There is no second error type.

Ruma's `ErrorKind::Unauthorized` carries `UiaaInfo` for user-interactive authentication.

## Authentication

Access tokens are opaque random strings. Verification is a lookup in the `access_tokens` table, which
is the authority — a token is valid iff its row exists and is not past its cutoff. `logout`,
`logout/all`, device deletion, and password change all revoke through that table.

`shitpost-access-token` owns issuance and verification. It must not invent a second token format.

Human login beyond a local password is provider work, never a second session
type:

- `m.login.password` first tries the configured LDAP directory
  (`idp/ldap.rs`) and otherwise checks the local hash. A successful bind maps
  the directory DN onto the account through `user_external_ids(ldap:<uri>, DN)`.
- OIDC (`idp/oidc.rs`) and SAML (`idp/saml.rs`) both end in the shared
  `resolve_account` / `reconcile_groups` / `finish_login`; they differ only in
  the protocol. With both LDAP and SAML configured the assertion's NameID is
  also looked up in the directory, so the SAML identity and password login
  share one account and one group set.
- SCIM (`idp/scim.rs`) is provisioning only: a dedicated bearer token, no
  session minting. `active=false` and `DELETE` deactivate and revoke tokens.

All of it is stateless: in-flight authorizations are `idp_sessions` rows,
metadata/discovery goes through the shared cache, and no provider holds state
in one process.

## Stream tokens

Synapse's stream token encoding is the wire format: `s{topo}_{stream}_{presence}_{account_data}_{receipt}_{push}_{to_device}_{device_list}`. Clients treat these as opaque; we match Synapse so
the fields compose the same way. Pagination tokens in `/messages` use the same encoding.

A stream token is a position in shared durable state, and it can be handed to any process. It is
therefore never a process-local counter: the multi-writer form records per-writer positions that are
allocated from the database, not from a `Cell<i64>` in somebody's address space.

## Configuration

Everything comes from `SHITPOST_*` environment variables via `Config::from_env`. `Config` is
constructed once per process and lives in `Ctx`. Sub-configs (`media`, `registration`, `turn`,
`ephemeral`) are plain structs.

Each of the 16 binaries binds its own `SHITPOST_<GROUP>_BIND` address and shares `SHITPOST_DATABASE_URL`
(and optionally `SHITPOST_REDIS_URL` / `SHITPOST_MEMCACHED_URL`) with the others. There is no
per-service configuration that changes what an operation is allowed to do — that would make two
processes disagree about the truth.

## Testing

- Unit tests for the hard algorithms (event auth, state resolution, redaction rules, push rules,
  stream tokens) with decision tables, including the cases Synapse's own tests cover.
- Integration tests against SQLite in-memory, exercising handlers through `dispatch` so that
  authentication, errors, and JSON shape are covered together.
- `cargo fmt --check`, `cargo check`, `cargo clippy -- -D warnings`, `cargo test` must pass.

## Naming and style

Repository layer free functions read like Synapse's storage methods (`get_room`, `persist_events`).
Domain modules use the service-group names, which is also where the operation IDs already cluster.
Match the surrounding comment density: explain decisions and contracts, not what the line does.