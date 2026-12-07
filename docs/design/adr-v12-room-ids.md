# ADR: room-v12 create IDs and create-event wire form

Status: accepted for implementation.

## Context

Room v12 makes the room ID the `m.room.create` event ID with the `!` sigil, and
forbids `room_id` on that event (spec v12, Event format + auth rule 1.2). The
event ID is the reference hash of the redacted event: redact, drop
`signatures`/`unsigned`, canonical JSON, SHA-256, URL-safe unpadded Base64,
prefix `$`. Room IDs inherit the same string with `!` (appendices, Room IDs).

The current create path mints `!<random>:server` before building anything
(`rooms.rs::generate_room_id`) and `build_pdu_json` always inserts `room_id`.
`AuthPdu::from_base` always exposes a room ID, so ruma would reject a v12
create. Client serialization returns stored create PDUs verbatim.

## Decisions

1. **ID before placement, after create content.** Resolve the room version,
   build the initial event list once with the final alias string and a pinned
   `origin_server_ts`, then for versions where
   `require_room_create_room_id == false` call
   `message::create_room_id(sender, create_content, ts, rules)`. It builds the
   create PDU with no `room_id`, adds the content hash, computes the reference
   hash and returns `!<hash>`.
2. **One builder, one hash.** `build_pdu_json` omits `room_id` exactly when the
   event is `m.room.create` with state key `""` and the version flag says so.
   `mint_event_id` keeps sharing that builder, so the event ID is `$` plus the
   same hash as the room ID.
3. **Pinned timestamp/content.** The event list and `origin_server_ts` are
   computed once and reused for the create request; the create event is not
   rebuilt from a new clock after the ID is known. Aliases are formatted
   (`#name:server`) before hashing; the DB association follows the final ID.
4. **Auth view.** `AuthPdu::from_base` takes the room-version rules and sets
   `room_id: None` for a v12 create. `EventBase.room_id` still carries the
   final ID for persistence and routing.
5. **Wire form.** Stored v12 create PDUs omit `room_id`. `wire_json_for`
   reinserts `room_id` derived from the event ID (`!` replacing `$`), matching
   MSC4291 serialization; `wire_json` already writes the accessor.
6. **v11 unchanged.** Versions with a required create `room_id` keep the random
   localpart + `:server_name`, the PDU field and the existing timestamp
   behavior.
7. **Upgrade uses the same path.** The replacement create content is built
   before ID allocation; the tombstone is still planned before the replacement
   is stored and persisted only after it exists.

## Consequences

- Room creation fails if the create content cannot be canonicalized/hashed.
- The alias is reserved only after hashing; an alias conflict still leaves the
  usual stored-room behavior after the ID exists.
- Federation/event-auth code must preserve the differential: v12 create has no
  room ID in storage, but every client and non-create event has one.

## Tests

- Build a v12 create PDU: no `room_id`, room ID is `!` + reference hash, event
  ID is `$` + the same hash; v11 keeps its field and domain.
- CreateRoom with `room_version: "12"`: domainless response ID, stored create
  JSON omits `room_id`, serialized create JSON restores it, auth passes.
- Existing v11 create/upgrade tests stay unchanged.

## Addendum: C/S room second hop and fences

- The edge still routes a C/S token to the **user home**. It additionally
  looks up the room row for room-scoped paths and forwards the row's fence.
- The user home validates the bearer token once, then room-scoped requests are
  proxied to the room placement with an internal assertion.
- Assertion claims: version, user, device, room, fence, method, path+query,
  SHA-256 body hash, origin node, issued-at, 60 s expiry. Canonical JSON signed
  by the `FederationSigner`; placement verifies before constructing `Session`.
- The bearer token is not forwarded on the second hop. The assertion header
  replaces it for handler authentication.
- A write whose fence is below the placement row gets a private
  `409 org.shitpost.stale_fence` with `X-Shitpost-Fence` and
  `X-Shitpost-Region`. The home refreshes the directory and retries once;
  another failure becomes `502 M_UNKNOWN`.
- `X-Shitpost-Hop` is added on the second hop; a request that arrives with a
  hop already set is not proxied again. The external front strips a
  client-supplied hop before the edge so only internal re-entry uses this
  branch. Origin node and request id are added by the edge for tracing.
- Retries are limited to idempotent verbs and txn-ID requests; bodies already
  collected at the service boundary are reused.

**Consequences:** token rows stay on the user shard; internal calls use the
service mTLS client. The assertion signer is the same identity key set, so a
signer outage blocks cross-region C/S room calls (local room calls continue).

## Addendum: edge transport, key cache and base URL

- `SHITPOST_EDGE_TLS=true` makes the edge serve TLS from the node certificate.
  With `peer_ca`, node client certificates are verified but unauthenticated
  clients stay allowed, so C/S clients without certs still connect. Forwarding
  to regional ingress keeps its mTLS identity.
- The key document is cached 5 minutes. A signer failure serves the cached
  document only while its `valid_until_ts` is still in the future; otherwise
  the edge answers 500.
- `SHITPOST_PUBLIC_BASE_URL` gates the app's `/.well-known/matrix/client`; it
  is normalized without a trailing slash and must be http(s). Clustered edges
  keep computing their own well-known from health, not this field.
- `rotate` returns fresh `KeyMaterial`; old verify keys remain configured for
  one cache window. KMS creates a new `ECC_NIST_EDWARDS25519` key; remote calls
  `POST /rotate`; file atomically replaces the PKCS#8 file.

## Review resolutions

- A stale fence from the edge is repaired by the user home before the second
  hop; only a stale assertion already at the placement returns the private
  409 payload.
- The assertion binds its destination region and the placement verifies it.
- Hop and origin headers survive re-entry; a re-entering edge routes straight
  to the placement.
- Edge TLS uses separate `SHITPOST_EDGE_CERT/_KEY`; node certs remain internal.
- The edge's client well-known prefers its configured `public_base_url`, then
  falls back to the region template.
- Key rotation has admin triggers: `POST /_shitpost/keys/rotate` publishes a
  key and clears the document cache; `POST /_shitpost/keys/activate` switches
  signing. Both require `X-Shitpost-Admin` matching
  `SHITPOST_EDGE_ADMIN_TOKEN`.

## Review resolutions II

- Assertions carry `iat` and are canonical JSON on both sign and verify.
- The second hop rebuilds the URI without `access_token`.
- Assertion auth is wired into directory, moderation and room-events wrappers.
- The edge prefers the token-hash index over the prefix, so a tampered prefix
  redirects to the row's region.
