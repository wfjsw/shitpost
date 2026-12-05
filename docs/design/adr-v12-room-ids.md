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
