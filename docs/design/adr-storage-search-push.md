# ADR: shared object store, placement search and wakeup streams

Status: accepted for implementation. Contract: `docs/design/clustering.md`
§"Media", §"Search", §"Ephemeral/push".

## Context

Media bytes are local files keyed by media ID. A download routed to another
region cannot read them. Search scans the user's home shard only. Typing,
receipts and push notifications never cross a region. The directory already
stores `/media/<id>` and can fence it.

## Decisions

### Object store

Add an `ObjectStore` trait: `put(key, bytes)`, `get(key)`, `delete(key)`,
`head`. Backends:

- `local`: current path, default for development.
- `s3`: S3-compatible endpoint, bucket, region and static/credential-chain
  auth from `SHITPOST_OBJECT_STORE_*`.

Objects are hash-addressed: `objects/<sha256[0..2]>/<sha256[2..4]>/<sha256>`.
Identical bytes share one object. `media.sha256` is the reference; upload
writes the object before the row, delete removes the row and only deletes the
object when no other uncompressed media row names the hash (or the GC does).

Thumbnails use the same store under `thumbnails/<sha256>/<width>x<height>`.
`media_store_path` stays the local backend root; directory routing is
independent of the backend.

Media index is written **before** bytes are acknowledged and fenced with the
uploader's placement. Download resolves `/media/<id>`; the edge routes to the
owning region. The owner checks the media row's `quarantined_by` before
serving bytes and returns 404 while quarantined. Moving the uploader fences the
index; GC deletes it after the uploader leaves.

### Search

Search index rows keep `room_id`, `event_id`, `stream_ordering`, the body and
sender, written by the placement in the persist transaction. Each room's index
belongs to the placement.

A user-home search joins the projection's joined rooms, groups them by
placement, and calls each placement over the internal mTLS hop with the room
fences. The placement runs its local index for those rooms and returns ranked
results plus the highest stream it saw. The home merges by rank/stream,
dedupes by event ID and applies the caller's limit. A placement timeout omits
that placement's section; the response says it was partial and the next search
retries.

### Ephemeral and push

Each placement has an internal at-least-once stream
`/stream-instances/wakeup-<region>`. After commit it append-only enqueues one
row per member home (typing, receipts, presence, push wakeup). Homes consume
from their position, apply idempotently by stream position + event ID, then
touch the local Redis hint. Hints stay non-authoritative; a missing stream or
hint falls back to polling.

Push rows and HTTP pushers stay at the user home. The placement only wakes the
home; the home builds notifications from its own state.

## Failure

Object store down: upload fails, existing media still reads if cached; events
continue. Search partial: omit the placement and mark partial. Wakeup loss:
poll fallback, never lost events (only latency). A moved room's fence rejects
writes; the consumer retries from its position.

## Tests

- Hash layout dedupes two identical uploads and deletes only the last ref.
- Local and S3 fake backends round-trip bytes and missing keys.
- Quarantined media 404s at the owner; unquarantine restores.
- Search merges two placements, dedupes, and a timeout marks partial.
- Wakeup consumer is idempotent and poll fallback recovers a missing stream.
