# ADR: C/S multi-region projection, sync fan-in and global sessions

Status: accepted for implementation. Contract: `docs/design/clustering.md`
§"Membership projection", §"Sync", §"Sessions".

## Context

`/sync`, visibility, event auth and push read only the local shard's
`local_current_membership`. A user whose home is in another region has no local
rows for a room placed here, so joins never appear and fan-out is incomplete.
UIAA and SSO sessions are shard rows; a continuation on another region is lost.

## Decisions

### Projection rows

New table `membership_projection`:

| column | notes |
|---|---|
| `event_id` | PRIMARY KEY; idempotent by event, never by user/room |
| `user_id`, `room_id` | lookup index |
| `membership` | `join`/`invite`/`leave`/`ban`/`knock` |
| `stream_ordering` | event order within the room |
| `projection_position` | per-room writer position, never reused |
| `event_json` | stripped member event for sync |
| `updated_ts` | local diagnosis only |

The placement region writes the row in the same transaction that persists the
member event and advances its projection stream. An older replayed event can
only replace the current row when its `stream_ordering` is greater. A join
commits before the join response; consumers therefore cannot see a room they
have not been told about.

### Internal stream

Every placement gets one internal at-least-once stream
`/stream-instances/projection-<region>`; member events are appended with the
projection position. The placement fans a changed member event to the user's
home (looked up in the directory, cached ≤5 s). Home consumes idempotently by
`event_id`, ignores positions at or below its stored position, and reconnects
from its position. A missing projection stream is repaired by an ordered
`/state`/`/event` read for that room.

### Sync and tokens

`StreamToken` gains a 14th `projection` writer slot; decoding accepts 13 fields
with projection zero and rejects 14-field tokens whose writer is unknown. The
user home merges local private streams with:
- the projection stream for every joined room, and
- the room event stream read from each room placement over the internal mTLS
  hop, with the room fence in the header.

v1 remote room sections deliberately use `since=None, full_state=true`: the
home room token comes from another shard's event sequence, so carrying it would
skip or replay events. Placement-local resume positions are the next
optimisation, not a correctness requirement.

Fan-in is by vector clock: a token element is satisfied only when every writer
in it reaches that position. The home never rewrites room events. A placement
failure leaves that room section omitted and the token behind; the next sync
retries. Room events are deduped by event ID across sources.

Visibility, event auth, push badge and joined-room lists read the projection,
not `local_current_membership`. Local room operations still use the shard's
local rows.

### Sessions

UIAA sessions, generic pagination sessions and IdP login sessions move to the
global ephemeral store keyed by an unguessable id with a TTL:

| key | TTL |
|---|---|
| `/uia/<session_id>` | existing UIAA expiry |
| `/idp/<session_id>` | 10 minutes |
| `/session/<session_id>` | endpoint-defined |

Stage results and `completed` flags live in the value; completed UIAA sessions
keep the same one-shot rewrite. The reaper runs from any region and releases
registration claims only for rows it deleted. A node restart loses nothing;
Redis loss is a login/pagination retry, never account loss.

Registration still homes the new user at the edge region; the edge records the
chosen region before UIAA starts and all continuations for that session run
there when the global store is unavailable.

## Failure

- Projection consumer retries forever; fenced writes reject a moved room.
- Sync fan-in partial failure returns a token that excludes the failed room
  stream, never a token claiming unread events.
- Directory outage fails new joins/sync fan-out, not local C/S reads.
- Ephemeral outage fails new UIAA/SSO starts and pagination continuations.

## Tests

- Older replay cannot overwrite a newer membership; duplicate event is a no-op.
- Join is visible in the next sync of a remote-home user before the join 200.
- Token decode accepts 13 and 14 fields; unknown projection writer is 400.
- Fan-in merges two placements and excludes a timed-out one from the token.
- UIAA/SSO continuation works from a different region and expires.
- Reaper double-pass releases a claim once.
