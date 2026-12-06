# ADR: user migration state machine, queue and operator tool

Status: accepted. Contract: `docs/design/clustering.md` §"User migration".

## Context

User placement already has a fenced directory row, but nothing transitions it.
The user's private state and token rows live on the home shard. Rooms never
move; a moved user keeps reading room placements. Tokens must survive.

## Protocol

All transitions are fenced directory CAS writes. The current home is the old
region; the target is chosen explicitly.

1. **moving** — CAS old fence → fence+1, state `moving`. Only the old home may
   drive the move from here.
2. **queue** — create `user_move_queue` on the old home. C/S writes for the
   user are proxied to the old home as today and, after local commit, append a
   queue row `(seq, request_id, method, path, body, response_status)`.
   Reads stay local. A queue row is written only for mutating requests.
3. **snapshot** — operator triggers the target to pull a repeatable-read
   snapshot in batches. The copy set is:

   `users`, `profiles`, `access_tokens`, `refresh_tokens`, `devices`,
   `device_keys`, `one_time_keys`, `fallback_keys`, `to_device`,
   `account_data`, `room_account_data`, `push_rules`, `pushers`, `filters`,
   `receipts`, `threepids`, `user_threepids`, `external_ids`, IdP group links,
   `media` rows owned by the user, `membership_projection`, and the user's
   `stream_positions` rows.

   Rows are idempotent by primary key. The target records `copying` in its
   local journal; the directory stays `moving`.
4. **replay** — the target applies queue rows after the snapshot watermark in
   `seq` order through its normal handlers with a server assertion and
   `request_id` dedupe. Missing rows are retried; a moved room fence is
   repaired through the normal 409 path.
5. **switch** — one transaction on the target records the applied queue
   watermark, then CAS directory `moving → draining` at fence+1 with
   `region=target`. For every token of the user, update `/tokens/<hash>` to the
   target. The target is now authoritative.
6. **drain** — the old home answers any still-routed request with `307` to the
   target region for one token lifetime; after the drain window it deletes the
   copied rows (rooms stay). The journal then deletes the queue and marks the
   old placement absent.

Rollback is allowed only before step 5: delete the target snapshot, CAS
`moving → settled(old)` at fence+1, drop the queue. The pre-move fence is never
reused.

## Activity and operator tool

`user_region_activity(user_id, region, day)` is incremented by a background
aggregate of edge observations. A user is eligible after 72 h in the current
home, a 30-day cooldown, and ≥7 distinct days in another region over 14 days.
Closest-only is not enforced; the operator may force any target.

`POST /ui/migration/users/{user}` `{ "target": "region", "force": bool }`
returns `202 {move_id, state}`; `GET /ui/migration/users/{user}` returns state,
fence, progress and last error. Both are server-admin. Only one move per user.
The same endpoints drive a CLI script.

## Failure

Old home crash during `moving`: target or operator resumes from the journal and
queue watermark; a repeated transition is idempotent. Target crash: move stays
`moving`, old home keeps serving and queueing. Switch CAS loss: the target
re-reads the placement and retries once; a lost fence means another move won.
Queue overflow is a 507 on the C/S write, surfacing before the event commits.
Token-index update failure after the CAS is retried by every region's sweeper
from `access_tokens`; the directory placement is authoritative.

## Implementation notes

- `start` writes the journal before the CAS and deletes it if the CAS loses.
- The target synthesises its local journal from the fenced placement; a stale
  target journal is replaced, and a partially copied target is cleared before
  retry.
- The edge waits for the queue append before returning the client response.
  The source accepts appends while `draining` if its journal says it is the
  source; depth is capped at 10,000 with a 507.
- `switch`, `finish` and GC each replay the remaining queue on the target
  before the transition, clearing or deleting it. Acks use the highest applied
  `seq`, never a row count.
- Snapshot pages use a JSON document keyset cursor, not `OFFSET`.
- Copied surrogate ids are shifted past a 1,000,000 gap; the auth sequence is
  reserved before copying, and pusher/stream sequences are advanced after.
  Cross-signing rows get fresh target stream ids.
- Tokenless login and refresh are routed by the identifier or refresh-token
  index; registration stays on the serving edge.
- Queued paths drop `access_token` and replay with a bearer header; the edge
  strips a client-supplied `x-shitpost-replay`.
- Token indices are rewritten before the switch CAS; GC sweeps them again
  before deleting rows.
- Target replay/delete validate the fence and `moving`/`draining` side;
  rollback is refused once the placement is `draining`.
- GC skips settlement when replay or a real row delete fails.

## Tests

- Transition CAS and rollback never reuse a fence.
- Queue append/replay ordering and request-id dedupe.
- Snapshot copy of projection/tokens and token-index rewrite.
- Old-home 307 drain and post-window row deletion.
- Operator endpoint one-move guard and force.
- Crash/retry resume at moving/replay/switch.
