# Research: room placement migration

Status: implemented and hardened. Matrix v1.19; branch `master` at `563344416e`.

## Verdict

Rooms move by an explicit fenced operator action. The source placement remains
authoritative until the switch; the target receives an internal PostgreSQL
snapshot, remaps target-local IDs, verifies event IDs/signatures and current
state, then the directory CAS moves the placement to `draining(target)`.
`finish` repairs a recorded switch race, settles the target and deletes only
source rows. Matrix S2S has no complete-room export: it is verification/repair
or a partial bootstrap when the source is lost, never a promise of full DAG
history.

The happy path is already covered by the two-region e2e. Hardening preserves
source stream order (including negative backfill IDs), expands placement-owned
table coverage, remaps event/receipt/device/stats cursors through their proper
sequence domains, verifies local and remote signatures, and makes source-merge
repair idempotent. Merge reuses target stream IDs for events already present,
deduplicates state deltas and reports by natural identity, and resolves mutable
push/thread rows by persistence time. The e2e now locks the source event table
to force a final-snapshot write race, then checks gap repair, target-write
survival, reports, receipts, thread subscriptions, search references, stream
order and source GC.

The remaining limits are the single 64 MiB snapshot body and source-loss/S2S
bootstrap orchestration. The design's "delta outbox" prose is stale relative
to the accepted ADR: the implementation uses a final whole-room snapshot plus
a source-snapshot merge, with the `done` state acting as an operator-held
drain window.

## Control plane and fencing

- Admin routes: `/_shitpost/admin/rooms/{room}/move`,
  `/copy`, `/switch`, `/finish`, `/repair`, `/rollback`, guarded by server
  admin. `?region=` keeps post-switch calls routed to the source
  (`server/src/console/admin.rs`; `shitpost-edge/src/main.rs`).
- State machine: `settled(source) -> moving -> copying -> draining(target) ->
  settled(target)`. The source and target both keep a `room_migration` journal
  with source, target, state, fence, cutoff watermark, `history_gap` and error.
- `start` requires a healthy distinct target and a settled local placement,
  then CAS-bumps the fence to `moving`. `copy` is repeatable. `switch` takes a
  fresh snapshot before the CAS and resumes correctly after partial journal
  writes. `rollback` is pre-switch only; `finish` is idempotent after settlement
  or partial source deletion.
- Internal calls use a signed 60-second assertion bound to room, fence, target
  region, method, URI and body digest. The target rejects a stale fence. Bodies
  are currently capped at 64 MiB.
- The placement CAS is the routing switch. Remote servers continue to use the
  one external domain; no Matrix server-name rewrite occurs.

## Snapshot and ID ownership

`room_snapshot::dump` uses one PostgreSQL `REPEATABLE READ` transaction for all
rows, current-state IDs, the room stream watermark and sequence observations.
`restore` deletes the previous target copy, reallocates event stream ordering,
state-group IDs, auth-chain IDs, membership-projection positions,
receipt/account-data stream IDs, inserts in parent-before-child order, rewrites
outbox region, and verifies the restored state.

Event IDs are content-addressed and are not changed. Local IDs must be
reallocated on the target, not shifted by a constant: sequences make allocation
safe against other target rooms and concurrent writers.

Room-placement-owned rows include the room/DAG/state tables, extremities and
auth-chain indexes, push actions/summaries, reports, receipts, room account
data/tags, search, relations/threads/subscriptions and federation outbox.
User-home rows such as E2E room keys, global account data, projection/wakeup
consumer positions and sliding-sync connection state stay on user shards.

## Delta and repair model

There is no independent room delta-outbox table. `cutoff_stream` is currently
recorded but not consumed. Instead:

1. `copy` may run repeatedly while the source serves writes.
2. `switch` takes a final consistent snapshot and restores it before the CAS.
3. A source-watermark change across that final copy records `history_gap`.
   This is conservative: it can over-report, and a late stale-source write can
   require the same repair.
4. Before source deletion, `finish` merges a fresh source snapshot into the
   target. Existing target rows win, so post-switch target writes survive.
5. If the source is already gone, the gap remains explicit. S2S can reconstruct
   current state/auth chain and some history, but completeness is not claimed
   until the missing set closes.

This makes `done` the drain window: both copies remain available until the
operator retries repair/finish successfully. It is not a timed drain.

## Verified coverage

The full Docker e2e passes room create/seed, start/copy, pre/post-switch reads,
a post-switch write on the target, finish/source deletion and pre-switch
rollback. Unit tests cover restarting a finished move, rollback CAS handling,
post-switch rollback refusal, idempotent finish and retry after partial source
deletion. The same suite also exercises event ID/reference-hash compatibility
with outbound federation.

Not yet covered: a write racing the final snapshot, `history_gap` and repair,
snapshot ordering/remapping, push/report/thread restoration, corrupted local
signatures, repeated moves, and source-loss/S2S fallback.

## Gaps to close

### P1 — deterministic ordering and complete token remapping

Events are exported without `ORDER BY`, then zipped with consecutive target
stream IDs, so timeline order can change. `event_search.stream_ordering`,
`room_stats_earliest_token.token`, `current_state_events` and
`room_memberships.event_stream_ordering`, and `threads.stream_ordering` are
copied without remapping. Push summaries/actions and thread subscriptions add
more stream references when included.

Work: export events in source stream order and remap every event-stream token
through the same old-to-new map. Preserve topological ordering separately.

### P1 — snapshot table coverage

Push actions/summary, event/room reports, backward extremities, auth-chain
staging, partial-state rows, current-state delta bookkeeping,
`stream_ordering_to_exterm`, sticky events, delayed events, thread
subscriptions and the newer state-DAG tables are absent from the snapshot.
User-shard tables must not be copied indiscriminately.

Work: include every placement-owned room table, rewrite region-bearing rows,
and keep user-home consumer state out of the room snapshot.

### P1 — local events are not cryptographically verified

Remote senders use `FederationVerifier::verify_event`; a local sender currently
needs only a non-null `signatures` field. A malformed local signature can pass
import if its reference hash still matches.

Work: verify local signatures against the signer's current and retired verify
keys, using the same room-version redaction rules as federation.

### P1 — switch-race repair is unproven

The e2e does not force a write into the final-copy window, so `history_gap`,
source merge, target-write survival and finish-after-repair can regress without
a failing test. Repair verification compares state keys, not a closed missing
DAG set.

Work: drive a concurrent writer during switch, require a repaired gap when one
is observed, and prove both pre-switch and post-switch messages remain readable
before source deletion.

### P2 — large snapshots and source loss remain bounded but manual

The snapshot is one JSON body, not a paged API; rooms above 64 MiB cannot move.
When the source is lost, repair returns `source_available:false` and `finish`
continues to refuse settlement until an operator restores or bootstraps state.
S2S `state_ids`/`state`/`event_auth`/`get_missing_events`/`backfill` endpoints
exist, but repair does not yet orchestrate them.

### P2 — documentation drift

`clustering.md` still says every write appends a delta outbox and mentions
rollback after `draining`; the ADR and code use a final snapshot, explicit gap
repair and pre-switch rollback. The ADR's optional constant ID-gap wording also
predates sequence-based allocation.

## Non-goals

- No automatic room move on user migration.
- No internal Matrix domain or remote-server retargeting.
- No claim that S2S backfill reconstructs complete history.
- No timed automatic GC in place of idempotent operator `finish`.
