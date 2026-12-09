# ADR: Room placement migration

Status: accepted. Rooms move only by an explicit, fenced operator action.

## State machine

`settled(source) → moving → copying → draining(target) → settled(target)`.

- `start` requires the settled source, a healthy distinct target, and bumps
  the source fence into `moving`. The source keeps serving until the switch.
- `copy` dumps a PostgreSQL snapshot in deterministic source stream order:
  room, state groups, events/JSON/auth, extremities, current state,
  memberships, push/report/thread projections, stats and outbox. The target
  first deletes its previous copy, remaps every target-local id and every
  reference to one (event stream ordering, state group, auth chain, projection
  position), imports and verifies event ids, local and remote origin
  signatures, and the current state set.
- `switch` takes a final snapshot, updates the placement to the target in
  `draining`, then compares the source stream watermark. Writes that raced the
  copy set `history_gap` instead of being silently replayed over target writes.
  `done` retains both copies as an operator-held drain window.
- `finish` merges a fresh source snapshot when a gap is recorded, preserving
  post-switch target writes, settles the target and deletes only the source
  rows. `rollback` before the switch aborts the target and settles the source
  with a new fence.
- GC already skips non-settled placements.

## Rules

- The snapshot is an internal API, not SQL access; PostgreSQL is the reference
  backend. Every dump is one repeatable-read generation. The current transport
  is one JSON body capped at 64 MiB; larger rooms need paged transport before
  raising that bound.
- The target's local ids never collide with its own rooms: ids are allocated
  from target sequences inside the import transaction, event export order
  preserves timeline order, and every copied stream token is rewritten through
  the same map. Conflicts are checked by verifying the restored rows, not the
  snapshot.
- The move journal (`room_migration`) records source/target/fence/state/gap.
  Admin calls honor `?region=` so a move still reaches the source after routing
  changed.
- S2S is verification/repair; own copy remains primary and no complete DAG is
  claimed when the source is lost.
