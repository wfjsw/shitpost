# ADR: directory primitives for aliases, streams, media and global registries

Status: accepted for implementation. Contract: `docs/design/clustering.md`
§"Placement, fencing and the directory".

## Context

The directory currently stores users, rooms, legacy-token hints and health.
Aliases, stream-instance allocation, media routing, registration tokens and
the appservice registry still live in shard SQL, so they are invisible to edges
and cross-region callers. Room placement GC has no deletion API.

## Decisions

### Keys and values

| Key | Value | Write |
|---|---|---|
| `/aliases/<alias>` | room ID string | create-only CAS; delete compares the value |
| `/stream-instances/<name>` | random u64 | create-only CAS, return existing on conflict |
| `/media/<media_id>` | `Placement` JSON | create-only CAS; fenced updates/deletes |
| `/registrations/<token_hash>` | `{created_by, expiry, uses_allowed, pending, completed}` | create-only seed; CAS pending |
| `/appservices/<as_id>` | config JSON | admin/config replace |
| `/appservice-tokens/<token_hash>` | as_id | create/delete with the appservice row |

Aliases are global directory data; the shard `room_aliases` row remains the
display/canonical-alias copy. Alias reservation happens after the v12 ID is
known. Alias conflict follows normal stored-room behavior. A room placement is
deletable only after the last local alias and membership are gone.

Stream instance ids are random 64-bit values, not a global counter: tokens
only need uniqueness. The first allocator for a name wins; every process reads
the same id. `stream_positions` remains shard-local.

Media bytes use the object store; the directory carries only `{region, fence}`.
Upload inserts the index before acknowledging bytes. Download resolves the
index and reads quarantine on the owning home. Moving the uploader fences the
index with the user placement.

Registration tokens store only a SHA-256 hash. Validation is a directory read
with an SQL fallback for pre-cluster rows (the row is seeded create-only).
The pending/completed counters mirror the SQL columns and move by CAS; expiry
and allowance are checked inside the CAS. The created user homes at the edge's
region. A delete removes the key.

Appservices are global: token hash → as_id resolves first, then the registry
row supplies namespaces and the puppet roster. Puppet requests then route by
the puppet's user home. Neither token nor user route by the appservice's home.

### GC

`Directory::delete_*` uses fenced/value CAS so a move wins. A periodic job on
the owning region deletes settled room placements with no membership and no
alias after `room_gc_retention` (default 7 days), and settled media rows after
the uploader has left. `Placement.updated_at` carries the last write; pre-field
rows read as `0` and are eligible. Copying/moving/draining rows are skipped.
Deletion is retried on the next pass; the directory remains authoritative.
Registration claim release is also wired to the UIAA reaper.

### Failure

Directory outage fails alias creation, new registration-token checks,
appservice token resolution and media index writes, but existing room reads and
local C/S continue. Stream allocators cache the mapping for the process
lifetime only after a successful read.

## Tests

- Alias create/conflict/delete, wrong-value delete.
- Stream instance allocation is stable and unique per name.
- Media fence/U/D, stale fence leaves the row.
- Registration token expiry/uses, tombstones, and legacy SQL seeding.
- Appservice token resolution and startup import/delete.
- GC deletes only settled, unreferenced rows and skips moving rows.
- Edge alias, media and appservice-puppet routing.
