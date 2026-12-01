# 100k users: `/sync` and storage

Scope: one homeserver, 100k registered users, 16 service processes as split in
`docs/ARCHITECTURE.md`. This records the connection/QPS budget, the wake-up
design that makes long-poll affordable, and the storage work that keeps the
write path flat. Numbers are planning estimates, marked where they are assumed;
anything measured is marked measured.

## Budget

Assumptions (assumed, to be replaced with production telemetry):

| Input | Value |
|---|---|
| registered users | 100k |
| concurrently connected clients (2 devices each) | 20k sync waits |
| messages/day | 2M (20 per active user-day) |
| commits/s peak | 50 event commits + 200 typing/receipts |

`/sync` frontier reads, old design (500 ms poll per waiter):

| Quantity | Old | New |
|---|---|---|
| idle frontier reads/s (20k waits) | 40,000 | 4,000 (5 s ±20 % fallback) |
| reads per wake-up | 1 per 500 ms | 1 per hint (measured ≈1) |
| latency after a write | ≤500 ms | <100 ms (measured) |

DB pool: 16 processes × 8 connections = **128** backend connections
(`SHITPOST_DB_MAX_CONNECTIONS` default 8, clamp 1..=64; a busy `room-events` or
`sync` process raises its own). PostgreSQL's default `max_connections` is 100,
so the deployment either raises it or keeps the per-process default. Pool
`max_lifetime` 30 min, `idle_timeout` 10 min.

Redis: one `SUBSCRIBE` per process (16 persistent), one `PUBLISH` per committed
transaction (~50/s peak, not per row), plus the existing typing/presence keys.
A fan-out ring of 4096 payloads per process.

Disk/rows: see "Storage budget".

## The wake-up design

1. A writer **publishes the stream name** (`events`, `typing`, `receipts`,
   `account_data`) to the constant channel `shitpost:streams` **once per
   commit**, after the transaction commits, outside it. The publisher is
   detached; an error is logged and dropped.
2. Every process runs **one** subscriber task (`Notify::subscribe` starts it on
   first use) that reconnects with backoff (200 ms → 5 s) and forwards payloads
   into a process-local `tokio::sync::broadcast`.
3. A waiter subscribes **before** its first frontier read (closing the lost-
   wakeup window), reads the frontier once, then races `recv()` against a 5 s
   fallback sleep jittered ±20 %.
4. `Lagged` is handled as "maybe changed": re-read the frontier immediately.
   A closed hub, a missing Redis and an empty ring all behave the same way.

## Why the hint is not authoritative

* It is published **outside** the transaction, so a rollback after an early
  publish or a crash between commit and `PUBLISH` loses it. The transaction is
  the truth; the hint is only a timing signal.
* Pub/sub does not persist. A Redis restart, a failover, or the gap between
  subscribe and `SUBSCRIBE` losing messages is normal, not exceptional.
* The fan-out ring is finite; a slow waiter gets `Lagged`, not a payload.

Every one of those cases degrades to the **existing poll** — the fallback
deadline reads the frontier exactly the way the old loop did. Correctness never
depends on a hint; only latency does. With no Redis at all the wait loop runs
its old 500 ms interval unchanged (no hub, no wake-ups, same reads).

Measured: 200 concurrent waiters cost exactly one frontier read each per
published hint (`a_hint_costs_one_frontier_read_per_waiter`), and a hint wakes a
waiter in well under 100 ms (`a_publish_wakes_a_waiter_within_100ms`).

## Storage budget

Write volume at the assumptions above:

| Table | rows/day | notes |
|---|---|---|
| `events` + `event_json` | 2M each | TOAST: `event_json.json` is ~0.5–2 KB, filled per row |
| `event_push_actions` | ~20M | one row per notified user per event; the fan-out multiplier |
| `device_inbox` (to_device) | ~2M | per-device delivery |
| `receipts_linearized` | ~5M | one per read receipt |
| `presence_stream` | ~20M | one per presence change, pruned by Synapse rules |

Growth control:

* **Autovacuum**: `events`/`event_push_actions` are insert-heavy and need a
  per-table `autovacuum_vacuum_scale_factor` around 0.01 plus a lower
  `autovacuum_vacuum_cost_delay`; the default 20 % threshold never fires before
  bloat dominates. `event_push_actions` also needs `autovacuum_vacuum_cost_limit`
  raised so cleanups finish.
* **TOAST**: the `event_json` out-of-line body is the main bloat source. Monthly
  partitioning (below) plus `ALTER TABLE event_json SET (autovacuum_enabled =
  on)` keeps the pressure bounded until a cold-storage move.
* **Retention**: `events` keeps ~90 days hot. `event_push_actions` keeps 30 days
  (`repo::push` already has the delete-by-room path); `presence_stream` prunes
  on a schedule.
* **Media**: at 20 % of messages carrying a 200 KB image, media grows ~80 GB/day
  in `media`; object storage is the exit, not more rows in Postgres.

Indexes: `0850_scale_indexes.sql` adds `room_memberships(user_id, membership)`
and `device_lists_stream(user_id, stream_id)`; `device_inbox(device_id,
stream_id)` rides `1050_scale_indexes_inbox.sql` because that table is created
later. Everything else listed in the migration headers already existed under a
Synapse name. Bench
(`scale_bench_index_cost_and_benefit`) measures the write cost and read win on
the two hottest tables; measured numbers go below.

Measured (`scale_bench_index_cost_and_benefit`, SQLite in-memory, 10k rows,
200 timed reads of each query; single connection, so the write number is
pessimistic and the read number optimistic for PostgreSQL):

| indexes | insert | room page (50 rows) | push count |
|---|---|---|---|
| off | 261.4 µs/row | 2056 µs | (same loop) |
| on | 327.9 µs/row | 429 µs | (same loop) |

+25 % write cost for ~4.8× on the room page. The indexes above are the ones
`/sync` and `/notifications` hit per request; the insert cost is amortized by
`event_push_actions` bulk inserts (follow-up 6), which is why the trade is taken.

## Follow-ups (not done here)

| # | Item | Severity | Sketch |
|---|---|---|---|
| 1 | Pool sizing per process | High | env knobs exist; give `room-events`/`sync` 16–24 and cap the rest at 4; add a `SHITPOST_DB_POOL_GROUP` preset |
| 2 | Redis HA / failover | High | hints already degrade; the *typing/presence* keys do not — needs a sentinel/cluster URL, retry policy, and a Redis-down read path |
| 3 | Read-replica path for `/sync` | High | route `current_stream_token` reads to a replica; hints are per-process pub/sub, so replica lag only delays a hint, never correctness |
| 4 | `events` monthly partitioning | High | `PARTITION BY RANGE (origin_server_ts)`, monthly, `CREATE TABLE ... PARTITION OF` in a job; `event_json`/`event_edges` follow by `event_id` hash or partition |
| 5 | Batched stream-token reservation | Medium | reserve `stream_sequences` in blocks per process, advance `stream_positions` once per block; cuts row-lock contention on the allocator |
| 6 | Fan-out batch inserts | Medium | `COPY`/multi-row `INSERT` for `event_push_actions`, `device_inbox`, receipts instead of per-row inserts in the persist txn |
| 7 | Sync token compaction | Medium | 13 `_`-separated fields per token; drop the dead `groups_key` and encode the multi-writer vectors as deltas |
| 8 | Presence batching | Medium | coalesce presence writes per user over a short window instead of one row per flap |
| 9 | Hint payload filtering | Low | waiters currently re-read the whole frontier on any stream; filter by subscribed stream once the token carries per-stream vectors |
