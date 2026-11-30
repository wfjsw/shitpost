-- 0700_streams: durable stream machinery for the `streams` domain.
--
-- Domain: streams (stream_positions, instance_map, cache_invalidation_stream_
-- by_instance, worker_locks, worker_read_write_locks, worker_read_write_locks_
-- mode) plus the extra table stream_sequences (impl-plan 'streams' entry:
-- rollback-safe per-stream allocator rows).
--
-- Synapse sources (see docs/design/schema-streams.json):
--   storage/schema/main/full_schemas/72/full.sql.postgres:84-96, 477-488,
--     830-834, 973-979, 1149-1150, 1228, 1271, 1297
--   storage/schema/main/delta/58/05cache_instance.sql.postgres
--   storage/schema/main/delta/58/18stream_positions.sql
--   storage/schema/main/delta/58/19instance_map.sql.postgres
--   storage/schema/main/delta/59/15locks.sql
--   storage/schema/main/delta/79/03_read_write_locks_triggers.sql.{postgres,sqlite}
--   storage/schema/main/delta/79/05_read_write_locks_triggers.sql.{postgres,sqlite}
--   storage/schema/main/delta/80/03_read_write_locks_triggers.sql.postgres
--   storage/schema/main/delta/80/04_read_write_locks_deadlock.sql.postgres
--   storage/util/id_generators.py (_update_stream_positions_table_txn:886-906)
--   storage/databases/main/{lock,cache,stream}.py
--
-- Portability choices (PostgreSQL is the reference backend; SQLite is what the
-- tests run; MySQL/MariaDB is best-effort):
--
--   * NO FOREIGN KEYS. Synapse's only FKs on these tables are the mutual
--     worker_read_write_locks <-> worker_read_write_locks_mode constraints
--     (delta/79/03), which are Postgres-only in spirit (the reverse one is
--     DEFERRABLE INITIALLY DEFERRED). Per docs/design/placement.json the
--     schema has NO FOREIGN KEYs at all; repo/streams.rs maintains the mode
--     row in the same transaction as the holder row instead, including the
--     delete-time token rematch of delta/80/04.
--
--   * Timestamps are BIGINT unix milliseconds (worker_locks.last_renewed_ts,
--     cache_invalidation_stream_by_instance.invalidation_ts). Never a
--     datetime type.
--
--   * Enumerations are TEXT columns; `write_lock` is BOOLEAN (SQLite stores
--     0/1, MySQL TINYINT(1), PG boolean) — no SQL ENUMs.
--
--   * PRIMARY KEYs match Synapse exactly: only instance_map has a real
--     PRIMARY KEY constraint (instance_id; delta/58/19 SERIAL PRIMARY KEY).
--     stream_positions, cache_invalidation_stream_by_instance, worker_locks,
--     worker_read_write_locks and worker_read_write_locks_mode are keyed by
--     UNIQUE indexes alone, as in Synapse. stream_sequences is our table and
--     takes stream_name PRIMARY KEY (impl-plan).
--
--   * instance_id is NOT a SERIAL / AUTO_INCREMENT: one DDL file cannot carry
--     all three autoincrement dialects, and the architecture substitutes
--     "DB sequence / max-id inside a transaction" for IdGenerator. repo::
--     streams::stream_positions::get_id_for_instance allocates ids from the
--     `instance_map_instance_id_seq` row of stream_sequences below (row lock
--     held for the allocating transaction; ids are never reused).
--
--   * Synapse backs MultiWriterIdGenerator with Postgres SEQUENCE objects
--     (cache_invalidation_stream_seq etc.). We do NOT create SEQUENCE
--     objects: every stream allocates from a row in stream_sequences with
--     `UPDATE stream_sequences SET last_id = last_id + n ...` inside the
--     caller's persist transaction (docs/design/RESOLVED.md multiwriter-gap-
--     skip). This file owns the TABLE and seeds only the sequences this
--     domain owns (cache_invalidation_stream_seq — the caches stream — and
--     instance_map_instance_id_seq). Sequences for events, events_backfill,
--     to_device, receipts, account_data, presence, push_rules, pushers,
--     device_lists, e2e_cross_signing, quarantined_media, ... are seeded (or
--     left to auto-create) by their OWNING stream domain's migration.
--
--   * cache_invalidation_stream_by_instance.keys is TEXT[] in Synapse. We
--     store a JSON array in a TEXT column (portable on all three backends);
--     repo/streams.rs serialises Vec<String> with serde_json. Values are a
--     flat list of strings (often themselves JSON-encoded tuple keys).
--
--   * Write-exclusivity of worker_read_write_locks is Synapse's partial
--     UNIQUE (lock_name, lock_key) WHERE write_lock (delta/79/03). Partial
--     indexes are NOT emitted here so this file runs verbatim on every
--     backend (the PostgreSQL-only branch is below in comments). The
--     repository enforces exclusivity for every backend by making the
--     worker_read_write_locks_mode upsert the serialization point of an
--     acquire (see repo/streams.rs): a write acquire only succeeds when it
--     inserts a fresh mode row. The rejected MySQL alternative (nullable
--     write_lock_marker with a full UNIQUE) is not needed for that.
--
--   * `keys` is a keyword on MySQL 8; quoted as needed there. It is fine
--     unquoted on PostgreSQL and SQLite, which is what this file targets.

-- One row per logical MultiWriterIdGenerator stream per writer instance: the
-- committed watermark of that writer. Updated only upward for positive
-- streams (backfill moves downward). Written in the SAME transaction as the
-- stream's rows so the position never advances past an unpersisted id.
CREATE TABLE stream_positions (
    stream_name TEXT NOT NULL,
    instance_name TEXT NOT NULL,
    stream_id BIGINT NOT NULL
);

CREATE UNIQUE INDEX stream_positions_idx ON stream_positions (stream_name, instance_name);

-- Immutable writer-name -> numeric-id mapping. Instance ids appear inside
-- multi-writer stream tokens as `{instance_id}.{pos}`, so a token minted by
-- one process must resolve on another: this table is the only place the
-- mapping lives (never process memory).
CREATE TABLE instance_map (
    instance_id BIGINT PRIMARY KEY,
    instance_name TEXT NOT NULL
);

CREATE UNIQUE INDEX instance_map_idx ON instance_map (instance_name);

-- Per-stream id allocator rows (our portable replacement for Synapse's
-- Postgres SEQUENCE objects). Allocation is
--   UPDATE stream_sequences SET last_id = last_id + n WHERE stream_name = ?
--   RETURNING last_id
-- inside the caller's persist transaction: the row lock serialises allocation
-- per stream, ids commit in allocation order, and a rollback gives the ids
-- back (no holes, no reservation table). Backfill allocates downward with the
-- same row lock (last_id decreases). See repo/streams.rs.
CREATE TABLE stream_sequences (
    stream_name TEXT PRIMARY KEY,
    last_id BIGINT NOT NULL
);

-- Sequences this domain owns.
INSERT INTO stream_sequences (stream_name, last_id) VALUES ('cache_invalidation_stream_seq', 0);
INSERT INTO stream_sequences (stream_name, last_id) VALUES ('instance_map_instance_id_seq', 0);

-- Durable cache-invalidation stream for cross-process memcached eviction
-- (the DB form of Synapse's CachesStream). Writers append rows in the same
-- transaction as the durable write that made the cache stale; readers drain
-- by stream_id and evict memcached. Rows are only ever cache hints, never
-- truth. Retention ~7d (see cache_invalidation::clean_up_cache_invalidations).
--
-- The predecessor table cache_invalidation_stream is NOT created: Synapse
-- dropped it in delta/59/05 ("no longer used").
CREATE TABLE cache_invalidation_stream_by_instance (
    stream_id BIGINT NOT NULL,
    instance_name TEXT NOT NULL,
    cache_func TEXT NOT NULL,
    -- JSON array of strings; NULL = invalidate everything for cache_func.
    keys TEXT,
    -- Wall-clock ms at invalidation time; retention only, never ordering.
    invalidation_ts BIGINT
);

CREATE UNIQUE INDEX cache_invalidation_stream_by_instance_id ON cache_invalidation_stream_by_instance (stream_id);
CREATE INDEX cache_invalidation_stream_by_instance_instance_index ON cache_invalidation_stream_by_instance (instance_name, stream_id);

-- Best-effort distributed mutex across the 16 binaries (Synapse
-- storage/databases/main/lock.py). Identifies a lock by (lock_name,
-- lock_key); holder is (instance_name, token) with a last_renewed_ts lease.
-- Advisory ONLY: correctness always comes from in-transaction row locks and
-- unique constraints. Stale rows (last_renewed_ts older than the 2 minute
-- timeout) are reaped; a stolen lease cannot commit a second critical
-- section. instance_name is debug-only and is never read back.
CREATE TABLE worker_locks (
    lock_name TEXT NOT NULL,
    lock_key TEXT NOT NULL,
    instance_name TEXT NOT NULL,
    token TEXT NOT NULL,
    last_renewed_ts BIGINT NOT NULL
);

CREATE UNIQUE INDEX worker_locks_key ON worker_locks (lock_name, lock_key);

-- Read/write distributed lock holders: many readers xor one writer per
-- (lock_name, lock_key). Acquire is one insert (a failure means the lock is
-- held), release is a delete of the token's row. Same advisory-only contract
-- as worker_locks. Synapse keeps this table in sync with
-- worker_read_write_locks_mode through plpgsql triggers (delta/79/03, 80/03,
-- 80/04); without FKs or triggers the repository does the same work in the
-- acquire/release/reap transactions.
CREATE TABLE worker_read_write_locks (
    lock_name TEXT NOT NULL,
    lock_key TEXT NOT NULL,
    instance_name TEXT NOT NULL,
    -- true = write lock, false = read lock.
    write_lock BOOLEAN NOT NULL,
    token TEXT NOT NULL,
    last_renewed_ts BIGINT NOT NULL
);

CREATE UNIQUE INDEX worker_read_write_locks_key ON worker_read_write_locks (lock_name, lock_key, token);

-- Write-exclusivity partial unique — PostgreSQL branch ONLY (do not run on
-- MySQL; not emitted for SQLite per the migration rules, where the mode-row
-- upsert in repo/streams.rs enforces the same exclusivity):
--
--   CREATE UNIQUE INDEX worker_read_write_locks_write
--       ON worker_read_write_locks (lock_name, lock_key) WHERE write_lock;
--
-- The rejected MySQL stand-in is a nullable write_lock_marker column (1 for
-- write, NULL for read) with UNIQUE (lock_name, lock_key, write_lock_marker);
-- it is not needed because the acquire path serialises on the mode row.

-- The mode a (lock_name, lock_key) is currently held in: read or write, never
-- both. Exactly one row per held lock; the token of a current holder is kept
-- so a release can tell whether it owns the mode row (delta/80/04 deadlock
-- fix). Maintained by repo/streams.rs in the same transaction as
-- worker_read_write_locks. Synapse's reverse DEFERRABLE composite FK back to
-- worker_read_write_locks is not carried (no FOREIGN KEYs).
CREATE TABLE worker_read_write_locks_mode (
    lock_name TEXT NOT NULL,
    lock_key TEXT NOT NULL,
    write_lock BOOLEAN NOT NULL,
    token TEXT NOT NULL
);

CREATE UNIQUE INDEX worker_read_write_locks_mode_key ON worker_read_write_locks_mode (lock_name, lock_key);
CREATE UNIQUE INDEX worker_read_write_locks_mode_type ON worker_read_write_locks_mode (lock_name, lock_key, write_lock);