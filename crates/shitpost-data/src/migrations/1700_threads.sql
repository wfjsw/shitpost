-- 1700_threads: durable tables for the `threads` domain.
--
-- Domain: threads (threads).
--
-- Synapse sources (the shape this file ports, see docs/design/schema-threads.json):
--   synapse/storage/schema/main/delta/73/09threads_table.sql:35-48
--     CREATE TABLE threads + threads_uniqueness + threads_ordering_idx
--   synapse/storage/schema/main/delta/92/06_threads_last_sent_stream_ordering_
--     comments.sql.postgres   (column COMMENT ON text, recorded below)
--   writes: synapse/storage/databases/main/events.py:_handle_event_relations
--     (m.thread branch, ~3230-3257) and _handle_redact_relations
--     (m.thread branch, ~3308-3354)
--   reads:  synapse/storage/databases/main/relations.py:get_threads (~927-990)
--
-- Portability choices (PostgreSQL is the reference backend, SQLite is what the
-- tests run, MySQL/MariaDB must accept this text unchanged):
--
--   * NO FOREIGN KEYs. Synapse has none on `threads`: thread_id and
--     latest_event_id soft-reference events.event_id so the tip and the event
--     can be written in one persist transaction without FK ordering.
--   * Timestamps: none on this table. topological_ordering / stream_ordering
--     are BIGINT event-ordering ids (events.topological_ordering == event.depth
--     at persist, and events.stream_ordering), not clock values.
--   * Enumerations: none (no TEXT discriminators on this table).
--   * Primary key: Synapse enforces the natural key with the table-level
--     UNIQUE constraint `threads_uniqueness (room_id, thread_id)` and NO
--     PRIMARY KEY constraint. Repeated here exactly: the UNIQUE is the
--     ON CONFLICT (room_id, thread_id) target used by
--     repo::threads::upsert_thread_on_thread_relation on every backend.
--   * Indexes match Synapse exactly, including the name:
--     threads_ordering_idx (room_id, topological_ordering, stream_ordering).
--     No partial indexes on this table (nothing to branch per backend).
--   * Sequences: none. threads carries no stream ids of its own. The
--     orderings it stores are allocated by the events domain.
--   * threads_backfill (73/09 background update) is NOT carried: it is a
--     Synapse upgrade-only backfill of pre-1.70 relation data into threads.
--     Green-field, so nothing to backfill.
--   * thread_subscriptions is OUT OF SCOPE (hard-banned): no table, no token
--     slot. Sliding sync is out of scope too (its recency read of
--     threads.stream_ordering is not designed here).
--
-- Column comments (port of delta/92/06 COMMENT ON, recorded as SQL comments
-- because COMMENT ON is not portable):
--   latest_event_id      -- the ID of the event that is latest, ordered by
--                        -- (topological_ordering, stream_ordering)
--   topological_ordering -- the topological ordering of the thread's LATEST
--                        -- event. Primary way of ordering threads by recency
--                        -- in a room.
--   stream_ordering      -- the stream ordering of the thread's LATEST event.
--                        -- Tie-breaker for ordering threads by recency in a
--                        -- room when the topological order is a tie.

-- ---------------------------------------------------------------------------
-- threads: per-room thread tip index -- one row per thread root (thread_id),
-- holding the latest reply (latest_event_id) and its (topological_ordering,
-- stream_ordering). Written on m.thread relation persist and repaired/deleted
-- on redaction of thread replies. Distinct from event_relations (relation DAG,
-- events domain) and from thread_subscriptions (out of scope, no table).
--
-- A thread with zero replies has NO row here (Synapse creates the row only
-- from a persisted m.thread relation), so GET /threads lists threads that
-- have at least one reply, ordered by tip recency.
-- ---------------------------------------------------------------------------
CREATE TABLE threads (
    room_id TEXT NOT NULL,
    -- The event ID of the root event in the thread.
    thread_id TEXT NOT NULL,
    -- The latest event ID and corresponding topo / stream ordering.
    latest_event_id TEXT NOT NULL,
    topological_ordering BIGINT NOT NULL,
    stream_ordering BIGINT NOT NULL,
    CONSTRAINT threads_uniqueness UNIQUE (room_id, thread_id)
);

CREATE INDEX threads_ordering_idx ON threads (room_id, topological_ordering, stream_ordering);