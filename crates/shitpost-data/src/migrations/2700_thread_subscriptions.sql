-- 2700_thread_subscriptions: MSC4306 per-user thread subscription state.
--
-- One row per (user, room, thread root). The default state (no row) is
-- unsubscribed. A row is either subscribed (manual = `automatic` 0, automatic
-- = `automatic` 1 with `automatic_cause`) or an unsubscribed tombstone
-- (`subscribed` 0) which keeps the event ordering at which the unsubscription
-- happened, so a stale automatic re-subscription can be rejected with 409.
--
-- Synapse source: synapse/storage/schema/main/delta/92/04_thread_subscriptions
-- .sql:16-59 and 92/09_thread_subscriptions_update.sql:16-24.
--
-- Portability choices:
--
--   * NO FOREIGN KEYs (project-wide rule; users/rooms/events soft-reference).
--   * `stream_id` is the per-user stream position. It is allocated from the
--     `stream_sequences` row named `thread_subscriptions_sequence` inside the
--     caller's transaction, so a rollback gives the id back.
--   * Booleans are INTEGER 0/1 (SQLite is what the tests run, and the raw SQL
--     in repo::thread_subscriptions compares them as integers on every
--     backend).
--   * The natural key is a table-level UNIQUE so the upsert conflict target is
--     `(room_id, thread_id, user_id)` on every backend; `stream_id` is the
--     SeaORM identity.
--   * Events are ordered by their (topological_ordering, stream_ordering)
--     pair, never by a clock.
CREATE TABLE thread_subscriptions (
    stream_id BIGINT NOT NULL PRIMARY KEY,
    room_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    subscribed INTEGER NOT NULL,
    automatic INTEGER NOT NULL,
    -- The event id whose automatic subscription created this row, if any.
    automatic_cause TEXT,
    -- Event ordering at the unsubscription (NULL while subscribed). A stale
    -- automatic request (cause ordering <= this pair) is skipped with 409.
    unsubscribed_at_stream_ordering BIGINT,
    unsubscribed_at_topological_ordering BIGINT,
    updated_ts BIGINT NOT NULL,
    CONSTRAINT thread_subscriptions_uniqueness UNIQUE (room_id, thread_id, user_id)
);

CREATE INDEX thread_subscriptions_user_room ON thread_subscriptions (user_id, room_id);
CREATE INDEX thread_subscriptions_by_user ON thread_subscriptions (user_id, stream_id);
CREATE INDEX thread_subscriptions_by_event ON thread_subscriptions (thread_id);

-- This domain's stream allocator row (RESOLVED.md multiwriter-gap-skip). The
-- bottom-of-file seed runs after 0700_streams.sql created the table.
INSERT INTO stream_sequences (stream_name, last_id)
    SELECT 'thread_subscriptions_sequence', 0
    WHERE NOT EXISTS (SELECT 1 FROM stream_sequences WHERE stream_name = 'thread_subscriptions_sequence');
