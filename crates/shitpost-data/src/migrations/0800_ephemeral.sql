-- 0800_ephemeral.sql — ephemeral domain: presence_stream, receipts_linearized,
-- receipts_graph.
--
-- Synapse sources (reference backend is PostgreSQL - SQLite is what the tests
-- run against, see the portability notes at the bottom of this header):
--   synapse/storage/schema/main/full_schemas/72/full.sql.postgres
--     550-566   CREATE TABLE presence_stream (+ presence_stream_sequence)
--     626-650   CREATE TABLE receipts_graph / receipts_linearized
--               (+ receipts_sequence)
--     1073-1080 uniqueness constraints
--     1241-1254 presence / receipts indexes
--   synapse/storage/schema/main/delta/
--     21/receipts.sql, 22/receipts_index.sql, 28/receipts_user_id_index.sql
--     59/12presence_stream_instance.sql (+ _seq.sql.postgres)
--     63/04add_presence_stream_not_offline_index.sql
--     72/05receipts_event_stream_ordering.sql
--     72/07thread_receipts.sql.{postgres,sqlite}, 72/08thread_receipts.sql
--     73/08thread_receipts_non_null.sql.{postgres,sqlite}
--     86/02_receipts_event_id_index.sql
--   synapse/storage/databases/main/presence.py   (update_presence,
--     get_presence_for_users, get_presence_for_all_users)
--   synapse/storage/databases/main/receipts.py   (insert_receipt,
--     _insert_linearized_receipt_txn, _insert_graph_receipt,
--     get_receipts_for_user*, get_linearized_receipts_for_room*,
--     get_last_unthreaded_receipt_for_user_txn)
--
-- Portability choices (PostgreSQL reference, SQLite test backend):
--   * Timestamps are BIGINT unix milliseconds. Never TIMESTAMPTZ / DATETIME.
--   * Enumerations are TEXT ('online' | 'offline' | 'unavailable' | 'unknown'
--     for presence state - ReceiptTypes for receipt_type). Not SQL ENUMs.
--   * NO FOREIGN KEYS. Synapse has none on these tables - cascade deletes are
--     explicit repository calls in one transaction.
--   * thread_id uses '' as the unthreaded/main sentinel (NOT NULL DEFAULT '')
--     so UNIQUE (room_id, receipt_type, user_id, thread_id) is total on every
--     backend (NULLs are distinct in UNIQUE on MySQL/PostgreSQL/SQLite).
--     Synapse instead stores NULL + a partial unique index WHERE thread_id IS
--     NULL (full.sql.postgres 1078-1080, 1250-1253). Divergence is documented
--     in docs/design/schema-ephemeral.json - CS thread_id null/absent maps to
--     ''. Not CS-visible.
--   * presence_stream has NO primary key and NO unique: Synapse culls old rows
--     per user best-effort on write and never added a constraint. stream_id is
--     the row identity (one allocated id per insert) but we do not add a
--     constraint Synapse does not have.
--   * receipts_linearized / receipts_graph uniqueness is the Synapse post-73/08
--     shape: UNIQUE (room_id, receipt_type, user_id, thread_id) named
--     *_uniqueness_thread. The older 3-column uniqueness (thread-less) was
--     dropped by delta 73/08 and is not recreated.
--   * presence_stream.last_federation_update_ts is NOT created (federation
--     presence bookkeeping - nothing in the CS surface reads or writes it).
--   * No SQL CREATE SEQUENCE. Synapse allocates stream ids from the
--     non-rollbackable Postgres sequences presence_stream_sequence /
--     receipts_sequence via MultiWriterIdGenerator (storage/util/
--     id_generators.py). Per docs/design/RESOLVED.md (multiwriter-gap-skip)
--     stream ids are instead allocated by bumping stream_sequences rows inside
--     the writing transaction:
--         UPDATE stream_sequences SET last_id = last_id + n
--          WHERE stream_name = :s
--     so a rollback gives the ids back and ids commit in allocation order
--     (the row lock serializes allocation per stream). 0700_streams.sql owns
--     the stream_sequences table - this file seeds this domain's two rows.
--     stream_name values match Synapse's MultiWriterIdGenerator stream_name
--     (presence.py: stream_name="presence_stream" - receipts.py:
--     stream_name="receipts"), which is also the stream_positions.stream_name
--     key.
--   * Partial index presence_stream_state_not_offline_idx (WHERE state <>
--     'offline') is emitted for PostgreSQL and SQLite — both support index
--     WHERE clauses, and the seed for the shape is Synapse's
--     63/04add_presence_stream_not_offline_index.sql. MySQL/MariaDB has no
--     partial indexes: apply the commented full-btree alternative at the
--     bottom of this file (or omit — nothing CS-visible depends on the partial
--     form - it is a startup / cull helper).

CREATE TABLE presence_stream (
    stream_id BIGINT NOT NULL,
    user_id TEXT NOT NULL,
    state TEXT NOT NULL,
    last_active_ts BIGINT NOT NULL,
    last_user_sync_ts BIGINT NOT NULL,
    status_msg TEXT,
    currently_active BOOLEAN NOT NULL DEFAULT FALSE,
    instance_name TEXT
);

CREATE TABLE receipts_linearized (
    stream_id BIGINT NOT NULL,
    room_id TEXT NOT NULL,
    receipt_type TEXT NOT NULL,
    user_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_stream_ordering BIGINT,
    thread_id TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL,
    instance_name TEXT,
    CONSTRAINT receipts_linearized_uniqueness_thread
        UNIQUE (room_id, receipt_type, user_id, thread_id)
);

CREATE TABLE receipts_graph (
    room_id TEXT NOT NULL,
    receipt_type TEXT NOT NULL,
    user_id TEXT NOT NULL,
    event_ids TEXT NOT NULL,
    thread_id TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL,
    CONSTRAINT receipts_graph_uniqueness_thread
        UNIQUE (room_id, receipt_type, user_id, thread_id)
);

-- presence_stream indexes (full.sql.postgres 1241-1243).
CREATE INDEX presence_stream_id ON presence_stream (stream_id, user_id);

CREATE INDEX presence_stream_user_id ON presence_stream (user_id);

-- Partial: PostgreSQL + SQLite. MySQL/MariaDB: use the full-btree variant in
-- the trailer comment below, or omit (accept a scan).
CREATE INDEX presence_stream_state_not_offline_idx
    ON presence_stream (state) WHERE state <> 'offline';

-- receipts_linearized indexes (full.sql.postgres 1251-1254 + 86/02 delta's
-- receipts_room_id_event_id_index -> receipts_linearized_event_id).
CREATE INDEX receipts_linearized_id ON receipts_linearized (stream_id);

CREATE INDEX receipts_linearized_room_stream
    ON receipts_linearized (room_id, stream_id);

CREATE INDEX receipts_linearized_user ON receipts_linearized (user_id);

CREATE INDEX receipts_linearized_event_id
    ON receipts_linearized (room_id, event_id);

-- This domain's stream_sequences rows (RESOLVED.md multiwriter-gap-skip).
-- ON CONFLICT DO NOTHING keeps re-application safe on PostgreSQL and SQLite.
-- MySQL/MariaDB equivalent: INSERT IGNORE INTO stream_sequences (stream_name,
-- last_id) VALUES ('presence_stream', 0)
INSERT INTO stream_sequences (stream_name, last_id) VALUES ('presence_stream', 0)
    ON CONFLICT (stream_name) DO NOTHING;

INSERT INTO stream_sequences (stream_name, last_id) VALUES ('receipts', 0)
    ON CONFLICT (stream_name) DO NOTHING;

-- MySQL/MariaDB trailer (apply instead of the partial index above):
--   CREATE INDEX presence_stream_state_not_offline_idx
--       ON presence_stream (state)