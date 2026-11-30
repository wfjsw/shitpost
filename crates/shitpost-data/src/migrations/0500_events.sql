-- 0500_events — the events domain (the event rows themselves).
--
-- Synapse sources:
--   storage/schema/main/full_schemas/72/full.sql.postgres:319-325 (event_json)
--   full.sql.postgres:326-331 (event_labels)
--   full.sql.postgres:373-378 (event_relations)
--   full.sql.postgres:388-395 (event_search, PG tsvector shape)
--   full.sql.postgres:397-400 (event_to_state_groups — the STATE domain owns
--     that table; see 0600_state.sql)
--   full.sql.postgres:409-428 (events)
--   full.sql.postgres:659-664 + full.sql.sqlite:34 (redactions)
--   full.sql.postgres:1026,1038,1084 (event_id uniques)
--   full.sql.postgres:1190,1193,1203-1207,1212-1215 (indexes)
--   delta/74/05_events_txn_id_device_id.sql (event_txn_id_device_id)
--   storage/databases/main/{events,relations,search}.py
--
-- Reconciliation (docs/design/RESOLVED.md "events-rejection-outlier",
-- impl-plan.json domain `events`):
--
--   * events KEEPS `outlier` (BOOL NOT NULL DEFAULT false) and
--     `rejection_reason` (TEXT NULL). RESOLVED.md overrules placement_notes'
--     DROP: SYNAPSE WINS so stream.py's `NOT outlier AND rejection_reason IS
--     NULL` ports verbatim. Local persist ALWAYS writes outlier = false and
--     rejection_reason = NULL; `mark_event_rejected_txn` is a seam that only
--     writes `events.rejection_reason` and is never reached by the local
--     client path. The legacy `rejections` TABLE is NOT created
--     (`events.rejection_reason` is the single rejection store — Synapse
--     delta/68/01 intent).
--   * events DROPS Synapse's `content`, `unrecognized_keys`, `processed`
--     columns (local-only cut, schema-events.json): content lives only in
--     `event_json.json`, and a column that is never read is half-present.
--   * event_txn_id_device_id replaces Synapse's pre-MSC3970 `event_txn_id`:
--     send idempotency keys on (room_id, user_id, device_id, txn_id) exactly
--     as delta/74/05. No FOREIGN KEYs (our schema has none, Synapse parity
--     for every other table); cascade deletes are explicit repository calls.
--   * event_search is BACKEND-SPLIT in Synapse (PG tsvector+GIN / SQLite
--     fts4). The portable DDL below is the plain-table equivalent (same call
--     as 1400_directory.sql user_directory_search): one `value TEXT` column
--     holding the indexed text of the `key` field, matched with portable
--     word-prefix SQL in repo/events.rs. A future backend-specific migration
--     may add `vector tsvector` + GIN on PostgreSQL without changing the
--     repository API.
--
-- MultiWriter stream ids: events.stream_ordering and the backfill negatives
-- come from the `events_stream_seq` / `events_backfill_stream_seq` rows of
-- `stream_sequences` (RESOLVED.md multiwriter-gap-skip — no Postgres SEQUENCE
-- objects). `streams::allocate_stream_ids` provisions those rows on first
-- use (0700_streams.sql creates the table; this file runs BEFORE it, so the
-- rows are not seeded here).
--
-- Portability: PostgreSQL is the reference backend; SQLite is what the tests
-- run. Timestamps are BIGINT unix milliseconds (`received_ts` too);
-- enumerations are TEXT; there are NO FOREIGN KEYS. The only partial index
-- (`event_contains_url_index`, WHERE contains_url = true AND outlier = false)
-- is emitted for PostgreSQL and SQLite; MySQL/MariaDB has no partial indexes —
-- see the commented branch at the bottom.

CREATE TABLE events (
    topological_ordering BIGINT NOT NULL,
    event_id TEXT NOT NULL,
    type TEXT NOT NULL,
    room_id TEXT NOT NULL,
    outlier BOOLEAN NOT NULL DEFAULT false,
    depth BIGINT NOT NULL DEFAULT 0,
    origin_server_ts BIGINT,
    received_ts BIGINT,
    sender TEXT,
    contains_url BOOLEAN,
    instance_name TEXT,
    stream_ordering BIGINT,
    state_key TEXT,
    rejection_reason TEXT
);

CREATE UNIQUE INDEX events_event_id_key ON events (event_id);

CREATE UNIQUE INDEX events_stream_ordering ON events (stream_ordering);

CREATE INDEX events_order_room ON events (room_id, topological_ordering, stream_ordering);

CREATE INDEX events_room_stream ON events (room_id, stream_ordering);

CREATE INDEX events_ts ON events (origin_server_ts, stream_ordering);

CREATE INDEX event_contains_url_index ON events (room_id, topological_ordering, stream_ordering) WHERE contains_url = true AND outlier = false;

-- MySQL/MariaDB only (backend branch — do not emit on PostgreSQL/SQLite):
-- CREATE INDEX event_contains_url_index ON events (room_id, topological_ordering, stream_ordering);

CREATE TABLE event_json (
    event_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    internal_metadata TEXT NOT NULL,
    json TEXT NOT NULL,
    format_version INTEGER
);

CREATE UNIQUE INDEX event_json_event_id_key ON event_json (event_id);

CREATE TABLE redactions (
    event_id TEXT NOT NULL,
    redacts TEXT NOT NULL,
    have_censored BOOLEAN NOT NULL DEFAULT false,
    received_ts BIGINT
);

CREATE UNIQUE INDEX redactions_event_id_key ON redactions (event_id);

CREATE TABLE event_relations (
    event_id TEXT NOT NULL,
    relates_to_id TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    aggregation_key TEXT
);

CREATE UNIQUE INDEX event_relations_id ON event_relations (event_id);

CREATE INDEX event_relations_relates ON event_relations (relates_to_id, relation_type, aggregation_key);

CREATE TABLE event_labels (
    event_id TEXT NOT NULL,
    label TEXT NOT NULL,
    room_id TEXT NOT NULL,
    topological_ordering BIGINT NOT NULL,
    PRIMARY KEY (event_id, label)
);

CREATE INDEX event_labels_room_id_label_idx ON event_labels (room_id, label, topological_ordering);

CREATE TABLE event_search (
    event_id TEXT,
    room_id TEXT,
    sender TEXT,
    key TEXT,
    value TEXT,
    origin_server_ts BIGINT,
    stream_ordering BIGINT
);

CREATE UNIQUE INDEX event_search_event_id_idx ON event_search (event_id);

CREATE INDEX event_search_ev_ridx ON event_search (room_id);

-- PostgreSQL only (backend branch — do not emit on SQLite/MySQL):
-- CREATE INDEX event_search_fts_idx ON event_search USING gin (vector);

CREATE TABLE event_txn_id_device_id (
    event_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    txn_id TEXT NOT NULL,
    inserted_ts BIGINT NOT NULL
);

CREATE UNIQUE INDEX event_txn_id_device_id_event_id ON event_txn_id_device_id (event_id);

CREATE UNIQUE INDEX event_txn_id_device_id_txn_id ON event_txn_id_device_id (room_id, user_id, device_id, txn_id);

CREATE INDEX event_txn_id_device_id_ts ON event_txn_id_device_id (inserted_ts);