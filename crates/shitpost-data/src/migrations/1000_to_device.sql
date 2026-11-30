-- 1000_to_device — the to_device domain.
--
-- Synapse sources:
--   storage/schema/main/full_schemas/72/full.sql.postgres:155-161 (device_inbox)
--   storage/schema/main/full_schemas/72/full.sql.postgres:1161-1162 (indexes)
--   storage/schema/main/delta/34/device_inbox.sql (CREATE + first indexes)
--   storage/schema/main/delta/40/device_inbox.sql (stream_id index swap)
--   storage/schema/main/delta/58/21drop_device_max_stream_id.sql
--   storage/schema/main/delta/59/02shard_send_to_device.sql (instance_name)
--   storage/schema/main/delta/59/03shard_send_to_device_sequence.sql.postgres
--   storage/databases/main/deviceinbox.py (DeviceInboxWorkerStore)
--   handlers/devicemessage.py, handlers/sync.py, handlers/device.py
--   rest/client/sendtodevice.py
--
-- Reconciliation (docs/design/RESOLVED.md "missing-tables" and
-- "multiwriter-gap-skip"; impl-plan.json domain `to_device`):
--
--   * device_max_stream_id is NOT created. Synapse dropped it in
--     delta/58/21 in favour of MultiWriterIdGenerator; our durable
--     equivalent is the shared `stream_sequences` allocator row owned by
--     the streams domain (0700_streams.sql creates the table).
--     streams::allocate_stream_ids bumps that row inside the same
--     transaction that inserts these rows. The to_device sequence row is
--     seeded at the bottom of this file — sequences that back
--     MultiWriterIdGenerator live in the OWNING stream domain's file,
--     which for the to_device stream is this one.
--   * instance_name IS kept (Synapse delta/59/02): the MultiWriter writer
--     label that produced the batch. Nullable TEXT, exactly Synapse.
--   * No PRIMARY KEY and no UNIQUE. Synapse has none. The design's
--     proposed (user_id, device_id, stream_id) unique is rejected by the
--     reconciled plan: PUT /sendToDevice/{txnId} idempotency lives in the
--     auth domain's http_txn_id table (0200_auth.sql), not here.
--
-- Portability: PostgreSQL is the reference backend; SQLite is what the
-- tests run (sqlite in-memory through dispatch). Timestamps are BIGINT
-- unix milliseconds (none on this table); enumerations are TEXT columns,
-- not SQL ENUMs; there are NO FOREIGN KEYS (Synapse has none). Both
-- indexes are plain btree — Synapse has no partial indexes on device_inbox,
-- so no backend branch is needed here.

CREATE TABLE device_inbox (
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    stream_id BIGINT NOT NULL,
    message_json TEXT NOT NULL,
    instance_name TEXT
);

CREATE INDEX device_inbox_user_stream_id ON device_inbox(user_id, device_id, stream_id);

CREATE INDEX device_inbox_stream_id_user_id ON device_inbox(stream_id, user_id);

-- Seed the to_device row of the shared MultiWriter stream allocator
-- (stream_sequences — see 0700_streams.sql and RESOLVED.md
-- "multiwriter-gap-skip"). streams::allocate_stream_ids executes
-- UPDATE stream_sequences SET last_id = last_id + n WHERE stream_name = ...
-- inside the caller's transaction. The WHERE NOT EXISTS form makes this a
-- no-op if the row was already seeded (re-run, or a shared seed script).
-- Keys match schema-streams.json stream_name values: "to_device".
INSERT INTO stream_sequences (stream_name, last_id)
SELECT 'to_device', 0
WHERE NOT EXISTS (SELECT 1 FROM stream_sequences WHERE stream_name = 'to_device');