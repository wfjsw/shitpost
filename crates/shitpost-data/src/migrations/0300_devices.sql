-- 0300_devices: `devices` domain (local devices + device-list streams + the
-- remote device-list cache seam).
--
-- Synapse sources:
--   storage/schema/main/full_schemas/72/full.sql.postgres (devices,
--     device_lists_stream, device_lists_changes_in_room,
--     device_lists_remote_cache, device_lists_remote_extremeties,
--     device_lists_remote_resync + their indexes)
--   storage/schema/main/delta/33/devices.sql
--   storage/schema/main/delta/40/device_list_streams.sql
--   storage/schema/main/delta/56/devices_last_seen.sql
--   storage/schema/main/delta/56/hidden_devices.sql
--   storage/schema/main/delta/57/device_list_remote_cache_stale.sql
--   storage/schema/main/delta/69/01device_list_oubound_by_room.sql
--   storage/schema/main/delta/85/02_add_instance_names.sql
--   storage/databases/main/devices.py
--   storage/databases/main/end_to_end_keys.py (_set_e2e_cross_signing_key_txn
--     reserves hidden devices rows for cross-signing public keys)
--
-- Portability: PostgreSQL is the reference backend; SQLite is what the tests
-- run. The DDL below is the common subset of both:
--   * no FOREIGN KEYs (Synapse has none on these tables; deletes cascade as
--     explicit repository calls inside one transaction),
--   * timestamps are BIGINT unix milliseconds (never timestamptz),
--   * enumerations are TEXT columns (never SQL ENUM types),
--   * booleans are the portable BOOLEAN keyword (SQLite accepts it and stores
--     0/1; PostgreSQL stores real booleans; `hidden` mirrors Synapse's
--     `hidden boolean DEFAULT false`),
--   * primary keys / unique constraints match Synapse exactly: NO table has a
--     PRIMARY KEY (Synapse has none here) — uniqueness is carried by the same
--     named UNIQUE constraints / unique indexes Synapse creates. SeaORM
--     entities still declare a composite primary key equal to the natural
--     unique so the entity layer can address rows; that is an ORM-level
--     identity only and is NOT emitted here.
--
-- Partial indexes: Synapse's
--   CREATE INDEX device_lists_changes_in_stream_id_unconverted
--     ON device_lists_changes_in_room (stream_id)
--     WHERE (NOT converted_to_destinations)
-- is intentionally NOT ported: it indexes `converted_to_destinations`, a
-- federation-conversion column this design drops with
-- device_lists_outbound_pokes (federation out of scope). Partial indexes are
-- only ever emitted on PostgreSQL/SQLite behind a backend branch when the
-- indexed column survives; here there is no column left to index.
--
-- Multi-writer stream ids for device_lists_stream are NOT allocated from a
-- sequence created here: `streams::allocate_stream_ids` (stream_sequences row
-- `device_lists_stream`, see 0700_streams.sql and RESOLVED.md multiwriter-
-- gap-skip) hands out ids inside the caller's transaction. Same for
-- stream_positions watermarks (streams domain).
--
-- `device_lists_remote_extremeties` keeps Synapse's table-name spelling
-- ("extremeties") on purpose: the schema is copied from Synapse so storage SQL
-- stays comparable. The Rust module is named `device_lists_remote_extremities`
-- (corrected spelling) and maps onto this table via `#[sea_orm(table_name)]`.


CREATE TABLE devices (
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    display_name TEXT,
    last_seen BIGINT,
    ip TEXT,
    user_agent TEXT,
    hidden BOOLEAN DEFAULT FALSE,
    CONSTRAINT device_uniqueness UNIQUE (user_id, device_id)
);


CREATE TABLE device_lists_stream (
    stream_id BIGINT NOT NULL,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    -- MultiWriterIdGenerator writer name (Synapse delta 85/02). Nullable only
    -- for historical rows; writers must always populate it on insert.
    instance_name TEXT
);

CREATE INDEX device_lists_stream_id ON device_lists_stream (stream_id, user_id);

CREATE INDEX device_lists_stream_user_id ON device_lists_stream (user_id, device_id);


CREATE TABLE device_lists_changes_in_room (
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    -- Matches the corresponding device_lists_stream.stream_id for the same
    -- device update (rows persisted together share the stream_id across rooms).
    stream_id BIGINT NOT NULL,
    instance_name TEXT
);

CREATE UNIQUE INDEX device_lists_changes_in_stream_id ON device_lists_changes_in_room (stream_id, room_id);


CREATE TABLE device_lists_remote_cache (
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    -- JSON-encoded device dict (device_keys-shaped). TEXT, not JSONB: Synapse
    -- stores text and the portability rule keeps payloads in TEXT columns.
    content TEXT NOT NULL
);

CREATE UNIQUE INDEX device_lists_remote_cache_unique_id ON device_lists_remote_cache (user_id, device_id);


CREATE TABLE device_lists_remote_extremeties (
    user_id TEXT NOT NULL,
    -- Remote device-list stream id. TEXT on purpose: remote stream ids are not
    -- local integers (Synapse coerces int -> str when writing). The type is
    -- load-bearing; do not "fix" it to BIGINT.
    stream_id TEXT NOT NULL
);

CREATE UNIQUE INDEX device_lists_remote_extremeties_unique_idx ON device_lists_remote_extremeties (user_id);


CREATE TABLE device_lists_remote_resync (
    user_id TEXT NOT NULL,
    added_ts BIGINT NOT NULL
);

CREATE UNIQUE INDEX device_lists_remote_resync_idx ON device_lists_remote_resync (user_id);

CREATE INDEX device_lists_remote_resync_ts_idx ON device_lists_remote_resync (added_ts);