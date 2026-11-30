-- 1100_keys.sql — keys domain: e2e device keys, one-time keys, fallback keys,
-- cross-signing keys/signatures, and room-key backups.
--
-- Synapse sources:
--   storage/schema/main/full_schemas/72/full.sql.postgres:217-269 (tables),
--     1007-1012 (e2e_*_uniqueness constraints), 1175-1179 (indexes)
--   storage/schema/main/full_schemas/72/full.sql.sqlite:41-42, 207-228, 342-350
--   storage/schema/main/delta/56/fix_room_keys_index.sql
--   storage/schema/main/delta/56/room_key_etag.sql
--   storage/schema/main/delta/56/signing_keys_nonunique_signatures.sql
--   storage/schema/main/delta/58/11fallback.sql
--   storage/schema/main/delta/58/23e2e_cross_signing_keys_idx.sql
--   storage/schema/main/delta/82/04_add_indices_for_purging_rooms.sql
--   storage/schema/main/delta/83/05_cross_signing_key_update_grant.sql
--   storage/schema/main/delta/85/02_add_instance_names.sql
--   storage/schema/main/delta/85/03_new_sequences.sql.postgres
--   storage/schema/main/delta/88/03_add_otk_ts_added_index.sql
--   storage/databases/main/end_to_end_keys.py (background index names)
--   storage/databases/main/e2e_room_keys.py (e2e_room_keys_room_id index)
--
-- Portability (PostgreSQL is the reference backend, SQLite is what the tests
-- run):
--   * no FOREIGN KEYs anywhere — Synapse has none on these tables and the
--     schema stays FK-free for backend neutrality (devices/users/rooms live in
--     other domains; deletes are explicit repository calls in one transaction)
--   * timestamps are BIGINT unix milliseconds
--   * enumerations (keytype, algorithm) are TEXT columns, not SQL ENUMs
--   * every statement here is plain CREATE TABLE / CREATE INDEX / INSERT and
--     runs unchanged on PostgreSQL, SQLite, and MySQL/MariaDB
--   * no partial (WHERE ...) indexes in this domain, so there is no backend
--     branch to mark
--
-- Natural keys: Synapse declares these tables without PRIMARY KEY and
-- enforces the natural key with a UNIQUE constraint (see the *_uniqueness
-- names below, kept verbatim). The SeaORM entities mirror those column sets
-- with `#[sea_orm(primary_key, ...)]` — the UNIQUE constraints in this file
-- are the real database keys.
--
-- MultiWriter stream ids: e2e_cross_signing_keys.stream_id is a multi-writer
-- stream token allocated by streams::allocate_stream_ids on the
-- `stream_sequences` row seeded at the bottom of this file (RESOLVED.md
-- multiwriter-gap-skip — no Postgres SEQUENCE / nextval objects). The seed
-- runs after 0700_streams.sql creates stream_sequences.

CREATE TABLE e2e_device_keys_json (
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    ts_added_ms BIGINT NOT NULL,
    key_json TEXT NOT NULL,
    CONSTRAINT e2e_device_keys_json_uniqueness UNIQUE (user_id, device_id)
);

CREATE TABLE e2e_one_time_keys_json (
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    key_id TEXT NOT NULL,
    ts_added_ms BIGINT NOT NULL,
    key_json TEXT NOT NULL,
    CONSTRAINT e2e_one_time_keys_json_uniqueness UNIQUE (user_id, device_id, algorithm, key_id)
);

-- Claim order: oldest uploads first (Synapse delta 88/03 background index
-- e2e_one_time_keys_json_user_id_device_id_algorithm_ts_added_idx).
CREATE INDEX e2e_one_time_keys_json_user_id_device_id_algorithm_ts_added_idx
    ON e2e_one_time_keys_json (user_id, device_id, algorithm, ts_added_ms);

CREATE TABLE e2e_fallback_keys_json (
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    key_id TEXT NOT NULL,
    key_json TEXT NOT NULL,
    used BOOLEAN NOT NULL DEFAULT FALSE,
    CONSTRAINT e2e_fallback_keys_json_uniqueness UNIQUE (user_id, device_id, algorithm)
);

CREATE TABLE e2e_cross_signing_keys (
    user_id TEXT NOT NULL,
    keytype TEXT NOT NULL,
    keydata TEXT NOT NULL,
    stream_id BIGINT NOT NULL,
    updatable_without_uia_before_ms BIGINT DEFAULT NULL,
    instance_name TEXT DEFAULT NULL
);

-- Latest-key lookup and the stream cursor (Synapse 58/23 + 85/03).
CREATE UNIQUE INDEX e2e_cross_signing_keys_idx
    ON e2e_cross_signing_keys (user_id, keytype, stream_id);
CREATE UNIQUE INDEX e2e_cross_signing_keys_stream_idx
    ON e2e_cross_signing_keys (stream_id);

-- Uniqueness is the 4-tuple (Synapse delta 94/10 shape); the older
-- non-unique e2e_cross_signing_signatures2_idx (56) is not carried.
-- target_device_id is the empty string for user-signing signatures.
CREATE TABLE e2e_cross_signing_signatures (
    user_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    target_user_id TEXT NOT NULL,
    target_device_id TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE UNIQUE INDEX e2e_cross_signing_signatures_uniqueness
    ON e2e_cross_signing_signatures (user_id, target_user_id, target_device_id, key_id);

CREATE TABLE e2e_room_keys (
    user_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    version BIGINT NOT NULL,
    first_message_index INTEGER,
    forwarded_count INTEGER,
    is_verified BOOLEAN,
    session_data TEXT NOT NULL
);

-- Synapse delta 56/fix_room_keys_index.sql (version is part of the key).
CREATE UNIQUE INDEX e2e_room_keys_with_version_idx
    ON e2e_room_keys (user_id, version, room_id, session_id);

-- Room purge (Synapse delta 82/04 background index e2e_room_keys_room_id).
CREATE INDEX e2e_room_keys_room_id ON e2e_room_keys (room_id);

CREATE TABLE e2e_room_keys_versions (
    user_id TEXT NOT NULL,
    version BIGINT NOT NULL,
    algorithm TEXT NOT NULL,
    auth_data TEXT NOT NULL,
    deleted SMALLINT NOT NULL DEFAULT 0,
    etag BIGINT
);

CREATE UNIQUE INDEX e2e_room_keys_versions_idx
    ON e2e_room_keys_versions (user_id, version);

-- Allocator row for the e2e_cross_signing_keys multi-writer stream
-- (stream_name as used by stream_positions / MultiWriterStreamToken). Created
-- by this domain's block per docs/design/placement.json migration_blocks.
INSERT INTO stream_sequences (stream_name, last_id) VALUES ('e2e_cross_signing_keys', 0);