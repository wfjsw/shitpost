-- 1200_media: durable schema for the `media` domain.
--
-- Domain: media (local_media_repository, local_media_repository_thumbnails,
--         local_media_repository_url_cache, remote_media_cache,
--         remote_media_cache_thumbnails, quarantined_media_changes).
--
-- Synapse sources (see docs/design/schema-media.json):
--   storage/schema/main/full_schemas/72/full.sql.postgres
--     CREATE TABLE local_media_repository (495-506)
--     CREATE TABLE local_media_repository_thumbnails (507-514)
--     CREATE TABLE local_media_repository_url_cache (515-522)
--     CREATE TABLE remote_media_cache (686-695)
--     CREATE TABLE remote_media_cache_thumbnails (697-706)
--     UNIQUE local_media_repository_media_id_key (1043-1044)
--     UNIQUE remote_media_cache_media_origin_media_id_key (1093-1094)
--     local_media_repository_thumbn_media_id_width_height_method_key (1231)
--     local_media_repository_thumbnails_media_id (1232)
--     local_media_repository_url_cache_by_url_download_ts (1233)
--     local_media_repository_url_cache_expires_idx (1234)
--     local_media_repository_url_cache_media_idx (1235)
--     local_media_repository_url_idx, partial (1236)
--     remote_media_repository_thumbn_media_origin_id_width_height_met (1259)
--     users_have_local_media (1291)
--   storage/schema/main/full_schemas/72/full.sql.sqlite (32-33, 111-114,
--     325-327, 627, 639) — same shape, BOOLEAN as 0/1
--   storage/schema/main/delta/43/quarantine_media.sql   quarantined_by
--   storage/schema/main/delta/43/url_cache.sql          url_cache
--   storage/schema/main/delta/47/last_access_media.sql  last_access_ts
--   storage/schema/main/delta/58/08_media_safe_from_quarantine.sql
--   storage/schema/main/delta/86/01_authenticate_media.sql  authenticated
--   storage/schema/main/delta/91/01_media_hash.sql          sha256 + the two
--     sha256 partial indexes (background updates in Synapse)
--   storage/schema/main/delta/94/03_quarantined_media_tracking.sql
--   storage/schema/main/delta/94/03_quarantined_media_tracking_seq.sql.postgres
--   storage/schema/main/delta/16/remote_media_cache_index.sql and
--     delta/32/remove_indices.sql (the remote-thumbnails media_id index was
--     added then dropped again; the final schema has no such index)
--   storage/databases/main/media_repository.py  (the store methods)
--   storage/databases/main/room.py              (quarantine txns + the
--     quarantined-media MultiWriterIdGenerator wiring)
--
-- Portability choices (PostgreSQL is the reference backend; SQLite is what the
-- tests run; MySQL/MariaDB is best-effort):
--
--   * NO FOREIGN KEYS. Synapse has none on these tables; media rows reference
--     users / mxc ids without constraints. Deletes are explicit repository
--     calls (delete_url_cache_media removes local rows + their thumbnails in
--     the caller's transaction).
--
--   * Timestamps are BIGINT unix milliseconds (created_ts, last_access_ts,
--     expires_ts, download_ts). Never a datetime type. stream_id is BIGINT
--     (Synapse INTEGER; BIGINT is the stream-id spelling everywhere else in
--     this schema and is range-compatible).
--
--   * media_length / thumbnail_* / response_code keep Synapse's INTEGER
--     (32-bit) spelling; the repositories accept i32 and widen on read.
--
--   * Enumerations are TEXT columns (thumbnail_type, thumbnail_method with its
--     crop / scale / animated values). No SQL ENUMs. Booleans are BOOLEAN
--     (SQLite 0/1, MySQL TINYINT(1), PG boolean).
--
--   * Identity keys match Synapse exactly and keep Synapse's index names:
--     local_media_repository_media_id_key (media_id) — Synapse declares a
--     UNIQUE constraint and no PRIMARY KEY; the named UNIQUE index is the
--     portable spelling and the ON CONFLICT target for any upsert.
--     remote_media_cache_media_origin_media_id_key (media_origin, media_id),
--     local_media_repository_thumbn_media_id_width_height_method_key
--     (media_id, thumbnail_width, thumbnail_height, thumbnail_type,
--     thumbnail_method), remote_media_repository_thumbn_media_origin_id_
--     width_height_met (media_origin, media_id, thumbnail_width,
--     thumbnail_height, thumbnail_type, thumbnail_method).
--     quarantined_media_changes carries Synapse's real PRIMARY KEY
--     (stream_id) — it is the one table here with one.
--
--   * local_media_repository_url_cache has no identity key in Synapse: the
--     history-aware cache keeps one row per (url, download_ts) generation and
--     local_media_repository_url_cache_by_url_download_ts is a plain
--     (non-unique) index. The SeaORM entity marks (url, download_ts) as its
--     composite primary key so the model has a key; the DDL stays non-unique
--     so a second store with the same download_ts cannot fail (Synapse
--     semantics: plain insert).
--
--   * Partial indexes are NOT emitted so this file runs verbatim on every
--     backend (same house rule as 0700_streams.sql). The PostgreSQL branch is
--     below in comments; on PostgreSQL/SQLite the expire and hash-quarantine
--     queries fall back to scans without them.
--
--   * remote_media_cache_thumbnails has NO media_id index. Synapse added one
--     in delta/16 and dropped it again in delta/32; the composite unique
--     index leads with (media_origin, media_id) and serves the delete-by-
--     media lookups. The design JSON's ["media_id"] index entry is not
--     carried (Synapse is the tie-breaker).
--
--   * remote_media_cache / remote_media_cache_thumbnails are kept as EMPTY
--     schema (docs/design/RESOLVED.md overbuilt-surfaces): no CS path writes
--     them today — remote mxc is a M_NOT_FOUND seam. The store methods exist
--     for the future fetch path and the (no-op) purge background loop.
--
--   * The quarantined-media stream allocates ids from a row of
--     `stream_sequences` (0700_streams.sql, docs/design/RESOLVED.md
--     multiwriter-gap-skip): no Postgres SEQUENCE object, no process-local
--     counter. The row is seeded here because this domain OWNS the
--     quarantined_media stream (placement.json migration_blocks: sequences
--     are created in the owning stream domain's file). Synapse's sequence is
--     `quarantined_media_id_seq` (delta/94/03_..._seq.sql.postgres) and its
--     first real id is 2 because the sequence is pre-bumped past the default
--     token position 1; our seed is 0 so the first allocated id is 1 and the
--     empty-stream token is 0 (StreamToken::default, repo/media.rs
--     get_current_quarantined_media_stream_id). stream_positions rows for
--     this stream use Synapse's stream NAME `quarantined_media`
--     (replication/tcp/streams/_base.py:QuarantinedMediaStream.NAME).

CREATE TABLE IF NOT EXISTS local_media_repository (
    media_id TEXT NOT NULL,
    media_type TEXT,
    media_length INTEGER,
    created_ts BIGINT,
    upload_name TEXT,
    user_id TEXT,
    quarantined_by TEXT,
    url_cache TEXT,
    last_access_ts BIGINT,
    safe_from_quarantine BOOLEAN NOT NULL DEFAULT FALSE,
    authenticated BOOLEAN NOT NULL DEFAULT FALSE,
    sha256 TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS local_media_repository_media_id_key
    ON local_media_repository (media_id);

CREATE INDEX IF NOT EXISTS users_have_local_media
    ON local_media_repository (user_id, created_ts);

-- Partial indexes — PostgreSQL (and SQLite) branch ONLY, not emitted here so
-- this file runs verbatim on every backend (MySQL has no partial indexes):
--
--   CREATE INDEX local_media_repository_url_idx
--       ON local_media_repository (created_ts) WHERE url_cache IS NOT NULL;
--   CREATE INDEX local_media_repository_sha256
--       ON local_media_repository (sha256) WHERE sha256 IS NOT NULL;
--
-- Synapse creates both via background updates (full.sql.postgres:1236,
-- delta/91/01_media_hash.sql). Without them the expire-url-cache and
-- hash-quarantine queries scan; results are identical.

CREATE TABLE IF NOT EXISTS local_media_repository_thumbnails (
    media_id TEXT NOT NULL,
    thumbnail_width INTEGER NOT NULL,
    thumbnail_height INTEGER NOT NULL,
    thumbnail_type TEXT NOT NULL,
    thumbnail_method TEXT NOT NULL,
    thumbnail_length INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS local_media_repository_thumbn_media_id_width_height_method_key
    ON local_media_repository_thumbnails (media_id, thumbnail_width, thumbnail_height, thumbnail_type, thumbnail_method);

CREATE INDEX IF NOT EXISTS local_media_repository_thumbnails_media_id
    ON local_media_repository_thumbnails (media_id);

CREATE TABLE IF NOT EXISTS local_media_repository_url_cache (
    url TEXT NOT NULL,
    response_code INTEGER,
    etag TEXT,
    expires_ts BIGINT,
    og TEXT,
    media_id TEXT,
    download_ts BIGINT
);

CREATE INDEX IF NOT EXISTS local_media_repository_url_cache_by_url_download_ts
    ON local_media_repository_url_cache (url, download_ts);

CREATE INDEX IF NOT EXISTS local_media_repository_url_cache_expires_idx
    ON local_media_repository_url_cache (expires_ts);

CREATE INDEX IF NOT EXISTS local_media_repository_url_cache_media_idx
    ON local_media_repository_url_cache (media_id);

CREATE TABLE IF NOT EXISTS remote_media_cache (
    media_origin TEXT NOT NULL,
    media_id TEXT NOT NULL,
    media_type TEXT,
    created_ts BIGINT,
    upload_name TEXT,
    media_length INTEGER,
    filesystem_id TEXT NOT NULL,
    last_access_ts BIGINT,
    quarantined_by TEXT,
    authenticated BOOLEAN NOT NULL DEFAULT FALSE,
    sha256 TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS remote_media_cache_media_origin_media_id_key
    ON remote_media_cache (media_origin, media_id);

-- Partial index — PostgreSQL (and SQLite) branch ONLY, not emitted here
-- (same rule as local_media_repository_sha256 above):
--
--   CREATE INDEX remote_media_cache_sha256
--       ON remote_media_cache (sha256) WHERE sha256 IS NOT NULL;

CREATE TABLE IF NOT EXISTS remote_media_cache_thumbnails (
    media_origin TEXT NOT NULL,
    media_id TEXT NOT NULL,
    thumbnail_width INTEGER NOT NULL,
    thumbnail_height INTEGER NOT NULL,
    thumbnail_type TEXT NOT NULL,
    thumbnail_method TEXT NOT NULL,
    thumbnail_length INTEGER,
    filesystem_id TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS remote_media_repository_thumbn_media_origin_id_width_height_met
    ON remote_media_cache_thumbnails (media_origin, media_id, thumbnail_width, thumbnail_height, thumbnail_type, thumbnail_method);

-- Stream of (un)quarantine transitions for StreamToken.quarantined_media_key
-- (Synapse storage/schema/main/delta/94/03_quarantined_media_tracking.sql).
-- Duplicate rows are possible and harmless: readers key on stream_id order.
-- The table is best-effort for media quarantined before the stream existed
-- (Synapse's flag_existing_quarantined_media background update is not
-- carried — we create the final state directly, placement.json).
CREATE TABLE IF NOT EXISTS quarantined_media_changes (
    stream_id BIGINT NOT NULL PRIMARY KEY,
    instance_name TEXT NOT NULL,
    origin TEXT,
    media_id TEXT NOT NULL,
    quarantined BOOLEAN NOT NULL
);

-- Id allocator row for the quarantined-media stream (see header). Seeded by
-- this domain because it OWNS the stream; repo/media.rs bumps it with
-- INSERT ... ON CONFLICT ... RETURNING inside the quarantine transaction.
INSERT INTO stream_sequences (stream_name, last_id) VALUES ('quarantined_media_id_seq', 0);