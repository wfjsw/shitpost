-- 0900_account_data: durable schema for the account_data domain.
--
-- Tables: account_data, room_account_data, room_tags, room_tags_revisions,
--         user_filters, ignored_users.
--
-- Synapse sources:
--   synapse/storage/schema/main/full_schemas/72/full.sql.postgres
--     CREATE TABLE account_data (26-33) + account_data_sequence (33-38)
--     CREATE TABLE room_account_data (707-714)
--     CREATE TABLE room_tags (772-777)
--     CREATE TABLE room_tags_revisions (778-783)
--     CREATE TABLE user_filters (900-904)
--     account_data_uniqueness (985-986), room_account_data_uniqueness
--     (1095-1096), room_tag_revisions_uniqueness (1107-1108),
--     room_tag_uniqueness (1108-1109)
--     account_data_stream_id (1144), room_account_data_stream_id (1260),
--     user_filters_unique (1281)
--   synapse/storage/schema/main/delta/59/01ignored_user.py
--     CREATE TABLE ignored_users + ignored_users_uniqueness +
--     ignored_users_ignored_user_id
--   synapse/storage/schema/main/delta/76/02, 78   user_filters full_user_id
--     rebuild history (not carried: we key on the full MXID only)
--   synapse/storage/databases/main/account_data.py  (writes, ignored_users
--     denormalization, purge_account_data_for_user)
--   synapse/storage/databases/main/tags.py         (room_tags writers)
--   synapse/storage/databases/main/filtering.py    (user_filters writers)
--
-- Portability choice (PostgreSQL is the reference backend; SQLite is what the
-- tests run; the same DDL also serves MySQL/MariaDB):
--   * NO FOREIGN KEYs anywhere (Synapse has none on these tables; cascade
--     deletes are explicit repository calls in one transaction).
--   * ids / timestamps are BIGINT (stream ids, filter ids). No SQL date types.
--   * Enumerations and ids-that-are-strings are TEXT (Synapse TEXT/bytea):
--     account data types, tags, MXIDs, JSON payloads. No SQL ENUMs.
--   * Identity keys match Synapse exactly and are named the same:
--     account_data_uniqueness (user_id, account_data_type),
--     room_account_data_uniqueness (user_id, room_id, account_data_type),
--     room_tag_uniqueness (user_id, room_id, tag),
--     room_tag_revisions_uniqueness (user_id, room_id),
--     user_filters_unique (user_id, filter_id),
--     ignored_users_uniqueness (ignorer_user_id, ignored_user_id).
--     Synapse declares the first four as named UNIQUE constraints and the last
--     two as UNIQUE indexes; here they are all named UNIQUE indexes, which is
--     the portable spelling of the same key and what the upserts' ON CONFLICT
--     targets name. No table in this domain has a surrogate id column
--     (Synapse has none); SeaORM models these keys as composite primary keys.
--   * user_filters.filter_json is TEXT holding the canonical-JSON encoding of
--     the filter body. Synapse stores bytea; TEXT is the portable spelling and
--     is what add_user_filter compares for exact dedup (equality of the
--     canonical encoding, matching Synapse's byte comparison).
--   * instance_name (account_data, room_account_data, room_tags_revisions) is
--     the MultiWriterIdGenerator writer label, nullable like Synapse's.
--     Writers always SET it (placement_notes "Instance_name columns").
--   * Account-data stream ids come from the shared multi-writer allocator
--     (RESOLVED multiwriter-gap-skip): a stream_sequences row named
--     'account_data' bumped inside the writing transaction, with the writer's
--     watermark recorded in stream_positions. There is NO Postgres SEQUENCE
--     object here (Synapse's account_data_sequence is replaced; non-rollbackable
--     nextval() cannot give ids back on abort). stream_sequences and
--     stream_positions DDL lives in 0700_streams.sql.
--   * No partial (WHERE ...) indexes in this domain; nothing needs a backend
--     branch at DDL time.
--   * Not carried, by design (see schema-account_data.json "dropped"):
--     private_user_data_max_stream_id (legacy single-writer lock table),
--     room_account_data_room_id background index (purge-room helper), the
--     localpart/full_user_id dual columns on user_filters, MSC3391
--     empty-content-as-delete read filtering.

CREATE TABLE IF NOT EXISTS account_data (
    user_id TEXT NOT NULL,
    account_data_type TEXT NOT NULL,
    stream_id BIGINT NOT NULL,
    content TEXT NOT NULL,
    instance_name TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS account_data_uniqueness
    ON account_data (user_id, account_data_type);

CREATE INDEX IF NOT EXISTS account_data_stream_id
    ON account_data (user_id, stream_id);

CREATE TABLE IF NOT EXISTS room_account_data (
    user_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    account_data_type TEXT NOT NULL,
    stream_id BIGINT NOT NULL,
    content TEXT NOT NULL,
    instance_name TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS room_account_data_uniqueness
    ON room_account_data (user_id, room_id, account_data_type);

CREATE INDEX IF NOT EXISTS room_account_data_stream_id
    ON room_account_data (user_id, stream_id);

CREATE TABLE IF NOT EXISTS room_tags (
    user_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    tag TEXT NOT NULL,
    content TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS room_tag_uniqueness
    ON room_tags (user_id, room_id, tag);

CREATE TABLE IF NOT EXISTS room_tags_revisions (
    user_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    stream_id BIGINT NOT NULL,
    instance_name TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS room_tag_revisions_uniqueness
    ON room_tags_revisions (user_id, room_id);

CREATE TABLE IF NOT EXISTS user_filters (
    user_id TEXT NOT NULL,
    filter_id BIGINT NOT NULL,
    filter_json TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS user_filters_unique
    ON user_filters (user_id, filter_id);

-- ignored_users is the denormalization of m.ignored_user_list (Synapse delta
-- 59/01). Written by add_account_data_for_user / remove_account_data_for_user
-- and read in bulk by filters/visibility and push.
CREATE TABLE IF NOT EXISTS ignored_users (
    ignorer_user_id TEXT NOT NULL,
    ignored_user_id TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS ignored_users_uniqueness
    ON ignored_users (ignorer_user_id, ignored_user_id);

CREATE INDEX IF NOT EXISTS ignored_users_ignored_user_id
    ON ignored_users (ignored_user_id);