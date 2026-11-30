-- 1400_directory: user directory + published room lists (domain: directory).
--
-- Synapse sources:
--   storage/schema/main/full_schemas/72/full.sql.postgres
--     65-69    appservice_room_list
--     880-884  user_directory
--     886-889  user_directory_search
--     957-960  users_in_public_rooms
--     968-972  users_who_share_private_rooms
--     1146, 1276-1279, 1292-1296  indexes
--   storage/schema/main/full_schemas/72/full.sql.sqlite
--     87-88, 106-108, 117-119, 134-141, 288
--   storage/schema/main/delta/42/user_dir.py   (POSTGRES_TABLE / SQLITE_TABLE)
--   storage/schema/main/delta/39/appservice_room_list.sql
--   storage/schema/main/delta/53/users_in_public_rooms.sql
--   storage/databases/main/user_directory.py
--   storage/databases/main/room.py            (set_room_is_public*)
--
-- Portability (PostgreSQL is the reference backend; SQLite is what the tests
-- run):
--   * NO FOREIGN KEYs — Synapse has none on these tables. Cascade deletes are
--     explicit repository calls (see repo/directory.rs).
--   * No timestamps in this domain. Enumerations (join_rules, guest_access,
--     history_visibility live in the rooms/stats domain, not here) are TEXT.
--   * PRIMARY KEYs: Synapse declares NO PRIMARY KEY on any of these five
--     tables. The unique indexes below are the natural keys. (The SeaORM
--     entities mark the natural key `primary_key` so upsert conflict targets
--     resolve; that is a mapping concern, not DDL.)
--   * Indexes match Synapse's b-tree shapes exactly. Partial indexes: none in
--     this domain.
--   * user_directory_search is BACKEND-SPLIT in Synapse:
--       PostgreSQL: CREATE TABLE user_directory_search
--                     (user_id text, vector tsvector);
--                   CREATE INDEX user_directory_search_fts_idx
--                     ON user_directory_search USING gin (vector);
--       SQLite:     CREATE VIRTUAL TABLE user_directory_search
--                     USING fts4 (user_id, value);
--     One raw-SQL migration cannot emit both, and SQLite's fts4 MATCH path
--     additionally depends on `rank(matchinfo(...))`, a UDF Synapse registers
--     on its sqlite connection (storage/engines/sqlite.py:122). The portable
--     DDL below is the SQLite shape's plain-table equivalent: one `value TEXT`
--     column holding the searchable string (lowercased alphanumeric tokens of
--     localpart + domain + filtered display_name, space-joined — exactly the
--     tokens an FTS index would hold) plus the unique `user_id` index Synapse
--     has on PostgreSQL. `repo::directory::search_user_dir` matches that text
--     with portable word-prefix SQL and ranks deterministically. A future
--     backend-specific migration may replace `value` with `vector tsvector` +
--     GIN on PostgreSQL without changing the repository API.
--
-- Tables (Synapse names, one CREATE per table):
--   user_directory, user_directory_search, users_in_public_rooms,
--   users_who_share_private_rooms, appservice_room_list
--
-- Dropped by design (docs/design/schema-directory.json "dropped"), confirmed
-- against Synapse 72:
--   user_directory_stream_pos — background-updater cursor, not CS-reachable;
--   user_directory_stale_remote_users — federation profile refresh, out of
--     scope (74/01);
--   user_directory.room_id is KEPT (Synapse CREATE TABLE has it, nullable,
--     legacy 42-era column that current storage no longer writes) because the
--     migration is in Synapse's shape; repo/directory.rs never writes it.

CREATE TABLE user_directory (
    user_id TEXT NOT NULL,
    room_id TEXT,
    display_name TEXT,
    avatar_url TEXT
);

CREATE UNIQUE INDEX user_directory_user_idx ON user_directory (user_id);

CREATE INDEX user_directory_room_idx ON user_directory (room_id);

CREATE TABLE user_directory_search (
    user_id TEXT NOT NULL,
    value TEXT
);

CREATE UNIQUE INDEX user_directory_search_user_idx ON user_directory_search (user_id);

-- PostgreSQL only (backend branch — do not emit on SQLite/MySQL):
-- CREATE INDEX user_directory_search_fts_idx ON user_directory_search USING gin (vector);

CREATE TABLE users_in_public_rooms (
    user_id TEXT NOT NULL,
    room_id TEXT NOT NULL
);

CREATE UNIQUE INDEX users_in_public_rooms_u_idx ON users_in_public_rooms (user_id, room_id);

CREATE INDEX users_in_public_rooms_r_idx ON users_in_public_rooms (room_id);

CREATE TABLE users_who_share_private_rooms (
    user_id TEXT NOT NULL,
    other_user_id TEXT NOT NULL,
    room_id TEXT NOT NULL
);

CREATE UNIQUE INDEX users_who_share_private_rooms_u_idx ON users_who_share_private_rooms (user_id, other_user_id, room_id);

CREATE INDEX users_who_share_private_rooms_r_idx ON users_who_share_private_rooms (room_id);

CREATE INDEX users_who_share_private_rooms_o_idx ON users_who_share_private_rooms (other_user_id);

CREATE TABLE appservice_room_list (
    appservice_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    room_id TEXT NOT NULL
);

CREATE UNIQUE INDEX appservice_room_list_idx ON appservice_room_list (appservice_id, network_id, room_id);