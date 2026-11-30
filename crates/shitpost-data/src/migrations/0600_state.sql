-- 0600_state — the state domain (current state + state groups).
--
-- Synapse sources (the state store is schema/state/ in Synapse — the tables
-- live in the same database for us):
--   storage/schema/state/full_schemas/72/full.sql.postgres:1-29
--     (state_group_edges, state_groups, state_groups_state)
--   storage/schema/main/full_schemas/72/full.sql.postgres:97-104
--     (current_state_delta_stream)
--   full.sql.postgres:106-112 + full.sql.sqlite:13 (current_state_events)
--   full.sql.postgres:397-400 + full.sql.sqlite:31 (event_to_state_groups)
--   full.sql.postgres:996-998 (current_state_events uniques)
--   full.sql.postgres:1153 + full.sql.sqlite:636 (member partial indexes)
--   storage/databases/main/state.py
--
-- Reconciliation (docs/design/placement.json placement_notes,
-- docs/design/RESOLVED.md, impl-plan.json domain `state`):
--
--   * This domain is the SOLE owner of `event_to_state_groups` (the rooms and
--     events domain claims are dropped) and the ONLY writer of
--     `current_state_events` (`state::update_current_state`). Persist calls
--     `upsert_event_to_state_group` inside its transaction.
--   * `current_state_events.event_stream_ordering` is KEPT as a soft
--     reference to `events.stream_ordering` (placement_notes: no FK, and we
--     do NOT carry Synapse's later `event_stream_ordering2` rewrite /
--     delta/79/04 race dodge — the persist-transaction write order is
--     enough and is portable).
--   * `state_groups.id` is allocated by `streams::allocate_stream_ids` on the
--     `state_group_id_seq` row of `stream_sequences` inside the caller's
--     transaction (the "max-id / sequence inside a transaction" substitution
--     for Synapse's `state_group_id_seq` Postgres sequence, which we do not
--     carry — backend-neutral, rollback hands ids back). The row is
--     provisioned on first allocation; 0700_streams.sql creates the table,
--     so nothing is seeded here (this file runs before 0700).
--
-- Portability: PostgreSQL is the reference backend; SQLite is what the tests
-- run. No timestamps in this domain. Enumerations (membership) are TEXT.
-- There are NO FOREIGN KEYS (Synapse parity). Both partial indexes
-- (`current_state_events_member_index`, `current_state_events_membership_idx`)
-- are emitted for PostgreSQL and SQLite; MySQL/MariaDB has no partial indexes —
-- see the commented branches.

CREATE TABLE current_state_events (
    event_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    type TEXT NOT NULL,
    state_key TEXT NOT NULL,
    membership TEXT,
    event_stream_ordering BIGINT
);

CREATE UNIQUE INDEX current_state_events_event_id_key ON current_state_events (event_id);

CREATE UNIQUE INDEX current_state_events_room_id_type_state_key_key ON current_state_events (room_id, type, state_key);

CREATE INDEX current_state_events_member_index ON current_state_events (state_key) WHERE type = 'm.room.member';

CREATE INDEX current_state_events_membership_idx ON current_state_events (room_id, membership) WHERE type = 'm.room.member';

-- MySQL/MariaDB only (backend branch — do not emit on PostgreSQL/SQLite):
-- CREATE INDEX current_state_events_member_index ON current_state_events (state_key, type);
-- CREATE INDEX current_state_events_membership_idx ON current_state_events (room_id, membership, type);

CREATE TABLE current_state_delta_stream (
    stream_id BIGINT NOT NULL,
    room_id TEXT NOT NULL,
    type TEXT NOT NULL,
    state_key TEXT NOT NULL,
    event_id TEXT,
    prev_event_id TEXT,
    instance_name TEXT
);

CREATE INDEX current_state_delta_stream_stream ON current_state_delta_stream (stream_id);

CREATE INDEX current_state_delta_stream_room_stream ON current_state_delta_stream (room_id, stream_id);

CREATE TABLE state_groups (
    id BIGINT PRIMARY KEY,
    room_id TEXT NOT NULL,
    event_id TEXT NOT NULL
);

CREATE INDEX state_groups_room_id_idx ON state_groups (room_id);

CREATE TABLE state_groups_state (
    state_group BIGINT NOT NULL,
    room_id TEXT NOT NULL,
    type TEXT NOT NULL,
    state_key TEXT NOT NULL,
    event_id TEXT NOT NULL
);

CREATE INDEX state_groups_state_type_idx ON state_groups_state (state_group, type, state_key);

CREATE TABLE state_group_edges (
    state_group BIGINT NOT NULL,
    prev_state_group BIGINT NOT NULL
);

CREATE UNIQUE INDEX state_group_edges_unique_idx ON state_group_edges (state_group, prev_state_group);

CREATE INDEX state_group_edges_prev_idx ON state_group_edges (prev_state_group);

CREATE TABLE event_to_state_groups (
    event_id TEXT NOT NULL,
    state_group BIGINT NOT NULL
);

CREATE UNIQUE INDEX event_to_state_groups_event_id ON event_to_state_groups (event_id);

CREATE INDEX event_to_state_groups_sg_index ON event_to_state_groups (state_group);