-- 0400_rooms: the `rooms` domain — room identity, aliases, depth floor, admin
-- blocks, room stats, membership, retention, room-DAG edges / forward
-- extremities and the auth-chain cover index.
--
-- Synapse sources (the reference backend is PostgreSQL; SQLite is what the
-- tests run):
--   synapse/storage/schema/main/full_schemas/72/full.sql.postgres
--     blocked_rooms        :80-83      event_auth               :273-277
--     event_auth_chain_links :284-289  event_auth_chains        :296-300
--     event_edges          :305-310    event_forward_extremities:315-318
--     local_current_membership :489-494
--     room_aliases         :719-723    room_depth               :724-727
--     room_memberships     :728-737    room_retention           :738-743
--     room_stats_current   :744-754    room_stats_earliest_token:755-758
--     room_stats_state     :759-771    rooms                    :784-790
--     stream_ordering_to_exterm :825-829
--   synapse/storage/schema/main/delta/74/03_membership_tables_event_stream_ordering.*
--     (denormalised event_stream_ordering on room_memberships /
--      local_current_membership)
--   synapse/storage/databases/main/{room,roommember,events,event_federation,stats}.py
--
-- Portability choices (documented per the data-layer contract):
--   * NO FOREIGN KEYS — Synapse declares none on these tables (the single
--     `event_edges_event_id_fkey` on the postgres full schema is an artefact of
--     that dump's FK section and is deliberately dropped here, matching the
--     "no FKs" rule and SQLite parity). Cascade deletes are repository calls.
--   * Timestamps would be BIGINT unix milliseconds; this domain has none.
--   * Enumerations (membership) are TEXT, not SQL ENUMs.
--   * Primary keys match Synapse exactly where Synapse declares one. Three
--     tables (event_auth, event_auth_chain_links, stream_ordering_to_exterm)
--     have no PK in Synapse — see the per-table notes; SeaORM needs a key so we
--     use the natural key, which is unique in practice.
--   * Partial index `room_memberships_user_room_forgotten` (WHERE forgotten=1)
--     is PostgreSQL-only; SQLite/MySQL get the same column pair as a full
--     btree. See the note at the index.
--   * The `event_auth_chain_id` sequence (Synapse
--     `build_sequence_generator`, events_worker.py) backs auth-chain cover
--     chain-id allocation. It is NOT a MultiWriterIdGenerator stream (those
--     live in the streams domain). The DDL is PostgreSQL-only (commented out
--     below so this file runs unchanged on SQLite); the repository allocates
--     MAX(chain_id)+1 inside the caller's transaction, with the
--     UNIQUE (chain_id, sequence_number) constraint as the concurrency
--     backstop. On PostgreSQL the deployment SHOULD run the sequence block and
--     the repository uses it when the backend is PostgreSQL.
--   * `event_auth_chain_to_calculate` (federation staging for incomplete auth
--     chains) is deliberately NOT created: local persist assigns the cover
--     index inside the locked transaction.

CREATE TABLE rooms (
    room_id TEXT NOT NULL,
    is_public BOOLEAN,
    creator TEXT,
    room_version TEXT,
    has_auth_chain_index BOOLEAN,
    CONSTRAINT rooms_pkey PRIMARY KEY (room_id)
);

-- Synapse: CREATE UNIQUE INDEX blocked_rooms_idx ON blocked_rooms (room_id);
-- one blocker recorded per room ("Can be called multiple times (though we'll
-- only track the last user to block this room)" — the upsert overwrites).
CREATE TABLE blocked_rooms (
    room_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    CONSTRAINT blocked_rooms_idx UNIQUE (room_id)
);

CREATE TABLE room_aliases (
    room_alias TEXT NOT NULL,
    room_id TEXT NOT NULL,
    creator TEXT,
    -- Synapse: CONSTRAINT room_aliases_room_alias_key UNIQUE (room_alias).
    -- No PRIMARY KEY is declared in Synapse; the alias is the natural key and
    -- SeaORM needs one.
    CONSTRAINT room_aliases_room_alias_key PRIMARY KEY (room_alias)
);

-- Synapse: CONSTRAINT room_depth_room_id_key UNIQUE (room_id). min_depth is
-- nullable in the postgres 72 schema and NOT NULL in the sqlite 72 schema;
-- nullable is carried to match the published postgres DDL.
CREATE TABLE room_depth (
    room_id TEXT NOT NULL,
    min_depth BIGINT,
    CONSTRAINT room_depth_room_id_key PRIMARY KEY (room_id)
);

-- Synapse: CONSTRAINT room_stats_current_pkey PRIMARY KEY (room_id).
-- knocked_members added by delta 59/11 (nullable).
CREATE TABLE room_stats_current (
    room_id TEXT NOT NULL,
    current_state_events INTEGER NOT NULL,
    joined_members INTEGER NOT NULL,
    invited_members INTEGER NOT NULL,
    left_members INTEGER NOT NULL,
    banned_members INTEGER NOT NULL,
    local_users_in_room INTEGER NOT NULL,
    completed_delta_stream_id BIGINT NOT NULL,
    knocked_members INTEGER,
    CONSTRAINT room_stats_current_pkey PRIMARY KEY (room_id)
);

-- Synapse: CREATE UNIQUE INDEX room_stats_state_room ON room_stats_state (room_id).
CREATE TABLE room_stats_state (
    room_id TEXT NOT NULL,
    name TEXT,
    canonical_alias TEXT,
    join_rules TEXT,
    history_visibility TEXT,
    encryption TEXT,
    avatar TEXT,
    guest_access TEXT,
    is_federatable BOOLEAN,
    topic TEXT,
    room_type TEXT,
    CONSTRAINT room_stats_state_room UNIQUE (room_id)
);

-- Synapse: CREATE UNIQUE INDEX room_stats_earliest_token_idx ON
-- room_stats_earliest_token (room_id).
CREATE TABLE room_stats_earliest_token (
    room_id TEXT NOT NULL,
    token BIGINT NOT NULL,
    CONSTRAINT room_stats_earliest_token_idx UNIQUE (room_id)
);

-- Current membership of local users only (denormalised from current-state
-- m.room.member events). Synapse: CREATE UNIQUE INDEX
-- local_current_membership_idx ON local_current_membership (user_id, room_id)
-- + CREATE INDEX local_current_membership_room_idx ON ... (room_id).
-- event_stream_ordering is the denormalised copy of events.stream_ordering
-- (delta 74/03).
CREATE TABLE local_current_membership (
    room_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    membership TEXT NOT NULL,
    event_stream_ordering BIGINT,
    CONSTRAINT local_current_membership_idx UNIQUE (user_id, room_id)
);

-- Historical membership rows keyed by the membership event. forgotten is the
-- forget-room flag (delta 27, INTEGER 0/1). display_name / avatar_url from
-- delta 39. event_stream_ordering from delta 74/03.
CREATE TABLE room_memberships (
    event_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    room_id TEXT NOT NULL,
    membership TEXT NOT NULL,
    forgotten INTEGER DEFAULT 0,
    display_name TEXT,
    avatar_url TEXT,
    event_stream_ordering BIGINT,
    CONSTRAINT room_memberships_event_id_key PRIMARY KEY (event_id)
);

-- Synapse: CONSTRAINT room_retention_pkey PRIMARY KEY (room_id, event_id).
-- min_lifetime / max_lifetime are milliseconds.
CREATE TABLE room_retention (
    room_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    min_lifetime BIGINT,
    max_lifetime BIGINT,
    CONSTRAINT room_retention_pkey PRIMARY KEY (room_id, event_id)
);

-- Room DAG prev-event edges. Synapse: CREATE UNIQUE INDEX
-- event_edges_event_id_prev_event_id_idx ON event_edges (event_id,
-- prev_event_id) + CREATE INDEX ev_edges_prev_id ON event_edges
-- (prev_event_id). room_id is nullable in Synapse. is_state marks state-graph
-- edges (default false, NOT NULL).
CREATE TABLE event_edges (
    event_id TEXT NOT NULL,
    prev_event_id TEXT NOT NULL,
    room_id TEXT,
    is_state BOOLEAN NOT NULL DEFAULT false,
    CONSTRAINT event_edges_event_id_prev_event_id_idx UNIQUE (event_id, prev_event_id)
);

-- Forward extremities (tips) of each room's DAG; replaced wholesale on
-- persist. Synapse: CONSTRAINT event_forward_extremities_event_id_room_id_key
-- UNIQUE (event_id, room_id) + indexes ev_extrem_id (event_id) and ev_extrem_room
-- (room_id).
CREATE TABLE event_forward_extremities (
    event_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    CONSTRAINT event_forward_extremities_event_id_room_id_key UNIQUE (event_id, room_id)
);

-- Maps (room_id, stream_ordering) -> extremity event_id so /messages can find
-- the tips in force at a past stream position. Synapse declares NO primary key
-- (only the two indexes below); SeaORM needs a key so the natural triple is
-- used — duplicates of the same triple are meaningless and the repository
-- inserts idempotently.
CREATE TABLE stream_ordering_to_exterm (
    stream_ordering BIGINT NOT NULL,
    room_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    CONSTRAINT stream_ordering_to_exterm_pkey PRIMARY KEY (stream_ordering, room_id, event_id)
);

-- Raw auth-event edges: the source of truth for auth-chain walks (state res
-- v2 get_auth_chain_difference). Synapse declares NO PK and NO unique (an
-- event's auth edges are a set in practice); (event_id, auth_id) is used as
-- the SeaORM key and inserts are ON CONFLICT DO NOTHING so a re-persist of the
-- same edge is a no-op rather than an error.
CREATE TABLE event_auth (
    event_id TEXT NOT NULL,
    auth_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    CONSTRAINT event_auth_pkey PRIMARY KEY (event_id, auth_id)
);

-- Auth-chain cover index: (event_id -> chain_id, sequence_number).
-- Synapse: CONSTRAINT event_auth_chains_pkey PRIMARY KEY (event_id) +
-- CREATE UNIQUE INDEX event_auth_chains_c_seq_index ON event_auth_chains
-- (chain_id, sequence_number).
CREATE TABLE event_auth_chains (
    event_id TEXT NOT NULL,
    chain_id BIGINT NOT NULL,
    sequence_number BIGINT NOT NULL,
    CONSTRAINT event_auth_chains_pkey PRIMARY KEY (event_id),
    CONSTRAINT event_auth_chains_c_seq_index UNIQUE (chain_id, sequence_number)
);

-- Chain-to-chain link edges of the auth-chain cover index (origin -> target).
-- Synapse declares NO PK and NO unique (only event_auth_chain_links_idx on
-- (origin_chain_id, target_chain_id)); the 4-tuple is used as the SeaORM key
-- and inserts are ON CONFLICT DO NOTHING (the cover writer already dedupes).
CREATE TABLE event_auth_chain_links (
    origin_chain_id BIGINT NOT NULL,
    origin_sequence_number BIGINT NOT NULL,
    target_chain_id BIGINT NOT NULL,
    target_sequence_number BIGINT NOT NULL,
    CONSTRAINT event_auth_chain_links_pkey PRIMARY KEY (origin_chain_id, origin_sequence_number, target_chain_id, target_sequence_number)
);

CREATE INDEX public_room_index ON rooms (is_public);
CREATE INDEX room_aliases_id ON room_aliases (room_id);
CREATE INDEX local_current_membership_room_idx ON local_current_membership (room_id);
CREATE INDEX room_memberships_room_id ON room_memberships (room_id);
CREATE INDEX room_memberships_user_id ON room_memberships (user_id);
-- Synapse (PostgreSQL): CREATE INDEX room_memberships_user_room_forgotten ON
-- room_memberships (user_id, room_id) WHERE forgotten = 1;
-- SQLite/MySQL have no reliable partial-index portability story in the
-- migrator, so the same column pair is emitted as a full btree. The partial
-- predicate is a pure optimisation (users can't forget joined/invited rooms,
-- and forgotten rows are rare), so the wider index answers the same queries.
CREATE INDEX room_memberships_user_room_forgotten ON room_memberships (user_id, room_id);
CREATE INDEX room_retention_max_lifetime_idx ON room_retention (max_lifetime);
CREATE INDEX ev_edges_prev_id ON event_edges (prev_event_id);
CREATE INDEX ev_extrem_id ON event_forward_extremities (event_id);
CREATE INDEX ev_extrem_room ON event_forward_extremities (room_id);
CREATE INDEX stream_ordering_to_exterm_idx ON stream_ordering_to_exterm (stream_ordering);
CREATE INDEX stream_ordering_to_exterm_rm_idx ON stream_ordering_to_exterm (room_id, stream_ordering);
CREATE INDEX evauth_edges_id ON event_auth (event_id);
CREATE INDEX event_auth_chain_links_idx ON event_auth_chain_links (origin_chain_id, target_chain_id);

-- ============================================================================
-- PostgreSQL-only section (NOT executed on SQLite/MySQL — kept commented so
-- this file runs unchanged everywhere; the repository falls back to
-- MAX(chain_id)+1 inside the caller's transaction on every backend, with the
-- UNIQUE (chain_id, sequence_number) constraint as the concurrency backstop).
--
-- CREATE SEQUENCE IF NOT EXISTS event_auth_chain_id
--     START WITH 1
--     INCREMENT BY 1
--     NO MINVALUE
--     NO MAXVALUE
--     CACHE 1;
-- ============================================================================