-- 0100_accounts.sql — accounts domain (users, profiles, 3pids, account
-- validity, SSO external ids, client IPs, registration tokens, erasure,
-- pending deactivation, user id sequence).
--
-- Synapse sources (the reference backend is PostgreSQL; SQLite is what the
-- tests run):
--   synapse/storage/schema/main/full_schemas/72/full.sql.postgres
--     users:942-956, profiles:567-571, user_threepids:935-941,
--     user_threepid_id_server:929-933, threepid_validation_session:841-848,
--     threepid_validation_token:849-854, account_validity:39-45,
--     user_external_ids:895-899, user_ips:911-918,
--     registration_tokens:674-680, erased_users:270-272,
--     users_pending_deactivation:961-963
--   deltas: 17/user_threepids, 22/user_threepids_unique, 28/upgrade_times,
--     28/users_is_guest, 37/user_threepids, 48/add_user_consent,
--     48/deactivated_users, 50/erasure_store, 53/add_user_type_to_users,
--     53/user_threepid_id.sql, 54/account_validity_with_renewal.sql,
--     55/users_alter_deactivated, 55/track_threepid_validations.sql,
--     56/user_external_ids.sql, 58/09shadow_ban, 58/11user_id_seq.py,
--     63/01create_registration_tokens.sql, 72/06add_consent_ts_to_users,
--     73/03users_approved_column, 76/01_add_profiles_full_user_id_column
--     (deliberately NOT ported: we keep one profile key),
--     80/01_users_alter_locked, 85/01_add_suspended,
--     88/01_custom_profile_fields (profiles.fields)
--
-- Portability rules applied here:
--   * PostgreSQL is the reference DDL. SQLite executes this file verbatim in
--     tests (it accepts SMALLINT/BIGINT/TEXT/BOOLEAN and the FALSE literal).
--     MySQL/MariaDB branches are marked in comments at each site; the
--     migration runner applies them when the configured backend is MySQL.
--   * Timestamps are BIGINT unix milliseconds (project convention), even
--     where Synapse stores seconds in users.creation_ts — see the users
--     comment below.
--   * Enumerations are TEXT/varchar columns, never SQL ENUMs.
--   * NO FOREIGN KEYs anywhere: Synapse has none on these tables and cascade
--     deletes are explicit repository calls in one transaction.
--   * Partial indexes: none are required in this domain (all indexes below
--     are plain btree), so there is no SQLite/MySQL branch to take.
--   * PRIMARY KEY matches Synapse exactly except where the design upgrades a
--     UNIQUE into a PK (users.name, profiles.user_id): "strictly better and
--     not CS-visible". users_pending_deactivation keeps NO primary key and NO
--     unique — Synapse's own comment (registration.py del_user_pending_
--     deactivation) records that duplicates have ended up in it, and
--     del_* deletes every matching row.
--   * user_id_seq: Synapse uses a bare PostgreSQL SEQUENCE (full.sql.postgres
--     905-910). We use a one-row counter table so SQLite/MySQL share one
--     allocation path. The bump is an atomic UPDATE inside the registering
--     transaction (the rollback-safe form of Synapse's IdGenerator).
--   * login_tokens is NOT created here: it moved to the auth domain
--     (0200_auth.sql). accounts repo functions that touch it are ports of
--     Synapse's RegistrationStore methods and operate on the auth-owned
--     table.

-- Local Matrix accounts. One row per MXID.
-- creation_ts: unix MILLISECONDS (Synapse stores seconds; the project-wide
--   convention is Ts = i64 unix ms — see docs/design/placement.json).
-- admin / is_guest / deactivated: SMALLINT 0/1, matching Synapse's smallints.
-- shadow_banned / approved: nullable BOOLEAN with no default (Synapse deltas
--   58/09 and 73/03); NULL approved means "not in approval mode".
-- locked / suspended: BOOLEAN NOT NULL DEFAULT FALSE (deltas 80/01, 85/01).
CREATE TABLE users (
    name TEXT PRIMARY KEY,
    password_hash TEXT,
    creation_ts BIGINT,
    admin SMALLINT NOT NULL DEFAULT 0,
    upgrade_ts BIGINT,
    is_guest SMALLINT NOT NULL DEFAULT 0,
    appservice_id TEXT,
    consent_version TEXT,
    consent_server_notice_sent TEXT,
    consent_ts BIGINT,
    user_type TEXT,
    deactivated SMALLINT NOT NULL DEFAULT 0,
    shadow_banned BOOLEAN,
    approved BOOLEAN,
    locked BOOLEAN NOT NULL DEFAULT FALSE,
    suspended BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX users_creation_ts ON users (creation_ts);

-- Public profile of a local user. One row per user.
-- fields: custom profile fields (MSC profile fields), a JSON object of
--   field name -> string value. Synapse uses JSONB (delta 88/01); we carry
--   the payload as canonical JSON text in a TEXT column so PostgreSQL,
--   MySQL and SQLite share one shape (CS-invisible). If the workspace's
--   sea-orm dependency enables `with-json`, this column can become JSONB
--   on PostgreSQL / JSON on MySQL and the entity column becomes Json.
-- full_user_id (Synapse 76/01) is deliberately NOT ported: user_id is the
--   single full-MXID key.
CREATE TABLE profiles (
    user_id TEXT PRIMARY KEY,
    displayname TEXT,
    avatar_url TEXT,
    fields TEXT
);

-- Third-party identifiers bound to a local account.
-- UNIQUE (medium, address): delta 22 — a 3pid maps to at most one account.
-- The legacy non-unique user_threepids_medium_address index (full.sql 1288)
-- duplicates the unique constraint and is not emitted.
CREATE TABLE user_threepids (
    user_id TEXT NOT NULL,
    medium TEXT NOT NULL,
    address TEXT NOT NULL,
    validated_at BIGINT NOT NULL,
    added_at BIGINT NOT NULL,
    CONSTRAINT medium_address UNIQUE (medium, address)
);

CREATE INDEX user_threepids_user_id ON user_threepids (user_id);

-- Identity-server bind records for 3pids (delta 53/user_threepid_id.sql).
CREATE TABLE user_threepid_id_server (
    user_id TEXT NOT NULL,
    medium TEXT NOT NULL,
    address TEXT NOT NULL,
    id_server TEXT NOT NULL
);

CREATE UNIQUE INDEX user_threepid_id_server_idx
    ON user_threepid_id_server (user_id, medium, address, id_server);

-- In-flight 3pid validation sessions (delta 55/track_threepid_validations.sql).
CREATE TABLE threepid_validation_session (
    session_id TEXT PRIMARY KEY,
    medium TEXT NOT NULL,
    address TEXT NOT NULL,
    client_secret TEXT NOT NULL,
    last_send_attempt BIGINT NOT NULL,
    validated_at BIGINT
);

-- Single-use tokens mailed/SMS'd during 3pid validation.
CREATE TABLE threepid_validation_token (
    token TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    next_link TEXT,
    expires BIGINT NOT NULL
);

CREATE INDEX threepid_validation_token_session_id
    ON threepid_validation_token (session_id);

-- Account-expiration (MSC3013-style) state. Row absent when the user has no
-- expiry (delta 54/account_validity_with_renewal.sql + 59/12 token_used_ts_ms).
CREATE TABLE account_validity (
    user_id TEXT PRIMARY KEY,
    expiration_ts_ms BIGINT NOT NULL,
    email_sent BOOLEAN NOT NULL,
    renewal_token TEXT,
    token_used_ts_ms BIGINT
);

CREATE INDEX account_validity_email_sent_idx
    ON account_validity (email_sent, expiration_ts_ms);

CREATE UNIQUE INDEX account_validity_renewal_string_idx
    ON account_validity (renewal_token);

-- SSO / identity-provider subject -> local MXID (delta 56/user_external_ids.sql).
CREATE TABLE user_external_ids (
    auth_provider TEXT NOT NULL,
    external_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    UNIQUE (auth_provider, external_id)
);

CREATE INDEX user_external_ids_user_id_idx ON user_external_ids (user_id);

-- Per-user client connection metadata, keyed by the opaque access-token
-- string that carried the request (Synapse shape: not an FK to
-- access_tokens.id).
CREATE TABLE user_ips (
    user_id TEXT NOT NULL,
    access_token TEXT NOT NULL,
    device_id TEXT,
    ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    last_seen BIGINT NOT NULL
);

CREATE UNIQUE INDEX user_ips_user_token_ip_unique_index
    ON user_ips (user_id, access_token, ip);

CREATE INDEX user_ips_device_id ON user_ips (user_id, device_id, last_seen);
CREATE INDEX user_ips_last_seen ON user_ips (user_id, last_seen);
CREATE INDEX user_ips_last_seen_only ON user_ips (last_seen);

-- Shared-secret tokens for m.login.registration_token (MSC3282,
-- delta 63/01create_registration_tokens.sql). pending/completed counters let
-- concurrent registrations be guarded without a process-local allocator.
CREATE TABLE registration_tokens (
    token TEXT NOT NULL,
    uses_allowed INTEGER,
    pending INTEGER NOT NULL,
    completed INTEGER NOT NULL,
    expiry_time BIGINT,
    UNIQUE (token)
);

-- Marker rows for accounts that requested erasure on deactivate
-- (delta 50/erasure_store.sql).
CREATE TABLE erased_users (
    user_id TEXT NOT NULL
);

CREATE UNIQUE INDEX erased_users_user ON erased_users (user_id);

-- Work list of accounts whose rooms/devices must still be cleaned up after
-- deactivateAccount (delta 48/deactivated_users.sql). NO unique index, on
-- purpose — see the header. add_* is a plain insert; del_* deletes all rows
-- for the user.
CREATE TABLE users_pending_deactivation (
    user_id TEXT NOT NULL
);

-- Durable monotonic allocator for numeric MXC localparts (generate_user_id).
-- Singleton row id = 0. Divergence from Synapse's bare PostgreSQL sequence
-- (full.sql.postgres:905-910): the same allocation must work on
-- Postgres/MySQL/SQLite, so we keep a counter row and bump it with an atomic
-- UPDATE inside the registering transaction.
CREATE TABLE user_id_seq (
    id BIGINT PRIMARY KEY,
    last_allocated BIGINT NOT NULL DEFAULT 0
);

INSERT INTO user_id_seq (id, last_allocated) VALUES (0, 0);