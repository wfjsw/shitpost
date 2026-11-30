-- 0200_auth.sql — auth domain (access/refresh tokens, UIAA sessions, login
-- tokens, OpenID tokens, generic session store, durable http_txn_id cache)
-- plus the extra table auth_id_seq (IdGenerator replacement, see below).
--
-- Synapse sources (the reference backend is PostgreSQL; SQLite is what the
-- tests run):
--   synapse/storage/schema/main/full_schemas/72/full.sql.postgres
--     access_tokens:15-25 + constraints 982-984 (pkey/unique), 1143
--       (access_tokens_device_id), 1299-1300 (refresh_token_id FK, not
--       ported), open_id_tokens:528-532 + 1048 (pkey), 1239
--       (ts_valid_until_ms index), refresh_tokens:665-673 + 1086-1088
--       (pkey/unique), 1258 (partial next_token_id index), 1319-1320
--       (next_token_id FK, not ported), sessions:807-812 + 1118 (unique),
--       ui_auth_sessions:855-863 + 1132 (unique),
--       ui_auth_sessions_credentials:864-868 + 1128 (unique),
--       ui_auth_sessions_ips:869-873 + 1130 (unique)
--   full.schemas/72/full.sql.sqlite — inline UNIQUE/PK shapes for
--     open_id_tokens:69, refresh_tokens:435-444, sessions:492-498,
--     ui_auth_sessions:303-314, ui_auth_sessions_credentials:315-322,
--     ui_auth_sessions_ips:328-335
--   deltas: 55/access_token_expiry.sql (valid_until_ms),
--     58/22puppet_token.sql (puppets_user_id), 58/03persist_ui_auth.sql,
--     58/07persist_ui_auth_ips.sql, 58/26access_token_last_validated.sql,
--     59/14refresh_tokens.sql (refresh_token_id, used),
--     65/10_expirable_refresh_tokens.sql (expiry_ts,
--       ultimate_session_expiry_ts), 68/04_refresh_tokens_index_next_token_id
--       .sql (partial index), 73/10login_tokens.sql (login_tokens),
--     84/04_access_token_index.sql (access_tokens_refresh_token_id_idx)
--   storage/databases/main/{registration,ui_auth,session,openid}.py
--   rest/client/transactions.py (HttpTransactionCache — Synapse keeps it in
--     process memory; http_txn_id below is the durable replacement)
--
-- Portability rules applied here:
--   * PostgreSQL is the reference DDL. SQLite executes this file verbatim in
--     tests (it accepts BIGINT/TEXT/INTEGER/BOOLEAN and the FALSE literal).
--     MySQL/MariaDB branches are marked in comments at each site.
--   * Timestamps are BIGINT unix milliseconds (creation_time, expiry_ts,
--     used_ts, ts_valid_until_ms, expiry_time_ms, valid_until_ms,
--     last_validated, created_ts). Never a datetime type.
--   * Enumerations are TEXT columns, never SQL ENUMs. `used` is a nullable
--     BOOLEAN exactly as Synapse has it (NULL reads as false).
--   * NO FOREIGN KEYs anywhere: Synapse's FKs on this domain
--     (access_tokens.refresh_token_id -> refresh_tokens(id) ON DELETE
--     CASCADE, refresh_tokens.next_token_id -> refresh_tokens(id) ON DELETE
--     CASCADE, ui_auth_sessions_* -> ui_auth_sessions(session_id)) are
--     dropped. Cascade deletes are explicit repository calls in one
--     transaction (repo/auth.rs replace_refresh_token, delete_old_ui_auth_
--     sessions, user_delete_access_tokens).
--   * PRIMARY KEY / UNIQUE match Synapse exactly:
--       access_tokens            PRIMARY KEY (id), UNIQUE (token)
--       refresh_tokens           PRIMARY KEY (id), UNIQUE (token)
--       login_tokens             PRIMARY KEY (token) (delta 73/10)
--       open_id_tokens           PRIMARY KEY (token)
--       sessions                 UNIQUE (session_type, session_id) — no PK
--       ui_auth_sessions         UNIQUE (session_id) — no PK
--       ui_auth_sessions_credentials UNIQUE (session_id, stage_type) — no PK
--       ui_auth_sessions_ips     UNIQUE (session_id, ip, user_agent) — no PK
--     Tables Synapse declares with UNIQUE-but-no-PK keep exactly that here;
--     the SeaORM entities promote the unique key to `primary_key` so
--     ActiveModel updates can name the row (see entity/mod.rs).
--   * Partial indexes: Synapse has exactly one in this domain,
--     refresh_tokens_next_token_id (68/04) with `WHERE next_token_id IS NOT
--     NULL`. The executable statement below is the plain btree so SQLite is
--     never handed a partial index; the PostgreSQL branch keeps the partial
--     form:
--       CREATE INDEX refresh_tokens_next_token_id ON refresh_tokens
--         (next_token_id) WHERE next_token_id IS NOT NULL;
--     (MySQL: plain btree, same as the statement below.)
--   * auth_id_seq: Synapse allocates access_tokens.id / refresh_tokens.id
--     from in-memory IdGenerators seeded with MAX(id)
--     (storage/util/id_generators.py IdGenerator, registration.py:2713-2714).
--     Process-local counters are forbidden by the stateless contract and
--     bare PostgreSQL SEQUENCE objects do not exist on SQLite, so both ids
--     come from the one-row-per-sequence counter table auth_id_seq (plus
--     http_txn_id.id, whose surrogate id has no Synapse analogue), bumped
--     with `UPDATE ... SET last_id = last_id + 1 ... RETURNING last_id`
--     inside the allocating transaction. The row lock serialises concurrent
--     allocation, and a rollback returns the ids. Same shape as
--     stream_sequences (0700_streams.sql) and user_id_seq
--     (0100_accounts.sql).
--   * http_txn_id: Synapse has NO table for this — HttpTransactionCache
--     (rest/client/transactions.py) is an in-process dict of in-flight
--     requests with a 30-60 minute TTL. The stateless contract makes that a
--     durable table (impl-plan blockers_resolved http-txn-id). Only
--     completed (status_code, response_json) tuples are stored; raised
--     errors (including UIAA 401s) are never cached. The row is written in
--     the SAME transaction as the operation's durable side effects so a
--     concurrent duplicate blocks on the UNIQUE and then replays the
--     winner's response. created_ts is reaped after one hour.

-- Opaque access tokens. A token is valid iff its row exists and is not past
-- valid_until_ms. login/register/refresh mint rows; logout, logout/all,
-- device deletion and password change revoke by deleting rows. `used` marks
-- that a refresh-derived access token has been presented (rotation-reuse
-- detection). `puppets_user_id` is the appservice puppet the request acts as;
-- `user_id` is the token owner — the auth authority reads
-- COALESCE(puppets_user_id, user_id).
CREATE TABLE access_tokens (
    id BIGINT NOT NULL,
    user_id TEXT NOT NULL,
    device_id TEXT,
    token TEXT NOT NULL,
    valid_until_ms BIGINT,
    puppets_user_id TEXT,
    last_validated BIGINT,
    refresh_token_id BIGINT,
    used BOOLEAN,
    CONSTRAINT access_tokens_pkey PRIMARY KEY (id),
    CONSTRAINT access_tokens_token_key UNIQUE (token)
);

-- Synapse 72/full.sql.postgres:1143 — lookup of a user's tokens per device.
CREATE INDEX access_tokens_device_id ON access_tokens (user_id, device_id);

-- Synapse delta 84/04 (background_updates 8404, registration.py:2627) —
-- supports the access_tokens -> refresh_tokens join and the FK cascade
-- emulations in repo/auth.rs.
CREATE INDEX access_tokens_refresh_token_id_idx ON access_tokens (refresh_token_id);

-- MSC2918 refresh tokens. Each refresh mints a new refresh token and links it
-- via next_token_id; access_tokens.refresh_token_id points at the refresh
-- that produced the access token. expiry_ts caps use of this row;
-- ultimate_session_expiry_ts caps the whole session and cannot be extended
-- past it. Rotation keeps the last two rows (see replace_refresh_token).
CREATE TABLE refresh_tokens (
    id BIGINT NOT NULL,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    token TEXT NOT NULL,
    next_token_id BIGINT,
    expiry_ts BIGINT,
    ultimate_session_expiry_ts BIGINT,
    CONSTRAINT refresh_tokens_pkey PRIMARY KEY (id),
    CONSTRAINT refresh_tokens_token_key UNIQUE (token)
);

-- Synapse delta 68/04: partial index (PostgreSQL branch above). Plain btree
-- so SQLite executes this file verbatim.
CREATE INDEX refresh_tokens_next_token_id ON refresh_tokens (next_token_id);

-- User-interactive authentication sessions. One row per UIAA flow. The
-- (clientdict, uri, method) tuple is immutable for the session lifetime and
-- is re-checked at every stage. Persisted so UIAA spans processes without a
-- process-local session map (databases/main/ui_auth.py:54-114).
CREATE TABLE ui_auth_sessions (
    session_id TEXT NOT NULL,
    creation_time BIGINT NOT NULL,
    serverdict TEXT NOT NULL,
    clientdict TEXT NOT NULL,
    uri TEXT NOT NULL,
    method TEXT NOT NULL,
    description TEXT NOT NULL,
    CONSTRAINT ui_auth_sessions_session_id_key UNIQUE (session_id)
);

-- Completed UIAA stage results. One row per (session, stage_type); upserted
-- so re-completing a stage is idempotent (registration).
CREATE TABLE ui_auth_sessions_credentials (
    session_id TEXT NOT NULL,
    stage_type TEXT NOT NULL,
    result TEXT NOT NULL,
    CONSTRAINT ui_auth_sessions_credentials_session_id_stage_type_key
        UNIQUE (session_id, stage_type)
);

-- IPs and user agents seen during a UIAA session (databases/main/ui_auth.py
-- add_user_agent_ip_to_ui_auth_session / get_user_agents_ips_to_ui_auth_
-- session).
CREATE TABLE ui_auth_sessions_ips (
    session_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    CONSTRAINT ui_auth_sessions_ips_session_id_ip_user_agent_key
        UNIQUE (session_id, ip, user_agent)
);

-- Short-lived m.login.token credentials (mainly SSO). generateLoginToken
-- mints a row; login consumes it (used_ts) and can invalidate siblings by
-- auth_provider_session_id. One-shot: used tokens are never reusable
-- (delta 73/10login_tokens.sql).
CREATE TABLE login_tokens (
    token TEXT NOT NULL,
    user_id TEXT NOT NULL,
    expiry_ts BIGINT NOT NULL,
    used_ts BIGINT,
    auth_provider_id TEXT,
    auth_provider_session_id TEXT,
    CONSTRAINT login_tokens_pkey PRIMARY KEY (token)
);

-- Synapse 73/10: "We're sometimes querying them by their session ID we got
-- from their IDP".
CREATE INDEX login_tokens_auth_provider_idx
    ON login_tokens (auth_provider_id, auth_provider_session_id);

-- Synapse 73/10: "We're deleting them by their expiration time".
CREATE INDEX login_tokens_expiry_time_idx ON login_tokens (expiry_ts);

-- OpenID tokens issued by POST /user/{user_id}/openid/request_token. A
-- separate credential family from access_tokens: they do not authenticate
-- Client-Server requests and are never revoked by logout/password change —
-- expiry only (Synapse storage/databases/main/openid.py).
CREATE TABLE open_id_tokens (
    token TEXT NOT NULL,
    ts_valid_until_ms BIGINT NOT NULL,
    user_id TEXT NOT NULL,
    CONSTRAINT open_id_tokens_pkey PRIMARY KEY (token)
);

CREATE INDEX open_id_tokens_ts_valid_until_ms ON open_id_tokens (ts_valid_until_ms);

-- Generic durable session key-value store used by SSO login continuations
-- (databases/main/session.py). session_type namespaces the key. Rows are
-- deleted once expiry_time_ms has passed; get_session filters on the expiry
-- so a row is invisible before the reaper runs.
CREATE TABLE sessions (
    session_type TEXT NOT NULL,
    session_id TEXT NOT NULL,
    value TEXT NOT NULL,
    expiry_time_ms BIGINT NOT NULL,
    CONSTRAINT sessions_session_type_session_id_key UNIQUE (session_type, session_id)
);

-- Durable HttpTransactionCache (impl-plan blockers_resolved http-txn-id).
-- Identity is (requester_key, txn_id). requester_key is
--   'user:<uid>:<did>' | 'guest:<uid>' | 'appservice:<as_id>' | 'token:<id>'
-- (rest/client/transactions.py _get_transaction_key, MSC3970 shape).
-- txn_id is the {txnId} path component, or '<METHOD> <path>' when the
-- endpoint has no txnId component. method/path are the request they answered
-- and are kept for replay validation and debugging. status_code +
-- response_json are the completed response only — errors are never cached.
CREATE TABLE http_txn_id (
    id BIGINT NOT NULL,
    requester_key TEXT NOT NULL,
    txn_id TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_ts BIGINT NOT NULL,
    CONSTRAINT http_txn_id_pkey PRIMARY KEY (id),
    CONSTRAINT http_txn_id_requester_key_txn_id_key UNIQUE (requester_key, txn_id)
);

-- Reaper (authentication binary, one hour window; Synapse keeps its
-- in-memory map for 30-60 minutes).
CREATE INDEX http_txn_id_created_ts ON http_txn_id (created_ts);

-- Durable monotonic allocators for access_tokens.id, refresh_tokens.id and
-- http_txn_id.id (see the portability note above). One row per sequence
-- name; the bump is an atomic UPDATE ... RETURNING inside the allocating
-- statement, so two processes can never allocate the same id and a rollback
-- returns the id.
CREATE TABLE auth_id_seq (
    name TEXT PRIMARY KEY,
    last_id BIGINT NOT NULL
);

INSERT INTO auth_id_seq (name, last_id) VALUES ('access_tokens', 0);
INSERT INTO auth_id_seq (name, last_id) VALUES ('refresh_tokens', 0);
INSERT INTO auth_id_seq (name, last_id) VALUES ('http_txn_id', 0);