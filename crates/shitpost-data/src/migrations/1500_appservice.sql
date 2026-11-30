-- 1500_appservice: application-service registry + delivery bookkeeping
-- (domain: appservice).
--
-- Synapse sources:
--   storage/schema/main/full_schemas/72/full.sql.postgres
--     46-53     application_services_state (as_id, state, *_stream_id)
--     54-64     application_services_txn_id_seq + application_services_txns
--     70-74     appservice_stream_position (lock, stream_ordering) + CHECK
--     989-990   application_services_state_pkey PRIMARY KEY (as_id)
--     991-992   application_services_txns UNIQUE (as_id, txn_id)
--     993-994   appservice_stream_position UNIQUE (lock)
--     1145      application_services_txns_id INDEX (as_id)
--     1327      INSERT INTO appservice_stream_position VALUES ('X', 0)
--     1335      setval('application_services_txn_id_seq', 1, false)
--   storage/schema/main/full_schemas/72/full.sql.sqlite  (same shapes)
--   storage/schema/main/delta/15/appservice_txns.sql
--   storage/schema/main/delta/34/appservice_stream.sql
--   storage/schema/main/delta/58/21as_device_stream.sql
--   storage/schema/main/delta/68/02_msc2409_add_device_id_appservice_stream_type.sql
--   storage/schema/main/delta/68/06_msc3202_add_device_list_appservice_stream_type.sql
--   storage/schema/main/delta/72/04drop_column_application_services_state_last_txn.sql
--   storage/databases/main/appservice.py  (the store this domain ports)
--
-- Tables (Synapse names):
--   application_services            -- INVENTED, see below
--   application_services_state
--   application_services_txns
--   appservice_stream_position
--
-- application_services is INVENTED: Synapse keeps the registry in YAML
-- (synapse/config/appservice.py load_appservices + synapse/appservice/
-- __init__.py ApplicationService) and never has this table. We mirror it into
-- SQL because as_token lookup, namespace / exclusive-user checks and AS
-- interest matching must share one durable authority across processes
-- (docs/design/schema-appservice.json). PRIMARY KEY (id) plus UNIQUE (token)
-- and UNIQUE (sender): Synapse rejects a duplicate as_id / as_token / sender
-- while loading the YAML, so those checks become table constraints here.
-- Write path is the idempotent config import at appservice-binary startup
-- (RESOLVED.md overbuilt-surfaces); CS handlers only read.
--
-- Portability (PostgreSQL is the reference backend; SQLite is what the tests
-- run; MySQL/MariaDB is best-effort):
--
--   * NO FOREIGN KEYs. Synapse has none on these tables; `as_id` references
--     application_services.id logically and is maintained by the repository
--     (cascade deletes are explicit repo calls in one transaction).
--
--   * Timestamps: none in this domain. Enumerations are TEXT —
--     application_services_state.state is Synapse's VARCHAR(5) holding
--     'up' | 'down' | NULL with no CHECK constraint (NULL means "row exists
--     but we have not learned a state yet", see get_appservice_state).
--     application_services.rate_limited / supports_ephemeral are BOOLEAN
--     (SQLite stores 0/1). No SQL ENUMs anywhere.
--
--   * PRIMARY KEYs match Synapse exactly. Only application_services_state has
--     a real PRIMARY KEY (as_id). application_services_txns is keyed by
--     UNIQUE (as_id, txn_id) alone and appservice_stream_position by
--     UNIQUE (lock) alone, exactly as full.sql.postgres:991-994. (The SeaORM
--     entities promote the natural keys to `primary_key` so upsert conflict
--     targets and find_by_id resolve; that is a mapping concern, not DDL.)
--
--   * Indexes match Synapse: application_services_txns_id (as_id) — the
--     retry-head scan (get_oldest_unsent_txn) filters and orders by as_id.
--     Partial indexes: none in this domain.
--
--   * Sequences. Synapse allocates application_services_txns.txn_id from the
--     Postgres SEQUENCE application_services_txn_id_seq (START WITH 1) and
--     falls back to max(txn_id) on SQLite/MySQL (storage/util/sequence.py
--     build_sequence_generator + appservice.py get_max_as_txn_id). We do NOT
--     create SEQUENCE objects (placement.json: sequences that back id
--     generators live as stream_sequences rows or as max-id inside the insert
--     transaction; this is not a MultiWriter stream id). repo::appservice::
--     create_appservice_txn allocates with Synapse's own fallback query
--       SELECT COALESCE(MAX(txn_id), 0) FROM application_services_txns
--     + 1 inside the insert, guarded by UNIQUE (as_id, txn_id) and a bounded
--     retry, so ids stay unique per (as_id, txn_id) and grow per as_id in
--     insert order. PostgreSQL-only branch, NOT emitted on SQLite/MySQL:
--       CREATE SEQUENCE application_services_txn_id_seq
--           START WITH 1 INCREMENT BY 1 NO MINVALUE NO MAXVALUE CACHE 1;
--       SELECT pg_catalog.setval('application_services_txn_id_seq', 1, false);
--
--   * appservice_stream_position is a singleton: Synapse seeds ('X', 0) with
--     CHECK (lock = 'X') and we seed the same row so get_appservice_last_pos /
--     set_appservice_last_pos always find exactly one row. The lock column is
--     Synapse's, kept so the singleton is expressible on all three backends.

CREATE TABLE application_services (
    id TEXT NOT NULL,
    token TEXT NOT NULL,
    sender TEXT NOT NULL,
    url TEXT,
    hs_token TEXT,
    namespaces TEXT,
    protocols TEXT,
    rate_limited BOOLEAN NOT NULL DEFAULT TRUE,
    supports_ephemeral BOOLEAN NOT NULL DEFAULT FALSE,
    ip_range_whitelist TEXT,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX application_services_token_key ON application_services (token);

CREATE UNIQUE INDEX application_services_sender_key ON application_services (sender);

CREATE TABLE application_services_state (
    as_id TEXT NOT NULL,
    state TEXT,
    read_receipt_stream_id BIGINT,
    presence_stream_id BIGINT,
    to_device_stream_id BIGINT,
    device_list_stream_id BIGINT,
    PRIMARY KEY (as_id)
);

CREATE TABLE application_services_txns (
    as_id TEXT NOT NULL,
    txn_id BIGINT NOT NULL,
    event_ids TEXT NOT NULL
);

CREATE UNIQUE INDEX application_services_txns_as_id_txn_id_key ON application_services_txns (as_id, txn_id);

CREATE INDEX application_services_txns_id ON application_services_txns (as_id);

CREATE TABLE appservice_stream_position (
    lock TEXT NOT NULL DEFAULT 'X',
    stream_ordering BIGINT,
    CHECK (lock = 'X')
);

CREATE UNIQUE INDEX appservice_stream_position_lock_key ON appservice_stream_position (lock);

INSERT INTO appservice_stream_position (lock, stream_ordering) VALUES ('X', 0);