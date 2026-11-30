-- 1600_moderation — the moderation domain (CS report endpoints).
--
-- Synapse sources:
--   storage/schema/main/full_schemas/72/full.sql.postgres:379-387
--     (event_reports) + 1033-1034 (event_reports_pkey)
--   storage/schema/main/delta/85/06_add_room_reports.sql (room_reports)
--   storage/schema/main/delta/92/07_add_user_reports.sql (user_reports)
--   storage/databases/main/event_reports.py / room_reports / user_reports
--   handlers/room.py:_event_report, handlers/room_member.py report paths,
--   rest/client/report.py
--
-- Reconciliation (docs/design/schema-moderation.json,
-- impl-plan.json domain `moderation`):
--
--   * `users` is NOT this domain's table (accounts owns CREATE TABLE users
--     including shadow_banned / suspended / locked); the repo functions
--     `set_shadow_banned`, `set_user_suspended_status`,
--     `set_user_locked_status`, `get_user_suspended_status`,
--     `get_user_locked_status` are free functions on the users row and the
--     columns are created in 0100_accounts.sql.
--   * `blocked_rooms` lives in rooms (0400_rooms.sql).
--   * Report ids are allocated from the durable sequence rows
--     `event_reports_id_seq` / `room_reports_id_seq` / `user_reports_id_seq`
--     of `stream_sequences` (0700_streams.sql; the "IdGenerator ->
--     DB sequence / max-id inside a transaction" substitution — Synapse's
--     in-memory IdGenerator is process-local and forbidden). `id` stays
--     BIGINT PRIMARY KEY exactly as Synapse's report tables.
--   * Rejected/outlier events are excluded from report queries
--     (always-true filters, RESOLVED events-rejection-outlier) — the filter
--     lives in the repo, not the DDL.
--
-- Portability: PostgreSQL is the reference backend; SQLite is what the tests
-- run. Timestamps are BIGINT unix milliseconds. No enumerations. There are
-- NO FOREIGN KEYS (Synapse declares none on these tables). No partial indexes
-- in this domain.

CREATE TABLE event_reports (
    id BIGINT PRIMARY KEY,
    received_ts BIGINT NOT NULL,
    room_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    reason TEXT,
    content TEXT
);

CREATE TABLE room_reports (
    id BIGINT PRIMARY KEY,
    received_ts BIGINT NOT NULL,
    room_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE user_reports (
    id BIGINT PRIMARY KEY,
    received_ts BIGINT NOT NULL,
    target_user_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    reason TEXT NOT NULL
);

CREATE INDEX user_reports_target_user_id ON user_reports (target_user_id);

CREATE INDEX user_reports_user_id ON user_reports (user_id);