-- 1300_push: durable tables for the `push` domain.
--
-- Domain: push (pushers / deleted_pushers / push_rules* / event_push_*).
--
-- Synapse sources (the shape this file ports):
--   synapse/storage/schema/main/full_schemas/72/full.sql.postgres
--     deleted_pushers        :118-123   event_push_actions          :332-343
--     event_push_actions_staging :345-353   event_push_summary      :354-362
--     event_push_summary_last_receipt_stream_id :363-367
--     event_push_summary_stream_ordering        :368-372
--     push_rules             :572-580   push_rules_enable           :581-586
--     push_rules_stream      :587-597   pushers (as pushers2)       :604-620
--   deltas: 28/event_push_actions.sql, 30/deleted_pushers.sql,
--     30/push_rule_stream.sql, 40/event_push_summary.sql,
--     46/drop_unique_deleted_pushers.sql, 47/push_actions_staging.sql,
--     58/15unread_count.sql, 71/02event_push_summary_unique.sql,
--     72/01event_push_summary_receipt.sql, 72/06thread_notifications.sql,
--     73/02add_pusher_enabled.sql, 73/03pusher_device_id.sql,
--     73/05old_push_actions.sql, 73/06thread_notifications_thread_id_idx.sql,
--     73/23_fix_thread_index.sql, 77/06thread_notifications_not_null*,
--     83/06_event_push_summary_room.sql, 85/02_add_instance_names.sql.
--
-- Portability choices (PostgreSQL is the reference backend; SQLite is what the
-- tests run; MySQL/MariaDB must accept this text unchanged):
--
--   * Timestamps are BIGINT Unix milliseconds (`ts`, `last_success`,
--     `failing_since`, `inserted_ts`).
--   * Enumerations (`kind`, `op`, `thread_id`, `instance_name`, ...) are TEXT.
--   * NO FOREIGN KEYs — Synapse has none on these tables.
--   * `id` columns that Synapse backed with an in-memory IdGenerator
--     (push_rules.id, push_rules_enable.id) are plain BIGINT PRIMARY KEY here.
--     The repository allocates `max(id) + 1` inside the caller's transaction
--     (the sanctioned "IdGenerator -> max-id inside a transaction" form).
--     No BIGSERIAL / AUTOINCREMENT / GENERATED ... AS IDENTITY: none of those
--     three spellings is valid on all backends from one file.
--   * pushers.id and deleted_pushers.stream_id are MultiWriterIdGenerator
--     stream ids: allocated from the shared `stream_sequences` row named
--     `pushers_sequence` (streams domain table; see repo/push.rs). Not
--     autoincrement — the id IS the pushers-stream token.
--   * push_rules_stream.stream_id likewise comes from `push_rules_stream_sequence`.
--   * Singleton lock rows use CHAR(1) + CHECK (lock = 'X') + UNIQUE(lock) and
--     are seeded exactly once here (Synapse full.sql:1328-1329).
--   * Partial indexes (PostgreSQL only in Synapse) are NOT emitted here:
--       event_push_actions_highlights_index   (user_id, room_id,
--           topological_ordering, stream_ordering) WHERE highlight = 1
--       event_push_actions_stream_highlight_index (highlight, stream_ordering)
--           WHERE highlight = 0
--     They are ported as ordinary btree indexes below (marking the backend
--     branch: on PostgreSQL a later tuning pass may re-create them as partial
--     indexes behind a dialect branch). The btree shape is what SQLite and
--     MySQL get and is never wrong, only larger.
--   * `event_push_actions.profile_tag` stays NULLable with NULL-distinct
--     UNIQUE(room_id, event_id, user_id, profile_tag) exactly like Synapse
--     (`event_id_user_id_profile_tag_uniqueness`). pushers.profile_tag instead
--     defaults to '' so UNIQUE(app_id, pushkey, user_name) is unaffected and
--     rows are total (Synapse allows NULL profile_tag but does not key on it).
--   * thread_id columns are NOT NULL DEFAULT 'main' (Synapse converged on
--     NOT NULL via 77/06 constraints; 'main' is Synapse's MAIN_TIMELINE).
--     Out of scope and therefore absent: thread_subscriptions, sliding_sync_*,
--     delayed_events, dehydrated_devices, pusher_throttle (worker-only), and
--     pushers.access_token (replaced by device_id per 74/02).

-- ---------------------------------------------------------------------------
-- pushers: per-(user, app_id, pushkey) HTTP/email pusher registrations.
-- PK `id` doubles as the pushers-stream position (MultiWriterIdGenerator
-- tables = [(pushers, instance_name, id), (deleted_pushers, instance_name,
-- stream_id)]). Synapse's legacy `access_token` column is dropped; `device_id`
-- (73/03) replaces it.
-- ---------------------------------------------------------------------------
CREATE TABLE pushers (
    id BIGINT NOT NULL,
    user_name TEXT NOT NULL,
    profile_tag TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    app_id TEXT NOT NULL,
    app_display_name TEXT NOT NULL,
    device_display_name TEXT NOT NULL,
    pushkey TEXT NOT NULL,
    ts BIGINT NOT NULL,
    lang TEXT,
    data TEXT,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    device_id TEXT,
    last_stream_ordering BIGINT,
    last_success BIGINT,
    failing_since BIGINT,
    instance_name TEXT,
    PRIMARY KEY (id)
);

-- Synapse: pushers2_app_id_pushkey_user_name_key UNIQUE (app_id, pushkey, user_name).
CREATE UNIQUE INDEX pushers_app_id_pushkey_user_name ON pushers (app_id, pushkey, user_name);

-- ---------------------------------------------------------------------------
-- deleted_pushers: tombstones on the same pushers stream as pushers.id.
-- Duplicates of (app_id, pushkey, user_id) are allowed (Synapse 46 dropped the
-- unique). stream_id is NOT unique: multi-writer races may share an id window.
-- ---------------------------------------------------------------------------
CREATE TABLE deleted_pushers (
    stream_id BIGINT NOT NULL,
    app_id TEXT NOT NULL,
    pushkey TEXT NOT NULL,
    user_id TEXT NOT NULL,
    instance_name TEXT
);

CREATE INDEX deleted_pushers_stream_id ON deleted_pushers (stream_id);

-- ---------------------------------------------------------------------------
-- push_rules: per-user push rules (user-defined plus default-rule overrides
-- with priority_class = -1, see repo set_push_rule_actions).
-- Synapse priority_class numbering (push/rulekinds.py PRIORITY_CLASS_MAP):
--   underride=1, sender=2, room=3, content=4, override=5  (postcontent=6 out of
--   scope). Higher priority_class runs first; within a class higher `priority`
--   runs first.
-- ---------------------------------------------------------------------------
CREATE TABLE push_rules (
    id BIGINT NOT NULL,
    user_name TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    priority_class SMALLINT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    conditions TEXT NOT NULL,
    actions TEXT NOT NULL,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX push_rules_user_name_rule_id ON push_rules (user_name, rule_id);
CREATE INDEX push_rules_user_name ON push_rules (user_name);

-- ---------------------------------------------------------------------------
-- push_rules_enable: per-rule enabled/disabled override. Absent row means the
-- rule's baked-in default (enabled).
-- ---------------------------------------------------------------------------
CREATE TABLE push_rules_enable (
    id BIGINT NOT NULL,
    user_name TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    enabled SMALLINT,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX push_rules_enable_user_name_rule_id ON push_rules_enable (user_name, rule_id);
CREATE INDEX push_rules_enable_user_name ON push_rules_enable (user_name);

-- ---------------------------------------------------------------------------
-- push_rules_stream: multi-writer stream of push-rule mutations (op is
-- Synapse's _insert_push_rules_update_txn vocabulary: ADD / DELETE / ENABLE /
-- DISABLE / ACTIONS). Source of StreamToken.push_rules_key.
-- ---------------------------------------------------------------------------
CREATE TABLE push_rules_stream (
    stream_id BIGINT NOT NULL,
    event_stream_ordering BIGINT NOT NULL,
    user_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    op TEXT NOT NULL,
    priority_class SMALLINT,
    priority INTEGER,
    conditions TEXT,
    actions TEXT,
    instance_name TEXT
);

CREATE INDEX push_rules_stream_id ON push_rules_stream (stream_id);
CREATE INDEX push_rules_stream_user_stream_id ON push_rules_stream (user_id, stream_id);

-- ---------------------------------------------------------------------------
-- event_push_actions: per-(event, user) evaluated push actions. Rotated into
-- event_push_summary after a retention window (non-highlight rows are deleted,
-- highlight rows are kept).
-- ---------------------------------------------------------------------------
CREATE TABLE event_push_actions (
    room_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    profile_tag VARCHAR(32),
    actions TEXT NOT NULL,
    topological_ordering BIGINT,
    stream_ordering BIGINT,
    notif SMALLINT,
    highlight SMALLINT,
    unread SMALLINT,
    thread_id TEXT NOT NULL DEFAULT 'main'
);

-- Synapse: event_id_user_id_profile_tag_uniqueness UNIQUE (room_id, event_id,
-- user_id, profile_tag). profile_tag is NULLable, and NULLs are distinct in
-- every backend's unique indexes, so rows with NULL profile_tag may repeat —
-- exactly Synapse's behaviour.
CREATE UNIQUE INDEX event_push_actions_event_id_user_id_profile_tag ON event_push_actions (room_id, event_id, user_id, profile_tag);
CREATE INDEX event_push_actions_room_id_user_id ON event_push_actions (room_id, user_id);
CREATE INDEX event_push_actions_rm_tokens ON event_push_actions (user_id, room_id, topological_ordering, stream_ordering);
CREATE INDEX event_push_actions_stream_ordering ON event_push_actions (stream_ordering, user_id);
CREATE INDEX event_push_actions_u_highlight ON event_push_actions (user_id, stream_ordering);
-- Backend branch (PostgreSQL): replace these two with the partial indexes
--   event_push_actions_highlights_index (user_id, room_id, topological_ordering,
--     stream_ordering) WHERE highlight = 1
--   event_push_actions_stream_highlight_index (highlight, stream_ordering)
--     WHERE highlight = 0
CREATE INDEX event_push_actions_highlights_index ON event_push_actions (user_id, room_id, topological_ordering, stream_ordering);
CREATE INDEX event_push_actions_stream_highlight_index ON event_push_actions (highlight, stream_ordering);

-- ---------------------------------------------------------------------------
-- event_push_actions_staging: uncommitted push actions for in-flight event
-- persistence. Copied into event_push_actions on commit (push::flush_staging_txn)
-- and deleted if persist fails. No unique constraint (Synapse parity).
-- ---------------------------------------------------------------------------
CREATE TABLE event_push_actions_staging (
    event_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    actions TEXT NOT NULL,
    notif SMALLINT NOT NULL,
    highlight SMALLINT NOT NULL,
    unread SMALLINT,
    thread_id TEXT NOT NULL DEFAULT 'main',
    inserted_ts BIGINT
);

CREATE INDEX event_push_actions_staging_id ON event_push_actions_staging (event_id);

-- ---------------------------------------------------------------------------
-- event_push_summary: rotated per-(user, room, thread) notification/unread
-- summary. Only one unique — (user_id, room_id, thread_id): Synapse 73/06
-- dropped the older (user_id, room_id) unique to allow one row per thread.
-- ---------------------------------------------------------------------------
CREATE TABLE event_push_summary (
    user_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    notif_count BIGINT NOT NULL,
    stream_ordering BIGINT NOT NULL,
    unread_count BIGINT,
    last_receipt_stream_ordering BIGINT,
    thread_id TEXT NOT NULL DEFAULT 'main'
);

CREATE UNIQUE INDEX event_push_summary_unique_index2 ON event_push_summary (user_id, room_id, thread_id);
-- Synapse 83/06_event_push_summary_room.sql (event_push_summary_index_room_id).
CREATE INDEX event_push_summary_index_room_id ON event_push_summary (room_id);

-- ---------------------------------------------------------------------------
-- Singleton row locks (not caches): one row each, seeded here.
--   event_push_summary_last_receipt_stream_id.stream_id
--     = highest receipts stream id already folded into summaries.
--   event_push_summary_stream_ordering.stream_ordering
--     = highest events.stream_ordering already rotated into summaries.
-- ---------------------------------------------------------------------------
CREATE TABLE event_push_summary_last_receipt_stream_id (
    lock CHAR(1) NOT NULL DEFAULT 'X',
    stream_id BIGINT NOT NULL,
    CHECK (lock = 'X')
);

CREATE UNIQUE INDEX event_push_summary_last_receipt_stream_id_lock_key ON event_push_summary_last_receipt_stream_id (lock);

INSERT INTO event_push_summary_last_receipt_stream_id (lock, stream_id) VALUES ('X', 0);

CREATE TABLE event_push_summary_stream_ordering (
    lock CHAR(1) NOT NULL DEFAULT 'X',
    stream_ordering BIGINT NOT NULL,
    CHECK (lock = 'X')
);

CREATE UNIQUE INDEX event_push_summary_stream_ordering_lock_key ON event_push_summary_stream_ordering (lock);

INSERT INTO event_push_summary_stream_ordering (lock, stream_ordering) VALUES ('X', 0);