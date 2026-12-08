-- 3300_user_signature_stream.sql — cross-signing signature change stream.
--
-- Synapse `user_signatures_changes` (storage/schema/main/full_schemas/72/
-- full.sql.postgres) plus the delta 94/04 read indexes. Rows are recorded by
-- DeviceHandler.notify_user_signature_update (signature uploads and
-- user-signing key uploads) and read by
-- get_users_whose_signatures_changed for GET /keys/changes. Stream ids come
-- from the device-list sequence: Synapse's user_signature_stream shares
-- _device_list_id_gen with device_lists_stream, so the ids are ordinary
-- device_list_key token positions.
--
-- Portability: no FKs, plain BIGINT/TEXT columns, no partial indexes.

CREATE TABLE user_signature_stream (
    stream_id BIGINT NOT NULL,
    user_id TEXT NOT NULL,
    from_user_id TEXT NOT NULL
);

CREATE UNIQUE INDEX user_signature_stream_uniqueness
    ON user_signature_stream (stream_id, user_id, from_user_id);

-- Both halves of the /keys/changes predicate (user_id or from_user_id).
CREATE INDEX user_signature_stream_user_id_stream_idx
    ON user_signature_stream (user_id, stream_id);
CREATE INDEX user_signature_stream_from_user_id_stream_idx
    ON user_signature_stream (from_user_id, stream_id);
