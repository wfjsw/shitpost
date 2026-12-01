-- 0850_scale_indexes: indexes for the access paths that dominate at 100k.
--
-- Every statement is additive. Where an index already existed under a Synapse
-- name (see the notes), it is left alone rather than duplicated — a second
-- index on the same columns only adds write cost.
--
-- Exists already (verified against 0100–1800):
--   events(room_id, stream_ordering)            events_room_stream
--   events(stream_ordering) UNIQUE              events_stream_ordering
--   current_state_events(room_id, type, state_key) UNIQUE
--   receipts_linearized(room_id, receipt_type, user_id, thread_id) UNIQUE
--   event_push_actions(user_id, stream_ordering) event_push_actions_u_highlight
--   presence_stream(stream_id, user_id)         presence_stream_id
--   account_data(user_id, account_data_type) UNIQUE
--   room_account_data(user_id, room_id, account_data_type) UNIQUE
--
-- Added below: the ones no earlier migration covers. `device_inbox` is the
-- `to_device` table; the per-device read path is (device_id, stream_id).
--
-- `IF NOT EXISTS` keeps re-runs (e2e, local resets) idempotent; MySQL ignores
-- severity the same way the newer migrations assume.

-- Membership lookups scan one user's rows by state; (user_id) alone leaves the
-- membership filter to the heap.
CREATE INDEX IF NOT EXISTS idx_scale_room_memberships_user_id_membership
    ON room_memberships (user_id, membership);

-- Incremental device-list replication polls one user's stream forward.
CREATE INDEX IF NOT EXISTS idx_scale_device_lists_stream_user_id_stream_id
    ON device_lists_stream (user_id, stream_id);

-- Per-device to-device delivery reads one device's inbox forward.
CREATE INDEX IF NOT EXISTS idx_scale_device_inbox_device_id_stream_id
    ON device_inbox (device_id, stream_id);
