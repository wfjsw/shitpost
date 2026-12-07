-- MSC4186 connection state. A pos names one generation; per-room high-water
-- marks make responses deltas rather than snapshots.
--
-- `frontier` is the events-stream watermark the last response was computed
-- against (the long-poll comparison), `to_device_pos` is the per-connection
-- to-device cursor of the extension, and the `sent_*` columns are the
-- previous response's delta baseline: change them and the client must be told.
CREATE TABLE sliding_sync_connections (
    connection_id TEXT NOT NULL PRIMARY KEY,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    conn_id TEXT NOT NULL,
    generation BIGINT NOT NULL,
    frontier BIGINT NOT NULL DEFAULT 0,
    to_device_pos BIGINT NOT NULL DEFAULT 0,
    last_pos TEXT,
    created_ts BIGINT NOT NULL,
    last_seen_ts BIGINT NOT NULL,
    expires_ts BIGINT NOT NULL
);
CREATE UNIQUE INDEX sliding_sync_connections_key
    ON sliding_sync_connections (user_id, device_id, conn_id, generation);
CREATE INDEX sliding_sync_connections_expiry ON sliding_sync_connections (expires_ts);

CREATE TABLE sliding_sync_connection_rooms (
    connection_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    last_sent_stream BIGINT NOT NULL,
    sent_initial BOOLEAN NOT NULL DEFAULT FALSE,
    sent_timeline BIGINT NOT NULL DEFAULT 0,
    sent_membership TEXT,
    sent_name TEXT,
    sent_avatar TEXT,
    sent_heroes TEXT,
    sent_is_dm BOOLEAN,
    sent_state TEXT,
    config_hash TEXT,
    sent_state_hash TEXT,
    PRIMARY KEY (connection_id, room_id)
);

CREATE TABLE sliding_sync_connection_lists (
    connection_id TEXT NOT NULL,
    list_key TEXT NOT NULL,
    range_lo BIGINT,
    range_hi BIGINT,
    config_json TEXT NOT NULL,
    filters_json TEXT,
    PRIMARY KEY (connection_id, list_key)
);
