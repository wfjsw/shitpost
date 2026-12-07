-- A pos is only acknowledged when the client sends it in a later request.
-- Keep the complete baseline (rooms + lists) for each issued pos so a
-- cancelled/retried response is recomputed from the acknowledged state.
CREATE TABLE sliding_sync_snapshots (
    connection_id TEXT NOT NULL,
    pos TEXT NOT NULL,
    frontier BIGINT NOT NULL,
    to_device_pos BIGINT NOT NULL,
    rooms_json TEXT NOT NULL,
    lists_json TEXT NOT NULL,
    created_ts BIGINT NOT NULL,
    PRIMARY KEY (connection_id, pos)
);
CREATE INDEX sliding_sync_snapshots_created ON sliding_sync_snapshots (connection_id, created_ts);
