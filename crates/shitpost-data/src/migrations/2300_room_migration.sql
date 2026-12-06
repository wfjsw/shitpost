-- Room placement move journal. The source drives moving/copying/draining;
-- the target imports a snapshot and verifies it before the switch.

CREATE TABLE room_migration (
    room_id TEXT NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    state TEXT NOT NULL,
    fence BIGINT NOT NULL,
    cutoff_stream BIGINT NOT NULL DEFAULT 0,
    history_gap BOOLEAN NOT NULL DEFAULT FALSE,
    created_ts BIGINT NOT NULL,
    updated_ts BIGINT NOT NULL,
    error TEXT,
    CONSTRAINT room_migration_pkey PRIMARY KEY (room_id)
);

CREATE INDEX room_migration_state_idx ON room_migration (state, updated_ts);
