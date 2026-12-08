-- MSC4140 delayed events. Rows live on the sender's home shard; the worker
-- hands a due row to the room placement with the normal signed second hop.
CREATE TABLE delayed_events (
    delay_id TEXT NOT NULL PRIMARY KEY,
    user_id TEXT NOT NULL,
    device_id TEXT,
    token_hash TEXT,
    room_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    state_key TEXT,
    content_json TEXT NOT NULL,
    delay_ms BIGINT NOT NULL,
    sticky_duration_ms INTEGER,
    running_since BIGINT NOT NULL,
    due_ts BIGINT NOT NULL,
    origin_server_ts BIGINT,
    region TEXT NOT NULL,
    status TEXT NOT NULL,
    event_id TEXT,
    error_json TEXT,
    finalised_ts BIGINT,
    lease_ts BIGINT NOT NULL DEFAULT 0,
    created_ts BIGINT NOT NULL
);

CREATE INDEX delayed_events_due ON delayed_events (region, status, due_ts);
CREATE INDEX delayed_events_user_due ON delayed_events (user_id, status, due_ts);
CREATE INDEX delayed_events_user_finalised ON delayed_events (user_id, finalised_ts);
CREATE INDEX delayed_events_event ON delayed_events (event_id);
