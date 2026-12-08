-- 1800_sticky: MSC4354 sticky events.
--
-- One row per unexpired sticky event. `start_ts` is min(received_ts,
-- origin_server_ts); `expires_ts` is start + min(duration, one hour). The row
-- is deleted lazily when read and rebuilt from the PDU on persist, so it is
-- derived state rather than another source of truth.

CREATE TABLE sticky_events (
    event_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    stream_ordering BIGINT NOT NULL,
    start_ts BIGINT NOT NULL,
    expires_ts BIGINT NOT NULL,
    CONSTRAINT sticky_events_pkey PRIMARY KEY (event_id)
);

CREATE INDEX sticky_events_room_expiry ON sticky_events (room_id, expires_ts);
