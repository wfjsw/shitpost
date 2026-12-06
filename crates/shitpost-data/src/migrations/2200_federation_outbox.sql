-- Outbound federation queue. A row is written in the event transaction and
-- drained only by the placement region. At-least-once; retries back off.

CREATE TABLE federation_outbox (
    id TEXT NOT NULL,
    destination TEXT NOT NULL,
    kind TEXT NOT NULL,
    region TEXT NOT NULL,
    room_id TEXT,
    edu_type TEXT,
    payload_json TEXT NOT NULL,
    next_attempt_ts BIGINT NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    created_ts BIGINT NOT NULL,
    CONSTRAINT federation_outbox_pkey PRIMARY KEY (destination, id)
);

CREATE INDEX federation_outbox_due_idx
    ON federation_outbox (region, next_attempt_ts);
