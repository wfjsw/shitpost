-- 1900_membership_projection — cross-region membership projection.
--
-- A room placement writes every membership event here and to the projection
-- stream. Idempotent by event_id; readers take the newest stream position per
-- (user_id, room_id). No foreign keys (Synapse parity).

CREATE TABLE membership_projection (
    event_id TEXT PRIMARY KEY,
    room_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    membership TEXT NOT NULL,
    stream_ordering BIGINT NOT NULL,
    projection_position BIGINT NOT NULL,
    event_json TEXT,
    updated_ts BIGINT NOT NULL
);

CREATE INDEX membership_projection_user_idx ON membership_projection (user_id, room_id, stream_ordering);
CREATE INDEX membership_projection_room_idx ON membership_projection (room_id, stream_ordering);

CREATE TABLE membership_projection_stream (
    position BIGINT PRIMARY KEY,
    room_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    stream_ordering BIGINT NOT NULL,
    event_json TEXT NOT NULL
);
CREATE INDEX membership_projection_stream_idx ON membership_projection_stream (room_id, user_id, position);

CREATE TABLE membership_projection_consumer (
    user_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    position BIGINT NOT NULL,
    PRIMARY KEY (user_id, room_id)
);

INSERT INTO stream_sequences (stream_name, last_id) VALUES ('membership_projection_id_seq', 0);

CREATE TABLE wakeup_stream (
    position BIGINT PRIMARY KEY,
    room_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    event_json TEXT NOT NULL,
    created_ts BIGINT NOT NULL
);
CREATE INDEX wakeup_stream_user_idx ON wakeup_stream (user_id, position);
CREATE TABLE wakeup_consumer (
    user_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    position BIGINT NOT NULL,
    PRIMARY KEY (user_id, room_id)
);
INSERT INTO stream_sequences (stream_name, last_id) VALUES ('wakeup_id_seq', 0);
