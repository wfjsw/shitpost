-- 2000_user_migration — user move journal, write queue and activity.

CREATE TABLE user_migration (
    move_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    state TEXT NOT NULL,
    fence BIGINT NOT NULL,
    created_ts BIGINT NOT NULL,
    updated_ts BIGINT NOT NULL,
    error TEXT
);

CREATE TABLE user_move_queue (
    user_id TEXT NOT NULL,
    seq BIGINT PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    body TEXT,
    status INT,
    auth_header TEXT NOT NULL DEFAULT '',
    created_ts BIGINT NOT NULL
);
CREATE INDEX user_move_queue_user_idx ON user_move_queue (user_id, seq);

CREATE TABLE user_region_activity (
    user_id TEXT NOT NULL,
    region TEXT NOT NULL,
    day TEXT NOT NULL,
    PRIMARY KEY (user_id, region, day)
);

INSERT INTO stream_sequences (stream_name, last_id) VALUES ('user_move_queue_seq', 0);
