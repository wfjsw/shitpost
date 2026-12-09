-- 1010_device_federation: durable to-device federation queues and the
-- device-list update journal. The inbox/outbox share the `to_device` stream
-- allocator from 1000_to_device.sql, as Synapse's MultiWriterIdGenerator does.
--
-- No FOREIGN KEYs, BIGINT unix-millisecond timestamps, and nullable writer
-- names match the existing device_inbox schema. The two Synapse indexes are
-- unique here so concurrent retries can use ON CONFLICT without duplicating
-- an inbound message or an outbound destination/stream pair.

CREATE TABLE device_federation_inbox (
    origin TEXT NOT NULL,
    message_id TEXT NOT NULL,
    received_ts BIGINT NOT NULL,
    instance_name TEXT
);

CREATE UNIQUE INDEX device_federation_inbox_sender_id
    ON device_federation_inbox (origin, message_id);
CREATE INDEX device_federation_inbox_received_ts
    ON device_federation_inbox (received_ts);

CREATE TABLE device_federation_outbox (
    destination TEXT NOT NULL,
    stream_id BIGINT NOT NULL,
    queued_ts BIGINT NOT NULL,
    messages_json TEXT NOT NULL,
    instance_name TEXT
);

CREATE UNIQUE INDEX device_federation_outbox_destination_id
    ON device_federation_outbox (destination, stream_id);
CREATE INDEX device_federation_outbox_id
    ON device_federation_outbox (stream_id);

-- One durable journal row per device-list EDU. `origin` is the local server
-- for outbound updates and the remote server for inbound updates; remote
-- stream ids are therefore namespaced by origin rather than assumed global.
CREATE TABLE device_federation_stream (
    origin TEXT NOT NULL,
    stream_id BIGINT NOT NULL,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    message_json TEXT NOT NULL,
    instance_name TEXT,
    CONSTRAINT device_federation_stream_pkey
        PRIMARY KEY (origin, stream_id, user_id, device_id)
);

CREATE INDEX device_federation_stream_user_id
    ON device_federation_stream (origin, user_id, stream_id);

-- Latest journaled device-list position for each origin/user. This is separate
-- from device_lists_remote_extremeties because it also covers local outbound
-- updates and retains the full stream above.
CREATE TABLE device_federation_last_update (
    origin TEXT NOT NULL,
    user_id TEXT NOT NULL,
    stream_id BIGINT NOT NULL,
    CONSTRAINT device_federation_last_update_pkey PRIMARY KEY (origin, user_id)
);

-- Singleton high-water mark written by the federation to-device paths. The
-- shared stream_sequences row remains the allocator; this position records
-- what the federation inbox/outbox paths have persisted, including across
-- process restarts. Seed from the allocator so an upgraded database does not
-- move its observable position backwards.
CREATE TABLE device_federation_position (
    stream_id BIGINT NOT NULL
);

INSERT INTO device_federation_position (stream_id)
SELECT COALESCE(
    (SELECT last_id FROM stream_sequences WHERE stream_name = 'to_device'),
    0
);
