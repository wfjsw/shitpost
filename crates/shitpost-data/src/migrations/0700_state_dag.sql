-- Faster joins / partial state (Synapse's partial_state_* tables), plus the
-- durable stream which tells sync that a room's state is complete again.
-- MSC4242 DAG edges themselves live in 3000_state_dags.sql.
--
-- No foreign keys, matching the rest of the schema. All writes which resolve
-- partial events and clear the room happen in one transaction, so a restart
-- can resume from these tables without process-local bookkeeping.
CREATE TABLE partial_state_rooms (
    room_id TEXT NOT NULL PRIMARY KEY,
    device_lists_stream_id BIGINT NOT NULL,
    join_event_id TEXT,
    joined_via TEXT NOT NULL
);

CREATE TABLE partial_state_rooms_servers (
    room_id TEXT NOT NULL,
    server_name TEXT NOT NULL,
    CONSTRAINT partial_state_rooms_servers_key UNIQUE (room_id, server_name)
);
CREATE INDEX partial_state_rooms_servers_server ON partial_state_rooms_servers (server_name);

CREATE TABLE partial_state_events (
    room_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    CONSTRAINT partial_state_events_key UNIQUE (room_id, event_id)
);
CREATE UNIQUE INDEX partial_state_events_event ON partial_state_events (event_id);

CREATE TABLE un_partial_stated_room_stream (
    stream_id BIGINT NOT NULL,
    instance_name TEXT NOT NULL,
    room_id TEXT NOT NULL,
    CONSTRAINT un_partial_stated_room_stream_key UNIQUE (stream_id)
);
CREATE INDEX un_partial_stated_room_stream_room ON un_partial_stated_room_stream (room_id, stream_id);

CREATE TABLE un_partial_stated_event_stream (
    stream_id BIGINT NOT NULL,
    instance_name TEXT NOT NULL,
    event_id TEXT NOT NULL,
    rejection_status_changed BOOLEAN NOT NULL DEFAULT false,
    CONSTRAINT un_partial_stated_event_stream_key UNIQUE (stream_id)
);
CREATE INDEX un_partial_stated_event_stream_event ON un_partial_stated_event_stream (event_id, stream_id);
