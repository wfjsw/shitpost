-- 0701_federation_staging: room-DAG tables used by federation backfill and
-- incremental auth-chain cover calculation. Local persist can maintain the
-- cover synchronously, but remote gaps still need durable staging state.

CREATE TABLE event_backward_extremities (
    event_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    CONSTRAINT event_backward_extremities_event_id_room_id_key UNIQUE (event_id, room_id)
);

CREATE INDEX ev_b_extrem_id ON event_backward_extremities (event_id);
CREATE INDEX ev_b_extrem_room ON event_backward_extremities (room_id);

CREATE TABLE event_auth_chain_to_calculate (
    event_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    type TEXT NOT NULL,
    state_key TEXT NOT NULL,
    CONSTRAINT event_auth_chain_to_calculate_pkey PRIMARY KEY (event_id)
);

CREATE INDEX event_auth_chain_to_calculate_rm_id
    ON event_auth_chain_to_calculate (room_id);
