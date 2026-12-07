-- MSC4242 state DAGs: an event names the state events before it instead of
-- sender-supplied auth_events. Stored both in event JSON and this edge table.
CREATE TABLE event_prev_state (
    event_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    state_event_id TEXT NOT NULL,
    CONSTRAINT event_prev_state_key UNIQUE (event_id, state_event_id)
);
CREATE INDEX event_prev_state_room ON event_prev_state (room_id, state_event_id);

-- The state DAG's forward extremities: state events no other state event has
-- referenced in `prev_state_events`. New events name these (a superseding
-- state event replaces the extremities it references). Non-state events do
-- not move them, so the DAG lists state events only.
CREATE TABLE room_state_extremities (
    room_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    CONSTRAINT room_state_extremities_key UNIQUE (room_id, event_id)
);
CREATE INDEX room_state_extremities_room ON room_state_extremities (room_id);
