-- MSC2716 historical import. The event JSON carries the insertion/batch/marker
-- references; these columns make later reads and redaction checks cheap.
ALTER TABLE events ADD COLUMN historical BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE events ADD COLUMN insertion_event_id TEXT;
ALTER TABLE events ADD COLUMN batch_event_id TEXT;
ALTER TABLE events ADD COLUMN batch_id TEXT;
CREATE INDEX events_historical_room ON events (room_id, historical);
CREATE INDEX events_batch_id ON events (room_id, batch_id);
