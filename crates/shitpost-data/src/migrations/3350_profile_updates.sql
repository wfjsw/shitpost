-- 3350_profile_updates: the readable side of the profile_updates stream.
--
-- The stream allocator row (`stream_sequences`) gives every profile write one
-- id; these rows say which user's which field that id changed, so `/sync` can
-- answer the MSC4429 window `(since.profile_updates_key,
-- now.profile_updates_key]`. A deletion is a row with the field and no value:
-- the reader resolves the current value and emits `null` when it is gone.
--
-- Synapse keeps two tables (`profile_updates` + `profile_updates_per_user` with
-- one row per room the user is in). This cut reads the joined room set at sync
-- time, so one row per `(user_id, field)` is enough.
CREATE TABLE profile_updates (
    stream_id BIGINT PRIMARY KEY,
    user_id TEXT NOT NULL,
    field TEXT NOT NULL
);

CREATE INDEX profile_updates_user ON profile_updates (user_id, stream_id);
