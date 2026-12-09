-- Additional writer IDs observed after a directory/SQL mapping disagreement.
-- The base instance_map keeps one canonical name; aliases let old stream
-- tokens keep decoding when a reconnect returns a different valid ID.
CREATE TABLE instance_map_aliases (
    instance_id BIGINT PRIMARY KEY,
    instance_name TEXT NOT NULL
);

CREATE INDEX instance_map_aliases_name ON instance_map_aliases (instance_name);
