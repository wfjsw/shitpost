-- MSC3814. One dehydrated device per user; keys/OTKs/to-device rows use the
-- ordinary per-device tables.
CREATE TABLE dehydrated_devices (
    user_id TEXT NOT NULL PRIMARY KEY,
    device_id TEXT NOT NULL,
    device_data TEXT NOT NULL,
    created_ts BIGINT NOT NULL
);
CREATE UNIQUE INDEX dehydrated_devices_device_id ON dehydrated_devices (device_id);
