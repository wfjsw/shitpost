-- 1050_scale_indexes_inbox: the device_inbox index could not ride 0850.
--
-- 1000_to_device.sql creates `device_inbox` after 0850 has already run, so the
-- per-device delivery index lives here. Kept separate rather than added to
-- 1000 so the scale set stays in one place.

-- Per-device to-device delivery reads one device's inbox forward.
CREATE INDEX IF NOT EXISTS idx_scale_device_inbox_device_id_stream_id
    ON device_inbox (device_id, stream_id);
