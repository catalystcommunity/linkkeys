-- The device that made the enrollment token for this device. NULL when the
-- account made the token in a browser session or with an API key. A revoke
-- with a "compromised since" time uses it to find the devices that a
-- compromised device enrolled.
ALTER TABLE device_enrollments ADD COLUMN enrolled_by_device_key_id VARCHAR;
CREATE INDEX idx_device_enrollments_enrolled_by ON device_enrollments (enrolled_by_device_key_id);
