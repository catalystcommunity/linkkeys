-- See the postgres migration.
ALTER TABLE device_enrollments ADD COLUMN enrolled_by_device_key_id TEXT;
CREATE INDEX idx_device_enrollments_enrolled_by ON device_enrollments (enrolled_by_device_key_id);
