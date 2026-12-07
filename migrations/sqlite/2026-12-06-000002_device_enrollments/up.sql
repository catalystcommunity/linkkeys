-- See the postgres migration. Timestamps are store() text.
CREATE TABLE device_enrollment_tokens (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id),
    token_hash BLOB NOT NULL UNIQUE,
    label TEXT,
    created_by_device_key_id TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);
CREATE INDEX idx_device_enrollment_tokens_expires ON device_enrollment_tokens (expires_at);

CREATE TABLE device_enrollments (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id),
    device_key_id TEXT NOT NULL UNIQUE,
    algorithm TEXT NOT NULL,
    public_key BLOB NOT NULL,
    protection TEXT NOT NULL,
    evidence_verified BOOLEAN NOT NULL DEFAULT 0,
    label TEXT,
    signed_enrollment BLOB NOT NULL,
    enrolled_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);
CREATE INDEX idx_device_enrollments_user ON device_enrollments (user_id);
