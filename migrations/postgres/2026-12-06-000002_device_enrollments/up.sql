-- Device enrollment: one device key for one account, and the one-time tokens
-- that let a new device enroll.

-- Only the SHA-256 of a token is kept. A token is used one time.
CREATE TABLE device_enrollment_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id),
    token_hash BYTEA NOT NULL UNIQUE,
    label VARCHAR,
    -- Set when an enrolled device made the token.
    created_by_device_key_id VARCHAR,
    created_at TIMESTAMPTZ(3) NOT NULL,
    expires_at TIMESTAMPTZ(3) NOT NULL,
    used_at TIMESTAMPTZ(3)
);
CREATE INDEX idx_device_enrollment_tokens_expires ON device_enrollment_tokens (expires_at);

-- `signed_enrollment` is the CBOR of the SignedDeviceEnrollment, kept and
-- served without a change. A revoked enrollment never becomes valid again.
CREATE TABLE device_enrollments (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id),
    device_key_id VARCHAR NOT NULL UNIQUE,
    algorithm VARCHAR NOT NULL,
    public_key BYTEA NOT NULL,
    protection VARCHAR NOT NULL,
    evidence_verified BOOLEAN NOT NULL DEFAULT FALSE,
    label VARCHAR,
    signed_enrollment BYTEA NOT NULL,
    enrolled_at TIMESTAMPTZ(3) NOT NULL,
    last_used_at TIMESTAMPTZ(3),
    revoked_at TIMESTAMPTZ(3)
);
CREATE INDEX idx_device_enrollments_user ON device_enrollments (user_id);
