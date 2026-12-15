-- See the postgres migration. Timestamps are store() text.
CREATE TABLE used_signing_requests (
    request_id TEXT NOT NULL,
    claim_type TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT NOT NULL,
    PRIMARY KEY (request_id, claim_type)
);
CREATE INDEX idx_used_signing_requests_expires ON used_signing_requests (expires_at);
