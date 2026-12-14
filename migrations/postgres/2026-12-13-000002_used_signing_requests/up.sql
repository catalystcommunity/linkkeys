-- The signing requests that gave a stored deposited claim, one row for each
-- (request, claim type). `Attestation/deposit-claim` adds the row in the same
-- transaction as the claim, so one signing request gives at most one stored
-- claim of each claim type. `expires_at` is the expiry of the signing
-- request. After it, the request cannot verify again, so the server deletes
-- the row when it adds a new one.
CREATE TABLE used_signing_requests (
    request_id VARCHAR NOT NULL,
    claim_type VARCHAR NOT NULL,
    expires_at TIMESTAMPTZ(3) NOT NULL,
    used_at TIMESTAMPTZ(3) NOT NULL,
    PRIMARY KEY (request_id, claim_type)
);
CREATE INDEX idx_used_signing_requests_expires ON used_signing_requests (expires_at);
