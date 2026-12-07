-- Application claims: claims about an application (account + application id),
-- not about a person. The types are in their own registry, separate from the
-- user claim types.
CREATE TABLE application_claim_types (
    claim_type VARCHAR PRIMARY KEY,
    label VARCHAR NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    value_type VARCHAR NOT NULL,
    max_bytes INTEGER NOT NULL,
    -- 'administrator' or 'account_owner' (ApplicationClaimSetter).
    set_by VARCHAR NOT NULL,
    created_at TIMESTAMPTZ(3) NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ(3) NOT NULL DEFAULT NOW()
);

-- One value for each (account, application id, claim type). `signed_claim` is
-- the CBOR of the current signed ApplicationClaim. The server signs a new
-- copy when less than half of the life of the current copy remains.
CREATE TABLE application_claims (
    id UUID PRIMARY KEY,
    subject_user_id UUID NOT NULL REFERENCES users(id),
    application_id VARCHAR NOT NULL,
    claim_type VARCHAR NOT NULL REFERENCES application_claim_types(claim_type) ON DELETE CASCADE,
    claim_value BYTEA NOT NULL,
    signed_claim BYTEA NOT NULL,
    attested_at TIMESTAMPTZ(3) NOT NULL,
    expires_at TIMESTAMPTZ(3) NOT NULL,
    -- The account that set the value: an administrator or the subject.
    set_by_user_id UUID REFERENCES users(id),
    created_at TIMESTAMPTZ(3) NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ(3) NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX application_claims_subject_app_type_idx
    ON application_claims (subject_user_id, application_id, claim_type);
