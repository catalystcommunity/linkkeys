-- See the postgres migration. Timestamps are store() text.
CREATE TABLE application_claim_types (
    claim_type TEXT PRIMARY KEY NOT NULL,
    label TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    value_type TEXT NOT NULL,
    max_bytes INTEGER NOT NULL,
    set_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE application_claims (
    id TEXT PRIMARY KEY NOT NULL,
    subject_user_id TEXT NOT NULL REFERENCES users(id),
    application_id TEXT NOT NULL,
    claim_type TEXT NOT NULL REFERENCES application_claim_types(claim_type) ON DELETE CASCADE,
    claim_value BLOB NOT NULL,
    signed_claim BLOB NOT NULL,
    attested_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    set_by_user_id TEXT REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX application_claims_subject_app_type_idx
    ON application_claims (subject_user_id, application_id, claim_type);
