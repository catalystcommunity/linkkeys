-- See the postgres migration. Timestamps are store() text.
CREATE TABLE pending_domain_keys (
    id TEXT PRIMARY KEY NOT NULL,
    public_key BLOB NOT NULL,
    private_key_encrypted BLOB NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    algorithm TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE key_successions (
    id TEXT PRIMARY KEY NOT NULL,
    step INTEGER NOT NULL,
    new_fingerprint TEXT NOT NULL,
    retired_fingerprint TEXT NOT NULL,
    record BLOB NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (new_fingerprint, retired_fingerprint)
);
