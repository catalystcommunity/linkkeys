-- Post-quantum migration (docs/post-quantum-migration.md).
--
-- pending_domain_keys: the new ML-DSA-65 signing keys of this domain while
-- its DNS record still publishes the classical keys. They do not sign. When
-- the server sees their fingerprints in its own `_linkkeys` record, it moves
-- them into domain_keys (same id) and revokes the classical keys.
CREATE TABLE pending_domain_keys (
    id UUID PRIMARY KEY,
    public_key BYTEA NOT NULL,
    private_key_encrypted BYTEA NOT NULL,
    fingerprint VARCHAR NOT NULL UNIQUE,
    algorithm VARCHAR NOT NULL,
    expires_at TIMESTAMPTZ(3) NOT NULL,
    created_at TIMESTAMPTZ(3) NOT NULL DEFAULT now()
);

-- key_successions: signed key succession steps of this domain (spec
-- trust-and-anchors §4.3). `record` is the CSIL CBOR of KeySuccession. Served
-- with the domain keys so a peer with an old pin can walk to the new set.
CREATE TABLE key_successions (
    id UUID PRIMARY KEY,
    step INTEGER NOT NULL,
    new_fingerprint VARCHAR NOT NULL,
    retired_fingerprint VARCHAR NOT NULL,
    record BYTEA NOT NULL,
    created_at TIMESTAMPTZ(3) NOT NULL DEFAULT now(),
    UNIQUE (new_fingerprint, retired_fingerprint)
);
