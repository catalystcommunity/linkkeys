-- Comparison keys. A username and the value of a unique claim compare by
-- their folded form (liblinkkeys::fold): `Tod` and `tod` are one name. The
-- server computes each key in Rust, so the two backends fold the same way.
-- SQL `lower()` does not: SQLite folds only ASCII. The keys of existing rows
-- are filled right after the migrations run (db::comparison_keys).
ALTER TABLE users ADD COLUMN username_key TEXT;
CREATE UNIQUE INDEX users_username_key_idx ON users(username_key);

ALTER TABLE claims ADD COLUMN unique_key BLOB;
CREATE INDEX claims_type_unique_key_active_idx ON claims(claim_type, unique_key) WHERE revoked_at IS NULL;

CREATE TRIGGER claim_unique_key_required_INSERT BEFORE INSERT ON claims
WHEN NEW.unique_key IS NULL
BEGIN SELECT RAISE(ABORT, 'Claim comparison key missing'); END;

CREATE TRIGGER claim_unique_key_required_UPDATE BEFORE UPDATE ON claims
WHEN NEW.unique_key IS NULL
BEGIN SELECT RAISE(ABORT, 'Claim comparison key missing'); END;

DROP TRIGGER claim_value_unique_INSERT;
DROP TRIGGER claim_value_unique_UPDATE;
DROP TRIGGER unique_policy_INSERT;
DROP TRIGGER unique_policy_UPDATE;

CREATE TRIGGER claim_value_unique_INSERT BEFORE INSERT ON claims
WHEN NEW.revoked_at IS NULL AND (NEW.expires_at IS NULL OR julianday(NEW.expires_at)>julianday('now'))
    AND EXISTS (SELECT 1 FROM claim_type_policies WHERE claim_type=NEW.claim_type AND unique_value)
    AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR julianday(expires_at)>julianday('now'))
        AND unique_key=NEW.unique_key AND user_id<>NEW.user_id)
BEGIN SELECT RAISE(ABORT, 'Claim value already in use'); END;

CREATE TRIGGER claim_value_unique_UPDATE BEFORE UPDATE ON claims
WHEN NEW.revoked_at IS NULL AND (NEW.expires_at IS NULL OR julianday(NEW.expires_at)>julianday('now'))
    AND EXISTS (SELECT 1 FROM claim_type_policies WHERE claim_type=NEW.claim_type AND unique_value)
    AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR julianday(expires_at)>julianday('now'))
        AND unique_key=NEW.unique_key AND user_id<>NEW.user_id)
BEGIN SELECT RAISE(ABORT, 'Claim value already in use'); END;

CREATE TRIGGER unique_policy_INSERT BEFORE INSERT ON claim_type_policies
WHEN NEW.unique_value AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR julianday(expires_at)>julianday('now'))
        AND unique_key IS NOT NULL GROUP BY unique_key HAVING COUNT(DISTINCT user_id)>1)
BEGIN SELECT RAISE(ABORT, 'Duplicate active claims'); END;

CREATE TRIGGER unique_policy_UPDATE BEFORE UPDATE ON claim_type_policies
WHEN NEW.unique_value AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR julianday(expires_at)>julianday('now'))
        AND unique_key IS NOT NULL GROUP BY unique_key HAVING COUNT(DISTINCT user_id)>1)
BEGIN SELECT RAISE(ABORT, 'Duplicate active claims'); END;
