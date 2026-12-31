DROP TRIGGER claim_value_unique_INSERT;
DROP TRIGGER claim_value_unique_UPDATE;
DROP TRIGGER unique_policy_INSERT;
DROP TRIGGER unique_policy_UPDATE;
DROP TRIGGER claim_unique_key_required_INSERT;
DROP TRIGGER claim_unique_key_required_UPDATE;

CREATE TRIGGER claim_value_unique_INSERT BEFORE INSERT ON claims
WHEN NEW.revoked_at IS NULL AND (NEW.expires_at IS NULL OR julianday(NEW.expires_at)>julianday('now'))
    AND EXISTS (SELECT 1 FROM claim_type_policies WHERE claim_type=NEW.claim_type AND unique_value)
    AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR julianday(expires_at)>julianday('now'))
        AND claim_value=NEW.claim_value AND user_id<>NEW.user_id)
BEGIN SELECT RAISE(ABORT, 'Claim value already in use'); END;

CREATE TRIGGER unique_policy_INSERT BEFORE INSERT ON claim_type_policies
WHEN NEW.unique_value AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR julianday(expires_at)>julianday('now'))
        GROUP BY claim_value HAVING COUNT(DISTINCT user_id)>1)
BEGIN SELECT RAISE(ABORT, 'Duplicate active claims'); END;

CREATE TRIGGER claim_value_unique_UPDATE BEFORE UPDATE ON claims
WHEN NEW.revoked_at IS NULL AND (NEW.expires_at IS NULL OR julianday(NEW.expires_at)>julianday('now'))
    AND EXISTS (SELECT 1 FROM claim_type_policies WHERE claim_type=NEW.claim_type AND unique_value)
    AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR julianday(expires_at)>julianday('now'))
        AND claim_value=NEW.claim_value AND user_id<>NEW.user_id)
BEGIN SELECT RAISE(ABORT, 'Claim value already in use'); END;

CREATE TRIGGER unique_policy_UPDATE BEFORE UPDATE ON claim_type_policies
WHEN NEW.unique_value AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR julianday(expires_at)>julianday('now'))
        GROUP BY claim_value HAVING COUNT(DISTINCT user_id)>1)
BEGIN SELECT RAISE(ABORT, 'Duplicate active claims'); END;

DROP INDEX claims_type_unique_key_active_idx;
ALTER TABLE claims DROP COLUMN unique_key;
DROP INDEX users_username_key_idx;
ALTER TABLE users DROP COLUMN username_key;
