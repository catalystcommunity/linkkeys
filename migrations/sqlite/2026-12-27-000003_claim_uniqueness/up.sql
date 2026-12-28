ALTER TABLE claim_type_policies ADD COLUMN unique_value INTEGER NOT NULL DEFAULT FALSE;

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

-- Preserve duplicate legacy data. Administrators can resolve conflicts
-- before enabling uniqueness on an existing domain.
UPDATE claim_type_policies SET unique_value=TRUE
WHERE claim_type IN ('email','handle') AND NOT EXISTS (
    SELECT 1 FROM claims WHERE claims.claim_type=claim_type_policies.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR julianday(expires_at)>julianday('now'))
    GROUP BY claim_value HAVING COUNT(DISTINCT user_id)>1
);
