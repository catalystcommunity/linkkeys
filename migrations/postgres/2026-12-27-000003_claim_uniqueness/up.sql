ALTER TABLE claim_type_policies ADD COLUMN unique_value BOOLEAN NOT NULL DEFAULT FALSE;

-- Serialize policy edits and claim writes on the same type. The trigger
-- runs before each write, including imports and third-party attestations.
CREATE FUNCTION check_claim_value_unique() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.claim_type, 7411));
    IF NEW.revoked_at IS NULL AND (NEW.expires_at IS NULL OR NEW.expires_at>CURRENT_TIMESTAMP)
       AND EXISTS (SELECT 1 FROM claim_type_policies WHERE claim_type=NEW.claim_type AND unique_value)
       AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
        AND claim_value=NEW.claim_value AND user_id<>NEW.user_id) THEN
        RAISE EXCEPTION 'Claim value already in use' USING ERRCODE='23505';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER claim_value_unique BEFORE INSERT OR UPDATE OF claim_type,claim_value,user_id,revoked_at,expires_at
    ON claims FOR EACH ROW EXECUTE FUNCTION check_claim_value_unique();

CREATE FUNCTION check_unique_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.claim_type, 7411));
    IF NEW.unique_value AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
        GROUP BY claim_value HAVING COUNT(DISTINCT user_id)>1) THEN
        RAISE EXCEPTION 'Duplicate active claims' USING ERRCODE='23505';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER unique_policy BEFORE INSERT OR UPDATE OF unique_value
    ON claim_type_policies FOR EACH ROW EXECUTE FUNCTION check_unique_policy();

-- Preserve duplicate legacy data. Administrators can resolve conflicts
-- before enabling uniqueness on an existing domain.
UPDATE claim_type_policies SET unique_value=TRUE
WHERE claim_type IN ('email','handle') AND NOT EXISTS (
    SELECT 1 FROM claims WHERE claims.claim_type=claim_type_policies.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
    GROUP BY claim_value HAVING COUNT(DISTINCT user_id)>1
);
