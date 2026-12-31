CREATE OR REPLACE FUNCTION check_unique_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.claim_type, 7411));
    IF NEW.unique_value AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
        GROUP BY claim_value HAVING COUNT(DISTINCT user_id)>1) THEN
        RAISE EXCEPTION 'Duplicate active claims' USING ERRCODE='23505';
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER claim_value_unique ON claims;
CREATE OR REPLACE FUNCTION check_claim_value_unique() RETURNS trigger LANGUAGE plpgsql AS $$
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

DROP INDEX claims_type_unique_key_active_idx;
ALTER TABLE claims DROP COLUMN unique_key;
DROP INDEX users_username_key_idx;
ALTER TABLE users DROP COLUMN username_key;
