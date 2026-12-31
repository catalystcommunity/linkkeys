-- Comparison keys. A username and the value of a unique claim compare by
-- their folded form (liblinkkeys::fold): `Tod` and `tod` are one name. The
-- server computes each key in Rust, so the two backends fold the same way.
-- SQL `lower()` does not: SQLite folds only ASCII. The keys of existing rows
-- are filled right after the migrations run (db::comparison_keys).
ALTER TABLE users ADD COLUMN username_key VARCHAR;
CREATE UNIQUE INDEX users_username_key_idx ON users(username_key);

ALTER TABLE claims ADD COLUMN unique_key BYTEA;
CREATE INDEX claims_type_unique_key_active_idx ON claims(claim_type, unique_key) WHERE revoked_at IS NULL;

CREATE OR REPLACE FUNCTION check_claim_value_unique() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.unique_key IS NULL THEN
        RAISE EXCEPTION 'Claim comparison key missing' USING ERRCODE='23502';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.claim_type, 7411));
    IF NEW.revoked_at IS NULL AND (NEW.expires_at IS NULL OR NEW.expires_at>CURRENT_TIMESTAMP)
       AND EXISTS (SELECT 1 FROM claim_type_policies WHERE claim_type=NEW.claim_type AND unique_value)
       AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
        AND unique_key=NEW.unique_key AND user_id<>NEW.user_id) THEN
        RAISE EXCEPTION 'Claim value already in use' USING ERRCODE='23505';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER claim_value_unique ON claims;
CREATE TRIGGER claim_value_unique BEFORE INSERT OR UPDATE OF claim_type,claim_value,unique_key,user_id,revoked_at,expires_at
    ON claims FOR EACH ROW EXECUTE FUNCTION check_claim_value_unique();

CREATE OR REPLACE FUNCTION check_unique_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.claim_type, 7411));
    IF NEW.unique_value AND EXISTS (SELECT 1 FROM claims WHERE claim_type=NEW.claim_type AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
        AND unique_key IS NOT NULL GROUP BY unique_key HAVING COUNT(DISTINCT user_id)>1) THEN
        RAISE EXCEPTION 'Duplicate active claims' USING ERRCODE='23505';
    END IF;
    RETURN NEW;
END $$;
