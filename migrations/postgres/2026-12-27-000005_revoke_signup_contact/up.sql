CREATE FUNCTION revoke_signup_contact() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE verified_contact_methods
       SET revoked_at = NEW.revoked_at, updated_at = NEW.revoked_at
     WHERE user_id = OLD.user_id AND channel = 'email'
       AND verified_at IS NULL AND revoked_at IS NULL
       AND convert_to(destination, 'UTF8') = OLD.claim_value;
    RETURN NEW;
END $$;
CREATE TRIGGER revoke_signup_contact AFTER UPDATE OF revoked_at ON claims
    FOR EACH ROW WHEN (OLD.claim_type = 'email' AND OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION revoke_signup_contact();
