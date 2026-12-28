CREATE TRIGGER revoke_signup_contact AFTER UPDATE OF revoked_at ON claims
WHEN OLD.claim_type = 'email' AND OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
    UPDATE verified_contact_methods
       SET revoked_at = NEW.revoked_at, updated_at = NEW.revoked_at
     WHERE user_id = OLD.user_id AND channel = 'email'
       AND verified_at IS NULL AND revoked_at IS NULL
       AND CAST(destination AS BLOB) = OLD.claim_value;
END;
