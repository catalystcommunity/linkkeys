DROP TRIGGER claim_value_unique ON claims;
DROP TRIGGER unique_policy ON claim_type_policies;
DROP FUNCTION check_claim_value_unique();
DROP FUNCTION check_unique_policy();
ALTER TABLE claim_type_policies DROP COLUMN unique_value;
