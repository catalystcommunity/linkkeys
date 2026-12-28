DROP TRIGGER claim_value_unique_INSERT;
DROP TRIGGER unique_policy_INSERT;
DROP TRIGGER claim_value_unique_UPDATE;
DROP TRIGGER unique_policy_UPDATE;
ALTER TABLE claim_type_policies DROP COLUMN unique_value;
