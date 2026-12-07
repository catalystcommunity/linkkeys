-- The methods of the last authentication, and the time of the last
-- authentication that a person made (a method other than `device`).
--
-- `last_authentication_methods` is a comma-separated, sorted list of method
-- labels (`services::auth::METHOD_TYPE_*`). Before this change, each recorded
-- authentication was a password sign-in, so the rows that exist get
-- `password` and their interactive time is their last authentication time.
ALTER TABLE user_authentication_activity
    ADD COLUMN last_authentication_methods VARCHAR NOT NULL DEFAULT 'password',
    ADD COLUMN last_interactive_authenticated_at TIMESTAMPTZ(3);

UPDATE user_authentication_activity
SET last_interactive_authenticated_at = last_authenticated_at;

-- One-time startup seeds that ran on this database. A seed that has a row
-- here does not run again, so an administrator can remove what it made.
CREATE TABLE completed_seeds (
    name VARCHAR PRIMARY KEY,
    completed_at TIMESTAMPTZ(3) NOT NULL
);

-- A registry with rows was seeded before this change.
INSERT INTO completed_seeds (name, completed_at)
SELECT 'application_claim_types', date_trunc('milliseconds', now())
WHERE EXISTS (SELECT 1 FROM application_claim_types);
