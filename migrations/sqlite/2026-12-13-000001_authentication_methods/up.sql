-- See the postgres migration. Timestamps are store() text; the backfill
-- copies text that the server already wrote in that form.
ALTER TABLE user_authentication_activity
    ADD COLUMN last_authentication_methods TEXT NOT NULL DEFAULT 'password';
ALTER TABLE user_authentication_activity
    ADD COLUMN last_interactive_authenticated_at TEXT;

UPDATE user_authentication_activity
SET last_interactive_authenticated_at = last_authenticated_at;

CREATE TABLE completed_seeds (
    name TEXT PRIMARY KEY NOT NULL,
    completed_at TEXT NOT NULL
);

-- strftime gives the store() form: RFC 3339, milliseconds, `+00:00`.
INSERT INTO completed_seeds (name, completed_at)
SELECT 'application_claim_types', strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now')
WHERE EXISTS (SELECT 1 FROM application_claim_types);
