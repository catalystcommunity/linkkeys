ALTER TABLE verified_contact_methods RENAME TO previous_contacts;
DROP INDEX verified_contact_methods_active_destination_idx;
DROP INDEX verified_contact_methods_user_id_idx;
CREATE TABLE verified_contact_methods (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id),
    channel TEXT NOT NULL,
    destination TEXT NOT NULL,
    purposes TEXT NOT NULL,
    verified_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX verified_contact_methods_user_id_idx
    ON verified_contact_methods(user_id);

CREATE UNIQUE INDEX verified_contact_methods_active_destination_idx
    ON verified_contact_methods(channel, destination)
    WHERE revoked_at IS NULL;

INSERT INTO verified_contact_methods SELECT * FROM previous_contacts;
DROP TABLE previous_contacts;
