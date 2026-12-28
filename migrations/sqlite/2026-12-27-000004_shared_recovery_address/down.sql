DROP INDEX verified_contact_methods_active_destination_idx;
CREATE UNIQUE INDEX verified_contact_methods_active_destination_idx
    ON verified_contact_methods(channel, destination) WHERE revoked_at IS NULL;
