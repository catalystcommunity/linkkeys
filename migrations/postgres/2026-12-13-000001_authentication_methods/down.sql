DROP TABLE completed_seeds;

ALTER TABLE user_authentication_activity
    DROP COLUMN last_interactive_authenticated_at,
    DROP COLUMN last_authentication_methods;
