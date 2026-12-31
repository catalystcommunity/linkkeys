// Per-backend schema definitions. Diesel's table! macro produces types tied to
// specific SQL types, so each backend needs its own module.

#[cfg(feature = "postgres")]
pub mod pg {
    diesel::table! {
        human_events (revision) {
            revision -> BigInt,
            kind -> Text,
            ticket -> Text,
            details -> Binary,
            evidence -> Nullable<Binary>,
        }
    }

    diesel::table! {
        guestbook_entries (id) {
            id -> Uuid,
            name -> Varchar,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        backup_keys (id) {
            id -> Uuid,
            key_encrypted -> Binary,
            created_at -> Timestamptz,
            rotated_at -> Nullable<Timestamptz>,
        }
    }

    diesel::table! {
        domain_keys (id) {
            id -> Uuid,
            public_key -> Binary,
            private_key_encrypted -> Binary,
            fingerprint -> Varchar,
            algorithm -> Varchar,
            key_usage -> Varchar,
            created_at -> Timestamptz,
            expires_at -> Timestamptz,
            revoked_at -> Nullable<Timestamptz>,
            updated_at -> Timestamptz,
            signed_by_key_id -> Nullable<Varchar>,
            key_signature -> Nullable<Binary>,
        }
    }

    diesel::table! {
        users (id) {
            id -> Uuid,
            username -> Varchar,
            display_name -> Varchar,
            is_active -> Bool,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
            is_admin_account -> Bool,
            purged_at -> Nullable<Timestamptz>,
            purge_reason -> Nullable<Varchar>,
            password_locked -> Bool,
            kind -> Varchar,
            application_id -> Nullable<Varchar>,
            username_key -> Nullable<Varchar>,
        }
    }

    diesel::table! {
        auth_credentials (id) {
            id -> Uuid,
            user_id -> Uuid,
            credential_type -> Varchar,
            credential_hash -> Varchar,
            created_at -> Timestamptz,
            expires_at -> Nullable<Timestamptz>,
            revoked_at -> Nullable<Timestamptz>,
            updated_at -> Timestamptz,
            name -> Nullable<Varchar>,
            hint -> Nullable<Varchar>,
            last_used_at -> Nullable<Timestamptz>,
        }
    }

    diesel::table! {
        account_limits (user_id) {
            user_id -> Uuid,
            max_api_keys -> Nullable<Integer>,
            max_distinct_users -> Nullable<Integer>,
            distinct_user_window_days -> Integer,
            requests_per_minute -> Nullable<Integer>,
            request_burst -> Nullable<Integer>,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        application_users (account_id, user_hash) {
            account_id -> Uuid,
            user_hash -> Bytea,
            last_seen_at -> Timestamptz,
        }
    }

    diesel::table! {
        rp_login_nonces (account_id, nonce_hash) {
            account_id -> Uuid,
            nonce_hash -> Bytea,
            expires_at -> Timestamptz,
        }
    }

    diesel::table! {
        rp_login_claim_requirements (account_id, nonce_hash) {
            account_id -> Uuid,
            nonce_hash -> Bytea,
            required_types -> Text,
            optional_types -> Text,
            expires_at -> Timestamptz,
        }
    }

    diesel::table! {
        rp_usage_days (account_id, day, operation) {
            account_id -> Uuid,
            day -> Date,
            operation -> Varchar,
            succeeded -> BigInt,
            failed -> BigInt,
        }
    }

    diesel::table! {
        relations (id) {
            id -> Uuid,
            subject_type -> Varchar,
            subject_id -> Varchar,
            relation -> Varchar,
            object_type -> Varchar,
            object_id -> Varchar,
            created_at -> Timestamptz,
            removed_at -> Nullable<Timestamptz>,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        user_keys (id) {
            id -> Uuid,
            user_id -> Uuid,
            public_key -> Binary,
            private_key_encrypted -> Binary,
            fingerprint -> Varchar,
            algorithm -> Varchar,
            key_usage -> Varchar,
            created_at -> Timestamptz,
            expires_at -> Timestamptz,
            revoked_at -> Nullable<Timestamptz>,
            updated_at -> Timestamptz,
            signed_by_key_id -> Nullable<Varchar>,
            key_signature -> Nullable<Binary>,
        }
    }

    diesel::table! {
        claims (id) {
            id -> Uuid,
            user_id -> Uuid,
            claim_type -> Varchar,
            claim_value -> Binary,
            created_at -> Timestamptz,
            expires_at -> Nullable<Timestamptz>,
            revoked_at -> Nullable<Timestamptz>,
            updated_at -> Timestamptz,
            attested_at -> Timestamptz,
            unique_key -> Nullable<Binary>,
        }
    }

    diesel::table! {
        claim_signatures (id) {
            id -> Uuid,
            claim_id -> Uuid,
            domain -> Varchar,
            signed_by_key_id -> Varchar,
            signature -> Binary,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        peer_keys (domain, key_id) {
            domain -> Varchar,
            key_id -> Varchar,
            public_key -> Binary,
            algorithm -> Varchar,
            fingerprint -> Varchar,
            key_usage -> Varchar,
            expires_at -> Varchar,
            revoked_at -> Nullable<Varchar>,
            first_seen -> Timestamptz,
        }
    }

    diesel::table! {
        used_nonces (nonce) {
            nonce -> Varchar,
            expires_at -> Timestamptz,
        }
    }

    diesel::table! {
        used_signing_requests (request_id, claim_type) {
            request_id -> Varchar,
            claim_type -> Varchar,
            expires_at -> Timestamptz,
            used_at -> Timestamptz,
        }
    }

    diesel::table! {
        profiles (id) {
            id -> Uuid,
            account_id -> Uuid,
            domain -> Varchar,
            is_root -> Bool,
            label -> Nullable<Varchar>,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        consent_grants (id) {
            id -> Uuid,
            user_id -> Uuid,
            subject_domain -> Varchar,
            audience -> Varchar,
            claim_types -> Text,
            requested_types -> Text,
            signed_grant -> Binary,
            offered_claims -> Nullable<Binary>,
            issued_at -> Timestamptz,
            expires_at -> Timestamptz,
            revoked_at -> Nullable<Timestamptz>,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
            app_subject_user_id -> Nullable<Varchar>,
            app_application_id -> Nullable<Varchar>,
        }
    }

    diesel::table! {
        claim_type_policies (claim_type) {
            claim_type -> Varchar,
            label -> Varchar,
            description -> Varchar,
            value_type -> Varchar,
            max_bytes -> BigInt,
            set_rule -> Varchar,
            signing_rule -> Varchar,
            requires_approval -> Bool,
            user_settable -> Bool,
            default_auto_sign -> Bool,
            suggested -> Bool,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
            unique_value -> Bool,
        }
    }

    diesel::table! {
        claim_type_label_i18n (claim_type, locale) {
            claim_type -> Varchar,
            locale -> Varchar,
            label -> Varchar,
            description -> Nullable<Varchar>,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        trusted_issuers (claim_type, issuer_domain) {
            claim_type -> Varchar,
            issuer_domain -> Varchar,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        profile_claim_prefs (profile_id, claim_type) {
            profile_id -> Varchar,
            claim_type -> Varchar,
            auto_sign -> Bool,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        release_policies (audience, claim_type) {
            audience -> Varchar,
            claim_type -> Varchar,
            disposition -> Varchar,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        admin_review_queue (id) {
            id -> Uuid,
            kind -> Varchar,
            user_id -> Nullable<Uuid>,
            claim_type -> Nullable<Varchar>,
            claim_value -> Nullable<Binary>,
            subject -> Nullable<Varchar>,
            detail -> Nullable<Varchar>,
            status -> Varchar,
            resolved_by -> Nullable<Varchar>,
            resolved_at -> Nullable<Timestamptz>,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        audit_log (id) {
            id -> Uuid,
            event -> Varchar,
            subject -> Nullable<Varchar>,
            actor -> Nullable<Varchar>,
            detail -> Nullable<Varchar>,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        pending_domain_keys (id) {
            id -> Uuid,
            public_key -> Binary,
            private_key_encrypted -> Binary,
            fingerprint -> Varchar,
            algorithm -> Varchar,
            expires_at -> Timestamptz,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        key_successions (id) {
            id -> Uuid,
            step -> Integer,
            new_fingerprint -> Varchar,
            retired_fingerprint -> Varchar,
            record -> Binary,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        domain_key_pins (domain) {
            domain -> Varchar,
            fingerprints -> Varchar,
            pinned_at -> Timestamptz,
            last_checked_at -> Timestamptz,
        }
    }

    diesel::table! {
        issued_revocations (id) {
            id -> Uuid,
            target_key_id -> Varchar,
            target_fingerprint -> Varchar,
            revoked_at -> Timestamptz,
            cert -> Binary,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        application_instances (id) {
            id -> Uuid,
            subject_user_id -> Uuid,
            application_id -> Varchar,
            instance_id -> Varchar,
            enrolled_at -> Timestamptz,
            trust_reset_count -> BigInt,
            last_trust_reset_at -> Nullable<Timestamptz>,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        application_keys (id) {
            id -> Uuid,
            instance_row_id -> Uuid,
            key_id -> Varchar,
            key_usage -> Varchar,
            algorithm -> Varchar,
            public_key -> Binary,
            fingerprint -> Varchar,
            created_at -> Timestamptz,
            expires_at -> Timestamptz,
            revoked_at -> Nullable<Timestamptz>,
        }
    }

    diesel::table! {
        application_key_attestations (id) {
            id -> Uuid,
            application_key_row_id -> Uuid,
            signed_attestation -> Binary,
            attested_at -> Timestamptz,
            expires_at -> Timestamptz,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        application_key_revocations (id) {
            id -> Uuid,
            instance_row_id -> Uuid,
            target_key_id -> Varchar,
            target_fingerprint -> Varchar,
            revoked_at -> Timestamptz,
            record -> Binary,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        application_key_challenges (id) {
            id -> Uuid,
            challenge_id -> Varchar,
            subject_user_id -> Varchar,
            application_id -> Varchar,
            instance_id -> Varchar,
            purpose -> Varchar,
            key_usage -> Varchar,
            algorithm -> Varchar,
            public_key -> Binary,
            nonce -> Binary,
            expires_at -> Timestamptz,
            consumed_at -> Nullable<Timestamptz>,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        rp_domain_key_cache (domain) {
            domain -> Varchar,
            fetched_at -> Timestamptz,
            revocations_checked_at -> Timestamptz,
            last_used_at -> Timestamptz,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        rp_application_key_cache_entries (id) {
            id -> Uuid,
            subject_user_id -> Varchar,
            subject_domain -> Varchar,
            application_id -> Varchar,
            instance_id -> Varchar,
            fetched_at -> Timestamptz,
            revocations_checked_at -> Timestamptz,
            last_used_at -> Timestamptz,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        rp_application_key_attestations (id) {
            id -> Uuid,
            cache_entry_id -> Uuid,
            key_id -> Varchar,
            signed_attestation -> Binary,
            attestation_expires_at -> Timestamptz,
            verified_by_key_ids -> Varchar,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        rp_application_key_revocations (id) {
            id -> Uuid,
            cache_entry_id -> Uuid,
            target_key_id -> Varchar,
            revocation -> Binary,
            revoked_at -> Timestamptz,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        verified_contact_methods (id) {
            id -> Uuid,
            user_id -> Uuid,
            channel -> Varchar,
            destination -> Varchar,
            purposes -> Varchar,
            verified_at -> Nullable<Timestamptz>,
            revoked_at -> Nullable<Timestamptz>,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        account_challenges (id) {
            id -> Uuid,
            token_digest -> Varchar,
            user_id -> Uuid,
            kind -> Varchar,
            channel -> Varchar,
            destination -> Varchar,
            required_credential_id -> Nullable<Uuid>,
            expires_at -> Timestamptz,
            consumed_at -> Nullable<Timestamptz>,
            revoked_at -> Nullable<Timestamptz>,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        notification_outbox (id) {
            id -> Uuid,
            user_id -> Uuid,
            purpose -> Varchar,
            channel -> Varchar,
            destination -> Varchar,
            encrypted_payload -> Nullable<Binary>,
            state -> Varchar,
            attempt_count -> BigInt,
            next_attempt_at -> Timestamptz,
            lease_owner -> Nullable<Varchar>,
            lease_expires_at -> Nullable<Timestamptz>,
            last_error -> Nullable<Varchar>,
            expires_at -> Timestamptz,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        browser_sessions (token_digest) {
            token_digest -> Varchar,
            user_id -> Uuid,
            issued_at -> Timestamptz,
            last_seen_at -> Timestamptz,
            authenticated_at -> Timestamptz,
            authentication_methods -> Varchar,
            expires_at -> Timestamptz,
            revoked_at -> Nullable<Timestamptz>,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        user_authentication_activity (user_id) {
            user_id -> Uuid,
            last_authenticated_at -> Timestamptz,
            last_seen_at -> Timestamptz,
            successful_authentication_count -> BigInt,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
            last_authentication_methods -> Varchar,
            last_interactive_authenticated_at -> Nullable<Timestamptz>,
        }
    }

    diesel::table! {
        completed_seeds (name) {
            name -> Varchar,
            completed_at -> Timestamptz,
        }
    }

    diesel::table! {
        user_release_prefs (user_id, audience, claim_type) {
            user_id -> Uuid,
            audience -> Varchar,
            claim_type -> Varchar,
            created_at -> Timestamptz,
        }
    }

    diesel::table! {
        local_rp_domain_policy (domain) {
            domain -> Varchar,
            policy -> Varchar,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        sign_in_policy (domain) {
            domain -> Varchar,
            sign_in_hours -> Int4,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        local_rps (fingerprint) {
            fingerprint -> Varchar,
            signing_public_key -> Binary,
            encryption_public_key -> Binary,
            app_name -> Varchar,
            local_domain_hint -> Nullable<Varchar>,
            status -> Varchar,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
            expires_at -> Nullable<Timestamptz>,
            last_seen_at -> Nullable<Timestamptz>,
            admin_notes -> Nullable<Varchar>,
            first_seen_by_user_id -> Nullable<Uuid>,
        }
    }

    diesel::table! {
        local_rp_claim_tickets (ticket_hash) {
            ticket_hash -> Varchar,
            fingerprint -> Varchar,
            user_id -> Uuid,
            user_domain -> Varchar,
            granted_claims -> Text,
            issued_at -> Timestamptz,
            expires_at -> Timestamptz,
        }
    }

    diesel::table! {
        act_as_grants (id) {
            id -> Uuid,
            user_id -> Uuid,
            grantee_kind -> Varchar,
            grantee_subject_user_id -> Nullable<Varchar>,
            grantee_subject_domain -> Nullable<Varchar>,
            grantee_application_id -> Nullable<Varchar>,
            grantee_local_rp_fingerprint -> Nullable<Varchar>,
            audience_subject_user_id -> Varchar,
            audience_subject_domain -> Varchar,
            audience_application_id -> Varchar,
            approved_scope -> Text,
            lifetime_seconds -> BigInt,
            series_issued_at -> Timestamptz,
            renewable_until -> Timestamptz,
            signed_grant -> Binary,
            issued_at -> Timestamptz,
            expires_at -> Timestamptz,
            revoked_at -> Nullable<Timestamptz>,
            signed_revocation -> Nullable<Binary>,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::joinable!(user_keys -> users (user_id));
    diesel::joinable!(claims -> users (user_id));
    diesel::joinable!(claim_signatures -> claims (claim_id));
    diesel::joinable!(auth_credentials -> users (user_id));
    diesel::joinable!(consent_grants -> users (user_id));
    diesel::joinable!(profiles -> users (account_id));
    diesel::joinable!(admin_review_queue -> users (user_id));
    diesel::joinable!(local_rp_claim_tickets -> users (user_id));
    diesel::joinable!(local_rp_claim_tickets -> local_rps (fingerprint));
    diesel::joinable!(verified_contact_methods -> users (user_id));
    diesel::joinable!(account_challenges -> users (user_id));
    diesel::joinable!(browser_sessions -> users (user_id));
    diesel::joinable!(user_authentication_activity -> users (user_id));
    diesel::joinable!(notification_outbox -> users (user_id));

    diesel::table! {
        app_access_policies (id) {
            id -> Uuid,
            name -> Varchar,
            mode -> Varchar,
            message -> Nullable<Text>,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        app_access_policy_patterns (policy_id, pattern) {
            policy_id -> Uuid,
            pattern -> Varchar,
        }
    }

    diesel::table! {
        app_access_policy_targets (id) {
            id -> Uuid,
            policy_id -> Uuid,
            kind -> Varchar,
            user_id -> Nullable<Uuid>,
            group_name -> Nullable<Varchar>,
            claim_type -> Nullable<Varchar>,
            claim_operator -> Nullable<Varchar>,
            claim_value -> Nullable<Varchar>,
            created_at -> Timestamptz,
        }
    }

    diesel::joinable!(act_as_grants -> users (user_id));
    diesel::joinable!(app_access_policy_patterns -> app_access_policies (policy_id));
    diesel::joinable!(app_access_policy_targets -> app_access_policies (policy_id));
    diesel::joinable!(app_access_policy_targets -> users (user_id));
    diesel::table! {
        application_claim_types (claim_type) {
            claim_type -> Varchar,
            label -> Varchar,
            description -> Text,
            value_type -> Varchar,
            max_bytes -> Integer,
            set_by -> Varchar,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        application_claims (id) {
            id -> Uuid,
            subject_user_id -> Uuid,
            application_id -> Varchar,
            claim_type -> Varchar,
            claim_value -> Binary,
            signed_claim -> Binary,
            attested_at -> Timestamptz,
            expires_at -> Timestamptz,
            set_by_user_id -> Nullable<Uuid>,
            created_at -> Timestamptz,
            updated_at -> Timestamptz,
        }
    }

    diesel::table! {
        device_enrollment_tokens (id) {
            id -> Uuid,
            user_id -> Uuid,
            token_hash -> Binary,
            label -> Nullable<Varchar>,
            created_by_device_key_id -> Nullable<Varchar>,
            created_at -> Timestamptz,
            expires_at -> Timestamptz,
            used_at -> Nullable<Timestamptz>,
        }
    }

    diesel::table! {
        device_enrollments (id) {
            id -> Uuid,
            user_id -> Uuid,
            device_key_id -> Varchar,
            algorithm -> Varchar,
            public_key -> Binary,
            protection -> Varchar,
            evidence_verified -> Bool,
            label -> Nullable<Varchar>,
            signed_enrollment -> Binary,
            enrolled_at -> Timestamptz,
            last_used_at -> Nullable<Timestamptz>,
            revoked_at -> Nullable<Timestamptz>,
            enrolled_by_device_key_id -> Nullable<Varchar>,
        }
    }

    diesel::joinable!(application_instances -> users (subject_user_id));
    diesel::joinable!(application_claims -> application_claim_types (claim_type));
    diesel::joinable!(device_enrollment_tokens -> users (user_id));
    diesel::joinable!(device_enrollments -> users (user_id));
    diesel::joinable!(application_keys -> application_instances (instance_row_id));
    diesel::joinable!(application_key_attestations -> application_keys (application_key_row_id));
    diesel::joinable!(application_key_revocations -> application_instances (instance_row_id));
    diesel::joinable!(rp_application_key_attestations -> rp_application_key_cache_entries (cache_entry_id));
    diesel::joinable!(rp_application_key_revocations -> rp_application_key_cache_entries (cache_entry_id));
    diesel::allow_tables_to_appear_in_same_query!(
        guestbook_entries,
        backup_keys,
        domain_keys,
        pending_domain_keys,
        key_successions,
        users,
        auth_credentials,
        user_keys,
        claims,
        claim_signatures,
        peer_keys,
        relations,
        consent_grants,
        profiles,
        claim_type_policies,
        claim_type_label_i18n,
        trusted_issuers,
        profile_claim_prefs,
        release_policies,
        admin_review_queue,
        audit_log,
        domain_key_pins,
        issued_revocations,
        application_instances,
        application_claim_types,
        application_claims,
        device_enrollment_tokens,
        device_enrollments,
        application_keys,
        application_key_attestations,
        application_key_revocations,
        application_key_challenges,
        rp_domain_key_cache,
        rp_application_key_cache_entries,
        rp_application_key_attestations,
        rp_application_key_revocations,
        verified_contact_methods,
        account_challenges,
        notification_outbox,
        browser_sessions,
        user_authentication_activity,
        user_release_prefs,
        local_rp_domain_policy,
        sign_in_policy,
        local_rps,
        local_rp_claim_tickets,
        act_as_grants,
        app_access_policies,
        app_access_policy_patterns,
        app_access_policy_targets,
        account_limits,
        application_users,
        rp_usage_days,
        rp_login_nonces,
        rp_login_claim_requirements,
        completed_seeds,
    );
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    diesel::table! {
        human_events (revision) {
            revision -> BigInt,
            kind -> Text,
            ticket -> Text,
            details -> Binary,
            evidence -> Nullable<Binary>,
        }
    }

    diesel::table! {
        guestbook_entries (id) {
            id -> Text,
            name -> Text,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        backup_keys (id) {
            id -> Text,
            key_encrypted -> Binary,
            created_at -> Text,
            rotated_at -> Nullable<Text>,
        }
    }

    diesel::table! {
        domain_keys (id) {
            id -> Text,
            public_key -> Binary,
            private_key_encrypted -> Binary,
            fingerprint -> Text,
            algorithm -> Text,
            key_usage -> Text,
            created_at -> Text,
            expires_at -> Text,
            revoked_at -> Nullable<Text>,
            updated_at -> Text,
            signed_by_key_id -> Nullable<Text>,
            key_signature -> Nullable<Binary>,
        }
    }

    diesel::table! {
        users (id) {
            id -> Text,
            username -> Text,
            display_name -> Text,
            is_active -> Integer,
            created_at -> Text,
            updated_at -> Text,
            is_admin_account -> Integer,
            purged_at -> Nullable<Text>,
            purge_reason -> Nullable<Text>,
            password_locked -> Integer,
            kind -> Text,
            application_id -> Nullable<Text>,
            username_key -> Nullable<Text>,
        }
    }

    diesel::table! {
        auth_credentials (id) {
            id -> Text,
            user_id -> Text,
            credential_type -> Text,
            credential_hash -> Text,
            created_at -> Text,
            expires_at -> Nullable<Text>,
            revoked_at -> Nullable<Text>,
            updated_at -> Text,
            name -> Nullable<Text>,
            hint -> Nullable<Text>,
            last_used_at -> Nullable<Text>,
        }
    }

    diesel::table! {
        account_limits (user_id) {
            user_id -> Text,
            max_api_keys -> Nullable<Integer>,
            max_distinct_users -> Nullable<Integer>,
            distinct_user_window_days -> Integer,
            requests_per_minute -> Nullable<Integer>,
            request_burst -> Nullable<Integer>,
            updated_at -> Text,
        }
    }

    diesel::table! {
        application_users (account_id, user_hash) {
            account_id -> Text,
            user_hash -> Binary,
            last_seen_at -> Text,
        }
    }

    diesel::table! {
        rp_login_nonces (account_id, nonce_hash) {
            account_id -> Text,
            nonce_hash -> Binary,
            expires_at -> Text,
        }
    }

    diesel::table! {
        rp_login_claim_requirements (account_id, nonce_hash) {
            account_id -> Text,
            nonce_hash -> Binary,
            required_types -> Text,
            optional_types -> Text,
            expires_at -> Text,
        }
    }

    diesel::table! {
        rp_usage_days (account_id, day, operation) {
            account_id -> Text,
            day -> Text,
            operation -> Text,
            succeeded -> BigInt,
            failed -> BigInt,
        }
    }

    diesel::table! {
        relations (id) {
            id -> Text,
            subject_type -> Text,
            subject_id -> Text,
            relation -> Text,
            object_type -> Text,
            object_id -> Text,
            created_at -> Text,
            removed_at -> Nullable<Text>,
            updated_at -> Text,
        }
    }

    diesel::table! {
        user_keys (id) {
            id -> Text,
            user_id -> Text,
            public_key -> Binary,
            private_key_encrypted -> Binary,
            fingerprint -> Text,
            algorithm -> Text,
            key_usage -> Text,
            created_at -> Text,
            expires_at -> Text,
            revoked_at -> Nullable<Text>,
            updated_at -> Text,
            signed_by_key_id -> Nullable<Text>,
            key_signature -> Nullable<Binary>,
        }
    }

    diesel::table! {
        claims (id) {
            id -> Text,
            user_id -> Text,
            claim_type -> Text,
            claim_value -> Binary,
            created_at -> Text,
            expires_at -> Nullable<Text>,
            revoked_at -> Nullable<Text>,
            updated_at -> Text,
            attested_at -> Text,
            unique_key -> Nullable<Binary>,
        }
    }

    diesel::table! {
        claim_signatures (id) {
            id -> Text,
            claim_id -> Text,
            domain -> Text,
            signed_by_key_id -> Text,
            signature -> Binary,
            created_at -> Text,
        }
    }

    diesel::table! {
        peer_keys (domain, key_id) {
            domain -> Text,
            key_id -> Text,
            public_key -> Binary,
            algorithm -> Text,
            fingerprint -> Text,
            key_usage -> Text,
            expires_at -> Text,
            revoked_at -> Nullable<Text>,
            first_seen -> Text,
        }
    }

    diesel::table! {
        used_nonces (nonce) {
            nonce -> Text,
            expires_at -> Text,
        }
    }

    diesel::table! {
        used_signing_requests (request_id, claim_type) {
            request_id -> Text,
            claim_type -> Text,
            expires_at -> Text,
            used_at -> Text,
        }
    }

    diesel::table! {
        profiles (id) {
            id -> Text,
            account_id -> Text,
            domain -> Text,
            is_root -> Integer,
            label -> Nullable<Text>,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        consent_grants (id) {
            id -> Text,
            user_id -> Text,
            subject_domain -> Text,
            audience -> Text,
            claim_types -> Text,
            requested_types -> Text,
            signed_grant -> Binary,
            offered_claims -> Nullable<Binary>,
            issued_at -> Text,
            expires_at -> Text,
            revoked_at -> Nullable<Text>,
            created_at -> Text,
            updated_at -> Text,
            app_subject_user_id -> Nullable<Text>,
            app_application_id -> Nullable<Text>,
        }
    }

    diesel::table! {
        claim_type_policies (claim_type) {
            claim_type -> Text,
            label -> Text,
            description -> Text,
            value_type -> Text,
            max_bytes -> BigInt,
            set_rule -> Text,
            signing_rule -> Text,
            requires_approval -> Integer,
            user_settable -> Integer,
            default_auto_sign -> Integer,
            suggested -> Integer,
            created_at -> Text,
            updated_at -> Text,
            unique_value -> Integer,
        }
    }

    diesel::table! {
        claim_type_label_i18n (claim_type, locale) {
            claim_type -> Text,
            locale -> Text,
            label -> Text,
            description -> Nullable<Text>,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        trusted_issuers (claim_type, issuer_domain) {
            claim_type -> Text,
            issuer_domain -> Text,
            created_at -> Text,
        }
    }

    diesel::table! {
        profile_claim_prefs (profile_id, claim_type) {
            profile_id -> Text,
            claim_type -> Text,
            auto_sign -> Integer,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        release_policies (audience, claim_type) {
            audience -> Text,
            claim_type -> Text,
            disposition -> Text,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        admin_review_queue (id) {
            id -> Text,
            kind -> Text,
            user_id -> Nullable<Text>,
            claim_type -> Nullable<Text>,
            claim_value -> Nullable<Binary>,
            subject -> Nullable<Text>,
            detail -> Nullable<Text>,
            status -> Text,
            resolved_by -> Nullable<Text>,
            resolved_at -> Nullable<Text>,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        audit_log (id) {
            id -> Text,
            event -> Text,
            subject -> Nullable<Text>,
            actor -> Nullable<Text>,
            detail -> Nullable<Text>,
            created_at -> Text,
        }
    }

    diesel::table! {
        pending_domain_keys (id) {
            id -> Text,
            public_key -> Binary,
            private_key_encrypted -> Binary,
            fingerprint -> Text,
            algorithm -> Text,
            expires_at -> Text,
            created_at -> Text,
        }
    }

    diesel::table! {
        key_successions (id) {
            id -> Text,
            step -> Integer,
            new_fingerprint -> Text,
            retired_fingerprint -> Text,
            record -> Binary,
            created_at -> Text,
        }
    }

    diesel::table! {
        domain_key_pins (domain) {
            domain -> Text,
            fingerprints -> Text,
            pinned_at -> Text,
            last_checked_at -> Text,
        }
    }

    diesel::table! {
        issued_revocations (id) {
            id -> Text,
            target_key_id -> Text,
            target_fingerprint -> Text,
            revoked_at -> Text,
            cert -> Binary,
            created_at -> Text,
        }
    }

    diesel::table! {
        application_instances (id) {
            id -> Text,
            subject_user_id -> Text,
            application_id -> Text,
            instance_id -> Text,
            enrolled_at -> Text,
            trust_reset_count -> BigInt,
            last_trust_reset_at -> Nullable<Text>,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        application_keys (id) {
            id -> Text,
            instance_row_id -> Text,
            key_id -> Text,
            key_usage -> Text,
            algorithm -> Text,
            public_key -> Binary,
            fingerprint -> Text,
            created_at -> Text,
            expires_at -> Text,
            revoked_at -> Nullable<Text>,
        }
    }

    diesel::table! {
        application_key_attestations (id) {
            id -> Text,
            application_key_row_id -> Text,
            signed_attestation -> Binary,
            attested_at -> Text,
            expires_at -> Text,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        application_key_revocations (id) {
            id -> Text,
            instance_row_id -> Text,
            target_key_id -> Text,
            target_fingerprint -> Text,
            revoked_at -> Text,
            record -> Binary,
            created_at -> Text,
        }
    }

    diesel::table! {
        application_key_challenges (id) {
            id -> Text,
            challenge_id -> Text,
            subject_user_id -> Text,
            application_id -> Text,
            instance_id -> Text,
            purpose -> Text,
            key_usage -> Text,
            algorithm -> Text,
            public_key -> Binary,
            nonce -> Binary,
            expires_at -> Text,
            consumed_at -> Nullable<Text>,
            created_at -> Text,
        }
    }

    diesel::table! {
        rp_domain_key_cache (domain) {
            domain -> Text,
            fetched_at -> Text,
            revocations_checked_at -> Text,
            last_used_at -> Text,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        rp_application_key_cache_entries (id) {
            id -> Text,
            subject_user_id -> Text,
            subject_domain -> Text,
            application_id -> Text,
            instance_id -> Text,
            fetched_at -> Text,
            revocations_checked_at -> Text,
            last_used_at -> Text,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        rp_application_key_attestations (id) {
            id -> Text,
            cache_entry_id -> Text,
            key_id -> Text,
            signed_attestation -> Binary,
            attestation_expires_at -> Text,
            verified_by_key_ids -> Text,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        rp_application_key_revocations (id) {
            id -> Text,
            cache_entry_id -> Text,
            target_key_id -> Text,
            revocation -> Binary,
            revoked_at -> Text,
            created_at -> Text,
        }
    }

    diesel::table! {
        verified_contact_methods (id) {
            id -> Text,
            user_id -> Text,
            channel -> Text,
            destination -> Text,
            purposes -> Text,
            verified_at -> Nullable<Text>,
            revoked_at -> Nullable<Text>,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        account_challenges (id) {
            id -> Text,
            token_digest -> Text,
            user_id -> Text,
            kind -> Text,
            channel -> Text,
            destination -> Text,
            required_credential_id -> Nullable<Text>,
            expires_at -> Text,
            consumed_at -> Nullable<Text>,
            revoked_at -> Nullable<Text>,
            created_at -> Text,
        }
    }

    diesel::table! {
        notification_outbox (id) {
            id -> Text,
            user_id -> Text,
            purpose -> Text,
            channel -> Text,
            destination -> Text,
            encrypted_payload -> Nullable<Binary>,
            state -> Text,
            attempt_count -> BigInt,
            next_attempt_at -> Text,
            lease_owner -> Nullable<Text>,
            lease_expires_at -> Nullable<Text>,
            last_error -> Nullable<Text>,
            expires_at -> Text,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        browser_sessions (token_digest) {
            token_digest -> Text,
            user_id -> Text,
            issued_at -> Text,
            last_seen_at -> Text,
            authenticated_at -> Text,
            authentication_methods -> Text,
            expires_at -> Text,
            revoked_at -> Nullable<Text>,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        user_authentication_activity (user_id) {
            user_id -> Text,
            last_authenticated_at -> Text,
            last_seen_at -> Text,
            successful_authentication_count -> BigInt,
            created_at -> Text,
            updated_at -> Text,
            last_authentication_methods -> Text,
            last_interactive_authenticated_at -> Nullable<Text>,
        }
    }

    diesel::table! {
        completed_seeds (name) {
            name -> Text,
            completed_at -> Text,
        }
    }

    diesel::table! {
        user_release_prefs (user_id, audience, claim_type) {
            user_id -> Text,
            audience -> Text,
            claim_type -> Text,
            created_at -> Text,
        }
    }

    diesel::table! {
        local_rp_domain_policy (domain) {
            domain -> Text,
            policy -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        sign_in_policy (domain) {
            domain -> Text,
            sign_in_hours -> Integer,
            updated_at -> Text,
        }
    }

    diesel::table! {
        local_rps (fingerprint) {
            fingerprint -> Text,
            signing_public_key -> Binary,
            encryption_public_key -> Binary,
            app_name -> Text,
            local_domain_hint -> Nullable<Text>,
            status -> Text,
            created_at -> Text,
            updated_at -> Text,
            expires_at -> Nullable<Text>,
            last_seen_at -> Nullable<Text>,
            admin_notes -> Nullable<Text>,
            first_seen_by_user_id -> Nullable<Text>,
        }
    }

    diesel::table! {
        local_rp_claim_tickets (ticket_hash) {
            ticket_hash -> Text,
            fingerprint -> Text,
            user_id -> Text,
            user_domain -> Text,
            granted_claims -> Text,
            issued_at -> Text,
            expires_at -> Text,
        }
    }

    diesel::table! {
        act_as_grants (id) {
            id -> Text,
            user_id -> Text,
            grantee_kind -> Text,
            grantee_subject_user_id -> Nullable<Text>,
            grantee_subject_domain -> Nullable<Text>,
            grantee_application_id -> Nullable<Text>,
            grantee_local_rp_fingerprint -> Nullable<Text>,
            audience_subject_user_id -> Text,
            audience_subject_domain -> Text,
            audience_application_id -> Text,
            approved_scope -> Text,
            lifetime_seconds -> BigInt,
            series_issued_at -> Text,
            renewable_until -> Text,
            signed_grant -> Binary,
            issued_at -> Text,
            expires_at -> Text,
            revoked_at -> Nullable<Text>,
            signed_revocation -> Nullable<Binary>,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::joinable!(user_keys -> users (user_id));
    diesel::joinable!(claims -> users (user_id));
    diesel::joinable!(claim_signatures -> claims (claim_id));
    diesel::joinable!(auth_credentials -> users (user_id));
    diesel::joinable!(consent_grants -> users (user_id));
    diesel::joinable!(profiles -> users (account_id));
    diesel::joinable!(admin_review_queue -> users (user_id));
    diesel::joinable!(local_rp_claim_tickets -> users (user_id));
    diesel::joinable!(local_rp_claim_tickets -> local_rps (fingerprint));
    diesel::joinable!(verified_contact_methods -> users (user_id));
    diesel::joinable!(account_challenges -> users (user_id));
    diesel::joinable!(browser_sessions -> users (user_id));
    diesel::joinable!(user_authentication_activity -> users (user_id));
    diesel::joinable!(notification_outbox -> users (user_id));

    diesel::table! {
        app_access_policies (id) {
            id -> Text,
            name -> Text,
            mode -> Text,
            message -> Nullable<Text>,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        app_access_policy_patterns (policy_id, pattern) {
            policy_id -> Text,
            pattern -> Text,
        }
    }

    diesel::table! {
        app_access_policy_targets (id) {
            id -> Text,
            policy_id -> Text,
            kind -> Text,
            user_id -> Nullable<Text>,
            group_name -> Nullable<Text>,
            claim_type -> Nullable<Text>,
            claim_operator -> Nullable<Text>,
            claim_value -> Nullable<Text>,
            created_at -> Text,
        }
    }

    diesel::joinable!(act_as_grants -> users (user_id));
    diesel::joinable!(app_access_policy_patterns -> app_access_policies (policy_id));
    diesel::joinable!(app_access_policy_targets -> app_access_policies (policy_id));
    diesel::joinable!(app_access_policy_targets -> users (user_id));
    diesel::table! {
        application_claim_types (claim_type) {
            claim_type -> Text,
            label -> Text,
            description -> Text,
            value_type -> Text,
            max_bytes -> Integer,
            set_by -> Text,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        application_claims (id) {
            id -> Text,
            subject_user_id -> Text,
            application_id -> Text,
            claim_type -> Text,
            claim_value -> Binary,
            signed_claim -> Binary,
            attested_at -> Text,
            expires_at -> Text,
            set_by_user_id -> Nullable<Text>,
            created_at -> Text,
            updated_at -> Text,
        }
    }

    diesel::table! {
        device_enrollment_tokens (id) {
            id -> Text,
            user_id -> Text,
            token_hash -> Binary,
            label -> Nullable<Text>,
            created_by_device_key_id -> Nullable<Text>,
            created_at -> Text,
            expires_at -> Text,
            used_at -> Nullable<Text>,
        }
    }

    diesel::table! {
        device_enrollments (id) {
            id -> Text,
            user_id -> Text,
            device_key_id -> Text,
            algorithm -> Text,
            public_key -> Binary,
            protection -> Text,
            evidence_verified -> Bool,
            label -> Nullable<Text>,
            signed_enrollment -> Binary,
            enrolled_at -> Text,
            last_used_at -> Nullable<Text>,
            revoked_at -> Nullable<Text>,
            enrolled_by_device_key_id -> Nullable<Text>,
        }
    }

    diesel::joinable!(application_instances -> users (subject_user_id));
    diesel::joinable!(application_claims -> application_claim_types (claim_type));
    diesel::joinable!(device_enrollment_tokens -> users (user_id));
    diesel::joinable!(device_enrollments -> users (user_id));
    diesel::joinable!(application_keys -> application_instances (instance_row_id));
    diesel::joinable!(application_key_attestations -> application_keys (application_key_row_id));
    diesel::joinable!(application_key_revocations -> application_instances (instance_row_id));
    diesel::joinable!(rp_application_key_attestations -> rp_application_key_cache_entries (cache_entry_id));
    diesel::joinable!(rp_application_key_revocations -> rp_application_key_cache_entries (cache_entry_id));
    diesel::allow_tables_to_appear_in_same_query!(
        guestbook_entries,
        backup_keys,
        domain_keys,
        pending_domain_keys,
        key_successions,
        users,
        auth_credentials,
        user_keys,
        claims,
        claim_signatures,
        peer_keys,
        relations,
        consent_grants,
        profiles,
        claim_type_policies,
        claim_type_label_i18n,
        trusted_issuers,
        profile_claim_prefs,
        release_policies,
        admin_review_queue,
        audit_log,
        domain_key_pins,
        issued_revocations,
        application_instances,
        application_claim_types,
        application_claims,
        device_enrollment_tokens,
        device_enrollments,
        application_keys,
        application_key_attestations,
        application_key_revocations,
        application_key_challenges,
        rp_domain_key_cache,
        rp_application_key_cache_entries,
        rp_application_key_attestations,
        rp_application_key_revocations,
        verified_contact_methods,
        account_challenges,
        notification_outbox,
        browser_sessions,
        user_authentication_activity,
        user_release_prefs,
        local_rp_domain_policy,
        sign_in_policy,
        local_rps,
        local_rp_claim_tickets,
        act_as_grants,
        app_access_policies,
        app_access_policy_patterns,
        app_access_policy_targets,
        account_limits,
        application_users,
        rp_usage_days,
        rp_login_nonces,
        rp_login_claim_requirements,
        completed_seeds,
    );
}
