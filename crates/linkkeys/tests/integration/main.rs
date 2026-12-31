//! All `linkkeys` integration tests in one test binary.
//!
//! Each file was its own test binary, and each binary linked the whole server.
//! One binary links the server one time. Many tests change process-wide state
//! (environment variables, warm signer, caches), so run this binary with
//! `cargo nextest run`, which runs each test in its own process. `cargo test`
//! runs the tests on threads of one process, and this binary refuses that (see
//! `common::require_process_per_test`).

mod common;

mod account_security_flow_test;
mod account_service_test;
mod act_as_db_test;
mod act_as_service_test;
mod act_as_web_test;
mod admin_accounts_test;
mod admin_service_test;
mod app_access_test;
mod application_accounts_test;
mod application_claims_registry_test;
mod application_claims_rp_test;
mod application_claims_service_test;
mod application_keys_db_test;
mod application_keys_service_test;
mod attestation_deposit_limits_test;
mod attestation_test;
mod auth_authorize_test;
mod auth_test;
mod backup_restore_test;
mod browser_csil_session_test;
mod browser_issuer_test;
mod browser_post_test;
mod claim_policy_flow_test;
mod comparison_keys_test;
mod consent_grant_db_test;
mod consent_http_e2e_test;
mod consent_scope_test;
mod cross_domain_keys_test;
mod crypto_flow_test;
mod device_cli_test;
mod device_enrollment_test;
mod device_rate_limit_test;
mod encrypt_token_test;
mod finalize_retry_test;
mod guestbook_test;
mod headless_application_rpc_test;
mod healthcheck_test;
mod hello_test;
mod human_trust_test;
mod i18n_test;
mod local_rp_persistence_test;
mod local_rp_web_e2e_test;
mod migration_idempotency_test;
mod migration_roundtrip_test;
mod nonce_replay_test;
mod notification_outbox_test;
mod notification_smtp_test;
mod ops_test;
mod password_auth_disabled_test;
mod password_lock_test;
mod pin_recheck_test;
mod policy_preview_test;
mod pq_migration_test;
mod profiles_test;
mod pubkey_cache_test;
mod public_ratelimit_test;
mod relations_test;
mod revocation_cert_test;
mod revocation_exchange_test;
mod revouch_test;
mod rp_act_as_test;
mod rp_authorize_api_access_test;
mod rp_authorize_validate_silent_consent_test;
mod rp_cache_test;
mod rp_verify_claims_test;
mod saved_approvals_test;
mod sign_in_policy_test;
mod signature_upgrade_test;
mod signing_key_selection_test;
mod spa_ui_test;
mod tcp_account_self_service_test;
mod tcp_act_as_test;
mod tcp_async_connection_test;
mod tcp_channel_binding_e2e_test;
mod tcp_claim_approval_issuance_admin_test;
mod tcp_claim_type_admin_test;
mod tcp_consent_scope_test;
mod tcp_local_rp_admin_test;
mod tcp_local_rp_test;
mod tcp_policy_issuer_release_admin_test;
mod tcp_rp_test;
mod tcp_user_lifecycle_key_revocation_admin_test;
mod timestamp_precision_test;
mod user_tombstone_test;
mod userinfo_pop_test;
mod warm_signer_test;
mod web_rpc_outbound_test;
