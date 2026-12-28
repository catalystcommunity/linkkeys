use crate::db::DbPool;

pub const RELATION_ADMIN: &str = "admin";
pub const RELATION_MANAGE_USERS: &str = "manage_users";
pub const RELATION_MANAGE_CLAIMS: &str = "manage_claims";
pub const RELATION_API_ACCESS: &str = "api_access";
pub const RELATION_ISSUE_CLAIMS: &str = "issue_claims";
pub const RELATION_UI_EXTENSION: &str = "ui_extension";

/// The relations an operator may grant to a service/admin identity on a domain.
/// Break-glass provisioning (`user create --relation`, `relation grant-local`)
/// validates against this set so a typo can't silently persist a useless grant
/// that then reads as "access denied" at the call site.
pub const GRANTABLE_RELATIONS: &[&str] = &[
    RELATION_ADMIN,
    RELATION_MANAGE_USERS,
    RELATION_MANAGE_CLAIMS,
    RELATION_API_ACCESS,
    RELATION_ISSUE_CLAIMS,
    RELATION_UI_EXTENSION,
];

/// True if `relation` is a name provisioning is allowed to grant.
pub fn is_grantable_relation(relation: &str) -> bool {
    GRANTABLE_RELATIONS.contains(&relation)
}

/// Check if a user has a specific permission on an object.
/// admin relation implies all others on the same object.
/// Uses DbPool::check_permission which handles group traversal.
pub fn user_has_permission(
    pool: &DbPool,
    user_id: &str,
    relation: &str,
    object_type: &str,
    object_id: &str,
) -> bool {
    pool.check_permission(user_id, relation, object_type, object_id)
        .unwrap_or(false)
}

/// Both dedicated administrators and people with domain admin rights
/// must use a separate account for personal actions.
pub(crate) fn is_administrator(pool: &DbPool, user: &crate::db::models::User) -> bool {
    user.is_admin_account
        || pool
            .check_permission(
                &user.id,
                RELATION_ADMIN,
                "domain",
                &crate::conversions::get_domain_name(),
            )
            .unwrap_or(true)
}

/// A target user is "protected" — only a full `admin` may reset its password,
/// deactivate it, or remove its credentials — if it is a bootstrap admin account
/// (`is_admin_account`) or currently holds the `admin` relation on the domain.
/// This closes the escalation where a `manage_users` operator seizes an admin
/// account via password reset (SEC-04). Fail closed: a lookup error treats the
/// target as protected.
pub fn is_protected_admin_target(pool: &DbPool, target_user_id: &str) -> bool {
    match pool.find_user_by_id(target_user_id) {
        Ok(user) => is_administrator(pool, &user),
        Err(diesel::result::Error::NotFound) => false,
        Err(_) => true,
    }
}

/// Whether `caller_id` is permitted to perform an account-takeover-capable
/// operation (reset-password / deactivate / remove-credential) against
/// `target_user_id`. A protected admin target may only be managed by a caller
/// who also holds `admin`. Non-protected targets are governed by the ordinary
/// `manage_users` relation checked at the call site.
pub fn caller_may_manage_target(pool: &DbPool, caller_id: &str, target_user_id: &str) -> bool {
    if !is_protected_admin_target(pool, target_user_id) {
        return true;
    }
    let domain = crate::conversions::get_domain_name();
    user_has_permission(pool, caller_id, RELATION_ADMIN, "domain", &domain)
}

/// Map admin service operations to required relations.
/// Returns None for Account ops (self-service, no relation needed).
pub fn required_relation_for_op(service: &str, op: &str) -> Option<&'static str> {
    match service {
        "Admin" => Some(match op {
            "list-users"
            | "get-user"
            | "get-user-authentication-activity"
            | "create-user"
            | "update-user"
            | "authenticate" => RELATION_MANAGE_USERS,
            // These operations can take over or disable an account. Requiring
            // full admin authority avoids a race with concurrent admin grants.
            "create-administrator"
            | "deactivate-user"
            | "reset-password"
            | "remove-credential"
            | "set-user-password-lock" => RELATION_ADMIN,
            "set-claim"
            | "remove-claim"
            | "list-user-claims"
            | "get-user-claims"
            | "set-user-claim"
            | "list-settable-policies" => RELATION_MANAGE_CLAIMS,
            "grant-relation" | "remove-relation" | "list-relations" | "check-permission" => {
                RELATION_ADMIN
            }
            // DNS-less local RP admin surface (dns-less-local-rp-design.md,
            // Wire Precision "Service and authorization placement"): explicit
            // arm per that section's instruction not to rely on the `_ =>`
            // fallthrough below, even though it resolves to the same relation.
            "list-local-rps"
            | "get-local-rp"
            | "approve-local-rp"
            | "deny-local-rp"
            | "revoke-local-rp"
            | "get-local-rp-policy"
            | "set-local-rp-policy"
            | "purge-local-rp-tickets" => RELATION_ADMIN,
            // Domain sign-in length: changes how long every sign-in lasts.
            "get-sign-in-policy" | "set-sign-in-policy" => RELATION_ADMIN,
            // App access policies decide which applications every account
            // may sign in to.
            "list-app-access-policies"
            | "set-app-access-policy"
            | "remove-app-access-policy"
            | "preview-app-access" => RELATION_ADMIN,
            // Application accounts on a relying party. Creating or revoking
            // an API key, renaming an account, and changing an application
            // id can take over an application, so they need full admin
            // authority; limits and usage are account management.
            "rename-user" | "set-application-id" | "create-api-key" | "revoke-api-key" => {
                RELATION_ADMIN
            }
            "list-api-keys"
            | "get-account-limits"
            | "set-account-limits"
            | "get-application-usage" => RELATION_MANAGE_USERS,
            // Read-only policy previews (the policy page's test panels).
            "preview-release-policy" | "preview-issuer-policy" => RELATION_MANAGE_CLAIMS,
            // Claim-type registry admin (the browser app's policy page and
            // TCP controllers): same explicit-arm treatment as the local-rp surface above — an
            // external controller with an admin-relation API key manages
            // the registry, not merely a manage_claims operator.
            "list-claim-types"
            | "set-claim-type"
            | "remove-claim-type"
            | "list-claim-type-labels"
            | "set-claim-type-label"
            | "remove-claim-type-label" => RELATION_ADMIN,
            // Trusted-issuer and release-default admin (slice 2): same
            // explicit-arm treatment as the
            // claim-type registry surface above.
            "list-trusted-issuers"
            | "add-trusted-issuer"
            | "remove-trusted-issuer"
            | "list-release-rules"
            | "set-release-rule"
            | "remove-release-rule" => RELATION_ADMIN,
            // Claim-approval queue and admin-issued attestations (slice 3):
            // same explicit-arm treatment as the
            // trusted-issuer/release-default surface above.
            "list-pending-claim-approvals"
            | "approve-claim"
            | "reject-claim"
            | "admin-issue-attestation" => RELATION_ADMIN,
            // Admin-ops slice 4 (CLI/web-only surfaces exposed over CSIL-RPC):
            // user reactivation, user tombstone-purge, and domain signing-key
            // revocation. purge-user and revoke-domain-key are destructive/
            // terminal, and activate-user mirrors deactivate-user's protected-
            // admin-account gating concerns closely enough that all three get
            // the same explicit-arm treatment (full `admin`, not merely
            // `manage_users`) as the surfaces above.
            "activate-user" | "purge-user" | "revoke-domain-key" => RELATION_ADMIN,
            // The application claim-type registry decides what this domain
            // signs about applications, the same as the user claim-type
            // registry above.
            "list-application-claim-types"
            | "set-application-claim-type"
            | "remove-application-claim-type" => RELATION_ADMIN,
            // Application claim values are claim management.
            "list-application-claims" | "set-application-claim" | "remove-application-claim" => {
                RELATION_MANAGE_CLAIMS
            }
            // Enrolled devices are sign-in methods of an account. To list
            // them is account management. To revoke one can lock a person
            // out, so it needs full admin authority.
            "list-user-devices" => RELATION_MANAGE_USERS,
            "revoke-user-device" => RELATION_ADMIN,
            // Saved approvals (consent grants) show which applications a
            // person uses. To list them is account management, the same as
            // the device list. A revoke changes what a person consented to,
            // so it needs full admin authority, the same as a device revoke.
            "list-user-saved-approvals" => RELATION_MANAGE_USERS,
            "revoke-user-saved-approval" => RELATION_ADMIN,
            _ => RELATION_ADMIN,
        }),
        // The Rp service exposes the domain signing/decryption keys as oracles
        // (sign-request, decrypt-token) to a browser-facing RP server. It must
        // require a dedicated api_access relation, not merely a valid API key —
        // otherwise any active user's key can drive those oracles (SEC-06).
        "Rp" => Some(RELATION_API_ACCESS),
        "Account" => None, // Self-service, no relation needed
        _ => None,
    }
}
