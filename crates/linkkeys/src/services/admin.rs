use liblinkkeys::claim_policy::{SetRule, SigningRule, ValueType};
use std::env;

use liblinkkeys::generated::services::ServiceError;
use liblinkkeys::generated::types::{
    ActivateUserRequest, ActivateUserResponse, AddTrustedIssuerRequest, AddTrustedIssuerResponse,
    AdminIssueAttestationRequest, AdminIssueAttestationResponse, AdminLocalRp, AdminUser,
    AdminUserClaimsRequest, AdminUserClaimsResponse, ApproveClaimRequest, ApproveClaimResponse,
    ApproveLocalRpRequest, ApproveLocalRpResponse, AuthenticateRequest, AuthenticateResponse,
    CheckPermissionRequest, CheckPermissionResponse, Claim, ClaimApproval, ClaimApprovalStatus,
    ClaimRequest, ClaimTypeLabel, ClaimTypePolicy, ConsentRowPolicy, CreateUserRequest,
    CreateUserResponse, DeactivateUserRequest, DeactivateUserResponse, DenyLocalRpRequest,
    DenyLocalRpResponse, EmptyRequest, GetLocalRpPolicyRequest, GetLocalRpPolicyResponse,
    GetLocalRpRequest, GetLocalRpResponse, GetUserAuthenticationActivityRequest,
    GetUserAuthenticationActivityResponse, GetUserRequest, GetUserResponse, GrantRelationRequest,
    GrantRelationResponse, ListClaimTypeLabelsResponse, ListClaimTypesResponse,
    ListLocalRpsRequest, ListLocalRpsResponse, ListPendingClaimApprovalsResponse,
    ListRelationsRequest, ListRelationsResponse, ListReleaseRulesResponse,
    ListSettablePoliciesResponse, ListTrustedIssuersResponse, ListUserClaimsRequest,
    ListUserClaimsResponse, ListUsersRequest, ListUsersResponse, LocalRpStatus,
    PreviewIssuerPolicyRequest, PreviewIssuerPolicyResponse, PreviewReleasePolicyRequest,
    PreviewReleasePolicyResponse, PreviewReleaseRow, PurgeLocalRpTicketsRequest,
    PurgeLocalRpTicketsResponse, PurgeUserRequest, PurgeUserResponse, RejectClaimRequest,
    RejectClaimResponse, ReleaseDisposition, ReleaseRule, RemoveClaimRequest, RemoveClaimResponse,
    RemoveClaimTypeLabelRequest, RemoveClaimTypeLabelResponse, RemoveClaimTypeRequest,
    RemoveClaimTypeResponse, RemoveCredentialRequest, RemoveCredentialResponse,
    RemoveRelationRequest, RemoveRelationResponse, RemoveReleaseRuleRequest,
    RemoveReleaseRuleResponse, RemoveTrustedIssuerRequest, RemoveTrustedIssuerResponse,
    RequestedClaim, ResetPasswordRequest, ResetPasswordResponse, RevokeDomainKeyRequest,
    RevokeDomainKeyResponse, RevokeLocalRpRequest, RevokeLocalRpResponse, SetClaimRequest,
    SetClaimResponse, SetClaimTypeLabelRequest, SetClaimTypeLabelResponse, SetClaimTypeRequest,
    SetClaimTypeResponse, SetLocalRpPolicyRequest, SetLocalRpPolicyResponse, SetReleaseRuleRequest,
    SetReleaseRuleResponse, SetSignInPolicyRequest, SetUserClaimRequest, SetUserClaimResponse,
    SetUserPasswordLockRequest, SetUserPasswordLockResponse, SettableClaimPolicy, SignInPolicy,
    TrustedIssuer, UpdateUserRequest, UpdateUserResponse, UserAuthenticationActivity,
};

use crate::db::models;
use crate::db::DbPool;
use crate::services::{auth, browser_session, password};

fn svc_err(msg: &str) -> ServiceError {
    ServiceError {
        code: 1,
        message: msg.to_string(),
    }
}

fn db_err(e: diesel::result::Error) -> ServiceError {
    if let Some(err) = super::claim_conflict(&e) {
        return err;
    }
    log::error!("Database error: {}", e);
    ServiceError {
        code: 500,
        message: "Internal database error".to_string(),
    }
}

const VALID_RELATIONS: &[&str] = &[
    "admin",
    "manage_users",
    "manage_claims",
    "api_access",
    "issue_claims",
    "member",
];
const VALID_SUBJECT_TYPES: &[&str] = &["user", "group"];
const VALID_OBJECT_TYPES: &[&str] = &["domain", "group", "user", "claim_type"];

pub(crate) fn user_to_admin_user(user: &models::User) -> AdminUser {
    AdminUser {
        id: user.id.clone(),
        username: user.username.clone(),
        display_name: user.display_name.clone(),
        kind: if user.is_application() {
            liblinkkeys::generated::types::AccountKind::Application
        } else {
            liblinkkeys::generated::types::AccountKind::Human
        },
        application_id: user.application_id.clone(),
        is_active: user.is_active,
        created_at: user.created_at,
        updated_at: user.updated_at,
        purged_at: user.purged_at,
        purge_reason: user.purge_reason.clone(),
        password_locked: user.password_locked.then_some(true),
        is_admin_account: user.is_admin_account.then_some(true),
    }
}

/// Default page size for `list-users` when the caller does not set `limit`.
const LIST_USERS_DEFAULT_LIMIT: usize = 200;
/// `limit` is capped at this value regardless of what the caller asks for.
const LIST_USERS_MAX_LIMIT: usize = 1000;

fn relation_to_csil(rel: &models::Relation) -> liblinkkeys::generated::types::Relation {
    liblinkkeys::generated::types::Relation {
        id: rel.id.clone(),
        subject_type: rel.subject_type.clone(),
        subject_id: rel.subject_id.clone(),
        relation: rel.relation.clone(),
        object_type: rel.object_type.clone(),
        object_id: rel.object_id.clone(),
        created_at: rel.created_at,
        removed_at: rel.removed_at,
    }
}

pub fn list_users(pool: &DbPool, req: ListUsersRequest) -> Result<ListUsersResponse, ServiceError> {
    let users = pool.list_all_users().map_err(db_err)?;
    let include_purged = req.include_purged.unwrap_or(false);
    let offset = req.offset.filter(|o| *o > 0).unwrap_or(0) as usize;
    let limit = req
        .limit
        .filter(|l| *l > 0)
        .map(|l| l as usize)
        .unwrap_or(LIST_USERS_DEFAULT_LIMIT)
        .min(LIST_USERS_MAX_LIMIT);

    let filtered: Vec<AdminUser> = users
        .iter()
        .filter(|u| include_purged || u.purged_at.is_none())
        .map(user_to_admin_user)
        .skip(offset)
        .take(limit)
        .collect();

    Ok(ListUsersResponse { users: filtered })
}

pub fn get_user(pool: &DbPool, req: GetUserRequest) -> Result<GetUserResponse, ServiceError> {
    let user = pool.find_user_by_id(&req.user_id).map_err(db_err)?;
    Ok(GetUserResponse {
        user: user_to_admin_user(&user),
    })
}

/// Return durable authentication activity and the current active browser
/// session count for one user.
pub fn get_user_authentication_activity(
    pool: &DbPool,
    req: GetUserAuthenticationActivityRequest,
) -> Result<GetUserAuthenticationActivityResponse, ServiceError> {
    pool.find_user_by_id(&req.user_id)
        .map_err(|error| match error {
            diesel::result::Error::NotFound => ServiceError {
                code: 404,
                message: "User not found".to_string(),
            },
            other => db_err(other),
        })?;
    let stored = pool
        .find_user_authentication_activity(&req.user_id)
        .map_err(db_err)?;
    let active_browser_session_count = pool
        .count_active_browser_sessions(
            &req.user_id,
            crate::services::browser_session::idle_ttl_seconds(),
        )
        .map_err(db_err)?;
    Ok(GetUserAuthenticationActivityResponse {
        activity: UserAuthenticationActivity {
            user_id: req.user_id,
            last_authenticated_at: stored.as_ref().map(|value| value.last_authenticated_at),
            last_seen_at: stored.as_ref().map(|value| value.last_seen_at),
            successful_authentication_count: stored
                .as_ref()
                .map_or(0, |value| value.successful_authentication_count),
            active_browser_session_count,
            last_authentication_methods: stored.as_ref().map(|value| {
                // A label that the CSIL enum does not name is not shown.
                value
                    .last_authentication_methods
                    .iter()
                    .filter_map(|label| {
                        liblinkkeys::generated::types::AuthenticationMethod::from_label(label)
                    })
                    .collect()
            }),
            last_interactive_authenticated_at: stored
                .as_ref()
                .and_then(|value| value.last_interactive_authenticated_at),
        },
    })
}

/// `Admin/get-user-claims`: full claim values (including signatures) for one
/// user. Requires `manage_claims`. Unlike `list_user_claims` (types only,
/// available today over the Admin service), this exposes `claim_value`, so it
/// is gated the same way `set-claim`/`remove-claim` already are.
pub fn get_user_claims(
    pool: &DbPool,
    req: AdminUserClaimsRequest,
) -> Result<AdminUserClaimsResponse, ServiceError> {
    let _user = pool.find_user_by_id(&req.user_id).map_err(|e| match e {
        diesel::result::Error::NotFound => ServiceError {
            code: 404,
            message: "User not found".to_string(),
        },
        other => db_err(other),
    })?;
    let claims = pool.list_active_claims(&req.user_id).map_err(db_err)?;
    Ok(AdminUserClaimsResponse {
        claims: claims.iter().map(Into::into).collect(),
    })
}

/// Clean an account display name from Admin with
/// `display_text::strip_unsafe` (it removes control, format, and other
/// invisible characters, limits runs of combining marks, and makes the
/// spaces plain and single), then refuse a name over the configured limit
/// (`DISPLAY_NAME_MAX_CHARS`). A consent screen at another server shows this
/// name, so it is never stored with characters that change the text around it.
pub(crate) fn clean_display_name(display_name: &str) -> Result<String, ServiceError> {
    let cleaned = liblinkkeys::display_text::strip_unsafe(display_name);
    let max = crate::config::display_name_max_chars();
    if liblinkkeys::display_text::char_len(&cleaned) > max {
        return Err(ServiceError {
            code: 400,
            message: format!("display_name must be at most {max} characters"),
        });
    }
    Ok(cleaned)
}

/// Dedicated administrator accounts have no personal profile or user keys.
pub fn create_administrator(
    pool: &DbPool,
    req: CreateUserRequest,
) -> Result<CreateUserResponse, ServiceError> {
    validate_username(&req.username)?;
    let name = clean_display_name(&req.display_name)?;
    let Some(pw) = req.password.filter(|_| req.application_id.is_none()) else {
        return Err(ServiceError {
            code: 400,
            message: "An administrator requires a password and cannot be an application".into(),
        });
    };
    password::validate(&pw)?;
    let hash = password::hash_for_storage(&pw)?;
    let user = pool
        .create_admin_account(&req.username, &name, &hash)
        .map_err(db_err)?;
    Ok(CreateUserResponse {
        user: user_to_admin_user(&user),
        api_key: None,
    })
}

pub fn create_user(
    pool: &DbPool,
    req: CreateUserRequest,
) -> Result<CreateUserResponse, ServiceError> {
    if let Some(ref value) = req.password {
        password::validate(value)?;
    }
    validate_username(&req.username)?;
    if let Some(ref application_id) = req.application_id {
        crate::services::applications::validate_application_id(application_id)?;
        if req.password.is_some() {
            return Err(ServiceError {
                code: 400,
                message: "an application account has no password".to_string(),
            });
        }
    }
    let display_name = clean_display_name(&req.display_name)?;
    let passphrase =
        env::var("DOMAIN_KEY_PASSPHRASE").map_err(|_| svc_err("DOMAIN_KEY_PASSPHRASE not set"))?;
    let user = pool
        .create_account(&req.username, &display_name, req.application_id.as_deref())
        .map_err(|e| {
            if crate::services::applications::is_unique_violation(&e) {
                ServiceError {
                    code: 409,
                    message: "that username is taken".to_string(),
                }
            } else {
                db_err(e)
            }
        })?;

    let api_key = if let Some(ref pw) = req.password {
        // Store password credential
        let hash = password::hash_for_storage(pw)?;
        pool.create_auth_credential(&user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash)
            .map_err(db_err)?;
        None
    } else {
        // The first API key, named "default".
        let (_, key) = crate::services::applications::issue_api_key(pool, &user.id, "default")?;
        Some(key)
    };

    crate::services::domain_keys::create_user_keys(pool, &passphrase, &user.id)
        .map_err(|e| svc_err(&e))?;

    Ok(CreateUserResponse {
        user: user_to_admin_user(&user),
        api_key,
    })
}

/// A username is 1-128 characters with no white space, control character,
/// `@`, or `/`. It is a sign-in name, not an identifier; the account id is.
pub(crate) fn validate_username(username: &str) -> Result<(), ServiceError> {
    let ok = !username.is_empty()
        && username.chars().count() <= 128
        && !username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '@' || c == '/');
    if ok {
        Ok(())
    } else {
        Err(ServiceError {
            code: 400,
            message: "a username has 1 to 128 characters and no spaces, '@', or '/'".to_string(),
        })
    }
}

pub fn update_user(
    pool: &DbPool,
    req: UpdateUserRequest,
) -> Result<UpdateUserResponse, ServiceError> {
    let user = if let Some(ref display_name) = req.display_name {
        let display_name = clean_display_name(display_name)?;
        pool.update_display_name(&req.user_id, &display_name)
            .map_err(db_err)?
    } else {
        pool.find_user_by_id(&req.user_id).map_err(db_err)?
    };
    Ok(UpdateUserResponse {
        user: user_to_admin_user(&user),
    })
}

pub fn deactivate_user(
    pool: &DbPool,
    req: DeactivateUserRequest,
) -> Result<DeactivateUserResponse, ServiceError> {
    let user = pool
        .deactivate_account_security(&req.user_id)
        .map_err(|error| match error {
            diesel::result::Error::NotFound => ServiceError {
                code: 400,
                message: "This account cannot be disabled. Keep at least one active administrator account".to_string(),
            },
            other => db_err(other),
        })?;
    Ok(DeactivateUserResponse {
        user: user_to_admin_user(&user),
    })
}

pub fn deactivate_user_as(
    pool: &DbPool,
    actor_user_id: &str,
    req: DeactivateUserRequest,
) -> Result<DeactivateUserResponse, ServiceError> {
    if actor_user_id == req.user_id {
        return Err(ServiceError {
            code: 400,
            message: "You cannot disable your own account".to_string(),
        });
    }
    deactivate_user(pool, req)
}

pub fn activate_user(pool: &DbPool, user_id: &str) -> Result<AdminUser, ServiceError> {
    let user = pool.activate_user(user_id).map_err(db_err)?;
    Ok(user_to_admin_user(&user))
}

/// CSIL-RPC entry point for [`activate_user`] (`Admin/activate-user`): the
/// direct request/response mirror of `deactivate_user` above. The browser
/// app's admin pages (`/app/admin` and `/app/admin/users/<id>`) call this op.
pub fn activate_user_request(
    pool: &DbPool,
    req: ActivateUserRequest,
) -> Result<ActivateUserResponse, ServiceError> {
    let user = activate_user(pool, &req.user_id)?;
    Ok(ActivateUserResponse { user })
}

/// Irreversibly minimize a user to a permanent tombstone (`Admin/purge-user`):
/// CSIL-RPC entry point onto the exact same `DbPool::purge_user_tombstone`
/// call `main.rs`'s `user purge-local` CLI command makes, replicating that
/// command's guards. An API caller gets no interactive `--force`/
/// `--force-admin` confirmation prompt, so unlike the CLI (which allows
/// `--force-admin` to override), this op never purges a protected admin
/// account — there is no override lever over the wire.
pub fn purge_user(pool: &DbPool, req: PurgeUserRequest) -> Result<PurgeUserResponse, ServiceError> {
    let user = pool.find_user_by_id(&req.user_id).map_err(|e| match e {
        diesel::result::Error::NotFound => ServiceError {
            code: 404,
            message: "User not found".to_string(),
        },
        other => db_err(other),
    })?;
    if user.purged_at.is_some() {
        return Err(svc_err("user is already purged"));
    }
    let domain = crate::conversions::get_domain_name();
    let protected = pool
        .is_protected_admin_user(&user.id, &domain)
        .map_err(db_err)?;
    if protected {
        return Err(svc_err(
            "refusing to purge a protected admin account over CSIL-RPC",
        ));
    }

    let summary = pool
        .purge_user_tombstone(&req.user_id, req.reason.as_deref())
        .map_err(db_err)?;

    Ok(PurgeUserResponse {
        user: user_to_admin_user(&summary.user),
        credentials_revoked: summary.credentials_revoked as i64,
        keys_revoked: summary.keys_revoked as i64,
        claims_revoked: summary.claims_revoked as i64,
        relations_removed: summary.relations_removed as i64,
        profiles_deleted: summary.profiles_deleted as i64,
        consent_grants_deleted: summary.consent_grants_deleted as i64,
        release_prefs_deleted: summary.release_prefs_deleted as i64,
        email_verifications_deleted: summary.email_verifications_deleted as i64,
        reviews_resolved: summary.reviews_resolved as i64,
        local_rp_claim_tickets_deleted: summary.local_rp_claim_tickets_deleted as i64,
    })
}

/// Revoke one of this domain's own signing keys (`Admin/revoke-domain-key`):
/// CSIL-RPC entry point that reuses the exact same calls `main.rs`'s
/// `domain revoke-key` CLI command makes (`DbPool::revoke_domain_key`, then a
/// sibling-signed revocation certificate from the domain's remaining active
/// signing keys, stored via `DbPool::insert_issued_revocation`). DNS removal
/// is a manual operator step the CLI only prints a reminder about; this op
/// carries the same reminder in the response instead.
pub fn revoke_domain_key(
    pool: &DbPool,
    req: RevokeDomainKeyRequest,
) -> Result<RevokeDomainKeyResponse, ServiceError> {
    use liblinkkeys::claims::ClaimSigner;
    use liblinkkeys::revocation::{
        build_revocation_certificate, RevocationSpec, REVOCATION_QUORUM,
    };

    let revoked = pool.revoke_domain_key(&req.key_id).map_err(|e| match e {
        diesel::result::Error::NotFound => ServiceError {
            code: 404,
            message: "Domain key not found".to_string(),
        },
        other => db_err(other),
    })?;

    // The published domain-key snapshot and the revocation list both just
    // changed, and the warm signer may be holding the key that was revoked.
    // Drop both now that the write has committed — the database is the source
    // of truth, and a revoked key must never be served or used warm.
    crate::services::pubkey_cache::DOMAIN_SNAPSHOT_CACHE.invalidate_all();
    crate::services::warm_signer::invalidate();

    // Produce the sibling-signed revocation certificate from the remaining
    // active signing keys (the target is now excluded from
    // list_active_domain_keys), same as domain_emit_revocation_cert in the
    // CLI. Fewer than REVOCATION_QUORUM surviving signers is not an error —
    // the revocation is still recorded locally and enforced via DNS removal.
    let mut certificate_issued = false;
    if let Ok(passphrase) = env::var("DOMAIN_KEY_PASSPHRASE") {
        let active = pool.list_active_domain_keys().unwrap_or_default();
        let signer_keys: Vec<_> = active
            .into_iter()
            .filter(|k| k.key_usage == "sign" && k.id != revoked.id)
            .collect();
        let active_signers =
            crate::claim_signing::active_signers(&signer_keys, passphrase.as_bytes())
                .unwrap_or_default();
        if active_signers.len() >= REVOCATION_QUORUM {
            let domain = crate::conversions::get_domain_name();
            let revoked_at = liblinkkeys::timestamp::whole_seconds(
                revoked
                    .revoked_at
                    .unwrap_or_else(liblinkkeys::timestamp::now_whole_milliseconds),
            );
            let signers: Vec<ClaimSigner> = active_signers
                .iter()
                .map(|s| ClaimSigner {
                    domain: &domain,
                    key_id: &s.key_id,
                    algorithm: s.algorithm,
                    private_key_bytes: &s.private_key,
                })
                .collect();
            let spec = RevocationSpec {
                target_key_id: &revoked.id,
                target_fingerprint: &revoked.fingerprint,
                revoked_at,
            };
            if let Some(cbor) = build_revocation_certificate(&spec, &signers)
                .ok()
                .and_then(|cert| liblinkkeys::generated::encode_revocation_certificate(&cert).ok())
            {
                {
                    let when = revoked_at;
                    if pool
                        .insert_issued_revocation(&revoked.id, &revoked.fingerprint, when, &cbor)
                        .is_ok()
                    {
                        certificate_issued = true;
                    }
                }
            }
        }
    }

    Ok(RevokeDomainKeyResponse {
        revoked_key: (&revoked).into(),
        certificate_issued,
        dns_removal_reminder: format!(
            "Remove this key's fingerprint ({}) from the domain's _linkkeys DNS TXT record so peers drop it on their next recheck.",
            revoked.fingerprint
        ),
    })
}

/// Verify a user's password (username + password), returning the user on
/// success. Uses the same PasswordAuthenticator the web login does (Argon2id,
/// transparent rehash). SEC-05: rate-limited per username like the web login.
/// Failures never distinguish a wrong password from an unknown user. Callers
/// (e.g. the catalystlinkkeys web app) authenticate over CSIL-RPC and mint their
/// own session; this op requires `manage_users`.
pub fn authenticate(
    pool: &DbPool,
    req: AuthenticateRequest,
) -> Result<AuthenticateResponse, ServiceError> {
    use auth::Authenticator;
    if !crate::services::password::authentication_enabled() {
        return Err(ServiceError {
            code: 403,
            message: "Password authentication is not available".to_string(),
        });
    }
    if !crate::services::ratelimit::LOGIN.check(&auth::login_rate_limit_key(&req.username)) {
        return Err(svc_err("Too many attempts. Please wait and try again."));
    }
    let authenticator = auth::PasswordAuthenticator::new(pool.clone());
    match authenticator.authenticate_with_evidence(&req.username, &req.password) {
        Ok(authentication) => {
            pool.record_user_authentication(
                &authentication.user.id,
                authentication.evidence.authenticated_at,
                &[auth::METHOD_TYPE_PASSWORD],
            )
            .map_err(db_err)?;
            Ok(AuthenticateResponse {
                user: user_to_admin_user(&authentication.user),
            })
        }
        Err(_) => Err(svc_err("Invalid username or password")),
    }
}

pub fn reset_password(
    pool: &DbPool,
    req: ResetPasswordRequest,
) -> Result<ResetPasswordResponse, ServiceError> {
    let user = pool.find_user_by_id(&req.user_id).map_err(db_err)?;
    if user.purged_at.is_some() {
        return Err(svc_err("cannot reset password for a purged user"));
    }

    password::validate(&req.new_password)?;

    let hash = password::hash_for_storage(&req.new_password)?;
    pool.replace_password(&req.user_id, &hash).map_err(db_err)?;

    Ok(ResetPasswordResponse { success: true })
}

/// Lock or unlock an account's password. A locked account cannot change its
/// own password or use password recovery; `reset_password` still works.
pub fn set_user_password_lock(
    pool: &DbPool,
    req: SetUserPasswordLockRequest,
) -> Result<SetUserPasswordLockResponse, ServiceError> {
    let user = pool.find_user_by_id(&req.user_id).map_err(db_err)?;
    if user.purged_at.is_some() {
        return Err(svc_err("cannot change the password lock of a purged user"));
    }
    let user = pool
        .set_password_locked(&req.user_id, req.locked)
        .map_err(db_err)?;
    Ok(SetUserPasswordLockResponse {
        user: user_to_admin_user(&user),
    })
}

pub fn remove_credential(
    pool: &DbPool,
    req: RemoveCredentialRequest,
) -> Result<RemoveCredentialResponse, ServiceError> {
    // Verify the credential exists before removing
    let _credential = pool
        .find_credential_by_id(&req.credential_id)
        .map_err(|e| match e {
            diesel::result::Error::NotFound => ServiceError {
                code: 404,
                message: "Credential not found".to_string(),
            },
            other => db_err(other),
        })?;
    pool.remove_credential(&req.credential_id).map_err(db_err)?;
    Ok(RemoveCredentialResponse { success: true })
}

pub fn set_claim(pool: &DbPool, req: SetClaimRequest) -> Result<SetClaimResponse, ServiceError> {
    let passphrase =
        env::var("DOMAIN_KEY_PASSPHRASE").map_err(|_| svc_err("DOMAIN_KEY_PASSPHRASE not set"))?;
    if req.claim_value.is_empty() {
        return Err(svc_err("claim value cannot be empty"));
    }

    let domain_keys = pool.list_active_domain_keys().map_err(db_err)?;
    // Sign with every active domain key (>=3 by design) so the claim carries a
    // quorum of signatures from this domain.
    let signers = crate::claim_signing::active_signers(&domain_keys, passphrase.as_bytes())
        .map_err(|e| svc_err(&e.to_string()))?;

    // Whole seconds: expires_at is part of the claim's signed payload.
    let expires_time = req.expires_at.map(liblinkkeys::timestamp::whole_seconds);

    let claim_id = uuid::Uuid::now_v7().to_string();
    let claim_value_bytes = req.claim_value.as_bytes();
    // Attestation time: signed, so whole seconds like expires_at.
    let attested_time = liblinkkeys::timestamp::now_whole_seconds();
    // The subject is a local user, so the subject's home domain is our own.
    let subject_domain = crate::conversions::get_domain_name();

    let signed_claim = crate::claim_signing::sign_with_active(
        &liblinkkeys::claims::ClaimSpec {
            claim_id: &claim_id,
            claim_type: &req.claim_type,
            claim_value: claim_value_bytes,
            user_id: &req.user_id,
            subject_domain: &subject_domain,
            expires_at: expires_time,
            attested_at: attested_time,
        },
        &signers,
    )
    .map_err(|e| svc_err(&e.to_string()))?;

    let stored = pool
        .replace_active_claim_of_type(
            &claim_id,
            &req.user_id,
            &req.claim_type,
            claim_value_bytes,
            &signed_claim.signatures,
            expires_time,
            attested_time,
        )
        .map_err(db_err)?;

    let claim: Claim = (&stored).into();
    Ok(SetClaimResponse { claim })
}

fn claim_approval_to_csil(a: &models::ClaimApproval) -> ClaimApproval {
    ClaimApproval {
        id: a.id.clone(),
        user_id: a.user_id.clone(),
        claim_type: a.claim_type.clone(),
        claim_value: a.claim_value.clone(),
        status: crate::conversions::stored_label(
            "claim approval status",
            &a.status,
            ClaimApprovalStatus::from_label,
            ClaimApprovalStatus::Pending,
        ),
        resolved_by: a.resolved_by.clone(),
        resolved_at: a.resolved_at,
        created_at: a.created_at,
    }
}

/// List every claim queued for admin approval — the same rows
/// `render_policy_admin`'s approvals table shows, via
/// `DbPool::list_pending_approvals`.
pub fn list_pending_claim_approvals(
    pool: &DbPool,
    _req: liblinkkeys::generated::types::EmptyRequest,
) -> Result<ListPendingClaimApprovalsResponse, ServiceError> {
    let approvals = pool.list_pending_approvals().map_err(db_err)?;
    Ok(ListPendingClaimApprovalsResponse {
        approvals: approvals.iter().map(claim_approval_to_csil).collect(),
    })
}

/// Approve a queued self-asserted claim: sign the held value with the domain's
/// active keys, store it for the subject, and mark the queue entry approved.
/// Signs with our own keys (the IDP is vouching), so there is no foreign-key
/// concern with the held value.
pub fn approve_claim(pool: &DbPool, approval_id: &str, admin_id: &str) -> Result<(), ServiceError> {
    let approval = pool.find_approval(approval_id).map_err(|e| match e {
        diesel::result::Error::NotFound => ServiceError {
            code: 404,
            message: "Approval not found".to_string(),
        },
        other => db_err(other),
    })?;
    if approval.status != "pending" {
        return Err(svc_err("approval already resolved"));
    }
    crate::services::self_service::sign_and_store(
        pool,
        &approval.user_id,
        &approval.claim_type,
        &approval.claim_value,
    )?;
    pool.resolve_approval(approval_id, "approved", admin_id)
        .map_err(db_err)?;
    Ok(())
}

/// CSIL-RPC entry point for [`approve_claim`] (`Admin/approve-claim`): the TCP
/// dispatcher supplies `admin_id` from the caller's authenticated identity:
/// the API key's user over TCP, or the session's user through the browser
/// carrier.
pub fn approve_claim_request(
    pool: &DbPool,
    req: ApproveClaimRequest,
    admin_id: &str,
) -> Result<ApproveClaimResponse, ServiceError> {
    approve_claim(pool, &req.approval_id, admin_id)?;
    Ok(ApproveClaimResponse { success: true })
}

/// Reject a queued claim: mark it rejected without signing anything.
pub fn reject_claim(pool: &DbPool, approval_id: &str, admin_id: &str) -> Result<(), ServiceError> {
    pool.resolve_approval(approval_id, "rejected", admin_id)
        .map_err(db_err)?;
    Ok(())
}

/// CSIL-RPC entry point for [`reject_claim`] (`Admin/reject-claim`); see
/// [`approve_claim_request`] for the `admin_id` sourcing note.
pub fn reject_claim_request(
    pool: &DbPool,
    req: RejectClaimRequest,
    admin_id: &str,
) -> Result<RejectClaimResponse, ServiceError> {
    reject_claim(pool, &req.approval_id, admin_id)?;
    Ok(RejectClaimResponse { success: true })
}

pub fn remove_claim(
    pool: &DbPool,
    req: RemoveClaimRequest,
) -> Result<RemoveClaimResponse, ServiceError> {
    // Verify the claim exists before removing
    let _claim = pool.find_claim_by_id(&req.claim_id).map_err(|e| match e {
        diesel::result::Error::NotFound => ServiceError {
            code: 404,
            message: "Claim not found".to_string(),
        },
        other => db_err(other),
    })?;
    pool.remove_claim(&req.claim_id).map_err(db_err)?;
    Ok(RemoveClaimResponse { success: true })
}

pub fn list_user_claims(
    pool: &DbPool,
    req: ListUserClaimsRequest,
) -> Result<ListUserClaimsResponse, ServiceError> {
    let _user = pool.find_user_by_id(&req.user_id).map_err(|e| match e {
        diesel::result::Error::NotFound => ServiceError {
            code: 404,
            message: "User not found".to_string(),
        },
        other => db_err(other),
    })?;
    let mut claim_types: Vec<String> = pool
        .list_active_claims(&req.user_id)
        .map_err(db_err)?
        .into_iter()
        .map(|c| c.claim_type)
        .collect();
    claim_types.sort();
    claim_types.dedup();
    Ok(ListUserClaimsResponse { claim_types })
}

pub fn set_user_claim(
    pool: &DbPool,
    req: SetUserClaimRequest,
) -> Result<SetUserClaimResponse, ServiceError> {
    let _user = pool.find_user_by_id(&req.user_id).map_err(|e| match e {
        diesel::result::Error::NotFound => ServiceError {
            code: 404,
            message: "User not found".to_string(),
        },
        other => db_err(other),
    })?;

    let outcome = crate::services::self_service::set_my_claim(
        pool,
        &req.user_id,
        &req.claim_type,
        req.claim_value.as_bytes(),
    )?;

    let claim = match outcome {
        crate::services::self_service::SetOutcome::Signed
        | crate::services::self_service::SetOutcome::StoredUnsigned => pool
            .list_active_claims(&req.user_id)
            .map_err(db_err)?
            .into_iter()
            .find(|c| c.claim_type == req.claim_type)
            .map(|c| (&c).into()),
        crate::services::self_service::SetOutcome::VerificationRequired
        | crate::services::self_service::SetOutcome::Queued => None,
    };

    let outcome = outcome.csil();

    Ok(SetUserClaimResponse { outcome, claim })
}

pub fn list_settable_policies(
    pool: &DbPool,
    _req: liblinkkeys::generated::types::EmptyRequest,
) -> Result<ListSettablePoliciesResponse, ServiceError> {
    let mut policies: Vec<SettableClaimPolicy> =
        crate::services::self_service::list_user_settable_policies(pool)?
            .into_iter()
            .filter(|p| matches!(p.set_rule.as_str(), "user_self" | "idp_on_request"))
            .map(|p| {
                let (label, description) = pool
                    .resolved_label(&p.claim_type, liblinkkeys::i18n::EN_US)
                    .unwrap_or_else(|_| (p.claim_type.clone(), String::new()));
                SettableClaimPolicy {
                    claim_type: p.claim_type,
                    label,
                    description,
                    datatype: stored_value_type(&p.value_type),
                    max_bytes: p.max_bytes,
                    set_rule: stored_set_rule(&p.set_rule),
                    requires_approval: p.requires_approval,
                    signing_rule: stored_signing_rule(&p.signing_rule),
                }
            })
            .collect();
    policies.sort_by(|a, b| a.claim_type.cmp(&b.claim_type));
    Ok(ListSettablePoliciesResponse { policies })
}

pub fn grant_relation(
    pool: &DbPool,
    req: GrantRelationRequest,
) -> Result<GrantRelationResponse, ServiceError> {
    if !VALID_RELATIONS.contains(&req.relation.as_str()) {
        return Err(ServiceError {
            code: 400,
            message: format!(
                "Unknown relation type: {}. Valid: {:?}",
                req.relation, VALID_RELATIONS
            ),
        });
    }
    if !VALID_SUBJECT_TYPES.contains(&req.subject_type.as_str()) {
        return Err(ServiceError {
            code: 400,
            message: format!(
                "Unknown subject type: {}. Valid: {:?}",
                req.subject_type, VALID_SUBJECT_TYPES
            ),
        });
    }
    if !VALID_OBJECT_TYPES.contains(&req.object_type.as_str()) {
        return Err(ServiceError {
            code: 400,
            message: format!(
                "Unknown object type: {}. Valid: {:?}",
                req.object_type, VALID_OBJECT_TYPES
            ),
        });
    }

    // Normalization (db-05): subject_type / relation / object_type are already
    // canonical — they're validated above against the lowercase VALID_* sets, so
    // case/variant divergence can't be stored. The free-form id fields are
    // whitespace-trimmed for consistency; they are NOT case-folded because
    // identifiers (group names, etc.) may be legitimately case-sensitive.
    let rel = pool
        .create_relation(
            &req.subject_type,
            req.subject_id.trim(),
            &req.relation,
            &req.object_type,
            req.object_id.trim(),
        )
        .map_err(db_err)?;
    Ok(GrantRelationResponse {
        relation: relation_to_csil(&rel),
    })
}

pub fn remove_relation(
    pool: &DbPool,
    req: RemoveRelationRequest,
) -> Result<RemoveRelationResponse, ServiceError> {
    pool.remove_relation(&req.relation_id).map_err(db_err)?;
    Ok(RemoveRelationResponse { success: true })
}

pub fn list_relations(
    pool: &DbPool,
    req: ListRelationsRequest,
) -> Result<ListRelationsResponse, ServiceError> {
    let relations = match (
        &req.subject_type,
        &req.subject_id,
        &req.object_type,
        &req.object_id,
    ) {
        (Some(st), Some(si), _, _) => pool.list_relations_for_subject(st, si).map_err(db_err)?,
        (_, _, Some(ot), Some(oi)) => pool.list_relations_for_object(ot, oi).map_err(db_err)?,
        _ => {
            // If no filters, list all for domain object as a reasonable default
            return Err(svc_err(
                "Must provide subject_type+subject_id or object_type+object_id",
            ));
        }
    };
    Ok(ListRelationsResponse {
        relations: relations.iter().map(relation_to_csil).collect(),
    })
}

pub fn check_permission_handler(
    pool: &DbPool,
    req: CheckPermissionRequest,
) -> Result<CheckPermissionResponse, ServiceError> {
    let allowed = pool
        .check_permission(
            &req.user_id,
            &req.relation,
            &req.object_type,
            &req.object_id,
        )
        .map_err(db_err)?;
    Ok(CheckPermissionResponse { allowed })
}

// -- DNS-less local RP admin surface (dns-less-local-rp-design.md, Phase 7) --
//
// Approval keys on the fingerprint alone (design doc: "Admin approval keys on
// the local RP fingerprint alone"). `app_name`/`local_domain_hint` are
// display/audit metadata only: `AdminLocalRp` always reflects the most
// recently *reported* values (whatever a login attempt last sent), plus
// `created_at` (first-seen) and `last_seen_at` for admins to judge freshness.
//
// Metadata drift itself (old value vs. newly reported value on a repeat
// attempt) is detected by `crate::services::local_rp::record_login_attempt`
// but is only `log::warn!`'d at that call site (see `web/local_rp_browser.rs`) —
// it is not persisted anywhere. There is deliberately no new column/table for
// drift history in this phase (no migrations without being truly forced);
// admins reviewing a fingerprint here see current metadata and first/last
// seen timestamps, not a historical diff. If persistent drift history is
// needed later, that is a schema addition for a future phase, not this one.
fn local_rp_to_admin(rp: &crate::db::models::LocalRp) -> AdminLocalRp {
    AdminLocalRp {
        fingerprint: rp.fingerprint.clone(),
        signing_algorithm: liblinkkeys::local_rp::LOCAL_RP_SIGNING_ALGORITHM.key_algorithm(),
        signing_public_key: rp.signing_public_key.clone(),
        encryption_algorithm: liblinkkeys::crypto::CURRENT_KEM_ALGORITHM,
        encryption_public_key: rp.encryption_public_key.clone(),
        app_name: rp.app_name.clone(),
        local_domain_hint: rp.local_domain_hint.clone(),
        status: crate::conversions::stored_label(
            "local RP status",
            &rp.status,
            LocalRpStatus::from_label,
            LocalRpStatus::Denied,
        ),
        created_at: rp.created_at,
        updated_at: rp.updated_at,
        expires_at: rp.expires_at,
        last_seen_at: rp.last_seen_at,
        admin_notes: rp.admin_notes.clone(),
    }
}

/// List local RP identities, optionally filtered to one `status`
/// (pending/approved/denied/revoked), oldest-first. `offset`/`limit` page the
/// in-memory result: the registry is bounded (pending entries are capped at
/// `crate::services::local_rp::MAX_PENDING_LOCAL_RPS`; other statuses are a
/// human-reviewed admin queue), so DB-level pagination is not worth the added
/// storage-layer surface yet.
pub fn list_local_rps(
    pool: &DbPool,
    req: ListLocalRpsRequest,
) -> Result<ListLocalRpsResponse, ServiceError> {
    let all = pool
        .list_local_rps(req.status.as_ref().map(LocalRpStatus::as_str))
        .map_err(db_err)?;
    let offset = req.offset.unwrap_or(0).max(0) as usize;
    let limit = req
        .limit
        .and_then(|l| usize::try_from(l).ok())
        .unwrap_or(usize::MAX);
    let local_rps = all
        .iter()
        .skip(offset)
        .take(limit)
        .map(local_rp_to_admin)
        .collect();
    Ok(ListLocalRpsResponse { local_rps })
}

pub fn get_local_rp(
    pool: &DbPool,
    req: GetLocalRpRequest,
) -> Result<GetLocalRpResponse, ServiceError> {
    let rp = pool
        .find_local_rp(&req.fingerprint)
        .map_err(db_err)?
        .ok_or_else(|| ServiceError {
            code: 404,
            message: "Local RP not found".to_string(),
        })?;
    Ok(GetLocalRpResponse {
        local_rp: local_rp_to_admin(&rp),
    })
}

/// Shared transition plumbing for approve/deny/revoke: delegates the
/// from/to validity matrix to `crate::services::local_rp::transition_status`
/// (which also handles revoke's claim-ticket cleanup) and maps its error
/// cases onto `ServiceError`.
fn transition_local_rp(
    pool: &DbPool,
    fingerprint: &str,
    to: &str,
    admin_notes: Option<&str>,
) -> Result<AdminLocalRp, ServiceError> {
    crate::services::local_rp::transition_status(pool, fingerprint, to, admin_notes)
        .map(|rp| local_rp_to_admin(&rp))
        .map_err(|e| match e {
            crate::services::local_rp::StatusTransitionError::NotFound => ServiceError {
                code: 404,
                message: "Local RP not found".to_string(),
            },
            crate::services::local_rp::StatusTransitionError::Invalid { from, to } => {
                let from = if from.is_empty() {
                    "not a recognised transition target".to_string()
                } else {
                    from
                };
                ServiceError {
                    code: 400,
                    message: format!("invalid local RP status transition: {} -> {}", from, to),
                }
            }
            crate::services::local_rp::StatusTransitionError::Db(e) => db_err(e),
        })
}

/// Approve a local RP fingerprint: pending or previously-denied only (an
/// admin may change their mind on a denial).
pub fn approve_local_rp(
    pool: &DbPool,
    req: ApproveLocalRpRequest,
) -> Result<ApproveLocalRpResponse, ServiceError> {
    let local_rp = transition_local_rp(
        pool,
        &req.fingerprint,
        crate::db::local_rp::STATUS_APPROVED,
        req.admin_notes.as_deref(),
    )?;
    Ok(ApproveLocalRpResponse { local_rp })
}

/// Deny a pending local RP fingerprint.
pub fn deny_local_rp(
    pool: &DbPool,
    req: DenyLocalRpRequest,
) -> Result<DenyLocalRpResponse, ServiceError> {
    let local_rp = transition_local_rp(
        pool,
        &req.fingerprint,
        crate::db::local_rp::STATUS_DENIED,
        req.admin_notes.as_deref(),
    )?;
    Ok(DenyLocalRpResponse { local_rp })
}

/// Revoke a previously-approved local RP fingerprint. Revocation is terminal
/// (no un-revoking): it stops future logins and deletes the RP's outstanding
/// claim tickets, but sessions an app already minted from earlier logins are
/// the app's own to manage — revocation does not reach into app sessions.
pub fn revoke_local_rp(
    pool: &DbPool,
    req: RevokeLocalRpRequest,
) -> Result<RevokeLocalRpResponse, ServiceError> {
    let local_rp = transition_local_rp(
        pool,
        &req.fingerprint,
        crate::db::local_rp::STATUS_REVOKED,
        req.admin_notes.as_deref(),
    )?;
    Ok(RevokeLocalRpResponse { local_rp })
}

/// This domain's local-RP admission policy (dns-less-local-rp-design.md,
/// "Server Work"/"CSIL Work": "Domain policy APIs/CLI/config to set local RP
/// mode"). Like every other Admin op this acts on the caller's own domain —
/// there is no domain parameter. Returns the *effective* policy: the stored
/// value, or `crate::db::local_rp::DEFAULT_POLICY`
/// (admin approval required) when the domain has never set one explicitly.
pub fn get_local_rp_policy(
    pool: &DbPool,
    _req: GetLocalRpPolicyRequest,
) -> Result<GetLocalRpPolicyResponse, ServiceError> {
    let policy = pool.effective_local_rp_policy().map_err(db_err)?;
    Ok(GetLocalRpPolicyResponse { policy })
}

/// Set this domain's local-RP admission policy. An unknown policy number
/// already failed to decode.
pub fn set_local_rp_policy(
    pool: &DbPool,
    req: SetLocalRpPolicyRequest,
) -> Result<SetLocalRpPolicyResponse, ServiceError> {
    pool.set_local_rp_domain_policy(&req.policy)
        .map_err(|message| ServiceError { code: 400, message })?;
    Ok(SetLocalRpPolicyResponse { policy: req.policy })
}

/// Simulate the consent screen and release decision for a hypothetical
/// request. Reads stored release rules; changes nothing.
pub fn preview_release_policy(
    pool: &DbPool,
    req: PreviewReleasePolicyRequest,
) -> Result<PreviewReleasePolicyResponse, ServiceError> {
    use liblinkkeys::consent::{
        compute_authorized_claims, resolve_consent_screen, DomainPolicy, PolicyDisposition,
    };
    let audience = req.audience.trim();
    let mut policy = DomainPolicy::default();
    for rule in pool
        .list_release_policies_for_audience(audience)
        .map_err(db_err)?
    {
        match rule.disposition.as_str() {
            "forced_allow" => policy.forced_allow.push(rule.claim_type),
            "forced_deny" => policy.forced_deny.push(rule.claim_type),
            _ => {}
        }
    }
    let temp_audience = req.temp_audience.as_deref().unwrap_or("").trim();
    let temp_claim_type = req.temp_claim_type.as_deref().unwrap_or("").trim();
    if !temp_audience.is_empty() && !temp_claim_type.is_empty() {
        let applies = temp_audience == "*" || temp_audience == audience;
        match req.temp_disposition {
            Some(ReleaseDisposition::ForcedAllow) if applies => {
                policy.forced_allow.push(temp_claim_type.to_string())
            }
            Some(ReleaseDisposition::ForcedDeny) if applies => {
                policy.forced_deny.push(temp_claim_type.to_string())
            }
            Some(_) => {}
            None => {
                return Err(ServiceError {
                    code: 400,
                    message: "temp_disposition must be forced_allow or forced_deny".to_string(),
                })
            }
        }
    }
    let requested = |types: &[String]| -> Vec<RequestedClaim> {
        types
            .iter()
            .map(|claim_type| RequestedClaim {
                claim_type: claim_type.clone(),
                datatype: ValueType::Text,
                verified_by: None,
            })
            .collect()
    };
    let claim_request = ClaimRequest {
        required: requested(&req.required_claims),
        optional: requested(&req.optional_claims),
    };
    let available_types = if req.available_claims.is_empty() {
        req.required_claims
            .iter()
            .chain(req.optional_claims.iter())
            .cloned()
            .collect()
    } else {
        req.available_claims.clone()
    };
    let available: Vec<Claim> = available_types
        .iter()
        .map(|claim_type| Claim {
            claim_id: format!("preview-{claim_type}"),
            user_id: "preview-user".to_string(),
            claim_type: claim_type.clone(),
            claim_value: b"preview".to_vec(),
            signatures: Vec::new(),
            attested_at: time::OffsetDateTime::UNIX_EPOCH,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            expires_at: None,
            revoked_at: None,
        })
        .collect();
    let screen = resolve_consent_screen(&claim_request, &available, None, None, &policy);
    let authorized_claims = compute_authorized_claims(&claim_request, &req.user_choices, &policy);
    let rows = screen
        .rows
        .iter()
        .map(|row| PreviewReleaseRow {
            claim_type: row.claim_type.clone(),
            required: row.required,
            available: row.available,
            locked: row.locked,
            policy: match row.policy {
                PolicyDisposition::User => ConsentRowPolicy::User,
                PolicyDisposition::ForcedAllow => ConsentRowPolicy::ForcedAllow,
                PolicyDisposition::ForcedDeny => ConsentRowPolicy::ForcedDeny,
            },
            default_granted: row.default_granted(),
        })
        .collect();
    Ok(PreviewReleasePolicyResponse {
        forced_allow: policy.forced_allow,
        forced_deny: policy.forced_deny,
        authorized_claims,
        rows,
    })
}

/// Whether this domain would sign claims about subjects of a domain under the
/// given deny lists, and optionally whether a user may issue a claim type.
pub fn preview_issuer_policy(
    pool: &DbPool,
    req: PreviewIssuerPolicyRequest,
) -> Result<PreviewIssuerPolicyResponse, ServiceError> {
    let (configured_domains, configured_tlds) =
        crate::services::attestation::configured_subject_denies();
    let denied_domains = req.denied_domains.unwrap_or(configured_domains);
    let denied_tlds = req.denied_tlds.unwrap_or(configured_tlds);
    let decision = crate::services::attestation::subject_domain_policy_decision_with_denies(
        req.subject_domain.trim(),
        &denied_domains,
        &denied_tlds,
    );
    let user_can_issue = match (
        req.issuer_user_id.as_deref().map(str::trim),
        req.claim_type.as_deref().map(str::trim),
    ) {
        (Some(user_id), Some(claim_type)) if !user_id.is_empty() && !claim_type.is_empty() => Some(
            crate::services::attestation::user_can_issue_claim(pool, user_id, claim_type),
        ),
        _ => None,
    };
    Ok(PreviewIssuerPolicyResponse {
        denied_domains,
        denied_tlds,
        allowed: decision.allowed,
        reason: decision.reason,
        user_can_issue,
        attested_claim_ttl_seconds: crate::services::attestation::attested_claim_ttl_seconds(),
    })
}

/// This domain's sign-in length: the effective hours plus the default and the
/// range an admin can choose from.
pub fn get_sign_in_policy(pool: &DbPool, _req: EmptyRequest) -> Result<SignInPolicy, ServiceError> {
    sign_in_policy(pool)
}

/// Set this domain's sign-in length in hours. Out-of-range values are a 400.
pub fn set_sign_in_policy(
    pool: &DbPool,
    req: SetSignInPolicyRequest,
) -> Result<SignInPolicy, ServiceError> {
    let hours = i32::try_from(req.sign_in_hours).map_err(|_| ServiceError {
        code: 400,
        message: "sign_in_hours is out of range".to_string(),
    })?;
    browser_session::set_sign_in_hours(pool, hours)?;
    sign_in_policy(pool)
}

fn sign_in_policy(pool: &DbPool) -> Result<SignInPolicy, ServiceError> {
    Ok(SignInPolicy {
        sign_in_hours: i64::from(browser_session::sign_in_hours(pool)?),
        default_sign_in_hours: i64::from(browser_session::DEFAULT_SIGN_IN_HOURS),
        min_sign_in_hours: i64::from(browser_session::MIN_SIGN_IN_HOURS),
        max_sign_in_hours: i64::from(browser_session::MAX_SIGN_IN_HOURS),
    })
}

/// Admin-triggered claim-ticket cleanup (mirrors `recheck-pins`'s
/// cron-friendly shape, but is a plain DB op with no outbound/DNS
/// dependency, so it runs through the normal `admin_op!` dispatch path
/// rather than `recheck-pins`'s dedicated TCP-carrier path). Deletes every
/// expired `LocalRp` claim-get ticket using the server's own clock.
pub fn purge_local_rp_tickets(
    pool: &DbPool,
    _req: PurgeLocalRpTicketsRequest,
) -> Result<PurgeLocalRpTicketsResponse, ServiceError> {
    let purged = crate::services::local_rp::purge_expired_tickets(
        pool,
        liblinkkeys::timestamp::now_whole_milliseconds(),
    )
    .map_err(db_err)?;
    Ok(PurgeLocalRpTicketsResponse {
        purged_count: purged as i64,
    })
}

// -- Claim-type registry admin --
//
// The browser app's `/app/admin/policy` page calls these ops through the
// browser carrier. A controller that holds an admin-relation API key calls
// the same ops over TCP. Each fn validates its input before the DB call.

/// A stored claim value type. Unknown reads as `opaque`, which the IDP never
/// validates and so never self-signs.
fn stored_value_type(label: &str) -> ValueType {
    crate::conversions::stored_label(
        "claim value type",
        label,
        ValueType::from_label,
        ValueType::Opaque,
    )
}

/// A stored set rule. Unknown reads as `deny`: no one may set the claim.
fn stored_set_rule(label: &str) -> SetRule {
    crate::conversions::stored_label("claim set rule", label, SetRule::from_label, SetRule::Deny)
}

/// A stored signing rule. Unknown reads as `unsigned`.
fn stored_signing_rule(label: &str) -> SigningRule {
    crate::conversions::stored_label(
        "claim signing rule",
        label,
        SigningRule::from_label,
        SigningRule::Unsigned,
    )
}

fn claim_policy_to_csil(p: &models::ClaimTypePolicy) -> ClaimTypePolicy {
    ClaimTypePolicy {
        claim_type: p.claim_type.clone(),
        label: p.label.clone(),
        description: p.description.clone(),
        value_type: stored_value_type(&p.value_type),
        max_bytes: p.max_bytes,
        set_rule: stored_set_rule(&p.set_rule),
        signing_rule: stored_signing_rule(&p.signing_rule),
        requires_approval: p.requires_approval,
        user_settable: p.user_settable,
        default_auto_sign: p.default_auto_sign,
        suggested: p.suggested,
        unique_value: Some(p.unique_value),
    }
}

fn claim_label_to_csil(l: &models::ClaimLabelI18n) -> ClaimTypeLabel {
    ClaimTypeLabel {
        claim_type: l.claim_type.clone(),
        locale: l.locale.clone(),
        label: l.label.clone(),
        description: l.description.clone(),
    }
}

/// List the domain's full claim-type registry — the same rows
/// `render_policy_admin`'s registry table shows, via
/// `DbPool::list_claim_policies`. The web page lists them but (until this
/// op) there was no CSIL-RPC read path for the registry.
pub fn list_claim_types(
    pool: &DbPool,
    _req: liblinkkeys::generated::types::EmptyRequest,
) -> Result<ListClaimTypesResponse, ServiceError> {
    let policies = pool.list_claim_policies().map_err(db_err)?;
    Ok(ListClaimTypesResponse {
        claim_types: policies.iter().map(claim_policy_to_csil).collect(),
    })
}

/// Create-or-update a claim-type definition. Validates the fields on the
/// server (an unparseable `value_type`/`set_rule`/`signing_rule` would
/// otherwise be stored and only fail at claim-set time), then calls
/// `DbPool::upsert_claim_policy`.
pub fn set_claim_type(
    pool: &DbPool,
    req: SetClaimTypeRequest,
) -> Result<SetClaimTypeResponse, ServiceError> {
    let claim_type = req.claim_type.trim();
    if claim_type.is_empty() {
        return Err(ServiceError {
            code: 400,
            message: "claim_type is required".to_string(),
        });
    }
    if req.max_bytes <= 0 {
        return Err(ServiceError {
            code: 400,
            message: "max_bytes must be a positive number".to_string(),
        });
    }

    let policy = models::ClaimTypePolicy {
        claim_type: claim_type.to_string(),
        label: req.label.trim().to_string(),
        description: req.description.clone().unwrap_or_default(),
        value_type: req.value_type.as_str().to_string(),
        max_bytes: req.max_bytes,
        set_rule: req.set_rule.as_str().to_string(),
        signing_rule: req.signing_rule.as_str().to_string(),
        requires_approval: req.requires_approval,
        user_settable: req.user_settable,
        default_auto_sign: req.default_auto_sign,
        suggested: req.suggested,
        unique_value: match req.unique_value {
            Some(value) => value,
            None => pool
                .find_claim_policy(claim_type)
                .map_err(db_err)?
                .is_some_and(|p| p.unique_value),
        },
    };
    pool.upsert_claim_policy(policy.clone()).map_err(db_err)?;
    Ok(SetClaimTypeResponse {
        claim_type: claim_policy_to_csil(&policy),
    })
}

/// Delete a claim-type definition by id. Delegates straight to
/// `DbPool::delete_claim_policy` with no existence pre-check (an
/// already-absent claim type is a no-op success there, same as here).
pub fn remove_claim_type(
    pool: &DbPool,
    req: RemoveClaimTypeRequest,
) -> Result<RemoveClaimTypeResponse, ServiceError> {
    pool.delete_claim_policy(req.claim_type.trim())
        .map_err(db_err)?;
    Ok(RemoveClaimTypeResponse { success: true })
}

/// Set a claim-type name translation. Requires non-empty
/// claim_type/locale/label, requires the claim type already be registered
/// (only translate what exists), and calls
/// `DbPool::upsert_claim_label_i18n`.
pub fn set_claim_type_label(
    pool: &DbPool,
    req: SetClaimTypeLabelRequest,
) -> Result<SetClaimTypeLabelResponse, ServiceError> {
    let claim_type = req.claim_type.trim();
    let locale = req.locale.trim();
    let label = req.label.trim();
    if claim_type.is_empty() || locale.is_empty() || label.is_empty() {
        return Err(ServiceError {
            code: 400,
            message: "claim type, locale and name are required".to_string(),
        });
    }
    if !matches!(pool.find_claim_policy(claim_type), Ok(Some(_))) {
        return Err(ServiceError {
            code: 404,
            message: "unknown claim type".to_string(),
        });
    }
    let description = req
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let entry = models::ClaimLabelI18n {
        claim_type: claim_type.to_string(),
        locale: locale.to_string(),
        label: label.to_string(),
        description,
    };
    pool.upsert_claim_label_i18n(entry.clone())
        .map_err(db_err)?;
    Ok(SetClaimTypeLabelResponse {
        label: claim_label_to_csil(&entry),
    })
}

/// Every per-locale claim name translation, grouped by claim type in registry
/// order.
pub fn list_claim_type_labels(
    pool: &DbPool,
    _req: EmptyRequest,
) -> Result<ListClaimTypeLabelsResponse, ServiceError> {
    let mut labels = Vec::new();
    for policy in pool.list_claim_policies().map_err(db_err)? {
        for entry in pool
            .list_claim_labels_i18n(&policy.claim_type)
            .map_err(db_err)?
        {
            labels.push(claim_label_to_csil(&entry));
        }
    }
    Ok(ListClaimTypeLabelsResponse { labels })
}

/// Delete a claim-type name translation. Delegates straight to
/// `DbPool::delete_claim_label_i18n` with no existence pre-check.
pub fn remove_claim_type_label(
    pool: &DbPool,
    req: RemoveClaimTypeLabelRequest,
) -> Result<RemoveClaimTypeLabelResponse, ServiceError> {
    pool.delete_claim_label_i18n(req.claim_type.trim(), req.locale.trim())
        .map_err(db_err)?;
    Ok(RemoveClaimTypeLabelResponse { success: true })
}

// -- Trusted-issuer and release-default admin (slice 2) --
//
// The browser app's `/app/admin/policy` page calls these ops through the
// browser carrier. A controller that holds an admin-relation API key calls
// the same ops over TCP to manage trusted issuers and per-audience release
// defaults. `add-trusted-issuer` does not cache the issuer's domain keys:
// that needs an async `Net` fetch, and the synchronous dispatch path does
// not have one. Trust is recorded immediately, and the keys are cached on a
// later deposit/refresh.

fn trusted_issuer_to_csil(t: &models::TrustedIssuer) -> TrustedIssuer {
    TrustedIssuer {
        claim_type: t.claim_type.clone(),
        issuer_domain: t.issuer_domain.clone(),
    }
}

fn release_policy_to_csil(r: &models::ReleasePolicy) -> ReleaseRule {
    ReleaseRule {
        audience: r.audience.clone(),
        claim_type: r.claim_type.clone(),
        disposition: crate::conversions::stored_label(
            "release disposition",
            &r.disposition,
            ReleaseDisposition::from_label,
            ReleaseDisposition::ForcedDeny,
        ),
    }
}

/// List every trusted issuer across all claim types — the same rows
/// `render_policy_admin`'s trusted-issuers table shows, via
/// `DbPool::list_all_trusted_issuers`.
pub fn list_trusted_issuers(
    pool: &DbPool,
    _req: liblinkkeys::generated::types::EmptyRequest,
) -> Result<ListTrustedIssuersResponse, ServiceError> {
    let issuers = pool.list_all_trusted_issuers().map_err(db_err)?;
    Ok(ListTrustedIssuersResponse {
        trusted_issuers: issuers.iter().map(trusted_issuer_to_csil).collect(),
    })
}

/// Add a trusted issuer for a claim type. Calls
/// `DbPool::add_trusted_issuer` (insert-if-absent).
pub fn add_trusted_issuer(
    pool: &DbPool,
    req: AddTrustedIssuerRequest,
) -> Result<AddTrustedIssuerResponse, ServiceError> {
    let claim_type = req.claim_type.trim();
    let issuer_domain = req.issuer_domain.trim();
    pool.add_trusted_issuer(claim_type, issuer_domain)
        .map_err(db_err)?;
    Ok(AddTrustedIssuerResponse {
        trusted_issuer: TrustedIssuer {
            claim_type: claim_type.to_string(),
            issuer_domain: issuer_domain.to_string(),
        },
    })
}

/// Remove a trusted issuer for a claim type. Delegates straight to
/// `DbPool::remove_trusted_issuer` with no existence pre-check.
pub fn remove_trusted_issuer(
    pool: &DbPool,
    req: RemoveTrustedIssuerRequest,
) -> Result<RemoveTrustedIssuerResponse, ServiceError> {
    pool.remove_trusted_issuer(req.claim_type.trim(), req.issuer_domain.trim())
        .map_err(db_err)?;
    Ok(RemoveTrustedIssuerResponse { success: true })
}

/// List every per-audience release rule — the same rows
/// `render_policy_admin`'s release-rules table shows, via
/// `DbPool::list_release_policies`.
pub fn list_release_rules(
    pool: &DbPool,
    _req: liblinkkeys::generated::types::EmptyRequest,
) -> Result<ListReleaseRulesResponse, ServiceError> {
    let rules = pool.list_release_policies().map_err(db_err)?;
    Ok(ListReleaseRulesResponse {
        release_rules: rules.iter().map(release_policy_to_csil).collect(),
    })
}

/// Create-or-update a release rule with `DbPool::upsert_release_policy`. An
/// unknown disposition number already failed to decode.
pub fn set_release_rule(
    pool: &DbPool,
    req: SetReleaseRuleRequest,
) -> Result<SetReleaseRuleResponse, ServiceError> {
    let audience = req.audience.trim();
    let claim_type = req.claim_type.trim();
    pool.upsert_release_policy(audience, claim_type, req.disposition.as_str())
        .map_err(db_err)?;
    Ok(SetReleaseRuleResponse {
        release_rule: ReleaseRule {
            audience: audience.to_string(),
            claim_type: claim_type.to_string(),
            disposition: req.disposition,
        },
    })
}

/// Delete a release rule. Delegates straight to `DbPool::delete_release_policy` with no
/// existence pre-check.
pub fn remove_release_rule(
    pool: &DbPool,
    req: RemoveReleaseRuleRequest,
) -> Result<RemoveReleaseRuleResponse, ServiceError> {
    pool.delete_release_policy(req.audience.trim(), req.claim_type.trim())
        .map_err(db_err)?;
    Ok(RemoveReleaseRuleResponse { success: true })
}

/// Admin issues (signs) and stores an attested claim directly for one of this
/// domain's own users, in one CSIL-RPC call, for a controller that already
/// holds this domain's `admin` relation.
///
/// Uses the same signing call as the browser app's `BrowserIssuer` service
/// (`attestation::issue_attested_claim`, signed with the domain's active keys —
/// the subject is always this domain, since `user_id` names one of our own
/// accounts). Unlike `BrowserIssuer`, storage does not round-trip through
/// `Attestation/deposit-claim` over the network: that path exists to let an
/// EXTERNAL issuer deposit into a subject's home domain (and requires the
/// signing domain to be registered as a trusted issuer of itself for this
/// claim type, purely an artifact of reusing the external-deposit gate). Here
/// we ARE the subject's home domain and the caller already holds full domain
/// `admin` authority — the same authority `set_claim` already exercises with
/// no request/consent gate — so the signed claim is stored directly with
/// `DbPool::create_claim`. The signing-request gate and the used-id record of
/// `Attestation/deposit-claim` do not apply here: they stop an anonymous
/// caller, and this caller is an authenticated domain admin.
pub fn admin_issue_attestation(
    pool: &DbPool,
    req: AdminIssueAttestationRequest,
) -> Result<AdminIssueAttestationResponse, ServiceError> {
    pool.find_user_by_id(&req.user_id).map_err(|e| match e {
        diesel::result::Error::NotFound => ServiceError {
            code: 404,
            message: "User not found".to_string(),
        },
        other => db_err(other),
    })?;

    let our_domain = crate::conversions::get_domain_name();
    let signed = crate::services::attestation::issue_attested_claim(
        pool,
        &req.user_id,
        &our_domain,
        &req.claim_type,
        &req.claim_value,
    )?;

    let expires = signed.expires_at;
    let attested = signed.attested_at;

    let stored = pool
        .create_claim(
            &signed.claim_id,
            &req.user_id,
            &signed.claim_type,
            &signed.claim_value,
            &signed.signatures,
            expires,
            attested,
        )
        .map_err(db_err)?;

    let claim: Claim = (&stored).into();
    Ok(AdminIssueAttestationResponse { claim })
}
