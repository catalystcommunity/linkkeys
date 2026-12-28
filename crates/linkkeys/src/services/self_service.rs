//! User self-service over the claim-type policy registry: a user setting their
//! own claims (auto-validated and -signed per the registry), toggling whether a
//! claim is kept signed, managing their own profiles, and discovering what they
//! may set. The set/sign decision is the pure `liblinkkeys::claim_policy`
//! evaluator; this module is the fallible adapter that loads policy, signs with
//! the domain keys, and persists.
//!
//! Every operation here takes a structured input and returns a structured
//! result, so the same logic backs the web editor today and a CLI / native agent
//! later — the transport only renders.

use std::env;

use liblinkkeys::claim_policy::{
    evaluate_set, ClaimPolicy, SetAction, SetRule, Setter, SigningRule, ValueType,
};
use liblinkkeys::generated::services::ServiceError;

use crate::db::models;
use crate::db::DbPool;

fn svc_err(code: i32, msg: &str) -> ServiceError {
    ServiceError {
        code,
        message: msg.to_string(),
    }
}

fn db_err(e: diesel::result::Error) -> ServiceError {
    if let Some(err) = super::claim_conflict(&e) {
        return err;
    }
    log::error!("Database error: {}", e);
    svc_err(500, "Internal database error")
}

/// What happened to a self-service set attempt — the caller renders an
/// appropriate message/badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOutcome {
    /// Validated and signed with the domain keys; the value is now verified.
    Signed,
    /// Stored without a domain signature (auto-sign off, or an unsigned lane).
    StoredUnsigned,
    /// A verification flow is required before this value can be signed (lane B).
    VerificationRequired,
    /// Held for admin approval before signing.
    Queued,
}

impl SetOutcome {
    /// The CSIL value sent to the caller.
    pub fn csil(&self) -> liblinkkeys::generated::types::SetClaimOutcome {
        use liblinkkeys::generated::types::SetClaimOutcome;
        match self {
            SetOutcome::Signed => SetClaimOutcome::Signed,
            SetOutcome::StoredUnsigned => SetClaimOutcome::StoredUnsigned,
            SetOutcome::VerificationRequired => SetClaimOutcome::VerificationRequired,
            SetOutcome::Queued => SetClaimOutcome::Queued,
        }
    }
}

/// Map a registry row onto the pure evaluator's policy view, or fail if the row
/// holds an unparseable rule (a registry corruption / generator bug, not user
/// error).
fn to_policy(row: &models::ClaimTypePolicy) -> Result<ClaimPolicy, ServiceError> {
    let value_type = ValueType::parse(&row.value_type)
        .ok_or_else(|| svc_err(500, "registry: bad value_type"))?;
    let set_rule =
        SetRule::parse(&row.set_rule).ok_or_else(|| svc_err(500, "registry: bad set_rule"))?;
    let signing_rule = SigningRule::parse(&row.signing_rule)
        .ok_or_else(|| svc_err(500, "registry: bad signing_rule"))?;
    Ok(ClaimPolicy {
        claim_type: row.claim_type.clone(),
        value_type,
        max_bytes: row.max_bytes.max(0) as u64,
        set_rule,
        signing_rule,
        requires_approval: row.requires_approval,
        user_settable: row.user_settable,
    })
}

/// Set a claim for a profile on behalf of the user. Looks up the registry,
/// evaluates the set, and either signs+stores, stores unsigned, defers to
/// verification, or queues for approval. `subject_id` is the profile the claim
/// is about (the default profile == the account id today).
pub fn set_my_claim(
    pool: &DbPool,
    subject_id: &str,
    claim_type: &str,
    value: &[u8],
) -> Result<SetOutcome, ServiceError> {
    let row = pool
        .find_claim_policy(claim_type)
        .map_err(db_err)?
        .ok_or_else(|| {
            svc_err(
                400,
                &liblinkkeys::claim_policy::RejectionReason::UnknownClaimType.to_string(),
            )
        })?;

    // Server-side authorization: the registry's `user_settable` flag is the gate,
    // not just a UI hint. `claim_type` arrives from a client-controlled form
    // field, so a user must never be able to set a type the admin didn't open to
    // self-service (e.g. `email_verified`, which the IDP sets as a side effect).
    if !row.user_settable {
        return Err(svc_err(
            403,
            &liblinkkeys::claim_policy::RejectionReason::SetterNotAuthorized.to_string(),
        ));
    }

    let policy = to_policy(&row)?;

    let action = evaluate_set(&policy, Setter::User, value)
        .map_err(|reason| svc_err(400, &reason.to_string()))?;

    // The user's auto-sign preference, defaulting to the registry default.
    let auto_sign = pool
        .get_profile_pref(subject_id, claim_type)
        .map_err(db_err)?
        .unwrap_or(row.default_auto_sign);

    match action {
        SetAction::SelfSign => {
            if auto_sign {
                sign_and_store(pool, subject_id, claim_type, value)?;
                Ok(SetOutcome::Signed)
            } else {
                store_unsigned(pool, subject_id, claim_type, value)?;
                Ok(SetOutcome::StoredUnsigned)
            }
        }
        SetAction::StoreUnsigned => {
            store_unsigned(pool, subject_id, claim_type, value)?;
            Ok(SetOutcome::StoredUnsigned)
        }
        // Lane B: the value isn't stored until a verification flow completes
        // (see services::verification). Self-service set just signals that.
        SetAction::Verify => Ok(SetOutcome::VerificationRequired),
        SetAction::Queue => {
            pool.enqueue_approval(subject_id, claim_type, value)
                .map_err(db_err)?;
            Ok(SetOutcome::Queued)
        }
        // A user can't reach the attested path — set_rule gates it to issuers —
        // so this is unreachable in practice; fail closed if it ever isn't.
        SetAction::AcceptAttested => Err(svc_err(400, "this claim must be attested by an issuer")),
    }
}

/// Decrypt the domain's active signing keys, sign a fresh claim binding
/// `subject_id@<our domain>`, and store it — revoking any prior active claim of
/// the same type in the same transaction so a profile holds one active value per
/// type. Exposed to the verification flow, which signs `email` /
/// `email_verified` once a challenge is confirmed.
pub(crate) fn sign_and_store(
    pool: &DbPool,
    subject_id: &str,
    claim_type: &str,
    value: &[u8],
) -> Result<(), ServiceError> {
    let claim = prepare_signed_claim(pool, subject_id, claim_type, value)?;
    pool.replace_active_claim_of_type(
        &claim.id,
        subject_id,
        &claim.claim_type,
        &claim.claim_value,
        &claim.signatures,
        None,
        claim.attested_at,
    )
    .map_err(db_err)?;
    Ok(())
}

pub(crate) fn prepare_signed_claim(
    pool: &DbPool,
    subject_id: &str,
    claim_type: &str,
    value: &[u8],
) -> Result<crate::db::models::PreparedClaim, ServiceError> {
    let passphrase = env::var("DOMAIN_KEY_PASSPHRASE")
        .map_err(|_| svc_err(500, "DOMAIN_KEY_PASSPHRASE not set"))?;
    let domain_keys = pool.list_active_domain_keys().map_err(db_err)?;
    let signers = crate::claim_signing::active_signers(&domain_keys, passphrase.as_bytes())
        .map_err(|e| svc_err(500, &e.to_string()))?;

    let claim_id = uuid::Uuid::now_v7().to_string();
    let subject_domain = crate::conversions::get_domain_name();
    let attested_time = liblinkkeys::timestamp::now_whole_seconds();
    let signed = crate::claim_signing::sign_with_active(
        &liblinkkeys::claims::ClaimSpec {
            claim_id: &claim_id,
            claim_type,
            claim_value: value,
            user_id: subject_id,
            subject_domain: &subject_domain,
            expires_at: None,
            attested_at: attested_time,
        },
        &signers,
    )
    .map_err(|e| svc_err(500, &e.to_string()))?;

    Ok(crate::db::models::PreparedClaim {
        id: claim_id,
        claim_type: claim_type.to_string(),
        claim_value: value.to_vec(),
        signatures: signed.signatures,
        attested_at: attested_time,
    })
}

/// Store a claim with no domain signature, revoking any prior active value.
fn store_unsigned(
    pool: &DbPool,
    subject_id: &str,
    claim_type: &str,
    value: &[u8],
) -> Result<(), ServiceError> {
    let claim_id = uuid::Uuid::now_v7().to_string();
    pool.replace_active_claim_of_type(
        &claim_id,
        subject_id,
        claim_type,
        value,
        &[],
        None,
        liblinkkeys::timestamp::now_whole_milliseconds(),
    )
    .map_err(db_err)?;
    Ok(())
}

/// Record whether the user wants a claim type kept signed automatically. Only
/// meaningful for a `user_settable` type; the value is (re)applied on the next
/// set.
pub fn set_signing_pref(
    pool: &DbPool,
    profile_id: &str,
    claim_type: &str,
    auto_sign: bool,
) -> Result<(), ServiceError> {
    pool.upsert_profile_pref(profile_id, claim_type, auto_sign)
        .map_err(db_err)?;
    Ok(())
}

/// The caller's choices for each user-settable claim type: "keep verified"
/// (stored preference, else the registry default) and "share with every app"
/// (a standing `*` release preference).
pub fn my_claim_settings(
    pool: &DbPool,
    account_id: &str,
) -> Result<Vec<(String, bool, bool)>, ServiceError> {
    let prefs = pool.list_profile_prefs(account_id).map_err(db_err)?;
    let shared: std::collections::HashSet<String> = pool
        .list_user_release_allows(account_id, "*")
        .map_err(db_err)?
        .into_iter()
        .collect();
    Ok(list_user_settable_policies(pool)?
        .into_iter()
        .map(|policy| {
            let keep_verified = prefs
                .iter()
                .find(|pref| pref.claim_type == policy.claim_type)
                .map(|pref| pref.auto_sign)
                .unwrap_or(policy.default_auto_sign);
            let shared_with_every_app = shared.contains(&policy.claim_type);
            (policy.claim_type, keep_verified, shared_with_every_app)
        })
        .collect())
}

/// Set the caller's "keep verified" choice for one claim type. Same
/// `user_settable` gate as `set_my_claim`: a client cannot store choices for a
/// type the admin did not open to self-service.
pub fn set_my_claim_keep_verified(
    pool: &DbPool,
    account_id: &str,
    claim_type: &str,
    keep_verified: bool,
) -> Result<(), ServiceError> {
    let row = pool
        .find_claim_policy(claim_type)
        .map_err(db_err)?
        .ok_or_else(|| {
            svc_err(
                400,
                &liblinkkeys::claim_policy::RejectionReason::UnknownClaimType.to_string(),
            )
        })?;
    if !row.user_settable {
        return Err(svc_err(
            403,
            &liblinkkeys::claim_policy::RejectionReason::SetterNotAuthorized.to_string(),
        ));
    }
    set_signing_pref(pool, account_id, claim_type, keep_verified)
}

/// The registry entries a user may set themselves, for the profile editor and
/// the discovery endpoint.
pub fn list_user_settable_policies(
    pool: &DbPool,
) -> Result<Vec<models::ClaimTypePolicy>, ServiceError> {
    let all = pool.list_claim_policies().map_err(db_err)?;
    Ok(all.into_iter().filter(|p| p.user_settable).collect())
}

/// Remove one of the caller's OWN active claims. `subject_id` is the
/// authenticated caller (never a value taken from the request), so this is
/// the self-service counterpart to `Admin/remove-claim`: it first loads the
/// claim and rejects if it belongs to a different subject. A `claim_id` that
/// either doesn't exist or belongs to someone else reports the same 404 —
/// distinguishing the two would let a caller probe whether a given claim id
/// belongs to another account.
pub fn remove_my_claim(
    pool: &DbPool,
    subject_id: &str,
    claim_id: &str,
) -> Result<(), ServiceError> {
    let not_found = || svc_err(404, "Claim not found");
    let claim = pool.find_claim_by_id(claim_id).map_err(|e| match e {
        diesel::result::Error::NotFound => not_found(),
        other => db_err(other),
    })?;
    if claim.user_id != subject_id {
        return Err(not_found());
    }
    pool.remove_claim(claim_id).map_err(db_err)?;
    Ok(())
}

/// Set or clear a STANDING RELEASE PREFERENCE for one of the caller's OWN
/// claim types: pre-approving (`share == true`) or removing pre-approval
/// (`share == false`) for releasing it to ALL audiences (`"*"`). Reuses the
/// same `find_claim_policy` + `user_settable` gate `set_my_claim` uses — a
/// claim type a user can't set, they also can't pre-share; `claim_type`
/// arrives from a client-controlled field, so the registry (not just a UI
/// hint) is the authority. Backs `Account/set-my-claim-sharing`, which the
/// browser app's "share" toggle on `/app/account` calls.
pub fn set_my_claim_sharing(
    pool: &DbPool,
    account_id: &str,
    claim_type: &str,
    share: bool,
) -> Result<(), ServiceError> {
    let row = pool
        .find_claim_policy(claim_type)
        .map_err(db_err)?
        .ok_or_else(|| {
            svc_err(
                400,
                &liblinkkeys::claim_policy::RejectionReason::UnknownClaimType.to_string(),
            )
        })?;

    if !row.user_settable {
        return Err(svc_err(
            403,
            &liblinkkeys::claim_policy::RejectionReason::SetterNotAuthorized.to_string(),
        ));
    }

    if share {
        pool.add_user_release_pref(account_id, "*", claim_type)
            .map_err(db_err)?;
    } else {
        pool.remove_user_release_pref(account_id, "*", claim_type)
            .map_err(db_err)?;
    }
    Ok(())
}

/// Create an additional presentable profile for the account (capped by
/// `MAX_PROFILES_PER_ACCOUNT`). Deletion is an admin action — users never delete.
pub fn create_profile(
    pool: &DbPool,
    account_id: &str,
    label: Option<&str>,
) -> Result<models::Profile, ServiceError> {
    pool.create_presentable_profile(account_id, label)
        .map_err(|e| svc_err(400, &e))
}

/// The account's presentable profiles (the root anchor is never listed).
pub fn list_profiles(
    pool: &DbPool,
    account_id: &str,
) -> Result<Vec<models::Profile>, ServiceError> {
    pool.list_presentable_profiles_for_account(account_id)
        .map_err(db_err)
}
