// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Application claims: claims about an application, not about a person.
//!
//! This is the server boundary over the pure rules in
//! [`liblinkkeys::application_claims`]. The subject of a claim is (account
//! UUID, this domain, application id). This domain signs each claim with the
//! warm domain signer, the same path as application-key attestations.
//!
//! # Who is a subject
//!
//! - An application account, for its own `application_id` only.
//! - A human account, for an application id for which it enrolled one or
//!   more application instances.
//!
//! An administrator account is never a subject. An inactive or purged
//! account is refused.
//!
//! # What is served
//!
//! Each read path that gives claims to their owner (`Account/list-my-
//! application-claims`, `ApplicationClaims/get-claims`, and
//! `Admin/list-application-claims`) serves only claims that are valid now:
//!
//! - The application id must still be one of the account's applications. When
//!   an administrator changes the application id of an application account,
//!   the claims of the old id stay in storage but are not served or changed.
//!   They are served again if the administrator changes the id back. An
//!   administrator can remove them with `Admin/remove-application-claim`.
//! - The stored value must pass the CURRENT rule of its claim type. When an
//!   administrator changes a type so that a stored value is not valid (for
//!   example a smaller `max_bytes`), the value stays in storage but is not
//!   served or signed again until someone sets a valid value, or the rule
//!   permits the value again.
//!
//! A served claim is the stored signed copy while more than half of its life
//! remains. Otherwise this domain signs a new copy (same `claim_id`, new
//! `attested_at` and `expires_at`) and stores it. So a claim never comes back
//! expired.

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use liblinkkeys::application_claims::{self as ac, ApplicationClaimError, ApplicationClaimSpec};
use liblinkkeys::application_keys::ApplicationKeyRef;
use liblinkkeys::claims::DomainKeySet;
use liblinkkeys::generated::services::ServiceError;
use liblinkkeys::generated::types::{
    ApplicationClaim, ApplicationClaimSetter, ApplicationClaimTypePolicy,
    ApplicationClaimsResponse, ApplicationRef, ClaimValueType, DomainPublicKey,
    ListApplicationClaimTypesResponse, ListApplicationClaimsRequest, ListApplicationClaimsResponse,
    ListMyApplicationClaimsRequest, RemoveApplicationClaimRequest, RemoveApplicationClaimResponse,
    RemoveApplicationClaimTypeRequest, RemoveApplicationClaimTypeResponse,
    RemoveMyApplicationClaimRequest, RpResolveDomainKeysRequest, RpVerifyApplicationClaimsRequest,
    RpVerifyClaimsResponse, SetApplicationClaimRequest, SetApplicationClaimResponse,
    SetApplicationClaimTypeRequest, SetApplicationClaimTypeResponse, SetMyApplicationClaimRequest,
    SignedApplicationClaimsRequest,
};
use time::{Duration, OffsetDateTime};

use crate::conversions::get_domain_name;
use crate::db::application_claims::{
    ApplicationClaimRecord, ApplicationClaimTypeRecord, NewApplicationClaim,
    RenewedApplicationClaim,
};
use crate::db::models::User;
use crate::db::DbPool;
use crate::net::Net;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// The default life of one signed copy of an application claim.
pub const DEFAULT_LIFETIME_SECONDS: i64 = 86_400;
/// The longest life of one signed copy. The home domain cannot take a claim
/// back from an audience, so a short life is the only limit.
pub const MAX_LIFETIME_SECONDS: i64 =
    liblinkkeys::application_claims::MAX_APPLICATION_CLAIM_LIFETIME_SECONDS;
/// The largest `max_bytes` of an application claim type. It is the largest
/// `max_bytes` of the default user claim types.
pub const MAX_CLAIM_BYTES: i64 = 33_792;
/// The longest label of an application claim type, in characters.
pub const MAX_LABEL_CHARS: usize = 128;
/// The longest description of an application claim type, in characters.
pub const MAX_DESCRIPTION_CHARS: usize = 1024;

const LIFETIME_ENV: &str = "APPLICATION_CLAIM_LIFETIME_SECONDS";

#[derive(Debug, Clone)]
pub struct ApplicationClaimConfig {
    /// The life of one signed copy (`expires_at - attested_at`).
    pub lifetime_seconds: i64,
}

impl ApplicationClaimConfig {
    /// The configuration from the raw text of
    /// `APPLICATION_CLAIM_LIFETIME_SECONDS` (`None`: not set) and the
    /// application key clock skew, checked with [`Self::validate`]. A pure
    /// function of its inputs: the startup gate gives it the environment,
    /// and a test gives it explicit values.
    pub fn from_values(
        raw_lifetime: Option<&str>,
        clock_skew_seconds: i64,
    ) -> Result<Self, String> {
        let lifetime_seconds = match raw_lifetime {
            None => DEFAULT_LIFETIME_SECONDS,
            Some(raw) => crate::config::parse_nonneg_i64(LIFETIME_ENV, raw)?,
        };
        let config = Self { lifetime_seconds };
        config.validate(clock_skew_seconds)?;
        Ok(config)
    }

    /// [`Self::from_values`] with the value of the environment.
    fn from_env(clock_skew_seconds: i64) -> Result<Self, String> {
        let raw = match std::env::var(LIFETIME_ENV) {
            Ok(raw) => Some(raw),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("{LIFETIME_ENV} must contain text"))
            }
        };
        Self::from_values(raw.as_deref(), clock_skew_seconds)
    }

    /// Refuse a lifetime that is too short to survive clock skew, or longer
    /// than the limit.
    pub fn validate(&self, clock_skew_seconds: i64) -> Result<(), String> {
        let min = clock_skew_seconds.saturating_mul(10).max(60);
        if self.lifetime_seconds < min {
            return Err(format!(
                "{LIFETIME_ENV} ({}) must be at least {min} (ten times the application key \
                 clock skew)",
                self.lifetime_seconds
            ));
        }
        if self.lifetime_seconds > MAX_LIFETIME_SECONDS {
            return Err(format!(
                "{LIFETIME_ENV} ({}) must not be more than {MAX_LIFETIME_SECONDS}",
                self.lifetime_seconds
            ));
        }
        Ok(())
    }
}

static CONFIG: LazyLock<ApplicationClaimConfig> = LazyLock::new(|| {
    let clock_skew = crate::services::application_keys::config().clock_skew_seconds;
    match ApplicationClaimConfig::from_env(clock_skew) {
        Ok(config) => config,
        Err(e) => {
            // The startup check refuses to serve with this value. This
            // fallback only keeps a request thread from a panic.
            log::error!("application claim configuration is invalid: {e}");
            ApplicationClaimConfig {
                lifetime_seconds: DEFAULT_LIFETIME_SECONDS,
            }
        }
    }
});

pub fn config() -> &'static ApplicationClaimConfig {
    &CONFIG
}

/// Startup gate. The server refuses to start on an error.
///
/// The clock skew comes from the application key configuration, the same
/// source as [`config`]. The startup gate of that configuration refuses a
/// bad skew value first.
pub fn validate_configuration() -> Result<(), String> {
    let clock_skew = crate::services::application_keys::config().clock_skew_seconds;
    ApplicationClaimConfig::from_env(clock_skew).map(|_| ())
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// The one answer for an unknown account and for an application id that the
/// account does not have.
///
/// Keep the lowercase text `no such application` in this message. The web UI
/// (`web-ui/src/ui-logic.ts`, `applicationClaimFailure`) finds this case by
/// that text, because its wire status (`MalformedEnvelope`, 1) is the same
/// as for other bad requests. A test in `application_claims_service_test.rs` pins it.
const NO_SUCH_APPLICATION: &str = "no such application for this account";

/// The one answer of `ApplicationClaims/get-claims` for each refusal.
const REQUEST_REFUSED: &str = "the application claims request was refused";

fn bad_request(message: impl Into<String>) -> ServiceError {
    ServiceError {
        code: 400,
        message: message.into(),
    }
}

fn forbidden(message: impl Into<String>) -> ServiceError {
    ServiceError {
        code: 403,
        message: message.into(),
    }
}

fn not_found(message: impl Into<String>) -> ServiceError {
    ServiceError {
        code: 404,
        message: message.into(),
    }
}

/// Log the cause and answer with a flat message.
fn internal(context: &str, cause: impl std::fmt::Display) -> ServiceError {
    log::error!("application claims: {context}: {cause}");
    ServiceError {
        code: 500,
        message: "internal error".to_string(),
    }
}

fn check_identifier(field: &str, value: &str) -> Result<(), ServiceError> {
    if liblinkkeys::application_keys::is_valid_identifier(value) {
        Ok(())
    } else {
        Err(bad_request(format!(
            "{field} must be 1-128 characters of letters, digits, '-', '_', and '.'"
        )))
    }
}

fn check_account_id(value: &str) -> Result<(), ServiceError> {
    uuid::Uuid::parse_str(value)
        .map(|_| ())
        .map_err(|_| bad_request("subject_user_id is not an account id"))
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// The registry entry as its CSIL type, for display. A stored label that this
/// server does not know reads as `opaque` / `administrator`.
fn type_for_display(record: &ApplicationClaimTypeRecord) -> ApplicationClaimTypePolicy {
    ApplicationClaimTypePolicy {
        claim_type: record.claim_type.clone(),
        label: record.label.clone(),
        description: record.description.clone(),
        value_type: crate::conversions::stored_label(
            "application claim value type",
            &record.value_type,
            ClaimValueType::from_label,
            ClaimValueType::Opaque,
        ),
        max_bytes: i64::from(record.max_bytes),
        set_by: crate::conversions::stored_label(
            "application claim setter",
            &record.set_by,
            ApplicationClaimSetter::from_label,
            ApplicationClaimSetter::Administrator,
        ),
    }
}

/// The registry entry as a rule to enforce. `None` when a stored label is not
/// known: such a type accepts and serves no value (fail closed).
fn type_for_rules(record: &ApplicationClaimTypeRecord) -> Option<ApplicationClaimTypePolicy> {
    let value_type = ClaimValueType::from_label(&record.value_type);
    let set_by = ApplicationClaimSetter::from_label(&record.set_by);
    match (value_type, set_by) {
        (Some(value_type), Some(set_by)) => Some(ApplicationClaimTypePolicy {
            claim_type: record.claim_type.clone(),
            label: record.label.clone(),
            description: record.description.clone(),
            value_type,
            max_bytes: i64::from(record.max_bytes),
            set_by,
        }),
        _ => {
            log::error!(
                "application claim type {:?} has a stored rule that is not known",
                record.claim_type
            );
            None
        }
    }
}

/// `Admin/list-application-claim-types` and `Account/list-application-claim-types`.
pub fn list_claim_types(pool: &DbPool) -> Result<ListApplicationClaimTypesResponse, ServiceError> {
    let records = pool
        .list_application_claim_types()
        .map_err(|e| internal("listing application claim types", e))?;
    Ok(ListApplicationClaimTypesResponse {
        claim_types: records.iter().map(type_for_display).collect(),
    })
}

/// `Admin/set-application-claim-type`: create or update one type.
pub fn set_claim_type(
    pool: &DbPool,
    request: SetApplicationClaimTypeRequest,
) -> Result<SetApplicationClaimTypeResponse, ServiceError> {
    let claim_type = request.claim_type.trim();
    check_identifier("claim_type", claim_type)?;
    let label = request.label.trim();
    if label.is_empty() || label.chars().count() > MAX_LABEL_CHARS {
        return Err(bad_request(format!(
            "label must be 1-{MAX_LABEL_CHARS} characters"
        )));
    }
    let description = request.description.as_deref().unwrap_or("").trim();
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(bad_request(format!(
            "description must not be more than {MAX_DESCRIPTION_CHARS} characters"
        )));
    }
    if !(1..=MAX_CLAIM_BYTES).contains(&request.max_bytes) {
        return Err(bad_request(format!(
            "max_bytes must be 1-{MAX_CLAIM_BYTES}"
        )));
    }
    let record = ApplicationClaimTypeRecord {
        claim_type: claim_type.to_string(),
        label: label.to_string(),
        description: description.to_string(),
        value_type: request.value_type.as_str().to_string(),
        // In range of i32: checked above.
        max_bytes: request.max_bytes as i32,
        set_by: request.set_by.as_str().to_string(),
    };
    pool.upsert_application_claim_type(&record)
        .map_err(|e| internal("storing application claim type", e))?;
    Ok(SetApplicationClaimTypeResponse {
        claim_type: type_for_display(&record),
    })
}

/// `Admin/remove-application-claim-type`. Each stored claim of the type is
/// removed with it (foreign key cascade).
pub fn remove_claim_type(
    pool: &DbPool,
    request: RemoveApplicationClaimTypeRequest,
) -> Result<RemoveApplicationClaimTypeResponse, ServiceError> {
    let removed = pool
        .delete_application_claim_type(request.claim_type.trim())
        .map_err(|e| internal("removing application claim type", e))?;
    Ok(RemoveApplicationClaimTypeResponse {
        removed: removed > 0,
    })
}

/// The default registry entries.
pub fn default_registry() -> Vec<ApplicationClaimTypeRecord> {
    let entry = |claim_type: &str,
                 label: &str,
                 description: &str,
                 value_type: ClaimValueType,
                 max_bytes: i32,
                 set_by: ApplicationClaimSetter| ApplicationClaimTypeRecord {
        claim_type: claim_type.to_string(),
        label: label.to_string(),
        description: description.to_string(),
        value_type: value_type.as_str().to_string(),
        max_bytes,
        set_by: set_by.as_str().to_string(),
    };
    vec![
        entry(
            "display_name",
            "Display name",
            "The name of the application that people see.",
            ClaimValueType::Text,
            256,
            ApplicationClaimSetter::AccountOwner,
        ),
        entry(
            "homepage_url",
            "Homepage",
            "The web page of the application.",
            ClaimValueType::Url,
            2048,
            ApplicationClaimSetter::AccountOwner,
        ),
        entry(
            "support_contact",
            "Support contact",
            "Where to get help with the application.",
            ClaimValueType::Text,
            512,
            ApplicationClaimSetter::AccountOwner,
        ),
        entry(
            "publisher",
            "Publisher",
            "The organization that publishes the application. Only an administrator sets it.",
            ClaimValueType::Text,
            256,
            ApplicationClaimSetter::Administrator,
        ),
    ]
}

/// Seed [`default_registry`] one time for a database. A persistent marker
/// records the seed, so it does not run again: an administrator's edits and
/// removals stay, also the removal of every type. A registry that already has
/// entries counts as seeded and does not change.
pub fn seed_default_claim_types(pool: &DbPool) -> diesel::QueryResult<usize> {
    pool.seed_application_claim_types_once(&default_registry())
}

/// The startup transform. A failure is logged and does not stop the boot.
pub fn seed_on_startup(pool: &DbPool) {
    match seed_default_claim_types(pool) {
        Ok(n) if n > 0 => log::info!("Seeded {n} default application claim type(s)"),
        Ok(_) => {}
        Err(e) => log::error!("Application claim type seed failed: {e}"),
    }
}

// ---------------------------------------------------------------------------
// Subjects
// ---------------------------------------------------------------------------

fn is_live(user: &User) -> bool {
    user.is_active && user.purged_at.is_none()
}

/// Load the account named by an administrator. Unknown and malformed ids get
/// [`NO_SUCH_APPLICATION`].
fn load_account(pool: &DbPool, user_id: &str) -> Result<User, ServiceError> {
    check_account_id(user_id)?;
    match pool.find_user_by_id(user_id) {
        Ok(user) => Ok(user),
        Err(diesel::result::Error::NotFound) => Err(not_found(NO_SUCH_APPLICATION)),
        Err(e) => Err(internal("reading the account", e)),
    }
}

/// The application ids for which `user` can have claims now.
///
/// This only reads. The callers filter on the result; they never delete the
/// claims of another application id. An administrator can change the
/// application id of an application account and later change it back, and
/// the claims of the first id must then be there again.
fn subject_application_ids(pool: &DbPool, user: &User) -> Result<Vec<String>, ServiceError> {
    if super::authorization::is_administrator(pool, user) || !is_live(user) {
        return Ok(Vec::new());
    }
    if user.kind == "application" {
        return Ok(user.application_id.clone().into_iter().collect());
    }
    if user.kind == "human" {
        return pool
            .enrolled_application_ids(&user.id)
            .map_err(|e| internal("reading enrolled applications", e));
    }
    Ok(Vec::new())
}

/// Refuse a subject that cannot have claims for `application_id`.
fn check_subject(pool: &DbPool, user: &User, application_id: &str) -> Result<(), ServiceError> {
    if !is_live(user) {
        return Err(bad_request("the account is not active"));
    }
    if super::authorization::is_administrator(pool, user) {
        return Err(bad_request(
            "an administrator account cannot have application claims",
        ));
    }
    if user.kind == "application" && user.application_id.as_deref() != Some(application_id) {
        return Err(bad_request(
            "an application account has claims only for its own application_id",
        ));
    }
    if !subject_application_ids(pool, user)?
        .iter()
        .any(|id| id == application_id)
    {
        return Err(not_found(NO_SUCH_APPLICATION));
    }
    Ok(())
}

fn application_ref(subject_user_id: &str, application_id: &str) -> ApplicationRef {
    ApplicationRef {
        subject_user_id: subject_user_id.to_string(),
        subject_domain: get_domain_name(),
        application_id: application_id.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Signing and renewal
// ---------------------------------------------------------------------------

/// Sign one copy of a claim with the active signing keys of this domain.
/// Returns the claim and its CBOR.
fn sign_copy(
    pool: &DbPool,
    claim_id: &str,
    application: &ApplicationRef,
    claim_type: &str,
    claim_value: &[u8],
    now: OffsetDateTime,
) -> Result<(ApplicationClaim, Vec<u8>), ServiceError> {
    let attested_at = liblinkkeys::timestamp::whole_seconds(now);
    let expires_at = attested_at + Duration::seconds(config().lifetime_seconds);
    let spec = ApplicationClaimSpec {
        claim_id,
        application,
        claim_type,
        claim_value,
        attested_at,
        expires_at,
    };
    let claim = crate::services::warm_signer::with_active_signers(pool, |signers| {
        if signers.is_empty() {
            // An unsigned claim is useless; never store one.
            return Err(ApplicationClaimError::Unsigned);
        }
        let claim_signers: Vec<liblinkkeys::claims::ClaimSigner<'_>> = signers
            .iter()
            .map(|s| liblinkkeys::claims::ClaimSigner {
                domain: &application.subject_domain,
                key_id: s.key_id,
                algorithm: s.algorithm,
                private_key_bytes: s.private_key,
            })
            .collect();
        ac::sign_application_claim(&spec, &claim_signers)
    })
    .map_err(|e| internal("signing application claim", e))?
    .map_err(|e| internal("signing application claim", e))?;
    let bytes = liblinkkeys::generated::encode_application_claim(&claim)
        .map_err(|e| internal("encoding application claim", e))?;
    Ok((claim, bytes))
}

/// True when every signature of `claim` is by an active signing key of this
/// domain. After a key change (the post-quantum migration revokes the
/// classical keys), a copy signed by a retired key is signed again.
fn signed_by_active_keys(pool: &DbPool, claim: &ApplicationClaim) -> Result<bool, ServiceError> {
    let active = pool
        .list_active_domain_keys()
        .map_err(|e| internal("listing domain keys", e))?;
    Ok(claim.signatures.iter().all(|sig| {
        active
            .iter()
            .any(|k| k.key_usage == "sign" && k.id == sig.signed_by_key_id)
    }))
}

/// True when half or more of the life of a copy has passed.
fn needs_renewal(claim: &ApplicationClaim, now: OffsetDateTime) -> bool {
    let (start, end) = (claim.attested_at, claim.expires_at);
    end <= start || now >= start + (end - start) / 2
}

/// The copy of a stored claim to serve. `None` when the claim was removed
/// while this read ran.
///
/// Concurrent readers are safe: each one can sign a new copy, but the store
/// is a compare and swap on the stored bytes, so only one copy is kept. A
/// reader that loses reads the stored copy again and serves it.
fn current_copy(
    pool: &DbPool,
    row: &ApplicationClaimRecord,
    now: OffsetDateTime,
) -> Result<Option<ApplicationClaim>, ServiceError> {
    let stored = liblinkkeys::generated::decode_application_claim(&row.signed_claim);
    let claim_id = match &stored {
        Ok(claim) if !needs_renewal(claim, now) && signed_by_active_keys(pool, claim)? => {
            return Ok(Some(claim.clone()))
        }
        Ok(claim) => claim.claim_id.clone(),
        Err(e) => {
            log::error!(
                "application claims: stored claim {} did not decode ({e}); signing it again",
                row.id
            );
            row.id.clone()
        }
    };
    let application = application_ref(&row.subject_user_id, &row.application_id);
    let (claim, bytes) = sign_copy(
        pool,
        &claim_id,
        &application,
        &row.claim_type,
        &row.claim_value,
        now,
    )?;
    let updated = pool
        .renew_application_claim(&RenewedApplicationClaim {
            id: &row.id,
            previous_signed_claim: &row.signed_claim,
            signed_claim: &bytes,
            attested_at: claim.attested_at,
            expires_at: claim.expires_at,
        })
        .map_err(|e| internal("storing renewed application claim", e))?;
    if updated == 1 {
        return Ok(Some(claim));
    }
    // A different writer changed the row first. Serve what it stored.
    let Some(latest) = pool
        .find_application_claim(&row.subject_user_id, &row.application_id, &row.claim_type)
        .map_err(|e| internal("reading application claim", e))?
    else {
        return Ok(None);
    };
    match liblinkkeys::generated::decode_application_claim(&latest.signed_claim) {
        Ok(claim) if now < claim.expires_at => Ok(Some(claim)),
        _ => Ok(None),
    }
}

/// The claims of `user` to serve to their owner, renewed as necessary. Only
/// claims for a current application of the account, with a value that the
/// current rule of its type permits.
fn serve_claims(
    pool: &DbPool,
    user: &User,
    application_id: Option<&str>,
    now: OffsetDateTime,
) -> Result<Vec<ApplicationClaim>, ServiceError> {
    let applications: BTreeSet<String> = subject_application_ids(pool, user)?.into_iter().collect();
    if applications.is_empty() {
        return Ok(Vec::new());
    }
    let rows = pool
        .list_application_claims(&user.id, application_id)
        .map_err(|e| internal("listing application claims", e))?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let types: HashMap<String, Option<ApplicationClaimTypePolicy>> = pool
        .list_application_claim_types()
        .map_err(|e| internal("listing application claim types", e))?
        .iter()
        .map(|t| (t.claim_type.clone(), type_for_rules(t)))
        .collect();
    let mut claims = Vec::with_capacity(rows.len());
    for row in &rows {
        if !applications.contains(&row.application_id) {
            continue;
        }
        let Some(Some(policy)) = types.get(&row.claim_type) else {
            continue;
        };
        if ac::validate_application_claim_value(policy, &row.claim_type, &row.claim_value).is_err()
        {
            // Never log the value.
            log::info!(
                "application claims: claim {} does not pass the current rule of {}; not served",
                row.id,
                row.claim_type
            );
            continue;
        }
        if let Some(claim) = current_copy(pool, row, now)? {
            claims.push(claim);
        }
    }
    Ok(claims)
}

/// Validate, sign, and store one claim. The caller has checked who may set
/// it.
fn store_claim(
    pool: &DbPool,
    subject: &User,
    application_id: &str,
    policy: &ApplicationClaimTypePolicy,
    claim_value: &[u8],
    set_by_user_id: &str,
    now: OffsetDateTime,
) -> Result<ApplicationClaim, ServiceError> {
    ac::validate_application_claim_value(policy, &policy.claim_type, claim_value)
        .map_err(|e| bad_request(e.to_string()))?;
    let existing = pool
        .find_application_claim(&subject.id, application_id, &policy.claim_type)
        .map_err(|e| internal("reading application claim", e))?;
    let new_row_id = uuid::Uuid::now_v7().to_string();
    // The claim id stays the same for the row: a new value is a new copy of
    // the same claim.
    let claim_id = match &existing {
        Some(row) => liblinkkeys::generated::decode_application_claim(&row.signed_claim)
            .map(|c| c.claim_id)
            .unwrap_or_else(|_| row.id.clone()),
        None => new_row_id.clone(),
    };
    let application = application_ref(&subject.id, application_id);
    let (claim, bytes) = sign_copy(
        pool,
        &claim_id,
        &application,
        &policy.claim_type,
        claim_value,
        now,
    )?;
    pool.upsert_application_claim(&NewApplicationClaim {
        id: &new_row_id,
        subject_user_id: &subject.id,
        application_id,
        claim_type: &policy.claim_type,
        claim_value,
        signed_claim: &bytes,
        attested_at: claim.attested_at,
        expires_at: claim.expires_at,
        set_by_user_id: Some(set_by_user_id),
    })
    .map_err(|e| internal("storing application claim", e))?;
    Ok(claim)
}

/// The registry rule of `claim_type`, to enforce.
fn find_rule(pool: &DbPool, claim_type: &str) -> Result<ApplicationClaimTypePolicy, ServiceError> {
    let record = pool
        .find_application_claim_type(claim_type)
        .map_err(|e| internal("reading application claim type", e))?
        .ok_or_else(|| not_found("unknown application claim type"))?;
    type_for_rules(&record).ok_or_else(|| {
        internal(
            "reading application claim type",
            "the stored rule is not known",
        )
    })
}

// ---------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------

/// `Admin/list-application-claims`.
pub fn admin_list_claims(
    pool: &DbPool,
    request: ListApplicationClaimsRequest,
    now: OffsetDateTime,
) -> Result<ListApplicationClaimsResponse, ServiceError> {
    if let Some(app) = &request.application_id {
        check_identifier("application_id", app)?;
    }
    let user = load_account(pool, &request.subject_user_id)?;
    if !is_live(&user) {
        return Err(bad_request("the account is not active"));
    }
    Ok(ListApplicationClaimsResponse {
        claims: serve_claims(pool, &user, request.application_id.as_deref(), now)?,
    })
}

/// `Admin/set-application-claim`: any registry type, any valid subject.
pub fn admin_set_claim(
    pool: &DbPool,
    caller: &User,
    request: SetApplicationClaimRequest,
    now: OffsetDateTime,
) -> Result<SetApplicationClaimResponse, ServiceError> {
    check_identifier("application_id", &request.application_id)?;
    check_identifier("claim_type", &request.claim_type)?;
    let subject = load_account(pool, &request.subject_user_id)?;
    check_subject(pool, &subject, &request.application_id)?;
    let policy = find_rule(pool, &request.claim_type)?;
    let claim = store_claim(
        pool,
        &subject,
        &request.application_id,
        &policy,
        &request.claim_value,
        &caller.id,
        now,
    )?;
    let _ = pool.write_audit(
        "application_claim.set",
        Some(&subject.id),
        Some(&caller.id),
        Some(&format!(
            "{}/{}",
            request.application_id, request.claim_type
        )),
    );
    Ok(SetApplicationClaimResponse { claim })
}

/// `Admin/remove-application-claim`. The subject need not be a valid subject
/// now, so an administrator can remove what is left.
pub fn admin_remove_claim(
    pool: &DbPool,
    caller: &User,
    request: RemoveApplicationClaimRequest,
) -> Result<RemoveApplicationClaimResponse, ServiceError> {
    check_account_id(&request.subject_user_id)?;
    check_identifier("application_id", &request.application_id)?;
    check_identifier("claim_type", &request.claim_type)?;
    let removed = pool
        .delete_application_claim(
            &request.subject_user_id,
            &request.application_id,
            &request.claim_type,
        )
        .map_err(|e| internal("removing application claim", e))?;
    if removed > 0 {
        let _ = pool.write_audit(
            "application_claim.removed",
            Some(&request.subject_user_id),
            Some(&caller.id),
            Some(&format!(
                "{}/{}",
                request.application_id, request.claim_type
            )),
        );
    }
    Ok(RemoveApplicationClaimResponse {
        removed: removed > 0,
    })
}

// ---------------------------------------------------------------------------
// Account self-service
// ---------------------------------------------------------------------------

/// `Account/list-my-application-claims`. A human account reads the claims of
/// the applications it enrolled; an application account reads its own.
pub fn list_my_claims(
    pool: &DbPool,
    user: &User,
    request: ListMyApplicationClaimsRequest,
    now: OffsetDateTime,
) -> Result<ListApplicationClaimsResponse, ServiceError> {
    if let Some(app) = &request.application_id {
        check_identifier("application_id", app)?;
    }
    Ok(ListApplicationClaimsResponse {
        claims: serve_claims(pool, user, request.application_id.as_deref(), now)?,
    })
}

/// The rule of a self-service change: a human account, an application id it
/// enrolled, and a type with `set_by: account_owner`.
fn check_owner_change(
    pool: &DbPool,
    user: &User,
    application_id: &str,
    claim_type: &str,
) -> Result<ApplicationClaimTypePolicy, ServiceError> {
    check_identifier("application_id", application_id)?;
    check_identifier("claim_type", claim_type)?;
    if user.kind == "application" {
        return Err(forbidden(
            "an application account cannot change its own application claims",
        ));
    }
    if super::authorization::is_administrator(pool, user) || user.kind != "human" {
        return Err(forbidden(
            "only a human account changes application claims for itself",
        ));
    }
    check_subject(pool, user, application_id)?;
    let policy = find_rule(pool, claim_type)?;
    if policy.set_by != ApplicationClaimSetter::AccountOwner {
        return Err(forbidden(
            "only an administrator sets this application claim type",
        ));
    }
    Ok(policy)
}

/// `Account/set-my-application-claim`.
pub fn set_my_claim(
    pool: &DbPool,
    user: &User,
    request: SetMyApplicationClaimRequest,
    now: OffsetDateTime,
) -> Result<SetApplicationClaimResponse, ServiceError> {
    let policy = check_owner_change(pool, user, &request.application_id, &request.claim_type)?;
    let claim = store_claim(
        pool,
        user,
        &request.application_id,
        &policy,
        &request.claim_value,
        &user.id,
        now,
    )?;
    Ok(SetApplicationClaimResponse { claim })
}

/// `Account/remove-my-application-claim`.
pub fn remove_my_claim(
    pool: &DbPool,
    user: &User,
    request: RemoveMyApplicationClaimRequest,
) -> Result<RemoveApplicationClaimResponse, ServiceError> {
    check_owner_change(pool, user, &request.application_id, &request.claim_type)?;
    let removed = pool
        .delete_application_claim(&user.id, &request.application_id, &request.claim_type)
        .map_err(|e| internal("removing application claim", e))?;
    Ok(RemoveApplicationClaimResponse {
        removed: removed > 0,
    })
}

// ---------------------------------------------------------------------------
// ApplicationClaims/get-claims
// ---------------------------------------------------------------------------

fn to_key_ref(row: &crate::db::models::ApplicationKey) -> ApplicationKeyRef {
    ApplicationKeyRef {
        key_id: row.key_id.clone(),
        key_usage: crate::conversions::stored_key_usage(&row.key_usage),
        algorithm: crate::conversions::stored_key_algorithm(&row.algorithm),
        public_key: row.public_key.clone(),
        fingerprint: row.fingerprint.clone(),
        created_at: row.created_at,
        expires_at: row.expires_at,
        revoked_at: row.revoked_at,
    }
}

/// The `used_nonces` key of one claims request. A length-prefixed digest of
/// the application, the instance, and the nonce, so each instance has its own
/// nonce space and the key has a fixed length.
fn nonce_key(application: &ApplicationRef, instance_id: &str, nonce: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in [
        application.subject_user_id.as_bytes(),
        application.subject_domain.as_bytes(),
        application.application_id.as_bytes(),
        instance_id.as_bytes(),
        nonce,
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut key = String::from("application-claims:");
    for byte in digest {
        key.push_str(&format!("{byte:02x}"));
    }
    key
}

/// Log why a request was refused (no keys, no values) and give the one
/// answer.
fn refused(reason: &str) -> ServiceError {
    log::info!("application claims: get-claims refused: {reason}");
    forbidden(REQUEST_REFUSED)
}

/// `ApplicationClaims/get-claims`: an application instance reads its own
/// claims. The request signature of an application signing key of the
/// instance is the authentication. Each refusal has the same answer, so a
/// caller cannot learn which applications and instances exist.
pub fn get_claims(
    pool: &DbPool,
    signed: SignedApplicationClaimsRequest,
    now: OffsetDateTime,
) -> Result<ApplicationClaimsResponse, ServiceError> {
    let peeked = ac::peek_application_claims_request(&signed)
        .map_err(|_| refused("the request did not decode"))?;
    let application = &peeked.application;
    if application.subject_domain != get_domain_name() {
        return Err(refused("the application is not of this domain"));
    }
    if uuid::Uuid::parse_str(&application.subject_user_id).is_err()
        || !liblinkkeys::application_keys::is_valid_identifier(&application.application_id)
        || !liblinkkeys::application_keys::is_valid_identifier(&peeked.instance_id)
    {
        return Err(refused("the request names a malformed application"));
    }
    let instance = pool
        .find_application_instance(
            &application.subject_user_id,
            &application.application_id,
            &peeked.instance_id,
        )
        .map_err(|e| internal("looking up instance", e))?
        .ok_or_else(|| refused("unknown application instance"))?;
    let keys: Vec<ApplicationKeyRef> = pool
        .list_application_keys(&instance.id)
        .map_err(|e| internal("listing application keys", e))?
        .iter()
        .map(to_key_ref)
        .collect();
    let skew = crate::services::application_keys::config().clock_skew_seconds;
    let verified = ac::verify_application_claims_request(&signed, &keys, now, skew)
        .map_err(|e| refused(&e.to_string()))?;

    let user = match pool.find_user_by_id(&verified.application().subject_user_id) {
        Ok(user) => user,
        Err(diesel::result::Error::NotFound) => return Err(refused("unknown account")),
        Err(e) => return Err(internal("reading the account", e)),
    };
    if !is_live(&user) || super::authorization::is_administrator(pool, &user) {
        return Err(refused("the account cannot have application claims"));
    }
    let application_id = verified.application().application_id.clone();
    if user.kind == "application" && user.application_id.as_deref() != Some(&application_id) {
        return Err(refused("the application id of the account changed"));
    }

    // The nonce is kept for as long as `requested_at` can be accepted, so a
    // replay is refused for the full window.
    let ttl = std::time::Duration::from_secs((2 * skew.max(0) + 60) as u64);
    let first_use = pool
        .record_nonce(
            &nonce_key(
                verified.application(),
                verified.instance_id(),
                verified.nonce(),
            ),
            ttl,
        )
        .map_err(|e| internal("recording request nonce", e))?;
    if !first_use {
        return Err(refused("replayed nonce"));
    }

    Ok(ApplicationClaimsResponse {
        claims: serve_claims(pool, &user, Some(&application_id), now)?,
    })
}

// ---------------------------------------------------------------------------
// Rp/verify-application-claims
// ---------------------------------------------------------------------------

/// `Rp/verify-application-claims`: the same bounds, key lookup, and response
/// as `Rp/verify-claims`, with [`ac::check_application_claim`] and the
/// request's `application` as the expected subject.
pub fn rp_verify_claims(
    pool: &DbPool,
    net: &Net,
    rt: &tokio::runtime::Handle,
    request: RpVerifyApplicationClaimsRequest,
) -> Result<RpVerifyClaimsResponse, ServiceError> {
    rp_verify_claims_with(
        request,
        |domain| resolved_keys(pool, net, rt, domain),
        liblinkkeys::timestamp::now_whole_milliseconds(),
    )
}

/// The keys of `domain` from the RP cache, with its revocations applied.
/// `None` when the RP cannot get them.
fn resolved_keys(
    pool: &DbPool,
    net: &Net,
    rt: &tokio::runtime::Handle,
    domain: &str,
) -> Option<Vec<DomainPublicKey>> {
    match crate::services::rp_cache::resolve_domain_keys(
        pool,
        net,
        rt,
        RpResolveDomainKeysRequest {
            domain: domain.to_string(),
            max_cache_age_seconds: None,
        },
    ) {
        Ok(resolved) => Some(liblinkkeys::revocation::apply_revocation_certificates(
            &resolved.keys,
            &resolved.revocations,
            domain,
        )),
        Err(e) => {
            log::info!(
                "verify-application-claims: no keys for {domain}: {}",
                e.message
            );
            None
        }
    }
}

fn rp_bad_request(message: &str) -> ServiceError {
    bad_request(format!("verify-application-claims: {message}"))
}

/// [`rp_verify_claims`] with the key lookup and the time as parameters.
/// `keys_for` returns the keys of one signing domain, or `None` when they are
/// not available.
pub fn rp_verify_claims_with(
    request: RpVerifyApplicationClaimsRequest,
    mut keys_for: impl FnMut(&str) -> Option<Vec<DomainPublicKey>>,
    now: OffsetDateTime,
) -> Result<RpVerifyClaimsResponse, ServiceError> {
    use crate::services::rp_claim_check::{MAX_CLAIMS, MAX_SIGNING_DOMAINS};
    let application = &request.application;
    if application.subject_user_id.trim().is_empty() {
        return Err(rp_bad_request(
            "application.subject_user_id must not be empty",
        ));
    }
    if application.subject_domain.trim().is_empty() {
        return Err(rp_bad_request(
            "application.subject_domain must not be empty",
        ));
    }
    if application.application_id.trim().is_empty() {
        return Err(rp_bad_request(
            "application.application_id must not be empty",
        ));
    }
    if request.claims.is_empty() || request.claims.len() > MAX_CLAIMS {
        return Err(rp_bad_request(&format!(
            "claims must hold 1 to {MAX_CLAIMS} claims"
        )));
    }
    let domains: BTreeSet<&str> = request
        .claims
        .iter()
        .flat_map(|c| c.signatures.iter().map(|s| s.domain.as_str()))
        .collect();
    if domains.len() > MAX_SIGNING_DOMAINS {
        return Err(rp_bad_request(&format!(
            "the claims have more than {MAX_SIGNING_DOMAINS} signing domains"
        )));
    }
    // A domain whose keys are not available has no entry, so the check
    // reports it as `keys_unavailable`.
    let key_sets: Vec<DomainKeySet> = domains
        .into_iter()
        .filter(|domain| !domain.is_empty())
        .filter_map(|domain| {
            keys_for(domain).map(|keys| DomainKeySet {
                domain: domain.to_string(),
                keys,
            })
        })
        .collect();
    let checks = request
        .claims
        .iter()
        .map(|claim| ac::check_application_claim(claim, application, &key_sets, now))
        .collect();
    Ok(RpVerifyClaimsResponse { checks })
}
