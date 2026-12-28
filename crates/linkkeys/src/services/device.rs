// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Device enrollment and device sign-in: the server half.
//!
//! The pure rules (encoding, signatures, proof checks) are in
//! [`liblinkkeys::device`]. This module adds what needs a database, a clock,
//! configuration, or the signing keys of this domain:
//!
//! - one-time enrollment tokens (only the SHA-256 is stored);
//! - enrollment, which signs one `DeviceEnrollment` record;
//! - device-proof authentication ([`authenticate_device`]), which also checks
//!   the LIVE enrollment table and refuses a replayed proof;
//! - the signed enrollment status, and list and revoke for the account and
//!   for administrators.
//!
//! Only human, non-admin, active, non-purged accounts can enroll or use a
//! device. A device proof shows where a request came from. It is not a
//! permission. The browser-less sign-in at an application is in
//! `web::device_login`.

use liblinkkeys::claims::{ClaimSigner, DomainKeySet};
use liblinkkeys::device::{self as dev, DeviceError};
use liblinkkeys::generated::services::ServiceError;
use liblinkkeys::generated::types::{
    CreateDeviceEnrollmentTokenRequest, CreateDeviceEnrollmentTokenResponse, DeviceEnrollmentState,
    DeviceEnrollmentStatus, DeviceKeyProtection, DeviceSummary, DeviceUnenrollResponse,
    EnrollDeviceRequest, EnrollDeviceResponse, GetDeviceEnrollmentStatusRequest, KeyAlgorithm,
    ListDevicesResponse, ListUserDevicesRequest, RevokeDeviceRequest, RevokeDeviceResponse,
    RevokeUserDeviceRequest, SignedDeviceEnrollmentStatus, SignedDeviceProof,
};
use std::sync::LazyLock;
use time::{Duration, OffsetDateTime};

use crate::conversions::get_domain_name;
use crate::db::devices::{
    DeviceEnrollmentRecord, EnrollmentOutcome, NewDeviceEnrollment, TokenInsertOutcome, TokenLimits,
};
use crate::db::models::User;
use crate::db::DbPool;
use crate::services::errors::error;

// ---------------------------------------------------------------------------
// Operation names
// ---------------------------------------------------------------------------

/// `Device` operations that a device proof authenticates. Each name goes into
/// the proof challenge, so a proof for one operation does not work for
/// another.
pub const OP_CREATE_ENROLLMENT_TOKEN: &str = "create-enrollment-token";
pub const OP_AUTHORIZE: &str = "authorize";
pub const OP_UNENROLL: &str = "unenroll";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// The most unused, unexpired enrollment tokens one account can hold. A token
/// is a bearer secret, so few must be live at a time. An account that needs
/// more waits for one to expire or uses one.
pub const MAX_UNUSED_TOKENS_PER_ACCOUNT: i64 = 5;

/// The longest label, in characters.
pub const MAX_LABEL_CHARS: usize = 64;

/// Longest identifier that the anonymous status lookup accepts, in bytes.
const MAX_LOOKUP_ID_BYTES: usize = 256;

/// Longest token text that `enroll` accepts, in bytes. A real token is 43.
const MAX_TOKEN_BYTES: usize = 256;

/// Operator settings for device enrollment.
#[derive(Debug, Clone)]
pub struct DeviceConfig {
    /// Life of an enrollment token (`DEVICE_ENROLLMENT_TOKEN_TTL_SECONDS`).
    pub token_ttl_seconds: i64,
    /// Permitted clock skew for request times (`DEVICE_CLOCK_SKEW_SECONDS`).
    pub clock_skew_seconds: i64,
    /// Longest device proof life (`DEVICE_PROOF_MAX_LIFETIME_SECONDS`).
    pub proof_max_lifetime_seconds: i64,
    /// The renewal period (`DEVICE_APPROVAL_RENEWAL_SECONDS`): how long after
    /// an interactive (browser) authentication of the account a device can
    /// sign in and give a saved approval a new expiry. Outside the period a
    /// human account gets `sign_in_required`. 0: the period check is off; a
    /// device sign-in is never refused for it and never renews. See
    /// [`device_sign_in_standing`].
    pub approval_renewal_seconds: i64,
    /// The most live (not revoked) devices of one account
    /// (`DEVICE_MAX_PER_ACCOUNT`). Token issue and enrollment refuse at the
    /// limit. A revoke frees a place.
    pub max_devices_per_account: i64,
}

const DEFAULT_TOKEN_TTL_SECONDS: i64 = 600;
const DEFAULT_MAX_DEVICES_PER_ACCOUNT: i64 = 50;
const MAX_MAX_DEVICES_PER_ACCOUNT: i64 = 1_000;
const DEFAULT_APPROVAL_RENEWAL_SECONDS: i64 = 30 * 86_400;
const MAX_APPROVAL_RENEWAL_SECONDS: i64 = 366 * 86_400;
const DEFAULT_CLOCK_SKEW_SECONDS: i64 = 300;

impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            token_ttl_seconds: DEFAULT_TOKEN_TTL_SECONDS,
            clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            proof_max_lifetime_seconds: dev::DEFAULT_PROOF_LIFETIME_SECONDS,
            approval_renewal_seconds: DEFAULT_APPROVAL_RENEWAL_SECONDS,
            max_devices_per_account: DEFAULT_MAX_DEVICES_PER_ACCOUNT,
        }
    }
}

/// The names of the device enrollment settings.
pub const SETTING_NAMES: [&str; 5] = [
    "DEVICE_ENROLLMENT_TOKEN_TTL_SECONDS",
    "DEVICE_CLOCK_SKEW_SECONDS",
    "DEVICE_PROOF_MAX_LIFETIME_SECONDS",
    "DEVICE_APPROVAL_RENEWAL_SECONDS",
    "DEVICE_MAX_PER_ACCOUNT",
];

impl DeviceConfig {
    /// The settings from explicit values. `get` gives the raw text of a
    /// setting (a name in [`SETTING_NAMES`]), or `None` for the default. Each
    /// value must be an integer of zero or more, and the result must pass
    /// [`DeviceConfig::validate`]. `from_env` calls this.
    pub fn from_values<'a>(get: impl Fn(&str) -> Option<&'a str>) -> Result<Self, String> {
        let read = |name: &str, default: i64| match get(name) {
            None => Ok(default),
            Some(raw) => crate::config::parse_nonneg_i64(name, raw),
        };
        let config = Self {
            token_ttl_seconds: read(
                "DEVICE_ENROLLMENT_TOKEN_TTL_SECONDS",
                DEFAULT_TOKEN_TTL_SECONDS,
            )?,
            clock_skew_seconds: read("DEVICE_CLOCK_SKEW_SECONDS", DEFAULT_CLOCK_SKEW_SECONDS)?,
            proof_max_lifetime_seconds: read(
                "DEVICE_PROOF_MAX_LIFETIME_SECONDS",
                dev::DEFAULT_PROOF_LIFETIME_SECONDS,
            )?,
            approval_renewal_seconds: read(
                "DEVICE_APPROVAL_RENEWAL_SECONDS",
                DEFAULT_APPROVAL_RENEWAL_SECONDS,
            )?,
            max_devices_per_account: read(
                "DEVICE_MAX_PER_ACCOUNT",
                DEFAULT_MAX_DEVICES_PER_ACCOUNT,
            )?,
        };
        config.validate()?;
        Ok(config)
    }

    fn from_env() -> Result<Self, String> {
        let mut values = std::collections::HashMap::new();
        for name in SETTING_NAMES {
            match std::env::var(name) {
                Ok(raw) => {
                    values.insert(name, raw);
                }
                Err(std::env::VarError::NotPresent) => {}
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(format!("{name} must contain text"))
                }
            }
        }
        Self::from_values(|name| values.get(name).map(String::as_str))
    }

    /// Refuse a value that makes the feature unusable.
    pub fn validate(&self) -> Result<(), String> {
        if self.token_ttl_seconds < 1 {
            return Err("DEVICE_ENROLLMENT_TOKEN_TTL_SECONDS must be 1 or more".to_string());
        }
        if self.token_ttl_seconds > 86_400 {
            return Err("DEVICE_ENROLLMENT_TOKEN_TTL_SECONDS must be 86400 or less".to_string());
        }
        if self.proof_max_lifetime_seconds < 1 {
            return Err("DEVICE_PROOF_MAX_LIFETIME_SECONDS must be 1 or more".to_string());
        }
        if self.proof_max_lifetime_seconds > 3_600 {
            return Err("DEVICE_PROOF_MAX_LIFETIME_SECONDS must be 3600 or less".to_string());
        }
        if self.clock_skew_seconds > 3_600 {
            return Err("DEVICE_CLOCK_SKEW_SECONDS must be 3600 or less".to_string());
        }
        if self.approval_renewal_seconds > MAX_APPROVAL_RENEWAL_SECONDS {
            return Err(format!(
                "DEVICE_APPROVAL_RENEWAL_SECONDS must be {MAX_APPROVAL_RENEWAL_SECONDS} or less"
            ));
        }
        if self.max_devices_per_account < 1 {
            return Err("DEVICE_MAX_PER_ACCOUNT must be 1 or more".to_string());
        }
        if self.max_devices_per_account > MAX_MAX_DEVICES_PER_ACCOUNT {
            return Err(format!(
                "DEVICE_MAX_PER_ACCOUNT must be {MAX_MAX_DEVICES_PER_ACCOUNT} or less"
            ));
        }
        Ok(())
    }
}

static CONFIG: LazyLock<DeviceConfig> = LazyLock::new(|| {
    DeviceConfig::from_env().unwrap_or_else(|e| {
        log::error!("device enrollment configuration is invalid ({e}); using the defaults");
        DeviceConfig::default()
    })
});

pub fn config() -> &'static DeviceConfig {
    &CONFIG
}

/// Startup check. A server can call it to refuse a bad configuration.
pub fn validate_configuration() -> Result<(), String> {
    DeviceConfig::from_env().map(|_| ())
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// The area name in the log line of an internal error.
const AREA: &str = "device enrollment";

fn bad_request(message: impl Into<String>) -> ServiceError {
    error(400, message)
}

fn forbidden(message: impl Into<String>) -> ServiceError {
    error(403, message)
}

/// Log the cause, answer with a flat message.
fn internal(context: &str, cause: impl std::fmt::Display) -> ServiceError {
    crate::services::errors::internal(AREA, context, cause)
}

/// One answer for a token that is wrong, expired, or used.
fn token_refused() -> ServiceError {
    forbidden("The enrollment token is not valid. Make a new token and try again.")
}

/// One answer for a device that is not enrolled for the account now.
fn device_refused() -> ServiceError {
    forbidden("This device is not enrolled for this account.")
}

/// One answer for an account that has the most live devices.
fn device_limit_refused() -> ServiceError {
    forbidden(format!(
        "This account has the most devices that it can have ({}). Revoke a device that you do \
         not use, then try again.",
        config().max_devices_per_account
    ))
}

fn account_refused() -> ServiceError {
    forbidden(
        "This account cannot use devices. Only active human accounts can enroll and use a \
         device; administrator and application accounts cannot.",
    )
}

/// The text of a `DeviceError` is safe to return: it never holds key
/// material, tokens, or signatures.
fn proof_refused(e: DeviceError) -> ServiceError {
    match e {
        DeviceError::Decode(_) => bad_request(format!("The device proof is not valid: {e}")),
        _ => forbidden(format!("The device proof is refused: {e}")),
    }
}

// ---------------------------------------------------------------------------
// Account rules
// ---------------------------------------------------------------------------

/// True when `user` can enroll and use a device: a human account that is
/// active, not purged, and not an administrator account.
pub fn account_can_use_devices(pool: &DbPool, user: &User) -> bool {
    user.is_active
        && user.purged_at.is_none()
        && !super::authorization::is_administrator(pool, user)
        && user.kind == "human"
        && user.application_id.is_none()
}

fn load_eligible_account(pool: &DbPool, user_id: &str) -> Result<User, ServiceError> {
    let user = pool.find_user_by_id(user_id).map_err(|e| match e {
        diesel::result::Error::NotFound => account_refused(),
        other => internal("reading the account", other),
    })?;
    if !account_can_use_devices(pool, &user) {
        return Err(account_refused());
    }
    Ok(user)
}

/// Clean a label with `display_text::strip_unsafe` (it removes control,
/// format, and other invisible characters, limits runs of combining marks,
/// and makes the spaces plain and single). An empty result is no label.
fn clean_label(label: Option<&str>) -> Result<Option<String>, ServiceError> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let cleaned = liblinkkeys::display_text::strip_unsafe(raw);
    if cleaned.is_empty() {
        return Ok(None);
    }
    if liblinkkeys::display_text::char_len(&cleaned) > MAX_LABEL_CHARS {
        return Err(bad_request(format!(
            "A device label has at most {MAX_LABEL_CHARS} characters."
        )));
    }
    Ok(Some(cleaned))
}

// ---------------------------------------------------------------------------
// Domain keys
// ---------------------------------------------------------------------------

/// Every signing key this domain has had, with its revocation and expiry
/// times. The library accepts a signature only from a key that was valid at
/// the signed time. An enrollment record has no expiry, so it must still
/// verify after the key that signed it is rotated out. A record made with a
/// key after that key was revoked does not verify, and each proof is also
/// checked against the live enrollment row.
fn own_domain_keys(pool: &DbPool) -> Result<DomainKeySet, ServiceError> {
    let keys = pool
        .list_all_domain_keys()
        .map_err(|e| internal("reading the domain keys", e))?;
    Ok(DomainKeySet {
        domain: get_domain_name(),
        keys: keys.iter().map(Into::into).collect(),
    })
}

/// Sign with the warm active signing keys of this domain.
fn sign_as_domain<T>(
    pool: &DbPool,
    what: &str,
    f: impl FnOnce(&[ClaimSigner<'_>]) -> Result<T, DeviceError>,
) -> Result<T, ServiceError> {
    let domain = get_domain_name();
    crate::services::warm_signer::with_active_signers(pool, |signers| {
        let claim_signers: Vec<ClaimSigner<'_>> = signers
            .iter()
            .map(|s| ClaimSigner {
                domain: &domain,
                key_id: s.key_id,
                algorithm: s.algorithm,
                private_key_bytes: s.private_key,
            })
            .collect();
        if claim_signers.is_empty() {
            return Err(DeviceError::Encode("no active signing key".to_string()));
        }
        f(&claim_signers)
    })
    .map_err(|e| internal(what, e))?
    .map_err(|e| internal(what, e))
}

// ---------------------------------------------------------------------------
// Enrollment tokens
// ---------------------------------------------------------------------------

fn issue_token(
    pool: &DbPool,
    user: &User,
    label: Option<&str>,
    created_by_device_key_id: Option<&str>,
    now: OffsetDateTime,
) -> Result<CreateDeviceEnrollmentTokenResponse, ServiceError> {
    if !account_can_use_devices(pool, user) {
        return Err(account_refused());
    }
    let label = clean_label(label)?;
    // Remove expired and used tokens first, so they do not count and do not
    // stay. Server startup also removes them.
    if let Err(e) = pool.delete_stale_device_enrollment_tokens(now) {
        log::warn!("device enrollment: could not remove old tokens: {e}");
    }
    let token = crate::services::verification::new_token();
    let digest = dev::token_digest(&token);
    let expires_at = now + Duration::seconds(config().token_ttl_seconds);
    let stored = pool
        .insert_device_enrollment_token_within_limits(
            &user.id,
            &digest,
            label.as_deref(),
            created_by_device_key_id,
            now,
            expires_at,
            TokenLimits {
                max_unused_tokens: MAX_UNUSED_TOKENS_PER_ACCOUNT,
                max_live_devices: config().max_devices_per_account,
            },
        )
        .map_err(|e| internal("storing the enrollment token", e))?;
    let stored = match stored {
        TokenInsertOutcome::Stored(stored) => stored,
        TokenInsertOutcome::AtLimit => {
            return Err(error(
                429,
                format!(
                    "This account already has {MAX_UNUSED_TOKENS_PER_ACCOUNT} unused enrollment \
                     tokens. Use one or wait until one expires."
                ),
            ))
        }
        TokenInsertOutcome::AtDeviceLimit => return Err(device_limit_refused()),
        // The device was revoked after its proof was checked.
        TokenInsertOutcome::CreatorNotEnrolled => return Err(device_refused()),
    };
    Ok(CreateDeviceEnrollmentTokenResponse {
        token,
        expires_at: stored.expires_at,
    })
}

/// `Account/create-device-enrollment-token`. `user` is the authenticated
/// caller.
pub fn create_enrollment_token(
    pool: &DbPool,
    user: &User,
    request: CreateDeviceEnrollmentTokenRequest,
    now: OffsetDateTime,
) -> Result<CreateDeviceEnrollmentTokenResponse, ServiceError> {
    // The caller may be stale; read the account again.
    let fresh = load_eligible_account(pool, &user.id)?;
    issue_token(pool, &fresh, request.label.as_deref(), None, now)
}

/// `Device/create-enrollment-token`. The device made the token, and the token
/// records it.
///
/// A new device is a new way into the account, so the renewal period rule
/// applies: a human account outside the period gets a refusal until a
/// person signs in at the home domain in a browser. Without this rule, a
/// copied device key could enroll new devices without end.
pub fn device_create_enrollment_token(
    pool: &DbPool,
    auth: &DeviceAuth,
    label: Option<&str>,
    now: OffsetDateTime,
) -> Result<CreateDeviceEnrollmentTokenResponse, ServiceError> {
    if sign_in_standing(pool, &auth.user, now)? == DeviceSignInStanding::SignInRequired {
        return Err(forbidden(format!(
            "Sign in to {} in a browser first. Then this device can make an enrollment token.",
            get_domain_name()
        )));
    }
    issue_token(
        pool,
        &auth.user,
        label,
        Some(&auth.enrollment.device_key_id),
        now,
    )
}

/// The challenge body of `Device/create-enrollment-token`: the UTF-8 bytes of
/// the label, or empty.
pub fn create_enrollment_token_challenge_body(label: Option<&str>) -> &[u8] {
    label.map(str::as_bytes).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Enrollment
// ---------------------------------------------------------------------------

/// `Device/enroll`. The token and the possession signature of the new key are
/// the authentication.
pub fn enroll(
    pool: &DbPool,
    request: EnrollDeviceRequest,
    now: OffsetDateTime,
) -> Result<EnrollDeviceResponse, ServiceError> {
    if request.token.is_empty() || request.token.len() > MAX_TOKEN_BYTES {
        return Err(token_refused());
    }
    let token = pool
        .find_device_enrollment_token_by_hash(&dev::token_digest(&request.token))
        .map_err(|e| internal("reading the enrollment token", e))?
        .filter(|t| t.used_at.is_none() && t.expires_at > now)
        .ok_or_else(token_refused)?;
    let user = load_eligible_account(pool, &token.user_id)?;

    let domain = get_domain_name();
    let verified = dev::verify_enrollment_request(
        &request.signed_request,
        &domain,
        &request.token,
        now,
        config().clock_skew_seconds,
    )
    .map_err(|e| match e {
        DeviceError::TokenMismatch => {
            bad_request("The enrollment request is for a different token.")
        }
        other => bad_request(format!("The enrollment request is not valid: {other}")),
    })?;

    // The record is signed, so whole seconds.
    let enrolled_at = liblinkkeys::timestamp::whole_seconds(now);
    let signed = sign_as_domain(pool, "signing the device enrollment", |signers| {
        dev::sign_device_enrollment(&verified, &user.id, &domain, enrolled_at, signers)
    })?;
    let bytes = liblinkkeys::generated::encode_signed_device_enrollment(&signed)
        .map_err(|e| internal("encoding the device enrollment", e))?;

    let outcome = pool
        .complete_device_enrollment(
            &token.id,
            now,
            &NewDeviceEnrollment {
                device_key_id: verified.device_key_id(),
                algorithm: verified.algorithm().as_str(),
                public_key: verified.public_key(),
                protection: verified.protection().as_str(),
                evidence_verified: false,
                signed_enrollment: &bytes,
                enrolled_at,
            },
            config().max_devices_per_account,
        )
        .map_err(|e| internal("storing the device enrollment", e))?;
    match outcome {
        EnrollmentOutcome::Enrolled(_) => Ok(EnrollDeviceResponse { enrollment: signed }),
        EnrollmentOutcome::TokenUnusable => Err(token_refused()),
        EnrollmentOutcome::DuplicateDevice => Err(error(
            409,
            "This device key is already enrolled. Make a new device key to enroll again.",
        )),
        EnrollmentOutcome::AtDeviceLimit => Err(device_limit_refused()),
    }
}

// ---------------------------------------------------------------------------
// Device-proof authentication
// ---------------------------------------------------------------------------

/// A device sign-in that passed [`authenticate_device`]. Only that function
/// makes one, so an operation that takes it cannot run without a checked
/// proof.
#[derive(Debug, Clone)]
pub struct DeviceAuth {
    user: User,
    enrollment: DeviceEnrollmentRecord,
    authenticated_at: OffsetDateTime,
}

impl DeviceAuth {
    /// The account, read when the proof was checked.
    pub fn user(&self) -> &User {
        &self.user
    }
    /// The live enrollment row, read when the proof was checked.
    pub fn enrollment(&self) -> &DeviceEnrollmentRecord {
        &self.enrollment
    }
    pub fn device_key_id(&self) -> &str {
        &self.enrollment.device_key_id
    }
    pub fn authenticated_at(&self) -> OffsetDateTime {
        self.authenticated_at
    }
}

/// Prefix of the replay key in `used_nonces`. Login nonces use `login:`.
const PROOF_NONCE_PREFIX: &str = "device-proof:";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Authenticate a `Device` operation by its device proof.
///
/// Checks, in order: the proof verifies against the keys of this domain for
/// this audience and for the challenge of `op` and `body`; the enrollment
/// row for the device exists now, belongs to the subject of the proof, has
/// the same public key, and is not revoked; the account can use devices; and
/// the proof was not used before. Then it records the proof until it expires
/// and sets `last_used_at`.
pub fn authenticate_device(
    pool: &DbPool,
    proof: &SignedDeviceProof,
    op: &str,
    body: &[u8],
    now: OffsetDateTime,
) -> Result<DeviceAuth, ServiceError> {
    let cfg = config();
    let keys = own_domain_keys(pool)?;
    let challenge = dev::device_operation_challenge(op, body);
    let verified = dev::verify_device_proof(
        proof,
        &keys,
        &keys.domain,
        &challenge,
        now,
        cfg.clock_skew_seconds,
        cfg.proof_max_lifetime_seconds,
    )
    .map_err(proof_refused)?;

    // A proof does not show that the device is enrolled now. The table does.
    let enrollment = pool
        .find_device_enrollment(verified.device_key_id())
        .map_err(|e| internal("reading the device enrollment", e))?
        .filter(|row| {
            row.user_id == verified.subject_user_id()
                && row.public_key == verified.public_key()
                && row.revoked_at.is_none()
        })
        .ok_or_else(device_refused)?;
    let user = load_eligible_account(pool, &enrollment.user_id)?;

    let ttl = (verified.expires_at() - now).max(Duration::seconds(1));
    let first_use = pool
        .record_nonce(
            &format!("{PROOF_NONCE_PREFIX}{}", hex(&verified.proof_digest())),
            std::time::Duration::try_from(ttl).unwrap_or(std::time::Duration::from_secs(1)),
        )
        .map_err(|e| internal("recording the device proof", e))?;
    if !first_use {
        return Err(forbidden(
            "This device proof was already used. Make a new proof for each request.",
        ));
    }

    if let Err(e) = pool.touch_device_enrollment(&enrollment.id, now) {
        log::warn!("device enrollment: could not set last_used_at: {e}");
    }
    Ok(DeviceAuth {
        user,
        enrollment,
        authenticated_at: now,
    })
}

/// True when the device of `auth` is still enrolled and the account can
/// still use it. For a step that waits on the network after
/// [`authenticate_device`].
pub fn still_valid(pool: &DbPool, auth: &DeviceAuth) -> Result<User, ServiceError> {
    let row = pool
        .find_device_enrollment(&auth.enrollment.device_key_id)
        .map_err(|e| internal("reading the device enrollment", e))?
        .filter(|row| row.id == auth.enrollment.id && row.revoked_at.is_none())
        .ok_or_else(device_refused)?;
    load_eligible_account(pool, &row.user_id)
}

// ---------------------------------------------------------------------------
// Renewal period
// ---------------------------------------------------------------------------

/// What a device sign-in can do under the renewal period rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceSignInStanding {
    /// Sign in, and give the saved approval a new expiry.
    Renew,
    /// Sign in. The saved approval keeps its expiry.
    KeepExpiry,
    /// Refuse with `sign_in_required`: a person must sign in to the home
    /// domain in a browser first.
    SignInRequired,
}

/// The renewal period rule (the renew-till limit of Kerberos).
///
/// - `renewal_seconds` is 0: the check is off. `KeepExpiry`.
/// - The last interactive authentication of the account is not more than
///   `renewal_seconds` before `now` (the boundary is in the period):
///   `Renew`.
/// - Else, for an application account: `KeepExpiry`. No person signs in for
///   it, so the rule does not apply. Its device works until the saved
///   approval expires or an administrator revokes the device.
/// - Else (a human account, also one with no interactive authentication on
///   record): `SignInRequired`.
///
/// The rule applies to every account kind except [`User::is_application`].
/// Thus an unknown account kind gets the refusal: it fails closed. Today
/// [`account_can_use_devices`] refuses an application account before this
/// rule; the exception keeps the rule correct if that changes.
pub fn device_sign_in_standing(
    user: &User,
    renewal_seconds: i64,
    last_interactive_authenticated_at: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> DeviceSignInStanding {
    if renewal_seconds <= 0 {
        return DeviceSignInStanding::KeepExpiry;
    }
    let period = Duration::seconds(renewal_seconds);
    if last_interactive_authenticated_at.is_some_and(|last| now - last <= period) {
        DeviceSignInStanding::Renew
    } else if user.is_application() {
        // Cannot run today: `account_can_use_devices` refuses application
        // accounts first. Kept as the fail-safe reading of the owner's rule
        // "service accounts never expire", if application accounts get
        // devices later.
        DeviceSignInStanding::KeepExpiry
    } else {
        DeviceSignInStanding::SignInRequired
    }
}

/// [`device_sign_in_standing`] for `user` at `now`, with the configured
/// renewal period and the stored last interactive authentication. A read
/// failure is an error, not a refusal and not a sign-in.
pub fn sign_in_standing(
    pool: &DbPool,
    user: &User,
    now: OffsetDateTime,
) -> Result<DeviceSignInStanding, ServiceError> {
    let seconds = config().approval_renewal_seconds;
    if seconds <= 0 {
        return Ok(DeviceSignInStanding::KeepExpiry);
    }
    let last = pool
        .find_user_authentication_activity(&user.id)
        .map_err(|e| internal("reading the authentication activity", e))?
        .and_then(|activity| activity.last_interactive_authenticated_at);
    Ok(device_sign_in_standing(user, seconds, last, now))
}

/// `Device/unenroll`. The device ends its own enrollment, for good. There is
/// no cascade: the devices that this device enrolled stay.
pub fn unenroll(
    pool: &DbPool,
    auth: &DeviceAuth,
    now: OffsetDateTime,
) -> Result<DeviceUnenrollResponse, ServiceError> {
    let revoked = revoke(
        pool,
        &RevokeActor::Device,
        &auth.user.id,
        &auth.enrollment.device_key_id,
        None,
        now,
    )?;
    Ok(DeviceUnenrollResponse {
        revoked_at: revoked.revoked_at,
    })
}

// ---------------------------------------------------------------------------
// Enrollment status
// ---------------------------------------------------------------------------

/// `Device/get-enrollment-status`. Anonymous. The answer is `unknown` for a
/// device that is not enrolled, a device of another account, an account
/// that does not exist, an account that is purged, and an account that
/// cannot use devices now. This is also true when the device row has a
/// revocation time: a purge revokes every device of the account, so a
/// `revoked` answer for such an account would tell an anonymous caller that
/// the account is gone. So the answer tells nothing more than "this pair is
/// enrolled" or "this pair was revoked on an account that can use devices".
///
/// Each request does the same two reads (the account of the request, then
/// the enrollment) and signs the answer, whichever answer it is. Thus the
/// time of the answer does not show which case applies.
pub fn get_enrollment_status(
    pool: &DbPool,
    request: GetDeviceEnrollmentStatusRequest,
    now: OffsetDateTime,
) -> Result<SignedDeviceEnrollmentStatus, ServiceError> {
    if request.subject_user_id.len() > MAX_LOOKUP_ID_BYTES
        || request.device_key_id.len() > MAX_LOOKUP_ID_BYTES
    {
        return Err(bad_request(format!(
            "subject_user_id and device_key_id have at most {MAX_LOOKUP_ID_BYTES} bytes"
        )));
    }
    // Read the account of the request, not the account of the row, so that
    // the account read occurs for each request, also when there is no row.
    let account_ok = match pool.find_user_by_id(&request.subject_user_id) {
        Ok(user) => account_can_use_devices(pool, &user),
        Err(diesel::result::Error::NotFound) => false,
        Err(e) => return Err(internal("reading the account", e)),
    };
    let row = pool
        .find_device_enrollment(&request.device_key_id)
        .map_err(|e| internal("reading the device enrollment", e))?
        .filter(|row| row.user_id == request.subject_user_id);
    let (state, revoked_at) = enrollment_status_answer(row.as_ref(), account_ok);
    let status = DeviceEnrollmentStatus {
        subject_user_id: request.subject_user_id,
        subject_domain: get_domain_name(),
        device_key_id: request.device_key_id,
        state,
        revoked_at,
        // Signed, so whole seconds.
        checked_at: liblinkkeys::timestamp::whole_seconds(now),
    };
    sign_as_domain(pool, "signing the enrollment status", |signers| {
        dev::sign_enrollment_status(&status, signers)
    })
}

/// The state and revocation time of a `get-enrollment-status` answer. Only
/// an account that can use devices gets `enrolled` or `revoked`. Each other
/// case gets exactly the `unknown` answer of a device that was never
/// enrolled, with no revocation time.
fn enrollment_status_answer(
    row: Option<&DeviceEnrollmentRecord>,
    account_ok: bool,
) -> (DeviceEnrollmentState, Option<OffsetDateTime>) {
    match row {
        Some(row) if account_ok => match row.revoked_at {
            Some(revoked_at) => (DeviceEnrollmentState::Revoked, Some(revoked_at)),
            None => (DeviceEnrollmentState::Enrolled, None),
        },
        _ => (DeviceEnrollmentState::Unknown, None),
    }
}

// ---------------------------------------------------------------------------
// List and revoke
// ---------------------------------------------------------------------------

fn summary(row: &DeviceEnrollmentRecord) -> DeviceSummary {
    DeviceSummary {
        device_key_id: row.device_key_id.clone(),
        label: row.label.clone(),
        algorithm: crate::conversions::stored_label(
            "device key algorithm",
            &row.algorithm,
            KeyAlgorithm::from_label,
            KeyAlgorithm::Ed25519,
        ),
        protection: crate::conversions::stored_label(
            "device key protection",
            &row.protection,
            DeviceKeyProtection::from_label,
            DeviceKeyProtection::Software,
        ),
        evidence_verified: row.evidence_verified,
        enrolled_at: row.enrolled_at,
        last_used_at: row.last_used_at,
        revoked_at: row.revoked_at,
        enrolled_by_device_key_id: row.enrolled_by_device_key_id.clone(),
    }
}

fn list_for(pool: &DbPool, user_id: &str) -> Result<ListDevicesResponse, ServiceError> {
    let rows = pool
        .list_device_enrollments_for_user(user_id)
        .map_err(|e| internal("listing devices", e))?;
    Ok(ListDevicesResponse {
        devices: rows.iter().map(summary).collect(),
    })
}

/// The clock difference that a `compromised_since` time can have. A time
/// later than now by more than this is refused.
const COMPROMISED_SINCE_TOLERANCE: Duration = Duration::minutes(5);

/// Permanent and idempotent: a second call returns the first `revoked_at`.
/// With `compromised_since`, also revokes the devices that the device
/// enrolled from that time on (see `DbPool::revoke_device_enrollment`). The
/// time is rounded down to whole seconds, the unit of `enrolled_at`. A
/// second call with `compromised_since` on a device that is already revoked
/// runs the cascade. Thus an owner who revoked first and learned of the theft
/// later can still remove the devices that the thief enrolled.
///
/// Each revoke that changes a device writes one audit record (see
/// [`audit_revoke`]): this call revoked the device of the request, or the
/// cascade revoked one or more other devices. A repeat revoke that changes
/// nothing writes no record. Every path (API key, browser session, local
/// command, unenroll) comes through here, so there is at most one record for
/// each request.
fn revoke(
    pool: &DbPool,
    actor: &RevokeActor<'_>,
    user_id: &str,
    device_key_id: &str,
    compromised_since: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Result<RevokeDeviceResponse, ServiceError> {
    if device_key_id.is_empty() || device_key_id.len() > MAX_LOOKUP_ID_BYTES {
        return Err(bad_request("device_key_id is not valid"));
    }
    if compromised_since.is_some_and(|since| since > now + COMPROMISED_SINCE_TOLERANCE) {
        return Err(bad_request(format!(
            "compromised_since cannot be more than {} minutes in the future.",
            COMPROMISED_SINCE_TOLERANCE.whole_minutes()
        )));
    }
    // `enrolled_at` is stored in whole seconds, and the cascade compares
    // `enrolled_at >= compromised_since`. Round the time down to its second,
    // so that a device enrolled later in that same second is found. The audit
    // record gets the same value.
    let compromised_since = compromised_since.map(liblinkkeys::timestamp::whole_seconds);
    let outcome = pool
        .revoke_device_enrollment(user_id, device_key_id, now, compromised_since)
        .map_err(|e| internal("revoking the device", e))?
        .ok_or_else(|| error(404, "No such device for this account."))?;
    if outcome.revoked_now || !outcome.also_revoked.is_empty() {
        audit_revoke(
            pool,
            actor,
            user_id,
            device_key_id,
            compromised_since,
            &outcome.also_revoked,
        );
    }
    Ok(RevokeDeviceResponse {
        revoked_at: outcome.revoked_at,
        also_revoked: outcome.also_revoked,
    })
}

/// Who asked for a revoke. It goes into the audit record.
pub enum RevokeActor<'a> {
    /// The account itself (`Account/revoke-device`), or an administrator
    /// (`Admin/revoke-user-device`): the id of the calling account.
    Account(&'a str),
    /// The device itself (`Device/unenroll`).
    Device,
    /// `linkkeys user revoke-device-local` on the server.
    LocalCli,
}

/// Audit event of a revoke by an account, an administrator, or the local
/// command.
pub const AUDIT_DEVICE_REVOKED: &str = "device.revoked";
/// Audit event of `Device/unenroll`.
pub const AUDIT_DEVICE_UNENROLLED: &str = "device.unenrolled";

/// Write the audit record of a revoke. Ids and times only: a device key id
/// is a public key fingerprint. The subject is the account of the device.
/// The detail is `device_key_id=<id>`, then, with a time,
/// ` compromised_since=<RFC 3339> also_revoked=[<id>,...]`.
///
/// Best effort, like the other audit records: a failed write is logged and
/// does not undo the revoke.
fn audit_revoke(
    pool: &DbPool,
    actor: &RevokeActor<'_>,
    user_id: &str,
    device_key_id: &str,
    compromised_since: Option<OffsetDateTime>,
    also_revoked: &[String],
) {
    use liblinkkeys::timestamp::Rfc3339 as _;
    let (event, actor) = match actor {
        RevokeActor::Account(id) => (AUDIT_DEVICE_REVOKED, *id),
        RevokeActor::Device => (AUDIT_DEVICE_UNENROLLED, "device"),
        RevokeActor::LocalCli => (AUDIT_DEVICE_REVOKED, "local-cli"),
    };
    let mut detail = format!("device_key_id={device_key_id}");
    if let Some(since) = compromised_since {
        detail.push_str(&format!(
            " compromised_since={} also_revoked=[{}]",
            since.to_rfc3339_secs_z(),
            also_revoked.join(",")
        ));
    }
    if let Err(e) = pool.write_audit(event, Some(user_id), Some(actor), Some(&detail)) {
        log::warn!("{AREA}: could not write the audit record of a revoke: {e}");
    }
}

/// `Account/list-devices`: the devices of the caller.
pub fn list_devices(pool: &DbPool, user: &User) -> Result<ListDevicesResponse, ServiceError> {
    list_for(pool, &user.id)
}

/// `Account/revoke-device`: only a device of the caller. The cascade of
/// `compromised_since` stays in the account of the caller.
pub fn revoke_device(
    pool: &DbPool,
    user: &User,
    request: &RevokeDeviceRequest,
    now: OffsetDateTime,
) -> Result<RevokeDeviceResponse, ServiceError> {
    revoke(
        pool,
        &RevokeActor::Account(&user.id),
        &user.id,
        &request.device_key_id,
        request.compromised_since,
        now,
    )
}

fn require_user(pool: &DbPool, user_id: &str) -> Result<(), ServiceError> {
    crate::services::errors::require_user(pool, user_id, AREA)
}

/// `Admin/list-user-devices`. The dispatcher checks the permission.
pub fn admin_list_user_devices(
    pool: &DbPool,
    request: ListUserDevicesRequest,
) -> Result<ListDevicesResponse, ServiceError> {
    require_user(pool, &request.user_id)?;
    list_for(pool, &request.user_id)
}

/// `Admin/revoke-user-device`. The dispatcher checks the permission.
/// `actor` is the administrator, or [`RevokeActor::LocalCli`].
pub fn admin_revoke_user_device(
    pool: &DbPool,
    actor: &RevokeActor<'_>,
    request: RevokeUserDeviceRequest,
    now: OffsetDateTime,
) -> Result<RevokeDeviceResponse, ServiceError> {
    require_user(pool, &request.user_id)?;
    revoke(
        pool,
        actor,
        &request.user_id,
        &request.device_key_id,
        request.compromised_since,
        now,
    )
}
