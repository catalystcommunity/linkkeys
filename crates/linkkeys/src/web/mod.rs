pub(crate) mod device_login;
mod guard;
mod issuer;
mod local_rp_browser;
pub mod nonce_store;
pub mod rp;
mod session;

/// The renewal of a saved approval by a sign-in that uses it, for every path
/// (domain relying parties, devices, local applications).
///
/// A sign-in that uses a saved approval pins the id of the approval that its
/// claims came from. It renews or checks only that approval, and fails when
/// that approval is gone. There are two renewals:
///
/// - `KeepStored` writes only the signed grant and the times, as a
///   compare-and-swap on the signed grant it read. It never writes the
///   claim lists or the offered terms. When the write misses, it reads the
///   approval once: if the approval is still active and still lists every
///   claim this sign-in releases, another renewal extended it, and that is
///   a success with no write.
/// - `FromRequest` writes the claim lists of the request, its offered terms,
///   and the signature, guarded by id, account, not revoked and not expired.
///   The last request wins.
///
/// Either way, the approval lists every claim the sign-in releases when the
/// renewal step ends.
pub mod approval_renewal {
    use crate::db::models::ConsentGrantRow;
    use crate::db::DbPool;
    use liblinkkeys::generated::types::ApplicationRef;

    /// The refusal when a silent sign-in finds no saved approval that covers
    /// its request.
    pub const NO_LONGER_COVERS: &str = "The saved approval no longer covers this request";

    /// The saved approval of `user_id` for `audience` and `application`.
    #[derive(Debug, Clone, Copy)]
    pub struct ApprovalKey<'a> {
        pub user_id: &'a str,
        pub audience: &'a str,
        pub application: Option<&'a ApplicationRef>,
    }

    /// Why a renewal failed. The causes name the step, never a key or a
    /// claim value.
    #[derive(Debug, PartialEq, Eq)]
    pub enum RenewalError {
        /// The pinned approval is revoked, expired, replaced, or no longer
        /// lists a claim this sign-in releases.
        Lost,
        Storage(String),
        Signing(String),
    }

    /// The claim lists a renewal writes.
    #[derive(Debug, Clone, Copy)]
    pub enum Renewal<'a> {
        /// Keep the stored lists and offered terms. Write only the signature
        /// and the times.
        KeepStored,
        /// Write these lists and offered terms.
        FromRequest {
            authorized: &'a [String],
            requested: &'a [String],
            offered: Option<&'a [u8]>,
        },
    }

    impl Renewal<'_> {
        /// The claims that the stored approval must list before the write.
        /// A `FromRequest` renewal writes its own lists, so none.
        fn must_cover<'r>(&self, released: &'r [String]) -> &'r [String] {
            match self {
                Renewal::KeepStored => released,
                Renewal::FromRequest { .. } => &[],
            }
        }
    }

    fn covers(row: &ConsentGrantRow, released: &[String]) -> bool {
        released.iter().all(|claim| row.claim_types.contains(claim))
    }

    /// Sign a consent grant over `claim_types` and `grant_id`, and encode it
    /// as CBOR(SignedConsentGrant).
    pub(crate) fn sign_grant(
        pool: &DbPool,
        key: ApprovalKey<'_>,
        grant_id: &str,
        claim_types: &[String],
        issued_at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
    ) -> Result<Vec<u8>, RenewalError> {
        let signed = super::sign_consent_grant_for_user(
            pool,
            grant_id,
            key.user_id,
            key.audience,
            key.application,
            claim_types,
            issued_at,
            expires_at,
        )
        .map_err(|status| RenewalError::Signing(format!("consent grant signing ({status})")))?;
        liblinkkeys::generated::encode_signed_consent_grant(&signed)
            .map_err(|e| RenewalError::Signing(format!("encoding consent grant: {e}")))
    }

    /// The approval `grant_id`, when it is still the active approval for
    /// `key` and lists every claim in `must_cover`. Else `Lost`.
    pub fn pinned(
        pool: &DbPool,
        key: ApprovalKey<'_>,
        grant_id: &str,
        must_cover: &[String],
    ) -> Result<ConsentGrantRow, RenewalError> {
        pool.find_active_consent_grant(key.user_id, key.audience, key.application)
            .map_err(|e| RenewalError::Storage(format!("consent grant read: {e}")))?
            .filter(|row| row.id == grant_id && covers(row, must_cover))
            .ok_or(RenewalError::Lost)
    }

    /// The check before the nonce burns: the pinned approval is active and,
    /// for `KeepStored`, lists every claim in `released`.
    pub fn check(
        pool: &DbPool,
        key: ApprovalKey<'_>,
        grant_id: &str,
        renewal: Renewal<'_>,
        released: &[String],
    ) -> Result<(), RenewalError> {
        pinned(pool, key, grant_id, renewal.must_cover(released)).map(|_| ())
    }

    /// Renew the pinned approval `grant_id` in place. `released`: the claims
    /// the sign-in releases.
    pub fn renew(
        pool: &DbPool,
        key: ApprovalKey<'_>,
        grant_id: &str,
        renewal: Renewal<'_>,
        released: &[String],
    ) -> Result<(), RenewalError> {
        let current = pinned(pool, key, grant_id, renewal.must_cover(released))?;
        renew_read(pool, key, &current, renewal, released)
    }

    /// [`renew`] with the approval row already read: `current`, the pinned
    /// approval as the caller read it.
    pub fn renew_read(
        pool: &DbPool,
        key: ApprovalKey<'_>,
        current: &ConsentGrantRow,
        renewal: Renewal<'_>,
        released: &[String],
    ) -> Result<(), RenewalError> {
        // Both times are signed, so whole seconds.
        let issued_at = liblinkkeys::timestamp::now_whole_seconds();
        let expires_at = issued_at + time::Duration::seconds(super::consent_ttl_seconds());
        match renewal {
            Renewal::KeepStored => {
                if !covers(current, released) {
                    return Err(RenewalError::Lost);
                }
                let grant_bytes = sign_grant(
                    pool,
                    key,
                    &current.id,
                    &current.claim_types,
                    issued_at,
                    expires_at,
                )?;
                let written = pool
                    .renew_consent_grant_signature(
                        &current.id,
                        key.user_id,
                        &grant_bytes,
                        issued_at,
                        expires_at,
                        &current.signed_grant,
                    )
                    .map_err(|e| RenewalError::Storage(format!("consent grant renewal: {e}")))?;
                if written {
                    return Ok(());
                }
                // A miss: another renewal of this approval, a revocation or
                // an expiry came first. Another renewal already extended it;
                // it must still list every released claim.
                pinned(pool, key, &current.id, released).map(|_| ())
            }
            Renewal::FromRequest {
                authorized,
                requested,
                offered,
            } => {
                let grant_bytes =
                    sign_grant(pool, key, &current.id, authorized, issued_at, expires_at)?;
                let written = pool
                    .renew_consent_grant(
                        &current.id,
                        key.user_id,
                        authorized,
                        requested,
                        &grant_bytes,
                        offered,
                        issued_at,
                        expires_at,
                    )
                    .map_err(|e| RenewalError::Storage(format!("consent grant renewal: {e}")))?;
                if written {
                    Ok(())
                } else {
                    Err(RenewalError::Lost)
                }
            }
        }
    }
}

use approval_renewal::{ApprovalKey, Renewal, RenewalError};

impl From<RenewalError> for FinalizeError {
    fn from(error: RenewalError) -> Self {
        match error {
            RenewalError::Lost => FinalizeError::SavedApprovalLost,
            RenewalError::Storage(cause) => FinalizeError::Storage(cause),
            RenewalError::Signing(cause) => FinalizeError::Signing(cause),
        }
    }
}

/// The message of `FinalizeError::SavedApprovalLost`.
const SAVED_APPROVAL_LOST: &str = "The saved approval for this application is no longer valid. \
                                   Start the sign-in again and approve the application.";

use rocket::fairing::{Fairing, Info, Kind};
use rocket::form::FromForm;
use rocket::http::{ContentType, CookieJar, Status};
use rocket::response::status::Custom;
use rocket::response::{Redirect, Responder, Response};
use rocket::{Config, Request, State};
use serde::{Deserialize, Serialize};
use std::env;
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rand::Rng;

use crate::conversions::get_domain_name;
use crate::db::DbPool;
use crate::net::Net;
use crate::services::auth::PasswordAuthenticator;
use crate::services::hello::HelloHandler;
use crate::services::self_service::{self, SetOutcome};

use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use liblinkkeys::consent::{
    self, compute_authorized_claims, resolve_consent_screen, ConsentScreen, DomainPolicy,
    DEFAULT_CONSENT_TTL_SECONDS,
};
use liblinkkeys::generated::types::{
    AuthRequest, Claim, ClaimRequest, ConsentGrant, DomainPublicKey, UserInfo,
};

/// Wall-clock budget for a `signed_request` to be considered fresh, from
/// the time the RP signed it to the time the user submits the login form.
/// Covers the redirect-to-IDP hop, page render, and user typing time.
const MAX_AUTH_REQUEST_AGE_SECONDS: i64 = 300;

/// Wall-clock budget for a relying party's signed `/userinfo` request to be
/// considered fresh, and the window over which a redeemed assertion nonce is
/// remembered as spent. Covers the RP's callback handling and its outbound
/// call to the IDP.
const MAX_USERINFO_REQUEST_AGE_SECONDS: i64 = 300;

#[derive(Serialize, Deserialize)]
struct HelloRequest {
    name: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct HelloResponse {
    greeting: String,
}

#[derive(Serialize, Deserialize)]
struct CheckResultResponse {
    result: bool,
}

fn cbor_response(data: Vec<u8>) -> (ContentType, Vec<u8>) {
    (ContentType::new("application", "cbor"), data)
}

/// The Err side of every CBOR API route: an HTTP status plus a CBOR `ApiError`
/// body.
type ApiErrorResponse = Custom<(ContentType, Vec<u8>)>;

/// Build a structured API error response: an HTTP status plus a CBOR `ApiError`
/// body (machine-readable `code`, human-readable `message` naming the failed
/// step). Every API route answers failures with this — never a bare status and
/// never HTML, so clients always get data they can act on.
fn api_error(
    status: Status,
    code: liblinkkeys::generated::types::ApiErrorCode,
    message: &str,
) -> ApiErrorResponse {
    let body = liblinkkeys::generated::encode_api_error(&liblinkkeys::generated::types::ApiError {
        code,
        message: message.to_string(),
    })
    // An ApiError holds only an enum and text, which always have a wire form.
    .expect("ApiError always encodes");
    Custom(status, cbor_response(body))
}

/// The body of a CBOR API reply, or the internal API error when the reply
/// value has no wire form.
// The Err side is the routes' own error type, which they return as is.
#[allow(clippy::result_large_err)]
fn encoded_api_body(
    encoded: Result<Vec<u8>, liblinkkeys::generated::CsilCborError>,
) -> Result<Vec<u8>, ApiErrorResponse> {
    encoded.map_err(|e| {
        log::error!("encoding API reply failed: {e}");
        api_error(
            Status::InternalServerError,
            liblinkkeys::generated::types::ApiErrorCode::Internal,
            "The reply could not be encoded.",
        )
    })
}

/// True for paths that are API surfaces: machine callers that must receive
/// structured CBOR answers. Everything else is the built-in browser UI, whose
/// convenience HTML pages are fine for people but never for API clients.
fn is_api_path(path: &str) -> bool {
    path.starts_with("/rp/")
        || path.starts_with("/csil/")
        || path == "/hello"
        || path == "/healthcheck"
        || path == "/readiness"
}

/// Default catcher: no failure may fall through to Rocket's built-in HTML
/// error page on an API path. API surfaces answer a CBOR `ApiError`; a browser
/// GET of a page goes to the browser app's error page; anything else (assets,
/// other methods) gets the plain status text. Every 5xx that reaches here is
/// logged — routes log their specific cause at the failure site, this is the
/// backstop for paths that don't.
#[rocket::catch(default)]
fn default_catcher(
    status: Status,
    req: &rocket::Request<'_>,
) -> rocket::Either<ApiErrorResponse, Redirect> {
    use liblinkkeys::generated::types::ApiErrorCode;
    if status.code >= 500 {
        log::error!(
            "HTTP {} answered for {} {}",
            status.code,
            req.method(),
            req.uri().path()
        );
    }
    if is_api_path(req.uri().path().as_str()) {
        let (code, message) = match status.code {
            400 => (ApiErrorCode::BadRequest, "The request was malformed."),
            401 => (
                ApiErrorCode::Unauthorized,
                "Authentication is required: send a valid API key.",
            ),
            403 => (ApiErrorCode::Forbidden, "The caller may not do this."),
            404 => (ApiErrorCode::NotFound, "No such resource."),
            422 => (
                ApiErrorCode::BadRequest,
                "The request body could not be parsed.",
            ),
            _ => (
                ApiErrorCode::Internal,
                "The server hit an unexpected error; the cause is in its logs.",
            ),
        };
        rocket::Either::Left(api_error(status, code, message))
    } else if req.method() == rocket::http::Method::Get
        && !req.uri().path().as_str().starts_with("/_linkkeys/")
    {
        // The browser app is the only HTML surface: send a person to its
        // error page. A missing asset keeps its plain status.
        let reason = match status.code {
            404 => "not_found",
            401 | 403 => "forbidden",
            400..=499 => "bad_request",
            _ => "internal",
        };
        rocket::Either::Right(Redirect::to(format!("/app/error?reason={reason}")))
    } else {
        rocket::Either::Left(Custom(
            status,
            (
                ContentType::Plain,
                status.reason().unwrap_or("error").as_bytes().to_vec(),
            ),
        ))
    }
}

/// Why a login finalize failed. Each variant carries enough to serve all three
/// error surfaces: a machine-readable `ApiErrorCode` for API clients, a
/// user-facing message for the browser consent flow, and a server-side log line
/// naming the failed step (details stay out of client responses).
#[derive(Debug)]
pub enum FinalizeError {
    /// The single-use login request nonce is already burned.
    AlreadyUsed,
    /// The account or browser session stopped being valid during key lookup.
    AuthenticationLost,
    /// The API caller stopped being active or authorized during key lookup.
    ApiAuthorizationLost,
    /// The RP's keys could not be fetched or pinned (DNS/TCP/pin failure).
    RpKeyFetch(String),
    /// The RP's keys were fetched but no trusted (vouched) encryption key
    /// remained — the incident class the vouch-tag break caused.
    RpEncryptKeyUntrusted,
    /// Signing the consent grant or assertion, or sealing the token, failed.
    Signing(String),
    /// Persisting the consent grant failed.
    Storage(String),
    /// An app access policy blocks this account from the relying party.
    AppAccessDenied(liblinkkeys::generated::types::AppAccessDenial),
    /// The sign-in used a saved approval, and that approval was revoked,
    /// expired, or replaced by a new decision before the sign-in ended. The
    /// device path answers this with the typed `consent_required` refusal.
    SavedApprovalLost,
    /// A device sign-in, and the device was revoked (or the account can no
    /// longer use it) while the sign-in ran. The device path answers with
    /// the same error as a device that is not enrolled.
    DeviceLost(liblinkkeys::generated::services::ServiceError),
}

impl FinalizeError {
    fn code(&self) -> liblinkkeys::generated::types::ApiErrorCode {
        use liblinkkeys::generated::types::ApiErrorCode;
        match self {
            FinalizeError::AlreadyUsed => ApiErrorCode::RequestAlreadyUsed,
            FinalizeError::AuthenticationLost => ApiErrorCode::Forbidden,
            FinalizeError::ApiAuthorizationLost => ApiErrorCode::Forbidden,
            FinalizeError::RpKeyFetch(_) => ApiErrorCode::RpKeyFetchFailed,
            FinalizeError::RpEncryptKeyUntrusted => ApiErrorCode::RpEncryptKeyUntrusted,
            FinalizeError::Signing(_) => ApiErrorCode::SigningFailed,
            FinalizeError::Storage(_) => ApiErrorCode::StorageFailed,
            FinalizeError::AppAccessDenied(_) => ApiErrorCode::Forbidden,
            FinalizeError::SavedApprovalLost => ApiErrorCode::Forbidden,
            FinalizeError::DeviceLost(_) => ApiErrorCode::Forbidden,
        }
    }

    fn http_status(&self) -> Status {
        match self {
            FinalizeError::AlreadyUsed => Status::Conflict,
            FinalizeError::AuthenticationLost => Status::Forbidden,
            FinalizeError::ApiAuthorizationLost => Status::Forbidden,
            FinalizeError::AppAccessDenied(_) => Status::Forbidden,
            FinalizeError::SavedApprovalLost => Status::Forbidden,
            FinalizeError::DeviceLost(_) => Status::Forbidden,
            // The RP side is unreachable/untrustworthy, not this server.
            FinalizeError::RpKeyFetch(_) | FinalizeError::RpEncryptKeyUntrusted => {
                Status::BadGateway
            }
            FinalizeError::Signing(_) | FinalizeError::Storage(_) => Status::InternalServerError,
        }
    }

    /// What the person at the consent screen (or an API client relaying to one)
    /// should read: states the failed step and who can act on it.
    fn user_message(&self, relying_party: &str) -> String {
        match self {
            FinalizeError::AlreadyUsed => {
                "This login request has already been used. Please start a new login.".to_string()
            }
            FinalizeError::AuthenticationLost => {
                "Your sign-in changed while LinkKeys checked the application. Sign in again."
                    .to_string()
            }
            FinalizeError::ApiAuthorizationLost => {
                "The API caller is no longer authorized. Start the request again.".to_string()
            }
            FinalizeError::RpKeyFetch(_) => format!(
                "Could not fetch {relying_party}'s keys. Its operator should check its \
                 DNS records and endpoint."
            ),
            FinalizeError::RpEncryptKeyUntrusted => format!(
                "{relying_party} has no trusted encryption key. Its operator should \
                 re-vouch it (`linkkeys domain re-vouch`)."
            ),
            FinalizeError::Signing(_) => {
                "Signing the login failed on this server. Contact its operator.".to_string()
            }
            FinalizeError::Storage(_) => {
                "Storing the consent grant failed on this server. Contact its operator.".to_string()
            }
            FinalizeError::AppAccessDenied(denial) => {
                crate::services::app_access::denial_error(denial).message
            }
            FinalizeError::SavedApprovalLost => SAVED_APPROVAL_LOST.to_string(),
            FinalizeError::DeviceLost(error) => error.message.clone(),
        }
    }

    /// Log the failure server-side with the failed step and the peer domain.
    /// Client-caused errors log at warn; server/peer faults at error.
    fn log(&self, relying_party: &str) {
        match self {
            FinalizeError::AlreadyUsed => {
                log::warn!("finalize for {relying_party}: login request nonce already used")
            }
            FinalizeError::AuthenticationLost => {
                log::warn!("finalize for {relying_party}: account or session no longer active")
            }
            FinalizeError::ApiAuthorizationLost => {
                log::warn!("finalize for {relying_party}: API caller no longer authorized")
            }
            FinalizeError::RpKeyFetch(cause) => {
                log::error!("finalize for {relying_party}: RP key fetch failed: {cause}")
            }
            FinalizeError::RpEncryptKeyUntrusted => log::error!(
                "finalize for {relying_party}: no trusted encryption key among its \
                 fetched keys (vouch missing or not verifying — its operator must re-vouch)"
            ),
            FinalizeError::Signing(cause) => {
                log::error!("finalize for {relying_party}: signing failed: {cause}")
            }
            FinalizeError::Storage(cause) => {
                log::error!("finalize for {relying_party}: consent-grant store failed: {cause}")
            }
            FinalizeError::AppAccessDenied(_) => {
                log::warn!("finalize for {relying_party}: blocked by an app access policy")
            }
            FinalizeError::SavedApprovalLost => log::warn!(
                "finalize for {relying_party}: the saved approval was revoked, expired or \
                 replaced during the sign-in"
            ),
            FinalizeError::DeviceLost(_) => {
                log::warn!("finalize for {relying_party}: the device is no longer valid")
            }
        }
    }
}

/// Encode a list of CSIL `DomainClaim`s for opaque storage (the consent grant's
/// recorded "offered claims"). The generated codec emits one encode/decode per
/// record type, not for `Vec<T>`, so the list container is a plain CBOR array
/// whose elements are each claim's canonical codec bytes. Symmetric with
/// [`decode_domain_claim_list`].
fn encode_domain_claim_list(
    claims: &[liblinkkeys::generated::types::DomainClaim],
) -> Result<Vec<u8>, liblinkkeys::generated::CsilCborError> {
    let encoded: Vec<Vec<u8>> = claims
        .iter()
        .map(liblinkkeys::generated::encode_domain_claim)
        .collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    ciborium::ser::into_writer(&encoded, &mut out)
        .expect("CBOR serialization of byte-string array cannot fail");
    Ok(out)
}

fn db_err_to_status(e: diesel::result::Error) -> Status {
    match e {
        diesel::result::Error::NotFound => Status::NotFound,
        _ => Status::InternalServerError,
    }
}

/// Log the cause of an internal failure and return the 500 status. Use in
/// `map_err`/`ok_or_else` at every site that collapses an error to a 5xx, so
/// the cause always lands in the server log (it never reaches the client).
pub(crate) fn internal_error(step: &str, cause: impl std::fmt::Display) -> Status {
    log::error!("{step} failed: {cause}");
    Status::InternalServerError
}

/// Same as [`internal_error`] for upstream/peer failures: log the cause and
/// return 502. The peer (or its operator) is the actionable party.
pub(crate) fn bad_gateway(step: &str, cause: impl std::fmt::Display) -> Status {
    log::error!("{step} failed: {cause}");
    Status::BadGateway
}

/// Choose a random active *signing* key. Encryption keys (X25519) are excluded:
/// their algorithm is not a `SigningAlgorithm`, so signing with one fails (and
/// once a domain has an encryption key, an unfiltered random pick would
/// intermittently 500). Returns `None` when the domain has no active signing
/// key. Shared by every signing path so the filter can't be forgotten in one.
pub fn pick_active_signing_key(
    domain_keys: &[crate::db::models::DomainKey],
) -> Option<&crate::db::models::DomainKey> {
    let signing: Vec<&crate::db::models::DomainKey> = domain_keys
        .iter()
        .filter(|k| k.key_usage == "sign")
        .collect();
    if signing.is_empty() {
        return None;
    }
    Some(signing[rand::thread_rng().gen_range(0..signing.len())])
}

/// The subject an assertion/claim is issued FOR. Per the trust model
/// (docs/claim-trust-verification.md) this is ALWAYS the account UUID: profiles
/// are presentation override sets, not separate cryptographic subjects, so they
/// never become the subject. Unlinkable personas are separate accounts, not
/// profiles. Kept as a function so the single source of truth is documented and
/// any future per-presentation re-binding lives in one place.
fn resolve_subject_profile(_pool: &DbPool, account_id: &str) -> String {
    account_id.to_string()
}

/// Sign an identity assertion for the given user with a randomly chosen active
/// signing key. `authorized_claims` is the consented claim-type set the assertion
/// carries; `get-user-info` scopes its release to exactly this set. The assertion
/// subject is the user's presentable profile (never the root anchor).
fn sign_assertion_for_user(
    pool: &DbPool,
    user: &crate::db::models::User,
    audience: &str,
    nonce: &str,
    authorized_claims: Vec<String>,
    application: liblinkkeys::generated::types::ApplicationRef,
) -> Result<String, Status> {
    let domain_keys = pool
        .list_active_domain_keys()
        .map_err(|e| internal_error("assertion signing: listing domain keys", e))?;
    let dk = pick_active_signing_key(&domain_keys)
        .ok_or_else(|| internal_error("assertion signing", "no active signing key"))?;

    let passphrase = env::var("DOMAIN_KEY_PASSPHRASE")
        .map_err(|_| internal_error("assertion signing", "DOMAIN_KEY_PASSPHRASE not set"))?;
    let sk_bytes =
        liblinkkeys::crypto::decrypt_private_key(&dk.private_key_encrypted, passphrase.as_bytes())
            .map_err(|e| internal_error("assertion signing: decrypting domain key", e))?;

    let algorithm =
        crate::conversions::stored_signing_algorithm(&dk.algorithm).ok_or_else(|| {
            internal_error(
                "assertion signing",
                format!("unsupported algorithm {}", dk.algorithm),
            )
        })?;

    let subject = resolve_subject_profile(pool, &user.id);
    let assertion = liblinkkeys::assertions::build_assertion(
        &subject,
        &get_domain_name(),
        audience,
        nonce,
        Some(&user.display_name),
        300, // 5 minute TTL
        authorized_claims,
        application,
    );

    let signed = liblinkkeys::assertions::sign_assertion(&assertion, &dk.id, algorithm, &sk_bytes)
        .map_err(|e| internal_error("assertion signing", format!("{e:?}")))?;

    liblinkkeys::encoding::assertion_to_url_param(&signed)
        .map_err(|e| internal_error("assertion signing: encoding token", format!("{e:?}")))
}

/// Lifetime of a newly issued consent grant, from `CONSENT_GRANT_TTL_SECONDS`
/// (default one year). Re-consent happens automatically once a grant expires.
pub(super) fn consent_ttl_seconds() -> i64 {
    env::var("CONSENT_GRANT_TTL_SECONDS")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_CONSENT_TTL_SECONDS)
}

/// Home-domain claim-release policy for an audience, from the `release_policies`
/// table: rows for that audience plus the global `*` defaults. Forced rows are
/// shown to the user but cannot be toggled; deny wins over allow. The table is
/// seeded on first boot from the deprecated `CONSENT_FORCED_ALLOW` /
/// `CONSENT_FORCED_DENY` env vars (see `DbPool::seed_default_policies`).
pub(super) fn domain_policy_for(pool: &DbPool, audience: &str) -> Result<DomainPolicy, ()> {
    // Fail CLOSED: `forced_deny` is a security control. If the policy can't be
    // loaded, do NOT fall back to an empty (allow-everything) policy — propagate
    // the error so the caller aborts rather than releasing claims an admin denied.
    let rows = pool
        .list_release_policies_for_audience(audience)
        .map_err(|e| log::error!("release policy load failed for {}: {}", audience, e))?;
    let mut forced_allow = Vec::new();
    let mut forced_deny = Vec::new();
    for r in rows {
        match r.disposition.as_str() {
            "forced_allow" => forced_allow.push(r.claim_type),
            "forced_deny" => forced_deny.push(r.claim_type),
            other => log::warn!("release_policies: unknown disposition {:?}", other),
        }
    }
    Ok(DomainPolicy {
        forced_allow,
        forced_deny,
    })
}

/// The claim types an RP requested (required ∪ optional), as a flat list.
pub(super) fn requested_types(req: &ClaimRequest) -> Vec<String> {
    req.required
        .iter()
        .chain(req.optional.iter())
        .map(|r| r.claim_type.clone())
        .collect()
}

/// True when every required claim is approved for this assertion. A forced
/// deny is not coverage: normal SSO must reopen consent instead of treating a
/// policy-denied required claim as approved.
pub(super) fn all_required_authorized(req: &ClaimRequest, authorized: &[String]) -> bool {
    use std::collections::BTreeSet;
    let granted: BTreeSet<&str> = authorized.iter().map(String::as_str).collect();
    req.required
        .iter()
        .all(|claim| granted.contains(claim.claim_type.as_str()))
}

/// First required claim that would be authorized for release but has no concrete
/// active value. Authorizing a type without a value produces an empty userinfo
/// response for that type, which pushes the failure to the RP. Use this to keep
/// the user on the IDP surface where they can fill in the missing value.
pub(super) fn first_authorized_required_without_value<'a>(
    pool: &DbPool,
    user_id: &str,
    req: &'a ClaimRequest,
    authorized: &[String],
) -> Option<&'a str> {
    use std::collections::BTreeSet;
    let granted: BTreeSet<&str> = authorized.iter().map(String::as_str).collect();
    let active: BTreeSet<String> = usable_claims(pool, user_id, req)
        .into_iter()
        .map(|c| c.claim_type)
        .collect();
    req.required
        .iter()
        .map(|r| r.claim_type.as_str())
        .find(|ct| granted.contains(ct) && !active.contains(*ct))
}

pub(super) fn filter_authorized_to_active_values(
    pool: &DbPool,
    user_id: &str,
    authorized: &[String],
) -> Result<Vec<String>, ()> {
    use std::collections::BTreeSet;
    let active: BTreeSet<String> = pool
        .list_active_claims(user_id)
        .map_err(|_| ())?
        .into_iter()
        .map(|c| c.claim_type)
        .collect();
    Ok(authorized
        .iter()
        .filter(|claim_type| active.contains(*claim_type))
        .cloned()
        .collect())
}

/// Decide whether a standing consent grant already covers everything `request`
/// asks for, so login can finish without showing the consent screen again.
/// Shared by the browser `/auth/authorize`
/// flow and the headless `/rp/authorize/validate` API so the two paths cannot
/// drift.
///
/// Returns `Some` (the claims to release, and the id of the saved approval
/// they come from) when a silent finalize would succeed:
/// the request is not a `claims_update`, the user has an active grant for the
/// application, the RP requests no claim type the user has not seen for this
/// audience (required or optional), the grant covers every required claim, no
/// newly forced claim would be released, and every authorized required claim
/// has a concrete active value (never a value-less release, which would just
/// push the failure to the RP). A request for no claims needs the grant too:
/// the first sign-in to an application always asks the user, and the answer
/// is `Some` with no claims after that. Returns `None` when no standing
/// coverage exists or any of the above checks fail — the caller must fall
/// back to showing consent.
pub(crate) fn silent_authorization(
    pool: &DbPool,
    policy: &DomainPolicy,
    user_id: &str,
    request: &AuthRequest,
) -> Option<SilentAuthorization> {
    if is_claims_update(request) {
        return None;
    }
    let prior = pool
        .find_active_consent_grant(user_id, &request.relying_party, request_app(request))
        .ok()
        .flatten()?;
    let Some(req) = request.requested_claims.as_ref() else {
        // Sign-in only. The grant is the user's earlier "yes" to this
        // application; it releases nothing.
        return Some(SilentAuthorization {
            grant_id: prior.id,
            claims: Vec::new(),
        });
    };
    // A claim the user has never been shown reopens consent once, even when
    // optional. Without this, an optional claim added after the first consent
    // is silently dropped forever.
    if !consent::newly_requested_claims(req, &prior.requested_types, policy).is_empty() {
        return None;
    }
    let prior_claims = prior.claim_types.as_slice();
    let authorized = compute_authorized_claims(req, prior_claims, policy);
    if !all_required_authorized(req, &authorized)
        || first_authorized_required_without_value(pool, user_id, req, &authorized).is_some()
    {
        return None;
    }
    // The stored grant holds only claims that had a value when the user
    // consented. Compare against the same filtered set, or a forced-allow
    // claim the user has no value for reopens consent on every sign-in.
    // A claim that gains a value later is still new, so consent reopens then.
    let active = filter_authorized_to_active_values(pool, user_id, &authorized).ok()?;
    if active
        .iter()
        .any(|claim_type| !prior.claim_types.contains(claim_type))
    {
        return None;
    }
    Some(SilentAuthorization {
        grant_id: prior.id,
        claims: active,
    })
}

/// The answer of [`silent_authorization`].
pub(crate) struct SilentAuthorization {
    /// The id of the saved approval that the claims come from. Finalize
    /// renews or checks only this approval: if it is gone, the sign-in fails.
    pub(crate) grant_id: String,
    /// The claims to release.
    pub(crate) claims: Vec<String>,
}

/// The requested claim types `user_id` has not seen for this audience, for a
/// consent UI to mark as new. `None` on first consent (no prior grant), when
/// nothing is new, or on a lookup failure.
fn newly_requested_for_user(
    pool: &DbPool,
    policy: &DomainPolicy,
    user_id: &str,
    request: &AuthRequest,
) -> Option<Vec<String>> {
    let req = request.requested_claims.as_ref()?;
    let prior = pool
        .find_active_consent_grant(user_id, &request.relying_party, request_app(request))
        .ok()
        .flatten()?;
    let new = consent::newly_requested_claims(req, &prior.requested_types, policy);
    (!new.is_empty()).then_some(new)
}

/// The application of a request's relying party, the key of its standing
/// consent.
pub(crate) fn request_app(
    request: &AuthRequest,
) -> Option<&liblinkkeys::generated::types::ApplicationRef> {
    Some(&request.application.application)
}

/// Reconstruct the protocol `ConsentGrant` from a stored row for the consent
/// screen (only `claim_types` drives pre-checking).
fn prior_grant_object(row: &crate::db::models::ConsentGrantRow) -> ConsentGrant {
    let application = match (&row.app_subject_user_id, &row.app_application_id) {
        (Some(subject_user_id), Some(application_id)) => {
            Some(liblinkkeys::generated::types::ApplicationRef {
                subject_user_id: subject_user_id.clone(),
                subject_domain: row.audience.clone(),
                application_id: application_id.clone(),
            })
        }
        _ => None,
    };
    ConsentGrant {
        application,
        grant_id: row.id.clone(),
        user_id: row.user_id.clone(),
        subject_domain: row.subject_domain.clone(),
        audience: row.audience.clone(),
        claim_types: row.claim_types.clone(),
        issued_at: row.issued_at,
        expires_at: row.expires_at,
        revoked_at: row.revoked_at,
    }
}

/// The active claims of `user_id` that can satisfy `req`. A claim of a type
/// that the app requires this domain to verify counts only when this domain
/// signed it. A value signed only by another domain counts as missing. The RP
/// checks the signatures again (`Rp/userinfo-fetch`).
fn usable_claims(pool: &DbPool, user_id: &str, req: &ClaimRequest) -> Vec<Claim> {
    let home_types = home_verified_types(req);
    let our_domain = get_domain_name();
    pool.list_active_claims(user_id)
        .map(|c| c.iter().map(Into::into).collect::<Vec<Claim>>())
        .unwrap_or_default()
        .into_iter()
        .filter(|claim| {
            !home_types.contains(claim.claim_type.as_str())
                || claim.signatures.iter().any(|sig| sig.domain == our_domain)
        })
        .collect()
}

/// The requested claim types (required or optional) that the app requires
/// the user's home domain to verify.
fn home_verified_types(req: &ClaimRequest) -> std::collections::BTreeSet<&str> {
    req.required
        .iter()
        .chain(req.optional.iter())
        .filter(|c| {
            c.verified_by == Some(liblinkkeys::generated::types::VerifyingParty::HomeDomain)
        })
        .map(|c| c.claim_type.as_str())
        .collect()
}

/// Build the consent screen for (user, request) under the current policy:
/// resolves the user's available claims and any prior standing grant for the
/// requesting `audience` and `application`.
pub(super) fn build_consent_screen(
    pool: &DbPool,
    user_id: &str,
    audience: &str,
    application: Option<&liblinkkeys::generated::types::ApplicationRef>,
    req: &ClaimRequest,
    policy: &DomainPolicy,
) -> ConsentScreen {
    let available = usable_claims(pool, user_id, req);
    let prior = pool
        .find_active_consent_grant(user_id, audience, application)
        .ok()
        .flatten();
    let prior_obj = prior.as_ref().map(prior_grant_object);
    let mut screen = resolve_consent_screen(
        req,
        &available,
        prior_obj.as_ref(),
        prior.as_ref().map(|row| row.requested_types.as_slice()),
        policy,
    );

    // Fold in the user's standing release preferences (claims they chose to
    // pre-share with this audience or with any domain). These rows arrive
    // pre-checked — the user still confirms, but with zero friction. Locked
    // (policy-forced) rows are left untouched.
    let standing = pool
        .list_user_release_allows(user_id, audience)
        .unwrap_or_default();
    let allow: std::collections::BTreeSet<&str> = standing.iter().map(String::as_str).collect();
    for row in &mut screen.rows {
        if row.policy == consent::PolicyDisposition::User && allow.contains(row.claim_type.as_str())
        {
            row.previously_granted = true;
        }
    }
    screen
}

/// Sign a consent grant for the user with **all** active domain signing keys
/// (mirroring claim signing: multiple keys give rotation resilience while the
/// verification quorum needs only one valid signature per domain).
#[allow(clippy::too_many_arguments)]
pub(super) fn sign_consent_grant_for_user(
    pool: &DbPool,
    grant_id: &str,
    user_id: &str,
    audience: &str,
    application: Option<&liblinkkeys::generated::types::ApplicationRef>,
    claim_types: &[String],
    issued_at: time::OffsetDateTime,
    expires_at: time::OffsetDateTime,
) -> Result<liblinkkeys::generated::types::SignedConsentGrant, Status> {
    let domain = get_domain_name();
    let domain_keys = pool
        .list_active_domain_keys()
        .map_err(|e| internal_error("consent grant signing: listing domain keys", e))?;
    let passphrase = env::var("DOMAIN_KEY_PASSPHRASE")
        .map_err(|_| internal_error("consent grant signing", "DOMAIN_KEY_PASSPHRASE not set"))?;

    // Own the decrypted private keys so the borrowed signers can reference them.
    let mut materials: Vec<(
        String,
        liblinkkeys::crypto::SigningAlgorithm,
        zeroize::Zeroizing<Vec<u8>>,
    )> = Vec::new();
    for dk in domain_keys.iter().filter(|k| k.key_usage == "sign") {
        let Some(algorithm) = crate::conversions::stored_signing_algorithm(&dk.algorithm) else {
            continue;
        };
        let sk = liblinkkeys::crypto::decrypt_private_key(
            &dk.private_key_encrypted,
            passphrase.as_bytes(),
        )
        .map_err(|e| internal_error("consent grant signing: decrypting domain key", e))?;
        materials.push((dk.id.clone(), algorithm, sk));
    }
    if materials.is_empty() {
        return Err(internal_error(
            "consent grant signing",
            "no usable signing key",
        ));
    }

    let signers: Vec<liblinkkeys::claims::ClaimSigner> = materials
        .iter()
        .map(|(key_id, algorithm, sk)| liblinkkeys::claims::ClaimSigner {
            domain: &domain,
            key_id,
            algorithm: *algorithm,
            private_key_bytes: sk,
        })
        .collect();

    let spec = consent::ConsentSpec {
        grant_id,
        user_id,
        subject_domain: &domain,
        audience,
        claim_types,
        issued_at,
        expires_at,
        application,
    };
    consent::sign_consent(&spec, &signers)
        .map_err(|e| internal_error("consent grant signing", format!("{e:?}")))
}

/// Verify a token and check that the audience matches the expected value.
fn verify_token_with_audience(
    pool: &DbPool,
    token_param: &str,
    expected_audience: Option<&str>,
) -> Result<liblinkkeys::generated::types::IdentityAssertion, Status> {
    let signed = liblinkkeys::encoding::assertion_from_url_param(token_param)
        .map_err(|_| Status::BadRequest)?;

    let domain_keys = pool
        .list_active_domain_keys()
        .map_err(|e| internal_error("token verification: listing domain keys", e))?;
    let csil_keys: Vec<DomainPublicKey> = domain_keys.iter().map(Into::into).collect();

    let assertion = liblinkkeys::assertions::verify_assertion(&signed, &csil_keys)
        .map_err(|_| Status::Unauthorized)?;

    if let Some(expected) = expected_audience {
        if assertion.audience != expected {
            return Err(Status::Unauthorized);
        }
    }

    Ok(assertion)
}

// -- Landing page --

/// The browser app is the only HTML surface; the bare origin opens it.
#[rocket::get("/")]
fn index() -> Redirect {
    Redirect::found("/app")
}

#[rocket::get("/healthcheck")]
fn healthcheck() -> (ContentType, Vec<u8>) {
    let resp = CheckResultResponse { result: true };
    let mut out = Vec::new();
    ciborium::ser::into_writer(&resp, &mut out).expect("CBOR serialization cannot fail for bool");
    cbor_response(out)
}

#[rocket::get("/readiness")]
fn readiness(ready: &State<Arc<AtomicBool>>) -> Result<(ContentType, Vec<u8>), Status> {
    if ready.load(Ordering::SeqCst) {
        let resp = CheckResultResponse { result: true };
        let mut out = Vec::new();
        ciborium::ser::into_writer(&resp, &mut out)
            .map_err(|e| internal_error("readiness: encoding response", e))?;
        Ok(cbor_response(out))
    } else {
        Err(Status::ServiceUnavailable)
    }
}

// -- Hello --

#[rocket::post("/hello", data = "<body>")]
#[allow(clippy::result_large_err)]
fn hello_post(body: Vec<u8>) -> Result<(ContentType, Vec<u8>), ApiErrorResponse> {
    let request: HelloRequest = if body.is_empty() {
        HelloRequest { name: None }
    } else {
        ciborium::de::from_reader(&body[..]).map_err(|e| {
            api_error(
                Status::BadRequest,
                liblinkkeys::generated::types::ApiErrorCode::BadRequest,
                &format!("Invalid CBOR: {}", e),
            )
        })?
    };

    let handler = HelloHandler;
    let greeting = handler.hello(request.name);

    let resp = HelloResponse { greeting };
    let mut out = Vec::new();
    ciborium::ser::into_writer(&resp, &mut out).map_err(|e| {
        api_error(
            Status::InternalServerError,
            liblinkkeys::generated::types::ApiErrorCode::Internal,
            &format!("hello: encoding response failed: {}", e),
        )
    })?;
    Ok(cbor_response(out))
}

#[rocket::get("/hello")]
fn hello_get() -> Result<(ContentType, Vec<u8>), Status> {
    let handler = HelloHandler;
    let greeting = handler.hello(None);

    let resp = HelloResponse { greeting };
    let mut out = Vec::new();
    ciborium::ser::into_writer(&resp, &mut out)
        .map_err(|e| internal_error("hello: encoding response", e))?;
    Ok(cbor_response(out))
}

// Server-to-server key, handshake, and userinfo retrieval is TCP CSIL-RPC only.
// The former `/v1alpha/{domain-keys,users/<id>/keys,handshake,userinfo}` HTTP
// routes are removed: HTTPS is the browser transport, never a peer transport.

// -- Auth: browser-app authorization completion --

/// Store the claim values that the user typed on the browser app's consent
/// screen, then return the authorized claim types that the user now holds.
///
/// WHY: an RP can request a claim that the user does not have yet. The
/// consent screen lets the user enter that value in the same step. Both
/// `BrowserAuthorization/complete` and `BrowserAuthorization/complete-local-rp`
/// call this helper, so the two flows apply the same rules:
/// - Only values for claim types that the RP requested AND the user
///   authorized are kept. Other submitted values are ignored.
/// - Each value goes through `self_service::set_my_claim`, so the domain's
///   claim policy applies exactly as it does for `Account/set-my-claim`.
/// - A value that needs verification or admin approval fails the request,
///   because the claim cannot be released yet.
/// - A required, authorized claim that still has no active value fails the
///   request.
pub(super) fn store_inline_claim_values(
    pool: &DbPool,
    user_id: &str,
    req: &ClaimRequest,
    authorized: &[String],
    claim_type_to_set: &[String],
    claim_value_to_set: &[String],
) -> Result<Vec<String>, String> {
    use std::collections::{BTreeMap, BTreeSet};

    if claim_type_to_set.len() != claim_value_to_set.len() {
        return Err("The submitted claim names and values do not match.".to_string());
    }

    let requested: BTreeSet<&str> = req
        .required
        .iter()
        .chain(req.optional.iter())
        .map(|r| r.claim_type.as_str())
        .collect();
    let authorized_set: BTreeSet<&str> = authorized.iter().map(String::as_str).collect();
    let required: BTreeSet<&str> = req.required.iter().map(|r| r.claim_type.as_str()).collect();

    let mut submitted: BTreeMap<&str, &str> = BTreeMap::new();
    for (claim_type, value) in claim_type_to_set.iter().zip(claim_value_to_set.iter()) {
        let claim_type = claim_type.as_str();
        let value = value.trim();
        if value.is_empty()
            || !requested.contains(claim_type)
            || !authorized_set.contains(claim_type)
        {
            continue;
        }
        submitted.insert(claim_type, value);
    }

    for (claim_type, value) in submitted {
        match self_service::set_my_claim(pool, user_id, claim_type, value.as_bytes()) {
            Ok(SetOutcome::Signed | SetOutcome::StoredUnsigned) => {}
            Ok(SetOutcome::VerificationRequired) => {
                return Err(format!(
                    "{} needs to be verified before it can be shared.",
                    claim_type
                ));
            }
            Ok(SetOutcome::Queued) => {
                return Err(format!(
                    "{} was sent for approval and cannot be shared yet.",
                    claim_type
                ));
            }
            Err(e) => return Err(e.message),
        }
    }

    let active: BTreeSet<String> = pool
        .list_active_claims(user_id)
        .map_err(|_| "Could not load your claims. Please try again.".to_string())?
        .into_iter()
        .map(|c| c.claim_type)
        .collect();
    for claim_type in required {
        if authorized_set.contains(claim_type) && !active.contains(claim_type) {
            return Err(format!("Add a value for {} before sharing it.", claim_type));
        }
    }

    Ok(authorized
        .iter()
        .filter(|claim_type| active.contains(*claim_type))
        .cloned()
        .collect())
}

/// The authentication evidence a browser session carries.
pub(super) fn session_evidence(
    session: &crate::db::models::BrowserSession,
) -> Result<
    crate::services::auth::AuthenticationEvidence,
    liblinkkeys::generated::services::ServiceError,
> {
    Ok(crate::services::auth::AuthenticationEvidence {
        method_types: session
            .authentication_methods
            .split(',')
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect(),
        authenticated_at: session.authenticated_at,
    })
}

/// The consent-screen rows for `claim_request` to `audience` (and its
/// `application`, when the request names one), as the browser app renders them.
pub(super) fn consent_claims(
    pool: &DbPool,
    user_id: &str,
    audience: &str,
    application: Option<&liblinkkeys::generated::types::ApplicationRef>,
    claim_request: &ClaimRequest,
    policy: &DomainPolicy,
) -> Vec<liblinkkeys::generated::types::BrowserConsentClaim> {
    use liblinkkeys::consent::PolicyDisposition;
    use liblinkkeys::generated::types::BrowserConsentClaim;
    use liblinkkeys::generated::types::ConsentRowPolicy;
    let home_types = home_verified_types(claim_request);
    build_consent_screen(pool, user_id, audience, application, claim_request, policy)
        .rows
        .into_iter()
        .map(|row| {
            let default_granted = row.default_granted();
            let label = pool
                .resolved_label(&row.claim_type, "en-US")
                .map(|value| value.0)
                .unwrap_or_else(|_| row.claim_type.clone());
            let claim_policy = pool.find_claim_policy(&row.claim_type).ok().flatten();
            let max_bytes = claim_policy.as_ref().map_or(0, |policy| policy.max_bytes);
            let requires_approval = claim_policy
                .as_ref()
                .is_some_and(|policy| policy.requires_approval);
            let user_settable = claim_policy.as_ref().is_some_and(|policy| {
                policy.user_settable
                    && policy.signing_rule != "verified"
                    && !policy.requires_approval
                    && matches!(policy.set_rule.as_str(), "user_self" | "idp_on_request")
                    && matches!(
                        policy.value_type.as_str(),
                        "text" | "string" | "email" | "date" | "datetime" | "int" | "bool"
                    )
            });
            let home_verified = home_types.contains(row.claim_type.as_str());
            BrowserConsentClaim {
                home_verified: home_verified.then_some(true),
                user_settable,
                claim_type: row.claim_type,
                label,
                datatype: row.datatype,
                max_bytes,
                requires_approval,
                newly_requested: row.newly_requested.then_some(true),
                required: row.required,
                available: row.available,
                default_granted,
                policy: match row.policy {
                    PolicyDisposition::User => ConsentRowPolicy::User,
                    PolicyDisposition::ForcedAllow => ConsentRowPolicy::ForcedAllow,
                    PolicyDisposition::ForcedDeny => ConsentRowPolicy::ForcedDeny,
                },
            }
        })
        .collect()
}

async fn inspect_browser_authorization(
    pool: &DbPool,
    net: &Net,
    user: &crate::db::models::User,
    session: &crate::db::models::BrowserSession,
    signed_request: &str,
) -> Result<
    liblinkkeys::generated::types::BrowserAuthorizationInspectResponse,
    liblinkkeys::generated::services::ServiceError,
> {
    use liblinkkeys::generated::services::ServiceError;

    let request = validate_signed_request(pool, net, signed_request)
        .await
        .map_err(|error| ServiceError {
            code: 400,
            message: error.user_message().to_string(),
        })?;
    if !user.is_active || user.is_admin_account {
        return Err(ServiceError {
            code: 403,
            message: "This account cannot sign in to applications".to_string(),
        });
    }
    if let Some(denial) =
        crate::services::app_access::denial_for(pool, &user.id, Some(&request.relying_party))?
    {
        return Ok(
            liblinkkeys::generated::types::BrowserAuthorizationInspectResponse {
                relying_party: request.relying_party,
                claims: Vec::new(),
                request_reason: None,
                already_consented: None,
                authorized_claims: None,
                access_denied: Some(denial),
                application: None,
                callback_host: None,
                return_host: None,
            },
        );
    }
    let requirement = crate::services::auth::resolve_assurance_requirement(
        request.authentication_requirements.as_ref(),
        1,
    )
    .map_err(|_| ServiceError {
        code: 400,
        message: "The authentication assurance request is invalid".to_string(),
    })?;
    let evidence = session_evidence(session)?;
    if !crate::services::auth::evidence_satisfies(&evidence, requirement) {
        return Err(ServiceError {
            code: 403,
            message: "Sign in again to meet the application's security requirement".to_string(),
        });
    }

    let mut already_consented = None;
    let mut authorized_claims = None;
    let policy = domain_policy_for(pool, &request.relying_party).map_err(|_| ServiceError {
        code: 500,
        message: "Could not load the release policy".to_string(),
    })?;
    // Also for a request with no claims: the first sign-in to an application
    // shows the consent page, and a saved approval makes the next ones silent.
    if let Some(silent) = silent_authorization(pool, &policy, &user.id, &request) {
        already_consented = Some(true);
        authorized_claims = Some(silent.claims);
    }
    let claims = if let Some(claim_request) = &request.requested_claims {
        consent_claims(
            pool,
            &user.id,
            &request.relying_party,
            request_app(&request),
            claim_request,
            &policy,
        )
    } else {
        Vec::new()
    };
    let callback_host = callback_host_outside_rp_domain(&request);
    let return_host = crate::services::callback_url::callback_host(&request.callback_url).ok();
    let max_display_chars = crate::config::display_name_max_chars();
    let mut application = request.application;
    application.display_name =
        liblinkkeys::display_text::for_display(&application.display_name, max_display_chars);
    let application = Some(application);
    Ok(
        liblinkkeys::generated::types::BrowserAuthorizationInspectResponse {
            relying_party: request.relying_party,
            claims,
            request_reason: request.flow_context.and_then(|value| value.request_reason),
            already_consented,
            authorized_claims,
            access_denied: None,
            application,
            callback_host,
            return_host,
        },
    )
}

async fn complete_browser_authorization(
    pool: &DbPool,
    net: &Net,
    nonces: &nonce_store::NonceStore,
    user: &crate::db::models::User,
    session: &crate::db::models::BrowserSession,
    request_value: liblinkkeys::generated::types::BrowserAuthorizationCompleteRequest,
) -> Result<
    liblinkkeys::generated::types::BrowserAuthorizationCompleteResponse,
    liblinkkeys::generated::services::ServiceError,
> {
    use liblinkkeys::generated::services::ServiceError;
    let request = validate_signed_request(pool, net, &request_value.signed_request)
        .await
        .map_err(|error| ServiceError {
            code: 400,
            message: error.user_message().to_string(),
        })?;
    // Signed-request validation can wait on the relying party's network. Check
    // the account and exact browser session again before any claim write.
    let fresh_user = pool.find_user_by_id(&user.id).map_err(|_| ServiceError {
        code: 403,
        message: "Authentication required".to_string(),
    })?;
    let session_is_valid = crate::services::browser_session::valid_digest_for_user(
        pool,
        &session.token_digest,
        &fresh_user.id,
    )
    .map_err(|_| ServiceError {
        code: 500,
        message: "Could not verify the browser session".to_string(),
    })?;
    if !fresh_user.is_active
        || fresh_user.purged_at.is_some()
        || fresh_user.is_admin_account
        || !session_is_valid
    {
        return Err(ServiceError {
            code: 403,
            message: "Authentication required".to_string(),
        });
    }
    // Before any claim write. Finalize checks again before it signs.
    if let Some(denial) =
        crate::services::app_access::denial_for(pool, &fresh_user.id, Some(&request.relying_party))?
    {
        return Err(crate::services::app_access::denial_error(&denial));
    }
    let requirement = crate::services::auth::resolve_assurance_requirement(
        request.authentication_requirements.as_ref(),
        1,
    )
    .map_err(|_| ServiceError {
        code: 400,
        message: "The authentication assurance request is invalid".to_string(),
    })?;
    let evidence = session_evidence(session)?;
    if !crate::services::auth::evidence_satisfies(&evidence, requirement) {
        return Err(ServiceError {
            code: 403,
            message: "Sign in again to meet the application's security requirement".to_string(),
        });
    }

    let policy = domain_policy_for(pool, &request.relying_party).map_err(|_| ServiceError {
        code: 500,
        message: "Could not load the release policy".to_string(),
    })?;
    let requested = request
        .requested_claims
        .as_ref()
        .map(requested_types)
        .unwrap_or_default();
    // A silent sign-in with no claims never changes what the user approved.
    // One with claims records the requested set of the application.
    let (authorized, approval) = if request_value.use_standing_grant == Some(true) {
        // Also for a request with no claims: the saved approval must exist.
        if !request_value.claim_types_to_set.is_empty()
            || !request_value.claim_values_to_set.is_empty()
        {
            return Err(ServiceError {
                code: 400,
                message: "A standing grant cannot set claim values".to_string(),
            });
        }
        let silent =
            silent_authorization(pool, &policy, &fresh_user.id, &request).ok_or_else(|| {
                ServiceError {
                    code: 400,
                    message: approval_renewal::NO_LONGER_COVERS.to_string(),
                }
            })?;
        let claims = if requested.is_empty() {
            RenewedClaims::KeepStored
        } else {
            RenewedClaims::FromRequest
        };
        (
            silent.claims,
            SavedApprovalUse::Renew {
                grant_id: silent.grant_id,
                claims,
            },
        )
    } else if let Some(claim_request) = &request.requested_claims {
        let policy_authorized =
            compute_authorized_claims(claim_request, &request_value.authorized_claims, &policy);
        let authorized = store_inline_claim_values(
            pool,
            &fresh_user.id,
            claim_request,
            &policy_authorized,
            &request_value.claim_types_to_set,
            &request_value.claim_values_to_set,
        )
        .map_err(|message| ServiceError { code: 400, message })?;
        (authorized, SavedApprovalUse::NewDecision)
    } else {
        (Vec::new(), SavedApprovalUse::NewDecision)
    };
    let redirect_url = finalize_login_url(LoginFinalization {
        pool,
        net,
        nonces,
        user: &fresh_user,
        browser_session_digest: Some(&session.token_digest),
        device: None,
        api_actor_id: None,
        api_credential_id: None,
        request: &request,
        authorized_claims: authorized,
        requested,
        approval,
    })
    .await
    .map_err(|error| ServiceError {
        code: error.http_status().code as i32,
        message: error.user_message(&request.relying_party),
    })?;
    Ok(liblinkkeys::generated::types::BrowserAuthorizationCompleteResponse { redirect_url })
}

/// Complete a login: burn the single-use request nonce, persist the consent
/// decision as a standing grant (when the RP requested anything), sign the
/// identity assertion carrying `authorized_claims`, encrypt it for the RP, and
/// produce the callback redirect. On failure returns a user-facing message for
/// the caller to render in its own page/form.
struct LoginFinalization<'a> {
    pool: &'a DbPool,
    net: &'a Net,
    nonces: &'a nonce_store::NonceStore,
    user: &'a crate::db::models::User,
    browser_session_digest: Option<&'a str>,
    /// The checked device proof of a device sign-in. Finalize checks again
    /// that the device is still enrolled, after the network wait.
    device: Option<&'a crate::services::device::DeviceAuth>,
    api_actor_id: Option<&'a str>,
    api_credential_id: Option<&'a str>,
    request: &'a AuthRequest,
    authorized_claims: Vec<String>,
    requested: Vec<String>,
    /// How the sign-in relates to the saved approval of the user for this
    /// application.
    approval: SavedApprovalUse,
}

/// How a sign-in relates to the saved approval (standing consent grant) of
/// the user for the application.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SavedApprovalUse {
    /// A new decision of the user (the consent page, or an app's own consent
    /// UI through the authorize API). It replaces the saved approval with a
    /// new one: new id, the claims of this decision, a new expiry.
    NewDecision,
    /// A silent sign-in from the saved approval `grant_id` (a browser sign-in
    /// with `use_standing_grant`, or a device sign-in with the standing
    /// `Renew`). That approval gets a new expiry and signature in place, with
    /// the same id. `claims` says which claim lists it keeps. If that
    /// approval is no longer active (revoked, expired, or replaced by a new
    /// decision of the user), the sign-in fails: its claims came from it.
    Renew {
        grant_id: String,
        claims: RenewedClaims,
    },
    /// A silent sign-in from the saved approval that leaves its expiry as it
    /// is: a device sign-in with the standing `KeepExpiry` (the setting
    /// `DEVICE_APPROVAL_RENEWAL_SECONDS` is 0). The approval `grant_id` is
    /// not written, but it must still be the active approval, and list every
    /// released claim, when the sign-in ends.
    UseOnly { grant_id: String },
}

/// The claim lists a renewal of the saved approval writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenewedClaims {
    /// Keep the stored approved and requested claims and the recorded
    /// offered terms. Every device sign-in, and a browser sign-in whose
    /// request asks for no claims: these never change what the user
    /// approved.
    KeepStored,
    /// Write the authorized and requested claims and the offered terms of
    /// this request. A browser sign-in whose request asks for claims: the
    /// approval follows the smaller set of the application, so a claim the
    /// application dropped and asks for again later is new, and the user is
    /// asked again.
    FromRequest,
}

/// Same as `finalize_login` but returns the callback redirect URL instead of a
/// `Redirect`, so the CBOR authorize API (driven by an app's own consent UI)
/// can hand the URL back to the browser. Burns the nonce + persists the consent
/// grant exactly once, here. Every failure is logged server-side with the
/// failed step and the relying party before it is returned.
async fn finalize_login_url(input: LoginFinalization<'_>) -> Result<String, FinalizeError> {
    let relying_party = input.request.relying_party.clone();
    let result = do_finalize_login_url(input).await;
    if let Err(e) = &result {
        e.log(&relying_party);
    }
    result
}

async fn do_finalize_login_url(input: LoginFinalization<'_>) -> Result<String, FinalizeError> {
    let LoginFinalization {
        pool,
        net,
        nonces,
        user,
        browser_session_digest,
        device,
        api_actor_id,
        api_credential_id,
        request,
        authorized_claims,
        requested,
        approval,
    } = input;
    // Fetch + trust-check the RP's encryption key FIRST: it is the only
    // network-fallible step, so it runs before any single-use state is burned.
    // A key-fetch or vouch failure leaves the login request retryable instead
    // of consuming it and turning the retry into a second, different error.
    let rp_enc_key = fetch_rp_encrypt_key(pool, net, &request.relying_party).await?;

    if let Some(actor_id) = api_actor_id {
        let actor = pool
            .find_user_by_id(actor_id)
            .map_err(|_| FinalizeError::ApiAuthorizationLost)?;
        let still_authorized = actor.is_active
            && actor.purged_at.is_none()
            && crate::services::authorization::user_has_permission(
                pool,
                &actor.id,
                crate::services::authorization::RELATION_API_ACCESS,
                "domain",
                &get_domain_name(),
            );
        if !still_authorized {
            return Err(FinalizeError::ApiAuthorizationLost);
        }
        let credential_is_active = api_credential_id.is_some_and(|credential_id| {
            pool.find_credentials_for_user(actor_id, crate::services::auth::CREDENTIAL_TYPE_API_KEY)
                .is_ok_and(|credentials| {
                    credentials
                        .iter()
                        .any(|credential| credential.id == credential_id)
                })
        });
        if !credential_is_active {
            return Err(FinalizeError::ApiAuthorizationLost);
        }
    }

    let fresh_user = pool
        .find_user_by_id(&user.id)
        .map_err(|_| FinalizeError::AuthenticationLost)?;
    if !fresh_user.is_active || fresh_user.purged_at.is_some() || fresh_user.is_admin_account {
        return Err(FinalizeError::AuthenticationLost);
    }
    if let Some(digest) = browser_session_digest {
        let session_is_valid =
            crate::services::browser_session::valid_digest_for_user(pool, digest, &fresh_user.id)
                .map_err(|_| FinalizeError::AuthenticationLost)?;
        if !session_is_valid {
            return Err(FinalizeError::AuthenticationLost);
        }
    }
    // The device can be revoked while the key fetch waits.
    if let Some(device) = device {
        crate::services::device::still_valid(pool, device).map_err(FinalizeError::DeviceLost)?;
    }
    // Every sign-in to a domain RP issues its assertion here, so this is the
    // check that cannot be skipped. It runs before the nonce burns.
    if let Some(denial) =
        crate::services::app_access::denial_for(pool, &fresh_user.id, Some(&request.relying_party))
            .map_err(|e| FinalizeError::Storage(format!("app access check: {}", e.message)))?
    {
        return Err(FinalizeError::AppAccessDenied(denial));
    }
    // The saved approval can be revoked or replaced while the key fetch
    // waits. Check it before the nonce burns, so this common case leaves the
    // login request retryable. The guarded write below is the real guard.
    let approval_key = ApprovalKey {
        user_id: &fresh_user.id,
        audience: &request.relying_party,
        application: request_app(request),
    };
    let request_offered = offered_terms(request)?;
    let renewal = |claims: &RenewedClaims| match claims {
        RenewedClaims::KeepStored => Renewal::KeepStored,
        RenewedClaims::FromRequest => Renewal::FromRequest {
            authorized: &authorized_claims,
            requested: &requested,
            offered: request_offered.as_deref(),
        },
    };
    match &approval {
        SavedApprovalUse::NewDecision => {}
        SavedApprovalUse::Renew { grant_id, claims } => approval_renewal::check(
            pool,
            approval_key,
            grant_id,
            renewal(claims),
            &authorized_claims,
        )?,
        SavedApprovalUse::UseOnly { grant_id } => {
            approval_renewal::pinned(pool, approval_key, grant_id, &authorized_claims)?;
        }
    }

    // Single-use: burn the trusted CBOR nonce now, at token issuance, so an
    // abandoned consent screen doesn't consume the login request prematurely.
    if !nonces.record(&format!("login:{}", request.nonce)) {
        return Err(FinalizeError::AlreadyUsed);
    }

    // Every sign-in leaves a standing grant, also when the RP requested
    // nothing: the grant is the user's "yes" to this application, and the
    // next sign-in (browser or device) needs it to be silent. An empty
    // authorized set records "asked, granted nothing".
    //
    // A sign-in from the saved approval keeps the id of the approval. It
    // changes the claim lists only as `RenewedClaims` says; the assertion
    // below releases only what this request asks for. The approval that the
    // claims came from must still be active when the sign-in ends, so a
    // revocation or a new decision made during the sign-in ends it.
    match &approval {
        SavedApprovalUse::NewDecision => {
            // Both times are signed, so whole seconds.
            let issued_at = liblinkkeys::timestamp::now_whole_seconds();
            let expires_at = issued_at + time::Duration::seconds(consent_ttl_seconds());
            let grant_id = uuid::Uuid::now_v7().to_string();
            let grant_bytes = approval_renewal::sign_grant(
                pool,
                approval_key,
                &grant_id,
                &authorized_claims,
                issued_at,
                expires_at,
            )?;
            pool.upsert_consent_grant(
                &grant_id,
                &fresh_user.id,
                &get_domain_name(),
                &request.relying_party,
                request_app(request),
                &authorized_claims,
                &requested,
                &grant_bytes,
                request_offered.as_deref(),
                issued_at,
                expires_at,
            )
            .map_err(|e| FinalizeError::Storage(format!("consent grant upsert: {e}")))?;
        }
        SavedApprovalUse::Renew { grant_id, claims } => approval_renewal::renew(
            pool,
            approval_key,
            grant_id,
            renewal(claims),
            &authorized_claims,
        )?,
        SavedApprovalUse::UseOnly { grant_id } => {
            approval_renewal::pinned(pool, approval_key, grant_id, &authorized_claims)?;
        }
    }

    let token = sign_assertion_for_user(
        pool,
        &fresh_user,
        &request.relying_party,
        &request.nonce,
        authorized_claims,
        request.application.application.clone(),
    )
    .map_err(|status| FinalizeError::Signing(format!("assertion signing ({status})")))?;

    // Local-only from here: the RP's key is already in hand.
    let encrypted = seal_token_for_rp(&token, &rp_enc_key)?;

    let separator = if request.callback_url.contains('?') {
        "&"
    } else {
        "?"
    };
    Ok(format!(
        "{}{}encrypted_token={}",
        request.callback_url, separator, encrypted
    ))
}

/// CBOR-record the claims the RP asserted about itself: the non-repudiable
/// evidence of what it offered, recorded even when no user data is released.
fn offered_terms(request: &AuthRequest) -> Result<Option<Vec<u8>>, FinalizeError> {
    match request.relying_party_claims.as_deref() {
        Some(claims) if !claims.is_empty() => encode_domain_claim_list(claims)
            .map(Some)
            .map_err(|e| FinalizeError::Signing(format!("encoding offered claims: {e}"))),
        _ => Ok(None),
    }
}

// -- CBOR authorize API: an app that owns its own consent UI uses these two
// authed routes to validate the RP's signed request and finalize (sign the
// assertion, which must stay here since the domain key lives in linkkeys).
// Bodies are CSIL CBOR (AuthorizeValidateRequest / AuthorizeFinalizeRequest);
// every failure answers with a CBOR `ApiError` naming the cause. net/nonces
// come from Rocket state.
//
// These are the browser-flow equivalent of the `Rp` CSIL-RPC oracles: finalize
// mints a signed login assertion for a named user. `AuthenticatedUser` alone is
// only "some valid, active API key" — it deliberately checks no permission
// (guard.rs) — so gating on it would let *any* key mint an assertion for *any*
// non-admin user, an impersonation path weaker than the SEC-06 TCP oracle yet
// strictly more powerful. Both routes therefore require the same dedicated
// `api_access` relation the `Rp` service demands.
#[allow(clippy::result_large_err)]
fn require_api_access(
    pool: &DbPool,
    user: &crate::db::models::User,
) -> Result<(), ApiErrorResponse> {
    if crate::services::authorization::user_has_permission(
        pool,
        &user.id,
        crate::services::authorization::RELATION_API_ACCESS,
        "domain",
        &get_domain_name(),
    ) {
        Ok(())
    } else {
        Err(api_error(
            Status::Forbidden,
            liblinkkeys::generated::types::ApiErrorCode::Forbidden,
            "The calling API key lacks the api_access relation for this domain.",
        ))
    }
}

/// Map an auth-request validation failure to its API error response. A key
/// fetch failure is the RP side's fault (502, actionable by its operator);
/// everything else means the submitted request itself is bad (400).
fn validate_error_response(e: ValidateAuthRequestError) -> ApiErrorResponse {
    use liblinkkeys::generated::types::ApiErrorCode;
    match e {
        ValidateAuthRequestError::KeyFetchFailed => api_error(
            Status::BadGateway,
            ApiErrorCode::RpKeyFetchFailed,
            e.user_message(),
        ),
        _ => api_error(
            Status::BadRequest,
            ApiErrorCode::BadRequest,
            e.user_message(),
        ),
    }
}

#[rocket::post("/rp/authorize/validate", data = "<body>")]
// Rocket returns the error responder by value. Boxing it would need a custom
// Responder impl for no gain on a per-request path.
#[allow(clippy::result_large_err)]
async fn rp_authorize_validate(
    auth: guard::AuthenticatedUser,
    pool: &State<DbPool>,
    net: &State<Net>,
    body: Vec<u8>,
) -> Result<(ContentType, Vec<u8>), ApiErrorResponse> {
    use liblinkkeys::generated::types::ApiErrorCode;
    require_api_access(pool, &auth.0)?;
    let req = liblinkkeys::generated::decode_authorize_validate_request(&body).map_err(|e| {
        api_error(
            Status::BadRequest,
            ApiErrorCode::BadRequest,
            &format!("The request body is not a valid AuthorizeValidateRequest: {e}"),
        )
    })?;
    let validated = validate_signed_request(pool, net, &req.signed_request)
        .await
        .map_err(validate_error_response)?;

    // Silent re-consent: only evaluated when the caller sent a user_id. An
    // unknown/invalid user_id, or a policy load failure, is treated as "not
    // consented" rather than an error — this is a best-effort convenience,
    // not a trust decision (finalize re-checks everything). On "no", both
    // response fields stay absent so a client on an older CSIL subset that
    // never sends user_id sees a byte-identical response to before this field
    // existed. `newly_requested_claims` is only present when non-empty, and
    // then silent consent is never possible. `access_denied` replaces all
    // three when an app access policy blocks the user; finalize enforces it.
    let mut already_consented = None;
    let mut authorized_claims = None;
    let mut newly_requested_claims = None;
    let mut access_denied = None;
    if let Some(user_id) = req.user_id.as_deref() {
        if let (Ok(user), Ok(policy)) = (
            pool.find_user_by_id(user_id),
            domain_policy_for(pool, &validated.relying_party),
        ) {
            if let Ok(Some(denial)) = crate::services::app_access::denial_for(
                pool,
                &user.id,
                Some(&validated.relying_party),
            ) {
                access_denied = Some(denial);
            } else if let Some(silent) = silent_authorization(pool, &policy, &user.id, &validated) {
                already_consented = Some(true);
                authorized_claims = Some(silent.claims);
            } else {
                newly_requested_claims =
                    newly_requested_for_user(pool, &policy, &user.id, &validated);
            }
        }
    }

    Ok(cbor_response(encoded_api_body(
        liblinkkeys::generated::encode_authorize_validate_response(
            &liblinkkeys::generated::types::AuthorizeValidateResponse {
                relying_party: validated.relying_party.clone(),
                callback_url: validated.callback_url.clone(),
                requested_claims: validated
                    .requested_claims
                    .as_ref()
                    .map(requested_types)
                    .unwrap_or_default(),
                already_consented,
                authorized_claims,
                newly_requested_claims,
                access_denied,
                application: Some(validated.application.clone()),
            },
        ),
    )?))
}

#[rocket::post("/rp/authorize/finalize", data = "<body>")]
// Rocket returns the error responder by value. Boxing it would need a custom
// Responder impl for no gain on a per-request path.
#[allow(clippy::result_large_err)]
async fn rp_authorize_finalize(
    auth: guard::AuthenticatedUser,
    pool: &State<DbPool>,
    net: &State<Net>,
    nonces: &State<nonce_store::NonceStore>,
    body: Vec<u8>,
) -> Result<(ContentType, Vec<u8>), ApiErrorResponse> {
    use liblinkkeys::generated::types::ApiErrorCode;
    require_api_access(pool, &auth.0)?;
    let req = liblinkkeys::generated::decode_authorize_finalize_request(&body).map_err(|e| {
        api_error(
            Status::BadRequest,
            ApiErrorCode::BadRequest,
            &format!("The request body is not a valid AuthorizeFinalizeRequest: {e}"),
        )
    })?;
    let request = validate_signed_request(pool, net, &req.signed_request)
        .await
        .map_err(validate_error_response)?;
    // This API does not carry provider-session evidence. It must not mint an
    // assertion for an explicit assurance request on an app's say-so. Browser
    // authorization routes validate that request against provider evidence.
    if request.authentication_requirements.is_some() {
        return Err(api_error(
            Status::BadRequest,
            ApiErrorCode::BadRequest,
            "This API cannot satisfy a request with authentication requirements; \
             use the browser authorization flow.",
        ));
    }
    let user = pool.find_user_by_id(&req.user_id).map_err(|_| {
        api_error(
            Status::NotFound,
            ApiErrorCode::NotFound,
            "No user with the given user_id.",
        )
    })?;
    if !user.is_active || user.is_admin_account {
        return Err(api_error(
            Status::Forbidden,
            ApiErrorCode::Forbidden,
            "This user cannot log in through this API.",
        ));
    }
    let requested = request
        .requested_claims
        .as_ref()
        .map(requested_types)
        .unwrap_or_default();
    // Never sign a claim the RP didn't request, whatever the caller passed.
    let authorized: Vec<String> = req
        .authorized_claims
        .iter()
        .filter(|c| requested.contains(c))
        .cloned()
        .collect();
    match finalize_login_url(LoginFinalization {
        pool,
        net,
        nonces,
        user: &user,
        browser_session_digest: None,
        device: None,
        api_actor_id: Some(&auth.0.id),
        api_credential_id: Some(&auth.1),
        request: &request,
        authorized_claims: authorized,
        requested,
        approval: SavedApprovalUse::NewDecision,
    })
    .await
    {
        Ok(url) => Ok(cbor_response(encoded_api_body(
            liblinkkeys::generated::encode_authorize_finalize_response(
                &liblinkkeys::generated::types::AuthorizeFinalizeResponse { redirect_url: url },
            ),
        )?)),
        // The cause was already logged inside finalize_login_url; the client
        // gets the code to switch on plus the actionable message.
        Err(e) => Err(api_error(
            e.http_status(),
            e.code(),
            &e.user_message(&request.relying_party),
        )),
    }
}

#[derive(FromForm)]
struct AuthorizeQuery {
    signed_request: Option<String>,
    username: Option<String>,
    user_hint: Option<String>,
}

/// The browser app's error page for a refused sign-in entry link. `reason` is
/// a code the app maps to its own text (`app.error.reason.<code>`).
fn app_error(reason: &str) -> Redirect {
    Redirect::found(format!("/app/error?reason={reason}"))
}

#[rocket::get("/auth/authorize?<query..>")]
async fn auth_authorize_get(
    pool: &State<DbPool>,
    net: &State<Net>,
    query: AuthorizeQuery,
) -> Redirect {
    // signed_request is the only accepted flow. A request without it, or one
    // that fails verification, goes to an error page, never a sign-in form, so
    // an attacker who can craft a URL cannot put a sign-in form behind it.
    let Some(sr) = query.signed_request.as_deref() else {
        return app_error("missing");
    };
    let request = match validate_signed_request(pool, net, sr).await {
        Ok(request) => request,
        Err(e) => return app_error(e.reason()),
    };
    match crate::services::auth::resolve_assurance_requirement(
        request.authentication_requirements.as_ref(),
        1,
    ) {
        Ok(requirement) if crate::services::auth::provider_can_satisfy(requirement) => {}
        _ => return app_error("assurance"),
    }
    let username = query.username.as_deref().or(query.user_hint.as_deref());
    let username_query = username
        .map(|value| format!("?username={}", urlencoding::encode(value)))
        .unwrap_or_default();
    Redirect::found(format!(
        "/app/authorize{username_query}#request={}",
        urlencoding::encode(sr)
    ))
}

/// Begin an act-as grant (docs/spec/reserved/act-as-grants.md). The grantee
/// sends the browser here with its signed request. Full verification needs
/// the network, so this route only checks that the request decodes, then hands
/// it to the consent page in the URL fragment. The consent page's
/// `inspect-act-as` call verifies everything before the user sees anything.
#[rocket::get("/auth/act-as?<signed_request>")]
fn auth_act_as_get(signed_request: Option<String>) -> Redirect {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let decodes = signed_request.as_deref().is_some_and(|sr| {
        sr.len() <= crate::tcp::MAX_FRAME_SIZE
            && Base64UrlUnpadded::decode_vec(sr)
                .ok()
                .and_then(|bytes| {
                    liblinkkeys::generated::decode_signed_act_as_grant_request(&bytes).ok()
                })
                .is_some()
    });
    match signed_request {
        Some(sr) if decodes => {
            Redirect::found(format!("/app/act-as#request={}", urlencoding::encode(&sr)))
        }
        Some(_) => app_error("malformed"),
        None => app_error("missing"),
    }
}

fn is_claims_update(request: &AuthRequest) -> bool {
    request.flow_context.as_ref().is_some_and(|context| {
        context.flow == liblinkkeys::generated::types::AuthFlow::ClaimsUpdate
    })
}

/// Reasons a `signed_request` may be rejected. Each maps to a
/// user-visible error string; structurally distinct so callers (and
/// tests) can branch on the failure mode.
#[derive(Debug)]
pub enum ValidateAuthRequestError {
    Malformed,
    KeyFetchFailed,
    SignatureInvalid,
    Expired,
    CallbackNotHttps,
    CallbackUnparseable,
}

impl ValidateAuthRequestError {
    /// The browser app's reason code for this refusal.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::KeyFetchFailed => "key_fetch_failed",
            Self::SignatureInvalid => "signature_invalid",
            Self::Expired => "expired",
            Self::CallbackNotHttps => "callback_not_https",
            Self::CallbackUnparseable => "callback_unparseable",
        }
    }

    pub fn user_message(&self) -> &'static str {
        match self {
            Self::Malformed => "The login request was malformed.",
            Self::KeyFetchFailed => "Could not retrieve the relying party's public keys.",
            Self::SignatureInvalid => "The login request signature is invalid.",
            Self::Expired => "The login request has expired. Please start a new login.",
            Self::CallbackNotHttps => "The callback URL must use https.",
            Self::CallbackUnparseable => "The callback URL is malformed.",
        }
    }
}

/// Validate a `signed_request` URL parameter end-to-end:
/// 1. Decode the base64url+CBOR envelope (untrusted).
/// 2. Peek at `relying_party` so we know which RP's keys to fetch.
/// 3. Fetch RP keys (local DB or DNS+HTTP).
/// 4. Verify signature + timestamp via `verify_auth_request`.
/// 5. The callback must be a plain `https` URL. Its host is not limited:
///    the RP signature is the authorization (`services::callback_url`). The
///    consent screen shows a host that is outside the RP domain
///    (`callback_host_outside_rp_domain`).
///
/// On success returns the trusted `AuthRequest`. The URL/form-supplied
/// `relying_party`, `callback_url`, and `nonce` are *not* consulted —
/// callers should use the returned `AuthRequest`'s fields exclusively.
pub async fn validate_signed_request(
    pool: &DbPool,
    net: &Net,
    signed_request_param: &str,
) -> Result<AuthRequest, ValidateAuthRequestError> {
    let envelope = liblinkkeys::encoding::signed_auth_request_from_url_param(signed_request_param)
        .map_err(|_| ValidateAuthRequestError::Malformed)?;

    // Untrusted preview: we only need `relying_party` to know whose keys
    // to fetch. Every other field is re-read from the verified bytes.
    let preview = liblinkkeys::generated::decode_auth_request(envelope.request.as_slice())
        .map_err(|_| ValidateAuthRequestError::Malformed)?;
    let rp_domain = preview.relying_party.clone();

    let rp_keys = rp::fetch_rp_keys(pool, net, &rp_domain)
        .await
        .map_err(|e| {
            log::warn!("RP key fetch failed for relying_party={}: {}", rp_domain, e);
            ValidateAuthRequestError::KeyFetchFailed
        })?;
    if rp_keys.is_empty() {
        log::warn!(
            "RP key fetch for relying_party={} returned no trusted keys",
            rp_domain
        );
        return Err(ValidateAuthRequestError::KeyFetchFailed);
    }

    let request = liblinkkeys::auth_request::verify_auth_request(
        &envelope,
        &rp_keys,
        MAX_AUTH_REQUEST_AGE_SECONDS,
    )
    .map_err(|e| match e {
        liblinkkeys::assertions::VerifyError::Expired => ValidateAuthRequestError::Expired,
        _ => ValidateAuthRequestError::SignatureInvalid,
    })?;

    use crate::services::callback_url::{callback_host, CallbackUrlError};
    match callback_host(&request.callback_url) {
        Ok(_) => {}
        Err(CallbackUrlError::NotHttps) => return Err(ValidateAuthRequestError::CallbackNotHttps),
        Err(CallbackUrlError::Unparseable) => {
            return Err(ValidateAuthRequestError::CallbackUnparseable)
        }
    }
    // An application principal belongs to the domain that signed the request.
    if !request
        .application
        .application
        .subject_domain
        .eq_ignore_ascii_case(&request.relying_party)
    {
        return Err(ValidateAuthRequestError::Malformed);
    }

    Ok(request)
}

/// The callback host of a validated request when it is not the RP domain or a
/// subdomain of it. The consent screen shows it so the person knows where the
/// browser goes after sign-in.
pub fn callback_host_outside_rp_domain(request: &AuthRequest) -> Option<String> {
    use crate::services::callback_url::{callback_host, host_in_domain};
    let host = callback_host(&request.callback_url).ok()?;
    (!host_in_domain(&host, &request.relying_party)).then_some(host)
}

/// Encrypt a signed assertion token for a relying party.
///
/// Resolves RP keys via `rp::fetch_rp_keys` (local DB if same instance,
/// DNS+HTTP otherwise), derives an X25519 public key from the first
/// active key, and seals the assertion to it.
/// Fetch the RP's trusted keys and select its vouched X25519 encryption key.
/// The only network-fallible part of token encryption — callers run it BEFORE
/// burning any single-use state, so a fetch failure leaves the login request
/// retryable. Distinguishes "could not fetch/pin keys" from "keys fetched but
/// no vouched encryption key survived trust_keys" (the re-vouch incident class).
pub(crate) async fn fetch_rp_encrypt_key(
    pool: &DbPool,
    net: &Net,
    rp_domain: &str,
) -> Result<[u8; 32], FinalizeError> {
    let rp_keys = rp::fetch_rp_keys(pool, net, rp_domain)
        .await
        .map_err(|e| FinalizeError::RpKeyFetch(e.to_string()))?;

    // Seal to the RP's dedicated X25519 ENCRYPTION key (key_usage == "encrypt"),
    // whose 32-byte public_key is used directly — no Ed25519→X25519 conversion.
    let rp_enc_key = rp_keys
        .iter()
        .find(|k| k.key_usage == liblinkkeys::generated::types::KeyUsage::Encrypt)
        .ok_or(FinalizeError::RpEncryptKeyUntrusted)?;
    rp_enc_key.public_key.as_slice().try_into().map_err(|_| {
        FinalizeError::RpKeyFetch(format!(
            "encryption key {} for {} is not 32 bytes",
            rp_enc_key.key_id, rp_domain
        ))
    })
}

/// Seal an already-signed token to the RP's X25519 encryption key. Local-only
/// crypto — no network, no database.
pub(crate) fn seal_token_for_rp(
    token_url_param: &str,
    x25519_pub: &[u8; 32],
) -> Result<String, FinalizeError> {
    // The token is already base64url-encoded CBOR of SignedIdentityAssertion.
    // Decode it back to raw CBOR bytes for encryption.
    let signed_assertion = liblinkkeys::encoding::assertion_from_url_param(token_url_param)
        .map_err(|e| FinalizeError::Signing(format!("re-decoding token for sealing: {e:?}")))?;
    let cbor_bytes = liblinkkeys::generated::encode_signed_identity_assertion(&signed_assertion)
        .map_err(|e| FinalizeError::Signing(format!("re-encoding token for sealing: {e}")))?;

    // AEAD suite: no live negotiation channel reaches this call site yet (the
    // `Handshake` service exists but nothing here calls it as a client), so
    // this seals with the mandatory-to-implement baseline and omits `suite`
    // on the wire — the hard-cutover retrofit makes the old implied-AES-GCM
    // behavior the explicit, negotiable baseline rather than changing what
    // actually gets selected here. A future negotiation caller can set this
    // to any suite the RP has advertised support for.
    let suite = liblinkkeys::crypto::AeadSuite::Aes256Gcm;
    let sealed = liblinkkeys::crypto::sealed_box_encrypt(&cbor_bytes, x25519_pub, &suite)
        .map_err(|e| FinalizeError::Signing(format!("sealing token: {e:?}")))?;

    let encrypted_token = liblinkkeys::generated::types::EncryptedToken {
        ephemeral_public_key: sealed.ephemeral_public_key,
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
        // Omitted: `suite` absent means the baseline (aes-256-gcm), which is
        // exactly what was just selected above.
        suite: None,
    };

    liblinkkeys::encoding::encrypted_token_to_url_param(&encrypted_token)
        .map_err(|e| FinalizeError::Signing(format!("encoding encrypted token: {e:?}")))
}

/// Fetch the RP's encryption key and seal `token_url_param` to it. Kept as the
/// one-call form for paths with no single-use state to protect; the finalize
/// flow calls the two halves separately so the network fetch happens before
/// the nonce burn.
pub async fn encrypt_token_for_rp(
    pool: &DbPool,
    net: &Net,
    token_url_param: &str,
    rp_domain: &str,
) -> Result<String, FinalizeError> {
    let x25519_pub = fetch_rp_encrypt_key(pool, net, rp_domain).await?;
    seal_token_for_rp(token_url_param, &x25519_pub)
}

// -- Userinfo: Token-based API --

/// Redeem an assertion for user info, bound to the relying party that the
/// assertion was issued for (crypto-06 / web-04 / tcp-02).
///
/// The caller is no longer an anonymous bearer of the assertion: it must wrap
/// the token in a `SignedUserInfoRequest` and sign it with its domain key. We
/// verify that proof-of-possession against the relying party's DNS-pinned
/// signing keys, then require the proven `relying_party` to equal the
/// assertion's `audience`. Redemption is single-use within the assertion TTL.
pub async fn build_userinfo_signed(
    pool: &DbPool,
    net: &Net,
    signed: &liblinkkeys::generated::types::SignedUserInfoRequest,
) -> Result<UserInfo, Status> {
    // Read the (still untrusted) inner request only to learn which relying
    // party is asking. The signature below is verified over these exact bytes,
    // so decoding-before-verifying leaks no trust.
    let claimed = liblinkkeys::generated::decode_user_info_request(signed.request.as_slice())
        .map_err(|_| Status::BadRequest)?;

    // Resolve the relying party's signing keys (RP-inlined + DNS-pinned, or an
    // authoritative fetch) and verify the proof-of-possession over the request.
    let rp_keys = rp::resolve_rp_signing_keys(
        pool,
        net,
        &claimed.relying_party,
        signed.public_keys.as_deref(),
    )
    .await
    .map_err(|e| {
        bad_gateway(
            &format!(
                "userinfo: resolving {}'s signing keys",
                claimed.relying_party
            ),
            e,
        )
    })?;

    let request = liblinkkeys::userinfo::verify_user_info_request(
        signed,
        &rp_keys,
        MAX_USERINFO_REQUEST_AGE_SECONDS,
    )
    .map_err(|_| Status::Unauthorized)?;

    // Bind redemption to the assertion's audience: the proven requester domain
    // MUST equal the domain the token was issued for.
    let token_str = String::from_utf8(request.token).map_err(|_| Status::BadRequest)?;
    let assertion = verify_token_with_audience(pool, &token_str, Some(&request.relying_party))?;

    // Single-use redemption via the durable nonce store (web-03/web-04),
    // namespaced "userinfo:" so it's independent of the login-request replay
    // check. record_nonce returns false if this assertion was already redeemed.
    let burned = pool
        .record_nonce(
            &format!("userinfo:{}", assertion.nonce),
            std::time::Duration::from_secs(MAX_USERINFO_REQUEST_AGE_SECONDS as u64),
        )
        .map_err(|e| internal_error("userinfo: recording redemption nonce", e))?;
    if !burned {
        return Err(Status::Unauthorized);
    }

    let user = pool
        .find_user_by_id(&assertion.user_id)
        .map_err(db_err_to_status)?;
    let claims = pool
        .list_active_claims(&assertion.user_id)
        .map_err(|e| internal_error("userinfo: listing user claims", e))?;

    // Scope the released claims to exactly what the user consented to for this
    // audience, as recorded in the assertion. Fail-closed: an assertion with an
    // empty authorized_claims releases no claims.
    let all_claims: Vec<Claim> = claims.iter().map(Into::into).collect();
    let scoped = consent::scope_claims(&all_claims, &assertion.authorized_claims);

    // Echo the subject the assertion was issued for (a presentable profile id),
    // NOT the account id. For a default single-profile account these are equal;
    // keeping them distinct here ensures that once non-default personas resolve
    // their own claims, the response never leaks the account id (which would link
    // personas). The display_name is the account's for now (per-profile display
    // is a later step).
    Ok(UserInfo {
        user_id: assertion.user_id,
        domain: get_domain_name(),
        display_name: user.display_name,
        claims: scoped,
    })
}

/// Canonical CSIL-RPC HTTP carrier for browsers, API clients, and peer servers.
/// Browser session identity is added to the shared dispatcher. API-key calls
/// continue to use the envelope's auth field. The dispatcher also gets the
/// outbound context, as on TCP, so ops that call another domain (the `Rp` ops,
/// `ActAs/refresh-grant`) work here too. There is no mutual TLS peer, so ops
/// that need a proven caller domain stay refused.
#[rocket::post("/csil/v1/rpc", format = "application/cbor", data = "<body>")]
#[allow(clippy::too_many_arguments)]
async fn rpc_cbor(
    pool: &State<DbPool>,
    ready: &State<Arc<AtomicBool>>,
    net: &State<Net>,
    nonces: &State<nonce_store::NonceStore>,
    ui_state: &State<crate::services::ui::LoadedUiConfiguration>,
    cookies: &CookieJar<'_>,
    same_origin: Option<guard::SameOriginPost>,
    source: guard::RequestSource,
    body: Vec<u8>,
) -> (ContentType, Vec<u8>) {
    if body.len() > crate::tcp::MAX_FRAME_SIZE || !crate::tcp::check_cbor_depth(&body) {
        return cbor_response(rpc_error(
            csilgen_transport::Status::MalformedEnvelope,
            "The request is too large or too deeply nested",
        ));
    }
    let request = match RpcRequest::decode(&body) {
        Ok(value) => value,
        Err(error) => {
            return cbor_response(rpc_error(
                csilgen_transport::Status::MalformedEnvelope,
                &format!("Invalid envelope: {error}"),
            ))
        }
    };
    // A headless server serves no person. With the application carrier on,
    // it serves only the services that an application calls.
    if crate::config::headless() && !crate::config::headless_rpc_service(&request.service) {
        return cbor_response(rpc_error(
            csilgen_transport::Status::Forbidden,
            "This service is not available on a headless server",
        ));
    }
    let needs_browser = request.auth.is_none()
        && (matches!(
            request.service.as_str(),
            "Account" | "Admin" | "BrowserAuthorization" | "BrowserIssuer"
        ) || matches!(
            (request.service.as_str(), request.op.as_str()),
            ("Session", "get-current") | ("Session", "logout")
        ));
    let session_token = cookies
        .get(crate::services::browser_session::COOKIE_NAME)
        .map(|value| value.value().to_string());

    let is_browser_login = request.service == "Session" && request.op == "login-password";
    let is_browser_session_op =
        request.service == "Session" && matches!(request.op.as_str(), "get-current" | "logout");
    if (needs_browser || is_browser_login || is_browser_session_op) && same_origin.is_none() {
        return cbor_response(rpc_error(
            csilgen_transport::Status::Forbidden,
            "A same-origin browser request is required",
        ));
    }
    if is_browser_login && request.auth.is_some() {
        return cbor_response(rpc_error(
            csilgen_transport::Status::Forbidden,
            "Password login is available only to the browser carrier",
        ));
    }
    if is_browser_login && !crate::services::password::authentication_enabled() {
        return cbor_response(rpc_error(
            csilgen_transport::Status::Forbidden,
            "Password sign-in is not available",
        ));
    }
    if !crate::tcp::check_cbor_depth(&request.payload) {
        return cbor_response(rpc_error(
            csilgen_transport::Status::MalformedEnvelope,
            "The request payload is too deeply nested",
        ));
    }
    if request.service == "Ui" && request.op == "get-configuration" {
        let public = crate::services::ui::public_configuration(ui_state);
        return cbor_response(rpc_ok(
            liblinkkeys::generated::encode_get_ui_configuration_response(&public),
        ));
    }

    if request.service == "Session" {
        let response = match request.op.as_str() {
            "login-password" => {
                let pool = pool.inner().clone();
                let payload = request.payload.clone();
                let source_key = source.0.clone();
                match rocket::tokio::task::spawn_blocking(move || {
                    rpc_session_login(&pool, &payload, &source_key)
                })
                .await
                {
                    Ok((response, Some(token))) => {
                        session::add_session_cookie(cookies, token);
                        response
                    }
                    Ok((response, None)) => response,
                    Err(_) => rpc_error(csilgen_transport::Status::Internal, "Dispatch failed"),
                }
            }
            "get-current" => {
                let pool = pool.inner().clone();
                let token = session_token.clone();
                rocket::tokio::task::spawn_blocking(move || {
                    rpc_session_current(&pool, token.as_deref())
                })
                .await
                .unwrap_or_else(|_| {
                    rpc_error(csilgen_transport::Status::Internal, "Dispatch failed")
                })
            }
            "logout" => {
                let Some(token) = session_token else {
                    return cbor_response(rpc_error(
                        csilgen_transport::Status::Forbidden,
                        "Authentication required",
                    ));
                };
                let pool = pool.inner().clone();
                match rocket::tokio::task::spawn_blocking(move || {
                    crate::services::browser_session::revoke(&pool, &token)
                })
                .await
                {
                    Ok(Ok(())) => {
                        session::remove_session_cookie(cookies);
                        rpc_ok(liblinkkeys::generated::encode_session_logout_response(
                            &liblinkkeys::generated::types::SessionLogoutResponse { success: true },
                        ))
                    }
                    Ok(Err(error)) if error.code == 403 => rpc_error(
                        csilgen_transport::Status::Forbidden,
                        "Authentication required",
                    ),
                    _ => rpc_error(
                        csilgen_transport::Status::Internal,
                        "Could not revoke browser session",
                    ),
                }
            }
            "introspect" => {
                let pool = pool.inner().clone();
                let ready = ready.inner().clone();
                let net = net.inner().clone();
                let rt = rocket::tokio::runtime::Handle::current();
                let body = body.clone();
                rocket::tokio::task::spawn_blocking(move || {
                    let outbound = crate::tcp::OutboundCtx { net: &net, rt: &rt };
                    crate::tcp::dispatch_web_envelope(
                        &body, &ready, &pool, None, &source.0, &outbound,
                    )
                })
                .await
                .unwrap_or_else(|_| {
                    rpc_error(csilgen_transport::Status::Internal, "Dispatch failed")
                })
            }
            _ => rpc_error(
                csilgen_transport::Status::UnknownServiceOrOp,
                "Unknown Session operation",
            ),
        };
        return cbor_response(response);
    }

    let browser_identity = if needs_browser {
        let Some(token) = session_token.as_deref() else {
            return cbor_response(rpc_error(
                csilgen_transport::Status::Forbidden,
                "Authentication required",
            ));
        };
        let pool = pool.inner().clone();
        let token = token.to_string();
        rocket::tokio::task::spawn_blocking(move || {
            match crate::services::browser_session::get(&pool, &token, true) {
                Ok(Some(session)) => pool
                    .find_user_by_id(&session.user_id)
                    .ok()
                    .map(|user| (user, session)),
                _ => None,
            }
        })
        .await
        .unwrap_or(None)
    } else {
        None
    };
    if needs_browser && browser_identity.is_none() {
        return cbor_response(rpc_error(
            csilgen_transport::Status::Forbidden,
            "Authentication required",
        ));
    }

    if request.service == "BrowserAuthorization" {
        let Some((browser_user, browser_session)) = browser_identity else {
            return cbor_response(rpc_error(
                csilgen_transport::Status::Forbidden,
                "Authentication required",
            ));
        };
        let response = match request.op.as_str() {
            "inspect" => {
                match liblinkkeys::generated::decode_browser_authorization_inspect_request(
                    &request.payload,
                ) {
                    Ok(value) => match inspect_browser_authorization(
                        pool,
                        net,
                        &browser_user,
                        &browser_session,
                        &value.signed_request,
                    )
                    .await
                    {
                        Ok(value) => rpc_ok(
                            liblinkkeys::generated::encode_browser_authorization_inspect_response(
                                &value,
                            ),
                        ),
                        Err(error) => service_rpc_error(error),
                    },
                    Err(error) => rpc_error(
                        csilgen_transport::Status::MalformedEnvelope,
                        &format!("Invalid payload: {error}"),
                    ),
                }
            }
            "complete" => {
                match liblinkkeys::generated::decode_browser_authorization_complete_request(
                    &request.payload,
                ) {
                    Ok(value) => match complete_browser_authorization(
                        pool,
                        net,
                        nonces,
                        &browser_user,
                        &browser_session,
                        value,
                    )
                    .await
                    {
                        Ok(value) => rpc_ok(
                            liblinkkeys::generated::encode_browser_authorization_complete_response(
                                &value,
                            ),
                        ),
                        Err(error) => service_rpc_error(error),
                    },
                    Err(error) => rpc_error(
                        csilgen_transport::Status::MalformedEnvelope,
                        &format!("Invalid payload: {error}"),
                    ),
                }
            }
            "inspect-local-rp" => {
                match liblinkkeys::generated::decode_browser_local_rp_inspect_request(
                    &request.payload,
                ) {
                    Ok(value) => match local_rp_browser::inspect(
                        pool,
                        &browser_user,
                        &browser_session,
                        &value.signed_request,
                    ) {
                        Ok(value) => rpc_ok(
                            liblinkkeys::generated::encode_browser_local_rp_inspect_response(
                                &value,
                            ),
                        ),
                        Err(error) => service_rpc_error(error),
                    },
                    Err(error) => rpc_error(
                        csilgen_transport::Status::MalformedEnvelope,
                        &format!("Invalid payload: {error}"),
                    ),
                }
            }
            "complete-local-rp" => {
                match liblinkkeys::generated::decode_browser_local_rp_complete_request(
                    &request.payload,
                ) {
                    Ok(value) => match local_rp_browser::complete(
                        pool,
                        nonces,
                        &browser_user,
                        &browser_session,
                        value,
                    ) {
                        Ok(value) => rpc_ok(
                            liblinkkeys::generated::encode_browser_local_rp_complete_response(
                                &value,
                            ),
                        ),
                        Err(error) => service_rpc_error(error),
                    },
                    Err(error) => rpc_error(
                        csilgen_transport::Status::MalformedEnvelope,
                        &format!("Invalid payload: {error}"),
                    ),
                }
            }
            "inspect-act-as" => {
                match liblinkkeys::generated::decode_browser_act_as_inspect_request(
                    &request.payload,
                ) {
                    Ok(value) => {
                        let pool = pool.inner().clone();
                        let net = net.inner().clone();
                        let rt = rocket::tokio::runtime::Handle::current();
                        let user = browser_user.clone();
                        match rocket::tokio::task::spawn_blocking(move || {
                            let keys = crate::services::act_as::CachedKeySource {
                                pool: &pool,
                                net: &net,
                                rt: &rt,
                            };
                            crate::services::act_as::inspect(
                                &pool,
                                &keys,
                                &user,
                                &value.signed_request,
                                liblinkkeys::timestamp::now_whole_milliseconds(),
                            )
                        })
                        .await
                        {
                            Ok(Ok(value)) => rpc_ok(
                                liblinkkeys::generated::encode_browser_act_as_inspect_response(
                                    &value,
                                ),
                            ),
                            Ok(Err(error)) => service_rpc_error(error),
                            Err(_) => rpc_error(
                                csilgen_transport::Status::Internal,
                                "The request could not be checked",
                            ),
                        }
                    }
                    Err(error) => rpc_error(
                        csilgen_transport::Status::MalformedEnvelope,
                        &format!("Invalid payload: {error}"),
                    ),
                }
            }
            "complete-act-as" => {
                match liblinkkeys::generated::decode_browser_act_as_complete_request(
                    &request.payload,
                ) {
                    Ok(value) => {
                        let pool = pool.inner().clone();
                        let net = net.inner().clone();
                        let rt = rocket::tokio::runtime::Handle::current();
                        let user = browser_user.clone();
                        match rocket::tokio::task::spawn_blocking(move || {
                            let keys = crate::services::act_as::CachedKeySource {
                                pool: &pool,
                                net: &net,
                                rt: &rt,
                            };
                            let nonces = nonce_store::NonceStore::new(
                                pool.clone(),
                                crate::services::act_as::nonce_ttl(),
                            );
                            crate::services::act_as::complete(
                                &pool,
                                &keys,
                                &|nonce| nonces.record(nonce),
                                &user,
                                &value,
                                liblinkkeys::timestamp::now_whole_milliseconds(),
                            )
                        })
                        .await
                        {
                            Ok(Ok(value)) => rpc_ok(
                                liblinkkeys::generated::encode_browser_act_as_complete_response(
                                    &value,
                                ),
                            ),
                            Ok(Err(error)) => service_rpc_error(error),
                            Err(_) => rpc_error(
                                csilgen_transport::Status::Internal,
                                "The grant could not be completed",
                            ),
                        }
                    }
                    Err(error) => rpc_error(
                        csilgen_transport::Status::MalformedEnvelope,
                        &format!("Invalid payload: {error}"),
                    ),
                }
            }
            _ => rpc_error(
                csilgen_transport::Status::UnknownServiceOrOp,
                "Unknown browser authorization operation",
            ),
        };
        return cbor_response(response);
    }

    if request.service == "BrowserIssuer" {
        let Some((browser_user, _)) = browser_identity else {
            return cbor_response(rpc_error(
                csilgen_transport::Status::Forbidden,
                "Authentication required",
            ));
        };
        let invalid = |error: String| {
            rpc_error(
                csilgen_transport::Status::MalformedEnvelope,
                &format!("Invalid payload: {error}"),
            )
        };
        let response = match request.op.as_str() {
            "inspect-signing-request" => {
                match liblinkkeys::generated::decode_inspect_signing_request_request(
                    &request.payload,
                ) {
                    Ok(value) => match issuer::inspect(pool, net, &browser_user.id, value).await {
                        Ok(value) => rpc_ok(
                            liblinkkeys::generated::encode_inspect_signing_request_response(&value),
                        ),
                        Err(error) => service_rpc_error(error),
                    },
                    Err(error) => invalid(error.to_string()),
                }
            }
            "issue-for-signing-request" => {
                match liblinkkeys::generated::decode_issue_for_signing_request_request(
                    &request.payload,
                ) {
                    Ok(value) => match issuer::issue(pool, net, &browser_user.id, value).await {
                        Ok(value) => rpc_ok(
                            liblinkkeys::generated::encode_issue_for_signing_request_response(
                                &value,
                            ),
                        ),
                        Err(error) => service_rpc_error(error),
                    },
                    Err(error) => invalid(error.to_string()),
                }
            }
            _ => rpc_error(
                csilgen_transport::Status::UnknownServiceOrOp,
                "Unknown browser issuer operation",
            ),
        };
        return cbor_response(response);
    }

    let browser_user = browser_identity.map(|value| value.0);

    // The shared dispatcher gets the same outbound context as on TCP, so an
    // application that can use only HTTPS can use every op of its RP server.
    // The handle is taken here, on the async task. The dispatch runs on a
    // blocking thread, where `rt.block_on` is the supported bridge.
    let pool = pool.inner().clone();
    let ready = ready.inner().clone();
    let net = net.inner().clone();
    let rt = rocket::tokio::runtime::Handle::current();
    let source_key = source.0;
    let resp = rocket::tokio::task::spawn_blocking(move || {
        let outbound = crate::tcp::OutboundCtx { net: &net, rt: &rt };
        crate::tcp::dispatch_web_envelope(
            &body,
            &ready,
            &pool,
            browser_user.as_ref(),
            &source_key,
            &outbound,
        )
    })
    .await
    .unwrap_or_default();
    cbor_response(resp)
}

fn rpc_session_login(pool: &DbPool, payload: &[u8], source_key: &str) -> (Vec<u8>, Option<String>) {
    use crate::services::auth::Authenticator;
    let request = match liblinkkeys::generated::decode_session_password_login_request(payload) {
        Ok(value) => value,
        Err(error) => {
            return (
                rpc_error(
                    csilgen_transport::Status::MalformedEnvelope,
                    &format!("Invalid payload: {error}"),
                ),
                None,
            )
        }
    };
    if !crate::services::password::authentication_enabled() {
        return (
            rpc_error(
                csilgen_transport::Status::Forbidden,
                "Invalid username or password",
            ),
            None,
        );
    }
    if !crate::services::ratelimit::LOGIN_SOURCE.check(source_key)
        || !crate::services::ratelimit::LOGIN.check(&crate::services::auth::login_rate_limit_key(
            &request.username,
        ))
    {
        return (
            rpc_error(
                csilgen_transport::Status::Forbidden,
                "Too many attempts. Wait and try again",
            ),
            None,
        );
    }
    let authenticator = PasswordAuthenticator::new(pool.clone());
    let authentication =
        match authenticator.authenticate_with_evidence(&request.username, &request.password) {
            Ok(value) if value.user.is_active && value.user.purged_at.is_none() => value,
            _ => {
                return (
                    rpc_error(
                        csilgen_transport::Status::Forbidden,
                        "Invalid username or password",
                    ),
                    None,
                )
            }
        };
    let Some(credential_id) = authentication.credential_id.as_deref() else {
        return (
            rpc_error(
                csilgen_transport::Status::Forbidden,
                "Invalid username or password",
            ),
            None,
        );
    };
    let (token, stored) = match crate::services::browser_session::create_after_password(
        pool,
        &authentication.user.id,
        credential_id,
        &authentication.evidence,
    ) {
        Ok(value) => value,
        Err(_) => {
            return (
                rpc_error(
                    csilgen_transport::Status::Internal,
                    "Could not create browser session",
                ),
                None,
            )
        }
    };
    match crate::services::browser_session::info(pool, &stored) {
        Ok(session) => (
            rpc_ok(
                liblinkkeys::generated::encode_session_password_login_response(
                    &liblinkkeys::generated::types::SessionPasswordLoginResponse { session },
                ),
            ),
            Some(token),
        ),
        Err(error) => (
            rpc_error(csilgen_transport::Status::Internal, &error.message),
            None,
        ),
    }
}

fn rpc_session_current(pool: &DbPool, token: Option<&str>) -> Vec<u8> {
    let Some(token) = token else {
        return rpc_error(
            csilgen_transport::Status::Forbidden,
            "Authentication required",
        );
    };
    match crate::services::browser_session::get(pool, token, true)
        .and_then(|value| {
            value.ok_or_else(|| liblinkkeys::generated::services::ServiceError {
                code: 403,
                message: "Authentication required".to_string(),
            })
        })
        .and_then(|value| crate::services::browser_session::info(pool, &value))
    {
        Ok(session) => rpc_ok(liblinkkeys::generated::encode_session_current_response(
            &liblinkkeys::generated::types::SessionCurrentResponse { session },
        )),
        Err(error) if error.code == 403 => {
            rpc_error(csilgen_transport::Status::Forbidden, &error.message)
        }
        Err(_) => rpc_error(
            csilgen_transport::Status::Internal,
            "Could not read browser session",
        ),
    }
}

/// A reply value with no wire form gets the internal status, not a panic.
fn rpc_ok(payload: Result<Vec<u8>, liblinkkeys::generated::CsilCborError>) -> Vec<u8> {
    let payload = match payload {
        Ok(payload) => payload,
        Err(e) => {
            return rpc_error(
                csilgen_transport::Status::Internal,
                &format!("reply did not encode: {e}"),
            )
        }
    };
    RpcResponse {
        id: None,
        status: csilgen_transport::Status::Ok,
        variant: None,
        error: None,
        payload,
    }
    .encode()
    .expect("encode CSIL response")
}

fn rpc_error(status: csilgen_transport::Status, message: &str) -> Vec<u8> {
    RpcResponse::transport_error(status, message)
        .encode()
        .expect("encode CSIL error")
}

fn service_rpc_error(error: liblinkkeys::generated::services::ServiceError) -> Vec<u8> {
    let status = match error.code {
        400 => csilgen_transport::Status::MalformedEnvelope,
        401 | 403 => csilgen_transport::Status::Forbidden,
        _ => csilgen_transport::Status::Internal,
    };
    rpc_error(status, &error.message)
}

struct UiAsset {
    content_type: ContentType,
    bytes: Vec<u8>,
}

impl<'r> Responder<'r, 'static> for UiAsset {
    fn respond_to(self, _request: &'r Request<'_>) -> rocket::response::Result<'static> {
        Response::build()
            .header(self.content_type)
            .raw_header("Cache-Control", "no-cache")
            .sized_body(self.bytes.len(), Cursor::new(self.bytes))
            .ok()
    }
}

fn embedded_ui_asset(path: &Path) -> Option<UiAsset> {
    let name = path.to_str()?;
    let bytes: &[u8] = match name {
        "index.html" => include_bytes!("../../assets/ui/index.html"),
        "app.js" => include_bytes!("../../assets/ui/app.js"),
        "app.css" => include_bytes!("../../assets/ui/app.css"),
        _ => return None,
    };
    Some(UiAsset {
        content_type: ContentType::from_extension(
            path.extension()
                .and_then(|value| value.to_str())
                .unwrap_or(""),
        )
        .unwrap_or(ContentType::Binary),
        bytes: bytes.to_vec(),
    })
}

fn safe_asset_path(path: &Path) -> bool {
    path.components()
        .all(|component| matches!(component, Component::Normal(_)))
}

async fn configured_ui_asset(
    path: &Path,
    state: &State<crate::services::ui::LoadedUiConfiguration>,
) -> Option<UiAsset> {
    if !safe_asset_path(path) {
        return None;
    }
    if let Some(dist_dir) = &state.dist_dir {
        return filesystem_ui_asset(dist_dir, path).await;
    }
    embedded_ui_asset(path)
}

async fn filesystem_ui_asset(root: &Path, path: &Path) -> Option<UiAsset> {
    if !safe_asset_path(path) {
        return None;
    }
    let canonical_root = rocket::tokio::fs::canonicalize(root).await.ok()?;
    let target = rocket::tokio::fs::canonicalize(root.join(path))
        .await
        .ok()?;
    if !target.starts_with(&canonical_root) || !target.is_file() {
        return None;
    }
    let bytes = rocket::tokio::fs::read(target).await.ok()?;
    Some(UiAsset {
        content_type: ContentType::from_extension(
            path.extension()
                .and_then(|value| value.to_str())
                .unwrap_or(""),
        )
        .unwrap_or(ContentType::Binary),
        bytes,
    })
}

#[rocket::get("/app/<_path..>", rank = 100)]
async fn ui_app_path(
    _path: PathBuf,
    state: &State<crate::services::ui::LoadedUiConfiguration>,
) -> Option<UiAsset> {
    configured_ui_asset(Path::new("index.html"), state).await
}

#[rocket::get("/_linkkeys/assets/<path..>")]
async fn ui_asset(
    path: PathBuf,
    state: &State<crate::services::ui::LoadedUiConfiguration>,
) -> Option<UiAsset> {
    configured_ui_asset(&path, state).await
}

#[rocket::get("/_linkkeys/themes/operator/<path..>")]
async fn ui_theme_asset(
    path: PathBuf,
    state: &State<crate::services::ui::LoadedUiConfiguration>,
) -> Option<UiAsset> {
    filesystem_ui_asset(state.theme_dir.as_deref()?, &path).await
}

#[rocket::get("/_linkkeys/extensions/<id>/<path..>")]
async fn ui_extension_asset(
    id: &str,
    path: PathBuf,
    state: &State<crate::services::ui::LoadedUiConfiguration>,
) -> Option<UiAsset> {
    let extension = state
        .extension_assets
        .iter()
        .find(|extension| extension.id == id)?;
    filesystem_ui_asset(&extension.asset_dir, &path).await
}

struct BrowserSecurityHeaders;

#[rocket::async_trait]
impl Fairing for BrowserSecurityHeaders {
    fn info(&self) -> Info {
        Info {
            name: "LinkKeys browser security headers",
            kind: Kind::Response,
        }
    }

    async fn on_response<'r>(&self, request: &'r Request<'_>, response: &mut Response<'r>) {
        let style_source = if request.uri().path().as_str().starts_with("/app") {
            "style-src 'self'"
        } else {
            "style-src 'self' 'unsafe-inline'"
        };
        response.set_raw_header(
            "Content-Security-Policy",
            format!(
                "default-src 'self'; script-src 'self'; {style_source}; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
            ),
        );
        response.set_raw_header("X-Content-Type-Options", "nosniff");
        response.set_raw_header("Referrer-Policy", "no-referrer");
        if request.uri().path().as_str().starts_with("/app")
            || request.uri().path().as_str() == "/csil/v1/rpc"
        {
            response.set_raw_header("Cache-Control", "no-store");
        } else if request
            .uri()
            .path()
            .as_str()
            .starts_with("/_linkkeys/assets/")
        {
            response.set_raw_header("Cache-Control", "no-cache");
        }
        response.set_raw_header(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        );
    }
}

struct MarkReadyOnLiftoff(Arc<AtomicBool>);

#[rocket::async_trait]
impl Fairing for MarkReadyOnLiftoff {
    fn info(&self) -> Info {
        Info {
            name: "LinkKeys readiness after HTTP liftoff",
            kind: Kind::Liftoff,
        }
    }

    async fn on_liftoff(&self, _rocket: &rocket::Rocket<rocket::Orbit>) {
        self.0.store(true, Ordering::SeqCst);
        log::info!("Startup complete, server ready");
    }
}

// -- TLS + Launch --

fn generate_self_signed_cert() -> (String, String) {
    let certified_key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("Failed to generate self-signed cert");
    let cert_pem = certified_key.cert.pem();
    let key_pem = certified_key.key_pair.serialize_pem();
    (cert_pem, key_pem)
}

pub async fn launch_rocket(
    db_pool: DbPool,
    ready_flag: Arc<AtomicBool>,
    ui_configuration: crate::services::ui::LoadedUiConfiguration,
) {
    let disable_tls = env::var("DISABLE_TLS").unwrap_or_default() == "true";
    let default_port = if disable_tls { 8080 } else { 8443 };
    let port = crate::config::nonzero_u16_env("HTTPS_PORT", default_port).unwrap_or_else(|error| {
        eprintln!("HTTP server startup failed: {error}");
        std::process::exit(1);
    });

    let tls = if disable_tls {
        log::info!(
            "Starting Rocket HTTP server on port {} (TLS disabled)",
            port
        );
        None
    } else {
        log::info!("Starting Rocket HTTPS server on port {}", port);
        let (cert_pem, key_pem) = generate_self_signed_cert();
        Some(rocket::config::TlsConfig::from_bytes(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
        ))
    };

    // LinkKeys stores browser-session state in the database and uses an opaque
    // public cookie. Rocket still requires a process key for its cookie jar,
    // but LinkKeys does not use it as session state.
    let secret_key =
        rocket::config::SecretKey::generate().expect("Failed to generate Rocket secret key");

    let config = Config {
        port,
        address: "0.0.0.0".parse().unwrap(),
        tls,
        secret_key,
        ..Config::default()
    };

    let liftoff_ready = ready_flag.clone();
    let rocket_instance = build_rocket_with_ui(
        db_pool,
        ready_flag,
        Net::production(),
        config,
        ui_configuration,
    )
    .attach(MarkReadyOnLiftoff(liftoff_ready));
    if let Err(e) = rocket_instance.launch().await {
        log::error!("Rocket failed: {}", e);
        std::process::exit(1);
    }
}

/// Assemble the Rocket instance — all routes and managed state — for a given
/// pool, network seam, and config. `launch_rocket` wraps this with production
/// config and `Net::production()`; tests build it with a fake `Net` and drive it
/// through a `rocket::local` client, exercising every handler end-to-end with no
/// network socket. Route mounting (incl. the feature gates) is identical to
/// production so tests cover the real wiring.
pub fn build_rocket(
    db_pool: DbPool,
    ready_flag: Arc<AtomicBool>,
    net: Net,
    config: Config,
) -> rocket::Rocket<rocket::Build> {
    let ui_configuration = crate::services::ui::load().unwrap_or_else(|error| {
        panic!("Could not load runtime UI configuration: {}", error.message)
    });
    build_rocket_with_ui(db_pool, ready_flag, net, config, ui_configuration)
}

fn build_rocket_with_ui(
    db_pool: DbPool,
    ready_flag: Arc<AtomicBool>,
    net: Net,
    config: Config,
    ui_configuration: crate::services::ui::LoadedUiConfiguration,
) -> rocket::Rocket<rocket::Build> {
    let mut routes = if crate::config::headless() {
        // A headless relying party serves no person: health checks only. The
        // browser carrier is off, so Admin is reachable over TCP only.
        log::info!("Headless: browser UI, browser carrier, and password auth are off");
        if crate::config::headless_application_rpc() {
            // An application that can use only HTTPS reaches its relying
            // party here. `rpc_cbor` refuses each service that is not for
            // applications, so Admin stays on TCP only.
            log::info!("Headless: the application carrier (/csil/v1/rpc) is on");
            rocket::routes![healthcheck, readiness, hello_get, hello_post, rpc_cbor]
        } else {
            rocket::routes![healthcheck, readiness, hello_get, hello_post]
        }
    } else {
        rocket::routes![
            index,
            healthcheck,
            readiness,
            hello_get,
            hello_post,
            rpc_cbor,
            ui_app_path,
            ui_asset,
            ui_theme_asset,
            ui_extension_asset,
            rp_authorize_validate,
            rp_authorize_finalize,
        ]
    };

    // Mount password auth routes (login form) when enabled (default: true)
    if crate::services::password::authentication_enabled() {
        log::info!("Password auth enabled");
        routes.extend(rocket::routes![
            auth_authorize_get,
            auth_act_as_get,
            local_rp_browser::auth_local_rp_get,
        ]);
    }

    let nonce_store =
        nonce_store::NonceStore::new(db_pool.clone(), std::time::Duration::from_secs(300));
    let rp_claims_config = crate::rp_config::RpClaimsConfig::load_from_env();
    rocket::custom(config)
        .mount("/", routes)
        .register("/", rocket::catchers![default_catcher])
        .attach(BrowserSecurityHeaders)
        .manage(db_pool)
        .manage(ready_flag)
        .manage(nonce_store)
        .manage(rp_claims_config)
        .manage(ui_configuration.clone())
        .manage(net)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_with_callback(callback_url: &str) -> AuthRequest {
        liblinkkeys::auth_request::build_auth_request(
            "todandlorna.com",
            callback_url,
            "n",
            "k",
            None,
            None,
            liblinkkeys::generated::types::RelyingPartyApplication {
                application: liblinkkeys::generated::types::ApplicationRef {
                    subject_user_id: "app-account".to_string(),
                    subject_domain: "todandlorna.com".to_string(),
                    application_id: "app".to_string(),
                },
                display_name: "App".to_string(),
            },
        )
    }

    #[test]
    fn callback_host_in_rp_domain_is_not_shown() {
        for url in [
            "https://todandlorna.com/cb",
            "https://longhouse.todandlorna.com/auth/callback",
        ] {
            assert_eq!(
                callback_host_outside_rp_domain(&request_with_callback(url)),
                None
            );
        }
    }

    #[test]
    fn callback_host_outside_rp_domain_is_shown() {
        assert_eq!(
            callback_host_outside_rp_domain(&request_with_callback(
                "https://homegrafana.catalystsquad.com/login/callback"
            )),
            Some("homegrafana.catalystsquad.com".to_string())
        );
        assert_eq!(
            callback_host_outside_rp_domain(&request_with_callback(
                "https://evil-todandlorna.com/cb"
            )),
            Some("evil-todandlorna.com".to_string())
        );
    }
}
