// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
use rand::Rng;
use rocket::http::Status;
use std::env;

use crate::conversions::get_domain_name;
use crate::db::DbPool;
use liblinkkeys::generated::types::{ApplicationRef, RpError, RpErrorCode};

/// A core-operation failure: a transport status class plus a message that
/// names the failed step. The message is wire-safe (no internals, no secrets)
/// so the CSIL-RPC envelope's `error` field can carry it to the caller; the
/// full cause is logged server-side by the constructors below.
#[derive(Debug)]
pub(crate) struct CoreError {
    pub status: Status,
    /// The stable code an `Rp` operation with an `RpError` arm sends.
    pub code: RpErrorCode,
    pub message: String,
}

impl CoreError {
    /// The typed `RpError` reply for this failure.
    pub(crate) fn rp_error(&self) -> RpError {
        RpError {
            code: self.code,
            message: self.message.clone(),
        }
    }
}

/// Server-side fault: log the cause, put the step on the wire (500-class).
pub(crate) fn core_internal(step: &str, cause: impl std::fmt::Display) -> CoreError {
    log::error!("{step} failed: {cause}");
    CoreError {
        status: Status::InternalServerError,
        code: RpErrorCode::Internal,
        message: format!("{step} failed on the serving domain"),
    }
}

/// Upstream/peer fault: log the cause, put the step on the wire (502-class).
pub(crate) fn core_upstream(step: &str, cause: impl std::fmt::Display) -> CoreError {
    log::error!("{step} failed: {cause}");
    CoreError {
        status: Status::BadGateway,
        code: RpErrorCode::UpstreamFailed,
        message: format!("{step} failed"),
    }
}

/// Caller fault: the message alone is the diagnosis; nothing to log.
pub(crate) fn core_bad_request(message: &str) -> CoreError {
    CoreError {
        status: Status::BadRequest,
        code: RpErrorCode::BadRequest,
        message: message.to_string(),
    }
}

fn core_unauthorized(message: &str) -> CoreError {
    CoreError {
        status: Status::Unauthorized,
        code: RpErrorCode::BadRequest,
        message: message.to_string(),
    }
}

fn core_forbidden(message: &str) -> CoreError {
    CoreError {
        status: Status::Forbidden,
        code: RpErrorCode::BadRequest,
        message: message.to_string(),
    }
}

/// A refusal with a stable code an application can act on.
pub(crate) fn core_refused(code: RpErrorCode, message: &str) -> CoreError {
    CoreError {
        status: Status::Forbidden,
        code,
        message: message.to_string(),
    }
}

/// The application principal of an application account, or the refusal for
/// any other account.
pub(crate) fn caller_application(
    caller: &crate::db::models::User,
) -> Result<ApplicationRef, CoreError> {
    match (caller.is_application(), &caller.application_id) {
        (true, Some(application_id)) => Ok(ApplicationRef {
            subject_user_id: caller.id.clone(),
            subject_domain: get_domain_name(),
            application_id: application_id.clone(),
        }),
        _ => Err(core_refused(
            RpErrorCode::NotApplicationAccount,
            "the calling account is not an application account",
        )),
    }
}

/// How long a login started with `sign-request` can be finished at
/// `decrypt-token`.
const LOGIN_NONCE_TTL_SECONDS: i64 = 3600;

/// The stored form of a login nonce.
pub(crate) fn login_nonce_hash(nonce: &str) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(nonce.as_bytes()).into()
}

/// Refuse an assertion issued for another application of this RP.
fn check_assertion_application(
    assertion: &liblinkkeys::generated::types::IdentityAssertion,
    caller: &ApplicationRef,
) -> Result<(), CoreError> {
    if liblinkkeys::act_as::same_application(&assertion.application, caller) {
        Ok(())
    } else {
        Err(core_refused(
            RpErrorCode::ApplicationMismatch,
            "the assertion was issued for another application",
        ))
    }
}

/// Core of sign-request: build and sign an auth request for the login redirect
/// using this server's domain key. Used by the `Rp/sign-request` TCP op.
///
/// `caller_user_id` is the API-key account that called. It must be an
/// application account; the signed request names its application principal
/// (`ApplicationRef`): that account, this domain, and the account's
/// administrator-set `application_id`. The application cannot choose it. The
/// IDP keys standing consent by this application and shows its name. The callback may
/// be any https URL; this domain's signature authorizes it (see
/// `services::callback_url`).
pub(crate) fn sign_request_core(
    pool: &DbPool,
    rp_config: &crate::rp_config::RpClaimsConfig,
    caller_user_id: &str,
    req: liblinkkeys::generated::types::RpSignRequest,
) -> Result<liblinkkeys::generated::types::RpSignResponse, CoreError> {
    use crate::services::callback_url::{callback_host, CallbackUrlError};
    match callback_host(&req.callback_url) {
        Ok(_) => {}
        Err(CallbackUrlError::NotHttps) => {
            return Err(core_bad_request("callback_url must use https"))
        }
        Err(CallbackUrlError::Unparseable) => {
            return Err(core_bad_request("callback_url is not a valid https URL"))
        }
    }
    let caller = pool
        .find_user_by_id(caller_user_id)
        .map_err(|e| core_internal("sign-request: loading the calling account", e))?;
    let application = liblinkkeys::generated::types::RelyingPartyApplication {
        application: caller_application(&caller)?,
        display_name: caller.display_name,
    };
    let mut claim_request = req
        .requested_claims
        .or_else(|| rp_config.to_claim_request());
    if let Some(request) = claim_request.as_mut() {
        crate::services::rp_claim_check::prepare_request(request)?;
    }
    // `userinfo-fetch` enforces the claims that must be verified. The RP
    // keeps its own copy, because the IDP is not trusted to enforce them.
    let requirements = claim_request
        .as_ref()
        .map(crate::services::rp_claim_check::login_requirements)
        .unwrap_or_default();
    if requirements.is_empty() {
        // A repeated nonce must not keep the requirements of an older request.
        pool.take_rp_login_claim_requirements(&caller.id, &login_nonce_hash(&req.nonce))
            .map_err(|e| core_internal("sign-request: clearing the claim requirements", e))?;
    } else {
        pool.insert_rp_login_claim_requirements(
            &caller.id,
            &login_nonce_hash(&req.nonce),
            &requirements,
            liblinkkeys::timestamp::now_whole_milliseconds()
                + time::Duration::seconds(
                    crate::services::rp_claim_check::LOGIN_REQUIREMENT_TTL_SECONDS,
                ),
        )
        .map_err(|e| core_internal("sign-request: recording the claim requirements", e))?;
    }
    // `decrypt-token` admits a user only for a login this application
    // started, so a forged assertion cannot fill its distinct-user count.
    pool.insert_rp_login_nonce(
        &caller.id,
        &login_nonce_hash(&req.nonce),
        liblinkkeys::timestamp::now_whole_milliseconds()
            + time::Duration::seconds(LOGIN_NONCE_TTL_SECONDS),
    )
    .map_err(|e| core_internal("sign-request: recording the login", e))?;

    let domain_keys = pool
        .list_active_domain_keys()
        .map_err(|e| core_internal("sign-request: listing domain keys", e))?;
    let dk = super::pick_active_signing_key(&domain_keys)
        .ok_or_else(|| core_internal("sign-request", "no active signing key"))?;

    let passphrase = env::var("DOMAIN_KEY_PASSPHRASE")
        .map_err(|_| core_internal("sign-request", "DOMAIN_KEY_PASSPHRASE not set"))?;
    let sk_bytes =
        liblinkkeys::crypto::decrypt_private_key(&dk.private_key_encrypted, passphrase.as_bytes())
            .map_err(|e| core_internal("sign-request: decrypting domain key", e))?;

    let algorithm =
        crate::conversions::stored_signing_algorithm(&dk.algorithm).ok_or_else(|| {
            core_internal(
                "sign-request",
                format!("unsupported algorithm {}", dk.algorithm),
            )
        })?;

    let mut request = liblinkkeys::auth_request::build_auth_request(
        &get_domain_name(),
        &req.callback_url,
        &req.nonce,
        &dk.id,
        claim_request,
        req.flow_context,
        application,
    );
    request.authentication_requirements = req.authentication_requirements;

    // Attach claims the RP asserts about itself: self-asserted ones signed now
    // with our domain key, plus any pre-signed third-party claims loaded from a
    // file. The whole request is signed below, so these ride inside the RP's
    // authenticated request.
    let domain = get_domain_name();
    // Attestation time: signed, so normalize to whole seconds for a
    // byte-identical round-trip through storage (same rule as claim expiry).
    let attested_at = liblinkkeys::timestamp::now_whole_seconds();
    let mut rp_claims: Vec<liblinkkeys::generated::types::DomainClaim> = rp_config
        .self_claims
        .iter()
        .map(|c| {
            liblinkkeys::domain_claims::sign_domain_claim(
                &liblinkkeys::domain_claims::DomainClaimSpec {
                    claim_type: &c.claim_type,
                    claim_value: c.value.as_bytes(),
                    subject_domain: &domain,
                    expires_at: None,
                    attested_at,
                },
                &[liblinkkeys::claims::ClaimSigner {
                    domain: &domain,
                    key_id: &dk.id,
                    algorithm,
                    private_key_bytes: &sk_bytes,
                }],
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| core_internal("sign-request: signing self claims", e))?;
    rp_claims.extend(crate::rp_config::load_signed_domain_claims());
    if !rp_claims.is_empty() {
        request.relying_party_claims = Some(rp_claims);
    }

    let signed =
        liblinkkeys::auth_request::sign_auth_request(&request, &dk.id, algorithm, &sk_bytes)
            .map_err(|e| core_internal("sign-request: signing", format!("{e:?}")))?;

    let encoded = liblinkkeys::encoding::signed_auth_request_to_url_param(&signed)
        .map_err(|e| core_internal("sign-request: encoding", format!("{e:?}")))?;

    Ok(liblinkkeys::generated::types::RpSignResponse {
        signed_request: encoded,
    })
}

/// Core of decrypt-token: decrypt the RP's encrypted callback token with one of
/// this server's encryption keys, for the application account `caller`.
///
/// The token must carry an assertion for the caller's own application
/// (`application_mismatch` otherwise), so one tenant of a shared RP cannot read
/// another's tokens. The assertion is then verified against the issuing
/// domain's keys, and its nonce must be one that this application's
/// `sign-request` recorded and that is still open. Only then is the user
/// admitted to the application's distinct-user count
/// (`application_user_limit` when a new user would go over it), and the login
/// closed. Without both checks, anyone could fill an application's limit with
/// forged tokens sent to its callback, signed by a domain of their own. An
/// application cannot skip this step: it holds no domain key.
pub(crate) async fn decrypt_token_core(
    pool: &DbPool,
    net: &crate::net::Net,
    caller: &crate::db::models::User,
    encrypted_token: &str,
) -> Result<liblinkkeys::generated::types::RpDecryptResponse, CoreError> {
    let application = caller_application(caller)?;
    let plaintext = decrypt_token_plaintext(pool, encrypted_token)?;
    let signed = liblinkkeys::generated::decode_signed_identity_assertion(&plaintext)
        .map_err(|_| core_bad_request("decrypt-token: the token holds no identity assertion"))?;
    let unverified = liblinkkeys::generated::decode_identity_assertion(&signed.assertion)
        .map_err(|_| core_bad_request("decrypt-token: the token holds no identity assertion"))?;
    check_assertion_application(&unverified, &application)?;

    let domain_keys = fetch_domain_keys(pool, net, &unverified.domain)
        .await
        .map_err(|e| {
            core_upstream(
                &format!("decrypt-token: fetching {}'s keys", unverified.domain),
                e,
            )
        })?;
    let assertion = liblinkkeys::assertions::verify_assertion(&signed, &domain_keys)
        .map_err(|_| core_bad_request("decrypt-token: the assertion does not verify"))?;
    check_assertion_application(&assertion, &application)?;
    let nonce_hash = login_nonce_hash(&assertion.nonce);
    let now = liblinkkeys::timestamp::now_whole_milliseconds();
    if !pool
        .rp_login_nonce_open(&caller.id, &nonce_hash, now)
        .map_err(|e| core_internal("decrypt-token: reading the login", e))?
    {
        return Err(core_bad_request(
            "decrypt-token: the assertion is not for an open login this application started",
        ));
    }

    let passphrase = env::var("DOMAIN_KEY_PASSPHRASE")
        .map_err(|_| core_internal("decrypt-token", "DOMAIN_KEY_PASSPHRASE not set"))?;
    let identity = format!("{}@{}", assertion.user_id, assertion.domain);
    match crate::services::applications::admit_user(
        pool,
        &caller.id,
        &passphrase,
        &identity,
        liblinkkeys::timestamp::now_whole_milliseconds(),
    ) {
        Ok(crate::services::applications::Admission::Admitted) => {}
        Ok(crate::services::applications::Admission::Full) => {
            return Err(core_refused(
                RpErrorCode::ApplicationUserLimit,
                "this application has reached its limit of distinct users",
            ))
        }
        Err(e) => return Err(core_internal("decrypt-token: counting the user", e)),
    }
    // A login is finished once. A failure above leaves it open for a retry.
    pool.consume_rp_login_nonce(&caller.id, &nonce_hash)
        .map_err(|e| core_internal("decrypt-token: closing the login", e))?;

    let signed_assertion = base64ct::Base64UrlUnpadded::encode_string(&plaintext);
    Ok(liblinkkeys::generated::types::RpDecryptResponse { signed_assertion })
}

/// Open an encrypted callback token with this domain's encryption keys and
/// return the plaintext (CBOR of a `SignedIdentityAssertion`).
fn decrypt_token_plaintext(pool: &DbPool, encrypted_token: &str) -> Result<Vec<u8>, CoreError> {
    let encrypted_token = liblinkkeys::encoding::encrypted_token_from_url_param(encrypted_token)
        .map_err(|_| core_bad_request("decrypt-token: the encrypted token is malformed"))?;

    // Absent `suite` means the mandatory-to-implement baseline (aes-256-gcm).
    // An unknown suite number already failed to decode.
    let suite = liblinkkeys::crypto::resolve_aead_suite(encrypted_token.suite.as_ref());

    let domain_keys = pool
        .list_active_domain_keys()
        .map_err(|e| core_internal("decrypt-token: listing domain keys", e))?;

    let passphrase = env::var("DOMAIN_KEY_PASSPHRASE")
        .map_err(|_| core_internal("decrypt-token", "DOMAIN_KEY_PASSPHRASE not set"))?;

    // Try each active ENCRYPTION key (key_usage == "encrypt") of the KEM the
    // token names; its decrypted private key is the KEM seed.
    let wanted = encrypted_token.kem.as_str();
    for dk in domain_keys
        .iter()
        .filter(|k| k.key_usage == "encrypt" && k.algorithm == wanted)
    {
        let sk_bytes = match liblinkkeys::crypto::decrypt_private_key(
            &dk.private_key_encrypted,
            passphrase.as_bytes(),
        ) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if let Ok(plaintext) = liblinkkeys::crypto::sealed_box_decrypt(
            &encrypted_token.kem,
            &encrypted_token.kem_ciphertext,
            &encrypted_token.nonce,
            &encrypted_token.ciphertext,
            &sk_bytes,
            &suite,
        ) {
            return Ok(plaintext.to_vec());
        }
    }

    Err(core_bad_request(
        "decrypt-token: no active encryption key of this domain opens the token",
    ))
}

/// Extract the bare host from an `https://` API base, dropping scheme, any
/// userinfo, port, and path. Returns `None` if there is no parseable host.
/// Used only to detect the single-instance IDP+RP self-call; hostnames are
/// compared case-insensitively by the caller.
fn api_base_host(api_base: &str) -> Option<&str> {
    let rest = api_base.strip_prefix("https://")?;
    let host_with_extras = rest.split(['/', '?', '#']).next()?;
    let after_userinfo = match host_with_extras.rsplit_once('@') {
        Some((_, host)) => host,
        None => host_with_extras,
    };
    // Strip a trailing `:port`, but only when it's all digits — this leaves
    // bracketed IPv6 hosts intact.
    let host = match after_userinfo.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => after_userinfo,
    };
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// Core of userinfo-fetch: fetch a user's claims from the IDP on the relying
/// party's behalf. Shared by the web JSON route and the `Rp/userinfo-fetch` TCP
/// op. On the single-instance self path it redeems locally with a proof-of-
/// possession request; on the remote path it redeems over the server-to-server
/// CSIL-RPC transport, where our client proof in the channel binding
/// (`Handshake/bind`) proves we are the assertion's audience (so the token
/// alone suffices — no PoP signature).
pub(crate) async fn fetch_userinfo_core(
    pool: &DbPool,
    net: &crate::net::Net,
    caller: &crate::db::models::User,
    token: String,
    api_base: &str,
    domain: &str,
) -> Result<liblinkkeys::generated::types::UserInfo, CoreError> {
    if !api_base.starts_with("https://") {
        return Err(core_bad_request("userinfo-fetch: api_base must be https"));
    }
    // The redemption is single-use, so refuse another application's token
    // before it is spent. The IDP checks the signature.
    let application = caller_application(caller)?;
    let signed = liblinkkeys::encoding::assertion_from_url_param(&token)
        .map_err(|_| core_bad_request("userinfo-fetch: the token is not a signed assertion"))?;
    let assertion = liblinkkeys::generated::decode_identity_assertion(&signed.assertion)
        .map_err(|_| core_bad_request("userinfo-fetch: the token is not a signed assertion"))?;
    if assertion.domain != domain || assertion.audience != get_domain_name() {
        return Err(core_bad_request(
            "userinfo-fetch: wrong identity domain or audience",
        ));
    }
    check_assertion_application(&assertion, &application)?;

    // Single-instance IDP+RP: when the IDP API we'd call is our own published
    // API host, redeem locally instead of going over the network to ourselves.
    // There is exactly one IDP per domain, so the host alone identifies it —
    // port and path are irrelevant. We match against API_HOSTNAME (the host we
    // actually publish in our `_linkkeys` api= record), which need not equal our
    // domain name. The local path builds a self-signed PoP request and runs the
    // full PoP-verify, single-use nonce burn, and claim lookup that the network
    // round-trip would trigger.
    let our_api_host = env::var("API_HOSTNAME").unwrap_or_else(|_| get_domain_name());
    if api_base_host(api_base).is_some_and(|h| h.eq_ignore_ascii_case(&our_api_host)) {
        let signed = build_self_signed_userinfo_request(pool, token)?;
        // build_userinfo_signed logs its own cause at each failure site.
        return super::build_userinfo_signed(pool, net, &signed)
            .await
            .map_err(|status| CoreError {
                status,
                code: if status.code == 500 {
                    RpErrorCode::Internal
                } else {
                    RpErrorCode::BadRequest
                },
                message: "userinfo-fetch: local redemption failed".to_string(),
            });
    }

    // Remote IDP: redeem over the server-to-server CSIL-RPC transport
    // (`Identity/get-user-info`). Our client proof in the channel bind proves we
    // are the assertion's audience — the IDP binds the redemption to the
    // DNS-pinned client domain — so the token alone suffices over TCP; the explicit
    // proof-of-possession signature the HTTPS path carries is unnecessary here.
    let fingerprints = lookup_linkkeys_fingerprints(net, domain)
        .await
        .map_err(|e| core_upstream(&format!("userinfo-fetch: DNS anchors for {domain}"), e))?;
    let (addr, hostname) = lookup_tcp_target(net, domain)
        .await
        .map_err(|e| core_upstream(&format!("userinfo-fetch: tcp target for {domain}"), e))?;
    let client_identity = own_client_identity(pool);
    let payload = liblinkkeys::generated::encode_get_user_info_request(
        &liblinkkeys::generated::types::GetUserInfoRequest {
            token: token.into_bytes(),
        },
    )
    .map_err(|e| core_internal("userinfo-fetch: encoding get-user-info", e))?;
    let resp_bytes = net
        .rpc
        .call(
            &addr,
            &hostname,
            fingerprints,
            client_identity,
            "Identity",
            "get-user-info",
            payload,
            None,
        )
        .await
        .map_err(|e| core_upstream(&format!("userinfo-fetch: get-user-info from {domain}"), e))?;
    liblinkkeys::generated::decode_user_info(&resp_bytes)
        .map_err(|e| core_upstream(&format!("userinfo-fetch: decoding {domain}'s response"), e))
}

/// Fetch a user's claims from the IDP on the relying party's behalf, proving
/// we are the assertion's audience (crypto-06).
///
/// This is the RP-side counterpart to the IDP's `/v1alpha/userinfo`: the calling
/// app (which holds no domain key) delegates here.
/// Build a proof-of-possession `SignedUserInfoRequest` signed with one of this
/// domain's signing keys, inlining our signing keys so a first-contact IDP can
/// pin them to our DNS `fp=`. Used only on the single-instance self-redeem path,
/// where the IDP being called is us.
fn build_self_signed_userinfo_request(
    pool: &DbPool,
    token: String,
) -> Result<liblinkkeys::generated::types::SignedUserInfoRequest, CoreError> {
    let domain_keys = pool
        .list_active_domain_keys()
        .map_err(|e| core_internal("self-userinfo: listing domain keys", e))?;
    let signing_keys: Vec<_> = domain_keys
        .iter()
        .filter(|k| k.key_usage == "sign")
        .collect();
    if signing_keys.is_empty() {
        return Err(core_internal("self-userinfo", "no active signing key"));
    }
    let dk = signing_keys[rand::thread_rng().gen_range(0..signing_keys.len())];

    let passphrase = env::var("DOMAIN_KEY_PASSPHRASE")
        .map_err(|_| core_internal("self-userinfo", "DOMAIN_KEY_PASSPHRASE not set"))?;
    let sk_bytes =
        liblinkkeys::crypto::decrypt_private_key(&dk.private_key_encrypted, passphrase.as_bytes())
            .map_err(|e| core_internal("self-userinfo: decrypting domain key", e))?;
    let algorithm =
        crate::conversions::stored_signing_algorithm(&dk.algorithm).ok_or_else(|| {
            core_internal(
                "self-userinfo",
                format!("unsupported algorithm {}", dk.algorithm),
            )
        })?;

    let mut nonce_bytes = [0u8; 16];
    rand::thread_rng().fill(&mut nonce_bytes[..]);
    let nonce = base64ct::Base64UrlUnpadded::encode_string(&nonce_bytes);

    let request = liblinkkeys::userinfo::build_user_info_request(
        token.into_bytes(),
        &get_domain_name(),
        &nonce,
    );

    let inlined: Vec<liblinkkeys::generated::types::DomainPublicKey> =
        signing_keys.iter().map(|k| (*k).into()).collect();

    liblinkkeys::userinfo::sign_user_info_request(
        &request,
        &dk.id,
        algorithm,
        &sk_bytes,
        Some(inlined),
    )
    .map_err(|e| core_internal("self-userinfo: signing request", format!("{e:?}")))
}

/// Core of verify-assertion: verify a signed assertion against the issuing
/// domain's published keys (fetched via DNS + the server-to-server transport).
/// Shared by the web JSON route and the `Rp/verify-assertion` TCP op.
pub(crate) async fn verify_assertion_core(
    pool: &DbPool,
    net: &crate::net::Net,
    caller: &crate::db::models::User,
    signed_assertion: &str,
    expected_domain: &str,
) -> Result<liblinkkeys::generated::types::RpVerifyResponse, CoreError> {
    let application = caller_application(caller)?;
    // Decode the signed assertion from base64url
    let cbor_bytes = base64ct::Base64UrlUnpadded::decode_vec(signed_assertion)
        .map_err(|_| core_bad_request("verify-assertion: the assertion is not valid base64url"))?;
    let signed = liblinkkeys::generated::decode_signed_identity_assertion(cbor_bytes.as_slice())
        .map_err(|_| {
            core_bad_request("verify-assertion: the assertion is not a SignedIdentityAssertion")
        })?;

    // Fetch the domain's public keys
    let domain_keys = fetch_domain_keys(pool, net, expected_domain)
        .await
        .map_err(|e| {
            core_upstream(
                &format!("verify-assertion: fetching {expected_domain}'s keys"),
                e,
            )
        })?;

    // Verify the assertion
    let assertion =
        liblinkkeys::assertions::verify_assertion(&signed, &domain_keys).map_err(|_| {
            core_unauthorized("verify-assertion: no trusted key of the domain signed it")
        })?;
    check_assertion_application(&assertion, &application)?;

    Ok(liblinkkeys::generated::types::RpVerifyResponse {
        assertion,
        verified: true,
    })
}

use base64ct::Encoding as _;

/// Fetch a relying party's active public keys, preferring the local DB
/// when this server is the relying party (single instance acts as both
/// IDP and RP). Falls back to DNS+HTTP fetch otherwise.
pub async fn fetch_rp_keys(
    pool: &DbPool,
    net: &crate::net::Net,
    rp_domain: &str,
) -> Result<Vec<liblinkkeys::generated::types::DomainPublicKey>, Box<dyn std::error::Error>> {
    if rp_domain == get_domain_name() {
        let keys = pool.list_active_domain_keys()?;
        return Ok(keys.iter().map(Into::into).collect());
    }
    fetch_domain_keys(pool, net, rp_domain).await
}

/// Resolve a domain's `_linkkeys` trust-anchor record into its valid fingerprint
/// set. Only syntactically valid (64-hex) fingerprints can pin anything, and a
/// record with none fails closed.
pub(crate) async fn lookup_linkkeys_fingerprints(
    net: &crate::net::Net,
    domain: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let dns_name = liblinkkeys::dns::linkkeys_dns_name(domain);
    let txts = net
        .dns
        .txt_lookup(&dns_name)
        .await
        .map_err(|e| format!("_linkkeys lookup for {} failed: {}", domain, e))?;

    let record = txts
        .iter()
        .find_map(|t| liblinkkeys::dns::parse_linkkeys_txt(t).ok())
        .ok_or_else(|| format!("no valid _linkkeys record for {}", domain))?;

    let fingerprints: Vec<String> = record
        .fingerprints
        .iter()
        .filter(|f| liblinkkeys::dns::is_valid_fingerprint(f))
        .cloned()
        .collect();
    if fingerprints.is_empty() {
        return Err(format!(
            "_linkkeys record for {} publishes no valid fingerprints; cannot pin keys",
            domain
        )
        .into());
    }
    Ok(fingerprints)
}

/// Resolve a domain's `_linkkeys_apis` record into its service endpoints (the
/// `tcp=` protocol service and/or the `https=` browser API base).
pub(crate) async fn lookup_linkkeys_apis(
    net: &crate::net::Net,
    domain: &str,
) -> Result<liblinkkeys::dns::LinkKeysApis, Box<dyn std::error::Error>> {
    let dns_name = liblinkkeys::dns::linkkeys_apis_dns_name(domain);
    let txts = net
        .dns
        .txt_lookup(&dns_name)
        .await
        .map_err(|e| format!("_linkkeys_apis lookup for {} failed: {}", domain, e))?;

    txts.iter()
        .find_map(|t| liblinkkeys::dns::parse_linkkeys_apis_txt(t).ok())
        .ok_or_else(|| format!("no valid _linkkeys_apis record for {}", domain).into())
}

/// Resolve a domain's server-to-server TCP target from its `_linkkeys_apis`
/// `tcp=` record: the `host:port` to dial and the SNI/cert hostname to pin. The
/// `tcp=` endpoint is the first-class transport for peer calls; fails closed when
/// the domain advertises no `tcp=` endpoint.
pub(crate) async fn lookup_tcp_target(
    net: &crate::net::Net,
    domain: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let addr = lookup_linkkeys_apis(net, domain)
        .await?
        .tcp
        .ok_or_else(|| format!("_linkkeys_apis for {} advertises no tcp= endpoint", domain))?;
    let hostname = linkkeys_rpc_client::extract_hostname(&addr).to_string();
    Ok((addr, hostname))
}

/// This domain's identity for the channel bind of outbound server-to-server
/// calls (its current active signing key; see
/// `tcp::binding::own_domain_identity`), or `None` when this process holds
/// no usable domain key. When present, the peer verifies it and binds the
/// call to our domain (e.g. audience binding on `/userinfo`).
fn own_client_identity(pool: &DbPool) -> Option<linkkeys_rpc_client::DomainIdentity> {
    crate::tcp::binding::own_domain_identity(pool)
        .map_err(|e| log::warn!("outbound call without a client identity: {e}"))
        .ok()
}

/// Look up only the DNS-published fingerprint set for a domain (no key fetch).
/// Used to pin RP-inlined public keys on the `/userinfo` PoP fast path.
pub async fn fetch_dns_fingerprints(
    net: &crate::net::Net,
    domain: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    lookup_linkkeys_fingerprints(net, domain).await
}

/// Resolve the signing keys used to verify a relying party's proof-of-possession
/// signature on a `/userinfo` request.
///
/// Prefers keys the RP inlined in the request, but only after pinning each one's
/// recomputed fingerprint to the RP domain's DNS `fp=` set — this avoids an HTTP
/// key fetch (per the binding spec) while never trusting attacker-supplied keys.
/// When we are the relying party (single-instance IDP+RP) our own DB is
/// authoritative and the inlined hint is ignored. Falls back to the
/// authoritative fetch (DNS + HTTP, already pinned) when no inlined key pins.
pub async fn resolve_rp_signing_keys(
    pool: &DbPool,
    net: &crate::net::Net,
    relying_party: &str,
    inlined: Option<&[liblinkkeys::generated::types::DomainPublicKey]>,
) -> Result<Vec<liblinkkeys::generated::types::DomainPublicKey>, Box<dyn std::error::Error>> {
    if relying_party != get_domain_name() {
        if let Some(keys) = inlined {
            if !keys.is_empty() {
                let fps = fetch_dns_fingerprints(net, relying_party).await?;
                let pinned = liblinkkeys::dns::pin_keys_to_fingerprints(keys.to_vec(), &fps);
                if !pinned.is_empty() {
                    return Ok(pinned);
                }
            }
        }
    }
    fetch_rp_keys(pool, net, relying_party).await
}

/// Fetch a domain's public keys: pin set from `_linkkeys`, key bodies from the
/// `_linkkeys_apis` `tcp=` endpoint over the server-to-server CSIL-RPC transport
/// (`DomainKeys/get-domain-keys`). Each returned key's recomputed fingerprint
/// must be a member of the published `fp=` set (or vouched by a pinned signing
/// key), else it is dropped; an empty result fails closed. The wire
/// `fingerprint` field is never trusted — it is recomputed.
pub async fn fetch_domain_keys(
    pool: &DbPool,
    net: &crate::net::Net,
    domain: &str,
) -> Result<Vec<liblinkkeys::generated::types::DomainPublicKey>, Box<dyn std::error::Error>> {
    // A single-instance IDP+RP is authoritative for its own keys: read them
    // from the local DB rather than fetching them over the network from ourselves.
    if domain == get_domain_name() {
        let keys = pool.list_active_domain_keys()?;
        return Ok(keys.iter().map(Into::into).collect());
    }

    // Fingerprints (trust anchor) come from `_linkkeys`; the TCP endpoint
    // (transport) from `_linkkeys_apis`. Key integrity comes from the pin below,
    // not the transport — but the fingerprints also authenticate the server's
    // channel binding, so we only ever speak to a holder of a listed key.
    let fingerprints = lookup_linkkeys_fingerprints(net, domain).await?;

    let (addr, hostname) = lookup_tcp_target(net, domain).await?;
    let fetched = fetch_domain_keys_response(net, domain, &addr, &hostname, &fingerprints).await;

    // SEC-01: enforce the TOFU pin before trusting any keys for this domain. A
    // first contact pins the set; a single-key rotation is accepted and re-pinned;
    // a full replacement is accepted only along the signed succession chain that
    // the domain served; anything else fails closed (and is queued for admin
    // review). The pin check runs also when the fetch failed, so a mismatch is
    // always queued.
    let evidence = fetched.as_ref().ok().and_then(|r| {
        r.successions
            .as_deref()
            .map(|successions| crate::services::pins::SuccessionEvidence {
                keys: &r.keys,
                successions,
            })
    });
    if !crate::services::pins::check_and_update_pin_with(pool, domain, &fingerprints, evidence)
        .is_trusted()
    {
        return Err(format!(
            "refusing keys for {}: its pinned DNS fingerprint set changed unexpectedly; queued for admin review",
            domain
        )
        .into());
    }
    let resp = fetched?;

    // Establish the trusted key set: signing keys pinned to the DNS fp= set,
    // and encryption keys trusted via a signing-key vouch (verify_key_vouch).
    let mut trusted = liblinkkeys::dns::trust_keys(resp.keys, &fingerprints);
    if trusted.is_empty() {
        return Err(format!(
            "no key fetched for {} was trusted (no DNS-pinned signer / vouch)",
            domain
        )
        .into());
    }

    // SEC-08: if the domain signals recent revocations, pull + verify them and
    // drop any key it has provably revoked from the trusted set for this call.
    // Best-effort: a failed fetch never blocks the login (we simply haven't
    // learned of any revocation yet — the other keys stay trusted).
    if resp.recent_revocations_available == Some(true) {
        let revoked = fetch_and_apply_revocations(
            pool,
            net,
            domain,
            &addr,
            &hostname,
            &fingerprints,
            &trusted,
        )
        .await;
        if !revoked.is_empty() {
            trusted.retain(|k| !revoked.contains(&k.key_id));
        }
    }

    Ok(trusted)
}

/// Fetch `domain`'s `DomainKeys/get-domain-keys` response over TCP. The
/// channel binding authenticates the server against `fingerprints` (fresh
/// DNS); the caller still runs the pin check before it uses anything from the
/// response.
async fn fetch_domain_keys_response(
    net: &crate::net::Net,
    domain: &str,
    addr: &str,
    hostname: &str,
    fingerprints: &[String],
) -> Result<liblinkkeys::generated::types::GetDomainKeysResponse, String> {
    let payload = liblinkkeys::generated::encode_empty_request(
        &liblinkkeys::generated::types::EmptyRequest {},
    )
    .map_err(|e| e.to_string())?;
    let bytes = net
        .rpc
        .call(
            addr,
            hostname,
            fingerprints.to_vec(),
            None,
            "DomainKeys",
            "get-domain-keys",
            payload,
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
    liblinkkeys::generated::decode_get_domain_keys_response(&bytes)
        .map_err(|e| format!("decoding get-domain-keys response from {domain} failed: {e}"))
}

/// The key succession that `domain` serves, fetched for a pin recheck. `None`
/// when the domain serves none or the fetch fails; the pin check then has no
/// evidence and treats a full replacement as a mismatch.
pub async fn fetch_succession_response(
    net: &crate::net::Net,
    domain: &str,
    fingerprints: &[String],
) -> Option<liblinkkeys::generated::types::GetDomainKeysResponse> {
    let (addr, hostname) = lookup_tcp_target(net, domain).await.ok()?;
    match fetch_domain_keys_response(net, domain, &addr, &hostname, fingerprints).await {
        Ok(r) if r.successions.is_some() => Some(r),
        Ok(_) => None,
        Err(e) => {
            log::warn!("pin recheck: fetching keys of {domain} failed: {e}");
            None
        }
    }
}

/// Pull `domain`'s issued revocation certs (public read) and apply the verified
/// ones. Returns the provably-revoked key ids. Any error is logged and yields an
/// empty result — revocation delivery is best-effort and must not fail a login.
#[allow(clippy::too_many_arguments)]
async fn fetch_and_apply_revocations(
    pool: &DbPool,
    net: &crate::net::Net,
    domain: &str,
    addr: &str,
    hostname: &str,
    fingerprints: &[String],
    trusted: &[liblinkkeys::generated::types::DomainPublicKey],
) -> Vec<String> {
    let since = liblinkkeys::timestamp::now_whole_milliseconds()
        - time::Duration::days(crate::services::revocations::fetch_default_days());
    let payload = liblinkkeys::generated::encode_get_revocations_request(
        &liblinkkeys::generated::types::GetRevocationsRequest { since: Some(since) },
    );
    let payload = match payload {
        Ok(payload) => payload,
        Err(e) => {
            log::warn!("encoding get-revocations for {domain} failed (continuing): {e}");
            return Vec::new();
        }
    };
    let resp_bytes = match net
        .rpc
        .call(
            addr,
            hostname,
            fingerprints.to_vec(),
            None,
            "DomainKeys",
            "get-revocations",
            payload,
            None,
        )
        .await
    {
        Ok(b) => b,
        Err(e) => {
            log::warn!("get-revocations for {domain} failed (continuing): {e}");
            return Vec::new();
        }
    };
    match liblinkkeys::generated::decode_get_revocations_response(&resp_bytes) {
        Ok(resp) => crate::services::revocations::apply(pool, domain, trusted, &resp.revocations),
        Err(e) => {
            log::warn!("decoding get-revocations from {domain} failed (continuing): {e}");
            Vec::new()
        }
    }
}

/// Deposit a signed claim to `domain`'s IDP over the server-to-server CSIL-RPC
/// transport (the `tcp=` endpoint, `Attestation/deposit-claim` op).
/// Server-to-server: an issuer pushes an attestation it signed to the subject's
/// home domain, which verifies + stores it. The deposit carries
/// `signing_request`, the signed request of the subject that this claim
/// answers: the home domain refuses a deposit without a live request of its
/// own, and stores one claim of each claim type for one request. The claim's
/// own signature and that request are the authority, so no client cert is
/// required — but we still pin the subject
/// domain's TLS server cert to its DNS fingerprints so we only ever deliver to
/// the real domain. Returns Err with a human message on any failure so the
/// caller can fall back (e.g. hand the claim to the user out-of-band).
pub(super) async fn deposit_claim_to_domain(
    net: &crate::net::Net,
    domain: &str,
    claim: &liblinkkeys::generated::types::Claim,
    signing_request: &liblinkkeys::generated::types::SignedSigningRequest,
) -> Result<(), String> {
    let fingerprints = lookup_linkkeys_fingerprints(net, domain)
        .await
        .map_err(|e| e.to_string())?;
    let (addr, hostname) = lookup_tcp_target(net, domain)
        .await
        .map_err(|e| e.to_string())?;
    let payload = liblinkkeys::generated::encode_deposit_claim_request(
        &liblinkkeys::generated::types::DepositClaimRequest {
            claim: claim.clone(),
            signing_request: signing_request.clone(),
        },
    )
    .map_err(|e| format!("encoding deposit-claim request: {e}"))?;
    let resp_bytes = net
        .rpc
        .call(
            &addr,
            &hostname,
            fingerprints,
            None,
            "Attestation",
            "deposit-claim",
            payload,
            None,
        )
        .await
        .map_err(|e| format!("{} rejected the claim: {}", domain, e))?;
    let resp = liblinkkeys::generated::decode_deposit_claim_response(&resp_bytes)
        .map_err(|e| e.to_string())?;
    if !resp.stored {
        return Err(format!("{} rejected the claim", domain));
    }
    Ok(())
}

fn rp_issue_claim_allowed(claim_type: &str) -> bool {
    std::env::var("RP_ISSUE_CLAIMS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .any(|ct| ct == claim_type)
}

/// Issue an attested claim as this RP domain from a user/home-domain signed
/// signing request, then try to deposit it back to the subject's home domain.
/// Used by browser-facing demo apps that do not hold the domain key themselves.
pub(crate) async fn issue_attestation_core(
    pool: &DbPool,
    net: &crate::net::Net,
    signed_request: liblinkkeys::generated::types::SignedSigningRequest,
    claim_type: &str,
    claim_value: &[u8],
) -> Result<liblinkkeys::generated::types::RpIssueAttestationResponse, CoreError> {
    if !rp_issue_claim_allowed(claim_type) {
        return Err(core_forbidden(
            "issue-attestation: this domain does not issue that claim type",
        ));
    }

    let preview = liblinkkeys::generated::decode_signing_request(&signed_request.request)
        .map_err(|_| core_bad_request("issue-attestation: the signing request is malformed"))?;
    if !preview
        .requested_claim_types
        .iter()
        .any(|requested| requested == claim_type)
    {
        return Err(core_bad_request(
            "issue-attestation: the signing request does not ask for that claim type",
        ));
    }

    let issuer_domain = get_domain_name();
    if preview.issuer_domain != issuer_domain {
        return Err(core_forbidden(
            "issue-attestation: the signing request names a different issuer domain",
        ));
    }

    let keys = fetch_domain_keys(pool, net, &preview.subject_domain)
        .await
        .map_err(|e| {
            core_upstream(
                &format!(
                    "issue-attestation: fetching {}'s keys",
                    preview.subject_domain
                ),
                e,
            )
        })?;
    let keysets = vec![liblinkkeys::claims::DomainKeySet {
        domain: preview.subject_domain.clone(),
        keys,
    }];
    let request = liblinkkeys::signing_request::verify_signing_request(
        &signed_request,
        &preview.subject_domain,
        &issuer_domain,
        &keysets,
    )
    .map_err(|_| core_unauthorized("issue-attestation: the signing request's signature failed"))?;

    let claim = crate::services::attestation::issue_attested_claim(
        pool,
        &request.subject_user_id,
        &request.subject_domain,
        claim_type,
        claim_value,
    )
    .map_err(|e| CoreError {
        status: match e.code {
            403 => Status::Forbidden,
            400 => Status::BadRequest,
            _ => Status::InternalServerError,
        },
        code: match e.code {
            400 | 403 => RpErrorCode::BadRequest,
            _ => RpErrorCode::Internal,
        },
        message: format!("issue-attestation: {}", e.message),
    })?;

    let deposited = match deposit_claim_to_domain(
        net,
        &request.subject_domain,
        &claim,
        &signed_request,
    )
    .await
    {
        Ok(()) => true,
        Err(e) => {
            log::warn!(
                "Attested claim deposit failed for subject domain {} and claim type {}: {}",
                request.subject_domain,
                claim_type,
                e
            );
            false
        }
    };
    Ok(liblinkkeys::generated::types::RpIssueAttestationResponse { claim, deposited })
}

#[cfg(test)]
mod tests {
    use super::api_base_host;

    #[test]
    fn api_base_host_strips_scheme_port_and_path() {
        assert_eq!(
            api_base_host("https://idp.example.com"),
            Some("idp.example.com")
        );
        assert_eq!(
            api_base_host("https://idp.example.com:8443"),
            Some("idp.example.com")
        );
        assert_eq!(
            api_base_host("https://idp.example.com:8443/v1alpha/userinfo"),
            Some("idp.example.com")
        );
        assert_eq!(
            api_base_host("https://idp.example.com/path?q=1#frag"),
            Some("idp.example.com")
        );
        // userinfo segment is dropped, host preserved
        assert_eq!(
            api_base_host("https://user@idp.example.com:443/x"),
            Some("idp.example.com")
        );
        // bracketed IPv6 host with a port keeps the brackets
        assert_eq!(api_base_host("https://[::1]:8443/x"), Some("[::1]"));
    }

    #[test]
    fn api_base_host_rejects_non_https_or_hostless() {
        assert_eq!(api_base_host("http://idp.example.com"), None);
        assert_eq!(api_base_host("idp.example.com"), None);
        assert_eq!(api_base_host("https:///path"), None);
        assert_eq!(api_base_host("https://"), None);
    }
}
