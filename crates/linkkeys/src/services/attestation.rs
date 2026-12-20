// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Attested (lane-C) claims: claims signed by a THIRD-PARTY issuer about one of
//! our accounts. Per docs/claim-trust-verification.md the issuer's signature is
//! kept and exposed — we never strip it and re-attest in our own name — so any
//! verifier can check it against the issuer's public keys (trust but verify).
//!
//! This module holds the synchronous primitives: build the key sets for a
//! claim's signer domains (our own keys for our domain, the append-only peer-key
//! cache for others), verify a stored claim, and gate-then-store an externally
//! signed claim. Resolving a brand-new issuer's keys over the network (and
//! caching them) is the deposit layer that sits on top of these.

use std::collections::BTreeSet;

use liblinkkeys::claims::{ClaimSigner, DomainKeySet};
use liblinkkeys::generated::services::ServiceError;
use liblinkkeys::generated::types::{Claim, DomainPublicKey, SignedSigningRequest};
use liblinkkeys::signing_request::{sign_signing_request, SigningRequestSpec};

use crate::conversions::get_domain_name;
use crate::db::used_signing_requests::DepositStore;
use crate::db::{models, DbPool};

/// Default max validity for a minted signing request: 2 days. Generous on
/// purpose — a user without a portable device might print a QR at a library and
/// physically carry it to the issuer (e.g. a DMV), so a 1-hour window would be
/// hostile to people in low-device contexts. Override with
/// `SIGNING_REQUEST_TTL_SECONDS`.
const DEFAULT_SIGNING_REQUEST_TTL_SECONDS: i64 = 2 * 24 * 60 * 60;
const DEFAULT_ATTESTED_CLAIM_TTL_SECONDS: i64 = 365 * 24 * 60 * 60;

/// Most distinct signing domains in one deposited claim.
///
/// `Attestation/deposit-claim` is anonymous, and to verify a claim this
/// server fetches the keys of each other domain that signed it. Without a
/// cap, one call could make this server fetch keys from an unlimited number
/// of domains that the caller selects. A real attested claim has one issuer,
/// sometimes a few co-signers. This is a constant, not a setting: an operator
/// who increases it only increases the work an anonymous caller can cause.
pub const MAX_DEPOSIT_SIGNER_DOMAINS: usize = 8;

/// Most signatures in one deposited claim: four for each permitted domain,
/// because an issuer signs with each active key and has more than one active
/// key during a key rotation. Each signature costs one verification.
pub const MAX_DEPOSIT_SIGNATURES: usize = 4 * MAX_DEPOSIT_SIGNER_DOMAINS;

/// Longest DNS name (RFC 1035). A longer signing domain cannot be fetched.
const MAX_SIGNER_DOMAIN_BYTES: usize = 253;

/// Permitted clock difference between the issuer and this domain when a
/// deposit compares the claim's `attested_at` (issuer clock) with the window
/// of the signing request (our clock). The same 5 minutes as the other
/// cross-domain time checks of this crate.
pub const DEPOSIT_CLOCK_SKEW_SECONDS: i64 = 300;

fn signing_request_ttl_seconds() -> i64 {
    std::env::var("SIGNING_REQUEST_TTL_SECONDS")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_SIGNING_REQUEST_TTL_SECONDS)
}

pub fn attested_claim_ttl_seconds() -> i64 {
    std::env::var("ATTESTED_CLAIM_TTL_SECONDS")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_ATTESTED_CLAIM_TTL_SECONDS)
}

fn csv_env(name: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
        .collect()
}

fn normalized_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Issuer-side subject-domain policy: default allow, with local deny lists for
/// exact domains and TLDs. This is deliberately small and deterministic; richer
/// external policy evaluators can sit in front of this later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectDomainPolicyDecision {
    pub allowed: bool,
    pub reason: String,
}

pub fn subject_domain_policy_decision_with_denies(
    subject_domain: &str,
    denied_domains: &[String],
    denied_tlds: &[String],
) -> SubjectDomainPolicyDecision {
    let domain = normalized_domain(subject_domain);
    if domain.is_empty() {
        return SubjectDomainPolicyDecision {
            allowed: false,
            reason: "subject domain is empty".to_string(),
        };
    }
    if denied_domains
        .iter()
        .any(|d| normalized_domain(d) == domain)
    {
        return SubjectDomainPolicyDecision {
            allowed: false,
            reason: format!("{} is explicitly denied", domain),
        };
    }
    let tld = domain.rsplit('.').next().unwrap_or("");
    if denied_tlds.iter().any(|denied| {
        denied
            .trim()
            .trim_start_matches('.')
            .eq_ignore_ascii_case(tld)
    }) {
        return SubjectDomainPolicyDecision {
            allowed: false,
            reason: format!(".{} is denied", tld),
        };
    }
    SubjectDomainPolicyDecision {
        allowed: true,
        reason: "no subject-domain deny rule matched".to_string(),
    }
}

/// The configured subject-domain deny lists: (domains, TLDs).
pub fn configured_subject_denies() -> (Vec<String>, Vec<String>) {
    (
        csv_env("ATTESTATION_DENY_SUBJECT_DOMAINS"),
        csv_env("ATTESTATION_DENY_SUBJECT_TLDS"),
    )
}

pub fn subject_domain_policy_decision(subject_domain: &str) -> SubjectDomainPolicyDecision {
    let (domains, tlds) = configured_subject_denies();
    subject_domain_policy_decision_with_denies(subject_domain, &domains, &tlds)
}

pub fn subject_domain_allowed(subject_domain: &str) -> bool {
    subject_domain_policy_decision(subject_domain).allowed
}

pub fn user_can_issue_claim(pool: &DbPool, user_id: &str, claim_type: &str) -> bool {
    let domain = get_domain_name();
    crate::services::authorization::user_has_permission(
        pool,
        user_id,
        crate::services::authorization::RELATION_MANAGE_CLAIMS,
        "domain",
        &domain,
    ) || crate::services::authorization::user_has_permission(
        pool,
        user_id,
        crate::services::authorization::RELATION_ISSUE_CLAIMS,
        "claim_type",
        claim_type,
    )
}

fn svc_err(code: i32, msg: &str) -> ServiceError {
    ServiceError {
        code,
        message: msg.to_string(),
    }
}

fn db_err(e: diesel::result::Error) -> ServiceError {
    log::error!("Database error: {}", e);
    svc_err(500, "Internal database error")
}

/// A claim's verification result for display — what it asserts, who signed it,
/// and whether every signer's signature checks out against that signer's keys.
#[derive(Debug, Clone)]
pub struct ClaimVerification {
    pub claim_type: String,
    pub value: String,
    pub signed_by: Vec<String>,
    pub verified: bool,
}

fn peer_to_public(p: &models::PeerKey) -> DomainPublicKey {
    DomainPublicKey {
        key_id: p.key_id.clone(),
        public_key: p.public_key.clone(),
        fingerprint: p.fingerprint.clone(),
        algorithm: crate::conversions::stored_key_algorithm(&p.algorithm),
        key_usage: crate::conversions::stored_key_usage(&p.key_usage),
        created_at: time::OffsetDateTime::UNIX_EPOCH,
        expires_at: p.expires_at,
        revoked_at: p.revoked_at,
        signed_by_key_id: None,
        key_signature: None,
    }
}

/// The distinct domains that signed a claim.
fn signer_domains(claim: &Claim) -> Vec<String> {
    let mut set: BTreeSet<&str> = BTreeSet::new();
    for s in &claim.signatures {
        set.insert(s.domain.as_str());
    }
    set.into_iter().map(str::to_string).collect()
}

/// Resolve candidate keys for every domain that signed `claim`: our own active
/// domain keys for our domain, the peer-key cache for any other. A domain with
/// no resolvable keys yields an empty set, so its signatures read as unverified
/// (fail closed) rather than erroring.
fn build_keysets(pool: &DbPool, claim: &Claim) -> Vec<DomainKeySet> {
    let our = get_domain_name();
    signer_domains(claim)
        .into_iter()
        .map(|d| {
            let keys: Vec<DomainPublicKey> = if d == our {
                pool.list_active_domain_keys()
                    .unwrap_or_default()
                    .iter()
                    .map(DomainPublicKey::from)
                    .collect()
            } else {
                pool.list_peer_keys_for_domain(&d)
                    .unwrap_or_default()
                    .iter()
                    .map(peer_to_public)
                    .collect()
            };
            DomainKeySet { domain: d, keys }
        })
        .collect()
}

/// Base URL used to tell an issuer where to deposit the resulting signed claim.
fn public_origin() -> String {
    std::env::var("PUBLIC_ORIGIN").unwrap_or_else(|_| format!("https://{}", get_domain_name()))
}

/// Mint a home-domain-signed [`SignedSigningRequest`] for `subject_user_id`,
/// addressed to `issuer_domain`, asking it to attest `requested_types`. The user
/// pulls this from the API and conveys it to the issuer however they like
/// (base64 in a QR, a file, an HTTP POST). Signed with the domain's active keys.
pub fn mint_signing_request(
    pool: &DbPool,
    subject_user_id: &str,
    issuer_domain: &str,
    requested_types: &[String],
) -> Result<SignedSigningRequest, ServiceError> {
    let passphrase = std::env::var("DOMAIN_KEY_PASSPHRASE")
        .map_err(|_| svc_err(500, "DOMAIN_KEY_PASSPHRASE not set"))?;
    let domain_keys = pool.list_active_domain_keys().map_err(db_err)?;
    let signers = crate::claim_signing::active_signers(&domain_keys, passphrase.as_bytes())
        .map_err(|e| svc_err(500, &e.to_string()))?;

    let our = get_domain_name();
    let claim_signers: Vec<ClaimSigner> = signers
        .iter()
        .map(|s| ClaimSigner {
            domain: &our,
            key_id: &s.key_id,
            algorithm: s.algorithm,
            private_key_bytes: &s.private_key,
        })
        .collect();

    let request_id = uuid::Uuid::now_v7().to_string();
    let nonce = uuid::Uuid::now_v7().to_string();
    // Both times are signed, so whole seconds.
    let issued_at = liblinkkeys::timestamp::now_whole_seconds();
    let expires_at = issued_at + time::Duration::seconds(signing_request_ttl_seconds());
    // Where the issuer deposits the resulting claim: this domain's CBOR-RPC
    // carrier. The issuer normally resolves this from DNS, but we include it for
    // convenience / out-of-band issuers.
    let callback = format!("{}/csil/v1/rpc", public_origin());

    sign_signing_request(
        &SigningRequestSpec {
            request_id: &request_id,
            subject_user_id,
            subject_domain: &our,
            issuer_domain,
            requested_claim_types: requested_types,
            nonce: &nonce,
            issued_at,
            expires_at,
            callback: Some(&callback),
        },
        &claim_signers,
    )
    .map_err(|e| svc_err(500, &e.to_string()))
}

/// Issue (sign) a claim about a subject as THIS domain acting as the issuer.
/// Used by the receive/accept flow: after verifying a signing request, an
/// authorized operator signs the requested claim about `subject_user_id@subject_domain`
/// with our domain keys. The subject may be remote — `subject_domain` comes from
/// the (verified) request, bound into the signature. The result is handed back /
/// deposited at the subject's domain.
pub fn issue_attested_claim(
    pool: &DbPool,
    subject_user_id: &str,
    subject_domain: &str,
    claim_type: &str,
    value: &[u8],
) -> Result<Claim, ServiceError> {
    if !subject_domain_allowed(subject_domain) {
        return Err(svc_err(
            403,
            "issuer policy refuses to sign claims for this subject domain",
        ));
    }
    if value.is_empty() {
        return Err(svc_err(400, "claim value cannot be empty"));
    }
    let passphrase = std::env::var("DOMAIN_KEY_PASSPHRASE")
        .map_err(|_| svc_err(500, "DOMAIN_KEY_PASSPHRASE not set"))?;
    let domain_keys = pool.list_active_domain_keys().map_err(db_err)?;
    let signers = crate::claim_signing::active_signers(&domain_keys, passphrase.as_bytes())
        .map_err(|e| svc_err(500, &e.to_string()))?;
    let our = get_domain_name();
    let claim_signers: Vec<ClaimSigner> = signers
        .iter()
        .map(|s| ClaimSigner {
            domain: &our,
            key_id: &s.key_id,
            algorithm: s.algorithm,
            private_key_bytes: &s.private_key,
        })
        .collect();
    let claim_id = uuid::Uuid::now_v7().to_string();
    // Both timestamps are part of the signed payload, so both are whole seconds.
    let attested_at = liblinkkeys::timestamp::now_whole_seconds();
    let expires_at = attested_at + time::Duration::seconds(attested_claim_ttl_seconds());
    liblinkkeys::claims::sign_claim(
        &liblinkkeys::claims::ClaimSpec {
            claim_id: &claim_id,
            claim_type,
            claim_value: value,
            user_id: subject_user_id,
            subject_domain,
            expires_at: Some(expires_at),
            attested_at,
        },
        &claim_signers,
    )
    .map_err(|e| svc_err(500, &e.to_string()))
}

/// Verify a claim we hold: every signing domain must contribute a valid
/// signature from a currently-valid key of that domain (resolved from our keys /
/// the peer cache), and the claim itself must not be revoked/expired. The
/// "one-click verify" a viewer's IDP performs.
pub fn verify_stored_claim(pool: &DbPool, claim: &Claim) -> ClaimVerification {
    let our = get_domain_name();
    let sets = build_keysets(pool, claim);
    let verified = liblinkkeys::claims::verify_claim(claim, &our, &sets).is_ok();
    ClaimVerification {
        claim_type: claim.claim_type.clone(),
        value: String::from_utf8_lossy(&claim.claim_value).to_string(),
        signed_by: signer_domains(claim),
        verified,
    }
}

/// The checks of a deposited claim that need no database and no network.
/// The deposit dispatch runs them before any other work, so a claim that
/// names too many signing domains is refused before any key fetch.
pub fn check_deposit_shape(claim: &Claim) -> Result<(), ServiceError> {
    // The claim id is signed, so it is stored as it is. PostgreSQL keeps it
    // in a uuid column and reads it back in the lowercase hyphenated form;
    // any other text would give a different id on the two backends, and a
    // signature that no longer verifies after a read on PostgreSQL.
    if !is_canonical_uuid(&claim.claim_id) {
        return Err(svc_err(
            400,
            "claim_id must be a UUID in lowercase hyphenated form",
        ));
    }
    if claim.claim_value.is_empty() {
        return Err(svc_err(400, "claim value cannot be empty"));
    }
    if claim.signatures.is_empty() {
        return Err(svc_err(400, "an attested claim must carry a signature"));
    }
    if claim.signatures.len() > MAX_DEPOSIT_SIGNATURES {
        return Err(svc_err(
            400,
            &format!("an attested claim has at most {MAX_DEPOSIT_SIGNATURES} signatures"),
        ));
    }
    if claim
        .signatures
        .iter()
        .any(|s| s.domain.is_empty() || s.domain.len() > MAX_SIGNER_DOMAIN_BYTES)
    {
        return Err(svc_err(
            400,
            &format!("a signing domain has 1 to {MAX_SIGNER_DOMAIN_BYTES} bytes"),
        ));
    }
    let domains: BTreeSet<&str> = claim.signatures.iter().map(|s| s.domain.as_str()).collect();
    if domains.len() > MAX_DEPOSIT_SIGNER_DOMAINS {
        return Err(svc_err(
            400,
            &format!(
                "an attested claim has at most {MAX_DEPOSIT_SIGNER_DOMAINS} different signing domains"
            ),
        ));
    }
    Ok(())
}

fn is_canonical_uuid(text: &str) -> bool {
    uuid::Uuid::try_parse(text).is_ok_and(|id| id.hyphenated().to_string() == text)
}

/// Trust gate: we only admit an attestation when at least one signing domain
/// is a trusted issuer for the claim type, as the admin set it. The deposit
/// dispatch runs this before the key fetch, so a claim that no trusted
/// issuer signed causes no outbound fetch.
pub fn require_trusted_signer(pool: &DbPool, claim: &Claim) -> Result<(), ServiceError> {
    let trusted = pool
        .list_trusted_issuers_for(&claim.claim_type)
        .map_err(db_err)?;
    let trusted_set: BTreeSet<&str> = trusted.iter().map(String::as_str).collect();
    let from_trusted = signer_domains(claim)
        .iter()
        .any(|d| trusted_set.contains(d.as_str()));
    if !from_trusted {
        return Err(svc_err(
            403,
            &liblinkkeys::claim_policy::RejectionReason::SetterNotAuthorized.to_string(),
        ));
    }
    Ok(())
}

/// The one refusal of `Attestation/deposit-claim` for each failure that a
/// caller without a valid signing request of the subject can cause: a
/// missing, malformed, unsigned, expired, or tampered request, a request for
/// another subject, another issuer, or another claim type, a claim attested
/// outside the time window of the request, and a subject
/// account that does not exist (any more). The text and the status are the
/// same for all of them, so the reply does not show whether an account
/// exists.
pub const DEPOSIT_REFUSED: &str =
    "Deposit refused: the claim does not answer a valid signing request of its subject";

/// The refusal of a deposit whose signing request already gave a stored claim
/// of the same claim type. Only a caller with a valid request gets it.
pub const DEPOSIT_REQUEST_USED: &str =
    "Deposit refused: this signing request already gave a claim of this claim type";

/// The refusal of a deposit whose claim id is already stored on this server.
pub const DEPOSIT_CLAIM_ID_TAKEN: &str =
    "Deposit refused: a claim with this claim id is already stored";

fn deposit_refused() -> ServiceError {
    svc_err(403, DEPOSIT_REFUSED)
}

/// A signing request that this domain signed, checked against one deposited
/// claim: it verifies with our own domain keys, it is not expired, its
/// subject is the subject of the claim, it asks for the claim type, its
/// issuer domain signed the claim, and the claim was attested inside the
/// window of the request. Only [`verify_deposit_request`] makes one, so a
/// stored attested claim always answers a checked request.
#[derive(Debug, Clone)]
pub struct VerifiedDepositRequest {
    request_id: String,
    subject_user_id: String,
    issuer_domain: String,
    claim_type: String,
    issued_at: time::OffsetDateTime,
    expires_at: time::OffsetDateTime,
}

impl VerifiedDepositRequest {
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
    pub fn subject_user_id(&self) -> &str {
        &self.subject_user_id
    }
    pub fn issuer_domain(&self) -> &str {
        &self.issuer_domain
    }
    pub fn claim_type(&self) -> &str {
        &self.claim_type
    }
    pub fn issued_at(&self) -> time::OffsetDateTime {
        self.issued_at
    }
    pub fn expires_at(&self) -> time::OffsetDateTime {
        self.expires_at
    }
}

/// True when `claim` answers `request`: same subject, same claim type, and
/// attested inside the window of the request, with
/// [`DEPOSIT_CLOCK_SKEW_SECONDS`] on each side.
///
/// The window binds a claim to the request. The issuer signs the claim
/// after it gets the request and checks that the request is not expired
/// (`web/issuer.rs`), so a real deposit is inside the window. Without the
/// window, a holder of the request and of an OLDER claim of the same type
/// from the same issuer could use the request first, and the real deposit
/// would then be refused as used.
fn claim_answers_request(claim: &Claim, request: &VerifiedDepositRequest) -> bool {
    let skew = time::Duration::seconds(DEPOSIT_CLOCK_SKEW_SECONDS);
    claim.user_id == request.subject_user_id
        && claim.claim_type == request.claim_type
        && claim.attested_at >= request.issued_at - skew
        && claim.attested_at <= request.expires_at + skew
}

/// Check the signing request of a deposit before any account lookup.
///
/// The request must be one that this domain signed: it verifies against our
/// active domain keys only, so a signature of another domain fails. The
/// library check uses the current validity of each key (a revoked or expired
/// key fails), because a request is a live credential. `list_active_domain_keys`
/// keeps a rotated key while it is not expired, so a request signed before a
/// rotation still verifies for its 2-day life.
///
/// Every refusal is [`DEPOSIT_REFUSED`] with code 403. No step reads account
/// data, so the time and the reply do not depend on whether the account
/// exists. A database error is code 500.
pub fn verify_deposit_request(
    pool: &DbPool,
    claim: &Claim,
    signed: &SignedSigningRequest,
) -> Result<VerifiedDepositRequest, ServiceError> {
    let our = get_domain_name();
    // The issuer domain is input to the signature check, so read it first.
    // The check binds it: a changed issuer domain does not verify.
    let preview = liblinkkeys::generated::decode_signing_request(&signed.request[..])
        .map_err(|_| deposit_refused())?;
    if !claim
        .signatures
        .iter()
        .any(|s| s.domain == preview.issuer_domain)
    {
        return Err(deposit_refused());
    }
    let keys = pool
        .list_active_domain_keys()
        .map_err(db_err)?
        .iter()
        .map(DomainPublicKey::from)
        .collect();
    let keysets = [DomainKeySet {
        domain: our.clone(),
        keys,
    }];
    let request = liblinkkeys::signing_request::verify_signing_request(
        signed,
        &our,
        &preview.issuer_domain,
        &keysets,
    )
    .map_err(|_| deposit_refused())?;
    if !request
        .requested_claim_types
        .iter()
        .any(|t| t == &claim.claim_type)
    {
        return Err(deposit_refused());
    }
    let checked = VerifiedDepositRequest {
        request_id: request.request_id,
        subject_user_id: request.subject_user_id,
        issuer_domain: request.issuer_domain,
        claim_type: claim.claim_type.clone(),
        issued_at: request.issued_at,
        expires_at: request.expires_at,
    };
    if !claim_answers_request(claim, &checked) {
        return Err(deposit_refused());
    }
    Ok(checked)
}

/// The issuer domain of the request must be a trusted issuer of the claim
/// type. The user asked that domain for the claim, so that domain is the one
/// whose trust counts; a trusted co-signer does not stand in for an
/// untrusted issuer. This is stricter than [`require_trusted_signer`].
pub fn require_trusted_request_issuer(
    pool: &DbPool,
    request: &VerifiedDepositRequest,
) -> Result<(), ServiceError> {
    let trusted = pool
        .list_trusted_issuers_for(&request.claim_type)
        .map_err(db_err)?;
    if !trusted.iter().any(|d| d == &request.issuer_domain) {
        return Err(svc_err(
            403,
            &liblinkkeys::claim_policy::RejectionReason::SetterNotAuthorized.to_string(),
        ));
    }
    Ok(())
}

/// True when the request already gave a stored claim of its claim type. A
/// peek before the key fetch; the store itself is the guard.
pub fn deposit_request_used(
    pool: &DbPool,
    request: &VerifiedDepositRequest,
) -> Result<bool, ServiceError> {
    pool.signing_request_claim_type_used(&request.request_id, &request.claim_type)
        .map_err(db_err)
}

/// Accept an externally-signed claim that answers `request` and store it
/// verbatim (issuer signatures intact). Gated: the claim must match the
/// checked request, the request issuer must be a trusted issuer for the claim
/// type, the signatures must verify against keys already cached (the caller
/// resolves/caches them first for a new issuer), the request must not have
/// given a claim of this type before, and the request must still be live
/// when the claim is stored. The used-id row and the claim go in one
/// transaction, and that transaction does the expiry check again: the key
/// fetch before this call can take a long time.
pub fn verify_and_store_attested(
    pool: &DbPool,
    claim: &Claim,
    request: &VerifiedDepositRequest,
) -> Result<(), ServiceError> {
    check_deposit_shape(claim)?;
    if !claim_answers_request(claim, request) {
        return Err(deposit_refused());
    }
    require_trusted_signer(pool, claim)?;
    require_trusted_request_issuer(pool, request)?;

    // Cryptographic verification against the resolved (cached) issuer keys.
    let our = get_domain_name();
    let sets = build_keysets(pool, claim);
    liblinkkeys::claims::verify_claim(claim, &our, &sets)
        .map_err(|_| svc_err(400, "the issuer signature did not verify"))?;

    // The claim is stored as it is: the ISSUER'S signed attestation time and
    // expiry are part of the signature.
    match pool
        .store_claim_for_signing_request(&request.request_id, request.expires_at, claim)
        .map_err(db_err)?
    {
        DepositStore::Stored => Ok(()),
        DepositStore::Used => Err(svc_err(409, DEPOSIT_REQUEST_USED)),
        DepositStore::RequestExpired => Err(deposit_refused()),
        DepositStore::ClaimIdTaken => Err(svc_err(409, DEPOSIT_CLAIM_ID_TAKEN)),
    }
}
