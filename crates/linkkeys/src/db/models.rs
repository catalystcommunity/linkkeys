/// Backend-agnostic domain model for guestbook entries.
#[derive(Debug, Clone)]
pub struct GuestbookEntry {
    pub id: String,
    pub name: String,
    pub created_at: time::OffsetDateTime,
    pub updated_at: time::OffsetDateTime,
}

/// Domain key model. NOT Serialize — contains encrypted private key material.
/// Use conversions::From<&DomainKey> for DomainPublicKey to get the public-safe type.
#[derive(Debug, Clone)]
pub struct DomainKey {
    pub id: String,
    pub public_key: Vec<u8>,
    pub private_key_encrypted: Vec<u8>,
    pub fingerprint: String,
    pub algorithm: String,
    pub key_usage: String,
    pub created_at: time::OffsetDateTime,
    pub expires_at: time::OffsetDateTime,
    pub revoked_at: Option<time::OffsetDateTime>,
    pub updated_at: time::OffsetDateTime,
    /// Encrypt keys only: signing key that vouches + its signature (else None).
    pub signed_by_key_id: Option<String>,
    pub key_signature: Option<Vec<u8>>,
}

/// User model. Identity only — auth credentials are stored separately.
#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub is_active: bool,
    pub created_at: time::OffsetDateTime,
    pub updated_at: time::OffsetDateTime,
    /// A domain administrator account — has the admin relation + credentials but
    /// no presentable profile, and is refused on the RP (app) login path.
    pub is_admin_account: bool,
    /// Tombstone marker. Purged users keep their UUID forever but cannot log in
    /// or receive new credentials.
    pub purged_at: Option<time::OffsetDateTime>,
    pub purge_reason: Option<String>,
    /// The account cannot change its own password or use password recovery.
    pub password_locked: bool,
    /// `human` or `application` (CSIL `AccountKind` label).
    pub kind: String,
    /// Present only on an application account.
    pub application_id: Option<String>,
}

impl User {
    /// An application account: the identity of one application on a relying
    /// party, with an administrator-set `application_id`.
    pub fn is_application(&self) -> bool {
        self.kind == "application" && self.application_id.is_some()
    }
}

#[derive(Debug, Clone)]
pub struct UserPurgeSummary {
    pub user: User,
    pub credentials_revoked: usize,
    pub keys_revoked: usize,
    pub claims_revoked: usize,
    pub relations_removed: usize,
    pub profiles_deleted: usize,
    pub consent_grants_deleted: usize,
    pub release_prefs_deleted: usize,
    pub email_verifications_deleted: usize,
    pub reviews_resolved: usize,
    /// Outstanding DNS-less local RP claim tickets deleted for this user
    /// (dns-less-local-rp-design.md Phase 4 finding: purge minimizes the
    /// `users` row rather than deleting it, so the FK never cascades away).
    pub local_rp_claim_tickets_deleted: usize,
}

/// Auth credential model. Stores hashed credentials per user per auth method.
#[derive(Debug, Clone)]
pub struct AuthCredential {
    pub id: String,
    pub user_id: String,
    pub credential_type: String,
    pub credential_hash: String,
    pub created_at: time::OffsetDateTime,
    pub expires_at: Option<time::OffsetDateTime>,
    pub revoked_at: Option<time::OffsetDateTime>,
    pub updated_at: time::OffsetDateTime,
    /// The owner-chosen name of an API key.
    pub name: Option<String>,
    /// The last four characters of an API key's secret.
    pub hint: Option<String>,
    /// When an API key last authenticated, to the minute.
    pub last_used_at: Option<time::OffsetDateTime>,
}

/// Relation model for ReBAC authorization tuples.
#[derive(Debug, Clone)]
pub struct Relation {
    pub id: String,
    pub subject_type: String,
    pub subject_id: String,
    pub relation: String,
    pub object_type: String,
    pub object_id: String,
    pub created_at: time::OffsetDateTime,
    pub removed_at: Option<time::OffsetDateTime>,
    pub updated_at: time::OffsetDateTime,
}

/// User key model. NOT Serialize — contains encrypted private key material.
#[derive(Debug, Clone)]
pub struct UserKey {
    pub id: String,
    pub user_id: String,
    pub public_key: Vec<u8>,
    pub private_key_encrypted: Vec<u8>,
    pub fingerprint: String,
    pub algorithm: String,
    pub key_usage: String,
    pub created_at: time::OffsetDateTime,
    pub expires_at: time::OffsetDateTime,
    pub revoked_at: Option<time::OffsetDateTime>,
    pub updated_at: time::OffsetDateTime,
    /// Encrypt keys only: signing key that vouches + its signature (else None).
    pub signed_by_key_id: Option<String>,
    pub key_signature: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ClaimRow {
    pub id: String,
    pub user_id: String,
    pub claim_type: String,
    pub claim_value: Vec<u8>,
    /// Signatures over this claim, one per (domain, key). Populated by the query
    /// layer after the claim row is loaded; a freshly-converted `ClaimDbRow`
    /// starts empty until signatures are attached.
    pub signatures: Vec<ClaimSignatureRow>,
    /// Signed attestation time (RFC3339 UTC) — when this claim was signed. Part
    /// of the signed payload (SEC-08).
    pub attested_at: time::OffsetDateTime,
    pub created_at: time::OffsetDateTime,
    pub expires_at: Option<time::OffsetDateTime>,
    pub revoked_at: Option<time::OffsetDateTime>,
    pub updated_at: time::OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct ClaimSignatureRow {
    pub id: String,
    pub claim_id: String,
    pub domain: String,
    pub signed_by_key_id: String,
    pub signature: Vec<u8>,
    pub created_at: time::OffsetDateTime,
}

/// A persisted consent grant: the user's standing authorization for one
/// `audience` to receive `claim_types`. `claim_types` and `requested_types` are
/// the decoded JSON arrays; `signed_grant` is CBOR(SignedConsentGrant), the
/// home-domain-attested artifact, kept so it can be re-verified or re-served.
#[derive(Debug, Clone)]
pub struct ConsentGrantRow {
    pub id: String,
    pub user_id: String,
    pub subject_domain: String,
    pub audience: String,
    pub claim_types: Vec<String>,
    pub requested_types: Vec<String>,
    pub signed_grant: Vec<u8>,
    /// CBOR([DomainClaim]) the RP asserted about itself, if any.
    pub offered_claims: Option<Vec<u8>>,
    pub issued_at: time::OffsetDateTime,
    pub expires_at: time::OffsetDateTime,
    pub revoked_at: Option<time::OffsetDateTime>,
    /// The application of `audience` the grant is for (`ApplicationRef`
    /// without `subject_domain`, which equals `audience`). Both are `None` for
    /// a grant that covers requests with no application.
    pub app_subject_user_id: Option<String>,
    pub app_application_id: Option<String>,
}

/// A presentation persona for a human account.
///
/// A profile is not a second identity and not an anonymity mechanism. The
/// account keeps one canonical `UUID@domain` identity; a profile only changes
/// how that account presents itself in a context (a different handle for a
/// professional forum than for a family chat). The domain decides which fields
/// a profile may override and which claims it signs per profile — see
/// [`ProfileClaimPref`].
///
/// One profile per account is the `is_root` anchor, which self-service listing
/// and creation never return; the rest are the presentable personas. A user who
/// wants two unlinked public identities makes two accounts: the protocol does
/// not link them and does not manage that relation.
#[derive(Debug, Clone)]
pub struct Profile {
    pub id: String,
    pub account_id: String,
    pub domain: String,
    pub is_root: bool,
    pub label: Option<String>,
}

/// One entry in the claim-type policy registry: the rules for setting and
/// signing a single claim type. See `liblinkkeys::claim_policy`.
#[derive(Debug, Clone)]
pub struct ClaimTypePolicy {
    pub claim_type: String,
    pub label: String,
    pub description: String,
    pub value_type: String,
    pub max_bytes: i64,
    pub set_rule: String,
    pub signing_rule: String,
    pub requires_approval: bool,
    pub user_settable: bool,
    pub default_auto_sign: bool,
    pub suggested: bool,
    pub unique_value: bool,
}

/// An operator-supplied per-locale label/description for a claim type,
/// overriding the built-in `liblinkkeys::i18n` catalog for this domain's own
/// registry entries. See `DbPool::resolved_label` for the fallback chain.
#[derive(Debug, Clone)]
pub struct ClaimLabelI18n {
    pub claim_type: String,
    pub locale: String,
    pub label: String,
    pub description: Option<String>,
}

/// A domain whose signature is accepted as attestation for a claim type (lane C).
#[derive(Debug, Clone)]
pub struct TrustedIssuer {
    pub claim_type: String,
    pub issuer_domain: String,
}

/// A user's per-profile auto-sign preference for one claim type.
#[derive(Debug, Clone)]
pub struct ProfileClaimPref {
    pub profile_id: String,
    pub claim_type: String,
    pub auto_sign: bool,
}

/// A per-audience release-policy row (forced_allow / forced_deny). Audience `*`
/// is the global default.
#[derive(Debug, Clone)]
pub struct ReleasePolicy {
    pub audience: String,
    pub claim_type: String,
    pub disposition: String,
}

/// A self-asserted claim awaiting admin approval before the IDP signs it. This
/// is the claim-approval VIEW of the general `admin_review_queue`
/// (`kind = "claim_approval"`), so its claim fields are always populated.
#[derive(Debug, Clone)]
pub struct ClaimApproval {
    pub id: String,
    pub user_id: String,
    pub claim_type: String,
    pub claim_value: Vec<u8>,
    pub status: String,
    pub resolved_by: Option<String>,
    pub resolved_at: Option<time::OffsetDateTime>,
    pub created_at: time::OffsetDateTime,
}

/// A general item on the domain admin review queue. `kind` discriminates
/// (`claim_approval`, `key_mismatch`, ...); claim fields are only set for
/// claim approvals, while `subject`/`detail` carry security-item context.
#[derive(Debug, Clone)]
pub struct AdminReview {
    pub id: String,
    pub kind: String,
    pub user_id: Option<String>,
    pub claim_type: Option<String>,
    pub claim_value: Option<Vec<u8>>,
    pub subject: Option<String>,
    pub detail: Option<String>,
    pub status: String,
    pub resolved_by: Option<String>,
    pub resolved_at: Option<time::OffsetDateTime>,
    pub created_at: time::OffsetDateTime,
}

/// An append-only audit-log event.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub id: String,
    pub event: String,
    pub subject: Option<String>,
    pub actor: Option<String>,
    pub detail: Option<String>,
    pub created_at: time::OffsetDateTime,
}

/// The pinned DNS fingerprint set for a peer domain (SEC-01 TOFU). `fingerprints`
/// is the sorted, comma-joined set observed on first successful contact.
#[derive(Debug, Clone)]
pub struct DomainKeyPin {
    pub domain: String,
    pub fingerprints: String,
    pub pinned_at: time::OffsetDateTime,
    pub last_checked_at: time::OffsetDateTime,
}

/// A sibling-signed revocation certificate this domain has issued (SEC-08).
/// `cert` is the canonical CSIL CBOR of the full RevocationCertificate; served to
/// peers via DomainKeys/get-revocations. `revoked_at` is the domain's asserted
/// "untrustworthy after this instant".
#[derive(Debug, Clone)]
pub struct IssuedRevocation {
    pub id: String,
    pub target_key_id: String,
    pub target_fingerprint: String,
    pub revoked_at: time::OffsetDateTime,
    pub cert: Vec<u8>,
    pub created_at: time::OffsetDateTime,
}

/// One enrolled application instance of one canonical account
/// (docs/application-keys.md). Looked up by the composite
/// (subject_user_id, application_id, instance_id) key.
#[derive(Debug, Clone)]
pub struct ApplicationInstance {
    pub id: String,
    pub subject_user_id: String,
    pub application_id: String,
    pub instance_id: String,
    pub enrolled_at: time::OffsetDateTime,
    pub trust_reset_count: i64,
    pub last_trust_reset_at: Option<time::OffsetDateTime>,
    pub created_at: time::OffsetDateTime,
    pub updated_at: time::OffsetDateTime,
}

/// One application public key. Never a private key: the application holds
/// its own private keys and only ever gives its home domain public material.
#[derive(Debug, Clone)]
pub struct ApplicationKey {
    pub id: String,
    pub instance_row_id: String,
    pub key_id: String,
    pub key_usage: String,
    pub algorithm: String,
    pub public_key: Vec<u8>,
    pub fingerprint: String,
    pub created_at: time::OffsetDateTime,
    pub expires_at: time::OffsetDateTime,
    pub revoked_at: Option<time::OffsetDateTime>,
}

/// The home domain's signed attestation for one application key, stored and
/// served verbatim. Exactly one current row per key; renewal replaces it.
#[derive(Debug, Clone)]
pub struct ApplicationKeyAttestationRecord {
    pub id: String,
    pub application_key_row_id: String,
    pub signed_attestation: Vec<u8>,
    pub attested_at: time::OffsetDateTime,
    pub expires_at: time::OffsetDateTime,
    pub created_at: time::OffsetDateTime,
    pub updated_at: time::OffsetDateTime,
}

/// Permanent, sibling-signed evidence that an application key was revoked.
#[derive(Debug, Clone)]
pub struct ApplicationKeyRevocationRecord {
    pub id: String,
    pub instance_row_id: String,
    pub target_key_id: String,
    pub target_fingerprint: String,
    pub revoked_at: time::OffsetDateTime,
    pub record: Vec<u8>,
    pub created_at: time::OffsetDateTime,
}

/// A single-use nonce for application-key enrollment/renewal proof of
/// possession. Deliberately not tied to any FK: the challenge operation is
/// anonymous and must answer identically for known and unknown instances.
#[derive(Debug, Clone)]
pub struct ApplicationKeyChallenge {
    pub id: String,
    pub challenge_id: String,
    pub subject_user_id: String,
    pub application_id: String,
    pub instance_id: String,
    pub purpose: String,
    pub key_usage: String,
    pub algorithm: String,
    pub public_key: Vec<u8>,
    pub nonce: Vec<u8>,
    pub expires_at: time::OffsetDateTime,
    pub consumed_at: Option<time::OffsetDateTime>,
    pub created_at: time::OffsetDateTime,
}

/// The public-read projection for one application instance
/// (`load_application_public_records`): identifiers plus only the bytes a
/// caller may see — non-revoked/non-expired attestations and revocation
/// records at/after the requested look-back. Never touches any encrypted
/// private-key column.
#[derive(Debug, Clone)]
pub struct ApplicationPublicRecords {
    pub subject_user_id: String,
    pub application_id: String,
    pub instance_id: String,
    pub signed_attestations: Vec<Vec<u8>>,
    pub revocation_records: Vec<Vec<u8>>,
}

/// A private destination that an account has proved it controls.
#[derive(Debug, Clone)]
pub struct VerifiedContactMethod {
    pub id: String,
    pub user_id: String,
    pub channel: String,
    pub destination: String,
    pub purposes: String,
    pub verified_at: Option<time::OffsetDateTime>,
    pub revoked_at: Option<time::OffsetDateTime>,
}

/// A single-use account action. Only the digest of the bearer token is stored.
#[derive(Debug, Clone)]
pub struct AccountChallenge {
    pub id: String,
    pub token_digest: String,
    pub user_id: String,
    pub kind: String,
    pub channel: String,
    pub destination: String,
    pub required_credential_id: Option<String>,
    pub expires_at: time::OffsetDateTime,
    pub consumed_at: Option<time::OffsetDateTime>,
    pub revoked_at: Option<time::OffsetDateTime>,
}

/// A durable notification that waits for a delivery worker.
#[derive(Debug, Clone)]
pub struct NotificationOutboxItem {
    pub id: String,
    pub user_id: String,
    pub purpose: String,
    pub channel: String,
    pub destination: String,
    pub encrypted_payload: Option<Vec<u8>>,
    pub state: String,
    pub attempt_count: i64,
    pub next_attempt_at: time::OffsetDateTime,
    pub lease_owner: Option<String>,
    pub lease_expires_at: Option<time::OffsetDateTime>,
    pub last_error: Option<String>,
    pub expires_at: time::OffsetDateTime,
}

/// Server-side state for an opaque browser session token.
#[derive(Debug, Clone)]
pub struct BrowserSession {
    pub token_digest: String,
    pub user_id: String,
    pub issued_at: time::OffsetDateTime,
    pub last_seen_at: time::OffsetDateTime,
    pub authenticated_at: time::OffsetDateTime,
    pub authentication_methods: String,
    pub expires_at: time::OffsetDateTime,
    pub revoked_at: Option<time::OffsetDateTime>,
}

/// Durable summary of successful authentication and browser activity.
#[derive(Debug, Clone)]
pub struct UserAuthenticationActivity {
    pub user_id: String,
    pub last_authenticated_at: time::OffsetDateTime,
    pub last_seen_at: time::OffsetDateTime,
    pub successful_authentication_count: i64,
    /// The method labels of the newest authentication
    /// (`services::auth::METHOD_TYPE_*`), sorted.
    pub last_authentication_methods: Vec<String>,
    /// The newest authentication that had a method other than `device`.
    pub last_interactive_authenticated_at: Option<time::OffsetDateTime>,
}

/// Split a stored comma-separated method list.
fn split_methods(stored: &str) -> Vec<String> {
    stored
        .split(',')
        .filter(|label| !label.is_empty())
        .map(str::to_string)
        .collect()
}

/// A signed claim that is ready for one database transaction.
pub struct PreparedClaim {
    pub id: String,
    pub claim_type: String,
    pub claim_value: Vec<u8>,
    pub signatures: Vec<liblinkkeys::generated::types::ClaimSignature>,
    pub attested_at: time::OffsetDateTime,
}

/// A cached public key of another domain (append-only). Lets us verify stored
/// external (attested) signatures even after the issuer rotates or disappears.
#[derive(Debug, Clone)]
pub struct PeerKey {
    pub domain: String,
    pub key_id: String,
    pub public_key: Vec<u8>,
    pub algorithm: String,
    pub fingerprint: String,
    pub key_usage: String,
    /// RFC3339; honoured at verify time so an expired issuer key won't verify.
    pub expires_at: time::OffsetDateTime,
    /// RFC3339 if the issuer revoked the key; honoured at verify time.
    pub revoked_at: Option<time::OffsetDateTime>,
}

/// This domain's admission policy for DNS-less local RP browser logins. A
/// deployment serves a single domain, so in practice there is at most one
/// row, keyed by that domain's own name (mirrors `DomainKeyPin`'s
/// domain-keyed shape). Vocabulary: `"disabled"` | `"admin-approval-required"`
/// | `"allow-by-default"`. An absent row means the default
/// (`admin-approval-required`) — see `DbPool::effective_local_rp_policy`.
#[derive(Debug, Clone)]
pub struct LocalRpDomainPolicy {
    pub domain: String,
    pub policy: String,
}

/// A local RP identity's approval-registry row. Identity is `fingerprint`
/// alone (sha256 hex of the RP's Ed25519 signing public key,
/// `liblinkkeys::crypto::fingerprint`) — `app_name`/`local_domain_hint` are
/// display/audit metadata only, never identity; a changed value on an
/// already-known fingerprint is a drift warning, not a re-identification
/// (see `services::local_rp::record_login_attempt`).
/// `status`: `"pending"` | `"approved"` | `"denied"` | `"revoked"`.
#[derive(Debug, Clone)]
pub struct LocalRp {
    pub fingerprint: String,
    pub signing_public_key: Vec<u8>,
    pub encryption_public_key: Vec<u8>,
    pub app_name: String,
    pub local_domain_hint: Option<String>,
    pub status: String,
    pub created_at: time::OffsetDateTime,
    pub updated_at: time::OffsetDateTime,
    pub expires_at: Option<time::OffsetDateTime>,
    pub last_seen_at: Option<time::OffsetDateTime>,
    pub admin_notes: Option<String>,
    /// The user id whose authenticated login attempt first created this
    /// (originally pending) row, for the per-user pending-queue cap
    /// (`crate::services::local_rp::MAX_PENDING_LOCAL_RPS_PER_USER`). `None`
    /// for rows created via a path that doesn't attribute a user (e.g.
    /// allow-by-default's immediate approval, or a pre-migration row) — such
    /// rows still count toward the global cap but not any per-user one.
    pub first_seen_by_user_id: Option<String>,
}

/// A claim-get ticket issued at the end of a successful local RP login. Only
/// the SHA-256 hex of the 32 random ticket bytes is ever stored
/// (`ticket_hash`, via `liblinkkeys::crypto::fingerprint`) — the raw ticket
/// never touches the database or logs. `granted_claims` is the consent-frozen
/// claim-type-name set; redemption returns claim *values* as of redemption
/// time (see `services::local_rp::redeem_ticket`).
#[derive(Debug, Clone)]
pub struct LocalRpClaimTicket {
    pub ticket_hash: String,
    pub fingerprint: String,
    pub user_id: String,
    pub user_domain: String,
    pub granted_claims: Vec<String>,
    pub issued_at: time::OffsetDateTime,
    pub expires_at: time::OffsetDateTime,
}

/// Parse a JSON `[String]` column. A parse failure (only reachable via DB
/// corruption — the writer always emits valid JSON) yields an empty set, which
/// is fail-safe (empty claim_types under-releases; empty requested_types
/// re-prompts), but is logged so it isn't silent.
fn parse_json_types(field: &str, raw: &str) -> Vec<String> {
    serde_json::from_str(raw).unwrap_or_else(|e| {
        log::warn!(
            "consent_grant.{} is not valid JSON ({}); treating as empty",
            field,
            e
        );
        Vec::new()
    })
}

/// Freshness record for the RP's cache of one remote domain's signing keys
/// (docs/application-keys.md, "RP cache configuration"). The key material itself keeps
/// using `peer_keys`; this is only the "when did we last check" clock, kept
/// separate per the design's requirement to record fetch and revocation-check
/// times independently.
#[derive(Debug, Clone)]
pub struct RpDomainKeyCacheMeta {
    pub domain: String,
    pub fetched_at: time::OffsetDateTime,
    pub revocations_checked_at: time::OffsetDateTime,
    pub last_used_at: time::OffsetDateTime,
}

/// One RP-cache entry for a remote application instance's key material. The
/// identity is the canonical (subject_user_id, subject_domain, application_id,
/// instance_id) tuple — never a handle. `id` is this row's own key, used only
/// to relate attestation/revocation child rows.
#[derive(Debug, Clone)]
pub struct RpApplicationKeyCacheEntry {
    pub id: String,
    pub subject_user_id: String,
    pub subject_domain: String,
    pub application_id: String,
    pub instance_id: String,
    pub fetched_at: time::OffsetDateTime,
    pub revocations_checked_at: time::OffsetDateTime,
    pub last_used_at: time::OffsetDateTime,
}

/// One cached SIGNED application-key attestation, stored and served verbatim.
/// `verified_by_key_ids` is a comma-joined list of the home-domain signing key
/// ids whose signature verified `signed_attestation` at fetch time.
#[derive(Debug, Clone)]
pub struct RpApplicationKeyAttestationCache {
    pub id: String,
    pub cache_entry_id: String,
    pub key_id: String,
    pub signed_attestation: Vec<u8>,
    pub attestation_expires_at: time::OffsetDateTime,
    pub verified_by_key_ids: String,
}

/// One cached SIGNED application-key revocation record, stored and served
/// verbatim.
#[derive(Debug, Clone)]
pub struct RpApplicationKeyRevocationCache {
    pub id: String,
    pub cache_entry_id: String,
    pub target_key_id: String,
    pub revocation: Vec<u8>,
    pub revoked_at: time::OffsetDateTime,
}

/// An app access policy with its patterns and targets
/// (`app_access_policies` and its two child tables).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAccessPolicy {
    pub id: String,
    pub name: String,
    /// `allow` or `deny`.
    pub mode: String,
    pub message: Option<String>,
    pub patterns: Vec<String>,
    pub targets: Vec<AppAccessTarget>,
}

/// Who an app access policy applies to. `kind` is `everyone`, `user`, `group`,
/// or `claim`; only the fields for that kind are set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAccessTarget {
    pub kind: String,
    pub user_id: Option<String>,
    pub group_name: Option<String>,
    pub claim_type: Option<String>,
    pub claim_operator: Option<String>,
    pub claim_value: Option<String>,
}

#[cfg(feature = "postgres")]
pub mod pg {
    use diesel::prelude::*;

    // -- Guestbook --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::guestbook_entries)]
    pub struct GuestbookEntryRow {
        pub id: uuid::Uuid,
        pub name: String,
        pub created_at: time::OffsetDateTime,
        pub updated_at: time::OffsetDateTime,
    }

    impl From<GuestbookEntryRow> for super::GuestbookEntry {
        fn from(row: GuestbookEntryRow) -> Self {
            Self {
                id: row.id.to_string(),
                name: row.name,
                created_at: row.created_at,
                updated_at: row.updated_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::guestbook_entries)]
    pub struct NewGuestbookEntryRow {
        pub id: uuid::Uuid,
        pub name: String,
    }

    // -- Domain Keys --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::domain_keys)]
    pub struct DomainKeyRow {
        pub id: uuid::Uuid,
        pub public_key: Vec<u8>,
        pub private_key_encrypted: Vec<u8>,
        pub fingerprint: String,
        pub algorithm: String,
        pub key_usage: String,
        pub created_at: time::OffsetDateTime,
        pub expires_at: time::OffsetDateTime,
        pub revoked_at: Option<time::OffsetDateTime>,
        pub updated_at: time::OffsetDateTime,
        pub signed_by_key_id: Option<String>,
        pub key_signature: Option<Vec<u8>>,
    }

    impl From<DomainKeyRow> for super::DomainKey {
        fn from(row: DomainKeyRow) -> Self {
            Self {
                id: row.id.to_string(),
                public_key: row.public_key,
                private_key_encrypted: row.private_key_encrypted,
                fingerprint: row.fingerprint,
                algorithm: row.algorithm,
                key_usage: row.key_usage,
                created_at: row.created_at,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                updated_at: row.updated_at,
                signed_by_key_id: row.signed_by_key_id,
                key_signature: row.key_signature,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::domain_keys)]
    pub struct NewDomainKeyRow {
        pub id: uuid::Uuid,
        pub public_key: Vec<u8>,
        pub private_key_encrypted: Vec<u8>,
        pub fingerprint: String,
        pub algorithm: String,
        pub key_usage: String,
        pub expires_at: time::OffsetDateTime,
        pub signed_by_key_id: Option<String>,
        pub key_signature: Option<Vec<u8>>,
    }

    // -- Users --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::users)]
    pub struct UserRow {
        pub id: uuid::Uuid,
        pub username: String,
        pub display_name: String,
        pub is_active: bool,
        pub created_at: time::OffsetDateTime,
        pub updated_at: time::OffsetDateTime,
        pub is_admin_account: bool,
        pub purged_at: Option<time::OffsetDateTime>,
        pub purge_reason: Option<String>,
        pub password_locked: bool,
        pub kind: String,
        pub application_id: Option<String>,
        pub username_key: Option<String>,
    }

    impl From<UserRow> for super::User {
        fn from(row: UserRow) -> Self {
            Self {
                id: row.id.to_string(),
                username: row.username,
                display_name: row.display_name,
                is_active: row.is_active,
                created_at: row.created_at,
                updated_at: row.updated_at,
                is_admin_account: row.is_admin_account,
                purged_at: row.purged_at,
                purge_reason: row.purge_reason,
                password_locked: row.password_locked,
                kind: row.kind,
                application_id: row.application_id,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::users)]
    pub struct NewUserRow {
        pub id: uuid::Uuid,
        pub username: String,
        pub display_name: String,
        pub kind: String,
        pub application_id: Option<String>,
        pub username_key: String,
    }

    // -- Auth Credentials --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::auth_credentials)]
    pub struct AuthCredentialRow {
        pub id: uuid::Uuid,
        pub user_id: uuid::Uuid,
        pub credential_type: String,
        pub credential_hash: String,
        pub created_at: time::OffsetDateTime,
        pub expires_at: Option<time::OffsetDateTime>,
        pub revoked_at: Option<time::OffsetDateTime>,
        pub updated_at: time::OffsetDateTime,
        pub name: Option<String>,
        pub hint: Option<String>,
        pub last_used_at: Option<time::OffsetDateTime>,
    }

    impl From<AuthCredentialRow> for super::AuthCredential {
        fn from(row: AuthCredentialRow) -> Self {
            Self {
                id: row.id.to_string(),
                user_id: row.user_id.to_string(),
                credential_type: row.credential_type,
                credential_hash: row.credential_hash,
                created_at: row.created_at,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                updated_at: row.updated_at,
                name: row.name,
                hint: row.hint,
                last_used_at: row.last_used_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::auth_credentials)]
    pub struct NewAuthCredentialRow {
        pub id: uuid::Uuid,
        pub user_id: uuid::Uuid,
        pub credential_type: String,
        pub credential_hash: String,
        pub name: Option<String>,
        pub hint: Option<String>,
    }

    // -- User Keys --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::user_keys)]
    pub struct UserKeyRow {
        pub id: uuid::Uuid,
        pub user_id: uuid::Uuid,
        pub public_key: Vec<u8>,
        pub private_key_encrypted: Vec<u8>,
        pub fingerprint: String,
        pub algorithm: String,
        pub key_usage: String,
        pub created_at: time::OffsetDateTime,
        pub expires_at: time::OffsetDateTime,
        pub revoked_at: Option<time::OffsetDateTime>,
        pub updated_at: time::OffsetDateTime,
        pub signed_by_key_id: Option<String>,
        pub key_signature: Option<Vec<u8>>,
    }

    impl From<UserKeyRow> for super::UserKey {
        fn from(row: UserKeyRow) -> Self {
            Self {
                id: row.id.to_string(),
                user_id: row.user_id.to_string(),
                public_key: row.public_key,
                private_key_encrypted: row.private_key_encrypted,
                fingerprint: row.fingerprint,
                algorithm: row.algorithm,
                key_usage: row.key_usage,
                created_at: row.created_at,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                updated_at: row.updated_at,
                signed_by_key_id: row.signed_by_key_id,
                key_signature: row.key_signature,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::user_keys)]
    pub struct NewUserKeyRow {
        pub id: uuid::Uuid,
        pub user_id: uuid::Uuid,
        pub public_key: Vec<u8>,
        pub private_key_encrypted: Vec<u8>,
        pub fingerprint: String,
        pub algorithm: String,
        pub expires_at: time::OffsetDateTime,
    }

    // -- Claims --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::claims)]
    pub struct ClaimDbRow {
        pub id: uuid::Uuid,
        pub user_id: uuid::Uuid,
        pub claim_type: String,
        pub claim_value: Vec<u8>,
        pub created_at: time::OffsetDateTime,
        pub expires_at: Option<time::OffsetDateTime>,
        pub revoked_at: Option<time::OffsetDateTime>,
        pub updated_at: time::OffsetDateTime,
        pub attested_at: time::OffsetDateTime,
        pub unique_key: Option<Vec<u8>>,
    }

    impl From<ClaimDbRow> for super::ClaimRow {
        fn from(row: ClaimDbRow) -> Self {
            Self {
                id: row.id.to_string(),
                user_id: row.user_id.to_string(),
                claim_type: row.claim_type,
                claim_value: row.claim_value,
                signatures: Vec::new(),
                attested_at: row.attested_at,
                created_at: row.created_at,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                updated_at: row.updated_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::claims)]
    pub struct NewClaimDbRow {
        pub id: uuid::Uuid,
        pub user_id: uuid::Uuid,
        pub claim_type: String,
        pub claim_value: Vec<u8>,
        pub expires_at: Option<time::OffsetDateTime>,
        pub attested_at: time::OffsetDateTime,
        pub unique_key: Vec<u8>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::claim_signatures)]
    pub struct ClaimSignatureDbRow {
        pub id: uuid::Uuid,
        pub claim_id: uuid::Uuid,
        pub domain: String,
        // VARCHAR, not UUID: a signature may come from an external issuer whose
        // key id is not one of our domain_keys UUIDs.
        pub signed_by_key_id: String,
        pub signature: Vec<u8>,
        pub created_at: time::OffsetDateTime,
    }

    impl From<ClaimSignatureDbRow> for super::ClaimSignatureRow {
        fn from(row: ClaimSignatureDbRow) -> Self {
            Self {
                id: row.id.to_string(),
                claim_id: row.claim_id.to_string(),
                domain: row.domain,
                signed_by_key_id: row.signed_by_key_id,
                signature: row.signature,
                created_at: row.created_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::claim_signatures)]
    pub struct NewClaimSignatureDbRow {
        pub id: uuid::Uuid,
        pub claim_id: uuid::Uuid,
        pub domain: String,
        pub signed_by_key_id: String,
        pub signature: Vec<u8>,
    }

    // -- Relations --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::relations)]
    pub struct RelationRow {
        pub id: uuid::Uuid,
        pub subject_type: String,
        pub subject_id: String,
        pub relation: String,
        pub object_type: String,
        pub object_id: String,
        pub created_at: time::OffsetDateTime,
        pub removed_at: Option<time::OffsetDateTime>,
        pub updated_at: time::OffsetDateTime,
    }

    impl From<RelationRow> for super::Relation {
        fn from(row: RelationRow) -> Self {
            Self {
                id: row.id.to_string(),
                subject_type: row.subject_type,
                subject_id: row.subject_id,
                relation: row.relation,
                object_type: row.object_type,
                object_id: row.object_id,
                created_at: row.created_at,
                removed_at: row.removed_at,
                updated_at: row.updated_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::relations)]
    pub struct NewRelationRow {
        pub id: uuid::Uuid,
        pub subject_type: String,
        pub subject_id: String,
        pub relation: String,
        pub object_type: String,
        pub object_id: String,
    }

    // -- Consent grants --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::consent_grants)]
    pub struct ConsentGrantDbRow {
        pub id: uuid::Uuid,
        pub user_id: uuid::Uuid,
        pub subject_domain: String,
        pub audience: String,
        pub claim_types: String,
        pub requested_types: String,
        pub signed_grant: Vec<u8>,
        pub offered_claims: Option<Vec<u8>>,
        pub issued_at: time::OffsetDateTime,
        pub expires_at: time::OffsetDateTime,
        pub revoked_at: Option<time::OffsetDateTime>,
        pub app_subject_user_id: Option<String>,
        pub app_application_id: Option<String>,
    }

    impl From<ConsentGrantDbRow> for super::ConsentGrantRow {
        fn from(row: ConsentGrantDbRow) -> Self {
            Self {
                id: row.id.to_string(),
                user_id: row.user_id.to_string(),
                subject_domain: row.subject_domain,
                audience: row.audience,
                claim_types: super::parse_json_types("claim_types", &row.claim_types),
                requested_types: super::parse_json_types("requested_types", &row.requested_types),
                signed_grant: row.signed_grant,
                offered_claims: row.offered_claims,
                issued_at: row.issued_at,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                app_subject_user_id: row.app_subject_user_id,
                app_application_id: row.app_application_id,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::consent_grants)]
    pub struct NewConsentGrantDbRow {
        pub id: uuid::Uuid,
        pub user_id: uuid::Uuid,
        pub subject_domain: String,
        pub audience: String,
        pub claim_types: String,
        pub requested_types: String,
        pub signed_grant: Vec<u8>,
        pub offered_claims: Option<Vec<u8>>,
        pub issued_at: time::OffsetDateTime,
        pub expires_at: time::OffsetDateTime,
        pub app_subject_user_id: Option<String>,
        pub app_application_id: Option<String>,
    }

    // -- Profiles --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::profiles)]
    pub struct ProfileRow {
        pub id: uuid::Uuid,
        pub account_id: uuid::Uuid,
        pub domain: String,
        pub is_root: bool,
        pub label: Option<String>,
    }

    impl From<ProfileRow> for super::Profile {
        fn from(row: ProfileRow) -> Self {
            Self {
                id: row.id.to_string(),
                account_id: row.account_id.to_string(),
                domain: row.domain,
                is_root: row.is_root,
                label: row.label,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::profiles)]
    pub struct NewProfileRow {
        pub id: uuid::Uuid,
        pub account_id: uuid::Uuid,
        pub domain: String,
        pub is_root: bool,
        pub label: Option<String>,
    }

    // -- Claim-type policy registry --

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::pg::claim_type_policies)]
    #[diesel(primary_key(claim_type))]
    pub struct ClaimTypePolicyRow {
        pub claim_type: String,
        pub label: String,
        pub description: String,
        pub value_type: String,
        pub max_bytes: i64,
        pub set_rule: String,
        pub signing_rule: String,
        pub requires_approval: bool,
        pub user_settable: bool,
        pub default_auto_sign: bool,
        pub suggested: bool,
        pub unique_value: bool,
    }

    impl From<ClaimTypePolicyRow> for super::ClaimTypePolicy {
        fn from(r: ClaimTypePolicyRow) -> Self {
            Self {
                claim_type: r.claim_type,
                label: r.label,
                description: r.description,
                value_type: r.value_type,
                max_bytes: r.max_bytes,
                set_rule: r.set_rule,
                signing_rule: r.signing_rule,
                requires_approval: r.requires_approval,
                user_settable: r.user_settable,
                default_auto_sign: r.default_auto_sign,
                suggested: r.suggested,
                unique_value: r.unique_value,
            }
        }
    }

    impl From<super::ClaimTypePolicy> for ClaimTypePolicyRow {
        fn from(p: super::ClaimTypePolicy) -> Self {
            Self {
                claim_type: p.claim_type,
                label: p.label,
                description: p.description,
                value_type: p.value_type,
                max_bytes: p.max_bytes,
                set_rule: p.set_rule,
                signing_rule: p.signing_rule,
                requires_approval: p.requires_approval,
                user_settable: p.user_settable,
                default_auto_sign: p.default_auto_sign,
                suggested: p.suggested,
                unique_value: p.unique_value,
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::trusted_issuers)]
    pub struct TrustedIssuerRow {
        pub claim_type: String,
        pub issuer_domain: String,
    }

    impl From<TrustedIssuerRow> for super::TrustedIssuer {
        fn from(r: TrustedIssuerRow) -> Self {
            Self {
                claim_type: r.claim_type,
                issuer_domain: r.issuer_domain,
            }
        }
    }

    // -- Per-locale claim-type labels --

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::pg::claim_type_label_i18n)]
    #[diesel(primary_key(claim_type, locale))]
    pub struct ClaimLabelI18nRow {
        pub claim_type: String,
        pub locale: String,
        pub label: String,
        pub description: Option<String>,
    }

    impl From<ClaimLabelI18nRow> for super::ClaimLabelI18n {
        fn from(r: ClaimLabelI18nRow) -> Self {
            Self {
                claim_type: r.claim_type,
                locale: r.locale,
                label: r.label,
                description: r.description,
            }
        }
    }

    impl From<super::ClaimLabelI18n> for ClaimLabelI18nRow {
        fn from(l: super::ClaimLabelI18n) -> Self {
            Self {
                claim_type: l.claim_type,
                locale: l.locale,
                label: l.label,
                description: l.description,
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::pg::profile_claim_prefs)]
    #[diesel(primary_key(profile_id, claim_type))]
    pub struct ProfileClaimPrefRow {
        pub profile_id: String,
        pub claim_type: String,
        pub auto_sign: bool,
    }

    impl From<ProfileClaimPrefRow> for super::ProfileClaimPref {
        fn from(r: ProfileClaimPrefRow) -> Self {
            Self {
                profile_id: r.profile_id,
                claim_type: r.claim_type,
                auto_sign: r.auto_sign,
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::release_policies)]
    pub struct ReleasePolicyRow {
        pub audience: String,
        pub claim_type: String,
        pub disposition: String,
    }

    impl From<ReleasePolicyRow> for super::ReleasePolicy {
        fn from(r: ReleasePolicyRow) -> Self {
            Self {
                audience: r.audience,
                claim_type: r.claim_type,
                disposition: r.disposition,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::admin_review_queue)]
    pub struct AdminReviewRow {
        pub id: uuid::Uuid,
        pub kind: String,
        pub user_id: Option<uuid::Uuid>,
        pub claim_type: Option<String>,
        pub claim_value: Option<Vec<u8>>,
        pub subject: Option<String>,
        pub detail: Option<String>,
        pub status: String,
        pub resolved_by: Option<String>,
        pub resolved_at: Option<time::OffsetDateTime>,
        pub created_at: time::OffsetDateTime,
        pub updated_at: time::OffsetDateTime,
    }

    impl From<AdminReviewRow> for super::AdminReview {
        fn from(r: AdminReviewRow) -> Self {
            Self {
                id: r.id.to_string(),
                kind: r.kind,
                user_id: r.user_id.map(|u| u.to_string()),
                claim_type: r.claim_type,
                claim_value: r.claim_value,
                subject: r.subject,
                detail: r.detail,
                status: r.status,
                resolved_by: r.resolved_by,
                resolved_at: r.resolved_at,
                created_at: r.created_at,
            }
        }
    }

    /// Claim-approval view: only valid for rows with kind = "claim_approval",
    /// where the claim columns are guaranteed present.
    impl From<AdminReviewRow> for super::ClaimApproval {
        fn from(r: AdminReviewRow) -> Self {
            Self {
                id: r.id.to_string(),
                user_id: r.user_id.map(|u| u.to_string()).unwrap_or_default(),
                claim_type: r.claim_type.unwrap_or_default(),
                claim_value: r.claim_value.unwrap_or_default(),
                status: r.status,
                resolved_by: r.resolved_by,
                resolved_at: r.resolved_at,
                created_at: r.created_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::admin_review_queue)]
    pub struct NewClaimApprovalRow {
        pub id: uuid::Uuid,
        pub kind: String,
        pub user_id: uuid::Uuid,
        pub claim_type: String,
        pub claim_value: Vec<u8>,
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::admin_review_queue)]
    pub struct NewAdminReviewRow {
        pub id: uuid::Uuid,
        pub kind: String,
        pub subject: Option<String>,
        pub detail: Option<String>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::audit_log)]
    pub struct AuditLogRow {
        pub id: uuid::Uuid,
        pub event: String,
        pub subject: Option<String>,
        pub actor: Option<String>,
        pub detail: Option<String>,
        pub created_at: time::OffsetDateTime,
    }

    impl From<AuditLogRow> for super::AuditEntry {
        fn from(r: AuditLogRow) -> Self {
            Self {
                id: r.id.to_string(),
                event: r.event,
                subject: r.subject,
                actor: r.actor,
                detail: r.detail,
                created_at: r.created_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::audit_log)]
    pub struct NewAuditLogRow {
        pub id: uuid::Uuid,
        pub event: String,
        pub subject: Option<String>,
        pub actor: Option<String>,
        pub detail: Option<String>,
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::domain_key_pins)]
    pub struct DomainKeyPinRow {
        pub domain: String,
        pub fingerprints: String,
        pub pinned_at: time::OffsetDateTime,
        pub last_checked_at: time::OffsetDateTime,
    }

    impl From<DomainKeyPinRow> for super::DomainKeyPin {
        fn from(r: DomainKeyPinRow) -> Self {
            Self {
                domain: r.domain,
                fingerprints: r.fingerprints,
                pinned_at: r.pinned_at,
                last_checked_at: r.last_checked_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::domain_key_pins)]
    pub struct NewDomainKeyPinRow {
        pub domain: String,
        pub fingerprints: String,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::issued_revocations)]
    pub struct IssuedRevocationRow {
        pub id: uuid::Uuid,
        pub target_key_id: String,
        pub target_fingerprint: String,
        pub revoked_at: time::OffsetDateTime,
        pub cert: Vec<u8>,
        pub created_at: time::OffsetDateTime,
    }

    impl From<IssuedRevocationRow> for super::IssuedRevocation {
        fn from(r: IssuedRevocationRow) -> Self {
            Self {
                id: r.id.to_string(),
                target_key_id: r.target_key_id,
                target_fingerprint: r.target_fingerprint,
                revoked_at: r.revoked_at,
                cert: r.cert,
                created_at: r.created_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::issued_revocations)]
    pub struct NewIssuedRevocationRow {
        pub id: uuid::Uuid,
        pub target_key_id: String,
        pub target_fingerprint: String,
        pub revoked_at: time::OffsetDateTime,
        pub cert: Vec<u8>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::application_instances)]
    pub struct ApplicationInstanceRow {
        pub id: uuid::Uuid,
        pub subject_user_id: uuid::Uuid,
        pub application_id: String,
        pub instance_id: String,
        pub enrolled_at: time::OffsetDateTime,
        pub trust_reset_count: i64,
        pub last_trust_reset_at: Option<time::OffsetDateTime>,
        pub created_at: time::OffsetDateTime,
        pub updated_at: time::OffsetDateTime,
    }

    impl From<ApplicationInstanceRow> for super::ApplicationInstance {
        fn from(r: ApplicationInstanceRow) -> Self {
            Self {
                id: r.id.to_string(),
                subject_user_id: r.subject_user_id.to_string(),
                application_id: r.application_id,
                instance_id: r.instance_id,
                enrolled_at: r.enrolled_at,
                trust_reset_count: r.trust_reset_count,
                last_trust_reset_at: r.last_trust_reset_at,
                created_at: r.created_at,
                updated_at: r.updated_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::application_instances)]
    pub struct NewApplicationInstanceRow {
        pub id: uuid::Uuid,
        pub subject_user_id: uuid::Uuid,
        pub application_id: String,
        pub instance_id: String,
        pub enrolled_at: time::OffsetDateTime,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::application_keys)]
    pub struct ApplicationKeyRow {
        pub id: uuid::Uuid,
        pub instance_row_id: uuid::Uuid,
        pub key_id: String,
        pub key_usage: String,
        pub algorithm: String,
        pub public_key: Vec<u8>,
        pub fingerprint: String,
        pub created_at: time::OffsetDateTime,
        pub expires_at: time::OffsetDateTime,
        pub revoked_at: Option<time::OffsetDateTime>,
    }

    impl From<ApplicationKeyRow> for super::ApplicationKey {
        fn from(r: ApplicationKeyRow) -> Self {
            Self {
                id: r.id.to_string(),
                instance_row_id: r.instance_row_id.to_string(),
                key_id: r.key_id,
                key_usage: r.key_usage,
                algorithm: r.algorithm,
                public_key: r.public_key,
                fingerprint: r.fingerprint,
                created_at: r.created_at,
                expires_at: r.expires_at,
                revoked_at: r.revoked_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::application_keys)]
    pub struct NewApplicationKeyRow {
        pub id: uuid::Uuid,
        pub instance_row_id: uuid::Uuid,
        pub key_id: String,
        pub key_usage: String,
        pub algorithm: String,
        pub public_key: Vec<u8>,
        pub fingerprint: String,
        pub created_at: time::OffsetDateTime,
        pub expires_at: time::OffsetDateTime,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::application_key_attestations)]
    pub struct ApplicationKeyAttestationRow {
        pub id: uuid::Uuid,
        pub application_key_row_id: uuid::Uuid,
        pub signed_attestation: Vec<u8>,
        pub attested_at: time::OffsetDateTime,
        pub expires_at: time::OffsetDateTime,
        pub created_at: time::OffsetDateTime,
        pub updated_at: time::OffsetDateTime,
    }

    impl From<ApplicationKeyAttestationRow> for super::ApplicationKeyAttestationRecord {
        fn from(r: ApplicationKeyAttestationRow) -> Self {
            Self {
                id: r.id.to_string(),
                application_key_row_id: r.application_key_row_id.to_string(),
                signed_attestation: r.signed_attestation,
                attested_at: r.attested_at,
                expires_at: r.expires_at,
                created_at: r.created_at,
                updated_at: r.updated_at,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::application_key_revocations)]
    pub struct ApplicationKeyRevocationRow {
        pub id: uuid::Uuid,
        pub instance_row_id: uuid::Uuid,
        pub target_key_id: String,
        pub target_fingerprint: String,
        pub revoked_at: time::OffsetDateTime,
        pub record: Vec<u8>,
        pub created_at: time::OffsetDateTime,
    }

    impl From<ApplicationKeyRevocationRow> for super::ApplicationKeyRevocationRecord {
        fn from(r: ApplicationKeyRevocationRow) -> Self {
            Self {
                id: r.id.to_string(),
                instance_row_id: r.instance_row_id.to_string(),
                target_key_id: r.target_key_id,
                target_fingerprint: r.target_fingerprint,
                revoked_at: r.revoked_at,
                record: r.record,
                created_at: r.created_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::application_key_revocations)]
    pub struct NewApplicationKeyRevocationRow {
        pub id: uuid::Uuid,
        pub instance_row_id: uuid::Uuid,
        pub target_key_id: String,
        pub target_fingerprint: String,
        pub revoked_at: time::OffsetDateTime,
        pub record: Vec<u8>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::application_key_challenges)]
    pub struct ApplicationKeyChallengeRow {
        pub id: uuid::Uuid,
        pub challenge_id: String,
        pub subject_user_id: String,
        pub application_id: String,
        pub instance_id: String,
        pub purpose: String,
        pub key_usage: String,
        pub algorithm: String,
        pub public_key: Vec<u8>,
        pub nonce: Vec<u8>,
        pub expires_at: time::OffsetDateTime,
        pub consumed_at: Option<time::OffsetDateTime>,
        pub created_at: time::OffsetDateTime,
    }

    impl From<ApplicationKeyChallengeRow> for super::ApplicationKeyChallenge {
        fn from(r: ApplicationKeyChallengeRow) -> Self {
            Self {
                id: r.id.to_string(),
                challenge_id: r.challenge_id,
                subject_user_id: r.subject_user_id,
                application_id: r.application_id,
                instance_id: r.instance_id,
                purpose: r.purpose,
                key_usage: r.key_usage,
                algorithm: r.algorithm,
                public_key: r.public_key,
                nonce: r.nonce,
                expires_at: r.expires_at,
                consumed_at: r.consumed_at,
                created_at: r.created_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::application_key_challenges)]
    pub struct NewApplicationKeyChallengeRow {
        pub id: uuid::Uuid,
        pub challenge_id: String,
        pub subject_user_id: String,
        pub application_id: String,
        pub instance_id: String,
        pub purpose: String,
        pub key_usage: String,
        pub algorithm: String,
        pub public_key: Vec<u8>,
        pub nonce: Vec<u8>,
        pub expires_at: time::OffsetDateTime,
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::verified_contact_methods)]
    pub struct VerifiedContactMethodRow {
        pub id: uuid::Uuid,
        pub user_id: uuid::Uuid,
        pub channel: String,
        pub destination: String,
        pub purposes: String,
        pub verified_at: Option<time::OffsetDateTime>,
        pub revoked_at: Option<time::OffsetDateTime>,
        pub created_at: time::OffsetDateTime,
        pub updated_at: time::OffsetDateTime,
    }

    impl From<VerifiedContactMethodRow> for super::VerifiedContactMethod {
        fn from(r: VerifiedContactMethodRow) -> Self {
            Self {
                id: r.id.to_string(),
                user_id: r.user_id.to_string(),
                channel: r.channel,
                destination: r.destination,
                purposes: r.purposes,
                verified_at: r.verified_at,
                revoked_at: r.revoked_at,
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::account_challenges)]
    pub struct AccountChallengeRow {
        pub id: uuid::Uuid,
        pub token_digest: String,
        pub user_id: uuid::Uuid,
        pub kind: String,
        pub channel: String,
        pub destination: String,
        pub required_credential_id: Option<uuid::Uuid>,
        pub expires_at: time::OffsetDateTime,
        pub consumed_at: Option<time::OffsetDateTime>,
        pub revoked_at: Option<time::OffsetDateTime>,
        pub created_at: time::OffsetDateTime,
    }

    impl From<AccountChallengeRow> for super::AccountChallenge {
        fn from(r: AccountChallengeRow) -> Self {
            Self {
                id: r.id.to_string(),
                token_digest: r.token_digest,
                user_id: r.user_id.to_string(),
                kind: r.kind,
                channel: r.channel,
                destination: r.destination,
                required_credential_id: r.required_credential_id.map(|value| value.to_string()),
                expires_at: r.expires_at,
                consumed_at: r.consumed_at,
                revoked_at: r.revoked_at,
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::notification_outbox)]
    pub struct NotificationOutboxRow {
        pub id: uuid::Uuid,
        pub user_id: uuid::Uuid,
        pub purpose: String,
        pub channel: String,
        pub destination: String,
        pub encrypted_payload: Option<Vec<u8>>,
        pub state: String,
        pub attempt_count: i64,
        pub next_attempt_at: time::OffsetDateTime,
        pub lease_owner: Option<String>,
        pub lease_expires_at: Option<time::OffsetDateTime>,
        pub last_error: Option<String>,
        pub expires_at: time::OffsetDateTime,
        pub created_at: time::OffsetDateTime,
        pub updated_at: time::OffsetDateTime,
    }

    impl From<NotificationOutboxRow> for super::NotificationOutboxItem {
        fn from(r: NotificationOutboxRow) -> Self {
            Self {
                id: r.id.to_string(),
                user_id: r.user_id.to_string(),
                purpose: r.purpose,
                channel: r.channel,
                destination: r.destination,
                encrypted_payload: r.encrypted_payload,
                state: r.state,
                attempt_count: r.attempt_count,
                next_attempt_at: r.next_attempt_at,
                lease_owner: r.lease_owner,
                lease_expires_at: r.lease_expires_at,
                last_error: r.last_error,
                expires_at: r.expires_at,
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::browser_sessions)]
    pub struct BrowserSessionRow {
        pub token_digest: String,
        pub user_id: uuid::Uuid,
        pub issued_at: time::OffsetDateTime,
        pub last_seen_at: time::OffsetDateTime,
        pub authenticated_at: time::OffsetDateTime,
        pub authentication_methods: String,
        pub expires_at: time::OffsetDateTime,
        pub revoked_at: Option<time::OffsetDateTime>,
        pub created_at: time::OffsetDateTime,
        pub updated_at: time::OffsetDateTime,
    }

    impl From<BrowserSessionRow> for super::BrowserSession {
        fn from(r: BrowserSessionRow) -> Self {
            Self {
                token_digest: r.token_digest,
                user_id: r.user_id.to_string(),
                issued_at: r.issued_at,
                last_seen_at: r.last_seen_at,
                authenticated_at: r.authenticated_at,
                authentication_methods: r.authentication_methods,
                expires_at: r.expires_at,
                revoked_at: r.revoked_at,
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::user_authentication_activity)]
    pub struct UserAuthenticationActivityRow {
        pub user_id: uuid::Uuid,
        pub last_authenticated_at: time::OffsetDateTime,
        pub last_seen_at: time::OffsetDateTime,
        pub successful_authentication_count: i64,
        pub created_at: time::OffsetDateTime,
        pub updated_at: time::OffsetDateTime,
        pub last_authentication_methods: String,
        pub last_interactive_authenticated_at: Option<time::OffsetDateTime>,
    }

    impl From<UserAuthenticationActivityRow> for super::UserAuthenticationActivity {
        fn from(row: UserAuthenticationActivityRow) -> Self {
            Self {
                user_id: row.user_id.to_string(),
                last_authenticated_at: row.last_authenticated_at,
                last_seen_at: row.last_seen_at,
                successful_authentication_count: row.successful_authentication_count,
                last_authentication_methods: super::split_methods(&row.last_authentication_methods),
                last_interactive_authenticated_at: row.last_interactive_authenticated_at,
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::peer_keys)]
    pub struct PeerKeyRow {
        pub domain: String,
        pub key_id: String,
        pub public_key: Vec<u8>,
        pub algorithm: String,
        pub fingerprint: String,
        pub key_usage: String,
        pub expires_at: String,
        pub revoked_at: Option<String>,
    }

    impl From<PeerKeyRow> for super::PeerKey {
        fn from(r: PeerKeyRow) -> Self {
            Self {
                domain: r.domain,
                key_id: r.key_id,
                public_key: r.public_key,
                algorithm: r.algorithm,
                fingerprint: r.fingerprint,
                key_usage: r.key_usage,
                expires_at: crate::db::db_time::load(&r.expires_at),
                revoked_at: crate::db::db_time::load_opt(r.revoked_at.as_deref()),
            }
        }
    }

    // -- Local RP (DNS-less local RP identity) --

    // -- App access policies --

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::pg::app_access_policies)]
    pub struct AppAccessPolicyRow {
        pub id: uuid::Uuid,
        pub name: String,
        pub mode: String,
        #[diesel(treat_none_as_null = true)]
        pub message: Option<String>,
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::app_access_policy_patterns)]
    pub struct AppAccessPatternRow {
        pub policy_id: uuid::Uuid,
        pub pattern: String,
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::pg::app_access_policy_targets)]
    pub struct AppAccessTargetRow {
        pub id: uuid::Uuid,
        pub policy_id: uuid::Uuid,
        pub kind: String,
        pub user_id: Option<uuid::Uuid>,
        pub group_name: Option<String>,
        pub claim_type: Option<String>,
        pub claim_operator: Option<String>,
        pub claim_value: Option<String>,
    }

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::pg::sign_in_policy)]
    #[diesel(primary_key(domain))]
    pub struct SignInPolicyRow {
        pub domain: String,
        pub sign_in_hours: i32,
    }

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::pg::local_rp_domain_policy)]
    #[diesel(primary_key(domain))]
    pub struct LocalRpDomainPolicyRow {
        pub domain: String,
        pub policy: String,
    }

    impl From<LocalRpDomainPolicyRow> for super::LocalRpDomainPolicy {
        fn from(r: LocalRpDomainPolicyRow) -> Self {
            Self {
                domain: r.domain,
                policy: r.policy,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::local_rps)]
    pub struct LocalRpRow {
        pub fingerprint: String,
        pub signing_public_key: Vec<u8>,
        pub encryption_public_key: Vec<u8>,
        pub app_name: String,
        pub local_domain_hint: Option<String>,
        pub status: String,
        pub created_at: time::OffsetDateTime,
        pub updated_at: time::OffsetDateTime,
        pub expires_at: Option<time::OffsetDateTime>,
        pub last_seen_at: Option<time::OffsetDateTime>,
        pub admin_notes: Option<String>,
        pub first_seen_by_user_id: Option<uuid::Uuid>,
    }

    impl From<LocalRpRow> for super::LocalRp {
        fn from(r: LocalRpRow) -> Self {
            Self {
                fingerprint: r.fingerprint,
                signing_public_key: r.signing_public_key,
                encryption_public_key: r.encryption_public_key,
                app_name: r.app_name,
                local_domain_hint: r.local_domain_hint,
                status: r.status,
                created_at: r.created_at,
                updated_at: r.updated_at,
                expires_at: r.expires_at,
                last_seen_at: r.last_seen_at,
                admin_notes: r.admin_notes,
                first_seen_by_user_id: r.first_seen_by_user_id.map(|u| u.to_string()),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::local_rps)]
    pub struct NewLocalRpRow {
        pub fingerprint: String,
        pub signing_public_key: Vec<u8>,
        pub encryption_public_key: Vec<u8>,
        pub app_name: String,
        pub local_domain_hint: Option<String>,
        pub status: String,
        pub expires_at: Option<time::OffsetDateTime>,
        pub first_seen_by_user_id: Option<uuid::Uuid>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::local_rp_claim_tickets)]
    pub struct LocalRpClaimTicketRow {
        pub ticket_hash: String,
        pub fingerprint: String,
        pub user_id: uuid::Uuid,
        pub user_domain: String,
        pub granted_claims: String,
        pub issued_at: time::OffsetDateTime,
        pub expires_at: time::OffsetDateTime,
    }

    impl From<LocalRpClaimTicketRow> for super::LocalRpClaimTicket {
        fn from(r: LocalRpClaimTicketRow) -> Self {
            Self {
                ticket_hash: r.ticket_hash,
                fingerprint: r.fingerprint,
                user_id: r.user_id.to_string(),
                user_domain: r.user_domain,
                granted_claims: super::parse_json_types("granted_claims", &r.granted_claims),
                issued_at: r.issued_at,
                expires_at: r.expires_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::local_rp_claim_tickets)]
    pub struct NewLocalRpClaimTicketRow {
        pub ticket_hash: String,
        pub fingerprint: String,
        pub user_id: uuid::Uuid,
        pub user_domain: String,
        pub granted_claims: String,
        pub expires_at: time::OffsetDateTime,
    }

    // -- RP cache (docs/application-keys.md) --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::rp_domain_key_cache)]
    pub struct RpDomainKeyCacheRow {
        pub domain: String,
        pub fetched_at: time::OffsetDateTime,
        pub revocations_checked_at: time::OffsetDateTime,
        pub last_used_at: time::OffsetDateTime,
    }

    impl From<RpDomainKeyCacheRow> for super::RpDomainKeyCacheMeta {
        fn from(r: RpDomainKeyCacheRow) -> Self {
            Self {
                domain: r.domain,
                fetched_at: r.fetched_at,
                revocations_checked_at: r.revocations_checked_at,
                last_used_at: r.last_used_at,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::rp_application_key_cache_entries)]
    pub struct RpApplicationKeyCacheEntryRow {
        pub id: uuid::Uuid,
        pub subject_user_id: String,
        pub subject_domain: String,
        pub application_id: String,
        pub instance_id: String,
        pub fetched_at: time::OffsetDateTime,
        pub revocations_checked_at: time::OffsetDateTime,
        pub last_used_at: time::OffsetDateTime,
    }

    impl From<RpApplicationKeyCacheEntryRow> for super::RpApplicationKeyCacheEntry {
        fn from(r: RpApplicationKeyCacheEntryRow) -> Self {
            Self {
                id: r.id.to_string(),
                subject_user_id: r.subject_user_id,
                subject_domain: r.subject_domain,
                application_id: r.application_id,
                instance_id: r.instance_id,
                fetched_at: r.fetched_at,
                revocations_checked_at: r.revocations_checked_at,
                last_used_at: r.last_used_at,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::pg::rp_application_key_cache_entries)]
    pub struct NewRpApplicationKeyCacheEntryRow {
        pub id: uuid::Uuid,
        pub subject_user_id: String,
        pub subject_domain: String,
        pub application_id: String,
        pub instance_id: String,
        pub fetched_at: time::OffsetDateTime,
        pub revocations_checked_at: time::OffsetDateTime,
        pub last_used_at: time::OffsetDateTime,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::rp_application_key_attestations)]
    pub struct RpApplicationKeyAttestationRow {
        pub id: uuid::Uuid,
        pub cache_entry_id: uuid::Uuid,
        pub key_id: String,
        pub signed_attestation: Vec<u8>,
        pub attestation_expires_at: time::OffsetDateTime,
        pub verified_by_key_ids: String,
    }

    impl From<RpApplicationKeyAttestationRow> for super::RpApplicationKeyAttestationCache {
        fn from(r: RpApplicationKeyAttestationRow) -> Self {
            Self {
                id: r.id.to_string(),
                cache_entry_id: r.cache_entry_id.to_string(),
                key_id: r.key_id,
                signed_attestation: r.signed_attestation,
                attestation_expires_at: r.attestation_expires_at,
                verified_by_key_ids: r.verified_by_key_ids,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::pg::rp_application_key_revocations)]
    pub struct RpApplicationKeyRevocationRow {
        pub id: uuid::Uuid,
        pub cache_entry_id: uuid::Uuid,
        pub target_key_id: String,
        pub revocation: Vec<u8>,
        pub revoked_at: time::OffsetDateTime,
    }

    impl From<RpApplicationKeyRevocationRow> for super::RpApplicationKeyRevocationCache {
        fn from(r: RpApplicationKeyRevocationRow) -> Self {
            Self {
                id: r.id.to_string(),
                cache_entry_id: r.cache_entry_id.to_string(),
                target_key_id: r.target_key_id,
                revocation: r.revocation,
                revoked_at: r.revoked_at,
            }
        }
    }
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use diesel::prelude::*;

    // -- Guestbook --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::guestbook_entries)]
    pub struct GuestbookEntryRow {
        pub id: String,
        pub name: String,
        pub created_at: String,
        pub updated_at: String,
    }

    impl From<GuestbookEntryRow> for super::GuestbookEntry {
        fn from(row: GuestbookEntryRow) -> Self {
            Self {
                id: row.id,
                name: row.name,
                created_at: crate::db::db_time::load(&row.created_at),
                updated_at: crate::db::db_time::load(&row.updated_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::guestbook_entries)]
    pub struct NewGuestbookEntryRow {
        pub id: String,
        pub name: String,
    }

    // -- Domain Keys --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::domain_keys)]
    pub struct DomainKeyRow {
        pub id: String,
        pub public_key: Vec<u8>,
        pub private_key_encrypted: Vec<u8>,
        pub fingerprint: String,
        pub algorithm: String,
        pub key_usage: String,
        pub created_at: String,
        pub expires_at: String,
        pub revoked_at: Option<String>,
        pub updated_at: String,
        pub signed_by_key_id: Option<String>,
        pub key_signature: Option<Vec<u8>>,
    }

    impl From<DomainKeyRow> for super::DomainKey {
        fn from(row: DomainKeyRow) -> Self {
            Self {
                id: row.id,
                public_key: row.public_key,
                private_key_encrypted: row.private_key_encrypted,
                fingerprint: row.fingerprint,
                algorithm: row.algorithm,
                key_usage: row.key_usage,
                created_at: crate::db::db_time::load(&row.created_at),
                expires_at: crate::db::db_time::load(&row.expires_at),
                revoked_at: crate::db::db_time::load_opt(row.revoked_at.as_deref()),
                updated_at: crate::db::db_time::load(&row.updated_at),
                signed_by_key_id: row.signed_by_key_id,
                key_signature: row.key_signature,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::domain_keys)]
    pub struct NewDomainKeyRow {
        pub id: String,
        pub public_key: Vec<u8>,
        pub private_key_encrypted: Vec<u8>,
        pub fingerprint: String,
        pub algorithm: String,
        pub key_usage: String,
        pub expires_at: String,
        pub signed_by_key_id: Option<String>,
        pub key_signature: Option<Vec<u8>>,
    }

    // -- Users --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::users)]
    pub struct UserRow {
        pub id: String,
        pub username: String,
        pub display_name: String,
        pub is_active: i32,
        pub created_at: String,
        pub updated_at: String,
        pub is_admin_account: i32,
        pub purged_at: Option<String>,
        pub purge_reason: Option<String>,
        pub password_locked: i32,
        pub kind: String,
        pub application_id: Option<String>,
        pub username_key: Option<String>,
    }

    impl From<UserRow> for super::User {
        fn from(row: UserRow) -> Self {
            Self {
                id: row.id,
                username: row.username,
                display_name: row.display_name,
                is_active: row.is_active != 0,
                created_at: crate::db::db_time::load(&row.created_at),
                updated_at: crate::db::db_time::load(&row.updated_at),
                is_admin_account: row.is_admin_account != 0,
                purged_at: crate::db::db_time::load_opt(row.purged_at.as_deref()),
                purge_reason: row.purge_reason,
                password_locked: row.password_locked != 0,
                kind: row.kind,
                application_id: row.application_id,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::users)]
    pub struct NewUserRow {
        pub id: String,
        pub username: String,
        pub display_name: String,
        pub kind: String,
        pub application_id: Option<String>,
        pub username_key: String,
    }

    // -- Auth Credentials --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::auth_credentials)]
    pub struct AuthCredentialRow {
        pub id: String,
        pub user_id: String,
        pub credential_type: String,
        pub credential_hash: String,
        pub created_at: String,
        pub expires_at: Option<String>,
        pub revoked_at: Option<String>,
        pub updated_at: String,
        pub name: Option<String>,
        pub hint: Option<String>,
        pub last_used_at: Option<String>,
    }

    impl From<AuthCredentialRow> for super::AuthCredential {
        fn from(row: AuthCredentialRow) -> Self {
            Self {
                id: row.id,
                user_id: row.user_id,
                credential_type: row.credential_type,
                credential_hash: row.credential_hash,
                created_at: crate::db::db_time::load(&row.created_at),
                expires_at: crate::db::db_time::load_opt(row.expires_at.as_deref()),
                revoked_at: crate::db::db_time::load_opt(row.revoked_at.as_deref()),
                updated_at: crate::db::db_time::load(&row.updated_at),
                name: row.name,
                hint: row.hint,
                last_used_at: crate::db::db_time::load_opt(row.last_used_at.as_deref()),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::auth_credentials)]
    pub struct NewAuthCredentialRow {
        pub id: String,
        pub user_id: String,
        pub credential_type: String,
        pub credential_hash: String,
        pub name: Option<String>,
        pub hint: Option<String>,
    }

    // -- User Keys --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::user_keys)]
    pub struct UserKeyRow {
        pub id: String,
        pub user_id: String,
        pub public_key: Vec<u8>,
        pub private_key_encrypted: Vec<u8>,
        pub fingerprint: String,
        pub algorithm: String,
        pub key_usage: String,
        pub created_at: String,
        pub expires_at: String,
        pub revoked_at: Option<String>,
        pub updated_at: String,
        pub signed_by_key_id: Option<String>,
        pub key_signature: Option<Vec<u8>>,
    }

    impl From<UserKeyRow> for super::UserKey {
        fn from(row: UserKeyRow) -> Self {
            Self {
                id: row.id,
                user_id: row.user_id,
                public_key: row.public_key,
                private_key_encrypted: row.private_key_encrypted,
                fingerprint: row.fingerprint,
                algorithm: row.algorithm,
                key_usage: row.key_usage,
                created_at: crate::db::db_time::load(&row.created_at),
                expires_at: crate::db::db_time::load(&row.expires_at),
                revoked_at: crate::db::db_time::load_opt(row.revoked_at.as_deref()),
                updated_at: crate::db::db_time::load(&row.updated_at),
                signed_by_key_id: row.signed_by_key_id,
                key_signature: row.key_signature,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::user_keys)]
    pub struct NewUserKeyRow {
        pub id: String,
        pub user_id: String,
        pub public_key: Vec<u8>,
        pub private_key_encrypted: Vec<u8>,
        pub fingerprint: String,
        pub algorithm: String,
        pub expires_at: String,
    }

    // -- Claims --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::claims)]
    pub struct ClaimDbRow {
        pub id: String,
        pub user_id: String,
        pub claim_type: String,
        pub claim_value: Vec<u8>,
        pub created_at: String,
        pub expires_at: Option<String>,
        pub revoked_at: Option<String>,
        pub updated_at: String,
        pub attested_at: String,
        pub unique_key: Option<Vec<u8>>,
    }

    impl From<ClaimDbRow> for super::ClaimRow {
        fn from(row: ClaimDbRow) -> Self {
            Self {
                id: row.id,
                user_id: row.user_id,
                claim_type: row.claim_type,
                claim_value: row.claim_value,
                signatures: Vec::new(),
                attested_at: crate::db::db_time::load(&row.attested_at),
                created_at: crate::db::db_time::load(&row.created_at),
                expires_at: crate::db::db_time::load_opt(row.expires_at.as_deref()),
                revoked_at: crate::db::db_time::load_opt(row.revoked_at.as_deref()),
                updated_at: crate::db::db_time::load(&row.updated_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::claims)]
    pub struct NewClaimDbRow {
        pub id: String,
        pub user_id: String,
        pub claim_type: String,
        pub claim_value: Vec<u8>,
        pub expires_at: Option<String>,
        pub attested_at: String,
        pub unique_key: Vec<u8>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::claim_signatures)]
    pub struct ClaimSignatureDbRow {
        pub id: String,
        pub claim_id: String,
        pub domain: String,
        pub signed_by_key_id: String,
        pub signature: Vec<u8>,
        pub created_at: String,
    }

    impl From<ClaimSignatureDbRow> for super::ClaimSignatureRow {
        fn from(row: ClaimSignatureDbRow) -> Self {
            Self {
                id: row.id,
                claim_id: row.claim_id,
                domain: row.domain,
                signed_by_key_id: row.signed_by_key_id,
                signature: row.signature,
                created_at: crate::db::db_time::load(&row.created_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::claim_signatures)]
    pub struct NewClaimSignatureDbRow {
        pub id: String,
        pub claim_id: String,
        pub domain: String,
        pub signed_by_key_id: String,
        pub signature: Vec<u8>,
    }

    // -- Relations --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::relations)]
    pub struct RelationRow {
        pub id: String,
        pub subject_type: String,
        pub subject_id: String,
        pub relation: String,
        pub object_type: String,
        pub object_id: String,
        pub created_at: String,
        pub removed_at: Option<String>,
        pub updated_at: String,
    }

    impl From<RelationRow> for super::Relation {
        fn from(row: RelationRow) -> Self {
            Self {
                id: row.id,
                subject_type: row.subject_type,
                subject_id: row.subject_id,
                relation: row.relation,
                object_type: row.object_type,
                object_id: row.object_id,
                created_at: crate::db::db_time::load(&row.created_at),
                removed_at: crate::db::db_time::load_opt(row.removed_at.as_deref()),
                updated_at: crate::db::db_time::load(&row.updated_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::relations)]
    pub struct NewRelationRow {
        pub id: String,
        pub subject_type: String,
        pub subject_id: String,
        pub relation: String,
        pub object_type: String,
        pub object_id: String,
    }

    // -- Consent grants --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::consent_grants)]
    pub struct ConsentGrantDbRow {
        pub id: String,
        pub user_id: String,
        pub subject_domain: String,
        pub audience: String,
        pub claim_types: String,
        pub requested_types: String,
        pub signed_grant: Vec<u8>,
        pub offered_claims: Option<Vec<u8>>,
        pub issued_at: String,
        pub expires_at: String,
        pub revoked_at: Option<String>,
        pub app_subject_user_id: Option<String>,
        pub app_application_id: Option<String>,
    }

    impl From<ConsentGrantDbRow> for super::ConsentGrantRow {
        fn from(row: ConsentGrantDbRow) -> Self {
            Self {
                id: row.id,
                user_id: row.user_id,
                subject_domain: row.subject_domain,
                audience: row.audience,
                claim_types: super::parse_json_types("claim_types", &row.claim_types),
                requested_types: super::parse_json_types("requested_types", &row.requested_types),
                signed_grant: row.signed_grant,
                offered_claims: row.offered_claims,
                issued_at: crate::db::db_time::load(&row.issued_at),
                expires_at: crate::db::db_time::load(&row.expires_at),
                revoked_at: crate::db::db_time::load_opt(row.revoked_at.as_deref()),
                app_subject_user_id: row.app_subject_user_id,
                app_application_id: row.app_application_id,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::consent_grants)]
    pub struct NewConsentGrantDbRow {
        pub id: String,
        pub user_id: String,
        pub subject_domain: String,
        pub audience: String,
        pub claim_types: String,
        pub requested_types: String,
        pub signed_grant: Vec<u8>,
        pub offered_claims: Option<Vec<u8>>,
        pub issued_at: String,
        pub expires_at: String,
        pub app_subject_user_id: Option<String>,
        pub app_application_id: Option<String>,
    }

    // -- Profiles --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::profiles)]
    pub struct ProfileRow {
        pub id: String,
        pub account_id: String,
        pub domain: String,
        pub is_root: i32,
        pub label: Option<String>,
    }

    impl From<ProfileRow> for super::Profile {
        fn from(row: ProfileRow) -> Self {
            Self {
                id: row.id,
                account_id: row.account_id,
                domain: row.domain,
                is_root: row.is_root != 0,
                label: row.label,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::profiles)]
    pub struct NewProfileRow {
        pub id: String,
        pub account_id: String,
        pub domain: String,
        pub is_root: i32,
        pub label: Option<String>,
    }

    // -- Claim-type policy registry --

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::sqlite::claim_type_policies)]
    #[diesel(primary_key(claim_type))]
    pub struct ClaimTypePolicyRow {
        pub claim_type: String,
        pub label: String,
        pub description: String,
        pub value_type: String,
        pub max_bytes: i64,
        pub set_rule: String,
        pub signing_rule: String,
        pub requires_approval: i32,
        pub user_settable: i32,
        pub default_auto_sign: i32,
        pub suggested: i32,
        pub unique_value: i32,
    }

    impl From<ClaimTypePolicyRow> for super::ClaimTypePolicy {
        fn from(r: ClaimTypePolicyRow) -> Self {
            Self {
                claim_type: r.claim_type,
                label: r.label,
                description: r.description,
                value_type: r.value_type,
                max_bytes: r.max_bytes,
                set_rule: r.set_rule,
                signing_rule: r.signing_rule,
                requires_approval: r.requires_approval != 0,
                user_settable: r.user_settable != 0,
                default_auto_sign: r.default_auto_sign != 0,
                suggested: r.suggested != 0,
                unique_value: r.unique_value != 0,
            }
        }
    }

    impl From<super::ClaimTypePolicy> for ClaimTypePolicyRow {
        fn from(p: super::ClaimTypePolicy) -> Self {
            Self {
                claim_type: p.claim_type,
                label: p.label,
                description: p.description,
                value_type: p.value_type,
                max_bytes: p.max_bytes,
                set_rule: p.set_rule,
                signing_rule: p.signing_rule,
                requires_approval: i32::from(p.requires_approval),
                user_settable: i32::from(p.user_settable),
                default_auto_sign: i32::from(p.default_auto_sign),
                suggested: i32::from(p.suggested),
                unique_value: i32::from(p.unique_value),
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::trusted_issuers)]
    pub struct TrustedIssuerRow {
        pub claim_type: String,
        pub issuer_domain: String,
    }

    impl From<TrustedIssuerRow> for super::TrustedIssuer {
        fn from(r: TrustedIssuerRow) -> Self {
            Self {
                claim_type: r.claim_type,
                issuer_domain: r.issuer_domain,
            }
        }
    }

    // -- Per-locale claim-type labels --

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::sqlite::claim_type_label_i18n)]
    #[diesel(primary_key(claim_type, locale))]
    pub struct ClaimLabelI18nRow {
        pub claim_type: String,
        pub locale: String,
        pub label: String,
        pub description: Option<String>,
    }

    impl From<ClaimLabelI18nRow> for super::ClaimLabelI18n {
        fn from(r: ClaimLabelI18nRow) -> Self {
            Self {
                claim_type: r.claim_type,
                locale: r.locale,
                label: r.label,
                description: r.description,
            }
        }
    }

    impl From<super::ClaimLabelI18n> for ClaimLabelI18nRow {
        fn from(l: super::ClaimLabelI18n) -> Self {
            Self {
                claim_type: l.claim_type,
                locale: l.locale,
                label: l.label,
                description: l.description,
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::sqlite::profile_claim_prefs)]
    #[diesel(primary_key(profile_id, claim_type))]
    pub struct ProfileClaimPrefRow {
        pub profile_id: String,
        pub claim_type: String,
        pub auto_sign: i32,
    }

    impl From<ProfileClaimPrefRow> for super::ProfileClaimPref {
        fn from(r: ProfileClaimPrefRow) -> Self {
            Self {
                profile_id: r.profile_id,
                claim_type: r.claim_type,
                auto_sign: r.auto_sign != 0,
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::release_policies)]
    pub struct ReleasePolicyRow {
        pub audience: String,
        pub claim_type: String,
        pub disposition: String,
    }

    impl From<ReleasePolicyRow> for super::ReleasePolicy {
        fn from(r: ReleasePolicyRow) -> Self {
            Self {
                audience: r.audience,
                claim_type: r.claim_type,
                disposition: r.disposition,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::admin_review_queue)]
    pub struct AdminReviewRow {
        pub id: String,
        pub kind: String,
        pub user_id: Option<String>,
        pub claim_type: Option<String>,
        pub claim_value: Option<Vec<u8>>,
        pub subject: Option<String>,
        pub detail: Option<String>,
        pub status: String,
        pub resolved_by: Option<String>,
        pub resolved_at: Option<String>,
        pub created_at: String,
        pub updated_at: String,
    }

    impl From<AdminReviewRow> for super::AdminReview {
        fn from(r: AdminReviewRow) -> Self {
            Self {
                id: r.id,
                kind: r.kind,
                user_id: r.user_id,
                claim_type: r.claim_type,
                claim_value: r.claim_value,
                subject: r.subject,
                detail: r.detail,
                status: r.status,
                resolved_by: r.resolved_by,
                resolved_at: crate::db::db_time::load_opt(r.resolved_at.as_deref()),
                created_at: crate::db::db_time::load(&r.created_at),
            }
        }
    }

    /// Claim-approval view: only valid for kind = "claim_approval".
    impl From<AdminReviewRow> for super::ClaimApproval {
        fn from(r: AdminReviewRow) -> Self {
            Self {
                id: r.id,
                user_id: r.user_id.unwrap_or_default(),
                claim_type: r.claim_type.unwrap_or_default(),
                claim_value: r.claim_value.unwrap_or_default(),
                status: r.status,
                resolved_by: r.resolved_by,
                resolved_at: crate::db::db_time::load_opt(r.resolved_at.as_deref()),
                created_at: crate::db::db_time::load(&r.created_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::admin_review_queue)]
    pub struct NewClaimApprovalRow {
        pub id: String,
        pub kind: String,
        pub user_id: String,
        pub claim_type: String,
        pub claim_value: Vec<u8>,
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::admin_review_queue)]
    pub struct NewAdminReviewRow {
        pub id: String,
        pub kind: String,
        pub subject: Option<String>,
        pub detail: Option<String>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::audit_log)]
    pub struct AuditLogRow {
        pub id: String,
        pub event: String,
        pub subject: Option<String>,
        pub actor: Option<String>,
        pub detail: Option<String>,
        pub created_at: String,
    }

    impl From<AuditLogRow> for super::AuditEntry {
        fn from(r: AuditLogRow) -> Self {
            Self {
                id: r.id,
                event: r.event,
                subject: r.subject,
                actor: r.actor,
                detail: r.detail,
                created_at: crate::db::db_time::load(&r.created_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::audit_log)]
    pub struct NewAuditLogRow {
        pub id: String,
        pub event: String,
        pub subject: Option<String>,
        pub actor: Option<String>,
        pub detail: Option<String>,
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::domain_key_pins)]
    pub struct DomainKeyPinRow {
        pub domain: String,
        pub fingerprints: String,
        pub pinned_at: String,
        pub last_checked_at: String,
    }

    impl From<DomainKeyPinRow> for super::DomainKeyPin {
        fn from(r: DomainKeyPinRow) -> Self {
            Self {
                domain: r.domain,
                fingerprints: r.fingerprints,
                pinned_at: crate::db::db_time::load(&r.pinned_at),
                last_checked_at: crate::db::db_time::load(&r.last_checked_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::domain_key_pins)]
    pub struct NewDomainKeyPinRow {
        pub domain: String,
        pub fingerprints: String,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::issued_revocations)]
    pub struct IssuedRevocationRow {
        pub id: String,
        pub target_key_id: String,
        pub target_fingerprint: String,
        pub revoked_at: String,
        pub cert: Vec<u8>,
        pub created_at: String,
    }

    impl From<IssuedRevocationRow> for super::IssuedRevocation {
        fn from(r: IssuedRevocationRow) -> Self {
            Self {
                id: r.id,
                target_key_id: r.target_key_id,
                target_fingerprint: r.target_fingerprint,
                revoked_at: crate::db::db_time::load(&r.revoked_at),
                cert: r.cert,
                created_at: crate::db::db_time::load(&r.created_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::issued_revocations)]
    pub struct NewIssuedRevocationRow {
        pub id: String,
        pub target_key_id: String,
        pub target_fingerprint: String,
        pub revoked_at: String,
        pub cert: Vec<u8>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::application_instances)]
    pub struct ApplicationInstanceRow {
        pub id: String,
        pub subject_user_id: String,
        pub application_id: String,
        pub instance_id: String,
        pub enrolled_at: String,
        pub trust_reset_count: i64,
        pub last_trust_reset_at: Option<String>,
        pub created_at: String,
        pub updated_at: String,
    }

    impl From<ApplicationInstanceRow> for super::ApplicationInstance {
        fn from(r: ApplicationInstanceRow) -> Self {
            Self {
                id: r.id,
                subject_user_id: r.subject_user_id,
                application_id: r.application_id,
                instance_id: r.instance_id,
                enrolled_at: crate::db::db_time::load(&r.enrolled_at),
                trust_reset_count: r.trust_reset_count,
                last_trust_reset_at: crate::db::db_time::load_opt(r.last_trust_reset_at.as_deref()),
                created_at: crate::db::db_time::load(&r.created_at),
                updated_at: crate::db::db_time::load(&r.updated_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::application_instances)]
    pub struct NewApplicationInstanceRow {
        pub id: String,
        pub subject_user_id: String,
        pub application_id: String,
        pub instance_id: String,
        pub enrolled_at: String,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::application_keys)]
    pub struct ApplicationKeyRow {
        pub id: String,
        pub instance_row_id: String,
        pub key_id: String,
        pub key_usage: String,
        pub algorithm: String,
        pub public_key: Vec<u8>,
        pub fingerprint: String,
        pub created_at: String,
        pub expires_at: String,
        pub revoked_at: Option<String>,
    }

    impl From<ApplicationKeyRow> for super::ApplicationKey {
        fn from(r: ApplicationKeyRow) -> Self {
            Self {
                id: r.id,
                instance_row_id: r.instance_row_id,
                key_id: r.key_id,
                key_usage: r.key_usage,
                algorithm: r.algorithm,
                public_key: r.public_key,
                fingerprint: r.fingerprint,
                created_at: crate::db::db_time::load(&r.created_at),
                expires_at: crate::db::db_time::load(&r.expires_at),
                revoked_at: crate::db::db_time::load_opt(r.revoked_at.as_deref()),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::application_keys)]
    pub struct NewApplicationKeyRow {
        pub id: String,
        pub instance_row_id: String,
        pub key_id: String,
        pub key_usage: String,
        pub algorithm: String,
        pub public_key: Vec<u8>,
        pub fingerprint: String,
        pub created_at: String,
        pub expires_at: String,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::application_key_attestations)]
    pub struct ApplicationKeyAttestationRow {
        pub id: String,
        pub application_key_row_id: String,
        pub signed_attestation: Vec<u8>,
        pub attested_at: String,
        pub expires_at: String,
        pub created_at: String,
        pub updated_at: String,
    }

    impl From<ApplicationKeyAttestationRow> for super::ApplicationKeyAttestationRecord {
        fn from(r: ApplicationKeyAttestationRow) -> Self {
            Self {
                id: r.id,
                application_key_row_id: r.application_key_row_id,
                signed_attestation: r.signed_attestation,
                attested_at: crate::db::db_time::load(&r.attested_at),
                expires_at: crate::db::db_time::load(&r.expires_at),
                created_at: crate::db::db_time::load(&r.created_at),
                updated_at: crate::db::db_time::load(&r.updated_at),
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::application_key_revocations)]
    pub struct ApplicationKeyRevocationRow {
        pub id: String,
        pub instance_row_id: String,
        pub target_key_id: String,
        pub target_fingerprint: String,
        pub revoked_at: String,
        pub record: Vec<u8>,
        pub created_at: String,
    }

    impl From<ApplicationKeyRevocationRow> for super::ApplicationKeyRevocationRecord {
        fn from(r: ApplicationKeyRevocationRow) -> Self {
            Self {
                id: r.id,
                instance_row_id: r.instance_row_id,
                target_key_id: r.target_key_id,
                target_fingerprint: r.target_fingerprint,
                revoked_at: crate::db::db_time::load(&r.revoked_at),
                record: r.record,
                created_at: crate::db::db_time::load(&r.created_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::application_key_revocations)]
    pub struct NewApplicationKeyRevocationRow {
        pub id: String,
        pub instance_row_id: String,
        pub target_key_id: String,
        pub target_fingerprint: String,
        pub revoked_at: String,
        pub record: Vec<u8>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::application_key_challenges)]
    pub struct ApplicationKeyChallengeRow {
        pub id: String,
        pub challenge_id: String,
        pub subject_user_id: String,
        pub application_id: String,
        pub instance_id: String,
        pub purpose: String,
        pub key_usage: String,
        pub algorithm: String,
        pub public_key: Vec<u8>,
        pub nonce: Vec<u8>,
        pub expires_at: String,
        pub consumed_at: Option<String>,
        pub created_at: String,
    }

    impl From<ApplicationKeyChallengeRow> for super::ApplicationKeyChallenge {
        fn from(r: ApplicationKeyChallengeRow) -> Self {
            Self {
                id: r.id,
                challenge_id: r.challenge_id,
                subject_user_id: r.subject_user_id,
                application_id: r.application_id,
                instance_id: r.instance_id,
                purpose: r.purpose,
                key_usage: r.key_usage,
                algorithm: r.algorithm,
                public_key: r.public_key,
                nonce: r.nonce,
                expires_at: crate::db::db_time::load(&r.expires_at),
                consumed_at: crate::db::db_time::load_opt(r.consumed_at.as_deref()),
                created_at: crate::db::db_time::load(&r.created_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::application_key_challenges)]
    pub struct NewApplicationKeyChallengeRow {
        pub id: String,
        pub challenge_id: String,
        pub subject_user_id: String,
        pub application_id: String,
        pub instance_id: String,
        pub purpose: String,
        pub key_usage: String,
        pub algorithm: String,
        pub public_key: Vec<u8>,
        pub nonce: Vec<u8>,
        pub expires_at: String,
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::verified_contact_methods)]
    pub struct VerifiedContactMethodRow {
        pub id: String,
        pub user_id: String,
        pub channel: String,
        pub destination: String,
        pub purposes: String,
        pub verified_at: Option<String>,
        pub revoked_at: Option<String>,
        pub created_at: String,
        pub updated_at: String,
    }

    impl From<VerifiedContactMethodRow> for super::VerifiedContactMethod {
        fn from(r: VerifiedContactMethodRow) -> Self {
            Self {
                id: r.id,
                user_id: r.user_id,
                channel: r.channel,
                destination: r.destination,
                purposes: r.purposes,
                verified_at: r.verified_at.as_deref().map(crate::db::db_time::load),
                revoked_at: crate::db::db_time::load_opt(r.revoked_at.as_deref()),
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::account_challenges)]
    pub struct AccountChallengeRow {
        pub id: String,
        pub token_digest: String,
        pub user_id: String,
        pub kind: String,
        pub channel: String,
        pub destination: String,
        pub required_credential_id: Option<String>,
        pub expires_at: String,
        pub consumed_at: Option<String>,
        pub revoked_at: Option<String>,
        pub created_at: String,
    }

    impl From<AccountChallengeRow> for super::AccountChallenge {
        fn from(r: AccountChallengeRow) -> Self {
            Self {
                id: r.id,
                token_digest: r.token_digest,
                user_id: r.user_id,
                kind: r.kind,
                channel: r.channel,
                destination: r.destination,
                required_credential_id: r.required_credential_id,
                expires_at: crate::db::db_time::load(&r.expires_at),
                consumed_at: crate::db::db_time::load_opt(r.consumed_at.as_deref()),
                revoked_at: crate::db::db_time::load_opt(r.revoked_at.as_deref()),
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::notification_outbox)]
    pub struct NotificationOutboxRow {
        pub id: String,
        pub user_id: String,
        pub purpose: String,
        pub channel: String,
        pub destination: String,
        pub encrypted_payload: Option<Vec<u8>>,
        pub state: String,
        pub attempt_count: i64,
        pub next_attempt_at: String,
        pub lease_owner: Option<String>,
        pub lease_expires_at: Option<String>,
        pub last_error: Option<String>,
        pub expires_at: String,
        pub created_at: String,
        pub updated_at: String,
    }

    impl From<NotificationOutboxRow> for super::NotificationOutboxItem {
        fn from(r: NotificationOutboxRow) -> Self {
            Self {
                id: r.id,
                user_id: r.user_id,
                purpose: r.purpose,
                channel: r.channel,
                destination: r.destination,
                encrypted_payload: r.encrypted_payload,
                state: r.state,
                attempt_count: r.attempt_count,
                next_attempt_at: crate::db::db_time::load(&r.next_attempt_at),
                lease_owner: r.lease_owner,
                lease_expires_at: crate::db::db_time::load_opt(r.lease_expires_at.as_deref()),
                last_error: r.last_error,
                expires_at: crate::db::db_time::load(&r.expires_at),
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::browser_sessions)]
    pub struct BrowserSessionRow {
        pub token_digest: String,
        pub user_id: String,
        pub issued_at: String,
        pub last_seen_at: String,
        pub authenticated_at: String,
        pub authentication_methods: String,
        pub expires_at: String,
        pub revoked_at: Option<String>,
        pub created_at: String,
        pub updated_at: String,
    }

    impl From<BrowserSessionRow> for super::BrowserSession {
        fn from(r: BrowserSessionRow) -> Self {
            Self {
                token_digest: r.token_digest,
                user_id: r.user_id,
                issued_at: crate::db::db_time::load(&r.issued_at),
                last_seen_at: crate::db::db_time::load(&r.last_seen_at),
                authenticated_at: crate::db::db_time::load(&r.authenticated_at),
                authentication_methods: r.authentication_methods,
                expires_at: crate::db::db_time::load(&r.expires_at),
                revoked_at: crate::db::db_time::load_opt(r.revoked_at.as_deref()),
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::user_authentication_activity)]
    pub struct UserAuthenticationActivityRow {
        pub user_id: String,
        pub last_authenticated_at: String,
        pub last_seen_at: String,
        pub successful_authentication_count: i64,
        pub created_at: String,
        pub updated_at: String,
        pub last_authentication_methods: String,
        pub last_interactive_authenticated_at: Option<String>,
    }

    impl From<UserAuthenticationActivityRow> for super::UserAuthenticationActivity {
        fn from(row: UserAuthenticationActivityRow) -> Self {
            Self {
                user_id: row.user_id,
                last_authenticated_at: crate::db::db_time::load(&row.last_authenticated_at),
                last_seen_at: crate::db::db_time::load(&row.last_seen_at),
                successful_authentication_count: row.successful_authentication_count,
                last_authentication_methods: super::split_methods(&row.last_authentication_methods),
                last_interactive_authenticated_at: crate::db::db_time::load_opt(
                    row.last_interactive_authenticated_at.as_deref(),
                ),
            }
        }
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::peer_keys)]
    pub struct PeerKeyRow {
        pub domain: String,
        pub key_id: String,
        pub public_key: Vec<u8>,
        pub algorithm: String,
        pub fingerprint: String,
        pub key_usage: String,
        pub expires_at: String,
        pub revoked_at: Option<String>,
    }

    impl From<PeerKeyRow> for super::PeerKey {
        fn from(r: PeerKeyRow) -> Self {
            Self {
                domain: r.domain,
                key_id: r.key_id,
                public_key: r.public_key,
                algorithm: r.algorithm,
                fingerprint: r.fingerprint,
                key_usage: r.key_usage,
                expires_at: crate::db::db_time::load(&r.expires_at),
                revoked_at: crate::db::db_time::load_opt(r.revoked_at.as_deref()),
            }
        }
    }

    // -- Local RP (DNS-less local RP identity) --

    // -- App access policies --

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::sqlite::app_access_policies)]
    pub struct AppAccessPolicyRow {
        pub id: String,
        pub name: String,
        pub mode: String,
        #[diesel(treat_none_as_null = true)]
        pub message: Option<String>,
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::app_access_policy_patterns)]
    pub struct AppAccessPatternRow {
        pub policy_id: String,
        pub pattern: String,
    }

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = crate::schema::sqlite::app_access_policy_targets)]
    pub struct AppAccessTargetRow {
        pub id: String,
        pub policy_id: String,
        pub kind: String,
        pub user_id: Option<String>,
        pub group_name: Option<String>,
        pub claim_type: Option<String>,
        pub claim_operator: Option<String>,
        pub claim_value: Option<String>,
    }

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::sqlite::sign_in_policy)]
    #[diesel(primary_key(domain))]
    pub struct SignInPolicyRow {
        pub domain: String,
        pub sign_in_hours: i32,
    }

    #[derive(Queryable, Selectable, Insertable, AsChangeset)]
    #[diesel(table_name = crate::schema::sqlite::local_rp_domain_policy)]
    #[diesel(primary_key(domain))]
    pub struct LocalRpDomainPolicyRow {
        pub domain: String,
        pub policy: String,
    }

    impl From<LocalRpDomainPolicyRow> for super::LocalRpDomainPolicy {
        fn from(r: LocalRpDomainPolicyRow) -> Self {
            Self {
                domain: r.domain,
                policy: r.policy,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::local_rps)]
    pub struct LocalRpRow {
        pub fingerprint: String,
        pub signing_public_key: Vec<u8>,
        pub encryption_public_key: Vec<u8>,
        pub app_name: String,
        pub local_domain_hint: Option<String>,
        pub status: String,
        pub created_at: String,
        pub updated_at: String,
        pub expires_at: Option<String>,
        pub last_seen_at: Option<String>,
        pub admin_notes: Option<String>,
        pub first_seen_by_user_id: Option<String>,
    }

    impl From<LocalRpRow> for super::LocalRp {
        fn from(r: LocalRpRow) -> Self {
            Self {
                fingerprint: r.fingerprint,
                signing_public_key: r.signing_public_key,
                encryption_public_key: r.encryption_public_key,
                app_name: r.app_name,
                local_domain_hint: r.local_domain_hint,
                status: r.status,
                created_at: crate::db::db_time::load(&r.created_at),
                updated_at: crate::db::db_time::load(&r.updated_at),
                expires_at: crate::db::db_time::load_opt(r.expires_at.as_deref()),
                last_seen_at: crate::db::db_time::load_opt(r.last_seen_at.as_deref()),
                admin_notes: r.admin_notes,
                first_seen_by_user_id: r.first_seen_by_user_id,
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::local_rps)]
    pub struct NewLocalRpRow {
        pub fingerprint: String,
        pub signing_public_key: Vec<u8>,
        pub encryption_public_key: Vec<u8>,
        pub app_name: String,
        pub local_domain_hint: Option<String>,
        pub status: String,
        pub expires_at: Option<String>,
        pub first_seen_by_user_id: Option<String>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::local_rp_claim_tickets)]
    pub struct LocalRpClaimTicketRow {
        pub ticket_hash: String,
        pub fingerprint: String,
        pub user_id: String,
        pub user_domain: String,
        pub granted_claims: String,
        pub issued_at: String,
        pub expires_at: String,
    }

    impl From<LocalRpClaimTicketRow> for super::LocalRpClaimTicket {
        fn from(r: LocalRpClaimTicketRow) -> Self {
            Self {
                ticket_hash: r.ticket_hash,
                fingerprint: r.fingerprint,
                user_id: r.user_id,
                user_domain: r.user_domain,
                granted_claims: super::parse_json_types("granted_claims", &r.granted_claims),
                issued_at: crate::db::db_time::load(&r.issued_at),
                expires_at: crate::db::db_time::load(&r.expires_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::local_rp_claim_tickets)]
    pub struct NewLocalRpClaimTicketRow {
        pub ticket_hash: String,
        pub fingerprint: String,
        pub user_id: String,
        pub user_domain: String,
        pub granted_claims: String,
        pub expires_at: String,
    }

    // -- RP cache (docs/application-keys.md) --

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::rp_domain_key_cache)]
    pub struct RpDomainKeyCacheRow {
        pub domain: String,
        pub fetched_at: String,
        pub revocations_checked_at: String,
        pub last_used_at: String,
    }

    impl From<RpDomainKeyCacheRow> for super::RpDomainKeyCacheMeta {
        fn from(r: RpDomainKeyCacheRow) -> Self {
            Self {
                domain: r.domain,
                fetched_at: crate::db::db_time::load(&r.fetched_at),
                revocations_checked_at: crate::db::db_time::load(&r.revocations_checked_at),
                last_used_at: crate::db::db_time::load(&r.last_used_at),
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::rp_application_key_cache_entries)]
    pub struct RpApplicationKeyCacheEntryRow {
        pub id: String,
        pub subject_user_id: String,
        pub subject_domain: String,
        pub application_id: String,
        pub instance_id: String,
        pub fetched_at: String,
        pub revocations_checked_at: String,
        pub last_used_at: String,
    }

    impl From<RpApplicationKeyCacheEntryRow> for super::RpApplicationKeyCacheEntry {
        fn from(r: RpApplicationKeyCacheEntryRow) -> Self {
            Self {
                id: r.id,
                subject_user_id: r.subject_user_id,
                subject_domain: r.subject_domain,
                application_id: r.application_id,
                instance_id: r.instance_id,
                fetched_at: crate::db::db_time::load(&r.fetched_at),
                revocations_checked_at: crate::db::db_time::load(&r.revocations_checked_at),
                last_used_at: crate::db::db_time::load(&r.last_used_at),
            }
        }
    }

    #[derive(Insertable)]
    #[diesel(table_name = crate::schema::sqlite::rp_application_key_cache_entries)]
    pub struct NewRpApplicationKeyCacheEntryRow {
        pub id: String,
        pub subject_user_id: String,
        pub subject_domain: String,
        pub application_id: String,
        pub instance_id: String,
        pub fetched_at: String,
        pub revocations_checked_at: String,
        pub last_used_at: String,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::rp_application_key_attestations)]
    pub struct RpApplicationKeyAttestationRow {
        pub id: String,
        pub cache_entry_id: String,
        pub key_id: String,
        pub signed_attestation: Vec<u8>,
        pub attestation_expires_at: String,
        pub verified_by_key_ids: String,
    }

    impl From<RpApplicationKeyAttestationRow> for super::RpApplicationKeyAttestationCache {
        fn from(r: RpApplicationKeyAttestationRow) -> Self {
            Self {
                id: r.id,
                cache_entry_id: r.cache_entry_id,
                key_id: r.key_id,
                signed_attestation: r.signed_attestation,
                attestation_expires_at: crate::db::db_time::load(&r.attestation_expires_at),
                verified_by_key_ids: r.verified_by_key_ids,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = crate::schema::sqlite::rp_application_key_revocations)]
    pub struct RpApplicationKeyRevocationRow {
        pub id: String,
        pub cache_entry_id: String,
        pub target_key_id: String,
        pub revocation: Vec<u8>,
        pub revoked_at: String,
    }

    impl From<RpApplicationKeyRevocationRow> for super::RpApplicationKeyRevocationCache {
        fn from(r: RpApplicationKeyRevocationRow) -> Self {
            Self {
                id: r.id,
                cache_entry_id: r.cache_entry_id,
                target_key_id: r.target_key_id,
                revocation: r.revocation,
                revoked_at: crate::db::db_time::load(&r.revoked_at),
            }
        }
    }
}
