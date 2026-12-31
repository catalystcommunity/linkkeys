//! Encrypted, storage-agnostic backup & restore.
//!
//! A backup is a logical, point-in-time snapshot of every application table,
//! serialized to CBOR and encrypted **inside the server process** with a
//! per-domain 256-bit key — so plaintext identity material never leaves the
//! host. The single encrypted artifact, plus the separately-stored backup key,
//! is everything an admin needs to rebuild a domain from scratch (even on a
//! different storage backend, even a newer schema) WITHOUT changing public DNS:
//! the domain signing keys come back byte-identical, so their `_linkkeys`
//! fingerprints are unchanged.
//!
//! Key model (see [`backup_keys`](crate::schema::sqlite::backup_keys)):
//! - The backup key is random 256-bit entropy, generated once and persisted
//!   encrypted-at-rest under `DOMAIN_KEY_PASSPHRASE` (same scheme as domain
//!   keys). The admin is shown it only on generation/rotation and stores it
//!   offline; it is the only way to decrypt their backups.
//! - The bundle can also embed `DOMAIN_KEY_PASSPHRASE` for single-artifact
//!   recovery, but this is OFF by default (SEC-09): otherwise a leaked bundle
//!   plus its backup key would decrypt every private key, since the passphrase
//!   that unwraps the at-rest blobs would be sitting inside the same file.
//!   `--embed-passphrase` opts in; the passphrase should normally be stored
//!   separately from the backup key.
//!
//! The format is intentionally backend-neutral (string timestamps/ids, byte
//! blobs). v1 reads/writes the SQLite backend; the same artifact is consumable
//! by a future Postgres path (the migration mechanism for sqlite→postgres).

#[cfg(feature = "sqlite")]
use crate::db::db_time::DbText as _;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::db::DbPool;

/// Current bundle format version.
const FORMAT_VERSION: u32 = 1;

#[derive(Debug)]
pub enum BackupError {
    Db(diesel::result::Error),
    Cbor(String),
    Crypto(String),
    Format(String),
    /// Backend not supported by this version (only SQLite for v1).
    Unsupported(String),
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackupError::Db(e) => write!(f, "database error: {e}"),
            BackupError::Cbor(e) => write!(f, "serialization error: {e}"),
            BackupError::Crypto(e) => write!(f, "crypto error: {e}"),
            BackupError::Format(e) => write!(f, "backup format error: {e}"),
            BackupError::Unsupported(e) => write!(f, "unsupported: {e}"),
        }
    }
}

impl std::error::Error for BackupError {}

impl From<diesel::result::Error> for BackupError {
    fn from(e: diesel::result::Error) -> Self {
        BackupError::Db(e)
    }
}

/// The decrypted contents of a backup artifact.
#[derive(Serialize, Deserialize)]
struct BackupBundle {
    format_version: u32,
    domain_name: String,
    created_at: String,
    db_backend: String,
    /// `DOMAIN_KEY_PASSPHRASE` at backup time, included unless `--no-passphrase`.
    domain_key_passphrase: Option<String>,
    /// table name -> CBOR(Vec<Row>) for that table.
    tables: BTreeMap<String, Vec<u8>>,
}

pub struct BackupOptions {
    /// Rotate the backup key before taking this backup.
    pub rotate: bool,
    /// Include `DOMAIN_KEY_PASSPHRASE` in the bundle (single-artifact recovery).
    pub include_passphrase: bool,
}

pub struct BackupResult {
    /// The encrypted artifact to store offline.
    pub ciphertext: Vec<u8>,
    /// The domain this backup is for.
    pub domain: String,
    /// Set when the backup key was just generated or rotated — the admin must be
    /// shown it exactly once. Hex-encoded by the caller via [`key_to_hex`].
    pub new_key: Option<[u8; 32]>,
}

pub struct RestoreOptions {
    /// The 256-bit backup key (decoded from the admin's stored hex).
    pub key: [u8; 32],
    /// Required to overwrite a database that already has data.
    pub force: bool,
}

pub struct RestoreResult {
    pub domain: String,
    /// Signing-key fingerprints recovered — should match the `_linkkeys` record.
    pub fingerprints: Vec<String>,
    /// `DOMAIN_KEY_PASSPHRASE` carried in the bundle, if any. The running server
    /// must use this exact passphrase or the restored domain keys won't decrypt.
    pub passphrase_in_bundle: Option<String>,
}

// --- hex helpers for the backup key (no extra dependency) ---

pub fn key_to_hex(key: &[u8; 32]) -> String {
    use std::fmt::Write;
    key.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn key_from_hex(s: &str) -> Result<[u8; 32], BackupError> {
    let s = s.trim();
    if s.len() != 64 {
        return Err(BackupError::Format(format!(
            "backup key must be 64 hex chars, got {}",
            s.len()
        )));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| BackupError::Format("backup key is not valid hex".to_string()))?;
    }
    Ok(out)
}

fn to_cbor<T: Serialize>(v: &T) -> Result<Vec<u8>, BackupError> {
    let mut buf = Vec::new();
    ciborium::into_writer(v, &mut buf).map_err(|e| BackupError::Cbor(e.to_string()))?;
    Ok(buf)
}

fn from_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, BackupError> {
    ciborium::from_reader(bytes).map_err(|e| BackupError::Cbor(e.to_string()))
}

/// Create an encrypted backup. `passphrase` is `DOMAIN_KEY_PASSPHRASE` (needed to
/// access the at-rest backup key). v1 supports the SQLite backend only.
pub fn create_backup(
    pool: &DbPool,
    passphrase: &str,
    opts: BackupOptions,
) -> Result<BackupResult, BackupError> {
    match pool {
        #[cfg(feature = "sqlite")]
        DbPool::Sqlite(p) => {
            let mut conn = p
                .get()
                .map_err(|e| BackupError::Db(diesel::result::Error::QueryBuilderError(e.into())))?;
            sqlite_backend::create_backup(&mut conn, passphrase, opts)
        }
        #[allow(unreachable_patterns)]
        _ => Err(BackupError::Unsupported(
            "backup currently supports the SQLite backend only".to_string(),
        )),
    }
}

/// Restore from an encrypted backup artifact. v1 supports SQLite only.
pub fn restore_backup(
    pool: &DbPool,
    bundle_bytes: &[u8],
    opts: RestoreOptions,
) -> Result<RestoreResult, BackupError> {
    match pool {
        #[cfg(feature = "sqlite")]
        DbPool::Sqlite(p) => {
            let mut conn = p
                .get()
                .map_err(|e| BackupError::Db(diesel::result::Error::QueryBuilderError(e.into())))?;
            sqlite_backend::restore_backup(&mut conn, bundle_bytes, opts)
        }
        #[allow(unreachable_patterns)]
        _ => Err(BackupError::Unsupported(
            "restore currently supports the SQLite backend only".to_string(),
        )),
    }
}

/// The application tables captured by a snapshot, in a stable order. Used by the
/// drift-guard test to assert every table in the DB is covered.
pub fn snapshot_table_names() -> &'static [&'static str] {
    SNAPSHOT_TABLES
}

/// Ephemeral bearer state that a backup must not preserve or revive.
pub fn excluded_ephemeral_table_names() -> &'static [&'static str] {
    &[
        "account_challenges",
        "notification_outbox",
        "browser_sessions",
        // Open RP logins live at most an hour; a restore ends them, and the
        // application starts a new login.
        "rp_login_nonces",
        // A device enrollment token is a one-time bearer secret that lives
        // minutes. A restore must not bring one back.
        "device_enrollment_tokens",
    ]
}

/// Single source of truth for which tables a snapshot covers. Kept in sync with
/// the SQLite row registry by the `backup_tables!` macro below.
const SNAPSHOT_TABLES: &[&str] = &[
    "guestbook_entries",
    "backup_keys",
    "domain_keys",
    // Post-quantum migration: the pending signing keys (encrypted private
    // keys) and the signed succession steps. A restore without them would
    // lose the keys a DNS record may already publish.
    "pending_domain_keys",
    "key_successions",
    "users",
    "auth_credentials",
    "user_authentication_activity",
    "relations",
    "user_keys",
    "claims",
    "claim_signatures",
    "peer_keys",
    "used_nonces",
    // Used signing requests: a restore without them would let a signing
    // request that is still live give a second claim of the same type.
    "used_signing_requests",
    "profiles",
    "consent_grants",
    "claim_type_policies",
    "claim_type_label_i18n",
    "trusted_issuers",
    "profile_claim_prefs",
    "release_policies",
    "admin_review_queue",
    "audit_log",
    "domain_key_pins",
    "issued_revocations",
    "application_instances",
    "application_keys",
    "application_key_attestations",
    "application_key_revocations",
    "application_key_challenges",
    // RP cache (docs/application-keys.md): the RP's own cache of
    // OTHER domains' public material. Included deliberately, not by default
    // — see the module doc on `services::rp_cache` for the reasoning, and
    // the precedent already set by `peer_keys` / `domain_key_pins` /
    // `issued_revocations` just above: this is re-fetchable public data, but
    // preserving it means a restore comes back with a warm cache instead of
    // a cold-cache storm of home-domain requests, and keeps the "stale"
    // fallback usable immediately if a home domain happens to be unreachable
    // right after a restore. None of it is a bearer credential, so it does
    // not belong in `excluded_ephemeral_table_names()` either.
    "rp_domain_key_cache",
    "rp_application_key_cache_entries",
    "rp_application_key_attestations",
    "rp_application_key_revocations",
    "human_events",
    "verified_contact_methods",
    "user_release_prefs",
    "local_rp_domain_policy",
    "sign_in_policy",
    "local_rps",
    "local_rp_claim_tickets",
    // Act-as grants: the user's signed decisions and revocations. A restore
    // without them would silently cancel every grant.
    "act_as_grants",
    // App access policies: a restore without them would lift every sign-in
    // restriction.
    "app_access_policies",
    "app_access_policy_patterns",
    "app_access_policy_targets",
    // Account limits and application usage: a restore without them would lift
    // every application's limits and reset its user count.
    "account_limits",
    "application_users",
    "rp_usage_days",
    // Kept so a restore never drops the claim requirement of a login that
    // `userinfo-fetch` has yet to finish (the RP enforces it there).
    "rp_login_claim_requirements",
    // Application claims: what this domain signs about applications. A
    // restore without them would remove every application claim.
    "application_claim_types",
    "application_claims",
    // Device enrollments: the sign-in devices of each account, with the
    // signed enrollment records.
    "device_enrollments",
    // One-time startup seeds that ran. A restore without them would seed
    // again what an administrator removed.
    "completed_seeds",
];

#[cfg(feature = "sqlite")]
mod sqlite_backend {
    use super::*;
    use diesel::prelude::*;
    use diesel::SqliteConnection;

    // Backend-neutral row mirrors of the SQLite schema. Field order matches the
    // table column order (required by Queryable). All types are CBOR-neutral
    // (String / Vec<u8> / ints), which is what makes the artifact portable.

    macro_rules! backup_row {
        ($name:ident => $table:ident { $($(#[$attr:meta])* $field:ident : $ty:ty),+ $(,)? }) => {
            #[derive(Queryable, Insertable, Serialize, Deserialize)]
            #[diesel(table_name = crate::schema::sqlite::$table)]
            struct $name {
                $($(#[$attr])* $field: $ty),+
            }
        };
    }

    /// A backup from before the method column holds only password sign-ins.
    fn default_authentication_methods() -> String {
        crate::services::auth::METHOD_TYPE_PASSWORD.to_string()
    }

    backup_row!(GuestbookRow => guestbook_entries {
        id: String, name: String, created_at: String, updated_at: String,
    });
    backup_row!(BackupKeyRow => backup_keys {
        id: String, key_encrypted: Vec<u8>, created_at: String, rotated_at: Option<String>,
    });
    backup_row!(DomainKeyRow => domain_keys {
        id: String, public_key: Vec<u8>, private_key_encrypted: Vec<u8>, fingerprint: String,
        algorithm: String, key_usage: String, created_at: String, expires_at: String,
        revoked_at: Option<String>, updated_at: String, signed_by_key_id: Option<String>,
        key_signature: Option<Vec<u8>>,
    });
    /// The user row. Not made with `backup_row!`: a restore computes the
    /// username comparison key again from the username (see
    /// `liblinkkeys::fold`), also for a backup from before the key existed.
    #[derive(Queryable, Insertable, Serialize, Deserialize)]
    #[diesel(table_name = crate::schema::sqlite::users)]
    #[serde(from = "UserIn")]
    struct UserRow {
        id: String,
        username: String,
        display_name: String,
        is_active: i32,
        created_at: String,
        updated_at: String,
        is_admin_account: i32,
        purged_at: Option<String>,
        purge_reason: Option<String>,
        password_locked: i32,
        kind: String,
        application_id: Option<String>,
        username_key: Option<String>,
    }

    #[derive(Deserialize)]
    struct UserIn {
        id: String,
        username: String,
        display_name: String,
        is_active: i32,
        created_at: String,
        updated_at: String,
        is_admin_account: i32,
        purged_at: Option<String>,
        purge_reason: Option<String>,
        password_locked: i32,
        kind: String,
        application_id: Option<String>,
    }

    impl From<UserIn> for UserRow {
        fn from(row: UserIn) -> Self {
            Self {
                username_key: Some(liblinkkeys::fold::fold(&row.username)),
                id: row.id,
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
    backup_row!(AuthCredentialRow => auth_credentials {
        id: String, user_id: String, credential_type: String, credential_hash: String,
        created_at: String, expires_at: Option<String>, revoked_at: Option<String>, updated_at: String,
        name: Option<String>, hint: Option<String>, last_used_at: Option<String>,
    });
    backup_row!(AccountLimitsBackupRow => account_limits {
        user_id: String, max_api_keys: Option<i32>, max_distinct_users: Option<i32>,
        distinct_user_window_days: i32, requests_per_minute: Option<i32>,
        request_burst: Option<i32>, updated_at: String,
    });
    backup_row!(ApplicationUserBackupRow => application_users {
        account_id: String, user_hash: Vec<u8>, last_seen_at: String,
    });
    backup_row!(RpUsageDayBackupRow => rp_usage_days {
        account_id: String, day: String, operation: String, succeeded: i64, failed: i64,
    });
    backup_row!(RpLoginClaimRequirementsBackupRow => rp_login_claim_requirements {
        account_id: String, nonce_hash: Vec<u8>, required_types: String,
        optional_types: String, expires_at: String,
    });
    /// The activity row. Not made with `backup_row!`, because a backup from
    /// before the migration `2026-12-13-000001_authentication_methods` must
    /// restore the same as that migration changes an upgraded database: the
    /// methods are `password`, and the interactive time is the last
    /// authentication time. See [`UserAuthenticationActivityIn`].
    #[derive(Queryable, Insertable, Serialize, Deserialize)]
    #[diesel(table_name = crate::schema::sqlite::user_authentication_activity)]
    #[serde(from = "UserAuthenticationActivityIn")]
    struct UserAuthenticationActivityRow {
        user_id: String,
        last_authenticated_at: String,
        last_seen_at: String,
        successful_authentication_count: i64,
        created_at: String,
        updated_at: String,
        last_authentication_methods: String,
        last_interactive_authenticated_at: Option<String>,
    }

    /// The activity row as a backup holds it. A field that the backup does
    /// not have is `None`; a field that it has with no value (a person never
    /// signed in, only a device) is `Some(None)`.
    #[derive(Deserialize)]
    struct UserAuthenticationActivityIn {
        user_id: String,
        last_authenticated_at: String,
        last_seen_at: String,
        successful_authentication_count: i64,
        created_at: String,
        updated_at: String,
        #[serde(default = "default_authentication_methods")]
        last_authentication_methods: String,
        #[serde(default, deserialize_with = "present")]
        last_interactive_authenticated_at: Option<Option<String>>,
    }

    /// Deserialize a field that is in the input, also when its value is
    /// null, as `Some`. With `#[serde(default)]`, a missing field is `None`.
    fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        D: serde::Deserializer<'de>,
        T: Deserialize<'de>,
    {
        T::deserialize(deserializer).map(Some)
    }

    impl From<UserAuthenticationActivityIn> for UserAuthenticationActivityRow {
        fn from(row: UserAuthenticationActivityIn) -> Self {
            // The migration: `SET last_interactive_authenticated_at =
            // last_authenticated_at` for each row that exists.
            let last_interactive_authenticated_at = row
                .last_interactive_authenticated_at
                .unwrap_or_else(|| Some(row.last_authenticated_at.clone()));
            Self {
                user_id: row.user_id,
                last_authenticated_at: row.last_authenticated_at,
                last_seen_at: row.last_seen_at,
                successful_authentication_count: row.successful_authentication_count,
                created_at: row.created_at,
                updated_at: row.updated_at,
                last_authentication_methods: row.last_authentication_methods,
                last_interactive_authenticated_at,
            }
        }
    }
    backup_row!(CompletedSeedBackupRow => completed_seeds {
        name: String, completed_at: String,
    });
    backup_row!(RelationRow => relations {
        id: String, subject_type: String, subject_id: String, relation: String,
        object_type: String, object_id: String, created_at: String, removed_at: Option<String>,
        updated_at: String,
    });
    backup_row!(UserKeyRow => user_keys {
        id: String, user_id: String, public_key: Vec<u8>, private_key_encrypted: Vec<u8>,
        fingerprint: String, algorithm: String, key_usage: String, created_at: String,
        expires_at: String, revoked_at: Option<String>, updated_at: String,
        signed_by_key_id: Option<String>, key_signature: Option<Vec<u8>>,
    });
    /// The claim row. Not made with `backup_row!`: a restore computes the
    /// comparison key again from the value (see `liblinkkeys::fold`), also
    /// for a backup from before the key existed.
    #[derive(Queryable, Insertable, Serialize, Deserialize)]
    #[diesel(table_name = crate::schema::sqlite::claims)]
    #[serde(from = "ClaimIn")]
    struct ClaimRow {
        id: String,
        user_id: String,
        claim_type: String,
        claim_value: Vec<u8>,
        created_at: String,
        expires_at: Option<String>,
        revoked_at: Option<String>,
        updated_at: String,
        attested_at: String,
        unique_key: Option<Vec<u8>>,
    }

    #[derive(Deserialize)]
    struct ClaimIn {
        id: String,
        user_id: String,
        claim_type: String,
        claim_value: Vec<u8>,
        created_at: String,
        expires_at: Option<String>,
        revoked_at: Option<String>,
        updated_at: String,
        attested_at: String,
    }

    impl From<ClaimIn> for ClaimRow {
        fn from(row: ClaimIn) -> Self {
            Self {
                unique_key: Some(liblinkkeys::fold::fold_bytes(&row.claim_value)),
                id: row.id,
                user_id: row.user_id,
                claim_type: row.claim_type,
                claim_value: row.claim_value,
                created_at: row.created_at,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                updated_at: row.updated_at,
                attested_at: row.attested_at,
            }
        }
    }
    backup_row!(ClaimSignatureRow => claim_signatures {
        id: String, claim_id: String, domain: String, signed_by_key_id: String,
        signature: Vec<u8>, created_at: String,
    });
    backup_row!(PeerKeyRow => peer_keys {
        domain: String, key_id: String, public_key: Vec<u8>, algorithm: String,
        fingerprint: String, key_usage: String, expires_at: String, revoked_at: Option<String>,
        first_seen: String,
    });
    backup_row!(UsedNonceRow => used_nonces {
        nonce: String, expires_at: String,
    });
    backup_row!(UsedSigningRequestRow => used_signing_requests {
        request_id: String, claim_type: String, expires_at: String, used_at: String,
    });
    backup_row!(ProfileRow => profiles {
        id: String, account_id: String, domain: String, is_root: i32, label: Option<String>,
        created_at: String, updated_at: String,
    });
    backup_row!(ConsentGrantRow => consent_grants {
        id: String, user_id: String, subject_domain: String, audience: String,
        claim_types: String, requested_types: String, signed_grant: Vec<u8>,
        offered_claims: Option<Vec<u8>>, issued_at: String, expires_at: String,
        revoked_at: Option<String>, created_at: String, updated_at: String,
        app_subject_user_id: Option<String>, app_application_id: Option<String>,
    });
    backup_row!(ClaimTypePolicyRow => claim_type_policies {
        claim_type: String, label: String, description: String, value_type: String,
        max_bytes: i64, set_rule: String, signing_rule: String, requires_approval: i32,
        user_settable: i32, default_auto_sign: i32, suggested: i32, created_at: String,
        updated_at: String, #[serde(default)] unique_value: i32,
    });
    backup_row!(ClaimLabelI18nRow => claim_type_label_i18n {
        claim_type: String, locale: String, label: String, description: Option<String>,
        created_at: String, updated_at: String,
    });
    backup_row!(TrustedIssuerRow => trusted_issuers {
        claim_type: String, issuer_domain: String, created_at: String,
    });
    backup_row!(ProfileClaimPrefRow => profile_claim_prefs {
        profile_id: String, claim_type: String, auto_sign: i32, created_at: String, updated_at: String,
    });
    backup_row!(ReleasePolicyRow => release_policies {
        audience: String, claim_type: String, disposition: String, created_at: String, updated_at: String,
    });
    backup_row!(AdminReviewBackupRow => admin_review_queue {
        id: String, kind: String, user_id: Option<String>, claim_type: Option<String>,
        claim_value: Option<Vec<u8>>, subject: Option<String>, detail: Option<String>,
        status: String, resolved_by: Option<String>, resolved_at: Option<String>,
        created_at: String, updated_at: String,
    });
    backup_row!(PendingDomainKeyBackupRow => pending_domain_keys {
        id: String, public_key: Vec<u8>, private_key_encrypted: Vec<u8>, fingerprint: String,
        algorithm: String, expires_at: String, created_at: String,
    });
    backup_row!(KeySuccessionBackupRow => key_successions {
        id: String, step: i32, new_fingerprint: String, retired_fingerprint: String,
        record: Vec<u8>, created_at: String,
    });
    backup_row!(AuditLogBackupRow => audit_log {
        id: String, event: String, subject: Option<String>, actor: Option<String>,
        detail: Option<String>, created_at: String,
    });
    backup_row!(DomainKeyPinBackupRow => domain_key_pins {
        domain: String, fingerprints: String, pinned_at: String, last_checked_at: String,
    });
    backup_row!(IssuedRevocationBackupRow => issued_revocations {
        id: String, target_key_id: String, target_fingerprint: String, revoked_at: String,
        cert: Vec<u8>, created_at: String,
    });
    backup_row!(ApplicationClaimTypeBackupRow => application_claim_types {
        claim_type: String, label: String, description: String, value_type: String,
        max_bytes: i32, set_by: String, created_at: String, updated_at: String,
    });
    backup_row!(ApplicationClaimBackupRow => application_claims {
        id: String, subject_user_id: String, application_id: String, claim_type: String,
        claim_value: Vec<u8>, signed_claim: Vec<u8>, attested_at: String, expires_at: String,
        set_by_user_id: Option<String>, created_at: String, updated_at: String,
    });
    backup_row!(DeviceEnrollmentBackupRow => device_enrollments {
        id: String, user_id: String, device_key_id: String, algorithm: String,
        public_key: Vec<u8>, protection: String, evidence_verified: bool, label: Option<String>,
        signed_enrollment: Vec<u8>, enrolled_at: String, last_used_at: Option<String>,
        revoked_at: Option<String>,
        #[serde(default)]
        enrolled_by_device_key_id: Option<String>,
    });
    backup_row!(ApplicationInstanceBackupRow => application_instances {
        id: String, subject_user_id: String, application_id: String, instance_id: String,
        enrolled_at: String, trust_reset_count: i64, last_trust_reset_at: Option<String>,
        created_at: String, updated_at: String,
    });
    backup_row!(ApplicationKeyBackupRow => application_keys {
        id: String, instance_row_id: String, key_id: String, key_usage: String, algorithm: String,
        public_key: Vec<u8>, fingerprint: String, created_at: String, expires_at: String,
        revoked_at: Option<String>,
    });
    backup_row!(ApplicationKeyAttestationBackupRow => application_key_attestations {
        id: String, application_key_row_id: String, signed_attestation: Vec<u8>,
        attested_at: String, expires_at: String, created_at: String, updated_at: String,
    });
    backup_row!(ApplicationKeyRevocationBackupRow => application_key_revocations {
        id: String, instance_row_id: String, target_key_id: String, target_fingerprint: String,
        revoked_at: String, record: Vec<u8>, created_at: String,
    });
    backup_row!(ApplicationKeyChallengeBackupRow => application_key_challenges {
        id: String, challenge_id: String, subject_user_id: String, application_id: String,
        instance_id: String, purpose: String, key_usage: String, algorithm: String,
        public_key: Vec<u8>, nonce: Vec<u8>, expires_at: String, consumed_at: Option<String>,
        created_at: String,
    });
    backup_row!(RpDomainKeyCacheBackupRow => rp_domain_key_cache {
        domain: String, fetched_at: String, revocations_checked_at: String, last_used_at: String,
        created_at: String, updated_at: String,
    });
    backup_row!(RpApplicationKeyCacheEntryBackupRow => rp_application_key_cache_entries {
        id: String, subject_user_id: String, subject_domain: String, application_id: String,
        instance_id: String, fetched_at: String, revocations_checked_at: String,
        last_used_at: String, created_at: String, updated_at: String,
    });
    backup_row!(RpApplicationKeyAttestationBackupRow => rp_application_key_attestations {
        id: String, cache_entry_id: String, key_id: String, signed_attestation: Vec<u8>,
        attestation_expires_at: String, verified_by_key_ids: String, created_at: String,
        updated_at: String,
    });
    backup_row!(RpApplicationKeyRevocationBackupRow => rp_application_key_revocations {
        id: String, cache_entry_id: String, target_key_id: String, revocation: Vec<u8>,
        revoked_at: String, created_at: String,
    });
    backup_row!(HumanEventBackupRow => human_events {
        revision: i64, kind: String, ticket: String, details: Vec<u8>, evidence: Option<Vec<u8>>,
    });
    backup_row!(VerifiedContactMethodBackupRow => verified_contact_methods {
        id: String, user_id: String, channel: String, destination: String, purposes: String,
        verified_at: Option<String>, revoked_at: Option<String>, created_at: String, updated_at: String,
    });
    backup_row!(UserReleasePrefRow => user_release_prefs {
        user_id: String, audience: String, claim_type: String, created_at: String,
    });
    backup_row!(LocalRpDomainPolicyBackupRow => local_rp_domain_policy {
        domain: String, policy: String, updated_at: String,
    });
    backup_row!(SignInPolicyBackupRow => sign_in_policy {
        domain: String, sign_in_hours: i32, updated_at: String,
    });
    backup_row!(LocalRpBackupRow => local_rps {
        fingerprint: String, signing_public_key: Vec<u8>, encryption_public_key: Vec<u8>,
        app_name: String, local_domain_hint: Option<String>, status: String, created_at: String,
        updated_at: String, expires_at: Option<String>, last_seen_at: Option<String>,
        admin_notes: Option<String>, first_seen_by_user_id: Option<String>,
    });
    backup_row!(ActAsGrantBackupRow => act_as_grants {
        id: String, user_id: String, grantee_kind: String,
        grantee_subject_user_id: Option<String>, grantee_subject_domain: Option<String>,
        grantee_application_id: Option<String>, grantee_local_rp_fingerprint: Option<String>,
        audience_subject_user_id: String, audience_subject_domain: String,
        audience_application_id: String, approved_scope: String, lifetime_seconds: i64,
        series_issued_at: String, renewable_until: String, signed_grant: Vec<u8>,
        issued_at: String, expires_at: String, revoked_at: Option<String>,
        signed_revocation: Option<Vec<u8>>, created_at: String, updated_at: String,
    });
    backup_row!(AppAccessPolicyBackupRow => app_access_policies {
        id: String, name: String, mode: String, message: Option<String>, created_at: String,
        updated_at: String,
    });
    backup_row!(AppAccessPatternBackupRow => app_access_policy_patterns {
        policy_id: String, pattern: String,
    });
    backup_row!(AppAccessTargetBackupRow => app_access_policy_targets {
        id: String, policy_id: String, kind: String, user_id: Option<String>,
        group_name: Option<String>, claim_type: Option<String>, claim_operator: Option<String>,
        claim_value: Option<String>, created_at: String,
    });
    backup_row!(LocalRpClaimTicketBackupRow => local_rp_claim_tickets {
        ticket_hash: String, fingerprint: String, user_id: String, user_domain: String,
        granted_claims: String, issued_at: String, expires_at: String,
    });

    /// Apply `$op` to every (table, row-type) pair. Generating dump / wipe /
    /// load from one list keeps them — and `SNAPSHOT_TABLES` — in lockstep.
    macro_rules! for_each_table {
        ($op:ident, $($arg:tt)*) => {
            $op!("guestbook_entries", guestbook_entries, GuestbookRow, $($arg)*);
            $op!("backup_keys", backup_keys, BackupKeyRow, $($arg)*);
            $op!("domain_keys", domain_keys, DomainKeyRow, $($arg)*);
            $op!("pending_domain_keys", pending_domain_keys, PendingDomainKeyBackupRow, $($arg)*);
            $op!("key_successions", key_successions, KeySuccessionBackupRow, $($arg)*);
            $op!("users", users, UserRow, $($arg)*);
            $op!("auth_credentials", auth_credentials, AuthCredentialRow, $($arg)*);
            $op!("user_authentication_activity", user_authentication_activity, UserAuthenticationActivityRow, $($arg)*);
            $op!("relations", relations, RelationRow, $($arg)*);
            $op!("user_keys", user_keys, UserKeyRow, $($arg)*);
            $op!("claims", claims, ClaimRow, $($arg)*);
            $op!("claim_signatures", claim_signatures, ClaimSignatureRow, $($arg)*);
            $op!("peer_keys", peer_keys, PeerKeyRow, $($arg)*);
            $op!("used_nonces", used_nonces, UsedNonceRow, $($arg)*);
            $op!("used_signing_requests", used_signing_requests, UsedSigningRequestRow, $($arg)*);
            $op!("profiles", profiles, ProfileRow, $($arg)*);
            $op!("consent_grants", consent_grants, ConsentGrantRow, $($arg)*);
            $op!("claim_type_policies", claim_type_policies, ClaimTypePolicyRow, $($arg)*);
            $op!("claim_type_label_i18n", claim_type_label_i18n, ClaimLabelI18nRow, $($arg)*);
            $op!("trusted_issuers", trusted_issuers, TrustedIssuerRow, $($arg)*);
            $op!("profile_claim_prefs", profile_claim_prefs, ProfileClaimPrefRow, $($arg)*);
            $op!("release_policies", release_policies, ReleasePolicyRow, $($arg)*);
            $op!("admin_review_queue", admin_review_queue, AdminReviewBackupRow, $($arg)*);
            $op!("audit_log", audit_log, AuditLogBackupRow, $($arg)*);
            $op!("domain_key_pins", domain_key_pins, DomainKeyPinBackupRow, $($arg)*);
            $op!("issued_revocations", issued_revocations, IssuedRevocationBackupRow, $($arg)*);
            $op!("application_instances", application_instances, ApplicationInstanceBackupRow, $($arg)*);
            $op!("application_keys", application_keys, ApplicationKeyBackupRow, $($arg)*);
            $op!("application_key_attestations", application_key_attestations, ApplicationKeyAttestationBackupRow, $($arg)*);
            $op!("application_key_revocations", application_key_revocations, ApplicationKeyRevocationBackupRow, $($arg)*);
            $op!("application_key_challenges", application_key_challenges, ApplicationKeyChallengeBackupRow, $($arg)*);
            $op!("rp_domain_key_cache", rp_domain_key_cache, RpDomainKeyCacheBackupRow, $($arg)*);
            $op!("rp_application_key_cache_entries", rp_application_key_cache_entries, RpApplicationKeyCacheEntryBackupRow, $($arg)*);
            $op!("rp_application_key_attestations", rp_application_key_attestations, RpApplicationKeyAttestationBackupRow, $($arg)*);
            $op!("rp_application_key_revocations", rp_application_key_revocations, RpApplicationKeyRevocationBackupRow, $($arg)*);
            $op!("human_events", human_events, HumanEventBackupRow, $($arg)*);
            $op!("verified_contact_methods", verified_contact_methods, VerifiedContactMethodBackupRow, $($arg)*);
            $op!("user_release_prefs", user_release_prefs, UserReleasePrefRow, $($arg)*);
            $op!("local_rp_domain_policy", local_rp_domain_policy, LocalRpDomainPolicyBackupRow, $($arg)*);
            $op!("sign_in_policy", sign_in_policy, SignInPolicyBackupRow, $($arg)*);
            $op!("local_rps", local_rps, LocalRpBackupRow, $($arg)*);
            $op!("local_rp_claim_tickets", local_rp_claim_tickets, LocalRpClaimTicketBackupRow, $($arg)*);
            $op!("act_as_grants", act_as_grants, ActAsGrantBackupRow, $($arg)*);
            $op!("app_access_policies", app_access_policies, AppAccessPolicyBackupRow, $($arg)*);
            $op!("app_access_policy_patterns", app_access_policy_patterns, AppAccessPatternBackupRow, $($arg)*);
            $op!("app_access_policy_targets", app_access_policy_targets, AppAccessTargetBackupRow, $($arg)*);
            $op!("account_limits", account_limits, AccountLimitsBackupRow, $($arg)*);
            $op!("application_users", application_users, ApplicationUserBackupRow, $($arg)*);
            $op!("rp_usage_days", rp_usage_days, RpUsageDayBackupRow, $($arg)*);
            $op!("rp_login_claim_requirements", rp_login_claim_requirements, RpLoginClaimRequirementsBackupRow, $($arg)*);
            $op!("application_claim_types", application_claim_types, ApplicationClaimTypeBackupRow, $($arg)*);
            $op!("application_claims", application_claims, ApplicationClaimBackupRow, $($arg)*);
            $op!("device_enrollments", device_enrollments, DeviceEnrollmentBackupRow, $($arg)*);
            $op!("completed_seeds", completed_seeds, CompletedSeedBackupRow, $($arg)*);
        };
    }

    fn dump_tables(conn: &mut SqliteConnection) -> Result<BTreeMap<String, Vec<u8>>, BackupError> {
        use crate::schema::sqlite::*;
        let mut out = BTreeMap::new();
        macro_rules! dump_one {
            ($name:literal, $table:ident, $row:ident, $out:ident, $conn:ident) => {
                let rows: Vec<$row> = $table::table.load($conn)?;
                $out.insert($name.to_string(), to_cbor(&rows)?);
            };
        }
        for_each_table!(dump_one, out, conn);
        Ok(out)
    }

    fn wipe_tables(conn: &mut SqliteConnection) -> Result<(), BackupError> {
        use crate::schema::sqlite::*;
        macro_rules! wipe_one {
            ($name:literal, $table:ident, $row:ident, $conn:ident) => {
                diesel::delete($table::table).execute($conn)?;
            };
        }
        for_each_table!(wipe_one, conn);
        Ok(())
    }

    fn database_has_application_data(conn: &mut SqliteConnection) -> Result<bool, BackupError> {
        use crate::schema::sqlite::*;
        let mut rows = 0_i64;
        macro_rules! count_one {
            ($name:literal, $table:ident, $row:ident, $conn:ident, $rows:ident) => {
                $rows += $table::table.count().get_result::<i64>($conn)?;
            };
        }
        for_each_table!(count_one, conn, rows);
        #[derive(diesel::QueryableByName)]
        struct RowCount {
            #[diesel(sql_type = diesel::sql_types::BigInt)]
            n: i64,
        }
        for table in super::excluded_ephemeral_table_names() {
            // The names are compile-time constants, never input.
            let count: RowCount =
                diesel::sql_query(format!("SELECT COUNT(*) AS n FROM {table}")).get_result(conn)?;
            rows += count.n;
        }
        Ok(rows > 0)
    }

    /// Delete every row of every ephemeral table. The deletes come from
    /// `excluded_ephemeral_table_names()`, so a table added to that list is
    /// cleared by a restore too. A row left behind would either outlive the
    /// restore or point at an account that the backup does not hold.
    fn wipe_ephemeral_tables(conn: &mut SqliteConnection) -> Result<(), BackupError> {
        for table in super::excluded_ephemeral_table_names() {
            // The names are compile-time constants, never input.
            diesel::sql_query(format!("DELETE FROM {table}")).execute(conn)?;
        }
        Ok(())
    }

    fn load_tables(
        conn: &mut SqliteConnection,
        tables: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), BackupError> {
        use crate::schema::sqlite::*;
        macro_rules! load_one {
            ($name:literal, $table:ident, $row:ident, $conn:ident, $tables:ident) => {
                if let Some(bytes) = $tables.get($name) {
                    let rows: Vec<$row> = from_cbor(bytes)?;
                    // Chunk to stay well under SQLite's bound-parameter limit.
                    for chunk in rows.chunks(50) {
                        diesel::insert_into($table::table)
                            .values(chunk)
                            .execute($conn)?;
                    }
                }
            };
        }
        for_each_table!(load_one, conn, tables);
        Ok(())
    }

    // --- backup key management ---

    fn active_backup_key(
        conn: &mut SqliteConnection,
        passphrase: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, BackupError> {
        use crate::schema::sqlite::backup_keys::dsl as bk;
        let row: Option<BackupKeyRow> = bk::backup_keys
            .filter(bk::rotated_at.is_null())
            .order(bk::created_at.desc())
            .first::<BackupKeyRow>(conn)
            .optional()?;
        match row {
            None => Ok(None),
            Some(r) => {
                let raw = liblinkkeys::crypto::decrypt_private_key(
                    &r.key_encrypted,
                    passphrase.as_bytes(),
                )
                .map_err(|e| BackupError::Crypto(format!("cannot decrypt backup key: {e}")))?;
                let key: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
                    BackupError::Format("stored backup key is not 32 bytes".to_string())
                })?;
                Ok(Some(Zeroizing::new(key)))
            }
        }
    }

    fn store_new_backup_key(
        conn: &mut SqliteConnection,
        passphrase: &str,
    ) -> Result<[u8; 32], BackupError> {
        use crate::schema::sqlite::backup_keys;
        let key: [u8; 32] = rand::random();
        let enc = liblinkkeys::crypto::encrypt_private_key(&key, passphrase.as_bytes())
            .map_err(|e| BackupError::Crypto(e.to_string()))?;
        let row = BackupKeyRow {
            id: uuid::Uuid::now_v7().to_string(),
            key_encrypted: enc,
            created_at: crate::db::db_time::store(&liblinkkeys::timestamp::now_whole_milliseconds()),
            rotated_at: None,
        };
        diesel::insert_into(backup_keys::table)
            .values(&row)
            .execute(conn)?;
        Ok(key)
    }

    fn rotate_backup_key(
        conn: &mut SqliteConnection,
        passphrase: &str,
    ) -> Result<[u8; 32], BackupError> {
        use crate::schema::sqlite::backup_keys::dsl as bk;
        diesel::update(bk::backup_keys.filter(bk::rotated_at.is_null()))
            .set(bk::rotated_at.eq(Some(
                liblinkkeys::timestamp::now_whole_milliseconds().to_db_text(),
            )))
            .execute(conn)?;
        store_new_backup_key(conn, passphrase)
    }

    pub(super) fn create_backup(
        conn: &mut SqliteConnection,
        passphrase: &str,
        opts: BackupOptions,
    ) -> Result<BackupResult, BackupError> {
        let domain = crate::conversions::get_domain_name();
        conn.transaction::<_, BackupError, _>(|conn| {
            // Acquire the backup key (inside the txn so a freshly-generated key
            // row is part of this same consistent snapshot). Held as
            // `Zeroizing` for its whole lifetime here regardless of whether it
            // was just decrypted or freshly generated, so both branches share
            // one type and the key is cleared on drop either way.
            let (key, new_key): (Zeroizing<[u8; 32]>, bool) = if opts.rotate {
                (Zeroizing::new(rotate_backup_key(conn, passphrase)?), true)
            } else {
                match active_backup_key(conn, passphrase)? {
                    Some(k) => (k, false),
                    None => (
                        Zeroizing::new(store_new_backup_key(conn, passphrase)?),
                        true,
                    ),
                }
            };

            let tables = dump_tables(conn)?;
            let bundle = BackupBundle {
                format_version: FORMAT_VERSION,
                domain_name: domain.clone(),
                created_at: crate::db::db_time::store(
                    &liblinkkeys::timestamp::now_whole_milliseconds(),
                ),
                db_backend: "sqlite".to_string(),
                domain_key_passphrase: if opts.include_passphrase {
                    Some(passphrase.to_string())
                } else {
                    None
                },
                tables,
            };
            let plaintext = to_cbor(&bundle)?;
            let ciphertext = liblinkkeys::crypto::encrypt_with_key(&key, &plaintext)
                .map_err(|e| BackupError::Crypto(e.to_string()))?;

            Ok(BackupResult {
                ciphertext,
                domain: domain.clone(),
                // Deliberately copied out of the `Zeroizing` wrapper: this is
                // the one value in this function that MUST outlive it — it is
                // returned so the admin can be shown it exactly once.
                new_key: if new_key { Some(*key) } else { None },
            })
        })
    }

    pub(super) fn restore_backup(
        conn: &mut SqliteConnection,
        bundle_bytes: &[u8],
        opts: RestoreOptions,
    ) -> Result<RestoreResult, BackupError> {
        let plaintext = liblinkkeys::crypto::decrypt_with_key(&opts.key, bundle_bytes)
            .map_err(|e| BackupError::Crypto(format!("cannot decrypt backup (wrong key?): {e}")))?;
        let bundle: BackupBundle = from_cbor(&plaintext)?;
        if bundle.format_version != FORMAT_VERSION {
            return Err(BackupError::Format(format!(
                "unsupported backup format version {}",
                bundle.format_version
            )));
        }

        let current_domain = crate::conversions::get_domain_name();
        if bundle.domain_name != current_domain && !opts.force {
            return Err(BackupError::Format(format!(
                "backup is for domain '{}' but this server is '{}'; use --force to restore anyway",
                bundle.domain_name, current_domain
            )));
        }

        conn.transaction::<_, BackupError, _>(|conn| {
            // Guard against clobbering a populated database unless forced.
            if !opts.force && database_has_application_data(conn)? {
                return Err(BackupError::Format(
                    "target database is not empty; use --force to overwrite".to_string(),
                ));
            }
            // Defer FK enforcement to commit: the snapshot is internally
            // consistent, so wipe+reload in any order is valid at commit time.
            diesel::sql_query("PRAGMA defer_foreign_keys = ON").execute(conn)?;
            wipe_ephemeral_tables(conn)?;
            wipe_tables(conn)?;
            load_tables(conn, &bundle.tables)?;
            Ok(())
        })?;

        // Report recovered signing fingerprints so the admin can confirm DNS.
        use crate::schema::sqlite::domain_keys::dsl as dk;
        let fingerprints: Vec<String> = dk::domain_keys
            .filter(dk::key_usage.eq("sign"))
            .select(dk::fingerprint)
            .load(conn)?;

        Ok(RestoreResult {
            domain: bundle.domain_name,
            fingerprints,
            passphrase_in_bundle: bundle.domain_key_passphrase,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The activity row as a backup from before the method columns wrote it.
        #[derive(Serialize)]
        struct OldActivityRow {
            user_id: String,
            last_authenticated_at: String,
            last_seen_at: String,
            successful_authentication_count: i64,
            created_at: String,
            updated_at: String,
        }

        #[test]
        fn an_old_activity_row_restores_as_a_password_sign_in() {
            let old = vec![OldActivityRow {
                user_id: "u".to_string(),
                last_authenticated_at: "2026-11-22T10:00:00+00:00".to_string(),
                last_seen_at: "2026-11-22T10:00:00+00:00".to_string(),
                successful_authentication_count: 1,
                created_at: "2026-11-22T10:00:00+00:00".to_string(),
                updated_at: "2026-11-22T10:00:00+00:00".to_string(),
            }];
            let rows: Vec<UserAuthenticationActivityRow> =
                from_cbor(&to_cbor(&old).unwrap()).unwrap();
            assert_eq!(rows[0].last_authentication_methods, "password");
            // The same as the migration: the interactive time is the last
            // authentication time.
            assert_eq!(
                rows[0].last_interactive_authenticated_at.as_deref(),
                Some("2026-11-22T10:00:00+00:00")
            );
        }

        /// A new backup keeps a NULL interactive time (only a device signed
        /// in) as NULL; the backfill is for an old backup only.
        #[test]
        fn a_new_activity_row_keeps_a_null_interactive_time() {
            let new = vec![UserAuthenticationActivityRow {
                user_id: "u".to_string(),
                last_authenticated_at: "2026-12-18T10:00:00+00:00".to_string(),
                last_seen_at: "2026-12-18T10:00:00+00:00".to_string(),
                successful_authentication_count: 1,
                created_at: "2026-12-18T10:00:00+00:00".to_string(),
                updated_at: "2026-12-18T10:00:00+00:00".to_string(),
                last_authentication_methods: "device".to_string(),
                last_interactive_authenticated_at: None,
            }];
            let rows: Vec<UserAuthenticationActivityRow> =
                from_cbor(&to_cbor(&new).unwrap()).unwrap();
            assert_eq!(rows[0].last_authentication_methods, "device");
            assert_eq!(rows[0].last_interactive_authenticated_at, None);
        }

        /// An in-memory database with all migrations, one account, and the
        /// device enrollments in `rows`.
        fn database_with(rows: &[DeviceEnrollmentBackupRow]) -> SqliteConnection {
            let mut conn = SqliteConnection::establish(":memory:").unwrap();
            diesel::sql_query("PRAGMA foreign_keys = ON")
                .execute(&mut conn)
                .unwrap();
            crate::db::migrate_sqlite(&mut conn).unwrap();
            let at = "2026-12-18T10:00:00.000+00:00".to_string();
            diesel::insert_into(crate::schema::sqlite::users::table)
                .values(&UserRow {
                    id: "user-1".to_string(),
                    username: "user-1".to_string(),
                    display_name: "User".to_string(),
                    is_active: 1,
                    created_at: at.clone(),
                    updated_at: at,
                    is_admin_account: 0,
                    purged_at: None,
                    purge_reason: None,
                    password_locked: 0,
                    kind: "human".to_string(),
                    application_id: None,
                    username_key: Some("user-1".to_string()),
                })
                .execute(&mut conn)
                .unwrap();
            diesel::insert_into(crate::schema::sqlite::device_enrollments::table)
                .values(rows)
                .execute(&mut conn)
                .unwrap();
            conn
        }

        fn enrollment(id: &str, enrolled_by: Option<&str>) -> DeviceEnrollmentBackupRow {
            DeviceEnrollmentBackupRow {
                id: id.to_string(),
                user_id: "user-1".to_string(),
                device_key_id: format!("key-{id}"),
                algorithm: "ed25519".to_string(),
                public_key: vec![1; 32],
                protection: "software".to_string(),
                evidence_verified: false,
                label: None,
                signed_enrollment: vec![2; 8],
                enrolled_at: "2026-12-18T10:00:00.000+00:00".to_string(),
                last_used_at: None,
                revoked_at: None,
                enrolled_by_device_key_id: enrolled_by.map(str::to_string),
            }
        }

        fn enrolled_by(conn: &mut SqliteConnection) -> Vec<(String, Option<String>)> {
            use crate::schema::sqlite::device_enrollments::dsl as de;
            de::device_enrollments
                .select((de::id, de::enrolled_by_device_key_id))
                .order(de::id)
                .load(conn)
                .unwrap()
        }

        /// `enrolled_by_device_key_id` survives a backup and a restore, both
        /// a value and NULL.
        #[test]
        fn the_enrolling_device_survives_backup_and_restore() {
            let mut conn =
                database_with(&[enrollment("a", Some("key-parent")), enrollment("b", None)]);
            let backup = create_backup(
                &mut conn,
                "test-passphrase",
                BackupOptions {
                    rotate: false,
                    include_passphrase: false,
                },
            )
            .unwrap();
            diesel::sql_query("UPDATE device_enrollments SET enrolled_by_device_key_id = 'x'")
                .execute(&mut conn)
                .unwrap();
            restore_backup(
                &mut conn,
                &backup.ciphertext,
                RestoreOptions {
                    key: backup.new_key.unwrap(),
                    force: true,
                },
            )
            .unwrap();
            assert_eq!(
                enrolled_by(&mut conn),
                vec![
                    ("a".to_string(), Some("key-parent".to_string())),
                    ("b".to_string(), None),
                ]
            );
        }

        /// The device enrollment row as a backup from before the migration
        /// `2026-12-19-000001_device_enrolled_by` wrote it.
        #[derive(Serialize)]
        struct OldEnrollmentRow {
            id: String,
            user_id: String,
            device_key_id: String,
            algorithm: String,
            public_key: Vec<u8>,
            protection: String,
            evidence_verified: bool,
            label: Option<String>,
            signed_enrollment: Vec<u8>,
            enrolled_at: String,
            last_used_at: Option<String>,
            revoked_at: Option<String>,
        }

        /// A backup without the column restores with NULL, the same as the
        /// migration gives the rows that exist.
        #[test]
        fn an_old_enrollment_row_restores_with_no_enrolling_device() {
            let mut conn = database_with(&[]);
            let new = enrollment("old", None);
            let old = vec![OldEnrollmentRow {
                id: new.id,
                user_id: new.user_id,
                device_key_id: new.device_key_id,
                algorithm: new.algorithm,
                public_key: new.public_key,
                protection: new.protection,
                evidence_verified: new.evidence_verified,
                label: new.label,
                signed_enrollment: new.signed_enrollment,
                enrolled_at: new.enrolled_at,
                last_used_at: new.last_used_at,
                revoked_at: new.revoked_at,
            }];
            let mut tables = BTreeMap::new();
            tables.insert("device_enrollments".to_string(), to_cbor(&old).unwrap());
            load_tables(&mut conn, &tables).unwrap();
            assert_eq!(enrolled_by(&mut conn), vec![("old".to_string(), None)]);
        }
    }
}
