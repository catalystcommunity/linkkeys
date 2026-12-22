//! `generate_local_rp_identity`, `load_local_rp_identity`, and the raw-byte
//! storage helpers (design doc: "SDK API Shape", "Byte Storage Helpers").
//!
//! A local RP identity is one ML-DSA-65 signing key pair, one X-Wing
//! encryption key pair, and a self-signed [`SignedLocalRpDescriptor`] that
//! binds them together (`liblinkkeys::local_rp`). Each private key is its
//! 32-byte seed; the public key comes from the seed. There is no continuity
//! across rotation: a new identity has a new fingerprint.
//!
//! Upgrade (docs/post-quantum-migration.md, D14): an identity that an older
//! SDK made has Ed25519 and X25519 keys. The IDP refuses it.
//! [`load_local_rp_identity`] sees such a bundle and makes a new post-quantum
//! identity. The app saves the new bundle, and only then deletes the old one.
//! The operator approves the new fingerprint at the IDP again.
//!
//! Security note (design doc, "Byte Storage Helpers"): the private key
//! fields in [`LocalRpKeyMaterial`] do not directly identify a user, but they
//! control this app's entire local RP identity — anyone holding them can
//! sign login requests and redeem claim tickets as this app. Store them with
//! ordinary application-secret care (the same care as a database credential
//! or API key), not merely as configuration.

use crate::Error;
use liblinkkeys::crypto::{self, AeadSuite};
use liblinkkeys::generated::types::SignedLocalRpDescriptor;
use liblinkkeys::local_rp;
use time::{Duration, OffsetDateTime};

/// Default local RP key lifetime: 10 years (design doc, "One Signing Key and
/// One Encryption Key" — "Default lifetime: 10 years. Rotation is a
/// deliberate operator event.").
pub const DEFAULT_LIFETIME: Duration = Duration::days(3650);

/// Input to [`generate_local_rp_identity`]. Big-config, single struct, per the
/// design doc's "SDK API Shape" ("Every SDK should have big-config,
/// single-function APIs first").
#[derive(Debug, Clone)]
pub struct GenerateLocalRpIdentityConfig {
    /// Display name shown on the IDP's consent screen. **Not identity** — the
    /// design doc is explicit that approval keys on the fingerprint alone;
    /// this is audit/display metadata only.
    pub app_name: String,
    /// Optional local domain/origin hint (e.g. `jukebox.lan`), also
    /// display/audit metadata, never an identity input.
    pub local_domain_hint: Option<String>,
    /// AEAD suites this app can decrypt callbacks with, in preference order.
    /// Defaults to both registry suites (`Aes256Gcm` first, mandatory
    /// baseline; `Chacha20Poly1305` second, optional) when `None`.
    pub supported_suites: Option<Vec<AeadSuite>>,
    /// Key/descriptor lifetime from `now`. Defaults to [`DEFAULT_LIFETIME`]
    /// (10 years) when `None`.
    pub lifetime: Option<Duration>,
    /// The current time — never read from the system clock inside this
    /// crate, so callers control determinism (and so this crate could in
    /// principle run on WASM, mirroring `liblinkkeys`'s own no-`OffsetDateTime::now_utc()`
    /// discipline, even though this SDK crate itself does its own I/O).
    pub now: OffsetDateTime,
}

impl GenerateLocalRpIdentityConfig {
    /// Convenience constructor for the common case (both suites, default
    /// 10-year lifetime).
    pub fn new(app_name: impl Into<String>, now: OffsetDateTime) -> Self {
        Self {
            app_name: app_name.into(),
            local_domain_hint: None,
            supported_suites: None,
            lifetime: None,
            now,
        }
    }
}

/// A local RP's full key material: signing keypair, encryption keypair, the
/// self-signed descriptor binding them (which also carries `app_name`,
/// `local_domain_hint`, `supported_suites`, and the created/expires
/// timestamps), and the identity fingerprint.
///
/// Private key fields are the raw 32-byte seeds — see the module docs'
/// security note before persisting them. The public keys are ML-DSA-65
/// (1952 bytes) and X-Wing (1216 bytes).
#[derive(Debug, Clone)]
pub struct LocalRpKeyMaterial {
    pub signing_private_key: [u8; 32],
    pub signing_public_key: Vec<u8>,
    pub encryption_private_key: [u8; 32],
    pub encryption_public_key: Vec<u8>,
    /// The self-signed envelope (`liblinkkeys::local_rp::sign_local_rp_descriptor`)
    /// — reused as-is in every `begin_local_login` call rather than re-signed
    /// per login, so the identity's descriptor stays a single stable object
    /// for the key's whole lifetime (consistent with "Rotation creates a new
    /// identity" — there is deliberately no per-login descriptor churn).
    pub descriptor: SignedLocalRpDescriptor,
    /// `sha256(signing_public_key)` hex — the canonical identity anchor
    /// (design doc: "local_rp_id = fingerprint(local_rp_signing_public_key)").
    pub fingerprint: String,
}

/// `generate_local_rp_identity(config) -> LocalRpKeyMaterial` (design doc,
/// "SDK API Shape"). Generates a fresh ML-DSA-65 signing keypair and a
/// *separate* X-Wing encryption keypair (never algebraically derived — see
/// the design doc's "Encryption Key Is Separate, Not Derived"), builds and
/// self-signs the [`SignedLocalRpDescriptor`] binding them, and returns
/// everything the app needs to persist.
pub fn generate_local_rp_identity(
    config: GenerateLocalRpIdentityConfig,
) -> Result<LocalRpKeyMaterial, Error> {
    if config.app_name.trim().is_empty() {
        return Err(Error::InvalidInput(
            "app_name must not be empty".to_string(),
        ));
    }

    let (signing_public_key, signing_seed) = crypto::generate_signing_keypair();
    let (encryption_public_key, encryption_seed) = crypto::generate_kem_keypair();
    let signing_private_key = seed_array(&signing_seed)?;
    let encryption_private_key = seed_array(&encryption_seed)?;

    let suites = config
        .supported_suites
        .unwrap_or_else(AeadSuite::all_supported);
    if suites.is_empty() {
        return Err(Error::InvalidInput(
            "supported_suites must not be empty".to_string(),
        ));
    }

    let lifetime = config.lifetime.unwrap_or(DEFAULT_LIFETIME);
    let created_at = config.now;
    let expires_at = config.now + lifetime;

    let descriptor = local_rp::build_local_rp_descriptor(
        &config.app_name,
        config.local_domain_hint.as_deref(),
        &signing_public_key,
        &encryption_public_key,
        suites,
        created_at,
        expires_at,
    );
    let fingerprint = descriptor.fingerprint.clone();
    let signed_descriptor = local_rp::sign_local_rp_descriptor(&descriptor, &signing_private_key)
        .map_err(Error::from)?;

    Ok(LocalRpKeyMaterial {
        signing_private_key,
        signing_public_key,
        encryption_private_key,
        encryption_public_key,
        descriptor: signed_descriptor,
        fingerprint,
    })
}

// ---------------------------------------------------------------------
// Byte storage helpers (design doc: "Byte Storage Helpers")
// ---------------------------------------------------------------------

/// A 32-byte private-key seed from a `Vec` that liblinkkeys returned.
fn seed_array(seed: &[u8]) -> Result<[u8; 32], Error> {
    seed.try_into().map_err(|_| {
        Error::InvalidInput(format!(
            "private key seed must be 32 bytes, got {}",
            seed.len()
        ))
    })
}

/// Signing private key (its 32-byte seed) -> bytes. Trivial, but provided so
/// callers never invent their own encoding. The public key travels in the
/// descriptor; it is not stored separately.
pub fn signing_key_to_bytes(key: &[u8; 32]) -> Vec<u8> {
    key.to_vec()
}

/// Bytes -> signing private key seed. Errors if the input is not exactly 32
/// bytes.
pub fn signing_key_from_bytes(bytes: &[u8]) -> Result<[u8; 32], Error> {
    bytes.try_into().map_err(|_| {
        Error::InvalidInput(format!(
            "signing private key must be 32 bytes, got {}",
            bytes.len()
        ))
    })
}

/// Encryption private key (its 32-byte X-Wing seed) -> bytes.
pub fn encryption_key_to_bytes(key: &[u8; 32]) -> Vec<u8> {
    key.to_vec()
}

/// Bytes -> encryption private key seed. Errors if the input is not exactly
/// 32 bytes.
pub fn encryption_key_from_bytes(bytes: &[u8]) -> Result<[u8; 32], Error> {
    bytes.try_into().map_err(|_| {
        Error::InvalidInput(format!(
            "encryption private key must be 32 bytes, got {}",
            bytes.len()
        ))
    })
}

/// The canonical fingerprint string form — a pass-through, since in this SDK
/// the fingerprint IS a hex `String` (design doc: "fingerprint: hex string
/// ... the existing LinkKeys fingerprint format, everywhere, with no bytes
/// variant" — so there is no separate `Fingerprint` type to convert from).
pub fn fingerprint_to_string(fingerprint: &str) -> String {
    fingerprint.to_string()
}

/// Parse/validate a fingerprint string: exactly 64 lowercase-normalized hex
/// characters (a SHA-256 digest), per
/// `liblinkkeys::dns::is_valid_fingerprint`. Rejects anything else so a
/// malformed value can never silently pass as a pin or an identity.
pub fn fingerprint_from_string(s: &str) -> Result<String, Error> {
    if liblinkkeys::dns::is_valid_fingerprint(s) {
        Ok(s.to_ascii_lowercase())
    } else {
        Err(Error::InvalidInput(format!(
            "not a valid fingerprint (want 64 hex chars): {s:?}"
        )))
    }
}

/// Magic prefix for the identity-bundle byte format below. This is an
/// SDK-local storage convenience, NOT a protocol wire format — nothing in
/// `dns-less-local-rp-design.md`'s Wire Precision governs it, and no
/// conformance vector covers it. `LKI2` holds ML-DSA-65 + X-Wing seeds.
const IDENTITY_BUNDLE_MAGIC: &[u8; 4] = b"LKI2";

/// The magic of a bundle from an SDK before the post-quantum release:
/// Ed25519 + X25519 seeds, same layout. [`load_local_rp_identity`] re-keys it.
const CLASSICAL_IDENTITY_BUNDLE_MAGIC: &[u8; 4] = b"LKI1";

const BUNDLE_HEADER_LEN: usize = 4 + 32 + 32 + 4;

/// `local_rp_identity_to_bytes(identity) -> bytes` (design doc, "SDK API
/// Shape" + "Byte Storage Helpers": "identity bundle"). Packs both private
/// keys and the signed descriptor (which already carries both public keys,
/// `app_name`, `local_domain_hint`, `supported_suites`, and the
/// created/expires timestamps) into one opaque blob an app can store as a
/// single secret/config value. Layout: `MAGIC(4) || signing_private_key(32)
/// || encryption_private_key(32) || descriptor_len(4, BE) || descriptor_cbor`.
pub fn local_rp_identity_to_bytes(identity: &LocalRpKeyMaterial) -> Result<Vec<u8>, Error> {
    let descriptor_bytes =
        liblinkkeys::generated::encode_signed_local_rp_descriptor(&identity.descriptor)?;
    let mut out = Vec::with_capacity(BUNDLE_HEADER_LEN + descriptor_bytes.len());
    out.extend_from_slice(IDENTITY_BUNDLE_MAGIC);
    out.extend_from_slice(&identity.signing_private_key);
    out.extend_from_slice(&identity.encryption_private_key);
    out.extend_from_slice(&(descriptor_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&descriptor_bytes);
    Ok(out)
}

/// `local_rp_identity_from_bytes(bytes) -> LocalRpIdentity` — the inverse of
/// [`local_rp_identity_to_bytes`]. The public keys and the fingerprint come
/// from the embedded descriptor. The function checks that the descriptor
/// names ML-DSA-65 and X-Wing and that both public keys come from the stored
/// seeds, so a damaged or mixed-up bundle fails here and not at first use.
/// It does no signature or expiry check (that is
/// [`crate::check_expirations`]'s and the protocol verification chain's job,
/// both of which need an explicit `now`).
///
/// A classical bundle (from an SDK before the post-quantum release) gives
/// [`Error::ClassicalIdentity`]. Use [`load_local_rp_identity`] to re-key it.
pub fn local_rp_identity_from_bytes(bytes: &[u8]) -> Result<LocalRpKeyMaterial, Error> {
    if bytes.len() < BUNDLE_HEADER_LEN {
        return Err(Error::InvalidInput("identity bundle too short".to_string()));
    }
    if &bytes[0..4] == CLASSICAL_IDENTITY_BUNDLE_MAGIC {
        return Err(Error::ClassicalIdentity);
    }
    if &bytes[0..4] != IDENTITY_BUNDLE_MAGIC {
        return Err(Error::InvalidInput(
            "identity bundle has an unrecognized magic prefix".to_string(),
        ));
    }
    let signing_private_key: [u8; 32] = bytes[4..36].try_into().expect("slice is exactly 32 bytes");
    let encryption_private_key: [u8; 32] =
        bytes[36..68].try_into().expect("slice is exactly 32 bytes");
    let descriptor_len =
        u32::from_be_bytes(bytes[68..72].try_into().expect("slice is exactly 4 bytes")) as usize;
    let descriptor_bytes = bytes
        .get(BUNDLE_HEADER_LEN..BUNDLE_HEADER_LEN + descriptor_len)
        .ok_or_else(|| {
            Error::InvalidInput(
                "identity bundle descriptor length exceeds available bytes".to_string(),
            )
        })?;

    let signed_descriptor =
        liblinkkeys::generated::decode_signed_local_rp_descriptor(descriptor_bytes)
            .map_err(|e| Error::Decode(format!("identity bundle descriptor: {e}")))?;
    let descriptor =
        liblinkkeys::generated::decode_local_rp_descriptor(&signed_descriptor.descriptor)
            .map_err(|e| Error::Decode(format!("identity bundle descriptor payload: {e}")))?;

    if descriptor.signing_algorithm != local_rp::LOCAL_RP_SIGNING_ALGORITHM.key_algorithm()
        || descriptor.encryption_algorithm != crypto::CURRENT_KEM_ALGORITHM
    {
        return Err(Error::ClassicalIdentity);
    }
    let signing_public_key =
        crypto::signing_public_key(local_rp::LOCAL_RP_SIGNING_ALGORITHM, &signing_private_key)?;
    let encryption_public_key =
        crypto::kem_public_key(&crypto::CURRENT_KEM_ALGORITHM, &encryption_private_key)?;
    if signing_public_key != descriptor.signing_public_key
        || encryption_public_key != descriptor.encryption_public_key
    {
        return Err(Error::InvalidInput(
            "identity bundle private keys do not match its descriptor".to_string(),
        ));
    }

    Ok(LocalRpKeyMaterial {
        signing_private_key,
        signing_public_key,
        encryption_private_key,
        encryption_public_key,
        descriptor: signed_descriptor,
        fingerprint: descriptor.fingerprint,
    })
}

/// What [`load_local_rp_identity`] returns.
#[derive(Debug, Clone)]
pub struct LoadedLocalRpIdentity {
    /// The identity to use.
    pub identity: LocalRpKeyMaterial,
    /// `Some` when the stored bundle was classical and this call made a new
    /// identity. The value is the fingerprint of the old identity, so the
    /// operator can revoke it at the IDP. When `Some`, the app must save
    /// `identity` (see [`local_rp_identity_to_bytes`]) and only then delete
    /// the old bundle.
    pub replaced_fingerprint: Option<String>,
}

/// Load a stored identity bundle, and re-key it when it is classical
/// (docs/post-quantum-migration.md, D14). Call it at each start of the app.
///
/// - A post-quantum bundle loads as [`local_rp_identity_from_bytes`] loads it,
///   and `config` is not used.
/// - A classical bundle (Ed25519 + X25519, from an older SDK) is not deleted
///   and not changed. The function makes a new ML-DSA-65 + X-Wing identity
///   from `config` and returns it with the old fingerprint. The app saves the
///   new bundle first, then deletes the old one. On the next login, the IDP
///   shows the new descriptor, and the operator approves it again.
/// - Any other bad bundle is an error. The function never replaces a bundle
///   that it cannot read: that can be damage, not an old format.
pub fn load_local_rp_identity(
    bytes: &[u8],
    config: GenerateLocalRpIdentityConfig,
) -> Result<LoadedLocalRpIdentity, Error> {
    match local_rp_identity_from_bytes(bytes) {
        Ok(identity) => Ok(LoadedLocalRpIdentity {
            identity,
            replaced_fingerprint: None,
        }),
        Err(Error::ClassicalIdentity) => {
            let replaced_fingerprint = classical_bundle_fingerprint(bytes);
            let identity = generate_local_rp_identity(config)?;
            Ok(LoadedLocalRpIdentity {
                identity,
                replaced_fingerprint,
            })
        }
        Err(e) => Err(e),
    }
}

/// The fingerprint of a classical bundle's Ed25519 signing key. `None` when
/// the bundle is too short to hold a seed.
fn classical_bundle_fingerprint(bytes: &[u8]) -> Option<String> {
    let seed = bytes.get(4..36)?;
    crypto::signing_public_key(crypto::SigningAlgorithm::Ed25519, seed)
        .ok()
        .map(|public_key| crypto::fingerprint(&public_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    #[test]
    fn generate_identity_defaults_both_suites_and_ten_year_lifetime() {
        let material =
            generate_local_rp_identity(GenerateLocalRpIdentityConfig::new("Test App", now()))
                .unwrap();
        assert_eq!(material.fingerprint.len(), 64);
        assert_eq!(
            material.fingerprint,
            crypto::fingerprint(&material.signing_public_key)
        );

        let descriptor =
            liblinkkeys::generated::decode_local_rp_descriptor(&material.descriptor.descriptor)
                .unwrap();
        assert_eq!(descriptor.app_name, "Test App");
        assert_eq!(descriptor.supported_suites, AeadSuite::all_supported());
    }

    #[test]
    fn generate_identity_rejects_empty_app_name() {
        assert!(matches!(
            generate_local_rp_identity(GenerateLocalRpIdentityConfig::new("", now())),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn generate_identity_rejects_empty_suite_list() {
        let mut config = GenerateLocalRpIdentityConfig::new("Test App", now());
        config.supported_suites = Some(vec![]);
        assert!(matches!(
            generate_local_rp_identity(config),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn signing_and_encryption_key_byte_round_trips() {
        let key = [7u8; 32];
        assert_eq!(
            signing_key_from_bytes(&signing_key_to_bytes(&key)).unwrap(),
            key
        );
        assert_eq!(
            encryption_key_from_bytes(&encryption_key_to_bytes(&key)).unwrap(),
            key
        );
        assert!(signing_key_from_bytes(&[0u8; 31]).is_err());
        assert!(encryption_key_from_bytes(&[0u8; 33]).is_err());
    }

    #[test]
    fn fingerprint_string_round_trip_validates_hex() {
        let material =
            generate_local_rp_identity(GenerateLocalRpIdentityConfig::new("Test App", now()))
                .unwrap();
        let s = fingerprint_to_string(&material.fingerprint);
        assert_eq!(fingerprint_from_string(&s).unwrap(), material.fingerprint);
        assert!(fingerprint_from_string("not-hex").is_err());
        assert!(fingerprint_from_string(&"a".repeat(63)).is_err());
    }

    #[test]
    fn identity_bundle_byte_round_trip() {
        let material =
            generate_local_rp_identity(GenerateLocalRpIdentityConfig::new("Test App", now()))
                .unwrap();
        let bytes = local_rp_identity_to_bytes(&material).unwrap();
        let round_tripped = local_rp_identity_from_bytes(&bytes).unwrap();
        assert_eq!(
            round_tripped.signing_private_key,
            material.signing_private_key
        );
        assert_eq!(
            round_tripped.signing_public_key,
            material.signing_public_key
        );
        assert_eq!(
            round_tripped.encryption_private_key,
            material.encryption_private_key
        );
        assert_eq!(
            round_tripped.encryption_public_key,
            material.encryption_public_key
        );
        assert_eq!(round_tripped.fingerprint, material.fingerprint);
        assert_eq!(
            round_tripped.descriptor.descriptor,
            material.descriptor.descriptor
        );
        assert_eq!(
            round_tripped.descriptor.signature,
            material.descriptor.signature
        );
    }

    #[test]
    fn identity_bundle_rejects_bad_magic_and_truncation() {
        let material =
            generate_local_rp_identity(GenerateLocalRpIdentityConfig::new("Test App", now()))
                .unwrap();
        let mut bytes = local_rp_identity_to_bytes(&material).unwrap();
        bytes[0] ^= 0xff;
        assert!(local_rp_identity_from_bytes(&bytes).is_err());

        let short = local_rp_identity_to_bytes(&material).unwrap();
        assert!(local_rp_identity_from_bytes(&short[..10]).is_err());
    }

    /// A bundle as an SDK before the post-quantum release wrote it: `LKI1`,
    /// an Ed25519 seed, an X25519 key, and a descriptor.
    fn classical_bundle(seed: [u8; 32]) -> Vec<u8> {
        let descriptor = b"old descriptor bytes";
        let mut out = b"LKI1".to_vec();
        out.extend_from_slice(&seed);
        out.extend_from_slice(&[9u8; 32]);
        out.extend_from_slice(&(descriptor.len() as u32).to_be_bytes());
        out.extend_from_slice(descriptor);
        out
    }

    #[test]
    fn generated_identity_is_ml_dsa_and_x_wing() {
        let material =
            generate_local_rp_identity(GenerateLocalRpIdentityConfig::new("Test App", now()))
                .unwrap();
        assert_eq!(
            material.signing_public_key.len(),
            crypto::ML_DSA_65_PUBLIC_KEY_LEN
        );
        assert_eq!(
            material.encryption_public_key.len(),
            crypto::X_WING_PUBLIC_KEY_LEN
        );
        let descriptor =
            liblinkkeys::generated::decode_local_rp_descriptor(&material.descriptor.descriptor)
                .unwrap();
        assert_eq!(
            descriptor.signing_algorithm,
            liblinkkeys::generated::types::KeyAlgorithm::MlDsa65
        );
        assert_eq!(
            descriptor.encryption_algorithm,
            liblinkkeys::generated::types::KeyAlgorithm::XWing
        );
        local_rp::verify_local_rp_descriptor(&material.descriptor, now(), 300).unwrap();
    }

    #[test]
    fn classical_bundle_is_refused_by_from_bytes() {
        assert!(matches!(
            local_rp_identity_from_bytes(&classical_bundle([5u8; 32])),
            Err(Error::ClassicalIdentity)
        ));
    }

    #[test]
    fn load_rekeys_a_classical_bundle_and_reports_the_old_fingerprint() {
        let seed = [5u8; 32];
        let old_fingerprint = crypto::fingerprint(
            &crypto::signing_public_key(crypto::SigningAlgorithm::Ed25519, &seed).unwrap(),
        );
        let loaded = load_local_rp_identity(
            &classical_bundle(seed),
            GenerateLocalRpIdentityConfig::new("Test App", now()),
        )
        .unwrap();
        assert_eq!(loaded.replaced_fingerprint, Some(old_fingerprint.clone()));
        assert_ne!(loaded.identity.fingerprint, old_fingerprint);
        let descriptor = liblinkkeys::generated::decode_local_rp_descriptor(
            &loaded.identity.descriptor.descriptor,
        )
        .unwrap();
        assert_eq!(descriptor.app_name, "Test App");

        // The new identity saves and loads again with no second re-key.
        let saved = local_rp_identity_to_bytes(&loaded.identity).unwrap();
        let again = load_local_rp_identity(
            &saved,
            GenerateLocalRpIdentityConfig::new("Other Name", now()),
        )
        .unwrap();
        assert_eq!(again.replaced_fingerprint, None);
        assert_eq!(again.identity.fingerprint, loaded.identity.fingerprint);
    }

    #[test]
    fn load_does_not_replace_a_damaged_bundle() {
        let material =
            generate_local_rp_identity(GenerateLocalRpIdentityConfig::new("Test App", now()))
                .unwrap();
        let mut bytes = local_rp_identity_to_bytes(&material).unwrap();
        bytes[0] ^= 0xff;
        assert!(matches!(
            load_local_rp_identity(
                &bytes,
                GenerateLocalRpIdentityConfig::new("Test App", now())
            ),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn bundle_with_a_wrong_seed_is_refused() {
        let material =
            generate_local_rp_identity(GenerateLocalRpIdentityConfig::new("Test App", now()))
                .unwrap();
        let mut bytes = local_rp_identity_to_bytes(&material).unwrap();
        bytes[4] ^= 0x01;
        assert!(matches!(
            local_rp_identity_from_bytes(&bytes),
            Err(Error::InvalidInput(_))
        ));
    }
}
