//! Enrollment and the device-authenticated operations of the `Device`
//! service.

use crate::key::{self, Seed};
use crate::store::{self, DeviceStore, Enrollment, NewEnrollmentFiles, SaveOutcome};
use crate::{Error, Transport};
use liblinkkeys::claims::DomainKeySet;
use liblinkkeys::device as dev;
use liblinkkeys::generated as codec;
use liblinkkeys::generated::types::{
    CreateDeviceEnrollmentTokenResponse, DeviceAuthorizeRefusalCode, DeviceAuthorizeRequest,
    DeviceCreateEnrollmentTokenRequest, DeviceEnrollment, DeviceEnrollmentRequest,
    DeviceEnrollmentState, DeviceKeyProtection, DeviceProof, DeviceUnenrollRequest,
    EnrollDeviceRequest, GetDeviceEnrollmentStatusRequest, SignedDeviceEnrollment,
    SignedDeviceProof,
};
use std::fmt;
use time::{Duration, OffsetDateTime};

/// The CSIL service of all device operations.
pub const SERVICE: &str = "Device";
pub const OP_ENROLL: &str = "enroll";
pub const OP_CREATE_ENROLLMENT_TOKEN: &str = "create-enrollment-token";
pub const OP_AUTHORIZE: &str = "authorize";
pub const OP_UNENROLL: &str = "unenroll";
pub const OP_GET_ENROLLMENT_STATUS: &str = "get-enrollment-status";

/// The CSIL names of the two output arms of `Device/authorize`.
pub const VARIANT_AUTHORIZE_RESPONSE: &str = "DeviceAuthorizeResponse";
pub const VARIANT_AUTHORIZE_REFUSAL: &str = "DeviceAuthorizeRefusal";

/// How the new device key is kept on disk.
#[derive(Clone, Copy)]
pub enum KeyProtection<'a> {
    /// Encrypt the key file with this passphrase. It must not be empty.
    Passphrase(&'a [u8]),
    /// Do not encrypt the key file. Anyone who can read the file as this OS
    /// user can use the key. Only for unattended machines (CI, servers).
    Unencrypted,
}

impl fmt::Debug for KeyProtection<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyProtection::Passphrase(_) => f.write_str("Passphrase(..)"),
            KeyProtection::Unencrypted => f.write_str("Unencrypted"),
        }
    }
}

/// What [`enroll`] needs.
#[derive(Clone, Copy)]
pub struct EnrollOptions<'a> {
    /// The home domain of the account.
    pub domain: &'a str,
    /// The one-time enrollment token. It names the account.
    pub token: &'a str,
    pub key_protection: KeyProtection<'a>,
    /// A private label, kept only on this device.
    pub label: Option<&'a str>,
    /// The keys of the home domain. When given, the domain signature on the
    /// enrollment record is checked. When `None`, it is not checked.
    pub home_domain_keys: Option<&'a DomainKeySet>,
}

impl fmt::Debug for UnlockedDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedDevice")
            .field("enrollment", &self.enrollment)
            .finish_non_exhaustive()
    }
}

fn now() -> OffsetDateTime {
    liblinkkeys::timestamp::now_whole_milliseconds()
}

/// Sign a device proof for `record` with `seed`.
fn sign_proof(
    record: &DeviceEnrollment,
    signed: &SignedDeviceEnrollment,
    seed: &Seed,
    audience: &str,
    challenge: &[u8],
    lifetime_seconds: i64,
) -> Result<SignedDeviceProof, Error> {
    // Milliseconds, so that two proofs for the same request in one second
    // are different. The home domain refuses a proof that it saw before.
    let issued_at = now();
    let proof = DeviceProof {
        subject_user_id: record.subject_user_id.clone(),
        subject_domain: record.subject_domain.clone(),
        device_key_id: record.device_key_id.clone(),
        audience: audience.to_string(),
        challenge: challenge.to_vec(),
        issued_at,
        expires_at: issued_at + Duration::seconds(lifetime_seconds),
    };
    Ok(dev::sign_device_proof(
        &proof,
        signed.clone(),
        seed.as_slice(),
    )?)
}

/// A proof for an operation of the `Device` service at the home domain.
fn operation_proof(
    record: &DeviceEnrollment,
    signed: &SignedDeviceEnrollment,
    seed: &Seed,
    op: &str,
    body: &[u8],
) -> Result<SignedDeviceProof, Error> {
    sign_proof(
        record,
        signed,
        seed,
        &record.subject_domain,
        &dev::device_operation_challenge(op, body),
        dev::DEFAULT_PROOF_LIFETIME_SECONDS,
    )
}

fn call_unenroll<T: Transport>(
    transport: &T,
    record: &DeviceEnrollment,
    signed: &SignedDeviceEnrollment,
    seed: &Seed,
) -> Result<OffsetDateTime, Error> {
    let request = DeviceUnenrollRequest {
        proof: operation_proof(record, signed, seed, OP_UNENROLL, &[])?,
    };
    let reply = transport.call(
        SERVICE,
        OP_UNENROLL,
        codec::encode_device_unenroll_request(&request)?,
    )?;
    Ok(codec::decode_device_unenroll_response(&reply.payload)?.revoked_at)
}

/// Check that the record from the home domain is for the key that this
/// device made, for the requested domain.
fn check_record(
    signed: &SignedDeviceEnrollment,
    domain: &str,
    public_key: &[u8],
    keys: Option<&DomainKeySet>,
) -> Result<DeviceEnrollment, Error> {
    let untrusted = |reason: &str| Error::UntrustedResponse(reason.to_string());
    if let Some(keys) = keys {
        if !keys.domain.eq_ignore_ascii_case(domain) {
            return Err(untrusted("the domain keys are for another domain"));
        }
        dev::verify_device_enrollment(signed, keys)
            .map_err(|e| Error::UntrustedResponse(format!("enrollment record: {e}")))?;
    }
    let record = codec::decode_device_enrollment(&signed.enrollment)
        .map_err(|e| Error::UntrustedResponse(format!("enrollment record: {e}")))?;
    if !record.subject_domain.eq_ignore_ascii_case(domain) {
        return Err(untrusted("the enrollment record is for another domain"));
    }
    if record.public_key != public_key || record.algorithm != key::ALGORITHM.key_algorithm() {
        return Err(untrusted("the enrollment record is for another key"));
    }
    if record.device_key_id != dev::device_key_id(record.algorithm, &record.public_key) {
        return Err(untrusted("the device key id is not the key fingerprint"));
    }
    if record.protection != DeviceKeyProtection::Software {
        return Err(untrusted(
            "the enrollment record has another key protection",
        ));
    }
    Ok(record)
}

/// Enroll this device for an account.
///
/// Makes a new ML-DSA-65 key pair, signs a `DeviceEnrollmentRequest` with it,
/// and calls `Device/enroll`. Then it checks the returned record (see the
/// crate documentation) and saves the enrollment in `store`. The account id
/// comes from the checked record.
///
/// Nothing is written when a step before the save fails. When the store
/// already has an enrollment for the same domain and account, the new
/// enrollment is ended again at the home domain, and the result is
/// [`Error::AlreadyEnrolled`].
pub fn enroll<T: Transport>(
    store: &DeviceStore,
    transport: &T,
    options: EnrollOptions<'_>,
) -> Result<Enrollment, Error> {
    let domain = store::normalize_domain(options.domain)?;
    let passphrase = match options.key_protection {
        KeyProtection::Passphrase(p) => Some(p),
        KeyProtection::Unencrypted => None,
    };
    let new = enroll_new_key(
        transport,
        &domain,
        options.token,
        passphrase,
        options.home_domain_keys,
    )?;
    let (seed, signed, record, key_file, record_bytes) = (
        new.seed,
        new.signed,
        new.record,
        new.key_file,
        new.record_bytes,
    );

    let saved = store.save(NewEnrollmentFiles {
        domain: &domain,
        account_id: &record.subject_user_id,
        record: &record_bytes,
        key_file: &key_file,
        public_text: store::public_text(&record, passphrase.is_some()),
        label: options.label,
    });
    match saved {
        Ok(SaveOutcome::Saved(enrollment)) => Ok(*enrollment),
        Ok(SaveOutcome::Exists) => {
            let rolled_back = call_unenroll(transport, &record, &signed, &seed).is_ok();
            Err(Error::AlreadyEnrolled {
                domain,
                account_id: record.subject_user_id,
                rolled_back,
            })
        }
        Err(e) => {
            // The key is lost with the failed save. End the enrollment, so
            // that no enrolled key is left that nobody holds.
            let _ = call_unenroll(transport, &record, &signed, &seed);
            Err(e)
        }
    }
}

/// A key that the home domain enrolled, not yet saved.
struct NewKey {
    seed: Seed,
    signed: SignedDeviceEnrollment,
    record: DeviceEnrollment,
    key_file: zeroize::Zeroizing<Vec<u8>>,
    record_bytes: Vec<u8>,
}

/// Make a new key, enroll it with `token`, and check the returned record.
fn enroll_new_key<T: Transport>(
    transport: &T,
    domain: &str,
    token: &str,
    passphrase: Option<&[u8]>,
    home_domain_keys: Option<&DomainKeySet>,
) -> Result<NewKey, Error> {
    let (seed, public_key) = key::generate();
    // Encrypt before the call, so that no error can come after the home
    // domain enrolled the key.
    let key_file = zeroize::Zeroizing::new(key::encode(&seed, passphrase)?);
    let request = DeviceEnrollmentRequest {
        subject_domain: domain.to_string(),
        algorithm: key::ALGORITHM.key_algorithm(),
        public_key: public_key.clone(),
        protection: DeviceKeyProtection::Software,
        token_digest: dev::token_digest(token).to_vec(),
        requested_at: liblinkkeys::timestamp::now_whole_seconds(),
    };
    let request = EnrollDeviceRequest {
        signed_request: dev::sign_enrollment_request(&request, seed.as_slice())?,
        token: token.to_string(),
    };
    let reply = transport.call(
        SERVICE,
        OP_ENROLL,
        codec::encode_enroll_device_request(&request)?,
    )?;
    let signed = codec::decode_enroll_device_response(&reply.payload)?.enrollment;
    let record = check_record(&signed, domain, &public_key, home_domain_keys)?;
    let record_bytes = codec::encode_signed_device_enrollment(&signed)?;
    Ok(NewKey {
        seed,
        signed,
        record,
        key_file,
        record_bytes,
    })
}

/// The enrollment state that the home domain reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentStatusInfo {
    pub state: DeviceEnrollmentState,
    pub revoked_at: Option<OffsetDateTime>,
    pub checked_at: OffsetDateTime,
    /// True when the domain signature was checked against keys that the
    /// caller gave. False when no keys were given.
    pub signature_verified: bool,
}

/// Ask the home domain for the state of an enrollment
/// (`Device/get-enrollment-status`). This needs no private key.
///
/// The status is always checked to be for this domain, account, and device.
/// The domain signature is checked only when `home_domain_keys` is given.
pub fn enrollment_status<T: Transport>(
    transport: &T,
    enrollment: &Enrollment,
    home_domain_keys: Option<&DomainKeySet>,
) -> Result<EnrollmentStatusInfo, Error> {
    let request = GetDeviceEnrollmentStatusRequest {
        subject_user_id: enrollment.account_id().to_string(),
        device_key_id: enrollment.device_key_id().to_string(),
    };
    let reply = transport.call(
        SERVICE,
        OP_GET_ENROLLMENT_STATUS,
        codec::encode_get_device_enrollment_status_request(&request)?,
    )?;
    let signed = codec::decode_signed_device_enrollment_status(&reply.payload)?;
    if let Some(keys) = home_domain_keys {
        if !keys.domain.eq_ignore_ascii_case(enrollment.domain()) {
            return Err(Error::UntrustedResponse(
                "the domain keys are for another domain".to_string(),
            ));
        }
        let verified = dev::verify_enrollment_status(
            &signed,
            keys,
            enrollment.account_id(),
            enrollment.device_key_id(),
        )
        .map_err(|e| Error::UntrustedResponse(format!("enrollment status: {e}")))?;
        return Ok(EnrollmentStatusInfo {
            state: verified.state(),
            revoked_at: verified.revoked_at(),
            checked_at: verified.checked_at(),
            signature_verified: true,
        });
    }
    let status = codec::decode_device_enrollment_status(&signed.status)
        .map_err(|e| Error::UntrustedResponse(format!("enrollment status: {e}")))?;
    if !status
        .subject_domain
        .eq_ignore_ascii_case(enrollment.domain())
        || status.subject_user_id != enrollment.account_id()
        || status.device_key_id != enrollment.device_key_id()
    {
        return Err(Error::UntrustedResponse(
            "the enrollment status is for another device".to_string(),
        ));
    }
    Ok(EnrollmentStatusInfo {
        state: status.state,
        revoked_at: status.revoked_at,
        checked_at: status.checked_at,
        signature_verified: false,
    })
}

/// An enrollment with its private key in memory. The key is zeroed when this
/// value is dropped. Make one with [`Enrollment::unlock`].
pub struct UnlockedDevice {
    enrollment: Enrollment,
    seed: Seed,
}

impl UnlockedDevice {
    pub(crate) fn new(enrollment: Enrollment, seed: Seed) -> Self {
        Self { enrollment, seed }
    }

    pub fn enrollment(&self) -> &Enrollment {
        &self.enrollment
    }

    /// Sign a device proof for `audience` and `challenge`, with the default
    /// life ([`dev::DEFAULT_PROOF_LIFETIME_SECONDS`]).
    pub fn prove(&self, audience: &str, challenge: &[u8]) -> Result<SignedDeviceProof, Error> {
        self.prove_with_lifetime(audience, challenge, dev::DEFAULT_PROOF_LIFETIME_SECONDS)
    }

    /// Sign a device proof with a life of `lifetime_seconds`. A verifier
    /// refuses a proof with a life longer than its maximum.
    pub fn prove_with_lifetime(
        &self,
        audience: &str,
        challenge: &[u8],
        lifetime_seconds: i64,
    ) -> Result<SignedDeviceProof, Error> {
        sign_proof(
            &self.enrollment.record,
            &self.enrollment.signed,
            &self.seed,
            audience,
            challenge,
            lifetime_seconds,
        )
    }

    /// Sign a proof for operation `op` of the `Device` service at the home
    /// domain, with the challenge body `body` that the operation defines.
    pub fn prove_operation(&self, op: &str, body: &[u8]) -> Result<SignedDeviceProof, Error> {
        operation_proof(
            &self.enrollment.record,
            &self.enrollment.signed,
            &self.seed,
            op,
            body,
        )
    }

    /// Make a one-time enrollment token for a new device of the same account
    /// (`Device/create-enrollment-token`). `label` names the new device for
    /// the account.
    pub fn create_enrollment_token<T: Transport>(
        &self,
        transport: &T,
        label: Option<&str>,
    ) -> Result<CreateDeviceEnrollmentTokenResponse, Error> {
        let body = label.map(str::as_bytes).unwrap_or_default();
        let request = DeviceCreateEnrollmentTokenRequest {
            proof: self.prove_operation(OP_CREATE_ENROLLMENT_TOKEN, body)?,
            label: label.map(str::to_string),
        };
        let reply = transport.call(
            SERVICE,
            OP_CREATE_ENROLLMENT_TOKEN,
            codec::encode_device_create_enrollment_token_request(&request)?,
        )?;
        Ok(codec::decode_create_device_enrollment_token_response(
            &reply.payload,
        )?)
    }

    /// Sign in at an application with no browser (`Device/authorize`).
    /// `signed_request` is the URL-parameter form of the signed auth request
    /// of the application. The result is the redirect URL to give to the
    /// application.
    ///
    /// This signs any request. Show the user
    /// [`crate::describe_sign_in_request`] and get a yes before the call: a
    /// request that an attacker started gives the attacker a sign-in to that
    /// application as this account.
    ///
    /// The reply is decoded by its output arm. A `DeviceAuthorizeRefusal`
    /// (the home domain needs a browser sign-in first) is
    /// [`Error::BrowserSignInRequired`] with the code and the message of the
    /// server for `consent_required` and `more_factors_required` (sign in to
    /// the application), and [`Error::HomeSignInRequired`] for
    /// `sign_in_required` (sign in to the home domain). A refusal code that
    /// this version does not know is [`Error::Codec`]. A reply that names no
    /// arm or an unknown arm is [`Error::UntrustedResponse`]: the operation
    /// has two arms, so the server must name one.
    pub fn authorize<T: Transport>(
        &self,
        transport: &T,
        signed_request: &str,
    ) -> Result<String, Error> {
        let request = DeviceAuthorizeRequest {
            signed_request: signed_request.to_string(),
            proof: self.prove_operation(OP_AUTHORIZE, signed_request.as_bytes())?,
        };
        let reply = transport.call(
            SERVICE,
            OP_AUTHORIZE,
            codec::encode_device_authorize_request(&request)?,
        )?;
        match reply.variant.as_deref() {
            Some(VARIANT_AUTHORIZE_RESPONSE) => {
                Ok(codec::decode_device_authorize_response(&reply.payload)?.redirect_url)
            }
            Some(VARIANT_AUTHORIZE_REFUSAL) => {
                // A code that this version does not know does not decode, so
                // it is an error, never a sign-in.
                let refusal = codec::decode_device_authorize_refusal(&reply.payload)?;
                Err(match refusal.code {
                    DeviceAuthorizeRefusalCode::SignInRequired => Error::HomeSignInRequired {
                        domain: self.enrollment.domain().to_string(),
                        message: refusal.message,
                    },
                    code @ (DeviceAuthorizeRefusalCode::ConsentRequired
                    | DeviceAuthorizeRefusalCode::MoreFactorsRequired) => {
                        Error::BrowserSignInRequired {
                            code,
                            message: refusal.message,
                        }
                    }
                })
            }
            Some(other) => Err(Error::UntrustedResponse(format!(
                "Device/authorize reply has the unknown output arm {other:?}"
            ))),
            None => Err(Error::UntrustedResponse(
                "Device/authorize reply does not name its output arm".to_string(),
            )),
        }
    }

    /// True when this enrollment's key is classical (Ed25519, from before the
    /// post-quantum migration) and must be replaced with [`Self::rekey`]
    /// before the classical sunset.
    pub fn needs_rekey(&self) -> bool {
        liblinkkeys::crypto::SigningAlgorithm::from_key_algorithm(&self.enrollment.algorithm())
            .is_none_or(liblinkkeys::crypto::SigningAlgorithm::is_classical)
    }

    /// Replace this enrollment's key with a new ML-DSA-65 key (D14). The old
    /// key makes a one-time enrollment token for its own account, the new key
    /// enrolls with it, the files are replaced, and the old enrollment is
    /// ended at the home domain. The new key file gets the same protection:
    /// pass the passphrase again when the old file is encrypted.
    ///
    /// When ending the old enrollment fails, the new enrollment is kept and
    /// the old one stays active at the home domain until it is ended
    /// (`user revoke-device`), or until the classical sunset, after which no
    /// verifier accepts its signatures.
    pub fn rekey<T: Transport>(
        self,
        transport: &T,
        store: &DeviceStore,
        key_protection: KeyProtection<'_>,
        home_domain_keys: Option<&DomainKeySet>,
    ) -> Result<UnlockedDevice, Error> {
        let passphrase = match key_protection {
            KeyProtection::Passphrase(p) => Some(p),
            KeyProtection::Unencrypted => None,
        };
        let token = self.create_enrollment_token(transport, self.enrollment.label())?;
        let domain = self.enrollment.domain().to_string();
        let new = enroll_new_key(
            transport,
            &domain,
            &token.token,
            passphrase,
            home_domain_keys,
        )?;
        if new.record.subject_user_id != self.enrollment.account_id() {
            let _ = call_unenroll(transport, &new.record, &new.signed, &new.seed);
            return Err(Error::UntrustedResponse(
                "the re-key enrollment is for another account".to_string(),
            ));
        }
        let saved = store.replace(
            &self.enrollment,
            NewEnrollmentFiles {
                domain: &domain,
                account_id: &new.record.subject_user_id,
                record: &new.record_bytes,
                key_file: &new.key_file,
                public_text: store::public_text(&new.record, passphrase.is_some()),
                label: self.enrollment.label(),
            },
        );
        let enrollment = match saved {
            Ok(e) => e,
            Err(e) => {
                let _ = call_unenroll(transport, &new.record, &new.signed, &new.seed);
                return Err(e);
            }
        };
        let _ = call_unenroll(
            transport,
            &self.enrollment.record,
            &self.enrollment.signed,
            &self.seed,
        );
        Ok(UnlockedDevice::new(enrollment, new.seed))
    }

    /// End this enrollment at the home domain (`Device/unenroll`), then
    /// delete its local files. The result is the revocation time.
    pub fn unenroll<T: Transport>(
        self,
        transport: &T,
        store: &DeviceStore,
    ) -> Result<OffsetDateTime, Error> {
        let revoked_at = call_unenroll(
            transport,
            &self.enrollment.record,
            &self.enrollment.signed,
            &self.seed,
        )?;
        store.remove_dir(&self.enrollment.dir)?;
        Ok(revoked_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::TempDir;
    use crate::{Reply, TransportError};
    use liblinkkeys::claims::ClaimSigner;
    use liblinkkeys::crypto::SigningAlgorithm;
    use liblinkkeys::generated::types::{
        DeviceAuthorizeRefusal, DeviceAuthorizeRefusalCode, DeviceAuthorizeResponse,
        DeviceEnrollmentStatus, DeviceUnenrollResponse, DomainPublicKey, EnrollDeviceResponse,
        KeyAlgorithm, KeyUsage,
    };
    use std::cell::RefCell;
    use std::collections::HashSet;

    const DOMAIN: &str = "home.example";
    const USER: &str = "018f0000-0000-7000-8000-000000000001";
    const TOKEN: &str = "token-one";
    const DOMAIN_SEED: [u8; 32] = [0x41; 32];
    const DOMAIN_KEY_ID: &str = "domain-key-1";
    const SKEW: i64 = 300;
    /// The wire status of a refusal (`Forbidden`).
    const STATUS_FORBIDDEN: i32 = 4;

    fn home_keys() -> DomainKeySet {
        let public_key =
            liblinkkeys::crypto::signing_public_key(SigningAlgorithm::MlDsa65, &DOMAIN_SEED)
                .unwrap();
        DomainKeySet {
            domain: DOMAIN.to_string(),
            keys: vec![DomainPublicKey {
                key_id: DOMAIN_KEY_ID.to_string(),
                fingerprint: liblinkkeys::crypto::fingerprint(&public_key),
                public_key,
                algorithm: KeyAlgorithm::MlDsa65,
                key_usage: KeyUsage::Sign,
                created_at: now() - Duration::days(1),
                expires_at: now() + Duration::days(365),
                revoked_at: None,
                signed_by_key_id: None,
                key_signature: None,
            }],
        }
    }

    fn signer() -> ClaimSigner<'static> {
        ClaimSigner {
            domain: DOMAIN,
            key_id: DOMAIN_KEY_ID,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &DOMAIN_SEED,
        }
    }

    #[derive(Default, Clone, Copy, PartialEq)]
    enum Mode {
        #[default]
        Honest,
        /// Refuse every enrollment.
        RefuseEnroll,
        /// Return a record for another key.
        WrongKey,
        /// Sign records with a key that is not a domain key.
        BadSignature,
    }

    /// A home domain in memory, built from the pure library functions.
    #[derive(Default)]
    struct FakeHome {
        mode: Mode,
        tokens: RefCell<HashSet<String>>,
        enrolled: RefCell<HashSet<String>>,
        revoked: RefCell<HashSet<String>>,
        calls: RefCell<Vec<String>>,
    }

    impl FakeHome {
        fn new(mode: Mode) -> Self {
            let home = Self {
                mode,
                ..Default::default()
            };
            home.tokens.borrow_mut().insert(TOKEN.to_string());
            home
        }

        fn refuse(message: &str) -> TransportError {
            TransportError::Server {
                status: STATUS_FORBIDDEN,
                message: message.to_string(),
            }
        }

        fn check_proof(
            &self,
            proof: &SignedDeviceProof,
            op: &str,
            body: &[u8],
        ) -> Result<String, TransportError> {
            let verified = dev::verify_device_proof(
                proof,
                &home_keys(),
                DOMAIN,
                &dev::device_operation_challenge(op, body),
                now(),
                SKEW,
                dev::DEFAULT_PROOF_LIFETIME_SECONDS,
            )
            .map_err(|e| Self::refuse(&e.to_string()))?;
            let id = verified.device_key_id().to_string();
            if !self.enrolled.borrow().contains(&id) || self.revoked.borrow().contains(&id) {
                return Err(Self::refuse(
                    "This device is not enrolled for this account.",
                ));
            }
            Ok(id)
        }

        fn enroll(&self, payload: &[u8]) -> Result<Reply, TransportError> {
            if self.mode == Mode::RefuseEnroll {
                return Err(Self::refuse("The enrollment token is not valid."));
            }
            let request = codec::decode_enroll_device_request(payload).unwrap();
            if !self.tokens.borrow_mut().remove(&request.token) {
                return Err(Self::refuse("The enrollment token is not valid."));
            }
            let mut verified = dev::verify_enrollment_request(
                &request.signed_request,
                DOMAIN,
                &request.token,
                now(),
                SKEW,
            )
            .map_err(|e| Self::refuse(&e.to_string()))?;
            if self.mode == Mode::WrongKey {
                let (other, other_pk) = key::generate();
                let other_request = DeviceEnrollmentRequest {
                    subject_domain: DOMAIN.to_string(),
                    algorithm: key::ALGORITHM.key_algorithm(),
                    public_key: other_pk,
                    protection: DeviceKeyProtection::Software,
                    token_digest: dev::token_digest(&request.token).to_vec(),
                    requested_at: now(),
                };
                let signed =
                    dev::sign_enrollment_request(&other_request, other.as_slice()).unwrap();
                verified =
                    dev::verify_enrollment_request(&signed, DOMAIN, &request.token, now(), SKEW)
                        .unwrap();
            }
            let bad_seed = [0x55u8; 32];
            let mut signer = signer();
            if self.mode == Mode::BadSignature {
                signer.private_key_bytes = &bad_seed;
            }
            let signed = dev::sign_device_enrollment(
                &verified,
                USER,
                DOMAIN,
                liblinkkeys::timestamp::now_whole_seconds(),
                &[signer],
            )
            .unwrap();
            self.enrolled
                .borrow_mut()
                .insert(verified.device_key_id().to_string());
            Ok(Reply::untyped(
                codec::encode_enroll_device_response(&EnrollDeviceResponse { enrollment: signed })
                    .unwrap(),
            ))
        }
    }

    impl Transport for FakeHome {
        fn call(&self, service: &str, op: &str, payload: Vec<u8>) -> Result<Reply, TransportError> {
            assert_eq!(service, SERVICE);
            self.calls.borrow_mut().push(op.to_string());
            match op {
                OP_ENROLL => self.enroll(&payload),
                OP_CREATE_ENROLLMENT_TOKEN => {
                    let r = codec::decode_device_create_enrollment_token_request(&payload).unwrap();
                    let body = r.label.as_deref().map(str::as_bytes).unwrap_or_default();
                    self.check_proof(&r.proof, op, body)?;
                    let token = format!("token-{}", self.tokens.borrow().len() + 2);
                    self.tokens.borrow_mut().insert(token.clone());
                    Ok(Reply::untyped(
                        codec::encode_create_device_enrollment_token_response(
                            &CreateDeviceEnrollmentTokenResponse {
                                token,
                                expires_at: now() + Duration::minutes(10),
                            },
                        )
                        .unwrap(),
                    ))
                }
                OP_AUTHORIZE => {
                    let r = codec::decode_device_authorize_request(&payload).unwrap();
                    self.check_proof(&r.proof, op, r.signed_request.as_bytes())?;
                    let refusal = |code| {
                        Ok(Reply::typed(
                            VARIANT_AUTHORIZE_REFUSAL,
                            codec::encode_device_authorize_refusal(&DeviceAuthorizeRefusal {
                                code,
                                message: "Approve this application in a browser.".to_string(),
                            })
                            .unwrap(),
                        ))
                    };
                    let success = || {
                        codec::encode_device_authorize_response(&DeviceAuthorizeResponse {
                            redirect_url: format!("https://app.example/cb?r={}", r.signed_request),
                        })
                        .unwrap()
                    };
                    match r.signed_request.as_str() {
                        "needs-consent" => refusal(DeviceAuthorizeRefusalCode::ConsentRequired),
                        "needs-factors" => refusal(DeviceAuthorizeRefusalCode::MoreFactorsRequired),
                        "needs-home-sign-in" => refusal(DeviceAuthorizeRefusalCode::SignInRequired),
                        // A refusal code from a newer server (9): the
                        // encoded `code` value is changed in place.
                        "unknown-code" => {
                            let mut bytes =
                                codec::encode_device_authorize_refusal(&DeviceAuthorizeRefusal {
                                    code: DeviceAuthorizeRefusalCode::ConsentRequired,
                                    message: "Something new.".to_string(),
                                })
                                .unwrap();
                            let at = bytes
                                .windows(6)
                                .position(|w| w == b"\x64code\x01")
                                .expect("code key in the encoding");
                            bytes[at + 5] = 9;
                            Ok(Reply::typed(VARIANT_AUTHORIZE_REFUSAL, bytes))
                        }
                        "no-arm" => Ok(Reply::untyped(success())),
                        "unknown-arm" => Ok(Reply::typed("SomethingElse", success())),
                        // A text refusal is a transport error, never a
                        // typed refusal, whatever its text says.
                        "text-refusal" => Err(Self::refuse(
                            "Sign in to this application one time in a browser.",
                        )),
                        _ => Ok(Reply::typed(VARIANT_AUTHORIZE_RESPONSE, success())),
                    }
                }
                OP_UNENROLL => {
                    let r = codec::decode_device_unenroll_request(&payload).unwrap();
                    let id = self.check_proof(&r.proof, op, &[])?;
                    self.revoked.borrow_mut().insert(id);
                    Ok(Reply::untyped(
                        codec::encode_device_unenroll_response(&DeviceUnenrollResponse {
                            revoked_at: liblinkkeys::timestamp::now_whole_seconds(),
                        })
                        .unwrap(),
                    ))
                }
                OP_GET_ENROLLMENT_STATUS => {
                    let r = codec::decode_get_device_enrollment_status_request(&payload).unwrap();
                    let revoked = self.revoked.borrow().contains(&r.device_key_id);
                    let status = DeviceEnrollmentStatus {
                        subject_user_id: r.subject_user_id,
                        subject_domain: DOMAIN.to_string(),
                        device_key_id: r.device_key_id,
                        state: if revoked {
                            DeviceEnrollmentState::Revoked
                        } else {
                            DeviceEnrollmentState::Enrolled
                        },
                        revoked_at: revoked.then(liblinkkeys::timestamp::now_whole_seconds),
                        checked_at: liblinkkeys::timestamp::now_whole_seconds(),
                    };
                    let signed = dev::sign_enrollment_status(&status, &[signer()]).unwrap();
                    Ok(Reply::untyped(
                        codec::encode_signed_device_enrollment_status(&signed).unwrap(),
                    ))
                }
                _ => panic!("unexpected op {op}"),
            }
        }
    }

    fn options<'a>(
        protection: KeyProtection<'a>,
        keys: Option<&'a DomainKeySet>,
    ) -> EnrollOptions<'a> {
        EnrollOptions {
            domain: DOMAIN,
            token: TOKEN,
            key_protection: protection,
            label: Some("work laptop"),
            home_domain_keys: keys,
        }
    }

    fn entries(store: &DeviceStore) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(store.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn enroll_saves_a_verified_private_enrollment() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let keys = home_keys();
        let e = enroll(
            &store,
            &home,
            options(KeyProtection::Passphrase(b"pass phrase"), Some(&keys)),
        )
        .unwrap();
        assert_eq!(e.domain(), DOMAIN);
        assert_eq!(e.account_id(), USER);
        assert_eq!(e.label(), Some("work laptop"));
        assert!(e.key_encrypted());
        assert_eq!(e.protection(), DeviceKeyProtection::Software);
        assert_eq!(
            e.device_key_id(),
            dev::device_key_id(KeyAlgorithm::MlDsa65, e.public_key())
        );
        // Only the final directory; no staging directory is left.
        assert_eq!(entries(&store), vec![format!("{DOMAIN}_{USER}")]);

        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].device_key_id(), e.device_key_id());
        assert_eq!(store.list_for_domain("HOME.example").unwrap().len(), 1);
        assert!(store.list_for_domain("other.example").unwrap().is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(e.path()), 0o700);
            for f in std::fs::read_dir(e.path()).unwrap() {
                assert_eq!(mode(&f.unwrap().path()), 0o600);
            }
        }
    }

    #[test]
    fn encrypted_key_needs_the_right_passphrase() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let e = enroll(
            &store,
            &home,
            options(KeyProtection::Passphrase(b"right"), None),
        )
        .unwrap();
        assert!(matches!(e.unlock(None), Err(Error::PassphraseRequired)));
        assert!(matches!(
            e.unlock(Some(b"wrong")),
            Err(Error::WrongPassphrase)
        ));
        let unlocked = e.unlock(Some(b"right")).unwrap();
        assert_eq!(unlocked.enrollment().device_key_id(), e.device_key_id());
        // The debug text has no key material.
        assert!(!format!("{unlocked:?}").contains("seed"));
    }

    #[test]
    fn unencrypted_key_round_trip() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let e = enroll(&store, &home, options(KeyProtection::Unencrypted, None)).unwrap();
        assert!(!e.key_encrypted());
        e.unlock(None).unwrap();
        let text = std::fs::read_to_string(e.path().join("device.txt")).unwrap();
        assert!(text.contains("key_encrypted=false"), "{text}");
    }

    #[test]
    fn an_empty_passphrase_is_refused_before_the_call() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let err = enroll(&store, &home, options(KeyProtection::Passphrase(b""), None)).unwrap_err();
        assert!(matches!(err, Error::EmptyPassphrase));
        assert!(home.calls.borrow().is_empty());
    }

    #[test]
    fn a_refused_enrollment_saves_nothing() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::RefuseEnroll);
        let err = enroll(&store, &home, options(KeyProtection::Unencrypted, None)).unwrap_err();
        match err {
            Error::Transport(TransportError::Server { status, message }) => {
                assert_eq!(status, STATUS_FORBIDDEN);
                assert!(message.contains("token is not valid"));
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(entries(&store).is_empty());
    }

    #[test]
    fn a_record_for_another_key_or_with_a_bad_signature_is_not_saved() {
        let keys = home_keys();
        for (mode, keys) in [(Mode::WrongKey, None), (Mode::BadSignature, Some(&keys))] {
            let tmp = TempDir::new();
            let store = DeviceStore::open(tmp.child("devices")).unwrap();
            let home = FakeHome::new(mode);
            let err = enroll(&store, &home, options(KeyProtection::Unencrypted, keys)).unwrap_err();
            assert!(matches!(err, Error::UntrustedResponse(_)), "{err}");
            assert!(entries(&store).is_empty());
        }
        // Without keys, a record with a bad signature is accepted: the
        // documented limit.
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::BadSignature);
        enroll(&store, &home, options(KeyProtection::Unencrypted, None)).unwrap();
    }

    #[test]
    fn a_second_enrollment_of_the_same_account_is_rolled_back() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let first = enroll(&store, &home, options(KeyProtection::Unencrypted, None)).unwrap();
        home.tokens.borrow_mut().insert(TOKEN.to_string());
        let err = enroll(&store, &home, options(KeyProtection::Unencrypted, None)).unwrap_err();
        assert!(
            matches!(
                err,
                Error::AlreadyEnrolled {
                    rolled_back: true,
                    ..
                }
            ),
            "{err}"
        );
        // The first enrollment is unchanged, the second one is revoked.
        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].device_key_id(), first.device_key_id());
        assert_eq!(home.revoked.borrow().len(), 1);
        assert!(!home.revoked.borrow().contains(first.device_key_id()));
    }

    #[test]
    fn rekey_replaces_the_key_and_ends_the_old_enrollment() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let keys = home_keys();
        let old = enroll(
            &store,
            &home,
            options(KeyProtection::Passphrase(b"pass phrase"), Some(&keys)),
        )
        .unwrap();
        let old_id = old.device_key_id().to_string();
        let unlocked = old.unlock(Some(b"pass phrase")).unwrap();
        assert!(!unlocked.needs_rekey());
        home.calls.borrow_mut().clear();

        let new = unlocked
            .rekey(
                &home,
                &store,
                KeyProtection::Passphrase(b"new phrase"),
                Some(&keys),
            )
            .unwrap();
        assert_eq!(
            *home.calls.borrow(),
            vec![OP_CREATE_ENROLLMENT_TOKEN, OP_ENROLL, OP_UNENROLL]
        );
        assert_ne!(new.enrollment().device_key_id(), old_id);
        assert_eq!(new.enrollment().account_id(), USER);
        assert_eq!(new.enrollment().label(), Some("work laptop"));
        assert_eq!(new.enrollment().algorithm(), KeyAlgorithm::MlDsa65);
        assert!(home.revoked.borrow().contains(&old_id));
        // One enrollment directory, with the new key and the new passphrase.
        assert_eq!(entries(&store), vec![format!("{DOMAIN}_{USER}")]);
        let saved = store.get(DOMAIN, USER).unwrap();
        assert_eq!(saved.device_key_id(), new.enrollment().device_key_id());
        assert!(saved.unlock(Some(b"pass phrase")).is_err());
        let again = saved.unlock(Some(b"new phrase")).unwrap();
        // The new key signs proofs that the home domain accepts.
        again
            .create_enrollment_token(&home, None)
            .expect("the new key is enrolled");
    }

    #[test]
    fn proof_verifies_with_the_library() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let e = enroll(&store, &home, options(KeyProtection::Unencrypted, None)).unwrap();
        let unlocked = e.unlock(None).unwrap();
        let proof = unlocked.prove("app.example", b"challenge").unwrap();
        let verified = dev::verify_device_proof(
            &proof,
            &home_keys(),
            "app.example",
            b"challenge",
            now(),
            SKEW,
            dev::DEFAULT_PROOF_LIFETIME_SECONDS,
        )
        .unwrap();
        assert_eq!(verified.subject_user_id(), USER);
        assert_eq!(verified.device_key_id(), e.device_key_id());
        // Two proofs for the same request are different.
        let again = unlocked.prove("app.example", b"challenge").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let later = unlocked.prove("app.example", b"challenge").unwrap();
        assert!(again.proof != later.proof);
        // The proof is for that audience only.
        assert!(dev::verify_device_proof(
            &proof,
            &home_keys(),
            "other.example",
            b"challenge",
            now(),
            SKEW,
            dev::DEFAULT_PROOF_LIFETIME_SECONDS,
        )
        .is_err());
    }

    #[test]
    fn device_operations_and_unenroll() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let keys = home_keys();
        let e = enroll(
            &store,
            &home,
            options(KeyProtection::Unencrypted, Some(&keys)),
        )
        .unwrap();
        let unlocked = e.unlock(None).unwrap();

        let token = unlocked
            .create_enrollment_token(&home, Some("phone"))
            .unwrap();
        assert!(home.tokens.borrow().contains(&token.token));
        unlocked.create_enrollment_token(&home, None).unwrap();

        let url = unlocked.authorize(&home, "req-1").unwrap();
        assert_eq!(url, "https://app.example/cb?r=req-1");
        for (request, expected) in [
            ("needs-consent", DeviceAuthorizeRefusalCode::ConsentRequired),
            (
                "needs-factors",
                DeviceAuthorizeRefusalCode::MoreFactorsRequired,
            ),
        ] {
            match unlocked.authorize(&home, request).unwrap_err() {
                Error::BrowserSignInRequired { code, message } => {
                    assert_eq!(code, expected);
                    assert_eq!(message, "Approve this application in a browser.");
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        // The home domain needs a person sign-in there: a separate error, so
        // a caller does not send the user to the application.
        match unlocked.authorize(&home, "needs-home-sign-in").unwrap_err() {
            Error::HomeSignInRequired { domain, message } => {
                assert_eq!(domain, DOMAIN);
                assert_eq!(message, "Approve this application in a browser.");
            }
            other => panic!("unexpected {other:?}"),
        }
        // A refusal code this version does not know fails closed.
        let err = unlocked.authorize(&home, "unknown-code").unwrap_err();
        assert!(matches!(err, Error::Codec(_)), "{err}");
        // The operation has two arms: a reply must name a known one.
        for request in ["no-arm", "unknown-arm"] {
            let err = unlocked.authorize(&home, request).unwrap_err();
            assert!(matches!(err, Error::UntrustedResponse(_)), "{err}");
        }
        // The text of a refusal has no meaning to the client.
        let err = unlocked.authorize(&home, "text-refusal").unwrap_err();
        assert!(
            matches!(
                err,
                Error::Transport(TransportError::Server {
                    status: STATUS_FORBIDDEN,
                    ..
                })
            ),
            "{err}"
        );

        let status = enrollment_status(&home, &e, Some(&keys)).unwrap();
        assert_eq!(status.state, DeviceEnrollmentState::Enrolled);
        assert!(status.signature_verified);
        let status = enrollment_status(&home, &e, None).unwrap();
        assert!(!status.signature_verified);

        unlocked.unenroll(&home, &store).unwrap();
        assert!(entries(&store).is_empty());
        let status = enrollment_status(&home, &e, Some(&keys)).unwrap();
        assert_eq!(status.state, DeviceEnrollmentState::Revoked);
        assert!(status.revoked_at.is_some());
    }

    #[test]
    fn status_for_another_domain_keys_is_refused() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let e = enroll(&store, &home, options(KeyProtection::Unencrypted, None)).unwrap();
        let mut other = home_keys();
        other.domain = "other.example".to_string();
        assert!(matches!(
            enrollment_status(&home, &e, Some(&other)),
            Err(Error::UntrustedResponse(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_that_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let e = enroll(&store, &home, options(KeyProtection::Unencrypted, None)).unwrap();
        let key_path = e.path().join("device.key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            e.unlock(None),
            Err(Error::InsecurePermissions { mode: 0o644, .. })
        ));
        assert!(matches!(
            store.list(),
            Err(Error::InsecurePermissions { .. })
        ));
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(e.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            store.get(DOMAIN, USER),
            Err(Error::InsecurePermissions { mode: 0o750, .. })
        ));
    }

    #[test]
    fn remove_is_local_only() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let home = FakeHome::new(Mode::Honest);
        let e = enroll(&store, &home, options(KeyProtection::Unencrypted, None)).unwrap();
        let calls = home.calls.borrow().len();
        store.remove(DOMAIN, USER).unwrap();
        assert!(entries(&store).is_empty());
        assert_eq!(home.calls.borrow().len(), calls);
        assert!(matches!(
            store.get(DOMAIN, USER),
            Err(Error::NotFound { .. })
        ));
        assert!(!home.revoked.borrow().contains(e.device_key_id()));
    }
}
