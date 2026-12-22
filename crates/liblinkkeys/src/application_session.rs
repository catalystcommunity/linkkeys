// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Application sessions: one application (the caller) proves to a second
//! application (the audience) that it is itself, then signs each request.
//!
//! 1. The audience gives the caller an `ApplicationSessionChallenge`.
//! 2. The caller signs an `ApplicationSessionOpen` with an application signing
//!    key of its instance ([`sign_session_open`]).
//! 3. The audience reads the caller and instance without trust
//!    ([`peek_session_open`]), resolves that instance's attested keys, and
//!    verifies the open ([`verify_session_open`]).
//! 4. The caller signs each request ([`sign_call`]). The audience verifies
//!    each call against the session ([`verify_call`]) and accepts each counter
//!    one time ([`ReplayWindow`]).
//!
//! A valid session proves the ORIGIN of a call only. It gives no authority.
//! The audience decides what the caller can do, in its own policy. This module
//! makes no authority decision.
//!
//! The application claims in a `SignedApplicationSessionOpen` are not signed
//! by the caller and are not checked here. Check each one with
//! [`crate::application_claims::check_application_claim`], with
//! [`VerifiedApplicationSession::caller`] as the expected application.
//!
//! This module has no I/O and no clock. Each temporal function takes `now`.

use crate::application_keys::{ApplicationKeyError, ApplicationSigner, VerifiedApplicationKeySet};
use crate::crypto::{self, CryptoError, SigningAlgorithm};
use crate::generated::types::{
    ApplicationCall, ApplicationClaim, ApplicationKeySignature, ApplicationRef,
    ApplicationSessionAccepted, ApplicationSessionOpen, KeyAlgorithm, SignedApplicationCall,
    SignedApplicationSessionOpen,
};
use crate::local_rp::envelope_signature_input;
use crate::timestamp::whole_seconds;
use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};

// ---------------------------------------------------------------------------
// Tags and bounds
// ---------------------------------------------------------------------------

/// Domain-separation tag for the caller's signature over a session open.
pub const SESSION_OPEN_TAG: &str = "linkkeys-application-session-open-v1alpha";
/// Domain-separation tag for the caller's signature over one call.
pub const CALL_TAG: &str = "linkkeys-application-call-v1alpha";
/// The start of the `auth` text of a CSIL-RPC envelope that carries a signed
/// call.
pub const CALL_AUTH_PREFIX: &str = "lkapp1.";
/// Smallest session id, in bytes.
pub const MIN_SESSION_ID_BYTES: usize = 16;
/// Largest session id, in bytes.
pub const MAX_SESSION_ID_BYTES: usize = 32;
/// Width of the [`ReplayWindow`], in counters.
pub const REPLAY_WINDOW_SIZE: u64 = 64;

/// The tag of the stored form of a verified session. Bytes with another tag
/// do not restore.
const STORED_SESSION_TAG: &str = "linkkeys-application-session-stored-v1alpha";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
pub enum ApplicationSessionError {
    /// An embedded CBOR payload or a stored session did not decode.
    Decode(String),
    /// A value has no CBOR wire form.
    Encode(String),
    /// A field does not equal the value that the verifier expects.
    Mismatch(&'static str),
    /// The challenge that the audience issued has expired.
    ChallengeExpired,
    /// `opened_at` is not within the clock skew of `now`.
    OpenedAtOutOfRange,
    /// `expires_at` is not after `opened_at`, or the session is already
    /// expired.
    BadLifetime,
    /// The session id is not 16 to 32 bytes.
    BadSessionId,
    /// The signing key is not a usable signing key of the caller instance.
    UntrustedKey(ApplicationKeyError),
    /// A signature did not verify.
    BadSignature,
    /// The session has expired.
    SessionExpired,
    /// `called_at` is too old or too far in the future.
    CallExpired,
    /// The counter is less than 1.
    BadCounter,
    /// The text is not an `lkapp1.` auth text.
    BadAuthText,
    Crypto(String),
}

impl fmt::Display for ApplicationSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ApplicationSessionError::*;
        match self {
            Decode(e) => write!(f, "application session payload did not decode: {e}"),
            Encode(e) => write!(f, "application session payload did not encode: {e}"),
            Mismatch(field) => write!(f, "{field} does not match the expected value"),
            ChallengeExpired => write!(f, "the session challenge has expired"),
            OpenedAtOutOfRange => write!(f, "opened_at is outside the permitted clock skew"),
            BadLifetime => write!(f, "the session lifetime is not valid"),
            BadSessionId => write!(
                f,
                "session id must be {MIN_SESSION_ID_BYTES} to {MAX_SESSION_ID_BYTES} bytes"
            ),
            UntrustedKey(e) => write!(f, "untrusted caller key: {e}"),
            BadSignature => write!(f, "signature did not verify"),
            SessionExpired => write!(f, "the application session has expired"),
            CallExpired => write!(f, "called_at is outside its time window"),
            BadCounter => write!(f, "call counter must be 1 or more"),
            BadAuthText => write!(f, "auth text is not an lkapp1 call"),
            Crypto(e) => write!(f, "crypto error: {e}"),
        }
    }
}

impl std::error::Error for ApplicationSessionError {}

impl From<CryptoError> for ApplicationSessionError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e.to_string())
    }
}

impl From<crate::generated::CsilCborError> for ApplicationSessionError {
    fn from(e: crate::generated::CsilCborError) -> Self {
        Self::Encode(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Signature inputs
// ---------------------------------------------------------------------------

/// The bytes that a caller signature over a session open covers:
/// `CBOR([SESSION_OPEN_TAG, open_bytes])`.
pub fn session_open_signature_input(open_bytes: &[u8]) -> Vec<u8> {
    envelope_signature_input(SESSION_OPEN_TAG, open_bytes)
}

/// The bytes that a caller signature over one call covers:
/// `CBOR([CALL_TAG, call_bytes])`.
pub fn call_signature_input(call_bytes: &[u8]) -> Vec<u8> {
    envelope_signature_input(CALL_TAG, call_bytes)
}

fn session_id_ok(session_id: &[u8]) -> bool {
    (MIN_SESSION_ID_BYTES..=MAX_SESSION_ID_BYTES).contains(&session_id.len())
}

fn sign(
    signer: &ApplicationSigner<'_>,
    message: &[u8],
) -> Result<ApplicationKeySignature, ApplicationSessionError> {
    Ok(ApplicationKeySignature {
        signed_by_key_id: signer.key_id.to_string(),
        signature: crypto::sign_with_algorithm(
            signer.algorithm,
            message,
            signer.private_key_bytes,
        )?,
    })
}

// ---------------------------------------------------------------------------
// Caller side
// ---------------------------------------------------------------------------

/// The caller signs a session open with one application signing key of its
/// instance, and attaches the application claims it gives to the audience.
///
/// Refuses a session id that is not 16 to 32 bytes, and an `expires_at` that
/// is not after `opened_at`.
pub fn sign_session_open(
    open: &ApplicationSessionOpen,
    signer: &ApplicationSigner<'_>,
    claims: Vec<ApplicationClaim>,
) -> Result<SignedApplicationSessionOpen, ApplicationSessionError> {
    if !session_id_ok(&open.session_id) {
        return Err(ApplicationSessionError::BadSessionId);
    }
    if open.expires_at <= open.opened_at {
        return Err(ApplicationSessionError::BadLifetime);
    }
    let bytes = crate::generated::encode_application_session_open(open)?;
    let signature = sign(signer, &session_open_signature_input(&bytes))?;
    Ok(SignedApplicationSessionOpen {
        open: bytes,
        signature,
        claims,
    })
}

/// The caller signs one call in a session. `called_at` is rounded down to
/// whole seconds. Refuses a counter of 0.
pub fn sign_call(
    session_id: &[u8],
    counter: u64,
    request_digest: &[u8],
    called_at: OffsetDateTime,
    signer: &ApplicationSigner<'_>,
) -> Result<SignedApplicationCall, ApplicationSessionError> {
    if counter == 0 {
        return Err(ApplicationSessionError::BadCounter);
    }
    let counter = i64::try_from(counter).map_err(|_| ApplicationSessionError::BadCounter)?;
    let call = ApplicationCall {
        session_id: session_id.to_vec(),
        counter,
        request_digest: request_digest.to_vec(),
        called_at: whole_seconds(called_at),
    };
    let bytes = crate::generated::encode_application_call(&call)?;
    let signature = sign(signer, &call_signature_input(&bytes))?;
    Ok(SignedApplicationCall {
        call: bytes,
        signature,
    })
}

// ---------------------------------------------------------------------------
// Audience side: open
// ---------------------------------------------------------------------------

/// Who a session open says the caller is. NOT VERIFIED: use it only to find
/// the keys to verify with.
#[derive(Debug, Clone, PartialEq)]
pub struct UnverifiedSessionCaller {
    pub caller: ApplicationRef,
    pub instance_id: String,
}

/// Decode a session open WITHOUT verifying it, so the audience can resolve
/// the attested keys of the caller instance. Never trust the result before
/// [`verify_session_open`].
pub fn peek_session_open(
    signed: &SignedApplicationSessionOpen,
) -> Result<UnverifiedSessionCaller, ApplicationSessionError> {
    let open = decode_open(signed)?;
    Ok(UnverifiedSessionCaller {
        caller: open.caller,
        instance_id: open.instance_id,
    })
}

fn decode_open(
    signed: &SignedApplicationSessionOpen,
) -> Result<ApplicationSessionOpen, ApplicationSessionError> {
    crate::generated::decode_application_session_open(&signed.open)
        .map_err(|e| ApplicationSessionError::Decode(e.to_string()))
}

/// What the audience supplies to [`verify_session_open`]. Nothing here comes
/// from the caller's message.
pub struct SessionOpenContext<'a> {
    /// The audience's own application, from its configuration.
    pub own_application: &'a ApplicationRef,
    /// The challenge bytes that the audience issued for this open.
    pub issued_challenge: &'a [u8],
    /// When that challenge expires.
    pub challenge_expires_at: OffsetDateTime,
    /// The verified key set of the caller instance that
    /// [`peek_session_open`] names, from
    /// [`crate::application_keys::verify_application_key_set`].
    pub caller_keys: &'a VerifiedApplicationKeySet,
    /// The longest session the audience accepts, in seconds.
    pub max_lifetime_seconds: i64,
    pub now: OffsetDateTime,
    pub skew_seconds: i64,
}

/// A session open that passed [`verify_session_open`], or a session restored
/// from the audience's own storage. Only those two functions make one.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedApplicationSession {
    caller: ApplicationRef,
    instance_id: String,
    key_id: String,
    algorithm: KeyAlgorithm,
    public_key: Vec<u8>,
    session_id: Vec<u8>,
    expires_at: OffsetDateTime,
}

impl VerifiedApplicationSession {
    /// The application that opened the session.
    pub fn caller(&self) -> &ApplicationRef {
        &self.caller
    }
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }
    /// The application key that signed the open. Each call must be signed by
    /// this key.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    /// The algorithm of [`Self::key_id`] (ML-DSA-65, or Ed25519 for a key from
    /// before the post-quantum migration).
    pub fn algorithm(&self) -> &KeyAlgorithm {
        &self.algorithm
    }
    /// The public key of [`Self::key_id`].
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    pub fn session_id(&self) -> &[u8] {
        &self.session_id
    }
    /// The session expiry: the caller's `expires_at`, capped by the
    /// audience's largest lifetime, in whole seconds.
    pub fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }

    /// The audience's answer to the open.
    pub fn accepted(&self) -> ApplicationSessionAccepted {
        ApplicationSessionAccepted {
            expires_at: self.expires_at,
        }
    }

    /// The stored form of this session, so the audience can keep it between
    /// requests. Restore it with [`Self::restore_from_audience_storage`].
    ///
    /// The bytes are not secret and not signed. Anyone who can change them
    /// can make a session for any caller. Keep them only in storage that only
    /// this audience writes, for example its own database. Do not give them
    /// to a client (for example in a cookie) unless the audience first
    /// encrypts and authenticates them with its own key.
    pub fn to_audience_storage(&self) -> Vec<u8> {
        let stored = StoredSession(
            STORED_SESSION_TAG.to_string(),
            self.caller.subject_user_id.clone(),
            self.caller.subject_domain.clone(),
            self.caller.application_id.clone(),
            self.instance_id.clone(),
            self.key_id.clone(),
            self.algorithm.to_number(),
            self.public_key.clone(),
            self.session_id.clone(),
            self.expires_at.unix_timestamp(),
        );
        let mut out = Vec::new();
        ciborium::ser::into_writer(&stored, &mut out)
            .expect("CBOR serialization of a stored session cannot fail");
        out
    }

    /// Restore a session from [`Self::to_audience_storage`] bytes.
    ///
    /// TRUST RULE: restore only bytes that this audience wrote to storage
    /// that only this audience writes. This function cannot tell the
    /// audience's bytes from forged bytes. It checks only the form. The
    /// session can be expired; [`verify_call`] refuses an expired session.
    /// Bytes after the stored session are refused.
    pub fn restore_from_audience_storage(bytes: &[u8]) -> Result<Self, ApplicationSessionError> {
        let mut rest = bytes;
        let stored: StoredSession = ciborium::de::from_reader(&mut rest)
            .map_err(|e| ApplicationSessionError::Decode(e.to_string()))?;
        if !rest.is_empty() {
            return Err(ApplicationSessionError::Decode(
                "trailing bytes after a stored application session".into(),
            ));
        }
        let StoredSession(
            tag,
            subject_user_id,
            subject_domain,
            application_id,
            instance_id,
            key_id,
            algorithm,
            public_key,
            session_id,
            expires_at,
        ) = stored;
        if tag != STORED_SESSION_TAG {
            return Err(ApplicationSessionError::Decode(
                "not a stored application session".into(),
            ));
        }
        let algorithm = KeyAlgorithm::from_number(algorithm)
            .filter(|a| SigningAlgorithm::from_key_algorithm(a).is_some())
            .ok_or_else(|| {
                ApplicationSessionError::Decode("stored key algorithm cannot sign".into())
            })?;
        if public_key.len() != crate::crypto::public_key_len(&algorithm) {
            return Err(ApplicationSessionError::Decode(
                "stored public key has the wrong length".into(),
            ));
        }
        if !session_id_ok(&session_id) {
            return Err(ApplicationSessionError::BadSessionId);
        }
        let expires_at = OffsetDateTime::from_unix_timestamp(expires_at)
            .map_err(|e| ApplicationSessionError::Decode(e.to_string()))?;
        Ok(Self {
            caller: ApplicationRef {
                subject_user_id,
                subject_domain,
                application_id,
            },
            instance_id,
            key_id,
            algorithm,
            public_key,
            session_id,
            expires_at,
        })
    }
}

/// The stored form of a verified session, as a CBOR array.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredSession(
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    #[serde(with = "serde_bytes")] Vec<u8>,
    #[serde(with = "serde_bytes")] Vec<u8>,
    i64,
);

/// The attested signing key of the caller instance that signed, if it is
/// usable at `now`.
fn caller_signing_key<'a>(
    keys: &'a VerifiedApplicationKeySet,
    open: &ApplicationSessionOpen,
    key_id: &str,
    now: OffsetDateTime,
) -> Result<&'a crate::generated::types::ApplicationKeyAttestation, ApplicationSessionError> {
    let attestation = keys
        .signing_key_for_use(key_id)
        .map_err(ApplicationSessionError::UntrustedKey)?;
    // The key set must be the set of the instance that the open names. A key
    // of another application or instance never signs for this caller.
    if attestation.subject_user_id != open.caller.subject_user_id
        || attestation.subject_domain != open.caller.subject_domain
        || attestation.application_id != open.caller.application_id
        || attestation.instance_id != open.instance_id
    {
        return Err(ApplicationSessionError::UntrustedKey(
            ApplicationKeyError::IdentityMismatch {
                field: "caller instance",
            },
        ));
    }
    // The set was classified when it was built. Check again at `now`.
    if attestation.key_expires_at <= now {
        return Err(ApplicationSessionError::UntrustedKey(
            ApplicationKeyError::KeyExpired(key_id.to_string()),
        ));
    }
    if attestation.attestation_expires_at <= now {
        return Err(ApplicationSessionError::UntrustedKey(
            ApplicationKeyError::AttestationExpired,
        ));
    }
    Ok(attestation)
}

/// The audience verifies a session open.
///
/// The checks, in this order. The first failure refuses the open:
/// 1. `audience` equals the audience's own application.
/// 2. `challenge` equals the issued challenge, and that challenge has not
///    expired at `now`.
/// 3. `opened_at` is within `skew_seconds` of `now`.
/// 4. `expires_at` is after `opened_at`. The session expiry is the earlier of
///    `expires_at` and `opened_at + max_lifetime_seconds`, and is after `now`.
/// 5. `session_id` is 16 to 32 bytes.
/// 6. The signing key is a usable signing key of the caller instance
///    in `caller_keys`: attested for that application and instance, not
///    revoked, and neither the key nor its attestation expired at `now`.
/// 7. The signature verifies under [`SESSION_OPEN_TAG`].
///
/// The audience accepts each challenge one time. That tracking is the
/// audience's job: it must remove the challenge when it calls this function,
/// whatever the result.
pub fn verify_session_open(
    signed: &SignedApplicationSessionOpen,
    ctx: &SessionOpenContext<'_>,
) -> Result<VerifiedApplicationSession, ApplicationSessionError> {
    let open = decode_open(signed)?;
    // 1
    if !crate::act_as::same_application(&open.audience, ctx.own_application) {
        return Err(ApplicationSessionError::Mismatch("audience"));
    }
    // 2
    if ctx.issued_challenge.is_empty()
        || !bool::from(open.challenge.as_slice().ct_eq(ctx.issued_challenge))
    {
        return Err(ApplicationSessionError::Mismatch("challenge"));
    }
    if ctx.now >= ctx.challenge_expires_at {
        return Err(ApplicationSessionError::ChallengeExpired);
    }
    // 3
    let skew = Duration::seconds(ctx.skew_seconds);
    if open.opened_at > ctx.now + skew || open.opened_at < ctx.now - skew {
        return Err(ApplicationSessionError::OpenedAtOutOfRange);
    }
    // 4
    if open.expires_at <= open.opened_at {
        return Err(ApplicationSessionError::BadLifetime);
    }
    let cap = open.opened_at + Duration::seconds(ctx.max_lifetime_seconds.max(0));
    let expires_at = whole_seconds(open.expires_at.min(cap));
    if expires_at <= ctx.now {
        return Err(ApplicationSessionError::BadLifetime);
    }
    // 5
    if !session_id_ok(&open.session_id) {
        return Err(ApplicationSessionError::BadSessionId);
    }
    // 6
    let key = caller_signing_key(
        ctx.caller_keys,
        &open,
        &signed.signature.signed_by_key_id,
        ctx.now,
    )?;
    // 7
    crypto::resolve_and_verify(
        &key.algorithm,
        &session_open_signature_input(&signed.open),
        &signed.signature.signature,
        &key.public_key,
    )
    .map_err(|_| ApplicationSessionError::BadSignature)?;
    Ok(VerifiedApplicationSession {
        key_id: key.key_id.clone(),
        algorithm: key.algorithm,
        public_key: key.public_key.clone(),
        caller: open.caller,
        instance_id: open.instance_id,
        session_id: open.session_id,
        expires_at,
    })
}

// ---------------------------------------------------------------------------
// Audience side: calls
// ---------------------------------------------------------------------------

/// A call that passed [`verify_call`]. Only that function makes one.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedApplicationCall {
    counter: u64,
    called_at: OffsetDateTime,
}

impl VerifiedApplicationCall {
    /// The call counter. Give it to the session's [`ReplayWindow`] before
    /// the audience acts on the call.
    pub fn counter(&self) -> u64 {
        self.counter
    }
    pub fn called_at(&self) -> OffsetDateTime {
        self.called_at
    }
}

/// The audience verifies one call in a session.
///
/// The checks, in this order: the session has not expired at `now`; the
/// call's session id equals the session id; the signing key id equals the
/// session key id; the signature verifies under [`CALL_TAG`] with the session
/// public key; the request digest equals `expected_request_digest`;
/// `called_at` is not more than `skew_seconds` in the future and not older
/// than `max_age_seconds` (plus the skew); the counter is 1 or more.
///
/// This function does not check replay. Give the counter to the session's
/// [`ReplayWindow`] and refuse the call if the window refuses it.
pub fn verify_call(
    session: &VerifiedApplicationSession,
    signed: &SignedApplicationCall,
    expected_request_digest: &[u8],
    now: OffsetDateTime,
    max_age_seconds: i64,
    skew_seconds: i64,
) -> Result<VerifiedApplicationCall, ApplicationSessionError> {
    if now >= session.expires_at {
        return Err(ApplicationSessionError::SessionExpired);
    }
    let call = crate::generated::decode_application_call(&signed.call)
        .map_err(|e| ApplicationSessionError::Decode(e.to_string()))?;
    if !bool::from(call.session_id.as_slice().ct_eq(&session.session_id)) {
        return Err(ApplicationSessionError::Mismatch("session_id"));
    }
    if signed.signature.signed_by_key_id != session.key_id {
        return Err(ApplicationSessionError::Mismatch("signed_by_key_id"));
    }
    crypto::resolve_and_verify(
        &session.algorithm,
        &call_signature_input(&signed.call),
        &signed.signature.signature,
        &session.public_key,
    )
    .map_err(|_| ApplicationSessionError::BadSignature)?;
    if !bool::from(
        call.request_digest
            .as_slice()
            .ct_eq(expected_request_digest),
    ) {
        return Err(ApplicationSessionError::Mismatch("request_digest"));
    }
    let skew = Duration::seconds(skew_seconds);
    if call.called_at > now + skew
        || call.called_at + Duration::seconds(max_age_seconds) + skew < now
    {
        return Err(ApplicationSessionError::CallExpired);
    }
    let counter = u64::try_from(call.counter)
        .ok()
        .filter(|c| *c >= 1)
        .ok_or(ApplicationSessionError::BadCounter)?;
    Ok(VerifiedApplicationCall {
        counter,
        called_at: call.called_at,
    })
}

// ---------------------------------------------------------------------------
// Replay window
// ---------------------------------------------------------------------------

/// A sliding anti-replay window over call counters, 64 counters wide (the
/// IPsec form).
///
/// HTTP requests can arrive out of order, so the window accepts a counter
/// below the highest one when it is inside the window and not yet seen. It
/// refuses a counter that it saw before and a counter older than the window.
/// Counter 0 is never accepted.
///
/// The audience keeps one window for each session. Store it with
/// [`Self::to_parts`] and load it with [`Self::from_parts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayWindow {
    highest: u64,
    /// Bit `i` is set when counter `highest - i` was accepted.
    seen: u64,
}

impl ReplayWindow {
    /// An empty window: no counter seen.
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept `counter` one time. Returns false for a counter that this
    /// window saw before, a counter older than the window, and 0. Records the
    /// counter only when it returns true.
    pub fn check_and_record(&mut self, counter: u64) -> bool {
        if counter == 0 {
            return false;
        }
        if counter > self.highest {
            let shift = counter - self.highest;
            self.seen = if shift >= REPLAY_WINDOW_SIZE {
                1
            } else {
                (self.seen << shift) | 1
            };
            self.highest = counter;
            return true;
        }
        let offset = self.highest - counter;
        if offset >= REPLAY_WINDOW_SIZE {
            return false;
        }
        let bit = 1u64 << offset;
        if self.seen & bit != 0 {
            return false;
        }
        self.seen |= bit;
        true
    }

    /// The highest counter accepted, or 0.
    pub fn highest(&self) -> u64 {
        self.highest
    }

    /// The stored form: the highest counter and the bitmap.
    pub fn to_parts(&self) -> (u64, u64) {
        (self.highest, self.seen)
    }

    /// Load a window from [`Self::to_parts`]. Restore only values that this
    /// audience stored: a changed value can let a replay through.
    pub fn from_parts(highest: u64, seen: u64) -> Self {
        // Bits for counters below 1 have no meaning. Clear them.
        let seen = if highest < REPLAY_WINDOW_SIZE {
            seen & ((1u64 << highest) - 1)
        } else {
            seen
        };
        Self { highest, seen }
    }
}

// ---------------------------------------------------------------------------
// Request digest and auth text
// ---------------------------------------------------------------------------

/// The request digest of a CSIL-RPC request: SHA-256 of the deterministic
/// CBOR encoding of `[service, op, payload]`, with `payload` as a byte string.
pub fn csil_rpc_request_digest(service: &str, op: &str, payload: &[u8]) -> [u8; 32] {
    let tuple = (service, op, serde_bytes::Bytes::new(payload));
    let mut out = Vec::new();
    ciborium::ser::into_writer(&tuple, &mut out)
        .expect("CBOR serialization of a request digest input cannot fail");
    Sha256::digest(&out).into()
}

/// True when `text` uses the `lkapp1.` auth scheme. It does not decode it.
pub fn is_call_auth(text: &str) -> bool {
    text.starts_with(CALL_AUTH_PREFIX)
}

/// The `auth` text of a CSIL-RPC envelope for a signed call: `lkapp1.`
/// followed by the base64url (no padding) of its CBOR.
pub fn encode_call_auth(signed: &SignedApplicationCall) -> String {
    // A SignedApplicationCall has only bytes and text fields, so its encoding
    // cannot fail.
    let bytes = crate::generated::encode_signed_application_call(signed)
        .expect("a SignedApplicationCall always encodes");
    format!(
        "{CALL_AUTH_PREFIX}{}",
        Base64UrlUnpadded::encode_string(&bytes)
    )
}

/// Decode an `lkapp1.` auth text. This does not verify the call.
pub fn decode_call_auth(text: &str) -> Result<SignedApplicationCall, ApplicationSessionError> {
    let encoded = text
        .strip_prefix(CALL_AUTH_PREFIX)
        .ok_or(ApplicationSessionError::BadAuthText)?;
    let bytes =
        Base64UrlUnpadded::decode_vec(encoded).map_err(|_| ApplicationSessionError::BadAuthText)?;
    crate::generated::decode_signed_application_call(&bytes)
        .map_err(|e| ApplicationSessionError::Decode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application_keys::{KeyStatus, VerifiedApplicationKey};
    use crate::generated::types::{ApplicationKeyAttestation, KeyAlgorithm, KeyUsage};

    const SKEW: i64 = 60;
    const MAX_LIFETIME: i64 = 3_600;
    const MAX_AGE: i64 = 300;

    fn at(s: &str) -> OffsetDateTime {
        crate::timestamp::parse_rfc3339(s).unwrap()
    }

    fn now() -> OffsetDateTime {
        at("2026-10-06T12:00:00Z")
    }

    /// A fixed ML-DSA-65 key pair: (public, private seed).
    fn keypair(seed: u8) -> (Vec<u8>, Vec<u8>) {
        crypto::keypair_from_seed(SigningAlgorithm::MlDsa65, &[seed; 32])
    }

    fn caller() -> ApplicationRef {
        ApplicationRef {
            subject_user_id: "018f0000-0000-7000-8000-0000000000c1".into(),
            subject_domain: "caller.example".into(),
            application_id: "caller-app".into(),
        }
    }

    fn audience() -> ApplicationRef {
        ApplicationRef {
            subject_user_id: "018f0000-0000-7000-8000-0000000000a1".into(),
            subject_domain: "audience.example".into(),
            application_id: "audience-app".into(),
        }
    }

    const INSTANCE: &str = "caller-instance-1";
    const KEY_ID: &str = "caller-key-1";
    const CHALLENGE: [u8; 32] = [0xc4; 32];
    const SESSION_ID: [u8; 16] = [0x5e; 16];

    fn attestation(key_id: &str, pk: &[u8]) -> ApplicationKeyAttestation {
        let c = caller();
        ApplicationKeyAttestation {
            subject_user_id: c.subject_user_id,
            subject_domain: c.subject_domain,
            application_id: c.application_id,
            instance_id: INSTANCE.into(),
            key_id: key_id.into(),
            key_usage: KeyUsage::Sign,
            algorithm: KeyAlgorithm::MlDsa65,
            public_key: pk.to_vec(),
            fingerprint: crypto::fingerprint(pk),
            key_created_at: at("2026-01-01T00:00:00Z"),
            key_expires_at: at("2027-01-01T00:00:00Z"),
            attested_at: at("2026-10-06T00:00:00Z"),
            attestation_expires_at: at("2026-10-07T00:00:00Z"),
        }
    }

    fn key_set(
        attestations: Vec<(ApplicationKeyAttestation, KeyStatus)>,
    ) -> VerifiedApplicationKeySet {
        let mut set = VerifiedApplicationKeySet::default();
        for (attestation, status) in attestations {
            if let KeyStatus::Revoked { .. } = status {
                set.revoked_key_ids.insert(attestation.key_id.clone());
            }
            set.keys.push(VerifiedApplicationKey {
                attestation,
                status,
            });
        }
        set
    }

    fn caller_keys() -> VerifiedApplicationKeySet {
        let (pk, _) = keypair(1);
        key_set(vec![(attestation(KEY_ID, &pk), KeyStatus::Usable)])
    }

    fn private_key() -> Vec<u8> {
        keypair(1).1
    }

    fn open() -> ApplicationSessionOpen {
        ApplicationSessionOpen {
            caller: caller(),
            instance_id: INSTANCE.into(),
            audience: audience(),
            challenge: CHALLENGE.to_vec(),
            session_id: SESSION_ID.to_vec(),
            opened_at: now(),
            expires_at: now() + Duration::minutes(30),
        }
    }

    fn sign_open(open: &ApplicationSessionOpen) -> SignedApplicationSessionOpen {
        let sk = private_key();
        sign_session_open(
            open,
            &ApplicationSigner {
                key_id: KEY_ID,
                algorithm: SigningAlgorithm::MlDsa65,
                private_key_bytes: &sk,
            },
            vec![],
        )
        .unwrap()
    }

    /// Sign the CBOR of `open` under `tag`, without the caller-side checks.
    fn sign_open_raw(
        open: &ApplicationSessionOpen,
        tag: &str,
        key_id: &str,
        sk: &[u8],
    ) -> SignedApplicationSessionOpen {
        let bytes = crate::generated::encode_application_session_open(open).unwrap();
        SignedApplicationSessionOpen {
            signature: ApplicationKeySignature {
                signed_by_key_id: key_id.into(),
                signature: crypto::sign_with_algorithm(
                    SigningAlgorithm::MlDsa65,
                    &envelope_signature_input(tag, &bytes),
                    sk,
                )
                .unwrap(),
            },
            open: bytes,
            claims: vec![],
        }
    }

    struct Ctx {
        own: ApplicationRef,
        challenge: Vec<u8>,
        challenge_expires_at: OffsetDateTime,
        keys: VerifiedApplicationKeySet,
        now: OffsetDateTime,
    }

    impl Ctx {
        fn new() -> Self {
            Self {
                own: audience(),
                challenge: CHALLENGE.to_vec(),
                challenge_expires_at: now() + Duration::minutes(5),
                keys: caller_keys(),
                now: now(),
            }
        }

        fn verify(
            &self,
            signed: &SignedApplicationSessionOpen,
        ) -> Result<VerifiedApplicationSession, ApplicationSessionError> {
            verify_session_open(
                signed,
                &SessionOpenContext {
                    own_application: &self.own,
                    issued_challenge: &self.challenge,
                    challenge_expires_at: self.challenge_expires_at,
                    caller_keys: &self.keys,
                    max_lifetime_seconds: MAX_LIFETIME,
                    now: self.now,
                    skew_seconds: SKEW,
                },
            )
        }
    }

    fn session() -> VerifiedApplicationSession {
        Ctx::new().verify(&sign_open(&open())).unwrap()
    }

    // -- Open ------------------------------------------------------------------

    #[test]
    fn open_roundtrip() {
        let signed = sign_open(&open());
        let peek = peek_session_open(&signed).unwrap();
        assert_eq!(peek.caller, caller());
        assert_eq!(peek.instance_id, INSTANCE);
        let s = Ctx::new().verify(&signed).unwrap();
        assert_eq!(s.caller(), &caller());
        assert_eq!(s.instance_id(), INSTANCE);
        assert_eq!(s.key_id(), KEY_ID);
        assert_eq!(s.public_key(), keypair(1).0.as_slice());
        assert_eq!(s.session_id(), &SESSION_ID);
        assert_eq!(s.expires_at(), now() + Duration::minutes(30));
        assert_eq!(s.accepted().expires_at, s.expires_at());
    }

    #[test]
    fn open_wrong_audience() {
        let mut ctx = Ctx::new();
        ctx.own.application_id = "someone-else".into();
        assert_eq!(
            ctx.verify(&sign_open(&open())),
            Err(ApplicationSessionError::Mismatch("audience"))
        );
    }

    #[test]
    fn open_wrong_challenge() {
        let mut ctx = Ctx::new();
        ctx.challenge = vec![0x11; 32];
        assert_eq!(
            ctx.verify(&sign_open(&open())),
            Err(ApplicationSessionError::Mismatch("challenge"))
        );
        ctx.challenge = vec![];
        let mut o = open();
        o.challenge = vec![];
        assert_eq!(
            ctx.verify(&sign_open(&o)),
            Err(ApplicationSessionError::Mismatch("challenge"))
        );
    }

    #[test]
    fn open_expired_challenge() {
        let mut ctx = Ctx::new();
        ctx.challenge_expires_at = now();
        assert_eq!(
            ctx.verify(&sign_open(&open())),
            Err(ApplicationSessionError::ChallengeExpired)
        );
    }

    #[test]
    fn open_opened_at_too_old_or_in_future() {
        let mut ctx = Ctx::new();
        ctx.now = now() + Duration::seconds(SKEW + 1);
        assert_eq!(
            ctx.verify(&sign_open(&open())),
            Err(ApplicationSessionError::OpenedAtOutOfRange)
        );
        ctx.now = now() - Duration::seconds(SKEW + 1);
        assert_eq!(
            ctx.verify(&sign_open(&open())),
            Err(ApplicationSessionError::OpenedAtOutOfRange)
        );
        // Inside the skew in each direction.
        ctx.now = now() + Duration::seconds(SKEW);
        assert!(ctx.verify(&sign_open(&open())).is_ok());
        ctx.now = now() - Duration::seconds(SKEW);
        assert!(ctx.verify(&sign_open(&open())).is_ok());
    }

    #[test]
    fn open_lifetime_is_capped() {
        let mut o = open();
        o.expires_at = now() + Duration::days(7);
        let s = Ctx::new().verify(&sign_open(&o)).unwrap();
        assert_eq!(s.expires_at(), now() + Duration::seconds(MAX_LIFETIME));
        assert_eq!(
            s.accepted().expires_at,
            now() + Duration::seconds(MAX_LIFETIME)
        );
    }

    #[test]
    fn open_lifetime_not_positive_is_refused() {
        let sk = private_key();
        let mut o = open();
        o.expires_at = o.opened_at;
        assert!(matches!(
            sign_session_open(
                &o,
                &ApplicationSigner {
                    key_id: KEY_ID,
                    algorithm: SigningAlgorithm::MlDsa65,
                    private_key_bytes: &sk
                },
                vec![],
            ),
            Err(ApplicationSessionError::BadLifetime)
        ));
        let signed = sign_open_raw(&o, SESSION_OPEN_TAG, KEY_ID, &sk);
        assert_eq!(
            Ctx::new().verify(&signed),
            Err(ApplicationSessionError::BadLifetime)
        );
        // A session that already ended at `now` is refused too.
        let mut o = open();
        o.opened_at = now() - Duration::seconds(30);
        o.expires_at = now() - Duration::seconds(1);
        let signed = sign_open_raw(&o, SESSION_OPEN_TAG, KEY_ID, &sk);
        assert_eq!(
            Ctx::new().verify(&signed),
            Err(ApplicationSessionError::BadLifetime)
        );
    }

    #[test]
    fn open_bad_session_id_length() {
        let sk = private_key();
        for len in [0usize, 15, 33] {
            let mut o = open();
            o.session_id = vec![1; len];
            let signer = ApplicationSigner {
                key_id: KEY_ID,
                algorithm: SigningAlgorithm::MlDsa65,
                private_key_bytes: &sk,
            };
            assert_eq!(
                sign_session_open(&o, &signer, vec![]),
                Err(ApplicationSessionError::BadSessionId)
            );
            let signed = sign_open_raw(&o, SESSION_OPEN_TAG, KEY_ID, &sk);
            assert_eq!(
                Ctx::new().verify(&signed),
                Err(ApplicationSessionError::BadSessionId)
            );
        }
        let mut o = open();
        o.session_id = vec![1; 32];
        assert!(Ctx::new().verify(&sign_open(&o)).is_ok());
    }

    #[test]
    fn open_unknown_key() {
        let sk = private_key();
        let signed = sign_open_raw(&open(), SESSION_OPEN_TAG, "caller-key-9", &sk);
        assert!(matches!(
            Ctx::new().verify(&signed),
            Err(ApplicationSessionError::UntrustedKey(
                ApplicationKeyError::UnknownKey(_)
            ))
        ));
    }

    #[test]
    fn open_agree_key() {
        let (pk, sk) = keypair(1);
        let mut a = attestation(KEY_ID, &pk);
        a.key_usage = KeyUsage::Agree;
        a.algorithm = KeyAlgorithm::XWing;
        let mut ctx = Ctx::new();
        ctx.keys = key_set(vec![(a, KeyStatus::Usable)]);
        let signed = sign_open_raw(&open(), SESSION_OPEN_TAG, KEY_ID, &sk);
        assert!(matches!(
            ctx.verify(&signed),
            Err(ApplicationSessionError::UntrustedKey(
                ApplicationKeyError::UsageMismatch { .. }
            ))
        ));
    }

    #[test]
    fn open_revoked_key() {
        let (pk, _) = keypair(1);
        let mut ctx = Ctx::new();
        ctx.keys = key_set(vec![(
            attestation(KEY_ID, &pk),
            KeyStatus::Revoked {
                revoked_at: now() - Duration::hours(1),
            },
        )]);
        assert!(matches!(
            ctx.verify(&sign_open(&open())),
            Err(ApplicationSessionError::UntrustedKey(
                ApplicationKeyError::KeyRevoked(_)
            ))
        ));
    }

    #[test]
    fn open_expired_attestation() {
        let (pk, _) = keypair(1);
        // The set says the attestation expired.
        let mut ctx = Ctx::new();
        ctx.keys = key_set(vec![(
            attestation(KEY_ID, &pk),
            KeyStatus::AttestationExpired,
        )]);
        assert!(matches!(
            ctx.verify(&sign_open(&open())),
            Err(ApplicationSessionError::UntrustedKey(
                ApplicationKeyError::AttestationExpired
            ))
        ));
        // The set was classified earlier; the attestation expired since.
        let mut a = attestation(KEY_ID, &pk);
        a.attestation_expires_at = now();
        ctx.keys = key_set(vec![(a, KeyStatus::Usable)]);
        assert!(matches!(
            ctx.verify(&sign_open(&open())),
            Err(ApplicationSessionError::UntrustedKey(
                ApplicationKeyError::AttestationExpired
            ))
        ));
    }

    #[test]
    fn open_expired_key() {
        let (pk, _) = keypair(1);
        let mut a = attestation(KEY_ID, &pk);
        a.key_expires_at = now();
        let mut ctx = Ctx::new();
        ctx.keys = key_set(vec![(a, KeyStatus::Usable)]);
        assert!(matches!(
            ctx.verify(&sign_open(&open())),
            Err(ApplicationSessionError::UntrustedKey(
                ApplicationKeyError::KeyExpired(_)
            ))
        ));
    }

    #[test]
    fn open_key_of_another_instance_or_application() {
        let (pk, _) = keypair(1);
        let changes: [fn(&mut ApplicationKeyAttestation); 4] = [
            |a| a.instance_id = "caller-instance-2".into(),
            |a| a.application_id = "other-app".into(),
            |a| a.subject_user_id = "someone-else".into(),
            |a| a.subject_domain = "other.example".into(),
        ];
        for change in changes {
            let mut a = attestation(KEY_ID, &pk);
            change(&mut a);
            let mut ctx = Ctx::new();
            ctx.keys = key_set(vec![(a, KeyStatus::Usable)]);
            assert!(matches!(
                ctx.verify(&sign_open(&open())),
                Err(ApplicationSessionError::UntrustedKey(
                    ApplicationKeyError::IdentityMismatch { .. }
                ))
            ));
        }
    }

    #[test]
    fn open_bad_signature() {
        let (_, other_sk) = keypair(2);
        let signed = sign_open_raw(&open(), SESSION_OPEN_TAG, KEY_ID, &other_sk);
        assert_eq!(
            Ctx::new().verify(&signed),
            Err(ApplicationSessionError::BadSignature)
        );
        // A changed open after signing.
        let mut signed = sign_open(&open());
        let mut o = open();
        o.expires_at += Duration::minutes(1);
        signed.open = crate::generated::encode_application_session_open(&o).unwrap();
        assert_eq!(
            Ctx::new().verify(&signed),
            Err(ApplicationSessionError::BadSignature)
        );
    }

    #[test]
    fn open_signed_under_another_tag_is_refused() {
        let sk = private_key();
        for tag in [crate::act_as::PRESENTATION_TAG, CALL_TAG] {
            let signed = sign_open_raw(&open(), tag, KEY_ID, &sk);
            assert_eq!(
                Ctx::new().verify(&signed),
                Err(ApplicationSessionError::BadSignature),
                "tag {tag}"
            );
        }
    }

    #[test]
    fn peek_refuses_bad_bytes() {
        let mut signed = sign_open(&open());
        signed.open = vec![0xff, 0x00];
        assert!(matches!(
            peek_session_open(&signed),
            Err(ApplicationSessionError::Decode(_))
        ));
    }

    // -- Storage ---------------------------------------------------------------

    #[test]
    fn session_storage_roundtrip() {
        let s = session();
        let bytes = s.to_audience_storage();
        assert_eq!(
            VerifiedApplicationSession::restore_from_audience_storage(&bytes).unwrap(),
            s
        );
    }

    #[test]
    fn session_storage_refuses_trailing_bytes() {
        let mut bytes = session().to_audience_storage();
        bytes.push(0x00);
        assert!(matches!(
            VerifiedApplicationSession::restore_from_audience_storage(&bytes),
            Err(ApplicationSessionError::Decode(ref m)) if m.contains("trailing bytes")
        ));
        // A second stored session after the first is trailing bytes too.
        let mut twice = session().to_audience_storage();
        twice.extend(session().to_audience_storage());
        assert!(VerifiedApplicationSession::restore_from_audience_storage(&twice).is_err());
    }

    #[test]
    fn session_storage_refuses_other_bytes() {
        assert!(VerifiedApplicationSession::restore_from_audience_storage(b"junk").is_err());
        // Another tag.
        let s = session();
        let other = StoredSession(
            "something-else".into(),
            s.caller.subject_user_id.clone(),
            s.caller.subject_domain.clone(),
            s.caller.application_id.clone(),
            s.instance_id.clone(),
            s.key_id.clone(),
            s.algorithm.to_number(),
            s.public_key.clone(),
            s.session_id.clone(),
            s.expires_at.unix_timestamp(),
        );
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&other, &mut bytes).unwrap();
        assert!(VerifiedApplicationSession::restore_from_audience_storage(&bytes).is_err());
        // A bad public key length.
        let bad_key = StoredSession(
            STORED_SESSION_TAG.into(),
            s.caller.subject_user_id.clone(),
            s.caller.subject_domain.clone(),
            s.caller.application_id.clone(),
            s.instance_id.clone(),
            s.key_id.clone(),
            s.algorithm.to_number(),
            vec![1; 31],
            s.session_id.clone(),
            s.expires_at.unix_timestamp(),
        );
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&bad_key, &mut bytes).unwrap();
        assert!(VerifiedApplicationSession::restore_from_audience_storage(&bytes).is_err());
    }

    // -- Calls -----------------------------------------------------------------

    fn digest() -> [u8; 32] {
        csil_rpc_request_digest("Billing", "charge", b"payload")
    }

    fn call(counter: u64, called_at: OffsetDateTime) -> SignedApplicationCall {
        let sk = private_key();
        sign_call(
            &SESSION_ID,
            counter,
            &digest(),
            called_at,
            &ApplicationSigner {
                key_id: KEY_ID,
                algorithm: SigningAlgorithm::MlDsa65,
                private_key_bytes: &sk,
            },
        )
        .unwrap()
    }

    fn call_raw(c: &ApplicationCall, tag: &str, key_id: &str, sk: &[u8]) -> SignedApplicationCall {
        let bytes = crate::generated::encode_application_call(c).unwrap();
        SignedApplicationCall {
            signature: ApplicationKeySignature {
                signed_by_key_id: key_id.into(),
                signature: crypto::sign_with_algorithm(
                    SigningAlgorithm::MlDsa65,
                    &envelope_signature_input(tag, &bytes),
                    sk,
                )
                .unwrap(),
            },
            call: bytes,
        }
    }

    fn base_call() -> ApplicationCall {
        ApplicationCall {
            session_id: SESSION_ID.to_vec(),
            counter: 1,
            request_digest: digest().to_vec(),
            called_at: now(),
        }
    }

    fn check(
        signed: &SignedApplicationCall,
        at: OffsetDateTime,
    ) -> Result<VerifiedApplicationCall, ApplicationSessionError> {
        verify_call(&session(), signed, &digest(), at, MAX_AGE, SKEW)
    }

    #[test]
    fn call_roundtrip() {
        let verified = check(&call(7, now()), now()).unwrap();
        assert_eq!(verified.counter(), 7);
        assert_eq!(verified.called_at(), now());
    }

    #[test]
    fn call_after_session_expiry() {
        let at = session().expires_at();
        assert_eq!(
            check(&call(1, at), at),
            Err(ApplicationSessionError::SessionExpired)
        );
    }

    #[test]
    fn call_wrong_session_id() {
        let mut c = base_call();
        c.session_id = vec![0x11; 16];
        let signed = call_raw(&c, CALL_TAG, KEY_ID, &private_key());
        assert_eq!(
            check(&signed, now()),
            Err(ApplicationSessionError::Mismatch("session_id"))
        );
    }

    #[test]
    fn call_by_another_key() {
        // Signed by a second key of the same instance: not the session key.
        let (_, sk2) = keypair(2);
        let signed = call_raw(&base_call(), CALL_TAG, "caller-key-2", &sk2);
        assert_eq!(
            check(&signed, now()),
            Err(ApplicationSessionError::Mismatch("signed_by_key_id"))
        );
        // The session key id, but another private key.
        let signed = call_raw(&base_call(), CALL_TAG, KEY_ID, &sk2);
        assert_eq!(
            check(&signed, now()),
            Err(ApplicationSessionError::BadSignature)
        );
    }

    #[test]
    fn call_signed_under_another_tag_is_refused() {
        let sk = private_key();
        for tag in [SESSION_OPEN_TAG, crate::act_as::PRESENTATION_TAG] {
            let signed = call_raw(&base_call(), tag, KEY_ID, &sk);
            assert_eq!(
                check(&signed, now()),
                Err(ApplicationSessionError::BadSignature),
                "tag {tag}"
            );
        }
    }

    #[test]
    fn call_tampered_is_refused() {
        let mut signed = call(1, now());
        let mut c = base_call();
        c.counter = 2;
        signed.call = crate::generated::encode_application_call(&c).unwrap();
        assert_eq!(
            check(&signed, now()),
            Err(ApplicationSessionError::BadSignature)
        );
    }

    #[test]
    fn call_wrong_digest() {
        let signed = call(1, now());
        let other = csil_rpc_request_digest("Billing", "refund", b"payload");
        assert_eq!(
            verify_call(&session(), &signed, &other, now(), MAX_AGE, SKEW),
            Err(ApplicationSessionError::Mismatch("request_digest"))
        );
    }

    #[test]
    fn call_called_at_window() {
        // Too old.
        let old = now() - Duration::seconds(MAX_AGE + SKEW + 1);
        assert_eq!(
            check(&call(1, old), now()),
            Err(ApplicationSessionError::CallExpired)
        );
        let edge = now() - Duration::seconds(MAX_AGE + SKEW);
        assert!(check(&call(1, edge), now()).is_ok());
        // In the future.
        let future = now() + Duration::seconds(SKEW + 1);
        assert_eq!(
            check(&call(1, future), now()),
            Err(ApplicationSessionError::CallExpired)
        );
        assert!(check(&call(1, now() + Duration::seconds(SKEW)), now()).is_ok());
    }

    #[test]
    fn call_counter_zero() {
        let sk = private_key();
        let signer = ApplicationSigner {
            key_id: KEY_ID,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &sk,
        };
        assert_eq!(
            sign_call(&SESSION_ID, 0, &digest(), now(), &signer),
            Err(ApplicationSessionError::BadCounter)
        );
        for counter in [0, -1] {
            let mut c = base_call();
            c.counter = counter;
            let signed = call_raw(&c, CALL_TAG, KEY_ID, &sk);
            assert_eq!(
                check(&signed, now()),
                Err(ApplicationSessionError::BadCounter)
            );
        }
    }

    #[test]
    fn call_with_restored_session() {
        let restored = VerifiedApplicationSession::restore_from_audience_storage(
            &session().to_audience_storage(),
        )
        .unwrap();
        assert!(verify_call(&restored, &call(3, now()), &digest(), now(), MAX_AGE, SKEW).is_ok());
    }

    // -- Replay window -----------------------------------------------------

    #[test]
    fn replay_duplicate_is_refused() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_record(1));
        assert!(!w.check_and_record(1));
        assert!(w.check_and_record(2));
        assert!(!w.check_and_record(2));
        assert!(!w.check_and_record(1));
    }

    #[test]
    fn replay_zero_is_refused() {
        let mut w = ReplayWindow::new();
        assert!(!w.check_and_record(0));
        assert_eq!(w, ReplayWindow::new());
    }

    #[test]
    fn replay_out_of_order_inside_window() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_record(10));
        assert!(w.check_and_record(8));
        assert!(w.check_and_record(9));
        assert!(w.check_and_record(1));
        assert!(!w.check_and_record(8));
        assert_eq!(w.highest(), 10);
    }

    #[test]
    fn replay_too_old_is_refused() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_record(100));
        // 100 - 63 is the oldest counter inside the window.
        assert!(w.check_and_record(37));
        assert!(!w.check_and_record(36));
        assert!(!w.check_and_record(1));
    }

    #[test]
    fn replay_large_jump() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_record(1));
        assert!(w.check_and_record(2));
        assert!(w.check_and_record(1_000));
        assert!(!w.check_and_record(2));
        assert!(!w.check_and_record(1_000));
        assert!(w.check_and_record(999));
        assert!(w.check_and_record(u64::MAX));
        assert!(!w.check_and_record(1_000));
        assert!(!w.check_and_record(u64::MAX));
        assert!(w.check_and_record(u64::MAX - 63));
    }

    #[test]
    fn replay_window_storage() {
        let mut w = ReplayWindow::new();
        for c in [5, 3, 9] {
            assert!(w.check_and_record(c));
        }
        let (highest, seen) = w.to_parts();
        let mut restored = ReplayWindow::from_parts(highest, seen);
        assert_eq!(restored, w);
        assert!(!restored.check_and_record(3));
        assert!(restored.check_and_record(4));
        // Bits below counter 1 are cleared.
        assert_eq!(ReplayWindow::from_parts(2, u64::MAX).to_parts(), (2, 0b11));
        assert_eq!(ReplayWindow::from_parts(0, u64::MAX).to_parts(), (0, 0));
    }

    // -- Digest and auth text ------------------------------------------------

    #[test]
    fn request_digest_is_sha256_of_cbor_triple() {
        // CBOR: array(3), text(7) "Billing", text(6) "charge", bytes(7) "payload".
        let mut expected = vec![0x83, 0x67];
        expected.extend_from_slice(b"Billing");
        expected.push(0x66);
        expected.extend_from_slice(b"charge");
        expected.push(0x47);
        expected.extend_from_slice(b"payload");
        let want: [u8; 32] = Sha256::digest(&expected).into();
        assert_eq!(digest(), want);
        assert_ne!(
            digest(),
            csil_rpc_request_digest("Billing", "charge", b"payload2")
        );
        assert_ne!(
            csil_rpc_request_digest("ab", "c", b""),
            csil_rpc_request_digest("a", "bc", b"")
        );
    }

    #[test]
    fn auth_text_roundtrip() {
        let signed = call(4, now());
        let text = encode_call_auth(&signed);
        assert!(text.starts_with("lkapp1."));
        assert!(is_call_auth(&text));
        assert!(!text.contains('='));
        assert_eq!(decode_call_auth(&text).unwrap(), signed);
    }

    #[test]
    fn auth_text_refuses_other_text() {
        assert!(!is_call_auth("Bearer abc"));
        assert_eq!(
            decode_call_auth("Bearer abc"),
            Err(ApplicationSessionError::BadAuthText)
        );
        assert_eq!(
            decode_call_auth("lkapp1.!!!"),
            Err(ApplicationSessionError::BadAuthText)
        );
        assert!(matches!(
            decode_call_auth("lkapp1.AAAA"),
            Err(ApplicationSessionError::Decode(_))
        ));
    }
}
