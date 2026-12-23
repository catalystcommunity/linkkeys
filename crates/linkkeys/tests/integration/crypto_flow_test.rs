//! Integration tests for the full cryptographic flow:
//! auth request signing, assertion signing, token encryption/decryption, verification.

use liblinkkeys::assertions;
use liblinkkeys::auth_request;
use liblinkkeys::crypto;
use liblinkkeys::encoding;
use liblinkkeys::generated::types::{DomainPublicKey, EncryptedToken};

/// The application principal a relying party names in its auth request. It
/// belongs to the domain that signs the request.
fn rp_application(domain: &str) -> liblinkkeys::generated::types::RelyingPartyApplication {
    liblinkkeys::generated::types::RelyingPartyApplication {
        application: liblinkkeys::generated::types::ApplicationRef {
            subject_user_id: "rp-app-account".to_string(),
            subject_domain: domain.to_string(),
            application_id: "test-app".to_string(),
        },
        display_name: "Test App".to_string(),
    }
}

fn make_domain_key(key_id: &str, pk_bytes: &[u8]) -> DomainPublicKey {
    DomainPublicKey {
        key_id: key_id.to_string(),
        public_key: pk_bytes.to_vec(),
        fingerprint: crypto::fingerprint(pk_bytes),
        algorithm: liblinkkeys::generated::types::KeyAlgorithm::MlDsa65,
        key_usage: liblinkkeys::generated::types::KeyUsage::Sign,
        signed_by_key_id: None,
        key_signature: None,
        created_at: liblinkkeys::timestamp::now_whole_milliseconds(),
        expires_at: liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::hours(1),
        revoked_at: None,
    }
}

/// Full end-to-end: RP signs auth request → IDP verifies → IDP signs assertion →
/// IDP encrypts for RP → RP decrypts → RP verifies assertion
#[test]
fn test_full_mutual_auth_flow() {
    // Setup: IDP domain keys
    let (idp_pk, idp_sk) = crypto::generate_keypair(crypto::SigningAlgorithm::MlDsa65);
    assert_eq!(idp_pk.len(), 1952);
    assert_eq!(idp_sk.len(), 32);
    let idp_key = make_domain_key("idp-key-1", &idp_pk);

    // Setup: RP domain keys
    let (rp_pk, rp_sk) = crypto::generate_keypair(crypto::SigningAlgorithm::MlDsa65);
    let rp_key = make_domain_key("rp-key-1", &rp_pk);

    // Step 1: RP signs auth request
    let auth_req = auth_request::build_auth_request(
        "rp.example.com",
        "https://rp.example.com/callback",
        "nonce-12345",
        "rp-key-1",
        None,
        None,
        rp_application("rp.example.com"),
    );
    let signed_req = auth_request::sign_auth_request(
        &auth_req,
        "rp-key-1",
        crypto::SigningAlgorithm::MlDsa65,
        &rp_sk,
    )
    .unwrap();
    assert_eq!(signed_req.signature.len(), 3309);

    // Step 2: IDP verifies auth request
    let verified_req =
        auth_request::verify_auth_request(&signed_req, std::slice::from_ref(&rp_key), 300).unwrap();
    assert_eq!(verified_req.relying_party, "rp.example.com");
    assert_eq!(verified_req.callback_url, "https://rp.example.com/callback");
    assert_eq!(verified_req.nonce, "nonce-12345");

    // Step 3: IDP signs identity assertion
    let assertion = assertions::build_assertion(
        "user-uuid-123",
        "idp.example.com",
        "https://rp.example.com/callback",
        "nonce-12345",
        Some("Alice"),
        300,
        vec![],
        rp_application("rp.example.com").application,
    );
    let signed_assertion = assertions::sign_assertion(
        &assertion,
        "idp-key-1",
        crypto::SigningAlgorithm::MlDsa65,
        &idp_sk,
    )
    .unwrap();
    assert_eq!(signed_assertion.signature.len(), 3309);

    // Step 4: IDP encrypts the signed assertion for the RP
    let assertion_cbor =
        liblinkkeys::generated::encode_signed_identity_assertion(&signed_assertion).unwrap();

    // The RP has a dedicated X-Wing encryption key (NOT derived from its signing key).
    let (rp_enc_pub, rp_enc_priv) = crypto::generate_kem_keypair();
    assert_eq!(rp_enc_pub.len(), 1216);
    assert_eq!(rp_enc_priv.len(), 32);
    let sealed = crypto::sealed_box_encrypt(
        &assertion_cbor,
        &crypto::CURRENT_KEM_ALGORITHM,
        &rp_enc_pub,
        &crypto::AeadSuite::Aes256Gcm,
    )
    .unwrap();

    assert_eq!(sealed.kem, crypto::CURRENT_KEM_ALGORITHM);
    assert_eq!(sealed.kem_ciphertext.len(), 1120);
    assert_eq!(sealed.nonce.len(), 12);
    let encrypted_token = EncryptedToken {
        kem: sealed.kem,
        kem_ciphertext: sealed.kem_ciphertext,
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
        suite: None,
    };

    // Step 5: Encode token as URL parameter (the value the browser POSTs to the callback)
    let token_param = encoding::encrypted_token_to_url_param(&encrypted_token).unwrap();
    assert!(!token_param.is_empty());

    // Step 6: RP decodes and decrypts
    let decoded_token = encoding::encrypted_token_from_url_param(&token_param).unwrap();

    let suite = crypto::resolve_aead_suite(decoded_token.suite.as_ref());
    let decrypted = crypto::sealed_box_decrypt(
        &decoded_token.kem,
        &decoded_token.kem_ciphertext,
        &decoded_token.nonce,
        &decoded_token.ciphertext,
        &rp_enc_priv,
        &suite,
    )
    .unwrap();

    // Step 7: RP deserializes and verifies the assertion
    let recovered_signed =
        liblinkkeys::generated::decode_signed_identity_assertion(decrypted.as_slice()).unwrap();
    let verified_assertion = assertions::verify_assertion(&recovered_signed, &[idp_key]).unwrap();

    assert_eq!(verified_assertion.user_id, "user-uuid-123");
    assert_eq!(verified_assertion.domain, "idp.example.com");
    assert_eq!(verified_assertion.nonce, "nonce-12345");
    assert_eq!(verified_assertion.display_name.as_deref(), Some("Alice"));
}

/// Verify that a different RP cannot decrypt the token
#[test]
fn test_encrypted_token_wrong_rp_fails() {
    // The RP's encryption key and a different (wrong) encryption key.
    let (rp_enc_pub, _rp_enc_priv) = crypto::generate_kem_keypair();
    let (_wrong_pub, wrong_enc_priv) = crypto::generate_kem_keypair();

    let plaintext = b"signed assertion cbor bytes";
    let sealed = crypto::sealed_box_encrypt(
        plaintext,
        &crypto::CURRENT_KEM_ALGORITHM,
        &rp_enc_pub,
        &crypto::AeadSuite::Aes256Gcm,
    )
    .unwrap();

    // Try to decrypt with the wrong RP's encryption key.
    let result = crypto::sealed_box_decrypt(
        &sealed.kem,
        &sealed.kem_ciphertext,
        &sealed.nonce,
        &sealed.ciphertext,
        &wrong_enc_priv,
        &crypto::AeadSuite::Aes256Gcm,
    );
    assert!(result.is_err(), "Wrong RP should not be able to decrypt");
}

/// Verify auth request from wrong RP key is rejected
#[test]
fn test_auth_request_wrong_rp_key_rejected() {
    let (_rp_pk, rp_sk) = crypto::generate_keypair(crypto::SigningAlgorithm::MlDsa65);
    let (other_pk, _other_sk) = crypto::generate_keypair(crypto::SigningAlgorithm::MlDsa65);
    let other_key = make_domain_key("other-key", &other_pk);

    let auth_req = auth_request::build_auth_request(
        "rp.example.com",
        "https://rp.example.com/callback",
        "nonce",
        "rp-key-1",
        None,
        None,
        rp_application("rp.example.com"),
    );
    let signed_req = auth_request::sign_auth_request(
        &auth_req,
        "rp-key-1",
        crypto::SigningAlgorithm::MlDsa65,
        &rp_sk,
    )
    .unwrap();

    // Verify against a different key — should fail (key not found)
    let result = auth_request::verify_auth_request(&signed_req, &[other_key], 300);
    assert!(result.is_err());
}
