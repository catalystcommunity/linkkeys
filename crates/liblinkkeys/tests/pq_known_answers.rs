//! Known-answer tests for the post-quantum primitives: ML-DSA-65 (FIPS 204)
//! and X-Wing (ML-KEM-768 + X25519).
//!
//! Every value in `tests/data/pq_known_answers.json` is copied verbatim from
//! the sources below by a script; no value is hand-written. Each section of
//! the JSON also records its source URLs and the ACVP vsId, tgId and tcId of
//! every case.
//!
//! ML-DSA-65, NIST ACVP-Server at commit
//! 3adf0837732eab0f801b387692b2db2166687208 (vsId 42):
//! - keyGen: tgId 2 (ML-DSA-65), tcId 26-30 (seed -> pk).
//!   https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-keyGen-FIPS204/prompt.json
//!   https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-keyGen-FIPS204/expectedResults.json
//! - sigVer: tgId 3 (ML-DSA-65, signatureInterface "external", preHash
//!   "pure", externalMu false). Pass: tcId 32, 43, 44. Fail: tcId 40
//!   (modified hint), 33 (modified message), 38 (modified commitment),
//!   37 (modified z).
//!   https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigVer-FIPS204/prompt.json
//!   https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigVer-FIPS204/expectedResults.json
//!   The pk, message, context and signature values come from prompt.json.
//!   The pass/fail verdicts come from expectedResults.json. The script checked
//!   that both files agree with internalProjection.json.
//!
//!   The crate API verifies with an empty context only. In tgId 3, only
//!   tcId 40 has an empty context. That case goes through
//!   `liblinkkeys::crypto::verify_with_algorithm`. All cases also go through
//!   `ml_dsa` `verify_with_context` (the crate the library uses) with their
//!   own context, and through the independent `fips204` crate.
//!
//! X-Wing: draft-connolly-cfrg-xwing-kem-06 (the draft that the `x-wing`
//! 0.1.1 crate implements), all 3 vectors.
//!   https://raw.githubusercontent.com/dconnolly/draft-connolly-cfrg-xwing-kem/draft-connolly-cfrg-xwing-kem-06/spec/test-vectors.json
//!
//! Comparison of -06 with the latest draft (-11, 2026-09-23): the vectors are
//! byte-for-byte identical (seed, sk, pk, eseed, ct, ss, all 3 vectors). The
//! check compared spec/test-vectors.json at the -06 and -11 tags, and the
//! Appendix C text of
//! https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-06.txt and
//! https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt.
//! All four sources agree.

use liblinkkeys::crypto::{
    kem_keypair_from_seed, keypair_from_seed, verify_with_algorithm, SigningAlgorithm,
};
use serde_json::Value;

const DATA: &str = include_str!("data/pq_known_answers.json");

fn data() -> Value {
    serde_json::from_str(DATA).expect("pq_known_answers.json parses")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn field(case: &Value, name: &str) -> Vec<u8> {
    unhex(
        case[name]
            .as_str()
            .unwrap_or_else(|| panic!("missing {name}")),
    )
}

fn arr<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("fixed-length field")
}

fn cases<'a>(data: &'a Value, section: &str) -> &'a Vec<Value> {
    data[section]["cases"].as_array().expect("cases array")
}

#[test]
fn ml_dsa_65_acvp_keygen() {
    use fips204::traits::{KeyGen, SerDes};
    let data = data();
    let cases = cases(&data, "ml_dsa_65_keygen");
    assert_eq!(cases.len(), 5);
    for case in cases {
        let tc = &case["tcId"];
        let seed: [u8; 32] = arr(&field(case, "seed"));
        let expected_pk = field(case, "pk");

        let (pk, sk) = keypair_from_seed(SigningAlgorithm::MlDsa65, &seed);
        assert_eq!(pk, expected_pk, "liblinkkeys pk, tcId {tc}");
        assert_eq!(sk, seed, "liblinkkeys returns the seed, tcId {tc}");

        let (fips_pk, _) = fips204::ml_dsa_65::KG::keygen_from_seed(&seed);
        assert_eq!(
            fips_pk.into_bytes().to_vec(),
            expected_pk,
            "fips204 pk, tcId {tc}"
        );
    }
}

#[test]
fn ml_dsa_65_acvp_sigver() {
    use fips204::traits::{SerDes, Verifier};
    let data = data();
    let cases = cases(&data, "ml_dsa_65_sigver");
    assert_eq!(cases.len(), 7);
    let mut passed = 0;
    let mut failed = 0;
    let mut empty_context = 0;
    for case in cases {
        let tc = &case["tcId"];
        let expected = case["testPassed"].as_bool().expect("testPassed");
        let pk = field(case, "pk");
        let msg = field(case, "message");
        let ctx = field(case, "context");
        let sig = field(case, "signature");

        let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(pk.as_slice())
            .expect("pk length");
        let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&encoded);
        let signature = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig.as_slice()).ok();
        let ml_dsa_ok = signature.is_some_and(|s| vk.verify_with_context(&msg, &ctx, &s));
        assert_eq!(ml_dsa_ok, expected, "ml-dsa verify, tcId {tc}");

        let fips_pk = fips204::ml_dsa_65::PublicKey::try_from_bytes(arr(&pk)).expect("fips204 pk");
        let fips_ok = fips_pk.verify(&msg, &arr(&sig), &ctx);
        assert_eq!(fips_ok, expected, "fips204 verify, tcId {tc}");

        if ctx.is_empty() {
            empty_context += 1;
            let api_ok = verify_with_algorithm(SigningAlgorithm::MlDsa65, &msg, &sig, &pk).is_ok();
            assert_eq!(api_ok, expected, "liblinkkeys verify, tcId {tc}");
        }

        if expected {
            passed += 1;
        } else {
            failed += 1;
        }
    }
    assert_eq!((passed, failed, empty_context), (3, 4, 1));
}

#[test]
fn x_wing_draft_06_vectors() {
    use x_wing::{Decapsulate, Decapsulator, KeyExport, TryDecapsulate};
    let data = data();
    let cases = cases(&data, "x_wing");
    assert_eq!(cases.len(), 3);
    for (i, case) in cases.iter().enumerate() {
        let seed: [u8; 32] = arr(&field(case, "seed"));
        let expected_pk = field(case, "pk");
        let eseed: [u8; 64] = arr(&field(case, "eseed"));
        let expected_ct = field(case, "ct");
        let expected_ss = field(case, "ss");
        assert_eq!(field(case, "sk"), seed, "sk is the seed, vector {i}");

        let (pk, sk) = kem_keypair_from_seed(&seed);
        assert_eq!(pk, expected_pk, "liblinkkeys pk, vector {i}");
        assert_eq!(sk, seed, "liblinkkeys returns the seed, vector {i}");

        let ek = x_wing::EncapsulationKey::try_from(pk.as_slice()).expect("ek");
        let (ct, ss) = ek.encapsulate_deterministic(&eseed.into());
        assert_eq!(ct.as_slice(), expected_ct.as_slice(), "ct, vector {i}");
        assert_eq!(
            ss.as_slice(),
            expected_ss.as_slice(),
            "encap ss, vector {i}"
        );

        let ct = x_wing::Ciphertext::try_from(expected_ct.as_slice()).expect("ct length");

        let dk = x_wing::DecapsulationKey::from(seed);
        assert_eq!(
            dk.encapsulation_key().to_bytes().as_slice(),
            expected_pk.as_slice()
        );
        assert_eq!(
            dk.decapsulate(&ct).as_slice(),
            expected_ss.as_slice(),
            "decap ss, vector {i}"
        );

        let strict = x_wing::DecapsulationKeyRejectNonContrib::from(seed);
        let strict_ss = strict
            .try_decapsulate(&ct)
            .expect("contributory X25519 part");
        assert_eq!(
            strict_ss.as_slice(),
            expected_ss.as_slice(),
            "strict decap ss, vector {i}"
        );
    }
}
