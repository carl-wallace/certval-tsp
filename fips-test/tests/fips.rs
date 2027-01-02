//! certval-tsp with AWS-LC's FIPS module as the only source of cryptography: certval's software is not
//! built, so the module computes every hash and verifies every signature.

use std::sync::Arc;

use certval::{
    CertFile, CertVector, CertificationPathSettings, NoFetcher, PkiEnvironment, TaSource,
};
use certval_awslc::AwsLcCrypto;
use certval_cms::CmsEnvironment;
use certval_tsp::{verify_signer_timestamp, Nonce, TimestampRequest, DEFAULT_IMPRINT_ALGORITHM};
use cms::signed_data::SignerInfo;
use const_oid::db::rfc5912::{ID_SHA_1, ID_SHA_256};
use der::Decode;
use x509_cert::spki::AlgorithmIdentifier;

// A DoD InstallRoot member's signer, timestamped by Sectigo with RSA.
const SIGNER_INFO: &[u8] =
    include_bytes!("../../certval-tsp/tests/examples/jitc_member0_signer_info.der");
const SECTIGO_ROOT: &[u8] =
    include_bytes!("../../certval-tsp/tests/examples/Sectigo_Public_Time_Stamping_Root_R46.der");

/// An environment trusting Sectigo's root, with the FIPS module registered only when `fips` is set.
fn pki_environment(fips: bool) -> PkiEnvironment {
    let mut tas = TaSource::new();
    tas.push(CertFile {
        filename: "Sectigo root".to_string(),
        bytes: SECTIGO_ROOT.to_vec(),
    });
    tas.initialize().expect("the anchor loads");
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(tas));
    if fips {
        pe.add_calculate_hash_callback(AwsLcCrypto::new());
        pe.add_verify_signature_message_callback(AwsLcCrypto::new());
        pe.add_verify_signature_digest_callback(AwsLcCrypto::new());
    }
    pe
}

#[test]
fn the_module_is_the_only_source_of_hashing() {
    assert!(AwsLcCrypto::fips_mode_enabled());
    // SHA-1 is included because certval-tsp falls back to software when no provider computes it.
    for oid in [ID_SHA_1, ID_SHA_256] {
        let algorithm = AlgorithmIdentifier {
            oid,
            parameters: None,
        };
        let without = pki_environment(false);
        assert!(matches!(
            without.calculate_hash(&without, &algorithm, b"data"),
            Err(certval::Error::Unrecognized)
        ));
        let with = pki_environment(true);
        with.calculate_hash(&with, &algorithm, b"data")
            .expect("the module computes it");
    }
}

#[test]
fn a_request_is_built_with_the_module() {
    let request = |pe: &PkiEnvironment| {
        TimestampRequest::new(pe, DEFAULT_IMPRINT_ALGORITHM, b"data", Nonce::default())
    };
    request(&pki_environment(true)).expect("the module computes the imprint");
    request(&pki_environment(false)).expect_err("nothing else does");
}

#[tokio::test]
async fn a_timestamp_verifies_with_the_module() {
    assert!(AwsLcCrypto::fips_mode_enabled());
    let si = SignerInfo::from_der(SIGNER_INFO).expect("the fixture is a SignerInfo");
    let mut settings = CertificationPathSettings::new();
    settings.set_check_revocation_status(false);

    let mut env = CmsEnvironment::new();
    env.set_pki_environment(Arc::new(pki_environment(true)));
    let verified = verify_signer_timestamp(&mut env, &settings, &si, None, &mut NoFetcher)
        .await
        .expect("the timestamp verifies")
        .expect("the member is timestamped");
    // 2025-02-03T16:06:01Z
    assert_eq!(
        1_738_598_761,
        verified.gen_time.to_unix_duration().as_secs()
    );

    let mut env = CmsEnvironment::new();
    env.set_pki_environment(Arc::new(pki_environment(false)));
    verify_signer_timestamp(&mut env, &settings, &si, None, &mut NoFetcher)
        .await
        .expect_err("nothing else supplies the cryptography");
}
