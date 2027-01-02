//! What an extended key usage in a CA's certificate means for a timestamp authority beneath it.
//! The PKI is from `examples/eku` (made by `examples/eku/make.sh`): the CA's certificate names
//! server authentication alone.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use cms::content_info::ContentInfo;
use const_oid::db::{rfc3161::ID_CT_TST_INFO, rfc5912::ID_SHA_384};
use der::{
    asn1::{Int, ObjectIdentifier},
    Decode, Encode,
};
use x509_cert::{spki::AlgorithmIdentifier, Certificate};
use x509_tsp::{GeneralizedTimeNanos, TspVersion, TstInfo};

use certval::{
    CertFile, CertVector, CertificationPathSettings, Error as CertvalError, NoFetcher,
    PathValidationStatus, PkiEnvironment, TaSource,
};
use certval_cms::{CmsEnvironment, SignedDataBuilder, Signer, SoftwareSigningKey};
use certval_tsp::{verify_timestamp, Error, Nonce, TimestampRequest, VerifiedTimestamp};

const ROOT: &[u8] = include_bytes!("examples/eku/root.der");
const CA: &[u8] = include_bytes!("examples/eku/ca.der");
const TSA: &[u8] = include_bytes!("examples/eku/tsa.der");
const TSA_KEY: &[u8] = include_bytes!("examples/eku/tsa.key");
const DATA: &[u8] = b"certval-tsp extended key usage test";

/// A `PkiEnvironment` trusting the test root.
fn pki_environment() -> PkiEnvironment {
    let mut tas = TaSource::new();
    tas.push(CertFile {
        filename: "certval-tsp EKU test root".to_string(),
        bytes: ROOT.to_vec(),
    });
    tas.initialize().expect("the anchor loads");
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(tas));
    pe
}

fn environment() -> CmsEnvironment {
    let mut env = CmsEnvironment::new();
    env.set_pki_environment(Arc::new(pki_environment()));
    env
}

/// Settings that leave revocation unchecked: the test PKI publishes no revocation information.
fn offline() -> CertificationPathSettings {
    let mut settings = CertificationPathSettings::new();
    settings.set_check_revocation_status(false);
    settings
}

/// A token over `DATA` from the test authority, carrying its certificate and its CA's.
fn token() -> ContentInfo {
    let sha384 = AlgorithmIdentifier {
        oid: ID_SHA_384,
        parameters: None,
    };
    let request =
        TimestampRequest::new(&pki_environment(), sha384, DATA, Nonce::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let tst_info = TstInfo {
        version: TspVersion::V1,
        policy: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37623.99.3"),
        message_imprint: request.time_stamp_req().message_imprint.clone(),
        serial_number: Int::new(&[0x01]).unwrap(),
        gen_time: GeneralizedTimeNanos::from_unix_duration(now).unwrap(),
        accuracy: None,
        ordering: false,
        nonce: None,
        tsa: None,
        extensions: None,
    }
    .to_der()
    .unwrap();

    let key =
        SoftwareSigningKey::from_pkcs8_der(Certificate::from_der(TSA).unwrap(), TSA_KEY).unwrap();
    SignedDataBuilder::new(&tst_info)
        .content_type(ID_CT_TST_INFO)
        .add_signer(Signer::explicit(&key))
        .add_certificate(Certificate::from_der(CA).unwrap())
        .build(&environment())
        .unwrap()
        .content_info
}

async fn verify(settings: &CertificationPathSettings) -> Result<VerifiedTimestamp, Error> {
    verify_timestamp(
        &mut environment(),
        settings,
        &token(),
        DATA,
        None,
        &mut NoFetcher,
    )
    .await
}

#[tokio::test]
async fn a_cas_extended_key_usage_constrains_the_path_only_when_the_settings_say_so() {
    // RFC 5280 gives it no meaning for the certificates beneath it, nor does certval unless asked.
    verify(&offline()).await.expect("the timestamp verifies");

    let mut settings = offline();
    settings.set_extended_key_usage_path(true);
    let err = verify(&settings)
        .await
        .expect_err("the CA lacks the purpose");
    assert!(
        matches!(
            err,
            Error::Cms(certval_cms::Error::Certval(CertvalError::PathValidation(
                PathValidationStatus::InvalidKeyUsage
            )))
        ),
        "{err}"
    );
}
