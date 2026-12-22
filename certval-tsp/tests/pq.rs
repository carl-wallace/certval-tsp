//! Timestamp tokens signed with ML-DSA and SLH-DSA, verified as responses to requests and over
//! data. With the `pqc` feature only.
//!
//! No timestamp authority to hand signs with these algorithms (openssl's `ts -reply` cannot sign
//! with ML-DSA), so the tokens are made here: a `TSTInfo` answering a `TimestampRequest`, signed
//! with certval-cms's `SoftwareSigningKey` and an authority's key from `examples/pq` (made by
//! `examples/pq/make.sh`). That checks certval-tsp's post-quantum path against certval-cms's
//! signing, not against another implementation.
#![cfg(feature = "pqc")]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use const_oid::db::{rfc3161::ID_CT_TST_INFO, rfc5912::ID_SHA_512};
use der::{
    asn1::{Int, ObjectIdentifier},
    Decode, Encode,
};
use x509_cert::{spki::AlgorithmIdentifier, Certificate};
use x509_tsp::{GeneralizedTimeNanos, TspVersion, TstInfo};

use certval::{
    CertFile, CertVector, CertificationPathSettings, NoFetcher, PkiEnvironment, TaSource,
};
use certval_cms::{CmsEnvironment, SignedDataBuilder, Signer, SoftwareSigningKey};
use certval_tsp::{verify_timestamp, verify_timestamp_response, Error, Nonce, TimestampRequest};
use cms::content_info::ContentInfo;

const CA: &[u8] = include_bytes!("examples/pq/ca.der");
const DATA: &[u8] = b"certval-tsp post-quantum timestamp test";
const POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37623.99.3");

/// The authorities in `examples/pq`, by file name stem.
const AUTHORITIES: [&str; 3] = [
    "tsa-ml-dsa-65",
    "tsa-slh-dsa-sha2-128f",
    "tsa-slh-dsa-shake-128f",
];

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/examples/pq/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|e| panic!("examples/pq/{name}: {e}"))
}

/// A `PkiEnvironment` with certval's software providers, trusting the test CA.
fn pki_environment() -> PkiEnvironment {
    let mut tas = TaSource::new();
    tas.push(CertFile {
        filename: "certval-tsp PQ test CA".to_string(),
        bytes: CA.to_vec(),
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

/// A request over `DATA`, with SHA-512 and a nonce.
fn request() -> TimestampRequest {
    let sha512 = AlgorithmIdentifier {
        oid: ID_SHA_512,
        parameters: None,
    };
    TimestampRequest::new(&pki_environment(), sha512, DATA, Nonce::default()).unwrap()
}

/// A `TimeStampResp` answering `request`: a granted status and a token signed with `authority`'s
/// key, its certificate carried in the token.
fn response(authority: &str, request: &TimestampRequest) -> Vec<u8> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let tst_info = TstInfo {
        version: TspVersion::V1,
        policy: POLICY,
        message_imprint: request.time_stamp_req().message_imprint.clone(),
        serial_number: Int::new(&[0x01, 0x02, 0x03]).unwrap(),
        gen_time: GeneralizedTimeNanos::from_unix_duration(now).unwrap(),
        accuracy: None,
        ordering: false,
        nonce: request.time_stamp_req().nonce.clone(),
        tsa: None,
        extensions: None,
    }
    .to_der()
    .unwrap();

    let certificate = Certificate::from_der(&fixture(&format!("{authority}.der"))).unwrap();
    let key =
        SoftwareSigningKey::from_pkcs8_der(certificate, &fixture(&format!("{authority}.key")))
            .unwrap_or_else(|e| panic!("{authority}'s key: {e}"));
    let token = SignedDataBuilder::new(&tst_info)
        .content_type(ID_CT_TST_INFO)
        .add_signer(Signer::explicit(&key))
        .build(&environment())
        .unwrap_or_else(|e| panic!("signing with {authority}: {e}"))
        .content_info
        .to_der()
        .unwrap();

    // TimeStampResp ::= SEQUENCE { PKIStatusInfo SEQUENCE { status 0 (granted) }, token }
    let mut body = vec![0x30, 0x03, 0x02, 0x01, 0x00];
    body.extend_from_slice(&token);
    let mut resp = vec![0x30, 0x82, (body.len() >> 8) as u8, body.len() as u8];
    resp.extend_from_slice(&body);
    resp
}

/// The token a response carries, as `verify_timestamp` takes it.
fn token(response: &[u8]) -> ContentInfo {
    let any = der::asn1::Any::from_der(response).unwrap();
    certval_tsp::token_from_attribute_value(&any).unwrap()
}

#[tokio::test]
async fn a_post_quantum_response_answers_its_request() {
    for authority in AUTHORITIES {
        let request = request();
        let response = response(authority, &request);
        let verified = verify_timestamp_response(
            &mut environment(),
            &offline(),
            &request,
            &response,
            &mut NoFetcher,
        )
        .await
        .unwrap_or_else(|e| panic!("{authority}: {e}"));
        assert_eq!(POLICY, verified.tst_info.policy, "{authority}");
        assert_eq!(
            request.time_stamp_req().nonce,
            verified.tst_info.nonce,
            "{authority}"
        );
        assert!(
            verified
                .authority
                .tbs_certificate()
                .subject()
                .to_string()
                .contains("TSA"),
            "{authority}"
        );
    }
}

#[tokio::test]
async fn a_post_quantum_token_verifies_over_its_data() {
    for authority in AUTHORITIES {
        let response = response(authority, &request());
        verify_timestamp(
            &mut environment(),
            &offline(),
            &token(&response),
            DATA,
            None,
            &mut NoFetcher,
        )
        .await
        .unwrap_or_else(|e| panic!("{authority}: {e}"));
    }
}

/// A token whose signature's last octet is changed does not verify.
#[tokio::test]
async fn a_broken_post_quantum_signature_is_refused() {
    for authority in AUTHORITIES {
        let request = request();
        let mut response = response(authority, &request);
        // The signature is the token's last field: one SignerInfo, no unsigned attributes.
        let last = response.len() - 1;
        response[last] ^= 0x01;
        let r = verify_timestamp_response(
            &mut environment(),
            &offline(),
            &request,
            &response,
            &mut NoFetcher,
        )
        .await;
        assert!(
            matches!(
                r,
                Err(Error::Cms(certval_cms::Error::Certval(
                    certval::Error::PathValidation(
                        certval::PathValidationStatus::SignatureVerificationFailure
                    )
                )))
            ),
            "{authority}: {r:?}"
        );
    }
}
