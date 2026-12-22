//! Timestamp requests: building a `TimeStampReq`, and checking a `TimeStampResp` against the
//! request it answers. Offline unless noted. A response is made by wrapping the token from DoD's
//! InstallRoot stream (see `timestamp.rs`) in a granted `TimeStampResp`, and a request to match it
//! is made from that token's imprint.

use std::sync::Arc;

use const_oid::db::rfc5912::ID_SHA_384;
use der::{
    asn1::{Int, ObjectIdentifier},
    Decode, Encode,
};
use sha2::{Digest, Sha384};
use x509_tsp::{TimeStampReq, TspVersion, TstInfo};

use certval::{
    CertFile, CertVector, CertificationPathSettings, NoFetcher, PkiEnvironment, TaSource,
};
use certval_cms::CmsEnvironment;
use certval_tsp::{
    timestamp_token_attribute, token_from_attribute_value, verify_signer_timestamp,
    verify_timestamp_response, Error, Nonce, TimestampRequest, DEFAULT_IMPRINT_ALGORITHM,
    DEFAULT_NONCE_LEN,
};
use cms::signed_data::SignerInfo;

const SIGNER_INFO: &[u8] = include_bytes!("examples/jitc_member0_signer_info.der");
const SECTIGO_ROOT: &[u8] = include_bytes!("examples/Sectigo_Public_Time_Stamping_Root_R46.der");

/// A certval-cms environment trusting `roots`.
fn environment(roots: &[&[u8]]) -> CmsEnvironment {
    let mut tas = TaSource::new();
    for (i, der) in roots.iter().enumerate() {
        tas.push(CertFile {
            filename: format!("anchor {i}"),
            bytes: der.to_vec(),
        });
    }
    tas.initialize().expect("the anchors load");
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(tas));
    let mut env = CmsEnvironment::new();
    env.set_pki_environment(Arc::new(pe));
    env
}

/// A `PkiEnvironment` with certval's software hash providers, to hash a request's data.
fn hashing() -> PkiEnvironment {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe
}

/// SHA-384, with absent parameters.
fn sha384() -> x509_cert::spki::AlgorithmIdentifier<der::asn1::Any> {
    x509_cert::spki::AlgorithmIdentifier {
        oid: ID_SHA_384,
        parameters: None,
    }
}

/// Settings that leave revocation unchecked, so a test needs no network.
fn offline() -> CertificationPathSettings {
    let mut settings = CertificationPathSettings::new();
    settings.set_check_revocation_status(false);
    settings
}

/// The `TSTInfo` of DoD's token, read through a verification so it is known to be the real one.
async fn fixture_tst_info() -> TstInfo {
    let si = SignerInfo::from_der(SIGNER_INFO).expect("the fixture is a SignerInfo");
    let mut env = environment(&[SECTIGO_ROOT]);
    verify_signer_timestamp(&mut env, &offline(), &si, None, &mut NoFetcher)
        .await
        .expect("the timestamp verifies")
        .expect("the member is timestamped")
        .tst_info
}

/// A granted `TimeStampResp` around DoD's token, DER encoded.
fn granted_response() -> Vec<u8> {
    let si = SignerInfo::from_der(SIGNER_INFO).expect("the fixture is a SignerInfo");
    let token = token_from_attribute_value(&timestamp_token_attribute(&si).unwrap())
        .unwrap()
        .to_der()
        .unwrap();
    // PKIStatusInfo ::= SEQUENCE { status INTEGER 0 (granted) }
    let mut body = vec![0x30, 0x03, 0x02, 0x01, 0x00];
    body.extend_from_slice(&token);
    let mut resp = vec![0x30, 0x82, (body.len() >> 8) as u8, body.len() as u8];
    resp.extend_from_slice(&body);
    resp
}

/// The nonce DoD's token carries, if any, as a request would have sent it.
fn nonce_of(tst_info: &TstInfo) -> Nonce {
    match &tst_info.nonce {
        Some(nonce) => Nonce::Provided(nonce.clone()),
        None => Nonce::Omitted,
    }
}

/// A request matching DoD's token: its imprint, and its nonce when it has one.
async fn matching_request() -> TimestampRequest {
    let tst_info = fixture_tst_info().await;
    let nonce = nonce_of(&tst_info);
    TimestampRequest::for_imprint(tst_info.message_imprint, nonce).unwrap()
}

#[test]
fn a_request_encodes_the_imprint_a_nonce_and_cert_req() {
    let data = b"some data to timestamp";
    let request = TimestampRequest::new(&hashing(), sha384(), data, Nonce::default()).unwrap();
    let decoded = TimeStampReq::from_der(&request.to_der().unwrap()).unwrap();

    assert_eq!(TspVersion::V1, decoded.version);
    assert_eq!(ID_SHA_384, decoded.message_imprint.hash_algorithm.oid);
    assert_eq!(None, decoded.message_imprint.hash_algorithm.parameters);
    assert_eq!(
        Sha384::digest(data).as_slice(),
        decoded.message_imprint.hashed_message.as_bytes()
    );
    assert!(decoded.cert_req);
    assert_eq!(None, decoded.req_policy);

    let nonce = decoded.nonce.expect("a nonce by default");
    let first = nonce.as_bytes()[0];
    assert!((0x40..=0x7F).contains(&first), "nonce begins {first:#x}");
    assert_eq!(DEFAULT_NONCE_LEN, nonce.as_bytes().len());
    assert_eq!(Some(&nonce), request.freshness().nonce.as_ref());
}

#[test]
fn each_request_gets_its_own_nonce() {
    let a = TimestampRequest::new(
        &hashing(),
        DEFAULT_IMPRINT_ALGORITHM,
        b"x",
        Nonce::default(),
    )
    .unwrap();
    let b = TimestampRequest::new(
        &hashing(),
        DEFAULT_IMPRINT_ALGORITHM,
        b"x",
        Nonce::default(),
    )
    .unwrap();
    assert_ne!(a.time_stamp_req().nonce, b.time_stamp_req().nonce);
}

#[test]
fn a_random_nonce_has_the_length_asked_for() {
    for len in [1, 8, 20] {
        let request = TimestampRequest::new(
            &hashing(),
            DEFAULT_IMPRINT_ALGORITHM,
            b"x",
            Nonce::Random(len),
        )
        .unwrap();
        assert_eq!(
            len,
            request
                .time_stamp_req()
                .nonce
                .as_ref()
                .unwrap()
                .as_bytes()
                .len()
        );
    }
    assert!(matches!(
        TimestampRequest::new(
            &hashing(),
            DEFAULT_IMPRINT_ALGORITHM,
            b"x",
            Nonce::Random(0)
        ),
        Err(Error::NonceLength)
    ));
}

/// The nonce sent and the nonce the response must echo are the same, whichever way it was chosen.
#[test]
fn the_request_and_its_freshness_carry_the_same_nonce() {
    let nonce = Int::new(&[0x01, 0x02, 0x03]).unwrap();
    let request = TimestampRequest::new(
        &hashing(),
        DEFAULT_IMPRINT_ALGORITHM,
        b"x",
        Nonce::Provided(nonce.clone()),
    )
    .unwrap();
    assert_eq!(Some(&nonce), request.time_stamp_req().nonce.as_ref());
    assert_eq!(Some(&nonce), request.freshness().nonce.as_ref());

    let request =
        TimestampRequest::new(&hashing(), DEFAULT_IMPRINT_ALGORITHM, b"x", Nonce::Omitted).unwrap();
    assert_eq!(None, request.time_stamp_req().nonce);
    assert_eq!(None, request.freshness().nonce);

    let request = TimestampRequest::new(
        &hashing(),
        DEFAULT_IMPRINT_ALGORITHM,
        b"x",
        Nonce::default(),
    )
    .unwrap();
    assert_eq!(request.time_stamp_req().nonce, request.freshness().nonce);
}

/// A request read back from DER is the request that was written, and holds its response to the
/// same nonce.
#[test]
fn a_request_reads_back_from_der() {
    let policy = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37623.99.1");
    let written = TimestampRequest::new(&hashing(), sha384(), b"x", Nonce::default())
        .unwrap()
        .with_policy(policy);
    let read = TimestampRequest::from_der(&written.to_der().unwrap()).unwrap();
    assert_eq!(written.time_stamp_req(), read.time_stamp_req());
    assert_eq!(written.freshness().nonce, read.freshness().nonce);
    assert_eq!(None, read.freshness().max_age);

    let omitted = TimestampRequest::new(&hashing(), sha384(), b"x", Nonce::Omitted).unwrap();
    let read = TimestampRequest::from_der(&omitted.to_der().unwrap()).unwrap();
    assert_eq!(None, read.freshness().nonce);

    assert!(TimestampRequest::from_der(&[0x30, 0x00]).is_err());
}

/// A response checked against a request read back from DER verifies as it would against the
/// original.
#[tokio::test]
async fn a_response_verifies_against_a_request_read_from_der() {
    let request = matching_request().await;
    let read = TimestampRequest::from_der(&request.to_der().unwrap()).unwrap();
    let mut env = environment(&[SECTIGO_ROOT]);
    verify_timestamp_response(
        &mut env,
        &offline(),
        &read,
        &granted_response(),
        &mut NoFetcher,
    )
    .await
    .expect("the response verifies");
}

#[test]
fn a_policy_and_cert_req_are_carried() {
    let policy = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37623.99.1");
    let request = TimestampRequest::new(
        &hashing(),
        DEFAULT_IMPRINT_ALGORITHM,
        b"x",
        Nonce::default(),
    )
    .unwrap()
    .with_policy(policy)
    .with_cert_req(false);
    let decoded = TimeStampReq::from_der(&request.to_der().unwrap()).unwrap();
    assert_eq!(Some(policy), decoded.req_policy);
    assert!(!decoded.cert_req);
}

/// An algorithm the environment's hash providers do not compute is refused. Here none is
/// registered at all.
#[test]
fn an_algorithm_the_environment_cannot_compute_is_refused() {
    assert!(matches!(
        TimestampRequest::new(
            &PkiEnvironment::new(),
            DEFAULT_IMPRINT_ALGORITHM,
            b"x",
            Nonce::default()
        ),
        Err(Error::ImprintAlgorithm(oid)) if oid == DEFAULT_IMPRINT_ALGORITHM.oid
    ));
}

/// The algorithm goes into the request as given: NULL parameters stay NULL.
#[test]
fn the_algorithm_identifier_is_sent_as_given() {
    let mut algorithm = DEFAULT_IMPRINT_ALGORITHM;
    algorithm.parameters = Some(der::asn1::Any::null());
    let request =
        TimestampRequest::new(&hashing(), algorithm.clone(), b"x", Nonce::default()).unwrap();
    let decoded = TimeStampReq::from_der(&request.to_der().unwrap()).unwrap();
    assert_eq!(algorithm, decoded.message_imprint.hash_algorithm);
}

#[tokio::test]
async fn a_response_to_its_request_verifies() {
    let request = matching_request().await;
    let mut env = environment(&[SECTIGO_ROOT]);
    let verified = verify_timestamp_response(
        &mut env,
        &offline(),
        &request,
        &granted_response(),
        &mut NoFetcher,
    )
    .await
    .expect("the response verifies");
    // 2025-02-03T16:06:01Z, as in `timestamp.rs`.
    assert_eq!(
        1_738_598_761,
        verified.gen_time.to_unix_duration().as_secs()
    );
    // The token comes back, to be stored with the data.
    assert_eq!(
        verified.tst_info,
        TstInfo::from_der(
            verified
                .token
                .content
                .decode_as::<cms::signed_data::SignedData>()
                .unwrap()
                .encap_content_info
                .econtent
                .unwrap()
                .value()
        )
        .unwrap()
    );
}

/// A response that does not echo the request's nonce is not an answer to it, however good the
/// token is otherwise.
#[tokio::test]
async fn a_response_without_the_requests_nonce_is_refused() {
    let tst_info = fixture_tst_info().await;
    let request = TimestampRequest::for_imprint(
        tst_info.message_imprint,
        Nonce::Provided(Int::new(&[0x55; 8]).unwrap()),
    )
    .unwrap();
    let mut env = environment(&[SECTIGO_ROOT]);
    let r = verify_timestamp_response(
        &mut env,
        &offline(),
        &request,
        &granted_response(),
        &mut NoFetcher,
    )
    .await;
    assert!(matches!(r, Err(Error::NonceMismatch)), "{r:?}");
}

#[tokio::test]
async fn a_response_under_another_policy_is_refused() {
    let request = matching_request()
        .await
        .with_policy(ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37623.99.1"));
    let mut env = environment(&[SECTIGO_ROOT]);
    let r = verify_timestamp_response(
        &mut env,
        &offline(),
        &request,
        &granted_response(),
        &mut NoFetcher,
    )
    .await;
    assert!(matches!(r, Err(Error::PolicyMismatch(_))), "{r:?}");
}

#[tokio::test]
async fn a_response_over_other_data_is_refused() {
    let request = TimestampRequest::new(
        &hashing(),
        DEFAULT_IMPRINT_ALGORITHM,
        b"other data",
        Nonce::Omitted,
    )
    .unwrap();
    let mut env = environment(&[SECTIGO_ROOT]);
    let r = verify_timestamp_response(
        &mut env,
        &offline(),
        &request,
        &granted_response(),
        &mut NoFetcher,
    )
    .await;
    assert!(matches!(r, Err(Error::ImprintMismatch)), "{r:?}");
}

#[tokio::test]
async fn a_rejected_response_is_refused() {
    // PKIStatusInfo { status 2 (rejection) }, no token.
    let rejected = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02];
    let request = TimestampRequest::new(
        &hashing(),
        DEFAULT_IMPRINT_ALGORITHM,
        b"x",
        Nonce::default(),
    )
    .unwrap();
    let mut env = environment(&[SECTIGO_ROOT]);
    let r =
        verify_timestamp_response(&mut env, &offline(), &request, &rejected, &mut NoFetcher).await;
    assert!(matches!(r, Err(Error::NotGranted(2))), "{r:?}");
}

/// A real request to Sectigo's public timestamp authority, verified against its root. Reaches the
/// network.
#[cfg(feature = "remote")]
#[tokio::test]
async fn a_request_to_sectigo_verifies() {
    let request = TimestampRequest::new(
        &hashing(),
        DEFAULT_IMPRINT_ALGORITHM,
        b"certval-tsp request test",
        Nonce::default(),
    )
    .unwrap();
    let mut env = environment(&[SECTIGO_ROOT]);
    let settings = offline();
    let mut fetcher = certval::HttpCertificateFetcher::new(&settings);
    let tsa = certval_tsp::TimestampAuthority::new(
        reqwest::Client::new(),
        "http://timestamp.sectigo.com",
    );
    let verified = tsa
        .request_and_verify(&request, &mut env, &settings, &mut fetcher)
        .await
        .expect("Sectigo's response verifies");
    assert_eq!(request.time_stamp_req().nonce, verified.tst_info.nonce);
}
