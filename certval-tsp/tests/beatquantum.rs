//! Post-quantum timestamps from an outside authority: BeatQuantum's public TSA
//! (<https://beatquantum.com/tsa>), whose `/cnsa` profile signs with ML-DSA-87 and whose `/eu`
//! profile signs with SLH-DSA-SHA2-256f, both under an SLH-DSA-SHA2-256s root (R3). With the `pqc`
//! feature only.
//!
//! One request to each endpoint was made on 2026-12-22 with `certval ts request --hash sha512` and
//! saved in `examples/beatquantum`: the requests (`.tsq`), the responses (`.tsr`), the data, the R3
//! root and each profile's intermediate and issuing CA from the published chains. The tokens carry
//! only the TSU certificate. The time of interest is pinned to the next day, so the tests do not
//! depend on the TSU certificates' validity (to 2029-08-24) at the time they run. Offline:
//! revocation is not checked (the hierarchy publishes CRLs only, over HTTP).
#![cfg(feature = "pqc")]

use std::sync::Arc;

use der::asn1::Any;
use der::Decode;

use certval::{
    CertFile, CertSource, CertVector, CertificationPathSettings, NoFetcher, PkiEnvironment,
    TaSource, TimeOfInterest,
};
use certval_cms::CmsEnvironment;
use certval_tsp::{
    token_from_attribute_value, verify_timestamp, verify_timestamp_response, TimestampRequest,
};

/// 2026-12-23T00:00:00Z, the day after the responses.
const REFERENCE_TIME: u64 = 1_797_984_000;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/examples/beatquantum/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|e| panic!("examples/beatquantum/{name}: {e}"))
}

/// A certval-cms environment trusting R3, with `profile`'s intermediate and issuing CA as the
/// certificates paths are built from.
fn environment(profile: &str, settings: &CertificationPathSettings) -> CmsEnvironment {
    let mut tas = TaSource::new();
    tas.push(CertFile {
        filename: "BeatQuantum TSA Root CA R3".to_string(),
        bytes: fixture("root-r3.der"),
    });
    tas.initialize().expect("the anchor loads");
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(tas));

    let mut cas = CertSource::default();
    for ca in ["intermediate-ca", "issuing-ca"] {
        cas.push(CertFile {
            filename: format!("{profile}-{ca}"),
            bytes: fixture(&format!("{profile}-{ca}.der")),
        });
    }
    cas.initialize(settings).expect("the CAs load");
    cas.find_all_partial_paths(&pe, settings);
    pe.set_certificate_source(cas);

    let mut env = CmsEnvironment::new();
    env.set_pki_environment(Arc::new(pe));
    env
}

fn settings() -> CertificationPathSettings {
    let mut settings = CertificationPathSettings::new();
    settings.set_check_revocation_status(false);
    settings.set_time_of_interest(TimeOfInterest::from_unix_secs(REFERENCE_TIME).unwrap());
    settings
}

/// Each profile, with its policy and the TSU named in its certificate.
const PROFILES: [(&str, &str, &str); 2] = [
    ("cnsa", "1.3.6.1.4.1.66626.1.1", "CNSA 2.0 TSU 1"),
    ("eu", "1.3.6.1.4.1.66626.1.2", "European TSU 1"),
];

#[tokio::test]
async fn beatquantum_responses_answer_their_requests() {
    for (profile, policy, tsu) in PROFILES {
        let settings = settings();
        let request = TimestampRequest::from_der(&fixture(&format!("{profile}.tsq"))).unwrap();
        let verified = verify_timestamp_response(
            &mut environment(profile, &settings),
            &settings,
            &request,
            &fixture(&format!("{profile}.tsr")),
            &mut NoFetcher,
        )
        .await
        .unwrap_or_else(|e| panic!("{profile}: {e}"));
        assert_eq!(policy, verified.tst_info.policy.to_string(), "{profile}");
        assert!(verified.tst_info.nonce.is_some(), "{profile}");
        assert!(
            verified
                .authority
                .tbs_certificate()
                .subject()
                .to_string()
                .contains(tsu),
            "{profile}"
        );
    }
}

#[tokio::test]
async fn beatquantum_tokens_verify_over_their_data() {
    for (profile, _, _) in PROFILES {
        let settings = settings();
        let response = fixture(&format!("{profile}.tsr"));
        let token = token_from_attribute_value(&Any::from_der(&response).unwrap()).unwrap();
        verify_timestamp(
            &mut environment(profile, &settings),
            &settings,
            &token,
            &fixture("data.txt"),
            None,
            &mut NoFetcher,
        )
        .await
        .unwrap_or_else(|e| panic!("{profile}: {e}"));
    }
}

/// The SLH-DSA-SHA2-256f response is larger than 64 KiB, the limit first chosen for
/// `MAX_RESPONSE_BYTES`, and within the 1 MiB it is.
#[test]
fn the_slh_dsa_response_needs_more_than_64_kib() {
    let len = fixture("eu.tsr").len();
    assert!(len > 64 * 1024, "{len}");
    assert!(len < 1024 * 1024, "{len}");
}

/// Without the profile's CAs, the TSU certificate the token carries leads nowhere: the path needs
/// the published chain.
#[tokio::test]
async fn without_the_chain_there_is_no_path() {
    let settings = settings();
    let mut tas = TaSource::new();
    tas.push(CertFile {
        filename: "BeatQuantum TSA Root CA R3".to_string(),
        bytes: fixture("root-r3.der"),
    });
    tas.initialize().unwrap();
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(tas));
    let mut env = CmsEnvironment::new();
    env.set_pki_environment(Arc::new(pe));
    let request = TimestampRequest::from_der(&fixture("cnsa.tsq")).unwrap();
    let r = verify_timestamp_response(
        &mut env,
        &settings,
        &request,
        &fixture("cnsa.tsr"),
        &mut NoFetcher,
    )
    .await;
    assert!(
        matches!(
            r,
            Err(certval_tsp::Error::Cms(certval_cms::Error::Certval(
                certval::Error::PathValidation(certval::PathValidationStatus::NoPathsFound)
            )))
        ),
        "{r:?}"
    );
}
