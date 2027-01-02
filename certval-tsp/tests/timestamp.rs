//! Verifies a real timestamp from a DoD InstallRoot stream: the first member of `JITC.ir4`, whose
//! token Sectigo issued in its `TimeStampResp` form. Offline unless noted: the token carries the
//! authority's intermediates, nothing is fetched, and revocation is not checked.

use std::sync::Arc;

use certval::TimeOfInterest;
use certval::{
    CertFile, CertVector, CertificationPathSettings, NoFetcher, PkiEnvironment, TaSource,
};
use certval_cms::CmsEnvironment;
use certval_tsp::{
    check_timestamping_eku, check_tsa_name, imprint_algorithm, timestamp_token_attribute,
    token_from_attribute_value, verify_signer_timestamp, verify_timestamp,
    verify_timestamp_imprint, Error, Freshness,
};
use cms::signed_data::SignerInfo;
use der::Decode;
use std::time::Duration;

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

/// Settings that leave revocation unchecked, so a test needs no network.
fn offline() -> CertificationPathSettings {
    let mut settings = CertificationPathSettings::new();
    settings.set_check_revocation_status(false);
    settings
}

fn signer_info() -> SignerInfo {
    SignerInfo::from_der(SIGNER_INFO).expect("the fixture is a SignerInfo")
}

#[tokio::test]
async fn a_dod_member_timestamp_verifies() {
    let mut env = environment(&[SECTIGO_ROOT]);
    let verified =
        verify_signer_timestamp(&mut env, &offline(), &signer_info(), None, &mut NoFetcher)
            .await
            .expect("the timestamp verifies")
            .expect("the member is timestamped");
    // 2025-02-03T16:06:01Z
    assert_eq!(
        1_738_598_761,
        verified.gen_time.to_unix_duration().as_secs()
    );
}

/// With only an application's own hash provider registered, as with a FIPS module, the token verifies
/// and the provider computes both the imprint and the SHA-1 hash that identifies the authority's certificate.
#[tokio::test]
async fn hashing_goes_to_the_registered_provider() {
    use const_oid::db::rfc5912::{ID_SHA_1, ID_SHA_256, ID_SHA_384, ID_SHA_512};
    use sha2::Digest;
    use std::sync::Mutex;

    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    let provider = move |_: &PkiEnvironment,
                         algorithm: &x509_cert::spki::AlgorithmIdentifierOwned,
                         data: &[u8]|
          -> certval::Result<Vec<u8>> {
        log.lock().unwrap().push((algorithm.oid, data.to_vec()));
        match algorithm.oid {
            ID_SHA_1 => Ok(sha1::Sha1::digest(data).to_vec()),
            ID_SHA_256 => Ok(sha2::Sha256::digest(data).to_vec()),
            ID_SHA_384 => Ok(sha2::Sha384::digest(data).to_vec()),
            ID_SHA_512 => Ok(sha2::Sha512::digest(data).to_vec()),
            _ => Err(certval::Error::Unrecognized),
        }
    };

    let mut tas = TaSource::new();
    tas.push(CertFile {
        filename: "anchor".to_string(),
        bytes: SECTIGO_ROOT.to_vec(),
    });
    tas.initialize().expect("the anchor loads");
    // Not populate_5280_pki_environment, which registers certval's software hashing.
    let mut pe = PkiEnvironment::default();
    pe.add_validate_path_callback(certval::validate_path_rfc5280);
    pe.add_calculate_hash_callback(provider);
    pe.add_verify_signature_message_callback(certval::verify_signature_message_rust_crypto);
    pe.add_trust_anchor_source(Box::new(tas));
    let mut env = CmsEnvironment::new();
    env.set_pki_environment(Arc::new(pe));

    let si = signer_info();
    let verified = verify_signer_timestamp(&mut env, &offline(), &si, None, &mut NoFetcher)
        .await
        .expect("the timestamp verifies")
        .expect("the member is timestamped");
    let authority = der::Encode::to_der(&verified.authority).unwrap();
    let asked = asked.lock().unwrap();
    assert!(asked.contains(&(ID_SHA_256, si.signature.as_bytes().to_vec())));
    assert!(asked.contains(&(ID_SHA_1, authority)));
}

#[tokio::test]
async fn a_token_over_other_data_is_refused() {
    let si = signer_info();
    let token = token_from_attribute_value(&timestamp_token_attribute(&si).unwrap()).unwrap();
    let mut env = environment(&[SECTIGO_ROOT]);
    let err = verify_timestamp(
        &mut env,
        &offline(),
        &token,
        b"some other signature",
        None,
        &mut NoFetcher,
    )
    .await
    .expect_err("the imprint covers the member's signature, not this");
    assert!(matches!(err, Error::ImprintMismatch), "{err}");
}

#[tokio::test]
async fn an_authority_outside_the_anchors_is_refused() {
    let mut env = environment(&[]);
    let err = verify_signer_timestamp(&mut env, &offline(), &signer_info(), None, &mut NoFetcher)
        .await
        .expect_err("no anchor for Sectigo");
    assert!(matches!(err, Error::Cms(_)), "{err}");
}

/// Revocation is checked by default, and with nothing stapled and nothing fetched it cannot be
/// determined, so the token is refused. Without `remote` only: with it, certval fetches revocation
/// status under its own settings, whatever certificate fetcher is passed.
#[cfg(not(feature = "remote"))]
#[tokio::test]
async fn revocation_is_checked_unless_turned_off() {
    let mut env = environment(&[SECTIGO_ROOT]);
    let err = verify_signer_timestamp(
        &mut env,
        &CertificationPathSettings::new(),
        &signer_info(),
        None,
        &mut NoFetcher,
    )
    .await
    .expect_err("revocation undetermined");
    assert!(
        err.to_string().contains("RevocationStatusNotDetermined"),
        "{err}"
    );
}

/// With certval's `remote`, the authority's revocation status is fetched from Sectigo. Reaches the
/// network.
#[cfg(feature = "remote")]
#[tokio::test]
async fn revocation_is_fetched_with_remote() {
    let mut env = environment(&[SECTIGO_ROOT]);
    let settings = CertificationPathSettings::new();
    let mut fetcher = certval::HttpCertificateFetcher::new(&settings);
    verify_signer_timestamp(&mut env, &settings, &signer_info(), None, &mut fetcher)
        .await
        .expect("the timestamp verifies with its revocation status fetched")
        .expect("the member is timestamped");
}

/// The reference time is the settings' time of interest. As of 2025-01-01 the token's genTime,
/// 2025-02-03, is in the future.
#[tokio::test]
async fn the_reference_time_is_the_time_of_interest() {
    let mut env = environment(&[SECTIGO_ROOT]);
    let mut settings = offline();
    settings.set_time_of_interest(TimeOfInterest::from_unix_secs(1_735_689_600).unwrap());
    let err = verify_signer_timestamp(&mut env, &settings, &signer_info(), None, &mut NoFetcher)
        .await
        .expect_err("genTime is after the reference time");
    assert!(matches!(err, Error::InFuture(_)), "{err}");
}

#[tokio::test]
async fn a_disabled_time_of_interest_is_refused() {
    let mut env = environment(&[SECTIGO_ROOT]);
    let mut settings = offline();
    settings.set_time_of_interest(TimeOfInterest::disabled());
    let err = verify_signer_timestamp(&mut env, &settings, &signer_info(), None, &mut NoFetcher)
        .await
        .expect_err("no reference time");
    assert!(matches!(err, Error::NoReferenceTime), "{err}");
}

/// A requester's freshness checks: the stored token is far older than a day, and carries no
/// nonce.
#[tokio::test]
async fn freshness_refuses_an_old_token_and_a_missing_nonce() {
    let mut env = environment(&[SECTIGO_ROOT]);
    let day = Freshness {
        max_age: Some(Duration::from_secs(86_400)),
        nonce: None,
    };
    let err = verify_signer_timestamp(
        &mut env,
        &offline(),
        &signer_info(),
        Some(&day),
        &mut NoFetcher,
    )
    .await
    .expect_err("too old");
    assert!(matches!(err, Error::TooOld(_)), "{err}");

    let nonce = Freshness {
        max_age: None,
        nonce: Some(der::asn1::Int::new(&[42]).unwrap()),
    };
    let err = verify_signer_timestamp(
        &mut env,
        &offline(),
        &signer_info(),
        Some(&nonce),
        &mut NoFetcher,
    )
    .await
    .expect_err("no nonce");
    assert!(matches!(err, Error::NonceMismatch), "{err}");
}

/// The same token verified against an imprint computed outside certval-tsp, as a caller hashing
/// streaming data would: the right digest verifies; a wrong digest, or the right digest under
/// another algorithm's name, is refused.
#[tokio::test]
async fn a_token_verifies_against_a_caller_computed_imprint() {
    use der::asn1::OctetString;
    use sha2::Digest;
    let si = signer_info();
    let token = token_from_attribute_value(&timestamp_token_attribute(&si).unwrap()).unwrap();
    let algorithm = imprint_algorithm(&token).unwrap();
    assert_eq!(algorithm.oid, const_oid::db::rfc5912::ID_SHA_256);
    let digest = sha2::Sha256::digest(si.signature.as_bytes()).to_vec();
    let imprint = |oid, digest: &[u8]| x509_tsp::MessageImprint {
        hash_algorithm: x509_cert::spki::AlgorithmIdentifier {
            oid,
            parameters: None,
        },
        hashed_message: OctetString::new(digest).unwrap(),
    };

    let mut env = environment(&[SECTIGO_ROOT]);
    let verified = verify_timestamp_imprint(
        &mut env,
        &offline(),
        &token,
        &imprint(algorithm.oid, &digest),
        None,
        &mut NoFetcher,
    )
    .await
    .expect("the caller's imprint matches");
    assert_eq!(
        1_738_598_761,
        verified.gen_time.to_unix_duration().as_secs()
    );

    let mut other = digest.clone();
    other[0] ^= 1;
    for wrong in [
        imprint(algorithm.oid, &other),
        imprint(const_oid::db::rfc5912::ID_SHA_384, &digest),
    ] {
        let err =
            verify_timestamp_imprint(&mut env, &offline(), &token, &wrong, None, &mut NoFetcher)
                .await
                .expect_err("not the token's imprint");
        assert!(matches!(err, Error::ImprintMismatch), "{err}");
    }
}

/// The certificates the token carries, by common name.
fn carried(cn: &str) -> x509_cert::Certificate {
    let si = signer_info();
    let token = token_from_attribute_value(&timestamp_token_attribute(&si).unwrap()).unwrap();
    let sd: cms::signed_data::SignedData = token.content.decode_as().unwrap();
    sd.certificates
        .unwrap()
        .0
        .into_vec()
        .into_iter()
        .find_map(|c| match c {
            cms::cert::CertificateChoices::Certificate(c)
                if c.tbs_certificate().subject().to_string().contains(cn) =>
            {
                Some(c)
            }
            _ => None,
        })
        .unwrap()
}

/// Sectigo's signer certificate has id-kp-timeStamping alone, critical. Its CA and root carry the
/// same purpose non-critically, which RFC 3161 does not allow of an authority's own certificate.
#[test]
fn the_authority_certificate_needs_a_critical_timestamping_eku() {
    check_timestamping_eku(&carried("Signer R35")).expect("RFC 3161 section 2.3");
    let err = check_timestamping_eku(&carried("CA R36")).expect_err("not critical");
    assert!(matches!(err, Error::TimestampingEku(_)), "{err}");
}

/// Sectigo's tokens name their authority in `tsa`. It names the signer certificate and not the CA
/// above it; a token without the field has nothing to check.
#[test]
fn the_tsa_field_names_the_authority_certificate() {
    let si = signer_info();
    let token = token_from_attribute_value(&timestamp_token_attribute(&si).unwrap()).unwrap();
    let sd: cms::signed_data::SignedData = token.content.decode_as().unwrap();
    let tst_info =
        x509_tsp::TstInfo::from_der(sd.encap_content_info.econtent.unwrap().value()).unwrap();
    let tsa = tst_info.tsa.as_ref().expect("Sectigo's tokens carry tsa");

    check_tsa_name(Some(tsa), &carried("Signer R35")).expect("names the signer");
    let err = check_tsa_name(Some(tsa), &carried("CA R36")).expect_err("not the CA");
    assert!(matches!(err, Error::TsaNameMismatch), "{err}");
    check_tsa_name(None, &carried("CA R36")).expect("nothing to check");
}

/// A `TimeStampResp` attribute value around DoD's real token, with `status_info` as its encoded
/// `PKIStatusInfo` contents (the bytes inside its SEQUENCE).
fn response_with_status(status_info: &[u8]) -> der::asn1::Any {
    use der::Encode;
    let si = signer_info();
    let token = token_from_attribute_value(&timestamp_token_attribute(&si).unwrap())
        .unwrap()
        .to_der()
        .unwrap();
    let mut status = vec![0x30, status_info.len() as u8];
    status.extend_from_slice(status_info);
    let mut body = status;
    body.extend_from_slice(&token);
    let mut resp = vec![0x30, 0x82, (body.len() >> 8) as u8, body.len() as u8];
    resp.extend_from_slice(&body);
    der::asn1::Any::from_der(&resp).unwrap()
}

/// RFC 3161, section 2.4.2: a client MUST generate an error for a status value it does not
/// understand. 0 to 5 are defined; 6 is a later CMP value and 7 is undefined.
#[test]
fn an_unknown_status_is_refused() {
    assert!(token_from_attribute_value(&response_with_status(&[0x02, 0x01, 0x00])).is_ok());
    for status in [6u8, 7] {
        let r = token_from_attribute_value(&response_with_status(&[0x02, 0x01, status]));
        assert!(r.is_err(), "status {status} was accepted");
    }
}

#[test]
fn a_signer_without_a_timestamp_has_no_token() {
    let mut si = signer_info();
    si.unsigned_attrs = None;
    assert!(timestamp_token_attribute(&si).is_none());
}
