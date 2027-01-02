//! The ESS signing-certificate check, against the authority certificates carried in the first
//! `JITC.ir4` member's token, whose signing-certificate attribute names the Sectigo signer
//! certificate.

use certval::PkiEnvironment;
use certval_tsp::ess::check_signing_certificate;
use certval_tsp::Error;
use cms::cert::CertificateChoices;
use cms::signed_data::{SignedAttributes, SignedData, SignerInfo};
use const_oid::db::rfc5911::ID_AA_SIGNING_CERTIFICATE;
use der::Decode;
use x509_cert::Certificate;

const SIGNER_INFO: &[u8] = include_bytes!("examples/jitc_member0_signer_info.der");

/// The token signer's signed attributes and the certificates the token carries.
fn token_parts() -> (SignedAttributes, Vec<Certificate>) {
    let si = SignerInfo::from_der(SIGNER_INFO).unwrap();
    let value = certval_tsp::timestamp_token_attribute(&si).unwrap();
    let token = certval_tsp::token_from_attribute_value(&value).unwrap();
    let sd: SignedData = token.content.decode_as().unwrap();
    let attrs = sd
        .signer_infos
        .0
        .iter()
        .next()
        .unwrap()
        .signed_attrs
        .clone()
        .unwrap();
    let certs = sd
        .certificates
        .unwrap()
        .0
        .into_vec()
        .into_iter()
        .filter_map(|c| match c {
            CertificateChoices::Certificate(c) => Some(c),
            _ => None,
        })
        .collect();
    (attrs, certs)
}

/// certval's software, which computes no SHA-1 without `sha1_sig`.
fn software() -> PkiEnvironment {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe
}

fn by_cn<'a>(certs: &'a [Certificate], cn: &str) -> &'a Certificate {
    certs
        .iter()
        .find(|c| c.tbs_certificate().subject().to_string().contains(cn))
        .unwrap()
}

#[test]
fn the_attribute_names_the_signer_certificate() {
    let (attrs, certs) = token_parts();
    let signer = by_cn(&certs, "Signer R35");
    check_signing_certificate(&software(), Some(&attrs), signer).expect("names the signer");
}

#[test]
fn another_certificate_is_refused() {
    let (attrs, certs) = token_parts();
    let root = by_cn(&certs, "Root R46");
    let err =
        check_signing_certificate(&software(), Some(&attrs), root).expect_err("not the signer");
    assert!(matches!(err, Error::SigningCertificateMismatch), "{err}");
}

#[test]
fn a_token_without_the_attribute_is_refused() {
    let (attrs, certs) = token_parts();
    let without: Vec<_> = attrs
        .iter()
        .filter(|a| a.oid != ID_AA_SIGNING_CERTIFICATE)
        .cloned()
        .collect();
    let without = SignedAttributes::try_from(without).unwrap();
    let err = check_signing_certificate(&software(), Some(&without), by_cn(&certs, "Signer R35"))
        .expect_err("absent");
    assert!(matches!(err, Error::NoSigningCertificate), "{err}");
    let err = check_signing_certificate(&software(), None, by_cn(&certs, "Signer R35"))
        .expect_err("no signed attributes");
    assert!(matches!(err, Error::NoSigningCertificate), "{err}");
}
