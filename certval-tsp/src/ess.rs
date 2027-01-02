//! The ESS signing-certificate attribute (RFC 2634, section 5.4), which RFC 3161 requires of a
//! timestamp token: it names the authority's certificate inside the signed attributes, so that
//! another certificate for the same key cannot be substituted for it.
//!
//! RFC 5816 also allows the signing-certificate-v2 attribute (RFC 5035), which certval-cms checks
//! whenever it is present. This module covers the original, which identifies the certificate by its
//! SHA-1 hash: SHA-1 serves as an identifier here, not as a signature algorithm.

use cms::signed_data::SignedAttributes;
use const_oid::db::rfc5911::{ID_AA_SIGNING_CERTIFICATE, ID_AA_SIGNING_CERTIFICATE_V_2};
use const_oid::db::rfc5912::ID_SHA_1;
use der::asn1::OctetString;
use der::{Decode, Encode, Sequence};
use sha1::{Digest, Sha1};
use x509_cert::ext::pkix::certpolicy::PolicyInformation;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifier;
use x509_cert::Certificate;

use certval::PkiEnvironment;

use crate::Error;

/// ```text
/// IssuerSerial ::= SEQUENCE {
///   issuer       GeneralNames,
///   serialNumber CertificateSerialNumber }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct IssuerSerial {
    /// The issuer's names.
    pub issuer: Vec<GeneralName>,
    /// The certificate's serial number.
    pub serial_number: SerialNumber,
}

impl IssuerSerial {
    /// Whether this names `cert`: its serial number, and its issuer among the directory names.
    pub fn names(&self, cert: &Certificate) -> bool {
        self.serial_number == *cert.tbs_certificate().serial_number()
            && self.issuer.iter().any(|name| match name {
                GeneralName::DirectoryName(issuer) => issuer == cert.tbs_certificate().issuer(),
                _ => false,
            })
    }
}

/// ```text
/// ESSCertID ::= SEQUENCE {
///   certHash     Hash,  -- SHA-1 of the entire certificate
///   issuerSerial IssuerSerial OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EssCertId {
    /// The SHA-1 hash of the certificate's DER encoding.
    pub cert_hash: OctetString,
    /// The certificate's issuer and serial number.
    #[asn1(optional = "true")]
    pub issuer_serial: Option<IssuerSerial>,
}

/// ```text
/// SigningCertificate ::= SEQUENCE {
///   certs    SEQUENCE OF ESSCertID,
///   policies SEQUENCE OF PolicyInformation OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SigningCertificate {
    /// The signer's certificate first, then any others relevant to the signature.
    pub certs: Vec<EssCertId>,
    /// The policies under which the signer's certificate is to be used.
    #[asn1(optional = "true")]
    pub policies: Option<Vec<PolicyInformation>>,
}

/// Confirm that `attrs`, a token signer's signed attributes, name `cert` in a signing-certificate
/// attribute (RFC 3161, section 2.4.2).
///
/// A signing-certificate-v2 attribute (RFC 5816) is preferred when present, and is not checked
/// here: certval-cms checks it during signature verification whenever it is present. Otherwise a
/// signing-certificate attribute must be present, and its first `ESSCertID` must carry the SHA-1
/// hash of `cert` and, when it has one, `cert`'s issuer and serial number. The hash is computed by
/// `pe`'s hash providers, or in software when none of them computes SHA-1.
pub fn check_signing_certificate(
    pe: &PkiEnvironment,
    attrs: Option<&SignedAttributes>,
    cert: &Certificate,
) -> Result<(), Error> {
    let attrs = attrs.ok_or(Error::NoSigningCertificate)?;
    if attrs.iter().any(|a| a.oid == ID_AA_SIGNING_CERTIFICATE_V_2) {
        return Ok(());
    }
    let v1 = attrs
        .iter()
        .find(|a| a.oid == ID_AA_SIGNING_CERTIFICATE)
        .ok_or(Error::NoSigningCertificate)?;
    // An attribute of one value: RFC 2634 gives it no other form.
    let [value] = v1.values.as_slice() else {
        return Err(Error::SigningCertificateMismatch);
    };
    let signing_certificate = SigningCertificate::from_der(&value.to_der()?)?;
    let id = signing_certificate
        .certs
        .first()
        .ok_or(Error::SigningCertificateMismatch)?;
    // SHA-1 is the only hash a v1 ESSCertID can carry, and certval's software computes it only with
    // `sha1_sig`, so software here stands in for a missing provider. A provider's failure is returned.
    let sha1 = AlgorithmIdentifier {
        oid: ID_SHA_1,
        parameters: None,
    };
    let cert_der = cert.to_der()?;
    let hash = match pe.calculate_hash(pe, &sha1, &cert_der) {
        Err(certval::Error::Unrecognized) => Sha1::digest(&cert_der).to_vec(),
        hash => hash.map_err(|e| Error::Cms(certval_cms::Error::Certval(e)))?,
    };
    if id.cert_hash.as_bytes() != hash
        || id.issuer_serial.as_ref().is_some_and(|is| !is.names(cert))
    {
        return Err(Error::SigningCertificateMismatch);
    }
    Ok(())
}
