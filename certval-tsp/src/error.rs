//! Why a timestamp did not verify.

use core::fmt;

use der::asn1::ObjectIdentifier;
use x509_tsp::GeneralizedTimeNanos;

/// Why a timestamp did not verify.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The attribute value or token did not decode as a timestamp.
    NotATimestamp(der::Error),
    /// A `TimeStampResp` whose status is neither granted nor granted with modifications; the
    /// value is the `PKIStatus`.
    NotGranted(u8),
    /// A `TimeStampResp` that carries no token.
    NoToken,
    /// The token's `SignedData` encapsulates no content.
    NoTstInfo,
    /// The token's content type is not `id-ct-TSTInfo`.
    NotTstInfo(ObjectIdentifier),
    /// The `messageImprint` uses a digest algorithm other than SHA-256, SHA-384 or SHA-512.
    ImprintAlgorithm(ObjectIdentifier),
    /// The `messageImprint` is not the digest of the data: the token is about something else.
    ImprintMismatch,
    /// `genTime` is in the future, beyond the allowed clock skew.
    InFuture(GeneralizedTimeNanos),
    /// `genTime` is older than the caller's maximum age.
    TooOld(GeneralizedTimeNanos),
    /// The token does not carry the nonce the caller expected.
    NonceMismatch,
    /// The settings' time of interest is disabled, so there is no reference time to check
    /// `genTime` against or to validate the authority at.
    NoReferenceTime,
    /// The token's signature or its authority's path did not verify.
    Cms(certval_cms::Error),
    /// The token has other than one signer.
    SignerCount(usize),
    /// The token's signer has neither a signing-certificate nor a signing-certificate-v2 attribute.
    NoSigningCertificate,
    /// The signing-certificate attribute does not name the certificate that verified the token.
    SigningCertificateMismatch,
    /// The authority's certificate does not meet RFC 3161, section 2.3: one extended key usage
    /// extension, critical, with `id-kp-timeStamping` as its only purpose. The text says which.
    TimestampingEku(&'static str),
    /// The `TSTInfo`'s `tsa` field names none of the authority certificate's names.
    TsaNameMismatch,
    /// A structure did not encode or decode.
    Der(der::Error),
}

impl From<der::Error> for Error {
    fn from(e: der::Error) -> Self {
        Error::Der(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotATimestamp(e) => write!(f, "not a timestamp token: {e}"),
            Error::NotGranted(status) => {
                write!(f, "the TimeStampResp's status is {status}, not granted")
            }
            Error::NoToken => f.write_str("the TimeStampResp carries no timeStampToken"),
            Error::NoTstInfo => f.write_str("the timestamp token encapsulates no TSTInfo"),
            Error::NotTstInfo(oid) => {
                write!(f, "the timestamp token's content type is {oid}, not id-ct-TSTInfo")
            }
            Error::ImprintAlgorithm(oid) => {
                write!(f, "the timestamp's messageImprint uses unsupported digest {oid}")
            }
            Error::ImprintMismatch => f.write_str(
                "the timestamp's messageImprint is not the digest of the data it was presented with",
            ),
            Error::InFuture(t) => write!(f, "the timestamp's genTime {t:?} is in the future"),
            Error::TooOld(t) => write!(f, "the timestamp's genTime {t:?} is older than allowed"),
            Error::NonceMismatch => {
                f.write_str("the timestamp does not carry the nonce the request did")
            }
            Error::NoReferenceTime => f.write_str(
                "the time of interest is disabled, so there is no reference time for the timestamp",
            ),
            Error::Cms(e) => write!(f, "the timestamp token did not verify: {e}"),
            Error::SignerCount(n) => write!(f, "the timestamp token has {n} signers, not one"),
            Error::NoSigningCertificate => f.write_str(
                "the timestamp token's signer has no signing-certificate attribute",
            ),
            Error::SigningCertificateMismatch => f.write_str(
                "the timestamp token's signing-certificate attribute does not name its authority's certificate",
            ),
            Error::TimestampingEku(why) => {
                write!(f, "the timestamp authority's certificate: {why}")
            }
            Error::TsaNameMismatch => f.write_str(
                "the timestamp's tsa field is not one of its authority certificate's names",
            ),
            Error::Der(e) => write!(f, "an encoding error: {e}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Error::NotATimestamp(e) | Error::Der(e) => Some(e),
            Error::Cms(e) => Some(e),
            _ => None,
        }
    }
}
