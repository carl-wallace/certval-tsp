//! Requesting a timestamp: building a `TimeStampReq` and, with the `remote` feature, sending it to
//! an authority over HTTP. The `TimeStampResp` that answers it is checked in `verify`.

use core::time::Duration;

use const_oid::db::rfc5912::ID_SHA_256;
use der::{
    asn1::{Any, Int, ObjectIdentifier, OctetString},
    Decode, Encode,
};
use x509_cert::spki::AlgorithmIdentifier;
use x509_tsp::{MessageImprint, TimeStampReq, TspVersion};

use certval::PkiEnvironment;
#[cfg(feature = "remote")]
use certval::{CertificateFetcher, CertificationPathSettings};
#[cfg(feature = "remote")]
use certval_cms::CmsEnvironment;

use crate::verify::digest;
#[cfg(feature = "remote")]
use crate::{verify_timestamp_response, VerifiedTimestamp};
use crate::{Error, Freshness};

/// SHA-256 with absent parameters, the imprint algorithm to use when nothing calls for another.
pub const DEFAULT_IMPRINT_ALGORITHM: AlgorithmIdentifier<Any> = AlgorithmIdentifier {
    oid: ID_SHA_256,
    parameters: None,
};

/// The length, in bytes, of the nonce [`Nonce::default`] generates.
pub const DEFAULT_NONCE_LEN: usize = 16;

/// The largest `TimeStampResp` [`TimestampAuthority::request`] reads: 1 MiB, the size certval allows an
/// OCSP response, which has the same shape (one signed structure and the certificates that come
/// with it). Hash-based signatures set the size: an SLH-DSA-SHA2-256f token is about 51 KB and each
/// certificate signed with it another 50 KB, so 64 KiB would not hold the token and its authority's
/// certificate. This holds that token with about 19 certificates, and any ML-DSA token with far
/// more.
#[cfg(feature = "remote")]
#[cfg_attr(docsrs, doc(cfg(feature = "remote")))]
pub const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// How long a [`TimestampAuthority`] waits for each exchange unless told otherwise.
#[cfg(feature = "remote")]
#[cfg_attr(docsrs, doc(cfg(feature = "remote")))]
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// A random nonce of `len` bytes from the operating system's generator, the first kept in
/// `0x40..=0x7F` so the INTEGER is positive and minimally encoded as it stands. That costs two bits
/// of the first byte.
fn random_nonce(len: usize) -> Result<Int, Error> {
    if len == 0 {
        return Err(Error::NonceLength);
    }
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    bytes[0] = (bytes[0] & 0x3F) | 0x40;
    Ok(Int::new(&bytes)?)
}

/// The nonce a [`TimestampRequest`] carries, chosen when it is built.
///
/// A nonce is how a requester knows a response answers this request and is not one replayed from
/// an earlier exchange (RFC 3161, section 2.4.1). Without one, a response is fresh only by its
/// `genTime`, so consider [`TimestampRequest::with_max_age`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Nonce {
    /// This many bytes from the operating system's random number generator. Not zero.
    Random(usize),
    /// The caller's own.
    Provided(Int),
    /// None at all.
    Omitted,
}

impl Default for Nonce {
    /// [`DEFAULT_NONCE_LEN`] random bytes.
    fn default() -> Self {
        Nonce::Random(DEFAULT_NONCE_LEN)
    }
}

impl Nonce {
    /// The INTEGER to send, generating it for [`Nonce::Random`].
    fn resolve(self) -> Result<Option<Int>, Error> {
        match self {
            Nonce::Random(len) => random_nonce(len).map(Some),
            Nonce::Provided(nonce) => Ok(Some(nonce)),
            Nonce::Omitted => Ok(None),
        }
    }
}

/// A timestamp request, and what the response to it must satisfy.
///
/// Holding the two together is what makes the response check sound: the nonce and imprint a
/// response is checked against are the ones the request carried, not ones the caller restates.
///
/// A new request carries the [`Nonce`] it was built with, and asks for the authority's certificate
/// (`certReq`), since verifying the token needs it and an environment kept for path validation
/// rarely holds it.
#[derive(Clone, Debug)]
pub struct TimestampRequest {
    request: TimeStampReq,
    freshness: Freshness,
}

impl TimestampRequest {
    /// A request for a timestamp over `data`, hashed here under `algorithm` by `pe`'s hash
    /// providers, so any algorithm the application registered a provider for can be used:
    /// [`DEFAULT_IMPRINT_ALGORITHM`] (SHA-256) unless a policy calls for another, such as SHA-384
    /// under CNSA 2.0. One no provider computes is [`Error::ImprintAlgorithm`]. `algorithm` goes
    /// into the request as given, parameters included.
    pub fn new(
        pe: &PkiEnvironment,
        algorithm: AlgorithmIdentifier<Any>,
        data: &[u8],
        nonce: Nonce,
    ) -> Result<Self, Error> {
        let digest = digest(pe, &algorithm, data)?;
        Self::for_imprint(
            MessageImprint {
                hash_algorithm: algorithm,
                hashed_message: OctetString::new(digest)?,
            },
            nonce,
        )
    }

    /// A request for a timestamp over an imprint the caller computed, so the data need not be in
    /// memory. The imprint, its algorithm included, is the caller's choice and is sent as given.
    pub fn for_imprint(imprint: MessageImprint, nonce: Nonce) -> Result<Self, Error> {
        let nonce = nonce.resolve()?;
        Ok(TimestampRequest {
            request: TimeStampReq {
                version: TspVersion::V1,
                message_imprint: imprint,
                req_policy: None,
                nonce: nonce.clone(),
                cert_req: true,
                extensions: None,
            },
            freshness: Freshness {
                max_age: None,
                nonce,
            },
        })
    }

    /// Asks the authority to timestamp under `policy`. The response's `TSTInfo` must then name
    /// the same policy.
    pub fn with_policy(mut self, policy: ObjectIdentifier) -> Self {
        self.request.req_policy = Some(policy);
        self
    }

    /// Refuses a response whose `genTime` is older than `max_age` before the reference time.
    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.freshness.max_age = Some(max_age);
        self
    }

    /// Whether the authority is asked to include its certificate in the token. On by default.
    pub fn with_cert_req(mut self, cert_req: bool) -> Self {
        self.request.cert_req = cert_req;
        self
    }

    /// The `TimeStampReq`.
    pub fn time_stamp_req(&self) -> &TimeStampReq {
        &self.request
    }

    /// What the response must satisfy: the nonce this request carries, and any maximum age.
    pub fn freshness(&self) -> &Freshness {
        &self.freshness
    }

    /// The `TimeStampReq`, DER encoded, as it is sent.
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        Ok(self.request.to_der()?)
    }

    /// A request read back from its DER encoding, such as a saved `.tsq` file, so a response to it
    /// can be checked with [`verify_timestamp_response`](crate::verify_timestamp_response). The
    /// response is then held to the request's imprint, its nonce if it carried one, and its policy
    /// if it named one. No maximum age is set; [`with_max_age`](Self::with_max_age) adds one.
    pub fn from_der(bytes: &[u8]) -> Result<Self, Error> {
        let request = TimeStampReq::from_der(bytes)?;
        let freshness = Freshness {
            max_age: None,
            nonce: request.nonce.clone(),
        };
        Ok(TimestampRequest { request, freshness })
    }
}

/// A timestamp authority reached over HTTP (RFC 3161, section 3.4): where requests go and how. Built
/// once and used for every request to that authority.
///
/// The `reqwest::Client` is the caller's, and decides what the TLS connection to the authority
/// trusts and whether it goes through a proxy: `certval_stores_core::get_reqwest_client` builds
/// one trusting chosen stores. Each request is bounded by this type's timeout,
/// [`DEFAULT_TIMEOUT`] unless [`with_timeout`](Self::with_timeout) sets another, which overrides
/// any timeout the client carries: a client's timeout cannot be read, and one built with
/// `reqwest::Client::new()` has none, so this is what guarantees a request does not wait forever.
#[cfg(feature = "remote")]
#[cfg_attr(docsrs, doc(cfg(feature = "remote")))]
#[derive(Clone, Debug)]
pub struct TimestampAuthority {
    client: reqwest::Client,
    url: String,
    timeout: Duration,
}

#[cfg(feature = "remote")]
#[cfg_attr(docsrs, doc(cfg(feature = "remote")))]
impl TimestampAuthority {
    /// The authority at `url`, reached with `client`, waiting at most [`DEFAULT_TIMEOUT`].
    pub fn new(client: reqwest::Client, url: impl Into<String>) -> Self {
        TimestampAuthority {
            client,
            url: url.into(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Waits at most `timeout` for each exchange, in place of [`DEFAULT_TIMEOUT`].
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The URL requests are POSTed to.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Sends `request` and returns the authority's `TimeStampResp`, DER encoded and not yet
    /// checked: pass it to [`verify_timestamp_response`], or keep it as it is (a `.tsr` file, by
    /// RFC 3161, section 3.2). A non-success HTTP status is [`Error::HttpStatus`], and a response
    /// over [`MAX_RESPONSE_BYTES`] is refused as it is read.
    pub async fn request(&self, request: &TimestampRequest) -> Result<Vec<u8>, Error> {
        let response = self
            .client
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/timestamp-query")
            .body(request.to_der()?)
            .timeout(self.timeout)
            .send()
            .await
            .map_err(|e| Error::Network(e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::HttpStatus(status.as_u16()));
        }
        certval::read_capped_body(response, MAX_RESPONSE_BYTES, &self.url)
            .await
            .map_err(|e| Error::Network(e.to_string()))
    }

    /// Sends `request` and verifies the response: [`request`](Self::request), then
    /// [`verify_timestamp_response`]. The verified token is in the result, to be stored with the
    /// data it covers.
    pub async fn request_and_verify<F: CertificateFetcher>(
        &self,
        request: &TimestampRequest,
        env: &mut CmsEnvironment,
        settings: &CertificationPathSettings,
        fetcher: &mut F,
    ) -> Result<VerifiedTimestamp, Error> {
        let response = self.request(request).await?;
        verify_timestamp_response(env, settings, request, &response, fetcher).await
    }
}
