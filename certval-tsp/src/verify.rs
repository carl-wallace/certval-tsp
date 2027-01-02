//! Verifying a timestamp token: one kept with the data it covers, such as a CMS signer's
//! `id-aa-timeStampToken` attribute, or one in the `TimeStampResp` answering a request.

use core::time::Duration;

use cms::{content_info::ContentInfo, signed_data::SignerInfo};
use const_oid::db::{
    rfc3161::{ID_AA_TIME_STAMP_TOKEN, ID_CT_TST_INFO},
    rfc5280::{ID_CE_EXT_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME, ID_KP_TIME_STAMPING},
};
use der::{
    asn1::{Any, Int, ObjectIdentifier},
    Decode,
};
use x509_cert::{
    ext::pkix::{name::GeneralName, SubjectAltName},
    spki::AlgorithmIdentifier,
    Certificate,
};
use x509_tsp::{GeneralizedTimeNanos, MessageImprint, TimeStampResp, TimeStampToken, TstInfo};

use certval::{CertificateFetcher, CertificationPathSettings, ObjectIdentifierSet, PkiEnvironment};
use certval_cms::{CmsEnvironment, SignerPolicy};

use crate::{Error, TimestampRequest};

/// Allowance for clock skew between a timestamp authority and this host, when confirming that a
/// token does not claim a time in the future.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// What a requester checks of a response it has just received (RFC 3161, section 2.2): that it is
/// recent, or that it echoes the nonce sent in the request. A token kept from an earlier request,
/// such as one stored in a CMS signer's unsigned attributes, has neither to check, and is verified
/// with no `Freshness` at all.
#[derive(Clone, Debug, Default)]
pub struct Freshness {
    /// The oldest `genTime` accepted, as an age before the reference time.
    pub max_age: Option<Duration>,
    /// The nonce the request carried, which the token must carry too (RFC 3161, section 2.4.2).
    pub nonce: Option<Int>,
}

/// A timestamp token, verified.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct VerifiedTimestamp {
    /// `TSTInfo.genTime`: the time the authority states the data existed.
    pub gen_time: GeneralizedTimeNanos,
    /// The whole `TSTInfo`, for its policy, serial number, accuracy and the rest.
    pub tst_info: TstInfo,
    /// The certificate of the authority that signed the token.
    pub authority: Certificate,
    /// The token itself, to be stored with the data it covers: in a CMS signer's
    /// `id-aa-timeStampToken` attribute, for instance.
    pub token: TimeStampToken,
}

/// `data`'s digest under `algorithm`, computed by `pe`'s hash providers, so the algorithms available
/// are the ones the application registered: certval's software, a FIPS module, hardware. One no
/// provider computes is [`Error::ImprintAlgorithm`]; any other failure is the provider's.
pub(crate) fn digest(
    pe: &PkiEnvironment,
    algorithm: &AlgorithmIdentifier<Any>,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    pe.calculate_hash(pe, algorithm, data).map_err(|e| match e {
        certval::Error::Unrecognized => Error::ImprintAlgorithm(algorithm.oid),
        e => Error::Cms(certval_cms::Error::Certval(e)),
    })
}

/// Refuse a token whose imprint is not `digest` under `algorithm`.
fn check_imprint(
    tst_info: &TstInfo,
    algorithm: ObjectIdentifier,
    digest: &[u8],
) -> Result<(), Error> {
    let imprint = &tst_info.message_imprint;
    if imprint.hash_algorithm.oid != algorithm || imprint.hashed_message.as_bytes() != digest {
        return Err(Error::ImprintMismatch);
    }
    Ok(())
}

/// Everything after the imprint: the times, the signature, the authority's certificate and path.
/// The imprint is checked first by both callers, so a token that is plainly not about the data is
/// refused without reaching the network, as is one claiming a time not yet reached.
async fn verify_checked_imprint<F: CertificateFetcher>(
    env: &mut CmsEnvironment,
    settings: &CertificationPathSettings,
    token: &TimeStampToken,
    tst_info: TstInfo,
    freshness: Option<&Freshness>,
    fetcher: &mut F,
) -> Result<VerifiedTimestamp, Error> {
    let mut extensions = tst_info.extensions.iter().flat_map(|exts| exts.iter());
    if let Some(ext) = extensions.find(|ext| ext.critical) {
        return Err(Error::CriticalExtension(ext.extn_id));
    }

    let reference = settings.get_time_of_interest();
    if reference.is_disabled() {
        return Err(Error::NoReferenceTime);
    }
    let reference = reference.as_unix_secs();
    let gen_time = tst_info.gen_time;
    let generated = gen_time.to_unix_duration().as_secs();
    if generated > reference.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(Error::InFuture(gen_time));
    }
    if let Some(freshness) = freshness {
        if let Some(max_age) = freshness.max_age {
            if generated < reference.saturating_sub(max_age.as_secs()) {
                return Err(Error::TooOld(gen_time));
            }
        }
        if let Some(nonce) = &freshness.nonce {
            if tst_info.nonce.as_ref() != Some(nonce) {
                return Err(Error::NonceMismatch);
            }
        }
    }

    let mut settings = settings.clone();
    let mut ekus = ObjectIdentifierSet::new();
    ekus.insert(ID_KP_TIME_STAMPING);
    settings.set_extended_key_usage_from_oid_set(ekus);

    let verified = env
        .verify_signed_data_async(
            token,
            None,
            Some(&settings),
            SignerPolicy::AllMustVerify,
            fetcher,
        )
        .await
        .map_err(Error::Cms)?;
    if verified.content_type != ID_CT_TST_INFO {
        return Err(Error::NotTstInfo(verified.content_type));
    }
    let [signer] = &verified.verified_signers[..] else {
        return Err(Error::SignerCount(verified.verified_signers.len()));
    };
    let pe = env
        .pki_environment()
        .ok_or(Error::Cms(certval_cms::Error::NoPkiEnvironment))?;
    crate::ess::check_signing_certificate(
        pe,
        signer.signed_attributes.as_ref(),
        &signer.certificate,
    )?;
    check_timestamping_eku(&signer.certificate)?;
    check_tsa_name(tst_info.tsa.as_ref(), &signer.certificate)?;

    Ok(VerifiedTimestamp {
        gen_time,
        tst_info,
        authority: signer.certificate.clone(),
        token: token.clone(),
    })
}

/// The `TSTInfo` a token encapsulates, decoded without verifying anything.
fn unverified_tst_info(token: &TimeStampToken) -> Result<TstInfo, Error> {
    let sd: cms::signed_data::SignedData =
        token.content.decode_as().map_err(Error::NotATimestamp)?;
    let econtent = sd.encap_content_info.econtent.ok_or(Error::NoTstInfo)?;
    TstInfo::from_der(econtent.value()).map_err(Error::NotATimestamp)
}

/// The token in a `TimeStampResp` whose status is granted or granted with modifications. Any other
/// status is refused, whatever failInfo holds (see [`token_from_attribute_value`]).
fn token_from_response(response: TimeStampResp<'_>) -> Result<TimeStampToken, Error> {
    use x509_tsp::cmpv2::status::PkiStatus;
    match response.status.status {
        PkiStatus::Accepted | PkiStatus::GrantedWithMods => {}
        status => return Err(Error::NotGranted(status as u8)),
    }
    response.time_stamp_token.ok_or(Error::NoToken)
}

/// Verify a timestamp token over `data`, returning what it establishes.
///
/// `data` is hashed with the algorithm the token's imprint names. To verify a token without holding
/// the data in memory, hash it as it streams, with the algorithm [`imprint_algorithm`] reports, and
/// use [`verify_timestamp_imprint`]; this function is that, with the hashing done here.
///
/// Verified, in this order:
///
/// 1. the token's `messageImprint` is the digest of `data`, computed by `env`'s `PkiEnvironment`
///    under the algorithm the imprint names, which must be one its hash providers compute;
/// 2. the `TSTInfo` has no critical extension, since none is processed here; any others are in the
///    returned `tst_info`;
/// 3. `genTime` is not in the future, beyond [`MAX_CLOCK_SKEW_SECS`], and, with `freshness`, is
///    recent enough and the token carries the expected nonce;
/// 4. the token's signature verifies, with exactly one signer, by certval-cms;
/// 5. a signing-certificate attribute names the certificate that verified it
///    ([`ess::check_signing_certificate`](crate::ess::check_signing_certificate));
/// 6. that certificate has one extended key usage extension, critical, whose only purpose is
///    `id-kp-timeStamping` ([`check_timestamping_eku`]);
/// 7. the `TSTInfo`'s `tsa` field, when present, is one of that certificate's names
///    ([`check_tsa_name`]); and
/// 8. the authority's certificate chains to a trust anchor in `env`'s `PkiEnvironment`, as of the
///    reference time.
///
/// The reference time is `settings`' time of interest: the "local trusted time reference" of RFC
/// 3161, section 2.2. Unset, certval makes it the current time; a caller with a trusted clock sets
/// it. A disabled time of interest is refused, since there is nothing to check `genTime` against.
/// The authority is validated as of the reference time and not as of `genTime`: `genTime` is what
/// the token asserts, so validating the authority as of its own assertion would assume what is to
/// be shown.
///
/// The path is validated under a copy of `settings` in which certval-tsp requires
/// `id-kp-timeStamping` of the authority's certificate; everything else, revocation checking
/// included, is as the caller set it. An extended key usage in a CA's certificate constrains the
/// path only when the settings say so, with `set_extended_key_usage_path`: RFC 5280 gives it no
/// such meaning.
///
/// Building goes through certval-cms's dynamic validation: once the token's signature has verified,
/// the CA certificates it carries that are on a path from a trust anchor to the authority are added
/// to `env`'s certificate source, and issuers it lacks are retrieved with `fetcher` (certval's
/// `NoFetcher` retrieves nothing). So `env` is changed, and must hold the only reference to its
/// `PkiEnvironment`; an environment kept for timestamp authorities accumulates their
/// intermediates.
pub async fn verify_timestamp<F: CertificateFetcher>(
    env: &mut CmsEnvironment,
    settings: &CertificationPathSettings,
    token: &TimeStampToken,
    data: &[u8],
    freshness: Option<&Freshness>,
    fetcher: &mut F,
) -> Result<VerifiedTimestamp, Error> {
    let tst_info = unverified_tst_info(token)?;
    let algorithm = &tst_info.message_imprint.hash_algorithm;
    let pe = env
        .pki_environment()
        .ok_or(Error::Cms(certval_cms::Error::NoPkiEnvironment))?;
    let digest = digest(pe, algorithm, data)?;
    check_imprint(&tst_info, algorithm.oid, &digest)?;
    verify_checked_imprint(env, settings, token, tst_info, freshness, fetcher).await
}

/// Verify a timestamp token against an imprint the caller computed, so the data need not be in
/// memory: hash it as it streams, with the algorithm [`imprint_algorithm`] reports, and pass the
/// result as `expected`. The token's imprint must name the same algorithm and carry the same
/// digest. Only the algorithms' OIDs are compared: a digest algorithm's parameters, usually absent
/// or NULL, do not change the digest. The algorithm is the caller's choice and is not checked
/// against any list. Otherwise as [`verify_timestamp`].
pub async fn verify_timestamp_imprint<F: CertificateFetcher>(
    env: &mut CmsEnvironment,
    settings: &CertificationPathSettings,
    token: &TimeStampToken,
    expected: &MessageImprint,
    freshness: Option<&Freshness>,
    fetcher: &mut F,
) -> Result<VerifiedTimestamp, Error> {
    let tst_info = unverified_tst_info(token)?;
    let algorithm = tst_info.message_imprint.hash_algorithm.oid;
    if expected.hash_algorithm.oid != algorithm {
        return Err(Error::ImprintMismatch);
    }
    check_imprint(&tst_info, algorithm, expected.hashed_message.as_bytes())?;
    verify_checked_imprint(env, settings, token, tst_info, freshness, fetcher).await
}

/// The algorithm a token's imprint was computed with, read without verifying anything, so a caller
/// can hash streaming data to match before [`verify_timestamp_imprint`]. Believing it is safe:
/// the imprint is checked against whatever the caller computes, and a token naming a different
/// algorithm is refused there. Hashing with it is the caller's choice: a caller that should not
/// accept the algorithm, such as SHA-1, should refuse it before hashing.
pub fn imprint_algorithm(token: &TimeStampToken) -> Result<AlgorithmIdentifier<Any>, Error> {
    Ok(unverified_tst_info(token)?.message_imprint.hash_algorithm)
}

/// Verify the timestamp on a CMS signer: a token in `si`'s `id-aa-timeStampToken` attribute whose
/// imprint covers `si`'s signature. [`None`] when `si` carries no such attribute; whether that is
/// acceptable is the caller's decision. Otherwise as [`verify_timestamp`].
///
/// When `si` carries more than one timestamp, only the first is processed.
pub async fn verify_signer_timestamp<F: CertificateFetcher>(
    env: &mut CmsEnvironment,
    settings: &CertificationPathSettings,
    si: &SignerInfo,
    freshness: Option<&Freshness>,
    fetcher: &mut F,
) -> Result<Option<VerifiedTimestamp>, Error> {
    let Some(value) = timestamp_token_attribute(si) else {
        return Ok(None);
    };
    let token = token_from_attribute_value(&value)?;
    verify_timestamp(
        env,
        settings,
        &token,
        si.signature.as_bytes(),
        freshness,
        fetcher,
    )
    .await
    .map(Some)
}

/// Confirm that a timestamp authority's certificate has exactly one extended key usage extension,
/// that it is critical, and that its only purpose is `id-kp-timeStamping` (RFC 3161, section 2.3).
///
/// This is required of the authority's own certificate only. The CAs above it are held to RFC 5280,
/// which does not apply their extended key usages to the certificates beneath them.
pub fn check_timestamping_eku(cert: &Certificate) -> Result<(), Error> {
    let tbs = cert.tbs_certificate();
    let ekus: Vec<_> = tbs
        .extensions()
        .iter()
        .flat_map(|exts| exts.iter())
        .filter(|ext| ext.extn_id == ID_CE_EXT_KEY_USAGE)
        .collect();
    let [ext] = ekus[..] else {
        return Err(Error::TimestampingEku(
            "not exactly one extended key usage extension",
        ));
    };
    if !ext.critical {
        return Err(Error::TimestampingEku(
            "its extended key usage extension is not critical",
        ));
    }
    let purposes = x509_cert::ext::pkix::ExtendedKeyUsage::from_der(ext.extn_value.as_bytes())?;
    if purposes.0 != [ID_KP_TIME_STAMPING] {
        return Err(Error::TimestampingEku(
            "its extended key usage is not id-kp-timeStamping alone",
        ));
    }
    Ok(())
}

/// Confirm that a `TSTInfo`'s `tsa` field, when present, names the authority's certificate: it
/// "MUST correspond to one of the subject names included in the certificate that is to be used to
/// verify the token" (RFC 3161, section 2.4.2). Those names are the subject and the subject
/// alternative names. Directory names are compared as certval compares names, ignoring case and
/// repeated whitespace; other kinds of name must be equal.
pub fn check_tsa_name(tsa: Option<&GeneralName>, cert: &Certificate) -> Result<(), Error> {
    let Some(tsa) = tsa else {
        return Ok(());
    };
    let tbs = cert.tbs_certificate();
    let matches = |name: &GeneralName| match (tsa, name) {
        (GeneralName::DirectoryName(a), GeneralName::DirectoryName(b)) => {
            certval::compare_names(a, b)
        }
        (a, b) => a == b,
    };
    if matches(&GeneralName::DirectoryName(tbs.subject().clone())) {
        return Ok(());
    }
    for ext in tbs.extensions().iter().flat_map(|exts| exts.iter()) {
        if ext.extn_id == ID_CE_SUBJECT_ALT_NAME {
            let alt_names = SubjectAltName::from_der(ext.extn_value.as_bytes())?;
            if alt_names.0.iter().any(matches) {
                return Ok(());
            }
        }
    }
    Err(Error::TsaNameMismatch)
}

/// The value of `si`'s `id-aa-timeStampToken` attribute, from whichever attribute set carries it: the
/// first, when there is more than one.
///
/// The unsigned set is where RFC 3161 puts it. The signed set is read too: a token there cannot
/// cover the signature, but its imprint is checked either way, so a misfiled one fails on its own
/// terms.
pub fn timestamp_token_attribute(si: &SignerInfo) -> Option<Any> {
    si.unsigned_attrs
        .iter()
        .flat_map(|attrs| attrs.iter())
        .chain(si.signed_attrs.iter().flat_map(|attrs| attrs.iter()))
        .filter(|attr| attr.oid == ID_AA_TIME_STAMP_TOKEN)
        .find_map(|attr| attr.values.get(0).cloned())
}

/// The timestamp token in an `id-aa-timeStampToken` attribute value, in either shape it is found.
///
/// RFC 3161 defines the value as a `TimeStampToken`, a `ContentInfo`. DoD InstallRoot streams
/// store the whole `TimeStampResp` instead, the `PKIStatusInfo` followed by that token. Both are
/// accepted, the defined one first. A response whose status is neither granted nor granted with
/// modifications is refused, token or not.
///
/// RFC 3161, section 2.4.2, has a client generate an error for status and failInfo values it does
/// not understand. A status outside `PKIStatus` does not decode, and failInfo accompanies only
/// refused statuses, which are refused here whatever failInfo holds.
pub fn token_from_attribute_value(value: &Any) -> Result<TimeStampToken, Error> {
    if let Ok(token) = value.decode_as::<ContentInfo>() {
        return Ok(token);
    }
    let response = value
        .decode_as::<TimeStampResp<'_>>()
        .map_err(Error::NotATimestamp)?;
    token_from_response(response)
}

/// Verify `response`, a DER `TimeStampResp`, as the answer to `request`.
///
/// The response's status must be granted or granted with modifications. Its token is then verified
/// as [`verify_timestamp_imprint`] does, against the imprint the request carried and with the
/// request's [`Freshness`], so the token must echo the request's nonce; and, when the request named
/// a policy, the token must be issued under it.
pub async fn verify_timestamp_response<F: CertificateFetcher>(
    env: &mut CmsEnvironment,
    settings: &CertificationPathSettings,
    request: &TimestampRequest,
    response: &[u8],
    fetcher: &mut F,
) -> Result<VerifiedTimestamp, Error> {
    let response = TimeStampResp::from_der(response).map_err(Error::NotATimestamp)?;
    let token = token_from_response(response)?;
    let verified = verify_timestamp_imprint(
        env,
        settings,
        &token,
        &request.time_stamp_req().message_imprint,
        Some(request.freshness()),
        fetcher,
    )
    .await?;
    if let Some(policy) = request.time_stamp_req().req_policy {
        if verified.tst_info.policy != policy {
            return Err(Error::PolicyMismatch(verified.tst_info.policy));
        }
    }
    Ok(verified)
}
