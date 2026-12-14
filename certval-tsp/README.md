# certval-tsp

RFC 3161 timestamp verification for [certval](https://github.com/carl-wallace/rust-pki).

A timestamp token is a timestamp authority's signed statement that some data, such as a CMS
signature, existed at a given time. This crate verifies a token before that time is believed: the
token's `messageImprint` covers the data it is presented with, its `genTime` is not in the future,
its signature verifies, a signing-certificate attribute names the certificate that verified it, and
that certificate chains to a trust anchor with `id-kp-timeStamping` asserted across the path.

The reference time is the time of interest in the caller's `CertificationPathSettings`: the current
time unless the caller sets it from a trusted clock. The authority is validated as of that time,
not as of `genTime`, since `genTime` is what the token asserts. A requester checking a response it
has just received can also pass a `Freshness`, a maximum age and the nonce its request carried.

- `verify_timestamp` verifies a token over any data.
- `verify_timestamp_imprint` verifies a token against an imprint the caller computed, so large data
  need not be held in memory: hash it as it streams, with the algorithm `imprint_algorithm` reads
  from the token.
- `verify_signer_timestamp` verifies the `id-aa-timeStampToken` attribute of a CMS `SignerInfo`
  over that signer's signature, accepting the attribute as RFC 3161 defines it or as the whole
  `TimeStampResp`, as DoD InstallRoot streams store it.

Signature verification and path validation are done by [certval-cms] and certval in a
`CmsEnvironment` the caller supplies, through certval-cms's dynamic validation: certificates the
token carries are added to the environment's certificate source, and missing issuers are retrieved
with the caller's `CertificateFetcher`. Revocation is checked as the caller's
`CertificationPathSettings` direct. With the `remote` feature, certval retrieves revocation
information over the network as those settings allow. The ASN.1 types come from RustCrypto's
[`x509-tsp`](https://crates.io/crates/x509-tsp).

The application chooses which algorithms certval's software verifies. Many timestamp authorities
sign with RSA, which is this crate's `rsa` feature.

[certval-cms]: https://crates.io/crates/certval-cms
