# certval-tsp

RFC 3161 timestamp requests and verification for [certval](https://github.com/carl-wallace/rust-pki).

A timestamp token is a timestamp authority's (TSA) signed statement that some data, such as a CMS
signature, existed at a given time. This crate verifies a token before that time is believed: the
token's `messageImprint` covers the data it is presented with, its `genTime` is not in the future,
its signature verifies, a signing-certificate attribute names the certificate that verified it, and
that certificate has `id-kp-timeStamping` as its only extended key usage and chains to a trust
anchor. An extended key usage in a CA's certificate constrains the path only when the caller's
settings say so, with `set_extended_key_usage_path`.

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
  `TimeStampResp`, as DoD InstallRoot streams store it. Only the first timestamp is processed when a
  signer carries more than one.

To obtain a timestamp, build a `TimestampRequest` using the data to timestamp or a digest of it.
The request will contain a nonce from the operating system's random number generator unless the caller
supplies one or asks for none, and will ask for the TSA's certificate. `verify_timestamp_response` checks
the resulting `TimeStampResp`. The token is verified as described above using the request's digest,
nonce and policy, if present. With the `remote` feature, a `TimestampAuthority` POSTs the request to an
authority using a `reqwest::Client` the caller supplies. The client establishes what the connection trusts.
Its `request` method returns the response and `request_and_verify` sends and verifies in one call. The
verified token is returned, to be stored with the data it covers.

Signature verification and path validation are done by [certval-cms] and certval in a
`CmsEnvironment` the caller supplies, through certval-cms's dynamic validation: once the token's
signature has verified, the CA certificates it carries that are on a path from a trust anchor to the
authority are added to the environment's certificate source, and missing issuers are retrieved with
the caller's `CertificateFetcher`. Revocation is checked as the caller's
`CertificationPathSettings` direct. With the `remote` feature, certval retrieves revocation
information over the network as those settings allow. The ASN.1 types come from RustCrypto's
[`x509-tsp`](https://crates.io/crates/x509-tsp).

The application chooses which algorithms certval's software verifies. Hashing and ECDSA are the
`rustcrypto` feature, which is on by default. Many timestamp authorities sign with RSA, which is the
`rsa` feature. The `pqc` feature adds ML-DSA and SLH-DSA.

An application can use its own providers instead, such as a FIPS module, by registering them on the
`PkiEnvironment`. Use `default-features = false`, here and for certval, to leave certval's software
out, or register the providers before calling `populate_5280_pki_environment`, since the first
provider to recognize an algorithm is the one used. The SHA-1 hash in an older signing-certificate
attribute, which identifies the authority's certificate, is computed in software only if no provider
computes SHA-1.

[certval-cms]: https://crates.io/crates/certval-cms
