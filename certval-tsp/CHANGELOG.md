# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.

## [0.1.0-rc.1] - Unreleased

- `verify_timestamp`, `verify_timestamp_imprint` and `verify_signer_timestamp` verify an RFC 3161
  timestamp token over data, over an imprint the caller computed, or from a CMS `SignerInfo`. The
  signature and the authority's path are checked by certval-cms and certval, as of the settings'
  time of interest.
- `TimestampRequest` builds or reads a timestamp request, and `verify_timestamp_response` checks the
  response to it.
- `remote` feature, off by default: `TimestampAuthority` sends a request over HTTP with a client the
  caller supplies.
- `rustcrypto` feature, on by default: certval's software hashing and ECDSA verification. Without it,
  both come from the providers in the `PkiEnvironment`.
- `rsa` and `pqc` features, off by default, add certval's software verification of RSA, and of
  ML-DSA and SLH-DSA.
