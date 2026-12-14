# certval-tsp

RFC 3161 timestamp verification for [certval](https://github.com/carl-wallace/rust-pki).

A timestamp token is a timestamp authority's signed statement that some data, such as a CMS
signature, existed at a given time. This crate verifies a token before that time is believed: the
token covers the data it is presented with, its signature verifies, and the authority's
certificate chains to a trust anchor in a certval `PkiEnvironment` the caller supplies. The ASN.1
types come from RustCrypto's [`x509-tsp`](https://crates.io/crates/x509-tsp).

The crate is under construction.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.
