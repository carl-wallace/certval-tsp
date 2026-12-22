# certval-tsp

RFC 3161 timestamp requests and verification for [certval](https://github.com/carl-wallace/rust-pki).

| Crate | What it is |
|---|---|
| [`certval-tsp`](certval-tsp) | Requests and verifies timestamp tokens, returning the time each establishes. |

The workspace is under construction. A trust store of timestamp authorities is planned as a
second member, so that verifying a token rarely needs to fetch an authority's intermediates.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.
