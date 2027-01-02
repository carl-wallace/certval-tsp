#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms, unused_qualifications)]

mod error;
pub mod ess;
mod request;
mod verify;

pub use error::Error;
pub use request::{Nonce, TimestampRequest, DEFAULT_IMPRINT_ALGORITHM, DEFAULT_NONCE_LEN};
#[cfg(feature = "remote")]
#[cfg_attr(docsrs, doc(cfg(feature = "remote")))]
pub use request::{TimestampAuthority, DEFAULT_TIMEOUT, MAX_RESPONSE_BYTES};
pub use verify::{
    check_timestamping_eku, check_tsa_name, imprint_algorithm, timestamp_token_attribute,
    token_from_attribute_value, verify_signer_timestamp, verify_timestamp,
    verify_timestamp_imprint, verify_timestamp_response, Freshness, VerifiedTimestamp,
    MAX_CLOCK_SKEW_SECS,
};
