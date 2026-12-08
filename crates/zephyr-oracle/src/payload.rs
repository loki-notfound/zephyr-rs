//! Canonical oracle signing payload.
//!
//! The C++ reference builds the signed message with a tiny JSON object. Field
//! order, integer formatting, and whitespace are fixed and must not change.

use sha2::{Digest, Sha256};
use zephyr_primitives::hardforks::HF_VERSION_PR_UPDATE;

/// Build the exact byte sequence signed by the oracle for the given fields.
///
/// Before and including the pricing record update hard fork the message carries
/// `moving_average`; from the update onward only `spot` and `timestamp` are
/// signed.
pub(crate) fn canonical_message(
    spot: u64,
    moving_average: u64,
    timestamp: u64,
    hf_version: u8,
) -> String {
    if hf_version <= HF_VERSION_PR_UPDATE {
        format!("{{\"spot\":{spot},\"moving_average\":{moving_average},\"timestamp\":{timestamp}}}")
    } else {
        format!("{{\"spot\":{spot},\"timestamp\":{timestamp}}}")
    }
}

/// SHA-256 digest of a canonical message.
pub(crate) fn canonical_digest(message: &str) -> [u8; 32] {
    Sha256::digest(message.as_bytes()).into()
}
