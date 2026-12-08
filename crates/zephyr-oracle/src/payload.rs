//! Canonical oracle signing payload.
//!
//! The C++ reference builds the signed message with a tiny JSON object. Field
//! order, integer formatting, and whitespace are fixed and must not change.

use sha2::{Digest, Sha256};
use zephyr_primitives::hardforks::HF_VERSION_PR_UPDATE;

/// Build the exact byte sequence signed by the oracle for the given fields.
///
/// Before and including the pricing record update hard fork (HF4) the message
/// carries `moving_average`; from HF5 onward only `spot` and `timestamp` are
/// signed. This is the `hf_version <= HF_VERSION_PR_UPDATE` branch of
/// `pricing_record::verifySignature` in
/// `../reference/zephyr/src/oracle/pricing_record.cpp`, re-verified for
/// `ZR-26`: the inclusive comparison is the C++ boundary, so mainnet heights
/// 294000 to 294999 (HF4) still verify the `moving_average` form.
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

#[cfg(test)]
mod tests {
    use super::*;
    use zephyr_primitives::hardforks::{HF_VERSION_DJED, HF_VERSION_V5};

    /// `ZR-26`: the C++ boundary is `hf_version <= HF_VERSION_PR_UPDATE`.
    #[test]
    fn zr_26_hf4_still_signs_the_moving_average() {
        let with_ma = "{\"spot\":1,\"moving_average\":2,\"timestamp\":3}";
        let without_ma = "{\"spot\":1,\"timestamp\":3}";
        assert_eq!(canonical_message(1, 2, 3, HF_VERSION_DJED), with_ma);
        assert_eq!(canonical_message(1, 2, 3, HF_VERSION_PR_UPDATE), with_ma);
        assert_eq!(canonical_message(1, 2, 3, HF_VERSION_V5), without_ma);
        assert_eq!(canonical_message(1, 2, 3, 11), without_ma);
    }
}
