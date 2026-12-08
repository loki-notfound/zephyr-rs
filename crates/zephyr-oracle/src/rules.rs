//! Hard-fork aware pricing record validation rules.
//!
//! These functions mirror `pricing_record::has_missing_rates`,
//! `pricing_record::has_essential_rates`, and the structural half of
//! `pricing_record::valid` from the C++ reference. Signature verification is
//! handled separately by [`crate::verify`].

use zephyr_primitives::hardforks::{HF_VERSION_DJED, HF_VERSION_PR_UPDATE, HF_VERSION_V5};

use crate::{OracleError, PricingRecord};

/// Maximum allowed difference between the block and pricing record timestamps,
/// in seconds, matching `PRICING_RECORD_VALID_TIME_DIFF_FROM_BLOCK`.
pub const PRICING_RECORD_VALID_TIME_DIFF_FROM_BLOCK: u64 = 120;

/// True when a rate required by `hf_version` is zero.
pub(crate) fn has_missing_rates(record: &PricingRecord, hf_version: u8) -> bool {
    let missing = record.spot == 0
        || record.moving_average == 0
        || record.stable == 0
        || record.stable_ma == 0
        || record.reserve == 0
        || record.reserve_ma == 0;
    if hf_version <= HF_VERSION_DJED {
        missing
    } else if hf_version <= HF_VERSION_PR_UPDATE {
        missing || record.reserve_ratio == 0
    } else if hf_version == HF_VERSION_V5 {
        missing || record.reserve_ratio == 0 || record.reserve_ratio_ma == 0
    } else {
        missing
            || record.reserve_ratio == 0
            || record.reserve_ratio_ma == 0
            || record.yield_price == 0
    }
}

/// True when the essential spot, stable, reserve, and reserve-ratio rates are
/// present.
pub(crate) fn has_essential_rates(record: &PricingRecord, hf_version: u8) -> bool {
    let essential = record.spot != 0 && record.stable != 0 && record.reserve != 0;
    if hf_version <= HF_VERSION_DJED {
        essential
    } else {
        essential && record.reserve_ratio != 0
    }
}

/// Validate the structural rules of a pricing record for a block.
///
/// Signature verification is intentionally left to [`PricingRecord::verify_signature`],
/// matching the split between the C++ `valid` checks and the embedded
/// `verifySignature` call.
pub(crate) fn validate(
    record: &PricingRecord,
    hf_version: u8,
    block_timestamp: u64,
    previous_block_timestamp: u64,
) -> Result<(), OracleError> {
    if hf_version < HF_VERSION_DJED && !record.is_empty() {
        return Err(OracleError::Malformed(
            "pre-Djed block carries a non-empty pricing record".to_owned(),
        ));
    }
    if record.is_empty() {
        return Ok(());
    }
    if has_missing_rates(record, hf_version)
        && (hf_version < HF_VERSION_PR_UPDATE || !has_essential_rates(record, hf_version))
    {
        return Err(OracleError::Malformed(
            "pricing record has missing rates".to_owned(),
        ));
    }
    if record.timestamp > block_timestamp.saturating_add(PRICING_RECORD_VALID_TIME_DIFF_FROM_BLOCK)
    {
        return Err(OracleError::Malformed(
            "pricing record timestamp is too far in the future".to_owned(),
        ));
    }
    if record.timestamp <= previous_block_timestamp {
        return Err(OracleError::Malformed(
            "pricing record timestamp is too old".to_owned(),
        ));
    }
    Ok(())
}
