//! Transaction weight, ported from `cryptonote_format_utils.cpp`.
//!
//! The weight of a transaction is its blob size plus, for a Bulletproof or
//! Bulletproof+ transaction whose aggregate proof covers more than two
//! (padded) outputs, the `get_transaction_weight_clawback` surcharge. The
//! clawback charges an aggregated range proof as if every output carried
//! its own two output proof, so a many output transaction cannot buy block
//! space below its verification cost. Block weight, the median weight
//! windows, and the block reward penalty all build on this value, so the
//! port mirrors the C++ arithmetic and its failure checks one to one:
//!
//! - `get_transaction_weight(tx, blob_size)`: version 1 transactions and
//!   RingCT types without Bulletproofs weigh exactly their blob size,
//! - `rct::n_bulletproof_max_amounts` and `n_bulletproof_plus_max_amounts`:
//!   the padded output count is the sum of `1 << (L.size() - 6)` over every
//!   proof, and zero as soon as one proof has a malformed L/R shape,
//! - `get_transaction_weight_clawback(tx, n_padded_outputs)`:
//!   `(bp_base * n_padded_outputs - bp_size) * 4 / 5`.
//!
//! The proofs are located by walking the raw prunable section with the
//! `serialize_rctsig_prunable` layout, so the weight is available for every
//! Bulletproof RingCT type (3, 4, 5, and 6), including the legacy types
//! whose prunable data this crate otherwise keeps opaque.

use core::fmt;

use crate::codec::{CodecError, Reader};
use crate::rct::RctType;
use crate::types::Transaction;

/// `BULLETPROOF_MAX_OUTPUTS`.
pub const BULLETPROOF_MAX_OUTPUTS: usize = 16;
/// `BULLETPROOF_PLUS_MAX_OUTPUTS`.
pub const BULLETPROOF_PLUS_MAX_OUTPUTS: usize = 16;

/// Size of one serialized `rct::key`.
const KEY_SIZE: usize = 32;
/// `extra_bits` of `n_bulletproof_max_amounts_base`: `log2(max_outputs)`.
const BULLETPROOF_EXTRA_BITS: usize = 4;
/// Minimum L/R size of a proof, `log2(64)` for a single 64 bit range.
const BULLETPROOF_MIN_ROUNDS: usize = 6;

/// A failure of `get_transaction_weight`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeightError {
    /// The RingCT prunable section does not hold the proofs its type
    /// promises, so `serialize_rctsig_prunable` would reject the
    /// transaction.
    Codec(CodecError),
    /// The RingCT type byte is not a known type.
    UnknownRctType(u8),
    /// More outputs than one aggregate proof can cover, the
    /// `"maximum number of outputs is 16 per transaction"` throw of
    /// `get_transaction_weight_clawback`.
    TooManyOutputs {
        /// Number of transaction outputs.
        outputs: usize,
    },
    /// The `"Invalid bulletproof clawback"` throw: the notional proof size
    /// is below the actual proof size.
    InvalidClawback {
        /// Padded output count of the proofs.
        padded_outputs: usize,
    },
    /// The `"Weight overflow"` throw: blob size plus clawback overflows.
    Overflow,
}

impl fmt::Display for WeightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => write!(f, "malformed range proofs: {error}"),
            Self::UnknownRctType(rct_type) => write!(f, "unknown RingCT type {rct_type}"),
            Self::TooManyOutputs { outputs } => write!(
                f,
                "maximum number of outputs is {BULLETPROOF_MAX_OUTPUTS} per transaction, got {outputs}"
            ),
            Self::InvalidClawback { padded_outputs } => write!(
                f,
                "invalid bulletproof clawback for {padded_outputs} padded outputs"
            ),
            Self::Overflow => f.write_str("weight overflow"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for WeightError {}

impl From<CodecError> for WeightError {
    fn from(error: CodecError) -> Self {
        Self::Codec(error)
    }
}

/// `rct::is_rct_bulletproof`: the original Bulletproof RingCT types.
#[must_use]
pub const fn is_rct_bulletproof(rct_type: RctType) -> bool {
    matches!(
        rct_type,
        RctType::Bulletproof | RctType::Bulletproof2 | RctType::Clsag
    )
}

/// `rct::is_rct_bulletproof_plus`.
#[must_use]
pub const fn is_rct_bulletproof_plus(rct_type: RctType) -> bool {
    matches!(rct_type, RctType::BulletproofPlus)
}

/// `get_transaction_weight_clawback(tx, n_padded_outputs)`.
///
/// `plus` selects the Bulletproof+ proof size (six fixed keys instead of
/// nine) and `outputs` is `tx.vout.size()`. The checks run in the C++ order:
/// at most two padded outputs never pays a clawback, before the output
/// count and the notional size are checked.
pub fn transaction_weight_clawback(
    plus: bool,
    outputs: usize,
    padded_outputs: usize,
) -> Result<u64, WeightError> {
    let fixed_keys: u64 = if plus { 6 } else { 9 };
    // Notional size of a 2 output proof, normalized to one output.
    let bp_base = (32 * (fixed_keys + 7 * 2)) / 2;
    if padded_outputs <= 2 {
        return Ok(0);
    }
    let mut nlr: u64 = 0;
    while (1_u64 << nlr) < padded_outputs as u64 {
        nlr += 1;
    }
    nlr += 6;
    let bp_size = 32 * (fixed_keys + 2 * nlr);
    if outputs > BULLETPROOF_MAX_OUTPUTS {
        return Err(WeightError::TooManyOutputs { outputs });
    }
    let notional = bp_base
        .checked_mul(padded_outputs as u64)
        .ok_or(WeightError::Overflow)?;
    if notional < bp_size {
        return Err(WeightError::InvalidClawback { padded_outputs });
    }
    Ok((notional - bp_size) * 4 / 5)
}

/// `n_bulletproof_max_amounts_base`: the outputs one proof with `rounds`
/// L (and R) entries can cover, or zero for a malformed shape.
fn proof_max_amounts(l_size: usize, r_size: usize) -> usize {
    if l_size < BULLETPROOF_MIN_ROUNDS
        || l_size != r_size
        || l_size > BULLETPROOF_MIN_ROUNDS + BULLETPROOF_EXTRA_BITS
    {
        return 0;
    }
    1 << (l_size - BULLETPROOF_MIN_ROUNDS)
}

/// Skip `count` serialized keys.
fn skip_keys(r: &mut Reader<'_>, count: usize) -> Result<(), CodecError> {
    let bytes = count
        .checked_mul(KEY_SIZE)
        .ok_or(CodecError::LengthOverflow)?;
    r.read_bytes(bytes)?;
    Ok(())
}

/// Read a `keyV` length prefix and skip its keys, returning the length.
fn skip_key_vector(r: &mut Reader<'_>) -> Result<usize, CodecError> {
    let count = usize::try_from(r.read_varint()?).map_err(|_| CodecError::LengthOverflow)?;
    skip_keys(r, count)?;
    Ok(count)
}

/// The padded output count of the range proofs in a raw prunable section:
/// `n_bulletproof_max_amounts(rv.p.bulletproofs)` for the Bulletproof types
/// and `n_bulletproof_plus_max_amounts(rv.p.bulletproofs_plus)` for
/// Bulletproof+.
///
/// The proofs are read with the `serialize_rctsig_prunable` layout: a
/// fixed width `uint32_t` proof count for type 3 and a varint count for
/// types 4 to 6, then per proof the fixed keys, the L and R vectors, and
/// (for the original Bulletproof) the trailing `a`, `b`, `t` keys. The
/// serializer's own shape checks (`nbp <= outputs`, non-empty L of the
/// same size as R, and enough capacity for every output) fail the read.
/// Non-Bulletproof types return zero.
pub fn bulletproof_max_amounts(
    rct_type: RctType,
    prunable: &[u8],
    outputs: usize,
) -> Result<usize, WeightError> {
    let plus = is_rct_bulletproof_plus(rct_type);
    if !plus && !is_rct_bulletproof(rct_type) {
        return Ok(0);
    }
    let mut r = Reader::new(prunable);
    let proofs = if rct_type == RctType::Bulletproof {
        r.read_u32()?
    } else {
        u32::try_from(r.read_varint()?).map_err(|_| CodecError::LengthOverflow)?
    } as usize;
    if proofs > outputs {
        return Err(CodecError::LengthOverflow.into());
    }
    let (leading_keys, trailing_keys) = if plus { (6, 0) } else { (6, 3) };
    let mut total = 0_usize;
    let mut malformed = false;
    for _ in 0..proofs {
        skip_keys(&mut r, leading_keys)?;
        let l_size = skip_key_vector(&mut r)?;
        let r_size = skip_key_vector(&mut r)?;
        skip_keys(&mut r, trailing_keys)?;
        if l_size == 0 || l_size != r_size {
            return Err(CodecError::LengthOverflow.into());
        }
        if malformed {
            continue;
        }
        let amounts = proof_max_amounts(l_size, r_size);
        // `CHECK_AND_ASSERT_MES(n2 < UINT32_MAX - n, 0, ...)` and the
        // `n2 == 0` early return both make the whole count zero.
        if amounts == 0 || amounts >= (u32::MAX as usize).saturating_sub(total) {
            malformed = true;
            total = 0;
            continue;
        }
        total += amounts;
    }
    if total < outputs {
        return Err(CodecError::LengthOverflow.into());
    }
    Ok(total)
}

/// `get_transaction_weight(tx, blob_size)`.
///
/// `blob_size` is the size of the transaction blob as received, which is
/// what the C++ node passes for both pool and block transactions.
pub fn transaction_weight(tx: &Transaction, blob_size: usize) -> Result<u64, WeightError> {
    let blob_size = blob_size as u64;
    if tx.prefix.version < 2 {
        return Ok(blob_size);
    }
    let Some(type_byte) = tx.rct_type() else {
        return Ok(blob_size);
    };
    let rct_type =
        RctType::try_from(type_byte).map_err(|_| WeightError::UnknownRctType(type_byte))?;
    let plus = is_rct_bulletproof_plus(rct_type);
    if !plus && !is_rct_bulletproof(rct_type) {
        return Ok(blob_size);
    }
    let outputs = tx.prefix.vout.len();
    let padded_outputs = bulletproof_max_amounts(rct_type, &tx.rct_prunable, outputs)?;
    let clawback = transaction_weight_clawback(plus, outputs, padded_outputs)?;
    blob_size.checked_add(clawback).ok_or(WeightError::Overflow)
}

impl Transaction {
    /// `get_transaction_weight(tx)`: the weight of this transaction for a
    /// blob of `blob_size` bytes. See [`transaction_weight`].
    pub fn weight(&self, blob_size: usize) -> Result<u64, WeightError> {
        transaction_weight(self, blob_size)
    }

    /// `get_transaction_weight(tx)` with the blob size taken from the
    /// canonical serialization, as the C++ helper does when the cached
    /// blob size is not valid.
    pub fn serialized_weight(&self) -> Result<u64, WeightError> {
        transaction_weight(self, self.to_bytes().len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::codec::Writer;
    use crate::types::{TransactionPrefix, TxIn, TxOut, TxOutTarget};

    /// A prunable section with one aggregate proof of `rounds` L and R
    /// entries, laid out for `rct_type`.
    fn prunable(rct_type: RctType, proofs: &[usize]) -> Vec<u8> {
        let mut w = Writer::new();
        if rct_type == RctType::Bulletproof {
            w.write_u32(proofs.len() as u32);
        } else {
            w.write_varint(proofs.len() as u64);
        }
        for &rounds in proofs {
            w.write_bytes(&[0x11; 6 * KEY_SIZE]);
            for _ in 0..2 {
                w.write_varint(rounds as u64);
                w.write_bytes(&vec![0x22; rounds * KEY_SIZE]);
            }
            if rct_type != RctType::BulletproofPlus {
                w.write_bytes(&[0x33; 3 * KEY_SIZE]);
            }
        }
        // CLSAG / MLSAG data and pseudo outputs follow and are ignored.
        w.write_bytes(&[0x44; 96]);
        w.into_bytes()
    }

    fn transaction(rct_type: RctType, outputs: usize, proofs: &[usize]) -> Transaction {
        let prefix = TransactionPrefix {
            version: 2,
            unlock_time: 0,
            vin: vec![TxIn::Gen { height: 1 }],
            vout: (0..outputs)
                .map(|_| TxOut {
                    amount: 0,
                    target: TxOutTarget::TaggedKey {
                        key: [0x55; 32],
                        asset_type: b"ZPH".to_vec(),
                        view_tag: 0,
                    },
                })
                .collect(),
            extra: Vec::new(),
            pricing_record_height: 0,
            amount_burnt: 0,
            amount_minted: 0,
        };
        Transaction {
            prefix,
            signatures: Vec::new(),
            rct_base: vec![rct_type.as_u8()],
            rct_prunable: prunable(rct_type, proofs),
        }
    }

    #[test]
    fn clawback_matches_the_reference_formula() {
        // Bulletproof+: bp_base = 32 * (6 + 14) / 2 = 320.
        assert_eq!(transaction_weight_clawback(true, 2, 2), Ok(0));
        // 4 padded outputs: nlr = 8, bp_size = 32 * (6 + 16) = 704.
        assert_eq!(
            transaction_weight_clawback(true, 3, 4),
            Ok((320 * 4 - 704) * 4 / 5)
        );
        // 16 padded outputs: nlr = 10, bp_size = 32 * (6 + 20) = 832.
        assert_eq!(
            transaction_weight_clawback(true, 16, 16),
            Ok((320 * 16 - 832) * 4 / 5)
        );
        // Bulletproof: bp_base = 32 * (9 + 14) / 2 = 368.
        assert_eq!(
            transaction_weight_clawback(false, 3, 4),
            Ok((368 * 4 - 800) * 4 / 5)
        );
        assert_eq!(
            transaction_weight_clawback(false, 9, 16),
            Ok((368 * 16 - 928) * 4 / 5)
        );
        // An unpadded count from several single output proofs.
        assert_eq!(
            transaction_weight_clawback(false, 3, 3),
            Ok((368 * 3 - 800) * 4 / 5)
        );
        // The output cap is only checked once a clawback applies.
        assert_eq!(transaction_weight_clawback(true, 17, 2), Ok(0));
        assert_eq!(
            transaction_weight_clawback(true, 17, 32),
            Err(WeightError::TooManyOutputs { outputs: 17 })
        );
    }

    #[test]
    fn padded_outputs_follow_the_l_size() {
        for (rounds, padded) in [(6, 1), (7, 2), (8, 4), (9, 8), (10, 16)] {
            for rct_type in [
                RctType::Bulletproof,
                RctType::Bulletproof2,
                RctType::Clsag,
                RctType::BulletproofPlus,
            ] {
                let bytes = prunable(rct_type, &[rounds]);
                assert_eq!(
                    bulletproof_max_amounts(rct_type, &bytes, 1),
                    Ok(padded),
                    "{rct_type:?} with {rounds} rounds"
                );
            }
        }
        // More than 10 rounds is a malformed proof: zero, then the capacity
        // check of the serializer rejects it.
        let bytes = prunable(RctType::BulletproofPlus, &[11]);
        assert!(bulletproof_max_amounts(RctType::BulletproofPlus, &bytes, 1).is_err());
        // Several single output proofs add up (legacy type 3 layout).
        let bytes = prunable(RctType::Bulletproof, &[6, 6, 6]);
        assert_eq!(
            bulletproof_max_amounts(RctType::Bulletproof, &bytes, 3),
            Ok(3)
        );
        // More proofs than outputs fail like `nbp > outputs`.
        assert!(bulletproof_max_amounts(RctType::Bulletproof, &bytes, 2).is_err());
        // Too little capacity for the outputs fails as well.
        let bytes = prunable(RctType::Clsag, &[7]);
        assert!(bulletproof_max_amounts(RctType::Clsag, &bytes, 3).is_err());
        // Truncated data is a codec error.
        let bytes = prunable(RctType::BulletproofPlus, &[8]);
        assert!(bulletproof_max_amounts(RctType::BulletproofPlus, &bytes[..100], 3).is_err());
        // Borromean types carry no Bulletproofs.
        assert_eq!(bulletproof_max_amounts(RctType::Simple, &[], 2), Ok(0));
    }

    #[test]
    fn normal_transactions_weigh_their_blob_size() {
        // Version 1.
        let mut tx = transaction(RctType::BulletproofPlus, 4, &[8]);
        tx.prefix.version = 1;
        assert_eq!(transaction_weight(&tx, 1234), Ok(1234));
        // RingCT null (coinbase).
        let mut tx = transaction(RctType::BulletproofPlus, 4, &[8]);
        tx.rct_base = vec![RctType::Null.as_u8()];
        tx.rct_prunable.clear();
        assert_eq!(transaction_weight(&tx, 96), Ok(96));
        // No RingCT section at all.
        tx.rct_base.clear();
        assert_eq!(transaction_weight(&tx, 96), Ok(96));
        // Borromean.
        let mut tx = transaction(RctType::Simple, 4, &[8]);
        tx.rct_prunable = vec![0xaa; 64];
        assert_eq!(transaction_weight(&tx, 777), Ok(777));
        // One and two output Bulletproof+ and CLSAG transactions.
        for rct_type in [RctType::BulletproofPlus, RctType::Clsag] {
            assert_eq!(
                transaction_weight(&transaction(rct_type, 1, &[6]), 1500),
                Ok(1500)
            );
            assert_eq!(
                transaction_weight(&transaction(rct_type, 2, &[7]), 14468),
                Ok(14468)
            );
        }
        // An unknown type byte cannot be weighed.
        let mut tx = transaction(RctType::BulletproofPlus, 2, &[7]);
        tx.rct_base = vec![9];
        assert_eq!(
            transaction_weight(&tx, 10),
            Err(WeightError::UnknownRctType(9))
        );
    }

    #[test]
    fn bulletproof_clawback_is_added_to_the_blob_size() {
        // A 3 output CLSAG transaction pads its aggregate proof to 4.
        let tx = transaction(RctType::Clsag, 3, &[8]);
        assert_eq!(transaction_weight(&tx, 2000), Ok(2000 + 537));
        // A 16 output Bulletproof2 transaction.
        let tx = transaction(RctType::Bulletproof2, 16, &[10]);
        assert_eq!(transaction_weight(&tx, 5000), Ok(5000 + 3968));
        // Legacy type 3 with one proof per output.
        let tx = transaction(RctType::Bulletproof, 3, &[6, 6, 6]);
        assert_eq!(transaction_weight(&tx, 3000), Ok(3000 + 243));
    }

    #[test]
    fn bulletproof_plus_clawback_is_added_to_the_blob_size() {
        // 3 outputs pad to 4: (320 * 4 - 704) * 4 / 5 = 460.
        let tx = transaction(RctType::BulletproofPlus, 3, &[8]);
        assert_eq!(transaction_weight(&tx, 2000), Ok(2460));
        assert_eq!(tx.weight(2000), Ok(2460));
        // 5 outputs pad to 8: (320 * 8 - 768) * 4 / 5 = 1433.
        let tx = transaction(RctType::BulletproofPlus, 5, &[9]);
        assert_eq!(transaction_weight(&tx, 2000), Ok(2000 + 1433));
        // 16 outputs: (320 * 16 - 832) * 4 / 5 = 3430.
        let tx = transaction(RctType::BulletproofPlus, 16, &[10]);
        assert_eq!(transaction_weight(&tx, 9000), Ok(9000 + 3430));
        // The overflow check of the final addition.
        assert_eq!(
            transaction_weight(&tx, usize::MAX),
            Err(WeightError::Overflow)
        );
        // The canonical serialization is used when no blob size is known.
        assert_eq!(
            tx.serialized_weight(),
            Ok(tx.to_bytes().len() as u64 + 3430)
        );
    }
}
