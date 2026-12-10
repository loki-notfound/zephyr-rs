//! Zephyr RingCT message hashing, verification, and signing glue.
//!
//! This module ports three functions from
//! `../reference/zephyr/src/ringct/rctSigs.cpp`:
//!
//! * [`pre_mlsag_hash`]: `get_pre_mlsag_hash`, the message every CLSAG signs.
//! * [`verify_semantics`]: `verRctSemanticsSimple2`, the Zephyr balance
//!   check. Conversions scale the destination commitments by
//!   `COIN / rate` and prove the burnt amount against `maskSums`.
//!   [`verify_semantics_for_fork`] is the consensus replay entry point: it
//!   reproduces the historical C++ rule that the aggregate Bulletproof+ was
//!   not verified before `HF_VERSION_V6`.
//! * [`verify_clsags`]: `verRctNonSemanticsSimple` for CLSAG rings.
//!
//! The signing side ([`sign`]) mirrors `genRctSimple`. Pseudo output masks
//! sum to the rate-scaled output masks, so `maskSums[0]` is fixed before the
//! CLSAG message is hashed.

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use sha3::{Digest, Keccak256};
use thiserror::Error;
use zephyr_primitives::rct::{
    BulletproofPlus as WireBulletproofPlus, Clsag as WireClsag, RctKey, RctSig, RctSigBase,
    RctSigPrunable, RctType,
};
use zephyr_primitives::types::{Transaction, TxIn, TxOutTarget};
use zephyr_primitives::{Asset, Writer, COIN, HF_VERSION_V6};

use crate::bulletproofs_plus::BulletproofPlus;
use crate::clsag::{self, ClsagSignature, ClsagSigningInput};
use crate::pedersen::H;
use crate::{KeyImage, PublicKey, SecretKey};

/// `BULLETPROOF_PLUS_MAX_OUTPUTS`: outputs one aggregate proof can cover.
pub const BULLETPROOF_PLUS_MAX_OUTPUTS: usize = 16;

/// RingCT verification or construction failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RctError {
    /// Zephyr only accepts `RCTTypeBulletproofPlus` after the Djed fork.
    #[error("only Bulletproof+ RingCT is supported")]
    UnsupportedType,
    /// Array lengths disagree with each other or with the transaction.
    #[error("malformed RingCT shape: {0}")]
    Shape(&'static str),
    /// Inputs or outputs carry an asset combination `get_tx_asset_types` rejects.
    #[error("invalid asset types: {0}")]
    Assets(&'static str),
    /// Audit transactions are outside this verifier's scope.
    #[error("audit transactions are not supported")]
    Audit,
    /// A conversion was verified without its exchange rate.
    #[error("conversion requires an exchange rate")]
    MissingRate,
    /// `amount_minted` disagrees with `amount_burnt * rate / COIN`.
    #[error("minted/burnt amount verification failed")]
    MintMismatch,
    /// The `maskSums` burnt-amount commitment does not open.
    #[error("tx amount burnt mask validation failed")]
    BurntMask,
    /// The commitment balance `Zi` is not the identity.
    #[error("sum check failed (Zi)")]
    Balance,
    /// The aggregate Bulletproof+ is invalid.
    #[error("aggregate range proof verification failed")]
    RangeProof,
    /// A CLSAG signature is invalid.
    #[error("CLSAG verification failed for input {0}")]
    Clsag(usize),
    /// A wire key is not a valid Ed25519 point.
    #[error("invalid point")]
    InvalidPoint,
    /// Serialization of a RingCT section failed.
    #[error("RingCT serialization failed")]
    Codec,
}

/// What `get_tx_type` resolves a source and destination pair to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxAssetFlow {
    /// Same-asset transfer.
    Transfer(Asset),
    /// Conversion from the first asset to the second.
    Conversion(Asset, Asset),
}

/// Port of `get_tx_asset_types` for non-miner transactions: one source asset
/// shared by every input, and at most two output assets one of which is the
/// source. Assets are compared as raw strings, exactly like the C++.
pub fn tx_asset_types(tx: &Transaction) -> Result<(Vec<u8>, Vec<u8>), RctError> {
    let mut source: Option<&[u8]> = None;
    for input in &tx.prefix.vin {
        let TxIn::Key { asset_type, .. } = input else {
            return Err(RctError::Assets("non key input in a RingCT transaction"));
        };
        match source {
            None => source = Some(asset_type),
            Some(seen) if seen == asset_type.as_slice() => {}
            Some(_) => return Err(RctError::Assets("multiple source asset types")),
        }
    }
    let source = source.ok_or(RctError::Assets("no inputs"))?;
    let mut destinations: Vec<&[u8]> = Vec::new();
    for output in &tx.prefix.vout {
        let asset = output
            .target
            .asset_type()
            .ok_or(RctError::Assets("untagged output"))?;
        if !destinations.contains(&asset) {
            destinations.push(asset);
        }
    }
    let destination = match destinations.as_slice() {
        [only] if *only == source => source,
        [_] => return Err(RctError::Assets("conversion without change")),
        [first, second] if *first == source => second,
        [first, second] if *second == source => first,
        [_, _] => return Err(RctError::Assets("source asset not among outputs")),
        _ => return Err(RctError::Assets("too many destination asset types")),
    };
    if decode(source).is_none() || decode(destination).is_none() {
        return Err(RctError::Assets("unsupported asset type"));
    }
    Ok((source.to_vec(), destination.to_vec()))
}

/// Resolve the transfer or conversion flow, rejecting audit pairs such as
/// `ZEPH -> ZPH` that map to the same typed asset.
pub fn tx_asset_flow(source: &[u8], destination: &[u8]) -> Result<TxAssetFlow, RctError> {
    let from = decode(source).ok_or(RctError::Assets("unsupported source"))?;
    let to = decode(destination).ok_or(RctError::Assets("unsupported destination"))?;
    if source == destination {
        Ok(TxAssetFlow::Transfer(from))
    } else if from == to {
        Err(RctError::Audit)
    } else {
        Ok(TxAssetFlow::Conversion(from, to))
    }
}

fn decode(bytes: &[u8]) -> Option<Asset> {
    core::str::from_utf8(bytes).ok().and_then(Asset::parse_any)
}

/// `get_pre_mlsag_hash`: `H(message || H(rctSigBase) || H(range proof keys))`.
///
/// Bulletproof+ `V` values are not hashed because they are expanded from
/// `outPk`, which the base hash already binds.
pub fn pre_mlsag_hash(
    prefix_hash: &[u8; 32],
    base: &RctSigBase,
    proofs: &[WireBulletproofPlus],
) -> Result<[u8; 32], RctError> {
    if base.rct_type != RctType::BulletproofPlus {
        return Err(RctError::UnsupportedType);
    }
    let base_hash: [u8; 32] =
        Keccak256::digest(base.to_bytes().map_err(|_| RctError::Codec)?).into();
    let kv_hash: [u8; 32] = Keccak256::digest(
        zephyr_primitives::rct::pre_mlsag_range_proof_hash_bytes(proofs),
    )
    .into();
    let mut hasher = Keccak256::new();
    hasher.update(prefix_hash);
    hasher.update(base_hash);
    hasher.update(kv_hash);
    Ok(hasher.finalize().into())
}

/// Convenience wrapper over [`pre_mlsag_hash`] for a typed signature.
pub fn rct_message(tx: &Transaction, rct: &RctSig) -> Result<[u8; 32], RctError> {
    let RctSigPrunable::BulletproofPlus {
        bulletproofs_plus, ..
    } = &rct.prunable
    else {
        return Err(RctError::UnsupportedType);
    };
    pre_mlsag_hash(&tx.prefix_hash(), &rct.base, bulletproofs_plus)
}

/// `verRctSemanticsSimple2`: shape, asset flow, mint amount, commitment
/// balance, and the aggregate Bulletproof+.
///
/// `rate` is the conversion rate selected for the transaction type from the
/// referenced pricing record. It is ignored for same-asset transfers.
///
/// This is the strict rule of the current protocol (`verRctSemanticsZeph`,
/// `HF_VERSION_V6` and later): the aggregate Bulletproof+ is always verified.
/// Wallets, the transaction builder, and anything that is not replaying
/// historical blocks must use this function.
pub fn verify_semantics(tx: &Transaction, rct: &RctSig, rate: Option<u64>) -> Result<(), RctError> {
    verify_semantics_for_fork(tx, rct, rate, u8::MAX)
}

/// [`verify_semantics`] under the consensus rules of hard fork `hf_version`.
///
/// From `HF_VERSION_V6` C++ `zephyrd` validates with `verRctSemanticsZeph`,
/// which verifies the aggregate Bulletproof+ (`verBulletproofPlus` over
/// `rv.p.bulletproofs_plus`).
///
/// Before `HF_VERSION_V6` it validates with `verRctSemanticsSimple`, which
/// collects the range proofs from `rv.p.bulletproofs` (the original
/// Bulletproof list, always empty for `RCTTypeBulletproofPlus`) and therefore
/// never evaluates the Bulletproof+ equation. Only the proof shape is
/// constrained there, through `n_bulletproof_plus_amounts`: `L` and `R` have
/// the same length in `6..=10` and the output count `n` satisfies
/// `n <= 2^(|L| - 6) < 2 * n`. Mainnet contains transactions below the V6
/// fork height whose range proof does not verify (the first is
/// `b17ef3d2e65ab980c8bd6cbe3210a8b3c9e417fb9621209380f7c1f756fcb2ed` in
/// block 289260), so replaying the chain requires reproducing that rule.
/// Every other check (shape, asset flow, mint amount, burnt mask, and the
/// commitment balance) is identical on both sides of the fork.
///
/// Only block replay may pass a historical `hf_version`.
pub fn verify_semantics_for_fork(
    tx: &Transaction,
    rct: &RctSig,
    rate: Option<u64>,
    hf_version: u8,
) -> Result<(), RctError> {
    let RctSigPrunable::BulletproofPlus {
        bulletproofs_plus,
        clsags,
        pseudo_outs,
    } = &rct.prunable
    else {
        return Err(RctError::UnsupportedType);
    };
    if rct.base.rct_type != RctType::BulletproofPlus {
        return Err(RctError::UnsupportedType);
    }
    if pseudo_outs.len() != clsags.len() || pseudo_outs.len() != tx.prefix.vin.len() {
        return Err(RctError::Shape("pseudo outputs and CLSAGs differ"));
    }
    if !rct.base.pseudo_outs.is_empty() {
        return Err(RctError::Shape("base pseudo outputs must be empty"));
    }
    let outputs = tx.prefix.vout.len();
    if rct.base.out_pk.len() != outputs || rct.base.ecdh_info.len() != outputs {
        return Err(RctError::Shape("outPk or ecdhInfo size mismatch"));
    }
    // expand_transaction_1: exactly one aggregate Bulletproof+ ("bad
    // bulletproofs_plus size"), which also bounds the outputs at
    // BULLETPROOF_PLUS_MAX_OUTPUTS. The C++ verifier skips an empty proof
    // list only because parsing already rejected it; an in-memory `RctSig`
    // gets no such guarantee here, so the count is enforced directly.
    if bulletproofs_plus.len() != 1 {
        return Err(RctError::Shape("bulletproofs_plus size is not 1"));
    }
    if outputs == 0 || outputs > BULLETPROOF_PLUS_MAX_OUTPUTS {
        return Err(RctError::Shape("output count outside 1..=16"));
    }

    let (source, destination) = tx_asset_types(tx)?;
    let flow = tx_asset_flow(&source, &destination)?;
    let burnt = tx.prefix.amount_burnt;
    let minted = tx.prefix.amount_minted;
    if let TxAssetFlow::Conversion(..) = flow {
        if rct.base.mask_sums.is_none() {
            return Err(RctError::Shape("maskSums size is not 2"));
        }
        if burnt == 0 || minted == 0 {
            return Err(RctError::Shape(
                "zero burnt or minted amount in a conversion",
            ));
        }
    }

    let mut sum_c = EdwardsPoint::identity();
    let mut sum_out_d = EdwardsPoint::identity();
    for (output, commitment) in tx.prefix.vout.iter().zip(&rct.base.out_pk) {
        let asset = match &output.target {
            TxOutTarget::TaggedKey { asset_type, .. } => asset_type.as_slice(),
            _ => return Err(RctError::Assets("untagged output")),
        };
        let point = point(commitment)?;
        if asset == source.as_slice() {
            sum_c -= point;
        } else if asset == destination.as_slice() {
            sum_out_d += point;
        } else {
            return Err(RctError::Assets("output with wrong asset type"));
        }
    }
    for pseudo in pseudo_outs {
        sum_c += point(pseudo)?;
    }
    let h = point(&H.0)?;
    sum_c -= Scalar::from(rct.base.fee) * h;
    let sum_d = -sum_out_d;

    let zi = match flow {
        TxAssetFlow::Transfer(_) => sum_c + sum_d,
        TxAssetFlow::Conversion(..) => {
            let rate = rate.ok_or(RctError::MissingRate)?;
            if rate == 0 {
                return Err(RctError::MissingRate);
            }
            let expected = u128::from(burnt) * u128::from(rate) / u128::from(COIN);
            if expected != u128::from(minted) {
                return Err(RctError::MintMismatch);
            }
            let mask_sums = rct.base.mask_sums.as_ref().ok_or(RctError::BurntMask)?;
            let c_n = ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(mask_sums[1]);
            let c_burnt = sum_c + c_n;
            let pseudo_c_burnt = ED25519_BASEPOINT_TABLE
                * &Scalar::from_bytes_mod_order(mask_sums[0])
                + Scalar::from(burnt) * h;
            if c_burnt.compress() != pseudo_c_burnt.compress() {
                return Err(RctError::BurntMask);
            }
            let scale = Scalar::from(COIN) * Scalar::from(rate).invert();
            sum_c + sum_d * scale
        }
    };
    if zi.compress() != EdwardsPoint::identity().compress() {
        return Err(RctError::Balance);
    }

    let commitments: Vec<PublicKey> = rct.base.out_pk.iter().map(|key| PublicKey(*key)).collect();
    let proof = &bulletproofs_plus[0];
    // n_bulletproof_plus_amounts, enforced by both C++ verifiers: the proof
    // is sized for exactly this many outputs, neither too small nor padded.
    let capacity = proof.validate().map_err(|_| RctError::RangeProof)?;
    if capacity < commitments.len() || commitments.len() * 2 <= capacity {
        return Err(RctError::RangeProof);
    }
    if hf_version < HF_VERSION_V6 {
        // verRctSemanticsSimple never reaches verBulletproofPlus.
        return Ok(());
    }
    if !typed_proof(proof)?.verify(&commitments) {
        return Err(RctError::RangeProof);
    }
    Ok(())
}

/// `verRctNonSemanticsSimple` for CLSAG: verify every input signature over
/// its resolved ring of `[one-time key, commitment]` pairs.
pub fn verify_clsags(
    tx: &Transaction,
    rct: &RctSig,
    rings: &[Vec<[PublicKey; 2]>],
) -> Result<(), RctError> {
    let RctSigPrunable::BulletproofPlus {
        clsags,
        pseudo_outs,
        ..
    } = &rct.prunable
    else {
        return Err(RctError::UnsupportedType);
    };
    if rings.len() != clsags.len() || rings.len() != tx.prefix.vin.len() {
        return Err(RctError::Shape("ring count mismatch"));
    }
    let message = rct_message(tx, rct)?;
    for (index, ((clsag, pseudo_out), ring)) in
        clsags.iter().zip(pseudo_outs).zip(rings).enumerate()
    {
        let TxIn::Key { k_image, .. } = &tx.prefix.vin[index] else {
            return Err(RctError::Shape("non key input"));
        };
        let signature = ClsagSignature {
            s: clsag.s.iter().map(|s| SecretKey(*s)).collect(),
            c1: SecretKey(clsag.c1),
            d: PublicKey(clsag.d),
        };
        signature
            .verify(ring, &KeyImage(*k_image), &PublicKey(*pseudo_out), &message)
            .map_err(|_| RctError::Clsag(index))?;
    }
    Ok(())
}

/// Scale an output mask by `COIN / rate`, matching the destination-asset
/// branch of `genRctSimple`. With `rate == None` the mask is returned as-is.
#[must_use]
pub fn scaled_output_mask(mask: &SecretKey, rate: Option<u64>) -> SecretKey {
    let scalar = Scalar::from_bytes_mod_order(mask.0);
    match rate {
        Some(rate) if rate != 0 => {
            SecretKey((scalar * Scalar::from(COIN) * Scalar::from(rate).invert()).to_bytes())
        }
        _ => SecretKey(scalar.to_bytes()),
    }
}

/// Sum secret scalars modulo the group order.
#[must_use]
pub fn sum_secret_keys<'a>(keys: impl IntoIterator<Item = &'a SecretKey>) -> SecretKey {
    let sum = keys.into_iter().fold(Scalar::ZERO, |acc, key| {
        acc + Scalar::from_bytes_mod_order(key.0)
    });
    SecretKey(sum.to_bytes())
}

/// Sign every input of a fully assembled base section, mirroring the tail of
/// `genRctSimple`.
///
/// `sum_scaled_output_masks` must equal `maskSums[0]` for conversions: the
/// pseudo output masks are chosen to sum to it.
pub fn sign(
    prefix_hash: &[u8; 32],
    base: RctSigBase,
    proof: WireBulletproofPlus,
    inputs: Vec<ClsagSigningInput>,
    sum_scaled_output_masks: &SecretKey,
) -> Result<RctSig, RctError> {
    if let Some(mask_sums) = &base.mask_sums {
        if mask_sums[0] != sum_scaled_output_masks.0 {
            return Err(RctError::BurntMask);
        }
    }
    let proofs = vec![proof];
    let message = pre_mlsag_hash(prefix_hash, &base, &proofs)?;
    let signed =
        clsag::sign(inputs, sum_scaled_output_masks, message).map_err(|_| RctError::Clsag(0))?;
    let mut clsags = Vec::with_capacity(signed.len());
    let mut pseudo_outs: Vec<RctKey> = Vec::with_capacity(signed.len());
    for (signature, pseudo_out) in signed {
        clsags.push(WireClsag {
            s: signature.s.iter().map(|s| s.0).collect(),
            c1: signature.c1.0,
            d: signature.d.0,
        });
        pseudo_outs.push(pseudo_out.0);
    }
    Ok(RctSig {
        base,
        prunable: RctSigPrunable::BulletproofPlus {
            bulletproofs_plus: proofs,
            clsags,
            pseudo_outs,
        },
    })
}

/// Convert an owned Bulletproof+ into its wire structure.
pub fn wire_proof(proof: &BulletproofPlus) -> WireBulletproofPlus {
    WireBulletproofPlus {
        a: proof.A.0,
        a1: proof.A1.0,
        b: proof.B.0,
        r1: proof.r1.0,
        s1: proof.s1.0,
        d1: proof.d1.0,
        l: proof.L.iter().map(|key| key.0).collect(),
        r: proof.R.iter().map(|key| key.0).collect(),
    }
}

fn typed_proof(proof: &WireBulletproofPlus) -> Result<BulletproofPlus, RctError> {
    let mut w = Writer::new();
    proof.write(&mut w).map_err(|_| RctError::RangeProof)?;
    BulletproofPlus::from_bytes(w.as_slice()).map_err(|_| RctError::RangeProof)
}

fn point(bytes: &[u8; 32]) -> Result<EdwardsPoint, RctError> {
    CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or(RctError::InvalidPoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaled_mask_is_inverse_of_rate_scaling() {
        let mask = SecretKey(Scalar::from(12345_u64).to_bytes());
        let rate = 1_234_560_000_u64;
        let scaled = scaled_output_mask(&mask, Some(rate));
        // scaled * rate / COIN == mask
        let back = Scalar::from_bytes_mod_order(scaled.0)
            * Scalar::from(rate)
            * Scalar::from(COIN).invert();
        assert_eq!(back.to_bytes(), mask.0);
        assert_eq!(scaled_output_mask(&mask, None), mask);
    }

    #[test]
    fn sum_of_keys_matches_scalar_addition() {
        let a = SecretKey(Scalar::from(3_u64).to_bytes());
        let b = SecretKey(Scalar::from(4_u64).to_bytes());
        assert_eq!(sum_secret_keys([&a, &b]).0, Scalar::from(7_u64).to_bytes());
    }
}
