//! Typed RingCT wire structures.
//!
//! The transaction-specific `serialize_rctsig_base` and
//! `serialize_rctsig_prunable` formats do not contain lengths for most of
//! their arrays. The caller must therefore provide the transaction shape when
//! decoding. Legacy prunable formats are retained verbatim, while type 6 is
//! decoded into Bulletproof+ and CLSAG structures.

use alloc::vec::Vec;

use crate::codec::{CodecError, Reader, Writer};

/// A 32 byte RingCT key or scalar in its wire representation.
pub type RctKey = [u8; 32];

/// RingCT signature type byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum RctType {
    /// No RingCT data.
    #[default]
    Null = 0,
    /// Original full RingCT.
    Full = 1,
    /// Simple RingCT with Borromean range proofs.
    Simple = 2,
    /// Bulletproof RingCT.
    Bulletproof = 3,
    /// Bulletproof version 2 RingCT.
    Bulletproof2 = 4,
    /// Bulletproof RingCT with CLSAG signatures.
    Clsag = 5,
    /// Bulletproof+ RingCT with CLSAG signatures.
    BulletproofPlus = 6,
}

impl RctType {
    /// Return the wire type byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Whether this type stores only the first eight bytes of each ECDH amount.
    #[must_use]
    pub const fn uses_compact_ecdh(self) -> bool {
        matches!(
            self,
            Self::Bulletproof2 | Self::Clsag | Self::BulletproofPlus
        )
    }
}

impl TryFrom<u8> for RctType {
    type Error = CodecError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Null),
            1 => Ok(Self::Full),
            2 => Ok(Self::Simple),
            3 => Ok(Self::Bulletproof),
            4 => Ok(Self::Bulletproof2),
            5 => Ok(Self::Clsag),
            6 => Ok(Self::BulletproofPlus),
            other => Err(CodecError::UnknownVariantTag(other)),
        }
    }
}

impl From<RctType> for u8 {
    fn from(value: RctType) -> Self {
        value.as_u8()
    }
}

/// Per-output ECDH information.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EcdhInfo {
    /// Encrypted Pedersen mask. Omitted on the wire for compact ECDH types.
    pub mask: RctKey,
    /// Encrypted amount. Compact ECDH types store only its first eight bytes.
    pub amount: RctKey,
}

impl EcdhInfo {
    /// Read ECDH information using the encoding selected by `rct_type`.
    pub fn read(r: &mut Reader<'_>, rct_type: RctType) -> Result<Self, CodecError> {
        if rct_type.uses_compact_ecdh() {
            let mut amount = [0_u8; 32];
            amount[..8].copy_from_slice(r.read_bytes(8)?);
            Ok(Self {
                mask: [0_u8; 32],
                amount,
            })
        } else {
            Ok(Self {
                mask: read_key(r)?,
                amount: read_key(r)?,
            })
        }
    }

    /// Write ECDH information using the encoding selected by `rct_type`.
    pub fn write(&self, w: &mut Writer, rct_type: RctType) {
        if rct_type.uses_compact_ecdh() {
            w.write_bytes(&self.amount[..8]);
        } else {
            w.write_bytes(&self.mask);
            w.write_bytes(&self.amount);
        }
    }
}

/// The base RingCT section, including its leading type byte.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RctSigBase {
    /// RingCT signature type.
    pub rct_type: RctType,
    /// Transaction fee in atomic units.
    pub fee: u64,
    /// Pseudo output commitments for type 2. Other types keep these prunable.
    pub pseudo_outs: Vec<RctKey>,
    /// Per-output ECDH information.
    pub ecdh_info: Vec<EcdhInfo>,
    /// Per-output Pedersen commitment masks from `outPk`.
    pub out_pk: Vec<RctKey>,
    /// Input and change mask sums, present only for conversion transactions.
    pub mask_sums: Option<[RctKey; 2]>,
}

impl RctSigBase {
    /// Read a base section using the transaction input and output counts.
    ///
    /// `conversion` controls the presence of the two trailing mask sums.
    pub fn read(
        r: &mut Reader<'_>,
        inputs: usize,
        outputs: usize,
        conversion: bool,
    ) -> Result<Self, CodecError> {
        let rct_type = RctType::try_from(r.read_u8()?)?;
        if rct_type == RctType::Null {
            return Ok(Self::default());
        }

        let fee = r.read_varint()?;
        let pseudo_outs = if rct_type == RctType::Simple {
            read_exact_keys(r, inputs)?
        } else {
            Vec::new()
        };
        let ecdh_info = read_exact_ecdh(r, outputs, rct_type)?;
        let out_pk = read_exact_keys(r, outputs)?;
        let mask_sums = if conversion {
            Some([read_key(r)?, read_key(r)?])
        } else {
            None
        };

        let base = Self {
            rct_type,
            fee,
            pseudo_outs,
            ecdh_info,
            out_pk,
            mask_sums,
        };
        base.validate(inputs, outputs, conversion)?;
        Ok(base)
    }

    /// Write this base section. Vector lengths determine the wire array sizes.
    ///
    /// The ECDH and output commitment arrays must have equal lengths. Mask
    /// sums are written exactly when `mask_sums` is `Some`.
    pub fn write(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.write_u8(self.rct_type.as_u8());
        if self.rct_type == RctType::Null {
            return Ok(());
        }
        if self.rct_type != RctType::Simple && !self.pseudo_outs.is_empty() {
            return Err(CodecError::LengthOverflow);
        }
        if self.ecdh_info.len() != self.out_pk.len() {
            return Err(CodecError::LengthOverflow);
        }

        w.write_varint(self.fee);
        if self.rct_type == RctType::Simple {
            write_keys(w, &self.pseudo_outs);
        }
        for ecdh in &self.ecdh_info {
            ecdh.write(w, self.rct_type);
        }
        write_keys(w, &self.out_pk);
        if let Some(mask_sums) = &self.mask_sums {
            write_keys(w, mask_sums);
        }
        Ok(())
    }

    /// Validate array lengths against a transaction shape.
    pub fn validate(
        &self,
        inputs: usize,
        outputs: usize,
        conversion: bool,
    ) -> Result<(), CodecError> {
        if self.rct_type == RctType::Null {
            return Ok(());
        }
        let pseudo_outs_valid = if self.rct_type == RctType::Simple {
            self.pseudo_outs.len() == inputs
        } else {
            self.pseudo_outs.is_empty()
        };
        if !pseudo_outs_valid
            || self.ecdh_info.len() != outputs
            || self.out_pk.len() != outputs
            || self.mask_sums.is_some() != conversion
        {
            return Err(CodecError::LengthOverflow);
        }
        Ok(())
    }

    /// Decode a complete base section and reject trailing bytes.
    pub fn from_bytes(
        bytes: &[u8],
        inputs: usize,
        outputs: usize,
        conversion: bool,
    ) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let base = Self::read(&mut r, inputs, outputs, conversion)?;
        r.finish()?;
        Ok(base)
    }

    /// Serialize this base section to a fresh byte vector.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CodecError> {
        let mut w = Writer::new();
        self.write(&mut w)?;
        Ok(w.into_bytes())
    }
}

/// One CLSAG signature in its prunable wire representation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Clsag {
    /// Ring signature scalars, exactly one per ring member.
    pub s: Vec<RctKey>,
    /// Initial challenge scalar.
    pub c1: RctKey,
    /// Commitment key image. The signing key image `I` is reconstructed.
    pub d: RctKey,
}

impl Clsag {
    /// Read one CLSAG with exactly `ring_size` scalars.
    pub fn read(r: &mut Reader<'_>, ring_size: usize) -> Result<Self, CodecError> {
        if ring_size == 0 {
            return Err(CodecError::LengthOverflow);
        }
        let clsag = Self {
            s: read_exact_keys(r, ring_size)?,
            c1: read_key(r)?,
            d: read_key(r)?,
        };
        Ok(clsag)
    }

    /// Write one CLSAG without a scalar count prefix.
    pub fn write(&self, w: &mut Writer) -> Result<(), CodecError> {
        if self.s.is_empty() {
            return Err(CodecError::LengthOverflow);
        }
        write_keys(w, &self.s);
        w.write_bytes(&self.c1);
        w.write_bytes(&self.d);
        Ok(())
    }

    /// Check that this signature has exactly `ring_size` scalars.
    pub fn validate(&self, ring_size: usize) -> Result<(), CodecError> {
        if ring_size == 0 || self.s.len() != ring_size {
            return Err(CodecError::LengthOverflow);
        }
        Ok(())
    }
}

/// One Bulletproof+ range proof.
///
/// Output commitments `V` are not serialized. They are restored from
/// [`RctSigBase::out_pk`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BulletproofPlus {
    /// First aggregate commitment.
    pub a: RctKey,
    /// Second aggregate commitment.
    pub a1: RctKey,
    /// Aggregate commitment `B`.
    pub b: RctKey,
    /// Final response scalar `r1`.
    pub r1: RctKey,
    /// Final response scalar `s1`.
    pub s1: RctKey,
    /// Final response scalar `d1`.
    pub d1: RctKey,
    /// Left inner-product round commitments.
    pub l: Vec<RctKey>,
    /// Right inner-product round commitments.
    pub r: Vec<RctKey>,
}

impl BulletproofPlus {
    /// Read one Bulletproof+ proof, including its canonical L and R lengths.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let proof = Self {
            a: read_key(r)?,
            a1: read_key(r)?,
            b: read_key(r)?,
            r1: read_key(r)?,
            s1: read_key(r)?,
            d1: read_key(r)?,
            l: read_prefixed_keys(r)?,
            r: read_prefixed_keys(r)?,
        };
        proof.validate()?;
        Ok(proof)
    }

    /// Write one Bulletproof+ proof, including canonical L and R lengths.
    pub fn write(&self, w: &mut Writer) -> Result<(), CodecError> {
        self.validate()?;
        w.write_bytes(&self.a);
        w.write_bytes(&self.a1);
        w.write_bytes(&self.b);
        w.write_bytes(&self.r1);
        w.write_bytes(&self.s1);
        w.write_bytes(&self.d1);
        write_prefixed_keys(w, &self.l);
        write_prefixed_keys(w, &self.r);
        Ok(())
    }

    /// Validate the proof shape and return its maximum output capacity.
    pub fn validate(&self) -> Result<usize, CodecError> {
        if self.l.len() != self.r.len() || !(6..=10).contains(&self.l.len()) {
            return Err(CodecError::LengthOverflow);
        }
        Ok(1_usize << (self.l.len() - 6))
    }

    /// Append the range-proof bytes used by `get_pre_mlsag_hash`.
    ///
    /// This writes A, A1, B, r1, s1, d1, L, and R without any count prefixes.
    pub fn write_pre_mlsag_hash(&self, w: &mut Writer) {
        w.write_bytes(&self.a);
        w.write_bytes(&self.a1);
        w.write_bytes(&self.b);
        w.write_bytes(&self.r1);
        w.write_bytes(&self.s1);
        w.write_bytes(&self.d1);
        write_keys(w, &self.l);
        write_keys(w, &self.r);
    }
}

/// Prunable RingCT data.
///
/// Types 0 through 5 retain their original bytes because their Borromean,
/// MLSAG, and legacy Bulletproof layouts are intentionally opaque here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RctSigPrunable {
    /// Uninterpreted prunable bytes, used for all legacy RingCT types.
    Raw(Vec<u8>),
    /// Fully typed type 6 prunable data.
    BulletproofPlus {
        /// Bulletproof+ range proofs.
        bulletproofs_plus: Vec<BulletproofPlus>,
        /// One CLSAG per transaction input.
        clsags: Vec<Clsag>,
        /// One pseudo output commitment per transaction input.
        pseudo_outs: Vec<RctKey>,
    },
}

impl Default for RctSigPrunable {
    fn default() -> Self {
        Self::Raw(Vec::new())
    }
}

impl RctSigPrunable {
    /// Read prunable data for a known RingCT type and transaction shape.
    ///
    /// Legacy types consume the remaining reader input as `Raw`. Type 6
    /// consumes exactly its BPP, CLSAG, and pseudo output fields.
    pub fn read(
        r: &mut Reader<'_>,
        rct_type: RctType,
        inputs: usize,
        outputs: usize,
        ring_size: usize,
    ) -> Result<Self, CodecError> {
        if rct_type != RctType::BulletproofPlus {
            return Ok(Self::Raw(r.read_bytes(r.remaining())?.to_vec()));
        }
        if inputs >= 0xffff_ffff
            || outputs >= 0xffff_ffff
            || ring_size == 0
            || ring_size > 0xffff_ffff
        {
            return Err(CodecError::LengthOverflow);
        }

        let proof_count = read_count(r)?;
        if proof_count > outputs || proof_count > r.remaining() {
            return Err(CodecError::LengthOverflow);
        }
        // The wire serializer admits `1..=outputs` proofs, but
        // `expand_transaction_1` (run by `parse_and_validate_tx_from_blob`)
        // rejects anything but exactly one aggregate proof: "bad
        // bulletproofs_plus size". A typed decode is that full parse.
        if proof_count != 1 {
            return Err(CodecError::LengthOverflow);
        }
        let mut bulletproofs_plus = Vec::with_capacity(proof_count);
        let mut proof_capacity = 0_usize;
        for _ in 0..proof_count {
            let proof = BulletproofPlus::read(r)?;
            proof_capacity = proof_capacity
                .checked_add(proof.validate()?)
                .ok_or(CodecError::LengthOverflow)?;
            bulletproofs_plus.push(proof);
        }
        if proof_capacity < outputs {
            return Err(CodecError::LengthOverflow);
        }

        let clsag_size = ring_size
            .checked_mul(32)
            .and_then(|size| size.checked_add(64))
            .ok_or(CodecError::LengthOverflow)?;
        let clsag_bytes = inputs
            .checked_mul(clsag_size)
            .ok_or(CodecError::LengthOverflow)?;
        if clsag_bytes > r.remaining() {
            return Err(CodecError::LengthOverflow);
        }
        let mut clsags = Vec::with_capacity(inputs);
        for _ in 0..inputs {
            clsags.push(Clsag::read(r, ring_size)?);
        }
        let pseudo_outs = read_exact_keys(r, inputs)?;

        Ok(Self::BulletproofPlus {
            bulletproofs_plus,
            clsags,
            pseudo_outs,
        })
    }

    /// Write prunable data. Raw bytes are reproduced verbatim.
    pub fn write(&self, w: &mut Writer) -> Result<(), CodecError> {
        match self {
            Self::Raw(bytes) => w.write_bytes(bytes),
            Self::BulletproofPlus {
                bulletproofs_plus,
                clsags,
                pseudo_outs,
            } => {
                validate_typed_prunable(bulletproofs_plus, clsags, pseudo_outs, None)?;
                w.write_varint(bulletproofs_plus.len() as u64);
                for proof in bulletproofs_plus {
                    proof.write(w)?;
                }
                for clsag in clsags {
                    clsag.write(w)?;
                }
                write_keys(w, pseudo_outs);
            }
        }
        Ok(())
    }

    /// Decode a complete prunable section and reject trailing type 6 bytes.
    pub fn from_bytes(
        bytes: &[u8],
        rct_type: RctType,
        inputs: usize,
        outputs: usize,
        ring_size: usize,
    ) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let prunable = Self::read(&mut r, rct_type, inputs, outputs, ring_size)?;
        r.finish()?;
        Ok(prunable)
    }

    /// Serialize this prunable section to a fresh byte vector.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CodecError> {
        let mut w = Writer::new();
        self.write(&mut w)?;
        Ok(w.into_bytes())
    }
}

/// A complete RingCT signature consisting of base and prunable sections.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RctSig {
    /// Base RingCT section.
    pub base: RctSigBase,
    /// Prunable RingCT section.
    pub prunable: RctSigPrunable,
}

impl RctSig {
    /// Read a complete RingCT signature using the transaction shape.
    pub fn read(
        r: &mut Reader<'_>,
        inputs: usize,
        outputs: usize,
        ring_size: usize,
        conversion: bool,
    ) -> Result<Self, CodecError> {
        let base = RctSigBase::read(r, inputs, outputs, conversion)?;
        let prunable = if base.rct_type == RctType::Null {
            RctSigPrunable::default()
        } else {
            RctSigPrunable::read(r, base.rct_type, inputs, outputs, ring_size)?
        };
        Ok(Self { base, prunable })
    }

    /// Write base and prunable sections consecutively.
    pub fn write(&self, w: &mut Writer) -> Result<(), CodecError> {
        if let RctSigPrunable::BulletproofPlus {
            bulletproofs_plus,
            clsags,
            pseudo_outs,
        } = &self.prunable
        {
            if self.base.rct_type != RctType::BulletproofPlus {
                return Err(CodecError::LengthOverflow);
            }
            validate_typed_prunable(
                bulletproofs_plus,
                clsags,
                pseudo_outs,
                Some(self.base.out_pk.len()),
            )?;
        }
        self.base.write(w)?;
        if self.base.rct_type != RctType::Null {
            self.prunable.write(w)?;
        }
        Ok(())
    }

    /// Validate typed data against a transaction shape.
    ///
    /// Raw legacy prunable data has no typed lengths to validate.
    pub fn validate(
        &self,
        inputs: usize,
        outputs: usize,
        ring_size: usize,
        conversion: bool,
    ) -> Result<(), CodecError> {
        self.base.validate(inputs, outputs, conversion)?;
        if let RctSigPrunable::BulletproofPlus {
            bulletproofs_plus,
            clsags,
            pseudo_outs,
        } = &self.prunable
        {
            if self.base.rct_type != RctType::BulletproofPlus
                || clsags.len() != inputs
                || pseudo_outs.len() != inputs
            {
                return Err(CodecError::LengthOverflow);
            }
            for clsag in clsags {
                clsag.validate(ring_size)?;
            }
            validate_typed_prunable(bulletproofs_plus, clsags, pseudo_outs, Some(outputs))?;
        }
        Ok(())
    }

    /// Serialize the base section alone, as hashed by `get_transaction_hash`
    /// and `get_pre_mlsag_hash`.
    pub fn base_bytes(&self) -> Result<Vec<u8>, CodecError> {
        self.base.to_bytes()
    }

    /// Serialize the prunable section alone. Null signatures have none.
    pub fn prunable_bytes(&self) -> Result<Vec<u8>, CodecError> {
        if self.base.rct_type == RctType::Null {
            return Ok(Vec::new());
        }
        self.prunable.to_bytes()
    }

    /// Decode a complete signature and reject trailing bytes.
    pub fn from_bytes(
        bytes: &[u8],
        inputs: usize,
        outputs: usize,
        ring_size: usize,
        conversion: bool,
    ) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let sig = Self::read(&mut r, inputs, outputs, ring_size, conversion)?;
        r.finish()?;
        Ok(sig)
    }

    /// Serialize this signature to a fresh byte vector.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CodecError> {
        let mut w = Writer::new();
        self.write(&mut w)?;
        Ok(w.into_bytes())
    }
}

/// Return the Bulletproof+ range-proof byte string hashed by
/// `get_pre_mlsag_hash`.
///
/// Proofs are concatenated in wire order. The outer proof count and the L/R
/// vector count prefixes are deliberately excluded.
#[must_use]
pub fn pre_mlsag_range_proof_hash_bytes(proofs: &[BulletproofPlus]) -> Vec<u8> {
    let mut w = Writer::new();
    for proof in proofs {
        proof.write_pre_mlsag_hash(&mut w);
    }
    w.into_bytes()
}

fn validate_typed_prunable(
    bulletproofs_plus: &[BulletproofPlus],
    clsags: &[Clsag],
    pseudo_outs: &[RctKey],
    outputs: Option<usize>,
) -> Result<(), CodecError> {
    if clsags.len() != pseudo_outs.len() {
        return Err(CodecError::LengthOverflow);
    }
    let common_ring_size = clsags.first().map_or(0, |clsag| clsag.s.len());
    if !clsags.is_empty() && common_ring_size == 0 {
        return Err(CodecError::LengthOverflow);
    }
    if clsags.iter().any(|clsag| clsag.s.len() != common_ring_size) {
        return Err(CodecError::LengthOverflow);
    }

    let mut proof_capacity = 0_usize;
    for proof in bulletproofs_plus {
        proof_capacity = proof_capacity
            .checked_add(proof.validate()?)
            .ok_or(CodecError::LengthOverflow)?;
    }
    if let Some(outputs) = outputs {
        if bulletproofs_plus.len() > outputs || proof_capacity < outputs {
            return Err(CodecError::LengthOverflow);
        }
    }
    Ok(())
}

fn read_key(r: &mut Reader<'_>) -> Result<RctKey, CodecError> {
    r.read_array::<32>()
}

fn read_exact_keys(r: &mut Reader<'_>, count: usize) -> Result<Vec<RctKey>, CodecError> {
    let byte_count = count.checked_mul(32).ok_or(CodecError::LengthOverflow)?;
    if byte_count > r.remaining() {
        return Err(CodecError::LengthOverflow);
    }
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        keys.push(read_key(r)?);
    }
    Ok(keys)
}

fn read_prefixed_keys(r: &mut Reader<'_>) -> Result<Vec<RctKey>, CodecError> {
    let count = read_count(r)?;
    read_exact_keys(r, count)
}

fn read_exact_ecdh(
    r: &mut Reader<'_>,
    count: usize,
    rct_type: RctType,
) -> Result<Vec<EcdhInfo>, CodecError> {
    let encoded_size = if rct_type.uses_compact_ecdh() {
        8_usize
    } else {
        64_usize
    };
    let byte_count = count
        .checked_mul(encoded_size)
        .ok_or(CodecError::LengthOverflow)?;
    if byte_count > r.remaining() {
        return Err(CodecError::LengthOverflow);
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(EcdhInfo::read(r, rct_type)?);
    }
    Ok(values)
}

fn read_count(r: &mut Reader<'_>) -> Result<usize, CodecError> {
    usize::try_from(r.read_varint()?).map_err(|_| CodecError::LengthOverflow)
}

fn write_keys(w: &mut Writer, keys: &[RctKey]) {
    for key in keys {
        w.write_bytes(key);
    }
}

fn write_prefixed_keys(w: &mut Writer, keys: &[RctKey]) {
    w.write_varint(keys.len() as u64);
    write_keys(w, keys);
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn key(value: u8) -> RctKey {
        [value; 32]
    }

    fn compact_amount(value: u8) -> RctKey {
        let mut amount = [0_u8; 32];
        amount[..8].fill(value);
        amount
    }

    fn proof(rounds: usize) -> BulletproofPlus {
        BulletproofPlus {
            a: key(1),
            a1: key(2),
            b: key(3),
            r1: key(4),
            s1: key(5),
            d1: key(6),
            l: vec![key(7); rounds],
            r: vec![key(8); rounds],
        }
    }

    fn base(rct_type: RctType, conversion: bool) -> RctSigBase {
        RctSigBase {
            rct_type,
            fee: 300,
            pseudo_outs: if rct_type == RctType::Simple {
                vec![key(9), key(10)]
            } else {
                Vec::new()
            },
            ecdh_info: if rct_type.uses_compact_ecdh() {
                vec![
                    EcdhInfo {
                        mask: [0_u8; 32],
                        amount: compact_amount(12),
                    },
                    EcdhInfo {
                        mask: [0_u8; 32],
                        amount: compact_amount(14),
                    },
                ]
            } else {
                vec![
                    EcdhInfo {
                        mask: key(11),
                        amount: key(12),
                    },
                    EcdhInfo {
                        mask: key(13),
                        amount: key(14),
                    },
                ]
            },
            out_pk: vec![key(15), key(16)],
            mask_sums: conversion.then_some([key(17), key(18)]),
        }
    }

    #[test]
    fn type_tags_are_exact() {
        for tag in 0_u8..=6 {
            let rct_type = RctType::try_from(tag).expect("known type");
            assert_eq!(rct_type.as_u8(), tag);
        }
        assert_eq!(RctType::try_from(7), Err(CodecError::UnknownVariantTag(7)));
        assert_eq!(
            RctType::try_from(255),
            Err(CodecError::UnknownVariantTag(255))
        );
    }

    #[test]
    fn every_base_type_round_trips() {
        for tag in 0_u8..=6 {
            let rct_type = RctType::try_from(tag).expect("known type");
            let original = if rct_type == RctType::Null {
                RctSigBase::default()
            } else {
                base(rct_type, true)
            };
            let bytes = original.to_bytes().expect("base encoding");
            let decoded = RctSigBase::from_bytes(&bytes, 2, 2, true).expect("base decoding");
            assert_eq!(decoded, original);
            assert_eq!(decoded.to_bytes().expect("re-encoding"), bytes);
        }
    }

    #[test]
    fn compact_ecdh_is_truncated_and_zero_extended() {
        let original = base(RctType::BulletproofPlus, false);
        let bytes = original.to_bytes().expect("base encoding");
        assert_eq!(bytes.len(), 1 + 2 + 2 * 8 + 2 * 32);
        let decoded = RctSigBase::from_bytes(&bytes, 2, 2, false).expect("base decoding");
        assert_eq!(decoded.ecdh_info[0].mask, [0_u8; 32]);
        assert_eq!(decoded.ecdh_info[0].amount[..8], [12_u8; 8]);
        assert_eq!(decoded.ecdh_info[0].amount[8..], [0_u8; 24]);
    }

    #[test]
    fn base_rejects_noncanonical_fee() {
        let mut bytes = vec![RctType::BulletproofPlus.as_u8(), 0x80, 0x00];
        bytes.extend_from_slice(&[0_u8; 80]);
        assert_eq!(
            RctSigBase::from_bytes(&bytes, 2, 2, false),
            Err(CodecError::NonCanonicalVarint)
        );
    }

    #[test]
    fn type_6_round_trips_all_prunable_fields() {
        let original = RctSig {
            base: base(RctType::BulletproofPlus, true),
            prunable: RctSigPrunable::BulletproofPlus {
                bulletproofs_plus: vec![proof(7)],
                clsags: vec![
                    Clsag {
                        s: vec![key(20), key(21), key(22)],
                        c1: key(23),
                        d: key(24),
                    },
                    Clsag {
                        s: vec![key(25), key(26), key(27)],
                        c1: key(28),
                        d: key(29),
                    },
                ],
                pseudo_outs: vec![key(30), key(31)],
            },
        };
        original.validate(2, 2, 3, true).expect("valid shape");
        let bytes = original.to_bytes().expect("signature encoding");
        let decoded = RctSig::from_bytes(&bytes, 2, 2, 3, true).expect("signature decoding");
        assert_eq!(decoded, original);
        assert_eq!(decoded.to_bytes().expect("re-encoding"), bytes);
    }

    #[test]
    fn legacy_prunable_bytes_are_unchanged() {
        let raw = vec![0, 1, 2, 0x80, 0xff, 42];
        let original = RctSig {
            base: base(RctType::Clsag, false),
            prunable: RctSigPrunable::Raw(raw.clone()),
        };
        let bytes = original.to_bytes().expect("signature encoding");
        let decoded = RctSig::from_bytes(&bytes, 2, 2, 16, false).expect("legacy decoding");
        assert_eq!(decoded.prunable, RctSigPrunable::Raw(raw));
        assert_eq!(decoded.to_bytes().expect("re-encoding"), bytes);
    }

    #[test]
    fn pre_mlsag_bytes_exclude_all_count_prefixes() {
        let bytes = pre_mlsag_range_proof_hash_bytes(&[proof(6), proof(7)]);
        assert_eq!(bytes.len(), (2 * 6 + 2 * (6 + 7)) * 32);
        assert_eq!(&bytes[..32], &key(1));
        assert_eq!(&bytes[5 * 32..6 * 32], &key(6));
        assert_eq!(&bytes[6 * 32..7 * 32], &key(7));
        assert_eq!(&bytes[12 * 32..13 * 32], &key(8));
        assert_eq!(&bytes[18 * 32..19 * 32], &key(1));
    }

    #[test]
    fn invalid_bulletproof_shapes_are_rejected() {
        let mut mismatched = proof(6);
        mismatched.r.pop();
        assert_eq!(mismatched.validate(), Err(CodecError::LengthOverflow));
        assert_eq!(proof(5).validate(), Err(CodecError::LengthOverflow));
        assert_eq!(proof(11).validate(), Err(CodecError::LengthOverflow));
    }

    #[test]
    fn prunable_rejects_noncanonical_proof_count() {
        let bytes = [0x80, 0x00];
        assert_eq!(
            RctSigPrunable::from_bytes(&bytes, RctType::BulletproofPlus, 1, 1, 16),
            Err(CodecError::NonCanonicalVarint)
        );
    }

    #[test]
    fn prunable_enforces_output_proof_capacity() {
        let prunable = RctSigPrunable::BulletproofPlus {
            bulletproofs_plus: vec![proof(6)],
            clsags: Vec::new(),
            pseudo_outs: Vec::new(),
        };
        let bytes = prunable.to_bytes().expect("prunable encoding");
        assert_eq!(
            RctSigPrunable::from_bytes(&bytes, RctType::BulletproofPlus, 0, 2, 16),
            Err(CodecError::LengthOverflow)
        );
    }
}
