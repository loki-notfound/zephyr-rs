//! Pedersen commitments and scalar/point helpers for RingCT.
//!
//! Commitments use Monero's `C = mask * G + amount * H` convention. The
//! [`zero_commitment`] helper implements Monero's unblinded commitment, whose
//! mask is one rather than zero.

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use curve25519_dalek::traits::{Identity, MultiscalarMul, VartimeMultiscalarMul};
use monero_oxide::ed25519::{Commitment, CompressedPoint, Scalar};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CryptoError, PublicKey, SecretKey};

/// Monero and Zephyr's amount generator `H`.
///
/// This is the same encoding as [`CompressedPoint::H`].
pub const H: PublicKey = PublicKey([
    139, 101, 89, 112, 21, 55, 153, 175, 42, 234, 220, 159, 241, 173, 208, 234, 108, 114, 81, 213,
    65, 84, 207, 169, 44, 23, 58, 13, 211, 156, 31, 148,
]);

/// Errors returned by commitment and multiscalar operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PedersenError {
    /// The scalar and point slices had different lengths.
    #[error("multiscalar inputs have different lengths")]
    LengthMismatch,
    /// A compressed public key was not a canonically encoded Ed25519 point.
    #[error("invalid Ed25519 point")]
    InvalidPoint,
}

impl From<CryptoError> for PedersenError {
    fn from(_: CryptoError) -> Self {
        Self::InvalidPoint
    }
}

/// The private opening of a Pedersen commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CommitmentOpening {
    /// Blinding scalar multiplying `G`.
    pub mask: SecretKey,
    /// Amount in atomic units.
    pub amount: u64,
}

impl CommitmentOpening {
    /// Create a commitment opening.
    #[must_use]
    pub const fn new(mask: SecretKey, amount: u64) -> Self {
        Self { mask, amount }
    }

    /// Compute `mask * G + amount * H`.
    #[must_use]
    pub fn commitment(&self) -> PublicKey {
        public_from_compressed(self.to_monero().commit().compress())
    }

    /// Convert to the corresponding `monero-oxide` opening.
    #[must_use]
    pub fn to_monero(&self) -> Commitment {
        Commitment::new(monero_scalar(&self.mask), self.amount)
    }

    /// Convert from a `monero-oxide` opening.
    #[must_use]
    pub fn from_monero(opening: &Commitment) -> Self {
        Self {
            mask: secret_from_scalar(opening.mask),
            amount: opening.amount,
        }
    }
}

/// Compute Monero's unblinded commitment `G + amount * H`.
///
/// In particular, `zero_commitment(0)` is `G`, not the identity point.
#[must_use]
pub fn zero_commitment(amount: u64) -> PublicKey {
    CommitmentOpening::new(secret_from_scalar(Scalar::ONE), amount).commitment()
}

/// Add compressed commitments, returning the identity for an empty slice.
///
/// Every input must use a canonical Ed25519 encoding.
pub fn sum_commitments(commitments: &[PublicKey]) -> Result<PublicKey, PedersenError> {
    let mut sum = EdwardsPoint::identity();
    for commitment in commitments {
        sum += decode_point(commitment)?;
    }
    Ok(PublicKey(sum.compress().to_bytes()))
}

/// Hash a domain and message to a scalar with Keccak-256.
///
/// The hashed transcript is `u64_le(domain.len()) || domain || data`. Encoding
/// the domain length prevents ambiguous pairs of domain and message values.
#[must_use]
pub fn hash_to_scalar(domain: &[u8], data: &[u8]) -> SecretKey {
    let domain_len = u64::try_from(domain.len()).expect("a byte slice cannot exceed u64::MAX");
    let mut hasher = Keccak256::new();
    hasher.update(domain_len.to_le_bytes());
    hasher.update(domain);
    hasher.update(data);
    SecretKey(DalekScalar::from_bytes_mod_order(hasher.finalize().into()).to_bytes())
}

/// Evaluate a multiscalar multiplication with constant-time scalar handling.
///
/// An empty pair of slices evaluates to the identity point.
pub fn multiscalar_mul(
    scalars: &[SecretKey],
    points: &[PublicKey],
) -> Result<PublicKey, PedersenError> {
    let (scalars, points) = decode_multiscalar_inputs(scalars, points)?;
    Ok(PublicKey(
        EdwardsPoint::multiscalar_mul(scalars, points)
            .compress()
            .to_bytes(),
    ))
}

/// Evaluate a multiscalar multiplication using variable-time point operations.
///
/// This is intended for public verification data. Secret scalars should use
/// [`multiscalar_mul`] instead. An empty pair of slices evaluates to identity.
pub fn vartime_multiscalar_mul(
    scalars: &[SecretKey],
    points: &[PublicKey],
) -> Result<PublicKey, PedersenError> {
    let (scalars, points) = decode_multiscalar_inputs(scalars, points)?;
    Ok(PublicKey(
        EdwardsPoint::vartime_multiscalar_mul(scalars, points)
            .compress()
            .to_bytes(),
    ))
}

fn decode_multiscalar_inputs(
    scalars: &[SecretKey],
    points: &[PublicKey],
) -> Result<(Vec<DalekScalar>, Vec<EdwardsPoint>), PedersenError> {
    if scalars.len() != points.len() {
        return Err(PedersenError::LengthMismatch);
    }
    let scalars = scalars
        .iter()
        .map(|scalar| DalekScalar::from_bytes_mod_order(scalar.0))
        .collect();
    let points = points
        .iter()
        .map(decode_point)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((scalars, points))
}

fn decode_point(point: &PublicKey) -> Result<EdwardsPoint, PedersenError> {
    CompressedPoint::from(point.0)
        .decompress()
        .map(monero_oxide::ed25519::Point::into)
        .ok_or(PedersenError::InvalidPoint)
}

pub(crate) fn monero_scalar(secret: &SecretKey) -> Scalar {
    Scalar::from(DalekScalar::from_bytes_mod_order(secret.0))
}

pub(crate) fn secret_from_scalar(scalar: Scalar) -> SecretKey {
    SecretKey(<[u8; 32]>::from(scalar))
}

pub(crate) fn compressed_from_public(public: &PublicKey) -> CompressedPoint {
    CompressedPoint::from(public.0)
}

pub(crate) fn public_from_compressed(point: CompressedPoint) -> PublicKey {
    PublicKey(point.to_bytes())
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::constants::ED25519_BASEPOINT_COMPRESSED;

    use super::*;

    fn scalar(byte: u8) -> SecretKey {
        SecretKey([byte; 32])
    }

    #[test]
    fn generator_and_zero_commitment_match_monero() {
        assert_eq!(H.0, CompressedPoint::H.to_bytes());
        assert_eq!(zero_commitment(0).0, ED25519_BASEPOINT_COMPRESSED.0);
        let opening = CommitmentOpening::new(secret_from_scalar(Scalar::ONE), 123);
        assert_eq!(opening.commitment(), zero_commitment(123));
    }

    #[test]
    fn commitments_add_and_multiscalar_mul_agree() {
        let left = CommitmentOpening::new(scalar(3), 11);
        let right = CommitmentOpening::new(scalar(5), 22);
        let combined = CommitmentOpening::new(
            SecretKey(
                (DalekScalar::from_bytes_mod_order(left.mask.0)
                    + DalekScalar::from_bytes_mod_order(right.mask.0))
                .to_bytes(),
            ),
            33,
        );
        let commitments = [left.commitment(), right.commitment()];
        assert_eq!(
            sum_commitments(&commitments).unwrap(),
            combined.commitment()
        );

        let one = SecretKey(DalekScalar::ONE.to_bytes());
        let scalars = [one.clone(), one];
        assert_eq!(
            multiscalar_mul(&scalars, &commitments).unwrap(),
            combined.commitment()
        );
        assert_eq!(
            vartime_multiscalar_mul(&scalars, &commitments).unwrap(),
            combined.commitment()
        );
    }

    #[test]
    fn domain_separation_is_unambiguous() {
        assert_ne!(hash_to_scalar(b"ab", b"c"), hash_to_scalar(b"a", b"bc"));
        assert_eq!(
            hash_to_scalar(b"domain", b"message"),
            hash_to_scalar(b"domain", b"message")
        );
    }
}
