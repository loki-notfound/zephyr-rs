//! Aggregate Bulletproof+ proving and verification.
//!
//! The proof representation is owned by this crate. Conversions to and from
//! `monero-oxide` use the canonical RingCT wire encoding, avoiding any reliance
//! on private implementation fields upstream.

use std::io::{self, Read, Write};

use monero_oxide::ed25519::{CompressedPoint, Scalar};
use monero_oxide::io::{read_vec, write_vec};
use monero_oxide::ringct::bulletproofs::{self, Bulletproof, BulletproofError};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::pedersen::{compressed_from_public, CommitmentOpening};
use crate::{PublicKey, SecretKey};

const MAX_LR: usize = (bulletproofs::MAX_COMMITMENTS.ilog2() as usize) + 6;

/// Errors from Bulletproof+ construction and wire conversion.
#[derive(Debug, Error)]
pub enum BulletproofPlusError {
    /// The aggregate statement was empty or exceeded the protocol maximum.
    #[error(transparent)]
    Bulletproof(#[from] BulletproofError),
    /// The serialized proof was malformed or contained a non-canonical scalar.
    #[error("invalid Bulletproof+ encoding: {0}")]
    InvalidEncoding(#[from] io::Error),
    /// Bytes remained after the complete proof.
    #[error("trailing bytes after Bulletproof+ proof")]
    TrailingBytes,
    /// A `monero-oxide` proof was an original Bulletproof, not Bulletproof+.
    #[error("expected a Bulletproof+ proof")]
    NotPlus,
}

/// An owned aggregate Bulletproof+ in its raw RingCT field representation.
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulletproofPlus {
    /// First aggregate commitment.
    pub A: PublicKey,
    /// Weighted inner-product commitment `A1`.
    pub A1: PublicKey,
    /// Weighted inner-product commitment `B`.
    pub B: PublicKey,
    /// Final response scalar `r1`.
    pub r1: SecretKey,
    /// Final response scalar `s1`.
    pub s1: SecretKey,
    /// Final response scalar `d1`.
    pub d1: SecretKey,
    /// Left weighted inner-product round commitments.
    pub L: Vec<PublicKey>,
    /// Right weighted inner-product round commitments.
    pub R: Vec<PublicKey>,
}

impl BulletproofPlus {
    /// Parse one complete proof using the canonical RingCT encoding.
    ///
    /// This includes the length prefixes for `L` and `R`, checks scalar
    /// canonicality, bounds both vectors, and rejects trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BulletproofPlusError> {
        let mut reader = bytes;
        let proof = Self {
            A: read_point(&mut reader)?,
            A1: read_point(&mut reader)?,
            B: read_point(&mut reader)?,
            r1: read_scalar(&mut reader)?,
            s1: read_scalar(&mut reader)?,
            d1: read_scalar(&mut reader)?,
            L: read_vec(read_point, Some(MAX_LR), &mut reader)?,
            R: read_vec(read_point, Some(MAX_LR), &mut reader)?,
        };
        if !reader.is_empty() {
            return Err(BulletproofPlusError::TrailingBytes);
        }
        Ok(proof)
    }

    /// Serialize using the canonical RingCT Bulletproof+ encoding.
    #[must_use]
    #[allow(non_snake_case)]
    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(6 * 32 + (self.L.len() + self.R.len()) * 32 + 2);
        write_point(&self.A, &mut bytes).expect("writing to a byte vector cannot fail");
        write_point(&self.A1, &mut bytes).expect("writing to a byte vector cannot fail");
        write_point(&self.B, &mut bytes).expect("writing to a byte vector cannot fail");
        bytes
            .write_all(&self.r1.0)
            .expect("writing to a byte vector cannot fail");
        bytes
            .write_all(&self.s1.0)
            .expect("writing to a byte vector cannot fail");
        bytes
            .write_all(&self.d1.0)
            .expect("writing to a byte vector cannot fail");
        write_vec(write_point, &self.L, &mut bytes).expect("writing to a byte vector cannot fail");
        write_vec(write_point, &self.R, &mut bytes).expect("writing to a byte vector cannot fail");
        bytes
    }

    /// Convert a `monero-oxide` Bulletproof+ through its wire encoding.
    pub fn from_monero(proof: &Bulletproof) -> Result<Self, BulletproofPlusError> {
        if !matches!(proof, Bulletproof::Plus(_)) {
            return Err(BulletproofPlusError::NotPlus);
        }
        Self::from_bytes(&proof.serialize())
    }

    /// Convert to `monero-oxide` through the canonical wire encoding.
    ///
    /// Non-canonical response scalars are rejected by the upstream decoder.
    pub fn to_monero(&self) -> Result<Bulletproof, BulletproofPlusError> {
        let bytes = self.serialize();
        let mut reader = bytes.as_slice();
        let proof = Bulletproof::read_plus(&mut reader)?;
        if !reader.is_empty() {
            return Err(BulletproofPlusError::TrailingBytes);
        }
        Ok(proof)
    }

    /// Verify this aggregate proof against output commitments in opening order.
    ///
    /// Invalid points, malformed proof fields, a commitment count mismatch,
    /// and an invalid equation all return `false`.
    #[must_use]
    pub fn verify(&self, commitments: &[PublicKey]) -> bool {
        let commitments = commitments
            .iter()
            .map(compressed_from_public)
            .collect::<Vec<_>>();
        self.to_monero()
            .is_ok_and(|proof| proof.verify(&mut OsRng, &commitments))
    }
}

impl TryFrom<&Bulletproof> for BulletproofPlus {
    type Error = BulletproofPlusError;

    fn try_from(proof: &Bulletproof) -> Result<Self, Self::Error> {
        Self::from_monero(proof)
    }
}

impl TryFrom<&BulletproofPlus> for Bulletproof {
    type Error = BulletproofPlusError;

    fn try_from(proof: &BulletproofPlus) -> Result<Self, Self::Error> {
        proof.to_monero()
    }
}

/// Create an aggregate Bulletproof+ with OS-provided randomness.
///
/// Every opening must have an amount in `[0, 2^64)`, which is inherent in its
/// `u64` representation. The proof commits to outputs in slice order.
pub fn prove_plus(openings: &[CommitmentOpening]) -> Result<BulletproofPlus, BulletproofPlusError> {
    let openings = openings.iter().map(CommitmentOpening::to_monero).collect();
    let proof = Bulletproof::prove_plus(&mut OsRng, openings)?;
    BulletproofPlus::from_monero(&proof)
}

/// Verify an owned aggregate Bulletproof+ against output commitments.
#[must_use]
pub fn verify_plus(proof: &BulletproofPlus, commitments: &[PublicKey]) -> bool {
    proof.verify(commitments)
}

fn read_point<R: Read>(reader: &mut R) -> io::Result<PublicKey> {
    Ok(PublicKey(CompressedPoint::read(reader)?.to_bytes()))
}

fn read_scalar<R: Read>(reader: &mut R) -> io::Result<SecretKey> {
    Ok(SecretKey(<[u8; 32]>::from(Scalar::read(reader)?)))
}

fn write_point<W: Write>(point: &PublicKey, writer: &mut W) -> io::Result<()> {
    CompressedPoint::from(point.0).write(writer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar(byte: u8) -> SecretKey {
        SecretKey([byte; 32])
    }

    #[test]
    fn prove_verify_and_round_trip_bulletproof_plus() {
        let openings = [
            CommitmentOpening::new(scalar(3), 0),
            CommitmentOpening::new(scalar(5), u64::MAX),
            CommitmentOpening::new(scalar(7), 1_000_000),
        ];
        let commitments = openings
            .iter()
            .map(CommitmentOpening::commitment)
            .collect::<Vec<_>>();
        let proof = prove_plus(&openings).unwrap();
        assert!(proof.verify(&commitments));
        assert!(verify_plus(&proof, &commitments));

        let wrong_commitments = [
            commitments[0],
            CommitmentOpening::new(scalar(5), 1).commitment(),
            commitments[2],
        ];
        assert!(!proof.verify(&wrong_commitments));

        let bytes = proof.serialize();
        assert_eq!(BulletproofPlus::from_bytes(&bytes).unwrap(), proof);
        let native = proof.to_monero().unwrap();
        assert_eq!(native.serialize(), bytes);
        assert_eq!(BulletproofPlus::from_monero(&native).unwrap(), proof);
    }

    #[test]
    fn decoder_rejects_trailing_bytes() {
        let opening = CommitmentOpening::new(scalar(3), 1);
        let proof = prove_plus(&[opening]).unwrap();
        let mut bytes = proof.serialize();
        bytes.push(0);
        assert!(matches!(
            BulletproofPlus::from_bytes(&bytes),
            Err(BulletproofPlusError::TrailingBytes)
        ));
    }
}
