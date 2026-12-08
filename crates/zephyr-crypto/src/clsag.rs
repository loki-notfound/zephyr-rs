//! CLSAG signing and verification.
//!
//! The signature is owned by this crate and uses Zephyr key types, while the
//! consensus algorithm and transcript are provided by `monero-oxide`.

use monero_oxide::ed25519::{CompressedPoint, Point, Scalar};
use monero_oxide::ringct::clsag::{Clsag as MoneroClsag, ClsagError};
pub use monero_oxide::ringct::clsag::{ClsagContext, Decoys};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::pedersen::{
    compressed_from_public, monero_scalar, public_from_compressed, secret_from_scalar,
    CommitmentOpening,
};
use crate::{KeyImage, PublicKey, SecretKey};

/// An owned CLSAG signature using Zephyr's serializable key types.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClsagSignature {
    /// Responses for each ring member.
    pub s: Vec<SecretKey>,
    /// First challenge in the ring.
    pub c1: SecretKey,
    /// Commitment mask difference scaled by the signer's key image generator.
    pub d: PublicKey,
}

impl ClsagSignature {
    /// Convert an owned `monero-oxide` CLSAG.
    #[must_use]
    pub fn from_monero(signature: MoneroClsag) -> Self {
        Self {
            s: signature.s.into_iter().map(secret_from_scalar).collect(),
            c1: secret_from_scalar(signature.c1),
            d: public_from_compressed(signature.D),
        }
    }

    /// Convert to a `monero-oxide` CLSAG, checking scalar canonicality.
    pub fn to_monero(&self) -> Result<MoneroClsag, ClsagError> {
        Ok(MoneroClsag {
            s: self
                .s
                .iter()
                .map(|response| canonical_scalar(response, ClsagError::InvalidS))
                .collect::<Result<Vec<_>, _>>()?,
            c1: canonical_scalar(&self.c1, ClsagError::InvalidC1)?,
            D: compressed_from_public(&self.d),
        })
    }

    /// Verify this signature over a ring of one-time keys and commitments.
    ///
    /// `msg_hash` must be the exact RingCT signature message hash. In
    /// particular, it must already bind the transaction prefix and range proof.
    pub fn verify(
        &self,
        ring: &[[PublicKey; 2]],
        key_image: &KeyImage,
        pseudo_out: &PublicKey,
        msg_hash: &[u8; 32],
    ) -> Result<(), ClsagError> {
        let ring = ring
            .iter()
            .map(|member| {
                [
                    compressed_from_public(&member[0]),
                    compressed_from_public(&member[1]),
                ]
            })
            .collect();
        self.to_monero()?.verify(
            ring,
            &CompressedPoint::from(key_image.0),
            &compressed_from_public(pseudo_out),
            msg_hash,
        )
    }

    /// Verify this signature using the ring retained in a [`Decoys`] value.
    pub fn verify_decoys(
        &self,
        decoys: &Decoys,
        key_image: &KeyImage,
        pseudo_out: &PublicKey,
        msg_hash: &[u8; 32],
    ) -> Result<(), ClsagError> {
        let ring = decoys
            .ring()
            .iter()
            .map(|member| [member[0].compress(), member[1].compress()])
            .collect();
        self.to_monero()?.verify(
            ring,
            &CompressedPoint::from(key_image.0),
            &compressed_from_public(pseudo_out),
            msg_hash,
        )
    }
}

/// One private input to the aggregate CLSAG signing operation.
///
/// Both fields zeroize themselves on drop, so the struct can be destructured
/// without leaving secret copies behind.
#[derive(Clone)]
pub struct ClsagSigningInput {
    /// Discrete logarithm of the signing ring member's one-time public key.
    pub one_time_key: SecretKey,
    /// Decoy ring and opening for the signing member's input commitment.
    pub context: ClsagContext,
}

impl ClsagSigningInput {
    /// Create a signing input from an existing context.
    #[must_use]
    pub fn new(one_time_key: SecretKey, context: ClsagContext) -> Self {
        Self {
            one_time_key,
            context,
        }
    }

    /// Build a signing input from decoys and the real input commitment opening.
    pub fn from_decoys(
        one_time_key: SecretKey,
        decoys: Decoys,
        opening: &CommitmentOpening,
    ) -> Result<Self, ClsagError> {
        Ok(Self::new(one_time_key, signing_context(decoys, opening)?))
    }
}

impl From<(SecretKey, ClsagContext)> for ClsagSigningInput {
    fn from((one_time_key, context): (SecretKey, ClsagContext)) -> Self {
        Self::new(one_time_key, context)
    }
}

/// Construct validated decoy data from Zephyr public keys and commitments.
///
/// Offsets are relative to the previous ring position, with the first offset
/// measured from zero. Every offset after the first must be nonzero and the
/// cumulative positions must not overflow.
pub fn build_decoys(
    offsets: Vec<u64>,
    signer_index: u8,
    ring: &[[PublicKey; 2]],
) -> Result<Decoys, ClsagError> {
    let ring = ring
        .iter()
        .map(|member| {
            Ok([
                decode_ring_point(&member[0])?,
                decode_ring_point(&member[1])?,
            ])
        })
        .collect::<Result<Vec<_>, ClsagError>>()?;
    Decoys::new(offsets, signer_index, ring).ok_or(ClsagError::InvalidRing)
}

/// Create a CLSAG context after checking the opening against the real member.
pub fn signing_context(
    decoys: Decoys,
    opening: &CommitmentOpening,
) -> Result<ClsagContext, ClsagError> {
    ClsagContext::new(decoys, opening.to_monero())
}

/// Sign a balanced set of RingCT inputs with OS-provided randomness.
///
/// `sum_output_masks` is the sum of all output commitment masks. The last
/// pseudo-output mask is selected so the input and output commitment sums
/// balance. The returned pairs contain each signature and its pseudo-output.
pub fn sign(
    inputs: Vec<ClsagSigningInput>,
    sum_output_masks: &SecretKey,
    msg_hash: [u8; 32],
) -> Result<Vec<(ClsagSignature, PublicKey)>, ClsagError> {
    let inputs = inputs
        .into_iter()
        .map(|input| {
            (
                Zeroizing::new(monero_scalar(&input.one_time_key)),
                input.context,
            )
        })
        .collect();
    MoneroClsag::sign(
        &mut OsRng,
        inputs,
        monero_scalar(sum_output_masks),
        msg_hash,
    )
    .map(|signatures| {
        signatures
            .into_iter()
            .map(|(signature, pseudo_out)| {
                (
                    ClsagSignature::from_monero(signature),
                    public_from_compressed(pseudo_out.compress()),
                )
            })
            .collect()
    })
}

fn canonical_scalar(secret: &SecretKey, error: ClsagError) -> Result<Scalar, ClsagError> {
    Scalar::read(&mut secret.0.as_slice()).map_err(|_| error)
}

fn decode_ring_point(point: &PublicKey) -> Result<Point, ClsagError> {
    compressed_from_public(point)
        .decompress()
        .ok_or(ClsagError::InvalidRing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{generate_key_image, public_key_from_secret};

    fn scalar(byte: u8) -> SecretKey {
        SecretKey([byte; 32])
    }

    #[test]
    fn sign_and_verify_clsag() {
        let one_time_key = scalar(7);
        let opening = CommitmentOpening::new(scalar(3), 42);
        let decoy_openings = [
            CommitmentOpening::new(scalar(4), 10),
            CommitmentOpening::new(scalar(5), 20),
        ];
        let ring = [
            [
                public_key_from_secret(&scalar(11)),
                decoy_openings[0].commitment(),
            ],
            [public_key_from_secret(&one_time_key), opening.commitment()],
            [
                public_key_from_secret(&scalar(13)),
                decoy_openings[1].commitment(),
            ],
        ];
        let decoys = build_decoys(vec![10, 1, 1], 1, &ring).unwrap();
        let input =
            ClsagSigningInput::from_decoys(one_time_key.clone(), decoys.clone(), &opening).unwrap();
        let output_mask = scalar(9);
        let msg_hash = [42_u8; 32];
        let signed = sign(vec![input], &output_mask, msg_hash).unwrap();
        assert_eq!(signed.len(), 1);
        let (signature, pseudo_out) = &signed[0];

        let expected_pseudo = CommitmentOpening::new(output_mask, 42).commitment();
        assert_eq!(*pseudo_out, expected_pseudo);
        let key_image = generate_key_image(&ring[1][0], &one_time_key).unwrap();
        signature
            .verify(&ring, &key_image, pseudo_out, &msg_hash)
            .unwrap();
        signature
            .verify_decoys(&decoys, &key_image, pseudo_out, &msg_hash)
            .unwrap();

        assert!(signature
            .verify(&ring, &key_image, pseudo_out, &[43_u8; 32])
            .is_err());
        let round_trip = ClsagSignature::from_monero(signature.to_monero().unwrap());
        assert_eq!(round_trip, *signature);
    }
}
