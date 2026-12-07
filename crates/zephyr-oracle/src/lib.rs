//! Zephyr oracle pricing records.
//!
//! The C++ reference serialises a pricing record as a fixed-size packed byte
//! blob selected by hard-fork version. The canonical signed message is a tiny
//! JSON object, not the full record.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zephyr_primitives::hardforks::{HF_VERSION_DJED, HF_VERSION_PR_UPDATE, HF_VERSION_V6};

/// Legacy v1 pricing record size (`pricing_record_pre`).
pub const PRICING_RECORD_V1_SIZE: usize = 24;
/// v2 pricing record size.
pub const PRICING_RECORD_V2_SIZE: usize = 120;
/// v3 pricing record size.
pub const PRICING_RECORD_V3_SIZE: usize = 136;
/// v4 pricing record size, including `yield_price`.
pub const PRICING_RECORD_V4_SIZE: usize = 144;

/// Length of the RSA signature stored inside every non-legacy record.
pub const SIGNATURE_LEN: usize = 64;

/// Wire version of a pricing record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PricingRecordVersion {
    /// HF1 and HF2: three `u64` fields only.
    V1,
    /// HF3: spot through reserve moving averages plus signature.
    V2,
    /// HF4 and HF5: v2 plus reserve ratios.
    V3,
    /// HF6 and later: v3 plus `yield_price`.
    V4,
}

impl PricingRecordVersion {
    /// Select the wire version used by a hard-fork version, exactly as
    /// `serialization/pricing_record.h` does.
    #[must_use]
    pub const fn for_hard_fork(hf_version: u8) -> Self {
        if hf_version >= HF_VERSION_V6 {
            Self::V4
        } else if hf_version >= HF_VERSION_PR_UPDATE {
            Self::V3
        } else if hf_version >= HF_VERSION_DJED {
            Self::V2
        } else {
            Self::V1
        }
    }

    /// Fixed wire size in bytes.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::V1 => PRICING_RECORD_V1_SIZE,
            Self::V2 => PRICING_RECORD_V2_SIZE,
            Self::V3 => PRICING_RECORD_V3_SIZE,
            Self::V4 => PRICING_RECORD_V4_SIZE,
        }
    }
}

/// Errors returned by oracle helpers.
#[derive(Debug, Error)]
pub enum OracleError {
    /// Input was shorter than the selected record version.
    #[error("pricing record needs {expected} bytes, got {actual}")]
    Truncated {
        /// Required size.
        expected: usize,
        /// Provided size.
        actual: usize,
    },
    /// Trailing bytes were present after the record.
    #[error("pricing record has {0} trailing bytes")]
    TrailingBytes(usize),
    /// The PEM encoded oracle key could not be parsed.
    #[error("invalid oracle public key: {0}")]
    InvalidPublicKey(String),
    /// Signature verification failed.
    #[error("pricing record signature verification failed")]
    InvalidSignature,
    /// The record was structurally malformed.
    #[error("malformed pricing record: {0}")]
    Malformed(String),
}

/// A Zephyr oracle pricing record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PricingRecord {
    /// Spot ZEPH price in atomic USD units.
    pub spot: u64,
    /// 24 hour moving average of the spot price.
    pub moving_average: u64,
    /// Spot stable coin price.
    pub stable: u64,
    /// 24 hour moving average of the stable coin price.
    pub stable_ma: u64,
    /// Spot reserve coin price.
    pub reserve: u64,
    /// 24 hour moving average of the reserve coin price.
    pub reserve_ma: u64,
    /// Spot reserve ratio.
    pub reserve_ratio: u64,
    /// 24 hour moving average of the reserve ratio.
    pub reserve_ratio_ma: u64,
    /// Yield coin price. Only serialised from HF6 onward.
    pub yield_price: u64,
    /// Oracle timestamp in seconds.
    pub timestamp: u64,
    /// RSA-512 PKCS#1 v1.5 SHA-256 signature over the canonical message.
    #[serde(with = "signature_serde")]
    pub signature: [u8; SIGNATURE_LEN],
}

mod signature_serde {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        signature: &[u8; 64],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex(signature))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.len() != 128 {
            return Err(D::Error::custom("signature must be 128 hex characters"));
        }
        let mut out = [0_u8; 64];
        for (index, chunk) in text.as_bytes().chunks_exact(2).enumerate() {
            let chunk = std::str::from_utf8(chunk).map_err(D::Error::custom)?;
            out[index] = u8::from_str_radix(chunk, 16).map_err(D::Error::custom)?;
        }
        Ok(out)
    }

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl Default for PricingRecord {
    fn default() -> Self {
        Self {
            spot: 0,
            moving_average: 0,
            stable: 0,
            stable_ma: 0,
            reserve: 0,
            reserve_ma: 0,
            reserve_ratio: 0,
            reserve_ratio_ma: 0,
            yield_price: 0,
            timestamp: 0,
            signature: [0_u8; SIGNATURE_LEN],
        }
    }
}

impl PricingRecord {
    /// Decode a pricing record from the start of `bytes`, using the wire
    /// version selected by `hf_version`. Returns the record and bytes consumed.
    pub fn from_bytes(bytes: &[u8], hf_version: u8) -> Result<(Self, usize), OracleError> {
        let version = PricingRecordVersion::for_hard_fork(hf_version);
        let size = version.size();
        if bytes.len() < size {
            return Err(OracleError::Truncated {
                expected: size,
                actual: bytes.len(),
            });
        }
        let input = &bytes[..size];
        let mut record = Self::default();
        match version {
            PricingRecordVersion::V1 => {
                // The v1 struct in the reference is not actually populated into
                // the runtime record; read_from_pr zeroes every field.
            }
            PricingRecordVersion::V2 => {
                record.spot = read_u64(input, 0);
                record.moving_average = read_u64(input, 8);
                record.stable = read_u64(input, 16);
                record.stable_ma = read_u64(input, 24);
                record.reserve = read_u64(input, 32);
                record.reserve_ma = read_u64(input, 40);
                record.timestamp = read_u64(input, 48);
                record.signature.copy_from_slice(&input[56..120]);
            }
            PricingRecordVersion::V3 => {
                record.spot = read_u64(input, 0);
                record.moving_average = read_u64(input, 8);
                record.stable = read_u64(input, 16);
                record.stable_ma = read_u64(input, 24);
                record.reserve = read_u64(input, 32);
                record.reserve_ma = read_u64(input, 40);
                record.reserve_ratio = read_u64(input, 48);
                record.reserve_ratio_ma = read_u64(input, 56);
                record.timestamp = read_u64(input, 64);
                record.signature.copy_from_slice(&input[72..136]);
            }
            PricingRecordVersion::V4 => {
                record.spot = read_u64(input, 0);
                record.moving_average = read_u64(input, 8);
                record.stable = read_u64(input, 16);
                record.stable_ma = read_u64(input, 24);
                record.reserve = read_u64(input, 32);
                record.reserve_ma = read_u64(input, 40);
                record.reserve_ratio = read_u64(input, 48);
                record.reserve_ratio_ma = read_u64(input, 56);
                record.yield_price = read_u64(input, 64);
                record.timestamp = read_u64(input, 72);
                record.signature.copy_from_slice(&input[80..144]);
            }
        }
        Ok((record, size))
    }

    /// Decode a complete pricing record and reject trailing bytes.
    pub fn from_bytes_exact(bytes: &[u8], hf_version: u8) -> Result<Self, OracleError> {
        let (record, consumed) = Self::from_bytes(bytes, hf_version)?;
        if consumed != bytes.len() {
            return Err(OracleError::TrailingBytes(bytes.len() - consumed));
        }
        Ok(record)
    }

    /// Encode using the wire version selected by `hf_version`.
    #[must_use]
    pub fn to_bytes(&self, hf_version: u8) -> Vec<u8> {
        let version = PricingRecordVersion::for_hard_fork(hf_version);
        let mut out = Vec::with_capacity(version.size());
        match version {
            PricingRecordVersion::V1 => out.resize(PRICING_RECORD_V1_SIZE, 0),
            PricingRecordVersion::V2 => {
                push_u64(&mut out, self.spot);
                push_u64(&mut out, self.moving_average);
                push_u64(&mut out, self.stable);
                push_u64(&mut out, self.stable_ma);
                push_u64(&mut out, self.reserve);
                push_u64(&mut out, self.reserve_ma);
                push_u64(&mut out, self.timestamp);
                out.extend_from_slice(&self.signature);
            }
            PricingRecordVersion::V3 => {
                push_u64(&mut out, self.spot);
                push_u64(&mut out, self.moving_average);
                push_u64(&mut out, self.stable);
                push_u64(&mut out, self.stable_ma);
                push_u64(&mut out, self.reserve);
                push_u64(&mut out, self.reserve_ma);
                push_u64(&mut out, self.reserve_ratio);
                push_u64(&mut out, self.reserve_ratio_ma);
                push_u64(&mut out, self.timestamp);
                out.extend_from_slice(&self.signature);
            }
            PricingRecordVersion::V4 => {
                push_u64(&mut out, self.spot);
                push_u64(&mut out, self.moving_average);
                push_u64(&mut out, self.stable);
                push_u64(&mut out, self.stable_ma);
                push_u64(&mut out, self.reserve);
                push_u64(&mut out, self.reserve_ma);
                push_u64(&mut out, self.reserve_ratio);
                push_u64(&mut out, self.reserve_ratio_ma);
                push_u64(&mut out, self.yield_price);
                push_u64(&mut out, self.timestamp);
                out.extend_from_slice(&self.signature);
            }
        }
        out
    }

    /// Canonical JSON message signed by the oracle, matching
    /// `pricing_record::verifySignature`.
    #[must_use]
    pub fn canonical_message(&self, hf_version: u8) -> String {
        if hf_version <= HF_VERSION_PR_UPDATE {
            format!(
                "{{\"spot\":{},\"moving_average\":{},\"timestamp\":{}}}",
                self.spot, self.moving_average, self.timestamp
            )
        } else {
            format!(
                "{{\"spot\":{},\"timestamp\":{}}}",
                self.spot, self.timestamp
            )
        }
    }

    /// SHA-256 of the canonical signed message.
    #[must_use]
    pub fn canonical_digest(&self, hf_version: u8) -> [u8; 32] {
        Sha256::digest(self.canonical_message(hf_version).as_bytes()).into()
    }

    /// Verify the stored signature against a PEM encoded RSA public key.
    pub fn verify_signature(
        &self,
        public_key_pem: &str,
        hf_version: u8,
    ) -> Result<(), OracleError> {
        let key = RsaPublicKey::from_public_key_pem(public_key_pem)
            .map_err(|error| OracleError::InvalidPublicKey(error.to_string()))?;
        let digest = self.canonical_digest(hf_version);
        key.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &self.signature)
            .map_err(|_| OracleError::InvalidSignature)
    }

    /// True when every field is zero, matching `pricing_record::empty`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// True when any of the six base rates is zero.
    #[must_use]
    pub fn has_missing_rates(&self, hf_version: u8) -> bool {
        let missing = self.spot == 0
            || self.moving_average == 0
            || self.stable == 0
            || self.stable_ma == 0
            || self.reserve == 0
            || self.reserve_ma == 0;
        if hf_version <= HF_VERSION_DJED {
            missing
        } else if hf_version <= HF_VERSION_PR_UPDATE {
            missing || self.reserve_ratio == 0
        } else if hf_version == 5 {
            missing || self.reserve_ratio == 0 || self.reserve_ratio_ma == 0
        } else {
            missing
                || self.reserve_ratio == 0
                || self.reserve_ratio_ma == 0
                || self.yield_price == 0
        }
    }

    /// True when the essential spot, stable, reserve, and reserve-ratio rates
    /// are present, matching `pricing_record::has_essential_rates`.
    #[must_use]
    pub fn has_essential_rates(&self, hf_version: u8) -> bool {
        let essential = self.spot != 0 && self.stable != 0 && self.reserve != 0;
        if hf_version <= HF_VERSION_DJED {
            essential
        } else {
            essential && self.reserve_ratio != 0
        }
    }

    /// Validate the record for inclusion in a block, matching
    /// `pricing_record::valid` except that signature verification is left to
    /// [`Self::verify_signature`].
    pub fn validate(
        &self,
        hf_version: u8,
        block_timestamp: u64,
        previous_block_timestamp: u64,
    ) -> Result<(), OracleError> {
        if hf_version < HF_VERSION_DJED && !self.is_empty() {
            return Err(OracleError::Malformed(
                "pre-Djed block carries a non-empty pricing record".to_owned(),
            ));
        }
        if self.is_empty() {
            return Ok(());
        }
        if self.has_missing_rates(hf_version)
            && (hf_version < HF_VERSION_PR_UPDATE || !self.has_essential_rates(hf_version))
        {
            return Err(OracleError::Malformed(
                "pricing record has missing rates".to_owned(),
            ));
        }
        if self.timestamp > block_timestamp + 120 {
            return Err(OracleError::Malformed(
                "pricing record timestamp is too far in the future".to_owned(),
            ));
        }
        if self.timestamp <= previous_block_timestamp {
            return Err(OracleError::Malformed(
                "pricing record timestamp is too old".to_owned(),
            ));
        }
        Ok(())
    }
}

fn read_u64(input: &[u8], offset: usize) -> u64 {
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&input[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}
