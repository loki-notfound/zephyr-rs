//! Multi-asset Zephyr wallet scanning, balances, and reorg rollback.
//!
//! `WalletScanner` implements strict view-only output ownership detection and
//! optional spend-key key images. `BalanceTracker` maintains per-asset UTXO
//! balances, unlock ages, and deterministic rollback.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod ledger;
mod scanner;
mod transaction;

pub use ledger::{
    AssetBalance, BalanceTracker, Balances, COINBASE_UNLOCK_BLOCKS, NORMAL_UNLOCK_BLOCKS,
};
pub use scanner::{Subaddress, WalletScanner};
pub use transaction::{OwnedOutput, ScannableOutput, ScannableTransaction};
pub use zephyr_crypto::AddressKind;

use thiserror::Error;
use zephyr_crypto::CryptoError;
use zephyr_primitives::CodecError;

/// Errors returned by wallet helpers.
#[derive(Debug, Error)]
pub enum WalletError {
    /// A cryptographic operation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// A primitive transaction could not be decoded.
    #[error(transparent)]
    Codec(#[from] CodecError),
    /// A subaddress index was not registered.
    #[error("unknown subaddress {major}/{minor}")]
    UnknownSubaddress {
        /// Major index.
        major: u32,
        /// Minor index.
        minor: u32,
    },
    /// A height was beyond the tracked tip.
    #[error("height {height} is above tip {tip}")]
    HeightAboveTip {
        /// Requested height.
        height: u64,
        /// Current tip.
        tip: u64,
    },
    /// No transaction public key was present in the extra field.
    #[error("transaction public key is missing from extra")]
    MissingTxPublicKey,
    /// The extra field used an unknown tag.
    #[error("invalid transaction extra field")]
    InvalidTxExtra,
    /// The output asset was not one of ZPH, ZSD, ZRS, or ZYS.
    #[error("unknown output asset type")]
    UnknownAsset,
    /// The RingCT base section was absent when one was required.
    #[error("invalid RingCT base section")]
    InvalidRct,
    /// Only RingCT v2 amount decryption is supported.
    #[error("unsupported RingCT type {0}")]
    UnsupportedRctType(u8),
}
