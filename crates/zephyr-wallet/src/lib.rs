//! Multi-asset Zephyr wallet scanning, balances, and reorg rollback.
//!
//! `WalletScanner` implements strict view-only output ownership detection and
//! optional spend-key key images. `BalanceTracker` maintains per-asset UTXO
//! balances, unlock ages, and deterministic rollback.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod history;
mod ledger;
mod proofs;
mod scanner;
mod store;
mod transaction;
pub mod tx_builder;
pub mod vault;

pub use history::{TransferDestination, TransferKind, TransferRecord};
pub use ledger::{
    transaction_key_images, AssetBalance, BalanceTracker, Balances, InsertOutcome, PendingSpend,
    COINBASE_UNLOCK_BLOCKS, CRYPTONOTE_MAX_BLOCK_NUMBER, LOCKED_TX_ALLOWED_DELTA_BLOCKS,
    LOCKED_TX_ALLOWED_DELTA_SECONDS, NORMAL_UNLOCK_BLOCKS, PENDING_SPEND_EXPIRY_BLOCKS,
};
pub use proofs::check_tx_key;
pub use scanner::{Subaddress, WalletScanner};
pub use store::{write_private_file, WalletStore};
pub use transaction::{OwnedOutput, ScannableOutput, ScannableTransaction};
pub use tx_builder::{
    construct_transaction, verify_pricing_history, verify_pricing_record, verify_transaction,
    BuildRequest, BuiltTransaction, ConversionContext, DecoySelector, Destination, FeeParams,
    GammaPicker, InputSource, OutputSource, Ring, RingMember, TransferRequest, TxBuilder,
    DEFAULT_RING_SIZE,
};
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
    /// A spend secret is required for this operation.
    #[error("operation requires a spend key")]
    ViewOnlyWallet,
    /// A wallet file uses an unsupported format version.
    #[error("unsupported wallet format version {0}")]
    UnsupportedWalletVersion(u32),
    /// Wallet file I/O failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Wallet state serialization failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Transaction construction failed.
    #[error("transaction construction failed: {0}")]
    TxBuilder(String),
    /// A sealed wallet file is malformed or uses unsupported parameters.
    #[error("sealed wallet file: {0}")]
    Sealed(String),
    /// A sealed wallet file did not authenticate: the passphrase is wrong or
    /// the file was modified.
    #[error("wallet file decryption failed: wrong password or tampered file")]
    DecryptionFailed,
    /// The wallet file is encrypted and no passphrase was supplied.
    #[error("wallet file is encrypted; a password is required")]
    PassphraseRequired,
    /// A daemon supplied pricing record failed oracle verification.
    #[error("untrusted pricing record: {0}")]
    UntrustedPricingRecord(String),
}
