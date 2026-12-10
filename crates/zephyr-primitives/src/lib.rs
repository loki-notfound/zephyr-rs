//! Core Zephyr Protocol primitives.
//!
//! This crate is `no_std` compatible unless the `std` feature is enabled. It
//! contains the network and hard-fork constants extracted from the C++
//! reference implementation, the multi-asset identifiers, atomic amount
//! helpers, and CryptoNote binary codecs.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

pub mod amount;
pub mod asset;
pub mod checkpoints;
pub mod codec;
pub mod hardforks;
pub mod hash;
pub mod hex;
pub mod network;
pub mod rct;
pub mod types;
pub mod varint;
pub mod weight;

pub use amount::{AtomicAmount, COIN, DISPLAY_DECIMAL_POINT};
pub use asset::Asset;
pub use checkpoints::{checkpoints_for, JSON_HASH_FILE_NAME, MAINNET_CHECKPOINTS};
pub use codec::{CodecError, Reader, Writer};
pub use hardforks::{
    fork_height_for_version, fork_version_for_height, HardFork, HardForkSchedule,
    AUDIT_FORK_HEIGHT, HF_VERSION_AUDIT, HF_VERSION_AUDIT_EXTENSION, HF_VERSION_DJED,
    HF_VERSION_PAUSE, HF_VERSION_PR_UPDATE, HF_VERSION_V11, HF_VERSION_V11_FORK_HEIGHT,
    HF_VERSION_V5, HF_VERSION_V6, HF_VERSION_V7, YIELD_FORK_HEIGHT,
};
pub use hash::{cn_fast_hash, hash_three, tree_hash, Hash, NULL_HASH};
pub use hex::{decode_hex, decode_hex_array, hex_nibble};
pub use network::{Network, NetworkConfig};
pub use types::{
    pricing_record_size, Block, BlockHeader, Signature, Transaction, TransactionPrefix, TxIn,
    TxOut, TxOutTarget, TxOutToScript, CURRENT_TRANSACTION_VERSION,
};
pub use weight::{transaction_weight, transaction_weight_clawback, WeightError};
