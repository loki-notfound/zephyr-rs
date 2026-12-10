//! Pure Rust Zephyr node storage, consensus validation, and restricted
//! JSON-RPC surface.
//!
//! The storage layer is a transactional `redb` database with no `unsafe` in
//! this crate. The validator replays block headers, pricing records, and Djed
//! reserve transitions deterministically. The RPC surface is intentionally
//! restricted to the read-only methods needed by the differential harness.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
// The `get_info` response has more than the default macro recursion budget.
#![recursion_limit = "256"]

pub mod bootstrap;
pub mod checkpoints;
pub mod difficulty;
pub mod import;
pub mod p2p;
pub mod pow;
pub mod rpc;
pub mod storage;
pub mod validator;

pub use checkpoints::{CheckpointError, Checkpoints};
pub use rpc::{error_code, spawn, HttpRequest, RpcContext, RpcError, RpcServer};
pub use storage::{
    block_weight, from_hex, to_hex, BlockRecord, ChainTip, Hash32, HeightMeta, NodeError,
    NodeStore, OutputEntry, ReserveSnapshot,
};
pub use validator::{
    add_fee, block_id_from_parts, block_reward, build_reserve_snapshot, fee_asset_key,
    governance_reward_key_matches, median_timestamp, next_generated_coins, transaction_fee,
    validate_miner_reward, BlockRewards, BlockValidator, ChainLink, FeeMap,
    FixedDifficultyVerifier, LedgerView, PowVerifier, PricingRecordSource, ReserveDelta,
    SharedPowVerifier, TxClassification, TxOutcome, ValidationContext, ValidationError,
    ValidatorConfig, BLOCK_FUTURE_TIME_LIMIT, RING_SIZE, TIMESTAMP_CHECK_WINDOW,
};
