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

pub mod difficulty;
pub mod p2p;
pub mod rpc;
pub mod storage;
pub mod validator;

pub use rpc::{error_code, spawn, HttpRequest, RpcContext, RpcError, RpcServer};
pub use storage::{
    from_hex, to_hex, BlockRecord, ChainTip, Hash32, HeightMeta, NodeError, NodeStore, OutputEntry,
    ReserveSnapshot,
};
pub use validator::{
    block_id_from_parts, block_reward, build_reserve_snapshot, median_timestamp,
    next_generated_coins, BlockRewards, BlockValidator, ChainLink, FixedDifficultyVerifier,
    LedgerView, PowVerifier, PricingRecordSource, ReserveDelta, SharedPowVerifier,
    TxClassification, TxOutcome, ValidationContext, ValidationError, ValidatorConfig,
    BLOCK_FUTURE_TIME_LIMIT, RING_SIZE, TIMESTAMP_CHECK_WINDOW,
};
