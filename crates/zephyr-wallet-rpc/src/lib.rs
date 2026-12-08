//! Drop-in pure Rust `zephyr-wallet-rpc`.
//!
//! * [`daemon`]: blocking client for C++ `zephyrd` (`/get_blocks.bin`,
//!   `/get_hashes.bin`, `/get_o_indexes.bin`, `/get_outs.bin`,
//!   `get_output_distribution`, `get_fee_estimate`, `send_raw_transaction`).
//! * [`wallet`]: the open wallet (refresh, history, transfers).
//! * [`rpc`]: JSON-RPC 2.0 methods with `wallet_rpc_server_commands_defs.h`
//!   schemas, served over [`zephyr_http`] with Digest authentication.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod daemon;
pub mod rpc;
pub mod wallet;
