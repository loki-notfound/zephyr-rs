//! Restricted Zephyr daemon HTTP JSON-RPC surface.
//!
//! The server implements the read only subset of `core_rpc_server` that a
//! wallet or a shadow sync peer needs:
//!
//! - `GET` or `POST /get_info` and `/getinfo`, aliased as `/get_height` and
//!   `/getheight`, returning the plain JSON object form,
//! - `POST /json_rpc` with the methods `get_info`, `get_last_block_header`,
//!   `get_block_header_by_height`, `get_reserve_info`, and `hard_fork_info`,
//! - the legacy `get_block` and `get_transactions` helpers that earlier phases
//!   of this workspace expose.
//!
//! Field names, types, and the restricted-mode value conventions are copied
//! from `../reference/zephyr/src/rpc/core_rpc_server.cpp` and
//! `core_rpc_server_commands_defs.h`. Every response is built from the `redb`
//! store, so the numbers are the node's own view of the chain rather than
//! canned data.
//!
//! The HTTP layer is a deliberately small blocking HTTP/1.1 subset: one
//! request per connection, `Content-Length` framing, and `Connection: close`.
//! That is enough for the reference wallet, `curl`, and the parity tests, and
//! it keeps the crate free of asynchronous runtime dependencies.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};
use zephyr_djed::reserve_info;
use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::schedule;
use zephyr_primitives::{fork_height_for_version, fork_version_for_height, Network};

use crate::difficulty::{self, DIFFICULTY_TARGET_V2, DIFFICULTY_WINDOW_V2, REWARD_BLOCKS_WINDOW};
use crate::storage::{from_hex, to_hex, NodeError, NodeStore};

/// JSON-RPC and core RPC error codes, from
/// `core_rpc_server_error_codes.h` and the epee JSON-RPC handlers.
pub mod error_code {
    /// Invalid parameter, `CORE_RPC_ERROR_CODE_WRONG_PARAM`.
    pub const WRONG_PARAM: i64 = -1;
    /// Requested height is greater than the chain height.
    pub const TOO_BIG_HEIGHT: i64 = -2;
    /// Internal error, `CORE_RPC_ERROR_CODE_INTERNAL_ERROR`.
    pub const INTERNAL_ERROR: i64 = -5;
    /// Unsupported method, the epee JSON-RPC fallthrough.
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// Malformed JSON-RPC body.
    pub const PARSE_ERROR: i64 = -32700;
}

/// The number of seconds in the block timestamp median window,
/// `BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW`.
const TIMESTAMP_CHECK_WINDOW: u64 = 60;
/// Restricted mode rounds the reported database size up to this quantum.
const DATABASE_SIZE_QUANTUM: u64 = 5 * 1024 * 1024 * 1024;
/// The C++ default hard fork voting window, `HardFork::DEFAULT_WINDOW_SIZE`.
const HARD_FORK_WINDOW: u64 = 10_080;
/// `HardFork::DEFAULT_FORKED_TIME`, one year in seconds.
const HARD_FORK_FORKED_TIME: u64 = 31_557_600;
/// `HardFork::DEFAULT_UPDATE_TIME`, half a year in seconds.
const HARD_FORK_UPDATE_TIME: u64 = 31_557_600 / 2;
/// `HardFork::State::LikelyForked`.
const HARD_FORK_STATE_LIKELY_FORKED: u32 = 0;
/// `HardFork::State::UpdateNeeded`.
const HARD_FORK_STATE_UPDATE_NEEDED: u32 = 1;
/// `HardFork::State::Ready`.
const HARD_FORK_STATE_READY: u32 = 2;

/// An error returned by a restricted RPC method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    /// Numeric error code.
    pub code: i64,
    /// Human readable message.
    pub message: String,
}

impl RpcError {
    /// Build an error from a code and a message.
    #[must_use]
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Invalid parameter error.
    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(error_code::WRONG_PARAM, message)
    }

    /// Internal error.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(error_code::INTERNAL_ERROR, message)
    }

    /// Unknown method error.
    #[must_use]
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            error_code::METHOD_NOT_FOUND,
            format!("Method not found: {method}"),
        )
    }
}

impl From<NodeError> for RpcError {
    fn from(error: NodeError) -> Self {
        match error {
            NodeError::NotFound(message) => Self::internal(message),
            NodeError::MethodNotFound(method) => Self::method_not_found(&method),
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<RpcError> for NodeError {
    fn from(error: RpcError) -> Self {
        if error.code == error_code::METHOD_NOT_FOUND {
            NodeError::MethodNotFound(error.message)
        } else {
            NodeError::BadRequest(error.message)
        }
    }
}

/// A borrowed restricted RPC dispatcher.
///
/// The dispatcher needs only shared access to the store, so both the HTTP
/// server (through an `Arc`) and [`NodeStore::handle_rpc`] build one on demand.
pub struct RpcContext<'a> {
    store: &'a NodeStore,
    network: Network,
    fixed_difficulty: Option<u64>,
}

impl<'a> RpcContext<'a> {
    /// Build a dispatcher borrowing `store`.
    #[must_use]
    pub fn new(store: &'a NodeStore, network: Network) -> Self {
        Self {
            store,
            network,
            fixed_difficulty: None,
        }
    }

    /// Report a fixed difficulty for the next block instead of the LWMA
    /// retarget, mirroring `zephyrd --fixed-difficulty`.
    #[must_use]
    pub fn with_fixed_difficulty(mut self, difficulty: Option<u64>) -> Self {
        self.fixed_difficulty = difficulty;
        self
    }

    /// The store backing this dispatcher.
    #[must_use]
    pub fn store(&self) -> &NodeStore {
        self.store
    }

    /// The network this dispatcher reports.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// Dispatch one restricted method call.
    pub fn dispatch(&self, method: &str, params: &Value) -> Result<Value, RpcError> {
        match method {
            "get_info" => self.get_info(),
            "get_height" | "getheight" => self.get_height(),
            "get_last_block_header" | "getlastblockheader" => self.get_last_block_header(),
            "get_block_header_by_height" | "getblockheaderbyheight" => {
                self.get_block_header_by_height(params)
            }
            "get_reserve_info" => self.get_reserve_info(),
            "hard_fork_info" => self.get_hard_fork_info(params),
            "get_block" | "getblock" => self.get_block(params),
            "get_transactions" | "gettransactions" => self.get_transactions(params),
            other => Err(RpcError::method_not_found(other)),
        }
    }

    /// The `get_info` response, in restricted mode.
    pub fn get_info(&self) -> Result<Value, RpcError> {
        let tip = self.store.tip()?;
        let chain_height = tip.map_or(0, |(height, _)| height + 1);
        let top_hash = tip.map_or([0_u8; 32], |(_, hash)| hash);
        let cumulative_difficulty = match tip {
            Some((height, _)) => self
                .store
                .cumulative_difficulty(height)?
                .unwrap_or_default(),
            None => 0,
        };
        let (cumulative_low, wide_cumulative, cumulative_top) =
            difficulty::wide(cumulative_difficulty);

        let next_difficulty = self.next_difficulty()?;
        let (difficulty_low, wide_difficulty, difficulty_top) = difficulty::wide(next_difficulty);

        let weights = self.store.recent_weights(REWARD_BLOCKS_WINDOW)?;
        let weight_median = difficulty::weight_median(&weights);
        let weight_limit = weight_median * 2;

        let total_transactions = self.store.total_transactions()?;
        // `get_total_transactions() - height` in the C++ node counts the
        // non-coinbase transactions of a chain that starts at genesis. Using
        // the number of stored blocks gives the same value for a complete
        // chain and stays meaningful for a store that starts mid-chain.
        let tx_count = total_transactions.saturating_sub(self.store.block_count()?);

        let database_size = self.store.database_size();
        let database_size = if database_size == 0 {
            0
        } else {
            database_size.div_ceil(DATABASE_SIZE_QUANTUM) * DATABASE_SIZE_QUANTUM
        };

        Ok(json!({
            "status": "OK",
            "untrusted": false,
            "credits": 0,
            "top_hash": "",
            "height": chain_height,
            "target_height": 0,
            "difficulty": difficulty_low,
            "wide_difficulty": wide_difficulty,
            "difficulty_top64": difficulty_top,
            "target": DIFFICULTY_TARGET_V2,
            "tx_count": tx_count,
            "tx_pool_size": 0,
            "alt_blocks_count": 0,
            "outgoing_connections_count": 0,
            "incoming_connections_count": 0,
            "rpc_connections_count": 0,
            "white_peerlist_size": 0,
            "grey_peerlist_size": 0,
            "mainnet": self.network == Network::Mainnet,
            "testnet": self.network == Network::Testnet,
            "stagenet": self.network == Network::Stagenet,
            "nettype": self.network.as_str(),
            "top_block_hash": to_hex(&top_hash),
            "cumulative_difficulty": cumulative_low,
            "wide_cumulative_difficulty": wide_cumulative,
            "cumulative_difficulty_top64": cumulative_top,
            "block_size_limit": weight_limit,
            "block_weight_limit": weight_limit,
            "block_size_median": weight_median,
            "block_weight_median": weight_median,
            "adjusted_time": self.adjusted_time(chain_height)?,
            "start_time": 0,
            "free_space": u64::MAX,
            "offline": false,
            "bootstrap_daemon_address": "",
            "height_without_bootstrap": 0,
            "was_bootstrap_ever_used": false,
            "database_size": database_size,
            "update_available": false,
            "busy_syncing": false,
            "version": "",
            // A static node is never in the middle of a P2P sync round, which
            // is exactly what `check_core_ready` reports.
            "synchronized": true,
            "restricted": true,
        }))
    }

    /// The `/get_height` response.
    pub fn get_height(&self) -> Result<Value, RpcError> {
        let chain_height = self.store.chain_height()?;
        let hash = self.store.tip()?.map_or([0_u8; 32], |(_, hash)| hash);
        Ok(json!({
            "status": "OK",
            "untrusted": false,
            "height": chain_height,
            "hash": to_hex(&hash),
        }))
    }

    /// The `get_last_block_header` response.
    pub fn get_last_block_header(&self) -> Result<Value, RpcError> {
        let (height, _) = self
            .store
            .tip()?
            .ok_or_else(|| RpcError::internal("Internal error: can't get last block."))?;
        let header = self.block_header(height)?;
        Ok(json!({
            "status": "OK",
            "untrusted": false,
            "credits": 0,
            "top_hash": "",
            "block_header": header,
        }))
    }

    /// The `get_block_header_by_height` response.
    pub fn get_block_header_by_height(&self, params: &Value) -> Result<Value, RpcError> {
        let height = params
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| RpcError::bad_request("height is required"))?;
        let chain_height = self.store.chain_height()?;
        if chain_height <= height {
            return Err(RpcError::new(
                error_code::TOO_BIG_HEIGHT,
                format!(
                    "Requested block height: {height} greater than current top block height: {}",
                    chain_height.saturating_sub(1)
                ),
            ));
        }
        let header = self.block_header(height)?;
        Ok(json!({
            "status": "OK",
            "untrusted": false,
            "credits": 0,
            "top_hash": "",
            "block_header": header,
        }))
    }

    /// The `get_reserve_info` response.
    ///
    /// When a reserve snapshot and pricing record are stored the payload is
    /// recomputed through the Djed helpers, otherwise the last snapshot written
    /// by [`NodeStore::set_reserve_info`] is returned unchanged.
    pub fn get_reserve_info(&self) -> Result<Value, RpcError> {
        if let Some(value) = self.computed_reserve_info()? {
            return Ok(value);
        }
        match self.store.reserve_info()? {
            Some(text) => {
                serde_json::from_str(&text).map_err(|error| RpcError::internal(error.to_string()))
            }
            None => Err(RpcError::internal("Failed to get pricing record")),
        }
    }

    /// The `hard_fork_info` response.
    ///
    /// Zephyr activates hard forks by height with a zero voting threshold, so
    /// `enabled` is the height comparison the C++ `HardFork` helper performs.
    /// `votes` counts blocks in the voting window whose major version is at
    /// least the requested version.
    pub fn get_hard_fork_info(&self, params: &Value) -> Result<Value, RpcError> {
        let tip = self.store.tip()?;
        let chain_height = tip.map_or(0, |(height, _)| height + 1);
        let tip_meta = match tip {
            Some((height, _)) => self.store.height_meta(height)?,
            None => None,
        };
        let current_version = match tip_meta {
            Some(meta) => meta.major_version,
            None => {
                if chain_height == 0 {
                    1
                } else {
                    fork_version_for_height(self.network, chain_height - 1)
                }
            }
        };
        let requested = params
            .get("version")
            .and_then(Value::as_u64)
            .and_then(|version| u8::try_from(version).ok())
            .filter(|version| *version > 0)
            .unwrap_or_else(|| self.next_hard_fork_version(current_version));
        let window = HARD_FORK_WINDOW.min(chain_height);
        let (window, votes) = if window == 0 {
            (0_u64, 0_u64)
        } else {
            let metas = self
                .store
                .meta_range(chain_height - window, chain_height - 1)?;
            let votes = metas
                .iter()
                .filter(|meta| meta.major_version >= requested)
                .count() as u64;
            (metas.len() as u64, votes)
        };
        let enabled = current_version >= requested;
        let earliest_height = fork_height_for_version(self.network, requested).unwrap_or(u64::MAX);
        let voting = self.schedule_last_version(current_version);
        let state = self.hard_fork_state();

        Ok(json!({
            "status": "OK",
            "untrusted": false,
            "credits": 0,
            "top_hash": "",
            "version": current_version,
            "enabled": enabled,
            "window": window,
            "votes": votes,
            "threshold": 0,
            "voting": voting,
            "state": state,
            "earliest_height": earliest_height,
        }))
    }

    /// The `get_block` response, extended to the C++ shape.
    pub fn get_block(&self, params: &Value) -> Result<Value, RpcError> {
        let height = params
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| RpcError::bad_request("height is required"))?;
        let blob = self.store.get_block(height)?;
        let header = self.block_header(height)?;
        let miner_tx_hash = self
            .store
            .miner_tx_hash(height)?
            .map_or_else(String::new, |hash| to_hex(&hash));
        let meta = self
            .store
            .height_meta(height)?
            .ok_or_else(|| RpcError::internal(format!("block {height} has no metadata")))?;
        let tx_hashes: Vec<String> = meta.tx_hashes.iter().map(|hash| to_hex(hash)).collect();
        let block_json = self.store.get_block_json(height).unwrap_or_default();
        Ok(json!({
            "status": "OK",
            "untrusted": false,
            "credits": 0,
            "top_hash": "",
            "block_header": header,
            "miner_tx_hash": miner_tx_hash,
            "tx_hashes": tx_hashes,
            "blob": to_hex(&blob),
            "json": block_json,
            "block_size": blob.len(),
        }))
    }

    /// The legacy `get_transactions` response.
    pub fn get_transactions(&self, params: &Value) -> Result<Value, RpcError> {
        let hashes = params
            .get("txs_hashes")
            .and_then(Value::as_array)
            .ok_or_else(|| RpcError::bad_request("txs_hashes is required"))?;
        let mut transactions = Vec::with_capacity(hashes.len());
        for hash in hashes {
            let text = hash
                .as_str()
                .ok_or_else(|| RpcError::bad_request("tx hash must be a string"))?;
            let bytes = from_hex(text)?;
            let hash: [u8; 32] = bytes
                .try_into()
                .map_err(|_| RpcError::bad_request("invalid hash length"))?;
            let blob = self.store.get_transaction(&hash)?;
            transactions.push(json!({
                "tx_hash": to_hex(&hash),
                "as_hex": to_hex(&blob),
                "block_height": serde_json::Value::Null,
            }));
        }
        Ok(json!({
            "status": "OK",
            "untrusted": false,
            "txs": transactions,
        }))
    }

    /// Build the `block_header_response` object for one height.
    pub fn block_header(&self, height: u64) -> Result<Value, RpcError> {
        let meta = self.store.height_meta(height)?.ok_or_else(|| {
            RpcError::internal(format!("can't get block by height. Height = {height}"))
        })?;
        let chain_height = self.store.chain_height()?;
        let hash = self.store.get_block_hash(height)?;
        let (difficulty_low, wide_difficulty, difficulty_top) =
            difficulty::wide(u128::from(meta.difficulty));
        let (cumulative_low, wide_cumulative, cumulative_top) =
            difficulty::wide(meta.cumulative_difficulty);
        let pricing_record = self
            .store
            .pricing_record(height)?
            .map_or_else(empty_pricing_record, |record| {
                serde_json::to_value(record).unwrap_or(Value::Null)
            });
        let miner_tx_hash = self
            .store
            .miner_tx_hash(height)?
            .map_or_else(String::new, |hash| to_hex(&hash));
        Ok(json!({
            "major_version": meta.major_version,
            "minor_version": meta.minor_version,
            "timestamp": meta.timestamp,
            "prev_hash": to_hex(&meta.prev_hash),
            "nonce": meta.nonce,
            "pricing_record": pricing_record,
            "orphan_status": false,
            "height": height,
            "depth": chain_height.saturating_sub(height + 1),
            "hash": to_hex(&hash),
            "difficulty": difficulty_low,
            "wide_difficulty": wide_difficulty,
            "difficulty_top64": difficulty_top,
            "cumulative_difficulty": cumulative_low,
            "wide_cumulative_difficulty": wide_cumulative,
            "cumulative_difficulty_top64": cumulative_top,
            "reward": meta.reward,
            "block_size": meta.block_weight,
            "block_weight": meta.block_weight,
            "num_txes": meta.tx_hashes.len(),
            "pow_hash": "",
            "long_term_weight": meta.block_weight,
            "miner_tx_hash": miner_tx_hash,
            "rewards": [],
        }))
    }

    fn computed_reserve_info(&self) -> Result<Option<Value>, RpcError> {
        let Some((tip_height, _)) = self.store.tip()? else {
            return Ok(None);
        };
        let Some(snapshot) = self.store.reserve_snapshot(tip_height)? else {
            return Ok(None);
        };
        let Some(pricing_record) = self.store.pricing_record(tip_height)? else {
            return Ok(None);
        };
        let Some(meta) = self.store.height_meta(tip_height)? else {
            return Ok(None);
        };
        let history = self.store.pricing_history(900)?;
        let info = reserve_info(
            &snapshot.supply,
            &pricing_record,
            &history,
            meta.major_version,
        );
        let pricing = serde_json::to_value(&pricing_record)
            .map_err(|error| RpcError::internal(error.to_string()))?;
        let mut response = Map::new();
        response.insert("status".to_owned(), json!("OK"));
        response.insert("height".to_owned(), json!(tip_height + 1));
        response.insert("hf_version".to_owned(), json!(meta.major_version));
        response.insert("pr".to_owned(), pricing);
        response.insert(
            "zeph_reserve".to_owned(),
            json!(info.zeph_reserve.to_string()),
        );
        response.insert(
            "num_stables".to_owned(),
            json!(info.num_stables.to_string()),
        );
        response.insert(
            "num_reserves".to_owned(),
            json!(info.num_reserves.to_string()),
        );
        response.insert("assets".to_owned(), json!(info.assets.to_string()));
        response.insert("assets_ma".to_owned(), json!(info.assets_ma.to_string()));
        response.insert(
            "liabilities".to_owned(),
            json!(info.liabilities.to_string()),
        );
        response.insert("equity".to_owned(), json!(info.equity.to_string()));
        response.insert("equity_ma".to_owned(), json!(info.equity_ma.to_string()));
        response.insert(
            "reserve_ratio".to_owned(),
            json!(format!("{:.6}", info.reserve_ratio)),
        );
        response.insert(
            "reserve_ratio_ma".to_owned(),
            json!(format!("{:.6}", info.reserve_ratio_ma)),
        );
        response.insert("num_zyield".to_owned(), json!(info.num_zyield.to_string()));
        response.insert(
            "zyield_reserve".to_owned(),
            json!(info.zyield_reserve.to_string()),
        );
        Ok(Some(Value::Object(response)))
    }

    /// Difficulty the C++ node would use for the block after the tip.
    fn next_difficulty(&self) -> Result<u128, RpcError> {
        if let Some(fixed) = self.fixed_difficulty {
            return Ok(u128::from(fixed));
        }
        let chain_height = self.store.chain_height()?;
        if chain_height == 0 {
            return Ok(1);
        }
        let mut offset = chain_height.saturating_sub(DIFFICULTY_WINDOW_V2 as u64);
        if offset == 0 {
            offset = 1;
        }
        if offset >= chain_height {
            return Ok(1);
        }
        let metas = self.store.meta_range(offset, chain_height - 1)?;
        let timestamps: Vec<u64> = metas.iter().map(|meta| meta.timestamp).collect();
        let cumulative: Vec<u128> = metas
            .iter()
            .map(|meta| meta.cumulative_difficulty)
            .collect();
        Ok(u128::from(difficulty::next_difficulty(
            &timestamps,
            &cumulative,
            DIFFICULTY_TARGET_V2,
        )))
    }

    /// `Blockchain::get_adjusted_time` for the current chain height.
    fn adjusted_time(&self, chain_height: u64) -> Result<u64, RpcError> {
        if chain_height < TIMESTAMP_CHECK_WINDOW {
            return Ok(now_unix());
        }
        let start = chain_height - TIMESTAMP_CHECK_WINDOW;
        let metas = self.store.meta_range(start, chain_height - 1)?;
        let timestamps: Vec<u64> = metas.into_iter().map(|meta| meta.timestamp).collect();
        let Some(last) = timestamps.last().copied() else {
            return Ok(now_unix());
        };
        let median = difficulty::median(&timestamps);
        let projected = median + (TIMESTAMP_CHECK_WINDOW + 1) * DIFFICULTY_TARGET_V2 / 2;
        let current = last + DIFFICULTY_TARGET_V2;
        Ok(current.min(projected))
    }

    fn next_hard_fork_version(&self, current: u8) -> u8 {
        schedule(self.network)
            .forks
            .iter()
            .map(|fork| fork.version)
            .find(|version| *version > current)
            .unwrap_or(current)
    }

    fn schedule_last_version(&self, current: u8) -> u8 {
        schedule(self.network)
            .forks
            .last()
            .map_or(current, |fork| fork.version)
    }

    fn hard_fork_state(&self) -> u32 {
        let Some(last_fork) = schedule(self.network).forks.last() else {
            return HARD_FORK_STATE_READY;
        };
        let now = now_unix();
        if now >= last_fork.time + HARD_FORK_FORKED_TIME {
            HARD_FORK_STATE_LIKELY_FORKED
        } else if now >= last_fork.time + HARD_FORK_UPDATE_TIME {
            HARD_FORK_STATE_UPDATE_NEEDED
        } else {
            HARD_FORK_STATE_READY
        }
    }
}

/// The restricted HTTP server.
pub struct RpcServer {
    listener: TcpListener,
    address: SocketAddr,
    store: Arc<NodeStore>,
    network: Network,
    fixed_difficulty: Option<u64>,
    shutdown: Arc<AtomicBool>,
}

impl RpcServer {
    /// Bind a listener for `store` on `network`.
    pub fn bind(
        address: SocketAddr,
        store: Arc<NodeStore>,
        network: Network,
        fixed_difficulty: Option<u64>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        Ok(Self {
            listener,
            address,
            store,
            network,
            fixed_difficulty,
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    /// The address the server is bound to.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// A flag that stops [`Self::run`] when set.
    #[must_use]
    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// A dispatcher borrowing the server's store.
    #[must_use]
    pub fn context(&self) -> RpcContext<'_> {
        RpcContext::new(&self.store, self.network).with_fixed_difficulty(self.fixed_difficulty)
    }

    /// Serve requests until the shutdown flag is set.
    pub fn run(&self) {
        while !self.shutdown.load(Ordering::Relaxed) {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let context = self.context();
                    if let Err(error) = handle_connection(stream, &context) {
                        eprintln!("rpc connection error: {error}");
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    }
}

/// Bind a server on `address` and run it on a background thread.
///
/// Returns the bound address, the shutdown flag, and the thread handle.
#[allow(clippy::type_complexity)]
pub fn spawn(
    address: SocketAddr,
    store: Arc<NodeStore>,
    network: Network,
    fixed_difficulty: Option<u64>,
) -> std::io::Result<(SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>)> {
    let server = RpcServer::bind(address, store, network, fixed_difficulty)?;
    let bound = server.local_addr();
    let shutdown = server.shutdown_flag();
    let handle = std::thread::spawn(move || server.run());
    Ok((bound, shutdown, handle))
}

impl NodeStore {
    /// Dispatch a restricted read-only JSON-RPC method using the network
    /// stored in metadata, defaulting to mainnet when unset.
    pub fn handle_rpc(&self, method: &str, params: &Value) -> Result<Value, NodeError> {
        let network = self.network()?.unwrap_or(Network::Mainnet);
        RpcContext::new(self, network)
            .dispatch(method, params)
            .map_err(NodeError::from)
    }
}

/// A parsed HTTP request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// Request method, upper case.
    pub method: String,
    /// Request path without the query string.
    pub path: String,
    /// Request body.
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Parse an HTTP/1.1 request from a stream.
    pub fn read(stream: &mut TcpStream) -> std::io::Result<Option<Self>> {
        let mut buffer = Vec::with_capacity(1024);
        let mut chunk = [0_u8; 1024];
        let header_end = loop {
            if let Some(position) = find_header_end(&buffer) {
                break position;
            }
            if buffer.len() > 64 * 1024 {
                return Ok(None);
            }
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                return Ok(None);
            }
            buffer.extend_from_slice(&chunk[..read]);
        };

        let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_ascii_uppercase();
        let target = parts.next().unwrap_or_default();
        let path = target.split('?').next().unwrap_or_default().to_owned();

        let mut content_length = 0_usize;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
        if content_length > 16 * 1024 * 1024 {
            return Ok(None);
        }

        let body_start = header_end + 4;
        let mut body = buffer[body_start..].to_vec();
        while body.len() < content_length {
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body.truncate(content_length);

        Ok(Some(Self { method, path, body }))
    }
}

fn handle_connection(mut stream: TcpStream, rpc: &RpcContext<'_>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let Some(request) = HttpRequest::read(&mut stream)? else {
        return Ok(());
    };
    let (status, body) = respond(rpc, &request);
    write_response(&mut stream, status, &body)
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn respond(rpc: &RpcContext<'_>, request: &HttpRequest) -> (u16, Vec<u8>) {
    if request.method != "GET" && request.method != "POST" {
        return (405, b"method not allowed".to_vec());
    }
    match request.path.as_str() {
        "/get_info" | "/getinfo" => json_body(rpc.get_info()),
        "/get_height" | "/getheight" => json_body(rpc.get_height()),
        "/json_rpc" | "/json_rpc/" => json_rpc(rpc, &request.body),
        _ => (404, b"not found".to_vec()),
    }
}

fn json_body(result: Result<Value, RpcError>) -> (u16, Vec<u8>) {
    match result {
        Ok(value) => (200, value.to_string().into_bytes()),
        Err(error) => (
            200,
            error_value(&Value::from(0), &error)
                .to_string()
                .into_bytes(),
        ),
    }
}

fn json_rpc(rpc: &RpcContext<'_>, body: &[u8]) -> (u16, Vec<u8>) {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => {
            let error = RpcError::new(error_code::PARSE_ERROR, "Parse error");
            return (
                200,
                error_value(&Value::from(0), &error)
                    .to_string()
                    .into_bytes(),
            );
        }
    };
    let id = parsed.get("id").cloned().unwrap_or_else(|| Value::from(0));
    let Some(method) = parsed.get("method").and_then(Value::as_str) else {
        let error = RpcError::new(error_code::PARSE_ERROR, "Parse error");
        return (200, error_value(&id, &error).to_string().into_bytes());
    };
    let params = parsed.get("params").cloned().unwrap_or_else(|| json!({}));
    match rpc.dispatch(method, &params) {
        Ok(result) => {
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result,
            });
            (200, response.to_string().into_bytes())
        }
        Err(error) => (200, error_value(&id, &error).to_string().into_bytes()),
    }
}

fn error_value(id: &Value, error: &RpcError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": error.code,
            "message": error.message,
        },
    })
}

fn write_response(stream: &mut TcpStream, status: u16, body: &[u8]) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn empty_pricing_record() -> Value {
    serde_json::to_value(PricingRecord::default()).unwrap_or(Value::Null)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
