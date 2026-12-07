//! Pure Rust Zephyr node storage and restricted JSON-RPC surface.
//!
//! Storage uses `redb`, a pure Rust embedded database with no `unsafe` in this
//! crate. The RPC surface is intentionally restricted to the read-only methods
//! needed by the differential harness.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use redb::{Database, TableDefinition};
use serde_json::{json, Value};
use thiserror::Error;
use zephyr_primitives::Network;

/// Block blobs keyed by height.
const BLOCKS: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
/// Block hashes keyed by height.
const BLOCK_HASHES: TableDefinition<u64, &[u8]> = TableDefinition::new("block_hashes");
/// Block JSON keyed by height.
const BLOCK_JSON: TableDefinition<u64, &[u8]> = TableDefinition::new("block_json");
/// Header JSON keyed by height.
const HEADERS: TableDefinition<u64, &[u8]> = TableDefinition::new("headers");
/// Transaction blobs keyed by the raw 32 byte hash.
const TRANSACTIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("transactions");
/// Small metadata values keyed by name.
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

const META_NETWORK: &str = "network";
const META_TIP_HEIGHT: &str = "tip_height";
const META_TIP_HASH: &str = "tip_hash";
const META_RESERVE_INFO: &str = "reserve_info";

/// Errors returned by the node storage and RPC layer.
#[derive(Debug, Error)]
pub enum NodeError {
    /// The embedded database failed.
    #[error("storage error: {0}")]
    Storage(Box<redb::Error>),
    /// A requested block or transaction is unknown.
    #[error("not found: {0}")]
    NotFound(String),
    /// The request is malformed.
    #[error("bad request: {0}")]
    BadRequest(String),
    /// The method is outside the restricted surface.
    #[error("method not found: {0}")]
    MethodNotFound(String),
    /// JSON encoding failed.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// A raw hash was not 32 bytes.
    #[error("invalid hash length")]
    InvalidHash,
}

fn storage(error: impl Into<redb::Error>) -> NodeError {
    NodeError::Storage(Box::new(error.into()))
}

/// Pure Rust node storage.
pub struct NodeStore {
    database: Database,
}

impl NodeStore {
    /// Open or create a database at `path`.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, NodeError> {
        let database = Database::create(path).map_err(storage)?;
        let store = Self { database };
        store.ensure_tables()?;
        Ok(store)
    }

    /// Create a volatile in-memory database for tests and the differential
    /// harness.
    pub fn in_memory() -> Result<Self, NodeError> {
        let database = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(storage)?;
        let store = Self { database };
        store.ensure_tables()?;
        Ok(store)
    }

    fn ensure_tables(&self) -> Result<(), NodeError> {
        let write = self.database.begin_write().map_err(storage)?;
        {
            write.open_table(BLOCKS).map_err(storage)?;
            write.open_table(BLOCK_HASHES).map_err(storage)?;
            write.open_table(BLOCK_JSON).map_err(storage)?;
            write.open_table(HEADERS).map_err(storage)?;
            write.open_table(TRANSACTIONS).map_err(storage)?;
            write.open_table(META).map_err(storage)?;
        }
        write.commit().map_err(storage)?;
        Ok(())
    }

    /// Configure the network identifier stored in metadata.
    pub fn set_network(&self, network: Network) -> Result<(), NodeError> {
        self.set_meta(META_NETWORK, network.as_str().as_bytes())
    }

    /// Read the configured network.
    pub fn network(&self) -> Result<Option<Network>, NodeError> {
        let value = self.get_meta(META_NETWORK)?;
        Ok(value
            .as_deref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(Network::parse))
    }

    /// Store a block together with its hash and optional JSON representations.
    pub fn put_block(
        &self,
        height: u64,
        hash: [u8; 32],
        blob: &[u8],
        header_json: Option<&str>,
        block_json: Option<&str>,
    ) -> Result<(), NodeError> {
        let write = self.database.begin_write().map_err(storage)?;
        {
            let mut blocks = write.open_table(BLOCKS).map_err(storage)?;
            blocks.insert(height, blob).map_err(storage)?;
            let mut hashes = write.open_table(BLOCK_HASHES).map_err(storage)?;
            hashes.insert(height, hash.as_slice()).map_err(storage)?;
            if let Some(header) = header_json {
                let mut headers = write.open_table(HEADERS).map_err(storage)?;
                headers.insert(height, header.as_bytes()).map_err(storage)?;
            }
            if let Some(block) = block_json {
                let mut json_table = write.open_table(BLOCK_JSON).map_err(storage)?;
                json_table
                    .insert(height, block.as_bytes())
                    .map_err(storage)?;
            }
        }
        write.commit().map_err(storage)?;
        Ok(())
    }

    /// Read a raw block blob.
    pub fn get_block(&self, height: u64) -> Result<Vec<u8>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(BLOCKS).map_err(storage)?;
        table
            .get(height)
            .map_err(storage)?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| NodeError::NotFound(format!("block {height}")))
    }

    /// Read a block hash.
    pub fn get_block_hash(&self, height: u64) -> Result<[u8; 32], NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(BLOCK_HASHES).map_err(storage)?;
        let value = table
            .get(height)
            .map_err(storage)?
            .ok_or_else(|| NodeError::NotFound(format!("block hash {height}")))?;
        value.value().try_into().map_err(|_| NodeError::InvalidHash)
    }

    /// Read stored header JSON.
    pub fn get_header_json(&self, height: u64) -> Result<String, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(HEADERS).map_err(storage)?;
        let value = table
            .get(height)
            .map_err(storage)?
            .ok_or_else(|| NodeError::NotFound(format!("header {height}")))?;
        String::from_utf8(value.value().to_vec())
            .map_err(|error| NodeError::BadRequest(error.to_string()))
    }

    /// Read stored block JSON.
    pub fn get_block_json(&self, height: u64) -> Result<String, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(BLOCK_JSON).map_err(storage)?;
        let value = table
            .get(height)
            .map_err(storage)?
            .ok_or_else(|| NodeError::NotFound(format!("block json {height}")))?;
        String::from_utf8(value.value().to_vec())
            .map_err(|error| NodeError::BadRequest(error.to_string()))
    }

    /// Store a raw transaction blob.
    pub fn put_transaction(&self, hash: &[u8; 32], blob: &[u8]) -> Result<(), NodeError> {
        let write = self.database.begin_write().map_err(storage)?;
        {
            let mut table = write.open_table(TRANSACTIONS).map_err(storage)?;
            table.insert(hash.as_slice(), blob).map_err(storage)?;
        }
        write.commit().map_err(storage)?;
        Ok(())
    }

    /// Read a raw transaction blob.
    pub fn get_transaction(&self, hash: &[u8; 32]) -> Result<Vec<u8>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(TRANSACTIONS).map_err(storage)?;
        table
            .get(hash.as_slice())
            .map_err(storage)?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| NodeError::NotFound(format!("transaction {}", to_hex(hash))))
    }

    /// Set the chain tip.
    pub fn set_tip(&self, height: u64, hash: [u8; 32]) -> Result<(), NodeError> {
        self.set_meta(META_TIP_HEIGHT, &height.to_le_bytes())?;
        self.set_meta(META_TIP_HASH, &hash)
    }

    /// Read the chain tip.
    pub fn tip(&self) -> Result<Option<(u64, [u8; 32])>, NodeError> {
        let Some(height) = self.get_meta(META_TIP_HEIGHT)? else {
            return Ok(None);
        };
        let Some(hash) = self.get_meta(META_TIP_HASH)? else {
            return Ok(None);
        };
        let height = height
            .try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| NodeError::BadRequest("tip height".to_owned()))?;
        let hash = hash.try_into().map_err(|_| NodeError::InvalidHash)?;
        Ok(Some((height, hash)))
    }

    /// Store the latest `get_reserve_info` response.
    pub fn set_reserve_info(&self, value: &str) -> Result<(), NodeError> {
        self.set_meta(META_RESERVE_INFO, value.as_bytes())
    }

    /// Read the latest `get_reserve_info` response.
    pub fn reserve_info(&self) -> Result<Option<String>, NodeError> {
        Ok(self
            .get_meta(META_RESERVE_INFO)?
            .and_then(|bytes| String::from_utf8(bytes).ok()))
    }

    fn set_meta(&self, key: &str, value: &[u8]) -> Result<(), NodeError> {
        let write = self.database.begin_write().map_err(storage)?;
        {
            let mut table = write.open_table(META).map_err(storage)?;
            table.insert(key, value).map_err(storage)?;
        }
        write.commit().map_err(storage)?;
        Ok(())
    }

    fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(META).map_err(storage)?;
        Ok(table
            .get(key)
            .map_err(storage)?
            .map(|value| value.value().to_vec()))
    }

    /// Dispatch a restricted read-only JSON-RPC method.
    pub fn handle_rpc(&self, method: &str, params: &Value) -> Result<Value, NodeError> {
        match method {
            "get_info" => self.rpc_get_info(),
            "get_block_header_by_height" => self.rpc_get_header(params),
            "get_block" => self.rpc_get_block(params),
            "get_transactions" => self.rpc_get_transactions(params),
            "get_reserve_info" => self.rpc_get_reserve_info(),
            other => Err(NodeError::MethodNotFound(other.to_owned())),
        }
    }

    fn rpc_get_info(&self) -> Result<Value, NodeError> {
        let (height, hash) = self.tip()?.unwrap_or((0, [0_u8; 32]));
        Ok(json!({
            "status": "OK",
            "height": height,
            "top_block_hash": to_hex(&hash),
            "nettype": self.network()?.map_or("undefined", Network::as_str),
            "restricted": true,
        }))
    }

    fn rpc_get_header(&self, params: &Value) -> Result<Value, NodeError> {
        let height = params
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| NodeError::BadRequest("height is required".to_owned()))?;
        let header: Value = serde_json::from_str(&self.get_header_json(height)?)?;
        Ok(json!({
            "status": "OK",
            "header": header,
        }))
    }

    fn rpc_get_block(&self, params: &Value) -> Result<Value, NodeError> {
        let height = params
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| NodeError::BadRequest("height is required".to_owned()))?;
        let blob = self.get_block(height)?;
        let block_json = self.get_block_json(height).unwrap_or_default();
        Ok(json!({
            "status": "OK",
            "blob": to_hex(&blob),
            "json": block_json,
            "block_size": blob.len(),
        }))
    }

    fn rpc_get_transactions(&self, params: &Value) -> Result<Value, NodeError> {
        let hashes = params
            .get("txs_hashes")
            .and_then(Value::as_array)
            .ok_or_else(|| NodeError::BadRequest("txs_hashes is required".to_owned()))?;
        let mut transactions = Vec::with_capacity(hashes.len());
        for hash in hashes {
            let text = hash
                .as_str()
                .ok_or_else(|| NodeError::BadRequest("tx hash must be a string".to_owned()))?;
            let bytes = from_hex(text)?;
            let hash: [u8; 32] = bytes.try_into().map_err(|_| NodeError::InvalidHash)?;
            let blob = self.get_transaction(&hash)?;
            transactions.push(json!({
                "tx_hash": to_hex(&hash),
                "as_hex": to_hex(&blob),
                "block_height": null,
            }));
        }
        Ok(json!({
            "status": "OK",
            "txs": transactions,
        }))
    }

    fn rpc_get_reserve_info(&self) -> Result<Value, NodeError> {
        match self.reserve_info()? {
            Some(text) => Ok(serde_json::from_str(&text)?),
            None => Err(NodeError::NotFound("reserve info".to_owned())),
        }
    }
}

/// Encode bytes as lower-case hex.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Decode a hex string.
pub fn from_hex(value: &str) -> Result<Vec<u8>, NodeError> {
    if value.len() % 2 != 0 {
        return Err(NodeError::BadRequest("odd hex length".to_owned()));
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair)
                .map_err(|_| NodeError::BadRequest("invalid utf-8".to_owned()))?;
            u8::from_str_radix(text, 16)
                .map_err(|_| NodeError::BadRequest("invalid hex".to_owned()))
        })
        .collect()
}
