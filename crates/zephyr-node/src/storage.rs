//! Transactional `redb` storage for the Zephyr node.
//!
//! The store keeps the blockchain layout close to the C++ LMDB schema:
//! blocks by height and by hash, a transaction index, cumulative difficulty,
//! the rolling pricing record history, and per-height Djed reserve snapshots.
//! Every write for one block happens inside a single `redb` write transaction,
//! so a crash can never leave a half inserted block, and a reorg rollback is a
//! single atomic transaction of deletes plus a tip update.
//!
//! The crate is pure Rust and forbids `unsafe`. `redb` is an embedded
//! copy-on-write database, which gives the ACID guarantees without a C
//! dependency.

use std::path::Path;

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zephyr_djed::CirculatingSupply;
use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::HF_VERSION_PR_UPDATE;
use zephyr_primitives::Network;

/// A raw 32 byte block or transaction hash.
pub type Hash32 = [u8; 32];

/// Raw block blobs keyed by height.
const BLOCKS: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
/// Serialized block headers keyed by height.
const HEADERS: TableDefinition<u64, &[u8]> = TableDefinition::new("headers");
/// Block JSON keyed by height, as returned by the C++ `get_block` RPC.
const BLOCK_JSON: TableDefinition<u64, &[u8]> = TableDefinition::new("block_json");
/// Header JSON keyed by height, as returned by `get_block_header_by_height`.
const HEADER_JSON: TableDefinition<u64, &[u8]> = TableDefinition::new("header_json");
/// Block hashes keyed by height.
const BLOCK_HASHES: TableDefinition<u64, &[u8]> = TableDefinition::new("block_hashes");
/// Block heights keyed by the raw 32 byte hash.
const HASH_TO_HEIGHT: TableDefinition<&[u8], u64> = TableDefinition::new("hash_to_height");
/// Per-height chain metadata including cumulative difficulty.
const HEIGHT_META: TableDefinition<u64, &[u8]> = TableDefinition::new("height_meta");
/// Cumulative difficulty keyed by height, stored as 16 little endian bytes.
const CUMULATIVE_DIFFICULTY: TableDefinition<u64, &[u8]> =
    TableDefinition::new("cumulative_difficulty");
/// Raw pricing records keyed by height, sized by the header hard fork.
const PRICING_RECORDS: TableDefinition<u64, &[u8]> = TableDefinition::new("pricing_records");
/// Per-height Djed reserve snapshots keyed by height.
const RESERVE_SNAPSHOTS: TableDefinition<u64, &[u8]> = TableDefinition::new("reserve_snapshots");
/// Transaction blobs keyed by the raw 32 byte hash.
const TRANSACTIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("transactions");
/// Transaction heights keyed by the raw 32 byte hash.
const TX_HEIGHTS: TableDefinition<&[u8], u64> = TableDefinition::new("tx_heights");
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
    /// A block at this height already exists.
    #[error("block already stored at height {0}")]
    DuplicateBlock(u64),
    /// The chain link does not match the current tip.
    #[error("chain link error: {0}")]
    ChainLink(String),
}

fn storage(error: impl Into<redb::Error>) -> NodeError {
    NodeError::Storage(Box::new(error.into()))
}

/// Metadata stored for every indexed block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeightMeta {
    /// Height of the block.
    pub height: u64,
    /// Block id.
    pub hash: Hash32,
    /// Previous block id.
    pub prev_hash: Hash32,
    /// Block timestamp in seconds.
    pub timestamp: u64,
    /// Major hard fork version.
    pub major_version: u8,
    /// Minor version.
    pub minor_version: u8,
    /// Proof of work nonce.
    pub nonce: u32,
    /// Cumulative difficulty through this block.
    pub cumulative_difficulty: u128,
    /// Difficulty contribution of this block.
    pub difficulty: u64,
    /// Base block reward reported by the reference node, or zero when unknown.
    pub reward: u64,
    /// Serialized block weight, used for weight accounting.
    pub block_weight: u64,
    /// Non-coinbase transaction ids in block order.
    pub tx_hashes: Vec<Hash32>,
}

/// A Djed reserve state recorded after a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReserveSnapshot {
    /// Height the snapshot belongs to.
    pub height: u64,
    /// Circulating supply view used by the Djed math.
    pub supply: CirculatingSupply,
    /// Already generated coins at this height.
    pub already_generated_coins: u64,
    /// Height of the pricing record the snapshot was derived from.
    pub pricing_record_height: u64,
}

/// A fully validated block ready to be committed atomically.
#[derive(Debug, Clone)]
pub struct BlockRecord {
    /// Height of the block.
    pub height: u64,
    /// Block id.
    pub hash: Hash32,
    /// Previous block id.
    pub prev_hash: Hash32,
    /// Raw serialized header.
    pub header_blob: Vec<u8>,
    /// Raw serialized block, when the full block is available.
    pub block_blob: Option<Vec<u8>>,
    /// Header JSON, when available.
    pub header_json: Option<String>,
    /// Block JSON, when available.
    pub block_json: Option<String>,
    /// Block timestamp.
    pub timestamp: u64,
    /// Major hard fork version.
    pub major_version: u8,
    /// Minor version.
    pub minor_version: u8,
    /// Proof of work nonce.
    pub nonce: u32,
    /// Cumulative difficulty through this block.
    pub cumulative_difficulty: u128,
    /// Difficulty contribution of this block.
    pub difficulty: u64,
    /// Base block reward, or zero when unknown.
    pub reward: u64,
    /// Serialized block weight.
    pub block_weight: u64,
    /// Raw pricing record bytes, when the block carries one.
    pub pricing_record: Option<Vec<u8>>,
    /// Non-coinbase transaction ids.
    pub tx_hashes: Vec<Hash32>,
    /// Non-coinbase transactions as `(hash, blob)` pairs.
    pub transactions: Vec<(Hash32, Vec<u8>)>,
    /// Djed reserve state after this block.
    pub reserve: Option<ReserveSnapshot>,
    /// Whether this block becomes the chain tip.
    pub advance_tip: bool,
}

impl BlockRecord {
    /// Build an empty record for `height` and `hash`.
    #[must_use]
    pub fn new(height: u64, hash: Hash32) -> Self {
        Self {
            height,
            hash,
            prev_hash: [0_u8; 32],
            header_blob: Vec::new(),
            block_blob: None,
            header_json: None,
            block_json: None,
            timestamp: 0,
            major_version: 0,
            minor_version: 0,
            nonce: 0,
            cumulative_difficulty: 0,
            difficulty: 0,
            reward: 0,
            block_weight: 0,
            pricing_record: None,
            tx_hashes: Vec::new(),
            transactions: Vec::new(),
            reserve: None,
            advance_tip: true,
        }
    }

    fn meta(&self) -> HeightMeta {
        HeightMeta {
            height: self.height,
            hash: self.hash,
            prev_hash: self.prev_hash,
            timestamp: self.timestamp,
            major_version: self.major_version,
            minor_version: self.minor_version,
            nonce: self.nonce,
            cumulative_difficulty: self.cumulative_difficulty,
            difficulty: self.difficulty,
            reward: self.reward,
            block_weight: self.block_weight,
            tx_hashes: self.tx_hashes.clone(),
        }
    }
}

/// A block height and hash pair identifying the chain tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainTip {
    /// Tip height.
    pub height: u64,
    /// Tip hash.
    pub hash: Hash32,
}

/// Pure Rust node storage.
pub struct NodeStore {
    database: Database,
}

impl NodeStore {
    /// Open or create a database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, NodeError> {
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
            write.open_table(HEADERS).map_err(storage)?;
            write.open_table(BLOCK_JSON).map_err(storage)?;
            write.open_table(HEADER_JSON).map_err(storage)?;
            write.open_table(BLOCK_HASHES).map_err(storage)?;
            write.open_table(HASH_TO_HEIGHT).map_err(storage)?;
            write.open_table(HEIGHT_META).map_err(storage)?;
            write.open_table(CUMULATIVE_DIFFICULTY).map_err(storage)?;
            write.open_table(PRICING_RECORDS).map_err(storage)?;
            write.open_table(RESERVE_SNAPSHOTS).map_err(storage)?;
            write.open_table(TRANSACTIONS).map_err(storage)?;
            write.open_table(TX_HEIGHTS).map_err(storage)?;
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

    /// Store a block blob together with its hash and optional JSON
    /// representations. This is the compatibility helper; consensus replay
    /// uses [`Self::commit_block`].
    pub fn put_block(
        &self,
        height: u64,
        hash: Hash32,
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
            let mut index = write.open_table(HASH_TO_HEIGHT).map_err(storage)?;
            index.insert(hash.as_slice(), height).map_err(storage)?;
            if let Some(header) = header_json {
                let mut headers = write.open_table(HEADER_JSON).map_err(storage)?;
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

    /// Atomically commit one validated block.
    ///
    /// All tables are updated in a single write transaction. When
    /// `record.advance_tip` is true the tip metadata is updated in the same
    /// transaction, so an observer can never see a block without its tip or a
    /// tip without its block.
    pub fn commit_block(&self, record: &BlockRecord) -> Result<(), NodeError> {
        let write = self.database.begin_write().map_err(storage)?;
        {
            let meta_table = write.open_table(HEIGHT_META).map_err(storage)?;
            if meta_table.get(record.height).map_err(storage)?.is_some() {
                return Err(NodeError::DuplicateBlock(record.height));
            }
            drop(meta_table);

            let mut headers = write.open_table(HEADERS).map_err(storage)?;
            headers
                .insert(record.height, record.header_blob.as_slice())
                .map_err(storage)?;
            drop(headers);

            if let Some(blob) = &record.block_blob {
                let mut blocks = write.open_table(BLOCKS).map_err(storage)?;
                blocks
                    .insert(record.height, blob.as_slice())
                    .map_err(storage)?;
            }

            let mut hashes = write.open_table(BLOCK_HASHES).map_err(storage)?;
            hashes
                .insert(record.height, record.hash.as_slice())
                .map_err(storage)?;
            drop(hashes);

            let mut index = write.open_table(HASH_TO_HEIGHT).map_err(storage)?;
            index
                .insert(record.hash.as_slice(), record.height)
                .map_err(storage)?;
            drop(index);

            if let Some(header) = &record.header_json {
                let mut table = write.open_table(HEADER_JSON).map_err(storage)?;
                table
                    .insert(record.height, header.as_bytes())
                    .map_err(storage)?;
            }
            if let Some(block) = &record.block_json {
                let mut table = write.open_table(BLOCK_JSON).map_err(storage)?;
                table
                    .insert(record.height, block.as_bytes())
                    .map_err(storage)?;
            }

            let meta_json = serde_json::to_vec(&record.meta())?;
            let mut table = write.open_table(HEIGHT_META).map_err(storage)?;
            table
                .insert(record.height, meta_json.as_slice())
                .map_err(storage)?;
            drop(table);

            let mut table = write.open_table(CUMULATIVE_DIFFICULTY).map_err(storage)?;
            table
                .insert(
                    record.height,
                    record.cumulative_difficulty.to_le_bytes().as_slice(),
                )
                .map_err(storage)?;
            drop(table);

            if let Some(record_bytes) = &record.pricing_record {
                if !record_bytes.is_empty() {
                    let mut table = write.open_table(PRICING_RECORDS).map_err(storage)?;
                    table
                        .insert(record.height, record_bytes.as_slice())
                        .map_err(storage)?;
                }
            }

            if let Some(reserve) = &record.reserve {
                let bytes = serde_json::to_vec(reserve)?;
                let mut table = write.open_table(RESERVE_SNAPSHOTS).map_err(storage)?;
                table
                    .insert(record.height, bytes.as_slice())
                    .map_err(storage)?;
            }

            {
                let mut txs = write.open_table(TRANSACTIONS).map_err(storage)?;
                let mut heights = write.open_table(TX_HEIGHTS).map_err(storage)?;
                for (hash, blob) in &record.transactions {
                    txs.insert(hash.as_slice(), blob.as_slice())
                        .map_err(storage)?;
                    heights
                        .insert(hash.as_slice(), record.height)
                        .map_err(storage)?;
                }
            }

            if record.advance_tip {
                let mut meta = write.open_table(META).map_err(storage)?;
                meta.insert(META_TIP_HEIGHT, record.height.to_le_bytes().as_slice())
                    .map_err(storage)?;
                meta.insert(META_TIP_HASH, record.hash.as_slice())
                    .map_err(storage)?;
            }
        }
        write.commit().map_err(storage)?;
        Ok(())
    }

    /// Roll the chain back to `target_height`, removing every stored block
    /// above it in one atomic transaction.
    ///
    /// The reserve snapshot and pricing record at `target_height` are left
    /// untouched, so the restored tip, reserve state, and pricing history are
    /// byte-identical to the state before the popped blocks were applied. The
    /// popped block hashes are returned in ascending height order.
    pub fn pop_blocks(&self, target_height: u64) -> Result<Vec<Hash32>, NodeError> {
        let Some((tip_height, _)) = self.tip()? else {
            return Ok(Vec::new());
        };
        if target_height >= tip_height {
            return Ok(Vec::new());
        }

        let write = self.database.begin_write().map_err(storage)?;
        let mut popped = Vec::new();
        {
            for height in (target_height + 1..=tip_height).rev() {
                let hash = {
                    let table = write.open_table(BLOCK_HASHES).map_err(storage)?;
                    let value = table.get(height).map_err(storage)?;
                    let Some(hash) = value else {
                        continue;
                    };
                    let hash: Hash32 = hash
                        .value()
                        .try_into()
                        .map_err(|_| NodeError::InvalidHash)?;
                    hash
                };
                let tx_hashes = {
                    let table = write.open_table(HEIGHT_META).map_err(storage)?;
                    let value = table.get(height).map_err(storage)?;
                    match value {
                        Some(bytes) => {
                            let meta: HeightMeta = serde_json::from_slice(bytes.value())?;
                            meta.tx_hashes
                        }
                        None => Vec::new(),
                    }
                };

                remove_height(&write, height)?;
                {
                    let mut index = write.open_table(HASH_TO_HEIGHT).map_err(storage)?;
                    let _ = index.remove(hash.as_slice()).map_err(storage)?;
                }
                {
                    let mut txs = write.open_table(TRANSACTIONS).map_err(storage)?;
                    let mut tx_heights = write.open_table(TX_HEIGHTS).map_err(storage)?;
                    for tx_hash in &tx_hashes {
                        let owned = tx_heights
                            .get(tx_hash.as_slice())
                            .map_err(storage)?
                            .map(|value| value.value());
                        if owned == Some(height) {
                            let _ = tx_heights.remove(tx_hash.as_slice()).map_err(storage)?;
                            let _ = txs.remove(tx_hash.as_slice()).map_err(storage)?;
                        }
                    }
                }
                popped.push(hash);
            }

            popped.reverse();

            let new_tip = {
                let table = write.open_table(HEIGHT_META).map_err(storage)?;
                let mut range = table.range(..=target_height).map_err(storage)?;
                let newest = match range.next_back() {
                    Some(entry) => {
                        let (key, _) = entry.map_err(storage)?;
                        Some(key.value())
                    }
                    None => None,
                };
                newest
            };

            let mut meta = write.open_table(META).map_err(storage)?;
            match new_tip {
                Some(height) => {
                    let hash = {
                        let table = write.open_table(BLOCK_HASHES).map_err(storage)?;
                        let value = table
                            .get(height)
                            .map_err(storage)?
                            .ok_or_else(|| NodeError::NotFound(format!("block hash {height}")))?;
                        let hash: Hash32 = value
                            .value()
                            .try_into()
                            .map_err(|_| NodeError::InvalidHash)?;
                        hash
                    };
                    meta.insert(META_TIP_HEIGHT, height.to_le_bytes().as_slice())
                        .map_err(storage)?;
                    meta.insert(META_TIP_HASH, hash.as_slice())
                        .map_err(storage)?;
                }
                None => {
                    let _ = meta.remove(META_TIP_HEIGHT).map_err(storage)?;
                    let _ = meta.remove(META_TIP_HASH).map_err(storage)?;
                }
            }
        }
        write.commit().map_err(storage)?;
        Ok(popped)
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
    pub fn get_block_hash(&self, height: u64) -> Result<Hash32, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(BLOCK_HASHES).map_err(storage)?;
        let value = table
            .get(height)
            .map_err(storage)?
            .ok_or_else(|| NodeError::NotFound(format!("block hash {height}")))?;
        value.value().try_into().map_err(|_| NodeError::InvalidHash)
    }

    /// Look up the height of a block id.
    pub fn height_of_hash(&self, hash: &Hash32) -> Result<Option<u64>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(HASH_TO_HEIGHT).map_err(storage)?;
        Ok(table
            .get(hash.as_slice())
            .map_err(storage)?
            .map(|value| value.value()))
    }

    /// Read the stored metadata for a height.
    pub fn height_meta(&self, height: u64) -> Result<Option<HeightMeta>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(HEIGHT_META).map_err(storage)?;
        let value = table.get(height).map_err(storage)?;
        match value {
            Some(bytes) => Ok(Some(serde_json::from_slice(bytes.value())?)),
            None => Ok(None),
        }
    }

    /// Read the stored cumulative difficulty for a height.
    pub fn cumulative_difficulty(&self, height: u64) -> Result<Option<u128>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(CUMULATIVE_DIFFICULTY).map_err(storage)?;
        let value = table.get(height).map_err(storage)?;
        Ok(value.and_then(|bytes| bytes.value().try_into().ok().map(u128::from_le_bytes)))
    }

    /// Read the raw pricing record stored at a height.
    pub fn pricing_record_bytes(&self, height: u64) -> Result<Option<Vec<u8>>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(PRICING_RECORDS).map_err(storage)?;
        Ok(table
            .get(height)
            .map_err(storage)?
            .map(|value| value.value().to_vec()))
    }

    /// Decode the pricing record stored at a height.
    pub fn pricing_record(&self, height: u64) -> Result<Option<PricingRecord>, NodeError> {
        let Some(bytes) = self.pricing_record_bytes(height)? else {
            return Ok(None);
        };
        let Some(meta) = self.height_meta(height)? else {
            return Ok(None);
        };
        let record = PricingRecord::from_bytes_exact(&bytes, meta.major_version)
            .map_err(|error| NodeError::BadRequest(error.to_string()))?;
        Ok(Some(record))
    }

    /// Return up to `limit` pricing records, oldest first, ending at the tip.
    ///
    /// This mirrors `BlockchainLMDB::get_pricing_record_history`: only the
    /// last 900 heights are considered, and only records from the pricing
    /// record update hard fork onward that carry essential rates are
    /// returned.
    pub fn pricing_history(&self, limit: usize) -> Result<Vec<PricingRecord>, NodeError> {
        let Some((tip_height, _)) = self.tip()? else {
            return Ok(Vec::new());
        };
        let start_height = (tip_height + 1).saturating_sub(900);
        let read = self.database.begin_read().map_err(storage)?;
        let records = read.open_table(PRICING_RECORDS).map_err(storage)?;
        let metas = read.open_table(HEIGHT_META).map_err(storage)?;
        let mut out = Vec::new();
        let mut range = records.range(start_height..=tip_height).map_err(storage)?;
        while let Some(entry) = range.next_back() {
            let (height, bytes) = entry.map_err(storage)?;
            let height = height.value();
            let meta_value = metas.get(height).map_err(storage)?;
            let Some(meta_value) = meta_value else {
                continue;
            };
            let meta: HeightMeta = serde_json::from_slice(meta_value.value())?;
            if meta.major_version < HF_VERSION_PR_UPDATE {
                continue;
            }
            let record = PricingRecord::from_bytes_exact(bytes.value(), meta.major_version)
                .map_err(|error| NodeError::BadRequest(error.to_string()))?;
            if !record.has_essential_rates(meta.major_version) {
                continue;
            }
            out.push(record);
            if out.len() >= limit {
                break;
            }
        }
        out.reverse();
        Ok(out)
    }

    /// Read the reserve snapshot at a height.
    pub fn reserve_snapshot(&self, height: u64) -> Result<Option<ReserveSnapshot>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(RESERVE_SNAPSHOTS).map_err(storage)?;
        let value = table.get(height).map_err(storage)?;
        match value {
            Some(bytes) => Ok(Some(serde_json::from_slice(bytes.value())?)),
            None => Ok(None),
        }
    }

    /// Store a reserve snapshot without touching the chain tip.
    pub fn set_reserve_snapshot(&self, snapshot: &ReserveSnapshot) -> Result<(), NodeError> {
        let bytes = serde_json::to_vec(snapshot)?;
        let write = self.database.begin_write().map_err(storage)?;
        {
            let mut table = write.open_table(RESERVE_SNAPSHOTS).map_err(storage)?;
            table
                .insert(snapshot.height, bytes.as_slice())
                .map_err(storage)?;
        }
        write.commit().map_err(storage)?;
        Ok(())
    }

    /// Highest stored block height.
    pub fn max_height(&self) -> Result<Option<u64>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(HEIGHT_META).map_err(storage)?;
        let mut range = table.range(0_u64..).map_err(storage)?;
        Ok(range
            .next_back()
            .and_then(|entry| entry.ok())
            .map(|(key, _)| key.value()))
    }

    /// Read stored header bytes.
    pub fn get_header_blob(&self, height: u64) -> Result<Vec<u8>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(HEADERS).map_err(storage)?;
        table
            .get(height)
            .map_err(storage)?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| NodeError::NotFound(format!("header {height}")))
    }

    /// Read stored header JSON.
    pub fn get_header_json(&self, height: u64) -> Result<String, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(HEADER_JSON).map_err(storage)?;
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
    pub fn put_transaction(&self, hash: &Hash32, blob: &[u8]) -> Result<(), NodeError> {
        let write = self.database.begin_write().map_err(storage)?;
        {
            let mut table = write.open_table(TRANSACTIONS).map_err(storage)?;
            table.insert(hash.as_slice(), blob).map_err(storage)?;
        }
        write.commit().map_err(storage)?;
        Ok(())
    }

    /// Read a raw transaction blob.
    pub fn get_transaction(&self, hash: &Hash32) -> Result<Vec<u8>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(TRANSACTIONS).map_err(storage)?;
        table
            .get(hash.as_slice())
            .map_err(storage)?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| NodeError::NotFound(format!("transaction {}", to_hex(hash))))
    }

    /// Set the chain tip in a single transaction.
    pub fn set_tip(&self, height: u64, hash: Hash32) -> Result<(), NodeError> {
        let write = self.database.begin_write().map_err(storage)?;
        {
            let mut table = write.open_table(META).map_err(storage)?;
            table
                .insert(META_TIP_HEIGHT, height.to_le_bytes().as_slice())
                .map_err(storage)?;
            table
                .insert(META_TIP_HASH, hash.as_slice())
                .map_err(storage)?;
        }
        write.commit().map_err(storage)?;
        Ok(())
    }

    /// Read the chain tip.
    pub fn tip(&self) -> Result<Option<(u64, Hash32)>, NodeError> {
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
}

fn remove_height(write: &redb::WriteTransaction, height: u64) -> Result<(), NodeError> {
    let mut table = write.open_table(BLOCKS).map_err(storage)?;
    let _ = table.remove(height).map_err(storage)?;
    drop(table);
    let mut table = write.open_table(HEADERS).map_err(storage)?;
    let _ = table.remove(height).map_err(storage)?;
    drop(table);
    let mut table = write.open_table(BLOCK_JSON).map_err(storage)?;
    let _ = table.remove(height).map_err(storage)?;
    drop(table);
    let mut table = write.open_table(HEADER_JSON).map_err(storage)?;
    let _ = table.remove(height).map_err(storage)?;
    drop(table);
    let mut table = write.open_table(BLOCK_HASHES).map_err(storage)?;
    let _ = table.remove(height).map_err(storage)?;
    drop(table);
    let mut table = write.open_table(HEIGHT_META).map_err(storage)?;
    let _ = table.remove(height).map_err(storage)?;
    drop(table);
    let mut table = write.open_table(CUMULATIVE_DIFFICULTY).map_err(storage)?;
    let _ = table.remove(height).map_err(storage)?;
    drop(table);
    let mut table = write.open_table(PRICING_RECORDS).map_err(storage)?;
    let _ = table.remove(height).map_err(storage)?;
    drop(table);
    let mut table = write.open_table(RESERVE_SNAPSHOTS).map_err(storage)?;
    let _ = table.remove(height).map_err(storage)?;
    Ok(())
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
