//! Transactional `redb` storage for the Zephyr node.
//!
//! The store keeps the blockchain layout close to the C++ LMDB schema:
//! blocks by height and by hash, a transaction index, cumulative difficulty,
//! the rolling pricing record history, and per-height Djed reserve snapshots.
//! Every write for one block happens inside a single `redb` write transaction,
//! so a crash can never leave a half inserted block, and a reorg rollback is a
//! single atomic transaction of deletes plus a tip update.
//!
//! Next to the block data the store keeps the two consensus ledgers the C++
//! `BlockchainLMDB` keeps (`ZEPH-RS-02` / `ZR-02`):
//!
//! - the RingCT output index, one global list of amount zero outputs in
//!   commit order (coinbase outputs first with `zeroCommit(amount)`, then the
//!   `outPk` commitments of every transaction), exactly the list
//!   `get_output_key(0, absolute_offsets)` reads when ring members are
//!   resolved, and
//! - the spent key image set, which `add_spent_key` fills and which makes a
//!   second spend of the same key image a hard error at commit time.
//!
//! Both are written in the block's write transaction and removed again by
//! [`NodeStore::pop_blocks`]. The store also records whether its output index
//! is complete from genesis, so the validator knows when ring members can be
//! resolved and when they cannot.
//!
//! The crate is pure Rust and forbids `unsafe`. `redb` is an embedded
//! copy-on-write database, which gives the ACID guarantees without a C
//! dependency.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use redb::{Database, Durability, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zephyr_djed::CirculatingSupply;
use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::HF_VERSION_PR_UPDATE;
use zephyr_primitives::{Block, Network, Transaction, TxIn, TxOutTarget};

use crate::difficulty::{
    next_long_term_block_weight, RollingMedian, LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE,
};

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
/// RingCT (amount zero) outputs keyed by their global index.
const OUTPUTS: TableDefinition<u64, &[u8]> = TableDefinition::new("rct_outputs");
/// Spent key images keyed by the raw 32 byte image, valued by the height of
/// the spending block.
const SPENT_KEY_IMAGES: TableDefinition<&[u8], u64> = TableDefinition::new("spent_key_images");
/// Long term block weights keyed by height, the `bwt_long_term_weight`
/// column of the C++ `block_info` table, kept apart from the JSON metadata so
/// the 100000 block long term median window reads fast.
const LONG_TERM_WEIGHTS: TableDefinition<u64, u64> = TableDefinition::new("long_term_weights");

const META_NETWORK: &str = "network";
const META_TIP_HEIGHT: &str = "tip_height";
const META_TIP_HASH: &str = "tip_hash";
const META_RESERVE_INFO: &str = "reserve_info";
const META_TX_COUNT: &str = "tx_count";
const META_LEDGER_COMPLETE: &str = "ledger_complete";
const META_IMPORT_CHECKPOINT: &str = "import_checkpoint";
/// Version of the stored block weight accounting. Stores written before
/// version 1 kept the raw blob sizes (no Bulletproof clawback) and no long
/// term weights; opening such a store recomputes both once.
const META_BLOCK_WEIGHT_SCHEMA: &str = "block_weight_schema";
/// The current [`META_BLOCK_WEIGHT_SCHEMA`]: `get_transaction_weight` block
/// weights plus `get_next_long_term_block_weight` long term weights.
const BLOCK_WEIGHT_SCHEMA: u8 = 1;
/// Heights recomputed per write transaction by the weight migration.
const WEIGHT_MIGRATION_CHUNK: u64 = 4096;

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
    /// A key image is already spent, the `KEY_IMAGE_EXISTS` error of
    /// `BlockchainLMDB::add_spent_key`.
    #[error("key image {0} is already spent")]
    KeyImageSpent(String),
    /// A transaction hash is already stored, the `TX_EXISTS` error of
    /// `BlockchainLMDB::add_transaction_data`.
    #[error("transaction {0} is already stored")]
    DuplicateTransaction(String),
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
    /// Block weight, `get_transaction_weight` of the miner transaction plus
    /// that of every other transaction (blob size plus the Bulletproof
    /// clawback), exactly the value `BlockchainLMDB::add_block` stores.
    pub block_weight: u64,
    /// Non-coinbase transaction ids in block order.
    pub tx_hashes: Vec<Hash32>,
    /// Global index of the first RingCT output this block added.
    #[serde(default)]
    pub first_output: u64,
    /// Number of RingCT outputs this block added.
    #[serde(default)]
    pub output_count: u64,
    /// Key images this block spent.
    #[serde(default)]
    pub key_images: Vec<Hash32>,
}

/// One entry of the RingCT output index, the `output_data_t` the C++ node
/// hands to `check_tx_input`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputEntry {
    /// One-time output public key.
    pub key: Hash32,
    /// Pedersen commitment: `outPk[i]` for RingCT transactions and
    /// `zeroCommit(amount)` for coinbase outputs.
    pub commitment: Hash32,
    /// Unlock time of the transaction that created the output.
    pub unlock_time: u64,
    /// Height of the block that created the output.
    pub height: u64,
    /// Raw asset tag of the output.
    pub asset_type: Vec<u8>,
}

impl OutputEntry {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(81 + self.asset_type.len());
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.commitment);
        out.extend_from_slice(&self.unlock_time.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.push(u8::try_from(self.asset_type.len()).unwrap_or(u8::MAX));
        let length = self.asset_type.len().min(usize::from(u8::MAX));
        out.extend_from_slice(&self.asset_type[..length]);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, NodeError> {
        let corrupt = || NodeError::BadRequest("corrupt output index entry".to_owned());
        if bytes.len() < 81 {
            return Err(corrupt());
        }
        let length = usize::from(bytes[80]);
        if bytes.len() != 81 + length {
            return Err(corrupt());
        }
        let array = |range: std::ops::Range<usize>| -> Result<Hash32, NodeError> {
            bytes[range].try_into().map_err(|_| corrupt())
        };
        let word = |range: std::ops::Range<usize>| -> Result<u64, NodeError> {
            Ok(u64::from_le_bytes(
                bytes[range].try_into().map_err(|_| corrupt())?,
            ))
        };
        Ok(Self {
            key: array(0..32)?,
            commitment: array(32..64)?,
            unlock_time: word(64..72)?,
            height: word(72..80)?,
            asset_type: bytes[81..].to_vec(),
        })
    }
}

/// The ledger rows one block adds: its RingCT outputs in global order and the
/// key images it spends.
struct LedgerRows {
    outputs: Vec<OutputEntry>,
    key_images: Vec<Hash32>,
    /// False when an output could not be indexed (no block blob, or a blob
    /// that does not decode), which leaves a gap in the output index.
    complete: bool,
}

/// Derive the ledger rows of a record the way `BlockchainDB::add_block` and
/// `add_transaction` do.
fn ledger_rows(record: &BlockRecord) -> LedgerRows {
    let mut rows = LedgerRows {
        outputs: Vec::new(),
        key_images: Vec::new(),
        complete: true,
    };
    let mut transactions = Vec::with_capacity(record.transactions.len());
    for (_, blob) in &record.transactions {
        match Transaction::from_bytes(blob) {
            Ok(tx) => transactions.push(Some(tx)),
            Err(_) => {
                rows.complete = false;
                transactions.push(None);
            }
        }
    }
    for tx in transactions.iter().flatten() {
        for input in &tx.prefix.vin {
            if let TxIn::Key { k_image, .. } = input {
                rows.key_images.push(*k_image);
            }
        }
    }

    let Some(block) = record
        .block_blob
        .as_deref()
        .and_then(|blob| Block::from_bytes(blob).ok())
    else {
        rows.complete = false;
        return rows;
    };
    // `miner v2 txes have their coinbase output in one single out to save
    // space, and we store them as rct outputs with an identity mask`.
    if block.miner_tx.prefix.version >= 2 {
        for output in &block.miner_tx.prefix.vout {
            let Some((key, asset_type)) = output_key_and_asset(&output.target) else {
                rows.complete = false;
                continue;
            };
            rows.outputs.push(OutputEntry {
                key,
                commitment: zephyr_crypto::pedersen::zero_commitment(output.amount).0,
                unlock_time: block.miner_tx.prefix.unlock_time,
                height: record.height,
                asset_type,
            });
        }
    }
    for tx in &transactions {
        let Some(tx) = tx else {
            continue;
        };
        if tx.prefix.version < 2 {
            continue;
        }
        let Ok(rct) = tx.rct() else {
            rows.complete = false;
            continue;
        };
        for (index, output) in tx.prefix.vout.iter().enumerate() {
            if output.amount != 0 {
                // Stored under its cleartext amount by C++, never in the
                // amount zero RingCT list.
                continue;
            }
            let (Some((key, asset_type)), Some(commitment)) = (
                output_key_and_asset(&output.target),
                rct.base.out_pk.get(index),
            ) else {
                rows.complete = false;
                continue;
            };
            rows.outputs.push(OutputEntry {
                key,
                commitment: *commitment,
                unlock_time: tx.prefix.unlock_time,
                height: record.height,
                asset_type,
            });
        }
    }
    rows
}

fn output_key_and_asset(target: &TxOutTarget) -> Option<(Hash32, Vec<u8>)> {
    match target {
        TxOutTarget::TaggedKey {
            key, asset_type, ..
        } => Some((*key, asset_type.clone())),
        _ => None,
    }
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
    /// Block weight: the `get_transaction_weight` sum over the miner
    /// transaction and every other transaction.
    pub block_weight: u64,
    /// Long term block weight from `get_next_long_term_block_weight`. `None`
    /// stores the block weight, which is the C++ value for every block below
    /// height `CRYPTONOTE_LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE`; the consensus
    /// path ([`crate::p2p::BlockCommitter`]) always sets it.
    pub long_term_weight: Option<u64>,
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
            long_term_weight: None,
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
            first_output: 0,
            output_count: 0,
            key_images: Vec::new(),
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

/// The long term weight median of one window, cached by the hash of the
/// window's last block like `m_long_term_block_weights_cache_tip_hash`.
#[derive(Debug)]
struct LongTermWeightCache {
    tip_hash: Hash32,
    count: usize,
    median: RollingMedian,
}

/// Pure Rust node storage.
pub struct NodeStore {
    database: Database,
    path: Option<std::path::PathBuf>,
    /// When set, [`Self::commit_block`] commits with `Durability::None`:
    /// the block is visible to every later read at once, but only reaches
    /// the disk with the next durable commit ([`Self::flush_durable`]). A
    /// crash in between rolls the file back to the last durable commit,
    /// which is always a consistent chain prefix.
    deferred_durability: AtomicBool,
    /// `m_long_term_block_weights_cache_rolling_median`.
    long_term_cache: Mutex<Option<LongTermWeightCache>>,
}

impl NodeStore {
    /// Open or create a database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, NodeError> {
        let path = path.as_ref().to_path_buf();
        let database = Database::create(&path).map_err(storage)?;
        let store = Self {
            database,
            path: Some(path),
            deferred_durability: AtomicBool::new(false),
            long_term_cache: Mutex::new(None),
        };
        store.ensure_tables()?;
        store.migrate_block_weights()?;
        Ok(store)
    }

    /// Create a volatile in-memory database for tests and the differential
    /// harness.
    pub fn in_memory() -> Result<Self, NodeError> {
        let database = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(storage)?;
        let store = Self {
            database,
            path: None,
            deferred_durability: AtomicBool::new(false),
            long_term_cache: Mutex::new(None),
        };
        store.ensure_tables()?;
        store.migrate_block_weights()?;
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
            write.open_table(OUTPUTS).map_err(storage)?;
            write.open_table(SPENT_KEY_IMAGES).map_err(storage)?;
            write.open_table(LONG_TERM_WEIGHTS).map_err(storage)?;
        }
        write.commit().map_err(storage)?;
        Ok(())
    }

    /// Bring the stored block weights to [`BLOCK_WEIGHT_SCHEMA`].
    ///
    /// Earlier versions stored the raw blob sizes as block weight, without
    /// the Bulletproof clawback of `get_transaction_weight`, and no long term
    /// weights. Every block whose blob and transactions are stored gets its
    /// weight recomputed from them; a block without its body keeps the stored
    /// weight. The long term weights are then rebuilt in height order with
    /// `get_next_long_term_block_weight`, which needs the 100000 preceding
    /// long term weights from height 100000 on; a store with a gap in that
    /// window stores the block weight instead. The migration commits in
    /// chunks and only marks the store migrated at the end, so an
    /// interrupted run simply starts over.
    fn migrate_block_weights(&self) -> Result<(), NodeError> {
        if self.get_meta(META_BLOCK_WEIGHT_SCHEMA)?.as_deref() == Some(&[BLOCK_WEIGHT_SCHEMA]) {
            return Ok(());
        }
        if let Some((tip, _)) = self.tip()? {
            let window_size = LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE as usize;
            let mut window = RollingMedian::new(window_size);
            let mut previous: Option<u64> = None;
            let mut start = 0_u64;
            while start <= tip {
                let end = start.saturating_add(WEIGHT_MIGRATION_CHUNK - 1).min(tip);
                let mut updates = Vec::new();
                for meta in self.meta_range(start, end)? {
                    if previous.map_or(meta.height != 0, |height| height + 1 != meta.height) {
                        window = RollingMedian::new(window_size);
                    }
                    previous = Some(meta.height);
                    let block_weight = self
                        .stored_block_weight(&meta)?
                        .unwrap_or(meta.block_weight);
                    let long_term_median = (meta.height >= LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE
                        && window.len() == window_size)
                        .then(|| window.median());
                    let long_term_weight =
                        next_long_term_block_weight(block_weight, long_term_median);
                    window.insert(long_term_weight);
                    updates.push((meta, block_weight, long_term_weight));
                }
                let write = self.database.begin_write().map_err(storage)?;
                {
                    let mut metas = write.open_table(HEIGHT_META).map_err(storage)?;
                    let mut long_term = write.open_table(LONG_TERM_WEIGHTS).map_err(storage)?;
                    for (mut meta, block_weight, long_term_weight) in updates {
                        if meta.block_weight != block_weight {
                            meta.block_weight = block_weight;
                            let bytes = serde_json::to_vec(&meta)?;
                            metas
                                .insert(meta.height, bytes.as_slice())
                                .map_err(storage)?;
                        }
                        long_term
                            .insert(meta.height, long_term_weight)
                            .map_err(storage)?;
                    }
                }
                write.commit().map_err(storage)?;
                start = end + 1;
            }
        }
        self.set_meta(META_BLOCK_WEIGHT_SCHEMA, &[BLOCK_WEIGHT_SCHEMA])?;
        Ok(())
    }

    /// The block weight of a stored block recomputed from its blob and its
    /// transaction blobs, or `None` when part of the body is not stored.
    fn stored_block_weight(&self, meta: &HeightMeta) -> Result<Option<u64>, NodeError> {
        let blob = match self.get_block(meta.height) {
            Ok(blob) => blob,
            Err(NodeError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Ok(block) = Block::from_bytes(&blob) else {
            return Ok(None);
        };
        let mut blobs = Vec::with_capacity(block.tx_hashes.len());
        for hash in &block.tx_hashes {
            match self.get_transaction(hash) {
                Ok(blob) => blobs.push(blob),
                Err(NodeError::NotFound(_)) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        Ok(block_weight(&block, &blobs).ok())
    }

    /// The stored long term weight of the block at `height`.
    pub fn long_term_weight(&self, height: u64) -> Result<Option<u64>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(LONG_TERM_WEIGHTS).map_err(storage)?;
        Ok(table
            .get(height)
            .map_err(storage)?
            .map(|value| value.value()))
    }

    /// The stored long term weights of heights `start..start + count`, the
    /// C++ `get_long_term_block_weights(start_height, count)`. A store that
    /// starts mid-chain returns only the heights it holds.
    pub fn long_term_weights(&self, start: u64, count: usize) -> Result<Vec<u64>, NodeError> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(count as u64 - 1);
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(LONG_TERM_WEIGHTS).map_err(storage)?;
        let mut out = Vec::with_capacity(count);
        for entry in table.range(start..=end).map_err(storage)? {
            out.push(entry.map_err(storage)?.1.value());
        }
        Ok(out)
    }

    /// `Blockchain::get_long_term_block_weight_median(start_height, count)`.
    ///
    /// The median of the long term weights of heights `start..start + count`.
    /// Like the C++ helper it keeps one rolling window cached by the hash of
    /// the window's last block: asking for the same window again is a
    /// lookup, asking for the window one block further up inserts the one new
    /// weight, and anything else (a reorganisation, a different window size)
    /// rebuilds the window from storage.
    pub fn long_term_weight_median(&self, start: u64, count: usize) -> Result<u64, NodeError> {
        if count == 0 {
            return Err(NodeError::BadRequest(
                "long term weight median of zero blocks".to_owned(),
            ));
        }
        let tip_height = start.saturating_add(count as u64 - 1);
        let tip_hash = self.optional_block_hash(tip_height)?;
        let mut cache = self
            .long_term_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let (Some(hash), Some(cached)) = (tip_hash, cache.as_mut()) {
            let full = cached.count == count && cached.median.len() == count;
            if full && cached.tip_hash == hash {
                return Ok(cached.median.median());
            }
            if full && tip_height > 0 {
                let previous = self.optional_block_hash(tip_height - 1)?;
                if previous == Some(cached.tip_hash) {
                    if let Some(weight) = self.long_term_weight(tip_height)? {
                        cached.median.insert(weight);
                        cached.tip_hash = hash;
                        return Ok(cached.median.median());
                    }
                }
            }
        }
        let median = RollingMedian::from_values(count, self.long_term_weights(start, count)?);
        let value = median.median();
        *cache = tip_hash.map(|tip_hash| LongTermWeightCache {
            tip_hash,
            count,
            median,
        });
        Ok(value)
    }

    fn optional_block_hash(&self, height: u64) -> Result<Option<Hash32>, NodeError> {
        match self.get_block_hash(height) {
            Ok(hash) => Ok(Some(hash)),
            Err(NodeError::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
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
            // The compatibility helper does not maintain the tip or the
            // transaction counter, so drop the cached count.
            let mut meta = write.open_table(META).map_err(storage)?;
            let _ = meta.remove(META_TX_COUNT).map_err(storage)?;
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
    ///
    /// The RingCT outputs and spent key images of the block are indexed in
    /// the same transaction. A key image that is already spent or a
    /// transaction hash that is already stored aborts the whole commit, the
    /// `KEY_IMAGE_EXISTS` and `TX_EXISTS` failures of the C++ LMDB layer, so
    /// a duplicate can never silently overwrite an earlier transaction
    /// (`ZR-02`). The cached `get_reserve_info` override is dropped because
    /// the tip it described is gone (`ZEPH-RS-25`).
    pub fn commit_block(&self, record: &BlockRecord) -> Result<(), NodeError> {
        let rows = ledger_rows(record);
        let previous_tip = self.tip()?;
        let previous_complete = self.ledger_complete()?;
        let mut write = self.database.begin_write().map_err(storage)?;
        if self.deferred_durability.load(Ordering::Acquire) {
            write.set_durability(Durability::None);
        }
        {
            let meta_table = write.open_table(HEIGHT_META).map_err(storage)?;
            if meta_table.get(record.height).map_err(storage)?.is_some() {
                return Err(NodeError::DuplicateBlock(record.height));
            }
            drop(meta_table);

            {
                let txs = write.open_table(TRANSACTIONS).map_err(storage)?;
                for (hash, _) in &record.transactions {
                    if txs.get(hash.as_slice()).map_err(storage)?.is_some() {
                        return Err(NodeError::DuplicateTransaction(to_hex(hash)));
                    }
                }
            }
            {
                let mut spent = write.open_table(SPENT_KEY_IMAGES).map_err(storage)?;
                for key_image in &rows.key_images {
                    if spent.get(key_image.as_slice()).map_err(storage)?.is_some() {
                        return Err(NodeError::KeyImageSpent(to_hex(key_image)));
                    }
                    spent
                        .insert(key_image.as_slice(), record.height)
                        .map_err(storage)?;
                }
            }
            let first_output = {
                let mut outputs = write.open_table(OUTPUTS).map_err(storage)?;
                let next = {
                    let mut range = outputs.range(0_u64..).map_err(storage)?;
                    match range.next_back() {
                        Some(entry) => entry.map_err(storage)?.0.value() + 1,
                        None => 0,
                    }
                };
                for (offset, output) in rows.outputs.iter().enumerate() {
                    outputs
                        .insert(next + offset as u64, output.encode().as_slice())
                        .map_err(storage)?;
                }
                next
            };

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

            let mut meta = record.meta();
            meta.first_output = first_output;
            meta.output_count = rows.outputs.len() as u64;
            meta.key_images = rows.key_images.clone();
            let meta_json = serde_json::to_vec(&meta)?;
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

            let mut table = write.open_table(LONG_TERM_WEIGHTS).map_err(storage)?;
            table
                .insert(
                    record.height,
                    record.long_term_weight.unwrap_or(record.block_weight),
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

            {
                let mut meta = write.open_table(META).map_err(storage)?;
                let _ = meta.remove(META_RESERVE_INFO).map_err(storage)?;
                // The output index is complete from genesis only when every
                // block from height zero was committed in order with its full
                // body.
                let extends = previous_tip.map(|(height, _)| height + 1) == Some(record.height);
                let complete = rows.complete
                    && (record.height == 0 && previous_tip.is_none()
                        || previous_complete && extends);
                meta.insert(META_LEDGER_COMPLETE, [u8::from(complete)].as_slice())
                    .map_err(storage)?;
            }

            if record.advance_tip {
                let mut meta = write.open_table(META).map_err(storage)?;
                meta.insert(META_TIP_HEIGHT, record.height.to_le_bytes().as_slice())
                    .map_err(storage)?;
                meta.insert(META_TIP_HASH, record.hash.as_slice())
                    .map_err(storage)?;
                // Keep the cached transaction count in step when it is
                // already known. A missing entry is filled lazily by
                // [`Self::total_transactions`].
                let increment = 1 + record.tx_hashes.len() as u64;
                let cached = meta
                    .get(META_TX_COUNT)
                    .map_err(storage)?
                    .and_then(|value| value.value().try_into().ok().map(u64::from_le_bytes));
                if let Some(count) = cached {
                    let updated = count.saturating_add(increment);
                    meta.insert(META_TX_COUNT, updated.to_le_bytes().as_slice())
                        .map_err(storage)?;
                }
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
        let mut popped_transactions = 0_u64;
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
                let (tx_hashes, first_output, output_count, key_images) = {
                    let table = write.open_table(HEIGHT_META).map_err(storage)?;
                    let value = table.get(height).map_err(storage)?;
                    match value {
                        Some(bytes) => {
                            let meta: HeightMeta = serde_json::from_slice(bytes.value())?;
                            (
                                meta.tx_hashes,
                                meta.first_output,
                                meta.output_count,
                                meta.key_images,
                            )
                        }
                        None => (Vec::new(), 0, 0, Vec::new()),
                    }
                };

                remove_height(&write, height)?;
                {
                    let mut outputs = write.open_table(OUTPUTS).map_err(storage)?;
                    for index in first_output..first_output.saturating_add(output_count) {
                        let _ = outputs.remove(index).map_err(storage)?;
                    }
                    let mut spent = write.open_table(SPENT_KEY_IMAGES).map_err(storage)?;
                    for key_image in &key_images {
                        let owned = spent
                            .get(key_image.as_slice())
                            .map_err(storage)?
                            .map(|value| value.value());
                        if owned == Some(height) {
                            let _ = spent.remove(key_image.as_slice()).map_err(storage)?;
                        }
                    }
                }
                popped_transactions += 1 + tx_hashes.len() as u64;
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
            // `ZEPH-RS-25`: the cached `get_reserve_info` override described
            // a tip that no longer exists.
            let _ = meta.remove(META_RESERVE_INFO).map_err(storage)?;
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
            let cached = meta
                .get(META_TX_COUNT)
                .map_err(storage)?
                .and_then(|value| value.value().try_into().ok().map(u64::from_le_bytes));
            if let Some(count) = cached {
                let updated = count.saturating_sub(popped_transactions);
                meta.insert(META_TX_COUNT, updated.to_le_bytes().as_slice())
                    .map_err(storage)?;
            }
        }
        write.commit().map_err(storage)?;
        Ok(popped)
    }

    /// Seed an empty store with the network genesis block.
    ///
    /// The block is rebuilt exactly like `generate_genesis_block`: the
    /// configured coinbase blob, `CURRENT_BLOCK_MAJOR_VERSION` and
    /// `CURRENT_BLOCK_MINOR_VERSION` (1 and 1), timestamp zero, the
    /// configured nonce, and an empty legacy pricing record. Its reserve
    /// snapshot is the zero supply with the genesis reward as
    /// `already_generated_coins`, so the Djed supply is tracked from height
    /// zero onward (`ZEPH-RS-03`). A store that already has a tip is left
    /// untouched and its tip hash is returned.
    pub fn seed_genesis(&self, network: Network) -> Result<Hash32, NodeError> {
        if let Some((_, hash)) = self.tip()? {
            return Ok(hash);
        }
        let config = network.config();
        let miner_blob = zephyr_primitives::decode_hex(config.genesis_tx)
            .ok_or_else(|| NodeError::BadRequest("genesis transaction is not hex".to_owned()))?;
        let miner_tx = Transaction::from_bytes(&miner_blob)
            .map_err(|error| NodeError::BadRequest(format!("genesis transaction: {error}")))?;
        let block = Block {
            header: zephyr_primitives::BlockHeader {
                major_version: 1,
                minor_version: 1,
                timestamp: 0,
                prev_id: [0_u8; 32],
                nonce: config.genesis_nonce,
                pricing_record: vec![0_u8; zephyr_primitives::pricing_record_size(1)],
            },
            miner_tx,
            tx_hashes: Vec::new(),
        };
        let id = block.id();
        let blob = block.to_bytes();
        let mut record = BlockRecord::new(0, id);
        record.header_blob = block.header.to_bytes();
        // `handle_block_to_main_chain` weighs the genesis block like any
        // other: the `get_transaction_weight` of its miner transaction.
        record.block_weight = block_weight::<Vec<u8>>(&block, &[])
            .map_err(|error| NodeError::BadRequest(format!("genesis weight: {error}")))?;
        record.long_term_weight = Some(record.block_weight);
        record.block_blob = Some(blob);
        record.timestamp = 0;
        record.major_version = 1;
        record.minor_version = 1;
        record.nonce = config.genesis_nonce;
        record.difficulty = 1;
        record.cumulative_difficulty = 1;
        record.reward = block
            .miner_tx
            .prefix
            .vout
            .iter()
            .fold(0_u64, |total, output| total.wrapping_add(output.amount));
        record.pricing_record = Some(block.header.pricing_record.clone());
        record.reserve = Some(ReserveSnapshot {
            height: 0,
            supply: CirculatingSupply::default(),
            already_generated_coins: crate::validator::GENESIS_BLOCK_REWARD,
            pricing_record_height: 0,
        });
        self.commit_block(&record)?;
        Ok(id)
    }

    /// Rebuild the committed record at `height`, as needed to restore blocks
    /// after a failed reorganisation.
    pub fn block_record(&self, height: u64) -> Result<Option<BlockRecord>, NodeError> {
        let Some(meta) = self.height_meta(height)? else {
            return Ok(None);
        };
        let optional = |result: Result<Vec<u8>, NodeError>| match result {
            Ok(value) => Ok(Some(value)),
            Err(NodeError::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        };
        let optional_text = |result: Result<String, NodeError>| match result {
            Ok(value) => Ok(Some(value)),
            Err(NodeError::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        };
        let mut record = BlockRecord::new(height, meta.hash);
        record.prev_hash = meta.prev_hash;
        record.header_blob = optional(self.get_header_blob(height))?.unwrap_or_default();
        record.block_blob = optional(self.get_block(height))?;
        record.header_json = optional_text(self.get_header_json(height))?;
        record.block_json = optional_text(self.get_block_json(height))?;
        record.timestamp = meta.timestamp;
        record.major_version = meta.major_version;
        record.minor_version = meta.minor_version;
        record.nonce = meta.nonce;
        record.cumulative_difficulty = self
            .cumulative_difficulty(height)?
            .unwrap_or(meta.cumulative_difficulty);
        record.difficulty = meta.difficulty;
        record.reward = meta.reward;
        record.block_weight = meta.block_weight;
        record.long_term_weight = self.long_term_weight(height)?;
        record.pricing_record = self.pricing_record_bytes(height)?;
        record.transactions = meta
            .tx_hashes
            .iter()
            .filter_map(|hash| match self.get_transaction(hash) {
                Ok(blob) => Some(Ok((*hash, blob))),
                Err(NodeError::NotFound(_)) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<Result<_, _>>()?;
        record.tx_hashes = meta.tx_hashes;
        record.reserve = self.reserve_snapshot(height)?;
        Ok(Some(record))
    }

    /// Whether the RingCT output index is complete from genesis, so that
    /// every ring member a transaction can reference is resolvable.
    pub fn ledger_complete(&self) -> Result<bool, NodeError> {
        Ok(self.get_meta(META_LEDGER_COMPLETE)?.as_deref() == Some(&[1_u8][..]))
    }

    /// Number of indexed RingCT outputs.
    pub fn output_count(&self) -> Result<u64, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(OUTPUTS).map_err(storage)?;
        let mut range = table.range(0_u64..).map_err(storage)?;
        Ok(match range.next_back() {
            Some(entry) => entry.map_err(storage)?.0.value() + 1,
            None => 0,
        })
    }

    /// Read one RingCT output by its global index.
    pub fn output(&self, index: u64) -> Result<Option<OutputEntry>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(OUTPUTS).map_err(storage)?;
        let value = table.get(index).map_err(storage)?;
        value
            .map(|bytes| OutputEntry::decode(bytes.value()))
            .transpose()
    }

    /// Height of the block that spent `key_image`, if it is spent.
    pub fn key_image_spent_at(&self, key_image: &Hash32) -> Result<Option<u64>, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(SPENT_KEY_IMAGES).map_err(storage)?;
        Ok(table
            .get(key_image.as_slice())
            .map_err(storage)?
            .map(|value| value.value()))
    }

    /// Whether a non-coinbase transaction with this hash is stored.
    pub fn has_transaction(&self, hash: &Hash32) -> Result<bool, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(TRANSACTIONS).map_err(storage)?;
        Ok(table.get(hash.as_slice()).map_err(storage)?.is_some())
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

    /// Chain height, i.e. the tip height plus one, or zero for an empty store.
    ///
    /// This is the value the C++ RPC reports as `height`: the number of blocks
    /// including genesis, not the zero based tip height.
    pub fn chain_height(&self) -> Result<u64, NodeError> {
        Ok(self.tip()?.map_or(0, |(height, _)| height + 1))
    }

    /// Total number of transactions, including one coinbase per block.
    ///
    /// The count is cached in metadata and maintained incrementally by
    /// [`Self::commit_block`] and [`Self::pop_blocks`]. Databases written by an
    /// older build are counted once and then cached.
    pub fn total_transactions(&self) -> Result<u64, NodeError> {
        if let Some(bytes) = self.get_meta(META_TX_COUNT)? {
            if let Ok(count) = <[u8; 8]>::try_from(bytes.as_slice()) {
                return Ok(u64::from_le_bytes(count));
            }
        }
        let Some(tip) = self.max_height()? else {
            return Ok(0);
        };
        let mut total = 0_u64;
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(HEIGHT_META).map_err(storage)?;
        let range = table.range(0_u64..=tip).map_err(storage)?;
        for entry in range {
            let (_, bytes) = entry.map_err(storage)?;
            let meta: HeightMeta = serde_json::from_slice(bytes.value())?;
            total = total.saturating_add(1 + meta.tx_hashes.len() as u64);
        }
        drop(table);
        drop(read);
        self.set_meta(META_TX_COUNT, total.to_le_bytes().as_slice())?;
        Ok(total)
    }

    /// Number of stored blocks, including gaps if a store ever has any.
    pub fn block_count(&self) -> Result<u64, NodeError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(HEIGHT_META).map_err(storage)?;
        table.len().map_err(storage)
    }

    /// The most recent block metadata, oldest first, capped at `count`.
    pub fn recent_meta(&self, count: usize) -> Result<Vec<HeightMeta>, NodeError> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let Some((tip, _)) = self.tip()? else {
            return Ok(Vec::new());
        };
        let start = tip.saturating_sub(count as u64 - 1);
        self.meta_range(start, tip)
    }

    /// Block metadata for the inclusive height range `start..=end`, oldest
    /// first.
    pub fn meta_range(&self, start: u64, end: u64) -> Result<Vec<HeightMeta>, NodeError> {
        if end < start {
            return Ok(Vec::new());
        }
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(HEIGHT_META).map_err(storage)?;
        let mut out = Vec::new();
        let range = table.range(start..=end).map_err(storage)?;
        for entry in range {
            let (_, bytes) = entry.map_err(storage)?;
            out.push(serde_json::from_slice(bytes.value())?);
        }
        Ok(out)
    }

    /// The most recent block timestamps, oldest first, capped at `count`.
    pub fn recent_timestamps(&self, count: usize) -> Result<Vec<u64>, NodeError> {
        Ok(self
            .recent_meta(count)?
            .into_iter()
            .map(|meta| meta.timestamp)
            .collect())
    }

    /// The most recent block weights, oldest first, capped at `count`.
    pub fn recent_weights(&self, count: usize) -> Result<Vec<u64>, NodeError> {
        Ok(self
            .recent_meta(count)?
            .into_iter()
            .map(|meta| meta.block_weight)
            .collect())
    }

    /// The most recent cumulative difficulties, oldest first.
    pub fn recent_cumulative_difficulties(&self, count: usize) -> Result<Vec<u128>, NodeError> {
        Ok(self
            .recent_meta(count)?
            .into_iter()
            .map(|meta| meta.cumulative_difficulty)
            .collect())
    }

    /// Build the sparse block id history sent in `NOTIFY_REQUEST_CHAIN`.
    ///
    /// This mirrors `Blockchain::get_short_chain_history`: the ten most recent
    /// blocks are listed sequentially, after which the back offset doubles,
    /// and the genesis block closes the list. The list is in reverse
    /// chronological order, exactly as the C++ peer expects.
    pub fn short_chain_history(&self) -> Result<Vec<Hash32>, NodeError> {
        let Some((tip, _)) = self.tip()? else {
            return Ok(Vec::new());
        };
        let size = tip + 1;
        let mut ids = Vec::new();
        let mut current_back_offset = 1_u64;
        let mut current_multiplier = 1_u64;
        let mut index = 0_u64;
        let mut genesis_included = false;
        while current_back_offset < size {
            let height = size - current_back_offset;
            ids.push(self.get_block_hash(height)?);
            if height == 0 {
                genesis_included = true;
            }
            if index < 10 {
                current_back_offset += 1;
            } else {
                current_multiplier *= 2;
                current_back_offset += current_multiplier;
            }
            index += 1;
        }
        if !genesis_included {
            let genesis = self.get_block_hash(0).map_err(|error| match error {
                NodeError::NotFound(_) => NodeError::ChainLink(
                    "the store has no genesis block; seed height 0 before syncing".to_owned(),
                ),
                other => other,
            })?;
            ids.push(genesis);
        }
        Ok(ids)
    }

    /// Hash of the coinbase transaction in a stored block, when the full block
    /// blob is available.
    ///
    /// A blob that does not decode as a Zephyr block is reported as unknown
    /// rather than failing the whole RPC response; the store is expected to
    /// hold only valid blocks, so this path covers compatibility placeholders.
    pub fn miner_tx_hash(&self, height: u64) -> Result<Option<Hash32>, NodeError> {
        let blob = match self.get_block(height) {
            Ok(blob) => blob,
            Err(NodeError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Ok(block) = zephyr_primitives::Block::from_bytes(&blob) else {
            return Ok(None);
        };
        Ok(Some(block.miner_tx.hash()))
    }

    /// Size of the database file in bytes, or zero for an in-memory store.
    #[must_use]
    pub fn database_size(&self) -> u64 {
        self.path
            .as_ref()
            .and_then(|path| std::fs::metadata(path).ok())
            .map_or(0, |metadata| metadata.len())
    }

    /// Batch block commits for a bulk import.
    ///
    /// While enabled, every [`Self::commit_block`] is a non durable redb
    /// commit: cheap, immediately visible to reads, and atomic, but only
    /// persisted by the next [`Self::flush_durable`]. Disabling it does not
    /// flush; call [`Self::flush_durable`] first.
    pub fn set_deferred_durability(&self, deferred: bool) {
        self.deferred_durability.store(deferred, Ordering::Release);
    }

    /// Durably persist every block committed so far, including the non
    /// durable commits of a batch, in one fsynced redb commit.
    ///
    /// The commit records the current tip height as the import checkpoint,
    /// so it always writes a page and never degenerates into an empty
    /// transaction.
    pub fn flush_durable(&self) -> Result<(), NodeError> {
        let checkpoint = self.tip()?.map_or(0, |(height, _)| height);
        let mut write = self.database.begin_write().map_err(storage)?;
        write.set_durability(Durability::Immediate);
        {
            let mut table = write.open_table(META).map_err(storage)?;
            table
                .insert(META_IMPORT_CHECKPOINT, checkpoint.to_le_bytes().as_slice())
                .map_err(storage)?;
        }
        write.commit().map_err(storage)?;
        Ok(())
    }

    /// The tip height recorded by the last [`Self::flush_durable`].
    pub fn import_checkpoint(&self) -> Result<Option<u64>, NodeError> {
        Ok(self
            .get_meta(META_IMPORT_CHECKPOINT)?
            .and_then(|bytes| bytes.as_slice().try_into().ok().map(u64::from_le_bytes)))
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

/// The C++ cumulative block weight of `handle_block_to_main_chain`:
/// `get_transaction_weight(miner_tx)` plus `get_transaction_weight(tx,
/// blob.size())` of every other transaction, with `tx_blobs` in block order.
///
/// The miner transaction is weighed at its serialized size, the
/// `blob_size` the C++ parser caches for it.
pub fn block_weight<B: AsRef<[u8]>>(
    block: &Block,
    tx_blobs: &[B],
) -> Result<u64, zephyr_primitives::WeightError> {
    let mut weight = block.miner_tx.serialized_weight()?;
    for blob in tx_blobs {
        let blob = blob.as_ref();
        let tx = Transaction::from_bytes(blob).map_err(zephyr_primitives::WeightError::Codec)?;
        weight = weight
            .checked_add(tx.weight(blob.len())?)
            .ok_or(zephyr_primitives::WeightError::Overflow)?;
    }
    Ok(weight)
}

fn ledger_error(error: NodeError) -> crate::validator::ValidationError {
    crate::validator::ValidationError::Ledger(error.to_string())
}

impl crate::validator::LedgerView for NodeStore {
    fn key_image_spent(
        &self,
        key_image: &Hash32,
    ) -> Result<bool, crate::validator::ValidationError> {
        self.key_image_spent_at(key_image)
            .map(|height| height.is_some())
            .map_err(ledger_error)
    }

    fn transaction_exists(&self, hash: &Hash32) -> Result<bool, crate::validator::ValidationError> {
        self.has_transaction(hash).map_err(ledger_error)
    }

    fn output(&self, index: u64) -> Result<Option<OutputEntry>, crate::validator::ValidationError> {
        NodeStore::output(self, index).map_err(ledger_error)
    }

    fn complete(&self) -> Result<bool, crate::validator::ValidationError> {
        self.ledger_complete().map_err(ledger_error)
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
    drop(table);
    let mut table = write.open_table(LONG_TERM_WEIGHTS).map_err(storage)?;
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
///
/// Decoding is strict: an odd length or any character outside `[0-9a-fA-F]`
/// (including the `+` sign `from_str_radix` would accept) is rejected.
pub fn from_hex(value: &str) -> Result<Vec<u8>, NodeError> {
    if value.len() % 2 != 0 {
        return Err(NodeError::BadRequest("odd hex length".to_owned()));
    }
    zephyr_primitives::decode_hex(value)
        .ok_or_else(|| NodeError::BadRequest("invalid hex".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zephyr_primitives::rct::{EcdhInfo, RctSigBase, RctType};
    use zephyr_primitives::{BlockHeader, TransactionPrefix, TxOut, Writer};

    /// A three output Bulletproof+ transaction: its aggregate proof pads to
    /// four outputs, so `get_transaction_weight` adds a clawback of
    /// `(320 * 4 - 704) * 4 / 5 = 460` bytes to its blob size.
    fn three_output_tx() -> Vec<u8> {
        let outputs = 3;
        let mut prunable = Writer::new();
        prunable.write_varint(1);
        prunable.write_bytes(&[0x11; 6 * 32]);
        for _ in 0..2 {
            prunable.write_varint(8);
            prunable.write_bytes(&[0x22; 8 * 32]);
        }
        prunable.write_bytes(&[0x33; (16 + 2) * 32 + 32]);
        Transaction {
            prefix: TransactionPrefix {
                version: 2,
                unlock_time: 0,
                vin: vec![TxIn::Key {
                    amount: 0,
                    asset_type: b"ZEPH".to_vec(),
                    key_offsets: (1..=16).collect(),
                    k_image: [0x44; 32],
                }],
                vout: (0..outputs)
                    .map(|index| zephyr_primitives::TxOut {
                        amount: 0,
                        target: TxOutTarget::TaggedKey {
                            key: [index as u8; 32],
                            asset_type: b"ZEPH".to_vec(),
                            view_tag: 0,
                        },
                    })
                    .collect::<Vec<TxOut>>(),
                extra: Vec::new(),
                pricing_record_height: 0,
                amount_burnt: 0,
                amount_minted: 0,
            },
            signatures: Vec::new(),
            rct_base: RctSigBase {
                rct_type: RctType::BulletproofPlus,
                fee: 1_000,
                pseudo_outs: Vec::new(),
                ecdh_info: vec![EcdhInfo::default(); outputs],
                out_pk: vec![[0x55; 32]; outputs],
                mask_sums: None,
            }
            .to_bytes()
            .unwrap(),
            rct_prunable: prunable.into_bytes(),
        }
        .to_bytes()
    }

    #[test]
    fn a_store_with_bare_blob_weights_is_migrated_to_cpp_weights() {
        let store = NodeStore::in_memory().unwrap();
        // A fresh store is already on the current weight schema.
        assert_eq!(
            store.get_meta(META_BLOCK_WEIGHT_SCHEMA).unwrap(),
            Some(vec![BLOCK_WEIGHT_SCHEMA])
        );

        let config = Network::Mainnet.config();
        let miner_tx =
            Transaction::from_bytes(&zephyr_primitives::decode_hex(config.genesis_tx).unwrap())
                .unwrap();
        let tx_blob = three_output_tx();
        let tx_hash = Transaction::from_bytes(&tx_blob).unwrap().hash();
        let block = Block {
            header: BlockHeader {
                major_version: 1,
                minor_version: 1,
                timestamp: 0,
                prev_id: [0; 32],
                nonce: 0,
                pricing_record: vec![0; zephyr_primitives::pricing_record_size(1)],
            },
            miner_tx,
            tx_hashes: vec![tx_hash],
        };
        let bare = (block.miner_tx.to_bytes().len() + tx_blob.len()) as u64;
        let exact = block_weight(&block, &[&tx_blob]).unwrap();
        assert_eq!(exact, bare + 460);

        // What an earlier version stored: the bare blob sizes, no long term
        // weights, no schema marker.
        let mut record = BlockRecord::new(0, block.id());
        record.block_blob = Some(block.to_bytes());
        record.block_weight = bare;
        record.tx_hashes = vec![tx_hash];
        record.transactions = vec![(tx_hash, tx_blob)];
        store.commit_block(&record).unwrap();
        // A block stored without its body keeps its weight.
        let mut headless = BlockRecord::new(1, [0x01; 32]);
        headless.block_weight = 777;
        store.commit_block(&headless).unwrap();
        {
            let write = store.database.begin_write().unwrap();
            {
                let mut table = write.open_table(LONG_TERM_WEIGHTS).unwrap();
                table.remove(0).unwrap();
                table.remove(1).unwrap();
                let mut meta = write.open_table(META).unwrap();
                meta.remove(META_BLOCK_WEIGHT_SCHEMA).unwrap();
            }
            write.commit().unwrap();
        }
        assert_eq!(store.long_term_weight(0).unwrap(), None);

        store.migrate_block_weights().unwrap();
        assert_eq!(store.height_meta(0).unwrap().unwrap().block_weight, exact);
        assert_eq!(store.long_term_weight(0).unwrap(), Some(exact));
        assert_eq!(store.height_meta(1).unwrap().unwrap().block_weight, 777);
        assert_eq!(store.long_term_weight(1).unwrap(), Some(777));
        assert_eq!(
            store.get_meta(META_BLOCK_WEIGHT_SCHEMA).unwrap(),
            Some(vec![BLOCK_WEIGHT_SCHEMA])
        );
        // The rest of the metadata is untouched.
        let meta = store.height_meta(0).unwrap().unwrap();
        assert_eq!(meta.tx_hashes, vec![tx_hash]);
        assert_eq!(meta.key_images, vec![[0x44; 32]]);

        // A migrated store is not migrated again.
        {
            let write = store.database.begin_write().unwrap();
            {
                let mut table = write.open_table(LONG_TERM_WEIGHTS).unwrap();
                table.insert(1, 999).unwrap();
            }
            write.commit().unwrap();
        }
        store.migrate_block_weights().unwrap();
        assert_eq!(store.long_term_weight(1).unwrap(), Some(999));
    }

    #[test]
    fn an_on_disk_store_is_migrated_when_opened() {
        let dir = std::env::temp_dir().join(format!(
            "zephyr-node-weight-migration-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        {
            let store = NodeStore::open(&path).unwrap();
            let genesis = store.seed_genesis(Network::Mainnet).unwrap();
            assert_eq!(store.get_block_hash(0).unwrap(), genesis);
            // Roll back to what an earlier version left on disk.
            let write = store.database.begin_write().unwrap();
            {
                let mut table = write.open_table(LONG_TERM_WEIGHTS).unwrap();
                table.remove(0).unwrap();
                let mut meta = write.open_table(META).unwrap();
                meta.remove(META_BLOCK_WEIGHT_SCHEMA).unwrap();
            }
            write.commit().unwrap();
        }
        let store = NodeStore::open(&path).unwrap();
        let weight = store.height_meta(0).unwrap().unwrap().block_weight;
        assert_eq!(store.long_term_weight(0).unwrap(), Some(weight));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
