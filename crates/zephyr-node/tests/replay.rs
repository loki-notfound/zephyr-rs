//! Self-verifying replay and reorg tests over captured C++ `zephyrd` data.
//!
//! The tests replay two independent golden captures into real `redb` files:
//!
//! 1. `devnet_ma_window.json` is 900 contiguous headers. Each header is
//!    rebuilt from its fields, its block id is recomputed from the coinbase
//!    hash and the captured transaction hashes, the previous id chain is
//!    checked, the RSA-512 pricing record signature is verified, and every
//!    derived moving average that the vectors make computable is compared.
//! 2. `devnet_blocks.json` is the set of full blocks that carry either a
//!    conversion or a non-coinbase transaction. Every block and transaction
//!    blob is rehashed, the coinbase is prevalidated, and conversion supply
//!    deltas are checked.
//!
//! The reserve snapshot captured by `get_reserve_info` is replayed through
//! `zephyr-djed` from the captured circulating supply. The snapshot was taken
//! six blocks after the end of the header window, so its moving average ratio
//! display field cannot be reconstructed exactly from these two files; every
//! other field is compared byte for byte and the one documented offset is
//! asserted to be below the expected six block drift.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use zephyr_diff_oracle::{BlockVector, Vectors};
use zephyr_djed::{
    ma_reserve_ratio, moving_average_price, moving_average_reserve_coin_price,
    moving_average_reserve_ratio, moving_average_stable_coin_price, pr_reserve_ratio, reserve_info,
    CirculatingSupply, MOVING_AVERAGE_WINDOW,
};
use zephyr_node::{
    block_id_from_parts, from_hex, median_timestamp, to_hex, BlockRecord, BlockValidator,
    ChainLink, HeightMeta, NodeStore, PricingRecordSource, ReserveSnapshot, TxClassification,
    ValidationContext, ValidatorConfig, BLOCK_FUTURE_TIME_LIMIT,
};
use zephyr_oracle::PricingRecord;
use zephyr_primitives::{fork_version_for_height, Block, BlockHeader, Network, Transaction};

/// Oracle public key recovered from the captured devnet signatures by the
/// `zephyr-oracle` differential tests. It is not a configuration key because
/// the capture comes from a private devnet deployment.
const DEVNET_ORACLE_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMeemxHwMpvZktW4KHkFrWwjqCsVlQYF\n\
T2zWK4n7mICZY3MhS+mFPVXWq1NdpTVZBpcisaBL557eBWBzNMkDT5kCAwEAAQ==\n\
-----END PUBLIC KEY-----\n";

const DEVNET_HF_VERSION: u8 = 11;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDatabase {
    directory: PathBuf,
    path: PathBuf,
}

impl TempDatabase {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after the epoch")
            .as_nanos();
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "zephyr-node-{label}-{}-{nanos}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).expect("create temp database directory");
        let path = directory.join("chain.redb");
        Self { directory, path }
    }

    fn open(&self) -> NodeStore {
        let store = NodeStore::open(&self.path).expect("open redb");
        store.set_network(Network::Mainnet).expect("set network");
        store
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDatabase {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn vectors() -> Vectors {
    Vectors::locate().expect("vectors directory")
}

fn hash_from_hex(value: &str) -> [u8; 32] {
    let bytes = from_hex(value).expect("hex hash");
    bytes.try_into().expect("32 byte hash")
}

fn vector_transactions(vectors: &Vectors) -> HashMap<String, Vec<u8>> {
    vectors
        .transactions()
        .expect("devnet_txs.json")
        .transactions
        .into_iter()
        .map(|tx| (tx.tx_hash, from_hex(&tx.as_hex).expect("tx hex")))
        .collect()
}

fn header_from_vector(header: &zephyr_diff_oracle::HeaderVector) -> BlockHeader {
    BlockHeader {
        major_version: header.major_version,
        minor_version: header.minor_version,
        timestamp: header.timestamp,
        prev_id: hash_from_hex(&header.prev_hash),
        nonce: header.nonce,
        pricing_record: header.pricing_record.to_bytes(header.major_version),
    }
}

fn transaction_hashes_for_header(
    header: &zephyr_diff_oracle::HeaderVector,
    blocks: &HashMap<u64, &BlockVector>,
) -> Vec<[u8; 32]> {
    if header.num_txes == 0 {
        return Vec::new();
    }
    let block = blocks.get(&header.height).unwrap_or_else(|| {
        panic!(
            "one transaction header {} is missing from devnet_blocks.json",
            header.height
        )
    });
    assert_eq!(
        block.tx_hashes.len() as u64,
        header.num_txes,
        "captured transaction count mismatch at {}",
        header.height
    );
    block
        .tx_hashes
        .iter()
        .map(|hash| hash_from_hex(hash))
        .collect()
}

fn record_from_header(
    header: &zephyr_diff_oracle::HeaderVector,
    block_header: &BlockHeader,
    tx_hashes: &[[u8; 32]],
    block: Option<&Block>,
    transactions: &HashMap<String, Vec<u8>>,
) -> BlockRecord {
    let mut record = BlockRecord::new(header.height, hash_from_hex(&header.hash));
    record.prev_hash = block_header.prev_id;
    record.header_blob = block_header.to_bytes();
    record.block_blob = block.map(Block::to_bytes);
    record.timestamp = block_header.timestamp;
    record.major_version = block_header.major_version;
    record.minor_version = block_header.minor_version;
    record.nonce = block_header.nonce;
    record.cumulative_difficulty = u128::from(header.cumulative_difficulty);
    record.difficulty = header.difficulty;
    record.reward = header.reward;
    record.block_weight = record
        .block_blob
        .as_ref()
        .map_or(record.header_blob.len() as u64, |blob| blob.len() as u64);
    record.pricing_record = Some(block_header.pricing_record.clone());
    record.tx_hashes = tx_hashes.to_vec();
    if let Some(block) = block {
        record.block_json = None;
        record.transactions = block
            .tx_hashes
            .iter()
            .map(|hash| {
                let key = to_hex(hash);
                let blob = transactions
                    .get(&key)
                    .unwrap_or_else(|| panic!("missing transaction blob {key}"))
                    .clone();
                (*hash, blob)
            })
            .collect();
    }
    record
}

#[test]
fn ma_window_replays_contiguous_headers_and_reorgs() {
    let vectors = vectors();
    let blocks_file = vectors.blocks().expect("devnet_blocks.json");
    let by_height: HashMap<u64, &BlockVector> = blocks_file
        .blocks
        .iter()
        .map(|block| (block.height, block))
        .collect();
    let transactions = vector_transactions(&vectors);
    let window = vectors.ma_window().expect("devnet_ma_window.json");
    assert_eq!(window.headers.len(), 900);

    let database = TempDatabase::new("ma-window");
    let store = database.open();
    let validator = BlockValidator::new(ValidatorConfig {
        require_contiguous: true,
        strict_pricing_references: true,
        ..ValidatorConfig::replay(Network::Mainnet, DEVNET_ORACLE_PUBLIC_KEY)
    });

    let mut parent: Option<ChainLink> = None;
    let mut recent_timestamps: Vec<u64> = Vec::new();
    let mut previous_timestamp: Option<u64> = None;
    let mut previous_cumulative: Option<u128> = None;
    let mut records = Vec::with_capacity(window.headers.len());
    let mut ma_checked = 0;

    for (index, header_vector) in window.headers.iter().enumerate() {
        let hf_version = fork_version_for_height(Network::Mainnet, header_vector.height);
        assert_eq!(hf_version, DEVNET_HF_VERSION);
        assert_eq!(header_vector.major_version, hf_version);

        let block_header = header_from_vector(header_vector);
        let tx_hashes = transaction_hashes_for_header(header_vector, &by_height);
        let miner_hash = hash_from_hex(&header_vector.miner_tx_hash);
        let id = block_id_from_parts(&block_header, &miner_hash, &tx_hashes);
        assert_eq!(
            to_hex(&id),
            header_vector.hash,
            "block id mismatch at height {}",
            header_vector.height
        );

        if let Some(parent) = parent {
            assert_eq!(
                block_header.prev_id, parent.hash,
                "prev id mismatch at height {}",
                header_vector.height
            );
        }

        let pricing_history = store.pricing_history(900).expect("pricing history");
        assert_eq!(pricing_history.len(), index);

        let validated = validator
            .validate_header(
                &block_header,
                header_vector.height,
                parent,
                &recent_timestamps,
                &pricing_history,
                None,
                previous_timestamp,
                None,
            )
            .unwrap_or_else(|error| {
                panic!("header {} failed validation: {error}", header_vector.height)
            });
        assert_eq!(
            validated.pricing_record.as_ref(),
            Some(&header_vector.pricing_record)
        );
        if index >= MOVING_AVERAGE_WINDOW {
            ma_checked += 1;
        }

        let cumulative = u128::from(header_vector.cumulative_difficulty);
        if let Some(previous) = previous_cumulative {
            assert_eq!(
                cumulative - previous,
                u128::from(header_vector.difficulty),
                "cumulative difficulty step at height {}",
                header_vector.height
            );
        }
        assert_eq!(
            header_vector.wide_cumulative_difficulty,
            format!("0x{cumulative:x}"),
            "wide cumulative difficulty at height {}",
            header_vector.height
        );

        let block = by_height.get(&header_vector.height).map(|vector| {
            Block::from_bytes(&from_hex(&vector.blob).expect("block hex")).expect("parse block")
        });
        if let Some(block) = &block {
            assert_eq!(block.id(), id);
            assert_eq!(block.miner_tx.hash(), miner_hash);
            assert_eq!(block.tx_hashes, tx_hashes);
        }
        if header_vector.num_txes > 0 {
            let vector = by_height
                .get(&header_vector.height)
                .expect("one transaction header has a captured block");
            assert!(block.is_some());
            assert_eq!(
                block.as_ref().expect("block").tx_hashes,
                vector
                    .tx_hashes
                    .iter()
                    .map(|hash| hash_from_hex(hash))
                    .collect::<Vec<_>>()
            );
        }

        let mut record = record_from_header(
            header_vector,
            &block_header,
            &tx_hashes,
            block.as_ref(),
            &transactions,
        );
        record.advance_tip = true;
        store.commit_block(&record).expect("commit header");

        parent = Some(ChainLink {
            height: header_vector.height,
            hash: id,
            timestamp: header_vector.timestamp,
            cumulative_difficulty: cumulative,
        });
        previous_timestamp = Some(header_vector.timestamp);
        previous_cumulative = Some(cumulative);
        recent_timestamps.push(header_vector.timestamp);
        if recent_timestamps.len() > 60 {
            recent_timestamps.remove(0);
        }
        records.push(record);
    }

    let last = window.headers.last().expect("non-empty window");
    let expected_tip = (last.height, hash_from_hex(&last.hash));
    assert_eq!(store.tip().expect("tip"), Some(expected_tip));
    assert_eq!(store.max_height().expect("max height"), Some(last.height));
    assert_eq!(
        store.height_of_hash(&expected_tip.1).expect("hash index"),
        Some(last.height)
    );
    assert_eq!(store.pricing_history(900).expect("history").len(), 900);
    assert_eq!(
        store.pricing_record(last.height).expect("tip record"),
        Some(last.pricing_record.clone())
    );
    assert_eq!(
        store
            .cumulative_difficulty(last.height)
            .expect("cumulative"),
        Some(u128::from(last.cumulative_difficulty))
    );
    assert_eq!(
        store.get_block_hash(last.height).expect("tip hash"),
        expected_tip.1
    );
    assert!(
        ma_checked >= 181,
        "expected a full moving average replay window, checked {ma_checked}"
    );

    let saved_tip = store.tip().unwrap().unwrap();
    let saved_history = store.pricing_history(900).unwrap();
    let saved_difficulty = store.cumulative_difficulty(saved_tip.0).unwrap().unwrap();
    let target = window.start_height + 99;

    let popped = store.pop_blocks(target).expect("pop blocks");
    assert_eq!(popped.len(), 800);
    assert_eq!(
        store.tip().unwrap(),
        Some((target, hash_from_hex(&window.headers[99].hash)))
    );
    assert_eq!(store.pricing_history(900).unwrap().len(), 100);
    assert_eq!(
        store.cumulative_difficulty(target).unwrap(),
        Some(u128::from(window.headers[99].cumulative_difficulty))
    );
    assert!(store.height_meta(saved_tip.0).unwrap().is_none());
    assert!(store.pricing_record(saved_tip.0).unwrap().is_none());

    for record in &records[100..] {
        store.commit_block(record).expect("re-apply popped block");
    }
    assert_eq!(store.tip().unwrap(), Some(saved_tip));
    assert_eq!(store.pricing_history(900).unwrap(), saved_history);
    assert_eq!(
        store.cumulative_difficulty(saved_tip.0).unwrap(),
        Some(saved_difficulty)
    );
    assert_eq!(store.get_block_hash(saved_tip.0).unwrap(), saved_tip.1);

    drop(store);
    let reopened = NodeStore::open(database.path()).expect("reopen redb");
    assert_eq!(reopened.tip().unwrap(), Some(saved_tip));
    assert_eq!(reopened.pricing_history(900).unwrap(), saved_history);
}

#[test]
fn captured_blocks_replay_with_transactions_and_reorg() {
    let vectors = vectors();
    let blocks_file = vectors.blocks().expect("devnet_blocks.json");
    let transactions = vector_transactions(&vectors);
    let window = vectors.ma_window().expect("devnet_ma_window.json");
    let ma_by_height: HashMap<u64, &zephyr_diff_oracle::HeaderVector> = window
        .headers
        .iter()
        .map(|header| (header.height, header))
        .collect();
    let pricing_by_height: HashMap<u64, PricingRecord> = window
        .headers
        .iter()
        .map(|header| (header.height, header.pricing_record.clone()))
        .chain(
            blocks_file
                .blocks
                .iter()
                .map(|block| (block.height, block.pricing_record.clone())),
        )
        .collect();
    let timestamps: HashMap<u64, u64> = window
        .headers
        .iter()
        .map(|header| (header.height, header.timestamp))
        .collect();

    let database = TempDatabase::new("blocks");
    let store = database.open();
    #[cfg(not(feature = "pow-verify"))]
    let validator = BlockValidator::new(ValidatorConfig {
        require_contiguous: false,
        strict_pricing_references: false,
        ..ValidatorConfig::replay(Network::Mainnet, DEVNET_ORACLE_PUBLIC_KEY)
    });
    #[cfg(feature = "pow-verify")]
    let validator = BlockValidator::new(ValidatorConfig {
        require_contiguous: false,
        strict_pricing_references: false,
        ..ValidatorConfig::replay(Network::Mainnet, DEVNET_ORACLE_PUBLIC_KEY)
    })
    .with_pow(Box::new(zephyr_node::FixedDifficultyVerifier));

    let mut blocks = blocks_file.blocks.clone();
    blocks.sort_by_key(|block| block.height);

    let mut validated_conversions = 0;
    for vector in &blocks {
        let blob = from_hex(&vector.blob).expect("block hex");
        let block = Block::from_bytes(&blob).expect("parse captured block");
        assert_eq!(
            to_hex(&block.id()),
            vector.hash,
            "block id mismatch at height {}",
            vector.height
        );
        if let Some(header) = ma_by_height.get(&vector.height) {
            assert_eq!(block.miner_tx.hash(), hash_from_hex(&header.miner_tx_hash));
        }

        let parent = match store
            .height_of_hash(&block.header.prev_id)
            .expect("parent lookup")
        {
            Some(parent_height) => {
                store
                    .height_meta(parent_height)
                    .expect("parent meta")
                    .map(|meta| ChainLink {
                        height: meta.height,
                        hash: meta.hash,
                        timestamp: meta.timestamp,
                        cumulative_difficulty: meta.cumulative_difficulty,
                    })
            }
            None => None,
        };
        // The header window is contiguous only up to 637600. A block above it
        // (637602) has an intermediate parent whose pricing record is not in
        // the vectors, so its moving averages cannot be replayed exactly and
        // only the structural, signature, and linkage checks are applied.
        let history: Vec<PricingRecord> = if vector.height <= window.end_height {
            window
                .headers
                .iter()
                .filter(|header| header.height < vector.height)
                .map(|header| header.pricing_record.clone())
                .collect()
        } else {
            Vec::new()
        };
        let recent: Vec<u64> = if let Some(parent) = parent {
            (parent.height.saturating_sub(59)..=parent.height)
                .filter_map(|height| timestamps.get(&height).copied())
                .collect()
        } else {
            Vec::new()
        };
        let tx_map: HashMap<[u8; 32], Transaction> = block
            .tx_hashes
            .iter()
            .map(|hash| {
                let key = to_hex(hash);
                let bytes = transactions
                    .get(&key)
                    .unwrap_or_else(|| panic!("missing transaction {key}"));
                (
                    *hash,
                    Transaction::from_bytes(bytes).expect("parse transaction"),
                )
            })
            .collect();

        let context = ValidationContext {
            height: vector.height,
            parent,
            recent_timestamps: &recent,
            pricing_history: &history,
            referenced_pricing: &pricing_by_height,
            supply: None,
            transactions: &tx_map,
            base_reward: ma_by_height.get(&vector.height).map(|header| header.reward),
            block_weight: blob.len() as u64,
            now: None,
            ledger: None,
        };
        let outcome = validator
            .validate_block(&block, &context)
            .unwrap_or_else(|error| panic!("block {} failed validation: {error}", vector.height));

        let mut cumulative_difficulty = outcome.cumulative_difficulty;
        if let Some(header) = ma_by_height.get(&vector.height) {
            cumulative_difficulty = u128::from(header.cumulative_difficulty);
            if parent.is_some() {
                assert_eq!(
                    outcome.cumulative_difficulty,
                    u128::from(header.cumulative_difficulty)
                );
            }
            assert_eq!(outcome.difficulty, header.difficulty);
            assert_eq!(
                outcome.pricing_record.as_ref(),
                Some(&vector.pricing_record)
            );
        } else if let Some(parent) = parent {
            assert_eq!(
                outcome.cumulative_difficulty,
                parent.cumulative_difficulty + 1
            );
        }
        #[cfg(not(feature = "pow-verify"))]
        assert!(
            !outcome.pow_checked,
            "PoW must be skipped without the feature"
        );
        #[cfg(feature = "pow-verify")]
        assert!(outcome.pow_checked);

        for tx_outcome in &outcome.tx_outcomes {
            match tx_outcome.classification {
                TxClassification::Conversion(tx_type) => {
                    validated_conversions += 1;
                    assert_eq!(
                        tx_outcome.pricing_record,
                        PricingRecordSource::Unavailable,
                        "captured conversion at {} references a pricing record outside the vectors",
                        vector.height
                    );
                    let mut expected = zephyr_node::ReserveDelta::default();
                    expected.add_conversion(
                        tx_type,
                        tx_outcome.amount_burnt,
                        tx_outcome.amount_minted,
                    );
                    assert_eq!(tx_outcome.delta, expected);
                }
                TxClassification::Transfer(asset) => {
                    assert_eq!(tx_outcome.source, asset);
                    assert_eq!(tx_outcome.destination, asset);
                    assert_eq!(tx_outcome.amount_burnt, 0);
                    assert_eq!(tx_outcome.amount_minted, 0);
                }
                TxClassification::Audit(_) => panic!("unexpected audit transaction"),
            }
        }

        let mut record = BlockRecord::new(vector.height, block.id());
        record.prev_hash = block.header.prev_id;
        record.header_blob = block.header.to_bytes();
        record.block_blob = Some(blob.clone());
        record.block_json = Some(vector.json.clone());
        record.timestamp = block.header.timestamp;
        record.major_version = block.header.major_version;
        record.minor_version = block.header.minor_version;
        record.nonce = block.header.nonce;
        record.cumulative_difficulty = cumulative_difficulty;
        record.difficulty = outcome.difficulty;
        record.reward = ma_by_height
            .get(&vector.height)
            .map_or(0, |header| header.reward);
        record.block_weight = blob.len() as u64;
        record.pricing_record = Some(block.header.pricing_record.clone());
        record.tx_hashes = block.tx_hashes.clone();
        record.transactions = block
            .tx_hashes
            .iter()
            .map(|hash| (*hash, transactions[&to_hex(hash)].clone()))
            .collect();
        record.advance_tip = true;
        store.commit_block(&record).expect("commit block");

        for hash in &block.tx_hashes {
            assert_eq!(
                store.get_transaction(hash).expect("transaction"),
                transactions[&to_hex(hash)]
            );
        }
    }

    assert_eq!(validated_conversions, 3);
    let last = blocks.last().expect("captured blocks");
    let expected_tip = (last.height, hash_from_hex(&last.hash));
    assert_eq!(store.tip().unwrap(), Some(expected_tip));
    assert_eq!(store.max_height().unwrap(), Some(last.height));
    assert_eq!(
        store.get_block(last.height).unwrap(),
        from_hex(&last.blob).unwrap()
    );

    for vector in &blocks {
        assert_eq!(
            store.height_of_hash(&hash_from_hex(&vector.hash)).unwrap(),
            Some(vector.height)
        );
        assert_eq!(
            store.height_meta(vector.height).unwrap().unwrap().hash,
            hash_from_hex(&vector.hash)
        );
    }

    let header_637600 = ma_by_height[&637_600];
    let meta = store.height_meta(637_600).unwrap().unwrap();
    assert_eq!(meta.hash, hash_from_hex(&header_637600.hash));
    assert_eq!(meta.timestamp, header_637600.timestamp);
    assert_eq!(
        meta.cumulative_difficulty,
        u128::from(header_637600.cumulative_difficulty)
    );
    assert_eq!(
        store.pricing_record(637_600).unwrap(),
        Some(header_637600.pricing_record.clone())
    );

    let saved_tip = store.tip().unwrap().unwrap();
    let saved_meta: Vec<HeightMeta> = blocks
        .iter()
        .filter(|block| block.height > 632_314)
        .map(|block| store.height_meta(block.height).unwrap().unwrap())
        .collect();
    let popped = store.pop_blocks(632_314).expect("pop blocks");
    assert_eq!(popped.len(), 52);
    assert_eq!(
        store.tip().unwrap(),
        Some((632_314, hash_from_hex(&blocks[0].hash)))
    );
    for meta in &saved_meta {
        assert!(store.height_meta(meta.height).unwrap().is_none());
        assert_eq!(store.height_of_hash(&meta.hash).unwrap(), None);
    }
    let reapplied = &blocks[1..];
    assert_eq!(reapplied.len(), 52);
    for vector in reapplied {
        let blob = from_hex(&vector.blob).unwrap();
        let block = Block::from_bytes(&blob).unwrap();
        let mut record = BlockRecord::new(vector.height, block.id());
        record.prev_hash = block.header.prev_id;
        record.header_blob = block.header.to_bytes();
        record.block_blob = Some(blob.clone());
        record.block_json = Some(vector.json.clone());
        record.timestamp = block.header.timestamp;
        record.major_version = block.header.major_version;
        record.minor_version = block.header.minor_version;
        record.nonce = block.header.nonce;
        record.cumulative_difficulty = saved_meta
            .iter()
            .find(|meta| meta.height == vector.height)
            .map(|meta| meta.cumulative_difficulty)
            .unwrap_or(0);
        record.difficulty = 1;
        record.reward = ma_by_height
            .get(&vector.height)
            .map_or(0, |header| header.reward);
        record.block_weight = blob.len() as u64;
        record.pricing_record = Some(block.header.pricing_record.clone());
        record.tx_hashes = block.tx_hashes.clone();
        record.transactions = block
            .tx_hashes
            .iter()
            .map(|hash| (*hash, transactions[&to_hex(hash)].clone()))
            .collect();
        record.advance_tip = true;
        store.commit_block(&record).expect("re-apply block");
    }
    assert_eq!(store.tip().unwrap(), Some(saved_tip));
    for meta in &saved_meta {
        assert_eq!(&store.height_meta(meta.height).unwrap().unwrap(), meta);
    }
}

#[test]
fn reserve_info_snapshot_replays_through_djed() {
    let vectors = vectors();
    let window = vectors.ma_window().expect("devnet_ma_window.json");
    let snapshot = &window.reserve_info;
    let supply = CirculatingSupply {
        zeph: snapshot.zeph_reserve.parse().expect("zeph reserve"),
        stables: snapshot.num_stables.parse().expect("num stables"),
        reserves: snapshot.num_reserves.parse().expect("num reserves"),
        yield_coins: snapshot.num_zyield.parse().expect("num zyield"),
        yield_reserve: snapshot.zyield_reserve.parse().expect("zyield reserve"),
    };
    let history: Vec<PricingRecord> = window
        .headers
        .iter()
        .map(|header| header.pricing_record.clone())
        .collect();
    let info = reserve_info(&supply, &snapshot.pr, &history, snapshot.hf_version);

    assert_eq!(info.zeph_reserve, u128::from(supply.zeph), "zeph reserve");
    assert_eq!(info.num_stables, u128::from(supply.stables));
    assert_eq!(info.num_reserves, u128::from(supply.reserves));
    assert_eq!(info.num_zyield, u128::from(supply.yield_coins));
    assert_eq!(info.zyield_reserve, u128::from(supply.yield_reserve));
    assert_eq!(
        info.assets,
        snapshot.assets.parse::<u128>().expect("assets")
    );
    assert_eq!(
        info.liabilities,
        snapshot.liabilities.parse::<u128>().expect("liabilities")
    );
    assert_eq!(
        info.equity,
        snapshot.equity.parse::<u128>().expect("equity")
    );
    assert_eq!(
        info.assets_ma,
        snapshot.assets_ma.parse::<u128>().expect("assets ma")
    );
    assert_eq!(
        info.equity_ma,
        snapshot.equity_ma.parse::<u128>().expect("equity ma")
    );
    assert_eq!(
        format!("{:.6}", info.reserve_ratio),
        snapshot.reserve_ratio,
        "spot reserve ratio must match the C++ six decimal rendering"
    );

    let spot_ratio = pr_reserve_ratio(&supply, snapshot.pr.spot);
    let computed_ma = info.reserve_ratio_ma;
    let expected_ma: f64 = snapshot.reserve_ratio_ma.parse().expect("ma ratio");
    let self_consistent = moving_average_reserve_ratio(&history, spot_ratio) as f64 / 1e12;
    assert_eq!(computed_ma, self_consistent);
    assert!(
        (computed_ma - expected_ma).abs() / expected_ma < 1e-3,
        "MA ratio drift {computed_ma} vs {expected_ma} exceeds the documented six block offset"
    );

    assert!(moving_average_price(&history, snapshot.pr.spot) > 0);
    assert!(moving_average_stable_coin_price(&history, snapshot.pr.stable) > 0);
    assert!(moving_average_reserve_coin_price(&history, snapshot.pr.reserve) > 0);
    assert!(ma_reserve_ratio(&supply, &snapshot.pr).is_finite());

    let database = TempDatabase::new("reserve");
    let store = database.open();
    let reserve = ReserveSnapshot {
        height: window.end_height,
        supply,
        already_generated_coins: 0,
        pricing_record_height: window.end_height,
    };
    store.set_reserve_snapshot(&reserve).expect("seed snapshot");
    assert_eq!(
        store.reserve_snapshot(window.end_height).unwrap(),
        Some(reserve.clone())
    );
    store
        .set_reserve_info(
            &serde_json::json!({
                "status": "OK",
                "height": snapshot.height,
                "hf_version": snapshot.hf_version,
                "zeph_reserve": snapshot.zeph_reserve,
                "num_stables": snapshot.num_stables,
                "num_reserves": snapshot.num_reserves,
                "assets": snapshot.assets,
                "assets_ma": snapshot.assets_ma,
                "liabilities": snapshot.liabilities,
                "equity": snapshot.equity,
                "equity_ma": snapshot.equity_ma,
                "reserve_ratio": snapshot.reserve_ratio,
                "reserve_ratio_ma": snapshot.reserve_ratio_ma,
                "num_zyield": snapshot.num_zyield,
                "zyield_reserve": snapshot.zyield_reserve,
            })
            .to_string(),
        )
        .expect("set reserve info");
    let rpc = store.handle_rpc("get_reserve_info", &serde_json::json!({}));
    assert!(rpc.is_ok());
}

#[test]
fn validator_rejects_tampered_headers() {
    let vectors = vectors();
    let window = vectors.ma_window().expect("devnet_ma_window.json");
    let blocks_file = vectors.blocks().expect("devnet_blocks.json");
    let by_height: HashMap<u64, &BlockVector> = blocks_file
        .blocks
        .iter()
        .map(|block| (block.height, block))
        .collect();
    let validator = BlockValidator::new(ValidatorConfig::replay(
        Network::Mainnet,
        DEVNET_ORACLE_PUBLIC_KEY,
    ));
    let index = MOVING_AVERAGE_WINDOW + 5;
    let header_vector = &window.headers[index];
    let header = header_from_vector(header_vector);
    let tx_hashes = transaction_hashes_for_header(header_vector, &by_height);
    let miner = hash_from_hex(&header_vector.miner_tx_hash);
    let id = block_id_from_parts(&header, &miner, &tx_hashes);
    assert_eq!(to_hex(&id), header_vector.hash);

    let history: Vec<PricingRecord> = window.headers[..index]
        .iter()
        .map(|header| header.pricing_record.clone())
        .collect();
    let parent_header = &window.headers[index - 1];
    let parent = ChainLink {
        height: parent_header.height,
        hash: hash_from_hex(&parent_header.hash),
        timestamp: parent_header.timestamp,
        cumulative_difficulty: u128::from(parent_header.cumulative_difficulty),
    };
    let timestamps: Vec<u64> = window.headers[index - 60..index]
        .iter()
        .map(|header| header.timestamp)
        .collect();
    assert_eq!(median_timestamp(&timestamps), median_of(&timestamps));

    let mut bad_signature = header.clone();
    let last = bad_signature.pricing_record.len() - 1;
    bad_signature.pricing_record[last] ^= 0x80;
    let error = validator
        .validate_header(
            &bad_signature,
            header_vector.height,
            Some(parent),
            &timestamps,
            &history,
            None,
            Some(parent_header.timestamp),
            None,
        )
        .expect_err("tampered signature must fail");
    assert!(matches!(
        error,
        zephyr_node::ValidationError::OracleSignature(_)
    ));

    let mut bad_average = header.clone();
    let mut record = header_vector.pricing_record.clone();
    record.moving_average = record.moving_average.wrapping_add(1);
    bad_average.pricing_record = record.to_bytes(DEVNET_HF_VERSION);
    let error = validator
        .validate_header(
            &bad_average,
            header_vector.height,
            Some(parent),
            &timestamps,
            &history,
            None,
            Some(parent_header.timestamp),
            None,
        )
        .expect_err("tampered moving average must fail");
    assert!(matches!(
        error,
        zephyr_node::ValidationError::PricingFieldMismatch {
            field: "moving_average",
            ..
        }
    ));

    let mut bad_link = header.clone();
    bad_link.prev_id = [0x11_u8; 32];
    let error = validator
        .validate_header(
            &bad_link,
            header_vector.height,
            Some(parent),
            &timestamps,
            &history,
            None,
            Some(parent_header.timestamp),
            None,
        )
        .expect_err("broken linkage must fail");
    assert!(matches!(
        error,
        zephyr_node::ValidationError::LinkMismatch(_)
    ));

    let mut old_timestamp = header.clone();
    old_timestamp.timestamp = timestamps[0].saturating_sub(1);
    let error = validator
        .validate_header(
            &old_timestamp,
            header_vector.height,
            Some(parent),
            &timestamps,
            &history,
            None,
            Some(parent_header.timestamp),
            None,
        )
        .expect_err("timestamp below the median must fail");
    assert!(matches!(
        error,
        zephyr_node::ValidationError::TimestampTooOld { .. }
    ));

    let future = header_vector.timestamp - BLOCK_FUTURE_TIME_LIMIT - 1;
    let too_new = header.clone();
    let error = validator
        .validate_header(
            &too_new,
            header_vector.height,
            Some(parent),
            &timestamps,
            &history,
            None,
            Some(parent_header.timestamp),
            Some(future),
        )
        .expect_err("future timestamp must fail");
    assert!(matches!(
        error,
        zephyr_node::ValidationError::TimestampTooNew { .. }
    ));
}

#[test]
fn storage_rollback_restores_reserve_state_and_indexes() {
    let store = NodeStore::in_memory().expect("in memory store");
    store.set_network(Network::Mainnet).expect("set network");
    let seed = CirculatingSupply {
        zeph: 1_000,
        stables: 400,
        reserves: 10,
        yield_coins: 20,
        yield_reserve: 30,
    };

    let mut previous: Option<(u64, [u8; 32], CirculatingSupply)> = None;
    let mut snapshots = Vec::new();
    for height in 1_u64..=5 {
        let hash = [height as u8; 32];
        let mut supply = seed;
        supply.zeph += height * 10;
        supply.stables += height;
        let mut record = BlockRecord::new(height, hash);
        record.prev_hash = previous.map_or([0_u8; 32], |value| value.1);
        record.header_blob = vec![height as u8; 4];
        record.timestamp = 1_700_000_000 + height;
        record.major_version = 11;
        record.minor_version = 11;
        record.cumulative_difficulty = u128::from(height);
        record.difficulty = 1;
        record.reward = 100 + height;
        record.block_weight = 100;
        record.pricing_record = Some(synthetic_pricing_record(height));
        record.tx_hashes = vec![[height as u8; 32]];
        record.transactions = vec![([height as u8; 32], vec![height as u8; 8])];
        record.reserve = Some(ReserveSnapshot {
            height,
            supply,
            already_generated_coins: height * 1_000,
            pricing_record_height: height,
        });
        record.advance_tip = true;
        store.commit_block(&record).expect("commit block");
        snapshots.push(record.reserve.clone().unwrap());
        previous = Some((height, hash, supply));
    }

    assert_eq!(store.tip().unwrap(), Some((5, [5_u8; 32])));
    assert_eq!(
        store.reserve_snapshot(5).unwrap(),
        Some(snapshots[4].clone())
    );
    assert_eq!(store.cumulative_difficulty(5).unwrap(), Some(5));
    assert_eq!(store.height_of_hash(&[3_u8; 32]).unwrap(), Some(3));
    assert_eq!(
        store.pricing_record_bytes(3).unwrap(),
        Some(synthetic_pricing_record(3))
    );
    assert_eq!(store.get_transaction(&[4_u8; 32]).unwrap(), vec![4_u8; 8]);

    let popped = store.pop_blocks(2).expect("pop");
    assert_eq!(popped.len(), 3);
    assert_eq!(store.tip().unwrap(), Some((2, [2_u8; 32])));
    assert_eq!(
        store.reserve_snapshot(2).unwrap(),
        Some(snapshots[1].clone())
    );
    assert!(store.reserve_snapshot(3).unwrap().is_none());
    assert!(store.reserve_snapshot(5).unwrap().is_none());
    assert!(store.cumulative_difficulty(3).unwrap().is_none());
    assert!(store.height_meta(5).unwrap().is_none());
    assert!(store.height_of_hash(&[5_u8; 32]).unwrap().is_none());
    assert!(store.get_transaction(&[4_u8; 32]).is_err());
    assert!(store.pricing_record_bytes(4).unwrap().is_none());
    assert_eq!(
        store.pricing_history(10).unwrap().len(),
        2,
        "popping must remove the pricing records above the target"
    );

    for snapshot in &snapshots[2..] {
        let hash = [snapshot.height as u8; 32];
        let mut record = BlockRecord::new(snapshot.height, hash);
        record.timestamp = 1_700_000_000 + snapshot.height;
        record.major_version = 11;
        record.minor_version = 11;
        record.cumulative_difficulty = u128::from(snapshot.height);
        record.difficulty = 1;
        record.reward = 100 + snapshot.height;
        record.block_weight = 100;
        record.pricing_record = Some(synthetic_pricing_record(snapshot.height));
        record.tx_hashes = vec![[snapshot.height as u8; 32]];
        record.transactions = vec![([snapshot.height as u8; 32], vec![snapshot.height as u8; 8])];
        record.reserve = Some(snapshot.clone());
        record.advance_tip = true;
        store.commit_block(&record).expect("re-apply block");
    }
    assert_eq!(store.tip().unwrap(), Some((5, [5_u8; 32])));
    for (index, snapshot) in snapshots.iter().enumerate() {
        assert_eq!(
            store.reserve_snapshot(index as u64 + 1).unwrap(),
            Some(snapshot.clone())
        );
    }
}

fn synthetic_pricing_record(height: u64) -> Vec<u8> {
    PricingRecord {
        spot: height + 1,
        moving_average: height + 2,
        stable: height + 3,
        stable_ma: height + 4,
        reserve: height + 5,
        reserve_ma: height + 6,
        reserve_ratio: height + 7,
        reserve_ratio_ma: height + 8,
        yield_price: height + 9,
        timestamp: 1_700_000_000 + height,
        signature: [0_u8; 64],
    }
    .to_bytes(DEVNET_HF_VERSION)
}

fn median_of(values: &[u64]) -> u64 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let n = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[n]
    } else {
        (u128::from(sorted[n - 1]) + u128::from(sorted[n])) as u64 / 2
    }
}

#[cfg(feature = "pow-verify")]
#[test]
fn pow_feature_requires_a_backend_and_accepts_fixed_difficulty() {
    use zephyr_node::FixedDifficultyVerifier;

    let vectors = vectors();
    let blocks_file = vectors.blocks().expect("devnet_blocks.json");
    let window = vectors.ma_window().expect("devnet_ma_window.json");
    let vector = blocks_file
        .blocks
        .iter()
        .find(|block| block.height == 637_600)
        .expect("captured 637600");
    let block = Block::from_bytes(&from_hex(&vector.blob).unwrap()).unwrap();
    let header = window
        .headers
        .iter()
        .find(|header| header.height == 637_600)
        .expect("header 637600");
    let parent_header = window
        .headers
        .iter()
        .find(|candidate| candidate.height == 637_599)
        .expect("header 637599");
    let parent = ChainLink {
        height: parent_header.height,
        hash: hash_from_hex(&parent_header.hash),
        timestamp: parent_header.timestamp,
        cumulative_difficulty: u128::from(parent_header.cumulative_difficulty),
    };
    let history: Vec<PricingRecord> = window
        .headers
        .iter()
        .filter(|candidate| candidate.height < 637_600)
        .map(|candidate| candidate.pricing_record.clone())
        .collect();
    let timestamps: Vec<u64> = window
        .headers
        .iter()
        .filter(|candidate| candidate.height < 637_600)
        .map(|candidate| candidate.timestamp)
        .collect();
    let timestamps = &timestamps[timestamps.len() - 60..];
    let transactions = HashMap::new();
    let pricing = HashMap::new();
    let context = ValidationContext {
        height: 637_600,
        parent: Some(parent),
        recent_timestamps: timestamps,
        pricing_history: &history,
        referenced_pricing: &pricing,
        supply: None,
        transactions: &transactions,
        base_reward: Some(header.reward),
        block_weight: vector.blob.len() as u64 / 2,
        now: None,
        ledger: None,
    };

    let without = BlockValidator::new(ValidatorConfig::replay(
        Network::Mainnet,
        DEVNET_ORACLE_PUBLIC_KEY,
    ));
    let error = without
        .validate_block(&block, &context)
        .expect_err("the feature requires a backend");
    assert!(matches!(
        error,
        zephyr_node::ValidationError::PowBackendUnavailable
    ));

    let with = BlockValidator::new(ValidatorConfig::replay(
        Network::Mainnet,
        DEVNET_ORACLE_PUBLIC_KEY,
    ))
    .with_pow(Box::new(FixedDifficultyVerifier));
    let validated = with
        .validate_block(&block, &context)
        .expect("fixed difficulty one passes");
    assert!(validated.pow_checked);
    assert_eq!(
        validated.cumulative_difficulty,
        u128::from(header.cumulative_difficulty)
    );
}
