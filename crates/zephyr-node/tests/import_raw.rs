//! Prompt 10: `zephyrd-rs import-raw`, the pure Rust `blockchain.raw`
//! bootstrap import.
//!
//! * Captured devnet blocks, including their Bulletproof+ transactions,
//!   round trip through the exact C++ `bootstrap_file` layout.
//! * A synthetic HF11 chain encoded as `blockchain.raw` imports into a fresh
//!   store in verified and trusted mode with identical results: tip,
//!   headers, cumulative difficulty, pricing records, reserve snapshots, and
//!   the ledger.
//! * A partial import resumes, also across a reopen of an on disk store,
//!   and a failure mid batch keeps the valid prefix durably.
//! * Bad magic, truncated chunks, a broken parent link, oversized chunks
//!   and counts, and inconsistent metadata all fail cleanly without a panic
//!   and without corrupting the store.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use zephyr_diff_oracle::Vectors;
use zephyr_node::bootstrap::{
    BlockPackage, BootstrapError, BootstrapHeader, BootstrapReader, BootstrapWriter, BUFFER_SIZE,
    HEADER_SIZE,
};
use zephyr_node::import::{import_raw, ImportError, ImportMode, ImportOptions, ImportReport};
use zephyr_node::validator::GENESIS_BLOCK_REWARD;
use zephyr_node::{block_reward, next_generated_coins, Hash32, NodeStore};
use zephyr_primitives::{
    decode_hex, pricing_record_size, Block, BlockHeader, Network, Transaction, TransactionPrefix,
    TxIn, TxOut, TxOutTarget,
};

const NETWORK: Network = Network::Fakechain;
const BLOCKS: u64 = 10;

// Synthetic chain.

/// Base reward and `already_generated_coins` after each height of a chain
/// of coinbase only blocks, starting from the seeded genesis.
fn emission(height: u64) -> (u64, u64) {
    let mut generated = GENESIS_BLOCK_REWARD;
    let mut base = 0;
    for _ in 1..=height {
        base = block_reward(0, 1, generated).unwrap();
        generated = next_generated_coins(generated, base);
    }
    (base, generated)
}

/// A coinbase only HF11 block at `height` on top of `prev`. The miner
/// output pays exactly the base reward minus the reserve and yield rewards.
fn block(prev: Hash32, height: u64, salt: u8) -> Block {
    let key = zephyr_crypto::public_key_from_secret(&zephyr_crypto::SecretKey({
        let mut bytes = [0_u8; 32];
        bytes[0] = salt;
        bytes[1] = height as u8;
        bytes[2] = 10;
        bytes
    }));
    let (base, _) = emission(height);
    let amount =
        base - zephyr_djed::reserve_reward(base, 11) - zephyr_djed::zeph_yield_reward(base);
    Block {
        header: BlockHeader {
            major_version: 11,
            minor_version: 11,
            timestamp: 1_700_000_000 + height * 120 + u64::from(salt),
            prev_id: prev,
            nonce: u32::from(salt),
            pricing_record: vec![0; pricing_record_size(11)],
        },
        miner_tx: Transaction {
            prefix: TransactionPrefix {
                version: 2,
                unlock_time: height + 60,
                vin: vec![TxIn::Gen { height }],
                vout: vec![TxOut {
                    amount,
                    target: TxOutTarget::TaggedKey {
                        key: key.0,
                        asset_type: b"ZPH".to_vec(),
                        view_tag: 0,
                    },
                }],
                extra: Vec::new(),
                pricing_record_height: 0,
                amount_burnt: 0,
                amount_minted: 0,
            },
            signatures: Vec::new(),
            rct_base: vec![0],
            rct_prunable: Vec::new(),
        },
        tx_hashes: Vec::new(),
    }
}

/// Blocks `1..=count` on top of `genesis`.
fn chain(genesis: Hash32, count: u64, salt: u8) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut prev = genesis;
    for height in 1..=count {
        let next = block(prev, height, salt);
        prev = next.id();
        blocks.push(next);
    }
    blocks
}

/// The package the C++ exporter writes for a synthetic block at `height`
/// under fixed difficulty one.
fn package(block: &Block, height: u64) -> BlockPackage {
    let blob = block.to_bytes();
    BlockPackage {
        block: block.clone(),
        // `get_block_weight`: the miner transaction weight, as stored by the
        // exporting C++ node.
        block_weight: zephyr_node::block_weight::<Vec<u8>>(block, &[]).unwrap(),
        block_blob: blob,
        tx_blobs: Vec::new(),
        cumulative_difficulty: 1 + u128::from(height),
        coins_generated: emission(height).1,
    }
}

/// A fakechain store with its genesis block.
fn seeded() -> (NodeStore, Hash32) {
    let store = NodeStore::in_memory().unwrap();
    store.set_network(NETWORK).unwrap();
    let genesis = store.seed_genesis(NETWORK).unwrap();
    (store, genesis)
}

/// The genesis package, exactly as stored by `seed_genesis`.
fn genesis_package() -> BlockPackage {
    let (store, _) = seeded();
    let blob = store.get_block(0).unwrap();
    BlockPackage {
        block: Block::from_bytes(&blob).unwrap(),
        block_weight: store.height_meta(0).unwrap().unwrap().block_weight,
        block_blob: blob,
        tx_blobs: Vec::new(),
        cumulative_difficulty: store.cumulative_difficulty(0).unwrap().unwrap(),
        coins_generated: GENESIS_BLOCK_REWARD,
    }
}

/// Encode `packages` (heights `first..`) as a `blockchain.raw` file.
fn raw_file(first: u64, packages: &[BlockPackage]) -> Vec<u8> {
    let last = first + packages.len() as u64 - 1;
    let mut writer = BootstrapWriter::new(Vec::new(), first, last).unwrap();
    for package in packages {
        writer.write_package(package).unwrap();
    }
    writer.finish().unwrap()
}

/// A complete file from genesis through `blocks`.
fn chain_file(blocks: &[Block]) -> Vec<u8> {
    let mut packages = vec![genesis_package()];
    packages.extend(
        blocks
            .iter()
            .enumerate()
            .map(|(index, block)| package(block, index as u64 + 1)),
    );
    raw_file(0, &packages)
}

fn options(mode: ImportMode) -> ImportOptions {
    let mut options = ImportOptions::new(NETWORK);
    options.mode = mode;
    options.batch_size = 4;
    options.fixed_difficulty = Some(1);
    options.progress_interval = Duration::ZERO;
    #[cfg(feature = "pow-verify")]
    {
        options.pow = Some(std::sync::Arc::new(zephyr_node::FixedDifficultyVerifier));
    }
    options
}

fn import(store: &NodeStore, file: &[u8], mode: ImportMode) -> Result<ImportReport, ImportError> {
    import_raw(store, file, &options(mode), &mut |_| {})
}

/// The tip is internally consistent: its hash is the stored block id at
/// the tip height and every height below it has a block.
fn assert_consistent(store: &NodeStore) {
    let (height, hash) = store.tip().unwrap().unwrap();
    assert_eq!(store.get_block_hash(height).unwrap(), hash);
    let block = Block::from_bytes(&store.get_block(height).unwrap()).unwrap();
    assert_eq!(block.id(), hash);
    for below in 0..height {
        assert!(store.block_record(below).unwrap().is_some(), "{below}");
    }
    assert!(store.block_record(height + 1).unwrap().is_none());
}

/// A unique on disk database path, removed when dropped.
struct TempDb(PathBuf);

impl TempDb {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "zephyr-import-raw-{name}-{}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// Wire format.

/// Every captured devnet block whose transactions are all captured too is
/// wrapped in a block package, written with the C++ layout, and read back
/// byte for byte. This exercises the self delimiting transaction walk on
/// real Bulletproof+ transactions.
#[test]
fn captured_devnet_blocks_round_trip_through_the_cpp_layout() {
    let vectors = Vectors::locate().expect("vectors");
    let blocks = vectors.blocks().expect("blocks").blocks;
    let txs: HashMap<String, Vec<u8>> = vectors
        .transactions()
        .expect("transactions")
        .transactions
        .iter()
        .map(|vector| (vector.tx_hash.clone(), decode_hex(&vector.as_hex).unwrap()))
        .collect();

    let mut packages = Vec::new();
    for vector in &blocks {
        let blob = decode_hex(&vector.blob).unwrap();
        let block = Block::from_bytes(&blob).unwrap();
        let Some(tx_blobs) = block
            .tx_hashes
            .iter()
            .map(|hash| txs.get(&zephyr_node::to_hex(hash)).cloned())
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        packages.push((
            vector.height,
            BlockPackage {
                block_weight: zephyr_node::block_weight(&block, &tx_blobs).unwrap(),
                block,
                block_blob: blob,
                tx_blobs,
                cumulative_difficulty: (u128::from(vector.height) << 64) | 0xffff,
                coins_generated: vector.height * 3,
            },
        ));
    }
    let with_txs = packages
        .iter()
        .filter(|(_, package)| !package.tx_blobs.is_empty())
        .count();
    assert!(with_txs >= 10, "only {with_txs} captured blocks carry txs");

    // Hand check the first chunk against the `block_package` layout.
    let (_, first) = &packages[0];
    let file = raw_file(0, std::slice::from_ref(first));
    let chunk = &file[4 + HEADER_SIZE as usize..];
    let size = u32::from_le_bytes(chunk[..4].try_into().unwrap()) as usize;
    assert_eq!(size, chunk.len() - 4);
    let body = &chunk[4..];
    assert_eq!(&body[..first.block_blob.len()], first.block_blob.as_slice());
    let mut expected = first.block_blob.clone();
    expected.push(first.tx_blobs.len() as u8);
    for tx in &first.tx_blobs {
        expected.extend_from_slice(tx);
    }
    let mut tail = zephyr_primitives::Writer::new();
    tail.write_varint(first.block_weight);
    tail.write_varint((first.cumulative_difficulty >> 64) as u64);
    tail.write_varint(first.cumulative_difficulty as u64);
    tail.write_varint(first.coins_generated);
    expected.extend_from_slice(tail.as_slice());
    assert_eq!(body, expected.as_slice());

    let file = raw_file(
        0,
        &packages.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>(),
    );
    let mut reader = BootstrapReader::new(file.as_slice()).unwrap();
    assert_eq!(
        *reader.header(),
        BootstrapHeader::new(0, packages.len() as u64 - 1)
    );
    for (index, (_, expected)) in packages.iter().enumerate() {
        let (height, package) = reader.next_package().unwrap().unwrap();
        assert_eq!(height, index as u64);
        assert_eq!(&package, expected);
        for (blob, hash) in package.tx_blobs.iter().zip(&package.block.tx_hashes) {
            assert_eq!(Transaction::from_bytes(blob).unwrap().hash(), *hash);
        }
    }
    assert!(reader.next_package().unwrap().is_none());
    assert_eq!(reader.offset(), file.len() as u64);
}

// Import.

#[test]
fn verified_and_trusted_imports_populate_identical_stores() {
    let (_, genesis) = seeded();
    let blocks = chain(genesis, BLOCKS, 1);
    let file = chain_file(&blocks);

    let (verified, _) = seeded();
    let report = import(&verified, &file, ImportMode::Verify).unwrap();
    assert_eq!(report.first_height, 0);
    assert_eq!(
        report.skipped, 1,
        "the seeded genesis is checked, not reimported"
    );
    assert_eq!(report.imported, BLOCKS);
    assert_eq!(report.batches, 3, "batches of 4, 4, and 2");
    assert_eq!(report.tip, (BLOCKS, blocks.last().unwrap().id()));
    assert_eq!(report.pow_checked, cfg!(feature = "pow-verify"));

    let (trusted, _) = seeded();
    let report = import(&trusted, &file, ImportMode::Trusted).unwrap();
    assert_eq!(report.imported, BLOCKS);
    assert!(!report.pow_checked);

    for store in [&verified, &trusted] {
        assert_consistent(store);
        assert!(store.ledger_complete().unwrap());
        for (index, block) in blocks.iter().enumerate() {
            let height = index as u64 + 1;
            assert_eq!(store.get_block_hash(height).unwrap(), block.id());
            assert_eq!(
                store.get_header_blob(height).unwrap(),
                block.header.to_bytes()
            );
            assert_eq!(store.get_block(height).unwrap(), block.to_bytes());
            assert_eq!(
                store.cumulative_difficulty(height).unwrap(),
                Some(1 + u128::from(height))
            );
            assert_eq!(
                store.pricing_record_bytes(height).unwrap(),
                Some(block.header.pricing_record.clone())
            );
            let snapshot = store.reserve_snapshot(height).unwrap().unwrap();
            assert_eq!(snapshot.already_generated_coins, emission(height).1);
            assert!(snapshot.supply.zeph > 0);
        }
        assert_eq!(
            store.pricing_history(usize::MAX).unwrap().len(),
            verified.pricing_history(usize::MAX).unwrap().len()
        );
        assert_eq!(
            store.output_count().unwrap(),
            verified.output_count().unwrap()
        );
    }
    for height in 0..=BLOCKS {
        assert_eq!(
            format!("{:?}", verified.block_record(height).unwrap()),
            format!("{:?}", trusted.block_record(height).unwrap()),
            "height {height}"
        );
        assert_eq!(
            verified.height_meta(height).unwrap(),
            trusted.height_meta(height).unwrap()
        );
        assert_eq!(
            verified.reserve_snapshot(height).unwrap(),
            trusted.reserve_snapshot(height).unwrap()
        );
    }
}

#[test]
fn progress_reports_height_rate_and_elapsed_time() {
    let (store, genesis) = seeded();
    let file = chain_file(&chain(genesis, 3, 2));
    let mut samples = Vec::new();
    import_raw(
        &store,
        file.as_slice(),
        &options(ImportMode::Trusted),
        &mut |p| samples.push(*p),
    )
    .unwrap();
    let last = samples.last().unwrap();
    assert_eq!(last.height, 3);
    assert_eq!(last.imported, 3);
    assert_eq!(last.skipped, 1);
    assert!(last.blocks_per_second >= 0.0);
    assert!(samples
        .windows(2)
        .all(|pair| pair[0].height <= pair[1].height));
}

#[test]
fn partial_import_resumes_after_the_stored_tip() {
    let (_, genesis) = seeded();
    let blocks = chain(genesis, BLOCKS, 3);
    let (store, _) = seeded();
    let report = import(&store, &chain_file(&blocks[..6]), ImportMode::Verify).unwrap();
    assert_eq!(report.tip.0, 6);

    let report = import(&store, &chain_file(&blocks), ImportMode::Verify).unwrap();
    assert_eq!(report.skipped, 7);
    assert_eq!(report.imported, 4);
    assert_eq!(report.tip, (BLOCKS, blocks.last().unwrap().id()));
    assert_consistent(&store);

    // Rerunning a complete import only checks ids.
    let report = import(&store, &chain_file(&blocks), ImportMode::Trusted).unwrap();
    assert_eq!((report.skipped, report.imported), (BLOCKS + 1, 0));

    // A file that starts above genesis continues a stored chain, too.
    let more = {
        let mut longer = blocks.clone();
        let tip = longer.last().unwrap().id();
        longer.push(block(tip, BLOCKS + 1, 3));
        longer
    };
    let tail = raw_file(
        BLOCKS - 1,
        &[
            package(&more[BLOCKS as usize - 2], BLOCKS - 1),
            package(&more[BLOCKS as usize - 1], BLOCKS),
            package(&more[BLOCKS as usize], BLOCKS + 1),
        ],
    );
    let report = import(&store, &tail, ImportMode::Verify).unwrap();
    assert_eq!((report.skipped, report.imported), (2, 1));
    assert_eq!(report.tip.0, BLOCKS + 1);
}

#[test]
fn on_disk_import_resumes_across_a_reopen_and_keeps_the_prefix_of_a_failure() {
    let db = TempDb::new("resume");
    let (_, genesis) = seeded();
    let blocks = chain(genesis, BLOCKS, 4);

    // Block 7 links to the wrong parent: blocks 1 ..= 6 are valid, 5 and 6
    // sit in an unfinished batch of four when the import fails.
    let mut broken = blocks.clone();
    broken[6] = block([0x77; 32], 7, 4);
    {
        let store = NodeStore::open(&db.0).unwrap();
        let error = import(&store, &chain_file(&broken), ImportMode::Verify).unwrap_err();
        assert!(
            matches!(error, ImportError::InvalidBlock { height: 7, .. }),
            "{error}"
        );
        assert_eq!(store.tip().unwrap().unwrap().0, 6);
    }
    {
        let store = NodeStore::open(&db.0).unwrap();
        assert_eq!(store.tip().unwrap(), Some((6, blocks[5].id())));
        assert_eq!(store.import_checkpoint().unwrap(), Some(6));
        assert_consistent(&store);
        let report = import(&store, &chain_file(&blocks), ImportMode::Trusted).unwrap();
        assert_eq!((report.skipped, report.imported), (7, 4));
    }
    let store = NodeStore::open(&db.0).unwrap();
    assert_eq!(store.tip().unwrap(), Some((BLOCKS, blocks[9].id())));
    assert_eq!(store.import_checkpoint().unwrap(), Some(BLOCKS));
    assert_consistent(&store);
}

#[test]
fn a_stored_chain_that_differs_from_the_file_is_refused_untouched() {
    let (_, genesis) = seeded();
    let ours = chain(genesis, 5, 5);
    let theirs = chain(genesis, 5, 6);
    let (store, _) = seeded();
    import(&store, &chain_file(&ours), ImportMode::Trusted).unwrap();

    let error = import(&store, &chain_file(&theirs), ImportMode::Trusted).unwrap_err();
    assert!(
        matches!(error, ImportError::StoredHashMismatch { height: 1, .. }),
        "{error}"
    );
    assert_eq!(store.tip().unwrap(), Some((5, ours[4].id())));

    // A different genesis block is caught at height zero.
    let mut other = genesis_package();
    other.block.header.nonce ^= 1;
    other.block_blob = other.block.to_bytes();
    let error = import(&store, &raw_file(0, &[other]), ImportMode::Verify).unwrap_err();
    assert!(
        matches!(error, ImportError::StoredHashMismatch { height: 0, .. }),
        "{error}"
    );
    assert_consistent(&store);
}

// Negative cases.

/// Run `file` against a fresh store in both modes, expect an error, and
/// check the store still holds a consistent chain at `tip`.
fn refused(file: &[u8], tip: u64) -> Vec<ImportError> {
    [ImportMode::Verify, ImportMode::Trusted]
        .into_iter()
        .map(|mode| {
            let (store, _) = seeded();
            let error = import(&store, file, mode).unwrap_err();
            assert_eq!(store.tip().unwrap().unwrap().0, tip, "{error}");
            assert_consistent(&store);
            error
        })
        .collect()
}

#[test]
fn bad_magic_is_refused() {
    let (_, genesis) = seeded();
    let mut file = chain_file(&chain(genesis, 2, 7));
    file[0] ^= 0xff;
    for error in refused(&file, 0) {
        assert!(
            matches!(error, ImportError::Bootstrap(BootstrapError::BadMagic(_))),
            "{error}"
        );
    }
    // An empty or headerless file is truncated, not a panic.
    for short in [&[][..], &file[..2], &file[..100]] {
        let mut fixed = short.to_vec();
        if fixed.len() >= 4 {
            fixed[0] ^= 0xff;
        }
        for error in refused(&fixed, 0) {
            assert!(matches!(error, ImportError::Bootstrap(_)), "{error}");
        }
    }
}

#[test]
fn malformed_headers_are_refused() {
    let (_, genesis) = seeded();
    let file = chain_file(&chain(genesis, 1, 8));
    // file_info length beyond the C++ 2048 byte buffer.
    let mut oversized = file.clone();
    oversized[4..8].copy_from_slice(&4096_u32.to_le_bytes());
    // header_size smaller than the header structures.
    let mut tiny = 0x2872_1586_u32.to_le_bytes().to_vec();
    tiny.extend_from_slice(&3_u32.to_le_bytes());
    tiny.extend_from_slice(&[1, 0, 8]);
    tiny.extend_from_slice(&3_u32.to_le_bytes());
    tiny.extend_from_slice(&[0, 1, 0]);
    tiny.extend_from_slice(&file[4 + HEADER_SIZE as usize..]);
    // An unknown major version.
    let mut future = file.clone();
    future[8] = 9;
    for (bytes, name) in [(oversized, "oversized"), (tiny, "tiny"), (future, "future")] {
        for error in refused(&bytes, 0) {
            assert!(
                matches!(error, ImportError::Bootstrap(_)),
                "{name}: {error}"
            );
        }
    }
}

#[test]
fn truncated_chunks_fail_cleanly_and_keep_the_valid_prefix() {
    let (_, genesis) = seeded();
    let blocks = chain(genesis, 6, 9);
    let file = chain_file(&blocks);
    let full = chain_file(&blocks[..4]).len();

    // Cut inside the body of the chunk for block 5.
    for error in refused(&file[..full + 10], 4) {
        assert!(
            matches!(
                error,
                ImportError::Bootstrap(BootstrapError::Truncated { .. })
            ),
            "{error}"
        );
    }
    // Cut inside the size field of the chunk for block 5.
    for error in refused(&file[..full + 2], 4) {
        assert!(
            matches!(
                error,
                ImportError::Bootstrap(BootstrapError::Truncated { .. })
            ),
            "{error}"
        );
    }
    // A clean cut at a chunk boundary is simply a shorter file.
    let (store, _) = seeded();
    let report = import(&store, &file[..full], ImportMode::Verify).unwrap();
    assert_eq!(report.tip.0, 4);
    // And the truncated store resumes from the complete file.
    let report = import(&store, &file, ImportMode::Verify).unwrap();
    assert_eq!(report.tip, (6, blocks[5].id()));
}

#[test]
fn a_mismatched_parent_link_is_refused() {
    let (_, genesis) = seeded();
    let mut blocks = chain(genesis, 6, 10);
    blocks[3] = block([0x42; 32], 4, 10);
    for error in refused(&chain_file(&blocks), 3) {
        assert!(
            matches!(error, ImportError::InvalidBlock { height: 4, ref reason } if reason.contains("previous id")),
            "{error}"
        );
    }
    // A block placed at the wrong height breaks height continuity.
    let (_, genesis) = seeded();
    let mut blocks = chain(genesis, 4, 11);
    blocks.swap(1, 2);
    for error in refused(&chain_file(&blocks), 1) {
        assert!(
            matches!(error, ImportError::InvalidBlock { height: 2, ref reason } if reason.contains("coinbase")),
            "{error}"
        );
    }
}

#[test]
fn oversized_chunks_and_counts_are_refused_before_allocation() {
    let (_, genesis) = seeded();
    let blocks = chain(genesis, 3, 12);
    let prefix = chain_file(&blocks[..1]);

    // A chunk size beyond BUFFER_SIZE, with nothing behind it.
    let mut file = prefix.clone();
    file.extend_from_slice(&(BUFFER_SIZE + 1).to_le_bytes());
    for error in refused(&file, 1) {
        assert!(
            matches!(
                error,
                ImportError::Bootstrap(BootstrapError::ChunkTooLarge { size, .. }) if size == BUFFER_SIZE + 1
            ),
            "{error}"
        );
    }
    // u32::MAX, the largest a forged size field can claim.
    let mut file = prefix.clone();
    file.extend_from_slice(&u32::MAX.to_le_bytes());
    for error in refused(&file, 1) {
        assert!(
            matches!(
                error,
                ImportError::Bootstrap(BootstrapError::ChunkTooLarge { .. })
            ),
            "{error}"
        );
    }
    // A zero sized chunk.
    let mut file = prefix.clone();
    file.extend_from_slice(&0_u32.to_le_bytes());
    for error in refused(&file, 1) {
        assert!(
            matches!(
                error,
                ImportError::Bootstrap(BootstrapError::EmptyChunk { .. })
            ),
            "{error}"
        );
    }
    // A transaction count of u64::MAX inside an otherwise valid chunk.
    let mut body = blocks[1].to_bytes();
    body.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
    body.extend_from_slice(&[1, 0, 3, 5]);
    let mut file = prefix.clone();
    file.extend_from_slice(&(body.len() as u32).to_le_bytes());
    file.extend_from_slice(&body);
    for error in refused(&file, 1) {
        assert!(
            matches!(
                error,
                ImportError::Bootstrap(BootstrapError::MalformedPackage { height: 2, .. })
            ),
            "{error}"
        );
    }
    // Trailing bytes after the package.
    let mut good = package(&blocks[1], 2).encode();
    good.push(0);
    let mut file = prefix;
    file.extend_from_slice(&(good.len() as u32).to_le_bytes());
    file.extend_from_slice(&good);
    for error in refused(&file, 1) {
        assert!(
            matches!(
                error,
                ImportError::Bootstrap(BootstrapError::MalformedPackage { height: 2, .. })
            ),
            "{error}"
        );
    }
}

#[test]
fn exported_metadata_must_match_the_recomputed_chain() {
    let (_, genesis) = seeded();
    let blocks = chain(genesis, 3, 13);
    let mut packages = vec![
        genesis_package(),
        package(&blocks[0], 1),
        package(&blocks[1], 2),
    ];
    packages[2].cumulative_difficulty += 1;
    for error in refused(&raw_file(0, &packages), 1) {
        assert!(
            matches!(error, ImportError::InvalidBlock { height: 2, ref reason } if reason.contains("cumulative difficulty")),
            "{error}"
        );
    }
    packages[2] = package(&blocks[1], 2);
    packages[2].coins_generated -= 1;
    for error in refused(&raw_file(0, &packages), 1) {
        assert!(
            matches!(error, ImportError::InvalidBlock { height: 2, ref reason } if reason.contains("generated coins")),
            "{error}"
        );
    }
    // A bare blob size where the exporter wrote `get_block_weight` (or any
    // other weight drift) fails closed before the median windows diverge.
    packages[2] = package(&blocks[1], 2);
    packages[2].block_weight = packages[2].block_blob.len() as u64;
    assert_ne!(
        packages[2].block_weight,
        package(&blocks[1], 2).block_weight
    );
    for error in refused(&raw_file(0, &packages), 1) {
        assert!(
            matches!(error, ImportError::InvalidBlock { height: 2, ref reason } if reason.contains("block weight")),
            "{error}"
        );
    }
}

#[test]
fn inconsistent_options_and_stores_are_refused() {
    let (_, genesis) = seeded();
    let file = chain_file(&chain(genesis, 2, 14));

    // A file that starts above the stored tip leaves a gap.
    let (_, genesis) = seeded();
    let blocks = chain(genesis, 6, 15);
    let gap = raw_file(5, &[package(&blocks[4], 5)]);
    for error in refused(&gap, 0) {
        assert!(
            matches!(error, ImportError::Gap { first: 5, tip: 0 }),
            "{error}"
        );
    }

    // A store of another network.
    let store = NodeStore::in_memory().unwrap();
    store.set_network(Network::Stagenet).unwrap();
    let error = import(&store, &file, ImportMode::Verify).unwrap_err();
    assert!(matches!(error, ImportError::WrongNetwork { .. }), "{error}");

    // Batch size zero, and a fixed difficulty on mainnet.
    let (store, _) = seeded();
    let mut bad = options(ImportMode::Verify);
    bad.batch_size = 0;
    assert!(matches!(
        import_raw(&store, file.as_slice(), &bad, &mut |_| {}),
        Err(ImportError::Options(_))
    ));
    let mainnet = NodeStore::in_memory().unwrap();
    let mut bad = options(ImportMode::Trusted);
    bad.network = Network::Mainnet;
    assert!(matches!(
        import_raw(&mainnet, file.as_slice(), &bad, &mut |_| {}),
        Err(ImportError::Options(_))
    ));
    assert!(mainnet.tip().unwrap().is_none());
}

/// A `pow-verify` build without a backend refuses a verified import up
/// front instead of failing on the first block.
#[cfg(feature = "pow-verify")]
#[test]
fn verified_import_needs_a_pow_backend_in_pow_builds() {
    let (store, genesis) = seeded();
    let file = chain_file(&chain(genesis, 1, 16));
    let mut no_backend = options(ImportMode::Verify);
    no_backend.pow = None;
    assert!(matches!(
        import_raw(&store, file.as_slice(), &no_backend, &mut |_| {}),
        Err(ImportError::Options(_))
    ));
    // Trusted import needs none.
    let mut trusted = options(ImportMode::Trusted);
    trusted.pow = None;
    import_raw(&store, file.as_slice(), &trusted, &mut |_| {}).unwrap();
}

/// Real RandomX: a verified import checks the proof of work of every block
/// and refuses a block that misses the target, while a trusted import of
/// the same file skips proof of work by design.
#[cfg(feature = "randomx")]
#[test]
fn randomx_verified_import_checks_pow_and_trusted_import_skips_it() {
    use std::sync::Arc;
    use zephyr_node::pow::{check_hash, rx_seedheight, store_verifier, RandomXVmCache};

    const DIFFICULTY: u64 = 16;
    let cache = RandomXVmCache::new();
    let (_, genesis) = seeded();
    let mine = |mut block: Block, fail: bool| {
        for nonce in 0..10_000 {
            block.header.nonce = nonce;
            let hash = cache.hash(&genesis, &block.hashing_blob()).unwrap();
            if check_hash(&hash, u128::from(DIFFICULTY)) != fail {
                return block;
            }
        }
        panic!("no nonce found");
    };
    let mut blocks = Vec::new();
    let mut prev = genesis;
    for height in 1..=3 {
        assert_eq!(rx_seedheight(height), 0);
        let next = mine(block(prev, height, 17), height == 3);
        prev = next.id();
        blocks.push(next);
    }
    let mut packages = vec![genesis_package()];
    for (index, block) in blocks.iter().enumerate() {
        let height = index as u64 + 1;
        let mut package = package(block, height);
        package.cumulative_difficulty = 1 + u128::from(height) * u128::from(DIFFICULTY);
        packages.push(package);
    }
    let file = raw_file(0, &packages);

    let run = |mode: ImportMode| {
        let (store, _) = seeded();
        let store = Arc::new(store);
        let mut options = options(mode);
        options.fixed_difficulty = Some(DIFFICULTY);
        options.pow = Some(Arc::new(store_verifier(Arc::clone(&store))));
        let result = import_raw(&store, file.as_slice(), &options, &mut |_| {});
        (store, result)
    };
    let (store, result) = run(ImportMode::Verify);
    let error = result.unwrap_err();
    assert!(error.to_string().contains("proof of work"), "{error}");
    assert_eq!(store.tip().unwrap().unwrap().0, 2);

    let (store, result) = run(ImportMode::Trusted);
    let report = result.unwrap();
    assert!(!report.pow_checked);
    assert_eq!(store.tip().unwrap(), Some((3, blocks[2].id())));

    // Without the bad block, the verified import reports checked PoW.
    let (store, _) = seeded();
    let store = Arc::new(store);
    let mut options = options(ImportMode::Verify);
    options.fixed_difficulty = Some(DIFFICULTY);
    options.pow = Some(Arc::new(store_verifier(Arc::clone(&store))));
    let good = raw_file(0, &packages[..3]);
    let report = import_raw(&store, good.as_slice(), &options, &mut |_| {}).unwrap();
    assert!(report.pow_checked);
    assert_eq!(report.tip.0, 2);
}
