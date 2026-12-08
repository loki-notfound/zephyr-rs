//! Security regressions for the CryptoNote codecs.
//!
//! * 05c item 2: `rct_base_size` must reject unknown RingCT type bytes the way
//!   C++ `serialize_rctsig_base` does, instead of guessing a Full layout.
//! * Truncated or corrupted golden blobs must fail cleanly, never panic or
//!   allocate from an attacker supplied count (`read_count` invariant).

use std::path::{Path, PathBuf};

use serde::Deserialize;
use zephyr_primitives::{decode_hex, Block, Transaction, Writer};

#[derive(Debug, Deserialize)]
struct TransactionVector {
    as_hex: String,
}

#[derive(Debug, Deserialize)]
struct TransactionsFile {
    transactions: Vec<TransactionVector>,
}

#[derive(Debug, Deserialize)]
struct BlockVector {
    blob: String,
}

#[derive(Debug, Deserialize)]
struct BlocksFile {
    blocks: Vec<BlockVector>,
}

fn vectors_dir() -> PathBuf {
    if let Ok(path) = std::env::var("ZEPHYR_VECTORS_DIR") {
        return PathBuf::from(path);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

fn load<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = vectors_dir().join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn transactions() -> Vec<Vec<u8>> {
    let file: TransactionsFile = load("devnet_txs.json");
    file.transactions
        .iter()
        .map(|vector| decode_hex(&vector.as_hex).expect("golden hex"))
        .collect()
}

#[test]
fn unknown_rct_types_are_rejected_for_every_golden_transaction() {
    let mut checked = 0;
    for blob in transactions() {
        let tx = Transaction::from_bytes(&blob).expect("golden transaction parses");
        if tx.rct_type().is_none() {
            continue;
        }
        let mut writer = Writer::new();
        tx.prefix.write(&mut writer);
        let type_offset = writer.into_bytes().len();
        for unknown in [7_u8, 8, 0x42, 0x80, 0xff] {
            let mut corrupted = blob.clone();
            corrupted[type_offset] = unknown;
            assert!(
                Transaction::from_bytes(&corrupted).is_err(),
                "RingCT type {unknown} must be rejected"
            );
        }
        // The untouched blob still round-trips byte for byte.
        assert_eq!(Transaction::from_bytes(&blob).unwrap().to_bytes(), blob);
        checked += 1;
    }
    assert!(checked > 0, "no RingCT transactions in the golden vectors");
}

/// The C++ deserializer reads the prunable section with its typed layout.
/// `Transaction::from_bytes` keeps the prunable bytes opaque, so the strict
/// form used by the node validator also decodes the typed RingCT data for
/// Bulletproof+ transactions.
fn strict_parse(blob: &[u8]) -> Result<Transaction, zephyr_primitives::CodecError> {
    let tx = Transaction::from_bytes(blob)?;
    if tx.rct_type() == Some(zephyr_primitives::types::rct_type::BULLETPROOF_PLUS) {
        tx.rct()?;
    }
    Ok(tx)
}

#[test]
fn truncated_golden_blobs_fail_cleanly() {
    for blob in transactions().into_iter().take(8) {
        assert!(strict_parse(&blob).is_ok());
        for length in 0..blob.len() {
            assert!(strict_parse(&blob[..length]).is_err(), "length {length}");
        }
    }
    let file: BlocksFile = load("devnet_blocks.json");
    for vector in file.blocks.iter().take(4) {
        let blob = decode_hex(&vector.blob).expect("golden hex");
        for length in 0..blob.len() {
            assert!(Block::from_bytes(&blob[..length]).is_err());
        }
    }
}

#[test]
fn oversized_container_counts_are_rejected_before_allocation() {
    // A block whose transaction count varint claims u64::MAX hashes.
    let file: BlocksFile = load("devnet_blocks.json");
    let blob = decode_hex(&file.blocks[0].blob).expect("golden hex");
    let block = Block::from_bytes(&blob).unwrap();
    let mut writer = Writer::new();
    block.header.write(&mut writer);
    block.miner_tx.write(&mut writer);
    writer.write_varint(u64::MAX);
    assert!(Block::from_bytes(&writer.into_bytes()).is_err());
}

/// `ZEPH-RS-16` / `ZR-11`: an element count that fits the remaining input is
/// still not trusted for pre-allocation. A transaction claiming ten million
/// inputs (each worth about 112 bytes in memory, from one wire byte) must
/// fail on the first bad input with at most `MAX_PREALLOC` elements reserved,
/// rather than requesting over a gigabyte up front.
#[test]
fn zeph_rs_16_untrusted_counts_cap_preallocation() {
    use zephyr_primitives::types::{prealloc, MAX_PREALLOC};
    assert_eq!(prealloc(0), 0);
    assert_eq!(prealloc(17), 17);
    assert_eq!(prealloc(MAX_PREALLOC), MAX_PREALLOC);
    assert_eq!(prealloc(usize::MAX), MAX_PREALLOC);

    let count = 10_000_000_usize;
    let mut writer = Writer::new();
    writer.write_varint(2); // version
    writer.write_varint(0); // unlock_time
    writer.write_varint(count as u64); // vin count
    let mut blob = writer.into_bytes();
    // Enough bytes for read_count to accept the count; 0x00 is not a valid
    // input variant tag, so decoding stops at the first element.
    blob.resize(blob.len() + count, 0);
    assert!(Transaction::from_bytes(&blob).is_err());
}

/// `ZR-05`, re-verified against the reference for 08b: the Zephyr
/// `transaction_prefix` serializer has no version bound (upstream Monero's
/// `version == 0 || CURRENT_TRANSACTION_VERSION < version` check was not
/// kept), so version 0 and version 200 decode exactly as C++ decodes them.
/// The node validator rejects both (`zephyr-node` `validator.rs`), so a block
/// carrying them fails consensus validation rather than deserialization,
/// which is where C++ rejects it too.
#[test]
fn zr_05_codec_accepts_any_version_like_the_cxx_serializer() {
    let file: TransactionsFile = load("devnet_txs.json");
    let golden = Transaction::from_bytes(&decode_hex(&file.transactions[0].as_hex).unwrap())
        .expect("golden transaction");
    assert!(golden.prefix.version >= 2);
    assert!(golden.prefix.version <= zephyr_primitives::CURRENT_TRANSACTION_VERSION);
    for version in [0_u64, 200] {
        let mut tx = golden.clone();
        tx.prefix.version = version;
        let blob = tx.to_bytes();
        let decoded = Transaction::from_bytes(&blob).expect("C++ decodes any version");
        assert_eq!(decoded.prefix.version, version);
        assert_eq!(decoded.to_bytes(), blob);
    }
}
