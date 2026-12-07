//! Differential tests that prove byte-for-byte block and transaction codec
//! parity against the golden vectors captured from C++ `zephyrd`.
//!
//! The golden files are produced by `tools/extract_vectors.py` and live in the
//! repository `vectors` directory. Each captured blob must round-trip exactly
//! and its consensus id must match the reference node's computed hash.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use zephyr_primitives::{cn_fast_hash, Block, Reader, Transaction, TxIn, NULL_HASH};

/// A captured block entry. Only the fields needed for parity are decoded.
#[derive(Debug, Deserialize)]
struct BlockVector {
    height: u64,
    hash: String,
    blob: String,
    #[serde(default)]
    tx_hashes: Vec<String>,
}

/// `vectors/devnet_blocks.json`.
#[derive(Debug, Deserialize)]
struct BlocksFile {
    blocks: Vec<BlockVector>,
}

/// A captured transaction entry.
#[derive(Debug, Deserialize)]
struct TransactionVector {
    tx_hash: String,
    as_hex: String,
}

/// `vectors/devnet_txs.json`.
#[derive(Debug, Deserialize)]
struct TransactionsFile {
    transactions: Vec<TransactionVector>,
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

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex string must have even length");
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

fn hash_from_hex(hex: &str) -> [u8; 32] {
    let bytes = hex_to_bytes(hex);
    assert_eq!(bytes.len(), 32, "hash must be 32 bytes");
    let mut out = [0_u8; 32];
    out.copy_from_slice(&bytes);
    out
}

#[test]
fn every_block_roundtrips_byte_for_byte_and_hashes_to_block_id() {
    let file: BlocksFile = load("devnet_blocks.json");
    assert!(!file.blocks.is_empty(), "devnet_blocks.json has no blocks");

    for vector in &file.blocks {
        let raw = hex_to_bytes(&vector.blob);

        let block = Block::from_bytes(&raw)
            .unwrap_or_else(|e| panic!("failed to parse block {}: {e}", vector.height));
        let re_encoded = block.to_bytes();
        assert_eq!(
            re_encoded, raw,
            "block {} did not round-trip byte for byte",
            vector.height
        );

        let id = block.id();
        let expected = hash_from_hex(&vector.hash);
        assert_eq!(id, expected, "block {} id mismatch", vector.height);

        // The stored transaction ids are recovered from the block itself.
        assert_eq!(
            block.tx_hashes.len(),
            vector.tx_hashes.len(),
            "block {} tx hash count mismatch",
            vector.height
        );
        for (index, stored) in block.tx_hashes.iter().enumerate() {
            assert_eq!(
                *stored,
                hash_from_hex(&vector.tx_hashes[index]),
                "block {} stored tx hash {} mismatch",
                vector.height,
                index
            );
        }

        // Every captured block is a valid non-empty coinbase.
        assert!(block.miner_tx.is_coinbase());
        assert!(matches!(
            block.miner_tx.prefix.vin.first(),
            Some(TxIn::Gen { .. })
        ));
    }
}

#[test]
fn every_transaction_roundtrips_byte_for_byte_and_hashes_to_tx_id() {
    let file: TransactionsFile = load("devnet_txs.json");
    assert!(
        !file.transactions.is_empty(),
        "devnet_txs.json has no transactions"
    );

    for vector in &file.transactions {
        let raw = hex_to_bytes(&vector.as_hex);

        let tx = Transaction::from_bytes(&raw)
            .unwrap_or_else(|e| panic!("failed to parse tx {}: {e}", vector.tx_hash));
        let re_encoded = tx.to_bytes();
        assert_eq!(
            re_encoded, raw,
            "tx {} did not round-trip byte for byte",
            vector.tx_hash
        );

        let hash = tx.hash();
        let expected = hash_from_hex(&vector.tx_hash);
        assert_eq!(hash, expected, "tx {} id mismatch", vector.tx_hash);
    }
}

#[test]
fn block_stored_tx_hashes_reference_captured_transactions() {
    let blocks: BlocksFile = load("devnet_blocks.json");
    let transactions: TransactionsFile = load("devnet_txs.json");
    let captured: std::collections::HashSet<&str> = transactions
        .transactions
        .iter()
        .map(|tx| tx.tx_hash.as_str())
        .collect();

    for vector in &blocks.blocks {
        for hash in &vector.tx_hashes {
            assert!(
                captured.contains(hash.as_str()),
                "block {} references a transaction missing from devnet_txs.json",
                vector.height
            );
        }
    }
}

#[test]
fn truncated_blobs_are_rejected() {
    // Blocks: truncating anywhere is detected because the header, miner
    // transaction prefix/base, and transaction hash list are all structurally
    // parsed.
    let file: BlocksFile = load("devnet_blocks.json");
    let raw = hex_to_bytes(&file.blocks[0].blob);
    for cut in 0..raw.len() {
        assert!(
            Block::from_bytes(&raw[..cut]).is_err(),
            "truncated block at {cut} bytes unexpectedly parsed"
        );
    }

    // Transactions: truncating the prefix or RingCT base section is detected.
    // The RingCT prunable section is retained as opaque trailing bytes, so a
    // blob truncated inside that section decodes as a shorter transaction and
    // is not rejected here.
    let txs: TransactionsFile = load("devnet_txs.json");
    let tx_raw = hex_to_bytes(&txs.transactions[0].as_hex);
    let tx = Transaction::from_bytes(&tx_raw).unwrap();
    let prunable_offset = tx_raw.len() - tx.rct_prunable.len();
    for cut in 0..prunable_offset {
        assert!(
            Transaction::from_bytes(&tx_raw[..cut]).is_err(),
            "truncated tx at {cut} bytes unexpectedly parsed"
        );
    }
}

#[test]
fn non_canonical_varints_are_rejected() {
    // `0x80 0x00` encodes zero with a redundant leading zero byte.
    let mut reader = Reader::new(&[0x80, 0x00]);
    assert!(reader.read_varint().is_err());

    // `0x81 0x00` encodes one with a redundant leading zero byte.
    let mut reader = Reader::new(&[0x81, 0x00]);
    assert!(reader.read_varint().is_err());

    // A canonical encoding still parses.
    let mut reader = Reader::new(&[0x81, 0x01]);
    assert_eq!(reader.read_varint().unwrap(), 0x81);
}

#[test]
fn oversized_length_prefixes_are_rejected() {
    // A transaction whose vin count claims more inputs than remain is rejected.
    let bytes = [
        0x03, // version 3
        0x00, // unlock_time 0
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, // huge vin count
    ];
    assert!(Transaction::from_bytes(&bytes).is_err());

    // A length prefix larger than the remaining input is rejected even at the
    // var-bytes level.
    let mut reader = Reader::new(&[0x80, 0x01, 0x00]);
    assert!(reader.read_var_bytes().is_err());
}

#[test]
fn keccak_256_matches_reference_vectors() {
    // `cn_fast_hash` uses the original Keccak padding, not NIST SHA3. The empty
    // input digest pins that distinction.
    let empty = cn_fast_hash(&[]);
    let mut expected = [0_u8; 32];
    hex::decode_fixed(
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        &mut expected,
    );
    assert_eq!(empty, expected);

    // The null hash constant is all zeroes.
    assert_eq!(NULL_HASH, [0_u8; 32]);
}

mod hex {
    pub fn decode_fixed(hex: &str, out: &mut [u8]) {
        let bytes = super::hex_to_bytes(hex);
        assert_eq!(bytes.len(), out.len());
        out.copy_from_slice(&bytes);
    }
}
