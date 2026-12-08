//! Differential tests for the typed RingCT structures in `zephyr_primitives::rct`.
//!
//! Every non-coinbase transaction captured from C++ `zephyrd` must decode into
//! typed `RctSigBase` and `RctSigPrunable` values whose re-encoding is
//! byte-identical to the raw sections, and whose shape matches the prefix
//! exactly as `serialize_rctsig_base` / `serialize_rctsig_prunable` demand.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use zephyr_primitives::rct::{RctSigPrunable, RctType};
use zephyr_primitives::Transaction;

#[derive(Debug, Deserialize)]
struct TransactionVector {
    tx_hash: String,
    as_hex: String,
    kind: String,
}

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

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("hex"))
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn load() -> TransactionsFile {
    let path = vectors_dir().join("devnet_txs.json");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

#[test]
fn every_vector_transaction_has_byte_exact_typed_rct() {
    let file = load();
    assert!(!file.transactions.is_empty());
    let mut conversions = 0;
    for vector in &file.transactions {
        let blob = hex_to_bytes(&vector.as_hex);
        let tx = Transaction::from_bytes(&blob).expect("transaction decodes");
        let rct = tx.rct().expect("typed RingCT decodes");

        assert_eq!(
            rct.base.rct_type,
            RctType::BulletproofPlus,
            "{}",
            vector.tx_hash
        );
        assert_eq!(rct.base_bytes().unwrap(), tx.rct_base, "{}", vector.tx_hash);
        assert_eq!(
            rct.prunable_bytes().unwrap(),
            tx.rct_prunable,
            "{}",
            vector.tx_hash
        );

        // Rebuilding from typed parts reproduces the blob and the consensus id.
        let rebuilt = Transaction::from_rct(tx.prefix.clone(), &rct).expect("rebuild");
        assert_eq!(rebuilt.to_bytes(), blob, "{}", vector.tx_hash);
        assert_eq!(to_hex(&rebuilt.hash()), vector.tx_hash);

        let RctSigPrunable::BulletproofPlus {
            bulletproofs_plus,
            clsags,
            pseudo_outs,
        } = &rct.prunable
        else {
            panic!("type 6 must decode to typed prunable data");
        };
        assert_eq!(clsags.len(), tx.prefix.vin.len());
        assert_eq!(pseudo_outs.len(), tx.prefix.vin.len());
        assert!(clsags.iter().all(|clsag| clsag.s.len() == tx.ring_size()));
        // wallet2 always emits one padded aggregate proof.
        assert_eq!(bulletproofs_plus.len(), 1);

        let conversion = vector.kind.starts_with("conversion");
        assert_eq!(
            rct.base.mask_sums.is_some(),
            conversion,
            "{}",
            vector.tx_hash
        );
        conversions += usize::from(conversion);
    }
    assert_eq!(conversions, 3);
}

#[test]
fn truncated_typed_rct_is_rejected() {
    let file = load();
    let blob = hex_to_bytes(&file.transactions[0].as_hex);
    let mut tx = Transaction::from_bytes(&blob).unwrap();
    tx.rct_prunable.pop();
    assert!(tx.rct().is_err());
}
