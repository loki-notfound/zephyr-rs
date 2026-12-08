//! RPC surface security regressions for `zephyrd-rs`.
//!
//! * 05c item 5: `get_transactions` caps `txs_hashes` at the C++
//!   `RESTRICTED_TRANSACTIONS_COUNT` (100) and answers with the same status.
//! * `ZEPH-SB-001` strict hex rule: hashes must be pure hex digits; the `+`
//!   sign `from_str_radix` tolerated is rejected.
//! * 05c item 8: block headers keep the C++ `rewards: []` shape.

use serde_json::{json, Value};
use zephyr_node::rpc::RESTRICTED_TRANSACTIONS_COUNT;
use zephyr_node::{from_hex, BlockRecord, NodeStore};
use zephyr_primitives::Network;

fn store() -> NodeStore {
    let store = NodeStore::in_memory().unwrap();
    store.set_network(Network::Mainnet).unwrap();
    store
}

fn hashes(count: usize) -> Value {
    Value::Array((0..count).map(|i| json!(format!("{i:064x}"))).collect())
}

#[test]
fn get_transactions_caps_txs_hashes_like_restricted_core_rpc() {
    let store = store();
    let blob = vec![1_u8, 2, 3];
    store.put_transaction(&[0xab; 32], &blob).unwrap();

    let over = store
        .handle_rpc(
            "get_transactions",
            &json!({ "txs_hashes": hashes(RESTRICTED_TRANSACTIONS_COUNT + 1) }),
        )
        .unwrap();
    assert_eq!(
        over["status"],
        json!("Too many transactions requested in restricted mode")
    );
    assert_eq!(over["txs"], json!([]));

    let ok = store
        .handle_rpc(
            "get_transactions",
            &json!({ "txs_hashes": ["ab".repeat(32)] }),
        )
        .unwrap();
    assert_eq!(ok["status"], json!("OK"));
    assert_eq!(ok["txs"][0]["as_hex"], json!("010203"));
}

#[test]
fn hashes_with_signs_or_non_hex_characters_are_rejected() {
    assert!(from_hex("+f").is_err());
    assert!(from_hex("0g").is_err());
    assert!(from_hex("abc").is_err());
    assert_eq!(from_hex("0aFf").unwrap(), vec![0x0a, 0xff]);

    let store = store();
    let signed = format!("+f{}", "00".repeat(31));
    assert!(store
        .handle_rpc("get_transactions", &json!({ "txs_hashes": [signed] }))
        .is_err());
}

#[test]
fn block_header_rewards_keep_the_cxx_empty_shape() {
    let store = store();
    let mut record = BlockRecord::new(0, [0x11; 32]);
    record.reward = 17;
    store.commit_block(&record).unwrap();
    let header = store
        .handle_rpc("get_last_block_header", &json!({}))
        .unwrap();
    assert_eq!(header["block_header"]["rewards"], json!([]));
    assert_eq!(header["block_header"]["reward"], json!(17));
}
