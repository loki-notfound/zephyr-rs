use serde_json::json;
use zephyr_node::NodeStore;
use zephyr_primitives::Network;

fn store() -> NodeStore {
    let store = NodeStore::in_memory().unwrap();
    store.set_network(Network::Mainnet).unwrap();
    store
}

#[test]
fn block_and_transaction_storage_roundtrip() {
    let store = store();
    let hash = [0xab; 32];
    store
        .put_block(
            7,
            hash,
            &[1, 2, 3, 4],
            Some(r#"{"height":7}"#),
            Some(r#"{"height":7,"tx_hashes":[]}"#),
        )
        .unwrap();
    store.set_tip(7, hash).unwrap();
    store.put_transaction(&[0xcd; 32], &[9, 8, 7]).unwrap();

    assert_eq!(store.get_block(7).unwrap(), vec![1, 2, 3, 4]);
    assert_eq!(store.get_block_hash(7).unwrap(), hash);
    assert_eq!(store.tip().unwrap(), Some((7, hash)));
    assert_eq!(store.get_transaction(&[0xcd; 32]).unwrap(), vec![9, 8, 7]);
}

#[test]
fn restricted_rpc_serves_known_methods() {
    let store = store();
    let hash = [0x11; 32];
    store
        .put_block(
            3,
            hash,
            &[0xde, 0xad],
            Some(r#"{"height":3,"hash":"1111"}"#),
            Some(r#"{"height":3}"#),
        )
        .unwrap();
    store.set_tip(3, hash).unwrap();
    store.put_transaction(&[0x22; 32], &[0xbe, 0xef]).unwrap();
    store
        .set_reserve_info(r#"{"status":"OK","reserve_ratio":"5.0"}"#)
        .unwrap();

    let info = store.handle_rpc("get_info", &json!({})).unwrap();
    assert_eq!(info["height"], 3);
    assert_eq!(info["nettype"], "mainnet");

    let header = store
        .handle_rpc("get_block_header_by_height", &json!({"height": 3}))
        .unwrap();
    assert_eq!(header["header"]["height"], 3);

    let block = store
        .handle_rpc("get_block", &json!({"height": 3}))
        .unwrap();
    assert_eq!(block["blob"], "dead");

    let transactions = store
        .handle_rpc(
            "get_transactions",
            &json!({"txs_hashes": ["2222222222222222222222222222222222222222222222222222222222222222"]}),
        )
        .unwrap();
    assert_eq!(transactions["txs"][0]["as_hex"], "beef");

    let reserve = store.handle_rpc("get_reserve_info", &json!({})).unwrap();
    assert_eq!(reserve["reserve_ratio"], "5.0");

    assert!(store.handle_rpc("submit_block", &json!({})).is_err());
}
