//! Live, read-only differential checks against a C++ `zephyrd` devnet node.
//!
//! Ignored by default. Run with a plain HTTP endpoint, for example a local
//! TLS bridge to the public devnet:
//!
//! ```text
//! socat TCP-LISTEN:18089,bind=127.0.0.1,reuseaddr,fork \
//!     OPENSSL:zph-dev.parnote.org:443,snihost=zph-dev.parnote.org,verify=1 &
//! ZEPHYR_DEVNET_DAEMON=http://127.0.0.1:18089 ZEPHYR_DEVNET_HOST=zph-dev.parnote.org \
//!     cargo test -p zephyr-wallet-rpc --test devnet_live -- --ignored --nocapture
//! ```
//!
//! Nothing is relayed: the only submission re-sends an already mined
//! transaction with `do_not_relay`, which the daemon parses and does not relay.

use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use zephyr_crypto::ringct::{
    tx_asset_flow, tx_asset_types, verify_clsags, verify_semantics, TxAssetFlow,
};
use zephyr_crypto::{from_hex, is_in_main_subgroup, PublicKey};
use zephyr_djed::{conversion_rate, TransactionType};
use zephyr_primitives::types::{Block, Transaction, TxIn};
use zephyr_primitives::{AUDIT_FORK_HEIGHT, COIN};
use zephyr_wallet_rpc::daemon::{DaemonClient, OutputQuery};

fn client() -> Option<DaemonClient> {
    let url = std::env::var("ZEPHYR_DEVNET_DAEMON").ok()?;
    let client = DaemonClient::new(&url, Duration::from_secs(120)).ok()?;
    Some(match std::env::var("ZEPHYR_DEVNET_HOST") {
        Ok(host) => client.with_host_header(host),
        Err(_) => client,
    })
}

#[derive(Deserialize)]
struct Vector {
    tx_hash: String,
    as_hex: String,
    kind: String,
    block_height: u64,
}

#[derive(Deserialize)]
struct Vectors {
    transactions: Vec<Vector>,
}

fn vectors() -> Vec<Vector> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/devnet_txs.json");
    let file: Vectors = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    file.transactions
}

#[test]
#[ignore = "needs ZEPHYR_DEVNET_DAEMON"]
fn daemon_wire_format_matches_cxx_zephyrd() {
    let Some(daemon) = client() else {
        eprintln!("ZEPHYR_DEVNET_DAEMON not set");
        return;
    };
    let info = daemon.get_info().expect("get_info");
    assert!(info.height > 632_325);
    let hf = daemon.hard_fork_version().expect("hard_fork_info");
    assert!(hf >= 6);
    let fees = daemon.get_fee_estimate(10).expect("get_fee_estimate");
    assert_eq!(fees.fees.len(), 4);
    assert!(fees.quantization_mask >= 1);
    eprintln!(
        "height {} hf {hf} fees {:?} mask {}",
        info.height, fees.fees, fees.quantization_mask
    );

    // /get_hashes.bin and /get_blocks.bin from a known block.
    let anchor_height = 632_313;
    let anchor = daemon.get_block_hash(anchor_height).expect("block hash");
    let genesis = daemon.get_block_hash(0).expect("genesis hash");
    // find_blockchain_supplement requires the genesis id last.
    let failed = daemon.get_hashes(vec![anchor], 0);
    assert!(matches!(
        failed,
        Err(zephyr_wallet_rpc::daemon::DaemonError::Status { .. })
    ));
    let hashes = daemon
        .get_hashes(vec![anchor, genesis], 0)
        .expect("get_hashes.bin");
    assert_eq!(hashes.start_height, anchor_height);
    assert_eq!(hashes.block_ids[0], anchor);
    let blocks = daemon
        .get_blocks(vec![anchor, genesis], 0)
        .expect("get_blocks.bin");
    assert_eq!(blocks.start_height, anchor_height);
    assert_eq!(blocks.output_indices.len(), blocks.blocks.len());
    assert_eq!(blocks.asset_type_output_indices.len(), blocks.blocks.len());
    let mut previous = None;
    let vector_txs = vectors();
    let mut matched = 0;
    for (offset, entry) in blocks.blocks.iter().enumerate().take(20) {
        let block = Block::from_bytes(&entry.block).expect("block parses");
        if offset == 0 {
            assert_eq!(block.id(), anchor);
        }
        if let Some(previous) = previous {
            assert_eq!(block.header.prev_id, previous);
        }
        previous = Some(block.id());
        assert_eq!(
            blocks.output_indices[offset].indices.len(),
            1 + entry.txs.len()
        );
        for blob in &entry.txs {
            let tx = Transaction::from_bytes(blob).expect("tx parses");
            assert_eq!(tx.to_bytes(), *blob);
            let hash = zephyr_crypto::to_hex(&tx.hash());
            if let Some(vector) = vector_txs.iter().find(|vector| vector.tx_hash == hash) {
                assert_eq!(zephyr_crypto::to_hex(blob), vector.as_hex);
                matched += 1;
            }
        }
    }
    assert!(matched >= 1, "the conversion block must be in range");

    // get_output_distribution and /get_outs.bin in the asset index space.
    let distribution = daemon
        .get_output_distribution("ZPH", AUDIT_FORK_HEIGHT, 0)
        .expect("get_output_distribution");
    let offsets = distribution.cumulative();
    assert!(offsets.windows(2).all(|pair| pair[0] <= pair[1]));
    let total = *offsets.last().unwrap();
    assert!(total > 100);
    let queries: Vec<OutputQuery> = [0, total / 2, total - 20]
        .iter()
        .map(|index| OutputQuery {
            amount: 0,
            index: *index,
            is_global_out: false,
        })
        .collect();
    let outs = daemon.get_outs("ZPH", &queries).expect("get_outs.bin");
    assert_eq!(outs.len(), 3);
    for out in &outs {
        assert!(is_in_main_subgroup(&PublicKey(out.key)));
        assert!(is_in_main_subgroup(&PublicKey(out.mask)));
    }
    eprintln!(
        "ZPH distribution {} blocks, {} outputs",
        offsets.len(),
        total
    );

    // Pricing record, supply, and history for conversions.
    let (record, major) = daemon
        .get_pricing_record(info.height - 1)
        .expect("pricing record");
    assert!(!record.has_missing_rates(major));
    assert!(!daemon.get_circulating_supply().expect("supply").is_empty());
    assert!(!daemon
        .get_pricing_record_history()
        .expect("history")
        .is_empty());
}

#[test]
#[ignore = "needs ZEPHYR_DEVNET_DAEMON"]
fn cxx_transactions_pass_full_clsag_verification() {
    let Some(daemon) = client() else {
        eprintln!("ZEPHYR_DEVNET_DAEMON not set");
        return;
    };
    let mut verified = 0;
    let mut conversions = 0;
    for vector in vectors() {
        let tx = Transaction::from_bytes(&from_hex(&vector.as_hex).unwrap()).unwrap();
        let fetched = daemon
            .get_transactions(std::slice::from_ref(&vector.tx_hash))
            .expect("gettransactions");
        assert_eq!(fetched[0].as_hex, vector.as_hex);
        assert_eq!(fetched[0].block_height, vector.block_height);

        // Resolve every ring by global output id, as the daemon does.
        let mut rings = Vec::new();
        for input in &tx.prefix.vin {
            let TxIn::Key {
                key_offsets,
                asset_type,
                ..
            } = input
            else {
                panic!("key input")
            };
            let mut absolute = 0;
            let queries: Vec<OutputQuery> = key_offsets
                .iter()
                .map(|offset| {
                    absolute += offset;
                    OutputQuery {
                        amount: 0,
                        index: absolute,
                        is_global_out: true,
                    }
                })
                .collect();
            let outs = daemon
                .get_outs(std::str::from_utf8(asset_type).unwrap(), &queries)
                .expect("ring members");
            rings.push(
                outs.iter()
                    .map(|out| [PublicKey(out.key), PublicKey(out.mask)])
                    .collect::<Vec<_>>(),
            );
        }
        let rct = tx.rct().unwrap();
        let (source, destination) = tx_asset_types(&tx).unwrap();
        let rate = match tx_asset_flow(&source, &destination).unwrap() {
            TxAssetFlow::Transfer(_) => None,
            TxAssetFlow::Conversion(from, to) => {
                conversions += 1;
                let tx_type = TransactionType::from_asset_pair(from, to).unwrap();
                let (record, major) = daemon
                    .get_pricing_record(tx.prefix.pricing_record_height)
                    .expect("pricing record at pricing_record_height");
                let rate = conversion_rate(tx_type, &record, major).expect("rate");
                // The Rust rate reproduces the C++ mint exactly.
                assert_eq!(
                    u128::from(tx.prefix.amount_burnt) * u128::from(rate) / u128::from(COIN),
                    u128::from(tx.prefix.amount_minted),
                    "{} {}",
                    vector.kind,
                    vector.tx_hash
                );
                Some(rate)
            }
        };
        verify_semantics(&tx, &rct, rate)
            .unwrap_or_else(|error| panic!("{}: {error}", vector.tx_hash));
        verify_clsags(&tx, &rct, &rings)
            .unwrap_or_else(|error| panic!("{}: {error}", vector.tx_hash));
        verified += 1;
    }
    eprintln!("verified {verified} C++ transactions ({conversions} conversions) with full CLSAG");
    assert_eq!(conversions, 3);

    // Re-submitting a mined transaction with do_not_relay is parsed by the
    // daemon and answered without relaying, exactly as C++ on_send_raw_tx.
    let mined = &vectors()[0];
    let response = daemon
        .send_raw_transaction(&mined.as_hex, true)
        .expect("send_raw_transaction");
    eprintln!("send_raw_transaction: {response:?}");
    assert!(response.not_relayed || response.double_spend || !response.reason.is_empty());
}
