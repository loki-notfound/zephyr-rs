//! End-to-end JSON-RPC parity tests for `zephyr-wallet-rpc`.
//!
//! An in-memory daemon serves real block and transaction blobs, the RingCT
//! output distribution, and `/get_outs.bin` ring members. The wallet is driven
//! only through JSON-RPC, and every response's field names are diffed against
//! the `KV_SERIALIZE` lists in the C++
//! `../reference/zephyr/src/wallet/wallet_rpc_server_commands_defs.h`.
//! Relayed transactions are re-parsed and checked with the consensus
//! verifier, including CLSAG over rings resolved from the daemon's outputs.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use zephyr_crypto::pedersen::{zero_commitment, CommitmentOpening};
use zephyr_crypto::ringct::{
    tx_asset_flow, tx_asset_types, verify_clsags, verify_semantics, TxAssetFlow,
};
use zephyr_crypto::{
    derive_public_key, derive_view_tag, from_hex, key_derivation, public_key_from_secret, to_hex,
    Address, AddressKind, PublicKey, SecretKey,
};
use zephyr_djed::{conversion_rate, TransactionType};
use zephyr_http::digest::{challenge_nonce, client_authorization, Credentials, DigestAuth};
use zephyr_http::HttpRequest;
use zephyr_oracle::PricingRecord;
use zephyr_primitives::types::{
    Block, BlockHeader, Transaction, TransactionPrefix, TxIn, TxOut, TxOutTarget,
};
use zephyr_primitives::{pricing_record_size, Asset, Network, COIN};
use zephyr_wallet_rpc::daemon::{
    BlockAssetTypeOutputIndices, BlockCompleteEntry, BlockOutputIndices, BlocksResponse,
    DaemonError, DaemonInfo, DaemonTransaction, FeeEstimate, OutputDistribution, OutputKey,
    OutputQuery, SendRawTransactionResponse, TxOutputIndices,
};
use zephyr_wallet_rpc::rpc::{handle, handle_json_rpc, RpcState};
use zephyr_wallet_rpc::wallet::{keys_from_secrets, Daemon, WalletService};

const HF: u8 = 11;
const DECOY_BLOCKS: u64 = 600;
const CHAIN_BLOCKS: u64 = 100;
const FUNDED_INDEX: u64 = 100;

fn secret(seed: u64) -> SecretKey {
    let mut bytes = [0_u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes[8] = 1;
    SecretKey(bytes)
}

fn pricing_record() -> PricingRecord {
    PricingRecord {
        spot: 2_500_000_000_000,
        moving_average: 2_400_000_000_000,
        stable: 400_000_000_000,
        stable_ma: 410_000_000_000,
        reserve: 1_300_000_000_000,
        reserve_ma: 1_250_000_000_000,
        reserve_ratio: 5_000_000_000_000,
        reserve_ratio_ma: 5_000_000_000_000,
        yield_price: 1_050_000_000_000,
        timestamp: 1_700_000_000,
        signature: [0_u8; 64],
    }
}

#[derive(Clone, Copy)]
struct Member {
    global: u64,
    key: PublicKey,
    commitment: PublicKey,
}

/// Block blob, transaction blobs, global and asset output indices.
type ChainBlock = (
    Vec<u8>,
    Vec<Vec<u8>>,
    BlockOutputIndices,
    BlockAssetTypeOutputIndices,
);

struct Chain {
    blocks: Vec<ChainBlock>,
    ids: Vec<[u8; 32]>,
    outputs: HashMap<Asset, Vec<Member>>,
    by_global: HashMap<u64, Member>,
    next_global: u64,
    relayed: Vec<String>,
}

impl Chain {
    fn new(wallet_address: &Address) -> Self {
        let mut chain = Self {
            blocks: Vec::new(),
            ids: Vec::new(),
            outputs: HashMap::new(),
            by_global: HashMap::new(),
            next_global: 0,
            relayed: Vec::new(),
        };
        for (ordinal, asset) in Asset::ALL.iter().enumerate() {
            let mut list = Vec::new();
            for index in 0..DECOY_BLOCKS * 2 {
                let member = Member {
                    global: chain.next_global,
                    key: public_key_from_secret(&secret(20_000 + index * 8 + ordinal as u64)),
                    commitment: CommitmentOpening::new(secret(index + 5), index).commitment(),
                };
                chain.by_global.insert(member.global, member);
                chain.next_global += 1;
                list.push(member);
            }
            chain.outputs.insert(*asset, list);
        }
        // Genesis, then a funding block paying every asset to the wallet.
        chain.push_block(0, Vec::new(), Vec::new());
        let tx_secret = secret(777);
        let derivation = key_derivation(&wallet_address.view, &tx_secret).unwrap();
        let mut vout = Vec::new();
        for (index, asset) in Asset::ALL.iter().enumerate() {
            let key = derive_public_key(&derivation, index as u64, &wallet_address.spend).unwrap();
            vout.push(TxOut {
                amount: 50 * COIN,
                target: TxOutTarget::TaggedKey {
                    key: key.0,
                    asset_type: asset.ticker().as_bytes().to_vec(),
                    view_tag: derive_view_tag(&derivation, index as u64).0,
                },
            });
        }
        let mut extra = vec![0x01];
        extra.extend_from_slice(&public_key_from_secret(&tx_secret).0);
        chain.push_block(1, vout, extra);
        for height in 2..CHAIN_BLOCKS {
            chain.push_block(height, Vec::new(), Vec::new());
        }
        chain
    }

    fn miner_tx(height: u64, vout: Vec<TxOut>, extra: Vec<u8>) -> Transaction {
        let mut extra = extra;
        if extra.is_empty() {
            extra.push(0x01);
            extra.extend_from_slice(&public_key_from_secret(&secret(90_000 + height)).0);
        }
        Transaction {
            prefix: TransactionPrefix {
                version: 2,
                unlock_time: height + 60,
                vin: vec![TxIn::Gen { height }],
                vout,
                extra,
                pricing_record_height: 0,
                amount_burnt: 0,
                amount_minted: 0,
            },
            signatures: Vec::new(),
            rct_base: vec![0],
            rct_prunable: Vec::new(),
        }
    }

    /// Index every output of `tx`. Funding outputs land at FUNDED_INDEX.
    fn index_outputs(&mut self, tx: &Transaction, funding: bool) -> (Vec<u64>, Vec<u64>) {
        let commitments: Vec<PublicKey> = match tx.rct() {
            Ok(rct) if !rct.base.out_pk.is_empty() => {
                rct.base.out_pk.iter().map(|key| PublicKey(*key)).collect()
            }
            _ => tx
                .prefix
                .vout
                .iter()
                .map(|output| zero_commitment(output.amount))
                .collect(),
        };
        let mut global = Vec::new();
        let mut per_asset = Vec::new();
        for (output, commitment) in tx.prefix.vout.iter().zip(commitments) {
            let TxOutTarget::TaggedKey {
                key, asset_type, ..
            } = &output.target
            else {
                continue;
            };
            let asset = Asset::parse_any(std::str::from_utf8(asset_type).unwrap()).unwrap();
            let list = self.outputs.get_mut(&asset).unwrap();
            let (asset_index, member) = if funding {
                let slot = &mut list[FUNDED_INDEX as usize];
                slot.key = PublicKey(*key);
                slot.commitment = commitment;
                (FUNDED_INDEX, *slot)
            } else {
                let member = Member {
                    global: self.next_global,
                    key: PublicKey(*key),
                    commitment,
                };
                self.next_global += 1;
                list.push(member);
                (list.len() as u64 - 1, member)
            };
            self.by_global.insert(member.global, member);
            global.push(member.global);
            per_asset.push(asset_index);
        }
        (global, per_asset)
    }

    fn push_block(&mut self, height: u64, vout: Vec<TxOut>, extra: Vec<u8>) {
        self.push_block_with(height, Self::miner_tx(height, vout, extra), Vec::new());
    }

    fn push_block_with(&mut self, height: u64, miner_tx: Transaction, txs: Vec<Transaction>) {
        let funding = height == 1;
        let mut global = BlockOutputIndices::default();
        let mut per_asset = BlockAssetTypeOutputIndices::default();
        let (g, a) = self.index_outputs(&miner_tx, funding);
        global.indices.push(TxOutputIndices { indices: g });
        per_asset.indices.push(TxOutputIndices { indices: a });
        for tx in &txs {
            let (g, a) = self.index_outputs(tx, false);
            global.indices.push(TxOutputIndices { indices: g });
            per_asset.indices.push(TxOutputIndices { indices: a });
        }
        let block = Block {
            header: BlockHeader {
                major_version: HF,
                minor_version: HF,
                timestamp: 1_700_000_000 + height * 120,
                prev_id: self.ids.last().copied().unwrap_or([0_u8; 32]),
                nonce: 0,
                pricing_record: vec![0_u8; pricing_record_size(HF)],
            },
            miner_tx,
            tx_hashes: txs.iter().map(Transaction::hash).collect(),
        };
        self.ids.push(block.id());
        self.blocks.push((
            block.to_bytes(),
            txs.iter().map(Transaction::to_bytes).collect(),
            global,
            per_asset,
        ));
    }

    fn ring(&self, tx: &Transaction) -> Vec<Vec<[PublicKey; 2]>> {
        tx.prefix
            .vin
            .iter()
            .map(|input| {
                let TxIn::Key { key_offsets, .. } = input else {
                    panic!("key input")
                };
                let mut absolute = 0;
                key_offsets
                    .iter()
                    .map(|offset| {
                        absolute += offset;
                        let member = self.by_global[&absolute];
                        [member.key, member.commitment]
                    })
                    .collect()
            })
            .collect()
    }
}

struct MockDaemon(Arc<Mutex<Chain>>);

impl Daemon for MockDaemon {
    fn get_info(&self) -> Result<DaemonInfo, DaemonError> {
        let chain = self.0.lock().unwrap();
        Ok(DaemonInfo {
            height: chain.ids.len() as u64,
            adjusted_time: 1_700_000_000 + chain.ids.len() as u64 * 120,
            ..DaemonInfo::default()
        })
    }
    fn hard_fork_version(&self) -> Result<u8, DaemonError> {
        Ok(HF)
    }
    fn fee_estimate(&self) -> Result<FeeEstimate, DaemonError> {
        Ok(FeeEstimate {
            fee: 20_000,
            quantization_mask: 10_000,
            fees: vec![20_000, 80_000, 320_000, 4_000_000],
        })
    }
    fn block_hash(&self, height: u64) -> Result<[u8; 32], DaemonError> {
        Ok(self.0.lock().unwrap().ids[height as usize])
    }
    fn get_blocks(
        &self,
        block_ids: Vec<[u8; 32]>,
        _start: u64,
    ) -> Result<BlocksResponse, DaemonError> {
        let chain = self.0.lock().unwrap();
        let start = block_ids
            .iter()
            .find_map(|id| chain.ids.iter().position(|known| known == id))
            .unwrap_or(0);
        let end = (start + 40).min(chain.blocks.len());
        let slice = &chain.blocks[start..end];
        Ok(BlocksResponse {
            blocks: slice
                .iter()
                .map(|(block, txs, _, _)| BlockCompleteEntry {
                    pruned: false,
                    block: block.clone(),
                    block_weight: 0,
                    txs: txs.clone(),
                })
                .collect(),
            start_height: start as u64,
            current_height: chain.blocks.len() as u64,
            output_indices: slice.iter().map(|entry| entry.2.clone()).collect(),
            asset_type_output_indices: slice.iter().map(|entry| entry.3.clone()).collect(),
            daemon_time: 0,
        })
    }
    fn get_hashes(
        &self,
        _ids: Vec<[u8; 32]>,
        start: u64,
    ) -> Result<(Vec<[u8; 32]>, u64), DaemonError> {
        let chain = self.0.lock().unwrap();
        Ok((chain.ids[start as usize..].to_vec(), start))
    }
    fn output_distribution(
        &self,
        asset: &str,
        _from: u64,
    ) -> Result<OutputDistribution, DaemonError> {
        let chain = self.0.lock().unwrap();
        let total = chain.outputs[&Asset::parse_any(asset).unwrap()].len() as u64;
        let per_block = total / DECOY_BLOCKS;
        let mut distribution = vec![per_block; DECOY_BLOCKS as usize];
        *distribution.last_mut().unwrap() += total - per_block * DECOY_BLOCKS;
        Ok(OutputDistribution {
            amount: 0,
            start_height: 0,
            distribution,
            base: 0,
            num_spendable_global_outs: chain.next_global,
        })
    }
    fn get_outs(
        &self,
        asset: &str,
        outputs: &[OutputQuery],
    ) -> Result<Vec<OutputKey>, DaemonError> {
        let chain = self.0.lock().unwrap();
        let list = &chain.outputs[&Asset::parse_any(asset).unwrap()];
        Ok(outputs
            .iter()
            .map(|query| {
                assert!(!query.is_global_out);
                let member = list[query.index as usize];
                OutputKey {
                    key: member.key.0,
                    mask: member.commitment.0,
                    unlocked: true,
                    height: 1,
                    txid: [0_u8; 32],
                    output_id: member.global,
                }
            })
            .collect())
    }
    fn pricing_record(&self, _height: u64) -> Result<(PricingRecord, u8), DaemonError> {
        Ok((pricing_record(), HF))
    }
    fn circulating_supply(&self) -> Result<Vec<(String, u64)>, DaemonError> {
        Ok(vec![
            ("DJED".to_owned(), 10_000_000 * COIN),
            ("ZSD".to_owned(), 1_000_000 * COIN),
            ("ZRS".to_owned(), 1_000_000 * COIN),
        ])
    }
    fn pricing_record_history(&self) -> Result<Vec<PricingRecord>, DaemonError> {
        Ok(vec![pricing_record(); 720])
    }
    fn send_raw_transaction(
        &self,
        tx_hex: &str,
        _relay: bool,
    ) -> Result<SendRawTransactionResponse, DaemonError> {
        self.0.lock().unwrap().relayed.push(tx_hex.to_owned());
        Ok(SendRawTransactionResponse {
            status: "OK".to_owned(),
            ..SendRawTransactionResponse::default()
        })
    }
    fn get_transactions(&self, txids: &[String]) -> Result<Vec<DaemonTransaction>, DaemonError> {
        let chain = self.0.lock().unwrap();
        Ok(chain
            .relayed
            .iter()
            .filter_map(|hex| {
                let tx = Transaction::from_bytes(&from_hex(hex).ok()?).ok()?;
                let hash = to_hex(&tx.hash());
                txids.contains(&hash).then(|| DaemonTransaction {
                    tx_hash: hash,
                    as_hex: hex.clone(),
                    in_pool: true,
                    block_height: 0,
                })
            })
            .collect())
    }
}

fn reference_defs() -> Option<String> {
    let root = std::env::var("ZEPHYR_REFERENCE_DIR").map_or_else(
        |_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../reference/zephyr"),
        PathBuf::from,
    );
    std::fs::read_to_string(root.join("src/wallet/wallet_rpc_server_commands_defs.h")).ok()
}

/// `KV_SERIALIZE` field names of the first `struct <name>` block after
/// `struct <outer>` in the C++ header.
fn cxx_fields(defs: &str, outer: &str, inner: &str) -> BTreeSet<String> {
    let start = defs
        .find(&format!("struct {outer}\n"))
        .or_else(|| defs.find(&format!("struct {outer}\r\n")))
        .unwrap_or_else(|| panic!("struct {outer} not found"));
    let rest = &defs[start..];
    let inner_start = rest
        .find(&format!("struct {inner}"))
        .unwrap_or_else(|| panic!("{outer}::{inner}"));
    let block = &rest[inner_start..];
    let map_start = block.find("BEGIN_KV_SERIALIZE_MAP()").unwrap();
    let map_end = block.find("END_KV_SERIALIZE_MAP()").unwrap();
    block[map_start..map_end]
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let open = line.find('(')?;
            let close = line.find([',', ')'])?;
            line.starts_with("KV_SERIALIZE")
                .then(|| line[open + 1..close].trim().to_owned())
        })
        .filter(|name| name != "rpc_access_response_base")
        .collect()
}

fn keys(value: &Value) -> BTreeSet<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

/// Every emitted key must exist in C++, and every C++ key we leave out must
/// be one epee would omit (an empty container or an `_OPT` default).
fn assert_schema(value: &Value, cxx: &BTreeSet<String>, omittable: &[&str]) {
    let ours = keys(value);
    assert!(
        ours.is_subset(cxx),
        "extra keys {:?} not in C++ {cxx:?}",
        ours.difference(cxx).collect::<Vec<_>>()
    );
    for missing in cxx.difference(&ours) {
        assert!(
            omittable.contains(&missing.as_str()),
            "missing C++ key {missing}"
        );
    }
}

struct Harness {
    state: RpcState,
    chain: Arc<Mutex<Chain>>,
    dir: PathBuf,
}

impl Harness {
    fn new(tag: &str) -> Self {
        let keys = keys_from_secrets(Network::Mainnet, secret(1), secret(2));
        let address = Address {
            network: Network::Mainnet,
            kind: AddressKind::Standard,
            spend: keys.spend_public,
            view: public_key_from_secret(&keys.view_secret),
            payment_id: None,
        };
        let chain = Arc::new(Mutex::new(Chain::new(&address)));
        let dir =
            std::env::temp_dir().join(format!("zephyr-wallet-rpc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let wallet = WalletService::open(
            keys,
            dir.join("wallet.json"),
            Box::new(MockDaemon(Arc::clone(&chain))),
        )
        .unwrap();
        Self {
            state: RpcState {
                wallet: Mutex::new(Some(wallet)),
                auth: None,
            },
            chain,
            dir,
        }
    }

    fn call(&self, method: &str, params: Value) -> Value {
        let body = json!({"jsonrpc": "2.0", "id": "0", "method": method, "params": params});
        let response = handle_json_rpc(&self.state, body.to_string().as_bytes());
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], "0");
        response
    }

    fn ok(&self, method: &str, params: Value) -> Value {
        let response = self.call(method, params);
        assert!(response.get("error").is_none(), "{method}: {response}");
        response["result"].clone()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn schemas_match_cxx_and_transfers_verify() {
    let defs = reference_defs();
    let harness = Harness::new("main");

    // get_version
    let version = harness.ok("get_version", json!({}));
    assert_eq!(version, json!({"version": 65_563, "release": true}));
    if let Some(defs) = &defs {
        assert_schema(
            &version,
            &cxx_fields(defs, "COMMAND_RPC_GET_VERSION", "response_t"),
            &[],
        );
    }

    // refresh and balances
    let refreshed = harness.ok("refresh", json!({}));
    assert_eq!(refreshed["blocks_fetched"], CHAIN_BLOCKS - 1);
    assert_eq!(refreshed["received_money"], true);
    assert_eq!(harness.ok("get_height", json!({}))["height"], CHAIN_BLOCKS);

    let balance = harness.ok("get_balance", json!({"all_assets": true}));
    let balances = balance["balances"].as_array().unwrap();
    assert_eq!(balances.len(), 4);
    for (entry, asset) in balances.iter().zip(["ZPH", "ZSD", "ZRS", "ZYS"]) {
        assert_eq!(entry["asset_type"], asset);
        assert_eq!(entry["balance"], 50 * COIN);
        assert_eq!(entry["unlocked_balance"], 50 * COIN);
    }
    if let Some(defs) = &defs {
        assert_schema(
            &balance,
            &cxx_fields(defs, "COMMAND_RPC_GET_BALANCE", "response_t"),
            &[],
        );
        assert_schema(
            &balances[0],
            &cxx_fields(defs, "COMMAND_RPC_GET_BALANCE", "balance_info"),
            &[],
        );
        assert_schema(
            &balances[0]["per_subaddress"][0],
            &cxx_fields(defs, "COMMAND_RPC_GET_BALANCE", "per_subaddress_info"),
            &[],
        );
    }
    // Default asset is ZPH only.
    assert_eq!(
        harness.ok("get_balance", json!({}))["balances"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Invalid asset.
    assert!(
        harness.call("get_balance", json!({"asset_type": "BTC"}))["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Invalid source asset")
    );

    // addresses and accounts
    let created = harness.ok(
        "create_address",
        json!({"account_index": 0, "label": "maker", "count": 2}),
    );
    assert_eq!(created["address_indices"], json!([1, 2]));
    let addresses = harness.ok("get_address", json!({"account_index": 0}));
    assert_eq!(addresses["addresses"].as_array().unwrap().len(), 3);
    assert_eq!(addresses["addresses"][1]["label"], "maker");
    assert_eq!(addresses["addresses"][0]["used"], true);
    let accounts = harness.ok("get_accounts", json!({}));
    assert_eq!(accounts["total_balance"], 50 * COIN);
    if let Some(defs) = &defs {
        assert_schema(
            &created,
            &cxx_fields(defs, "COMMAND_RPC_CREATE_ADDRESS", "response_t"),
            &[],
        );
        assert_schema(
            &addresses,
            &cxx_fields(defs, "COMMAND_RPC_GET_ADDRESS", "response_t"),
            &[],
        );
        assert_schema(
            &addresses["addresses"][0],
            &cxx_fields(defs, "COMMAND_RPC_GET_ADDRESS", "address_info"),
            &[],
        );
        assert_schema(
            &accounts,
            &cxx_fields(defs, "COMMAND_RPC_GET_ACCOUNTS", "response_t"),
            &[],
        );
        assert_schema(
            &accounts["subaddress_accounts"][0],
            &cxx_fields(defs, "COMMAND_RPC_GET_ACCOUNTS", "subaddress_account_info"),
            &[],
        );
    }
    let out_of_bounds = harness.call(
        "get_address",
        json!({"account_index": 0, "address_index": [9]}),
    );
    assert_eq!(out_of_bounds["error"]["code"], -15);

    // query_key
    assert_eq!(
        harness.ok("query_key", json!({"key_type": "view_key"}))["key"],
        to_hex(&secret(2).0)
    );
    assert_eq!(
        harness.call("query_key", json!({"key_type": "nope"}))["error"]["message"],
        "key_type nope not found"
    );

    // transfer ZPH
    let recipient = keys_from_secrets(Network::Mainnet, secret(31), secret(32));
    let recipient_address = Address {
        network: Network::Mainnet,
        kind: AddressKind::Standard,
        spend: recipient.spend_public,
        view: public_key_from_secret(&recipient.view_secret),
        payment_id: None,
    };
    let transfer = harness.ok(
        "transfer",
        json!({
            "destinations": [{"amount": 3 * COIN, "address": recipient_address.encode()}],
            "get_tx_key": true,
            "get_tx_hex": true,
        }),
    );
    if let Some(defs) = &defs {
        assert_schema(
            &transfer,
            &cxx_fields(defs, "single_transfer_response", "single_transfer_response"),
            &[],
        );
    }
    assert_eq!(transfer["amount"], 3 * COIN);
    assert_eq!(transfer["amounts_by_dest"], json!({"amounts": [3 * COIN]}));
    let blob_hex = transfer["tx_blob"].as_str().unwrap().to_owned();
    {
        let chain = harness.chain.lock().unwrap();
        assert_eq!(chain.relayed, vec![blob_hex.clone()]);
        let tx = Transaction::from_bytes(&from_hex(&blob_hex).unwrap()).unwrap();
        assert_eq!(to_hex(&tx.hash()), transfer["tx_hash"].as_str().unwrap());
        let rct = tx.rct().unwrap();
        verify_semantics(&tx, &rct, None).unwrap();
        verify_clsags(&tx, &rct, &chain.ring(&tx)).unwrap();
        assert_eq!(transfer["fee"], rct.base.fee);
    }

    // get_tx_key / check_tx_key
    let tx_hash = transfer["tx_hash"].as_str().unwrap().to_owned();
    let tx_key = harness.ok("get_tx_key", json!({"txid": tx_hash}))["tx_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(tx_key, transfer["tx_key"].as_str().unwrap());
    let checked = harness.ok(
        "check_tx_key",
        json!({"txid": tx_hash, "tx_key": tx_key, "address": recipient_address.encode()}),
    );
    assert_eq!(checked["received_assets"], json!(["ZPH"]));
    assert_eq!(checked["received_amounts"], json!([3 * COIN]));
    assert_eq!(checked["in_pool"], true);
    if let Some(defs) = &defs {
        assert_schema(
            &checked,
            &cxx_fields(defs, "COMMAND_RPC_CHECK_TX_KEY", "response_t"),
            &[],
        );
        assert_schema(
            &harness.ok("get_tx_key", json!({"txid": tx_hash})),
            &cxx_fields(defs, "COMMAND_RPC_GET_TX_KEY", "response_t"),
            &[],
        );
    }
    assert_eq!(
        harness.call("get_tx_key", json!({"txid": "zz"}))["error"]["code"],
        -8
    );

    // pending history
    let pending = harness.ok("get_transfers", json!({"pending": true}));
    let entry = &pending["pending"][0];
    assert_eq!(entry["type"], "pending");
    assert_eq!(entry["txid"], tx_hash.as_str());
    if let Some(defs) = &defs {
        assert_schema(
            &pending,
            &cxx_fields(defs, "COMMAND_RPC_GET_TRANSFERS", "response_t"),
            &["in", "out", "failed", "pool"],
        );
        assert_schema(
            entry,
            &cxx_fields(defs, "transfer_entry", "transfer_entry"),
            &[
                "confirmations",
                "suggested_confirmations_threshold",
                "amounts",
                "subaddr_indices",
            ],
        );
    }

    // Mine the relayed transaction and refresh: pending becomes out, change returns.
    {
        let mut chain = harness.chain.lock().unwrap();
        let tx = Transaction::from_bytes(&from_hex(&blob_hex).unwrap()).unwrap();
        let height = chain.ids.len() as u64;
        let miner = Chain::miner_tx(height, Vec::new(), Vec::new());
        chain.push_block_with(height, miner, vec![tx]);
    }
    harness.ok("refresh", json!({}));
    let history = harness.ok(
        "get_transfers",
        json!({"in": true, "out": true, "pending": true}),
    );
    assert!(history.get("pending").is_none());
    let out = &history["out"][0];
    assert_eq!(out["txid"], tx_hash.as_str());
    assert_eq!(out["height"], CHAIN_BLOCKS);
    assert_eq!(history["in"][0]["amount"], 50 * COIN);
    let by_txid = harness.ok("get_transfer_by_txid", json!({"txid": tx_hash}));
    assert_eq!(by_txid["transfer"]["type"], "out");
    if let Some(defs) = &defs {
        assert_schema(
            &by_txid,
            &cxx_fields(defs, "COMMAND_RPC_GET_TRANSFER_BY_TXID", "response_t"),
            &[],
        );
    }
    let zph = harness.ok("get_balance", json!({}));
    let change = 50 * COIN - 3 * COIN - transfer["fee"].as_u64().unwrap();
    assert_eq!(zph["balances"][0]["balance"], change);

    // Conversion ZPH -> ZSD through the RPC.
    let conversion = harness.ok(
        "transfer",
        json!({
            "destinations": [{"amount": 2 * COIN, "address": recipient_address.encode()}],
            "source_asset": "ZSD",
            "destination_asset": "ZYS",
            "get_tx_hex": true,
        }),
    );
    {
        let chain = harness.chain.lock().unwrap();
        let tx =
            Transaction::from_bytes(&from_hex(conversion["tx_blob"].as_str().unwrap()).unwrap())
                .unwrap();
        let (source, destination) = tx_asset_types(&tx).unwrap();
        assert_eq!(
            tx_asset_flow(&source, &destination).unwrap(),
            TxAssetFlow::Conversion(Asset::Zsd, Asset::Zys)
        );
        let rate = conversion_rate(TransactionType::MintYield, &pricing_record(), HF).unwrap();
        let rct = tx.rct().unwrap();
        verify_semantics(&tx, &rct, Some(rate)).unwrap();
        verify_clsags(&tx, &rct, &chain.ring(&tx)).unwrap();
        assert_eq!(tx.prefix.amount_burnt, 2 * COIN);
        assert_eq!(tx.prefix.pricing_record_height, CHAIN_BLOCKS);
    }
    let redeem_reserve = harness.ok(
        "transfer",
        json!({
            "destinations": [{"amount": COIN, "address": recipient_address.encode()}],
            "source_asset": "ZRS",
            "destination_asset": "ZPH",
            "do_not_relay": true,
            "get_tx_hex": true,
        }),
    );
    assert!(!redeem_reserve["tx_blob"].as_str().unwrap().is_empty());
    let misspelled = harness.call(
        "transfer",
        json!({"destinations": [{"amount": COIN, "address": recipient_address.encode()}], "source_asset": "ZPH"}),
    );
    assert!(misspelled["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Either specify both or neither"));
    let fractional = harness.call(
        "transfer",
        json!({
            "destinations": [{"amount": COIN + 1, "address": recipient_address.encode()}],
            "source_asset": "ZRS",
            "destination_asset": "ZPH",
        }),
    );
    assert_eq!(fractional["error"]["code"], -4);

    // transfer_split and sweep_all schemas.
    let split = harness.ok(
        "transfer_split",
        json!({
            "destinations": [{"amount": COIN, "address": recipient_address.encode()}],
            "source_asset": "ZYS",
            "destination_asset": "ZYS",
            "get_tx_keys": true,
            "do_not_relay": true,
        }),
    );
    if let Some(defs) = &defs {
        assert_schema(
            &split,
            &cxx_fields(defs, "split_transfer_response", "split_transfer_response"),
            &["tx_blob_list", "tx_metadata_list"],
        );
    }
    let sweep = harness.ok(
        "sweep_all",
        json!({"address": recipient_address.encode(), "asset_type": "ZRS", "do_not_relay": true, "outputs": 2}),
    );
    assert_eq!(sweep["tx_hash_list"].as_array().unwrap().len(), 1);
    if let Some(defs) = &defs {
        assert_schema(
            &sweep,
            &cxx_fields(defs, "split_transfer_response", "split_transfer_response"),
            &["tx_blob_list", "tx_key_list", "tx_metadata_list"],
        );
    }

    // Errors keep the C++ codes and messages.
    let bad_address = harness.call(
        "transfer",
        json!({"destinations": [{"amount": 1, "address": "nope"}]}),
    );
    assert_eq!(bad_address["error"]["code"], -2);
    let no_destination = harness.call("transfer", json!({"destinations": []}));
    assert_eq!(no_destination["error"]["code"], -20);
    let payment_id = harness.call(
        "transfer",
        json!({"destinations": [{"amount": 1, "address": recipient_address.encode()}], "payment_id": "00"}),
    );
    assert_eq!(payment_id["error"]["code"], -5);
    assert_eq!(harness.call("nope", json!({}))["error"]["code"], -32601);
    let parse = handle_json_rpc(&harness.state, b"{not json");
    assert_eq!(parse["error"]["code"], -32700);

    // store persists and reopens.
    harness.ok("store", json!({}));
    assert!(harness.dir.join("wallet.json").exists());
    let keys = keys_from_secrets(Network::Mainnet, secret(1), secret(2));
    let reopened = WalletService::open(
        keys,
        harness.dir.join("wallet.json"),
        Box::new(MockDaemon(Arc::clone(&harness.chain))),
    )
    .unwrap();
    assert_eq!(reopened.height(), CHAIN_BLOCKS + 1);
    assert_eq!(reopened.subaddress_count(0).unwrap(), 3);
}

#[test]
fn digest_auth_guards_every_request() {
    let mut harness = Harness::new("auth");
    let credentials = Credentials::parse("rpcuser:rpcpass").unwrap();
    harness.state.auth = Some(DigestAuth::new(credentials.clone()));
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"get_version"}"#.to_vec();
    let mut request = HttpRequest {
        method: "POST".to_owned(),
        path: "/json_rpc".to_owned(),
        headers: Vec::new(),
        body,
    };
    let challenge = handle(&harness.state, &request);
    assert_eq!(challenge.status, 401);
    let www: Vec<&String> = challenge
        .headers
        .iter()
        .filter(|(name, _)| name == "WWW-Authenticate")
        .map(|(_, value)| value)
        .collect();
    assert_eq!(www.len(), 2);
    let nonce = challenge_nonce(www[0]).unwrap();
    request.headers.push((
        "authorization".to_owned(),
        client_authorization(&credentials, "POST", "/json_rpc", &nonce, 1, "c0ffee"),
    ));
    let ok = handle(&harness.state, &request);
    assert_eq!(ok.status, 200);
    let value: Value = serde_json::from_slice(&ok.body).unwrap();
    assert_eq!(value["result"]["version"], 65_563);
    // Replaying the same nonce count is refused.
    assert_eq!(handle(&harness.state, &request).status, 401);
}
