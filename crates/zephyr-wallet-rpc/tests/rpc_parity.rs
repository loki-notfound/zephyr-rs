//! End-to-end JSON-RPC parity tests for `zephyr-wallet-rpc`.
//!
//! An in-memory daemon serves real block and transaction blobs, the RingCT
//! output distribution, and `/get_outs.bin` ring members. The wallet is driven
//! only through JSON-RPC, and every response's field names are diffed against
//! the `KV_SERIALIZE` lists in the C++
//! `../reference/zephyr/src/wallet/wallet_rpc_server_commands_defs.h`.
//! Relayed transactions are re-parsed and checked with the consensus
//! verifier, including CLSAG over rings resolved from the daemon's outputs.

use std::collections::{BTreeSet, HashMap, HashSet};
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

/// Key that signed the captured devnet pricing records
/// (`vectors/devnet_blocks.json`). The mock daemon serves a genuine signed
/// record, so the wallet's oracle verification (`Z4`) runs for real.
const DEVNET_ORACLE_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMeemxHwMpvZktW4KHkFrWwjqCsVlQYF\n\
T2zWK4n7mICZY3MhS+mFPVXWq1NdpTVZBpcisaBL557eBWBzNMkDT5kCAwEAAQ==\n\
-----END PUBLIC KEY-----\n";

/// The devnet pricing record of block 632324 (hard fork 11).
fn pricing_record() -> PricingRecord {
    const RECORD_632324: &str = "005d2e2c1100000070589f8a12000000502755c8540c000030091f16720b0000a075e7f485000000809df16788000000a08598e46c040000a0efec2fc7040000a014cbf7e5010000f0a1146b000000002b5d832a7b65593ebf9257c3b0c3005c841b01e4a6607a2578dd9cea35e8c10e7f1fe3da59f9efaff9f20364ef9d4300150b44ad559a5b21d624bbe7b83e2565";
    PricingRecord::from_bytes_exact(&from_hex(RECORD_632324).unwrap(), HF).unwrap()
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

/// Ways a hostile daemon can corrupt the newest block of a `get_blocks`
/// answer.
#[derive(Clone, Default)]
enum Tamper {
    #[default]
    None,
    /// Replace the first transaction blob with this one.
    SubstituteTx(Vec<u8>),
    /// Drop the last output index of every transaction.
    TruncateIndices,
    /// Re-point the block at a parent the wallet never saw.
    BreakLink,
}

struct Chain {
    blocks: Vec<ChainBlock>,
    ids: Vec<[u8; 32]>,
    outputs: HashMap<Asset, Vec<Member>>,
    by_global: HashMap<u64, Member>,
    next_global: u64,
    relayed: Vec<String>,
    /// Relayed transactions the daemon has since forgotten.
    dropped: HashSet<String>,
    tamper: Tamper,
    fees: Option<FeeEstimate>,
    /// Serve a pricing record whose spot rate was inflated after signing.
    forge_pricing: bool,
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
            dropped: HashSet::new(),
            tamper: Tamper::None,
            forge_pricing: false,
            fees: None,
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
        if let Some(fees) = &self.0.lock().unwrap().fees {
            return Ok(fees.clone());
        }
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
        let mut response = BlocksResponse {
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
        };
        let last = response.blocks.len() - 1;
        match &chain.tamper {
            Tamper::None => {}
            Tamper::SubstituteTx(blob) => response.blocks[last].txs[0] = blob.clone(),
            Tamper::TruncateIndices => {
                for tx in &mut response.output_indices[last].indices {
                    tx.indices.pop();
                }
            }
            Tamper::BreakLink => {
                let mut block = Block::from_bytes(&response.blocks[last].block).unwrap();
                block.header.prev_id = [7; 32];
                response.blocks[last].block = block.to_bytes();
            }
        }
        Ok(response)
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
        let mut record = pricing_record();
        if self.0.lock().unwrap().forge_pricing {
            record.spot *= 2;
        }
        Ok((record, HF))
    }
    fn circulating_supply(&self) -> Result<Vec<(String, u64)>, DaemonError> {
        Ok(vec![
            // Reserve ratio about 7.4 at the devnet spot price.
            ("DJED".to_owned(), 10_000_000 * COIN),
            ("ZSD".to_owned(), 100_000 * COIN),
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
                (txids.contains(&hash) && !chain.dropped.contains(&hash)).then(|| {
                    DaemonTransaction {
                        tx_hash: hash,
                        as_hex: hex.clone(),
                        in_pool: true,
                        block_height: 0,
                    }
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
        let mut wallet = WalletService::open_plaintext(
            keys,
            dir.join("wallet.json"),
            Box::new(MockDaemon(Arc::clone(&chain))),
        )
        .unwrap();
        wallet.oracle_public_key = DEVNET_ORACLE_PUBLIC_KEY.to_owned();
        Self {
            state: RpcState {
                wallet: Mutex::new(Some(wallet)),
                auth: None,
                loopback_only: true,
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
    let reopened = WalletService::open_plaintext(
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
        target: "/json_rpc".to_owned(),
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

// ------------------------------------------------------------ prompt 08a

fn wallet_address() -> Address {
    let keys = keys_from_secrets(Network::Mainnet, secret(1), secret(2));
    Address {
        network: Network::Mainnet,
        kind: AddressKind::Standard,
        spend: keys.spend_public,
        view: public_key_from_secret(&keys.view_secret),
        payment_id: None,
    }
}

fn stranger() -> Address {
    let keys = keys_from_secrets(Network::Mainnet, secret(41), secret(42));
    Address {
        network: Network::Mainnet,
        kind: AddressKind::Standard,
        spend: keys.spend_public,
        view: public_key_from_secret(&keys.view_secret),
        payment_id: None,
    }
}

/// A one-output RingCT ZPH payment of `amount` to `to` (a standard address,
/// or a subaddress when `subaddress` is set), with an honest commitment.
/// `extra` replaces the generated extra when given.
fn payment(
    to: &Address,
    subaddress: bool,
    tx_secret: &SecretKey,
    amount: u64,
    key_image: u8,
    extra: Option<Vec<u8>>,
) -> Transaction {
    use zephyr_crypto::{commitment_mask, derivation_to_secret_key, encode_ecdh_v2};
    let derivation = key_derivation(&to.view, tx_secret).unwrap();
    let shared = derivation_to_secret_key(&derivation, 0);
    let key = derive_public_key(&derivation, 0, &to.spend).unwrap();
    let tx_public = if subaddress {
        zephyr_crypto::scalar_mult_key(&to.spend, tx_secret).unwrap()
    } else {
        public_key_from_secret(tx_secret)
    };
    let extra = extra.unwrap_or_else(|| {
        let mut extra = vec![0x01];
        extra.extend_from_slice(&tx_public.0);
        extra
    });
    let mut rct_base = vec![6_u8, 0];
    rct_base.extend_from_slice(&encode_ecdh_v2(amount, &shared));
    rct_base.extend_from_slice(
        &CommitmentOpening::new(commitment_mask(&shared), amount)
            .commitment()
            .0,
    );
    let tx = Transaction {
        prefix: TransactionPrefix {
            version: 2,
            unlock_time: 0,
            vin: vec![TxIn::Key {
                amount: 0,
                asset_type: b"ZPH".to_vec(),
                key_offsets: vec![3],
                k_image: [key_image; 32],
            }],
            vout: vec![TxOut {
                amount: 0,
                target: TxOutTarget::TaggedKey {
                    key: key.0,
                    asset_type: b"ZPH".to_vec(),
                    view_tag: derive_view_tag(&derivation, 0).0,
                },
            }],
            extra,
            pricing_record_height: 0,
            amount_burnt: 0,
            amount_minted: 0,
        },
        signatures: Vec::new(),
        rct_base,
        rct_prunable: Vec::new(),
    };
    // The blob must survive the wire like a daemon-served transaction.
    assert_eq!(Transaction::from_bytes(&tx.to_bytes()).unwrap(), tx);
    tx
}

impl Harness {
    fn mine(&self, txs: Vec<Transaction>) {
        let mut chain = self.chain.lock().unwrap();
        let height = chain.ids.len() as u64;
        let miner = Chain::miner_tx(height, Vec::new(), Vec::new());
        chain.push_block_with(height, miner, txs);
    }

    fn mine_empty(&self, count: u64) {
        for _ in 0..count {
            self.mine(Vec::new());
        }
    }

    fn zph_balance(&self) -> u64 {
        self.ok("get_balance", json!({}))["balances"]
            .get(0)
            .map_or(0, |entry| entry["balance"].as_u64().unwrap())
    }

    fn set_restricted(&self, restricted: bool) {
        self.state
            .wallet
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .restricted = restricted;
    }
}

/// `ZEPH-RS-06` / `ZR-09` (P0): `--restricted-rpc` denies spending, key
/// export, and state changes with `WALLET_RPC_ERROR_CODE_DENIED`, while
/// read-only methods keep working.
#[test]
fn zeph_rs_06_restricted_rpc_denies_spending_and_key_export() {
    let harness = Harness::new("restricted");
    harness.ok("refresh", json!({}));
    let recipient = stranger();
    // An unrestricted transfer first, so check_tx_key has something to prove.
    let sent = harness.ok(
        "transfer",
        json!({"destinations": [{"amount": COIN, "address": recipient.encode()}], "get_tx_key": true}),
    );
    let txid = sent["tx_hash"].as_str().unwrap().to_owned();
    let tx_key = sent["tx_key"].as_str().unwrap().to_owned();

    harness.set_restricted(true);
    let destination = json!([{"amount": COIN, "address": recipient.encode()}]);
    let denied = [
        ("transfer", json!({"destinations": destination})),
        ("transfer_split", json!({"destinations": destination})),
        ("sweep_all", json!({"address": recipient.encode()})),
        ("query_key", json!({"key_type": "view_key"})),
        ("query_key", json!({"key_type": "spend_key"})),
        ("get_tx_key", json!({"txid": txid})),
        ("create_address", json!({"account_index": 0})),
        ("store", json!({})),
        ("refresh", json!({})),
        ("get_transfers", json!({"in": true})),
        ("get_transfer_by_txid", json!({"txid": txid})),
    ];
    let relayed_before = harness.chain.lock().unwrap().relayed.len();
    for (method, params) in denied {
        let response = harness.call(method, params);
        assert_eq!(response["error"]["code"], -7, "{method}: {response}");
        assert_eq!(
            response["error"]["message"], "Command unavailable in restricted mode.",
            "{method}"
        );
    }
    assert_eq!(harness.chain.lock().unwrap().relayed.len(), relayed_before);
    assert_eq!(
        harness.ok("get_address", json!({}))["addresses"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    assert_eq!(harness.ok("get_version", json!({}))["version"], 65_563);
    assert_eq!(harness.ok("get_height", json!({}))["height"], CHAIN_BLOCKS);
    // ZPH is pending after the transfer; the other assets still report.
    assert_eq!(
        harness.ok("get_balance", json!({"all_assets": true}))["balances"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert!(harness.ok("get_address", json!({}))["address"].is_string());
    let checked = harness.ok(
        "check_tx_key",
        json!({"txid": txid, "tx_key": tx_key, "address": recipient.encode()}),
    );
    assert_eq!(checked["received_amounts"], json!([COIN]));

    harness.set_restricted(false);
    assert!(harness
        .call("query_key", json!({"key_type": "view_key"}))
        .get("error")
        .is_none());
}

/// `ZEPH-RS-09` / `ZR-07` (P1): a block holding a transaction with an
/// unknown extra tag `0xfe`, one with a public key that is not a curve point,
/// and a valid owned payment syncs past the block and credits the payment.
#[test]
fn zeph_rs_09_refresh_survives_odd_transactions() {
    let harness = Harness::new("odd-extra");
    harness.ok("refresh", json!({}));
    let me = wallet_address();
    let mut junk = vec![0xfe, 0x12, 0x34];
    junk.push(0x01);
    junk.extend_from_slice(&public_key_from_secret(&secret(900)).0);
    let unknown_tag = payment(&me, false, &secret(900), 4 * COIN, 0x91, Some(junk));
    let bad_point = (0_u8..=255)
        .map(|byte| {
            let mut bytes = [0_u8; 32];
            bytes[0] = byte;
            bytes[1] = 0x5a;
            bytes
        })
        .find(|bytes| PublicKey::from_bytes(*bytes).is_err())
        .unwrap();
    let mut bad_extra = vec![0x01];
    bad_extra.extend_from_slice(&bad_point);
    let bad_key = payment(&me, false, &secret(901), 5 * COIN, 0x92, Some(bad_extra));
    let valid = payment(&me, false, &secret(902), 6 * COIN, 0x93, None);
    harness.mine(vec![unknown_tag, bad_key, valid]);
    harness.mine_empty(1);

    let refreshed = harness.ok("refresh", json!({}));
    assert_eq!(refreshed["blocks_fetched"], 2);
    assert_eq!(refreshed["received_money"], true);
    assert_eq!(
        harness.ok("get_height", json!({}))["height"],
        CHAIN_BLOCKS + 2
    );
    assert_eq!(harness.zph_balance(), 50 * COIN + 6 * COIN);
}

/// `ZEPH-RS-15` / `ZR-17` (P1): a daemon that substitutes transaction blobs
/// under a genuine block, truncates output indices, or serves a block that
/// does not link to the wallet's chain is refused; nothing is credited and
/// the next honest answer syncs normally.
#[test]
fn zeph_rs_15_hostile_daemon_block_data_is_refused() {
    let harness = Harness::new("hostile-blocks");
    harness.ok("refresh", json!({}));
    let honest = payment(&stranger(), false, &secret(910), 3 * COIN, 0xa1, None);
    harness.mine(vec![honest]);
    let forged = payment(
        &wallet_address(),
        false,
        &secret(911),
        900 * COIN,
        0xa2,
        None,
    )
    .to_bytes();
    for (tamper, reason) in [
        (Tamper::SubstituteTx(forged), "does not match the block"),
        (Tamper::TruncateIndices, "output indices"),
        (Tamper::BreakLink, "does not link to its parent"),
    ] {
        harness.chain.lock().unwrap().tamper = tamper;
        let response = harness.call("refresh", json!({}));
        let message = response["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(message.contains(reason), "{reason}: {response}");
        assert_eq!(harness.ok("get_height", json!({}))["height"], CHAIN_BLOCKS);
        assert_eq!(harness.zph_balance(), 50 * COIN);
    }
    harness.chain.lock().unwrap().tamper = Tamper::None;
    assert_eq!(harness.ok("refresh", json!({}))["blocks_fetched"], 1);
    assert_eq!(harness.zph_balance(), 50 * COIN);
}

/// `ZEPH-RS-15` / `ZR-21`: a daemon fee estimate above the safety ceiling, or
/// a quantization mask larger than the C++ constant, is refused instead of
/// silently draining the transfer into the fee.
#[test]
fn zeph_rs_15_daemon_fee_estimates_are_capped() {
    let harness = Harness::new("fee-cap");
    harness.ok("refresh", json!({}));
    let destination = json!([{"amount": COIN, "address": stranger().encode()}]);
    harness.chain.lock().unwrap().fees = Some(FeeEstimate {
        fee: 20_000,
        quantization_mask: 10_000,
        fees: vec![20_000, 80_000, 320_000, 4_000_000_000],
    });
    let response = harness.call(
        "transfer",
        json!({"destinations": destination, "priority": 4}),
    );
    assert_eq!(response["error"]["code"], -4, "{response}");
    assert!(response["error"]["message"]
        .as_str()
        .unwrap()
        .contains("safety ceiling"));
    harness.chain.lock().unwrap().fees = Some(FeeEstimate {
        fee: 20_000,
        quantization_mask: 1_000_000_000_000,
        fees: vec![20_000, 80_000, 320_000, 4_000_000],
    });
    let response = harness.call("transfer", json!({"destinations": destination}));
    assert_eq!(response["error"]["code"], -4, "{response}");
    let response = harness.call("sweep_all", json!({"address": stranger().encode()}));
    assert_eq!(response["error"]["code"], -4, "{response}");
    assert!(harness.chain.lock().unwrap().relayed.is_empty());

    harness.chain.lock().unwrap().fees = None;
    harness.ok(
        "transfer",
        json!({"destinations": destination, "priority": 4}),
    );
}

fn rpc_request(headers: &[(&str, &str)]) -> HttpRequest {
    HttpRequest {
        method: "POST".to_owned(),
        path: "/json_rpc".to_owned(),
        target: "/json_rpc".to_owned(),
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        body: br#"{"jsonrpc":"2.0","id":1,"method":"get_version"}"#.to_vec(),
    }
}

/// `ZEPH-RS-15` / `ZR-20`: with RPC login disabled, browser requests are
/// refused: a cross-origin "simple" POST (`text/plain`, no `Content-Type`),
/// a non-loopback `Host` (DNS rebinding), and a foreign `Origin`.
#[test]
fn zeph_rs_15_unauthenticated_rpc_refuses_browser_requests() {
    let mut harness = Harness::new("csrf");
    let json = ("content-type", "application/json");
    let host = ("host", "127.0.0.1:18082");
    for (headers, status) in [
        (vec![host], 415),
        (vec![("content-type", "text/plain"), host], 415),
        (
            vec![("content-type", "application/x-www-form-urlencoded"), host],
            415,
        ),
        (vec![json], 403),
        (vec![json, ("host", "evil.example:18082")], 403),
        (vec![json, ("host", "127.0.0.1.evil.example")], 403),
        (vec![json, host, ("origin", "http://evil.example")], 403),
        (vec![json, host], 200),
        (
            vec![
                ("content-type", "Application/JSON; charset=utf-8"),
                ("host", "localhost:18082"),
            ],
            200,
        ),
        (
            vec![
                json,
                ("host", "[::1]:18082"),
                ("origin", "http://localhost:3000"),
            ],
            200,
        ),
    ] {
        let response = handle(&harness.state, &rpc_request(&headers));
        assert_eq!(response.status, status, "{headers:?}");
    }
    // A confirmed external bind relies on the Content-Type check only.
    harness.state.loopback_only = false;
    let response = handle(
        &harness.state,
        &rpc_request(&[json, ("host", "wallet.lan:18082")]),
    );
    assert_eq!(response.status, 200);
    // With Digest authentication the browser checks do not apply.
    harness.state.auth = Some(DigestAuth::new(Credentials::parse("u:p").unwrap()));
    assert_eq!(handle(&harness.state, &rpc_request(&[])).status, 401);
}

/// `ZEPH-RS-14` / `ZR-19` / `ZR-18` (P1): transaction keys are on disk as
/// soon as a transfer is committed (no `store` call, no clean shutdown), and
/// a relayed spend the daemon later forgets is released after
/// `PENDING_SPEND_EXPIRY_BLOCKS` instead of locking the funds forever.
#[test]
fn zeph_rs_14_tx_keys_persist_and_dropped_spends_expire() {
    let harness = Harness::new("pending");
    harness.ok("refresh", json!({}));
    let sent = harness.ok(
        "transfer",
        json!({"destinations": [{"amount": COIN, "address": stranger().encode()}], "get_tx_key": true}),
    );
    let txid = sent["tx_hash"].as_str().unwrap().to_owned();
    assert_eq!(harness.zph_balance(), 0);

    // Simulated crash: reopen from disk without ever calling `store`.
    let reopened = WalletService::open_plaintext(
        keys_from_secrets(Network::Mainnet, secret(1), secret(2)),
        harness.dir.join("wallet.json"),
        Box::new(MockDaemon(Arc::clone(&harness.chain))),
    )
    .unwrap();
    let keys = reopened
        .tx_keys(&zephyr_crypto::Hash(
            from_hex(&txid).unwrap().try_into().unwrap(),
        ))
        .unwrap();
    assert_eq!(
        keys.iter().map(|key| to_hex(&key.0)).collect::<String>(),
        sent["tx_key"].as_str().unwrap()
    );
    drop(reopened);

    // Still in the pool after the expiry window: the spend stays pending.
    harness.mine_empty(zephyr_wallet::PENDING_SPEND_EXPIRY_BLOCKS);
    harness.ok("refresh", json!({}));
    assert_eq!(harness.zph_balance(), 0);
    assert_eq!(
        harness.ok("get_transfers", json!({"pending": true}))["pending"][0]["txid"],
        txid
    );

    // The daemon drops it: inputs come back and the entry is failed.
    harness.chain.lock().unwrap().dropped.insert(txid.clone());
    harness.mine_empty(1);
    harness.ok("refresh", json!({}));
    assert_eq!(harness.zph_balance(), 50 * COIN);
    let history = harness.ok("get_transfers", json!({"pending": true, "failed": true}));
    assert!(history.get("pending").is_none(), "{history}");
    assert_eq!(history["failed"][0]["txid"], txid);
    assert_eq!(history["failed"][0]["type"], "failed");
    // The released output can be spent again.
    harness.ok(
        "transfer",
        json!({"destinations": [{"amount": COIN, "address": stranger().encode()}]}),
    );
}

/// `ZEPH-RS-17` / `ZEPH-RS-16` (P1): `create_address` registers one new
/// lookahead index per address instead of rebuilding the whole 10,200 entry
/// table each time (quadratic work under the wallet lock), and payments to
/// the extended lookahead are still found.
#[test]
fn zeph_rs_17_create_address_is_linear_and_extends_the_lookahead() {
    let harness = Harness::new("create-address");
    harness.ok("refresh", json!({}));
    let started = std::time::Instant::now();
    let created = harness.ok(
        "create_address",
        json!({"account_index": 0, "count": 3_000}),
    );
    // The old implementation needed about 3,000 x 10,200 derivations here.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(60),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(created["address_indices"].as_array().unwrap().len(), 3_000);
    let keys = keys_from_secrets(Network::Mainnet, secret(1), secret(2));
    let (spend, view) =
        zephyr_crypto::subaddress_public_keys(&keys.spend_public, &keys.view_secret, 0, 2_999)
            .unwrap();
    let expected = Address {
        network: Network::Mainnet,
        kind: AddressKind::Subaddress,
        spend,
        view,
        payment_id: None,
    };
    assert_eq!(created["addresses"][2_998], expected.encode());

    // 3,001 created addresses: the lookahead now reaches minor 3,200.
    let (spend, view) =
        zephyr_crypto::subaddress_public_keys(&keys.spend_public, &keys.view_secret, 0, 3_200)
            .unwrap();
    let edge = Address {
        network: Network::Mainnet,
        kind: AddressKind::Subaddress,
        spend,
        view,
        payment_id: None,
    };
    harness.mine(vec![payment(
        &edge,
        true,
        &secret(920),
        2 * COIN,
        0xb1,
        None,
    )]);
    let refreshed = harness.ok("refresh", json!({}));
    assert_eq!(refreshed["received_money"], true);
    let per_subaddress = &harness.ok("get_balance", json!({}))["balances"][0]["per_subaddress"];
    assert!(per_subaddress
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["address_index"] == 3_200 && entry["balance"] == 2 * COIN));
    // Receiving there grows the account to 3,201 addresses.
    assert_eq!(
        harness.ok("get_address", json!({"account_index": 0}))["addresses"]
            .as_array()
            .unwrap()
            .len(),
        3_201
    );
}

/// `ZEPH-RS-18`: a non-canonical transaction secret key is
/// `WALLET_RPC_ERROR_CODE_WRONG_KEY`, not silently reduced.
#[test]
fn zeph_rs_18_check_tx_key_rejects_non_canonical_keys() {
    let harness = Harness::new("wrong-key");
    let response = harness.call(
        "check_tx_key",
        json!({"txid": "11".repeat(32), "tx_key": "ff".repeat(32), "address": stranger().encode()}),
    );
    assert_eq!(response["error"]["code"], -25, "{response}");
}

/// `Z4`: a mock daemon that inflates the signed spot rate of its pricing
/// record is caught by the oracle signature check before the wallet builds
/// a conversion; the genuine record converts.
#[test]
fn z4_forged_pricing_record_from_the_daemon_is_rejected() {
    let harness = Harness::new("forged-pricing");
    harness.ok("refresh", json!({}));
    let recipient = keys_from_secrets(Network::Mainnet, secret(51), secret(52));
    let recipient_address = Address {
        network: Network::Mainnet,
        kind: AddressKind::Standard,
        spend: recipient.spend_public,
        view: public_key_from_secret(&recipient.view_secret),
        payment_id: None,
    };
    let request = json!({
        "destinations": [{"amount": COIN, "address": recipient_address.encode()}],
        "source_asset": "ZSD",
        "destination_asset": "ZYS",
        "do_not_relay": true,
    });
    harness.chain.lock().unwrap().forge_pricing = true;
    let forged = harness.call("transfer", request.clone());
    let message = forged["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("oracle signature"), "{forged}");
    assert!(harness.chain.lock().unwrap().relayed.is_empty());

    harness.chain.lock().unwrap().forge_pricing = false;
    harness.ok("transfer", request);
}
