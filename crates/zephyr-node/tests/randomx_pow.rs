//! Prompt 09: real RandomX proof of work in `zephyrd-rs` (`--features randomx`).
//!
//! Blocks are actually mined here: each nonce is searched until the RandomX
//! hash of the block hashing blob, keyed by the id of the block at
//! `rx_seedheight`, meets a fixed test network difficulty above one, so a
//! random hash fails. The tests then show that
//!
//! * a mined chain syncs through `LevinClient` with `RandomXPowVerifier`
//!   installed, every block is reported as PoW checked, and `get_info`
//!   reports `untrusted: false`,
//! * a block whose nonce misses the target is rejected,
//! * a heavier reorganisation candidate with a bad PoW block is refused
//!   before a single local block is popped, while a valid heavier fork is
//!   adopted.
#![cfg(feature = "randomx")]

use std::collections::HashMap;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use zephyr_node::p2p::{
    BasicNodeData, BlockCompleteEntry, ChainResponse, ChainState, CoreSyncData, GetObjectsResponse,
    HandshakeResponse, LevinClient, LevinFraming, P2pError, PingResponse, ZephyrMessage,
};
use zephyr_node::pow::{check_hash, rx_seedheight, store_verifier, RandomXVmCache};
use zephyr_node::{
    block_reward, next_generated_coins, BlockValidator, ChainLink, Hash32, NodeStore, RpcContext,
    ValidationContext, ValidationError, ValidatorConfig,
};
use zephyr_primitives::{
    pricing_record_size, Block, BlockHeader, Network, Transaction, TransactionPrefix, TxIn, TxOut,
    TxOutTarget,
};

const NETWORK: Network = Network::Fakechain;
const PEER_ID: u64 = 0xCAFE;
/// Fixed test network difficulty: one random hash in sixteen meets it.
const DIFFICULTY: u64 = 16;

fn miner_amount(height: u64) -> u64 {
    let mut generated = zephyr_node::validator::GENESIS_BLOCK_REWARD;
    let mut base = 0;
    for _ in 1..=height {
        base = block_reward(0, 1, generated).unwrap();
        generated = next_generated_coins(generated, base);
    }
    base - zephyr_djed::reserve_reward(base, 11) - zephyr_djed::zeph_yield_reward(base)
}

fn unmined(prev: Hash32, height: u64, salt: u8) -> Block {
    let key = zephyr_crypto::public_key_from_secret(&zephyr_crypto::SecretKey({
        let mut bytes = [0_u8; 32];
        bytes[0] = salt;
        bytes[1] = height as u8;
        bytes[2] = 3;
        bytes
    }));
    Block {
        header: BlockHeader {
            major_version: 11,
            minor_version: 11,
            timestamp: 1_700_000_000 + height * 120 + u64::from(salt),
            prev_id: prev,
            nonce: 0,
            pricing_record: vec![0; pricing_record_size(11)],
        },
        miner_tx: Transaction {
            prefix: TransactionPrefix {
                version: 2,
                unlock_time: height + 60,
                vin: vec![TxIn::Gen { height }],
                vout: vec![TxOut {
                    amount: miner_amount(height),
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

/// Search the nonce until the RandomX hash meets (or, with `fail`, misses)
/// `DIFFICULTY`.
fn mine(cache: &RandomXVmCache, mut block: Block, seed: &Hash32, fail: bool) -> Block {
    for nonce in 0..10_000 {
        block.header.nonce = nonce;
        let hash = cache.hash(seed, &block.hashing_blob()).unwrap();
        if check_hash(&hash, u128::from(DIFFICULTY)) != fail {
            return block;
        }
    }
    panic!("no nonce found");
}

/// A mined fork of `count` blocks after `ancestor` at `ancestor_height`.
/// Every seed is the genesis id (`rx_seedheight` is zero this low). The
/// block at height `bad` misses the target.
fn fork(
    cache: &RandomXVmCache,
    genesis: Hash32,
    ancestor: Hash32,
    ancestor_height: u64,
    count: u64,
    salt: u8,
    bad: Option<u64>,
) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut prev = ancestor;
    for height in ancestor_height + 1..=ancestor_height + count {
        assert_eq!(rx_seedheight(height), 0);
        let block = mine(
            cache,
            unmined(prev, height, salt),
            &genesis,
            bad == Some(height),
        );
        prev = block.id();
        blocks.push(block);
    }
    blocks
}

fn entry(block: &Block) -> BlockCompleteEntry {
    let blob = block.to_bytes();
    BlockCompleteEntry {
        pruned: false,
        block_weight: blob.len() as u64,
        block: blob.into(),
        txs: Vec::new(),
    }
}

fn spawn_peer(chain: Vec<Hash32>, blocks: Vec<Block>, claimed_difficulty: u128) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut framing = LevinFraming::default();
        let blocks: HashMap<Hash32, Block> = blocks
            .into_iter()
            .map(|block| (block.id(), block))
            .collect();
        let top = *chain.last().unwrap();
        while let Ok(message) = framing.read(&mut stream) {
            let reply = match message {
                ZephyrMessage::HandshakeRequest(_) => {
                    ZephyrMessage::HandshakeResponse(HandshakeResponse {
                        node_data: BasicNodeData::local(NETWORK, PEER_ID),
                        payload_data: CoreSyncData::new(
                            chain.len() as u64,
                            claimed_difficulty,
                            top,
                            11,
                        ),
                    })
                }
                ZephyrMessage::RequestChain(request) => {
                    let start = request
                        .block_ids
                        .0
                        .iter()
                        .find_map(|id| chain.iter().position(|known| known == id))
                        .unwrap_or(0);
                    ZephyrMessage::ChainResponse(ChainResponse {
                        start_height: start as u64,
                        total_height: chain.len() as u64,
                        cumulative_difficulty: claimed_difficulty as u64,
                        cumulative_difficulty_top64: (claimed_difficulty >> 64) as u64,
                        m_block_ids: chain[start..].to_vec().into(),
                        m_block_weights: zephyr_node::p2p::U64List::default(),
                        first_block: Vec::new().into(),
                    })
                }
                ZephyrMessage::RequestObjects(request) => {
                    ZephyrMessage::GetObjectsResponse(GetObjectsResponse {
                        blocks: request
                            .blocks
                            .0
                            .iter()
                            .map(|id| entry(&blocks[id]))
                            .collect(),
                        missed_ids: Vec::new().into(),
                        current_blockchain_height: chain.len() as u64,
                    })
                }
                ZephyrMessage::PingRequest(_) => ZephyrMessage::PingResponse(PingResponse {
                    status: "OK".to_owned(),
                    peer_id: PEER_ID,
                }),
                _ => continue,
            };
            if framing.write(&mut stream, reply).is_err() {
                return;
            }
        }
    });
    address
}

fn serve(genesis: Hash32, blocks: &[Block], claimed_difficulty: u128) -> String {
    let mut chain = vec![genesis];
    chain.extend(blocks.iter().map(Block::id));
    spawn_peer(chain, blocks.to_vec(), claimed_difficulty)
}

fn seeded_store() -> (Arc<NodeStore>, Hash32) {
    let store = NodeStore::in_memory().unwrap();
    store.set_network(NETWORK).unwrap();
    let genesis = store.seed_genesis(NETWORK).unwrap();
    (Arc::new(store), genesis)
}

/// A client syncing at the fixed test difficulty with real RandomX.
fn client(store: &Arc<NodeStore>, address: &str) -> LevinClient {
    let local = ChainState::from_store(store).unwrap();
    LevinClient::connect(address, NETWORK, local, Duration::from_secs(30))
        .unwrap()
        .with_fixed_difficulty(Some(DIFFICULTY))
        .with_pow(Arc::new(store_verifier(Arc::clone(store))))
}

#[test]
fn mined_chain_syncs_with_real_randomx_and_reports_trusted() {
    let (store, genesis) = seeded_store();
    let cache = RandomXVmCache::new();
    let blocks = fork(&cache, genesis, genesis, 0, 3, 1, None);
    let address = serve(genesis, &blocks, 1 + 3 * u128::from(DIFFICULTY));
    let mut client = client(&store, &address);
    assert!(client.verifies_pow());
    let report = client.sync(&store, usize::MAX).unwrap();
    assert_eq!(report.blocks_committed, 3);
    assert!(report.pow_checked);
    assert_eq!(store.tip().unwrap(), Some((3, blocks[2].id())));
    assert_eq!(
        store.cumulative_difficulty(3).unwrap(),
        Some(1 + 3 * u128::from(DIFFICULTY))
    );

    // `get_info` is trusted exactly when real proof of work was verified.
    let trusted = RpcContext::new(&store, NETWORK)
        .with_pow_verified(report.pow_checked)
        .dispatch("get_info", &json!({}))
        .unwrap();
    assert_eq!(trusted["untrusted"], false);
    let untrusted = RpcContext::new(&store, NETWORK)
        .dispatch("get_info", &json!({}))
        .unwrap();
    assert_eq!(untrusted["untrusted"], true);
}

#[test]
fn block_that_misses_the_randomx_target_is_rejected() {
    let (store, genesis) = seeded_store();
    let cache = RandomXVmCache::new();
    let blocks = fork(&cache, genesis, genesis, 0, 3, 1, Some(2));
    let address = serve(genesis, &blocks, 1 + 3 * u128::from(DIFFICULTY));
    let error = client(&store, &address)
        .sync(&store, usize::MAX)
        .unwrap_err();
    match &error {
        P2pError::InvalidBlock { height: 2, reason } => {
            assert!(reason.contains("does not meet difficulty"), "{reason}");
        }
        other => panic!("unexpected error {other}"),
    }
    assert_eq!(store.tip().unwrap(), Some((1, blocks[0].id())));
}

/// The validator path: a mined block passes at its difficulty with
/// `pow_checked`, and the same block is refused at a difficulty it misses.
#[test]
fn validator_verifies_randomx_against_the_retarget_difficulty() {
    let (store, genesis) = seeded_store();
    let cache = RandomXVmCache::new();
    let block = fork(&cache, genesis, genesis, 0, 1, 7, None).remove(0);
    let base_reward = block_reward(0, 1, zephyr_node::validator::GENESIS_BLOCK_REWARD).unwrap();
    let transactions = HashMap::new();
    let referenced = HashMap::new();
    let context = ValidationContext {
        height: 1,
        parent: Some(ChainLink {
            height: 0,
            hash: genesis,
            timestamp: 0,
            cumulative_difficulty: 1,
        }),
        recent_timestamps: &[],
        pricing_history: &[],
        referenced_pricing: &referenced,
        supply: None,
        transactions: &transactions,
        base_reward: Some(base_reward),
        block_weight: 100,
        now: None,
        ledger: Some(&*store),
    };
    let validator = |difficulty: u64| {
        BlockValidator::new(ValidatorConfig {
            fixed_difficulty: Some(difficulty),
            hf_override: Some(11),
            ..ValidatorConfig::for_network(NETWORK)
        })
        .with_pow(Box::new(store_verifier(Arc::clone(&store))))
    };
    let validated = validator(DIFFICULTY)
        .validate_block(&block, &context)
        .unwrap();
    assert!(validated.pow_checked);
    assert!(matches!(
        validator(u64::MAX).validate_block(&block, &context),
        Err(ValidationError::PowFailed(_))
    ));
    // Without a backend a pow-verify build refuses instead of skipping.
    let bare = BlockValidator::new(ValidatorConfig {
        fixed_difficulty: Some(DIFFICULTY),
        hf_override: Some(11),
        ..ValidatorConfig::for_network(NETWORK)
    });
    assert_eq!(
        bare.validate_block(&block, &context).unwrap_err(),
        ValidationError::PowBackendUnavailable
    );
}

/// `ZR-13` with real PoW: the candidate blocks of a heavier fork are hashed
/// before the local chain is touched. A bad PoW block anywhere in the
/// candidate refuses the reorganisation with nothing popped; a valid heavier
/// fork is adopted.
#[test]
fn reorg_candidates_are_pow_checked_before_popping() {
    let (store, genesis) = seeded_store();
    let cache = RandomXVmCache::new();
    let local = fork(&cache, genesis, genesis, 0, 2, 1, None);
    let address = serve(genesis, &local, 1 + 2 * u128::from(DIFFICULTY));
    client(&store, &address).sync(&store, usize::MAX).unwrap();
    assert_eq!(store.tip().unwrap(), Some((2, local[1].id())));
    let snapshot = |store: &NodeStore| {
        (
            store.get_block(1).unwrap(),
            store.get_block(2).unwrap(),
            store.reserve_snapshot(2).unwrap(),
            store.output_count().unwrap(),
        )
    };
    let saved = snapshot(&store);

    let bad = fork(&cache, genesis, genesis, 0, 3, 2, Some(2));
    let address = serve(genesis, &bad, 1 + 3 * u128::from(DIFFICULTY));
    let error = client(&store, &address)
        .sync(&store, usize::MAX)
        .unwrap_err();
    match &error {
        P2pError::InvalidBlock { height: 2, reason } => {
            assert!(reason.contains("before reorganisation"), "{reason}");
        }
        other => panic!("unexpected error {other}"),
    }
    assert_eq!(store.tip().unwrap(), Some((2, local[1].id())));
    assert_eq!(snapshot(&store), saved);

    let heavier = fork(&cache, genesis, genesis, 0, 3, 3, None);
    let address = serve(genesis, &heavier, 1 + 3 * u128::from(DIFFICULTY));
    let report = client(&store, &address).sync(&store, usize::MAX).unwrap();
    assert_eq!(report.blocks_popped, 2);
    assert_eq!(report.blocks_committed, 3);
    assert!(report.pow_checked);
    assert_eq!(store.tip().unwrap(), Some((3, heavier[2].id())));
}
