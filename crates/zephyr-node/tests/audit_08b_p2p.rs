//! 08b remediation regressions for the Levin shadow sync.
//!
//! * `ZR-13` / `ZEPH-RS-12`: a heavier peer chain that forks below the
//!   local tip is adopted by popping to the common ancestor; an invalid or
//!   not actually heavier fork leaves the original chain in place; a lighter
//!   fork is ignored.
//! * `ZEPH-RS-03`: a store synced from the seeded genesis tracks the Djed
//!   reserve snapshot and `already_generated_coins` for every block.
//! * `ZEPH-RS-22`: a peer that trickles bytes cannot hold a read open past
//!   the total message deadline, and errors never embed whole messages.
//! * `ZR-14` / `ZR-25`: the PoW backend is installed through the client, and
//!   a fixed difficulty is refused on mainnet.

use std::collections::HashMap;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use zephyr_node::p2p::{
    BasicNodeData, BlockCompleteEntry, ChainResponse, ChainState, CoreSyncData, GetObjectsResponse,
    HandshakeResponse, LevinClient, LevinFraming, P2pError, PingResponse, ZephyrMessage,
};
use zephyr_node::{block_reward, next_generated_coins, Hash32, NodeStore};
use zephyr_primitives::{
    pricing_record_size, Block, BlockHeader, Network, Transaction, TransactionPrefix, TxIn, TxOut,
    TxOutTarget,
};

const NETWORK: Network = Network::Fakechain;
const PEER_ID: u64 = 0xAABB;

/// The HF11 miner output of a coinbase only block at `height` on a chain of
/// coinbase only blocks below the full reward zone: `get_block_reward` from
/// the seeded genesis `already_generated_coins`, minus the reserve and yield
/// rewards, exactly what `validate_miner_transaction` requires.
fn miner_amount(height: u64) -> u64 {
    let mut generated = zephyr_node::validator::GENESIS_BLOCK_REWARD;
    let mut base = 0;
    for _ in 1..=height {
        base = block_reward(0, 1, generated).unwrap();
        generated = next_generated_coins(generated, base);
    }
    base - zephyr_djed::reserve_reward(base, 11) - zephyr_djed::zeph_yield_reward(base)
}

/// A coinbase only HF11 block. `salt` makes sibling blocks on two forks
/// distinct; `bad_height` writes a wrong coinbase height.
fn block(prev: Hash32, height: u64, salt: u8, bad_height: bool) -> Block {
    let key = zephyr_crypto::public_key_from_secret(&zephyr_crypto::SecretKey({
        let mut bytes = [0_u8; 32];
        bytes[0] = salt;
        bytes[1] = height as u8;
        bytes[2] = 1;
        bytes
    }));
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
                vin: vec![TxIn::Gen {
                    height: if bad_height { height + 7 } else { height },
                }],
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

/// A fork of `count` blocks on top of `ancestor` at `ancestor_height`.
fn fork(
    ancestor: Hash32,
    ancestor_height: u64,
    count: u64,
    salt: u8,
    bad: Option<u64>,
) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut prev = ancestor;
    for height in ancestor_height + 1..=ancestor_height + count {
        let next = block(prev, height, salt, bad == Some(height));
        prev = next.id();
        blocks.push(next);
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

/// Serve one client connection as a peer whose chain is `chain` (genesis
/// first). Answers handshakes, chain requests from the last id it shares
/// with the client history, object requests, and pings.
fn spawn_peer(chain: Vec<(Hash32, Option<Block>)>, claimed_difficulty: u128) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut framing = LevinFraming::default();
        let ids: Vec<Hash32> = chain.iter().map(|(id, _)| *id).collect();
        let blocks: HashMap<Hash32, Block> = chain
            .iter()
            .filter_map(|(id, block)| block.clone().map(|block| (*id, block)))
            .collect();
        let top = *ids.last().unwrap();
        while let Ok(message) = framing.read(&mut stream) {
            let reply = match message {
                ZephyrMessage::HandshakeRequest(_) => {
                    ZephyrMessage::HandshakeResponse(HandshakeResponse {
                        node_data: BasicNodeData::local(NETWORK, PEER_ID),
                        payload_data: CoreSyncData::new(
                            ids.len() as u64,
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
                        .find_map(|id| ids.iter().position(|known| known == id))
                        .unwrap_or(0);
                    ZephyrMessage::ChainResponse(ChainResponse {
                        start_height: start as u64,
                        total_height: ids.len() as u64,
                        cumulative_difficulty: claimed_difficulty as u64,
                        cumulative_difficulty_top64: (claimed_difficulty >> 64) as u64,
                        m_block_ids: ids[start..].to_vec().into(),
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
                        current_blockchain_height: ids.len() as u64,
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

fn chain_of(genesis: Hash32, blocks: &[Block]) -> Vec<(Hash32, Option<Block>)> {
    std::iter::once((genesis, None))
        .chain(blocks.iter().map(|block| (block.id(), Some(block.clone()))))
        .collect()
}

fn client(store: &NodeStore, address: &str) -> LevinClient {
    let local = ChainState::from_store(store).unwrap();
    let client = LevinClient::connect(address, NETWORK, local, Duration::from_secs(10))
        .unwrap()
        .with_fixed_difficulty(Some(1));
    #[cfg(feature = "pow-verify")]
    let client = client.with_pow(std::sync::Arc::new(zephyr_node::FixedDifficultyVerifier));
    client
}

fn seeded_store() -> (NodeStore, Hash32) {
    let store = NodeStore::in_memory().unwrap();
    store.set_network(NETWORK).unwrap();
    let genesis = store.seed_genesis(NETWORK).unwrap();
    (store, genesis)
}

/// `ZEPH-RS-03`: blocks synced on top of the seeded genesis carry reserve
/// snapshots, so supply is tracked continuously from height zero, with
/// `already_generated_coins` following `get_block_reward`.
#[test]
fn zeph_rs_03_supply_is_tracked_from_the_seeded_genesis() {
    let (store, genesis) = seeded_store();
    let blocks = fork(genesis, 0, 3, 1, None);
    let address = spawn_peer(chain_of(genesis, &blocks), 4);
    let report = client(&store, &address).sync(&store, usize::MAX).unwrap();
    assert_eq!(report.blocks_committed, 3);
    assert_eq!(report.pow_checked, cfg!(feature = "pow-verify"));

    let mut generated = store
        .reserve_snapshot(0)
        .unwrap()
        .unwrap()
        .already_generated_coins;
    for height in 1..=3 {
        let snapshot = store
            .reserve_snapshot(height)
            .unwrap()
            .unwrap_or_else(|| panic!("snapshot at {height}"));
        let weight = store.height_meta(height).unwrap().unwrap().block_weight;
        let reward = block_reward(0, weight, generated).unwrap();
        generated = next_generated_coins(generated, reward);
        assert_eq!(snapshot.already_generated_coins, generated);
        // The reserve reward of every HF11 block lands in the DJED reserve.
        assert!(snapshot.supply.zeph > 0);
    }
    assert!(store.ledger_complete().unwrap());
}

/// `ZR-13`: a heavier fork below the local tip is adopted; the popped blocks
/// and their ledger rows are gone and the new tip is the fork tip.
#[test]
fn zr_13_heavier_fork_reorganises_to_the_common_ancestor() {
    let (store, genesis) = seeded_store();
    let local = fork(genesis, 0, 2, 1, None);
    let address = spawn_peer(chain_of(genesis, &local), 3);
    client(&store, &address).sync(&store, usize::MAX).unwrap();
    assert_eq!(store.tip().unwrap(), Some((2, local[1].id())));

    // A lighter fork is ignored.
    let lighter = fork(genesis, 0, 1, 3, None);
    let address = spawn_peer(chain_of(genesis, &lighter), 2);
    let report = client(&store, &address).sync(&store, usize::MAX).unwrap();
    assert_eq!(report.blocks_committed, 0);
    assert_eq!(store.tip().unwrap(), Some((2, local[1].id())));

    // A heavier fork from genesis replaces both local blocks.
    let heavier = fork(genesis, 0, 3, 2, None);
    let address = spawn_peer(chain_of(genesis, &heavier), 4);
    let report = client(&store, &address).sync(&store, usize::MAX).unwrap();
    assert_eq!(report.blocks_popped, 2);
    assert_eq!(report.blocks_committed, 3);
    assert_eq!(report.start_height, 0);
    assert_eq!(store.tip().unwrap(), Some((3, heavier[2].id())));
    assert_eq!(store.height_of_hash(&local[0].id()).unwrap(), None);
    assert_eq!(store.cumulative_difficulty(3).unwrap(), Some(4));
    // Genesis plus three coinbase outputs, none from the popped fork.
    assert_eq!(store.output_count().unwrap(), 4);
    assert!(store.reserve_snapshot(3).unwrap().is_some());
}

/// `ZR-13`: a fork that fails validation, or that claims more work than it
/// carries, is rolled back and the original chain restored byte for byte.
#[test]
fn zr_13_invalid_or_lighter_than_claimed_forks_restore_the_local_chain() {
    let (store, genesis) = seeded_store();
    let local = fork(genesis, 0, 2, 1, None);
    let address = spawn_peer(chain_of(genesis, &local), 3);
    client(&store, &address).sync(&store, usize::MAX).unwrap();
    let saved_snapshot = store.reserve_snapshot(2).unwrap();
    let saved_outputs = store.output_count().unwrap();

    // The second fork block has a bad coinbase height.
    let invalid = fork(genesis, 0, 3, 2, Some(2));
    let address = spawn_peer(chain_of(genesis, &invalid), 10);
    let error = client(&store, &address)
        .sync(&store, usize::MAX)
        .unwrap_err();
    assert!(
        matches!(error, P2pError::InvalidBlock { height: 2, .. }),
        "{error}"
    );
    assert_eq!(store.tip().unwrap(), Some((2, local[1].id())));
    assert_eq!(store.reserve_snapshot(2).unwrap(), saved_snapshot);
    assert_eq!(store.output_count().unwrap(), saved_outputs);
    assert!(store.ledger_complete().unwrap());

    // A one block fork claiming more cumulative difficulty than it carries.
    let short = fork(genesis, 0, 1, 4, None);
    let address = spawn_peer(chain_of(genesis, &short), 50);
    let error = client(&store, &address)
        .sync(&store, usize::MAX)
        .unwrap_err();
    assert!(matches!(error, P2pError::InvalidChain(_)), "{error}");
    assert_eq!(store.tip().unwrap(), Some((2, local[1].id())));
    assert_eq!(store.reserve_snapshot(2).unwrap(), saved_snapshot);
}

/// `ZR-25`: the client refuses a fixed difficulty on mainnet.
#[test]
fn zr_25_fixed_difficulty_sync_is_refused_on_mainnet() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut framing = LevinFraming::default();
        let _ = framing.read(&mut stream);
        let _ = framing.write(
            &mut stream,
            ZephyrMessage::HandshakeResponse(HandshakeResponse {
                node_data: BasicNodeData::local(Network::Mainnet, PEER_ID),
                payload_data: CoreSyncData::new(10, 10, [1; 32], 11),
            }),
        );
        std::thread::sleep(Duration::from_millis(200));
    });
    let store = NodeStore::in_memory().unwrap();
    let mut client = LevinClient::connect(
        &address.to_string(),
        Network::Mainnet,
        ChainState::default(),
        Duration::from_secs(5),
    )
    .unwrap()
    .with_fixed_difficulty(Some(1));
    assert!(matches!(
        client.sync(&store, usize::MAX),
        Err(P2pError::Policy(_))
    ));
    // Nothing was written to the store.
    assert_eq!(store.tip().unwrap(), None);
}

/// `ZEPH-RS-22`: a peer trickling one byte at a time cannot keep a read open
/// past the total deadline, even though every single read succeeds well
/// within the socket timeout.
#[test]
fn zeph_rs_22_slowloris_peer_hits_the_total_read_deadline() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        // A valid Levin signature, then one byte every 20 ms.
        let header = 0x0101_0101_0101_2101_u64.to_le_bytes();
        for byte in header.iter().chain(std::iter::repeat(&0_u8)).take(400) {
            if stream.write_all(&[*byte]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let mut framing = LevinFraming::default();
    let started = Instant::now();
    let result = framing.read_with_deadline(&mut stream, Duration::from_millis(300));
    assert!(matches!(result, Err(P2pError::Timeout(_))), "{result:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// `ZEPH-RS-22`: unexpected messages are described in a bounded string, never
/// with their `Debug` dump.
#[test]
fn zeph_rs_22_unexpected_messages_are_described_briefly() {
    let big = ZephyrMessage::GetObjectsResponse(GetObjectsResponse {
        blocks: (0..50)
            .map(|_| BlockCompleteEntry {
                pruned: false,
                block_weight: 0,
                block: vec![0xab; 100_000].into(),
                txs: Vec::new(),
            })
            .collect(),
        missed_ids: Vec::new().into(),
        current_blockchain_height: 1,
    });
    let text = big.describe();
    assert_eq!(text, "object response with 50 blocks");
    assert!(text.len() < 64);
}

fn checkpoints(points: &[(u64, Hash32)]) -> zephyr_node::Checkpoints {
    let mut checkpoints = zephyr_node::Checkpoints::none();
    for (height, id) in points {
        checkpoints.add(*height, &zephyr_node::to_hex(id)).unwrap();
    }
    checkpoints
}

/// `Z6` (a): a synced block at a checkpoint height must carry the pinned
/// id. A wrong block is rejected before it is committed, and the matching
/// block is accepted.
#[test]
fn z6_wrong_block_at_a_checkpoint_height_is_rejected() {
    let (store, genesis) = seeded_store();
    let blocks = fork(genesis, 0, 3, 1, None);
    let address = spawn_peer(chain_of(genesis, &blocks), 4);
    let error = client(&store, &address)
        .with_checkpoints(checkpoints(&[(2, [0x5a; 32])]))
        .sync(&store, usize::MAX)
        .unwrap_err();
    match &error {
        P2pError::InvalidBlock { height: 2, reason } => {
            assert!(reason.contains("checkpoint"), "{reason}");
        }
        other => panic!("{other}"),
    }
    assert_eq!(store.tip().unwrap(), Some((1, blocks[0].id())));

    let address = spawn_peer(chain_of(genesis, &blocks), 4);
    let report = client(&store, &address)
        .with_checkpoints(checkpoints(&[(2, blocks[1].id())]))
        .sync(&store, usize::MAX)
        .unwrap();
    assert_eq!(report.blocks_committed, 2);
    assert_eq!(store.tip().unwrap(), Some((3, blocks[2].id())));
}

/// `Z6` (b): a heavier fork that would replace a block at or below a
/// checkpoint the local chain has reached is refused before any block is
/// popped, as `is_alternative_block_allowed` refuses it in C++. A fork whose
/// first replaced block lies above the checkpoint is still adopted.
#[test]
fn z6_reorganisation_past_a_stored_checkpoint_is_refused() {
    let (store, genesis) = seeded_store();
    let local = fork(genesis, 0, 3, 1, None);
    let address = spawn_peer(chain_of(genesis, &local), 4);
    client(&store, &address).sync(&store, usize::MAX).unwrap();
    let pinned = checkpoints(&[(2, local[1].id())]);

    // Forks from genesis and from height 1 would replace the checkpoint.
    for (ancestor_height, salt) in [(0_u64, 2_u8), (1, 3)] {
        let ancestor = if ancestor_height == 0 {
            genesis
        } else {
            local[0].id()
        };
        let heavier = fork(ancestor, ancestor_height, 5, salt, None);
        let mut chain = chain_of(genesis, &local[..ancestor_height as usize]);
        chain.extend(
            heavier
                .iter()
                .map(|block| (block.id(), Some(block.clone()))),
        );
        let address = spawn_peer(chain, 20);
        let error = client(&store, &address)
            .with_checkpoints(pinned.clone())
            .sync(&store, usize::MAX)
            .unwrap_err();
        assert!(matches!(error, P2pError::Checkpoint(_)), "{error}");
        assert_eq!(store.tip().unwrap(), Some((3, local[2].id())));
        assert_eq!(store.height_of_hash(&local[1].id()).unwrap(), Some(2));
    }

    // A heavier fork from the checkpoint block itself keeps the checkpoint.
    let heavier = fork(local[1].id(), 2, 3, 4, None);
    let mut chain = chain_of(genesis, &local[..2]);
    chain.extend(
        heavier
            .iter()
            .map(|block| (block.id(), Some(block.clone()))),
    );
    let address = spawn_peer(chain, 6);
    let report = client(&store, &address)
        .with_checkpoints(pinned)
        .sync(&store, usize::MAX)
        .unwrap();
    assert_eq!(report.blocks_popped, 1);
    assert_eq!(store.tip().unwrap(), Some((5, heavier[2].id())));
    assert_eq!(store.get_block_hash(2).unwrap(), local[1].id());
}
